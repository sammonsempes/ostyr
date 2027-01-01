use crate::harness::{bounded, init_logging, scoped_logging};
use crate::services::{counter, settings};
use crate::spool_refused::captured_log;
use crate::state::{discarding_audit, envelope_source, new_stored, recording_sink};
use crate::types::{Stored, TestResult};
use agent_channel::limits::{admit_request, count_request, fresh_load, system_now};
use agent_channel::model::{
    Counters, DesktopState, Identity, RequestKind, ServerState, ShellClaimState, ShellState, DESKTOP_PATH, EVENTS_PATH, FETCH_DIGEST_CHARS,
    FETCH_PATH, HEARTBEAT_PATH, REPORT_PATH, SHELL_CLAIM_PATH, SHELL_PATH, SUBSCRIBE_PATH,
};
use agent_channel::packages::new_packages;
use agent_channel::proto::shell_frame::Frame;
use agent_channel::proto::{
    BeatRequest, CommandReport, DesktopClaim, EventAck, EventBatch, FetchRequest, ShellClaimRequest, ShellFrame, ShellOpen, SubscribeRequest,
};
use agent_channel::server_app::mounted_router;
use agent_channel::services::open_push;
use agent_channel::settings::shared_settings;
use agent_channel::shell_gate::new_gate;
use agent_channel::types::{PackageStream, SharedState};
use axum::body::Body;
use axum::Router;
use futures_util::{stream, StreamExt};
use http::Request;
use http_body_util::BodyExt;
use prost::Message;
use std::collections::{HashMap, HashSet};
use std::error::Error;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use tokio_stream::wrappers::UnboundedReceiverStream;
use tonic::{Code, Status};


const LIMIT: u32 = 2;


const WINDOW_SECONDS: u64 = 10;


const SLOTS: usize = 4;


const REFUSALS: u64 = 2;


pub struct Rig {
    pub state: SharedState,
    pub router: Router,
    pub stored: Stored,
    pub passed: Arc<AtomicU64>,
}


/// One call of an agent: its route, its encoded messages and the answer of a gateway that admits it.
pub struct Call {
    pub path: &'static str,
    pub messages: Vec<Vec<u8>>,
    pub admitted: Code,
}


fn identity_of(tenant: &str, agent_id: &str) -> Identity {
    Identity {
        tenant: tenant.to_owned(),
        agent_id: agent_id.to_owned(),
    }
}


fn agent() -> Identity {
    identity_of("acme", "agent-1")
}


fn batch(sequence: u64) -> EventBatch {
    EventBatch {
        sequence,
        ecs_json: b"{}".to_vec(),
        ..EventBatch::default()
    }
}


/// The router of production with every optional route, and a clock the test moves.
fn rig() -> Rig {
    let base = system_now();
    let passed = Arc::new(AtomicU64::new(0));
    let clock = Arc::clone(&passed);
    let stored = new_stored();
    let state: SharedState = Arc::new(ServerState {
        settings: shared_settings(settings(|bounds| {
            bounds.max_requests_per_window = LIMIT;
            bounds.rate_window_seconds = WINDOW_SECONDS;
        })),
        counters: Counters::default(),
        load: Mutex::new(HashMap::new()),
        events: recording_sink(Arc::clone(&stored)),
        commands: envelope_source(Vec::new()),
        presence: Mutex::new(HashMap::new()),
        audit: discarding_audit(),
        now: Box::new(move || base + Duration::from_secs(clock.load(Ordering::SeqCst))),
        beats: None,
    });
    let packages = new_packages(Box::new(|_digest| {
        Ok(Box::pin(stream::iter(vec![Ok(b"package".to_vec())])) as PackageStream)
    }));
    let desktop = DesktopState {
        relay: Box::new(|_identity, claim| Box::pin(async move { Ok(claim) })),
        running: Mutex::new(HashSet::new()),
        max_concurrent: SLOTS,
    };
    let shell_claim = ShellClaimState {
        relay: Box::new(|_identity, claim| Box::pin(async move { Ok(claim) })),
        running: Mutex::new(HashSet::new()),
        max_concurrent: SLOTS,
    };
    let shell = ShellState {
        gate: new_gate(Box::new(|| 0)),
        sink: Box::new(|_identity, _session, _event| Box::pin(async { Ok(()) })),
        source: Box::new(|_identity, _session| Box::pin(stream::empty())),
    };
    let router = mounted_router(
        Arc::clone(&state),
        Some(Arc::new(packages)),
        Some(Arc::new(desktop)),
        Some(Arc::new(shell_claim)),
        Some(Arc::new(shell)),
    );
    Rig {
        state,
        router,
        stored,
        passed,
    }
}


fn call(path: &'static str, message: &impl Message, admitted: Code) -> Call {
    Call {
        path,
        messages: vec![message.encode_to_vec()],
        admitted,
    }
}


/// The eight calls that are no batch; a shell with no open session is refused by its gate, which stands after the rate.
fn control_calls() -> Vec<Call> {
    let claim = b"claim".to_vec();
    let open = ShellFrame {
        frame: Some(Frame::Open(ShellOpen {
            session_id: "session-1".to_owned(),
        })),
    };
    let fetch = FetchRequest {
        sha256: "a".repeat(FETCH_DIGEST_CHARS),
    };
    vec![
        call(HEARTBEAT_PATH, &BeatRequest::default(), Code::Ok),
        Call {
            path: EVENTS_PATH,
            messages: Vec::new(),
            admitted: Code::Ok,
        },
        call(SUBSCRIBE_PATH, &SubscribeRequest::default(), Code::Ok),
        call(REPORT_PATH, &CommandReport::default(), Code::Ok),
        call(FETCH_PATH, &fetch, Code::Ok),
        call(SHELL_PATH, &open, Code::PermissionDenied),
        call(SHELL_CLAIM_PATH, &ShellClaimRequest { claim: claim.clone() }, Code::Ok),
        call(DESKTOP_PATH, &DesktopClaim { claim }, Code::Ok),
    ]
}


fn framed(messages: &[Vec<u8>]) -> Result<Vec<u8>, Box<dyn Error>> {
    messages.iter().try_fold(Vec::new(), |mut body, message| {
        body.push(0);
        body.extend(u32::try_from(message.len())?.to_be_bytes());
        body.extend(message);
        Ok(body)
    })
}


/// Sends one call through the production router and gives its gRPC status, from the head or from the trailers.
async fn answer(rig: &Rig, identity: &Identity, sent: &Call) -> Result<Code, Box<dyn Error>> {
    let mut request = Request::builder()
        .method("POST")
        .uri(sent.path)
        .header("content-type", "application/grpc")
        .body(Body::from(framed(&sent.messages)?))?;
    request.extensions_mut().insert(identity.clone());
    let response = bounded(tower::ServiceExt::oneshot(rig.router.clone(), request)).await??;
    let head = Status::from_header_map(response.headers());
    let collected = bounded(response.into_body().collect()).await??;
    let tail = collected.trailers().and_then(Status::from_header_map);
    Ok(head.or(tail).ok_or("no gRPC status")?.code())
}


/// Takes one request of `kind` after the other until the count refuses one, and gives the number admitted.
fn spend(rig: &Rig, identity: &Identity, kind: RequestKind) -> usize {
    (0..=LIMIT)
        .take_while(|_request| admit_request(&rig.state, identity, kind).is_ok())
        .count()
}


fn full() -> Result<usize, Box<dyn Error>> {
    Ok(usize::try_from(LIMIT)?)
}


#[tokio::test]
async fn a_spent_events_count_leaves_every_other_call_admitted() -> TestResult {
    let _logging = scoped_logging();
    for sent in control_calls() {
        let rig = rig();
        assert_eq!(spend(&rig, &agent(), RequestKind::Events), full()?, "{}", sent.path);
        for _request in 0..LIMIT {
            assert_eq!(answer(&rig, &agent(), &sent).await?, sent.admitted, "{}", sent.path);
        }
        assert_eq!(answer(&rig, &agent(), &sent).await?, Code::ResourceExhausted, "{}", sent.path);
    }
    Ok(())
}


#[tokio::test]
async fn a_spent_control_count_leaves_the_batches_admitted_up_to_their_own_limit() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig();
    let (batches, inbound) = mpsc::unbounded_channel();
    let mut acks = open_push(Arc::clone(&rig.state), Ok(agent()), UnboundedReceiverStream::new(inbound))?.into_inner();
    assert_eq!(spend(&rig, &agent(), RequestKind::Control), full()? - 1);
    for sequence in 0..=u64::from(LIMIT) {
        batches.send(Ok(batch(sequence)))?;
        let ack: Option<Result<u64, Code>> = bounded(acks.next())
            .await?
            .map(|item: Result<EventAck, Status>| item.map(|ack| ack.sequence).map_err(|status| status.code()));
        let expected = if sequence < u64::from(LIMIT) {
            Ok(sequence)
        } else {
            Err(Code::ResourceExhausted)
        };
        assert_eq!(ack, Some(expected));
    }
    assert_eq!(rig.stored.lock().map_err(|_| "poisoned")?.len(), full()?);
    assert_eq!(counter(&rig.state.counters.rate_limited), u64::from(LIMIT));
    Ok(())
}


#[test]
fn each_count_refuses_above_the_limit_and_both_open_again_with_the_window() -> TestResult {
    let _logging = scoped_logging();
    for order in [[RequestKind::Events, RequestKind::Control], [RequestKind::Control, RequestKind::Events]] {
        let rig = rig();
        for kind in order {
            assert_eq!(spend(&rig, &agent(), kind), full()?, "{kind:?}");
        }
        rig.passed.store(WINDOW_SECONDS - 1, Ordering::SeqCst);
        for kind in order {
            assert_eq!(spend(&rig, &agent(), kind), 0, "{kind:?}");
        }
        rig.passed.store(WINDOW_SECONDS, Ordering::SeqCst);
        for kind in order {
            assert_eq!(spend(&rig, &agent(), kind), full()?, "{kind:?}");
        }
    }
    Ok(())
}


#[test]
fn a_count_never_wraps() -> TestResult {
    let start = Instant::now();
    let window = Duration::from_secs(WINDOW_SECONDS);
    let mut load = fresh_load(start);
    load.control_count = u32::MAX;
    assert!(!count_request(&mut load, RequestKind::Control, start, window, LIMIT));
    assert_eq!((load.control_count, load.events_count), (u32::MAX, 0));
    assert!(count_request(&mut load, RequestKind::Events, start, window, LIMIT));
    assert_eq!((load.control_count, load.events_count), (u32::MAX, 1));
    Ok(())
}


#[test]
fn another_agent_or_tenant_keeps_both_its_counts() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig();
    for kind in [RequestKind::Events, RequestKind::Control] {
        assert_eq!(spend(&rig, &agent(), kind), full()?);
    }
    for other in [identity_of("acme", "agent-2"), identity_of("other", "agent-1")] {
        for kind in [RequestKind::Events, RequestKind::Control] {
            assert_eq!(spend(&rig, &other, kind), full()?, "{other:?} {kind:?}");
        }
    }
    Ok(())
}


#[test]
fn a_refusal_names_its_kind_in_the_log_and_keeps_its_status_and_counter() -> TestResult {
    init_logging()?;
    let (captured, _guard) = captured_log();
    let rig = rig();
    for (kind, word) in [(RequestKind::Events, "kind=Events"), (RequestKind::Control, "kind=Control")] {
        captured.lock().map_err(|_| "poisoned")?.clear();
        let before = counter(&rig.state.counters.rate_limited);
        assert_eq!(spend(&rig, &agent(), kind), full()?);
        let refused = admit_request(&rig.state, &agent(), kind).err().ok_or("admitted")?;
        assert_eq!((refused.code(), refused.message()), (Code::ResourceExhausted, "request rate exceeded"));
        assert_eq!(counter(&rig.state.counters.rate_limited), before + REFUSALS);
        let log = String::from_utf8(captured.lock().map_err(|_| "poisoned")?.clone())?;
        assert!(log.contains("agent request rate exceeded, request refused"), "{log}");
        assert!(log.lines().all(|line| line.contains(word)), "{log}");
    }
    Ok(())
}
