use crate::harness::init_logging;
use crate::services::{counter, settings};
use crate::spool_refused::captured_log;
use crate::state::{envelope_source, make_state, new_stored, recording_sink};
use crate::types::{RelayCall, RelayCalls, TestResult};
use agent_channel::desktop::request_identity;
use agent_channel::model::{
    Identity, RelayError, ShellClaimState, MAX_SHELL_CLAIMS_IN_FLIGHT, MAX_SHELL_CLAIM_MESSAGE_BYTES, MAX_SHELL_REPLY_MESSAGE_BYTES,
    SHELL_CLAIM_PATH, SHELL_CLAIM_RELAY_SECONDS, SHELL_CLAIM_SECONDS,
};
use agent_channel::proto::{ShellClaimReply, ShellClaimRequest};
use agent_channel::services::channel_router;
use agent_channel::shell_claim::{
    handle_shell_claim, shell_claim_route, shell_claim_router, SHELL_CLAIM_BUSY_TEXT, SHELL_CLAIM_FULL_TEXT, SHELL_CLAIM_MALFORMED_TEXT,
    SHELL_CLAIM_UNAVAILABLE_TEXT,
};
use agent_channel::types::{GrpcResponse, RelayFn, SharedShellClaim, SharedState};
use agent_command::shell_claim::{MAX_SHELL_CLAIM_BYTES, MAX_SHELL_REPLY_BYTES};
use axum::body::Body;
use http::Request;
use http_body_util::BodyExt;
use prost::Message;
use std::collections::HashSet;
use std::future::pending;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::Semaphore;
use tokio::time::{timeout, Instant};
use tonic::{Code, Status};
use tower::ServiceExt;


const PINNED_CLAIM_MESSAGE_BYTES: usize = 4_501;


const PINNED_REPLY_MESSAGE_BYTES: usize = 469;


const PINNED_CLAIM_BYTES: usize = 4_498;


const PINNED_REPLY_BYTES: usize = 466;


const PINNED_IN_FLIGHT: usize = 16;


const PINNED_RELAY_SECONDS: u64 = 9;


const PINNED_REPLY_SECONDS: u64 = 10;


const FILL: u8 = 0x5a;


const PREFIX: usize = 5;


const MIB: usize = 1_048_576;


const FLOOD_LIMIT: u32 = 3;


const FLOOD_REQUESTS: usize = 8;


const LONG_WINDOW_SECONDS: u64 = 3_600;


const HANG_GUARD_SECONDS: u64 = 600;


const CLAIM_MARKER: &str = "claim-marker-5521";


const REPLY_MARKER: &str = "reply-marker-8830";


const RELEASES: usize = 3;


const DIGEST_BYTES: usize = 32;


const MAX_ID_BYTES: usize = 128;


const MALFORMED_REFUSALS: u64 = 2;


#[derive(Clone)]
pub enum Mode {
    Reply(Vec<u8>),
    Fail,
    Hang,
    Held,
}


pub struct Rig {
    pub state: SharedState,
    pub shell_claim: SharedShellClaim,
    pub calls: RelayCalls,
    pub entered: Arc<Semaphore>,
    pub release: Arc<Semaphore>,
}


fn agent() -> Identity {
    identity_of("acme", "agent-1")
}


fn identity_of(tenant: &str, agent_id: &str) -> Identity {
    Identity {
        tenant: tenant.to_owned(),
        agent_id: agent_id.to_owned(),
    }
}


fn relay_of(mode: Mode, calls: RelayCalls, entered: Arc<Semaphore>, release: Arc<Semaphore>) -> RelayFn {
    Box::new(move |identity, claim| {
        let chosen = mode.clone();
        let recorded = Arc::clone(&calls);
        let arrived = Arc::clone(&entered);
        let gate = Arc::clone(&release);
        Box::pin(async move {
            recorded.lock().map_err(|_| RelayError::Failed)?.push((identity, claim));
            arrived.add_permits(1);
            match chosen {
                Mode::Reply(bytes) => Ok(bytes),
                Mode::Fail => Err(RelayError::Refused),
                Mode::Hang => pending().await,
                Mode::Held => {
                    gate.acquire().await.map_err(|_| RelayError::Failed)?.forget();
                    Ok(vec![FILL])
                }
            }
        })
    })
}


fn rig_with(mode: Mode, max_concurrent: usize, change: impl FnOnce(&mut agent_channel::model::ChannelSettings)) -> Rig {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let entered = Arc::new(Semaphore::new(0));
    let release = Arc::new(Semaphore::new(0));
    let state = make_state(settings(change), recording_sink(new_stored()), envelope_source(Vec::new()));
    let shell_claim = Arc::new(ShellClaimState {
        relay: relay_of(mode, Arc::clone(&calls), Arc::clone(&entered), Arc::clone(&release)),
        running: Mutex::new(HashSet::new()),
        max_concurrent,
    });
    Rig {
        state,
        shell_claim,
        calls,
        entered,
        release,
    }
}


fn rig(mode: Mode) -> Rig {
    rig_with(mode, MAX_SHELL_CLAIMS_IN_FLIGHT, |_settings| {})
}


fn calls(rig: &Rig) -> Result<Vec<RelayCall>, Box<dyn std::error::Error>> {
    Ok(rig.calls.lock().map_err(|_| "poisoned")?.clone())
}


fn claim_of(claim: &[u8]) -> ShellClaimRequest {
    ShellClaimRequest { claim: claim.to_vec() }
}


async fn claim(rig: &Rig, identity: &Identity, bytes: &[u8]) -> Result<Vec<u8>, Status> {
    let mut request = tonic::Request::new(claim_of(bytes));
    request.extensions_mut().insert(identity.clone());
    handle_shell_claim(Arc::clone(&rig.state), Arc::clone(&rig.shell_claim), request)
        .await
        .map(|response| response.into_inner().reply)
}


fn grpc_body(payload: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0];
    bytes.extend(u32::try_from(payload.len()).unwrap_or(u32::MAX).to_be_bytes());
    bytes.extend(payload);
    bytes
}


fn request_of(identity: Option<&Identity>, body: Vec<u8>) -> Result<Request<Body>, Box<dyn std::error::Error>> {
    let mut request = Request::builder()
        .method("POST")
        .uri(SHELL_CLAIM_PATH)
        .header("content-type", "application/grpc")
        .body(Body::from(body))?;
    if let Some(known) = identity {
        request.extensions_mut().insert(known.clone());
    }
    Ok(request)
}


fn route_request(identity: Option<&Identity>, claim: &[u8]) -> Result<Request<Body>, Box<dyn std::error::Error>> {
    request_of(identity, grpc_body(&claim_of(claim).encode_to_vec()))
}


pub struct Answer {
    pub status: Option<Status>,
    pub reply: Option<Vec<u8>>,
}


fn code_of(answer: &Answer) -> Option<Code> {
    answer.status.as_ref().map(Status::code)
}


async fn answer_of(response: GrpcResponse) -> Result<Answer, Box<dyn std::error::Error>> {
    let status = Status::from_header_map(response.headers());
    let bytes = response.into_body().collect().await?.to_bytes();
    let reply = bytes
        .get(PREFIX..)
        .filter(|payload| !payload.is_empty())
        .map(ShellClaimReply::decode)
        .transpose()?
        .map(|decoded| decoded.reply);
    Ok(Answer { status, reply })
}


async fn through_route(rig: &Rig, request: Request<Body>) -> Result<Answer, Box<dyn std::error::Error>> {
    let response = timeout(
        Duration::from_secs(HANG_GUARD_SECONDS),
        shell_claim_route(Arc::clone(&rig.state), Arc::clone(&rig.shell_claim), request),
    )
    .await??;
    answer_of(response).await
}


async fn entered(rig: &Rig) -> TestResult {
    timeout(Duration::from_secs(HANG_GUARD_SECONDS), rig.entered.acquire()).await??.forget();
    Ok(())
}


#[test]
fn the_largest_valid_messages_encode_to_the_pinned_lengths() -> TestResult {
    assert_eq!(MAX_SHELL_CLAIM_BYTES, PINNED_CLAIM_BYTES);
    assert_eq!(MAX_SHELL_REPLY_BYTES, PINNED_REPLY_BYTES);
    assert_eq!(claim_of(&vec![FILL; MAX_SHELL_CLAIM_BYTES]).encoded_len(), MAX_SHELL_CLAIM_MESSAGE_BYTES);
    assert_eq!(MAX_SHELL_CLAIM_MESSAGE_BYTES, PINNED_CLAIM_MESSAGE_BYTES);
    let reply = ShellClaimReply {
        reply: vec![FILL; MAX_SHELL_REPLY_BYTES],
    };
    assert_eq!(reply.encoded_len(), MAX_SHELL_REPLY_MESSAGE_BYTES);
    assert_eq!(MAX_SHELL_REPLY_MESSAGE_BYTES, PINNED_REPLY_MESSAGE_BYTES);
    assert_eq!(
        claim_of(&vec![FILL; MAX_SHELL_CLAIM_BYTES + 1]).encoded_len(),
        MAX_SHELL_CLAIM_MESSAGE_BYTES + 1
    );
    Ok(())
}


#[test]
fn the_deadlines_nest_and_the_caps_are_pinned() -> TestResult {
    assert_eq!(SHELL_CLAIM_RELAY_SECONDS, PINNED_RELAY_SECONDS);
    assert_eq!(SHELL_CLAIM_SECONDS, PINNED_REPLY_SECONDS);
    assert_eq!(SHELL_CLAIM_RELAY_SECONDS.cmp(&SHELL_CLAIM_SECONDS), std::cmp::Ordering::Less);
    assert_eq!(MAX_SHELL_CLAIMS_IN_FLIGHT, PINNED_IN_FLIGHT);
    Ok(())
}


#[tokio::test]
async fn the_relay_gets_the_exact_claim_and_the_certificate_identity_and_the_reply_returns_whole() -> TestResult {
    init_logging()?;
    let reply: Vec<u8> = (0..=u8::MAX).collect();
    let rig = rig(Mode::Reply(reply.clone()));
    let claim_bytes: Vec<u8> = (0..=u8::MAX).rev().collect();
    let identities = [agent(), identity_of("other", "agent-2")];
    for identity in &identities {
        assert_eq!(claim(&rig, identity, &claim_bytes).await?, reply);
    }
    let seen = calls(&rig)?;
    assert_eq!(seen.len(), identities.len());
    for (call, identity) in seen.iter().zip(&identities) {
        assert_eq!(&call.0, identity);
        assert_eq!(call.1, claim_bytes);
    }
    assert_eq!(counter(&rig.state.counters.shell_claim_relayed), u64::try_from(identities.len())?);
    Ok(())
}


#[tokio::test]
async fn the_route_relays_a_claim_and_returns_the_reply_bytes() -> TestResult {
    init_logging()?;
    let rig = rig(Mode::Reply(vec![FILL; PINNED_REPLY_BYTES]));
    let largest = vec![FILL; MAX_SHELL_CLAIM_BYTES];
    let answer = through_route(&rig, route_request(Some(&agent()), &largest)?).await?;
    assert_eq!(code_of(&answer), None);
    assert_eq!(answer.reply, Some(vec![FILL; PINNED_REPLY_BYTES]));
    assert_eq!(calls(&rig)?, vec![(agent(), largest)]);
    Ok(())
}


#[tokio::test]
async fn an_empty_or_over_long_decoded_claim_is_malformed_and_never_relayed() -> TestResult {
    init_logging()?;
    let rig = rig(Mode::Reply(vec![FILL]));
    for bytes in [Vec::new(), vec![FILL; MAX_SHELL_CLAIM_BYTES + 1]] {
        let refused = claim(&rig, &agent(), &bytes).await.err().ok_or("accepted")?;
        assert_eq!(refused.code(), Code::InvalidArgument);
        assert_eq!(refused.message(), SHELL_CLAIM_MALFORMED_TEXT);
    }
    assert_eq!(counter(&rig.state.counters.shell_claim_malformed), MALFORMED_REFUSALS);
    assert!(calls(&rig)?.is_empty());
    assert!(claim(&rig, &agent(), &[FILL]).await.is_ok());
    assert!(claim(&rig, &agent(), &vec![FILL; MAX_SHELL_CLAIM_BYTES]).await.is_ok());
    Ok(())
}


#[tokio::test]
async fn an_empty_claim_through_the_route_is_malformed_and_never_relayed() -> TestResult {
    init_logging()?;
    let rig = rig(Mode::Reply(vec![FILL]));
    let answer = through_route(&rig, route_request(Some(&agent()), &[])?).await?;
    assert_eq!(code_of(&answer), Some(Code::InvalidArgument));
    assert!(calls(&rig)?.is_empty());
    Ok(())
}


#[tokio::test]
async fn a_claim_one_byte_over_the_bound_is_out_of_range_counted_and_never_relayed() -> TestResult {
    init_logging()?;
    let rig = rig(Mode::Reply(vec![FILL]));
    let answer = through_route(&rig, route_request(Some(&agent()), &vec![FILL; MAX_SHELL_CLAIM_BYTES + 1])?).await?;
    assert_eq!(code_of(&answer), Some(Code::OutOfRange));
    assert_eq!(counter(&rig.state.counters.oversized), 1);
    assert!(calls(&rig)?.is_empty());
    let served = through_route(&rig, route_request(Some(&agent()), &[FILL])?).await?;
    assert_eq!(code_of(&served), None);
    assert_eq!(calls(&rig)?.len(), 1);
    Ok(())
}


#[tokio::test]
async fn a_one_mebibyte_padded_claim_is_refused_by_the_message_bound_not_the_channel_bound() -> TestResult {
    init_logging()?;
    let rig = rig(Mode::Reply(vec![FILL]));
    let answer = through_route(&rig, route_request(Some(&agent()), &vec![FILL; MIB])?).await?;
    assert_eq!(code_of(&answer), Some(Code::OutOfRange));
    assert_eq!(counter(&rig.state.counters.oversized), 1);
    assert!(calls(&rig)?.is_empty());
    Ok(())
}


#[tokio::test]
async fn a_prefix_announcing_one_mebibyte_then_nothing_is_refused_before_any_body_is_read() -> TestResult {
    init_logging()?;
    let rig = rig(Mode::Reply(vec![FILL]));
    let mut body = vec![0];
    body.extend(u32::try_from(MIB)?.to_be_bytes());
    let answer = through_route(&rig, request_of(Some(&agent()), body)?).await?;
    assert_eq!(code_of(&answer), Some(Code::OutOfRange));
    assert_eq!(counter(&rig.state.counters.oversized), 1);
    assert!(calls(&rig)?.is_empty());
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_relay_that_never_answers_is_unavailable_at_the_route_deadline() -> TestResult {
    init_logging()?;
    let rig = rig(Mode::Hang);
    let started = Instant::now();
    let guarded = timeout(Duration::from_secs(SHELL_CLAIM_SECONDS), claim(&rig, &agent(), &[FILL])).await?;
    let refused = guarded.err().ok_or("accepted")?;
    assert_eq!(refused.code(), Code::Unavailable);
    assert_eq!(refused.message(), SHELL_CLAIM_UNAVAILABLE_TEXT);
    assert_eq!(started.elapsed().as_secs(), SHELL_CLAIM_RELAY_SECONDS);
    assert_eq!(counter(&rig.state.counters.shell_claim_failed), 1);
    assert_eq!(counter(&rig.state.counters.shell_claim_relayed), 0);
    Ok(())
}


#[tokio::test]
async fn a_relay_error_is_a_fixed_unavailable_with_no_text_and_no_source() -> TestResult {
    init_logging()?;
    let rig = rig(Mode::Fail);
    let refused = claim(&rig, &agent(), &[FILL]).await.err().ok_or("accepted")?;
    assert_eq!(refused.code(), Code::Unavailable);
    assert_eq!(refused.message(), SHELL_CLAIM_UNAVAILABLE_TEXT);
    assert_ne!(refused.message(), RelayError::Refused.to_string());
    assert!(std::error::Error::source(&refused).is_none());
    assert!(!format!("{refused:?}").contains("refused the claim"));
    assert_eq!(counter(&rig.state.counters.shell_claim_failed), 1);
    Ok(())
}


#[tokio::test]
async fn a_reply_above_the_bound_is_dropped_and_one_at_the_bound_goes_through() -> TestResult {
    init_logging()?;
    let over = rig(Mode::Reply(vec![FILL; MAX_SHELL_REPLY_BYTES + 1]));
    let refused = claim(&over, &agent(), &[FILL]).await.err().ok_or("accepted")?;
    assert_eq!(refused.code(), Code::Unavailable);
    assert_eq!(refused.message(), SHELL_CLAIM_UNAVAILABLE_TEXT);
    assert_eq!(counter(&over.state.counters.shell_claim_reply_oversized), 1);
    assert_eq!(counter(&over.state.counters.shell_claim_relayed), 0);
    assert_eq!(calls(&over)?.len(), 1);
    let exact = rig(Mode::Reply(vec![FILL; MAX_SHELL_REPLY_BYTES]));
    assert_eq!(claim(&exact, &agent(), &[FILL]).await?.len(), MAX_SHELL_REPLY_BYTES);
    Ok(())
}


#[tokio::test]
async fn claims_above_the_per_agent_rate_are_refused_and_never_reach_the_relay() -> TestResult {
    init_logging()?;
    let rig = rig_with(Mode::Reply(vec![FILL]), MAX_SHELL_CLAIMS_IN_FLIGHT, |change| {
        change.max_requests_per_window = FLOOD_LIMIT;
        change.rate_window_seconds = LONG_WINDOW_SECONDS;
    });
    let mut codes = Vec::new();
    for _ in 0..FLOOD_REQUESTS {
        codes.push(
            through_route(&rig, route_request(Some(&agent()), &[FILL])?)
                .await
                .map(|reply| code_of(&reply))?,
        );
    }
    let served = codes.iter().filter(|code| code.is_none()).count();
    assert_eq!(served, usize::try_from(FLOOD_LIMIT)?);
    assert!(codes.iter().skip(served).all(|code| *code == Some(Code::ResourceExhausted)));
    assert_eq!(calls(&rig)?.len(), served);
    assert!(counter(&rig.state.counters.rate_limited) > 0);
    Ok(())
}


#[tokio::test]
async fn a_request_without_an_identity_is_unauthenticated_and_never_relayed() -> TestResult {
    init_logging()?;
    let rig = rig(Mode::Reply(vec![FILL]));
    let request = route_request(None, &[FILL])?;
    assert_eq!(request_identity(&request).err().map(|status| status.code()), Some(Code::Unauthenticated));
    let answer = through_route(&rig, request).await?;
    assert_eq!(code_of(&answer), Some(Code::Unauthenticated));
    let unidentified = tonic::Request::new(claim_of(&[FILL]));
    let direct = handle_shell_claim(Arc::clone(&rig.state), Arc::clone(&rig.shell_claim), unidentified).await;
    assert_eq!(direct.err().map(|status| status.code()), Some(Code::Unauthenticated));
    assert!(calls(&rig)?.is_empty());
    Ok(())
}


#[tokio::test]
async fn the_shell_claim_router_serves_the_claim_and_the_channel_router_alone_does_not() -> TestResult {
    init_logging()?;
    let rig = rig(Mode::Reply(vec![FILL]));
    let plain = channel_router(Arc::clone(&rig.state))
        .oneshot(route_request(Some(&agent()), &[FILL])?)
        .await?;
    assert_eq!(plain.status(), http::StatusCode::NOT_FOUND);
    assert!(calls(&rig)?.is_empty());
    let served = shell_claim_router(Arc::clone(&rig.state), Arc::clone(&rig.shell_claim))
        .oneshot(route_request(Some(&agent()), &[FILL])?)
        .await?;
    assert_eq!(served.status(), http::StatusCode::OK);
    assert_eq!(calls(&rig)?.len(), 1);
    Ok(())
}


#[tokio::test]
async fn one_claim_per_agent_and_a_gateway_cap_are_held_while_the_relay_is_busy_and_freed_after() -> TestResult {
    init_logging()?;
    let rig = rig_with(Mode::Held, 1, |_settings| {});
    let first = tokio::spawn(shell_claim_route(
        Arc::clone(&rig.state),
        Arc::clone(&rig.shell_claim),
        route_request(Some(&agent()), &[FILL])?,
    ));
    entered(&rig).await?;
    let busy = through_route(&rig, route_request(Some(&agent()), &[FILL])?).await?;
    assert_eq!(code_of(&busy), Some(Code::ResourceExhausted));
    assert_eq!(busy.status.as_ref().map(Status::message), Some(SHELL_CLAIM_BUSY_TEXT));
    let full = through_route(&rig, route_request(Some(&identity_of("acme", "agent-2")), &[FILL])?).await?;
    assert_eq!(code_of(&full), Some(Code::ResourceExhausted));
    assert_eq!(full.status.as_ref().map(Status::message), Some(SHELL_CLAIM_FULL_TEXT));
    assert_eq!(counter(&rig.state.counters.shell_claim_busy), 1);
    assert_eq!(counter(&rig.state.counters.shell_claim_capped), 1);
    assert_eq!(calls(&rig)?.len(), 1);
    rig.release.add_permits(RELEASES);
    let done = answer_of(first.await??).await?;
    assert_eq!(done.reply, Some(vec![FILL]));
    let after = through_route(&rig, route_request(Some(&agent()), &[FILL])?).await?;
    assert_eq!(code_of(&after), None);
    let other = through_route(&rig, route_request(Some(&identity_of("acme", "agent-2")), &[FILL])?).await?;
    assert_eq!(code_of(&other), None);
    Ok(())
}


#[tokio::test]
async fn a_refused_decode_gives_the_relay_slot_back() -> TestResult {
    init_logging()?;
    let rig = rig_with(Mode::Reply(vec![FILL]), 1, |_settings| {});
    let refused = through_route(&rig, route_request(Some(&agent()), &vec![FILL; MIB])?).await?;
    assert_eq!(code_of(&refused), Some(Code::OutOfRange));
    let served = through_route(&rig, route_request(Some(&agent()), &[FILL])?).await?;
    assert_eq!(code_of(&served), None);
    Ok(())
}


#[tokio::test]
async fn neither_the_claim_nor_the_reply_reaches_a_log_or_a_status() -> TestResult {
    let (captured, _guard) = captured_log();
    let failing = rig(Mode::Fail);
    let oversized = rig(Mode::Reply([REPLY_MARKER.as_bytes(), &[FILL; PINNED_REPLY_BYTES]].concat()));
    let accepted = rig(Mode::Reply(REPLY_MARKER.as_bytes().to_vec()));
    let mut texts = Vec::new();
    for rig in [&failing, &oversized, &accepted] {
        let outcome = claim(rig, &agent(), CLAIM_MARKER.as_bytes()).await;
        if let Err(status) = &outcome {
            texts.push(format!("{status:?} {status}"));
        }
    }
    let malformed = claim(&accepted, &agent(), &[CLAIM_MARKER.as_bytes(), &[FILL; PINNED_CLAIM_BYTES]].concat()).await;
    if let Err(status) = &malformed {
        texts.push(format!("{status:?} {status}"));
    }
    let routed = through_route(&oversized, route_request(Some(&agent()), &vec![FILL; MIB])?).await?;
    texts.push(format!("{:?}", routed.status));
    texts.push(String::from_utf8(captured.lock().map_err(|_| "poisoned")?.clone())?);
    let everything = texts.join("\n");
    assert!(!everything.contains("marker"));
    assert!(everything.contains("shell claim"));
    Ok(())
}


#[tokio::test]
async fn one_identity_cannot_fill_the_gateway_cap_and_the_slot_is_held_through_the_relay() -> TestResult {
    init_logging()?;
    let rig = rig_with(Mode::Held, MAX_SHELL_CLAIMS_IN_FLIGHT, |_settings| {});
    let first = tokio::spawn(shell_claim_route(
        Arc::clone(&rig.state),
        Arc::clone(&rig.shell_claim),
        route_request(Some(&agent()), &[FILL])?,
    ));
    entered(&rig).await?;
    for _attempt in 0..MAX_SHELL_CLAIMS_IN_FLIGHT {
        let refused = through_route(&rig, route_request(Some(&agent()), &[FILL])?).await?;
        assert_eq!(code_of(&refused), Some(Code::ResourceExhausted));
        assert_eq!(refused.status.as_ref().map(Status::message), Some(SHELL_CLAIM_BUSY_TEXT));
    }
    assert_eq!(counter(&rig.state.counters.shell_claim_busy), u64::try_from(MAX_SHELL_CLAIMS_IN_FLIGHT)?);
    assert_eq!(counter(&rig.state.counters.shell_claim_capped), 0);
    assert_eq!(rig.shell_claim.running.lock().map_err(|_| "poisoned")?.len(), 1);
    let other = through_route(&rig, route_request(Some(&identity_of("acme", "agent-2")), &[FILL])?);
    let released = async {
        entered(&rig).await?;
        rig.release.add_permits(RELEASES);
        Ok::<(), Box<dyn std::error::Error>>(())
    };
    let (served, freed) = tokio::join!(other, released);
    freed?;
    assert_eq!(code_of(&served?), None);
    assert_eq!(code_of(&answer_of(first.await??).await?), None);
    assert!(rig.shell_claim.running.lock().map_err(|_| "poisoned")?.is_empty());
    Ok(())
}


#[tokio::test]
async fn the_gateway_cap_counts_distinct_identities_and_refuses_the_next() -> TestResult {
    init_logging()?;
    let rig = rig_with(Mode::Held, MAX_SHELL_CLAIMS_IN_FLIGHT, |_settings| {});
    let holders = (0..MAX_SHELL_CLAIMS_IN_FLIGHT)
        .map(|index| {
            let identity = identity_of("acme", &format!("holder-{index}"));
            Ok(tokio::spawn(shell_claim_route(
                Arc::clone(&rig.state),
                Arc::clone(&rig.shell_claim),
                route_request(Some(&identity), &[FILL])?,
            )))
        })
        .collect::<Result<Vec<_>, Box<dyn std::error::Error>>>()?;
    for _held in 0..MAX_SHELL_CLAIMS_IN_FLIGHT {
        entered(&rig).await?;
    }
    let full = through_route(&rig, route_request(Some(&identity_of("acme", "late")), &[FILL])?).await?;
    assert_eq!(full.status.as_ref().map(Status::message), Some(SHELL_CLAIM_FULL_TEXT));
    assert_eq!(counter(&rig.state.counters.shell_claim_capped), 1);
    rig.release.add_permits(MAX_SHELL_CLAIMS_IN_FLIGHT);
    for holder in holders {
        assert_eq!(code_of(&answer_of(holder.await??).await?), None);
    }
    Ok(())
}


#[test]
fn the_largest_real_reply_has_the_pinned_length_and_the_message_bound() -> TestResult {
    use agent_command::shell_claim::{sign_shell_reply, ShellReplyFields, SHELL_SEALED_BYTES};
    use ed25519_dalek::Signer;
    let key = ed25519_dalek::SigningKey::from_bytes(&[FILL; DIGEST_BYTES]);
    let fields = ShellReplyFields {
        key_id: "k".repeat(MAX_ID_BYTES),
        claim_digest: vec![FILL; DIGEST_BYTES],
        session_id: "s".repeat(MAX_ID_BYTES),
        issued_at: u64::MAX,
        sealed: vec![FILL; SHELL_SEALED_BYTES],
    };
    let signer = move |message: &[u8]| Ok::<_, agent_command::types::BoxError>(key.sign(message).to_bytes().to_vec());
    let frame = sign_shell_reply(&fields, &signer).map_err(|error| error.to_string())?;
    assert_eq!(frame.len(), MAX_SHELL_REPLY_BYTES);
    assert_eq!(ShellClaimReply { reply: frame }.encoded_len(), MAX_SHELL_REPLY_MESSAGE_BYTES);
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_body_that_stalls_after_its_prefix_ends_at_the_request_deadline_and_frees_the_slot() -> TestResult {
    use futures_util::StreamExt;
    init_logging()?;
    let rig = rig(Mode::Reply(vec![FILL]));
    let mut prefix = vec![0];
    prefix.extend(u32::try_from(MAX_SHELL_CLAIM_BYTES)?.to_be_bytes());
    let stalled = futures_util::stream::once(async move { Ok::<_, std::convert::Infallible>(axum::body::Bytes::from(prefix)) })
        .chain(futures_util::stream::pending());
    let mut request = Request::builder()
        .method("POST")
        .uri(SHELL_CLAIM_PATH)
        .header("content-type", "application/grpc")
        .body(Body::from_stream(stalled))?;
    request.extensions_mut().insert(agent());
    let answer = through_route(&rig, request).await?;
    assert_eq!(code_of(&answer), Some(Code::DeadlineExceeded));
    assert!(calls(&rig)?.is_empty());
    assert!(rig.shell_claim.running.lock().map_err(|_| "poisoned")?.is_empty());
    let served = through_route(&rig, route_request(Some(&agent()), &[FILL])?).await?;
    assert_eq!(code_of(&served), None);
    Ok(())
}
