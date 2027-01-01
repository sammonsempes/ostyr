use crate::app::{fixture, Fixture};
use crate::harness::{bounded, custom_client, long_tempdir, scoped_logging};
use crate::services::patient_settings;
use crate::state::{envelope_source, make_state, new_stored, recording_sink};
use crate::types::{Outcome, RelayCall, RelayCalls, ServerHandle, TestResult};
use agent_channel::client::{connect_channel, heartbeat, ready_grpc};
use agent_channel::error::FetchError;
use agent_channel::fetch::request_stream;
use agent_channel::model::{
    ClientTlsPaths, DesktopState, Identity, PackageRefusal, RelayError, ShellClaimState, ShellState, Sources, DESKTOP_PATH, FETCH_PATH,
    SHELL_CLAIM_PATH, SHELL_PATH,
};
use agent_channel::packages::new_packages;
use agent_channel::proto::{DesktopClaim, DesktopReply, PackageFrame, ShellClaimReply, ShellClaimRequest};
use agent_channel::server_app::{bind_server, file_sources, mounted_router, run_server, run_server_with_clock, ServerFile};
use agent_channel::shell_gate::new_gate;
use agent_channel::tls::client_config;
use agent_channel::types::{DialFn, PackageStream, SharedClientConfig, SharedDesktop, SharedPackages, SharedShellClaim, ShutdownSignal};
use axum::body::Body;
use data_encoding::HEXLOWER;
use futures_util::{stream, StreamExt};
use http::uri::PathAndQuery;
use http::Request;
use ring::digest::{digest, SHA256};
use rustls::version::TLS13;
use std::collections::HashSet;
use std::error::Error;
use std::io::Write;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::sync::{Arc, LazyLock};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::time::Instant;
use tonic::Code;
use tonic_prost::ProstCodec;
use tower::ServiceExt;


const MIB: usize = 1_048_576;


const THREE_MIB: usize = 3 * MIB;


const ODD_CHUNK: usize = 100_000;


const FILL_PERIOD: usize = 251;


const SMALL_WINDOW: u32 = 3;


const FAR_SECONDS: u64 = 3600;


const HANDSHAKE_SECONDS: u64 = 60;


const FETCH_SLOTS: usize = 1;


const CLAIM: &[u8] = b"claim-bytes";


static CONTENT: LazyLock<Vec<u8>> = LazyLock::new(|| (0..THREE_MIB).map(|index| u8::try_from(index % FILL_PERIOD).unwrap_or(0)).collect());


static GOOD: LazyLock<String> = LazyLock::new(|| HEXLOWER.encode(digest(&SHA256, &CONTENT).as_ref()));


fn packages_with(opened: Arc<AtomicUsize>, cap: Arc<AtomicUsize>) -> SharedPackages {
    let mut state = new_packages(Box::new(move |requested| {
        opened.fetch_add(1, Ordering::SeqCst);
        if requested == *GOOD {
            let chunks: Vec<std::io::Result<Vec<u8>>> = CONTENT.chunks(ODD_CHUNK).map(|chunk| Ok(chunk.to_vec())).collect();
            Ok(Box::pin(stream::iter(chunks)) as PackageStream)
        } else {
            Err(PackageRefusal::NotFound)
        }
    }));
    state.max_concurrent = Box::new(move || cap.load(Ordering::SeqCst));
    Arc::new(state)
}


pub struct Gateway {
    pub address: SocketAddr,
    pub config: SharedClientConfig,
    paths: ClientTlsPaths,
    pub server_name: String,
    stop: oneshot::Sender<()>,
    handle: ServerHandle,
    _dir: tempfile::TempDir,
}


fn dial_of(gateway: &Gateway, config: &SharedClientConfig) -> Box<DialFn> {
    let address = gateway.address;
    let shared = Arc::clone(config);
    let name = gateway.server_name.clone();
    Box::new(move || {
        let dial_config = Arc::clone(&shared);
        let dial_name = name.clone();
        Box::pin(async move { connect_channel(address, dial_config, &dial_name).await })
    })
}


async fn start(packages: Option<SharedPackages>, window: Option<u32>) -> Result<Gateway, Box<dyn Error>> {
    start_with(packages, (None, None), window).await
}


async fn start_with(
    packages: Option<SharedPackages>,
    (desktop, shell_claim): (Option<SharedDesktop>, Option<SharedShellClaim>),
    window: Option<u32>,
) -> Result<Gateway, Box<dyn Error>> {
    start_from(
        |base| Sources {
            packages,
            desktop,
            shell_claim,
            ..base
        },
        window,
    )
    .await
}


/// The production server on the file sources changed by `change`; a `window` is the agent's request limit under a clock that never moves.
pub async fn start_from(change: impl FnOnce(Sources) -> Sources, window: Option<u32>) -> Result<Gateway, Box<dyn Error>> {
    let dir = long_tempdir()?;
    let Fixture { server, agent } = fixture(dir.path())?;
    if let Some(limit) = window {
        std::fs::write(
            &server.settings_file,
            format!("max_requests_per_window: {limit}\nrate_window_seconds: {FAR_SECONDS}\nhandshake_timeout_seconds: {HANDSHAKE_SECONDS}\n"),
        )?;
    }
    let listener = bind_server(&server).await?;
    let address = listener.local_addr()?;
    let (stop, stopped) = oneshot::channel::<()>();
    let shutdown = Box::pin(async move {
        if let Err(error) = stopped.await {
            tracing::warn!(%error, "stop sender dropped");
        }
    });
    let sources = change(file_sources(&server)?);
    let handle = spawn_server(server, listener, shutdown, sources, window.is_some());
    let paths = ClientTlsPaths {
        certificate: agent.certificate.clone(),
        key: agent.key.clone(),
        platform_ca: agent.platform_ca.clone(),
    };
    Ok(Gateway {
        address,
        config: client_config(&paths)?,
        paths,
        server_name: agent.server_name,
        stop,
        handle,
        _dir: dir,
    })
}


fn spawn_server(server: ServerFile, listener: TcpListener, shutdown: ShutdownSignal, sources: Sources, frozen: bool) -> ServerHandle {
    if frozen {
        let start_time = Instant::now().into_std();
        tokio::spawn(run_server_with_clock(
            server,
            (listener, None),
            shutdown,
            sources,
            Box::new(move || start_time),
            (None, None),
        ))
    } else {
        tokio::spawn(run_server(server, listener, None, shutdown, sources, None))
    }
}


pub async fn finish(gateway: Gateway) -> TestResult {
    gateway.stop.send(()).map_err(|()| "server already stopped")?;
    bounded(gateway.handle).await???;
    Ok(())
}


async fn fetched(gateway: &Gateway, config: &SharedClientConfig, wanted: &str) -> Result<Outcome, Box<dyn Error>> {
    let dial = dial_of(gateway, config);
    let opened = bounded(request_stream(&dial, wanted)).await?;
    match opened {
        Err(error) => Ok(Err(error)),
        Ok(frames) => {
            let items: Vec<Result<PackageFrame, tonic::Status>> = bounded(frames.collect()).await?;
            let bytes = items.iter().try_fold(Vec::new(), |mut kept, item| match item {
                Ok(frame) => {
                    kept.extend_from_slice(&frame.data);
                    Ok(kept)
                }
                Err(status) => Err(FetchError::Refused(status.code())),
            });
            Ok(bytes.map(|kept| (kept.len(), HEXLOWER.encode(digest(&SHA256, &kept).as_ref()))))
        }
    }
}


fn refused_with(outcome: Outcome) -> Result<Code, Box<dyn Error>> {
    match outcome {
        Err(FetchError::Refused(code)) => Ok(code),
        other => Err(format!("not a refusal: {other:?}").into()),
    }
}


#[tokio::test]
async fn run_server_serves_a_three_mib_fetch_over_mtls_beside_a_heartbeat() -> TestResult {
    let _logging = scoped_logging();
    let opened = Arc::new(AtomicUsize::new(0));
    let packages = packages_with(Arc::clone(&opened), Arc::new(AtomicUsize::new(FETCH_SLOTS)));
    let gateway = start(Some(packages), None).await?;
    let channel = connect_channel(gateway.address, Arc::clone(&gateway.config), &gateway.server_name).await?;
    let beat = bounded(heartbeat(channel, "test")).await??;
    let (size, sha256) = fetched(&gateway, &gateway.config, &GOOD).await??;
    writeln!(
        std::io::stdout(),
        "heartbeat {beat:?}; fetched {size} bytes through run_server, sha256 {sha256}"
    )?;
    assert_eq!((size, sha256.as_str()), (THREE_MIB, GOOD.as_str()));
    assert_eq!(opened.load(Ordering::SeqCst), 1);
    finish(gateway).await
}


#[tokio::test]
async fn without_packages_the_route_is_unimplemented_and_the_heartbeat_still_answers() -> TestResult {
    let _logging = scoped_logging();
    let gateway = start(None, None).await?;
    let code = refused_with(fetched(&gateway, &gateway.config, &GOOD).await?)?;
    assert_eq!(code, Code::Unimplemented);
    let channel = connect_channel(gateway.address, Arc::clone(&gateway.config), &gateway.server_name).await?;
    bounded(heartbeat(channel, "test")).await??;
    finish(gateway).await
}


#[tokio::test]
async fn the_cap_is_read_at_each_slot_open() -> TestResult {
    let _logging = scoped_logging();
    let opened = Arc::new(AtomicUsize::new(0));
    let cap = Arc::new(AtomicUsize::new(FETCH_SLOTS));
    let gateway = start(Some(packages_with(Arc::clone(&opened), Arc::clone(&cap))), None).await?;
    fetched(&gateway, &gateway.config, &GOOD).await??;
    cap.store(0, Ordering::SeqCst);
    let refused = refused_with(fetched(&gateway, &gateway.config, &GOOD).await?)?;
    assert_eq!(refused, Code::ResourceExhausted);
    assert_eq!(opened.load(Ordering::SeqCst), 1);
    cap.store(FETCH_SLOTS, Ordering::SeqCst);
    fetched(&gateway, &gateway.config, &GOOD).await??;
    assert_eq!(opened.load(Ordering::SeqCst), FETCH_SLOTS + 1);
    finish(gateway).await
}


async fn beats_then_fetch(beats: u32) -> Result<(Outcome, usize), Box<dyn Error>> {
    let opened = Arc::new(AtomicUsize::new(0));
    let packages = packages_with(Arc::clone(&opened), Arc::new(AtomicUsize::new(FETCH_SLOTS)));
    let gateway = start(Some(packages), Some(SMALL_WINDOW)).await?;
    let channel = connect_channel(gateway.address, Arc::clone(&gateway.config), &gateway.server_name).await?;
    for _beat in 0..beats {
        bounded(heartbeat(channel.clone(), "test")).await??;
    }
    let outcome = fetched(&gateway, &gateway.config, &GOOD).await?;
    let calls = opened.load(Ordering::SeqCst);
    finish(gateway).await?;
    Ok((outcome, calls))
}


#[tokio::test]
async fn the_per_agent_window_is_shared_with_the_fetch_route() -> TestResult {
    let _logging = scoped_logging();
    let (served, served_calls) = beats_then_fetch(SMALL_WINDOW - 1).await?;
    assert_eq!((served?.0, served_calls), (THREE_MIB, 1));
    let (refused, refused_calls) = beats_then_fetch(SMALL_WINDOW).await?;
    assert_eq!(refused_with(refused)?, Code::ResourceExhausted);
    assert_eq!(refused_calls, 0);
    Ok(())
}


#[tokio::test]
async fn a_peer_without_a_certificate_reaches_no_source() -> TestResult {
    let _logging = scoped_logging();
    let opened = Arc::new(AtomicUsize::new(0));
    let packages = packages_with(Arc::clone(&opened), Arc::new(AtomicUsize::new(FETCH_SLOTS)));
    let gateway = start(Some(packages), None).await?;
    let bare = custom_client(&gateway.paths, &[&TLS13], false)?;
    let outcome = fetched(&gateway, &bare, &GOOD).await?;
    assert!(matches!(outcome, Err(FetchError::Refused(Code::Unknown))), "{outcome:?}");
    assert_eq!(opened.load(Ordering::SeqCst), 0);
    finish(gateway).await
}


async fn mounted_status(router: axum::Router, path: &str) -> Result<http::StatusCode, Box<dyn Error>> {
    let request = Request::builder()
        .method("POST")
        .uri(path)
        .header("content-type", "application/grpc")
        .body(Body::empty())?;
    Ok(router.oneshot(request).await?.status())
}


#[tokio::test]
async fn the_shell_route_is_mounted_only_when_its_state_is_present() -> TestResult {
    let _logging = scoped_logging();
    for with_shell in [false, true] {
        let state = make_state(patient_settings(), recording_sink(new_stored()), envelope_source(Vec::new()));
        let shell = with_shell.then(|| {
            Arc::new(ShellState {
                gate: new_gate(Box::new(|| 0)),
                sink: Box::new(|_identity, _session, _event| Box::pin(async { Ok(()) })),
                source: Box::new(|_identity, _session| Box::pin(stream::empty())),
            })
        });
        let router = mounted_router(state, None, None, None, shell);
        let status = mounted_status(router, SHELL_PATH).await?;
        let expected = if with_shell { http::StatusCode::OK } else { http::StatusCode::NOT_FOUND };
        assert_eq!(status, expected);
    }
    Ok(())
}


#[tokio::test]
async fn each_optional_route_is_mounted_only_when_its_state_is_present() -> TestResult {
    let _logging = scoped_logging();
    let cases = [
        (false, false, false),
        (true, false, false),
        (false, true, false),
        (true, true, false),
        (false, false, true),
        (true, true, true),
    ];
    for (with_packages, with_desktop, with_shell) in cases {
        let state = make_state(patient_settings(), recording_sink(new_stored()), envelope_source(Vec::new()));
        let packages = with_packages.then(|| packages_with(Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(FETCH_SLOTS))));
        let desktop = with_desktop.then(|| {
            Arc::new(DesktopState {
                relay: Box::new(|_identity, claim| Box::pin(async move { Ok(claim) })),
                running: Mutex::new(HashSet::new()),
                max_concurrent: FETCH_SLOTS,
            })
        });
        let shell_claim = with_shell.then(|| {
            Arc::new(ShellClaimState {
                relay: Box::new(|_identity, claim| Box::pin(async move { Ok(claim) })),
                running: Mutex::new(HashSet::new()),
                max_concurrent: FETCH_SLOTS,
            })
        });
        let router = mounted_router(state, packages, desktop, shell_claim, None);
        let fetch = mounted_status(router.clone(), FETCH_PATH).await?;
        let claim = mounted_status(router.clone(), DESKTOP_PATH).await?;
        let shell = mounted_status(router, SHELL_CLAIM_PATH).await?;
        let expected = |present: bool| if present { http::StatusCode::OK } else { http::StatusCode::NOT_FOUND };
        assert_eq!(
            (fetch, claim, shell),
            (expected(with_packages), expected(with_desktop), expected(with_shell))
        );
    }
    Ok(())
}


fn recording_desktop(seen: &RelayCalls) -> SharedDesktop {
    let recorded = Arc::clone(seen);
    Arc::new(DesktopState {
        relay: Box::new(move |identity, claim| {
            let kept = Arc::clone(&recorded);
            Box::pin(async move {
                kept.lock().map_err(|_| RelayError::Failed)?.push((identity, claim.clone()));
                Ok(claim)
            })
        }),
        running: Mutex::new(HashSet::new()),
        max_concurrent: FETCH_SLOTS,
    })
}


async fn claim_over(gateway: &Gateway, config: &SharedClientConfig, claim: &[u8]) -> Result<Vec<u8>, Box<dyn Error>> {
    let dial = dial_of(gateway, config);
    let channel = bounded(dial()).await??;
    let mut grpc = bounded(ready_grpc(channel)).await??;
    let reply = bounded(grpc.unary(
        tonic::Request::new(DesktopClaim { claim: claim.to_vec() }),
        PathAndQuery::from_static(DESKTOP_PATH),
        ProstCodec::<DesktopClaim, DesktopReply>::default(),
    ))
    .await??;
    Ok(reply.into_inner().reply)
}


fn identity_seen(seen: &RelayCalls) -> Result<Vec<RelayCall>, Box<dyn Error>> {
    Ok(seen.lock().map_err(|_| "poisoned")?.clone())
}


#[tokio::test]
async fn run_server_serves_a_desktop_claim_over_mtls_beside_a_heartbeat() -> TestResult {
    let _logging = scoped_logging();
    let seen: RelayCalls = Arc::new(Mutex::new(Vec::new()));
    let gateway = start_with(None, (Some(recording_desktop(&seen)), None), None).await?;
    let channel = connect_channel(gateway.address, Arc::clone(&gateway.config), &gateway.server_name).await?;
    bounded(heartbeat(channel, "test")).await??;
    let reply = claim_over(&gateway, &gateway.config, CLAIM).await?;
    assert_eq!(reply, CLAIM);
    let expected = Identity {
        tenant: "acme".to_owned(),
        agent_id: "agent-1".to_owned(),
    };
    assert_eq!(identity_seen(&seen)?, vec![(expected, CLAIM.to_vec())]);
    finish(gateway).await
}


#[tokio::test]
async fn a_peer_without_a_certificate_never_reaches_the_desktop_state() -> TestResult {
    let _logging = scoped_logging();
    let seen: RelayCalls = Arc::new(Mutex::new(Vec::new()));
    let gateway = start_with(None, (Some(recording_desktop(&seen)), None), None).await?;
    let bare = custom_client(&gateway.paths, &[&TLS13], false)?;
    let outcome = claim_over(&gateway, &bare, CLAIM).await;
    assert!(outcome.is_err(), "{outcome:?}");
    assert!(identity_seen(&seen)?.is_empty());
    finish(gateway).await
}


fn recording_shell_claim(seen: &RelayCalls) -> SharedShellClaim {
    let recorded = Arc::clone(seen);
    Arc::new(ShellClaimState {
        relay: Box::new(move |identity, claim| {
            let kept = Arc::clone(&recorded);
            Box::pin(async move {
                kept.lock().map_err(|_| RelayError::Failed)?.push((identity, claim.clone()));
                Ok(claim)
            })
        }),
        running: Mutex::new(HashSet::new()),
        max_concurrent: FETCH_SLOTS,
    })
}


async fn shell_claim_over(gateway: &Gateway, config: &SharedClientConfig, claim: &[u8]) -> Result<Vec<u8>, Box<dyn Error>> {
    let dial = dial_of(gateway, config);
    let channel = bounded(dial()).await??;
    let mut grpc = bounded(ready_grpc(channel)).await??;
    let reply = bounded(grpc.unary(
        tonic::Request::new(ShellClaimRequest { claim: claim.to_vec() }),
        PathAndQuery::from_static(SHELL_CLAIM_PATH),
        ProstCodec::<ShellClaimRequest, ShellClaimReply>::default(),
    ))
    .await??;
    Ok(reply.into_inner().reply)
}


#[tokio::test]
async fn run_server_serves_a_shell_claim_over_mtls_beside_a_heartbeat() -> TestResult {
    let _logging = scoped_logging();
    let seen: RelayCalls = Arc::new(Mutex::new(Vec::new()));
    let gateway = start_with(None, (None, Some(recording_shell_claim(&seen))), None).await?;
    let channel = connect_channel(gateway.address, Arc::clone(&gateway.config), &gateway.server_name).await?;
    bounded(heartbeat(channel, "test")).await??;
    assert_eq!(shell_claim_over(&gateway, &gateway.config, CLAIM).await?, CLAIM);
    let expected = Identity {
        tenant: "acme".to_owned(),
        agent_id: "agent-1".to_owned(),
    };
    assert_eq!(identity_seen(&seen)?, vec![(expected, CLAIM.to_vec())]);
    finish(gateway).await
}


#[tokio::test]
async fn without_a_shell_claim_state_the_route_is_unimplemented() -> TestResult {
    let _logging = scoped_logging();
    let gateway = start(None, None).await?;
    let outcome = shell_claim_over(&gateway, &gateway.config, CLAIM).await;
    assert!(outcome.is_err(), "{outcome:?}");
    finish(gateway).await
}


#[tokio::test]
async fn a_peer_without_a_certificate_never_reaches_the_shell_claim_state() -> TestResult {
    let _logging = scoped_logging();
    let seen: RelayCalls = Arc::new(Mutex::new(Vec::new()));
    let gateway = start_with(None, (None, Some(recording_shell_claim(&seen))), None).await?;
    let bare = custom_client(&gateway.paths, &[&TLS13], false)?;
    let outcome = shell_claim_over(&gateway, &bare, CLAIM).await;
    assert!(outcome.is_err(), "{outcome:?}");
    assert!(identity_seen(&seen)?.is_empty());
    finish(gateway).await
}
