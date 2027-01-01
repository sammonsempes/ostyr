use crate::app::{fixture, Fixture};
use crate::harness::{bounded, empty_revocation, long_tempdir, scoped_logging, start_server_routed, stop_server, RunningServer, TEST_VERSION};
use crate::plan::{bare_executors, plan_of, Parts};
use crate::services::settings;
use crate::state::{envelope_source, make_state, new_stored, recording_sink};
use crate::types::{Captured, TestResult};
use agent_channel::agent_app::{run_agent_with, AgentFile};
use agent_channel::client::connect_channel;
use agent_channel::error::ChannelError;
use agent_channel::model::{ClientTlsPaths, Executors, ServerTlsPaths, HEARTBEAT_PATH};
use agent_channel::relay::{pinned_dialer, HoldDown};
use agent_channel::session::keep_beating;
use agent_channel::spool_dirs::open_spool_dirs_with;
use agent_channel::tls::{client_config, plain_readers};
use agent_channel::types::SharedClientConfig;
use std::sync::{Arc, PoisonError};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::time::Instant;


const STALE_VERSION: &str = "0.0.0";


const FORWARDED_HEARTBEATS: usize = 1;


const HEARTBEATS_BEYOND_FORWARDED: usize = FORWARDED_HEARTBEATS + 1;


fn capturing_router(captured: Captured) -> axum::Router {
    axum::Router::new().route_service(
        HEARTBEAT_PATH,
        tower::service_fn(move |request: http::Request<axum::body::Body>| {
            let sink = Arc::clone(&captured);
            async move {
                match http_body_util::BodyExt::collect(request.into_body()).await {
                    Ok(collected) => sink.lock().unwrap_or_else(PoisonError::into_inner).push(collected.to_bytes().to_vec()),
                    Err(error) => tracing::warn!(%error, "heartbeat body unreadable"),
                }
                Ok::<_, std::convert::Infallible>(tonic::Status::internal("captured").into_http::<axum::body::Body>())
            }
        }),
    )
}


fn forwarding_first_router(captured: Captured, inner: axum::Router) -> axum::Router {
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    axum::Router::new().route_service(
        HEARTBEAT_PATH,
        tower::service_fn(move |request: http::Request<axum::body::Body>| {
            let sink = Arc::clone(&captured);
            let order = calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let forward = inner.clone();
            async move {
                let (parts, body) = request.into_parts();
                match http_body_util::BodyExt::collect(body).await {
                    Ok(collected) => {
                        let bytes = collected.to_bytes();
                        sink.lock().unwrap_or_else(PoisonError::into_inner).push(bytes.to_vec());
                        match order < FORWARDED_HEARTBEATS {
                            true => tower::ServiceExt::oneshot(forward, http::Request::from_parts(parts, axum::body::Body::from(bytes)))
                                .await
                                .map_err(|never| match never {}),
                            false => Ok(tonic::Status::internal("later").into_http::<axum::body::Body>()),
                        }
                    }
                    Err(error) => {
                        tracing::warn!(%error, "heartbeat body unreadable");
                        Ok(tonic::Status::internal("unreadable").into_http::<axum::body::Body>())
                    }
                }
            }
        }),
    )
}


fn carries(captured: &Captured, version: &str) -> bool {
    let bodies = captured.lock().unwrap_or_else(PoisonError::into_inner);
    !bodies.is_empty()
        && bodies
            .iter()
            .all(|body| body.windows(version.len()).any(|window| window == version.as_bytes()))
}


async fn start_capturing(paths: &ServerTlsPaths, captured: &Captured) -> Result<RunningServer, Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let state = make_state(settings(|_bounds| {}), recording_sink(new_stored()), envelope_source(Vec::new()));
    start_server_routed(paths, empty_revocation(paths)?, state, listener, capturing_router(Arc::clone(captured))).await
}


fn server_tls(server: &agent_channel::server_app::ServerFile) -> ServerTlsPaths {
    ServerTlsPaths {
        certificate: server.certificate.clone(),
        key: server.key.clone(),
        agent_ca: server.agent_ca.clone(),
        device_ca: None,
    }
}


fn config_for(agent: &AgentFile) -> Result<SharedClientConfig, Box<dyn std::error::Error>> {
    Ok(client_config(&ClientTlsPaths {
        certificate: agent.certificate.clone(),
        key: agent.key.clone(),
        platform_ca: agent.platform_ca.clone(),
    })?)
}


fn accept_any_acl(_directory: &std::fs::File, _shown: &std::path::Path) -> Result<(), sys_windows::types::DirAclError> {
    Ok(())
}


#[tokio::test]
async fn every_heartbeat_of_a_run_carries_the_version_the_caller_passed() -> TestResult {
    let _logging = scoped_logging();
    let dir = long_tempdir()?;
    let Fixture { server, mut agent } = fixture(dir.path())?;
    let captured = Captured::default();
    let running = start_capturing(&server_tls(&server), &captured).await?;
    agent.server = running.address.to_string();
    let dirs = open_spool_dirs_with(&agent, accept_any_acl)?;
    let outcome = bounded(run_agent_with(
        &agent,
        &dirs,
        &|_delay| Box::pin(std::future::ready(())),
        &Executors {
            version: TEST_VERSION,
            ..Executors::default()
        },
        &HoldDown::default(),
        &Arc::default(),
        &plain_readers(),
    ))
    .await?;
    assert!(outcome.is_err());
    assert!(carries(&captured, TEST_VERSION));
    assert!(!carries(&captured, STALE_VERSION));
    stop_server(running).await
}


#[tokio::test]
async fn a_pinned_dial_and_the_heartbeats_of_a_run_carry_the_passed_version() -> TestResult {
    let _logging = scoped_logging();
    let dir = long_tempdir()?;
    let Fixture { server, agent } = fixture(dir.path())?;
    let paths = server_tls(&server);
    let pinned_captured = Captured::default();
    let pinned_server = start_capturing(&paths, &pinned_captured).await?;
    let (trip, _receiver) = watch::channel(false);
    let dial = pinned_dialer(
        pinned_server.address,
        config_for(&agent)?,
        crate::pki::SERVER_NAME.to_owned(),
        Arc::new(trip),
        TEST_VERSION.to_owned(),
    );
    assert!(bounded(dial()).await?.is_err());
    assert!(carries(&pinned_captured, TEST_VERSION));
    let session_captured = Captured::default();
    let session_server = start_capturing(&paths, &session_captured).await?;
    let channel = bounded(connect_channel(session_server.address, config_for(&agent)?, crate::pki::SERVER_NAME)).await??;
    let parts = Parts::default();
    let executors = bare_executors();
    let plan = plan_of(&parts, &agent, &executors, (dial.as_ref(), dial.as_ref()), Instant::now());
    tokio::time::pause();
    let failed = bounded(keep_beating(channel, &plan)).await?;
    assert!(matches!(failed, ChannelError::Status(_)));
    assert!(*parts.flags.trip.borrow());
    assert!(carries(&session_captured, TEST_VERSION));
    stop_server(pinned_server).await?;
    stop_server(session_server).await
}


#[tokio::test]
async fn the_pinned_dials_of_a_run_heartbeat_with_the_version_the_caller_passed() -> TestResult {
    let _logging = scoped_logging();
    let dir = long_tempdir()?;
    let Fixture { server, mut agent } = fixture(dir.path())?;
    let captured = Captured::default();
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let state = make_state(settings(|_bounds| {}), recording_sink(new_stored()), envelope_source(Vec::new()));
    let router = forwarding_first_router(Arc::clone(&captured), agent_channel::services::channel_router(Arc::clone(&state)));
    let paths = server_tls(&server);
    let running = start_server_routed(&paths, empty_revocation(&paths)?, state, listener, router).await?;
    agent.server = running.address.to_string();
    let dirs = open_spool_dirs_with(&agent, accept_any_acl)?;
    let outcome = bounded(run_agent_with(
        &agent,
        &dirs,
        &|_delay| Box::pin(std::future::ready(())),
        &Executors {
            version: TEST_VERSION,
            ..Executors::default()
        },
        &HoldDown::default(),
        &Arc::default(),
        &plain_readers(),
    ))
    .await?;
    assert!(outcome.is_err());
    let bodies = captured.lock().unwrap_or_else(PoisonError::into_inner).len();
    assert!(bodies >= HEARTBEATS_BEYOND_FORWARDED);
    assert!(carries(&captured, TEST_VERSION));
    assert!(!carries(&captured, STALE_VERSION));
    stop_server(running).await
}
