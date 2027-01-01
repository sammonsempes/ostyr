use crate::app::{fixture, Fixture};
use crate::harness::{bounded, empty_revocation, long_tempdir, scoped_logging, start_server, start_server_routed, stop_server, TEST_VERSION};
use crate::plan::{bare_executors, plan_of, Parts};
use crate::services::{agent_verifier, settings};
use crate::state::{envelope_source, make_state, new_stored, recording_sink};
use crate::types::TestResult;
use agent_channel::agent_app::{execute_fn, run_agent_with, AgentFile};
use agent_channel::error::ChannelError;
use agent_channel::model::{ClientTlsPaths, Executors, ServerTlsPaths, HEARTBEAT_PATH};
use agent_channel::relay::{pinned_dialer, HoldDown};
use agent_channel::session::session_attempt;
use agent_channel::spool_dirs::open_spool_dirs_with;
use agent_channel::tls::{client_config, plain_readers};
use agent_channel::types::{DialFn, SharedClientConfig};
use futures_util::FutureExt;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, Notify};
use tokio::time::Instant;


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


fn checked_dialer(address: SocketAddr, agent: &AgentFile, parts: &Parts) -> Result<Box<DialFn>, Box<dyn std::error::Error>> {
    let trip = Arc::clone(&parts.flags.trip);
    Ok(pinned_dialer(
        address,
        config_for(agent)?,
        crate::pki::SERVER_NAME.to_owned(),
        trip,
        TEST_VERSION.to_owned(),
    ))
}


fn accept_any_acl(_directory: &std::fs::File, _shown: &std::path::Path) -> Result<(), sys_windows::types::DirAclError> {
    Ok(())
}


fn refusing_router() -> axum::Router {
    axum::Router::new().route_service(
        HEARTBEAT_PATH,
        tower::service_fn(|_request: http::Request<axum::body::Body>| async {
            Ok::<_, std::convert::Infallible>(tonic::Status::permission_denied("refused").into_http::<axum::body::Body>())
        }),
    )
}


fn notified_already(healthy: &Notify) -> bool {
    healthy.notified().now_or_never().is_some()
}


#[tokio::test]
async fn an_answered_heartbeat_notifies_healthy_once() -> TestResult {
    let _logging = scoped_logging();
    let dir = long_tempdir()?;
    let Fixture { server, agent } = fixture(dir.path())?;
    let running = start_server(&server_tls(&server)).await?;
    let parts = Parts::default();
    let dial = checked_dialer(running.address, &agent, &parts)?;
    let verifier = agent_verifier(dir.path())?;
    let execute = execute_fn(mpsc::channel(1).0);
    let healthy = Notify::new();
    let executors = Executors {
        healthy: Some(&healthy),
        ..bare_executors()
    };
    let outcome = bounded(session_attempt(
        &plan_of(&parts, &agent, &executors, (dial.as_ref(), dial.as_ref()), Instant::now()),
        &verifier,
        execute.as_ref(),
    ))
    .await?;
    assert!(outcome.is_ok());
    assert!(notified_already(&healthy));
    assert!(!notified_already(&healthy));
    stop_server(running).await
}


#[tokio::test]
async fn a_refused_heartbeat_never_notifies_healthy() -> TestResult {
    let _logging = scoped_logging();
    let dir = long_tempdir()?;
    let Fixture { server, agent } = fixture(dir.path())?;
    let paths = server_tls(&server);
    let state = make_state(settings(|_bounds| {}), recording_sink(new_stored()), envelope_source(Vec::new()));
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let running = start_server_routed(&paths, empty_revocation(&paths)?, state, listener, refusing_router()).await?;
    let parts = Parts::default();
    let dial = checked_dialer(running.address, &agent, &parts)?;
    let verifier = agent_verifier(dir.path())?;
    let execute = execute_fn(mpsc::channel(1).0);
    let healthy = Notify::new();
    let executors = Executors {
        healthy: Some(&healthy),
        ..bare_executors()
    };
    let outcome = bounded(session_attempt(
        &plan_of(&parts, &agent, &executors, (dial.as_ref(), dial.as_ref()), Instant::now()),
        &verifier,
        execute.as_ref(),
    ))
    .await?;
    assert!(outcome.is_err());
    assert!(!notified_already(&healthy));
    stop_server(running).await
}


#[tokio::test]
async fn a_failed_dial_never_notifies_healthy() -> TestResult {
    let _logging = scoped_logging();
    let dir = long_tempdir()?;
    let Fixture { agent, .. } = fixture(dir.path())?;
    let parts = Parts::default();
    let verifier = agent_verifier(dir.path())?;
    let execute = execute_fn(mpsc::channel(1).0);
    let dial: Box<DialFn> = Box::new(|| Box::pin(std::future::ready(Err(ChannelError::EndpointLost))));
    let healthy = Notify::new();
    let executors = Executors {
        healthy: Some(&healthy),
        ..bare_executors()
    };
    let outcome = bounded(session_attempt(
        &plan_of(&parts, &agent, &executors, (dial.as_ref(), dial.as_ref()), Instant::now()),
        &verifier,
        execute.as_ref(),
    ))
    .await?;
    assert!(outcome.is_err());
    assert!(!notified_already(&healthy));
    Ok(())
}


#[tokio::test]
async fn a_running_agent_notifies_healthy_while_its_session_is_still_open() -> TestResult {
    let _logging = scoped_logging();
    let dir = long_tempdir()?;
    let Fixture { server, mut agent } = fixture(dir.path())?;
    let running = start_server(&server_tls(&server)).await?;
    agent.server = running.address.to_string();
    let dirs = open_spool_dirs_with(&agent, accept_any_acl)?;
    let healthy = Notify::new();
    let executors = Executors {
        healthy: Some(&healthy),
        version: TEST_VERSION,
        ..Executors::default()
    };
    let hold = HoldDown::default();
    let trip = Arc::default();
    let pause = |_delay| Box::pin(std::future::ready(())) as std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>;
    let readers = plain_readers();
    let run = run_agent_with(&agent, &dirs, &pause, &executors, &hold, &trip, &readers);
    let signalled = bounded(async {
        tokio::select! {
            () = healthy.notified() => true,
            _ = run => false,
        }
    })
    .await?;
    assert!(signalled);
    stop_server(running).await
}
