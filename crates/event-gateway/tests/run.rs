mod common;


use agent_channel::server_app::ServerFile;
use common::types::TestResult;
use event_gateway::error::GatewayError;
use event_gateway::model::{GatewayFile, SUMMARY_INTERVAL_MS};
use event_gateway::run::{load_gateway_file, run_gateway};
use rcgen::generate_simple_self_signed;
use std::error::Error;
use std::fs;
use std::io::{self, Write};
use std::path::Path;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;
use tempfile::tempdir;
use tokio::net::TcpListener;
use tokio::time::sleep;
use tracing::Dispatch;


static ANCHOR: LazyLock<Dispatch> = LazyLock::new(|| Dispatch::new(tracing_subscriber::fmt().with_writer(io::sink).finish()));


#[derive(Clone)]
struct Capture(Arc<Mutex<Vec<u8>>>);


impl Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().map_err(|_| io::Error::other("poisoned"))?.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


#[cfg(unix)]
fn set_private(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    const PRIVATE_MODE: u32 = 0o600;
    fs::set_permissions(path, fs::Permissions::from_mode(PRIVATE_MODE))
}


#[cfg(not(unix))]
fn set_private(_path: &Path) -> std::io::Result<()> {
    Ok(())
}


fn server_file(dir: &Path) -> Result<ServerFile, Box<dyn Error + Send + Sync>> {
    let certified = generate_simple_self_signed(vec!["localhost".to_owned()])?;
    let certificate = dir.join("server.crt");
    let key = dir.join("server.key");
    fs::write(&certificate, certified.cert.pem())?;
    fs::write(&key, certified.signing_key.serialize_pem())?;
    set_private(&key)?;
    let revocation_file = dir.join("revoked.yaml");
    fs::write(&revocation_file, "revoked_serials: []\n")?;
    let settings_file = dir.join("channel.yaml");
    fs::write(&settings_file, "{}\n")?;
    Ok(ServerFile {
        listen: "127.0.0.1:0".to_owned(),
        relay_listen: None,
        device_ca: None,
        agent_ca: certificate.clone(),
        certificate,
        key,
        revocation_file,
        settings_file,
        audit_file: dir.join("server-audit.log"),
        events_file: dir.join("unused-events.log"),
        commands_dir: dir.join("commands"),
    })
}


fn gateway_file(dir: &Path, settings: &str) -> Result<GatewayFile, Box<dyn Error + Send + Sync>> {
    let settings_file = dir.join("gateway.yaml");
    fs::write(&settings_file, settings)?;
    Ok(GatewayFile {
        settings_file,
        audit_file: dir.join("gateway-audit.log"),
        heartbeat_file: None,
    })
}


#[tokio::test]
async fn the_gateway_serves_and_stops_on_shutdown() -> TestResult {
    let dir = tempdir()?;
    let server = server_file(dir.path())?;
    let gateway = gateway_file(dir.path(), "nats_url: \"nats://127.0.0.1:1\"\n")?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    run_gateway(server, gateway, listener, None, Box::pin(async {}), None).await?;
    assert!(dir.path().join("gateway-audit.log").exists());
    assert!(!dir.path().join("unused-events.log").exists());
    Ok(())
}


#[tokio::test]
async fn the_ready_signal_fires_only_for_a_start_that_opened_everything() -> TestResult {
    let dir = tempdir()?;
    let server = server_file(dir.path())?;
    let gateway = gateway_file(dir.path(), "nats_url: \"nats://127.0.0.1:1\"\n")?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let (ready, started) = tokio::sync::oneshot::channel::<()>();
    run_gateway(server.clone(), gateway, listener, None, Box::pin(async {}), Some(ready)).await?;
    assert!(started.await.is_ok());
    let refused = GatewayFile {
        audit_file: dir.path().join("missing").join("audit.log"),
        ..gateway_file(dir.path(), "{}\n")?
    };
    let second = TcpListener::bind("127.0.0.1:0").await?;
    let (ready_again, started_again) = tokio::sync::oneshot::channel::<()>();
    let outcome = run_gateway(server, refused, second, None, Box::pin(async {}), Some(ready_again)).await;
    assert!(outcome.is_err());
    assert!(started_again.await.is_err());
    Ok(())
}


#[tokio::test]
async fn invalid_gateway_settings_stop_the_start() -> TestResult {
    let dir = tempdir()?;
    let server = server_file(dir.path())?;
    let gateway = gateway_file(dir.path(), "max_in_flight_batches: 0\n")?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let outcome = run_gateway(server, gateway, listener, None, Box::pin(async {}), None).await;
    assert!(matches!(outcome, Err(GatewayError::Settings(_))));
    Ok(())
}


#[tokio::test]
async fn an_unreadable_audit_log_stops_the_start() -> TestResult {
    let dir = tempdir()?;
    let server = server_file(dir.path())?;
    let gateway = GatewayFile {
        audit_file: dir.path().join("missing").join("audit.log"),
        ..gateway_file(dir.path(), "{}\n")?
    };
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let outcome = run_gateway(server, gateway, listener, None, Box::pin(async {}), None).await;
    assert!(matches!(&outcome, Err(GatewayError::AuditFile { path, .. }) if path.ends_with("audit.log")));
    Ok(())
}


#[tokio::test]
async fn a_server_that_cannot_start_is_reported() -> TestResult {
    let dir = tempdir()?;
    let server = ServerFile {
        certificate: dir.path().join("missing.crt"),
        ..server_file(dir.path())?
    };
    let gateway = gateway_file(dir.path(), "{}\n")?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let outcome = run_gateway(server, gateway, listener, None, Box::pin(async {}), None).await;
    assert!(matches!(outcome, Err(GatewayError::App(_))));
    Ok(())
}


#[test]
fn the_gateway_file_loads_and_refuses_unknown_keys() -> TestResult {
    let dir = tempdir()?;
    let good = dir.path().join("good.yaml");
    fs::write(
        &good,
        "settings_file: /etc/ostyr/gateway.yaml\naudit_file: /var/log/ostyr/gateway-audit.log\n",
    )?;
    assert_eq!(load_gateway_file(&good)?.settings_file, Path::new("/etc/ostyr/gateway.yaml"));
    let bad = dir.path().join("bad.yaml");
    fs::write(&bad, "settings_file: /a\naudit_file: /b\nextra: 1\n")?;
    assert!(matches!(load_gateway_file(&bad), Err(GatewayError::Config(_))));
    Ok(())
}


#[tokio::test]
async fn a_gateway_with_a_heartbeat_file_serves_through_the_ticking_server() -> TestResult {
    let dir = tempdir()?;
    let server = server_file(dir.path())?;
    let gateway = GatewayFile {
        heartbeat_file: Some(dir.path().join("hb")),
        ..gateway_file(dir.path(), "nats_url: \"nats://127.0.0.1:1\"\n")?
    };
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    run_gateway(server, gateway, listener, None, Box::pin(async {}), None).await?;
    assert!(dir.path().join("gateway-audit.log").exists());
    Ok(())
}


#[tokio::test]
async fn a_package_directory_inside_a_reserved_path_stops_the_start() -> TestResult {
    let dir = tempdir()?;
    let server = server_file(dir.path())?;
    for reserved in [
        server.commands_dir.clone(),
        dir.path().join("gateway-audit.log"),
        dir.path().join("server-audit.log"),
    ] {
        let gateway = gateway_file(dir.path(), &format!("packages_dir: {}\n", reserved.join("store").display()))?;
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let outcome = run_gateway(server.clone(), gateway, listener, None, Box::pin(async {}), None).await;
        assert!(
            matches!(outcome, Err(GatewayError::Config(_) | GatewayError::Settings(_))),
            "{reserved:?}: {outcome:?}"
        );
    }
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn the_running_gateway_writes_its_summary_every_minute() -> TestResult {
    LazyLock::force(&ANCHOR);
    let dir = tempdir()?;
    let server = server_file(dir.path())?;
    let gateway = gateway_file(dir.path(), "nats_url: \"nats://127.0.0.1:1\"\n")?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let captured = Arc::new(Mutex::new(Vec::new()));
    let writer = Capture(Arc::clone(&captured));
    let subscriber = tracing_subscriber::fmt().with_ansi(false).with_writer(move || writer.clone()).finish();
    let guard = tracing::subscriber::set_default(subscriber);
    let minute = sleep(Duration::from_millis(SUMMARY_INTERVAL_MS + 1));
    run_gateway(server, gateway, listener, None, Box::pin(minute), None).await?;
    drop(guard);
    let logs = String::from_utf8(captured.lock().map_err(|error| error.to_string())?.clone())?;
    assert_eq!(logs.matches("refused batches since the start").count(), 1, "{logs}");
    Ok(())
}
