#![cfg(unix)]


#[path = "common/stand_in.rs"]
mod stand_in;
#[path = "common/types.rs"]
mod types;


use data_encoding::BASE64;
use limits_alias::Limits;
use log::LevelFilter;
use stand_in::{reply, spawn_stand_in, SERVER_NAME};
use std::fs;
use std::io::Write;
use std::sync::{Arc, Mutex};
use types::TestResult;
use virt_inventory::error::FetchError;
use virt_inventory::limits as limits_alias;
use virt_inventory::vsphere_fetch::{run_with_check, Session, VsphereSettings};


const SESSION_ID: &str = "0a1b2c3d.4e5f_6a7b-8c9d";


const PASSWORD: &str = "p@ss w0rd/+=";


const USER: &str = "svc-ostyr@vsphere.local";


const TIMEOUT_MS: u64 = 30_000;


const OK: u16 = 200;


const CREATED: u16 = 201;


const NO_CONTENT: u16 = 204;


const FOUR: usize = 4;


const SECRET_MODE: u32 = 0o600;


struct Capture(Arc<Mutex<Vec<u8>>>);


impl Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().map_err(|_| std::io::Error::other("poisoned"))?.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}


fn accept_all(_session: &Session) -> Result<(), FetchError> {
    Ok(())
}


#[test]
fn a_trace_logger_sees_neither_the_basic_value_nor_the_session_id() -> TestResult {
    let buffer = Arc::new(Mutex::new(Vec::new()));
    let writer = buffer.clone();
    tracing_subscriber::fmt()
        .with_ansi(false)
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || Capture(writer.clone()))
        .try_init()
        .map_err(|error| error.to_string())?;
    assert!(log::STATIC_MAX_LEVEL <= LevelFilter::Debug);
    let stand_in = spawn_stand_in(vec![
        reply(CREATED, format!("\"{SESSION_ID}\"").as_bytes()),
        reply(OK, b"[]"),
        reply(OK, b"[]"),
        reply(NO_CONTENT, b""),
    ])?;
    let directory = tempfile::tempdir()?;
    fs::write(directory.path().join("ca.pem"), &stand_in.ca_pem)?;
    fs::write(directory.path().join("password"), PASSWORD)?;
    fs::set_permissions(
        directory.path().join("password"),
        std::os::unix::fs::PermissionsExt::from_mode(SECRET_MODE),
    )?;
    let settings = VsphereSettings {
        api_url: format!("https://{SERVER_NAME}:{}", stand_in.port),
        ca_file: directory.path().join("ca.pem"),
        username: USER.to_owned(),
        password_file: directory.path().join("password"),
        tenant: "acme".to_owned(),
        cluster: "vc-1".to_owned(),
        timeout_ms: TIMEOUT_MS,
        limits: Limits::default(),
    };
    run_with_check(&settings, accept_all)?;
    let seen = stand_in.seen.join().map_err(|_| "stand-in panicked")??;
    assert_eq!(seen.len(), FOUR);
    assert!(seen.iter().all(|entry| entry.request_line.contains("/api/")));
    assert_eq!(
        seen.first().and_then(|entry| entry.credential.clone()),
        Some(format!("Basic {}", BASE64.encode(format!("{USER}:{PASSWORD}").as_bytes())))
    );
    assert_eq!(seen.get(1).and_then(|entry| entry.credential.as_deref()), Some(SESSION_ID));
    let logged = String::from_utf8(buffer.lock().map_err(|_| "poisoned")?.clone())?;
    assert!(logged.contains("DEBUG"), "the logger saw nothing: {logged}");
    let basic = BASE64.encode(format!("{USER}:{PASSWORD}").as_bytes());
    assert!(!logged.contains(SESSION_ID));
    assert!(!logged.contains(&basic));
    assert!(!logged.contains(PASSWORD));
    Ok(())
}
