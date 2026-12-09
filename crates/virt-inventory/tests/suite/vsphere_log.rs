#![cfg(unix)]


use crate::stand_in::{reply, spawn_stand_in, Reply, SERVER_NAME};
use crate::types::TestResult;
use data_encoding::BASE64;
use limits_alias::Limits;
use log::LevelFilter;
use std::fs;
use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use virt_inventory::limits as limits_alias;
use virt_inventory::vsphere_check::vi_privilege_check;
use virt_inventory::vsphere_fetch::{run_with_check, DropDeadlines, VsphereSettings};


const SESSION_ID: &str = "0a1b2c3d.4e5f_6a7b-8c9d";


const VI_ID: &str = "vi-0f1e2d3c.4b5a_6978-8796";


const SERVICE_CONTENT: &[u8] = include_bytes!("../fixtures/vi-service-content.json");


const PASSWORD: &str = "p@ss w0rd/+=";


const USER: &str = "svc-ostyr@vsphere.local";


const TIMEOUT_MS: u64 = 30_000;


const DROP_HANG_GUARD: Duration = Duration::from_secs(60);


const OK: u16 = 200;


const CREATED: u16 = 201;


const NO_CONTENT: u16 = 204;


const PAGE: &[u8] = br#"{"objects":[{"obj":{"type":"Folder","value":"group-d1"},"propSet":[{"name":"effectiveRole","val":{"_typeName":"ArrayOfInt","_value":[-2]}}]}]}"#;


const ROLES: &[u8] = br#"[{"roleId":-2,"privilege":["System.Anonymous","System.View","System.Read"]}]"#;


const ELEVEN: usize = 11;


const VI_LOGOUT: usize = 6;


const AUTOMATION_LOGIN: usize = 7;


const FIRST_LIST: usize = 8;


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
    let vi_login = Reply {
        extra: "vmware-api-session-id: vi-0f1e2d3c.4b5a_6978-8796\r\n",
        ..reply(OK, format!("{{\"key\":\"{VI_ID}\"}}").as_bytes())
    };
    let stand_in = spawn_stand_in(vec![
        reply(OK, SERVICE_CONTENT),
        vi_login,
        reply(
            OK,
            format!("{{\"type\":\"ContainerView\",\"value\":\"view-1\",\"key\":\"{VI_ID}\"}}").as_bytes(),
        ),
        reply(OK, PAGE),
        reply(OK, ROLES),
        reply(NO_CONTENT, b""),
        reply(NO_CONTENT, b""),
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
        drop_deadlines: DropDeadlines {
            destroy_view: DROP_HANG_GUARD,
            logout: DROP_HANG_GUARD,
        },
    };
    run_with_check(&settings, vi_privilege_check)?;
    let seen = stand_in.seen.join().map_err(|_| "stand-in panicked")??;
    assert_eq!(seen.len(), ELEVEN);
    assert!(seen.iter().all(|entry| !entry.headers.is_empty()));
    assert!(seen
        .iter()
        .all(|entry| entry.request_line.contains("/api/") || entry.request_line.contains("/sdk/vim25/")));
    assert_eq!(
        seen.get(AUTOMATION_LOGIN).and_then(|entry| entry.credential.clone()),
        Some(format!("Basic {}", BASE64.encode(format!("{USER}:{PASSWORD}").as_bytes())))
    );
    assert_eq!(seen.get(FIRST_LIST).and_then(|entry| entry.credential.as_deref()), Some(SESSION_ID));
    assert_eq!(seen.get(VI_LOGOUT).and_then(|entry| entry.credential.as_deref()), Some(VI_ID));
    let login_body = String::from_utf8(seen.get(1).ok_or("no VI login request")?.body.clone())?;
    assert!(login_body.contains("userName") && login_body.contains("p@ss w0rd"), "{login_body}");
    let logged = String::from_utf8(buffer.lock().map_err(|_| "poisoned")?.clone())?;
    assert!(logged.contains("DEBUG"), "the logger saw nothing: {logged}");
    let basic = BASE64.encode(format!("{USER}:{PASSWORD}").as_bytes());
    assert!(!logged.contains(SESSION_ID));
    assert!(!logged.contains(VI_ID));
    assert!(!logged.contains(&basic));
    assert!(!logged.contains(PASSWORD));
    Ok(())
}
