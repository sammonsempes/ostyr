use crate::stand_in::{reply, spawn_stand_in, Hold, Reply, Seen, StandIn, SERVER_NAME};
use crate::types::TestResult;
use core_pg::scope::tenant_of;
use data_encoding::BASE64;
use siem_ingest::error::InsertClass;
use std::error::Error;
use std::fs;
use std::io::Write;
use std::path::Path;
use std::sync::mpsc::{channel, Sender};
use std::sync::{Arc, LazyLock, Mutex};
use std::thread::{sleep, spawn, JoinHandle};
use std::time::{Duration, Instant};
use tempfile::{tempdir, TempDir};
use tracing::dispatcher::Dispatch;
use ureq::Agent;
use virt_inventory::error::{FetchError, ParseError, ReadOnlyError, VsphereReadOnlyError};
use virt_inventory::fetch::{build_agent_for, send, Call};
use virt_inventory::inventory::{inventory_cluster, inventory_items, inventory_skipped, inventory_tenant, Inventory};
use virt_inventory::limits::Limits;
use virt_inventory::model::{ItemKey, Parsed, ResourceKind, Skipped};
use virt_inventory::service::fetch_reason;
use virt_inventory::types::CheckFn;
use virt_inventory::vsphere_fetch::{
    basic_header, check_username, fetch_vsphere_inventory, fetch_with_check, load_vsphere_settings, login, logout, merge_parsed, parse_session_id,
    read_inventory, run_vsphere_fetch, run_with_check, validate_vsphere_settings, DropDeadlines, VsphereSettings, MAX_SESSION_BODY_BYTES,
};


const USER: &str = "svc-ostyr@vsphere.local";


const PASSWORD: &str = "p@ss w0rd/+=";


const SESSION_ID: &str = "0a1b2c3d.4e5f_6a7b-8c9d";


const OK: u16 = 200;


const CREATED: u16 = 201;


const NO_CONTENT: u16 = 204;


const STATUS_ERROR: u16 = 500;


const STATUS_REDIRECT: u16 = 302;


const STATUS_DENIED: u16 = 401;


const STATUS_FORBIDDEN: u16 = 403;


const TIMEOUT_MS: u64 = 30_000;


const SHORT_WAIT_MS: u64 = 300;


const HUGE_ID: usize = 10_000;


const MIDDLE_ID: usize = 200;


const OVER_VM_CAP: usize = 4_001;


const THREE: usize = 3;


const DROP_HANG_GUARD: Duration = Duration::from_secs(60);


const OVER_PRODUCTION_DROP: Duration = Duration::from_secs(6);


const RELEASE_HANG_GUARD: Duration = Duration::from_secs(30);


const INJECTED_LOGOUT_MS: u64 = 300;


const FOUR: usize = 4;


const MARKER: &str = "MARKER-7f3a91";


#[cfg(unix)]
const SECRET_MODE: u32 = 0o600;


#[cfg(unix)]
const GROUP_MODE: u32 = 0o640;


const VMS: &[u8] = br#"[{"vm":"vm-1","name":"web","power_state":"POWERED_ON","cpu_count":2,"memory_size_MiB":4096},
{"vm":"vm-2","name":"db","power_state":"POWERED_OFF","cpu_count":4,"memory_size_MiB":8192,"tenant":"other","cluster":"elsewhere"}]"#;


const HOSTS: &[u8] = br#"[{"host":"host-9","name":"esx1","connection_state":"CONNECTED","power_state":"POWERED_ON","tenant":"other"}]"#;


const SERVICE_CONTENT: &[u8] = include_bytes!("../fixtures/vi-service-content.json");


const VI_ID: &str = "vi-0f1e2d3c.4b5a_6978-8796";


const SERVICE_LINE: &str = "GET /sdk/vim25/8.0.1.0/ServiceInstance/ServiceInstance/content HTTP/1.1";


const VI_LOGIN_LINE: &str = "POST /sdk/vim25/8.0.1.0/SessionManager/SessionManager/Login HTTP/1.1";


const VI_VIEW_LINE: &str = "POST /sdk/vim25/8.0.1.0/ViewManager/ViewManager/CreateContainerView HTTP/1.1";


const VI_LOGOUT_LINE: &str = "POST /sdk/vim25/8.0.1.0/SessionManager/SessionManager/Logout HTTP/1.1";


const LOGIN_LINE: &str = "POST /api/session HTTP/1.1";


const VM_LINE: &str = "GET /api/vcenter/vm HTTP/1.1";


const HOST_LINE: &str = "GET /api/vcenter/host HTTP/1.1";


const LOGOUT_LINE: &str = "DELETE /api/session HTTP/1.1";


static ANCHOR: LazyLock<Dispatch> = LazyLock::new(|| Dispatch::new(tracing_subscriber::fmt().with_writer(std::io::sink).finish()));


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


struct Rig {
    directory: TempDir,
    settings: VsphereSettings,
}


#[cfg(unix)]
fn write_secret(path: impl AsRef<Path>, content: impl AsRef<[u8]>) -> std::io::Result<()> {
    fs::write(path.as_ref(), content)?;
    fs::set_permissions(path.as_ref(), std::os::unix::fs::PermissionsExt::from_mode(SECRET_MODE))
}


#[cfg(not(unix))]
fn write_secret(path: impl AsRef<Path>, content: impl AsRef<[u8]>) -> std::io::Result<()> {
    fs::write(path.as_ref(), content)
}


fn settings_for(directory: &Path, port: u16, ca_pem: &str) -> Result<VsphereSettings, Box<dyn Error>> {
    fs::write(directory.join("ca.pem"), ca_pem)?;
    write_secret(directory.join("password"), format!("{PASSWORD}\n"))?;
    Ok(VsphereSettings {
        api_url: format!("https://{SERVER_NAME}:{port}"),
        ca_file: directory.join("ca.pem"),
        username: USER.to_owned(),
        password_file: directory.join("password"),
        tenant: "acme".to_owned(),
        cluster: "vc-1".to_owned(),
        timeout_ms: TIMEOUT_MS,
        limits: Limits::default(),
        drop_deadlines: DropDeadlines {
            destroy_view: DROP_HANG_GUARD,
            logout: DROP_HANG_GUARD,
        },
    })
}


fn rig(stand_in: &StandIn) -> Result<Rig, Box<dyn Error>> {
    let directory = tempdir()?;
    let settings = settings_for(directory.path(), stand_in.port, &stand_in.ca_pem)?;
    Ok(Rig { directory, settings })
}


fn chain_text(error: &dyn Error) -> String {
    std::iter::successors(Some(error), |cause| (*cause).source())
        .map(|cause| format!("{cause} {cause:?}"))
        .collect::<Vec<_>>()
        .join(" ")
}


fn refusal<Value>(outcome: Result<Value, FetchError>) -> Result<FetchError, Box<dyn Error>> {
    outcome.err().ok_or_else(|| "a value was returned".into())
}


fn login_reply(id: &str) -> Reply {
    reply(CREATED, format!("\"{id}\"").as_bytes())
}


fn lines(seen: &[Seen]) -> Vec<&str> {
    seen.iter().map(|entry| entry.request_line.as_str()).collect()
}


fn accept_all(_agent: &Agent, _settings: &VsphereSettings, _password: &[u8], _deadline: Instant) -> Result<(), FetchError> {
    Ok(())
}


fn refuse_all(_agent: &Agent, _settings: &VsphereSettings, _password: &[u8], _deadline: Instant) -> Result<(), FetchError> {
    Err(FetchError::WritableCredential(ReadOnlyError::NoRights))
}


fn vi_login_reply() -> Reply {
    Reply {
        extra: "vmware-api-session-id: vi-0f1e2d3c.4b5a_6978-8796\r\n",
        ..reply(OK, b"{\"_typeName\":\"UserSession\"}")
    }
}


fn vi_replies() -> Vec<Reply> {
    vec![
        reply(OK, SERVICE_CONTENT),
        vi_login_reply(),
        reply(STATUS_ERROR, b""),
        reply(NO_CONTENT, b""),
    ]
}


struct Run {
    outcome: Result<Inventory, FetchError>,
    seen: Vec<Seen>,
}


fn run(replies: Vec<Reply>, check: CheckFn) -> Result<Run, Box<dyn Error>> {
    let stand_in = spawn_stand_in(replies)?;
    let rigged = rig(&stand_in)?;
    let outcome = fetch_with_check(&rigged.settings, check);
    let seen = stand_in.seen.join().map_err(|_| "stand-in panicked")??;
    Ok(Run { outcome, seen })
}


fn basic_of(user: &str, password: &str) -> String {
    format!("Basic {}", BASE64.encode(format!("{user}:{password}").as_bytes()))
}


#[test]
fn the_full_run_follows_the_documented_order() -> TestResult {
    let cookie = Reply {
        extra: "set-cookie: JSESSIONID=x; Path=/\r\n",
        ..login_reply(SESSION_ID)
    };
    let Run { outcome, seen } = run(vec![cookie, reply(OK, VMS), reply(OK, HOSTS), reply(NO_CONTENT, b"")], accept_all)?;
    let inventory = outcome?;
    assert_eq!(lines(&seen), vec![LOGIN_LINE, VM_LINE, HOST_LINE, LOGOUT_LINE]);
    assert_eq!(seen.first().and_then(|entry| entry.credential.clone()), Some(basic_of(USER, PASSWORD)));
    assert!(seen.iter().skip(1).all(|entry| entry.credential.as_deref() == Some(SESSION_ID)));
    assert!(seen.iter().all(|entry| entry.body.is_empty() && !entry.headers.is_empty()));
    assert!(seen
        .first()
        .is_some_and(|entry| entry.headers.iter().any(|line| line == "content-length: 0")));
    assert_eq!(inventory_items(&inventory).len(), THREE);
    assert_eq!(inventory_skipped(&inventory), &Skipped::default());
    Ok(())
}


#[test]
fn a_status_200_login_is_accepted_too() -> TestResult {
    let Run { outcome, seen } = run(
        vec![
            reply(OK, format!("\"{SESSION_ID}\"").as_bytes()),
            reply(OK, b"[]"),
            reply(OK, b"[]"),
            reply(OK, b""),
        ],
        accept_all,
    )?;
    assert!(inventory_items(&outcome?).is_empty());
    assert_eq!(seen.len(), FOUR);
    Ok(())
}


#[test]
fn no_answer_can_change_the_tenant_or_the_cluster() -> TestResult {
    let Run { outcome, .. } = run(
        vec![login_reply(SESSION_ID), reply(OK, VMS), reply(OK, HOSTS), reply(NO_CONTENT, b"")],
        accept_all,
    )?;
    let inventory = outcome?;
    assert_eq!(tenant_of(inventory_tenant(&inventory)), "acme");
    assert_eq!(inventory_cluster(&inventory), "vc-1");
    Ok(())
}


#[test]
fn a_refusing_check_sends_nothing_to_the_automation_api() -> TestResult {
    let Run { outcome, seen } = run(Vec::new(), refuse_all)?;
    assert!(matches!(refusal(outcome)?, FetchError::WritableCredential(ReadOnlyError::NoRights)));
    assert!(lines(&seen).is_empty());
    Ok(())
}


#[test]
fn the_shipped_run_ends_with_the_view_refusal_and_never_opens_the_automation_session() -> TestResult {
    let stand_in = spawn_stand_in(vi_replies())?;
    let rigged = rig(&stand_in)?;
    let error = refusal(run_vsphere_fetch(&rigged.settings))?;
    let seen = stand_in.seen.join().map_err(|_| "stand-in panicked")??;
    assert!(matches!(error, FetchError::Status(code) if code == STATUS_ERROR));
    assert_eq!(lines(&seen), vec![SERVICE_LINE, VI_LOGIN_LINE, VI_VIEW_LINE, VI_LOGOUT_LINE]);
    assert_eq!(seen.get(THREE).and_then(|entry| entry.credential.as_deref()), Some(VI_ID));
    Ok(())
}


#[test]
fn a_hostile_session_id_is_refused_and_never_reaches_a_later_request() -> TestResult {
    let long = format!("\"{}\"", "a".repeat(HUGE_ID));
    let bodies = [
        "\"ab\\r\\ncd\"".to_owned(),
        "\"ab\\ncd\"".to_owned(),
        "\"ab cd\"".to_owned(),
        "\"ab;x=y\"".to_owned(),
        long,
        format!("\"{}\"", "a".repeat(MIDDLE_ID)),
        "\"\"".to_owned(),
        "12345".to_owned(),
        format!("not json {MARKER}"),
        format!("\"{MARKER}é\""),
    ];
    bodies.iter().try_for_each(|body| -> TestResult {
        let Run { outcome, seen } = run(vec![reply(CREATED, body.as_bytes())], accept_all)?;
        let error = refusal(outcome)?;
        assert!(
            matches!(error, FetchError::SessionShape | FetchError::TooLarge { .. }),
            "{error:?} {}",
            body.len()
        );
        assert_eq!(lines(&seen), vec![LOGIN_LINE]);
        assert!(!chain_text(&error).contains(MARKER));
        Ok(())
    })
}


#[test]
fn an_endless_login_answer_is_cut_at_the_cap() -> TestResult {
    let endless = Reply {
        endless: true,
        ..reply(CREATED, b"")
    };
    let Run { outcome, seen } = run(vec![endless], accept_all)?;
    assert!(matches!(refusal(outcome)?, FetchError::TooLarge { max } if max == MAX_SESSION_BODY_BYTES));
    assert_eq!(lines(&seen), vec![LOGIN_LINE]);
    Ok(())
}


const UNREAD_BODY_BYTES: usize = 65_536;


fn unread_body() -> Vec<u8> {
    vec![b'x'; UNREAD_BODY_BYTES]
}


#[test]
fn a_denied_or_redirected_login_is_a_status_error_and_nothing_follows() -> TestResult {
    [STATUS_DENIED, STATUS_FORBIDDEN, STATUS_REDIRECT, STATUS_ERROR]
        .iter()
        .try_for_each(|status| -> TestResult {
            let redirect = Reply {
                extra: "location: https://localhost:1/api/session\r\n",
                ..reply(*status, &unread_body())
            };
            let Run { outcome, seen } = run(vec![redirect], accept_all)?;
            assert!(matches!(refusal(outcome)?, FetchError::Status(code) if code == *status));
            assert_eq!(lines(&seen), vec![LOGIN_LINE]);
            Ok(())
        })
}


#[test]
fn a_certificate_of_another_ca_or_a_wrong_host_name_is_a_certificate_refusal() -> TestResult {
    let serving = spawn_stand_in(vec![login_reply(SESSION_ID)])?;
    let trusted = spawn_stand_in(Vec::new())?;
    let directory = tempdir()?;
    let other_ca = settings_for(directory.path(), serving.port, &trusted.ca_pem)?;
    let error = refusal(fetch_vsphere_inventory(&other_ca))?;
    assert!(matches!(error, FetchError::Certificate), "{error:?}");
    let by_name = spawn_stand_in(vec![login_reply(SESSION_ID)])?;
    let by_address = VsphereSettings {
        api_url: format!("https://127.0.0.1:{}", by_name.port),
        ca_file: directory.path().join("ca.pem"),
        ..other_ca.clone()
    };
    fs::write(&by_address.ca_file, &by_name.ca_pem)?;
    let mismatch = refusal(fetch_vsphere_inventory(&by_address))?;
    assert!(matches!(mismatch, FetchError::Certificate), "{mismatch:?}");
    Ok(())
}


#[test]
fn a_stalled_login_ends_at_the_deadline() -> TestResult {
    let (arrived, arrival) = channel();
    let (release, held) = channel();
    let stalled = Reply {
        hold: Some(Hold { arrived, release: held }),
        ..login_reply(SESSION_ID)
    };
    let stand_in = spawn_stand_in(vec![stalled])?;
    let rigged = rig(&stand_in)?;
    let agent = build_agent_for(&rigged.settings.ca_file)?;
    let outcome = login(
        &agent,
        &rigged.settings.api_url,
        "Basic x",
        Duration::from_millis(SHORT_WAIT_MS),
        DropDeadlines::default().logout,
    );
    assert!(matches!(refusal(outcome)?, FetchError::Transport(InsertClass::Timeout)));
    arrival.recv()?;
    drop(release);
    assert!(stand_in.seen.join().map_err(|_| "stand-in panicked")?.is_err());
    Ok(())
}


#[test]
fn a_vm_list_over_the_api_cap_is_refused_whole_and_the_host_list_is_not_requested() -> TestResult {
    let items = (1..=OVER_VM_CAP)
        .map(|number| format!("{{\"vm\":\"vm-{number}\"}}"))
        .collect::<Vec<_>>()
        .join(",");
    let body = format!("[{items}]");
    let Run { outcome, seen } = run(
        vec![login_reply(SESSION_ID), reply(OK, body.as_bytes()), reply(NO_CONTENT, b"")],
        accept_all,
    )?;
    assert!(matches!(
        refusal(outcome)?,
        FetchError::Resources(ParseError::TooManyItems { count, .. }) if count == OVER_VM_CAP
    ));
    assert_eq!(lines(&seen), vec![LOGIN_LINE, VM_LINE, LOGOUT_LINE]);
    Ok(())
}


#[test]
fn a_failed_list_still_logs_out_and_the_log_names_no_secret() -> TestResult {
    LazyLock::force(&ANCHOR);
    let buffer = Arc::new(Mutex::new(Vec::new()));
    let writer = buffer.clone();
    let guard = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || Capture(writer.clone()))
            .finish(),
    );
    let Run { outcome, seen } = run(
        vec![login_reply(SESSION_ID), reply(STATUS_ERROR, b"x"), reply(STATUS_ERROR, b"x")],
        accept_all,
    )?;
    drop(guard);
    assert!(matches!(refusal(outcome)?, FetchError::Status(STATUS_ERROR)));
    assert_eq!(lines(&seen), vec![LOGIN_LINE, VM_LINE, LOGOUT_LINE]);
    let logged = String::from_utf8(buffer.lock().map_err(|_| "poisoned")?.clone())?;
    assert!(logged.contains("vsphere logout failed: the server answered status 500"), "{logged}");
    assert!(!logged.contains(SESSION_ID));
    assert!(!logged.contains(PASSWORD));
    assert!(!logged.contains(&BASE64.encode(format!("{USER}:{PASSWORD}").as_bytes())));
    Ok(())
}


#[test]
fn a_refused_fetch_is_logged_with_its_fixed_text() -> TestResult {
    LazyLock::force(&ANCHOR);
    let buffer = Arc::new(Mutex::new(Vec::new()));
    let writer = buffer.clone();
    let guard = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || Capture(writer.clone()))
            .finish(),
    );
    let stand_in = spawn_stand_in(vi_replies())?;
    let rigged = rig(&stand_in)?;
    let outcome = fetch_vsphere_inventory(&rigged.settings);
    stand_in.seen.join().map_err(|_| "stand-in panicked")??;
    drop(guard);
    assert!(outcome.is_err());
    let logged = String::from_utf8(buffer.lock().map_err(|_| "poisoned")?.clone())?;
    assert!(logged.contains("vsphere fetch refused: the server answered status 500"), "{logged}");
    assert!(!logged.contains(VI_ID));
    Ok(())
}


#[test]
fn a_spent_deadline_sends_no_list_request_but_the_logout_goes() -> TestResult {
    let stand_in = spawn_stand_in(vec![login_reply(SESSION_ID), reply(NO_CONTENT, b"")])?;
    let rigged = rig(&stand_in)?;
    let agent = build_agent_for(&rigged.settings.ca_file)?;
    let session = login(
        &agent,
        &rigged.settings.api_url,
        "Basic x",
        Duration::from_secs(1 + 1 + 1),
        DropDeadlines::default().logout,
    )?;
    let outcome = read_inventory(&session, &rigged.settings, Instant::now());
    assert!(matches!(refusal(outcome)?, FetchError::Transport(InsertClass::Timeout)));
    drop(session);
    let seen = stand_in.seen.join().map_err(|_| "stand-in panicked")??;
    assert_eq!(lines(&seen), vec![LOGIN_LINE, LOGOUT_LINE]);
    Ok(())
}


#[test]
fn the_logout_reports_its_own_status() -> TestResult {
    let stand_in = spawn_stand_in(vec![login_reply(SESSION_ID), reply(STATUS_ERROR, b""), reply(OK, b"")])?;
    let rigged = rig(&stand_in)?;
    let agent = build_agent_for(&rigged.settings.ca_file)?;
    let session = login(
        &agent,
        &rigged.settings.api_url,
        "Basic x",
        Duration::from_secs(1 + 1 + 1),
        DropDeadlines::default().logout,
    )?;
    assert!(matches!(refusal(logout(&session))?, FetchError::Status(STATUS_ERROR)));
    logout(&session)?;
    drop(stand_in);
    Ok(())
}


#[test]
fn a_header_that_cannot_be_built_is_a_fixed_request_error() -> TestResult {
    let stand_in = spawn_stand_in(Vec::new())?;
    let rigged = rig(&stand_in)?;
    let agent = build_agent_for(&rigged.settings.ca_file)?;
    let call = Call {
        method: ureq::http::Method::GET,
        url: &rigged.settings.api_url,
        headers: &[("x", "a\nb")],
        body: &[],
        accepted: &[OK],
    };
    assert!(matches!(refusal(send(&agent, &call, Duration::from_secs(1)))?, FetchError::Request));
    Ok(())
}


#[test]
fn a_malformed_list_never_carries_document_text() -> TestResult {
    let body = format!("[{{\"vm\":\"{MARKER}");
    let Run { outcome, seen } = run(
        vec![login_reply(SESSION_ID), reply(OK, body.as_bytes()), reply(NO_CONTENT, b"")],
        accept_all,
    )?;
    let error = refusal(outcome)?;
    assert!(matches!(error, FetchError::Resources(ParseError::Malformed { .. })));
    assert!(!chain_text(&error).contains(MARKER));
    assert_eq!(seen.len(), THREE);
    Ok(())
}


#[test]
fn a_password_with_a_line_break_is_refused_before_any_connection() -> TestResult {
    let stand_in = spawn_stand_in(Vec::new())?;
    let rigged = rig(&stand_in)?;
    write_secret(rigged.directory.path().join("password"), "xq9\nzk4\n")?;
    let error = refusal(run_with_check(&rigged.settings, accept_all))?;
    assert!(matches!(error, FetchError::CredentialShape));
    assert!(!chain_text(&error).contains("xq9"));
    assert!(stand_in.seen.join().map_err(|_| "stand-in panicked")??.is_empty());
    Ok(())
}


#[test]
fn the_basic_value_is_built_from_printable_ascii_only() -> TestResult {
    let header = basic_header(USER, PASSWORD.as_bytes())?;
    assert_eq!(header.as_str(), basic_of(USER, PASSWORD));
    assert_eq!(header.capacity(), header.len());
    let refused: &[&[u8]] = &[b"", b"a\rb", b"a\x00b", b"a\x7fb", b"caf\xc3\xa9", b"\xff"];
    refused.iter().try_for_each(|password| match basic_header(USER, password) {
        Err(FetchError::CredentialShape) => Ok(()),
        _ => Err(format!("{password:?} was accepted")),
    })?;
    Ok(())
}


#[test]
fn the_username_is_an_ascii_allowlist_without_a_colon() -> TestResult {
    ["administrator@vsphere.local", "DOMAIN\\user", "svc_1-a"]
        .into_iter()
        .try_for_each(check_username)?;
    let long = "a".repeat(HUGE_ID);
    ["", "a:b", "a b", "é", "a\nb", long.as_str()]
        .iter()
        .try_for_each(|name| match check_username(name) {
            Err(FetchError::Username) => Ok(()),
            _ => Err(format!("{name:?} was accepted")),
        })?;
    Ok(())
}


#[test]
fn the_session_id_shape_is_exact() -> TestResult {
    assert_eq!(parse_session_id(format!("\"{SESSION_ID}\"").as_bytes())?.as_str(), SESSION_ID);
    assert!(matches!(parse_session_id(b"\"a/b\""), Err(FetchError::SessionShape)));
    Ok(())
}


#[test]
fn settings_are_strict_and_checked_before_any_file_or_request() -> TestResult {
    let stand_in = spawn_stand_in(Vec::new())?;
    let rigged = rig(&stand_in)?;
    let good = rigged.settings.clone();
    let cases = [
        VsphereSettings {
            api_url: format!("http://{SERVER_NAME}:{}", stand_in.port),
            ..good.clone()
        },
        VsphereSettings {
            api_url: format!("https://{SERVER_NAME}:{}/api", stand_in.port),
            ..good.clone()
        },
        VsphereSettings {
            username: "a:b".to_owned(),
            ..good.clone()
        },
        VsphereSettings {
            tenant: "-x".to_owned(),
            ..good.clone()
        },
        VsphereSettings {
            timeout_ms: 1,
            ..good.clone()
        },
    ];
    cases.iter().try_for_each(|settings| match run_with_check(settings, accept_all) {
        Err(FetchError::Url | FetchError::Username | FetchError::Scope(_) | FetchError::Timeout) => Ok(()),
        other => Err(format!("{other:?}")),
    })?;
    assert!(validate_vsphere_settings(&good).is_ok());
    assert!(stand_in.seen.join().map_err(|_| "stand-in panicked")??.is_empty());
    Ok(())
}


#[test]
fn a_settings_file_refuses_an_unknown_key_and_loads_a_good_one() -> TestResult {
    let directory = tempdir()?;
    let file = directory.path().join("vsphere.yaml");
    let body = "api_url: https://vc.example:443\nca_file: /etc/ca.pem\nusername: svc\npassword_file: /etc/pw\ntenant: acme\ncluster: vc-1\ntimeout_ms: 5000\n";
    fs::write(&file, body)?;
    assert_eq!(load_vsphere_settings(&file)?.username, "svc");
    fs::write(&file, format!("{body}insecure: true\n"))?;
    assert!(matches!(refusal(load_vsphere_settings(&file))?, FetchError::Config(_)));
    fs::write(&file, body.replace("https://vc.example:443", "http://vc.example"))?;
    assert!(matches!(refusal(load_vsphere_settings(&file))?, FetchError::Url));
    Ok(())
}


#[cfg(unix)]
#[test]
fn a_symlinked_or_group_readable_password_file_is_refused() -> TestResult {
    let stand_in = spawn_stand_in(Vec::new())?;
    let rigged = rig(&stand_in)?;
    let directory = rigged.directory.path();
    let link = directory.join("link");
    std::os::unix::fs::symlink(directory.join("password"), &link)?;
    let linked = VsphereSettings {
        password_file: link,
        ..rigged.settings.clone()
    };
    assert!(matches!(refusal(run_with_check(&linked, accept_all))?, FetchError::PasswordFile(_)));
    fs::set_permissions(directory.join("password"), std::os::unix::fs::PermissionsExt::from_mode(GROUP_MODE))?;
    let error = refusal(run_with_check(&rigged.settings, accept_all))?;
    assert!(matches!(error, FetchError::PasswordFile(_)));
    assert!(!chain_text(&error).contains(PASSWORD));
    Ok(())
}


const FIRST_COUNTS: &[usize] = &[1, 2, 3, 4, 5, 6, 7];


const SECOND_COUNTS: &[usize] = &[10, 20, 30, 40, 50, 60, 70];


fn skipped_from(counts: &[usize], refused_keys: Vec<ItemKey>) -> Skipped {
    let mut next = counts.iter().copied();
    Skipped {
        unparsable: next.next().unwrap_or(0),
        bad_field: next.next().unwrap_or(0),
        duplicate: next.next().unwrap_or(0),
        other_type: next.next().unwrap_or(0),
        key_lost: next.next().unwrap_or(0),
        name_dropped: next.next().unwrap_or(0),
        field_dropped: next.next().unwrap_or(0),
        refused_keys,
    }
}


#[test]
fn two_lists_merge_field_by_field_and_keep_every_refused_key() -> TestResult {
    let key = |kind, text: &str| ItemKey { kind, key: text.to_owned() };
    let vm_key = key(ResourceKind::VsphereVm, "vm-1");
    let host_key = key(ResourceKind::VsphereHost, "host-1");
    let first = Parsed {
        items: Vec::new(),
        skipped: skipped_from(FIRST_COUNTS, vec![vm_key.clone()]),
    };
    let second = Parsed {
        items: Vec::new(),
        skipped: skipped_from(SECOND_COUNTS, vec![host_key.clone()]),
    };
    let sums = FIRST_COUNTS
        .iter()
        .zip(SECOND_COUNTS)
        .map(|(left, right)| left + right)
        .collect::<Vec<_>>();
    let merged = merge_parsed(first, second).skipped;
    assert_eq!(merged, skipped_from(&sums, vec![vm_key, host_key]));
    Ok(())
}


#[test]
fn every_new_refusal_has_a_fixed_audit_category() -> TestResult {
    let cases = [
        (FetchError::Request, "transport"),
        (FetchError::CredentialShape, "token"),
        (FetchError::SessionShape, "session_shape"),
        (FetchError::PrivilegeCheckUnavailable, "privilege_check"),
        (FetchError::PrivilegeSourceUnavailable, "privilege_check"),
        (FetchError::VsphereReadOnly(VsphereReadOnlyError::BadReference), "privilege_check"),
        (
            FetchError::Body {
                kind: std::io::ErrorKind::Other,
                timeout: true,
            },
            "body",
        ),
        (FetchError::Username, "fetch_settings"),
    ];
    cases.iter().for_each(|(error, category)| assert_eq!(fetch_reason(error), *category));
    Ok(())
}


struct Held {
    stalled: Vec<Reply>,
    releaser: JoinHandle<Result<(), Box<dyn Error + Send + Sync>>>,
    done: Sender<()>,
}


fn held_logout(replies: Vec<Reply>, pause: Option<Duration>) -> Result<Held, Box<dyn Error>> {
    let (arrived, arrival) = channel();
    let (release, held) = channel();
    let (done, finished) = channel::<()>();
    let mut stalled = replies;
    let logout = stalled.pop().ok_or("no logout reply")?;
    stalled.push(Reply {
        hold: Some(Hold { arrived, release: held }),
        ..logout
    });
    let releaser = spawn(move || -> Result<(), Box<dyn Error + Send + Sync>> {
        if arrival.recv().is_err() {
            tracing::warn!("the held logout never arrived");
        }
        pause.iter().for_each(|delay| sleep(*delay));
        let early = pause.map(|_| release.send(())).transpose()?;
        if finished.recv_timeout(RELEASE_HANG_GUARD).is_err() {
            tracing::warn!("release guard elapsed");
        }
        if early.map_or_else(|| release.send(()), Ok).is_err() {
            tracing::warn!("the held logout was already gone");
        }
        Ok(())
    });
    Ok(Held { stalled, releaser, done })
}


fn logged_run(replies: Vec<Reply>, deadlines: DropDeadlines, pause: Option<Duration>, strict: bool) -> Result<String, Box<dyn Error>> {
    LazyLock::force(&ANCHOR);
    let buffer = Arc::new(Mutex::new(Vec::new()));
    let writer = buffer.clone();
    let guard = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || Capture(writer.clone()))
            .finish(),
    );
    let Held { stalled, releaser, done } = held_logout(replies, pause)?;
    let stand_in = spawn_stand_in(stalled)?;
    let mut rigged = rig(&stand_in)?;
    rigged.settings.drop_deadlines = deadlines;
    let outcome = fetch_with_check(&rigged.settings, accept_all);
    done.send(())?;
    drop(guard);
    outcome?;
    let served = stand_in.seen.join().map_err(|_| "stand-in panicked")?;
    if !strict {
        tracing::warn!("held logout ended the stand-in: {}", served.is_ok());
    }
    if strict {
        served?;
    }
    releaser.join().map_err(|_| "releaser panicked")?.map_err(|error| error.to_string())?;
    let bytes = buffer.lock().map_err(|_| "poisoned")?.clone();
    Ok(String::from_utf8(bytes)?)
}


#[test]
fn a_slow_automation_logout_reply_succeeds_under_the_injected_deadline() -> TestResult {
    let logged = logged_run(
        vec![login_reply(SESSION_ID), reply(OK, b"[]"), reply(OK, b"[]"), reply(NO_CONTENT, b"")],
        DropDeadlines {
            destroy_view: DROP_HANG_GUARD,
            logout: DROP_HANG_GUARD,
        },
        Some(OVER_PRODUCTION_DROP),
        true,
    )?;
    assert!(!logged.contains("failed"), "{logged}");
    Ok(())
}


#[test]
fn an_automation_logout_held_past_the_injected_deadline_is_logged_as_failed() -> TestResult {
    let logged = logged_run(
        vec![login_reply(SESSION_ID), reply(OK, b"[]"), reply(OK, b"[]"), reply(NO_CONTENT, b"")],
        DropDeadlines {
            destroy_view: DROP_HANG_GUARD,
            logout: Duration::from_millis(INJECTED_LOGOUT_MS),
        },
        None,
        false,
    )?;
    assert!(logged.contains("vsphere logout failed"), "{logged}");
    Ok(())
}
