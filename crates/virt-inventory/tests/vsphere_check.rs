#![cfg(unix)]


#[path = "common/stand_in.rs"]
mod stand_in;
#[path = "common/types.rs"]
mod types;


use serde_json::{json, Value};
use stand_in::{reply, spawn_stand_in, Reply, Seen, StandIn, SERVER_NAME};
use std::error::Error;
use std::fs;
use std::io::Write;
use std::path::Path;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;
use tempfile::{tempdir, TempDir};
use tracing::dispatcher::Dispatch;
use types::TestResult;
use virt_inventory::error::{FetchError, VsphereReadOnlyError};
use virt_inventory::fetch::build_agent_for;
use virt_inventory::inventory::Inventory;
use virt_inventory::limits::{Limits, MAX_LOGIN_BODY_BYTES, MAX_MOID_BYTES, MAX_SERVICE_CONTENT_BYTES};
use virt_inventory::vsphere_check::{
    check_moid, fetch_service_refs, login_body, login_body_capacity, path_segment, vi_login, vi_url, write_login_body, ServiceRefs, VI_JSON_RELEASE,
};
use virt_inventory::vsphere_fetch::{fetch_vsphere_inventory, VsphereSettings};


const USER: &str = "svc-ostyr@vsphere.local";


const HOSTILE_PASSWORD: &str = "a\"b\\c\"\\\\{\"password\":\"x\"}/+=";


const VI_ID: &str = "vi-0f1e2d3c.4b5a_6978-8796";


const OK: u16 = 200;


const NO_CONTENT: u16 = 204;


const STATUS_ERROR: u16 = 500;


const STATUS_REDIRECT: u16 = 302;


const STATUS_DENIED: u16 = 401;


const STATUS_FORBIDDEN: u16 = 403;


const STATUS_NOT_FOUND: u16 = 404;


const TIMEOUT_MS: u64 = 30_000;


const SECRET_MODE: u32 = 0o600;


const HUGE: usize = 70_000;


const OVER_LOGIN_BODY: usize = 5_000;


const OVER_MOID: usize = 129;


const MAX_PASSWORD: usize = 1_024;


const FRAME: usize = 29;


const TWO: usize = 2;


const THREE: usize = 3;


const WAIT_SECONDS: u64 = 3;


const MARKER: &str = "MARKER-7f3a91";


const SERVICE_CONTENT: &[u8] = include_bytes!("fixtures/vi-service-content.json");


const MEMBERS: &[(&str, &str)] = &[
    ("rootFolder", "Folder"),
    ("propertyCollector", "PropertyCollector"),
    ("viewManager", "ViewManager"),
    ("authorizationManager", "AuthorizationManager"),
    ("sessionManager", "SessionManager"),
];


const SERVICE_LINE: &str = "GET /sdk/vim25/8.0.1.0/ServiceInstance/ServiceInstance/content HTTP/1.1";


const LOGIN_LINE: &str = "POST /sdk/vim25/8.0.1.0/SessionManager/SessionManager/Login HTTP/1.1";


const VIEW_LINE: &str = "POST /sdk/vim25/8.0.1.0/ViewManager/ViewManager/CreateContainerView HTTP/1.1";


const FOUR: usize = 4;


const LOGOUT_LINE: &str = "POST /sdk/vim25/8.0.1.0/SessionManager/SessionManager/Logout HTTP/1.1";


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


fn settings_for(directory: &Path, stand_in: &StandIn, password: &str) -> Result<VsphereSettings, Box<dyn Error>> {
    fs::write(directory.join("ca.pem"), &stand_in.ca_pem)?;
    fs::write(directory.join("password"), format!("{password}\n"))?;
    fs::set_permissions(directory.join("password"), std::os::unix::fs::PermissionsExt::from_mode(SECRET_MODE))?;
    Ok(VsphereSettings {
        api_url: format!("https://{SERVER_NAME}:{}", stand_in.port),
        ca_file: directory.join("ca.pem"),
        username: USER.to_owned(),
        password_file: directory.join("password"),
        tenant: "acme".to_owned(),
        cluster: "vc-1".to_owned(),
        timeout_ms: TIMEOUT_MS,
        limits: Limits::default(),
    })
}


fn rig(stand_in: &StandIn, password: &str) -> Result<Rig, Box<dyn Error>> {
    let directory = tempdir()?;
    let settings = settings_for(directory.path(), stand_in, password)?;
    Ok(Rig { directory, settings })
}


fn chain_text(error: &dyn Error) -> String {
    std::iter::successors(Some(error), |cause| (*cause).source())
        .map(|cause| format!("{cause} {cause:?}"))
        .collect::<Vec<_>>()
        .join(" ")
}


fn lines(seen: &[Seen]) -> Vec<&str> {
    seen.iter().map(|entry| entry.request_line.as_str()).collect()
}


fn header_names(entry: &Seen) -> Vec<String> {
    entry
        .headers
        .iter()
        .filter_map(|line| line.split_once(':').map(|(name, _)| name.to_ascii_lowercase()))
        .collect()
}


fn session_reply(extra: &'static str) -> Reply {
    Reply {
        extra,
        ..reply(OK, b"{\"_typeName\":\"UserSession\"}")
    }
}


fn vi_login_reply() -> Reply {
    session_reply("vmware-api-session-id: vi-0f1e2d3c.4b5a_6978-8796\r\n")
}


fn service_content_with(member: &str, field: &str, value: Value) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut content: Value = serde_json::from_slice(SERVICE_CONTENT)?;
    *content
        .get_mut(member)
        .and_then(|reference| reference.get_mut(field))
        .ok_or("no such member")? = value;
    Ok(serde_json::to_vec(&content)?)
}


struct Shipped {
    outcome: Result<Inventory, FetchError>,
    seen: Vec<Seen>,
}


fn shipped_with(replies: Vec<Reply>, password: &str) -> Result<Shipped, Box<dyn Error>> {
    let stand_in = spawn_stand_in(replies)?;
    let rigged = rig(&stand_in, password)?;
    let outcome = fetch_vsphere_inventory(&rigged.settings);
    let seen = stand_in.seen.join().map_err(|_| "stand-in panicked")??;
    Ok(Shipped { outcome, seen })
}


fn shipped(replies: Vec<Reply>) -> Result<Shipped, Box<dyn Error>> {
    shipped_with(replies, "p@ss w0rd")
}


fn refusal(outcome: Result<Inventory, FetchError>) -> Result<FetchError, Box<dyn Error>> {
    outcome.err().ok_or_else(|| "an inventory was returned".into())
}


#[test]
fn the_moid_grammar_refuses_dots_separators_and_overlong_values() -> TestResult {
    let longest = "a".repeat(MAX_MOID_BYTES);
    ["group-d1", "ViewManager", "a.b", "x[1]:y_z-9", "0", "a..b", longest.as_str()]
        .into_iter()
        .try_for_each(check_moid)?;
    let over = "a".repeat(OVER_MOID);
    [
        "",
        ".",
        "..",
        "...",
        "/x",
        "x/y",
        "x?y",
        "x#y",
        "x y",
        "-x",
        "_x",
        ":x",
        "[x",
        ".x",
        "é",
        "x\n",
        "x%2e",
        "x\\y",
        over.as_str(),
    ]
    .iter()
    .try_for_each(|moid| match check_moid(moid) {
        Err(FetchError::VsphereReadOnly(VsphereReadOnlyError::BadReference)) => Ok(()),
        other => Err(format!("{moid:?} gave {other:?}")),
    })?;
    Ok(())
}


#[test]
fn brackets_are_percent_encoded_in_a_path_and_nothing_else_is() -> TestResult {
    assert_eq!(path_segment("a[1]:b._-"), "a%5B1%5D:b._-");
    assert_eq!(
        vi_url("https://vc.example:443/", "ViewManager", "v[1]", "CreateContainerView"),
        format!("https://vc.example:443/sdk/vim25/{VI_JSON_RELEASE}/ViewManager/v%5B1%5D/CreateContainerView")
    );
    Ok(())
}


#[test]
fn the_object_ids_come_from_the_answer_and_a_bracket_is_encoded_in_the_request() -> TestResult {
    let content = service_content_with("sessionManager", "value", json!("Sess[1]:x"))?;
    let Shipped { outcome, seen } = shipped(vec![
        reply(OK, &content),
        vi_login_reply(),
        reply(STATUS_ERROR, b""),
        reply(NO_CONTENT, b""),
    ])?;
    assert!(matches!(refusal(outcome)?, FetchError::Status(code) if code == STATUS_ERROR));
    assert_eq!(
        lines(&seen),
        vec![
            SERVICE_LINE,
            "POST /sdk/vim25/8.0.1.0/SessionManager/Sess%5B1%5D:x/Login HTTP/1.1",
            VIEW_LINE,
            "POST /sdk/vim25/8.0.1.0/SessionManager/Sess%5B1%5D:x/Logout HTTP/1.1"
        ]
    );
    Ok(())
}


#[test]
fn every_service_reference_is_checked_for_its_type_and_its_grammar() -> TestResult {
    let hostile = [("type", json!("Datacenter")), ("type", json!(THREE)), ("value", json!("../x"))];
    MEMBERS.iter().try_for_each(|(member, _)| {
        hostile.iter().try_for_each(|(field, value)| -> TestResult {
            let content = service_content_with(member, field, value.clone())?;
            let Shipped { outcome, seen } = shipped(vec![reply(OK, &content)])?;
            let error = refusal(outcome)?;
            assert!(
                matches!(
                    error,
                    FetchError::VsphereReadOnly(VsphereReadOnlyError::BadReference | VsphereReadOnlyError::UnreadableAnswer)
                ),
                "{member} {field} {error:?}"
            );
            assert_eq!(lines(&seen), vec![SERVICE_LINE], "{member} {field}");
            Ok(())
        })
    })
}


#[test]
fn a_wrong_type_and_a_bad_value_are_each_a_bad_reference() -> TestResult {
    let wrong_type = service_content_with("viewManager", "type", json!("Folder"))?;
    let slash = service_content_with("rootFolder", "value", json!("a/b"))?;
    [wrong_type, slash].iter().try_for_each(|content| -> TestResult {
        let Shipped { outcome, .. } = shipped(vec![reply(OK, content)])?;
        assert!(matches!(
            refusal(outcome)?,
            FetchError::VsphereReadOnly(VsphereReadOnlyError::BadReference)
        ));
        Ok(())
    })
}


#[test]
fn a_service_content_that_is_not_there_is_refused_without_a_second_request() -> TestResult {
    let Shipped { outcome, seen } = shipped(vec![reply(STATUS_NOT_FOUND, format!("{{\"fault\":\"{MARKER}\"}}").as_bytes())])?;
    let error = refusal(outcome)?;
    assert!(matches!(error, FetchError::PrivilegeSourceUnavailable));
    assert!(!chain_text(&error).contains(MARKER));
    assert_eq!(lines(&seen), vec![SERVICE_LINE]);
    [STATUS_ERROR, STATUS_REDIRECT, STATUS_DENIED, STATUS_FORBIDDEN]
        .iter()
        .try_for_each(|status| -> TestResult {
            let redirect = Reply {
                extra: "location: https://localhost:1/sdk\r\n",
                ..reply(*status, SERVICE_CONTENT)
            };
            let Shipped {
                outcome: refused,
                seen: sent,
            } = shipped(vec![redirect])?;
            assert!(matches!(refusal(refused)?, FetchError::Status(code) if code == *status));
            assert_eq!(lines(&sent), vec![SERVICE_LINE]);
            Ok(())
        })
}


#[test]
fn an_oversized_endless_or_unreadable_service_content_is_refused_at_the_cap() -> TestResult {
    let endless = Reply {
        endless: true,
        ..reply(OK, b"")
    };
    let huge = reply(OK, &vec![b' '; HUGE]);
    [endless, huge].into_iter().try_for_each(|answer| -> TestResult {
        let Shipped { outcome, seen } = shipped(vec![answer])?;
        assert!(matches!(refusal(outcome)?, FetchError::TooLarge { max } if max == MAX_SERVICE_CONTENT_BYTES));
        assert_eq!(lines(&seen), vec![SERVICE_LINE]);
        Ok(())
    })?;
    let mut missing: Value = serde_json::from_slice(SERVICE_CONTENT)?;
    missing.as_object_mut().ok_or("not an object")?.remove("viewManager");
    let bodies = [
        format!("{{\"rootFolder\":\"{MARKER}"),
        serde_json::to_string(&missing)?,
        format!("[\"{MARKER}\"]"),
        String::from_utf8(SERVICE_CONTENT.to_vec())?.replacen("\"about\"", "\"rootFolder\":{\"type\":\"Folder\",\"value\":\"x\"},\"about\"", 1),
    ];
    bodies.iter().try_for_each(|body| -> TestResult {
        let Shipped { outcome, seen } = shipped(vec![reply(OK, body.as_bytes())])?;
        let error = refusal(outcome)?;
        assert!(
            matches!(error, FetchError::VsphereReadOnly(VsphereReadOnlyError::UnreadableAnswer)),
            "{error:?}"
        );
        assert!(!chain_text(&error).contains(MARKER));
        assert_eq!(lines(&seen), vec![SERVICE_LINE]);
        Ok(())
    })
}


#[test]
fn the_login_body_is_json_built_by_serde_and_the_headers_are_the_two_documented() -> TestResult {
    let Shipped { outcome, seen } = shipped_with(
        vec![
            reply(OK, SERVICE_CONTENT),
            vi_login_reply(),
            reply(STATUS_ERROR, b""),
            reply(NO_CONTENT, b""),
        ],
        HOSTILE_PASSWORD,
    )?;
    assert!(matches!(refusal(outcome)?, FetchError::Status(code) if code == STATUS_ERROR));
    assert_eq!(lines(&seen), vec![SERVICE_LINE, LOGIN_LINE, VIEW_LINE, LOGOUT_LINE]);
    let login = seen.get(1).ok_or("no login request")?;
    let body: Value = serde_json::from_slice(&login.body)?;
    assert_eq!(body, json!({"userName": USER, "password": HOSTILE_PASSWORD}));
    assert!(header_names(login).contains(&"content-type".to_owned()));
    assert!(login
        .headers
        .iter()
        .any(|line| line.eq_ignore_ascii_case("content-type: application/json")));
    assert!(!header_names(login).contains(&"authorization".to_owned()));
    assert!(!header_names(login).contains(&"vmware-api-session-id".to_owned()));
    let logout = seen.get(THREE).ok_or("no logout request")?;
    assert_eq!(logout.credential.as_deref(), Some(VI_ID));
    assert!(logout.body.is_empty());
    assert!(!header_names(logout).contains(&"content-type".to_owned()));
    assert!(!header_names(logout).contains(&"authorization".to_owned()));
    let service = seen.first().ok_or("no service request")?;
    assert!(service.credential.is_none());
    Ok(())
}


#[test]
fn the_login_body_never_reallocates_even_when_every_byte_escapes() -> TestResult {
    let username = "\\".repeat(MAX_MOID_BYTES);
    let password = "\"".repeat(MAX_PASSWORD);
    let body = login_body(&username, password.as_bytes())?;
    assert_eq!(body.capacity(), login_body_capacity(&username, password.as_bytes()));
    assert_eq!(body.len(), (username.len() + password.len()) * TWO + FRAME);
    let plain = login_body(USER, b"pw")?;
    assert_eq!(plain.capacity(), login_body_capacity(USER, b"pw"));
    assert!(matches!(login_body(USER, b"\xff"), Err(FetchError::CredentialShape)));
    [&b"a\x01b"[..], b"a\x7fb", b"a\nb", b""]
        .iter()
        .for_each(|bad| assert!(matches!(login_body(USER, bad), Err(FetchError::CredentialShape))));
    Ok(())
}


struct FailingWriter;


impl Write for FailingWriter {
    fn write(&mut self, _bytes: &[u8]) -> std::io::Result<usize> {
        Err(std::io::Error::other("injected write failure"))
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}


#[test]
fn a_failing_writer_and_a_non_text_password_refuse_the_login_before_any_request() -> TestResult {
    assert!(matches!(write_login_body(&mut FailingWriter, USER, "pw"), Err(FetchError::Request)));
    let stand_in = spawn_stand_in(Vec::new())?;
    let rigged = rig(&stand_in, "pw")?;
    let agent = build_agent_for(&rigged.settings.ca_file)?;
    let refs = ServiceRefs {
        root_folder: "a".to_owned(),
        property_collector: "a".to_owned(),
        view_manager: "a".to_owned(),
        authorization_manager: "a".to_owned(),
        session_manager: "a".to_owned(),
    };
    let outcome = vi_login(&agent, &rigged.settings, b"\xff", &refs, Duration::from_secs(WAIT_SECONDS));
    assert!(matches!(outcome.err(), Some(FetchError::CredentialShape)));
    assert!(stand_in.seen.join().map_err(|_| "stand-in panicked")??.is_empty());
    Ok(())
}


#[test]
fn a_denied_or_redirected_vi_login_is_a_status_error_and_nothing_follows() -> TestResult {
    [STATUS_DENIED, STATUS_FORBIDDEN, STATUS_REDIRECT, STATUS_ERROR]
        .iter()
        .try_for_each(|status| -> TestResult {
            let denied = Reply {
                extra: "location: https://localhost:1/sdk\r\nvmware-api-session-id: vi-should-not-be-used\r\n",
                ..reply(*status, b"{}")
            };
            let Shipped { outcome, seen } = shipped(vec![reply(OK, SERVICE_CONTENT), denied])?;
            assert!(matches!(refusal(outcome)?, FetchError::Status(code) if code == *status));
            assert_eq!(lines(&seen), vec![SERVICE_LINE, LOGIN_LINE]);
            Ok(())
        })
}


#[test]
fn a_missing_repeated_or_ill_shaped_session_header_is_refused_and_logs_nothing_out() -> TestResult {
    let long: &'static str = Box::leak(format!("vmware-api-session-id: {}\r\n", "a".repeat(OVER_MOID)).into_boxed_str());
    let headers: &[&'static str] = &[
        "",
        "vmware-api-session-id: aaa\r\nvmware-api-session-id: bbb\r\n",
        "vmware-api-session-id: aaa\r\nvmware-api-session-id: aaa\r\n",
        "vmware-api-session-id: a/b\r\n",
        "vmware-api-session-id: \r\n",
        "vmware-api-session-id: caf\u{e9}\r\n",
        "set-cookie: vmware-api-session-id=aaa\r\n",
        long,
    ];
    headers.iter().try_for_each(|extra| -> TestResult {
        let Shipped { outcome, seen } = shipped(vec![reply(OK, SERVICE_CONTENT), session_reply(extra)])?;
        let error = refusal(outcome)?;
        assert!(matches!(error, FetchError::SessionShape), "{extra:?} {error:?}");
        assert_eq!(lines(&seen), vec![SERVICE_LINE, LOGIN_LINE], "{extra:?}");
        Ok(())
    })
}


#[test]
fn a_refused_login_body_still_ends_the_session_it_opened() -> TestResult {
    let endless = Reply {
        endless: true,
        extra: "vmware-api-session-id: vi-0f1e2d3c.4b5a_6978-8796\r\n",
        ..reply(OK, b"")
    };
    let oversize = Reply {
        extra: "vmware-api-session-id: vi-0f1e2d3c.4b5a_6978-8796\r\n",
        ..reply(OK, &vec![b' '; OVER_LOGIN_BODY])
    };
    [endless, oversize].into_iter().try_for_each(|answer| -> TestResult {
        let Shipped { outcome, seen } = shipped(vec![reply(OK, SERVICE_CONTENT), answer, reply(NO_CONTENT, b"")])?;
        assert!(matches!(refusal(outcome)?, FetchError::TooLarge { max } if max == MAX_LOGIN_BODY_BYTES));
        assert_eq!(lines(&seen), vec![SERVICE_LINE, LOGIN_LINE, LOGOUT_LINE]);
        assert_eq!(seen.get(TWO).and_then(|entry| entry.credential.as_deref()), Some(VI_ID));
        Ok(())
    })
}


#[test]
fn a_failed_check_logout_is_logged_with_fixed_text_and_names_no_secret() -> TestResult {
    LazyLock::force(&ANCHOR);
    let buffer = Arc::new(Mutex::new(Vec::new()));
    let writer = buffer.clone();
    let guard = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || Capture(writer.clone()))
            .finish(),
    );
    let Shipped { outcome, seen } = shipped_with(
        vec![
            reply(OK, SERVICE_CONTENT),
            vi_login_reply(),
            reply(STATUS_ERROR, b""),
            reply(STATUS_ERROR, b"x"),
        ],
        HOSTILE_PASSWORD,
    )?;
    drop(guard);
    assert!(matches!(refusal(outcome)?, FetchError::Status(code) if code == STATUS_ERROR));
    assert_eq!(seen.len(), FOUR);
    let logged = String::from_utf8(buffer.lock().map_err(|_| "poisoned")?.clone())?;
    assert!(logged.contains("vsphere check logout failed: the server answered status 500"), "{logged}");
    assert!(!logged.contains(VI_ID));
    assert!(!logged.contains(HOSTILE_PASSWORD));
    Ok(())
}


#[test]
fn the_service_refs_and_the_login_work_directly_against_a_given_agent() -> TestResult {
    let stand_in = spawn_stand_in(vec![reply(OK, SERVICE_CONTENT), vi_login_reply(), reply(NO_CONTENT, b"")])?;
    let rigged = rig(&stand_in, "pw")?;
    let agent = build_agent_for(&rigged.settings.ca_file)?;
    let refs = fetch_service_refs(&agent, &format!("{}/", rigged.settings.api_url), Duration::from_secs(WAIT_SECONDS))?;
    assert_eq!(
        refs,
        ServiceRefs {
            root_folder: "group-d1".to_owned(),
            property_collector: "propertyCollector".to_owned(),
            view_manager: "ViewManager".to_owned(),
            authorization_manager: "AuthorizationManager".to_owned(),
            session_manager: "SessionManager".to_owned(),
        }
    );
    let session = vi_login(&agent, &rigged.settings, b"pw", &refs, Duration::from_secs(WAIT_SECONDS))?;
    assert_eq!(session.id.as_str(), VI_ID);
    drop(session);
    let seen = stand_in.seen.join().map_err(|_| "stand-in panicked")??;
    assert_eq!(lines(&seen), vec![SERVICE_LINE, LOGIN_LINE, LOGOUT_LINE]);
    drop(rigged.directory);
    Ok(())
}


fn source_of(name: &str) -> Result<String, Box<dyn Error>> {
    Ok(fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("src").join(name))?)
}


fn function_text<'a>(source: &'a str, name: &str) -> Result<&'a str, Box<dyn Error>> {
    let start = source.find(&format!("pub fn {name}(")).ok_or("function not found")?;
    let tail = source.get(start..).ok_or("bad offset")?;
    Ok(tail.split("\n}\n").next().ok_or("no end")?)
}


#[test]
fn the_service_path_passes_only_the_real_check_and_nothing_else_names_the_check_runners() -> TestResult {
    let fetch = source_of("vsphere_fetch.rs")?;
    assert!(function_text(&fetch, "run_vsphere_fetch")?.contains("run_with_check(settings, vi_privilege_check)"));
    assert!(function_text(&fetch, "fetch_vsphere_inventory")?.contains("fetch_with_check(settings, vi_privilege_check)"));
    let others = fs::read_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("src"))?
        .map(|entry| entry.map(|found| found.path()))
        .collect::<Result<Vec<_>, _>>()?;
    others
        .iter()
        .filter(|path| path.extension().is_some_and(|extension| extension == "rs") && !path.ends_with("vsphere_fetch.rs"))
        .try_for_each(|path| -> TestResult {
            let text = fs::read_to_string(path)?;
            assert!(!text.contains("run_with_check") && !text.contains("fetch_with_check"), "{path:?}");
            Ok(())
        })?;
    Ok(())
}
