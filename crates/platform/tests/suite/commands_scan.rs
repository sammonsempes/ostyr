//! `POST /commands/av_scan`: who may order a scan, what is refused before anything is asked, what is signed, sent and audited, and the pair of its own.
use crate::agents::seen_line;
use crate::binary::{address_of, audit_after, fake_with, guarded_start, refused_with, run_to_end, write_site, CLOSED_PORT, MAX_AUDIT_EVENTS};
use crate::command_approval::{caller_of, totp_code};
use crate::command_confirm::{classed, gate_rows, last_issue, last_reason};
use crate::commands::{answer, audit_text, body_of, code_of, new_script, post, published, site_with_extra, site_with_runtime, Site, HANG_GUARD};
use crate::commands_sensitive::{sensitive_lines, session_for, update_body, FULL};
use crate::commands_site::{
    capture, commands_lines, commands_lines_for, logged, private_text, public_hex, seed_hex, STATUS_BAD_REQUEST, STATUS_CONFLICT, STATUS_CREATED,
    STATUS_FORBIDDEN, STATUS_TIMEOUT, STATUS_TOO_LARGE, STATUS_TOO_MANY, STATUS_UNAUTHORIZED, STATUS_UNAVAILABLE,
};
use crate::deployments_wiring::deploy_lines;
use crate::events::{accept_guarded, bound_port, read_request, respond, write_settings_timed, CLEAN_NAMES, PATIENT_TIMEOUT_MS};
use crate::fixture::{config_in, seed_accounts, ADMINISTRATOR, ANALYST, AUDITOR, COLLECTOR, PASSWORD, PINGER, POLICIER, READER, RESPONDER, UPDATER};
use crate::hearing::{began, heard_ago, hold_next, locked, reads};
use crate::nats_stub::{lock, start_stub};
use crate::shell_open::http;
use crate::types::{ScanWiring, TestError, TestResult};
use agent_command::keys::open_keys_engine;
use agent_command::model::{Action, Command as SignedCommand, KeyClass, Sequences};
use agent_command::verify::{check, open_verifier_with};
use axum::http::StatusCode;
use command_issue::limits::Limits;
use core_api::model::Requirement;
use core_api::routes::route_key;
use core_api::server::new_listener;
use core_audit::log::{append, genesis_log};
use core_config::reload::{reload, ReloadOutcome};
use core_config::types::SettingsMap;
use hunt_packs::events::EventsError;
use platform::agents::{Asked, MILLIS_PER_SECOND, PRESENCE_FRESH_SECONDS};
use platform::commands::{
    append_record, commands_access, commands_document, commands_files_of, now_seconds, open_commands, scan_action, CommandsFiles, CommandsRuntime,
    CommandsState, ScanBody, AV_SCAN_PATH, BODY_LIMIT, SETTING_AV_SCAN_KEY_ID, SETTING_AV_SCAN_SEED_FILE,
};
use platform::error::PlatformError;
use platform::events::SETTING_EVENTS_SETTINGS;
use platform::merge::BASE_START_ONLY;
use platform::model::Module;
use platform::traces::context_of;
use serde_json::{json, Value};
use std::fs;
use std::io::{self, BufReader};
use std::net::TcpListener;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::thread::{spawn, JoinHandle};
use tempfile::tempdir;
use tokio::sync::Semaphore;
use tokio::time::timeout;


pub const SCAN_KEY_ID: &str = "scan-1";


pub const SCAN_SEED_BYTE: u8 = 51;


const SECOND_KEY_ID: &str = "scan-2";


const SECOND_SEED_BYTE: u8 = 52;


const AGENT: &str = "agent1";


const PATH: &str = "/srv/a.bin";


const DRIVE_PATH: &str = r"C:\Users\Public\my file.exe";


const MARKER: &str = "marker-path-7731";


const POOL: usize = 4;


const LIFETIME: u64 = 60;


const CASES_PER_SITE: usize = 20;


/// Said here too, so that a raised limit fails.
const WHOLE_BODY: usize = 1_024;


const LONG_AGENT: usize = 300;


const STATUS_OK: u16 = 200;


const STORE_CODE: u64 = 10_077;


const STORE_STATUS: u64 = 503;


const TWO: usize = 2;


/// The round of the confirmed numbers, then one read for each of the two orders: a settings check and a read each time.
const STORE_CONNECTIONS: usize = 6;


/// The lines of the scan pair; the two scan keys are added to the keys file already written under `dir`.
pub fn scan_setting_lines(dir: &Path) -> Result<String, TestError> {
    let entry = |id: &str, byte: u8| {
        format!(
            "  - id: {id}\n    class: sensitive\n    public_key: {}\n    not_before: 0\n    not_after: 4000000000\n    actions: [av_scan]\n",
            public_hex(byte)
        )
    };
    let keys = dir.join("routine-keys.yaml");
    let listed = fs::read_to_string(&keys)?;
    fs::write(
        &keys,
        format!("{listed}{}{}", entry(SCAN_KEY_ID, SCAN_SEED_BYTE), entry(SECOND_KEY_ID, SECOND_SEED_BYTE)),
    )?;
    private_text(&dir.join("scan.seed"), &format!("{}\n", seed_hex(SCAN_SEED_BYTE)))?;
    private_text(&dir.join("scan2.seed"), &format!("{}\n", seed_hex(SECOND_SEED_BYTE)))?;
    Ok(format!(
        "  {SETTING_AV_SCAN_SEED_FILE}: {}\n  {SETTING_AV_SCAN_KEY_ID}: {SCAN_KEY_ID}\n",
        dir.join("scan.seed").display()
    ))
}


/// The release, policy and scan pairs, and a deploy pair whose key is not listed among them.
fn all_lines(dir: &Path) -> Result<String, TestError> {
    Ok(format!("{}{}", sensitive_lines(dir, FULL)?, scan_setting_lines(dir)?))
}


async fn scan_site() -> Result<Site, TestError> {
    site_with_extra(Limits::default(), POOL, append_record, &all_lines).await
}


fn scan_body(agent: &str, path: &str) -> Value {
    json!({ "agent": agent, "path": path })
}


async fn ordered(site: &Site, body: &Value) -> Result<(u16, Value), TestError> {
    let token = session_for(site, ADMINISTRATOR)?;
    post(site, Some(&token), AV_SCAN_PATH, body.to_string()).await
}


/// What the agent makes of these bytes with this keys file: the command it accepts, or its refusal.
pub fn taken(keys: &Path, bytes: &[u8]) -> Result<SignedCommand, TestError> {
    let log = genesis_log(io::sink());
    let engine = open_keys_engine(
        keys.to_path_buf(),
        Box::new(move |entry| append(&log, entry)),
        context_of("acme", "platform", keys),
    )?;
    let verifier = open_verifier_with(
        AGENT,
        "acme",
        Arc::new(engine),
        (Sequences::default(), false),
        &Arc::default(),
        0,
        Box::new(|_sequences| Ok(())),
    );
    Ok(check(&verifier, bytes, now_seconds())?)
}


/// No number taken, nothing sent, and no statement reached the database.
fn untouched(site: &mut Site) {
    assert_eq!(site.script.counter.load(Ordering::SeqCst), 0);
    assert!(published(site).is_empty());
    assert!(site.fake.statements.try_recv().is_err());
}


#[tokio::test]
async fn an_administrator_orders_a_scan() -> TestResult {
    let site = scan_site().await?;
    for (sequence, path) in [(1, PATH), (TWO, DRIVE_PATH)] {
        let (status, body) = ordered(&site, &scan_body(AGENT, path)).await?;
        assert_eq!((status, body.get("sequence")), (STATUS_CREATED, Some(&json!(sequence))), "{body}");
        let sent = published(&site);
        assert_eq!(sent.len(), sequence);
        let (subject, headers, bytes) = sent.last().ok_or("nothing published")?;
        assert_eq!(subject, "orders.acme.agent1");
        assert!(headers.contains(&format!("Nats-Msg-Id: acme:agent1:sensitive:{sequence}")), "{headers}");
        let command = taken(&site.dir.path().join("routine-keys.yaml"), bytes)?;
        assert_eq!(command.action, Action::AvScan { path: path.to_owned() });
        assert_eq!((command.key_id.as_str(), command.key_class), (SCAN_KEY_ID, KeyClass::Sensitive));
        assert_eq!((command.agent_id.as_str(), command.tenant.as_str()), (AGENT, "acme"));
        assert_eq!(body.get("issued_at"), Some(&json!(command.issued_at)));
        assert_eq!(body.get("expires_at"), Some(&json!(command.issued_at + LIFETIME)));
    }
    Ok(())
}


#[tokio::test]
async fn the_same_body_twice_is_two_orders_with_two_numbers() -> TestResult {
    let site = scan_site().await?;
    let body = scan_body(AGENT, PATH);
    let (first, second) = (ordered(&site, &body).await?, ordered(&site, &body).await?);
    assert_eq!((first.0, second.0), (STATUS_CREATED, STATUS_CREATED));
    assert_eq!((first.1.get("sequence"), second.1.get("sequence")), (Some(&json!(1)), Some(&json!(TWO))));
    assert!(first.1.get("command_id").is_some() && first.1.get("command_id") != second.1.get("command_id"));
    assert_eq!(published(&site).len(), TWO);
    assert_eq!(audit_text(&site)?.matches("\"command.issue\"").count(), TWO);
    Ok(())
}


#[tokio::test]
async fn only_the_scan_right_opens_the_route() -> TestResult {
    let mut site = scan_site().await?;
    let body = scan_body(AGENT, PATH).to_string();
    assert_eq!(post(&site, None, AV_SCAN_PATH, body.clone()).await?.0, STATUS_UNAUTHORIZED);
    for user in [READER, ANALYST, AUDITOR, RESPONDER, UPDATER, POLICIER, PINGER, COLLECTOR] {
        let token = session_for(&site, user)?;
        let (status, json) = post(&site, Some(&token), AV_SCAN_PATH, body.clone()).await?;
        assert_eq!((status, code_of(&json)), (STATUS_FORBIDDEN, "forbidden"), "{user}");
    }
    assert_eq!(reads(&site.hearing), 0);
    untouched(&mut site);
    let access = commands_access();
    let rule = access.get(&route_key("POST", AV_SCAN_PATH)).ok_or("no rule")?;
    assert_eq!(
        (&rule.requirement, rule.sensitive),
        (&Requirement::Permission("command.av_scan".to_owned()), true)
    );
    assert_eq!(ordered(&site, &scan_body(AGENT, PATH)).await?.0, STATUS_CREATED);
    Ok(())
}


/// A body of exactly `bytes` bytes whose path is good.
fn sized(bytes: usize) -> String {
    let bare = scan_body(AGENT, "/").to_string().len();
    scan_body(AGENT, &format!("/{}", "a".repeat(bytes - bare))).to_string()
}


#[tokio::test]
async fn a_bad_scan_body_orders_nothing() -> TestResult {
    let route = || AV_SCAN_PATH.to_owned();
    let mut cases: Vec<(String, String, u16, &str)> = vec![
        (route(), "{".to_owned(), STATUS_BAD_REQUEST, "bad_request"),
        (route(), json!({ "agent": AGENT }).to_string(), STATUS_BAD_REQUEST, "bad_request"),
        (route(), json!({ "path": PATH }).to_string(), STATUS_BAD_REQUEST, "bad_request"),
        (
            route(),
            json!({ "agent_id": AGENT, "path": PATH }).to_string(),
            STATUS_BAD_REQUEST,
            "bad_request",
        ),
        (
            format!("{AV_SCAN_PATH}?tenant=b"),
            scan_body(AGENT, PATH).to_string(),
            STATUS_BAD_REQUEST,
            "bad_request",
        ),
        (route(), sized(WHOLE_BODY + 1), STATUS_TOO_LARGE, "payload_too_large"),
        (
            route(),
            scan_body("x.orders", "bad path").to_string(),
            STATUS_BAD_REQUEST,
            "invalid_agent",
        ),
    ];
    for (key, value) in [
        ("action", "ping"),
        ("tenant", "b"),
        ("request_id", "0123456789abcdef0123456789abcdef"),
        ("ticket", "CHG-1"),
    ] {
        let mut body = scan_body(AGENT, PATH);
        body.as_object_mut().ok_or("not an object")?.insert(key.to_owned(), Value::from(value));
        cases.push((route(), body.to_string(), STATUS_BAD_REQUEST, "bad_request"));
    }
    for agent in ["", "x.orders", "-x", "a/b", "a>", "*", "..", &"a".repeat(LONG_AGENT)] {
        cases.push((route(), scan_body(agent, PATH).to_string(), STATUS_BAD_REQUEST, "invalid_agent"));
    }
    for path in [
        "",
        "srv/a.bin",
        "/srv/../etc/shadow",
        "/srv/./a",
        "/srv//a",
        "/srv/a\nb",
        "/srv/a\0b",
        "/srv/a\u{202e}nib",
        r"\\server\share\a",
        r"\\.\PhysicalDrive0",
        r"\\?\C:\a",
        r"C:\con",
        r"C:a.exe",
    ] {
        cases.push((route(), scan_body(AGENT, path).to_string(), STATUS_BAD_REQUEST, "invalid_payload"));
    }
    for chunk in cases.chunks(CASES_PER_SITE) {
        let mut site = scan_site().await?;
        let token = session_for(&site, ADMINISTRATOR)?;
        for (path, body, status, code) in chunk {
            let (got, json) = post(&site, Some(&token), path, body.clone()).await?;
            assert_eq!((got, code_of(&json)), (*status, *code), "{path} {body}");
            assert_eq!(last_reason(&site)?, *code, "{path} {body}");
        }
        assert_eq!(audit_text(&site)?.matches("\"command.issue\"").count(), chunk.len());
        assert_eq!(reads(&site.hearing), 0);
        untouched(&mut site);
    }
    Ok(())
}


#[tokio::test]
async fn a_body_of_the_whole_limit_is_taken() -> TestResult {
    let site = scan_site().await?;
    let token = session_for(&site, ADMINISTRATOR)?;
    let body = sized(WHOLE_BODY);
    assert_eq!(body.len(), WHOLE_BODY);
    assert_eq!(post(&site, Some(&token), AV_SCAN_PATH, body).await?.0, STATUS_CREATED);
    Ok(())
}


#[tokio::test]
async fn a_scan_without_its_pair_is_not_configured() -> TestResult {
    let bare = |dir: &Path| sensitive_lines(dir, FULL);
    let deploy = |dir: &Path| deploy_lines(dir);
    let id_alone = |dir: &Path| {
        let lines = all_lines(dir)?;
        Ok(lines
            .lines()
            .filter(|line| !line.contains(SETTING_AV_SCAN_SEED_FILE))
            .map(|line| format!("{line}\n"))
            .collect::<String>())
    };
    let wirings: [ScanWiring; TWO + 1] = [bare, deploy, id_alone];
    for wiring in wirings {
        let mut site = site_with_extra(Limits::default(), POOL, append_record, &wiring).await?;
        assert!(site.runtime.av_scan.is_none());
        heard_ago(&site.hearing, AGENT, None);
        let (status, json) = ordered(&site, &scan_body(AGENT, PATH)).await?;
        assert_eq!((status, code_of(&json)), (STATUS_UNAVAILABLE, "not_configured"));
        assert_eq!(last_reason(&site)?, "not_configured");
        assert_eq!(code_of(&ordered(&site, &scan_body(AGENT, "a")).await?.1), "invalid_payload");
        assert_eq!(reads(&site.hearing), 0);
        untouched(&mut site);
    }
    Ok(())
}


#[tokio::test]
async fn a_scan_needs_no_approval_on_a_critical_machine() -> TestResult {
    let site = scan_site().await?;
    classed(&site, "critical")?;
    assert_eq!(ordered(&site, &scan_body(AGENT, PATH)).await?.0, STATUS_CREATED);
    assert_eq!(ordered(&site, &scan_body("unmapped", PATH)).await?.0, STATUS_CREATED);
    assert!(gate_rows(&site).seen.is_empty());
    let bare = site_with_runtime(Limits::default(), POOL, append_record, &all_lines, &|runtime| CommandsRuntime {
        approval: None,
        ..runtime
    })
    .await?;
    assert_eq!(ordered(&bare, &scan_body(AGENT, PATH)).await?.0, STATUS_CREATED);
    Ok(())
}


/// The parameters of the last record of `action`.
fn record_of(site: &Site, action: &str) -> Result<(Value, Value), TestError> {
    let audit = audit_text(site)?;
    let marker = format!("\"{action}\"");
    let line = audit.lines().rfind(|line| line.contains(&marker)).ok_or("no record")?;
    let record: Value = serde_json::from_str(line)?;
    let parameters = record.get("parameters").ok_or("no parameters")?.clone();
    Ok((record, parameters))
}


#[tokio::test]
async fn the_audit_names_the_path_of_the_scan() -> TestResult {
    let site = scan_site().await?;
    let (_status, body) = ordered(&site, &scan_body(AGENT, DRIVE_PATH)).await?;
    let (record, parameters) = record_of(&site, "command.issue")?;
    assert_eq!(
        (record.get("outcome"), record.get("target")),
        (Some(&json!("success")), Some(&json!(AGENT)))
    );
    assert_eq!(record.get("actor_id"), Some(&json!(ADMINISTRATOR)));
    let expires_at = body.get("expires_at").ok_or("no expiry")?.to_string();
    assert_eq!(
        parameters,
        json!({"agent": AGENT, "action": "av_scan", "path": DRIVE_PATH, "sequence": "1", "command_id": body.get("command_id"), "expires_at": expires_at})
    );
    Ok(())
}


#[tokio::test]
async fn a_scan_that_was_not_sent_keeps_its_whole_path_in_the_audit() -> TestResult {
    let site = scan_site().await?;
    let full = json!({"error": {"code": STORE_STATUS, "err_code": STORE_CODE, "description": "maximum messages per subject exceeded"}});
    for (reply, status, code, action) in [
        (full, STATUS_TOO_MANY, "agent_queue_full", "command.publish_failed"),
        (
            json!("not an acknowledgement"),
            STATUS_TIMEOUT,
            "orders_timeout",
            "command.publish_unconfirmed",
        ),
    ] {
        lock(&site.nats.hub).publish_body = Some(reply);
        let (got, body) = ordered(&site, &scan_body(AGENT, PATH)).await?;
        assert_eq!((got, code_of(&body)), (status, code));
        let (record, parameters) = record_of(&site, action)?;
        assert_eq!(record.get("outcome"), Some(&json!("failure")));
        assert_eq!(
            (parameters.get("path"), parameters.get("action")),
            (Some(&json!(PATH)), Some(&json!("av_scan")))
        );
    }
    Ok(())
}


#[tokio::test]
async fn a_refused_path_is_not_in_the_audit() -> TestResult {
    let site = scan_site().await?;
    let (guard, buffer) = capture();
    for path in [
        format!("/srv/{MARKER}/../a"),
        MARKER.to_owned(),
        format!("{MARKER}{}", "a".repeat(BODY_LIMIT)),
    ] {
        let (_status, json) = ordered(&site, &scan_body(AGENT, &path)).await?;
        assert!(!json.to_string().contains(MARKER), "{json}");
    }
    let unknown = json!({"agent": AGENT, "path": PATH, "request_id": MARKER});
    assert!(!ordered(&site, &unknown).await?.1.to_string().contains(MARKER));
    drop(guard);
    let audit = audit_text(&site)?;
    assert_eq!(audit.matches("\"command.issue\"").count(), TWO * TWO);
    assert!(!audit.contains(MARKER) && !logged(&buffer).contains(MARKER), "{audit}");
    heard_ago(&site.hearing, AGENT, None);
    assert_eq!(ordered(&site, &scan_body(AGENT, &format!("/srv/{MARKER}"))).await?.0, STATUS_CONFLICT);
    assert_eq!(last_issue(&site)?.1, json!({"reason": "machine_absent", "action": "av_scan"}));
    Ok(())
}


#[tokio::test]
async fn a_scan_for_an_absent_machine_is_409_and_takes_no_number() -> TestResult {
    let mut site = scan_site().await?;
    for age in [Some(PRESENCE_FRESH_SECONDS + 1), None] {
        heard_ago(&site.hearing, AGENT, age);
        let (status, json) = ordered(&site, &scan_body(AGENT, PATH)).await?;
        assert_eq!((status, code_of(&json)), (STATUS_CONFLICT, "machine_absent"), "{age:?}");
        assert_eq!(last_reason(&site)?, "machine_absent");
    }
    let asked = locked(&site.hearing.asked)
        .iter()
        .map(|(tenant, request, _wait)| (tenant.clone(), request.asked.clone()))
        .collect::<Vec<_>>();
    assert_eq!(asked, vec![("acme".to_owned(), Asked::Named(vec![AGENT.to_owned()])); TWO]);
    let (guard, buffer) = capture();
    *locked(&site.hearing.failure) = Some(EventsError::Unavailable);
    let (status, json) = ordered(&site, &scan_body(AGENT, PATH)).await?;
    drop(guard);
    assert_eq!((status, code_of(&json)), (STATUS_UNAVAILABLE, "presence_unavailable"));
    assert!(
        logged(&buffer).contains("the machine of an order could not be asked for"),
        "{}",
        logged(&buffer)
    );
    assert_eq!(last_reason(&site)?, "presence_unavailable");
    untouched(&mut site);
    *locked(&site.hearing.failure) = None;
    heard_ago(&site.hearing, AGENT, Some(PRESENCE_FRESH_SECONDS));
    let (sent, body) = ordered(&site, &scan_body(AGENT, PATH)).await?;
    assert_eq!((sent, body.get("sequence")), (STATUS_CREATED, Some(&json!(1))));
    Ok(())
}


#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn while_the_machine_of_a_scan_is_asked_for_no_place_of_the_orders_is_held() -> TestResult {
    let site = site_with_extra(Limits::default(), 1, append_record, &all_lines).await?;
    let analyst = session_for(&site, ANALYST)?;
    let token = session_for(&site, ADMINISTRATOR)?;
    let (asked, release) = hold_next(&site.hearing);
    let router = site.router.clone();
    let body = scan_body(AGENT, PATH).to_string();
    let waiting = tokio::spawn(async move {
        crate::fixture::call(&router, "POST", AV_SCAN_PATH, Some(&token), axum::body::Body::from(body))
            .await
            .map(|reply| reply.status())
            .map_err(|error| error.to_string())
    });
    began(asked).await?;
    assert_eq!(post(&site, Some(&analyst), "/commands/ping", body_of(AGENT)).await?.0, STATUS_CREATED);
    release.send(())?;
    assert_eq!(timeout(HANG_GUARD, waiting).await???, StatusCode::CREATED);
    assert_eq!(published(&site).len(), TWO);
    Ok(())
}


#[tokio::test]
async fn a_scan_with_an_ended_key_is_503_by_name_and_takes_no_number() -> TestResult {
    let site = site_with_extra(Limits::default(), POOL, append_record, &|dir| {
        let lines = all_lines(dir)?;
        let keys = dir.join("routine-keys.yaml");
        let ended = fs::read_to_string(&keys)?.replace("not_after: 4000000000\n    actions: [av_scan]", "not_after: 1\n    actions: [av_scan]");
        fs::write(&keys, ended)?;
        Ok(lines)
    })
    .await?;
    let (status, json) = ordered(&site, &scan_body(AGENT, PATH)).await?;
    assert_eq!((status, code_of(&json)), (STATUS_UNAVAILABLE, "signing_key_unusable"));
    assert_eq!(site.script.counter.load(Ordering::SeqCst), 0);
    assert!(published(&site).is_empty());
    Ok(())
}


#[tokio::test]
async fn a_scan_of_a_tenant_no_subject_can_hold_is_refused() -> TestResult {
    let site = scan_site().await?;
    let commands = CommandsState {
        runtime: site.runtime.clone(),
        engine: Arc::clone(&site.engine),
        permits: Arc::new(Semaphore::new(1)),
        agents: None,
    };
    let body = |agent: &str| ScanBody {
        agent: agent.to_owned(),
        path: PATH.to_owned(),
    };
    let code = |tenant: &str, agent: &str| -> Result<Option<&str>, TestError> {
        Ok(scan_action(&caller_of(&site, tenant)?, &commands, &body(agent))
            .err()
            .map(|refusal| refusal.code))
    };
    assert_eq!(code("acme", AGENT)?, None);
    assert_eq!(code("acme", "x.orders")?, Some("invalid_agent"));
    assert_eq!(code("a.b", AGENT)?, Some("command_unavailable"));
    Ok(())
}


#[test]
fn the_document_says_what_a_scan_is_and_that_one_runs_at_a_time() -> TestResult {
    let document = serde_json::to_value(commands_document())?;
    let operation = document
        .get("paths")
        .and_then(|paths| paths.get(AV_SCAN_PATH))
        .and_then(|path| path.get("post"))
        .ok_or("no operation")?;
    let text = operation.get("description").and_then(Value::as_str).ok_or("no description")?;
    for sentence in [
        "a machine runs one scan at a time; an order sent during a scan is refused by the machine: on Linux its outcome is `scan_busy`, \
         on Windows it stays without answer",
        "- Windows: a file, a folder or a drive; Defender scans it and may quarantine or remove what it finds.\n",
        "- Linux: one regular file, and nothing is removed.\n",
        "it takes up to one hour",
        "Read the outcome at `GET /commands/av_scan/{agent}/{sequence}/{issued_at}`",
        "The body holds 1024 bytes at most. They count the JSON, where each `\\` and each `\"` of the path takes two",
        "The path is written whole in the audit log: put no secret in it.",
    ] {
        assert!(text.contains(sentence), "{sentence}: {text}");
    }
    let absent = operation.pointer("/responses/409/description").and_then(Value::as_str).unwrap_or("");
    assert!(absent.contains("`machine_absent`"), "{absent}");
    let properties = document.pointer("/components/schemas/ScanBody/properties").ok_or("no schema")?;
    assert_eq!(
        properties.as_object().map(|fields| fields.keys().cloned().collect::<Vec<_>>()),
        Some(vec!["agent".to_owned(), "path".to_owned()])
    );
    Ok(())
}


#[test]
fn a_scan_seed_needs_the_events_module_and_its_path_is_start_only() -> TestResult {
    let settings: SettingsMap = [
        ("commands.nats_file", "/n"),
        ("commands.keys_file", "/k"),
        ("commands.routine_seed_file", "/s"),
        (SETTING_AV_SCAN_SEED_FILE, "/a"),
    ]
    .into_iter()
    .map(|(key, value)| (key.to_owned(), value.to_owned()))
    .collect();
    let refused = commands_files_of(&settings, &[Module::Commands]).err().ok_or("accepted")?;
    assert_eq!(refused, PlatformError::ScansNeedEvents);
    assert!(refused.to_string().contains(SETTING_AV_SCAN_SEED_FILE) && refused.to_string().contains("events module"));
    assert!(commands_files_of(&settings, &[Module::Commands, Module::Events])?.is_some());
    assert_eq!(BASE_START_ONLY.iter().filter(|key| **key == SETTING_AV_SCAN_SEED_FILE).count(), 1);
    assert!(!BASE_START_ONLY.contains(&SETTING_AV_SCAN_KEY_ID));
    Ok(())
}


#[test]
fn a_scan_seed_without_its_key_id_refuses_the_start_by_name() -> TestResult {
    let dir = tempdir()?;
    let lines = format!("{}{}", commands_lines(dir.path())?, all_lines(dir.path())?);
    let seed_alone: String = lines
        .lines()
        .filter(|line| !line.contains(SETTING_AV_SCAN_KEY_ID))
        .map(|line| format!("{line}\n"))
        .collect();
    let module_file = write_site(dir.path(), CLOSED_PORT, "", "commands, events", &seed_alone)?;
    let files = CommandsFiles {
        nats: dir.path().join("nats.yaml"),
        keys: dir.path().join("routine-keys.yaml"),
        seed: dir.path().join("routine.seed"),
    };
    let refused = open_commands(&files, &module_file, "acme", "platform", &new_listener())
        .err()
        .ok_or("started")?;
    assert!(refused.to_string().contains(SETTING_AV_SCAN_KEY_ID), "{refused}");
    let alone = write_site(
        dir.path(),
        CLOSED_PORT,
        "",
        "commands",
        &lines.replace("commands.release_", "commands.unused_"),
    )?;
    refused_with(&run_to_end(&[&alone])?, "commands.av_scan_seed_file needs the events module")?;
    Ok(())
}


#[tokio::test]
async fn a_scan_seed_of_another_key_is_refused_at_reload_and_the_old_pair_goes_on() -> TestResult {
    let site = scan_site().await?;
    let engine = Arc::clone(&site.runtime.av_scan.as_ref().ok_or("no scan pair")?.engine);
    fs::copy(site.dir.path().join("release.seed"), site.dir.path().join("scan.seed"))?;
    assert!(matches!(reload(&engine), ReloadOutcome::Refused { .. }));
    let audit = audit_text(&site)?;
    let record = audit.lines().rfind(|line| line.contains("config.reload")).ok_or("no record")?;
    assert!(record.contains("\"denied\"") && record.contains(SETTING_AV_SCAN_SEED_FILE), "{record}");
    assert_eq!(ordered(&site, &scan_body(AGENT, PATH)).await?.0, STATUS_CREATED);
    let sent = published(&site);
    let command = taken(&site.dir.path().join("routine-keys.yaml"), &sent.first().ok_or("nothing published")?.2)?;
    assert_eq!(command.key_id, SCAN_KEY_ID);
    let updater = session_for(&site, UPDATER)?;
    let update = post(&site, Some(&updater), "/commands/update", update_body(AGENT).to_string()).await?;
    assert_eq!((update.0, code_of(&update.1)), (STATUS_FORBIDDEN, "approval_required"));
    Ok(())
}


/// A ClickHouse double: the settings check is clean, the machine asked for was heard now, any other read has no row.
fn heartbeats(listener: TcpListener) -> JoinHandle<io::Result<()>> {
    spawn(move || {
        for _connection in 0..STORE_CONNECTIONS {
            let mut stream = accept_guarded(&listener)?;
            let request = read_request(&mut stream)?;
            let now_ms = i64::try_from(now_seconds()).map_err(io::Error::other)? * MILLIS_PER_SECOND;
            let body = if request.contains("`system`.`settings`") {
                format!("{}\n", CLEAN_NAMES.join("\n"))
            } else if request.contains("param_agents=") {
                seen_line(AGENT, now_ms, "1.0.0")
            } else {
                String::new()
            };
            respond(&mut stream, body.as_bytes())?;
        }
        Ok(())
    })
}


#[tokio::test(flavor = "multi_thread")]
async fn the_served_binary_reloads_the_scan_pair_on_sighup_without_a_restart() -> TestResult {
    let script = Arc::new(new_script());
    let (fake, ca_pem) = fake_with(Arc::new(move |sql| answer(&script, sql))).await?;
    let nats = start_stub(None, |_| {})?;
    let (door, port) = bound_port()?;
    let dir = tempdir()?;
    let extra = format!(
        "{}{}  {SETTING_EVENTS_SETTINGS}: {}\n",
        commands_lines_for(dir.path(), nats.port)?,
        scan_setting_lines(dir.path())?,
        write_settings_timed(dir.path(), port, PATIENT_TIMEOUT_MS)?.display()
    );
    let module_file = write_site(dir.path(), fake.port, &ca_pem, "commands, events", &extra)?;
    let config = config_in(&dir)?;
    seed_accounts(&config)?;
    tokio::task::block_in_place(|| -> TestResult {
        let store = heartbeats(door);
        let mut running = guarded_start(&module_file)?;
        let mut reader = BufReader::new(running.child.stdout.take().ok_or("no stdout")?);
        let address = address_of(&mut reader)?;
        let login = json!({"username": ADMINISTRATOR, "password": PASSWORD, "totp_code": totp_code(&config, ADMINISTRATOR)?}).to_string();
        let (logged_in, payload) = http(address, "POST", "/auth/login", None, &login)?;
        assert_eq!(logged_in, STATUS_OK, "{payload}");
        let reply: Value = serde_json::from_str(&payload)?;
        let token = reply.get("token").and_then(Value::as_str).ok_or("no token")?.to_owned();
        let order = |key_id: &str, sent: usize| -> TestResult {
            let (status, body) = http(address, "POST", AV_SCAN_PATH, Some(&token), &scan_body(AGENT, PATH).to_string())?;
            assert_eq!(status, STATUS_CREATED, "{body}");
            let bytes: Vec<Vec<u8>> = lock(&nats.hub).published.iter().map(|message| message.payload.clone()).collect();
            assert_eq!(bytes.len(), sent);
            let command = taken(&dir.path().join("routine-keys.yaml"), bytes.last().ok_or("nothing published")?)?;
            assert_eq!(
                (command.key_id.as_str(), command.action),
                (key_id, Action::AvScan { path: PATH.to_owned() })
            );
            Ok(())
        };
        order(SCAN_KEY_ID, 1)?;
        let pid = running.child.id().to_string();
        let swap = || -> TestResult {
            let text = fs::read_to_string(&module_file)?
                .replace(
                    &format!("{SETTING_AV_SCAN_KEY_ID}: {SCAN_KEY_ID}"),
                    &format!("{SETTING_AV_SCAN_KEY_ID}: {SECOND_KEY_ID}"),
                )
                .replace("scan.seed", "scan2.seed");
            fs::write(&module_file, text)?;
            assert!(Command::new("kill").arg("-HUP").arg(&pid).status()?.success());
            Ok(())
        };
        let audit = audit_after(
            &dir.path().join("audit.log"),
            &public_hex(SECOND_SEED_BYTE),
            HANG_GUARD,
            MAX_AUDIT_EVENTS,
            &swap,
        )?;
        assert!(audit.contains("config.reload"), "{audit}");
        order(SECOND_KEY_ID, TWO)?;
        store.join().map_err(|_panic| "the store double failed")??;
        Ok(())
    })
}
