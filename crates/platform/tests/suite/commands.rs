use crate::commands_site::{
    capture, commands_lines, keys_text, logged, private_text, seed_hex, ROUTINE_ACTIONS, ROUTINE_KEY_ID, ROUTINE_SEED_BYTE, SECOND_SEQUENCE,
    STATUS_BAD_REQUEST, STATUS_CONFLICT, STATUS_CREATED, STATUS_FORBIDDEN, STATUS_TOO_LARGE, STATUS_TOO_MANY, STATUS_UNAUTHORIZED,
    STATUS_UNAVAILABLE,
};
use crate::fixture::{body_json, call, config_in, login, module_text, seed_accounts, ANALYST, AUDITOR, COLLECTOR, PINGER, READER, RESPONDER};
use crate::types::{TestError, TestResult};
use axum::body::Body;
use axum::Router;
use command_issue::limits::Limits;
use command_issue::sequence::{ALLOCATE_SQL, COUNT_SQL, LOCK_SQL, ROW_SQL};
use core_api::routes::build_router;
use core_api::server::new_listener;
use core_api::state::build_state_from_files;
use core_api::types::{SharedListener, SharedState};
use core_audit::model::{NewEntry, Outcome};
use core_auth::rbac::{builtin_catalog, permission_set};
use core_config::reload::{current_config, reload, ReloadOutcome};
use pg_fake::certs::{loopback, make_pki};
use pg_fake::fake::{self, int8_cell, Fake, Mode, Reply, INT8_OID, TEXT_OID};
use platform::commands::{append_record, open_commands, CommandsFiles, CommandsRuntime};
use platform::merge::{module_parts, Runtimes, ACTOR};
use platform::model::Module;
use platform::types::{AppendFn, Permits};
use rcgen::SanType;
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use tempfile::{tempdir, TempDir};
use tokio::sync::Semaphore;


const PG_PASSWORD: &str = "p";


const PING: &str = "/commands/ping";


const COLLECT: &str = "/commands/collect_status";


const OTHER_SEED_BYTE: u8 = 9;


const BAD_REQUEST_CASES: usize = 8;


const REPEATED_RELOADS: usize = 3;


const UUID_TEXT_LENGTH: usize = 36;


const SMALL_QUEUE: usize = 2;


const SMALL_GAP: u64 = 1;


const FAIL_CODE: &str = "XX000";


const BIG_BODY: usize = 2_048;


const POOL: usize = 4;


const VIEW_FIELDS: usize = 4;


const LONG_AGENT: usize = 200;


const ROW_COLUMNS: usize = 2;


const TWO_RECORDS: usize = 2;


const THIRD_POSITION: usize = 2;


pub struct Script {
    pub row: Mutex<Option<(i64, i64)>>,
    pub count: AtomicI64,
    pub counter: AtomicI64,
    pub failing: Mutex<Option<&'static str>>,
}


pub struct Site {
    pub router: Router,
    pub dir: TempDir,
    pub runtime: CommandsRuntime,
    pub script: Arc<Script>,
    pub listener: SharedListener,
    pub module_file: PathBuf,
    pub audit_log: PathBuf,
    pub _fake: Fake,
}


fn locked<Value>(mutex: &Mutex<Value>) -> std::sync::MutexGuard<'_, Value> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}


fn rows_of(columns: usize, cells: Vec<i64>, parameters: Vec<i32>) -> Reply {
    Reply::Typed {
        parameters,
        columns: vec![INT8_OID; columns],
        rows: if cells.is_empty() {
            vec![]
        } else {
            vec![cells.into_iter().map(int8_cell).collect()]
        },
    }
}


fn answer(script: &Script, sql: &str) -> Reply {
    let failure = *locked(&script.failing);
    if failure.is_some_and(|needle| sql.contains(needle)) {
        Reply::Error(FAIL_CODE)
    } else if sql.contains(LOCK_SQL) {
        Reply::Done
    } else if sql.contains(ROW_SQL) {
        let row = *locked(&script.row);
        rows_of(
            ROW_COLUMNS,
            row.map_or(vec![], |(last, confirmed)| vec![last, confirmed]),
            vec![TEXT_OID, TEXT_OID],
        )
    } else if sql.contains(COUNT_SQL) {
        rows_of(1, vec![script.count.load(Ordering::SeqCst)], vec![TEXT_OID])
    } else if sql.contains(ALLOCATE_SQL) {
        let last = script.counter.fetch_add(1, Ordering::SeqCst) + 1;
        let confirmed = locked(&script.row).map_or(0, |(_, confirmed)| confirmed);
        *locked(&script.row) = Some((last, confirmed));
        rows_of(1, vec![last], vec![TEXT_OID, TEXT_OID, INT8_OID])
    } else {
        Reply::Done
    }
}


pub fn module_text_of(dir: &Path) -> Result<String, TestError> {
    Ok(format!("{}{}", module_text("commands", &dir.join("pg.yaml")), commands_lines(dir)?))
}


pub async fn site_with(limits: Limits, pool: usize) -> Result<Site, TestError> {
    site_with_append(limits, pool, append_record).await
}


pub async fn site_with_append(limits: Limits, pool: usize, append: AppendFn) -> Result<Site, TestError> {
    let script = Arc::new(Script {
        row: Mutex::new(None),
        count: AtomicI64::new(0),
        counter: AtomicI64::new(0),
        failing: Mutex::new(None),
    });
    let handler_script = Arc::clone(&script);
    let pki = make_pki(SanType::IpAddress(loopback()))?;
    let fake = fake::start(Mode::Tls(pki.server), PG_PASSWORD, Arc::new(move |sql| answer(&handler_script, sql))).await?;
    let dir = tempdir()?;
    let config = config_in(&dir)?;
    seed_accounts(&config)?;
    private_text(&dir.path().join("pg.pass"), PG_PASSWORD)?;
    fs::write(dir.path().join("ca.pem"), &pki.ca_pem)?;
    fs::write(
        dir.path().join("pg.yaml"),
        format!(
            "host: 127.0.0.1\nport: {}\ndatabase: ostyr\nuser: ostyr\npassword_file: {}\nca_file: {}\n",
            fake.port,
            dir.path().join("pg.pass").display(),
            dir.path().join("ca.pem").display()
        ),
    )?;
    let module_file = dir.path().join("platform.yaml");
    fs::write(&module_file, module_text_of(dir.path())?)?;
    let listener = new_listener();
    let (opened, _pg) = alerts::settings::open_pg_engine_as(&module_file, listener.clone(), ACTOR)?;
    let files = CommandsFiles {
        dir: dir.path().join("commands"),
        keys: dir.path().join("routine-keys.yaml"),
        seed: dir.path().join("routine.seed"),
    };
    let first = open_commands(&files, &module_file, "acme", "platform", &listener)?;
    let runtime = CommandsRuntime { limits, append, ..first };
    let permits: Permits = vec![(Module::Commands, Arc::new(Semaphore::new(pool)))];
    let (extra, access, documents) = module_parts(
        &[Module::Commands],
        &Arc::new(opened),
        &permits,
        Runtimes {
            commands: Some(&runtime),
            ..Runtimes::default()
        },
    )?;
    let state: SharedState = Arc::new(build_state_from_files(&config, access, documents)?);
    let mut catalog = builtin_catalog();
    catalog.insert(PINGER.to_owned(), permission_set(&["command.ping"]));
    catalog.insert(COLLECTOR.to_owned(), permission_set(&["command.collect_status"]));
    state.catalog.store(Arc::new(catalog));
    listener.state.get_or_init(|| state.clone());
    let router = build_router(state, extra);
    Ok(Site {
        router,
        dir,
        runtime,
        script,
        listener,
        module_file,
        audit_log: config.audit_log,
        _fake: fake,
    })
}


pub async fn site() -> Result<Site, TestError> {
    site_with(Limits::default(), POOL).await
}


pub async fn post(site: &Site, token: Option<&str>, path: &str, body: String) -> Result<(u16, Value), TestError> {
    let response = call(&site.router, "POST", path, token, Body::from(body)).await?;
    let status = response.status().as_u16();
    let json = body_json(response).await?;
    Ok((status, json))
}


pub fn body_of(agent: &str) -> String {
    json!({ "agent_id": agent }).to_string()
}


pub fn audit_text(site: &Site) -> Result<String, TestError> {
    Ok(fs::read_to_string(&site.audit_log)?)
}


pub fn agent_names(site: &Site, agent: &str) -> Result<Vec<String>, TestError> {
    let mut names = fs::read_dir(site.dir.path().join("commands").join(format!("acme@{agent}")))?
        .map(|entry| entry.map(|found| found.file_name().to_string_lossy().into_owned()))
        .collect::<Result<Vec<_>, _>>()?;
    names.sort();
    Ok(names)
}


pub fn code_of(json: &Value) -> &str {
    json.pointer("/error/code").and_then(Value::as_str).unwrap_or("")
}


#[tokio::test]
async fn two_issues_are_201_with_distinct_sequences_files_and_audit_records() -> TestResult {
    let site = site().await?;
    let token = login(&site.router, ANALYST).await?;
    let (first_status, first) = post(&site, Some(&token), PING, body_of("agent1")).await?;
    let (second_status, second) = post(&site, Some(&token), COLLECT, body_of("agent1")).await?;
    assert_eq!((first_status, second_status), (STATUS_CREATED, STATUS_CREATED));
    assert_eq!(first.get("sequence"), Some(&json!(1)));
    assert_eq!(second.get("sequence"), Some(&json!(SECOND_SEQUENCE)));
    assert_eq!(first.as_object().map(|object| object.len()), Some(VIEW_FIELDS));
    let issued_at = first.get("issued_at").and_then(Value::as_u64).ok_or("no issued_at")?;
    assert_eq!(
        first.get("expires_at").and_then(Value::as_u64),
        Some(issued_at + command_issue::limits::LIFETIME_SECONDS)
    );
    assert_eq!(agent_names(&site, "agent1")?.len(), TWO_RECORDS);
    let audit = audit_text(&site)?;
    assert_eq!(audit.matches("\"command.issue\"").count(), TWO_RECORDS, "{audit}");
    assert!(audit.contains("collect_status") && audit.contains("\"success\""));
    assert!(!audit.contains(&seed_hex(ROUTINE_SEED_BYTE)));
    Ok(())
}


#[tokio::test]
async fn the_role_matrix_admits_analyst_and_responder_and_refuses_the_others() -> TestResult {
    let site = site().await?;
    for path in [PING, COLLECT] {
        let none = post(&site, None, path, body_of("agent1")).await?;
        assert_eq!(none.0, STATUS_UNAUTHORIZED);
        for (user, expected) in [
            (READER, STATUS_FORBIDDEN),
            (AUDITOR, STATUS_FORBIDDEN),
            (RESPONDER, STATUS_CREATED),
            (ANALYST, STATUS_CREATED),
        ] {
            let token = login(&site.router, user).await?;
            let (status, _) = post(&site, Some(&token), path, body_of("agent1")).await?;
            assert_eq!(status, expected, "{user} {path}");
        }
    }
    Ok(())
}


#[tokio::test]
async fn each_action_route_needs_its_own_permission() -> TestResult {
    let site = site().await?;
    let pinger = login(&site.router, PINGER).await?;
    let collector = login(&site.router, COLLECTOR).await?;
    assert_eq!(post(&site, Some(&pinger), COLLECT, body_of("agent1")).await?.0, STATUS_FORBIDDEN);
    assert_eq!(post(&site, Some(&collector), PING, body_of("agent1")).await?.0, STATUS_FORBIDDEN);
    assert!(agent_names(&site, "agent1").is_err());
    assert_eq!(post(&site, Some(&pinger), PING, body_of("agent1")).await?.0, STATUS_CREATED);
    assert_eq!(post(&site, Some(&collector), COLLECT, body_of("agent1")).await?.0, STATUS_CREATED);
    assert_eq!(agent_names(&site, "agent1")?.len(), TWO_RECORDS);
    Ok(())
}


#[tokio::test]
async fn every_malformed_request_is_a_fixed_refusal_audited_denied() -> TestResult {
    let site = site().await?;
    let token = login(&site.router, ANALYST).await?;
    let long_agent = "a".repeat(LONG_AGENT);
    let ping_query = format!("{PING}?x=1");
    let ping_empty_query = format!("{PING}?");
    let cases: Vec<(String, String, u16, &str)> = vec![
        (ping_query, body_of("agent1"), STATUS_BAD_REQUEST, "bad_request"),
        (ping_empty_query, body_of("agent1"), STATUS_BAD_REQUEST, "bad_request"),
        (PING.to_owned(), "{".to_owned(), STATUS_BAD_REQUEST, "bad_request"),
        (
            PING.to_owned(),
            json!({"agent_id": "agent1", "tenant": "b"}).to_string(),
            STATUS_BAD_REQUEST,
            "bad_request",
        ),
        (
            PING.to_owned(),
            json!({"agent_id": "agent1", "action": "ping"}).to_string(),
            STATUS_BAD_REQUEST,
            "bad_request",
        ),
        (
            COLLECT.to_owned(),
            json!({"agent_id": "agent1", "action": "isolate"}).to_string(),
            STATUS_BAD_REQUEST,
            "bad_request",
        ),
        (PING.to_owned(), json!({"action": "kill"}).to_string(), STATUS_BAD_REQUEST, "bad_request"),
        (PING.to_owned(), json!({}).to_string(), STATUS_BAD_REQUEST, "bad_request"),
        (PING.to_owned(), body_of("a/b"), STATUS_BAD_REQUEST, "invalid_agent"),
        (PING.to_owned(), body_of(".."), STATUS_BAD_REQUEST, "invalid_agent"),
        (COLLECT.to_owned(), body_of("-x"), STATUS_BAD_REQUEST, "invalid_agent"),
        (PING.to_owned(), body_of("a@b"), STATUS_BAD_REQUEST, "invalid_agent"),
        (PING.to_owned(), body_of("a\u{0}b"), STATUS_BAD_REQUEST, "invalid_agent"),
        (PING.to_owned(), body_of(&long_agent), STATUS_BAD_REQUEST, "invalid_agent"),
        (PING.to_owned(), "x".repeat(BIG_BODY), STATUS_TOO_LARGE, "payload_too_large"),
        ("/commands".to_owned(), body_of("agent1"), STATUS_FORBIDDEN, "forbidden"),
    ];
    for (path, body, status, code) in cases {
        let (got, json) = post(&site, Some(&token), &path, body.clone()).await?;
        assert_eq!((got, code_of(&json)), (status, code), "{path} {body}");
    }
    let entries = fs::read_dir(site.dir.path().join("commands"))?.collect::<Result<Vec<_>, _>>()?;
    assert_eq!(entries.len(), 1);
    let audit = audit_text(&site)?;
    assert!(audit.contains("\"denied\"") && audit.contains("invalid_agent") && audit.contains("<invalid>"));
    assert_eq!(audit.matches("\"bad_request\"").count(), BAD_REQUEST_CASES, "{audit}");
    assert_eq!(audit.matches("\"payload_too_large\"").count(), 1, "{audit}");
    assert!(!audit.contains("xxxx"));
    Ok(())
}


#[tokio::test]
async fn the_queue_the_gap_and_the_agent_limit_refuse_with_their_own_status() -> TestResult {
    let limits = Limits {
        max_queue_files: SMALL_QUEUE,
        ..Limits::default()
    };
    let queue = site_with(limits, POOL).await?;
    let token = login(&queue.router, ANALYST).await?;
    let codes = [
        post(&queue, Some(&token), PING, body_of("agent1")).await?,
        post(&queue, Some(&token), PING, body_of("agent1")).await?,
        post(&queue, Some(&token), PING, body_of("agent1")).await?,
    ];
    assert_eq!(
        codes.iter().map(|(status, _)| *status).collect::<Vec<_>>(),
        vec![STATUS_CREATED, STATUS_CREATED, STATUS_TOO_MANY]
    );
    assert_eq!(code_of(&codes[THIRD_POSITION].1), "agent_queue_full");
    let gap = site_with(
        Limits {
            max_unconfirmed: SMALL_GAP,
            ..Limits::default()
        },
        POOL,
    )
    .await?;
    let gap_token = login(&gap.router, ANALYST).await?;
    assert_eq!(post(&gap, Some(&gap_token), PING, body_of("agent1")).await?.0, STATUS_CREATED);
    let refused = post(&gap, Some(&gap_token), PING, body_of("agent1")).await?;
    assert_eq!((refused.0, code_of(&refused.1)), (STATUS_CONFLICT, "sequence_gap"));
    let crowded = site_with(
        Limits {
            max_agents: 0,
            ..Limits::default()
        },
        POOL,
    )
    .await?;
    let crowded_token = login(&crowded.router, ANALYST).await?;
    let full = post(&crowded, Some(&crowded_token), PING, body_of("agent1")).await?;
    assert_eq!((full.0, code_of(&full.1)), (STATUS_CONFLICT, "agent_limit"));
    Ok(())
}


#[tokio::test]
async fn a_foreign_entry_in_the_agent_directory_is_409_and_left_alone() -> TestResult {
    let site = site().await?;
    let token = login(&site.router, ANALYST).await?;
    assert_eq!(post(&site, Some(&token), PING, body_of("agent1")).await?.0, STATUS_CREATED);
    let directory = site.dir.path().join("commands").join("acme@agent1");
    std::os::unix::fs::symlink("elsewhere", directory.join("link"))?;
    let refused = post(&site, Some(&token), PING, body_of("agent1")).await?;
    assert_eq!((refused.0, code_of(&refused.1)), (STATUS_CONFLICT, "agent_queue_invalid"));
    assert!(directory.join("link").symlink_metadata().is_ok());
    Ok(())
}


#[tokio::test]
async fn a_keys_reload_that_unscopes_the_key_makes_the_issue_503_and_burns_nothing() -> TestResult {
    let site = site().await?;
    let token = login(&site.router, ANALYST).await?;
    fs::write(
        site.dir.path().join("routine-keys.yaml"),
        keys_text(ROUTINE_KEY_ID, ROUTINE_SEED_BYTE, "[ping]"),
    )?;
    assert!(matches!(reload(&site.runtime.keys), ReloadOutcome::Applied { .. }));
    let refused = post(&site, Some(&token), PING, body_of("agent1")).await?;
    assert_eq!((refused.0, code_of(&refused.1)), (STATUS_UNAVAILABLE, "signing_key_unusable"));
    assert_eq!(site.script.counter.load(Ordering::SeqCst), 0);
    Ok(())
}


#[tokio::test]
async fn a_valid_reload_swaps_the_pair_and_a_bad_one_keeps_the_old_pair_audited() -> TestResult {
    let site = site().await?;
    let token = login(&site.router, ANALYST).await?;
    let before = current_config(&site.runtime.pair);
    assert_eq!(post(&site, Some(&token), PING, body_of("agent1")).await?.0, STATUS_CREATED);
    let first_name = agent_names(&site, "agent1")?.into_iter().next().ok_or("no file")?;
    let first_bytes = fs::read(site.dir.path().join("commands").join("acme@agent1").join(&first_name))?;
    assert!(first_bytes
        .windows(ROUTINE_KEY_ID.len())
        .any(|window| window == ROUTINE_KEY_ID.as_bytes()));
    let keys_both = format!(
        "{}{}",
        keys_text(ROUTINE_KEY_ID, ROUTINE_SEED_BYTE, ROUTINE_ACTIONS),
        keys_text("routine-2", OTHER_SEED_BYTE, ROUTINE_ACTIONS).replacen("keys:\n", "", 1)
    );
    fs::write(site.dir.path().join("routine-keys.yaml"), keys_both)?;
    private_text(&site.dir.path().join("other.seed"), &seed_hex(OTHER_SEED_BYTE))?;
    let original = fs::read_to_string(&site.module_file)?;
    let swapped = original
        .replace("routine.seed", "other.seed")
        .replace(&format!("commands.key_id: {ROUTINE_KEY_ID}"), "commands.key_id: routine-2");
    fs::write(&site.module_file, &swapped)?;
    assert!(matches!(reload(&site.runtime.keys), ReloadOutcome::Applied { .. }));
    assert!(matches!(reload(&site.runtime.pair), ReloadOutcome::Applied { .. }));
    let after = current_config(&site.runtime.pair);
    assert_eq!((before.key_id.as_str(), after.key_id.as_str()), (ROUTINE_KEY_ID, "routine-2"));
    assert_eq!(post(&site, Some(&token), PING, body_of("agent1")).await?.0, STATUS_CREATED);
    let name = agent_names(&site, "agent1")?.into_iter().last().ok_or("no file")?;
    assert_ne!(name, first_name);
    let bytes = fs::read(site.dir.path().join("commands").join("acme@agent1").join(name))?;
    let contains = |needle: &str| bytes.windows(needle.len()).any(|window| window == needle.as_bytes());
    assert!(contains("routine-2") && !contains(ROUTINE_KEY_ID));
    fs::write(&site.module_file, swapped.replace("routine-2", "routine-9"))?;
    assert!(matches!(reload(&site.runtime.pair), ReloadOutcome::Refused { .. }));
    assert_eq!(current_config(&site.runtime.pair).key_id, "routine-2");
    let audit = audit_text(&site)?;
    assert!(audit.contains("config.reload") && audit.contains("\"denied\""), "{audit}");
    let reloads: Vec<serde_json::Value> = audit
        .lines()
        .map(serde_json::from_str::<serde_json::Value>)
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .filter(|record| record.get("action").and_then(serde_json::Value::as_str) == Some("config.reload"))
        .collect();
    let reload_ids: std::collections::BTreeSet<&str> = reloads
        .iter()
        .filter_map(|record| record.get("request_id").and_then(serde_json::Value::as_str))
        .collect();
    assert!(reload_ids.len() >= REPEATED_RELOADS, "{reload_ids:?}");
    assert!(
        reload_ids.iter().all(|id| id.len() == UUID_TEXT_LENGTH && !id.starts_with("reload-")),
        "{reload_ids:?}"
    );
    assert!(reloads.iter().all(|record| record.pointer("/parameters/origin").is_some()), "{reloads:?}");
    assert!(!audit.contains(&seed_hex(OTHER_SEED_BYTE)) && !audit.contains(&seed_hex(ROUTINE_SEED_BYTE)));
    assert!(site.listener.state.get().is_some());
    Ok(())
}


#[tokio::test]
async fn a_failed_commit_is_audited_as_a_failure_and_the_file_is_retracted() -> TestResult {
    let site = site().await?;
    let token = login(&site.router, ANALYST).await?;
    *locked(&site.script.failing) = Some("COMMIT");
    let refused = post(&site, Some(&token), PING, body_of("agent1")).await?;
    assert_eq!((refused.0, code_of(&refused.1)), (STATUS_UNAVAILABLE, "command_unavailable"));
    assert!(agent_names(&site, "agent1")?.is_empty());
    let audit = audit_text(&site)?;
    assert_eq!(audit.matches("\"command.issue\"").count(), TWO_RECORDS, "{audit}");
    assert!(audit.contains("\"failure\"") && audit.contains("publish_failed"));
    Ok(())
}


#[tokio::test]
async fn a_full_connection_pool_is_429_and_audited_denied() -> TestResult {
    let site = site_with(Limits::default(), 0).await?;
    let token = login(&site.router, ANALYST).await?;
    let (status, json) = post(&site, Some(&token), PING, body_of("agent1")).await?;
    assert_eq!((status, code_of(&json)), (STATUS_TOO_MANY, "too_many_requests"));
    assert!(audit_text(&site)?.contains("too_many_requests"));
    Ok(())
}


#[tokio::test]
async fn a_database_that_fails_the_first_statement_is_503() -> TestResult {
    let site = site().await?;
    let token = login(&site.router, ANALYST).await?;
    *locked(&site.script.failing) = Some("BEGIN");
    let (status, json) = post(&site, Some(&token), PING, body_of("agent1")).await?;
    assert_eq!((status, code_of(&json)), (STATUS_UNAVAILABLE, "command_unavailable"));
    Ok(())
}


#[tokio::test]
async fn the_openapi_document_lists_both_routes() -> TestResult {
    let site = site().await?;
    let site_document_token = login(&site.router, ANALYST).await?;
    let response = call(&site.router, "GET", "/openapi.json", Some(&site_document_token), Body::empty()).await?;
    let json = body_json(response).await?;
    assert!(
        json.pointer("/paths/~1commands~1ping/post").is_some() && json.pointer("/paths/~1commands~1collect_status/post").is_some(),
        "{json}"
    );
    assert!(json.pointer("/paths/~1commands").is_none());
    Ok(())
}


fn fail_denied(app: &SharedState, entry: NewEntry) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    if matches!(entry.outcome, Outcome::Denied) {
        Err("append refused".into())
    } else {
        append_record(app, entry)
    }
}


fn fail_failure(app: &SharedState, entry: NewEntry) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    if matches!(entry.outcome, Outcome::Failure) {
        Err("append refused".into())
    } else {
        append_record(app, entry)
    }
}


fn fail_success(app: &SharedState, entry: NewEntry) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    if matches!(entry.outcome, Outcome::Success) {
        Err("append refused".into())
    } else {
        append_record(app, entry)
    }
}


#[tokio::test]
async fn a_failing_denial_append_is_logged_and_the_refusal_still_answers() -> TestResult {
    let site = site_with_append(Limits::default(), POOL, fail_denied).await?;
    let token = login(&site.router, ANALYST).await?;
    let (guard, buffer) = capture();
    let (status, json) = post(&site, Some(&token), PING, body_of("a/b")).await?;
    drop(guard);
    assert_eq!((status, code_of(&json)), (STATUS_BAD_REQUEST, "invalid_agent"));
    assert!(logged(&buffer).contains("command denial audit failed"));
    assert!(!audit_text(&site)?.contains("invalid_agent"));
    Ok(())
}


#[tokio::test]
async fn a_failing_failure_append_is_logged_and_the_file_is_still_retracted() -> TestResult {
    let site = site_with_append(Limits::default(), POOL, fail_failure).await?;
    let token = login(&site.router, ANALYST).await?;
    *locked(&site.script.failing) = Some("COMMIT");
    let (guard, buffer) = capture();
    let (status, json) = post(&site, Some(&token), PING, body_of("agent1")).await?;
    drop(guard);
    assert_eq!((status, code_of(&json)), (STATUS_UNAVAILABLE, "command_unavailable"));
    let text = logged(&buffer);
    assert!(
        text.contains("command failure audit failed") && text.contains("command issue refused"),
        "{text}"
    );
    assert!(agent_names(&site, "agent1")?.is_empty());
    Ok(())
}


#[tokio::test]
async fn a_failing_issue_append_refuses_before_the_publish_and_is_audited_denied() -> TestResult {
    let site = site_with_append(Limits::default(), POOL, fail_success).await?;
    let token = login(&site.router, ANALYST).await?;
    let (status, json) = post(&site, Some(&token), PING, body_of("agent1")).await?;
    assert_eq!((status, code_of(&json)), (STATUS_UNAVAILABLE, "command_unavailable"));
    assert!(agent_names(&site, "agent1")?.is_empty());
    let audit = audit_text(&site)?;
    assert!(audit.contains("\"denied\"") && audit.contains("command_unavailable"));
    Ok(())
}
