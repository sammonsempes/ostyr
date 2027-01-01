#![cfg(unix)]


use crate::isolation_common as isolation;
use crate::types;
use agent_channel::blocking::spawn_named;
use agent_channel::model::ExecuteRefusal;
use agent_channel::types::{ExecuteFn, SpawnFn};
use agent_command::model::KeyClass;
use agent_windows::dispatch::{
    admin_execute_fn, admin_queue, collect_status, command_entry, judged_status, last_isolate_text, run_admin_worker, run_order, settle_order,
    AdminEnv, AdminKind, AdminOrder, ADMIN_QUEUE, AGENT_WINDOWS_VERSION, COMMAND_MODULE, MAX_ORDER_POLLS, PING_STATUS, REASON_SETTINGS_INVALID,
    REASON_SETTINGS_REFUSED, REASON_SETTINGS_UNREADABLE, STATUS_FN,
};
use agent_windows::install::hex_text;
use core_audit::log::genesis_log;
use core_audit::model::Outcome;
use core_config::reload::ReloadContext;
use isolation::{dropping_spawn, forbidden_spawn, isolation_env, refusing_spawn};
use serde_json::json;
use std::fs::{self, File, OpenOptions};
use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;
use sys_windows::service_plan::executable_digest;
use sys_windows::types::DirAclError;
use tempfile::tempdir;
use types::TestResult;


const GOOD: &str = "audit_file: audit-log\n";


const FIRST_SEQUENCE: u64 = 7;


const SECOND_SEQUENCE: u64 = 8;


const THIRD_SEQUENCE: u64 = 9;


const CAP_PLUS_ONE: usize = 4_097;


const OVER_THE_CAP: usize = 5_000;


const NONCE_BYTES: usize = 16;


const ISSUED_AT: u64 = 1;


const SENSITIVE_ISSUED_AT: u64 = 1_765_000_123;


const EXPIRES_AT: u64 = 2;


const ZERO_BYTE: u8 = 0;


const TWO_ORDERS: usize = 2;


const SECOND_ORDER: u64 = 2;


fn envelope(sequence: u64) -> serde_json::Value {
    json!({
        "key_id": "k", "key_class": "routine", "agent_id": "pc01", "tenant": "lab",
        "issued_at": ISSUED_AT, "expires_at": EXPIRES_AT, "sequence": sequence, "nonce": vec![ZERO_BYTE; NONCE_BYTES], "action": "Ping",
    })
}


fn sent(execute: &ExecuteFn<'_>, sequence: u64) -> Result<(), Box<dyn std::error::Error>> {
    execute(serde_json::from_value(envelope(sequence))?).map_err(|refused| refused.to_string().into())
}


fn refusal(execute: &ExecuteFn<'_>, sequence: u64) -> Result<ExecuteRefusal, Box<dyn std::error::Error>> {
    execute(serde_json::from_value(envelope(sequence))?)
        .err()
        .ok_or_else(|| "the command was accepted".into())
}


fn context() -> ReloadContext {
    ReloadContext {
        actor_id: COMMAND_MODULE.to_owned(),
        tenant: "lab".to_owned(),
        module: COMMAND_MODULE.to_owned(),
        target: "settings.yaml".to_owned(),
        origin: "reload".to_owned(),
    }
}


fn open_other(path: &Path) -> Result<File, DirAclError> {
    File::open(path.with_file_name("other.yaml")).map_err(|source| DirAclError::Open {
        path: path.to_path_buf(),
        kind: source.kind(),
    })
}


fn open_big(path: &Path) -> Result<File, DirAclError> {
    File::open(path.with_file_name("big.yaml")).map_err(|source| DirAclError::Open {
        path: path.to_path_buf(),
        kind: source.kind(),
    })
}


fn open_directory(path: &Path) -> Result<File, DirAclError> {
    File::open(path.parent().unwrap_or(path)).map_err(|source| DirAclError::Open {
        path: path.to_path_buf(),
        kind: source.kind(),
    })
}


fn open_refused(path: &Path) -> Result<File, DirAclError> {
    Err(DirAclError::Open {
        path: path.to_path_buf(),
        kind: std::io::ErrorKind::PermissionDenied,
    })
}


fn open_plain(path: &Path) -> Result<File, DirAclError> {
    File::open(path).map_err(|source| DirAclError::Open {
        path: path.to_path_buf(),
        kind: source.kind(),
    })
}


struct Logged {
    env: AdminEnv,
    log_path: std::path::PathBuf,
    _root: tempfile::TempDir,
}


fn logged(settings: Option<&str>) -> Result<Logged, Box<dyn std::error::Error>> {
    let root = tempdir()?;
    settings.map_or(Ok(()), |text| fs::write(root.path().join("settings.yaml"), text))?;
    let log_path = root.path().join("channel.log");
    let writer = OpenOptions::new().create(true).append(true).open(&log_path)?;
    Ok(Logged {
        env: AdminEnv {
            state_dir: root.path().to_path_buf(),
            status: judged_status,
            audit: Arc::new(genesis_log(writer)),
            context: context(),
            isolation: isolation_env(root.path())?,
            restart: Arc::new(tokio::sync::Notify::new()),
            last_isolate: tokio::sync::Mutex::new(None),
            outcomes: isolation::sink_at(&root.path().join("spool")),
            terminate: agent_windows::dispatch::TERMINATE_FN,
            policy: isolation::policy_env(root.path()),
            update: isolation::update_env(root.path())?,
            deploy: isolation::deploy_env(root.path()),
        },
        log_path,
        _root: root,
    })
}


#[test]
fn each_executor_queues_its_own_kind_with_the_command_sequence_and_returns_at_once() -> TestResult {
    let (queue, mut orders) = admin_queue();
    let ping = admin_execute_fn(queue.clone(), AdminKind::Ping);
    let status = admin_execute_fn(queue, AdminKind::CollectStatus);
    sent(&ping, FIRST_SEQUENCE)?;
    sent(&status, SECOND_SEQUENCE)?;
    assert_eq!(
        orders.try_recv()?,
        AdminOrder {
            kind: AdminKind::Ping,
            key_class: KeyClass::Routine,
            sequence: FIRST_SEQUENCE,
            issued_at: 1,
        }
    );
    assert_eq!(
        orders.try_recv()?,
        AdminOrder {
            kind: AdminKind::CollectStatus,
            key_class: KeyClass::Routine,
            sequence: SECOND_SEQUENCE,
            issued_at: 1,
        }
    );
    Ok(())
}


#[test]
fn a_sensitive_envelope_reaches_the_queued_order_with_its_class_and_issued_at() -> TestResult {
    let (queue, mut orders) = admin_queue();
    let ping = admin_execute_fn(queue, AdminKind::Ping);
    let command = json!({
        "key_id": "k", "key_class": "sensitive", "agent_id": "pc01", "tenant": "lab",
        "issued_at": SENSITIVE_ISSUED_AT, "expires_at": EXPIRES_AT, "sequence": THIRD_SEQUENCE, "nonce": vec![ZERO_BYTE; NONCE_BYTES], "action": "Ping",
    });
    ping(serde_json::from_value(command)?).map_err(|refused| refused.to_string())?;
    assert_eq!(
        orders.try_recv()?,
        AdminOrder {
            kind: AdminKind::Ping,
            key_class: KeyClass::Sensitive,
            sequence: THIRD_SEQUENCE,
            issued_at: SENSITIVE_ISSUED_AT,
        }
    );
    Ok(())
}


#[test]
fn a_full_or_closed_queue_refuses_the_command_busy() -> TestResult {
    let (queue, orders) = admin_queue();
    let ping = admin_execute_fn(queue, AdminKind::Ping);
    (0..ADMIN_QUEUE).try_for_each(|sequence| sent(&ping, u64::try_from(sequence)?))?;
    assert_eq!(refusal(&ping, FIRST_SEQUENCE)?, ExecuteRefusal::Busy);
    drop(orders);
    assert_eq!(refusal(&ping, FIRST_SEQUENCE)?, ExecuteRefusal::Busy);
    Ok(())
}


#[test]
fn the_status_line_names_the_version_and_the_digest_of_exactly_the_bytes_read() -> TestResult {
    let root = tempdir()?;
    fs::write(root.path().join("settings.yaml"), GOOD)?;
    let other = "audit_file: other-log\npoll_interval_seconds: 11\n";
    fs::write(root.path().join("other.yaml"), other)?;
    let from_path = collect_status(root.path(), open_plain)?;
    let digest = hex_text(&executable_digest(GOOD.as_bytes()));
    assert_eq!(from_path, format!("version={AGENT_WINDOWS_VERSION} settings_sha256={digest}"));
    let from_handle = collect_status(root.path(), open_other)?;
    let other_digest = hex_text(&executable_digest(other.as_bytes()));
    assert!(from_handle.ends_with(&format!("settings_sha256={other_digest}")), "{from_handle}");
    Ok(())
}


#[test]
fn the_digest_is_over_the_raw_bytes_not_the_normalised_text() -> TestResult {
    let root = tempdir()?;
    let crlf = "audit_file: audit-log\r\n";
    fs::write(root.path().join("settings.yaml"), crlf)?;
    let status = collect_status(root.path(), open_plain)?;
    assert!(status.ends_with(&hex_text(&executable_digest(crlf.as_bytes()))), "{status}");
    Ok(())
}


#[test]
fn the_read_has_three_named_refusals_and_never_a_partial_status() -> TestResult {
    let root = tempdir()?;
    fs::write(root.path().join("settings.yaml"), GOOD)?;
    assert_eq!(collect_status(root.path(), open_refused), Err(REASON_SETTINGS_REFUSED));
    assert_eq!(collect_status(root.path(), open_directory), Err(REASON_SETTINGS_UNREADABLE));
    let padded = format!("{GOOD}{}", "\n".repeat(OVER_THE_CAP));
    fs::write(root.path().join("big.yaml"), &padded)?;
    assert_eq!(collect_status(root.path(), open_big), Err(REASON_SETTINGS_INVALID));
    let exact = format!("{GOOD}{}", "\n".repeat(CAP_PLUS_ONE - GOOD.len()));
    fs::write(root.path().join("big.yaml"), &exact)?;
    assert_eq!(collect_status(root.path(), open_big), Err(REASON_SETTINGS_INVALID));
    [
        "audit_file: 'x'\n",
        "audit_file: audit\nbatch: 0\n",
        "audit_file: audit\nunknown_key: 1\n",
        "",
    ]
    .iter()
    .try_for_each(|text| {
        fs::write(root.path().join("big.yaml"), text)?;
        assert_eq!(collect_status(root.path(), open_big), Err(REASON_SETTINGS_INVALID), "{text}");
        Ok::<(), std::io::Error>(())
    })?;
    Ok(())
}


#[test]
fn a_file_of_exactly_the_cap_is_read_whole() -> TestResult {
    let root = tempdir()?;
    let at_cap = format!("{GOOD}{}", "\n".repeat(CAP_PLUS_ONE - 1 - GOOD.len()));
    fs::write(root.path().join("settings.yaml"), &at_cap)?;
    let status = collect_status(root.path(), open_plain)?;
    assert!(status.ends_with(&hex_text(&executable_digest(at_cap.as_bytes()))), "{status}");
    Ok(())
}


#[test]
fn the_judged_read_of_the_platform_names_a_missing_file_refused() -> TestResult {
    let root = tempdir()?;
    assert_eq!(judged_status(root.path()), Err(REASON_SETTINGS_REFUSED));
    fs::write(root.path().join("settings.yaml"), GOOD)?;
    assert!(judged_status(root.path())?.starts_with("version="));
    Ok(())
}


#[tokio::test]
async fn a_ping_is_pong_and_a_status_order_reads_the_settings_on_the_blocking_pool() -> TestResult {
    let made = logged(Some(GOOD))?;
    let ping = run_order(
        &made.env,
        AdminOrder {
            kind: AdminKind::Ping,
            key_class: KeyClass::Routine,
            sequence: 1,
            issued_at: 1,
        },
    )
    .await;
    assert_eq!(ping, Ok(PING_STATUS.to_owned()));
    let status = run_order(
        &made.env,
        AdminOrder {
            kind: AdminKind::CollectStatus,
            key_class: KeyClass::Routine,
            sequence: SECOND_ORDER,
            issued_at: 1,
        },
    )
    .await?;
    assert!(
        status.starts_with("isolation=active range=checked read=ok foreign_sublayers=0 hard_permits=0 callouts=0 last_isolate=none last_isolate_sequence=none version="),
        "{status}"
    );
    assert!(status.ends_with(" remote_desktop=absent"), "{status}");
    Ok(())
}


fn broken_read(_state_dir: &Path) -> Result<String, &'static str> {
    std::panic::resume_unwind(Box::new(ZERO_BYTE))
}


#[tokio::test]
async fn a_status_read_that_does_not_finish_is_a_named_failure() -> TestResult {
    let made = logged(Some(GOOD))?;
    let env = AdminEnv {
        status: broken_read,
        ..made.env
    };
    let outcome = run_order(
        &env,
        AdminOrder {
            kind: AdminKind::CollectStatus,
            key_class: KeyClass::Routine,
            sequence: 1,
            issued_at: 1,
        },
    )
    .await;
    assert_eq!(outcome, Err(REASON_SETTINGS_UNREADABLE));
    Ok(())
}


#[test]
fn the_production_status_read_is_the_judged_one() -> TestResult {
    let root = tempdir()?;
    assert_eq!((STATUS_FN)(root.path()), judged_status(root.path()));
    Ok(())
}


#[test]
fn the_audit_record_holds_fixed_words_the_tenant_and_the_status_line_only() -> TestResult {
    let order = AdminOrder {
        kind: AdminKind::CollectStatus,
        key_class: KeyClass::Routine,
        sequence: FIRST_SEQUENCE,
        issued_at: 1,
    };
    let done = command_entry(&context(), order, &Ok("isolation=unsupported".to_owned()), None);
    assert_eq!(done.action, "command.collect_status");
    assert_eq!(done.target, "sequence 7");
    assert_eq!(done.request_id, "command-collect_status-7");
    assert_eq!(done.module, COMMAND_MODULE);
    assert_eq!(done.tenant, "lab");
    assert_eq!(done.outcome, Outcome::Success);
    assert_eq!(done.justification.as_deref(), Some("isolation=unsupported"));
    assert_eq!(done.parameters.len(), 1);
    assert_eq!(done.parameters.get("result").map(String::as_str), Some("ok"));
    let failed = command_entry(&context(), order, &Err(REASON_SETTINGS_INVALID), None);
    assert_eq!(failed.outcome, Outcome::Failure);
    assert_eq!(failed.justification, None);
    assert_eq!(failed.parameters.get("result").map(String::as_str), Some("failed"));
    assert_eq!(failed.parameters.get("reason").map(String::as_str), Some(REASON_SETTINGS_INVALID));
    Ok(())
}


#[tokio::test]
async fn a_settled_order_is_audited_once_and_a_failing_audit_is_logged_not_fatal() -> TestResult {
    let made = logged(Some(GOOD))?;
    settle_order(
        &made.env,
        AdminOrder {
            kind: AdminKind::Ping,
            key_class: KeyClass::Routine,
            sequence: FIRST_SEQUENCE,
            issued_at: 1,
        },
    )
    .await;
    let text = fs::read_to_string(&made.log_path)?;
    assert_eq!(text.lines().count(), 1, "{text}");
    assert!(
        text.contains("command.ping") && text.contains("sequence 7") && text.contains("pong"),
        "{text}"
    );
    let broken = AdminEnv {
        state_dir: made.env.state_dir.clone(),
        status: judged_status,
        audit: Arc::new(genesis_log(File::open("/dev/null")?)),
        context: context(),
        isolation: isolation_env(&made.env.state_dir)?,
        restart: Arc::new(tokio::sync::Notify::new()),
        last_isolate: tokio::sync::Mutex::new(None),
        outcomes: isolation::sink_at(&made.env.state_dir.join("spool")),
        terminate: agent_windows::dispatch::TERMINATE_FN,
        policy: isolation::policy_env(&made.env.state_dir),
        update: isolation::update_env(&made.env.state_dir)?,
        deploy: isolation::deploy_env(&made.env.state_dir),
    };
    settle_order(
        &broken,
        AdminOrder {
            kind: AdminKind::Ping,
            key_class: KeyClass::Routine,
            sequence: SECOND_SEQUENCE,
            issued_at: 1,
        },
    )
    .await;
    Ok(())
}


#[tokio::test]
async fn the_worker_settles_orders_one_at_a_time_and_counts_them() -> TestResult {
    let made = logged(Some(GOOD))?;
    let (queue, orders) = admin_queue();
    let ping = admin_execute_fn(queue.clone(), AdminKind::Ping);
    let status = admin_execute_fn(queue, AdminKind::CollectStatus);
    sent(&ping, FIRST_SEQUENCE)?;
    sent(&status, SECOND_SEQUENCE)?;
    drop(ping);
    drop(status);
    let settled = run_admin_worker(orders, &made.env, &AtomicBool::new(false), MAX_ORDER_POLLS).await;
    assert_eq!(usize::try_from(settled)?, TWO_ORDERS);
    let text = fs::read_to_string(&made.log_path)?;
    assert_eq!(text.lines().count(), TWO_ORDERS, "{text}");
    assert!(text.contains("command.ping") && text.contains("command.collect_status"), "{text}");
    Ok(())
}


#[tokio::test]
async fn once_the_stop_flag_is_set_queued_orders_are_lost_and_never_audited() -> TestResult {
    let made = logged(Some(GOOD))?;
    let (queue, orders) = admin_queue();
    let ping = admin_execute_fn(queue, AdminKind::Ping);
    sent(&ping, FIRST_SEQUENCE)?;
    drop(ping);
    let settled = run_admin_worker(orders, &made.env, &AtomicBool::new(true), MAX_ORDER_POLLS).await;
    assert_eq!(settled, 0);
    assert_eq!(fs::read_to_string(&made.log_path)?, "");
    Ok(())
}


#[tokio::test]
async fn the_worker_stops_at_its_poll_cap_and_a_failed_order_is_audited_failed() -> TestResult {
    let made = logged(None)?;
    let (queue, orders) = admin_queue();
    let status = admin_execute_fn(queue, AdminKind::CollectStatus);
    sent(&status, FIRST_SEQUENCE)?;
    sent(&status, SECOND_SEQUENCE)?;
    let settled = run_admin_worker(orders, &made.env, &AtomicBool::new(false), 1).await;
    assert_eq!(settled, 1);
    let text = fs::read_to_string(&made.log_path)?;
    assert_eq!(text.lines().count(), 1, "{text}");
    assert!(text.contains("settings_refused") && text.contains("sequence 7"), "{text}");
    Ok(())
}


const RECORDS_OF_AN_ISOLATE: usize = 2;


const ISOLATE_ORDER: AdminOrder = AdminOrder {
    kind: AdminKind::Isolate,
    key_class: KeyClass::Routine,
    sequence: FIRST_SEQUENCE,
    issued_at: 1,
};


fn isolated_site(spawn: SpawnFn) -> Result<Logged, Box<dyn std::error::Error>> {
    let mut made = logged(Some(GOOD))?;
    fs::write(made.env.state_dir.join("command.state"), "")?;
    made.env.isolation.spawn = spawn;
    Ok(made)
}


async fn redial_was_asked(env: &AdminEnv) -> bool {
    tokio::time::timeout(Duration::ZERO, env.restart.notified()).await.is_ok()
}


#[tokio::test]
async fn an_isolate_order_writes_its_started_record_before_the_filters_and_its_outcome_after() -> TestResult {
    let made = isolated_site(spawn_named)?;
    settle_order(&made.env, ISOLATE_ORDER).await;
    let text = fs::read_to_string(&made.log_path)?;
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), RECORDS_OF_AN_ISOLATE, "{text}");
    let started = lines.first().ok_or("no started line")?;
    let outcome = lines.get(1).ok_or("no outcome line")?;
    assert!(
        started.contains("command.isolate.started") && started.contains("sequence 7") && started.contains("command-isolate-7"),
        "{started}"
    );
    assert!(started.contains("started") && !started.contains("filters"), "{started}");
    assert!(
        outcome.contains("\"command.isolate\"") && outcome.contains("command-isolate-7") && outcome.contains("filters_applied"),
        "{outcome}"
    );
    assert!(redial_was_asked(&made.env).await);
    Ok(())
}


#[tokio::test]
async fn a_refused_isolate_order_writes_no_started_record() -> TestResult {
    let made = isolated_site(forbidden_spawn)?;
    fs::remove_file(made.env.state_dir.join("command.state"))?;
    settle_order(&made.env, ISOLATE_ORDER).await;
    let text = fs::read_to_string(&made.log_path)?;
    assert_eq!(text.lines().count(), 1, "{text}");
    assert!(
        text.contains("verifier_state_absent") && !text.contains("started") && !text.contains("filters"),
        "{text}"
    );
    assert_eq!(
        last_isolate_text(&*made.env.last_isolate.lock().await),
        "last_isolate=failed:verifier_state_absent last_isolate_sequence=7"
    );
    Ok(())
}


#[tokio::test]
async fn an_isolate_order_whose_started_record_cannot_be_written_runs_nothing_and_says_so() -> TestResult {
    let mut made = isolated_site(forbidden_spawn)?;
    made.env.audit = Arc::new(genesis_log(File::open("/dev/null")?));
    settle_order(&made.env, ISOLATE_ORDER).await;
    assert_eq!(fs::read_to_string(&made.log_path)?, "");
    assert_eq!(
        last_isolate_text(&*made.env.last_isolate.lock().await),
        "last_isolate=failed:audit_unavailable last_isolate_sequence=7"
    );
    assert!(!redial_was_asked(&made.env).await);
    Ok(())
}


#[tokio::test]
async fn an_apply_thread_that_cannot_start_is_audited_failed_with_no_filters_word() -> TestResult {
    let made = isolated_site(refusing_spawn)?;
    settle_order(&made.env, ISOLATE_ORDER).await;
    let text = fs::read_to_string(&made.log_path)?;
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), RECORDS_OF_AN_ISOLATE, "{text}");
    assert!(lines.first().ok_or("no started line")?.contains("command.isolate.started"), "{text}");
    let outcome = lines.get(1).ok_or("no outcome line")?;
    assert!(
        outcome.contains("worker_unavailable") && outcome.contains("failed") && !outcome.contains("filters"),
        "{outcome}"
    );
    assert!(!redial_was_asked(&made.env).await);
    assert_eq!(
        last_isolate_text(&*made.env.last_isolate.lock().await),
        "last_isolate=failed:worker_unavailable last_isolate_sequence=7"
    );
    Ok(())
}


#[tokio::test]
async fn an_apply_thread_that_is_lost_is_audited_failed_with_unknown_filters() -> TestResult {
    let made = isolated_site(dropping_spawn)?;
    settle_order(&made.env, ISOLATE_ORDER).await;
    let text = fs::read_to_string(&made.log_path)?;
    let outcome = text.lines().nth(1).ok_or("no outcome line")?;
    assert!(
        outcome.contains("worker_lost") && outcome.contains("failed") && outcome.contains("filters_unknown"),
        "{outcome}"
    );
    assert!(!redial_was_asked(&made.env).await);
    Ok(())
}


#[tokio::test]
async fn a_status_read_thread_that_cannot_start_or_is_lost_is_settings_unreadable() -> TestResult {
    let mut made = logged(Some(GOOD))?;
    made.env.isolation.spawn = refusing_spawn;
    let status = AdminOrder {
        kind: AdminKind::CollectStatus,
        key_class: KeyClass::Routine,
        sequence: FIRST_SEQUENCE,
        issued_at: 1,
    };
    assert_eq!(run_order(&made.env, status).await, Err(REASON_SETTINGS_UNREADABLE));
    made.env.isolation.spawn = dropping_spawn;
    assert_eq!(run_order(&made.env, status).await, Err(REASON_SETTINGS_UNREADABLE));
    Ok(())
}


#[tokio::test]
async fn the_bare_isolate_run_has_no_records_of_its_own() -> TestResult {
    let made = isolated_site(spawn_named)?;
    let status = run_order(&made.env, ISOLATE_ORDER).await?;
    assert!(status.starts_with("isolated isolation=active"), "{status}");
    assert_eq!(fs::read_to_string(&made.log_path)?, "");
    Ok(())
}
