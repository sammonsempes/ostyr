use crate::isolation::{exit, fake_absent, fake_denied, fake_nft, v4_settings};
use crate::support::scoped_logging;
use crate::types::{AuditRow, AuditSeen, TestResult};
use agent_channel::app::shared_log_audit;
use agent_channel::model::ExecuteRefusal;
use agent_command::model::{Action, Command, KeyClass, PackageManager, BOOT_ID_LENGTH, NONCE_LENGTH};
use agent_linux::av_scan::AvScanEnv;
use agent_linux::cursor::open_state_dir;
use agent_linux::deploy_slot::{production_deploy_env, DeployEnv, DeployOrder, DeployProgress, DeployTarget};
use agent_linux::dispatch::{
    admin_execute_fn, admin_queue, channel_listed, command_entry, command_kind, endpoint_socket, kind_name, note_lost_outcome, order_of,
    outcome_result, outcome_sink, publish_outcome, queue_order, read_settings, reason_of, run_admin_worker, run_order, run_with_admin, ticket_of,
    until_end, AdminEnv, AdminKind, AdminOrder, ADMIN_QUEUE,
};
use agent_linux::error::IsolationError;
use agent_linux::kill::{production_kill_env, read_self_cgroup_file, KillEnv, INVALID_PID};
use agent_linux::model::{EndReason, Endpoint, IsolationSettings, OutcomeSink, SourceSettings, StateDir};
use agent_linux::nft::run_nft_deadline;
use agent_linux::quarantine::{production_quarantine_env, QuarantineEnv, QuarantineTarget};
use agent_linux::reboot::{production_reboot_env, RebootEnv};
use agent_linux::restore::RestoreTarget;
use agent_linux::stop::{end_reason_of, production_stop_env, StopEnv};
use agent_linux::types::{NftFn, NftFuture, SpoolLock};
use arc_swap::ArcSwap;
use core_audit::log::open_file_log;
use core_config::types::SharedAuditFn;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::Duration;
use tempfile::{tempdir, TempDir};
use time::OffsetDateTime;
use tokio::sync::Notify;


const FIXED_UNIX: i64 = 1_700_000_000;


const FIXED_TEXT: &str = "2023-11-14T22:13:20Z";


const HANG_GUARD_OUTCOME_SECONDS: u64 = 120;


const VARIANT_COUNT: usize = 15;


const KIND_COUNT: usize = 12;


const INVALID_UTF8_BYTE: u8 = 0xff;


const FOURTH: u64 = 4;


const FIFTH: u64 = 5;


const NFT: &str = "/usr/sbin/nft";


const KILL_BOOT: &str = "0a1b2c3d-4e5f-6789-abcd-ef0123456789";


const PID: u32 = 2;


const GOOD: &str = "isolation:\n  endpoints:\n    - address: 192.168.102.196\n      port: 8080\n";


const PLATFORM_CHANNEL: &str = "192.168.102.196:8080";


const RELAY_CHANNEL: &str = "10.0.0.9:8443";


const PLATFORM_PORT: u16 = 8080;


const RELAY_PORT: u16 = 8443;


const FIRST: u64 = 1;


const SECOND: u64 = 2;


const THIRD: u64 = 3;


const SHORT_DEADLINE_MILLIS: u64 = 50;


const CASE_COUNT: usize = 4;


const LONG_SLEEP_SECONDS: &str = "30";


struct Rig {
    dir: TempDir,
    settings: PathBuf,
    state: StateDir,
    audit: Box<SharedAuditFn>,
    restart: Notify,
    kill: KillEnv,
    reboot: RebootEnv,
    stop: StopEnv,
    quarantine: QuarantineEnv,
    outcomes: OutcomeSink,
    policy: Arc<agent_linux::policy_change::PolicyEnv>,
    update: Arc<agent_linux::update_stage::StageEnv>,
    deploy: Arc<DeployEnv>,
    av_scan: Arc<AvScanEnv>,
}


fn rig(settings_text: &str) -> Result<Rig, Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let state = open_state_dir(&dir.path().join("cursor"))?;
    let dir_spool = dir.path().join("spool");
    let outcomes = OutcomeSink {
        settings: Arc::new(ArcSwap::from_pointee(SourceSettings::default())),
        lock: SpoolLock::default(),
        spool: dir.path().join("events"),
        sending: dir.path().join("events.sending"),
        now: fixed_now,
        failed: AtomicU64::new(0),
        spawn: agent_channel::blocking::spawn_named,
    };
    let log = Arc::new(open_file_log(&dir.path().join("audit"))?);
    fs::write(
        dir.path().join("linux.yaml"),
        format!(
            "agent_file: /a\nexport_path: /e\ncursor_file: {0}/cursor\naudit_file: {0}/audit\n{settings_text}",
            dir.path().display()
        ),
    )?;
    let policy_audit: Arc<SharedAuditFn> = Arc::from(shared_log_audit(&log));
    let policy = crate::support::policy_env(
        &dir.path().join("linux.yaml"),
        &state,
        Arc::new(crate::support::same_sink(&outcomes)),
        &policy_audit,
    )?;
    let update = Arc::new(crate::stage_support::stage_env(
        dir.path(),
        &state,
        Arc::new(crate::support::same_sink(&outcomes)),
        &policy_audit,
        crate::stage_support::refusing_fetch(),
    )?);
    let deploy = Arc::new(production_deploy_env(
        "t1".to_owned(),
        Arc::clone(&policy_audit),
        Arc::new(crate::support::same_sink(&outcomes)),
        dir.path().to_path_buf(),
        open_state_dir(&dir.path().join("cursor"))?,
        crate::deploy_machine::machine_run,
    ));
    let av_scan = Arc::new(crate::av_scan::scan_env(
        dir.path(),
        crate::support::same_sink(&outcomes),
        Arc::clone(&policy_audit),
    )?);
    Ok(Rig {
        av_scan,
        policy,
        update,
        deploy,
        settings: dir.path().join("linux.yaml"),
        dir,
        state,
        audit: shared_log_audit(&log),
        restart: Notify::new(),
        outcomes,
        kill: production_kill_env(read_self_cgroup_file),
        reboot: RebootEnv {
            now: Box::new(|| None),
            ..production_reboot_env()
        },
        quarantine: production_quarantine_env(Vec::new(), None, Arc::new(|_| Err(core_audit::error::AuditError::LogPoisoned))),
        stop: StopEnv {
            now: Box::new(|| None),
            ..production_stop_env(dir_spool, SpoolLock::default(), || "2026-12-02T00:00:00Z".to_owned(), None)
        },
    })
}


fn fixed_now() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(FIXED_UNIX).unwrap_or(OffsetDateTime::UNIX_EPOCH)
}


fn event_lines(rig: &Rig) -> Result<Vec<Value>, Box<dyn std::error::Error>> {
    match fs::read_to_string(&rig.outcomes.spool) {
        Ok(text) => text.lines().map(|line| Ok(serde_json::from_str(line)?)).collect(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => Err(error.into()),
    }
}


fn expected_line(kind: &str, sequence: u64, outcome: &str, reason: &str) -> Value {
    serde_json::json!({
        "@timestamp": FIXED_TEXT,
        "ecs": { "version": core_audit::ecs::ECS_VERSION },
        "event": { "kind": "event", "category": ["host"], "type": ["info"], "dataset": "ostyr.agent.command", "outcome": outcome },
        "agent": { "command": { "kind": kind, "key_class": "routine", "sequence": sequence, "issued_at": 0, "reason": reason } },
    })
}


fn env<'a>(rig: &'a Rig, run: NftFn, channel: &'a [SocketAddr]) -> AdminEnv<'a> {
    AdminEnv {
        run,
        nft: Path::new(NFT),
        state: &rig.state,
        tenant: "t1",
        audit: &*rig.audit,
        settings_file: &rig.settings,
        channel,
        restart: &rig.restart,
        kill: &rig.kill,
        reboot: &rig.reboot,
        stop: &rig.stop,
        quarantine: &rig.quarantine,
        outcomes: &rig.outcomes,
        policy: &rig.policy,
        update: &rig.update,
        deploy: &rig.deploy,
        av_scan: &rig.av_scan,
    }
}


fn addresses(texts: &[&str]) -> Result<Vec<SocketAddr>, std::net::AddrParseError> {
    texts.iter().map(|text| text.parse()).collect()
}


fn order(kind: AdminKind, sequence: u64) -> AdminOrder {
    AdminOrder {
        kind,
        sequence,
        key_class: KeyClass::Routine,
        issued_at: 0,
    }
}


fn command(action: Action, sequence: u64) -> Command {
    Command {
        key_id: "k".to_owned(),
        key_class: KeyClass::Routine,
        agent_id: "a1".to_owned(),
        tenant: "t1".to_owned(),
        issued_at: 0,
        expires_at: 1,
        sequence,
        nonce: [0; NONCE_LENGTH],
        action,
    }
}


fn records(rig: &Rig) -> Result<Vec<Value>, Box<dyn std::error::Error>> {
    fs::read_to_string(rig.dir.path().join("audit"))?
        .lines()
        .map(|line| Ok(serde_json::from_str(line)?))
        .collect()
}


fn commands_of(records: &[Value]) -> Vec<(String, String, String, String)> {
    let text = |value: Option<&Value>| value.and_then(Value::as_str).unwrap_or("-").to_owned();
    records
        .iter()
        .filter(|record| text(record.get("module")) == "agent_linux_command")
        .map(|record| {
            (
                text(record.get("action")),
                text(record.get("target")),
                text(record.get("parameters").and_then(|parameters| parameters.get("result"))),
                text(record.get("parameters").and_then(|parameters| parameters.get("reason"))),
            )
        })
        .collect()
}


async fn restart_pending(restart: &Notify) -> bool {
    tokio::time::timeout(Duration::ZERO, restart.notified()).await.is_ok()
}


#[test]
fn only_the_four_actions_become_orders_and_each_keeps_kind_and_sequence() -> TestResult {
    assert_eq!(order_of(&command(Action::Ping, FIRST)), Some(order(AdminKind::Ping, FIRST)));
    assert_eq!(
        order_of(&command(Action::CollectStatus, SECOND)),
        Some(order(AdminKind::CollectStatus, SECOND))
    );
    assert_eq!(order_of(&command(Action::Isolate, THIRD)), Some(order(AdminKind::Isolate, THIRD)));
    assert_eq!(order_of(&command(Action::Uninstall, FIRST)), None);
    let boot = <[u8; BOOT_ID_LENGTH]>::try_from(KILL_BOOT.as_bytes())?;
    let kill = |process_id: u32, boot_id: &str| {
        command(
            Action::Kill {
                process_id,
                start_ticks: SECOND,
                boot_id: boot_id.to_owned(),
            },
            THIRD,
        )
    };
    assert_eq!(
        order_of(&kill(PID, KILL_BOOT)),
        Some(order(
            AdminKind::Kill {
                pid: PID as i32,
                start_ticks: SECOND,
                boot_id: boot
            },
            THIRD
        ))
    );
    assert_eq!(
        order_of(&kill(u32::MAX, KILL_BOOT)),
        Some(order(
            AdminKind::Kill {
                pid: INVALID_PID,
                start_ticks: SECOND,
                boot_id: boot
            },
            THIRD
        ))
    );
    assert_eq!(order_of(&kill(PID, &KILL_BOOT.to_ascii_uppercase())), None);
    assert_eq!(order_of(&kill(PID, "")), None);
    assert_eq!(
        kind_name(&AdminKind::Kill {
            pid: 1,
            start_ticks: 1,
            boot_id: boot
        }),
        "kill"
    );
    assert_eq!(kind_name(&AdminKind::Ping), "ping");
    assert_eq!(kind_name(&AdminKind::CollectStatus), "collect_status");
    assert_eq!(kind_name(&AdminKind::Isolate), "isolate");
    Ok(())
}


#[test]
fn the_executor_only_queues_and_refuses_what_it_cannot_take() -> TestResult {
    let _logging = scoped_logging();
    let (sender, mut receiver) = admin_queue();
    let execute = admin_execute_fn(sender, Arc::new(AtomicBool::new(false)));
    assert_eq!(execute(command(Action::Isolate, FIRST)), Ok(()));
    assert_eq!(receiver.try_recv()?, order(AdminKind::Isolate, FIRST));
    assert_eq!(execute(command(Action::Uninstall, SECOND)), Err(ExecuteRefusal::Invalid));
    (0..ADMIN_QUEUE).for_each(|_slot| assert_eq!(execute(command(Action::Ping, FIRST)), Ok(())));
    assert_eq!(execute(command(Action::Ping, THIRD)), Err(ExecuteRefusal::Busy));
    drop(receiver);
    assert_eq!(execute(command(Action::Ping, THIRD)), Err(ExecuteRefusal::Busy));
    Ok(())
}


#[test]
fn the_channel_must_be_listed_on_exactly_the_address_the_ruleset_renders() -> TestResult {
    let both = IsolationSettings {
        endpoints: vec![
            Endpoint {
                address: "192.168.102.196".parse()?,
                port: PLATFORM_PORT,
            },
            Endpoint {
                address: "10.0.0.9".parse()?,
                port: RELAY_PORT,
            },
        ],
        dns: Vec::new(),
    };
    assert!(channel_listed(&both, &addresses(&[PLATFORM_CHANNEL, RELAY_CHANNEL])?));
    assert!(!channel_listed(&v4_settings()?, &addresses(&[PLATFORM_CHANNEL, RELAY_CHANNEL])?));
    assert!(!channel_listed(&v4_settings()?, &addresses(&["192.168.102.196:8081"])?));
    assert!(!channel_listed(&IsolationSettings::default(), &addresses(&[PLATFORM_CHANNEL])?));
    let embedded = IsolationSettings {
        endpoints: vec![Endpoint {
            address: "::10.0.0.9".parse()?,
            port: RELAY_PORT,
        }],
        dns: Vec::new(),
    };
    assert!(!channel_listed(&embedded, &addresses(&[RELAY_CHANNEL])?));
    let listed = embedded.endpoints.first().ok_or("missing endpoint")?;
    assert_eq!(endpoint_socket(listed), "[::a00:9]:8443".parse()?);
    Ok(())
}


#[test]
fn the_settings_are_read_once_digested_and_validated() -> TestResult {
    let rig = rig(GOOD)?;
    let path = rig.dir.path().join("linux.yaml");
    let (file, digest) = read_settings(&path)?;
    assert_eq!(file.isolation.endpoints.len(), 1);
    assert_eq!(digest, format!("{:x}", Sha256::digest(fs::read(&path)?)));
    let bad = self::rig("isolation:\n  endpoints:\n    - address: 192.168.102.196\n      port: 0\n")?;
    assert!(matches!(
        read_settings(&bad.dir.path().join("linux.yaml")),
        Err(IsolationError::Settings(_))
    ));
    assert!(matches!(
        read_settings(&bad.dir.path().join("missing.yaml")),
        Err(IsolationError::Config(_))
    ));
    Ok(())
}


#[test]
fn every_failure_has_its_own_fixed_reason() -> TestResult {
    let reasons: Vec<&str> = [
        IsolationError::NoEndpoints,
        IsolationError::Settings("x".to_owned()),
        IsolationError::ChannelNotListed,
        IsolationError::Mismatch("x".to_owned()),
        IsolationError::Timeout,
        IsolationError::Usage,
    ]
    .iter()
    .map(reason_of)
    .collect();
    assert_eq!(
        reasons,
        vec![
            "settings_invalid",
            "settings_invalid",
            "channel_endpoint_not_listed",
            "table_mismatch",
            "nft_timeout",
            "failed"
        ]
    );
    let entry = command_entry(
        "t1",
        &order(AdminKind::Isolate, FIRST),
        &Err(IsolationError::Timeout),
        Some("table_absent"),
    );
    assert_eq!(entry.parameters.get("reason").map(String::as_str), Some("nft_timeout"));
    assert_eq!(entry.parameters.get("table").map(String::as_str), Some("table_absent"));
    assert_eq!(entry.target, "sequence 1");
    Ok(())
}


const SIGNED_ISSUED_AT: u64 = 1_700_000_123;


#[tokio::test]
async fn a_sensitive_command_reaches_its_outcome_line_with_its_key_class_and_issued_at() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig(GOOD)?;
    let channel = addresses(&[PLATFORM_CHANNEL])?;
    let signed = Command {
        key_class: KeyClass::Sensitive,
        issued_at: SIGNED_ISSUED_AT,
        ..command(Action::Ping, FIRST)
    };
    let (sender, receiver) = admin_queue();
    sender.try_send(order_of(&signed).ok_or("order")?)?;
    drop(sender);
    assert_eq!(
        run_admin_worker(receiver, &env(&rig, fake_nft, &channel), &AtomicBool::new(false)).await,
        FIRST
    );
    let mut expected = expected_line("ping", FIRST, "success", "ok");
    let command_fields = expected.pointer_mut("/agent/command").and_then(Value::as_object_mut).ok_or("command")?;
    command_fields.insert("key_class".to_owned(), serde_json::json!("sensitive"));
    command_fields.insert("issued_at".to_owned(), serde_json::json!(SIGNED_ISSUED_AT));
    assert_eq!(event_lines(&rig)?, vec![expected]);
    Ok(())
}


#[tokio::test]
async fn an_isolate_that_keeps_the_channel_applies_audits_and_asks_for_a_redial() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig(GOOD)?;
    let channel = addresses(&[PLATFORM_CHANNEL])?;
    let (sender, receiver) = admin_queue();
    sender.try_send(order(AdminKind::Isolate, FIRST))?;
    sender.try_send(order(AdminKind::Ping, SECOND))?;
    sender.try_send(order(AdminKind::CollectStatus, THIRD))?;
    drop(sender);
    assert_eq!(
        run_admin_worker(receiver, &env(&rig, fake_nft, &channel), &AtomicBool::new(false)).await,
        THIRD
    );
    assert!(restart_pending(&rig.restart).await);
    let seen = commands_of(&records(&rig)?);
    assert_eq!(
        seen,
        vec![
            ("command.isolate".to_owned(), "sequence 1".to_owned(), "ok".to_owned(), "-".to_owned()),
            ("command.ping".to_owned(), "sequence 2".to_owned(), "ok".to_owned(), "-".to_owned()),
            (
                "command.collect_status".to_owned(),
                "sequence 3".to_owned(),
                "ok".to_owned(),
                "-".to_owned()
            ),
        ]
    );
    Ok(())
}


#[tokio::test]
async fn a_status_line_holds_the_isolation_status_the_version_and_the_digest_of_what_was_read() -> TestResult {
    let rig = rig(GOOD)?;
    let channel = addresses(&[PLATFORM_CHANNEL])?;
    let text = run_order(&env(&rig, fake_nft, &channel), &order(AdminKind::CollectStatus, FIRST)).await?;
    let digest = format!("{:x}", Sha256::digest(fs::read(rig.dir.path().join("linux.yaml"))?));
    assert_eq!(
        text,
        format!(
            "isolation=Active version={} settings_sha256={digest}",
            agent_linux::dispatch::AGENT_LINUX_VERSION
        )
    );
    Ok(())
}


fn never_called(_program: PathBuf, _arguments: Vec<String>) -> NftFuture {
    Box::pin(async { Err(exit("nft must not run")) })
}


#[tokio::test]
async fn an_isolate_that_would_cut_the_channel_is_refused_before_any_nft_call() -> TestResult {
    let _logging = scoped_logging();
    let omits_relay = addresses(&[PLATFORM_CHANNEL, RELAY_CHANNEL])?;
    let empty_list = rig("isolation:\n  endpoints: []\n")?;
    let channel = addresses(&[PLATFORM_CHANNEL])?;
    let listed = rig(GOOD)?;
    let cases = [(&listed, &omits_relay), (&empty_list, &channel)];
    for (case, wanted) in cases {
        let outcome = run_order(&env(case, never_called, wanted), &order(AdminKind::Isolate, FIRST)).await;
        assert!(matches!(outcome, Err(IsolationError::ChannelNotListed)));
        let (sender, receiver) = admin_queue();
        sender.try_send(order(AdminKind::Isolate, SECOND))?;
        drop(sender);
        run_admin_worker(receiver, &env(case, never_called, wanted), &AtomicBool::new(false)).await;
        assert!(!restart_pending(&case.restart).await);
        assert_eq!(
            commands_of(&records(case)?),
            vec![(
                "command.isolate".to_owned(),
                "sequence 2".to_owned(),
                "failed".to_owned(),
                "channel_endpoint_not_listed".to_owned()
            )]
        );
    }
    Ok(())
}


#[tokio::test]
async fn an_invalid_or_unreadable_settings_file_refuses_both_actions_by_name() -> TestResult {
    let _logging = scoped_logging();
    let invalid = rig("isolation:\n  endpoints:\n    - address: 192.168.102.196\n      port: 0\n")?;
    let channel = addresses(&[PLATFORM_CHANNEL])?;
    let (sender, receiver) = admin_queue();
    sender.try_send(order(AdminKind::Isolate, FIRST))?;
    sender.try_send(order(AdminKind::CollectStatus, SECOND))?;
    drop(sender);
    run_admin_worker(receiver, &env(&invalid, never_called, &channel), &AtomicBool::new(false)).await;
    fs::remove_file(invalid.dir.path().join("linux.yaml"))?;
    let unreadable = run_order(&env(&invalid, never_called, &channel), &order(AdminKind::Isolate, THIRD)).await;
    assert!(matches!(unreadable, Err(ref error) if reason_of(error) == "settings_unreadable"));
    let seen = commands_of(&records(&invalid)?);
    assert_eq!(
        seen.iter().map(|entry| entry.3.as_str()).collect::<Vec<_>>(),
        vec!["settings_invalid", "settings_invalid"]
    );
    assert!(!restart_pending(&invalid.restart).await);
    Ok(())
}


#[tokio::test]
async fn a_failing_nft_is_audited_failed_and_never_asks_for_a_redial() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig(GOOD)?;
    let channel = addresses(&[PLATFORM_CHANNEL])?;
    let (sender, receiver) = admin_queue();
    sender.try_send(order(AdminKind::Isolate, FIRST))?;
    drop(sender);
    run_admin_worker(receiver, &env(&rig, fake_denied, &channel), &AtomicBool::new(false)).await;
    assert!(!restart_pending(&rig.restart).await);
    assert_eq!(
        commands_of(&records(&rig)?).iter().map(|entry| entry.2.as_str()).collect::<Vec<_>>(),
        vec!["failed"]
    );
    Ok(())
}


fn apply_fails_table_left(program: PathBuf, arguments: Vec<String>) -> NftFuture {
    match arguments.first().map(String::as_str) {
        Some("-f") => Box::pin(async { Err(exit("Error: Operation not permitted")) }),
        _ => fake_nft(program, arguments),
    }
}


fn table_of(rig: &Rig) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    Ok(records(rig)?
        .iter()
        .filter(|record| record.get("module").and_then(Value::as_str) == Some("agent_linux_command"))
        .map(|record| {
            record
                .get("parameters")
                .and_then(|parameters| parameters.get("table"))
                .and_then(Value::as_str)
                .unwrap_or("-")
                .to_owned()
        })
        .collect())
}


#[tokio::test]
async fn a_failed_apply_audits_the_real_state_of_the_table() -> TestResult {
    let _logging = scoped_logging();
    let channel = addresses(&[PLATFORM_CHANNEL])?;
    let cases: [(NftFn, &str); CASE_COUNT] = [
        (apply_fails_table_left, "table_applied"),
        (fake_absent, "table_absent"),
        (fake_denied, "table_unknown"),
        (hung_nft, "table_unknown"),
    ];
    for (run, expected) in cases {
        let rig = rig(GOOD)?;
        let (sender, receiver) = admin_queue();
        sender.try_send(order(AdminKind::Isolate, FIRST))?;
        sender.try_send(order(AdminKind::Ping, SECOND))?;
        drop(sender);
        run_admin_worker(receiver, &env(&rig, run, &channel), &AtomicBool::new(false)).await;
        assert_eq!(table_of(&rig)?, vec![expected.to_owned(), "-".to_owned()], "{expected}");
    }
    let refused = rig("isolation:\n  endpoints: []\n")?;
    let (sender, receiver) = admin_queue();
    sender.try_send(order(AdminKind::Isolate, FIRST))?;
    drop(sender);
    run_admin_worker(receiver, &env(&refused, never_called, &channel), &AtomicBool::new(false)).await;
    assert_eq!(table_of(&refused)?, vec!["-".to_owned()]);
    Ok(())
}


fn hung_nft(_program: PathBuf, _arguments: Vec<String>) -> NftFuture {
    Box::pin(run_nft_deadline(
        PathBuf::from("/bin/sleep"),
        vec![LONG_SLEEP_SECONDS.to_owned()],
        Duration::from_millis(SHORT_DEADLINE_MILLIS),
    ))
}


#[tokio::test]
async fn an_nft_that_never_completes_ends_in_a_timeout_and_the_next_order_still_runs() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig(GOOD)?;
    let channel = addresses(&[PLATFORM_CHANNEL])?;
    let (sender, receiver) = admin_queue();
    let execute = admin_execute_fn(sender, Arc::new(AtomicBool::new(false)));
    assert_eq!(execute(command(Action::Isolate, FIRST)), Ok(()));
    assert_eq!(execute(command(Action::Ping, SECOND)), Ok(()));
    drop(execute);
    assert_eq!(
        run_admin_worker(receiver, &env(&rig, hung_nft, &channel), &AtomicBool::new(false)).await,
        SECOND
    );
    let seen = commands_of(&records(&rig)?);
    assert_eq!(
        seen,
        vec![
            (
                "command.isolate".to_owned(),
                "sequence 1".to_owned(),
                "failed".to_owned(),
                "nft_timeout".to_owned()
            ),
            ("command.ping".to_owned(), "sequence 2".to_owned(), "ok".to_owned(), "-".to_owned()),
        ]
    );
    assert!(!restart_pending(&rig.restart).await);
    Ok(())
}


#[tokio::test]
async fn a_failing_audit_is_logged_and_never_undoes_the_order() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig(GOOD)?;
    let channel = addresses(&[PLATFORM_CHANNEL])?;
    let failing: Box<SharedAuditFn> = Box::new(|_| Err(core_audit::error::AuditError::LogPoisoned));
    let broken = AdminEnv {
        audit: &*failing,
        ..env(&rig, fake_nft, &channel)
    };
    let (sender, receiver) = admin_queue();
    sender.try_send(order(AdminKind::Isolate, FIRST))?;
    drop(sender);
    run_admin_worker(receiver, &broken, &AtomicBool::new(false)).await;
    assert!(restart_pending(&rig.restart).await);
    Ok(())
}


const HANG_GUARD_SECONDS: u64 = 120;


static IN_FLIGHT: LazyLock<Notify> = LazyLock::new(Notify::new);


static RELEASE: LazyLock<Notify> = LazyLock::new(Notify::new);


fn held_nft(program: PathBuf, arguments: Vec<String>) -> NftFuture {
    Box::pin(async move {
        if arguments.first().is_some_and(|first| first == "-f") {
            IN_FLIGHT.notify_one();
            RELEASE.notified().await;
        }
        fake_nft(program, arguments).await
    })
}


static TERMINATE_IN_FLIGHT: LazyLock<Notify> = LazyLock::new(Notify::new);


static TERMINATE_RELEASE: LazyLock<Notify> = LazyLock::new(Notify::new);


fn terminate_held_nft(program: PathBuf, arguments: Vec<String>) -> NftFuture {
    Box::pin(async move {
        if arguments.first().is_some_and(|first| first == "-f") {
            TERMINATE_IN_FLIGHT.notify_one();
            TERMINATE_RELEASE.notified().await;
        }
        fake_nft(program, arguments).await
    })
}


#[tokio::test]
async fn a_stop_during_an_isolate_still_settles_and_audits_it_and_logs_the_queued_order_lost() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig(GOOD)?;
    let channel = addresses(&[PLATFORM_CHANNEL])?;
    let (sender, receiver) = admin_queue();
    sender.try_send(order(AdminKind::Isolate, FIRST))?;
    sender.try_send(order(AdminKind::Ping, SECOND))?;
    drop(sender);
    let stopping = AtomicBool::new(false);
    let held = env(&rig, held_nft, &channel);
    let worker = run_admin_worker(receiver, &held, &stopping);
    let stopper = async {
        IN_FLIGHT.notified().await;
        stopping.store(true, Ordering::SeqCst);
        RELEASE.notify_one();
    };
    let (settled, ()) = tokio::time::timeout(Duration::from_secs(HANG_GUARD_SECONDS), async { tokio::join!(worker, stopper) }).await?;
    assert_eq!(settled, FIRST);
    assert!(restart_pending(&rig.restart).await);
    assert_eq!(
        commands_of(&records(&rig)?),
        vec![("command.isolate".to_owned(), "sequence 1".to_owned(), "ok".to_owned(), "-".to_owned())]
    );
    Ok(())
}


#[tokio::test]
async fn a_terminate_during_an_isolate_awaits_and_audits_it_before_the_run_returns() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig(GOOD)?;
    let channel = addresses(&[PLATFORM_CHANNEL])?;
    let (sender, receiver) = admin_queue();
    sender.try_send(order(AdminKind::Isolate, FIRST))?;
    sender.try_send(order(AdminKind::Ping, SECOND))?;
    let stopping = AtomicBool::new(false);
    let held = env(&rig, terminate_held_nft, &channel);
    let terminate = async {
        TERMINATE_IN_FLIGHT.notified().await;
        TERMINATE_RELEASE.notify_one();
    };
    let producers = async move {
        let _queue_open_until_dropped = sender;
        std::future::pending::<Result<(), ()>>().await
    };
    let admin = run_admin_worker(receiver, &held, &stopping);
    let ended = tokio::time::timeout(
        Duration::from_secs(HANG_GUARD_SECONDS),
        run_with_admin(producers, admin, terminate, &stopping),
    )
    .await;
    assert_eq!(ended?, None);
    assert!(restart_pending(&rig.restart).await);
    assert_eq!(
        commands_of(&records(&rig)?),
        vec![("command.isolate".to_owned(), "sequence 1".to_owned(), "ok".to_owned(), "-".to_owned())]
    );
    Ok(())
}


fn kill_command(process_id: u32, sequence: u64) -> Command {
    command(
        Action::Kill {
            process_id,
            start_ticks: 1,
            boot_id: KILL_BOOT.to_owned(),
        },
        sequence,
    )
}


#[test]
fn the_executor_queues_a_kill_as_its_target_never_the_command() -> TestResult {
    let _logging = scoped_logging();
    let (sender, mut receiver) = admin_queue();
    let execute = admin_execute_fn(sender, Arc::new(AtomicBool::new(false)));
    assert_eq!(execute(kill_command(PID, FIRST)), Ok(()));
    let queued = receiver.try_recv()?;
    assert_eq!(queued.sequence, FIRST);
    assert_eq!(kind_name(&queued.kind), "kill");
    Ok(())
}


#[tokio::test]
async fn the_worker_settles_a_kill_by_refusing_pid_one_and_audits_the_fixed_word() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig(GOOD)?;
    let channel = addresses(&[PLATFORM_CHANNEL])?;
    let env = env(&rig, never_called, &channel);
    let (sender, receiver) = admin_queue();
    sender.try_send(order_of(&kill_command(1, FIRST)).ok_or("order")?)?;
    drop(sender);
    run_admin_worker(receiver, &env, &AtomicBool::new(false)).await;
    let all = records(&rig)?;
    assert_eq!(
        commands_of(&all),
        vec![(
            "command.kill".to_owned(),
            "sequence 1".to_owned(),
            "failed".to_owned(),
            "protected_pid".to_owned()
        )]
    );
    assert_eq!(
        all.last().and_then(|record| record.get("justification")).and_then(Value::as_str),
        Some("1")
    );
    assert!(!restart_pending(&rig.restart).await);
    Ok(())
}


#[tokio::test]
async fn a_failing_audit_of_a_kill_is_logged_and_the_worker_goes_on() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig(GOOD)?;
    let channel = addresses(&[PLATFORM_CHANNEL])?;
    let failing: Box<SharedAuditFn> = Box::new(|_| Err(core_audit::error::AuditError::LogPoisoned));
    let broken = AdminEnv {
        audit: &*failing,
        ..env(&rig, never_called, &channel)
    };
    let (sender, receiver) = admin_queue();
    sender.try_send(order_of(&kill_command(1, FIRST)).ok_or("order")?)?;
    drop(sender);
    run_admin_worker(receiver, &broken, &AtomicBool::new(false)).await;
    assert!(records(&rig)?.is_empty());
    Ok(())
}


#[tokio::test]
async fn a_kill_order_is_never_run_as_an_isolation_order() -> TestResult {
    let rig = rig(GOOD)?;
    let channel = addresses(&[PLATFORM_CHANNEL])?;
    let env = env(&rig, never_called, &channel);
    let kill = order_of(&kill_command(1, FIRST)).ok_or("order")?;
    assert!(matches!(run_order(&env, &kill).await, Err(IsolationError::Usage)));
    Ok(())
}


#[test]
fn a_flood_of_kills_is_bounded_by_the_queue_and_the_rest_is_busy() -> TestResult {
    let _logging = scoped_logging();
    let (sender, receiver) = admin_queue();
    let execute = admin_execute_fn(sender, Arc::new(AtomicBool::new(false)));
    (0..ADMIN_QUEUE).for_each(|_slot| assert_eq!(execute(kill_command(PID, FIRST)), Ok(())));
    assert_eq!(execute(kill_command(PID, SECOND)), Err(ExecuteRefusal::Busy));
    assert_eq!(execute(kill_command(1, THIRD)), Err(ExecuteRefusal::Busy));
    drop(receiver);
    assert_eq!(execute(kill_command(PID, THIRD)), Err(ExecuteRefusal::Busy));
    Ok(())
}


const REBOOT_DEADLINE: u64 = 60;


const REBOOT_ISSUED: u64 = 7;


fn reboot_command(sequence: u64) -> Command {
    command(
        Action::Reboot {
            prompt_user: true,
            deadline: REBOOT_DEADLINE,
        },
        sequence,
    )
}


#[test]
fn a_reboot_becomes_an_order_with_its_issue_time_and_a_name() -> TestResult {
    let mut issued = reboot_command(FIRST);
    issued.issued_at = REBOOT_ISSUED;
    let queued = order_of(&issued).ok_or("order")?;
    assert_eq!(
        queued.kind,
        AdminKind::Reboot {
            prompt_user: true,
            deadline: REBOOT_DEADLINE,
            issued_at: REBOOT_ISSUED
        }
    );
    assert_eq!(kind_name(&queued.kind), "reboot");
    Ok(())
}


#[tokio::test]
async fn the_worker_settles_a_reboot_and_audits_the_fixed_word() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig(GOOD)?;
    let channel = addresses(&[PLATFORM_CHANNEL])?;
    let env = env(&rig, never_called, &channel);
    let (sender, receiver) = admin_queue();
    sender.try_send(order_of(&reboot_command(FIRST)).ok_or("order")?)?;
    drop(sender);
    run_admin_worker(receiver, &env, &AtomicBool::new(false)).await;
    assert_eq!(
        commands_of(&records(&rig)?),
        vec![(
            "command.reboot".to_owned(),
            "sequence 1".to_owned(),
            "failed".to_owned(),
            "clock_invalid".to_owned()
        )]
    );
    Ok(())
}


#[tokio::test]
async fn a_failing_audit_of_a_reboot_is_logged_and_the_worker_goes_on() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig(GOOD)?;
    let channel = addresses(&[PLATFORM_CHANNEL])?;
    let failing: Box<SharedAuditFn> = Box::new(|_| Err(core_audit::error::AuditError::LogPoisoned));
    let broken = AdminEnv {
        audit: &*failing,
        ..env(&rig, never_called, &channel)
    };
    let (sender, receiver) = admin_queue();
    sender.try_send(order_of(&reboot_command(FIRST)).ok_or("order")?)?;
    drop(sender);
    run_admin_worker(receiver, &broken, &AtomicBool::new(false)).await;
    assert!(records(&rig)?.is_empty());
    Ok(())
}


#[tokio::test]
async fn a_reboot_order_is_never_run_as_an_isolation_order() -> TestResult {
    let rig = rig(GOOD)?;
    let channel = addresses(&[PLATFORM_CHANNEL])?;
    let env = env(&rig, never_called, &channel);
    let reboot = order_of(&reboot_command(FIRST)).ok_or("order")?;
    assert!(matches!(run_order(&env, &reboot).await, Err(IsolationError::Usage)));
    Ok(())
}


const STOP_SECONDS: u32 = 600;


const STOP_NOW: u64 = 1_000_000;


fn stop_command(sequence: u64) -> Command {
    command(
        Action::Stop {
            resume_after_seconds: STOP_SECONDS,
        },
        sequence,
    )
}


#[test]
fn a_stop_becomes_an_order_with_its_delay_and_a_name() -> TestResult {
    let queued = order_of(&stop_command(FIRST)).ok_or("order")?;
    assert_eq!(
        queued.kind,
        AdminKind::Stop {
            resume_after_seconds: STOP_SECONDS
        }
    );
    assert_eq!(kind_name(&queued.kind), "stop");
    Ok(())
}


#[test]
fn a_queued_stop_makes_every_later_order_busy_and_a_refused_stop_gives_the_latch_back() -> TestResult {
    let _logging = scoped_logging();
    let (sender, mut receiver) = admin_queue();
    let latch = Arc::new(AtomicBool::new(false));
    let execute = admin_execute_fn(sender, Arc::clone(&latch));
    assert_eq!(execute(command(Action::Isolate, FIRST)), Ok(()));
    assert_eq!(execute(stop_command(SECOND)), Ok(()));
    assert!(latch.load(Ordering::SeqCst));
    assert_eq!(execute(command(Action::Isolate, THIRD)), Err(ExecuteRefusal::Busy));
    assert_eq!(execute(stop_command(THIRD)), Err(ExecuteRefusal::Busy));
    assert_eq!(execute(kill_command(PID, THIRD)), Err(ExecuteRefusal::Busy));
    assert_eq!(execute(command(Action::Uninstall, THIRD)), Err(ExecuteRefusal::Invalid));
    assert_eq!((receiver.try_recv()?.kind, receiver.try_recv()?.sequence), (AdminKind::Isolate, SECOND));
    assert!(receiver.try_recv().is_err());
    latch.store(false, Ordering::SeqCst);
    (0..ADMIN_QUEUE).for_each(|_slot| assert_eq!(execute(command(Action::Ping, FIRST)), Ok(())));
    assert_eq!(execute(stop_command(THIRD)), Err(ExecuteRefusal::Busy));
    assert!(!latch.load(Ordering::SeqCst));
    Ok(())
}


#[test]
fn a_stop_on_a_closed_queue_is_busy_and_leaves_no_latch() -> TestResult {
    let _logging = scoped_logging();
    let (sender, receiver) = admin_queue();
    drop(receiver);
    let latch = AtomicBool::new(false);
    let stop = order_of(&stop_command(FIRST)).ok_or("order")?;
    assert_eq!(queue_order(&sender, &latch, stop), Err(ExecuteRefusal::Busy));
    assert!(!latch.load(Ordering::SeqCst));
    Ok(())
}


#[tokio::test]
async fn a_stop_order_is_never_run_as_an_isolation_order() -> TestResult {
    let rig = rig(GOOD)?;
    let channel = addresses(&[PLATFORM_CHANNEL])?;
    let env = env(&rig, never_called, &channel);
    let stop = order_of(&stop_command(FIRST)).ok_or("order")?;
    assert!(matches!(run_order(&env, &stop).await, Err(IsolationError::Usage)));
    Ok(())
}


#[tokio::test]
async fn the_worker_settles_a_stop_and_audits_the_fixed_word() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig(GOOD)?;
    let channel = addresses(&[PLATFORM_CHANNEL])?;
    let env = env(&rig, never_called, &channel);
    let (sender, receiver) = admin_queue();
    sender.try_send(order_of(&stop_command(FIRST)).ok_or("order")?)?;
    drop(sender);
    run_admin_worker(receiver, &env, &AtomicBool::new(false)).await;
    assert_eq!(
        commands_of(&records(&rig)?),
        vec![(
            "command.stop".to_owned(),
            "sequence 1".to_owned(),
            "failed".to_owned(),
            "clock_invalid".to_owned()
        )]
    );
    assert_eq!(end_reason_of(&rig.stop.end_reason), EndReason::None);
    Ok(())
}


const QUARANTINED: &[u8] = b"quarantined bytes";


fn quarantine_command(path: &Path, sequence: u64) -> Command {
    command(
        Action::Quarantine {
            path: path.display().to_string(),
            sha256: format!("{:x}", Sha256::digest(QUARANTINED)),
            size: QUARANTINED.len() as u64,
        },
        sequence,
    )
}


#[test]
fn a_quarantine_becomes_an_order_with_its_target_and_a_name() -> TestResult {
    let queued = order_of(&quarantine_command(Path::new("/p/a"), FIRST)).ok_or("order")?;
    assert_eq!(kind_name(&queued.kind), "quarantine");
    assert!(matches!(&queued.kind, AdminKind::Quarantine(target) if target.path == "/p/a" && target.size == QUARANTINED.len() as u64));
    let (sender, mut receiver) = admin_queue();
    let execute = admin_execute_fn(sender, Arc::new(AtomicBool::new(false)));
    assert_eq!(execute(quarantine_command(Path::new("/p/a"), SECOND)), Ok(()));
    assert_eq!(receiver.try_recv()?.sequence, SECOND);
    Ok(())
}


#[tokio::test]
async fn a_quarantine_order_is_never_run_as_an_isolation_order() -> TestResult {
    let rig = rig(GOOD)?;
    let channel = addresses(&[PLATFORM_CHANNEL])?;
    let env = env(&rig, never_called, &channel);
    let queued = order_of(&quarantine_command(Path::new("/p/a"), FIRST)).ok_or("order")?;
    assert!(matches!(run_order(&env, &queued).await, Err(IsolationError::Usage)));
    Ok(())
}


#[tokio::test]
async fn the_worker_settles_a_quarantine_and_audits_the_fixed_word() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig(GOOD)?;
    let channel = addresses(&[PLATFORM_CHANNEL])?;
    let env = env(&rig, never_called, &channel);
    let work = tempfile::Builder::new().prefix("w-").tempdir()?;
    let file = work.path().join("victim");
    fs::write(&file, QUARANTINED)?;
    let (sender, receiver) = admin_queue();
    sender.try_send(order_of(&quarantine_command(&file, FIRST)).ok_or("order")?)?;
    sender.try_send(order_of(&quarantine_command(&file, SECOND)).ok_or("order")?)?;
    drop(sender);
    run_admin_worker(receiver, &env, &AtomicBool::new(false)).await;
    assert!(!file.exists());
    let records = records(&rig)?;
    let rows: Vec<_> = commands_of(&records).into_iter().map(|row| (row.0, row.2, row.3)).collect();
    assert_eq!(
        rows,
        vec![
            ("command.quarantine.started".to_owned(), "-".to_owned(), "-".to_owned()),
            ("command.quarantine".to_owned(), "quarantined".to_owned(), "-".to_owned()),
            ("command.quarantine.started".to_owned(), "-".to_owned(), "-".to_owned()),
            ("command.quarantine".to_owned(), "failed".to_owned(), "no_such_file".to_owned())
        ]
    );
    Ok(())
}


fn restore_command(entry: u64, sequence: u64) -> Command {
    command(
        Action::RestoreQuarantine {
            entry,
            sha256: format!("{:x}", Sha256::digest(QUARANTINED)),
        },
        sequence,
    )
}


#[test]
fn a_restore_becomes_an_order_with_its_target_and_a_name() -> TestResult {
    let queued = order_of(&restore_command(FIRST, FIRST)).ok_or("order")?;
    assert_eq!(kind_name(&queued.kind), "restore_quarantine");
    assert!(matches!(&queued.kind, AdminKind::RestoreQuarantine(target) if target.entry == FIRST));
    let (sender, mut receiver) = admin_queue();
    let execute = admin_execute_fn(sender, Arc::new(AtomicBool::new(false)));
    assert_eq!(execute(restore_command(FIRST, SECOND)), Ok(()));
    assert_eq!(receiver.try_recv()?.sequence, SECOND);
    Ok(())
}


#[tokio::test]
async fn a_restore_order_is_never_run_as_an_isolation_order() -> TestResult {
    let rig = rig(GOOD)?;
    let channel = addresses(&[PLATFORM_CHANNEL])?;
    let env = env(&rig, never_called, &channel);
    let queued = order_of(&restore_command(FIRST, FIRST)).ok_or("order")?;
    assert!(matches!(run_order(&env, &queued).await, Err(IsolationError::Usage)));
    Ok(())
}


#[tokio::test]
async fn the_worker_restores_a_quarantined_file_and_audits_the_fixed_words() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig(GOOD)?;
    let channel = addresses(&[PLATFORM_CHANNEL])?;
    let env = env(&rig, never_called, &channel);
    let work = tempfile::Builder::new().prefix("w-").tempdir()?;
    let file = work.path().join("victim");
    fs::write(&file, QUARANTINED)?;
    let (sender, receiver) = admin_queue();
    sender.try_send(order_of(&quarantine_command(&file, FIRST)).ok_or("order")?)?;
    sender.try_send(order_of(&restore_command(FIRST, SECOND)).ok_or("order")?)?;
    sender.try_send(order_of(&restore_command(FIRST, THIRD)).ok_or("order")?)?;
    drop(sender);
    run_admin_worker(receiver, &env, &AtomicBool::new(false)).await;
    assert_eq!(fs::read(&file)?, QUARANTINED);
    let records = records(&rig)?;
    let rows: Vec<_> = commands_of(&records).into_iter().map(|row| (row.0, row.2, row.3)).collect();
    assert_eq!(
        rows.iter()
            .filter(|row| row.0 == "command.restore_quarantine")
            .cloned()
            .collect::<Vec<_>>(),
        vec![
            ("command.restore_quarantine".to_owned(), "restored".to_owned(), "-".to_owned()),
            ("command.restore_quarantine".to_owned(), "failed".to_owned(), "no_such_entry".to_owned())
        ]
    );
    Ok(())
}


#[tokio::test]
async fn until_end_returns_on_terminate_and_on_the_stop_notification() -> TestResult {
    let ended = Notify::new();
    let guard = Duration::from_secs(HANG_GUARD_SECONDS);
    tokio::time::timeout(guard, until_end(async {}, &ended))
        .await
        .map_err(|_| "hang guard: until_end ignored terminate")?;
    ended.notify_one();
    tokio::time::timeout(guard, until_end(std::future::pending::<()>(), &ended))
        .await
        .map_err(|_| "hang guard: until_end ignored the stop notification")?;
    assert!(tokio::time::timeout(Duration::ZERO, until_end(std::future::pending::<()>(), &ended))
        .await
        .is_err());
    Ok(())
}


#[tokio::test]
async fn an_authorised_stop_ends_the_producers_once_it_is_settled_and_audited() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig(GOOD)?;
    let channel = addresses(&[PLATFORM_CHANNEL])?;
    let working = StopEnv {
        now: Box::new(|| Some(STOP_NOW)),
        run: Box::new(|_spec| Box::pin(async { Ok(b"ActiveState=active\n".to_vec()) })),
        systemd_dir: rig.dir.path().to_path_buf(),
        ..production_stop_env(
            rig.dir.path().join("spool"),
            SpoolLock::default(),
            || "2026-12-02T00:00:00Z".to_owned(),
            None,
        )
    };
    let mut live = env(&rig, never_called, &channel);
    live.stop = &working;
    let (sender, receiver) = admin_queue();
    sender.try_send(order_of(&stop_command(FIRST)).ok_or("order")?)?;
    drop(sender);
    let stopping = AtomicBool::new(false);
    let ended = tokio::time::timeout(
        Duration::from_secs(HANG_GUARD_SECONDS),
        run_with_admin(
            std::future::pending::<Result<(), ()>>(),
            run_admin_worker(receiver, &live, &stopping),
            until_end(std::future::pending::<()>(), &working.end_requested),
            &stopping,
        ),
    )
    .await
    .map_err(|_| "hang guard: the authorised stop never ended the producers")?;
    assert!(ended.is_none());
    assert_eq!(end_reason_of(&working.end_reason), EndReason::Stop);
    assert_eq!(
        commands_of(&records(&rig)?),
        vec![(
            "command.stop".to_owned(),
            "sequence 1".to_owned(),
            "authorised".to_owned(),
            "-".to_owned()
        )]
    );
    Ok(())
}


async fn settle_one(rig: &Rig, run: NftFn, channel: &[SocketAddr], kind: AdminKind, sequence: u64) {
    let env = env(rig, run, channel);
    agent_linux::dispatch::settle_admin(&env, &order(kind, sequence)).await;
}


#[tokio::test]
async fn each_admin_kind_and_result_spools_one_line_with_its_fixed_reason() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig(GOOD)?;
    let channel = addresses(&[PLATFORM_CHANNEL])?;
    let unlisted = addresses(&[RELAY_CHANNEL])?;
    settle_one(&rig, fake_nft, &channel, AdminKind::Ping, FIRST).await;
    settle_one(&rig, fake_nft, &channel, AdminKind::CollectStatus, SECOND).await;
    settle_one(&rig, fake_nft, &channel, AdminKind::Isolate, THIRD).await;
    settle_one(&rig, fake_nft, &unlisted, AdminKind::Isolate, FOURTH).await;
    fs::remove_file(&rig.settings)?;
    settle_one(&rig, fake_nft, &channel, AdminKind::CollectStatus, FIFTH).await;
    assert_eq!(
        event_lines(&rig)?,
        vec![
            expected_line("ping", FIRST, "success", "ok"),
            expected_line("collect_status", SECOND, "success", "ok"),
            expected_line("isolate", THIRD, "success", "ok"),
            expected_line("isolate", FOURTH, "failure", "channel_endpoint_not_listed"),
            expected_line("collect_status", FIFTH, "failure", "settings_unreadable"),
        ]
    );
    assert_eq!(rig.outcomes.failed.load(Ordering::SeqCst), 0);
    Ok(())
}


#[tokio::test]
async fn the_line_never_carries_the_status_text_or_the_settings_digest() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig(GOOD)?;
    let channel = addresses(&[PLATFORM_CHANNEL])?;
    settle_one(&rig, fake_nft, &channel, AdminKind::Isolate, FIRST).await;
    let digest = format!("{:x}", Sha256::digest(fs::read_to_string(&rig.settings)?.as_bytes()));
    let spooled = fs::read_to_string(&rig.outcomes.spool)?;
    assert!(!spooled.contains(&digest));
    assert!(!spooled.contains("settings_sha256"));
    assert!(!spooled.contains("isolated"));
    Ok(())
}


#[tokio::test]
async fn the_line_follows_the_audit_record_and_a_failing_audit_still_writes_it() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig(GOOD)?;
    let channel = addresses(&[PLATFORM_CHANNEL])?;
    let spool = rig.outcomes.spool.clone();
    let seen_before_audit = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let witness = Arc::clone(&seen_before_audit);
    let recording: Box<SharedAuditFn> = Box::new(move |_entry| {
        witness.lock().push(spool.exists());
        Err(core_audit::error::AuditError::LogPoisoned)
    });
    let broken = AdminEnv {
        audit: &*recording,
        ..env(&rig, fake_nft, &channel)
    };
    agent_linux::dispatch::settle_admin(&broken, &order(AdminKind::Ping, FIRST)).await;
    assert_eq!(*seen_before_audit.lock(), vec![false]);
    assert_eq!(event_lines(&rig)?, vec![expected_line("ping", FIRST, "success", "ok")]);
    Ok(())
}


#[tokio::test]
async fn the_restart_is_notified_before_the_line_can_delay_it() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig(GOOD)?;
    let channel = addresses(&[PLATFORM_CHANNEL])?;
    let lock = Arc::clone(&rig.outcomes.lock);
    let (held_sender, held) = std::sync::mpsc::channel::<()>();
    let (release, released) = std::sync::mpsc::channel::<()>();
    let holder = std::thread::spawn(move || {
        let _held = lock.lock();
        held_sender.send(()).map_err(|error| error.to_string())?;
        released.recv().map_err(|error| error.to_string())?;
        Ok::<(), String>(())
    });
    held.recv_timeout(Duration::from_secs(HANG_GUARD_OUTCOME_SECONDS))?;
    let settle = settle_one(&rig, fake_nft, &channel, AdminKind::Isolate, FIRST);
    let probe = async {
        let notified = restart_pending(&rig.restart).await;
        release.send(())?;
        Ok::<bool, std::sync::mpsc::SendError<()>>(notified)
    };
    let (_, probed) = tokio::time::timeout(Duration::from_secs(HANG_GUARD_OUTCOME_SECONDS), async { tokio::join!(settle, probe) }).await?;
    let notified = probed?;
    holder.join().map_err(|_panic| "holder panicked")??;
    assert!(notified);
    assert_eq!(event_lines(&rig)?.len(), 1);
    Ok(())
}


#[tokio::test]
async fn a_full_spool_loses_the_line_only_and_the_cap_is_read_live() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig(GOOD)?;
    let channel = addresses(&[PLATFORM_CHANNEL])?;
    rig.outcomes.settings.store(Arc::new(SourceSettings {
        max_spool_bytes: 1,
        ..SourceSettings::default()
    }));
    settle_one(&rig, fake_nft, &channel, AdminKind::Isolate, FIRST).await;
    assert!(event_lines(&rig)?.is_empty());
    assert_eq!(rig.outcomes.failed.load(Ordering::SeqCst), 1);
    assert!(restart_pending(&rig.restart).await);
    assert_eq!(commands_of(&records(&rig)?).len(), 1);
    rig.outcomes.settings.store(Arc::new(SourceSettings::default()));
    settle_one(&rig, fake_nft, &channel, AdminKind::Ping, SECOND).await;
    assert_eq!(event_lines(&rig)?.len(), 1);
    Ok(())
}


#[tokio::test]
async fn an_unwritable_spool_loses_the_line_only() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig(GOOD)?;
    let channel = addresses(&[PLATFORM_CHANNEL])?;
    fs::create_dir(&rig.outcomes.spool)?;
    settle_one(&rig, fake_nft, &channel, AdminKind::Isolate, FIRST).await;
    assert_eq!(rig.outcomes.failed.load(Ordering::SeqCst), 1);
    assert!(restart_pending(&rig.restart).await);
    assert_eq!(commands_of(&records(&rig)?).len(), 1);
    Ok(())
}


#[tokio::test]
async fn a_refused_or_lost_thread_loses_the_line_only() -> TestResult {
    let _logging = scoped_logging();
    let mut rig = rig(GOOD)?;
    let channel = addresses(&[PLATFORM_CHANNEL])?;
    rig.outcomes.spawn = crate::spawn::refuse;
    settle_one(&rig, fake_nft, &channel, AdminKind::Ping, FIRST).await;
    rig.outcomes.spawn = crate::spawn::drop_job;
    settle_one(&rig, fake_nft, &channel, AdminKind::Ping, SECOND).await;
    assert_eq!(rig.outcomes.failed.load(Ordering::SeqCst), SECOND);
    assert!(event_lines(&rig)?.is_empty());
    assert_eq!(commands_of(&records(&rig)?).len(), SECOND as usize);
    Ok(())
}


#[test]
fn the_loss_counter_is_logged_once_per_power_of_two() -> TestResult {
    let rig = rig(GOOD)?;
    let logs = crate::support::captured_logs(|| {
        (0..THIRD).for_each(|sequence| note_lost_outcome(&rig.outcomes, "ping", sequence, "spool_full"));
    })?;
    assert_eq!(logs.matches("command outcome line not written").count(), THIRD as usize);
    assert_eq!(logs.matches("lost so far").count(), SECOND as usize);
    assert!(logs.contains("spool_full"));
    Ok(())
}


#[test]
fn the_builder_shares_the_lock_the_paths_and_the_live_settings_of_the_other_sources() -> TestResult {
    let setup = crate::support::setup()?;
    let shared = Arc::new(ArcSwap::from_pointee(SourceSettings::default()));
    let sink = outcome_sink(&setup.paths, &shared);
    assert!(Arc::ptr_eq(&sink.lock, &setup.paths.lock));
    assert!(Arc::ptr_eq(&sink.settings, &shared));
    assert_eq!(
        (sink.spool.clone(), sink.sending.clone()),
        (setup.paths.spool.clone(), setup.paths.sending.clone())
    );
    assert!((sink.now)() > fixed_now());
    Ok(())
}


#[tokio::test]
async fn the_production_sink_follows_a_reload_that_shrinks_the_cap() -> TestResult {
    let _logging = scoped_logging();
    let setup = crate::support::setup()?;
    let shared = Arc::new(ArcSwap::from_pointee(SourceSettings::default()));
    let sink = outcome_sink(&setup.paths, &shared);
    let queued = order(AdminKind::Ping, FIRST);
    publish_outcome(&ticket_of(&sink, &queued), Ok(())).await;
    shared.store(Arc::new(SourceSettings {
        max_spool_bytes: 1,
        ..SourceSettings::default()
    }));
    publish_outcome(&ticket_of(&sink, &queued), Ok(())).await;
    assert_eq!(crate::support::lines(&setup.paths.spool)?.len(), 1);
    assert_eq!(sink.failed.load(Ordering::SeqCst), 1);
    Ok(())
}


fn every_variant() -> Result<Vec<(IsolationError, &'static str)>, Box<dyn std::error::Error>> {
    let invalid = vec![INVALID_UTF8_BYTE];
    let bad_utf8 = std::str::from_utf8(&invalid).err().ok_or("utf8")?;
    let bad_json = serde_json::from_str::<Value>("x").err().ok_or("json")?;
    Ok(vec![
        (IsolationError::Io(std::io::Error::from(std::io::ErrorKind::NotFound)), "failed"),
        (IsolationError::Timeout, "nft_timeout"),
        (IsolationError::TooLarge(1), "failed"),
        (exit("x"), "failed"),
        (IsolationError::Utf8(bad_utf8), "failed"),
        (IsolationError::Json(bad_json), "failed"),
        (IsolationError::NoEndpoints, "settings_invalid"),
        (IsolationError::ChannelNotListed, "channel_endpoint_not_listed"),
        (IsolationError::Mismatch("x".to_owned()), "table_mismatch"),
        (
            IsolationError::State(agent_linux::error::SourceError::NotRegular(PathBuf::from("/x"))),
            "failed",
        ),
        (
            IsolationError::Config(core_config::error::ConfigError::TooLarge {
                file: "x".to_owned(),
                max: 1,
            }),
            "settings_unreadable",
        ),
        (IsolationError::Audit(core_audit::error::AuditError::LogPoisoned), "failed"),
        (
            IsolationError::App(agent_channel::error::AppError::Audit(core_audit::error::AuditError::LogPoisoned)),
            "failed",
        ),
        (IsolationError::Settings("x".to_owned()), "settings_invalid"),
        (IsolationError::Usage, "failed"),
    ])
}


#[test]
fn every_isolation_error_has_one_word_shared_by_the_audit_and_the_line() -> TestResult {
    let queued = order(AdminKind::Isolate, FIRST);
    let variants = every_variant()?;
    assert_eq!(variants.len(), VARIANT_COUNT);
    for (error, word) in variants {
        let outcome: Result<String, IsolationError> = Err(error);
        assert_eq!(outcome_result(&outcome), Err(word));
        let entry = command_entry("t1", &queued, &outcome, None);
        assert_eq!(entry.parameters.get("reason").map(String::as_str), Some(word));
    }
    assert_eq!(outcome_result(&Ok("text".to_owned())), Ok(()));
    Ok(())
}


#[test]
fn every_order_kind_has_the_outcome_kind_with_its_own_name() -> TestResult {
    let kinds = vec![
        AdminKind::Ping,
        AdminKind::CollectStatus,
        AdminKind::Isolate,
        AdminKind::Kill {
            pid: 1,
            start_ticks: 1,
            boot_id: [0; BOOT_ID_LENGTH],
        },
        AdminKind::Reboot {
            prompt_user: false,
            deadline: 0,
            issued_at: 0,
        },
        AdminKind::Stop { resume_after_seconds: 1 },
        AdminKind::Quarantine(QuarantineTarget {
            path: "/p".to_owned(),
            sha256: String::new(),
            size: 1,
        }),
        AdminKind::RestoreQuarantine(RestoreTarget {
            entry: 1,
            sha256: String::new(),
        }),
        AdminKind::ChangePolicy {
            version: 1,
            policy: String::new(),
        },
        AdminKind::Update {
            version: "0.2.0".to_owned(),
            sha256: String::new(),
            size: 1,
            signature: [0; agent_command::model::RELEASE_SIGNATURE_BYTES],
        },
        AdminKind::DeployPackage(deploy_target()),
        AdminKind::AvScan { path: "/p".to_owned() },
    ];
    assert_eq!(kinds.len(), KIND_COUNT);
    for kind in &kinds {
        assert_eq!(agent_channel::outcome::kind_word(command_kind(kind)), kind_name(kind));
    }
    Ok(())
}


async fn run_orders(rig: &Rig, orders: Vec<AdminOrder>) -> TestResult {
    let channel = addresses(&[PLATFORM_CHANNEL])?;
    let env = env(rig, never_called, &channel);
    let (sender, receiver) = admin_queue();
    for queued in orders {
        sender.try_send(queued)?;
    }
    drop(sender);
    run_admin_worker(receiver, &env, &AtomicBool::new(false)).await;
    Ok(())
}


#[tokio::test]
async fn a_refused_kill_a_refused_reboot_and_a_refused_stop_each_spool_one_failure_line() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig(GOOD)?;
    run_orders(
        &rig,
        vec![
            order_of(&kill_command(1, FIRST)).ok_or("order")?,
            order_of(&reboot_command(SECOND)).ok_or("order")?,
            order_of(&stop_command(THIRD)).ok_or("order")?,
        ],
    )
    .await?;
    assert_eq!(
        event_lines(&rig)?,
        vec![
            expected_line("kill", FIRST, "failure", "protected_pid"),
            expected_line("reboot", SECOND, "failure", "clock_invalid"),
            expected_line("stop", THIRD, "failure", "clock_invalid"),
        ]
    );
    assert_eq!(commands_of(&records(&rig)?).len(), THIRD as usize);
    Ok(())
}


#[tokio::test]
async fn a_quarantine_and_a_restore_spool_their_line_after_the_final_record_and_never_after_the_intent() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig(GOOD)?;
    let work = tempfile::Builder::new().prefix("w-").tempdir()?;
    let file = work.path().join("victim");
    fs::write(&file, QUARANTINED)?;
    run_orders(
        &rig,
        vec![
            order_of(&quarantine_command(&file, FIRST)).ok_or("order")?,
            order_of(&quarantine_command(&file, SECOND)).ok_or("order")?,
            order_of(&restore_command(FIRST, THIRD)).ok_or("order")?,
            order_of(&restore_command(FIRST, FOURTH)).ok_or("order")?,
        ],
    )
    .await?;
    assert_eq!(
        event_lines(&rig)?,
        vec![
            expected_line("quarantine", FIRST, "success", "ok"),
            expected_line("quarantine", SECOND, "failure", "no_such_file"),
            expected_line("restore_quarantine", THIRD, "success", "ok"),
            expected_line("restore_quarantine", FOURTH, "failure", "no_such_entry"),
        ]
    );
    Ok(())
}


#[tokio::test]
async fn an_intent_that_cannot_be_recorded_runs_nothing_and_spools_no_line() -> TestResult {
    let _logging = scoped_logging();
    let mut rig = rig(GOOD)?;
    let work = tempfile::Builder::new().prefix("w-").tempdir()?;
    let file = work.path().join("victim");
    fs::write(&file, QUARANTINED)?;
    rig.audit = Box::new(|_| Err(core_audit::error::AuditError::LogPoisoned));
    run_orders(
        &rig,
        vec![
            order_of(&quarantine_command(&file, FIRST)).ok_or("order")?,
            order_of(&restore_command(FIRST, SECOND)).ok_or("order")?,
        ],
    )
    .await?;
    assert!(file.exists());
    assert!(event_lines(&rig)?.is_empty());
    Ok(())
}


#[tokio::test]
async fn a_full_or_failing_spool_changes_neither_the_audit_nor_the_next_order() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig(GOOD)?;
    fs::create_dir(&rig.outcomes.spool)?;
    run_orders(
        &rig,
        vec![
            order_of(&kill_command(1, FIRST)).ok_or("order")?,
            order_of(&reboot_command(SECOND)).ok_or("order")?,
            order_of(&stop_command(THIRD)).ok_or("order")?,
        ],
    )
    .await?;
    assert_eq!(commands_of(&records(&rig)?).len(), THIRD as usize);
    assert_eq!(rig.outcomes.failed.load(Ordering::SeqCst), THIRD);
    assert_eq!(end_reason_of(&rig.stop.end_reason), EndReason::None);
    Ok(())
}


const INVALID_WORD: &str = "invalid_pid";


#[test]
fn only_a_killed_process_is_a_successful_kill_line() -> TestResult {
    use agent_linux::dispatch::kill_result;
    use agent_linux::kill::{Refusal, WORD_KILLED, WORD_NOT_EXITED};
    assert_eq!(kill_result(&Ok(WORD_KILLED)), Ok(()));
    assert_eq!(kill_result(&Ok(WORD_NOT_EXITED)), Err(WORD_NOT_EXITED));
    assert_eq!(
        kill_result(&Err(Refusal {
            word: INVALID_WORD,
            errno: Some(1)
        })),
        Err(INVALID_WORD)
    );
    Ok(())
}


#[test]
fn every_result_word_of_the_five_kinds_is_a_valid_outcome_reason() -> TestResult {
    use agent_linux::{kill, quarantine, reboot, restore, stop};
    let words = [
        kill::WORD_KILLED,
        kill::WORD_NOT_EXITED,
        kill::WORD_INVALID_PID,
        kill::WORD_PROTECTED_PID,
        kill::WORD_BOOT_UNKNOWN,
        kill::WORD_BOOT_CHANGED,
        kill::WORD_NAMESPACE,
        kill::WORD_NO_PROCESS,
        kill::WORD_NOT_A_PROCESS,
        kill::WORD_PIDFD_UNSUPPORTED,
        kill::WORD_PIDFD_FAILED,
        kill::WORD_STAT_UNREADABLE,
        kill::WORD_GONE,
        kill::WORD_CGROUP_UNKNOWN,
        kill::WORD_WAIT_FAILED,
        kill::WORD_KERNEL_THREAD,
        kill::WORD_AGENT_PROCESS,
        kill::WORD_CHANGED,
        kill::WORD_SIGNAL_FAILED,
        reboot::WORD_SCHEDULED,
        reboot::WORD_FAILED,
        reboot::WORD_CLOCK_INVALID,
        reboot::WORD_BEFORE_ISSUE,
        reboot::WORD_TOO_FAR,
        reboot::WORD_NOT_SYSTEMD,
        reboot::WORD_SHUTDOWN_FAILED,
        reboot::WORD_NOT_SCHEDULED,
        stop::WORD_AUTHORISED,
        stop::WORD_FAILED,
        stop::WORD_NOT_SYSTEMD,
        stop::WORD_CLOCK_INVALID,
        stop::WORD_RESUME_NOT_SCHEDULED,
        stop::WORD_RESUME_UNVERIFIED,
        stop::WORD_MARKER_NOT_WRITTEN,
        stop::WORD_AUDIT_FAILED,
        stop::WORD_SPOOL_FAILED,
        quarantine::WORD_QUARANTINED,
        quarantine::WORD_INVALID,
        quarantine::WORD_IO,
        quarantine::WORD_NO_SUCH_FILE,
        quarantine::WORD_SYMLINK,
        quarantine::WORD_NOT_DIRECTORY,
        quarantine::WORD_NOT_REGULAR,
        quarantine::WORD_HARD_LINKED,
        quarantine::WORD_SIZE_CHANGED,
        quarantine::WORD_DIGEST,
        quarantine::WORD_MOUNT_POINT,
        quarantine::WORD_PROTECTED,
        quarantine::WORD_PROTECTED_UNKNOWN,
        quarantine::WORD_UNSUPPORTED_FS,
        quarantine::WORD_MOUNT_TABLE,
        quarantine::WORD_ENTRY_EXISTS,
        quarantine::WORD_STORE_FULL,
        quarantine::WORD_DISK_LOW,
        quarantine::WORD_VAULT_UNTRUSTED,
        quarantine::WORD_STORE_WRITE,
        quarantine::WORD_STAGING_TAKEN,
        quarantine::WORD_COPIED_NOT_REMOVED,
        quarantine::WORD_CHANGED,
        quarantine::WORD_OPENAT2_UNSUPPORTED,
        quarantine::WORD_CHANGED_NOT_RESTORED,
        quarantine::WORD_OTHER_LINK,
        quarantine::WORD_WORKER_UNAVAILABLE,
        quarantine::WORD_WORKER_LOST,
        restore::WORD_RESTORED,
        restore::WORD_NO_SUCH_ENTRY,
        restore::WORD_ENTRY_CORRUPT,
        restore::WORD_TARGET_EXISTS,
        restore::WORD_PARENT_CHANGED,
        restore::WORD_RESTORE_WRITE,
        restore::WORD_MODE_NOT_KEPT,
        restore::WORD_SETID_UNSUPPORTED,
        restore::WORD_ENTRY_KEPT,
    ];
    for word in words {
        assert!(agent_channel::outcome::valid_reason(word), "{word}");
    }
    Ok(())
}


const SCHEDULE_NOW: u64 = 10_000;


const MICROS_PER_SECOND: u64 = 1_000_000;


#[tokio::test]
async fn a_scheduled_reboot_spools_a_success_line() -> TestResult {
    let _logging = scoped_logging();
    let mut rig = rig(GOOD)?;
    let system = rig.dir.path().join("system");
    fs::create_dir(&system)?;
    let scheduled = rig.dir.path().join("scheduled");
    let written = scheduled.clone();
    rig.reboot = RebootEnv {
        now: Box::new(|| Some(SCHEDULE_NOW)),
        run: Box::new(move |_spec| {
            let text = format!("USEC={}\nMODE=reboot\n", (SCHEDULE_NOW + REBOOT_DEADLINE) * MICROS_PER_SECOND);
            fs::write(&written, text).inspect_err(|error| tracing::error!(%error, "test write")).ok();
            Box::pin(async { Ok(Vec::new()) })
        }),
        read: agent_linux::kill::read_capped,
        shutdown: PathBuf::from("/usr/sbin/shutdown"),
        systemd_dir: system,
        scheduled,
    };
    run_orders(&rig, vec![order_of(&reboot_command(FIRST)).ok_or("order")?]).await?;
    assert_eq!(event_lines(&rig)?, vec![expected_line("reboot", FIRST, "success", "ok")]);
    Ok(())
}


fn watching_audit(inner: Box<SharedAuditFn>, spool: PathBuf, seen: AuditSeen) -> Box<SharedAuditFn> {
    Box::new(move |entry| {
        let lines = fs::read_to_string(&spool).map_or(0, |text| text.lines().count());
        seen.lock().push((entry.action.clone(), lines));
        inner(entry)
    })
}


#[tokio::test]
async fn the_line_is_spooled_after_every_audit_record_of_the_order_never_before() -> TestResult {
    let _logging = scoped_logging();
    let mut rig = rig(GOOD)?;
    let seen: AuditSeen = Arc::default();
    let inner = std::mem::replace(&mut rig.audit, Box::new(|_| Err(core_audit::error::AuditError::LogPoisoned)));
    rig.audit = watching_audit(inner, rig.outcomes.spool.clone(), Arc::clone(&seen));
    let work = tempfile::Builder::new().prefix("w-").tempdir()?;
    let file = work.path().join("victim");
    fs::write(&file, QUARANTINED)?;
    run_orders(
        &rig,
        vec![
            order_of(&kill_command(1, FIRST)).ok_or("order")?,
            order_of(&reboot_command(SECOND)).ok_or("order")?,
            order_of(&stop_command(THIRD)).ok_or("order")?,
            order_of(&quarantine_command(&file, FOURTH)).ok_or("order")?,
            order_of(&restore_command(FIRST, FIFTH)).ok_or("order")?,
        ],
    )
    .await?;
    let counts: Vec<(String, usize)> = seen.lock().clone();
    let expected = [
        ("command.kill", 0),
        ("command.reboot", 1),
        ("command.stop", SECOND as usize),
        ("command.quarantine.started", THIRD as usize),
        ("command.quarantine", THIRD as usize),
        ("command.restore_quarantine.started", FOURTH as usize),
        ("command.restore_quarantine", FOURTH as usize),
    ];
    assert_eq!(
        counts,
        expected.iter().map(|(action, lines)| ((*action).to_owned(), *lines)).collect::<Vec<_>>()
    );
    assert_eq!(event_lines(&rig)?.len(), FIFTH as usize);
    Ok(())
}


const STAT_MIDDLE_FIELDS: usize = 12;


const KILL_TICKS: u64 = 1;


const EXITS_ON_SECOND_POLL: usize = 2;


const OWN_GROUP: &str = "/system.slice/ostyr-agent.service";


fn injected_boot(_cap: usize) -> std::io::Result<Vec<u8>> {
    Ok(format!("{KILL_BOOT}\n").into_bytes())
}


fn injected_namespace() -> std::io::Result<u64> {
    Ok(agent_linux::kill::INIT_PID_NAMESPACE_INODE)
}


fn injected_open(_pid: rustix::process::Pid) -> Result<std::os::fd::OwnedFd, rustix::io::Errno> {
    Ok(std::os::fd::OwnedFd::from(
        fs::File::open("/dev/null").map_err(|_error| rustix::io::Errno::IO)?,
    ))
}


fn injected_proc(_pid: rustix::process::Pid, name: &str, _cap: usize) -> std::io::Result<Vec<u8>> {
    if name == "stat" {
        let tokens: Vec<String> = ["S", "1", "1", "1", "0", "-1", "0"]
            .iter()
            .map(|token| (*token).to_owned())
            .chain((0..STAT_MIDDLE_FIELDS).map(|_field| "0".to_owned()))
            .chain([KILL_TICKS.to_string(), "0".to_owned()])
            .collect();
        Ok(format!("42 (worker) {}", tokens.join(" ")).into_bytes())
    } else {
        Ok(b"0::/other.slice\n".to_vec())
    }
}


fn injected_kill(exits_on_poll: usize) -> KillEnv {
    let polls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    KillEnv {
        read_boot_id: injected_boot,
        namespace: injected_namespace,
        open: injected_open,
        read_proc: injected_proc,
        readable: Box::new(move |_fd| Ok(polls.fetch_add(1, Ordering::SeqCst) + 1 >= exits_on_poll)),
        send: |_fd| Ok(()),
        own_cgroup: Some(OWN_GROUP.to_owned()),
    }
}


#[tokio::test]
async fn a_kill_line_is_a_success_only_when_the_process_was_seen_to_exit() -> TestResult {
    let _logging = scoped_logging();
    let killed = Rig {
        kill: injected_kill(EXITS_ON_SECOND_POLL),
        ..rig(GOOD)?
    };
    let not_exited = Rig {
        kill: injected_kill(usize::MAX),
        ..rig(GOOD)?
    };
    run_orders(&killed, vec![order_of(&kill_command(PID, FIRST)).ok_or("order")?]).await?;
    run_orders(&not_exited, vec![order_of(&kill_command(PID, SECOND)).ok_or("order")?]).await?;
    assert_eq!(event_lines(&killed)?, vec![expected_line("kill", FIRST, "success", "ok")]);
    assert_eq!(
        event_lines(&not_exited)?,
        vec![expected_line("kill", SECOND, "failure", "signalled_not_exited")]
    );
    Ok(())
}


const POLICY_TEXT: &str = "settings:\n  poll_millis: 7\n";


const FLOOD: u64 = 6;


fn refusing_spawn(_name: &'static str, _job: Box<dyn FnOnce() + Send + 'static>) -> std::io::Result<()> {
    Err(std::io::Error::other("no thread"))
}


fn change_order(version: u64, sequence: u64) -> AdminOrder {
    order(
        AdminKind::ChangePolicy {
            version,
            policy: POLICY_TEXT.to_owned(),
        },
        sequence,
    )
}


fn gated_policy(rig: &Rig, spawn: agent_channel::types::SpawnFn) -> Result<crate::types::GatedPolicy, Box<dyn std::error::Error>> {
    let ticks = Arc::new(AtomicU64::new(0));
    let (hooks, entered, release) = crate::support::gated_hooks(&ticks);
    let log = Arc::new(open_file_log(&rig.dir.path().join("policy-audit"))?);
    let audit: Arc<SharedAuditFn> = Arc::from(shared_log_audit(&log));
    let sink = OutcomeSink {
        spawn,
        ..crate::support::same_sink(&rig.outcomes)
    };
    let policy = crate::support::policy_env_with(&rig.settings, &rig.state, Arc::new(sink), &audit, true, Some(hooks))?;
    Ok((Arc::new(policy), entered, release))
}


fn started_count(rig: &Rig) -> Result<usize, Box<dyn std::error::Error>> {
    Ok(fs::read_to_string(rig.dir.path().join("policy-audit"))?
        .lines()
        .filter(|line| line.contains("policy.change_started"))
        .count())
}


fn reasons(rig: &Rig) -> Result<Vec<(String, String)>, Box<dyn std::error::Error>> {
    Ok(event_lines(rig)?
        .iter()
        .filter_map(|line| line.pointer("/agent/command").and_then(Value::as_object))
        .filter_map(|command| Some((command.get("kind")?.as_str()?.to_owned(), command.get("reason")?.as_str()?.to_owned())))
        .collect())
}


#[test]
fn a_change_policy_command_is_queued_as_its_version_and_text_with_its_own_kind() -> TestResult {
    let (sender, mut receiver) = admin_queue();
    let execute = admin_execute_fn(sender, Arc::new(AtomicBool::new(false)));
    let queued = command(
        Action::ChangePolicy {
            version: THIRD,
            policy: POLICY_TEXT.to_owned(),
        },
        FIRST,
    );
    assert_eq!(execute(queued), Ok(()));
    let received = receiver.try_recv()?;
    assert_eq!(kind_name(&received.kind), "change_policy");
    assert_eq!(
        received.kind,
        AdminKind::ChangePolicy {
            version: THIRD,
            policy: POLICY_TEXT.to_owned()
        }
    );
    Ok(())
}


#[tokio::test]
async fn a_change_policy_order_is_never_run_as_an_isolation_order() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig(GOOD)?;
    let channel = addresses(&[PLATFORM_CHANNEL])?;
    let env = env(&rig, never_called, &channel);
    assert!(matches!(run_order(&env, &change_order(1, FIRST)).await, Err(IsolationError::Usage)));
    Ok(())
}


#[tokio::test]
async fn a_policy_change_waiting_for_its_reload_never_delays_the_next_order() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig(GOOD)?;
    let channel = addresses(&[PLATFORM_CHANNEL])?;
    let (policy, entered, release) = gated_policy(&rig, agent_channel::blocking::spawn_named)?;
    let gated = AdminEnv {
        policy: &policy,
        ..env(&rig, fake_nft, &channel)
    };
    let (sender, receiver) = admin_queue();
    sender.try_send(change_order(1, FIRST))?;
    sender.try_send(order(AdminKind::Ping, SECOND))?;
    drop(sender);
    let guard = Duration::from_secs(HANG_GUARD_OUTCOME_SECONDS);
    tokio::time::timeout(guard, run_admin_worker(receiver, &gated, &AtomicBool::new(false))).await?;
    entered.recv_timeout(guard)?;
    assert!(policy.slot.load(Ordering::SeqCst));
    assert_eq!(reasons(&rig)?, vec![("ping".to_owned(), "ok".to_owned())]);
    release.send(())?;
    assert!(crate::support::slot_freed(&policy.slot));
    assert_eq!(
        reasons(&rig)?,
        vec![
            ("ping".to_owned(), "ok".to_owned()),
            ("change_policy".to_owned(), "unconfirmed".to_owned())
        ]
    );
    Ok(())
}


#[tokio::test]
async fn a_flood_of_policy_changes_takes_one_slot_and_one_thread_and_the_rest_are_busy() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig(GOOD)?;
    let channel = addresses(&[PLATFORM_CHANNEL])?;
    let (policy, entered, release) = gated_policy(&rig, agent_channel::blocking::spawn_named)?;
    let gated = AdminEnv {
        policy: &policy,
        ..env(&rig, fake_nft, &channel)
    };
    let (sender, receiver) = admin_queue();
    (1..=FLOOD).try_for_each(|sequence| sender.try_send(change_order(sequence, sequence)).map_err(|error| error.to_string()))?;
    drop(sender);
    let guard = Duration::from_secs(HANG_GUARD_OUTCOME_SECONDS);
    tokio::time::timeout(guard, run_admin_worker(receiver, &gated, &AtomicBool::new(false))).await?;
    entered.recv_timeout(guard)?;
    assert_eq!(started_count(&rig)?, 1);
    let busy: Vec<_> = reasons(&rig)?.into_iter().filter(|(_, reason)| reason == "busy").collect();
    assert_eq!(busy.len(), usize::try_from(FLOOD)? - 1);
    release.send(())?;
    assert!(crate::support::slot_freed(&policy.slot));
    assert_eq!(started_count(&rig)?, 1);
    Ok(())
}


#[tokio::test]
async fn a_refused_thread_start_is_apply_failed_and_frees_the_slot() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig(GOOD)?;
    let channel = addresses(&[PLATFORM_CHANNEL])?;
    let (policy, _entered, _release) = gated_policy(&rig, refusing_spawn)?;
    let gated = AdminEnv {
        policy: &policy,
        ..env(&rig, fake_nft, &channel)
    };
    let (sender, receiver) = admin_queue();
    sender.try_send(change_order(1, FIRST))?;
    drop(sender);
    run_admin_worker(receiver, &gated, &AtomicBool::new(false)).await;
    assert!(!policy.slot.load(Ordering::SeqCst));
    assert_eq!(reasons(&rig)?, vec![("change_policy".to_owned(), "apply_failed".to_owned())]);
    Ok(())
}


#[test]
fn a_scan_command_is_queued_with_its_path_and_its_own_kind() -> TestResult {
    let (sender, mut receiver) = admin_queue();
    let execute = admin_execute_fn(sender, Arc::new(AtomicBool::new(false)));
    assert_eq!(execute(command(Action::AvScan { path: "/srv/a".to_owned() }, FIRST)), Ok(()));
    let received = receiver.try_recv()?;
    assert_eq!(received, order(AdminKind::AvScan { path: "/srv/a".to_owned() }, FIRST));
    assert_eq!(kind_name(&received.kind), "av_scan");
    Ok(())
}


#[tokio::test]
async fn a_scan_order_is_never_run_as_an_isolation_order() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig(GOOD)?;
    let channel = addresses(&[PLATFORM_CHANNEL])?;
    let env = env(&rig, never_called, &channel);
    let queued = order(AdminKind::AvScan { path: "/srv/a".to_owned() }, FIRST);
    assert!(matches!(run_order(&env, &queued).await, Err(IsolationError::Usage)));
    Ok(())
}


#[tokio::test]
async fn a_scan_held_by_clamd_never_delays_an_isolate_and_a_flood_of_scans_is_busy() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig(GOOD)?;
    let channel = addresses(&[PLATFORM_CHANNEL])?;
    let listener = crate::av_scan::listen(&rig.dir.path().join("run/clamd.ctl"))?;
    let (entered, release) = crate::av_scan::holding(listener);
    let scan_root = tempfile::Builder::new().prefix("scanned-").tempdir()?;
    let path = scan_root.path().join("sample");
    fs::write(&path, "x")?;
    let scan = |sequence| {
        let text = path.display().to_string();
        order(AdminKind::AvScan { path: text }, sequence)
    };
    let (sender, receiver) = admin_queue();
    (1..=FLOOD).try_for_each(|sequence| sender.try_send(scan(sequence)).map_err(|error| error.to_string()))?;
    sender.try_send(order(AdminKind::Isolate, FLOOD + 1))?;
    drop(sender);
    let guard = Duration::from_secs(HANG_GUARD_OUTCOME_SECONDS);
    let admin = env(&rig, fake_nft, &channel);
    tokio::time::timeout(guard, run_admin_worker(receiver, &admin, &AtomicBool::new(false))).await?;
    entered.recv_timeout(guard)?;
    assert!(rig.av_scan.slot.load(Ordering::SeqCst));
    let settled = reasons(&rig)?;
    let busy = settled.iter().filter(|(kind, reason)| kind == "av_scan" && reason == "scan_busy").count();
    assert_eq!(busy, usize::try_from(FLOOD)? - 1);
    assert_eq!(settled.last(), Some(&("isolate".to_owned(), "ok".to_owned())));
    release.send(())?;
    assert!(crate::support::slot_freed(&rig.av_scan.slot));
    assert_eq!(reasons(&rig)?.last(), Some(&("av_scan".to_owned(), "ok".to_owned())));
    Ok(())
}


fn update_order(version: &str, sequence: u64) -> Result<AdminOrder, Box<dyn std::error::Error>> {
    let signed = crate::stage_support::stage_order(version, crate::stage_support::STAGE_SEED, sequence)?;
    Ok(order(
        AdminKind::Update {
            version: signed.version,
            sha256: signed.sha256,
            size: signed.size,
            signature: signed.signature,
        },
        sequence,
    ))
}


fn gated_update(rig: &Rig, spawn: agent_channel::types::SpawnFn) -> Result<crate::types::GatedUpdate, Box<dyn std::error::Error>> {
    let (fetch, entered, release) = crate::stage_support::gated_fetch();
    let log = Arc::new(open_file_log(&rig.dir.path().join("update-audit"))?);
    let audit: Arc<SharedAuditFn> = Arc::from(shared_log_audit(&log));
    let sink = OutcomeSink {
        spawn,
        ..crate::support::same_sink(&rig.outcomes)
    };
    let update = crate::stage_support::stage_env(rig.dir.path(), &rig.state, Arc::new(sink), &audit, fetch)?;
    Ok((Arc::new(update), entered, release))
}


#[test]
fn an_update_command_is_queued_as_its_signed_tuple_with_its_own_kind() -> TestResult {
    let (sender, mut receiver) = admin_queue();
    let execute = admin_execute_fn(sender, Arc::new(AtomicBool::new(false)));
    let signed = crate::stage_support::stage_order("0.2.0", crate::stage_support::STAGE_SEED, FIRST)?;
    let queued = command(
        Action::Update {
            version: signed.version.clone(),
            sha256: signed.sha256.clone(),
            size: signed.size,
            release_signature: signed.signature,
        },
        FIRST,
    );
    assert_eq!(execute(queued), Ok(()));
    let received = receiver.try_recv()?;
    assert_eq!(kind_name(&received.kind), "update");
    assert_eq!(
        received.kind,
        AdminKind::Update {
            version: signed.version,
            sha256: signed.sha256,
            size: signed.size,
            signature: signed.signature,
        }
    );
    Ok(())
}


#[tokio::test]
async fn an_update_order_is_never_run_as_an_isolation_order() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig(GOOD)?;
    let channel = addresses(&[PLATFORM_CHANNEL])?;
    let env = env(&rig, never_called, &channel);
    assert!(matches!(
        run_order(&env, &update_order("0.2.0", FIRST)?).await,
        Err(IsolationError::Usage)
    ));
    Ok(())
}


/// The update thread owns a clone of its environment until its end.
fn update_thread_ended(update: &Arc<agent_linux::update_stage::StageEnv>) -> bool {
    (0..crate::support::SLOT_POLLS).any(|_| {
        let ended = Arc::strong_count(update) == 1;
        if !ended {
            std::thread::sleep(Duration::from_millis(crate::support::SLOT_POLL_MILLIS));
        }
        ended
    })
}


#[tokio::test]
async fn an_update_fetch_in_flight_never_delays_an_isolate_or_a_ping_and_a_second_update_is_busy() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig(GOOD)?;
    let channel = addresses(&[PLATFORM_CHANNEL])?;
    let (update, entered, release) = gated_update(&rig, agent_channel::blocking::spawn_named)?;
    let gated = AdminEnv {
        update: &update,
        ..env(&rig, fake_nft, &channel)
    };
    let (sender, receiver) = admin_queue();
    sender.try_send(update_order("0.2.0", FIRST)?)?;
    sender.try_send(order(AdminKind::Ping, SECOND))?;
    sender.try_send(update_order("0.2.0", THIRD)?)?;
    drop(sender);
    let guard = Duration::from_secs(HANG_GUARD_OUTCOME_SECONDS);
    tokio::time::timeout(guard, run_admin_worker(receiver, &gated, &AtomicBool::new(false))).await?;
    entered.recv_timeout(guard)?;
    assert!(update.slot.0.load(Ordering::SeqCst));
    assert_eq!(
        reasons(&rig)?,
        vec![("ping".to_owned(), "ok".to_owned()), ("update".to_owned(), "busy".to_owned())]
    );
    release.send(())?;
    assert!(update_thread_ended(&update));
    assert!(update.slot.0.load(Ordering::SeqCst));
    assert_eq!(reasons(&rig)?.len(), THREE_LINES);
    assert_eq!(reasons(&rig)?.last(), Some(&("update".to_owned(), "ok".to_owned())));
    assert_eq!(
        agent_linux::stop::end_reason_of(&update.end.reason),
        agent_linux::model::EndReason::Update
    );
    assert_eq!(
        fs::read(rig.dir.path().join("root/usr/local/bin/ostyr-agent-linux"))?,
        crate::stage_support::STAGE_CONTENT
    );
    Ok(())
}


#[tokio::test]
async fn a_refused_update_thread_start_is_fetch_failed_and_frees_the_slot() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig(GOOD)?;
    let channel = addresses(&[PLATFORM_CHANNEL])?;
    let (update, _entered, _release) = gated_update(&rig, refusing_spawn)?;
    let gated = AdminEnv {
        update: &update,
        ..env(&rig, fake_nft, &channel)
    };
    let (sender, receiver) = admin_queue();
    sender.try_send(update_order("0.2.0", FIRST)?)?;
    drop(sender);
    run_admin_worker(receiver, &gated, &AtomicBool::new(false)).await;
    assert!(!update.slot.0.load(Ordering::SeqCst));
    assert_eq!(reasons(&rig)?, vec![("update".to_owned(), "fetch_failed".to_owned())]);
    assert_eq!(agent_linux::stop::end_reason_of(&update.end.reason), agent_linux::model::EndReason::None);
    Ok(())
}


const THREE_LINES: usize = 3;


const SETTLE_SECONDS: u32 = 7;


const HELD_POLLS: u64 = 12_000;


const HELD_POLL_MILLIS: u64 = 10;


const ENTERED_FILE: &str = "deploy-entered";


const RELEASE_FILE: &str = "deploy-release";


fn deploy_target() -> DeployTarget {
    DeployTarget {
        manager: PackageManager::Apt,
        package: "tree".to_owned(),
        version: "2.1.1-2".to_owned(),
        service: Some("tree.service".to_owned()),
        settle_seconds: SETTLE_SECONDS,
    }
}


fn deploy_action() -> Action {
    let target = deploy_target();
    Action::DeployPackage {
        manager: target.manager,
        package: target.package,
        version: target.version,
        service: target.service,
        settle_seconds: target.settle_seconds,
    }
}


fn file_appears(path: &Path) -> bool {
    (0..HELD_POLLS).any(|_| {
        let present = path.exists();
        if !present {
            std::thread::sleep(Duration::from_millis(HELD_POLL_MILLIS));
        }
        present
    })
}


/// Adds its sequence to the entered file, then waits for the release file.
fn held_body(env: &DeployEnv, order: &DeployOrder, _progress: &DeployProgress) -> Option<agent_linux::types::DeployEnded> {
    let entered = crate::support::append(&env.directory.join(ENTERED_FILE), &format!("{}\n", order.sequence));
    Some(if entered.is_err() {
        Err("state_unwritable")
    } else {
        file_appears(&env.directory.join(RELEASE_FILE)).then_some("ok").ok_or("interrupted")
    })
}


fn held_env(rig: &Rig) -> Result<DeployEnv, Box<dyn std::error::Error>> {
    let base = production_deploy_env(
        "t1".to_owned(),
        Arc::clone(&rig.deploy.audit),
        Arc::clone(&rig.deploy.sink),
        rig.dir.path().to_path_buf(),
        open_state_dir(&rig.dir.path().join("cursor"))?,
        crate::deploy_machine::machine_run,
    );
    Ok(DeployEnv { body: held_body, ..base })
}


fn deploying(rig: &Rig, spawn: agent_channel::types::SpawnFn) -> Result<Arc<DeployEnv>, Box<dyn std::error::Error>> {
    Ok(Arc::new(DeployEnv {
        sink: Arc::new(OutcomeSink {
            spawn,
            ..crate::support::same_sink(&rig.outcomes)
        }),
        ..held_env(rig)?
    }))
}


fn settled_words(rig: &Rig) -> Result<Vec<AuditRow>, Box<dyn std::error::Error>> {
    Ok(commands_of(&records(rig)?)
        .into_iter()
        .map(|(action, target, _result, reason)| (action, target, reason))
        .collect())
}


fn settled(action: &str, sequence: u64, reason: &str) -> AuditRow {
    (format!("command.{action}"), format!("sequence {sequence}"), reason.to_owned())
}


#[test]
fn a_deploy_command_is_queued_as_its_own_target_with_its_own_kind() -> TestResult {
    let (sender, mut receiver) = admin_queue();
    let execute = admin_execute_fn(sender, Arc::new(AtomicBool::new(false)));
    let sent = Command {
        key_class: KeyClass::Sensitive,
        issued_at: FOURTH,
        ..command(deploy_action(), THIRD)
    };
    assert_eq!(execute(sent), Ok(()));
    let received = receiver.try_recv()?;
    assert_eq!(kind_name(&received.kind), "deploy_package");
    let expected = AdminOrder {
        kind: AdminKind::DeployPackage(deploy_target()),
        sequence: THIRD,
        key_class: KeyClass::Sensitive,
        issued_at: FOURTH,
    };
    assert_eq!(received, expected);
    Ok(())
}


#[tokio::test]
async fn a_deploy_order_is_never_run_as_an_isolation_order() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig(GOOD)?;
    let channel = addresses(&[PLATFORM_CHANNEL])?;
    let env = env(&rig, never_called, &channel);
    let queued = order(AdminKind::DeployPackage(deploy_target()), FIRST);
    assert!(matches!(run_order(&env, &queued).await, Err(IsolationError::Usage)));
    Ok(())
}


#[tokio::test]
async fn an_isolate_settles_during_a_held_deploy_and_a_second_deploy_is_busy() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig(GOOD)?;
    let channel = addresses(&[PLATFORM_CHANNEL])?;
    let deploy = deploying(&rig, agent_channel::blocking::spawn_named)?;
    let held = AdminEnv {
        deploy: &deploy,
        ..env(&rig, fake_nft, &channel)
    };
    let (sender, receiver) = admin_queue();
    sender.try_send(AdminOrder {
        key_class: KeyClass::Sensitive,
        issued_at: FIFTH,
        ..order(AdminKind::DeployPackage(deploy_target()), FIRST)
    })?;
    sender.try_send(order(AdminKind::Isolate, SECOND))?;
    sender.try_send(order(AdminKind::DeployPackage(deploy_target()), THIRD))?;
    drop(sender);
    let guard = Duration::from_secs(HANG_GUARD_OUTCOME_SECONDS);
    tokio::time::timeout(guard, run_admin_worker(receiver, &held, &AtomicBool::new(false))).await?;
    assert!(file_appears(&rig.dir.path().join(ENTERED_FILE)));
    assert!(deploy.slot.0.load(Ordering::SeqCst));
    assert_eq!(
        settled_words(&rig)?,
        vec![settled("isolate", SECOND, "-"), settled("deploy_package", THIRD, "busy")]
    );
    assert_eq!(
        event_lines(&rig)?,
        vec![
            expected_line("isolate", SECOND, "success", "ok"),
            expected_line("deploy_package", THIRD, "failure", "busy"),
        ]
    );
    fs::write(rig.dir.path().join(RELEASE_FILE), "")?;
    assert!(crate::support::slot_freed(&deploy.slot.0));
    assert_eq!(fs::read_to_string(rig.dir.path().join(ENTERED_FILE))?, "1\n");
    assert_eq!(settled_words(&rig)?.last(), Some(&settled("deploy_package", FIRST, "-")));
    let lines = event_lines(&rig)?;
    assert_eq!(lines.len(), THREE_LINES);
    let last = lines.last().and_then(|line| line.pointer("/agent/command")).ok_or("no deploy line")?;
    let expected = serde_json::json!({
        "kind": "deploy_package", "key_class": "sensitive", "sequence": FIRST, "issued_at": FIFTH, "reason": "ok"
    });
    assert_eq!(last, &expected);
    Ok(())
}


#[tokio::test]
async fn a_refused_deploy_thread_is_apply_failed_runs_nothing_and_frees_the_slot() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig(GOOD)?;
    let channel = addresses(&[PLATFORM_CHANNEL])?;
    let deploy = deploying(&rig, refusing_spawn)?;
    let refused = AdminEnv {
        deploy: &deploy,
        ..env(&rig, never_called, &channel)
    };
    let (sender, receiver) = admin_queue();
    sender.try_send(order(AdminKind::DeployPackage(deploy_target()), FIRST))?;
    drop(sender);
    run_admin_worker(receiver, &refused, &AtomicBool::new(false)).await;
    assert!(!deploy.slot.0.load(Ordering::SeqCst));
    assert!(!rig.dir.path().join(ENTERED_FILE).exists());
    assert_eq!(settled_words(&rig)?, vec![settled("deploy_package", FIRST, "apply_failed")]);
    assert_eq!(
        event_lines(&rig)?,
        vec![expected_line("deploy_package", FIRST, "failure", "apply_failed")]
    );
    Ok(())
}


#[tokio::test]
async fn a_refusal_whose_audit_append_fails_still_gets_its_line() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig(GOOD)?;
    let channel = addresses(&[PLATFORM_CHANNEL])?;
    let deploy = Arc::new(DeployEnv {
        audit: Arc::new(|_entry| Err(core_audit::error::AuditError::LogPoisoned)),
        slot: agent_linux::deploy_slot::DeploySlot(Arc::new(AtomicBool::new(true))),
        ..held_env(&rig)?
    });
    let broken = AdminEnv {
        deploy: &deploy,
        ..env(&rig, never_called, &channel)
    };
    let (sender, receiver) = admin_queue();
    sender.try_send(order(AdminKind::DeployPackage(deploy_target()), FIRST))?;
    drop(sender);
    run_admin_worker(receiver, &broken, &AtomicBool::new(false)).await;
    assert_eq!(event_lines(&rig)?, vec![expected_line("deploy_package", FIRST, "failure", "busy")]);
    assert!(deploy.slot.0.load(Ordering::SeqCst));
    Ok(())
}
