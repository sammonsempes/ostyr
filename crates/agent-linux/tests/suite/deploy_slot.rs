use crate::support::{captured_logs_at, epoch_now, scoped_logging, slot_freed, LEN_TWO};
use crate::types::TestResult;
use agent_channel::app::shared_log_audit;
use agent_channel::blocking::spawn_named;
use agent_channel::model::CommandKind;
use agent_channel::outcome::{kind_word, valid_reason};
use agent_command::deploy::{DEPLOY_FAILURE_WORDS, DEPLOY_SUCCESS_WORDS};
use agent_command::model::{KeyClass, PackageManager};
use agent_linux::cursor::open_state_directory;
use agent_linux::deploy_slot::{
    claim_slot, production_deploy_env, run_deploy_order, settle_deploy, settled_entry, spool_outcome, DeployEnv, DeployOrder, DeployProgress,
    DeploySlot, DeployTarget,
};
use agent_linux::deploy_words::{AUDIT_ONLY_WORDS, DEPLOY_WORDS, WORD_ALREADY_INSTALLED, WORD_BUSY, WORD_OK};
use agent_linux::model::{OutcomeSink, OutcomeTicket, SourceSettings};
use agent_linux::types::{DeployEnded, SpoolLock};
use arc_swap::ArcSwap;
use core_audit::error::AuditError;
use core_audit::log::open_file_log;
use core_audit::model::Outcome;
use serde_json::Value;
use std::error::Error;
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tempfile::tempdir;


const SEQUENCE: u64 = 41;


const NEXT_SEQUENCE: u64 = 42;


const ISSUED_AT: u64 = 1_800_000_000;


const SMALL_SPOOL: u64 = 1;


const ENVELOPE_LIMIT: usize = 1_048_576;


fn order() -> DeployOrder {
    DeployOrder {
        sequence: SEQUENCE,
        key_class: KeyClass::Sensitive,
        issued_at: ISSUED_AT,
        target: DeployTarget {
            manager: PackageManager::Apt,
            package: "tree".to_owned(),
            version: "2.1.1-2".to_owned(),
            service: None,
            settle_seconds: 0,
        },
    }
}


fn sink(directory: &Path, max_spool_bytes: u64) -> OutcomeSink {
    OutcomeSink {
        settings: Arc::new(ArcSwap::from_pointee(SourceSettings {
            max_spool_bytes,
            ..SourceSettings::default()
        })),
        lock: SpoolLock::default(),
        spool: directory.join("events"),
        sending: directory.join("events.sending"),
        now: epoch_now,
        failed: AtomicU64::new(0),
        spawn: spawn_named,
    }
}


fn refusing_body(_env: &DeployEnv, _order: &DeployOrder, _progress: &DeployProgress) -> Option<DeployEnded> {
    Some(Err("unsupported"))
}


fn env(directory: &Path) -> Result<DeployEnv, Box<dyn Error>> {
    let log = Arc::new(open_file_log(&directory.join("audit"))?);
    let base = production_deploy_env(
        "t1".to_owned(),
        Arc::from(shared_log_audit(&log)),
        Arc::new(sink(directory, SourceSettings::default().max_spool_bytes)),
        directory.to_path_buf(),
        open_state_directory(directory)?,
        crate::deploy_machine::machine_run,
    );
    Ok(DeployEnv { body: refusing_body, ..base })
}


fn json_lines(path: &Path) -> Result<Vec<Value>, Box<dyn Error>> {
    fs::read_to_string(path)?.lines().map(|line| Ok(serde_json::from_str(line)?)).collect()
}


fn text_at<'a>(value: &'a Value, pointer: &str) -> Option<&'a str> {
    value.pointer(pointer).and_then(Value::as_str)
}


#[test]
fn every_word_of_the_agent_is_in_the_shared_failure_list() -> TestResult {
    assert_eq!(
        DEPLOY_WORDS,
        [
            "unsupported",
            "busy",
            "apply_failed",
            "wrong_manager",
            "protected_package",
            "name_unverified",
            "unknown_package",
            "previous_unreadable",
            "state_unwritable",
            "state_pending",
            "install_failed",
            "install_unrecognised",
            "install_deadline",
            "install_killed",
            "would_remove",
            "would_downgrade",
            "held_package",
            "lock_busy",
            "unknown_version",
            "dpkg_interrupted",
            "health_version",
            "health_service",
            "rolled_back",
            "rollback_failed",
            "rollback_unavailable",
            "interrupted",
            "protected_package_lost",
        ]
    );
    assert!(valid_reason(WORD_OK) && DEPLOY_SUCCESS_WORDS.contains(&WORD_OK));
    let audit_only = [
        "already_installed",
        "state_corrupt",
        "state_mismatch",
        "policy_unreadable",
        "unchanged",
        "needed_by_another",
        "essential_package",
        "locked",
        "marked_for_removal",
    ];
    assert_eq!(AUDIT_ONLY_WORDS, audit_only);
    for word in AUDIT_ONLY_WORDS {
        assert!(valid_reason(word), "{word}");
        assert!(!DEPLOY_SUCCESS_WORDS.contains(&word) && !DEPLOY_FAILURE_WORDS.contains(&word), "{word}");
    }
    for word in DEPLOY_WORDS {
        assert!(valid_reason(word), "{word}");
        assert!(DEPLOY_FAILURE_WORDS.contains(&word), "{word}");
    }
    Ok(())
}


#[test]
fn the_slot_has_one_holder_and_is_free_again_when_the_guard_drops() -> TestResult {
    let slot = DeploySlot::default();
    let guard = claim_slot(&slot).ok_or("the first claim was refused")?;
    assert!(slot.0.load(Ordering::SeqCst));
    assert!(claim_slot(&slot).is_none());
    assert!(slot.0.load(Ordering::SeqCst));
    drop(guard);
    assert!(!slot.0.load(Ordering::SeqCst));
    assert!(claim_slot(&slot).is_some());
    Ok(())
}


#[test]
fn a_refused_order_ends_in_one_record_and_one_line() -> TestResult {
    let _logging = scoped_logging();
    let dir = tempdir()?;
    let env = env(dir.path())?;
    run_deploy_order(&env, &order());
    let records = json_lines(&dir.path().join("audit"))?;
    assert_eq!(records.len(), 1);
    let record = records.first().ok_or("no record")?;
    assert_eq!(text_at(record, "/action"), Some("command.deploy_package"));
    assert_eq!(text_at(record, "/target"), Some("sequence 41"));
    assert_eq!(text_at(record, "/parameters/result"), Some("failed"));
    assert_eq!(text_at(record, "/parameters/reason"), Some("unsupported"));
    let lines = json_lines(&dir.path().join("events"))?;
    assert_eq!(lines.len(), 1);
    let line = lines.first().ok_or("no line")?;
    assert_eq!(text_at(line, "/@timestamp"), Some("1970-01-01T00:00:00Z"));
    assert_eq!(text_at(line, "/event/outcome"), Some("failure"));
    let command = line.pointer("/agent/command").ok_or("no command")?;
    let expected = serde_json::json!({
        "kind": "deploy_package", "key_class": "sensitive", "sequence": SEQUENCE, "issued_at": ISSUED_AT, "reason": "unsupported"
    });
    assert_eq!(command, &expected);
    let text = fs::read_to_string(dir.path().join("events"))?;
    assert!(siem_ingest::parse::check_message(text.trim_end().as_bytes(), ENVELOPE_LIMIT).is_ok());
    Ok(())
}


#[test]
fn the_settled_record_carries_the_sequence_and_the_word_only() -> TestResult {
    let dir = tempdir()?;
    let env = env(dir.path())?;
    let done = settled_entry(&env, SEQUENCE, Ok(WORD_OK), None);
    assert_eq!(done.outcome, Outcome::Success);
    assert_eq!(done.tenant, "t1");
    assert_eq!(done.request_id, "command-deploy_package-41");
    assert_eq!(done.parameters.into_iter().collect::<Vec<_>>(), [("result".to_owned(), "ok".to_owned())]);
    let present = settled_entry(&env, SEQUENCE, Ok(WORD_ALREADY_INSTALLED), None);
    assert_eq!(present.outcome, Outcome::Success);
    assert!(present.parameters.contains_key("reason"));
    assert_eq!(present.parameters.get("result").map(String::as_str), Some("ok"));
    let refused = settled_entry(&env, SEQUENCE, Err(WORD_BUSY), None);
    assert_eq!(refused.outcome, Outcome::Failure);
    assert_eq!(refused.justification, None);
    let parameters: Vec<_> = refused.parameters.into_iter().collect();
    assert_eq!(parameters.len(), LEN_TWO);
    assert!(parameters.contains(&("result".to_owned(), "failed".to_owned())));
    assert!(parameters.contains(&("reason".to_owned(), "busy".to_owned())));
    Ok(())
}


fn finished_body(_env: &DeployEnv, _order: &DeployOrder, _progress: &DeployProgress) -> Option<DeployEnded> {
    Some(Ok("ok"))
}


#[test]
fn a_finished_body_is_a_success_line_written_after_its_record() -> TestResult {
    let _logging = scoped_logging();
    let dir = tempdir()?;
    let spool = dir.path().join("events");
    let base = env(dir.path())?;
    let inner = Arc::clone(&base.audit);
    let early = Arc::new(AtomicU64::new(0));
    let seen = Arc::clone(&early);
    let env = DeployEnv {
        body: finished_body,
        audit: Arc::new(move |entry| {
            seen.fetch_add(u64::from(spool.exists()), Ordering::SeqCst);
            inner(entry)
        }),
        ..base
    };
    run_deploy_order(&env, &order());
    assert_eq!(early.load(Ordering::SeqCst), 0);
    assert_eq!(json_lines(&dir.path().join("audit"))?.len(), 1);
    let lines = json_lines(&dir.path().join("events"))?;
    let line = lines.first().ok_or("no line")?;
    assert_eq!(text_at(line, "/event/outcome"), Some("success"));
    assert_eq!(text_at(line, "/agent/command/reason"), Some("ok"));
    Ok(())
}


fn unwinding_first_body(_env: &DeployEnv, order: &DeployOrder, _progress: &DeployProgress) -> Option<DeployEnded> {
    if order.sequence == SEQUENCE {
        std::panic::resume_unwind(Box::new("the deploy body unwinds"));
    }
    Some(Ok("ok"))
}


async fn hand_over(env: &Arc<DeployEnv>, sequence: u64) {
    let ticket = OutcomeTicket {
        sink: &env.sink,
        command: CommandKind::DeployPackage,
        kind: kind_word(CommandKind::DeployPackage),
        key_class: KeyClass::Sensitive,
        sequence,
        issued_at: ISSUED_AT,
    };
    settle_deploy(env, DeployOrder { sequence, ..order() }, &ticket).await;
}


#[tokio::test]
async fn a_body_that_panics_is_settled_frees_the_slot_and_the_next_order_runs() -> TestResult {
    let _logging = scoped_logging();
    let dir = tempdir()?;
    let env = Arc::new(DeployEnv {
        body: unwinding_first_body,
        ..env(dir.path())?
    });
    hand_over(&env, SEQUENCE).await;
    assert!(slot_freed(&env.slot.0));
    hand_over(&env, NEXT_SEQUENCE).await;
    assert!(slot_freed(&env.slot.0));
    let lines = json_lines(&dir.path().join("events"))?;
    let settled: Vec<_> = lines
        .iter()
        .map(|line| {
            (
                line.pointer("/agent/command/sequence").and_then(Value::as_u64),
                text_at(line, "/agent/command/reason"),
            )
        })
        .collect();
    assert_eq!(settled, [(Some(SEQUENCE), Some("apply_failed")), (Some(NEXT_SEQUENCE), Some("ok"))]);
    Ok(())
}


#[test]
fn a_failed_audit_append_is_logged_and_the_outcome_is_unchanged() -> TestResult {
    let dir = tempdir()?;
    let env = DeployEnv {
        audit: Arc::new(|_entry| Err(AuditError::LogPoisoned)),
        ..env(dir.path())?
    };
    let logs = captured_logs_at(tracing::Level::INFO, || run_deploy_order(&env, &order()))?;
    assert!(logs.contains("deploy audit failed"));
    let lines = json_lines(&dir.path().join("events"))?;
    let reasons: Vec<_> = lines.iter().filter_map(|line| text_at(line, "/agent/command/reason")).collect();
    assert_eq!(reasons, ["unsupported"]);
    Ok(())
}


#[test]
fn a_full_spool_and_a_failed_append_are_counted() -> TestResult {
    let _logging = scoped_logging();
    let dir = tempdir()?;
    let full = DeployEnv {
        sink: Arc::new(sink(dir.path(), SMALL_SPOOL)),
        ..env(dir.path())?
    };
    spool_outcome(&full, &order(), Ok(()));
    assert_eq!(full.sink.failed.load(Ordering::SeqCst), 1);
    assert!(!dir.path().join("events").exists());
    let blocked = env(dir.path())?;
    fs::create_dir(dir.path().join("events"))?;
    spool_outcome(&blocked, &order(), Err(WORD_BUSY));
    assert_eq!(blocked.sink.failed.load(Ordering::SeqCst), 1);
    Ok(())
}
