use crate::support::{dead_sink, dead_ticket, scoped_logging};
use crate::types::{AuditRow, Seen, TamperRow, TestResult};
use agent_channel::model::CommandKind;
use agent_linux::cursor::open_state_dir;
use agent_linux::error::SensorError;
use agent_linux::hostmetrics::parse_hostname;
use agent_linux::model::{CommandSpec, EndReason, StateDir, AGENT_UNIT_NAME, SYSTEMCTL_PATH};
use agent_linux::stop::{
    arm_spec, authorise_stop, consume_marker, end_reason_of, marker_text, marker_trusted, parse_marker, production_stop_env, remove_marker,
    resume_unit, run_stop_command, settle_stop, show_spec, spool_tamper, stop_entry, tamper_line, StopEnv, CHILD_PATH, STOP_MARKER, SYSTEMD_RUN_PATH,
    WORD_AUDIT_FAILED, WORD_CLOCK_INVALID, WORD_MARKER_NOT_WRITTEN, WORD_NOT_SYSTEMD, WORD_RESUME_NOT_SCHEDULED, WORD_RESUME_UNVERIFIED,
    WORD_SPOOL_FAILED,
};
use agent_linux::types::{SpoolLock, UpdateFuture};
use core_audit::model::Outcome;
use core_config::types::SharedAuditFn;
use parking_lot::Mutex;
use rustix::fs::{mknodat, FileType, Mode, CWD};
use serde_json::{json, Value};
use std::fs::{self, Permissions};
use std::io;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tempfile::{tempdir, TempDir};


const NOW: u64 = 1_000_000;


const RESUME: u32 = 600;


const LONG_NAME: usize = 300;


const SEQUENCE: u64 = 42;


const STAMP: &str = "2026-12-02T00:00:00Z";


const HOST: &str = "nas-1.lan";


const ENVELOPE_LIMIT: usize = 1_048_576;


const ACTIVE: &[u8] = b"ActiveState=active\n";


const OWNER: u32 = 0;


const FOREIGN_OWNER: u32 = 1;


const TWO: usize = 2;


const PRIVATE: u32 = 0o600;


const PERMISSION_BITS: u32 = 0o777;


const WORLD_READABLE: u32 = 0o644;


const GROUP_WRITABLE: u32 = 0o660;


const SETUID: u32 = 0o4600;


const SMALL_OUTPUT: u64 = 16;


const CAP_PLUS: usize = 200;


/// A forged marker of 64 KiB, and the length of the text it repeats.
const FORGED_BYTES: usize = 65_536;


const CONTROL_BYTES: usize = 8;


#[derive(Clone, Copy)]
enum Answer {
    Output(&'static [u8]),
    Fail,
}


struct Rig {
    dir: TempDir,
    state: StateDir,
    seen: Seen,
}


fn runner(seen: &Seen, answers: Vec<Answer>) -> Box<dyn Fn(CommandSpec) -> UpdateFuture + Send + Sync> {
    let log = Arc::clone(seen);
    let queue = Arc::new(Mutex::new(answers.into_iter().collect::<std::collections::VecDeque<_>>()));
    Box::new(move |spec| {
        log.lock().push((
            spec.program.clone(),
            spec.arguments.iter().map(|argument| argument.to_string_lossy().into_owned()).collect(),
            spec.environment.clone(),
        ));
        let next = queue.lock().pop_front();
        Box::pin(async move {
            match next {
                Some(Answer::Output(bytes)) => Ok(bytes.to_vec()),
                _ => Err(SensorError::Exit(Some(1))),
            }
        })
    })
}


fn stamp() -> String {
    STAMP.to_owned()
}


fn new_rig(answers: Vec<Answer>) -> Result<(Rig, StopEnv), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let state = open_state_dir(&dir.path().join("cursor"))?;
    let seen: Seen = Arc::default();
    let env = StopEnv {
        now: Box::new(|| Some(NOW)),
        run: runner(&seen, answers),
        systemd_dir: dir.path().to_path_buf(),
        ..production_stop_env(dir.path().join("spool"), SpoolLock::default(), stamp, Some(HOST.to_owned()))
    };
    Ok((Rig { dir, state, seen }, env))
}


fn good() -> Vec<Answer> {
    vec![Answer::Output(b""), Answer::Output(ACTIVE)]
}


fn audit_into(dir: &Path) -> Result<Box<SharedAuditFn>, Box<dyn std::error::Error>> {
    let log = Arc::new(core_audit::log::open_file_log(&dir.join("audit"))?);
    Ok(agent_channel::app::shared_log_audit(&log))
}


fn failing_audit() -> Box<SharedAuditFn> {
    Box::new(|_| Err(core_audit::error::AuditError::LogPoisoned))
}


fn read_or_empty(path: &Path) -> io::Result<String> {
    match fs::read_to_string(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(String::new()),
        other => other,
    }
}


fn spooled(rig: &Rig) -> Result<Vec<Value>, Box<dyn std::error::Error>> {
    read_or_empty(&rig.dir.path().join("spool"))?
        .lines()
        .map(|line| Ok(serde_json::from_str(line)?))
        .collect()
}


fn tamper_states(rig: &Rig) -> Result<Vec<TamperRow>, Box<dyn std::error::Error>> {
    Ok(spooled(rig)?
        .iter()
        .map(|line| {
            let tamper = line.pointer("/agent/tamper");
            (
                tamper
                    .and_then(|value| value.get("state"))
                    .and_then(Value::as_str)
                    .unwrap_or("-")
                    .to_owned(),
                tamper.and_then(|value| value.get("sequence")).and_then(Value::as_u64),
                tamper.and_then(|value| value.get("reason")).and_then(Value::as_str).map(str::to_owned),
            )
        })
        .collect())
}


fn marker_path(rig: &Rig) -> PathBuf {
    rig.dir.path().join(STOP_MARKER)
}


fn audits(rig: &Rig) -> Result<Vec<AuditRow>, Box<dyn std::error::Error>> {
    let text = |value: Option<&Value>| value.and_then(Value::as_str).unwrap_or("-").to_owned();
    fs::read_to_string(rig.dir.path().join("audit"))?
        .lines()
        .map(|line| {
            let record: Value = serde_json::from_str(line)?;
            Ok((
                text(record.get("action")),
                text(record.pointer("/parameters/result")),
                text(record.pointer("/parameters/reason")),
            ))
        })
        .collect()
}


#[test]
fn the_arm_command_holds_only_constants_and_digits_and_a_cleared_environment() -> TestResult {
    let (_rig, env) = new_rig(vec![])?;
    let spec = arm_spec(&env, SEQUENCE, RESUME);
    assert_eq!(spec.program, Path::new(SYSTEMD_RUN_PATH));
    let arguments: Vec<String> = spec.arguments.iter().map(|argument| argument.to_string_lossy().into_owned()).collect();
    assert_eq!(
        arguments,
        vec![
            "--unit=ostyr-agent-resume-42",
            "--on-active=600s",
            "--collect",
            "--quiet",
            "--",
            SYSTEMCTL_PATH,
            "start",
            AGENT_UNIT_NAME
        ]
    );
    assert_eq!(
        spec.environment,
        Some(vec![("LC_ALL".to_owned(), "C".to_owned()), ("PATH".to_owned(), CHILD_PATH.to_owned())])
    );
    assert_eq!(spec.accepted_codes, vec![0]);
    assert!(!arguments.iter().any(|argument| argument == "--scope" || argument == "--pipe"));
    assert_eq!(resume_unit(SEQUENCE), "ostyr-agent-resume-42");
    Ok(())
}


#[test]
fn the_read_back_asks_for_the_active_state_of_the_timer_of_this_sequence() -> TestResult {
    let (_rig, env) = new_rig(vec![])?;
    let spec = show_spec(&env, SEQUENCE);
    assert_eq!(spec.program, Path::new(SYSTEMCTL_PATH));
    let arguments: Vec<String> = spec.arguments.iter().map(|argument| argument.to_string_lossy().into_owned()).collect();
    assert_eq!(arguments, vec!["show", "-p", "ActiveState", "ostyr-agent-resume-42.timer"]);
    Ok(())
}


#[test]
fn the_marker_grammar_is_exactly_two_numbers_and_a_newline() -> TestResult {
    assert_eq!(marker_text(SEQUENCE, NOW), "42 1000000\n");
    assert_eq!(parse_marker("42 1000000\n"), Some((SEQUENCE, NOW)));
    assert_eq!(parse_marker("0 0\n"), Some((0, 0)));
    [
        "",
        "\n",
        "42 1000000",
        "42 1000000\n\n",
        "42  1\n",
        "+42 1\n",
        "42 -1\n",
        "4 2 1\n",
        "42\n",
        " 42 1\n",
        "42 1 \n",
        "a 1\n",
        "42 1e3\n",
    ]
    .into_iter()
    .for_each(|text| assert_eq!(parse_marker(text), None, "{text:?}"));
    assert_eq!(parse_marker("18446744073709551616 1\n"), None);
    Ok(())
}


#[tokio::test]
async fn the_stop_arms_reads_back_writes_the_marker_audits_spools_and_only_then_ends() -> TestResult {
    let _logging = scoped_logging();
    let (rig, env) = new_rig(good())?;
    let audit = audit_into(rig.dir.path())?;
    settle_stop(
        &env,
        &rig.state,
        "t1",
        &*audit,
        SEQUENCE,
        RESUME,
        &dead_ticket(&dead_sink(), CommandKind::Stop),
    )
    .await;
    assert_eq!(fs::read_to_string(marker_path(&rig))?, "42 1000600\n");
    assert_eq!(fs::metadata(marker_path(&rig))?.permissions().mode() & PERMISSION_BITS, PRIVATE);
    assert_eq!(tamper_states(&rig)?, vec![("stop_authorised".to_owned(), Some(SEQUENCE), None)]);
    assert_eq!(audits(&rig)?, vec![("command.stop".to_owned(), "authorised".to_owned(), "-".to_owned())]);
    assert_eq!(end_reason_of(&env.end_reason), EndReason::Stop);
    assert!(tokio::time::timeout(Duration::ZERO, env.end_requested.notified()).await.is_ok());
    let seen = rig.seen.lock();
    assert_eq!(seen.len(), TWO);
    assert_eq!(seen.first().map(|call| call.0.clone()), Some(PathBuf::from(SYSTEMD_RUN_PATH)));
    assert_eq!(seen.get(1).map(|call| call.0.clone()), Some(PathBuf::from(SYSTEMCTL_PATH)));
    Ok(())
}


#[tokio::test]
async fn a_stop_where_a_step_fails_never_ends_the_agent_and_says_why() -> TestResult {
    let _logging = scoped_logging();
    let cases: Vec<(&str, Vec<Answer>, &str)> = vec![
        ("arm fails", vec![Answer::Fail], WORD_RESUME_NOT_SCHEDULED),
        ("read-back fails", vec![Answer::Output(b""), Answer::Fail], WORD_RESUME_UNVERIFIED),
        (
            "timer inactive",
            vec![Answer::Output(b""), Answer::Output(b"ActiveState=inactive\n")],
            WORD_RESUME_UNVERIFIED,
        ),
        (
            "extra output",
            vec![Answer::Output(b""), Answer::Output(b"ActiveState=active\nSubState=waiting\n")],
            WORD_RESUME_UNVERIFIED,
        ),
        ("empty read-back", vec![Answer::Output(b""), Answer::Output(b"")], WORD_RESUME_UNVERIFIED),
    ];
    for (name, answers, word) in cases {
        let (rig, env) = new_rig(answers)?;
        env.latch.store(true, Ordering::SeqCst);
        let audit = audit_into(rig.dir.path())?;
        settle_stop(
            &env,
            &rig.state,
            "t1",
            &*audit,
            SEQUENCE,
            RESUME,
            &dead_ticket(&dead_sink(), CommandKind::Stop),
        )
        .await;
        assert_eq!(end_reason_of(&env.end_reason), EndReason::None, "{name}");
        assert!(!env.latch.load(Ordering::SeqCst), "{name}");
        assert!(!marker_path(&rig).exists(), "{name}");
        assert_eq!(
            tamper_states(&rig)?,
            vec![("stop_refused".to_owned(), Some(SEQUENCE), Some(word.to_owned()))],
            "{name}"
        );
        assert_eq!(
            audits(&rig)?,
            vec![("command.stop".to_owned(), "failed".to_owned(), word.to_owned())],
            "{name}"
        );
        assert!(
            tokio::time::timeout(Duration::ZERO, env.end_requested.notified()).await.is_err(),
            "{name}"
        );
    }
    Ok(())
}


#[tokio::test]
async fn a_stop_without_systemd_or_a_clock_runs_nothing() -> TestResult {
    let _logging = scoped_logging();
    let (rig, env) = new_rig(good())?;
    let plain = StopEnv {
        systemd_dir: rig.dir.path().join("missing"),
        ..env
    };
    let audit = audit_into(rig.dir.path())?;
    assert_eq!(
        authorise_stop(&plain, &rig.state, "t1", &*audit, SEQUENCE, RESUME).await,
        Err(WORD_NOT_SYSTEMD)
    );
    let linked = rig.dir.path().join("link");
    symlink(rig.dir.path(), &linked)?;
    let through_link = StopEnv {
        systemd_dir: linked,
        ..plain
    };
    assert_eq!(
        authorise_stop(&through_link, &rig.state, "t1", &*audit, SEQUENCE, RESUME).await,
        Err(WORD_NOT_SYSTEMD)
    );
    let no_clock = StopEnv {
        now: Box::new(|| None),
        systemd_dir: rig.dir.path().to_path_buf(),
        ..through_link
    };
    assert_eq!(
        authorise_stop(&no_clock, &rig.state, "t1", &*audit, SEQUENCE, RESUME).await,
        Err(WORD_CLOCK_INVALID)
    );
    assert!(rig.seen.lock().is_empty());
    Ok(())
}


#[tokio::test]
async fn a_marker_that_cannot_be_written_is_refused_and_the_timer_is_left_harmless() -> TestResult {
    let _logging = scoped_logging();
    let (rig, env) = new_rig(good())?;
    fs::create_dir(rig.dir.path().join("stop-authorised.tmp"))?;
    let audit = audit_into(rig.dir.path())?;
    assert_eq!(
        authorise_stop(&env, &rig.state, "t1", &*audit, SEQUENCE, RESUME).await,
        Err(WORD_MARKER_NOT_WRITTEN)
    );
    assert!(read_or_empty(&rig.dir.path().join("audit"))?.is_empty());
    Ok(())
}


#[tokio::test]
async fn a_failing_audit_or_spool_after_the_marker_refuses_the_stop_and_removes_it() -> TestResult {
    let _logging = scoped_logging();
    let (rig, env) = new_rig(good())?;
    let failing = failing_audit();
    settle_stop(
        &env,
        &rig.state,
        "t1",
        &*failing,
        SEQUENCE,
        RESUME,
        &dead_ticket(&dead_sink(), CommandKind::Stop),
    )
    .await;
    assert_eq!(end_reason_of(&env.end_reason), EndReason::None);
    assert!(!marker_path(&rig).exists());
    assert_eq!(
        tamper_states(&rig)?,
        vec![("stop_refused".to_owned(), Some(SEQUENCE), Some(WORD_AUDIT_FAILED.to_owned()))]
    );
    let (second, broken) = new_rig(good())?;
    fs::create_dir(second.dir.path().join("spool"))?;
    let audit = audit_into(second.dir.path())?;
    assert_eq!(
        authorise_stop(&broken, &second.state, "t1", &*audit, SEQUENCE, RESUME).await,
        Err(WORD_SPOOL_FAILED)
    );
    settle_stop(
        &broken,
        &second.state,
        "t1",
        &*audit,
        SEQUENCE,
        RESUME,
        &dead_ticket(&dead_sink(), CommandKind::Stop),
    )
    .await;
    assert_eq!(end_reason_of(&broken.end_reason), EndReason::None);
    assert!(!marker_path(&second).exists());
    Ok(())
}


#[test]
fn the_audit_entry_has_fixed_words_and_the_sequence_only() -> TestResult {
    let authorised = stop_entry("t1", SEQUENCE, &Ok(()));
    assert_eq!(
        (authorised.outcome, authorised.action.as_str(), authorised.target.as_str()),
        (Outcome::Success, "command.stop", "sequence 42")
    );
    assert_eq!(authorised.parameters.get("result").map(String::as_str), Some("authorised"));
    assert!(!authorised.parameters.contains_key("reason"));
    let failed = stop_entry("t1", SEQUENCE, &Err(WORD_RESUME_UNVERIFIED));
    assert_eq!(failed.outcome, Outcome::Failure);
    assert_eq!(failed.parameters.get("reason").map(String::as_str), Some(WORD_RESUME_UNVERIFIED));
    Ok(())
}


#[test]
fn every_tamper_line_passes_the_ingest_envelope_check() -> TestResult {
    [
        ("stop_authorised", Some(SEQUENCE), None),
        ("stop_refused", Some(SEQUENCE), Some("resume_unverified")),
        ("marker_invalid", None, None),
    ]
    .into_iter()
    .for_each(|(state, sequence, reason)| {
        let line = tamper_line(state, sequence, reason, STAMP, None);
        assert!(siem_ingest::parse::check_message(line.as_bytes(), ENVELOPE_LIMIT).is_ok(), "{line}");
        assert!(siem_ingest::parse::check_message(tamper_line(state, sequence, reason, "", None).as_bytes(), ENVELOPE_LIMIT).is_err());
        assert!(line.contains("\"kind\":\"agent.tamper\""));
    });
    assert!(!tamper_line("marker_invalid", None, None, STAMP, None).contains("sequence"));
    Ok(())
}


/// The spool as it is on disk, for a host name or none, after each way a tamper line is written.
async fn spools_of_every_state(host: Option<&str>) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let mut texts = Vec::new();
    for answers in [good(), vec![Answer::Fail]] {
        let (rig, unnamed) = new_rig(answers)?;
        let env = StopEnv {
            host: host.map(str::to_owned),
            ..unnamed
        };
        let audit = audit_into(rig.dir.path())?;
        let sink = dead_sink();
        settle_stop(&env, &rig.state, "t1", &*audit, SEQUENCE, RESUME, &dead_ticket(&sink, CommandKind::Stop)).await;
        texts.push(read_or_empty(&rig.dir.path().join("spool"))?);
    }
    for text in [marker_text(SEQUENCE, NOW + 1), "forged\n".to_owned()] {
        let (rig, unnamed) = new_rig(vec![])?;
        let env = StopEnv {
            host: host.map(str::to_owned),
            ..unnamed
        };
        write_marker(&rig, &text, PRIVATE)?;
        consume_marker(&env, &rig.state, OWNER)?;
        texts.push(read_or_empty(&rig.dir.path().join("spool"))?);
    }
    Ok(texts)
}


fn bytes_of(state: &str, tamper: &str, host: &str) -> String {
    let event = format!(r#"{{"action":"{state}","category":["host"],"dataset":"ostyr.tamper","kind":"agent.tamper","type":["change"]}}"#);
    let version = core_audit::ecs::ECS_VERSION;
    format!("{{\"@timestamp\":\"{STAMP}\",\"agent\":{{\"tamper\":{tamper}}},\"ecs\":{{\"version\":\"{version}\"}},\"event\":{event}{host}}}\n")
}


/// The exact bytes of the five states, with what follows the event.
fn expected_spools(host: &str) -> Vec<String> {
    let early = bytes_of("resumed_early", r#"{"sequence":42,"state":"resumed_early"}"#, host);
    vec![
        bytes_of("stop_authorised", r#"{"sequence":42,"state":"stop_authorised"}"#, host),
        bytes_of(
            "stop_refused",
            r#"{"reason":"resume_not_scheduled","sequence":42,"state":"stop_refused"}"#,
            host,
        ),
        bytes_of("resumed", r#"{"sequence":42,"state":"resumed"}"#, host) + &early,
        bytes_of("marker_invalid", r#"{"state":"marker_invalid"}"#, host),
    ]
}


#[tokio::test]
async fn every_state_names_its_host_and_nothing_else_of_the_line_moves() -> TestResult {
    let _logging = scoped_logging();
    let hosted = expected_spools(r#","host":{"hostname":"nas-1.lan","name":"nas-1.lan"}"#);
    assert_eq!(spools_of_every_state(Some(HOST)).await?, hosted);
    Ok(())
}


#[tokio::test]
async fn without_a_host_name_every_state_leaves_with_the_bytes_of_before() -> TestResult {
    let _logging = scoped_logging();
    assert_eq!(spools_of_every_state(None).await?, expected_spools(""));
    Ok(())
}


#[test]
fn a_hostile_host_name_is_refused_at_its_source_and_never_breaks_a_line() -> TestResult {
    let long = "a".repeat(LONG_NAME);
    for name in ["nas\"}},\"x\":1", "nas\u{1b}[31m", long.as_str()] {
        assert_eq!(parse_hostname(name), None);
        let line = tamper_line("marker_invalid", None, None, STAMP, Some(name));
        let read: Value = serde_json::from_str(&line)?;
        assert_eq!(read.pointer("/host/name").and_then(Value::as_str), Some(name));
        assert_eq!(read.pointer("/event/action"), Some(&json!("marker_invalid")));
        assert_eq!(read.get("x"), None);
        assert!(!line.contains('\u{1b}'));
    }
    Ok(())
}


/// What a rule reads of each spooled line: the category, the type, the dataset and the action.
fn rule_rows(rig: &Rig) -> Result<Vec<Value>, Box<dyn std::error::Error>> {
    Ok(spooled(rig)?
        .iter()
        .map(|line| ["category", "type", "dataset", "action"].map(|key| line.pointer(&format!("/event/{key}")).cloned().unwrap_or(Value::Null)))
        .map(Value::from_iter)
        .collect())
}


fn rule_row(state: &str) -> Value {
    json!([["host"], ["change"], "ostyr.tamper", state])
}


#[test]
fn the_fields_of_a_tamper_line_before_the_rules_are_the_same() -> TestResult {
    let before = [
        (
            "stop_authorised",
            Some(SEQUENCE),
            None,
            json!({"state": "stop_authorised", "sequence": SEQUENCE}),
        ),
        (
            "stop_refused",
            Some(SEQUENCE),
            Some("resume_unverified"),
            json!({"state": "stop_refused", "sequence": SEQUENCE, "reason": "resume_unverified"}),
        ),
        ("resumed", Some(SEQUENCE), None, json!({"state": "resumed", "sequence": SEQUENCE})),
        (
            "resumed_early",
            Some(SEQUENCE),
            None,
            json!({"state": "resumed_early", "sequence": SEQUENCE}),
        ),
        ("marker_invalid", None, None, json!({"state": "marker_invalid"})),
    ];
    for (state, sequence, reason, tamper) in before {
        let line: Value = serde_json::from_str(&tamper_line(state, sequence, reason, STAMP, None))?;
        let expected = json!({
            "@timestamp": STAMP,
            "ecs": {"version": core_audit::ecs::ECS_VERSION},
            "event": {"kind": "agent.tamper", "category": ["host"], "type": ["change"], "dataset": "ostyr.tamper", "action": state},
            "agent": {"tamper": tamper},
        });
        assert_eq!(line, expected, "{state}");
    }
    Ok(())
}


#[tokio::test]
async fn each_state_is_spooled_with_the_fields_a_rule_matches() -> TestResult {
    let _logging = scoped_logging();
    for (answers, state) in [(good(), "stop_authorised"), (vec![Answer::Fail], "stop_refused")] {
        let (rig, env) = new_rig(answers)?;
        let audit = audit_into(rig.dir.path())?;
        let sink = dead_sink();
        settle_stop(&env, &rig.state, "t1", &*audit, SEQUENCE, RESUME, &dead_ticket(&sink, CommandKind::Stop)).await;
        assert_eq!(rule_rows(&rig)?, [rule_row(state)]);
    }
    let (early, early_env) = new_rig(vec![])?;
    write_marker(&early, &marker_text(SEQUENCE, NOW + 1), PRIVATE)?;
    consume_marker(&early_env, &early.state, OWNER)?;
    assert_eq!(rule_rows(&early)?, [rule_row("resumed"), rule_row("resumed_early")]);
    Ok(())
}


#[test]
fn nothing_of_a_forged_marker_is_in_its_line() -> TestResult {
    let _logging = scoped_logging();
    let controls = "\u{1b}]0;zq\u{7}\u{0}".repeat(FORGED_BYTES / CONTROL_BYTES);
    for text in ["\u{1b}[31m 7\n", "42 zq\n", controls.as_str()] {
        let (rig, env) = new_rig(vec![])?;
        write_marker(&rig, text, PRIVATE)?;
        consume_marker(&env, &rig.state, OWNER)?;
        assert_eq!(rule_rows(&rig)?, [rule_row("marker_invalid")]);
        assert_eq!(
            read_or_empty(&rig.dir.path().join("spool"))?,
            format!("{}\n", tamper_line("marker_invalid", None, None, STAMP, Some(HOST)))
        );
    }
    Ok(())
}


fn write_marker(rig: &Rig, text: &str, mode: u32) -> TestResult {
    fs::write(marker_path(rig), text)?;
    fs::set_permissions(marker_path(rig), Permissions::from_mode(mode))?;
    Ok(())
}


fn aside_names(rig: &Rig) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    Ok(fs::read_dir(rig.dir.path())?
        .filter_map(Result::ok)
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with("stop-authorised.corrupt-"))
        .collect())
}


#[test]
fn a_valid_marker_is_consumed_once_and_reported_resumed() -> TestResult {
    let _logging = scoped_logging();
    let (rig, env) = new_rig(vec![])?;
    write_marker(&rig, &marker_text(SEQUENCE, NOW), PRIVATE)?;
    consume_marker(&env, &rig.state, OWNER)?;
    assert!(!marker_path(&rig).exists());
    assert_eq!(tamper_states(&rig)?, vec![("resumed".to_owned(), Some(SEQUENCE), None)]);
    consume_marker(&env, &rig.state, OWNER)?;
    assert_eq!(spooled(&rig)?.len(), 1);
    Ok(())
}


#[test]
fn a_marker_read_before_its_resume_time_is_also_reported_resumed_early() -> TestResult {
    let _logging = scoped_logging();
    let (rig, env) = new_rig(vec![])?;
    write_marker(&rig, &marker_text(SEQUENCE, NOW + 1), PRIVATE)?;
    consume_marker(&env, &rig.state, OWNER)?;
    assert_eq!(
        tamper_states(&rig)?,
        vec![
            ("resumed".to_owned(), Some(SEQUENCE), None),
            ("resumed_early".to_owned(), Some(SEQUENCE), None)
        ]
    );
    let (late, late_env) = new_rig(vec![])?;
    write_marker(&late, &marker_text(SEQUENCE, NOW - 1), PRIVATE)?;
    consume_marker(&late_env, &late.state, OWNER)?;
    assert_eq!(tamper_states(&late)?.len(), 1);
    let (unclocked, unclocked_env) = new_rig(vec![])?;
    let no_clock = StopEnv {
        now: Box::new(|| None),
        ..unclocked_env
    };
    write_marker(&unclocked, &marker_text(SEQUENCE, NOW), PRIVATE)?;
    consume_marker(&no_clock, &unclocked.state, OWNER)?;
    assert_eq!(tamper_states(&unclocked)?.len(), 1);
    Ok(())
}


#[test]
fn no_marker_spools_nothing() -> TestResult {
    let (rig, env) = new_rig(vec![])?;
    consume_marker(&env, &rig.state, OWNER)?;
    assert!(spooled(&rig)?.is_empty());
    Ok(())
}


#[test]
fn a_malformed_foreign_or_misplaced_marker_is_set_aside_and_spooled_invalid() -> TestResult {
    let _logging = scoped_logging();
    let long = "1".repeat(CAP_PLUS);
    let malformed = [
        ("garbage", "hello\n", PRIVATE, OWNER),
        ("no newline", "42 1000000", PRIVATE, OWNER),
        ("too long", long.as_str(), PRIVATE, OWNER),
        ("world readable", "42 1000000\n", WORLD_READABLE, OWNER),
        ("group writable", "42 1000000\n", GROUP_WRITABLE, OWNER),
        ("setuid", "42 1000000\n", SETUID, OWNER),
        ("foreign owner", "42 1000000\n", PRIVATE, FOREIGN_OWNER),
    ];
    for (name, text, mode, process_uid) in malformed {
        let (rig, env) = new_rig(vec![])?;
        write_marker(&rig, text, mode)?;
        consume_marker(&env, &rig.state, process_uid)?;
        assert!(!marker_path(&rig).exists(), "{name}");
        assert_eq!(aside_names(&rig)?, vec![format!("stop-authorised.corrupt-{NOW}")], "{name}");
        assert_eq!(tamper_states(&rig)?, vec![("marker_invalid".to_owned(), None, None)], "{name}");
    }
    Ok(())
}


#[test]
fn a_hard_linked_marker_is_invalid() -> TestResult {
    let _logging = scoped_logging();
    let (rig, env) = new_rig(vec![])?;
    write_marker(&rig, "42 1000000\n", PRIVATE)?;
    fs::hard_link(marker_path(&rig), rig.dir.path().join("second-name"))?;
    consume_marker(&env, &rig.state, OWNER)?;
    assert_eq!(tamper_states(&rig)?, vec![("marker_invalid".to_owned(), None, None)]);
    assert!(rig.dir.path().join("second-name").exists());
    Ok(())
}


#[test]
fn a_symlink_a_fifo_or_a_directory_as_the_marker_is_invalid_and_never_followed() -> TestResult {
    let _logging = scoped_logging();
    let (linked, linked_env) = new_rig(vec![])?;
    fs::write(linked.dir.path().join("target"), "42 1000000\n")?;
    fs::set_permissions(linked.dir.path().join("target"), Permissions::from_mode(PRIVATE))?;
    symlink("target", marker_path(&linked))?;
    consume_marker(&linked_env, &linked.state, OWNER)?;
    assert_eq!(tamper_states(&linked)?, vec![("marker_invalid".to_owned(), None, None)]);
    assert_eq!(aside_names(&linked)?.len(), 1);
    let (fifo, fifo_env) = new_rig(vec![])?;
    mknodat(CWD, marker_path(&fifo), FileType::Fifo, Mode::RUSR | Mode::WUSR, 0)?;
    consume_marker(&fifo_env, &fifo.state, OWNER)?;
    assert_eq!(tamper_states(&fifo)?, vec![("marker_invalid".to_owned(), None, None)]);
    let (directory, directory_env) = new_rig(vec![])?;
    fs::create_dir(marker_path(&directory))?;
    consume_marker(&directory_env, &directory.state, OWNER)?;
    assert_eq!(tamper_states(&directory)?, vec![("marker_invalid".to_owned(), None, None)]);
    Ok(())
}


#[test]
fn a_marker_that_cannot_be_set_aside_is_still_reported_and_the_agent_goes_on() -> TestResult {
    let _logging = scoped_logging();
    let (rig, env) = new_rig(vec![])?;
    write_marker(&rig, "garbage\n", PRIVATE)?;
    let blocked = rig.dir.path().join(format!("stop-authorised.corrupt-{NOW}"));
    fs::create_dir(&blocked)?;
    fs::write(blocked.join("occupied"), "x")?;
    consume_marker(&env, &rig.state, OWNER)?;
    assert_eq!(tamper_states(&rig)?, vec![("marker_invalid".to_owned(), None, None)]);
    Ok(())
}


#[test]
fn a_failing_spool_is_an_error_of_the_start_and_a_stuck_marker_is_logged() -> TestResult {
    let _logging = scoped_logging();
    let (rig, env) = new_rig(vec![])?;
    fs::create_dir(rig.dir.path().join("spool"))?;
    write_marker(&rig, &marker_text(SEQUENCE, NOW), PRIVATE)?;
    assert!(consume_marker(&env, &rig.state, OWNER).is_err());
    assert!(spool_tamper(&env, "resumed", None, None).is_err());
    Ok(())
}


#[test]
fn the_trust_test_reads_the_handle_not_the_path() -> TestResult {
    let dir = tempdir()?;
    let file = dir.path().join("marker");
    fs::write(&file, "x")?;
    fs::set_permissions(&file, Permissions::from_mode(PRIVATE))?;
    let metadata = fs::metadata(&file)?;
    assert!(marker_trusted(&metadata, std::os::unix::fs::MetadataExt::uid(&metadata)));
    assert!(!marker_trusted(&metadata, std::os::unix::fs::MetadataExt::uid(&metadata) + 1));
    assert!(!marker_trusted(&fs::metadata(dir.path())?, 0));
    Ok(())
}


#[tokio::test]
async fn the_production_runner_runs_a_real_command_under_its_deadline() -> TestResult {
    let output = run_stop_command(CommandSpec {
        program: PathBuf::from("/usr/bin/printf"),
        arguments: vec!["ok".into()],
        environment: None,
        accepted_codes: vec![0],
        max_output: SMALL_OUTPUT,
    })
    .await?;
    assert_eq!(output, b"ok");
    Ok(())
}


#[tokio::test]
async fn a_refusal_that_can_be_neither_audited_nor_spooled_is_logged_and_still_releases_the_latch() -> TestResult {
    let _logging = scoped_logging();
    let (rig, env) = new_rig(vec![Answer::Fail])?;
    fs::create_dir(rig.dir.path().join("spool"))?;
    env.latch.store(true, Ordering::SeqCst);
    let failing = failing_audit();
    settle_stop(
        &env,
        &rig.state,
        "t1",
        &*failing,
        SEQUENCE,
        RESUME,
        &dead_ticket(&dead_sink(), CommandKind::Stop),
    )
    .await;
    assert!(!env.latch.load(Ordering::SeqCst));
    assert_eq!(end_reason_of(&env.end_reason), EndReason::None);
    Ok(())
}


#[test]
fn a_marker_that_cannot_be_removed_is_logged_and_never_stops_the_agent() -> TestResult {
    let _logging = scoped_logging();
    let (rig, _env) = new_rig(vec![])?;
    fs::create_dir(marker_path(&rig))?;
    fs::write(marker_path(&rig).join("occupied"), "x")?;
    remove_marker(&rig.state);
    assert!(marker_path(&rig).exists());
    Ok(())
}


fn outcome_lines(dir: &Path) -> Result<Vec<serde_json::Value>, Box<dyn std::error::Error>> {
    fs::read_to_string(dir.join("events"))?
        .lines()
        .map(|line| Ok(serde_json::from_str(line)?))
        .collect()
}


fn outcome_of(line: &serde_json::Value) -> (Option<&str>, Option<&str>) {
    let command = line.get("agent").and_then(|agent| agent.get("command"));
    (
        line.get("event")
            .and_then(|event| event.get("outcome"))
            .and_then(serde_json::Value::as_str),
        command.and_then(|body| body.get("reason")).and_then(serde_json::Value::as_str),
    )
}


#[tokio::test]
async fn an_authorised_stop_spools_one_success_line_and_a_failed_one_its_word() -> TestResult {
    let _logging = scoped_logging();
    let (rig, env) = new_rig(good())?;
    let audit = audit_into(rig.dir.path())?;
    let outcomes = rig.dir.path().join("outcomes");
    fs::create_dir(&outcomes)?;
    let sink = agent_linux::dispatch::spool_sink(&outcomes);
    settle_stop(&env, &rig.state, "t1", &*audit, SEQUENCE, RESUME, &dead_ticket(&sink, CommandKind::Stop)).await;
    let (second, broken) = new_rig(vec![Answer::Output(b""), Answer::Output(b"ActiveState=inactive\n")])?;
    settle_stop(
        &broken,
        &second.state,
        "t1",
        &*audit,
        SEQUENCE,
        RESUME,
        &dead_ticket(&sink, CommandKind::Stop),
    )
    .await;
    let lines = outcome_lines(&outcomes)?;
    assert_eq!(
        lines.iter().map(outcome_of).collect::<Vec<_>>(),
        vec![(Some("success"), Some("ok")), (Some("failure"), Some("resume_unverified"))]
    );
    assert_eq!(end_reason_of(&env.end_reason), EndReason::Stop);
    assert_eq!(end_reason_of(&broken.end_reason), EndReason::None);
    Ok(())
}


#[test]
fn resume_unit_matches_installer_unit() -> TestResult {
    let installer = fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deploy/agent-linux/install.sh"))?;
    let declared = installer
        .lines()
        .find_map(|line| line.strip_prefix("readonly UNIT_NAME="))
        .ok_or("UNIT_NAME not found")?;
    assert_eq!(declared, AGENT_UNIT_NAME);
    Ok(())
}
