use crate::harness::init_logging;
use crate::spool_refused::captured_log;
use crate::types::TestResult;
use agent_channel::model::CommandKind;
use agent_channel::outcome::{
    kind_of, kind_word, outcome_line, timestamp_text, valid_reason, EPOCH_TEXT, INVALID_REASON, MAX_OUTCOME_LINE_BYTES, OK_REASON,
};
use agent_command::deploy::{DEPLOY_FAILURE_WORDS, DEPLOY_SUCCESS_WORDS};
use agent_command::model::{Action, KeyClass, PackageManager, PackageSelection, RebootPolicy};
use agent_command::verify::action_name;
use serde_json::Value;
use time::{Date, Month, OffsetDateTime, Time, UtcOffset};


const SEQUENCE: u64 = 7;


const ISSUED_AT: u64 = 1_800_000_000;


const NANOS: u32 = 123_456_789;


const LONGEST_REASON: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";


const TOO_LONG_REASON: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";


const NEWLINE_REASON: &str = "aaaa\n";


const MARKED_REASON: &str = "write of /root/SECRETPATH failed";


const MAX_MARGIN_BYTES: usize = 60;


const LAST_YEAR: i32 = 9999;


const LATE_HOUR: u8 = 23;


const LAST_DAY: u8 = 31;


const SMALL_OFFSET_HOURS: i8 = 2;


const HOSTILE_REASONS: [&str; 9] = [
    "Upper",
    "has space",
    "line\nbreak",
    "quo\"te",
    "caf\u{e9}",
    "kelvin\u{212a}",
    "comb\u{301}ining",
    TOO_LONG_REASON,
    "",
];


const ALL_KINDS: [CommandKind; 18] = [
    CommandKind::Ping,
    CommandKind::CollectStatus,
    CommandKind::Isolate,
    CommandKind::Kill,
    CommandKind::RunScript,
    CommandKind::Update,
    CommandKind::Uninstall,
    CommandKind::ChangePolicy,
    CommandKind::InstallUpdates,
    CommandKind::Reboot,
    CommandKind::OpenShell,
    CommandKind::Stop,
    CommandKind::Quarantine,
    CommandKind::RestoreQuarantine,
    CommandKind::Scan,
    CommandKind::OpenDesktop,
    CommandKind::AvScan,
    CommandKind::DeployPackage,
];


fn moment() -> Result<OffsetDateTime, Box<dyn std::error::Error>> {
    Ok(OffsetDateTime::from_unix_timestamp(ISSUED_AT.try_into()?)?.replace_nanosecond(NANOS)?)
}


fn parsed(line: &str) -> Result<Value, Box<dyn std::error::Error>> {
    assert!(!line.contains('\n'));
    Ok(serde_json::from_str(line)?)
}


fn text_at<'a>(value: &'a Value, pointer: &str) -> Result<&'a str, Box<dyn std::error::Error>> {
    Ok(value.pointer(pointer).and_then(Value::as_str).ok_or("missing text")?)
}


fn captured_text(captured: &std::sync::Mutex<Vec<u8>>) -> Result<String, Box<dyn std::error::Error>> {
    Ok(String::from_utf8(captured.lock().map_err(|_| "poisoned")?.clone())?)
}


fn actions() -> Vec<Action> {
    vec![
        Action::Ping,
        Action::CollectStatus,
        Action::Isolate,
        Action::Kill {
            process_id: 1,
            start_ticks: 1,
            boot_id: String::new(),
        },
        Action::RunScript { script: String::new() },
        Action::Update {
            version: String::new(),
            sha256: String::new(),
            size: 0,
            release_signature: [0; agent_command::model::RELEASE_SIGNATURE_BYTES],
        },
        Action::Uninstall,
        Action::ChangePolicy {
            version: 0,
            policy: String::new(),
        },
        Action::InstallUpdates {
            packages: PackageSelection::AllAllowed,
            reboot: RebootPolicy::Never,
        },
        Action::Reboot {
            prompt_user: false,
            deadline: 1,
        },
        Action::OpenShell {
            session_id: String::new(),
            asset: String::new(),
            ticket: String::new(),
            requester: String::new(),
            approvers: Vec::new(),
            max_seconds: 1,
            idle_seconds: 1,
        },
        Action::Stop { resume_after_seconds: 1 },
        Action::Quarantine {
            path: String::new(),
            sha256: String::new(),
            size: 1,
        },
        Action::RestoreQuarantine {
            entry: 1,
            sha256: String::new(),
        },
        Action::Scan { path: String::new() },
        Action::OpenDesktop {
            session_id: "0123456789abcdef0123456789abcdef".to_owned(),
            requester: "alice".to_owned(),
            max_seconds: 1,
        },
        Action::AvScan { path: String::new() },
        Action::DeployPackage {
            manager: PackageManager::Apt,
            package: String::new(),
            version: String::new(),
            service: None,
            settle_seconds: 0,
        },
    ]
}


#[test]
fn every_kind_word_is_the_action_name_of_its_action() -> TestResult {
    let built = actions();
    assert_eq!(built.len(), ALL_KINDS.len());
    for (action, kind) in built.iter().zip(ALL_KINDS) {
        assert_eq!(kind_of(action), kind);
        assert_eq!(kind_word(kind), action_name(action));
    }
    Ok(())
}


#[test]
fn a_success_and_a_failure_of_each_kind_have_the_exact_shape() -> TestResult {
    init_logging()?;
    for kind in ALL_KINDS {
        let ok = parsed(&outcome_line(kind, KeyClass::Routine, SEQUENCE, ISSUED_AT, Ok(()), moment()?))?;
        assert_eq!(text_at(&ok, "/@timestamp")?, "2027-01-15T08:00:00.123456789Z");
        assert_eq!(text_at(&ok, "/ecs/version")?, core_audit::ecs::ECS_VERSION);
        assert_eq!(text_at(&ok, "/event/kind")?, "event");
        assert_eq!(text_at(&ok, "/event/category/0")?, "host");
        assert_eq!(text_at(&ok, "/event/type/0")?, "info");
        assert_eq!(text_at(&ok, "/event/dataset")?, "ostyr.agent.command");
        assert_eq!(text_at(&ok, "/event/outcome")?, "success");
        assert_eq!(text_at(&ok, "/agent/command/kind")?, kind_word(kind));
        assert_eq!(text_at(&ok, "/agent/command/key_class")?, "routine");
        assert_eq!(text_at(&ok, "/agent/command/reason")?, "ok");
        assert_eq!(ok.pointer("/agent/command/sequence").and_then(Value::as_u64), Some(SEQUENCE));
        assert_eq!(ok.pointer("/agent/command/issued_at").and_then(Value::as_u64), Some(ISSUED_AT));
        let failed = parsed(&outcome_line(
            kind,
            KeyClass::Sensitive,
            SEQUENCE,
            ISSUED_AT,
            Err("not_permitted"),
            moment()?,
        ))?;
        assert_eq!(text_at(&failed, "/event/outcome")?, "failure");
        assert_eq!(text_at(&failed, "/agent/command/reason")?, "not_permitted");
        assert_eq!(text_at(&failed, "/agent/command/key_class")?, "sensitive");
    }
    Ok(())
}


#[test]
fn a_hostile_reason_is_replaced_keeps_failure_and_logs_once_without_text() -> TestResult {
    init_logging()?;
    for reason in HOSTILE_REASONS.iter().copied().chain([NEWLINE_REASON, "ok"]) {
        assert!(reason == "ok" || !valid_reason(reason));
        let (captured, _guard) = captured_log();
        let value = parsed(&outcome_line(
            CommandKind::Kill,
            KeyClass::Routine,
            SEQUENCE,
            ISSUED_AT,
            Err(reason),
            moment()?,
        ))?;
        assert_eq!(text_at(&value, "/agent/command/reason")?, "reason_invalid");
        assert_eq!(text_at(&value, "/event/outcome")?, "failure");
        let log = captured_text(&captured)?;
        assert_eq!(log.lines().count(), 1);
        assert!(log.contains("outcome reason refused"));
        assert!(!log.contains("Upper") && !log.contains("break") && !log.contains("kelvin"));
    }
    Ok(())
}


#[test]
fn the_longest_valid_reason_and_the_allowed_characters_pass() -> TestResult {
    assert!(valid_reason(LONGEST_REASON));
    assert!(valid_reason("a_0"));
    let value = parsed(&outcome_line(
        CommandKind::Kill,
        KeyClass::Routine,
        SEQUENCE,
        ISSUED_AT,
        Err(LONGEST_REASON),
        moment()?,
    ))?;
    assert_eq!(text_at(&value, "/agent/command/reason")?, LONGEST_REASON);
    Ok(())
}


#[test]
fn a_timestamp_that_cannot_be_written_in_utc_gives_the_epoch_text_logged() -> TestResult {
    init_logging()?;
    let date = Date::from_calendar_date(LAST_YEAR, Month::December, LAST_DAY)?;
    let late = date
        .with_time(Time::from_hms(LATE_HOUR, 0, 0)?)
        .assume_offset(UtcOffset::from_hms(-SMALL_OFFSET_HOURS, 0, 0)?);
    let (captured, _guard) = captured_log();
    assert_eq!(timestamp_text(late), EPOCH_TEXT);
    assert_eq!(captured_text(&captured)?.lines().count(), 1);
    let value = parsed(&outcome_line(CommandKind::Ping, KeyClass::Routine, SEQUENCE, ISSUED_AT, Ok(()), late))?;
    assert_eq!(text_at(&value, "/@timestamp")?, EPOCH_TEXT);
    let shifted = date.with_time(Time::MIDNIGHT).assume_offset(UtcOffset::from_hms(1, 0, 0)?);
    assert_eq!(timestamp_text(shifted), "9999-12-30T23:00:00Z");
    Ok(())
}


#[test]
fn the_worst_case_line_fits_the_cap_with_a_small_margin() -> TestResult {
    let line = outcome_line(
        CommandKind::RestoreQuarantine,
        KeyClass::Sensitive,
        u64::MAX,
        u64::MAX,
        Err(LONGEST_REASON),
        moment()?,
    );
    assert!(line.len() <= MAX_OUTCOME_LINE_BYTES, "{}", line.len());
    assert!(MAX_OUTCOME_LINE_BYTES - line.len() <= MAX_MARGIN_BYTES, "{}", line.len());
    let value = parsed(&line)?;
    assert_eq!(value.pointer("/agent/command/sequence").and_then(Value::as_u64), Some(u64::MAX));
    Ok(())
}


#[test]
fn no_marker_reaches_an_accepted_line() -> TestResult {
    let line = outcome_line(
        CommandKind::Quarantine,
        KeyClass::Routine,
        SEQUENCE,
        ISSUED_AT,
        Err(MARKED_REASON),
        moment()?,
    );
    assert!(!line.contains("SECRETPATH"), "{line}");
    assert_eq!(text_at(&parsed(&line)?, "/agent/command/reason")?, INVALID_REASON);
    Ok(())
}


const DEPLOY_KIND_BYTES: usize = 14;


#[test]
fn every_deploy_word_is_written_unchanged_under_the_deploy_kind() -> TestResult {
    init_logging()?;
    assert_eq!(kind_word(CommandKind::DeployPackage), "deploy_package");
    assert_eq!(kind_word(CommandKind::DeployPackage).len(), DEPLOY_KIND_BYTES);
    assert_eq!(DEPLOY_SUCCESS_WORDS, [OK_REASON]);
    assert!(DEPLOY_FAILURE_WORDS.contains(&INVALID_REASON));
    let write = |result| -> Result<Value, Box<dyn std::error::Error>> {
        parsed(&outcome_line(
            CommandKind::DeployPackage,
            KeyClass::Sensitive,
            SEQUENCE,
            ISSUED_AT,
            result,
            moment()?,
        ))
    };
    let success = write(Ok(()))?;
    assert_eq!(text_at(&success, "/agent/command/kind")?, "deploy_package");
    assert!(DEPLOY_SUCCESS_WORDS.contains(&text_at(&success, "/agent/command/reason")?));
    DEPLOY_FAILURE_WORDS.iter().try_for_each(|word| -> TestResult {
        assert!(valid_reason(word), "{word}");
        let line = write(Err(word))?;
        assert_eq!(text_at(&line, "/agent/command/reason")?, *word);
        assert_eq!(text_at(&line, "/event/outcome")?, "failure");
        Ok(())
    })
}
