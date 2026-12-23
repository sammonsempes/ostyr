use crate::canary::{canary_lab, canary_settings, login, outbox, wall, write_log, CanaryLab};
use crate::logging::captured;
use crate::types::TestResult;
use core_audit::error::AuditError;
use core_audit::verify::verify;
use core_config::reload::{current_config, reload, ReloadEngine, ReloadOutcome};
use core_config::types::SharedAuditFn;
use ndr::error::NdrError;
use ndr::follow::store_state;
use rustix::fs::{mknodat, FileType, Mode, CWD};
use serde_json::Value;
use site_collector::canary::CURSOR_NAME;
use site_collector::canary_model::{CanaryCounts, CanaryIo, CanarySettings, CANARY_SUMMARY_MS};
use site_collector::error::CanaryServeError;
use site_collector::kea::append_lines;
use site_collector::kea_model::MAX_INTERVAL_SECONDS;
use site_collector::listen_settings::is_subject_tenant;
use site_collector::serve_canary::{
    audit_window, canary_context, exit_code, open_canary_audit, open_canary_engine, open_runtime, parse_args, report_failure, run_canary, serve_loop,
    validate_settings, START_ACTION, WINDOW_ACTION,
};
use site_collector::serve_model::ServiceEvent;
use std::cell::{Cell, RefCell};
use std::error::Error;
use std::fs;
use std::net::Ipv4Addr;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;


const SEVEN: u64 = 7;


const DEFAULT_INTERVAL: u64 = 5;


const TWO: usize = 2;


const ROUNDS: u64 = 3;


const STORM: usize = 100;


const GROUP_WRITABLE: u32 = 0o770;


const PRIVATE_FILE: u32 = 0o600;


const HOSTILE_BYTES: usize = 65_536;


const COUNTS: CanaryCounts = CanaryCounts {
    suppressed: 1,
    skipped: 2,
    oversize: 3,
    capped: 4,
    missed: 5,
};


fn clock() -> u64 {
    0
}


fn io() -> CanaryIo<'static> {
    CanaryIo {
        append: append_lines,
        store_cursor: store_state,
        monotonic: &clock,
        wall: &wall,
    }
}


fn settings_text(settings: &CanarySettings) -> String {
    format!(
        "tenant: \"{}\"\naddress: \"{}\"\nlog_file: \"{}\"\nagent_spool_file: \"{}\"\naudit_file: \"{}\"\nstate_dir: \"{}\"\ninterval_seconds: {}\n",
        settings.tenant,
        settings.address,
        settings.log_file,
        settings.agent_spool_file,
        settings.audit_file,
        settings.state_dir,
        settings.interval_seconds
    )
}


fn written(lab: &CanaryLab) -> Result<(CanarySettings, PathBuf), Box<dyn Error>> {
    let settings = canary_settings(lab);
    let path = lab.root.path().join("settings.yaml");
    fs::write(&path, settings_text(&settings))?;
    Ok((settings, path))
}


fn changed(settings: &CanarySettings, change: impl Fn(&mut CanarySettings)) -> CanarySettings {
    let mut candidate = settings.clone();
    change(&mut candidate);
    candidate
}


fn audit_records(lab: &CanaryLab) -> Result<Vec<Value>, Box<dyn Error>> {
    let text = fs::read_to_string(lab.root.path().join("audit.log"))?;
    Ok(text.lines().map(serde_json::from_str).collect::<Result<_, _>>()?)
}


fn actions(lab: &CanaryLab) -> Result<Vec<String>, Box<dyn Error>> {
    let action = |record: &Value| record.get("action").and_then(Value::as_str).unwrap_or("none").to_owned();
    Ok(audit_records(lab)?.iter().map(action).collect())
}


fn engine_for(settings: &CanarySettings, path: &Path) -> Result<ReloadEngine<CanarySettings>, Box<dyn Error>> {
    let audit = open_canary_audit(Path::new(&settings.audit_file))?;
    Ok(open_canary_engine(settings.clone(), path.to_path_buf(), audit, canary_context(path)))
}


#[test]
fn a_tenant_is_a_customer_name_without_a_dot() -> TestResult {
    ["acme", "a", "A_b-1"].iter().for_each(|name| assert!(is_subject_tenant(name), "{name}"));
    ["", "pc02.corp", "all", "platform", "-x", "a b", "a\n"]
        .iter()
        .for_each(|name| assert!(!is_subject_tenant(name), "{name}"));
    Ok(())
}


#[test]
fn every_setting_is_checked_and_a_refusal_names_it() -> TestResult {
    let lab = canary_lab()?;
    let good = canary_settings(&lab);
    assert_eq!(validate_settings(&good)?, "10.0.0.5".parse::<Ipv4Addr>()?);
    let refused = |name: &str, change: &dyn Fn(&mut CanarySettings)| {
        let outcome = validate_settings(&changed(&good, change));
        assert!(
            matches!(&outcome, Err(CanaryServeError::Invalid(field)) if *field == name),
            "{name}: {outcome:?}"
        );
    };
    ["pc02.corp", "all", "-x", ""]
        .iter()
        .for_each(|value| refused("tenant", &|settings| settings.tenant = (*value).to_owned()));
    [
        "",
        "10.0.0",
        "10.0.0.05",
        " 10.0.0.5",
        "::1",
        "::ffff:10.0.0.5",
        "canary.lan",
        "10.0.0.5:22",
    ]
    .iter()
    .for_each(|value| refused("address", &|settings| settings.address = (*value).to_owned()));
    [
        "opencanary.log",
        "log/opencanary.log",
        "/log/other.log",
        "/log/xopencanary.log",
        "/log/opencanary.log.1",
        "/log/../opencanary.log",
        "/log/./opencanary.log",
        "//log/opencanary.log",
        "/log//opencanary.log",
        "/a b/opencanary.log",
        "/a\u{1b}/opencanary.log",
        "/caf\u{e9}/opencanary.log",
        "/opencanary.log/",
        "",
    ]
    .iter()
    .for_each(|value| refused("log_file", &|settings| settings.log_file = (*value).to_owned()));
    refused("agent_spool_file", &|settings| settings.agent_spool_file = "relative".to_owned());
    refused("audit_file", &|settings| settings.audit_file = "relative".to_owned());
    refused("state_dir", &|settings| settings.state_dir = "relative".to_owned());
    refused("interval_seconds", &|settings| settings.interval_seconds = 0);
    refused("interval_seconds", &|settings| settings.interval_seconds = MAX_INTERVAL_SECONDS + 1);
    [1, MAX_INTERVAL_SECONDS].iter().try_for_each(|seconds| -> TestResult {
        validate_settings(&changed(&good, |settings| settings.interval_seconds = *seconds))?;
        Ok(())
    })?;
    validate_settings(&changed(&good, |settings| settings.log_file = "/opencanary.log".to_owned()))?;
    Ok(())
}


#[test]
fn a_listen_key_and_any_unknown_key_are_refused_by_the_parser() -> TestResult {
    let lab = canary_lab()?;
    let (settings, path) = written(&lab)?;
    fs::write(&path, format!("{}listen: \"0.0.0.0:514\"\n", settings_text(&settings)))?;
    let outcome = run_canary(&[path.display().to_string()], &|_| ServiceEvent::Stop, &io());
    assert!(matches!(outcome, Err(CanaryServeError::Settings(_))));
    Ok(())
}


#[test]
fn the_arguments_are_one_settings_file() -> TestResult {
    assert!(parse_args(&[]).is_err());
    assert!(parse_args(&["a".to_owned(), "b".to_owned()]).is_err());
    assert_eq!(parse_args(&["a".to_owned()])?, Path::new("a"));
    Ok(())
}


#[test]
fn the_entry_point_audits_its_start_reads_the_log_and_ends_with_a_summary() -> TestResult {
    let lab = canary_lab()?;
    write_log(&lab.log, &[login("10.0.0.1"), login("10.0.0.1"), "zqmarker".to_owned()])?;
    let (_, path) = written(&lab)?;
    let (outcome, log) = captured(|| run_canary(&[path.display().to_string()], &|_| ServiceEvent::Stop, &io()));
    outcome?;
    assert_eq!(outbox(&lab)?.len(), TWO);
    assert_eq!(actions(&lab)?, vec![START_ACTION, WINDOW_ACTION]);
    assert!(log.contains("site canary reader stopped") && log.contains("appended=2"), "{log}");
    let audit = fs::read_to_string(lab.root.path().join("audit.log"))?;
    assert!(
        !audit.contains("10.0.0.1") && !audit.contains("zqmarker") && !audit.contains("hunter2"),
        "{audit}"
    );
    assert_eq!(verify(audit.as_bytes(), None)?.records, TWO);
    Ok(())
}


#[test]
fn a_second_start_keeps_the_audit_the_outbox_and_the_cursor_of_the_first() -> TestResult {
    let lab = canary_lab()?;
    write_log(&lab.log, &[login("10.0.0.1"), login("10.0.0.1"), "zqmarker".to_owned()])?;
    let (_, path) = written(&lab)?;
    let arguments = [path.display().to_string()];
    run_canary(&arguments, &|_| ServiceEvent::Stop, &io())?;
    let events = outbox(&lab)?;
    assert_eq!(events.len(), TWO);
    run_canary(&arguments, &|_| ServiceEvent::Stop, &io())?;
    assert_eq!(outbox(&lab)?, events);
    assert_eq!(actions(&lab)?, vec![START_ACTION, WINDOW_ACTION, START_ACTION]);
    Ok(())
}


#[test]
fn a_window_record_holds_the_five_numbers_each_under_its_name() -> TestResult {
    let lab = canary_lab()?;
    let (settings, path) = written(&lab)?;
    let engine = engine_for(&settings, &path)?;
    audit_window(&engine, wall(), COUNTS);
    let records = audit_records(&lab)?;
    let record = records.first().ok_or("no record")?;
    assert_eq!(
        record.get("parameters"),
        Some(
            &serde_json::json!({"canary_suppressed": "1", "canary_skipped": "2", "canary_oversize": "3", "canary_capped": "4", "canary_missed": "5"})
        )
    );
    assert_eq!(
        record.get("timestamp").and_then(Value::as_str).map(|text| text.starts_with("2027-01-15")),
        Some(true)
    );
    assert_eq!(record.get("target").and_then(Value::as_str), path.to_str());
    Ok(())
}


#[test]
fn a_summary_that_cannot_be_audited_is_an_error_line_and_the_reader_goes_on() -> TestResult {
    let lab = canary_lab()?;
    let (settings, path) = written(&lab)?;
    let refusing: Box<SharedAuditFn> = Box::new(|_entry| Err(AuditError::LogPoisoned));
    let engine = open_canary_engine(settings, path.clone(), refusing, canary_context(&path));
    let ((), log) = captured(|| audit_window(&engine, wall(), COUNTS));
    assert!(log.contains("the summary cannot be audited"), "{log}");
    Ok(())
}


#[test]
fn a_reload_moves_only_the_interval_and_anything_else_is_denied() -> TestResult {
    let lab = canary_lab()?;
    let (settings, path) = written(&lab)?;
    let engine = engine_for(&settings, &path)?;
    let sooner = changed(&settings, |moved| moved.interval_seconds = SEVEN);
    let denied = [
        ("tenant", changed(&sooner, |moved| moved.tenant = "other".to_owned())),
        ("address", changed(&sooner, |moved| moved.address = "10.0.0.6".to_owned())),
        ("log_file", changed(&sooner, |moved| moved.log_file = "/srv/opencanary.log".to_owned())),
        (
            "agent_spool_file",
            changed(&sooner, |moved| moved.agent_spool_file = "/srv/events".to_owned()),
        ),
        ("audit_file", changed(&sooner, |moved| moved.audit_file = "/srv/audit.log".to_owned())),
        ("state_dir", changed(&sooner, |moved| moved.state_dir = "/srv/state".to_owned())),
        ("interval_seconds", changed(&sooner, |moved| moved.interval_seconds = 0)),
        (
            "interval_seconds",
            changed(&sooner, |moved| moved.interval_seconds = MAX_INTERVAL_SECONDS + 1),
        ),
        ("address", changed(&sooner, |moved| moved.address = "nowhere".to_owned())),
    ];
    denied.iter().try_for_each(|(name, refused)| -> TestResult {
        fs::write(&path, settings_text(refused))?;
        assert!(matches!(reload(&engine), ReloadOutcome::Refused { .. }), "{name}");
        assert_eq!(current_config(&engine).interval_seconds, DEFAULT_INTERVAL);
        let records = audit_records(&lab)?;
        let last = records.last().ok_or("no record")?.to_string();
        assert!(last.contains("denied") && last.contains(name), "{last}");
        Ok(())
    })?;
    fs::write(&path, settings_text(&changed(&settings, |moved| moved.interval_seconds = SEVEN)))?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { .. }));
    assert_eq!(current_config(&engine).interval_seconds, SEVEN);
    let records = audit_records(&lab)?;
    assert_eq!(records.len(), denied.len() + 1);
    assert!(records
        .last()
        .is_some_and(|record| record.to_string().contains("canary.interval_seconds")));
    Ok(())
}


#[test]
fn a_hostile_settings_file_is_denied_without_its_text() -> TestResult {
    let lab = canary_lab()?;
    let (settings, path) = written(&lab)?;
    let engine = engine_for(&settings, &path)?;
    let marker = "SECRETMARKER";
    let hostile = [
        format!("tenant: [{marker}"),
        format!("{marker}: 1\n"),
        format!("{}x: \u{1b}{marker}\n", settings_text(&settings)),
        format!("# {}\n", marker.repeat(HOSTILE_BYTES)),
    ];
    hostile.iter().try_for_each(|text| -> TestResult {
        fs::write(&path, text)?;
        assert!(matches!(reload(&engine), ReloadOutcome::Refused { .. }));
        Ok(())
    })?;
    let audit = fs::read_to_string(lab.root.path().join("audit.log"))?;
    assert_eq!(audit.lines().count(), hostile.len());
    assert!(!audit.contains(marker) && !audit.contains('\u{1b}'), "{audit}");
    Ok(())
}


#[test]
fn a_symlinked_settings_file_is_read_and_a_fifo_is_denied() -> TestResult {
    let lab = canary_lab()?;
    let (settings, path) = written(&lab)?;
    let engine = engine_for(&settings, &path)?;
    let real = lab.root.path().join("real.yaml");
    fs::write(&real, settings_text(&changed(&settings, |moved| moved.interval_seconds = SEVEN)))?;
    fs::remove_file(&path)?;
    symlink(&real, &path)?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { .. }));
    fs::remove_file(&path)?;
    mknodat(CWD, &path, FileType::Fifo, Mode::from_raw_mode(PRIVATE_FILE), 0)?;
    assert!(matches!(reload(&engine), ReloadOutcome::Refused { .. }));
    assert_eq!(current_config(&engine).interval_seconds, SEVEN);
    Ok(())
}


#[test]
fn a_reload_storm_while_hits_arrive_loses_and_repeats_none_and_audits_only_changes() -> TestResult {
    let lab = canary_lab()?;
    let (settings, path) = written(&lab)?;
    let moved = settings_text(&changed(&settings, |candidate| candidate.interval_seconds = SEVEN));
    let waits = RefCell::new(Vec::<Duration>::new());
    let failure = Cell::new(false);
    let events = |wait: Duration| {
        let mut seen = waits.borrow_mut();
        seen.push(wait);
        let wrote = write_log(&lab.log, &[login("10.0.0.1")]).and_then(|()| if seen.len() == 1 { fs::write(&path, &moved) } else { Ok(()) });
        failure.set(failure.get() || wrote.is_err());
        if seen.len() <= STORM {
            ServiceEvent::Reload
        } else if seen.len() == STORM + 1 {
            ServiceEvent::Idle
        } else {
            ServiceEvent::Stop
        }
    };
    run_canary(&[path.display().to_string()], &events, &io())?;
    assert!(!failure.get());
    let waited = waits.take();
    assert_eq!(waited.first(), Some(&Duration::from_secs(DEFAULT_INTERVAL)));
    assert!(waited.iter().skip(1).all(|wait| *wait == Duration::from_secs(SEVEN)));
    assert_eq!(actions(&lab)?, vec![START_ACTION, "config.reload", WINDOW_ACTION]);
    let lines = outbox(&lab)?;
    assert_eq!(lines.len(), TWO, "one event and the summary");
    let folded = format!("\"canary_suppressed\":\"{STORM}\"");
    assert!(lines.last().is_some_and(|line| line.contains(&folded)), "{lines:?}");
    Ok(())
}


#[test]
fn the_summary_of_a_window_is_audited_by_the_loop() -> TestResult {
    let lab = canary_lab()?;
    write_log(&lab.log, &["garbage".to_owned()])?;
    let (settings, path) = written(&lab)?;
    let now = Cell::new(0);
    let monotonic = || now.get();
    let mut runtime = open_runtime(&settings)?;
    let engine = engine_for(&settings, &path)?;
    let events = |_wait: Duration| {
        now.set(now.get() + CANARY_SUMMARY_MS);
        ServiceEvent::Idle
    };
    let deps = CanaryIo {
        monotonic: &monotonic,
        ..io()
    };
    let outcome = serve_loop(&mut runtime, &engine, &events, &deps, ROUNDS);
    assert!(matches!(outcome, Err(CanaryServeError::RoundCap)));
    assert_eq!(actions(&lab)?, vec![WINDOW_ACTION]);
    assert_eq!(outbox(&lab)?.len(), 1);
    Ok(())
}


#[test]
fn a_directory_an_audit_file_or_a_cursor_that_cannot_be_trusted_stops_the_start() -> TestResult {
    let lab = canary_lab()?;
    let (settings, path) = written(&lab)?;
    let args = [path.display().to_string()];
    let start = || run_canary(&args, &|_| ServiceEvent::Stop, &io());
    let state = lab.root.path().join("state");
    let cursor = state.join(CURSOR_NAME);
    fs::write(&cursor, "{\"inode\":")?;
    assert!(matches!(start(), Err(CanaryServeError::Follower(NdrError::StateMalformed))));
    fs::write(
        &cursor,
        r#"{"inode":1,"device":1,"head_len":1,"head_sha256":"","offset":0,"tail_len":0,"tail_sha256":""}"#,
    )?;
    assert!(matches!(start(), Err(CanaryServeError::Follower(NdrError::CursorInvalid))));
    fs::remove_file(&cursor)?;
    symlink("/etc/hostname", &cursor)?;
    assert!(matches!(start(), Err(CanaryServeError::Follower(NdrError::StateNotRegular))));
    fs::remove_file(&cursor)?;
    fs::create_dir(&settings.audit_file)?;
    assert!(matches!(start(), Err(CanaryServeError::Audit(_))));
    fs::set_permissions(&state, fs::Permissions::from_mode(GROUP_WRITABLE))?;
    assert!(matches!(start(), Err(CanaryServeError::Follower(NdrError::WorkDir(_)))));
    fs::set_permissions(lab.root.path().join("outbox"), fs::Permissions::from_mode(GROUP_WRITABLE))?;
    assert!(matches!(start(), Err(CanaryServeError::AgentSpool(_))));
    assert!(outbox(&lab)?.is_empty());
    Ok(())
}


struct Refusing;


impl std::io::Write for Refusing {
    fn write(&mut self, _bytes: &[u8]) -> std::io::Result<usize> {
        Err(std::io::Error::other("closed"))
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}


#[test]
fn failures_are_reported_in_one_line_and_map_to_the_exit_code() -> TestResult {
    let mut line = Vec::new();
    report_failure(&mut line, &CanaryServeError::Usage);
    assert_eq!(String::from_utf8(line)?, "ostyr-site-canary: usage: ostyr-site-canary <settings-file>\n");
    let ((), log) = captured(|| report_failure(&mut Refusing, &CanaryServeError::Usage));
    assert!(log.contains("cannot write the error line"), "{log}");
    assert_eq!(exit_code(Ok(())), ExitCode::SUCCESS);
    assert_eq!(exit_code(Err(CanaryServeError::RoundCap)), ExitCode::FAILURE);
    Ok(())
}
