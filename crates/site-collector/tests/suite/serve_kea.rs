use crate::kea::{lab, lease_row, outbox_lines, private_directory, settings_for, write_leases, Lab};
use crate::types::TestResult;
use core_audit::verify::verify;
use core_config::reload::{current_config, reload, ReloadEngine, ReloadOutcome};
use rustix::fs::{mknodat, FileType, Mode, CWD};
use site_collector::error::KeaServeError;
use site_collector::kea_model::{KeaLimits, KeaSettings, MAX_INTERVAL_SECONDS};
use site_collector::serve_kea::{
    exit_code, kea_context, now_seconds, open_kea_audit, open_kea_engine, open_runtime, open_state_dir, parse_args, report_failure, run_kea,
    serve_loop, validate_settings, PRODUCTION_IO,
};
use site_collector::serve_model::ServiceEvent;
use std::cell::Cell;
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;


const NOW: i64 = 1_700_002_000;


const NEW_CLTT: i64 = 1_700_001_900;


const LIFETIME: i64 = 3600;


const SEVEN: u64 = 7;


const TWO: usize = 2;


const TWO_NUMBER: u8 = 2;


const GROUP_WRITABLE: u32 = 0o770;


const DEFAULT_INTERVAL: u64 = 10;


const BEFORE_RELOAD: u8 = 1;


const AFTER_RELOAD: u8 = 2;


const ROUNDS: u64 = 3;


const THREE: usize = 3;


const STORM: u64 = 20;


const TWO_ROUNDS: u64 = 2;


const HOSTILE_BYTES: usize = 65_536;


const PRIVATE_FILE: u32 = 0o600;


fn clock() -> i64 {
    NOW
}


fn settings_text(settings: &KeaSettings) -> String {
    let files = settings.lease_files.iter().map(|file| format!("  - {file}\n")).collect::<String>();
    format!(
        "tenant: {}\nlease_files:\n{files}agent_spool_file: {}\naudit_file: {}\nstate_dir: {}\ninterval_seconds: {}\n",
        settings.tenant, settings.agent_spool_file, settings.audit_file, settings.state_dir, settings.interval_seconds
    )
}


fn written(lab: &Lab) -> Result<(KeaSettings, PathBuf), Box<dyn std::error::Error>> {
    let settings = settings_for(lab, &[&lab.leases]);
    let path = lab.root.path().join("settings.yaml");
    fs::write(&path, settings_text(&settings))?;
    Ok((settings, path))
}


fn refusal(settings: &KeaSettings) -> Option<&'static str> {
    match validate_settings(settings) {
        Err(KeaServeError::Invalid(name)) => Some(name),
        _ => None,
    }
}


fn with_tenant(settings: &KeaSettings, tenant: &str) -> KeaSettings {
    KeaSettings {
        tenant: tenant.to_owned(),
        ..settings.clone()
    }
}


fn with_files(settings: &KeaSettings, files: &[&str]) -> KeaSettings {
    KeaSettings {
        lease_files: files.iter().map(|file| (*file).to_owned()).collect(),
        ..settings.clone()
    }
}


#[test]
fn the_settings_are_validated_before_anything_is_opened() -> TestResult {
    let lab = lab()?;
    let good = settings_for(&lab, &[&lab.leases]);
    assert!(validate_settings(&good).is_ok());
    let two = settings_for(&lab, &[&lab.leases, Path::new("/var/lib/kea/kea-leases6.csv")]);
    assert!(validate_settings(&two).is_ok());
    let cases = [
        (with_tenant(&good, "pc02.corp"), "tenant"),
        (with_tenant(&good, "all"), "tenant"),
        (with_tenant(&good, "-x"), "tenant"),
        (with_files(&good, &[]), "lease_files"),
        (with_files(&good, &["/a", "/b", "/c"]), "lease_files"),
        (with_files(&good, &["/a", "/a"]), "lease_files"),
        (with_files(&good, &["relative.csv"]), "lease_files"),
        (
            KeaSettings {
                agent_spool_file: "relative".to_owned(),
                ..good.clone()
            },
            "agent_spool_file",
        ),
        (
            KeaSettings {
                audit_file: "relative".to_owned(),
                ..good.clone()
            },
            "audit_file",
        ),
        (
            KeaSettings {
                state_dir: "relative".to_owned(),
                ..good.clone()
            },
            "state_dir",
        ),
        (
            KeaSettings {
                interval_seconds: 0,
                ..good.clone()
            },
            "interval_seconds",
        ),
        (
            KeaSettings {
                interval_seconds: MAX_INTERVAL_SECONDS + 1,
                ..good.clone()
            },
            "interval_seconds",
        ),
    ];
    cases.iter().for_each(|(settings, name)| assert_eq!(refusal(settings), Some(*name)));
    Ok(())
}


#[test]
fn a_listen_key_and_any_unknown_key_are_refused_by_the_parser() -> TestResult {
    let lab = lab()?;
    let (settings, path) = written(&lab)?;
    fs::write(&path, format!("{}listen: \"0.0.0.0:514\"\n", settings_text(&settings)))?;
    let args = [path.display().to_string()];
    let outcome = run_kea(&args, &|_| ServiceEvent::Stop, (&PRODUCTION_IO, &KeaLimits::default(), clock));
    assert!(matches!(outcome, Err(KeaServeError::Settings(_))));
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
fn the_entry_point_runs_a_round_before_it_stops_and_writes_the_outbox() -> TestResult {
    let lab = lab()?;
    write_leases(
        &lab.leases,
        &[lease_row(1, NEW_CLTT, LIFETIME), lease_row(TWO_NUMBER, NEW_CLTT, LIFETIME)],
    )?;
    let (_, path) = written(&lab)?;
    let args = [path.display().to_string()];
    run_kea(&args, &|_| ServiceEvent::Stop, (&PRODUCTION_IO, &KeaLimits::default(), clock))?;
    assert_eq!(outbox_lines(&lab)?.len(), TWO);
    assert!(lab.root.path().join("audit.log").exists());
    Ok(())
}


fn engine_for(settings: &KeaSettings, path: &Path) -> Result<ReloadEngine<KeaSettings>, Box<dyn std::error::Error>> {
    let audit = open_kea_audit(Path::new(&settings.audit_file))?;
    Ok(open_kea_engine(settings.clone(), path.to_path_buf(), audit, kea_context(path)))
}


fn audit_lines(lab: &Lab) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let text = fs::read_to_string(lab.root.path().join("audit.log"))?;
    Ok(text.lines().map(str::to_owned).collect())
}


fn interval_of(engine: &ReloadEngine<KeaSettings>) -> u64 {
    current_config(engine).interval_seconds
}


fn with_interval(settings: &KeaSettings, seconds: u64) -> KeaSettings {
    KeaSettings {
        interval_seconds: seconds,
        ..settings.clone()
    }
}


#[test]
fn an_applied_reload_moves_only_the_interval_and_is_audited_applied() -> TestResult {
    let lab = lab()?;
    let (settings, path) = written(&lab)?;
    let engine = engine_for(&settings, &path)?;
    fs::write(&path, settings_text(&with_interval(&settings, SEVEN)))?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { .. }));
    assert_eq!(interval_of(&engine), SEVEN);
    let lines = audit_lines(&lab)?;
    assert_eq!(lines.len(), 1);
    let line = lines.first().ok_or("no audit line")?;
    assert!(line.contains("applied"), "{line}");
    assert!(line.contains("kea.interval_seconds"), "{line}");
    assert!(line.contains("diff_sha256"), "{line}");
    assert!(!line.contains("refused"), "{line}");
    Ok(())
}


#[test]
fn a_moved_start_only_setting_or_an_invalid_value_is_audited_denied_and_the_interval_kept() -> TestResult {
    let lab = lab()?;
    let (settings, path) = written(&lab)?;
    let engine = engine_for(&settings, &path)?;
    let moved = with_interval(&settings, SEVEN);
    let cases = [
        (with_tenant(&moved, "other"), "tenant"),
        (with_files(&moved, &["/var/lib/kea/other.csv"]), "lease_files"),
        (
            KeaSettings {
                state_dir: "/tmp/elsewhere".to_owned(),
                ..moved.clone()
            },
            "state_dir",
        ),
        (
            KeaSettings {
                audit_file: "/tmp/elsewhere.log".to_owned(),
                ..moved.clone()
            },
            "audit_file",
        ),
        (
            KeaSettings {
                agent_spool_file: "/tmp/elsewhere".to_owned(),
                ..moved.clone()
            },
            "agent_spool_file",
        ),
        (with_interval(&settings, 0), "interval_seconds"),
        (with_interval(&settings, MAX_INTERVAL_SECONDS + 1), "interval_seconds"),
    ];
    cases.iter().try_for_each(|(candidate, name)| -> TestResult {
        fs::write(&path, settings_text(candidate))?;
        assert!(matches!(reload(&engine), ReloadOutcome::Refused { .. }), "{name}");
        assert_eq!(interval_of(&engine), DEFAULT_INTERVAL, "{name}");
        let lines = audit_lines(&lab)?;
        let line = lines.last().ok_or("no audit line")?;
        assert!(line.contains("refused") && line.contains(name), "{name}: {line}");
        assert!(!line.contains("applied"), "{name}: {line}");
        Ok(())
    })?;
    assert_eq!(audit_lines(&lab)?.len(), cases.len());
    Ok(())
}


#[test]
fn an_unreadable_broken_or_hostile_settings_file_is_denied_without_its_text() -> TestResult {
    let lab = lab()?;
    let (settings, path) = written(&lab)?;
    let engine = engine_for(&settings, &path)?;
    let marker = "SECRETMARKER";
    let hostile = [
        format!("tenant: [{marker}"),
        format!("{marker}: 1\n"),
        format!("tenant: *{marker}\n"),
        format!("{}x: \u{1b}{marker}\n", settings_text(&settings)),
        format!("{}{marker}: {}\n", settings_text(&settings), "k".repeat(HOSTILE_BYTES)),
        format!("# {}\n", marker.repeat(HOSTILE_BYTES)),
    ];
    hostile.iter().try_for_each(|text| -> TestResult {
        fs::write(&path, text)?;
        assert!(matches!(reload(&engine), ReloadOutcome::Refused { .. }));
        assert_eq!(interval_of(&engine), DEFAULT_INTERVAL);
        Ok(())
    })?;
    fs::remove_file(&path)?;
    assert!(matches!(reload(&engine), ReloadOutcome::Refused { .. }));
    fs::create_dir(&path)?;
    assert!(matches!(reload(&engine), ReloadOutcome::Refused { .. }));
    let lines = audit_lines(&lab)?;
    assert_eq!(lines.len(), hostile.len() + TWO);
    lines.iter().for_each(|line| {
        assert!(line.contains("refused"), "{line}");
        assert!(!line.contains(marker), "{line}");
        assert!(!line.contains('\u{1b}'), "{line}");
    });
    Ok(())
}


#[test]
fn a_symlinked_settings_file_is_read_through_load_file_and_a_fifo_is_denied() -> TestResult {
    let lab = lab()?;
    let (settings, path) = written(&lab)?;
    let engine = engine_for(&settings, &path)?;
    let real = lab.root.path().join("real.yaml");
    fs::write(&real, settings_text(&with_interval(&settings, SEVEN)))?;
    fs::remove_file(&path)?;
    symlink(&real, &path)?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { .. }));
    assert_eq!(interval_of(&engine), SEVEN);
    fs::remove_file(&path)?;
    mknodat(CWD, &path, FileType::Fifo, Mode::from_raw_mode(PRIVATE_FILE), 0)?;
    assert!(matches!(reload(&engine), ReloadOutcome::Refused { .. }));
    assert_eq!(interval_of(&engine), SEVEN);
    Ok(())
}


#[test]
fn several_reloads_write_one_record_each_in_a_chain_that_verifies() -> TestResult {
    let lab = lab()?;
    let (settings, path) = written(&lab)?;
    let engine = engine_for(&settings, &path)?;
    (0..STORM).try_for_each(|round| -> TestResult {
        let seconds = if round % TWO_ROUNDS == 0 { SEVEN } else { DEFAULT_INTERVAL };
        fs::write(&path, settings_text(&with_interval(&settings, seconds)))?;
        reload(&engine);
        fs::write(&path, "tenant: [")?;
        reload(&engine);
        Ok(())
    })?;
    let text = fs::read_to_string(lab.root.path().join("audit.log"))?;
    let report = verify(text.as_bytes(), None)?;
    assert_eq!(report.records, usize::try_from(STORM)? * TWO);
    assert_eq!(audit_lines(&lab)?.len(), usize::try_from(STORM)? * TWO);
    Ok(())
}


#[test]
fn an_unchanged_file_writes_no_record() -> TestResult {
    let lab = lab()?;
    let (settings, path) = written(&lab)?;
    let engine = engine_for(&settings, &path)?;
    assert_eq!(reload(&engine), ReloadOutcome::Unchanged);
    assert!(fs::read_to_string(lab.root.path().join("audit.log")).is_ok_and(|text| text.is_empty()));
    Ok(())
}


#[test]
fn a_sighup_between_rounds_applies_the_new_interval_to_the_next_wait_and_is_audited() -> TestResult {
    let lab = lab()?;
    write_leases(&lab.leases, &[lease_row(1, NEW_CLTT, LIFETIME)])?;
    let (settings, path) = written(&lab)?;
    let moved = settings_text(&with_interval(&settings, SEVEN));
    let waits = Cell::new(Vec::<Duration>::new());
    let calls = Cell::new(0u8);
    let events = |wait: Duration| {
        let mut seen = waits.take();
        seen.push(wait);
        waits.set(seen);
        calls.set(calls.get() + 1);
        match calls.get() {
            BEFORE_RELOAD => {
                if let Err(error) = fs::write(&path, &moved) {
                    tracing::debug!(%error, "settings rewrite");
                }
                ServiceEvent::Reload
            }
            AFTER_RELOAD => ServiceEvent::Idle,
            _ => ServiceEvent::Stop,
        }
    };
    let args = [path.display().to_string()];
    run_kea(&args, &events, (&PRODUCTION_IO, &KeaLimits::default(), clock))?;
    let expected = vec![
        Duration::from_secs(DEFAULT_INTERVAL),
        Duration::from_secs(SEVEN),
        Duration::from_secs(SEVEN),
    ];
    assert_eq!(waits.take(), expected);
    let lines = audit_lines(&lab)?;
    assert_eq!(lines.len(), 1);
    assert!(lines.first().is_some_and(|line| line.contains("applied")));
    Ok(())
}


#[test]
fn a_refused_sighup_keeps_the_interval_and_the_loop_running() -> TestResult {
    let lab = lab()?;
    write_leases(&lab.leases, &[lease_row(1, NEW_CLTT, LIFETIME)])?;
    let (settings, path) = written(&lab)?;
    let waits = Cell::new(Vec::<Duration>::new());
    let calls = Cell::new(0u8);
    let events = |wait: Duration| {
        let mut seen = waits.take();
        seen.push(wait);
        waits.set(seen);
        calls.set(calls.get() + 1);
        match calls.get() {
            BEFORE_RELOAD => {
                if let Err(error) = fs::write(&path, settings_text(&with_tenant(&with_interval(&settings, SEVEN), "other"))) {
                    tracing::debug!(%error, "settings rewrite");
                }
                ServiceEvent::Reload
            }
            AFTER_RELOAD => ServiceEvent::Idle,
            _ => ServiceEvent::Stop,
        }
    };
    let args = [path.display().to_string()];
    run_kea(&args, &events, (&PRODUCTION_IO, &KeaLimits::default(), clock))?;
    assert_eq!(waits.take(), vec![Duration::from_secs(DEFAULT_INTERVAL); THREE]);
    let lines = audit_lines(&lab)?;
    assert_eq!(lines.len(), 1);
    assert!(lines.first().is_some_and(|line| line.contains("refused") && line.contains("tenant")));
    Ok(())
}


#[test]
fn an_audit_file_that_cannot_be_opened_stops_the_start() -> TestResult {
    let lab = lab()?;
    let (_, path) = written(&lab)?;
    fs::create_dir(lab.root.path().join("audit.log"))?;
    let args = [path.display().to_string()];
    let outcome = run_kea(&args, &|_| ServiceEvent::Stop, (&PRODUCTION_IO, &KeaLimits::default(), clock));
    assert!(matches!(outcome, Err(KeaServeError::Audit(_))));
    Ok(())
}


#[test]
fn a_state_directory_writable_by_the_group_or_missing_is_refused() -> TestResult {
    let lab = lab()?;
    let state = lab.root.path().join("state");
    assert!(open_state_dir(&state).is_ok());
    fs::set_permissions(&state, fs::Permissions::from_mode(GROUP_WRITABLE))?;
    assert!(matches!(open_state_dir(&state), Err(KeaServeError::State(_))));
    assert!(open_state_dir(&lab.root.path().join("absent")).is_err());
    let linked = lab.root.path().join("linked");
    private_directory(&lab.root.path().join("real"))?;
    symlink(lab.root.path().join("real"), &linked)?;
    assert!(open_state_dir(&linked).is_err());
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
    report_failure(&mut line, &KeaServeError::Usage);
    assert!(String::from_utf8(line)?.starts_with("ostyr-site-kea: usage"));
    report_failure(&mut Refusing, &KeaServeError::Usage);
    assert_eq!(exit_code(Ok(())), ExitCode::SUCCESS);
    assert_eq!(exit_code(Err(KeaServeError::RoundCap)), ExitCode::FAILURE);
    assert!(now_seconds() > NOW);
    Ok(())
}


#[test]
fn a_loop_that_reaches_its_round_cap_is_an_error_never_a_silent_success() -> TestResult {
    let lab = lab()?;
    write_leases(&lab.leases, &[lease_row(1, NEW_CLTT, LIFETIME)])?;
    let (settings, path) = written(&lab)?;
    let mut runtime = open_runtime(&settings, NOW)?;
    let deps = (&PRODUCTION_IO, &KeaLimits::default(), clock as fn() -> i64);
    let engine = engine_for(&settings, &path)?;
    let outcome = serve_loop(&mut runtime, &engine, &|_| ServiceEvent::Idle, deps, ROUNDS);
    assert!(matches!(outcome, Err(KeaServeError::RoundCap)));
    assert_eq!(outbox_lines(&lab)?.len(), 1);
    Ok(())
}
