use crate::kea::{lab, lease_row, outbox_lines, private_directory, settings_for, write_leases, Lab};
use crate::types::TestResult;
use site_collector::error::KeaServeError;
use site_collector::kea_model::{KeaLimits, KeaSettings, MAX_INTERVAL_SECONDS};
use site_collector::serve_kea::{
    exit_code, now_seconds, open_runtime, open_state_dir, parse_args, reloaded_interval, report_failure, run_kea, serve_loop, validate_settings,
    PRODUCTION_IO,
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


#[test]
fn a_reload_moves_only_the_interval_and_a_start_only_change_is_refused() -> TestResult {
    let lab = lab()?;
    let (settings, path) = written(&lab)?;
    let moved = KeaSettings {
        interval_seconds: SEVEN,
        ..settings.clone()
    };
    fs::write(&path, settings_text(&moved))?;
    assert_eq!(reloaded_interval(&path, &settings, 1), SEVEN);
    fs::write(&path, settings_text(&with_tenant(&moved, "other")))?;
    assert_eq!(reloaded_interval(&path, &settings, 1), 1);
    let invalid = KeaSettings {
        interval_seconds: 0,
        ..settings.clone()
    };
    fs::write(&path, settings_text(&invalid))?;
    assert_eq!(reloaded_interval(&path, &settings, 1), 1);
    fs::write(&path, "tenant: [")?;
    assert_eq!(reloaded_interval(&path, &settings, 1), 1);
    Ok(())
}


#[test]
fn a_sighup_between_rounds_applies_the_new_interval_to_the_next_wait() -> TestResult {
    let lab = lab()?;
    write_leases(&lab.leases, &[lease_row(1, NEW_CLTT, LIFETIME)])?;
    let (settings, path) = written(&lab)?;
    let moved = settings_text(&KeaSettings {
        interval_seconds: SEVEN,
        ..settings
    });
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
    let outcome = serve_loop(&mut runtime, &settings, &path, &|_| ServiceEvent::Idle, deps, ROUNDS);
    assert!(matches!(outcome, Err(KeaServeError::RoundCap)));
    assert_eq!(outbox_lines(&lab)?.len(), 1);
    Ok(())
}
