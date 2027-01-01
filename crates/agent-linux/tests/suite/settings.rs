use crate::support::{RELOADED_MILLIS, SENSOR_SETTING_COUNT, SETTING_COUNT};
use crate::types::TestResult;
use agent_channel::app::{reload_context, shared_log_audit};
use agent_linux::clamd::CLAMD_MAX_SCAN_BYTES;
use agent_linux::error::SourceError;
use agent_linux::model::DEFAULT_METRICS_INTERVAL_SECONDS;
use agent_linux::model::{ClamavSettings, MAX_CLAMAV_DEADLINE_SECONDS, MIN_CLAMAV_DEADLINE_SECONDS, MIN_CLAMAV_SCAN_BYTES};
use agent_linux::model::{
    Manager, UpdateSettings, DEFAULT_UPDATE_INTERVAL_SECONDS, MAX_UPDATE_DEADLINE_SECONDS, MAX_UPDATE_INTERVAL_SECONDS, MIN_UPDATE_INTERVAL_SECONDS,
};
use agent_linux::model::{
    OsquerySettings, MAX_OSQUERY_DEADLINE_SECONDS, MAX_OSQUERY_MEMORY_BYTES, MAX_OSQUERY_TEMP_BYTES, MAX_OSQUERY_TEMP_TOTAL_BYTES,
    MIN_OSQUERY_MEMORY_BYTES, MIN_OSQUERY_TEMP_BYTES, MIN_OSQUERY_TEMP_TOTAL_BYTES,
};
use agent_linux::model::{
    PackagesSettings, DEFAULT_PACKAGES_DEADLINE_SECONDS, DEFAULT_PACKAGES_INTERVAL_SECONDS, MAX_PACKAGES_DEADLINE_SECONDS,
    MAX_PACKAGES_INTERVAL_SECONDS, MIN_PACKAGES_DEADLINE_SECONDS, MIN_PACKAGES_INTERVAL_SECONDS,
};
use agent_linux::model::{
    SensorSettings, SourceSettings, DEFAULT_POLL_MILLIS, MAX_LINES_PER_POLL_CEILING, MAX_LINE_BYTES_CEILING, MAX_POLL_MILLIS,
    MAX_RESTARTS_PER_HOUR_CEILING, MAX_SENSOR_INTERVAL_SECONDS, MAX_SENSOR_WINDOW_SECONDS, MAX_SPOOL_BYTES_CEILING,
};
use agent_linux::model::{MAX_CLAMAV_STALE_HOURS, MAX_CLAMAV_STATE_INTERVAL_SECONDS, MIN_CLAMAV_STALE_HOURS, MIN_CLAMAV_STATE_INTERVAL_SECONDS};
use agent_linux::settings::{
    add_clamav_subscriber, invalid_clamav_settings, invalid_osquery_settings, invalid_packages_settings, invalid_sensor_settings, invalid_settings,
    invalid_update_settings, open_settings_engine, settings_loader, settings_state, validate_file, validate_settings,
};
use core_audit::log::open_file_log;
use core_config::load::load_file;
use core_config::reload::{reload, ReloadOutcome};
use ebpf_probes::decoy::MAX_DECOYS;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tempfile::tempdir;


const RELOADED_DEADLINE: u64 = 9;


const BOTH_INVALID: usize = 2;


const RELOADED_METRICS_INTERVAL: u64 = 20;


const PATHS: &str = "agent_file: /a\nexport_path: /e\ncursor_file: /c\naudit_file: /l\n";


fn write_settings(path: &Path, extra: &str) -> std::io::Result<()> {
    fs::write(path, format!("{PATHS}{extra}"))
}


#[test]
fn every_zero_bound_is_named() -> TestResult {
    let zero = SourceSettings {
        poll_millis: 0,
        max_line_bytes: 0,
        max_spool_bytes: 0,
        max_lines_per_poll: 0,
        dedup: false,
        fim: None,
    };
    assert_eq!(invalid_settings(&zero).len(), SETTING_COUNT);
    let refused = validate_settings(&zero);
    assert!(matches!(refused, Err(SourceError::Settings(names)) if names.contains("max_spool_bytes")));
    assert!(validate_settings(&SourceSettings::default()).is_ok());
    Ok(())
}


#[test]
fn a_reload_applies_to_the_shared_settings_and_an_invalid_one_is_refused() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("agent-linux.yaml");
    write_settings(&path, "")?;
    let log = Arc::new(open_file_log(&dir.path().join("audit.log"))?);
    let context = reload_context(&path, "agent_linux", "tenant", "reload");
    let (engine, shared, _sensor, _updates, _osquery, _metrics, _exec_probe, _packages) =
        open_settings_engine(path.clone(), shared_log_audit(&log), context)?;
    assert_eq!(shared.load().poll_millis, DEFAULT_POLL_MILLIS);
    write_settings(&path, &format!("settings:\n  poll_millis: {RELOADED_MILLIS}\n"))?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { .. }));
    assert_eq!(shared.load().poll_millis, RELOADED_MILLIS);
    write_settings(&path, "settings:\n  poll_millis: 0\n")?;
    assert!(matches!(reload(&engine), ReloadOutcome::Refused { reason } if reason.contains("poll_millis")));
    assert_eq!(shared.load().poll_millis, RELOADED_MILLIS);
    Ok(())
}


#[test]
fn the_first_load_must_be_valid() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("agent-linux.yaml");
    write_settings(&path, "settings:\n  max_line_bytes: 0\n")?;
    let log = Arc::new(open_file_log(&dir.path().join("audit.log"))?);
    let context = reload_context(&path, "agent_linux", "tenant", "reload");
    assert!(matches!(
        open_settings_engine(path.clone(), shared_log_audit(&log), context),
        Err(SourceError::Settings(_))
    ));
    fs::write(&path, "not: [valid")?;
    assert!(settings_loader(path)().is_err());
    Ok(())
}


#[test]
fn the_state_has_one_entry_per_setting() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("agent-linux.yaml");
    write_settings(&path, "")?;
    let file = settings_loader(path)()?;
    let state = settings_state(&file);
    assert_eq!(state.len(), SENSOR_SETTING_COUNT);
    assert_eq!(state.get("agent_linux.poll_millis"), Some(&DEFAULT_POLL_MILLIS.to_string()));
    Ok(())
}


#[test]
fn every_bound_is_accepted_at_its_ceiling_and_refused_one_over() -> TestResult {
    let ceilings = SourceSettings {
        poll_millis: MAX_POLL_MILLIS,
        max_line_bytes: MAX_LINE_BYTES_CEILING,
        max_spool_bytes: MAX_SPOOL_BYTES_CEILING,
        max_lines_per_poll: MAX_LINES_PER_POLL_CEILING,
        dedup: false,
        fim: None,
    };
    assert!(validate_settings(&ceilings).is_ok());
    let over = [
        (
            "poll_millis",
            SourceSettings {
                poll_millis: MAX_POLL_MILLIS + 1,
                ..ceilings.clone()
            },
        ),
        (
            "max_line_bytes",
            SourceSettings {
                max_line_bytes: MAX_LINE_BYTES_CEILING + 1,
                ..ceilings.clone()
            },
        ),
        (
            "max_spool_bytes",
            SourceSettings {
                max_spool_bytes: MAX_SPOOL_BYTES_CEILING + 1,
                ..ceilings.clone()
            },
        ),
        (
            "max_lines_per_poll",
            SourceSettings {
                max_lines_per_poll: MAX_LINES_PER_POLL_CEILING + 1,
                ..ceilings.clone()
            },
        ),
        (
            "max_line_bytes",
            SourceSettings {
                max_line_bytes: u64::MAX,
                ..ceilings
            },
        ),
    ];
    over.iter()
        .for_each(|(name, settings)| assert_eq!(invalid_settings(settings), vec![*name]));
    Ok(())
}


#[test]
fn sensor_bounds_are_refused_at_zero_and_over_their_ceiling_and_a_reload_applies_them() -> TestResult {
    let ceilings = SensorSettings {
        window_seconds: MAX_SENSOR_WINDOW_SECONDS,
        interval_seconds: MAX_SENSOR_INTERVAL_SECONDS,
        max_restarts_per_hour: MAX_RESTARTS_PER_HOUR_CEILING,
    };
    assert!(invalid_sensor_settings(&ceilings).is_empty());
    let zero_cap = SensorSettings {
        max_restarts_per_hour: 0,
        ..ceilings.clone()
    };
    assert!(invalid_sensor_settings(&zero_cap).is_empty());
    let zero = SensorSettings {
        window_seconds: 0,
        interval_seconds: 0,
        ..ceilings.clone()
    };
    assert_eq!(invalid_sensor_settings(&zero), vec!["window_seconds", "interval_seconds"]);
    let over = SensorSettings {
        window_seconds: MAX_SENSOR_WINDOW_SECONDS + 1,
        interval_seconds: MAX_SENSOR_INTERVAL_SECONDS + 1,
        max_restarts_per_hour: MAX_RESTARTS_PER_HOUR_CEILING + 1,
    };
    assert_eq!(
        invalid_sensor_settings(&over),
        vec!["window_seconds", "interval_seconds", "max_restarts_per_hour"]
    );
    let dir = tempdir()?;
    let path = dir.path().join("agent-linux.yaml");
    write_settings(&path, "sensor:\n  window_seconds: 0\n")?;
    let log = Arc::new(open_file_log(&dir.path().join("audit.log"))?);
    let context = reload_context(&path, "agent_linux", "tenant", "reload");
    assert!(matches!(
        open_settings_engine(path.clone(), shared_log_audit(&log), context),
        Err(SourceError::Settings(names)) if names.contains("window_seconds")
    ));
    write_settings(&path, "")?;
    let context_again = reload_context(&path, "agent_linux", "tenant", "reload");
    let (engine, _shared, sensor, _updates, _osquery, _metrics, _exec_probe, _packages) =
        open_settings_engine(path.clone(), shared_log_audit(&log), context_again)?;
    write_settings(&path, "sensor:\n  window_seconds: 7\n")?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { .. }));
    assert_eq!(sensor.load().window_seconds, RELOADED_MILLIS);
    write_settings(&path, "sensor:\n  interval_seconds: 99\n")?;
    assert!(matches!(reload(&engine), ReloadOutcome::Refused { reason } if reason.contains("interval_seconds")));
    assert_eq!(sensor.load().window_seconds, RELOADED_MILLIS);
    Ok(())
}


#[test]
fn update_settings_are_validated_and_live_reloaded() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("agent-linux.yaml");
    write_settings(&path, "")?;
    let log = Arc::new(open_file_log(&dir.path().join("audit.log"))?);
    let context = reload_context(&path, "agent_linux", "tenant", "reload");
    let (engine, _shared, _sensor, updates, _osquery, _metrics, _exec_probe, _packages) =
        open_settings_engine(path.clone(), shared_log_audit(&log), context)?;
    assert_eq!(updates.load().manager, Manager::None);
    assert_eq!(updates.load().interval_seconds, DEFAULT_UPDATE_INTERVAL_SECONDS);
    write_settings(&path, "updates:\n  manager: dnf\n  interval_seconds: 300\n  deadline_seconds: 9\n")?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { .. }));
    assert_eq!(updates.load().manager, Manager::Dnf);
    assert_eq!(updates.load().deadline_seconds, RELOADED_DEADLINE);
    for hostile in [
        "updates:\n  manager: /bin/evil\n",
        "updates:\n  manager: apt\n  program: /bin/evil\n",
        "updates:\n  interval_seconds: 299\n",
        "updates:\n  deadline_seconds: 0\n",
    ] {
        write_settings(&path, hostile)?;
        assert!(matches!(reload(&engine), ReloadOutcome::Refused { .. }));
        assert_eq!(updates.load().manager, Manager::Dnf);
    }
    let over = UpdateSettings {
        manager: Manager::Apt,
        interval_seconds: MAX_UPDATE_INTERVAL_SECONDS + 1,
        deadline_seconds: MAX_UPDATE_DEADLINE_SECONDS + 1,
    };
    assert_eq!(
        invalid_update_settings(&over),
        vec!["updates.interval_seconds", "updates.deadline_seconds"]
    );
    assert!(invalid_update_settings(&UpdateSettings::default()).is_empty());
    assert_eq!(
        invalid_update_settings(&UpdateSettings {
            interval_seconds: MIN_UPDATE_INTERVAL_SECONDS - 1,
            ..UpdateSettings::default()
        }),
        vec!["updates.interval_seconds"]
    );
    Ok(())
}


#[test]
fn metric_settings_are_validated_and_live_reloaded() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("agent-linux.yaml");
    write_settings(&path, "")?;
    let log = Arc::new(open_file_log(&dir.path().join("audit.log"))?);
    let context = reload_context(&path, "agent_linux", "tenant", "reload");
    let (engine, _shared, _sensor, _updates, _osquery, metrics, _exec_probe, _packages) =
        open_settings_engine(path.clone(), shared_log_audit(&log), context)?;
    assert_eq!(metrics.load().interval_seconds, DEFAULT_METRICS_INTERVAL_SECONDS);
    assert_eq!(metrics.load().mounts, vec![PathBuf::from("/")]);
    write_settings(&path, "metrics:\n  interval_seconds: 20\n  mounts: [/, /var]\n")?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { .. }));
    assert_eq!(metrics.load().interval_seconds, RELOADED_METRICS_INTERVAL);
    assert!(metrics.load().all_disks);
    write_settings(&path, "metrics:\n  interval_seconds: 20\n  mounts: [/, /var]\n  all_disks: false\n")?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { .. }));
    assert!(!metrics.load().all_disks);
    for hostile in [
        "metrics:\n  interval_seconds: 9\n",
        "metrics:\n  interval_seconds: 3601\n",
        "metrics:\n  mounts: [data]\n",
        "metrics:\n  program: /bin/evil\n",
    ] {
        write_settings(&path, hostile)?;
        assert!(matches!(reload(&engine), ReloadOutcome::Refused { .. }));
        assert_eq!(metrics.load().interval_seconds, RELOADED_METRICS_INTERVAL);
    }
    Ok(())
}


#[test]
fn osquery_settings_are_validated_and_live_reloaded() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("agent-linux.yaml");
    write_settings(&path, "")?;
    let log = Arc::new(open_file_log(&dir.path().join("audit.log"))?);
    let context = reload_context(&path, "agent_linux", "tenant", "reload");
    let (engine, _shared, _sensor, _updates, osquery, _metrics, _exec_probe, _packages) =
        open_settings_engine(path.clone(), shared_log_audit(&log), context)?;
    assert_eq!(osquery.load().as_ref(), &OsquerySettings::default());
    write_settings(&path, "osquery:\n  deadline_seconds: 9\n")?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { .. }));
    assert_eq!(osquery.load().deadline_seconds, RELOADED_DEADLINE);
    for hostile in [
        "osquery:\n  deadline_seconds: 0\n",
        "osquery:\n  extra: 1\n",
        "osquery:\n  max_memory_bytes: 1\n",
        "osquery:\n  max_temp_bytes: 1\n",
        "osquery:\n  max_temp_total_bytes: 1\n",
    ] {
        write_settings(&path, hostile)?;
        assert!(matches!(reload(&engine), ReloadOutcome::Refused { .. }));
        assert_eq!(osquery.load().deadline_seconds, RELOADED_DEADLINE);
    }
    for key in ["path", "prlimit_path", "unshare_path", "nsenter_path", "mount_path", "umount_path"] {
        write_settings(&path, &format!("osquery:\n  {key}: /usr/sbin/reboot\n"))?;
        let outcome = reload(&engine);
        assert!(
            matches!(&outcome, ReloadOutcome::Refused { reason } if reason.contains("osquery") && reason.contains("unknown field")),
            "{key} {outcome:?}"
        );
        assert_eq!(
            osquery.load().as_ref(),
            &OsquerySettings {
                deadline_seconds: RELOADED_DEADLINE,
                ..OsquerySettings::default()
            }
        );
        assert!(
            load_file::<agent_linux::model::LinuxFile>(&path)
                .err()
                .is_some_and(|error| error.to_string().contains("unknown field")),
            "{key}"
        );
    }
    let over = OsquerySettings {
        deadline_seconds: MAX_OSQUERY_DEADLINE_SECONDS + 1,
        max_memory_bytes: MAX_OSQUERY_MEMORY_BYTES + 1,
        max_temp_bytes: MAX_OSQUERY_TEMP_BYTES + 1,
        max_temp_total_bytes: MAX_OSQUERY_TEMP_TOTAL_BYTES + 1,
    };
    assert_eq!(
        invalid_osquery_settings(&over),
        vec![
            "osquery.max_memory_bytes",
            "osquery.max_temp_bytes",
            "osquery.max_temp_total_bytes",
            "osquery.deadline_seconds"
        ]
    );
    let low = OsquerySettings {
        max_memory_bytes: MIN_OSQUERY_MEMORY_BYTES - 1,
        ..OsquerySettings::default()
    };
    assert_eq!(
        invalid_osquery_settings(&low),
        vec!["osquery.max_memory_bytes", "osquery.max_temp_total_bytes"]
    );
    let low_temp = OsquerySettings {
        max_temp_bytes: MIN_OSQUERY_TEMP_BYTES - 1,
        ..OsquerySettings::default()
    };
    assert_eq!(invalid_osquery_settings(&low_temp), vec!["osquery.max_temp_bytes"]);
    let at_bounds = [MIN_OSQUERY_TEMP_BYTES, MAX_OSQUERY_TEMP_BYTES].map(|max_temp_bytes| OsquerySettings {
        max_temp_bytes,
        ..OsquerySettings::default()
    });
    assert!(at_bounds.iter().all(|settings| invalid_osquery_settings(settings).is_empty()));
    let low_total = OsquerySettings {
        max_temp_total_bytes: MIN_OSQUERY_TEMP_TOTAL_BYTES - 1,
        ..OsquerySettings::default()
    };
    assert_eq!(invalid_osquery_settings(&low_total), vec!["osquery.max_temp_total_bytes"]);
    let total_over_quarter = OsquerySettings {
        max_memory_bytes: MIN_OSQUERY_MEMORY_BYTES,
        max_temp_total_bytes: MIN_OSQUERY_TEMP_TOTAL_BYTES + 1,
        ..OsquerySettings::default()
    };
    assert_eq!(invalid_osquery_settings(&total_over_quarter), vec!["osquery.max_temp_total_bytes"]);
    let quarter_exactly = OsquerySettings {
        max_memory_bytes: MIN_OSQUERY_MEMORY_BYTES,
        max_temp_total_bytes: MIN_OSQUERY_TEMP_TOTAL_BYTES,
        ..OsquerySettings::default()
    };
    assert!(invalid_osquery_settings(&quarter_exactly).is_empty());
    assert!(invalid_osquery_settings(&OsquerySettings::default()).is_empty());
    Ok(())
}


#[test]
fn package_settings_are_validated_and_live_reloaded() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("agent-linux.yaml");
    write_settings(&path, "")?;
    let log = Arc::new(open_file_log(&dir.path().join("audit.log"))?);
    let context = reload_context(&path, "agent_linux", "tenant", "reload");
    let (engine, _shared, _sensor, _updates, _osquery, _metrics, _exec_probe, packages) =
        open_settings_engine(path.clone(), shared_log_audit(&log), context)?;
    assert!(!packages.load().enabled);
    assert_eq!(packages.load().interval_seconds, DEFAULT_PACKAGES_INTERVAL_SECONDS);
    assert_eq!(packages.load().deadline_seconds, DEFAULT_PACKAGES_DEADLINE_SECONDS);
    write_settings(&path, "packages:\n  enabled: true\n")?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { .. }));
    assert!(packages.load().enabled);
    for hostile in [
        "packages:\n  enabled: true\n  program: /bin/evil\n",
        "packages:\n  interval_seconds: 3599\n",
        "packages:\n  interval_seconds: 604801\n",
        "packages:\n  deadline_seconds: 9\n",
        "packages:\n  deadline_seconds: 601\n",
    ] {
        write_settings(&path, hostile)?;
        assert!(matches!(reload(&engine), ReloadOutcome::Refused { .. }));
        assert!(packages.load().enabled);
    }
    write_settings(&path, "packages:\n  enabled: false\n")?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { .. }));
    assert!(!packages.load().enabled);
    let state = settings_state(&load_file::<agent_linux::model::LinuxFile>(&path)?);
    assert!(state
        .iter()
        .any(|(name, value)| name == "agent_linux.packages_enabled" && value == "false"));
    assert!(state.iter().any(|(name, _)| name == "agent_linux.packages_interval_seconds"));
    assert!(state.iter().any(|(name, _)| name == "agent_linux.packages_deadline_seconds"));
    assert!(invalid_packages_settings(&PackagesSettings::default()).is_empty());
    let edges = [
        (MIN_PACKAGES_INTERVAL_SECONDS, MIN_PACKAGES_DEADLINE_SECONDS, 0),
        (MAX_PACKAGES_INTERVAL_SECONDS, MAX_PACKAGES_DEADLINE_SECONDS, 0),
        (MIN_PACKAGES_INTERVAL_SECONDS - 1, MAX_PACKAGES_DEADLINE_SECONDS + 1, BOTH_INVALID),
        (MAX_PACKAGES_INTERVAL_SECONDS + 1, MIN_PACKAGES_DEADLINE_SECONDS - 1, BOTH_INVALID),
    ];
    for (interval_seconds, deadline_seconds, bad) in edges {
        let settings = PackagesSettings {
            enabled: true,
            interval_seconds,
            deadline_seconds,
        };
        assert_eq!(invalid_packages_settings(&settings).len(), bad);
    }
    Ok(())
}


#[test]
fn the_dedup_setting_is_part_of_the_state_so_a_toggle_is_a_change() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("agent-linux.yaml");
    write_settings(&path, "")?;
    let off = settings_state(&settings_loader(path.clone())()?);
    write_settings(&path, "settings:\n  dedup: true\n")?;
    let on = settings_state(&settings_loader(path)()?);
    assert_eq!(off.get("agent_linux.dedup"), Some(&"false".to_owned()));
    assert_eq!(on.get("agent_linux.dedup"), Some(&"true".to_owned()));
    Ok(())
}


#[test]
fn the_decoy_count_is_a_state_entry_without_a_path_and_sixty_five_decoys_refuse_the_file() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("agent-linux.yaml");
    write_settings(&path, "exec_probe:\n  decoys: [/root/.aws/credentials, /root/.ssh/id_decoy]\n")?;
    let file = settings_loader(path.clone())()?;
    let state = settings_state(&file);
    assert_eq!(state.get("agent_linux.exec_probe_decoys"), Some(&"2".to_owned()));
    assert!(!state.values().any(|value| value.contains("credentials")));
    let at_cap: Vec<String> = (0..MAX_DECOYS).map(|index| format!("/root/d{index}")).collect();
    let over: Vec<String> = (0..=MAX_DECOYS).map(|index| format!("/root/d{index}")).collect();
    let settings_with = |decoys: &[String]| format!("exec_probe:\n  decoys: [{}]\n", decoys.join(", "));
    write_settings(&path, &settings_with(&at_cap))?;
    assert!(validate_file(&settings_loader(path.clone())()?).is_ok());
    write_settings(&path, &settings_with(&over))?;
    let refused = validate_file(&settings_loader(path)()?).err().map(|error| error.to_string());
    assert!(refused.as_ref().is_some_and(|text| text.contains("exec_probe.decoys")), "{refused:?}");
    Ok(())
}


const CLAMAV_DEADLINE: u64 = 10;


const HOURLY: u64 = 3_600;


const THREE_DAYS: u64 = 72;


const STATE_BOUNDS: [u64; 4] = [300, 86_400, 6, 720];


#[test]
fn the_antivirus_settings_default_to_off_and_each_bad_value_is_named() -> TestResult {
    let default = ClamavSettings::default();
    assert!(!default.enabled);
    assert_eq!(default.socket, std::path::PathBuf::from("/run/clamav/clamd.ctl"));
    assert!(invalid_clamav_settings(&default).is_empty());
    assert_eq!((default.state_interval_seconds, default.stale_after_hours), (HOURLY, THREE_DAYS));
    let bounds = [
        MIN_CLAMAV_STATE_INTERVAL_SECONDS,
        MAX_CLAMAV_STATE_INTERVAL_SECONDS,
        MIN_CLAMAV_STALE_HOURS,
        MAX_CLAMAV_STALE_HOURS,
    ];
    assert_eq!(bounds, STATE_BOUNDS);
    let named = |change: fn(ClamavSettings) -> ClamavSettings| invalid_clamav_settings(&change(ClamavSettings::default()));
    let low = named(|base| ClamavSettings {
        max_scan_bytes: MIN_CLAMAV_SCAN_BYTES,
        deadline_seconds: MIN_CLAMAV_DEADLINE_SECONDS,
        state_interval_seconds: MIN_CLAMAV_STATE_INTERVAL_SECONDS,
        stale_after_hours: MIN_CLAMAV_STALE_HOURS,
        ..base
    });
    let high = named(|base| ClamavSettings {
        max_scan_bytes: CLAMD_MAX_SCAN_BYTES,
        deadline_seconds: MAX_CLAMAV_DEADLINE_SECONDS,
        state_interval_seconds: MAX_CLAMAV_STATE_INTERVAL_SECONDS,
        stale_after_hours: MAX_CLAMAV_STALE_HOURS,
        ..base
    });
    assert!(low.is_empty() && high.is_empty());
    let sizes: Vec<fn(ClamavSettings) -> ClamavSettings> = vec![
        |base| ClamavSettings {
            max_scan_bytes: MIN_CLAMAV_SCAN_BYTES - 1,
            ..base
        },
        |base| ClamavSettings {
            max_scan_bytes: CLAMD_MAX_SCAN_BYTES + 1,
            ..base
        },
    ];
    assert!(sizes.into_iter().all(|change| named(change) == ["clamav.max_scan_bytes"]));
    let deadlines: Vec<fn(ClamavSettings) -> ClamavSettings> = vec![
        |base| ClamavSettings {
            deadline_seconds: MIN_CLAMAV_DEADLINE_SECONDS - 1,
            ..base
        },
        |base| ClamavSettings {
            deadline_seconds: MAX_CLAMAV_DEADLINE_SECONDS + 1,
            ..base
        },
    ];
    assert!(deadlines.into_iter().all(|change| named(change) == ["clamav.deadline_seconds"]));
    let intervals: Vec<fn(ClamavSettings) -> ClamavSettings> = vec![
        |base| ClamavSettings {
            state_interval_seconds: MIN_CLAMAV_STATE_INTERVAL_SECONDS - 1,
            ..base
        },
        |base| ClamavSettings {
            state_interval_seconds: MAX_CLAMAV_STATE_INTERVAL_SECONDS + 1,
            ..base
        },
    ];
    assert!(intervals.into_iter().all(|change| named(change) == ["clamav.state_interval_seconds"]));
    let ages: Vec<fn(ClamavSettings) -> ClamavSettings> = vec![
        |base| ClamavSettings {
            stale_after_hours: MIN_CLAMAV_STALE_HOURS - 1,
            ..base
        },
        |base| ClamavSettings {
            stale_after_hours: MAX_CLAMAV_STALE_HOURS + 1,
            ..base
        },
    ];
    assert!(ages.into_iter().all(|change| named(change) == ["clamav.stale_after_hours"]));
    let refused = ["run/clamd.ctl", "/run/../etc/s", "/run//s", "/run/s/", ""].iter().all(|path| {
        let settings = ClamavSettings {
            socket: std::path::PathBuf::from(path),
            ..ClamavSettings::default()
        };
        invalid_clamav_settings(&settings) == ["clamav.socket"]
    });
    assert!(refused);
    Ok(())
}


#[test]
fn a_reload_swaps_the_antivirus_settings_and_keeps_them_when_the_file_is_refused() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("agent-linux.yaml");
    write_settings(&path, "")?;
    let log = Arc::new(open_file_log(&dir.path().join("audit.log"))?);
    let context = reload_context(&path, "agent_linux", "tenant", "reload");
    let (mut engine, _shared, _sensor, _updates, _osquery, _metrics, _exec_probe, _packages) =
        open_settings_engine(path.clone(), shared_log_audit(&log), context)?;
    let clamav = add_clamav_subscriber(&mut engine);
    assert_eq!(*clamav.load_full(), ClamavSettings::default());
    write_settings(
        &path,
        &format!("clamav:\n  enabled: true\n  socket: /run/x/s\n  deadline_seconds: {CLAMAV_DEADLINE}\n  state_interval_seconds: 600\n  stale_after_hours: 24\n"),
    )?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { .. }));
    let applied = clamav.load_full();
    assert!(applied.enabled && applied.deadline_seconds == CLAMAV_DEADLINE);
    let state = settings_state(&settings_loader(path.clone())()?);
    let shown = [
        "enabled",
        "socket",
        "max_scan_bytes",
        "deadline_seconds",
        "state_interval_seconds",
        "stale_after_hours",
    ]
    .map(|name| state.get(&format!("agent_linux.clamav_{name}")).cloned());
    let wanted = ["true", "/run/x/s", "268435456", "10", "600", "24"].map(|text| Some(text.to_owned()));
    assert_eq!(shown, wanted);
    write_settings(&path, "clamav:\n  enabled: false\n  deadline_seconds: 0\n")?;
    assert!(matches!(reload(&engine), ReloadOutcome::Refused { reason } if reason.contains("clamav.deadline_seconds")));
    write_settings(&path, "clamav:\n  enabled: false\n  sockets: /run/y\n")?;
    assert!(matches!(reload(&engine), ReloadOutcome::Refused { .. }));
    assert_eq!(clamav.load_full(), applied);
    Ok(())
}
