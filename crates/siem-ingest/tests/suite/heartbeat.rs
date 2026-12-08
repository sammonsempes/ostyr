#![cfg(unix)]
use core_audit::error::AuditError;
use core_audit::log::{append, genesis_log};
use core_audit::model::NewEntry;
use core_config::heartbeat::{HeartbeatError, StoreName, HEARTBEAT_PERIOD_SECONDS};
use core_config::reload::{reload, ReloadOutcome};
use siem_ingest::error::{InsertClass, InsertError, ServeError};
use siem_ingest::heartbeat::{
    check_heartbeat, check_heartbeat_setting, is_data_refusal, note, note_insert, pause_steps, recording_fetch, recording_sink,
    remove_stale_at_start, Protected,
};
use siem_ingest::settings::{load_settings, open_settings_from, settings_loader, settings_state, IngestSettings};
use std::fs;
use std::io;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tempfile::tempdir;


const PERIOD: Duration = Duration::from_secs(HEARTBEAT_PERIOD_SECONDS);


const ENTRIES: usize = 7;


const SEVEN: usize = 7;


const ENTRY_SETTINGS: usize = 0;


const ENTRY_CLICKHOUSE_PASSWORD: usize = 1;


const ENTRY_CLICKHOUSE_CA: usize = 2;


const ENTRY_NATS_CA: usize = 3;


const ENTRY_NATS_CREDENTIALS: usize = 4;


const ENTRY_NATS_PASSWORD: usize = 5;


const ENTRY_AUDIT: usize = 6;


const MILLIS_PER_SECOND: u64 = 1000;


const PRIVATE: u32 = 0o600;


const LONG_PATH_BYTES: usize = 4097;


const SECONDS_130: u64 = 130;


const SECONDS_600: u64 = 600;


const SECONDS_59: u64 = 59;


const SECONDS_61: u64 = 61;


const SECONDS_120: u64 = 120;


const NAMES: [&str; ENTRIES] = [
    "ingest.yaml",
    "clickhouse.password",
    "clickhouse-ca.pem",
    "nats-ca.pem",
    "nats.creds",
    "nats.password",
    "audit.log",
];


fn seconds(count: u64) -> Duration {
    Duration::from_secs(count)
}


#[test]
fn a_pause_is_cut_into_steps_of_at_most_one_period_that_add_up() -> Result<(), Box<dyn std::error::Error>> {
    assert!(pause_steps(Duration::ZERO).is_empty());
    assert_eq!(pause_steps(seconds(SECONDS_59)), vec![seconds(SECONDS_59)]);
    assert_eq!(pause_steps(PERIOD), vec![PERIOD]);
    assert_eq!(pause_steps(seconds(SECONDS_61)), vec![PERIOD, seconds(1)]);
    assert_eq!(pause_steps(seconds(SECONDS_120)), vec![PERIOD, PERIOD]);
    assert_eq!(
        pause_steps(seconds(SECONDS_130)),
        vec![PERIOD, PERIOD, seconds(SECONDS_130 - SECONDS_120)]
    );
    let long = pause_steps(seconds(SECONDS_600));
    assert_eq!(long.iter().sum::<Duration>(), seconds(SECONDS_600));
    assert!(long.iter().all(|step| *step <= PERIOD));
    let fraction = Duration::from_millis(SECONDS_61 * MILLIS_PER_SECOND + 1);
    assert_eq!(pause_steps(fraction).iter().sum::<Duration>(), fraction);
    Ok(())
}


fn record() -> siem_ingest::types::SharedRecord {
    Arc::new(Mutex::new(core_config::heartbeat::round_start()))
}


fn slot(record: &siem_ingest::types::SharedRecord, store: StoreName) -> Result<(bool, bool), Box<dyn std::error::Error>> {
    let guard = record.lock().map_err(|_| "poisoned")?;
    let found = guard.stores.iter().find(|slot| slot.store == store).ok_or("no slot")?;
    Ok((found.called, found.ok))
}


#[test]
fn the_fetch_wrapper_records_every_call_by_its_outcome_and_an_empty_fetch_is_an_answer() -> Result<(), Box<dyn std::error::Error>> {
    let shared = record();
    let mut empty = recording_fetch(Box::new(|_| Ok(Vec::new())), Arc::clone(&shared));
    assert!(empty(1).map_err(|error| error.to_string())?.is_empty());
    assert_eq!(slot(&shared, StoreName::Nats)?, (true, true));
    assert_eq!(slot(&shared, StoreName::ClickHouse)?, (false, false));
    let failing_record = record();
    let mut failing = recording_fetch(Box::new(|_| Err("down".into())), Arc::clone(&failing_record));
    assert!(failing(1).is_err());
    assert_eq!(slot(&failing_record, StoreName::Nats)?, (true, false));
    Ok(())
}


fn insert_outcome(result: Result<(), core_config::types::BoxError>) -> Result<(bool, bool), Box<dyn std::error::Error>> {
    let shared = record();
    let sink = recording_sink(Box::new(move |_, _| result_copy(&result)), Arc::clone(&shared));
    let outcome = sink("a", &[]);
    assert_eq!(outcome.is_ok(), slot(&shared, StoreName::ClickHouse)? == (true, true));
    slot(&shared, StoreName::ClickHouse)
}


fn result_copy(result: &Result<(), core_config::types::BoxError>) -> Result<(), core_config::types::BoxError> {
    match result {
        Ok(()) => Ok(()),
        Err(error) => Err(error.to_string().into()),
    }
}


#[test]
fn the_sink_wrapper_notes_an_answer_a_failure_and_says_nothing_of_a_data_refusal() -> Result<(), Box<dyn std::error::Error>> {
    assert_eq!(insert_outcome(Ok(()))?, (true, true));
    assert_eq!(insert_outcome(Err("clickhouse down".into()))?, (true, false));
    let shared = record();
    note_insert(&shared, &Err(Box::new(InsertError::Class(InsertClass::ParseError))));
    assert_eq!(slot(&shared, StoreName::ClickHouse)?, (false, false));
    note_insert(&shared, &Err(Box::new(InsertError::Class(InsertClass::Rejected))));
    assert_eq!(slot(&shared, StoreName::ClickHouse)?, (true, false));
    note(&shared, StoreName::Pg, &Ok::<(), ()>(()));
    assert_eq!(slot(&shared, StoreName::Pg)?, (true, true));
    Ok(())
}


#[test]
fn only_a_parse_refusal_is_a_data_refusal() -> Result<(), Box<dyn std::error::Error>> {
    assert!(is_data_refusal(&InsertError::Class(InsertClass::ParseError)));
    assert!(!is_data_refusal(&InsertError::Class(InsertClass::TooManyParts)));
    assert!(!is_data_refusal(&InsertError::Class(InsertClass::Rejected)));
    assert!(!is_data_refusal(&io::Error::other("closed")));
    Ok(())
}


struct Fixture {
    dir: tempfile::TempDir,
    settings_file: PathBuf,
    settings: IngestSettings,
    target: PathBuf,
}


fn fixture(entry: usize) -> Result<Fixture, Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let name = NAMES.get(entry).ok_or("no such entry")?;
    let home = dir.path().join("service");
    fs::create_dir(&home)?;
    let target = home.join(name);
    fs::write(&target, "")?;
    fs::set_permissions(&target, fs::Permissions::from_mode(PRIVATE))?;
    let elsewhere = dir.path().join("elsewhere");
    fs::create_dir(&elsewhere)?;
    let mut settings = IngestSettings {
        clickhouse_password_file: elsewhere.join("clickhouse.password"),
        ..IngestSettings::default()
    };
    let mut settings_file = elsewhere.join("ingest.yaml");
    match entry {
        ENTRY_SETTINGS => settings_file = target.clone(),
        ENTRY_CLICKHOUSE_PASSWORD => settings.clickhouse_password_file = target.clone(),
        ENTRY_CLICKHOUSE_CA => settings.clickhouse_ca_file = Some(target.clone()),
        ENTRY_NATS_CA => settings.nats_ca_file = Some(target.clone()),
        ENTRY_NATS_CREDENTIALS => settings.nats_credentials_file = Some(target.clone()),
        ENTRY_NATS_PASSWORD => settings.nats_password_file = Some(target.clone()),
        _ => settings.audit_file = Some(target.clone()),
    }
    Ok(Fixture {
        dir,
        settings_file,
        settings,
        target,
    })
}


fn refused_with(fixture: &Fixture, heartbeat: &Path) -> Result<bool, Box<dyn std::error::Error>> {
    let settings = IngestSettings {
        heartbeat_file: Some(heartbeat.to_path_buf()),
        ..fixture.settings.clone()
    };
    Ok(check_heartbeat_setting(&fixture.settings_file, &settings).is_err())
}


fn every_form_of_the_entry_is_refused(entry: usize) -> Result<(), Box<dyn std::error::Error>> {
    let fixture = fixture(entry)?;
    let home = fixture.target.parent().ok_or("no parent")?.to_path_buf();
    assert!(refused_with(&fixture, &fixture.target)?, "the file itself");
    assert!(refused_with(&fixture, &home.join("beat"))?, "its directory");
    assert!(refused_with(&fixture, &home.join("deeper").join("beat"))?, "below its directory");
    let alias = fixture.dir.path().join("alias");
    symlink(&home, &alias)?;
    assert!(refused_with(&fixture, &alias.join("beat"))?, "a symlinked directory");
    assert!(
        refused_with(&fixture, &alias.join(NAMES.get(entry).ok_or("name")?))?,
        "the file through a symlinked directory"
    );
    let far = fixture.dir.path().join("far");
    fs::create_dir(&far)?;
    assert!(!refused_with(&fixture, &far.join("beat"))?, "an unrelated directory");
    Ok(())
}


#[test]
fn the_settings_file_is_protected() -> Result<(), Box<dyn std::error::Error>> {
    every_form_of_the_entry_is_refused(ENTRY_SETTINGS)
}


#[test]
fn the_clickhouse_password_file_is_protected() -> Result<(), Box<dyn std::error::Error>> {
    every_form_of_the_entry_is_refused(ENTRY_CLICKHOUSE_PASSWORD)
}


#[test]
fn the_clickhouse_ca_file_is_protected() -> Result<(), Box<dyn std::error::Error>> {
    every_form_of_the_entry_is_refused(ENTRY_CLICKHOUSE_CA)
}


#[test]
fn the_nats_ca_file_is_protected() -> Result<(), Box<dyn std::error::Error>> {
    every_form_of_the_entry_is_refused(ENTRY_NATS_CA)
}


#[test]
fn the_nats_credentials_file_is_protected() -> Result<(), Box<dyn std::error::Error>> {
    every_form_of_the_entry_is_refused(ENTRY_NATS_CREDENTIALS)
}


#[test]
fn the_nats_password_file_is_protected() -> Result<(), Box<dyn std::error::Error>> {
    every_form_of_the_entry_is_refused(ENTRY_NATS_PASSWORD)
}


#[test]
fn the_audit_file_is_protected() -> Result<(), Box<dyn std::error::Error>> {
    every_form_of_the_entry_is_refused(ENTRY_AUDIT)
}


#[test]
fn a_path_through_dot_dot_cannot_hide_a_directory_and_a_relative_one_is_refused() -> Result<(), Box<dyn std::error::Error>> {
    let fixture = fixture(ENTRY_CLICKHOUSE_PASSWORD)?;
    let sideways = fixture.dir.path().join("far").join("..").join("service").join("beat");
    assert!(refused_with(&fixture, &sideways)?);
    assert!(refused_with(&fixture, Path::new("beat"))?);
    assert!(refused_with(&fixture, &PathBuf::from("/").join("x".repeat(LONG_PATH_BYTES)))?);
    let home = fixture.target.parent().ok_or("no parent")?.to_path_buf();
    let hidden = IngestSettings {
        clickhouse_password_file: home.join("deeper").join("..").join("password"),
        ..IngestSettings::default()
    };
    let settings = IngestSettings {
        heartbeat_file: Some(home.join("beat")),
        ..hidden
    };
    assert!(check_heartbeat_setting(&fixture.settings_file, &settings).is_err());
    Ok(())
}


#[test]
fn a_heartbeat_in_a_directory_that_does_not_exist_yet_is_judged_by_text() -> Result<(), Box<dyn std::error::Error>> {
    let fixture = fixture(ENTRY_AUDIT)?;
    let missing = fixture.dir.path().join("not-yet").join("beat");
    assert!(!refused_with(&fixture, &missing)?);
    let none = IngestSettings {
        heartbeat_file: None,
        ..fixture.settings.clone()
    };
    assert!(check_heartbeat_setting(&fixture.settings_file, &none).is_ok());
    Ok(())
}


fn removal(entry: usize) -> Result<(Fixture, Result<(), ServeError>), Box<dyn std::error::Error>> {
    let fixture = fixture(entry)?;
    let settings = IngestSettings {
        heartbeat_file: Some(fixture.target.clone()),
        ..fixture.settings.clone()
    };
    let outcome = remove_stale_at_start(&fixture.settings_file, &settings);
    Ok((fixture, outcome))
}


fn an_empty_private_file_of_the_service_is_never_removed(entry: usize) -> Result<(), Box<dyn std::error::Error>> {
    let (fixture, outcome) = removal(entry)?;
    assert!(matches!(outcome, Err(ServeError::HeartbeatStale(HeartbeatError::Shared))), "{outcome:?}");
    assert!(fixture.target.exists());
    Ok(())
}


#[test]
fn a_stale_file_that_is_the_settings_file_is_kept() -> Result<(), Box<dyn std::error::Error>> {
    an_empty_private_file_of_the_service_is_never_removed(ENTRY_SETTINGS)
}


#[test]
fn a_stale_file_that_is_the_clickhouse_password_file_is_kept() -> Result<(), Box<dyn std::error::Error>> {
    an_empty_private_file_of_the_service_is_never_removed(ENTRY_CLICKHOUSE_PASSWORD)
}


#[test]
fn a_stale_file_that_is_the_clickhouse_ca_file_is_kept() -> Result<(), Box<dyn std::error::Error>> {
    an_empty_private_file_of_the_service_is_never_removed(ENTRY_CLICKHOUSE_CA)
}


#[test]
fn a_stale_file_that_is_the_nats_ca_file_is_kept() -> Result<(), Box<dyn std::error::Error>> {
    an_empty_private_file_of_the_service_is_never_removed(ENTRY_NATS_CA)
}


#[test]
fn a_stale_file_that_is_the_nats_credentials_file_is_kept() -> Result<(), Box<dyn std::error::Error>> {
    an_empty_private_file_of_the_service_is_never_removed(ENTRY_NATS_CREDENTIALS)
}


#[test]
fn a_stale_file_that_is_the_nats_password_file_is_kept() -> Result<(), Box<dyn std::error::Error>> {
    an_empty_private_file_of_the_service_is_never_removed(ENTRY_NATS_PASSWORD)
}


#[test]
fn a_stale_file_that_is_the_audit_file_is_kept() -> Result<(), Box<dyn std::error::Error>> {
    an_empty_private_file_of_the_service_is_never_removed(ENTRY_AUDIT)
}


#[test]
fn a_leaf_symlink_or_fifo_is_removed_and_its_target_kept_and_a_hard_link_or_a_filled_file_is_refused() -> Result<(), Box<dyn std::error::Error>> {
    let fixture = fixture(ENTRY_AUDIT)?;
    let beat = fixture.dir.path().join("beat");
    let settings = IngestSettings {
        heartbeat_file: Some(beat.clone()),
        ..fixture.settings.clone()
    };
    fs::write(&fixture.target, "record\n")?;
    symlink(&fixture.target, &beat)?;
    remove_stale_at_start(&fixture.settings_file, &settings)?;
    assert!(beat.symlink_metadata().is_err());
    assert_eq!(fs::read_to_string(&fixture.target)?, "record\n");
    assert!(Command::new("mkfifo").arg(&beat).status()?.success());
    remove_stale_at_start(&fixture.settings_file, &settings)?;
    assert!(beat.symlink_metadata().is_err());
    fs::hard_link(&fixture.target, &beat)?;
    let linked = remove_stale_at_start(&fixture.settings_file, &settings);
    assert!(matches!(linked, Err(ServeError::HeartbeatStale(_))), "{linked:?}");
    assert_eq!(fs::read_to_string(&fixture.target)?, "record\n");
    fs::remove_file(&beat)?;
    fs::write(&beat, "not empty")?;
    fs::set_permissions(&beat, fs::Permissions::from_mode(PRIVATE))?;
    let filled = remove_stale_at_start(&fixture.settings_file, &settings);
    assert!(matches!(filled, Err(ServeError::HeartbeatStale(HeartbeatError::NotEmpty))), "{filled:?}");
    assert_eq!(fs::read_to_string(&beat)?, "not empty");
    Ok(())
}


#[test]
fn a_stale_empty_file_and_an_absent_one_are_fine_and_no_setting_removes_nothing() -> Result<(), Box<dyn std::error::Error>> {
    let fixture = fixture(ENTRY_AUDIT)?;
    let beat = fixture.dir.path().join("beat");
    let settings = IngestSettings {
        heartbeat_file: Some(beat.clone()),
        ..fixture.settings.clone()
    };
    remove_stale_at_start(&fixture.settings_file, &settings)?;
    fs::write(&beat, "")?;
    fs::set_permissions(&beat, fs::Permissions::from_mode(PRIVATE))?;
    remove_stale_at_start(&fixture.settings_file, &settings)?;
    assert!(!beat.exists());
    remove_stale_at_start(&fixture.settings_file, &fixture.settings)?;
    assert!(fixture.target.exists());
    Ok(())
}


fn text_with(fixture: &Fixture, heartbeat: &Path) -> String {
    format!(
        "audit_file: \"{}\"\nheartbeat_file: \"{}\"\n",
        fixture.target.display(),
        heartbeat.display()
    )
}


#[test]
fn a_reload_that_changes_or_drops_the_heartbeat_file_or_names_a_service_file_for_it_is_refused() -> Result<(), Box<dyn std::error::Error>> {
    let fixture = fixture(ENTRY_AUDIT)?;
    let beats = tempdir()?;
    let beat = beats.path().join("beat");
    let settings_path = fixture.dir.path().join("ingest.yaml");
    fs::write(&settings_path, text_with(&fixture, &beat))?;
    let baseline = load_settings(&settings_path)?;
    let loader = settings_loader(settings_path.clone(), baseline.clone());
    assert_eq!(loader()?, baseline);
    assert_eq!(loader()?, baseline);
    fs::write(&settings_path, text_with(&fixture, &beats.path().join("other")))?;
    let moved = loader().err().ok_or("the reload was accepted")?.to_string();
    assert!(moved.contains("heartbeat_file") && moved.contains("start only"), "{moved}");
    fs::write(&settings_path, format!("audit_file: \"{}\"\n", fixture.target.display()))?;
    let dropped = loader().err().ok_or("the reload was accepted")?.to_string();
    assert!(dropped.contains("heartbeat_file"), "{dropped}");
    fs::write(
        &settings_path,
        format!("{}nats_ca_file: \"{}\"\n", text_with(&fixture, &beat), beat.display()),
    )?;
    let aliased = loader().err().ok_or("the reload was accepted")?.to_string();
    assert!(aliased.contains("heartbeat_file"), "{aliased}");
    fs::write(&settings_path, format!("{}max_batch_messages: 7\n", text_with(&fixture, &beat)))?;
    assert_eq!(loader()?.max_batch_messages, SEVEN);
    Ok(())
}


#[test]
fn the_engine_audits_the_refused_heartbeat_reload_and_keeps_the_old_settings() -> Result<(), Box<dyn std::error::Error>> {
    let fixture = fixture(ENTRY_AUDIT)?;
    let beats = tempdir()?;
    let beat = beats.path().join("beat");
    let settings_path = fixture.dir.path().join("ingest.yaml");
    fs::write(&settings_path, text_with(&fixture, &beat))?;
    let baseline = load_settings(&settings_path)?;
    let log = genesis_log(io::sink());
    let audited = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&audited);
    let engine = open_settings_from(
        settings_path.clone(),
        baseline,
        Box::new(move |entry: NewEntry| -> Result<_, AuditError> {
            counted.fetch_add(1, Ordering::SeqCst);
            append(&log, entry)
        }),
    )?;
    fs::write(&settings_path, text_with(&fixture, &beats.path().join("other")))?;
    let outcome = reload(&engine);
    assert!(
        matches!(&outcome, ReloadOutcome::Refused { reason } if reason.contains("heartbeat_file")),
        "{outcome:?}"
    );
    assert_eq!(audited.load(Ordering::SeqCst), 1);
    assert_eq!(core_config::reload::current_config(&engine).heartbeat_file, Some(beat));
    Ok(())
}


#[test]
fn the_state_of_a_reload_names_the_heartbeat_file() -> Result<(), Box<dyn std::error::Error>> {
    let settings = IngestSettings {
        heartbeat_file: Some(PathBuf::from("/run/ostyr-siem-ingest/beat")),
        ..IngestSettings::default()
    };
    let state = settings_state(&settings);
    assert_eq!(state.get("heartbeat_file").map(String::as_str), Some("/run/ostyr-siem-ingest/beat"));
    assert_eq!(
        settings_state(&IngestSettings::default()).get("heartbeat_file").map(String::as_str),
        Some("")
    );
    Ok(())
}


#[test]
fn a_path_that_cannot_be_made_absolute_is_refused_by_name_at_every_entry() -> Result<(), Box<dyn std::error::Error>> {
    let settings = IngestSettings {
        heartbeat_file: Some(PathBuf::from("/run/ostyr-siem-ingest/beat")),
        ..IngestSettings::default()
    };
    let refused = check_heartbeat_setting(Path::new(""), &settings);
    assert_eq!(refused, Err("a path of the service cannot be made absolute"));
    let start = remove_stale_at_start(Path::new(""), &settings);
    assert!(matches!(start, Err(ServeError::HeartbeatSetting(_))), "{start:?}");
    Ok(())
}


#[test]
fn a_protected_list_with_no_file_still_applies_the_core_config_rules() -> Result<(), Box<dyn std::error::Error>> {
    let empty = Protected::default();
    assert!(check_heartbeat(Path::new("/run/ostyr-siem-ingest/beat"), &empty).is_ok());
    assert!(check_heartbeat(Path::new("beat"), &empty).is_err());
    Ok(())
}
