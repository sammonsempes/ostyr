#![cfg(unix)]

#[path = "retro_cursor/types.rs"]
mod types;


use agent_channel::app::{alerting_audit, reload_context, shared_log_audit};
use alerts::store::MIGRATIONS;
use core_audit::log::open_file_log;
use core_audit::tenant::AUDIT_TENANT;
use core_config::reload::{current_config, reload, ReloadOutcome};
use core_pg::migrate::{MIGRATION_CLIENT_MARGIN, MIGRATION_DEADLINE};
use detection::error::{CursorError, RetroError, SinkError};
use detection::model::{AlertRecord, PgStore, RetroAdapters, RetroParts, RetroService, MODULE};
use detection::pg::open_pg_store;
use detection::pg::refuse_reconnect;
use detection::retro::{RetroEvent, RetroIds, RetroOutcome, RetroQuery, RetroSettings, MAX_EXECUTION_SECONDS};
use detection::retro_cursor::{CursorEntry, RetroCursors, CURSOR_FILE};
use detection::retro_cursor_file::{load_cursors_at, save_cursors_at};
use detection::retro_round::{RetroState, MAX_RETRO_RULES};
use detection::retro_start::{finish_retro, read_window, real_adapters, start_retro};
use detection::retro_thread::{
    connect_bound_seconds, guarded_insert, initial_state, pause, query_bound_seconds, retro_loop, retro_stop_bound_seconds, run_one_round, snapshot,
    spawn_retro, FSYNC_ALLOWANCE_SECONDS, LOSS_RECORDS_PER_STEP, MIGRATE_READS, RETRO_PAUSE_SLICES, START_PHASE_FILES,
};
use detection::settings::{fixed_paths, load_detection_file, open_pg_engine, open_retro_engine, open_rules_engine};
use detection::state_dir::open_state_dir;
use siem_ingest::error::InsertClass;
use sigma_sql::mapping::{parse_mapping, FieldMapping};
use std::cell::Cell;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use stream_correlation::level::Level;
use tempfile::{tempdir, TempDir};
use time::OffsetDateTime;
use tokio::net::TcpSocket;
use types::TestResult;


const TWO: usize = 2;


const THREE: usize = 3;


const TWO_WINDOWS: u64 = 2;


const MARGIN_SECONDS: u64 = 5;


const LONG_STATEMENT: u64 = 7_200;


const PINNED_BOUND: u64 = 91_255;


const READ_SECONDS: u64 = 5;


const FIVE_ROUNDS: u64 = 5;


const THREE_ROUNDS: u64 = 3;


const ONE_ROUND: u32 = 1;


const TWO_ROUNDS: u64 = 2;


const FIVE_THOUSAND_MS: u64 = 5_000;


const MILLION_ROWS: u64 = 1_000_000;


const EIGHT: usize = 8;


const SIX_DAYS: i64 = 6;


const SIXTY: i64 = 60;


const CHUNK_SIZE: usize = 500;


const THOUSAND: i64 = 1000;


const NONE: usize = 0;


const HOUR_SECONDS: i64 = 3_600;


const DAY_SECONDS: i64 = 86_400;


const MODE_SECRET: u32 = 0o600;


const MAPPING: &str = include_str!("../../sigma-sql/mappings/ecs.yaml");


const RETRO_RULE: &str = "title: Failed logon
id: failed-logon
tags:
  - ostyr.retro
logsource:
  category: process_creation
detection:
  selection:
    Image|endswith: /whoami
  condition: selection
level: medium
";


const NOW: i64 = 1_793_664_000;


const HANG_GUARD_POLLS: usize = 6_000;


const POLL: Duration = Duration::from_millis(10);


const DEFAULT_STATEMENT: u64 = 30;


const READER_ROWS: usize = 100;


fn yaml(base: &Path, tenants: &str) -> String {
    let dir = base.display();
    format!(
        "audit_file: {dir}/audit.log\ncheckpoint_dir: {dir}/checkpoints\nalerts_file: {dir}/alerts.jsonl\nmapping_file: {dir}/mapping.yaml\nrule_files:\n  - {dir}/rules.yaml\nsink: postgres\npostgres:\n  host: 127.0.0.1\n  port: 1\n  database: ostyr\n  user: ostyr\n  password_file: {dir}/pg.pass\n  ca_file: {dir}/ca.pem\nretro:\n  tenants: {tenants}\n  reader:\n    url: \"http://127.0.0.1:1\"\n    user: reader\n    password_file: {dir}/ch.pass\n    database: ostyr\n    timeout_ms: 5000\n    max_rows: {READER_ROWS}\n    max_execution_seconds: {MAX_EXECUTION_SECONDS}\n    max_rows_to_read: 1000000\n"
    )
}


fn secret(path: &Path) -> std::io::Result<()> {
    fs::write(path, "secret")?;
    fs::set_permissions(path, fs::Permissions::from_mode(MODE_SECRET))
}


struct Rig {
    dir: TempDir,
    parts: Option<RetroParts>,
    service: Option<RetroService>,
}


fn engines(dir: &TempDir, tenants: &str) -> Result<(RetroParts, PgStore), Box<dyn std::error::Error>> {
    let base = dir.path();
    fs::write(base.join("mapping.yaml"), MAPPING)?;
    fs::write(base.join("rules.yaml"), RETRO_RULE)?;
    fs::write(base.join("ca.pem"), "ca")?;
    secret(&base.join("pg.pass"))?;
    secret(&base.join("ch.pass"))?;
    let path = base.join("detection.yaml");
    fs::write(&path, yaml(base, tenants))?;
    let file = load_detection_file(&path)?;
    let log = Arc::new(open_file_log(&file.audit_file)?);
    let context = |id: &str| reload_context(&path, MODULE, AUDIT_TENANT, id);
    let rules = Arc::new(open_rules_engine(
        path.clone(),
        fixed_paths(&file),
        alerting_audit(shared_log_audit(&log)),
        context("rules"),
    )?);
    let config = Arc::new(open_retro_engine(
        path.clone(),
        fixed_paths(&file),
        alerting_audit(shared_log_audit(&log)),
        context("retro"),
    )?);
    let pg = Arc::new(open_pg_engine(
        path.clone(),
        fixed_paths(&file),
        alerting_audit(shared_log_audit(&log)),
        context("pg"),
    )?);
    let tenants_read = file.retro.ok_or("no retro section")?.tenants;
    let store = open_pg_store(Arc::clone(&pg), || 0)?;
    let state_dir = open_state_dir(&file.checkpoint_dir)?;
    Ok((
        RetroParts {
            config,
            rules,
            pg,
            tenants: tenants_read,
            state_dir,
        },
        store,
    ))
}


fn rig(tenants: &str) -> Result<Rig, Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let (parts, store) = engines(&dir, tenants)?;
    let service = RetroService {
        rules: Arc::clone(&parts.rules),
        config: Arc::clone(&parts.config),
        store,
        tenants: parts.tenants.clone(),
        state_dir: open_state_dir(&dir.path().join("checkpoints"))?,
    };
    Ok(Rig {
        dir,
        parts: Some(parts),
        service: Some(service),
    })
}


fn service_of(rig: &Rig) -> Result<&RetroService, Box<dyn std::error::Error>> {
    Ok(rig.service.as_ref().ok_or("no service")?)
}


fn event(identity: &str) -> RetroEvent {
    RetroEvent {
        identity: identity.to_owned(),
        event_ms: (NOW - SIX_DAYS * DAY_SECONDS) * THOUSAND,
        event_time: "2026-11-02T00:00:00Z".to_owned(),
        id_chars: 0,
        host_name: None,
        host_chars: 0,
        user_name: None,
        user_chars: 0,
    }
}


fn one_event(_settings: &RetroSettings, _mapping: &sigma_sql::mapping::FieldMapping, query: &RetroQuery) -> Result<RetroOutcome, RetroError> {
    Ok(RetroOutcome::Complete(RetroIds {
        events: vec![event(&format!("id-{}", query.tenant))],
        refused: 0,
        rows: 1,
    }))
}


fn alert(tenant: &str) -> AlertRecord {
    AlertRecord {
        id: "id".to_owned(),
        tenant: tenant.to_owned(),
        rule_id: "retro:r".to_owned(),
        rule_title: "r".to_owned(),
        level: Level::Medium,
        group: std::collections::BTreeMap::new(),
        first_ms: 0,
        last_ms: 0,
        event_ids: vec!["e".to_owned()],
        dedupe: None,
        agent_id: None,
        subject: Default::default(),
    }
}


fn counted(_store: &PgStore, stopped: bool, _tenant: &str, records: &[AlertRecord]) -> Result<usize, SinkError> {
    if stopped {
        Err(SinkError::RetroStopped)
    } else {
        Ok(records.len())
    }
}


fn fake() -> RetroAdapters {
    RetroAdapters {
        read: one_event,
        insert: counted,
    }
}


fn at(seconds: i64) -> Result<OffsetDateTime, Box<dyn std::error::Error>> {
    Ok(OffsetDateTime::from_unix_timestamp(seconds)?)
}


fn never() -> bool {
    false
}


fn fixed_clock() -> OffsetDateTime {
    OffsetDateTime::UNIX_EPOCH + time::Duration::seconds(NOW)
}


#[test]
fn the_stop_bound_is_derived_from_the_consts_and_the_settings() -> TestResult {
    let rig = rig("[t0]")?;
    let parts = rig.parts.as_ref().ok_or("no parts")?;
    let reader = current_config(&parts.config).reader.clone();
    let pg = current_config(&parts.pg);
    let window = TWO_WINDOWS * DEFAULT_STATEMENT + MARGIN_SECONDS;
    let deadline = DEFAULT_STATEMENT.max(MIGRATION_DEADLINE.as_secs());
    let one_migration = deadline + MIGRATION_CLIENT_MARGIN.as_secs();
    let migrations = MIGRATIONS.len() as u64;
    let connect = pg.connect_timeout_secs
        + MIGRATE_READS as u64 * window
        + (deadline + MARGIN_SECONDS)
        + one_migration * migrations
        + (window + one_migration) * migrations;
    let chunks = ((READER_ROWS + LOSS_RECORDS_PER_STEP).div_ceil(CHUNK_SIZE)) as u64;
    let expected = START_PHASE_FILES * FSYNC_ALLOWANCE_SECONDS + READ_SECONDS + connect + chunks * window + FSYNC_ALLOWANCE_SECONDS;
    assert_eq!(retro_stop_bound_seconds(&reader, &pg), expected);
    assert_eq!(connect_bound_seconds(&pg), connect);
    assert_eq!(query_bound_seconds(&pg), window);
    assert_eq!(expected, PINNED_BOUND);
    Ok(())
}


#[test]
fn a_statement_deadline_above_the_migration_floor_is_the_one_each_migration_waits() -> TestResult {
    let rig = rig("[t0]")?;
    let parts = rig.parts.as_ref().ok_or("no parts")?;
    let mut pg = (*current_config(&parts.pg)).clone();
    pg.statement_timeout_secs = LONG_STATEMENT;
    let window = TWO_WINDOWS * LONG_STATEMENT + MARGIN_SECONDS;
    let one_migration = LONG_STATEMENT + MIGRATION_CLIENT_MARGIN.as_secs();
    let migrations = MIGRATIONS.len() as u64;
    let expected = pg.connect_timeout_secs
        + MIGRATE_READS as u64 * window
        + (LONG_STATEMENT + MARGIN_SECONDS)
        + one_migration * migrations
        + (window + one_migration) * migrations;
    assert_eq!(connect_bound_seconds(&pg), expected);
    Ok(())
}


#[test]
fn a_reconnect_is_refused_once_the_stop_is_asked_and_only_then() -> TestResult {
    assert!(refuse_reconnect(true, false));
    assert!(!refuse_reconnect(true, true));
    assert!(!refuse_reconnect(false, false));
    assert!(!refuse_reconnect(false, true));
    let rig = rig("[t0]")?;
    let service = service_of(&rig)?;
    let records = [alert("a")];
    let stopped = || true;
    assert!(matches!(
        guarded_insert(service, &fake(), &stopped, "t0", &records),
        Err(SinkError::RetroStopped)
    ));
    assert_eq!(guarded_insert(service, &fake(), &never, "t0", &records)?, 1);
    Ok(())
}


#[test]
fn the_cursors_load_and_those_of_unknown_tenants_are_dropped_and_the_file_rewritten() -> TestResult {
    let directory = tempdir()?;
    let handle = open_state_dir(&directory.path().join("state"))?;
    let tenants = vec!["t0".to_owned()];
    assert_eq!(initial_state(&handle, &tenants)?, RetroState::default());
    let entry = |tenant: &str| CursorEntry {
        tenant: tenant.to_owned(),
        fingerprint: "aa".to_owned(),
        next: NOW,
        step: SIXTY,
    };
    save_cursors_at(
        &handle,
        CURSOR_FILE,
        &RetroCursors {
            entries: vec![entry("t0"), entry("gone")],
        },
    )?;
    let state = initial_state(&handle, &tenants)?;
    assert_eq!(state.cursors.entries, vec![entry("t0")]);
    assert_eq!(load_cursors_at(&handle, CURSOR_FILE, EIGHT)?.entries, vec![entry("t0")]);
    save_cursors_at(
        &handle,
        CURSOR_FILE,
        &RetroCursors {
            entries: vec![entry("t0"); MAX_RETRO_RULES + 1],
        },
    )?;
    assert!(matches!(initial_state(&handle, &tenants), Err(CursorError::TooManyEntries(_))));
    fs::write(directory.path().join("state").join(CURSOR_FILE), "{")?;
    assert!(matches!(initial_state(&handle, &tenants), Err(CursorError::Corrupt)));
    Ok(())
}


#[test]
fn a_round_reads_the_live_rules_and_stores_through_the_injected_calls_then_saves_the_cursor() -> TestResult {
    let rig = rig("[t0, t1]")?;
    let service = service_of(&rig)?;
    let taken = snapshot(service);
    assert_eq!(taken.rules.len(), 1);
    let (state, report) = run_one_round(service, &fake(), RetroState::default(), &never, at(NOW)?);
    assert_eq!((report.steps, report.errors), (TWO, 0));
    assert_eq!(state.cursors.entries.len(), TWO);
    let saved = load_cursors_at(&service.state_dir, CURSOR_FILE, EIGHT)?;
    assert_eq!(saved.entries.len(), TWO);
    Ok(())
}


#[test]
fn the_mapping_is_the_one_the_engine_holds_swapped_audited_and_kept_when_a_new_file_is_invalid() -> TestResult {
    let rig = rig("[t0]")?;
    let service = service_of(&rig)?;
    let mapping_path = rig.dir.path().join("mapping.yaml");
    let held = snapshot(service).mapping;
    fs::remove_file(&mapping_path)?;
    let (state, report) = run_one_round(service, &fake(), RetroState::default(), &never, at(NOW)?);
    assert_eq!((report.steps, state.cursors.entries.len()), (1, 1));
    assert!(Arc::ptr_eq(&held, &snapshot(service).mapping));
    fs::write(&mapping_path, "not: [a mapping")?;
    assert!(matches!(reload(&service.config), ReloadOutcome::Refused { .. }));
    assert!(Arc::ptr_eq(&held, &snapshot(service).mapping));
    fs::write(&mapping_path, format!("{MAPPING}\n"))?;
    assert!(matches!(reload(&service.config), ReloadOutcome::Applied { .. }));
    assert!(!Arc::ptr_eq(&held, &snapshot(service).mapping));
    let audit = fs::read_to_string(rig.dir.path().join("audit.log"))?;
    assert!(audit.contains("mapping_digest"));
    assert!(audit.contains("refused"));
    Ok(())
}


#[test]
fn a_backlog_round_runs_again_at_once_and_a_caught_up_one_waits_in_slices_that_a_stop_ends() -> TestResult {
    let rig = rig("[t0]")?;
    let service = service_of(&rig)?;
    let slept = Cell::new(NONE);
    let counting = |_delay: Duration| slept.set(slept.get() + 1);
    let rounds = retro_loop(service, &fake(), RetroState::default(), &never, (fixed_clock, &counting, THREE_ROUNDS));
    assert_eq!((rounds, slept.get()), (THREE_ROUNDS, 0));
    let fingerprint = snapshot(service).rules.first().ok_or("no rule")?.fingerprint.clone();
    let caught_up = RetroState {
        cursors: RetroCursors {
            entries: vec![CursorEntry {
                tenant: "t0".to_owned(),
                fingerprint,
                next: NOW - SIXTY,
                step: SIXTY,
            }],
        },
        ..RetroState::default()
    };
    let waited = retro_loop(service, &fake(), caught_up.clone(), &never, (fixed_clock, &counting, TWO_ROUNDS));
    assert_eq!((waited, slept.get()), (TWO_ROUNDS, usize::try_from(RETRO_PAUSE_SLICES)? * TWO));
    slept.set(0);
    let stop = || slept.get() >= THREE;
    retro_loop(service, &fake(), caught_up, &stop, (fixed_clock, &counting, FIVE_ROUNDS));
    assert_eq!(slept.get(), THREE);
    pause(&never, &counting);
    assert_eq!(slept.get(), THREE + usize::try_from(RETRO_PAUSE_SLICES)?);
    Ok(())
}


fn refusing(_settings: &RetroSettings, _mapping: &FieldMapping, _query: &RetroQuery) -> Result<RetroOutcome, RetroError> {
    Err(RetroError::Refused(InsertClass::ParseError))
}


#[test]
fn a_refused_rule_makes_every_round_wait_the_full_interval_and_is_read_once() -> TestResult {
    let rig = rig("[t0]")?;
    let service = service_of(&rig)?;
    let slept = Cell::new(NONE);
    let counting = |_delay: Duration| slept.set(slept.get() + 1);
    let adapters = RetroAdapters {
        read: refusing,
        insert: counted,
    };
    let rounds = retro_loop(service, &adapters, RetroState::default(), &never, (fixed_clock, &counting, THREE_ROUNDS));
    assert_eq!(rounds, THREE_ROUNDS);
    assert_eq!(slept.get(), usize::try_from(RETRO_PAUSE_SLICES)? * usize::try_from(THREE_ROUNDS)?);
    let (first, ran) = run_one_round(service, &adapters, RetroState::default(), &never, at(NOW)?);
    let (second, held) = run_one_round(service, &adapters, first, &never, at(NOW + SIXTY - 1)?);
    assert_eq!((ran.refused, ran.refused_skipped, held.refused, held.refused_skipped), (1, 0, 0, 1));
    assert_eq!(second.refused.len(), 1);
    Ok(())
}


#[test]
fn the_real_reader_fails_closed_and_the_real_adapters_are_the_production_calls() -> TestResult {
    let dir = tempdir()?;
    secret(&dir.path().join("ch.pass"))?;
    let held = TcpSocket::new_v4()?;
    held.bind("127.0.0.1:0".parse()?)?;
    let settings = RetroSettings {
        url: format!("http://127.0.0.1:{}", held.local_addr()?.port()),
        user: "reader".to_owned(),
        password_file: dir.path().join("ch.pass"),
        ca_file: None,
        database: "ostyr".to_owned(),
        timeout_ms: FIVE_THOUSAND_MS,
        max_rows: READER_ROWS,
        max_execution_seconds: MAX_EXECUTION_SECONDS,
        max_rows_to_read: MILLION_ROWS,
    };
    let mapping = parse_mapping(MAPPING)?;
    let query = RetroQuery {
        rule_text: RETRO_RULE.to_owned(),
        tenant: "t0".to_owned(),
        start: at(NOW - HOUR_SECONDS)?,
        end: at(NOW)?,
    };
    assert!(read_window(&settings, &mapping, &query).is_err());
    let adapters = real_adapters();
    assert!((adapters.read)(&settings, &mapping, &query).is_err());
    drop(held);
    Ok(())
}


#[test]
fn the_thread_runs_rounds_until_it_is_finished_and_a_missing_retro_section_starts_nothing() -> TestResult {
    let mut rig = rig("[t0]")?;
    let parts = rig.parts.take().ok_or("no parts")?;
    let stopped = Arc::new(AtomicBool::new(false));
    let stop_flag = Arc::clone(&stopped);
    let handle = spawn_retro(parts, Arc::new(move || stop_flag.load(Ordering::SeqCst)), fake())?;
    let cursor_file = rig.dir.path().join("checkpoints").join(CURSOR_FILE);
    let seen = (0..HANG_GUARD_POLLS).any(|_| {
        cursor_file.exists() || {
            std::thread::sleep(POLL);
            false
        }
    });
    assert!(seen);
    assert!(!handle.ended.load(Ordering::SeqCst));
    let ended = Arc::clone(&handle.ended);
    assert!(finish_retro(Some(handle)));
    assert!(ended.load(Ordering::SeqCst));
    assert!(finish_retro(None));
    let none = start_retro(None, Arc::new(never), fake())?;
    assert!(none.is_none());
    Ok(())
}


#[test]
fn a_started_thread_ends_on_the_service_stop_too() -> TestResult {
    let mut rig = rig("[t0]")?;
    let parts = rig.parts.take().ok_or("no parts")?;
    let handle = start_retro(Some(parts), Arc::new(|| true), fake())?.ok_or("not started")?;
    let ended = Arc::clone(&handle.ended);
    assert!(handle.thread.join().is_ok());
    assert!(ended.load(Ordering::SeqCst));
    Ok(())
}


fn blocked_read(settings: &RetroSettings, mapping: &FieldMapping, query: &RetroQuery) -> Result<RetroOutcome, RetroError> {
    let directory = settings.password_file.parent().ok_or(RetroError::MalformedReply)?;
    let opened = (0..HANG_GUARD_POLLS).any(|_| {
        directory.join("gate").exists() || {
            std::thread::sleep(POLL);
            false
        }
    });
    fs::write(directory.join("finished"), "done").map_err(|_| RetroError::MalformedReply)?;
    if opened {
        one_event(settings, mapping, query)
    } else {
        Err(RetroError::MalformedReply)
    }
}


#[test]
fn a_blocked_retro_read_never_holds_the_caller_that_starts_the_thread() -> TestResult {
    let mut rig = rig("[t0]")?;
    let parts = rig.parts.take().ok_or("no parts")?;
    let adapters = RetroAdapters {
        read: blocked_read,
        insert: counted,
    };
    let handle = spawn_retro(parts, Arc::new(never), adapters)?;
    assert!(!rig.dir.path().join("finished").exists());
    fs::write(rig.dir.path().join("gate"), "open")?;
    let finished = rig.dir.path().join("finished");
    let ran = (0..HANG_GUARD_POLLS).any(|_| {
        finished.exists() || {
            std::thread::sleep(POLL);
            false
        }
    });
    assert!(ran);
    assert!(finish_retro(Some(handle)));
    Ok(())
}


fn panicking_read(settings: &RetroSettings, mapping: &FieldMapping, query: &RetroQuery) -> Result<RetroOutcome, RetroError> {
    let zero = std::hint::black_box(u32::MIN);
    if ONE_ROUND / zero > 0 {
        one_event(settings, mapping, query)
    } else {
        Err(RetroError::MalformedReply)
    }
}


#[test]
fn a_retro_thread_that_panicked_is_reported_by_the_join() -> TestResult {
    let mut rig = rig("[t0]")?;
    let parts = rig.parts.take().ok_or("no parts")?;
    let adapters = RetroAdapters {
        read: panicking_read,
        insert: counted,
    };
    let handle = spawn_retro(parts, Arc::new(never), adapters)?;
    let seen = (0..HANG_GUARD_POLLS).any(|_| {
        handle.thread.is_finished() || {
            std::thread::sleep(POLL);
            false
        }
    });
    assert!(seen);
    assert!(!finish_retro(Some(handle)));
    Ok(())
}
