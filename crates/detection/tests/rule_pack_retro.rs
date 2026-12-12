#![cfg(unix)]

#[path = "rule_pack_support/mod.rs"]
mod support;


use agent_channel::app::{alerting_audit, reload_context, shared_log_audit};
use core_audit::log::open_file_log;
use core_audit::tenant::AUDIT_TENANT;
use core_config::reload::{current_config, reload, ReloadEngine, ReloadOutcome};
use detection::error::{RetroError, SinkError};
use detection::model::{AlertRecord, PgStore, RetroAdapters, RetroConfig, RetroService, MODULE};
use detection::pg::open_pg_store;
use detection::retro::{RetroEvent, RetroIds, RetroOutcome, RetroQuery, RetroSettings};
use detection::retro_round::RetroState;
use detection::retro_thread::{mapping_accepted, run_one_round, skip_round, snapshot};
use detection::settings::{fixed_paths, load_detection_file, open_pg_engine, open_retro_engine, open_rules_engine, read_pack_mapping, retro_state};
use detection::state_dir::open_state_dir;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use stream_correlation::ruleset::RuleSet;
use support::{pack_service, put, scratch, write_pack, TestResult, MANIFEST, MAPPING, RULES};
use time::OffsetDateTime;


const NOW: i64 = 1_793_664_000;


const MODE_SECRET: u32 = 0o600;


const SIX_DAYS_MS: i64 = 518_400_000;


const THREE: u64 = 3;


const TWO: u64 = 2;


const MILLIS: i64 = 1_000;


const NOT_UTF8: [u8; 2] = [0xff, 0xfe];


const EXTRA: &str = "retro:\n  tenants: [t0]\n  reader:\n    url: \"http://127.0.0.1:1\"\n    user: reader\n    password_file: BASE/ch.pass\n    database: ostyr\n    timeout_ms: 5000\n    max_rows: 100\n    max_execution_seconds: 30\n    max_rows_to_read: 1000000\n";


const POSTGRES: &str = "sink: postgres\npostgres:\n  host: 127.0.0.1\n  port: 1\n  database: ostyr\n  user: ostyr\n  password_file: BASE/pg.pass\n  ca_file: BASE/ca.pem\n";


fn secret(path: &Path) -> std::io::Result<()> {
    fs::write(path, "secret")?;
    fs::set_permissions(path, fs::Permissions::from_mode(MODE_SECRET))
}


fn event(identity: &str) -> RetroEvent {
    RetroEvent {
        identity: identity.to_owned(),
        event_ms: NOW * MILLIS - SIX_DAYS_MS,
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


fn counted(_store: &PgStore, _stopped: bool, _tenant: &str, records: &[AlertRecord]) -> Result<usize, SinkError> {
    Ok(records.len())
}


fn never() -> bool {
    false
}


struct Rig {
    rules: Arc<ReloadEngine<RuleSet>>,
    config: Arc<ReloadEngine<RetroConfig>>,
    service: RetroService,
}


fn rig(base: &Path, pack: &Path) -> Result<Rig, Box<dyn std::error::Error + Send + Sync>> {
    write_pack(pack)?;
    put(pack, "rules.yml", &RULES.replace("id: whoami\n", "id: whoami\ntags:\n  - ostyr.retro\n"))?;
    fs::write(base.join("ca.pem"), "ca")?;
    secret(&base.join("pg.pass"))?;
    secret(&base.join("ch.pass"))?;
    let shown = base.display().to_string();
    let extra = format!("{POSTGRES}{EXTRA}").replace("BASE", &shown);
    let path = pack_service(base, pack, &extra)?;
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
    let service = RetroService {
        rules: Arc::clone(&rules),
        config: Arc::clone(&config),
        store: open_pg_store(pg, || 0)?,
        tenants: vec!["t0".to_owned()],
        state_dir: open_state_dir(&file.checkpoint_dir)?,
    };
    Ok(Rig { rules, config, service })
}


#[test]
fn the_retro_reader_of_a_pack_deployment_uses_the_pack_mapping_and_audits_its_name() -> TestResult {
    let base = scratch()?;
    let pack = base.path().join("pack");
    let rig = rig(base.path(), &pack)?;
    let config = current_config(&rig.config);
    assert_eq!(config.mapping_name.as_deref(), Some("ecs.yaml"));
    assert_eq!(config.mapping_file, Path::new(""));
    assert_eq!(retro_state(&config).get("mapping_file").map(String::as_str), Some("ecs.yaml"));
    assert_eq!(read_pack_mapping(&pack)?, (MAPPING.to_owned(), "ecs.yaml".to_owned()));
    assert!(snapshot(&rig.service).mapping_accepted);
    Ok(())
}


#[test]
fn a_mapping_the_gate_refused_makes_retro_skip_and_reverting_lets_it_run() -> TestResult {
    let base = scratch()?;
    let pack = base.path().join("pack");
    let rig = rig(base.path(), &pack)?;
    let adapters = RetroAdapters {
        read: one_event,
        insert: counted,
    };
    let at = OffsetDateTime::from_unix_timestamp(NOW)?;
    let (_, ran) = run_one_round(&rig.service, &adapters, RetroState::default(), &never, at);
    assert!(ran.visited > 0, "{ran:?}");
    put(&pack, "pack.yaml", &MANIFEST.replace("count: 1", "count: 2"))?;
    put(&pack, "ecs.yaml", &format!("{MAPPING}\n"))?;
    assert!(matches!(reload(&rig.rules), ReloadOutcome::Refused { .. }));
    assert!(matches!(reload(&rig.config), ReloadOutcome::Applied { .. }));
    assert!(!snapshot(&rig.service).mapping_accepted);
    let (state, skipped) = run_one_round(&rig.service, &adapters, RetroState::default(), &never, at);
    assert_eq!(
        (skipped.visited, skipped.steps, skipped.longest_window, state.mapping_unaccepted),
        (0, 0, 0, 1)
    );
    put(&pack, "pack.yaml", MANIFEST)?;
    put(&pack, "ecs.yaml", MAPPING)?;
    assert!(matches!(reload(&rig.rules), ReloadOutcome::Applied { .. } | ReloadOutcome::Unchanged));
    assert!(matches!(reload(&rig.config), ReloadOutcome::Applied { .. }));
    assert!(snapshot(&rig.service).mapping_accepted);
    let (again, resumed) = run_one_round(&rig.service, &adapters, state, &never, at);
    assert!(resumed.visited > 0, "{resumed:?}");
    assert_eq!(again.mapping_unaccepted, 0);
    Ok(())
}


#[test]
fn an_accepted_pack_with_a_mapping_edit_the_gate_took_still_matches() -> TestResult {
    let base = scratch()?;
    let pack = base.path().join("pack");
    let rig = rig(base.path(), &pack)?;
    put(&pack, "ecs.yaml", &format!("{MAPPING}\n"))?;
    assert!(matches!(reload(&rig.rules), ReloadOutcome::Applied { .. }));
    assert!(!snapshot(&rig.service).mapping_accepted);
    assert!(matches!(reload(&rig.config), ReloadOutcome::Applied { .. }));
    assert!(snapshot(&rig.service).mapping_accepted);
    assert!(mapping_accepted(&current_config(&rig.rules), &current_config(&rig.config)));
    Ok(())
}


#[test]
fn a_pack_mapping_that_is_not_text_or_a_manifest_that_is_not_valid_is_a_named_refusal() -> TestResult {
    let base = scratch()?;
    let pack = base.path().join("pack");
    write_pack(&pack)?;
    fs::write(pack.join("ecs.yaml"), NOT_UTF8)?;
    let not_text = read_pack_mapping(&pack).err().ok_or("accepted")?;
    assert!(not_text.to_string().contains("UTF-8"), "{not_text}");
    put(&pack, "pack.yaml", "mapping: [")?;
    assert!(read_pack_mapping(&pack).is_err());
    assert!(read_pack_mapping(&base.path().join("absent")).is_err());
    Ok(())
}


#[test]
fn skipped_rounds_count_in_a_row_and_never_report_a_window() -> TestResult {
    let (second, report) = skip_round(skip_round(RetroState::default()).0);
    assert_eq!((second.mapping_unaccepted, report.longest_window, report.visited), (TWO, 0, 0));
    let (third, _) = skip_round(second);
    assert_eq!(third.mapping_unaccepted, THREE);
    Ok(())
}
