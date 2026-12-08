#![cfg(unix)]

#[path = "common/gate.rs"]
mod gate;
#[path = "retro_cursor/types.rs"]
mod types;


use agent_channel::app::reload_context;
use core_audit::tenant::AUDIT_TENANT;
use core_config::reload::current_config;
use core_config::signal::SignalGuard;
use detection::model::MODULE;
use detection::reload_signals::{early_reloads, spawn_reload, stop_reloads, RELOAD_SPAWN};
use detection::settings::{fixed_paths, load_detection_file, open_rules_engine};
use gate::{gated_audit, Gate, HANG_GUARD};
use signal_hook::consts::{SIGHUP, SIGUSR1};
use signal_hook::iterator::Signals;
use signal_hook::low_level::raise;
use std::fs;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tempfile::tempdir;
use types::TestResult;


const ONE: u32 = 1;


const RELEASE_DELAY: Duration = Duration::from_millis(300);


const TWO: usize = 2;


const MAPPING: &str = include_str!("../../sigma-sql/mappings/ecs.yaml");


const ONE_RULE: &str = "title: One\nid: one\nlogsource:\n  category: process_creation\ndetection:\n  selection:\n    Image|endswith: /whoami\n  condition: selection\nlevel: low\n";


const TWO_RULES: &str = "title: One\nid: one\nlogsource:\n  category: process_creation\ndetection:\n  selection:\n    Image|endswith: /whoami\n  condition: selection\nlevel: low\n---\ntitle: Two\nid: two\nlogsource:\n  category: process_creation\ndetection:\n  selection:\n    Image|endswith: /id\n  condition: selection\nlevel: low\n";


#[test]
fn a_sighup_queued_before_the_engine_exists_reloads_and_a_reload_in_flight_finishes_before_the_stop_returns() -> TestResult {
    let dir = tempdir()?;
    let base = dir.path().display();
    fs::write(dir.path().join("mapping.yaml"), MAPPING)?;
    fs::write(dir.path().join("rules.yaml"), ONE_RULE)?;
    let path = dir.path().join("detection.yaml");
    fs::write(
        &path,
        format!("audit_file: {base}/audit.log\ncheckpoint_dir: {base}/checkpoints\nalerts_file: {base}/alerts.jsonl\nmapping_file: {base}/mapping.yaml\nrule_files:\n  - {base}/rules.yaml\n"),
    )?;
    let early = early_reloads()?;
    raise(SIGHUP)?;
    let file = load_detection_file(&path)?;
    let Gate {
        audit,
        entered,
        release,
        audited,
    } = gated_audit();
    let engine = Arc::new(open_rules_engine(
        path.clone(),
        fixed_paths(&file),
        audit,
        reload_context(&path, MODULE, AUDIT_TENANT, "rules"),
    )?);
    assert_eq!(current_config(&engine).bases.len(), 1);
    fs::write(dir.path().join("rules.yaml"), TWO_RULES)?;
    let mut guard = spawn_reload(early.rules, &engine, RELOAD_SPAWN)?;
    guard.drop_join_polls = 1;
    entered.recv_timeout(HANG_GUARD)?;
    assert!(!audited.load(Ordering::SeqCst));
    let releaser = std::thread::spawn(move || {
        std::thread::sleep(RELEASE_DELAY);
        release.send(())
    });
    assert!(stop_reloads(vec![guard]));
    assert!(releaser.join().is_ok_and(|sent| sent.is_ok()));
    assert!(audited.load(Ordering::SeqCst), "the stop returned before the reload in flight audited");
    assert_eq!(current_config(&engine).bases.len(), TWO);
    Ok(())
}


#[test]
fn a_reload_thread_that_panicked_makes_the_stop_report_it_and_the_others_still_stop() -> TestResult {
    let stream = Signals::new([SIGUSR1])?;
    let handle = stream.handle();
    let thread = std::thread::spawn(|| {
        let zero = std::hint::black_box(u32::MIN);
        assert!(ONE / zero > 0);
    });
    let broken = SignalGuard {
        handle,
        thread: Some(thread),
        in_flight: Arc::new(AtomicBool::new(false)),
        drop_join_polls: 1,
    };
    assert!(!stop_reloads(vec![broken]));
    assert!(stop_reloads(Vec::new()));
    Ok(())
}
