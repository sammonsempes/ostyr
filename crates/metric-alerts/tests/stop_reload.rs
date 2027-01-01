#![cfg(unix)]


mod common;
#[path = "common/gate.rs"]
mod gate;


use common::types::TestResult;
use core_config::reload::current_config;
use gate::{gated_audit, Gate, HANG_GUARD};
use metric_alerts::service::{open_rules, MIN_ROUND_SECONDS};
use metric_alerts::signals::{drain_reloads, early_reload_streams, production_spawn, signal_stoppers, stop_reloaders, watch_stopper, Reloaders};
use signal_hook::consts::SIGHUP;
use signal_hook::low_level::raise;
use std::fs;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tempfile::tempdir;


const DEBOUNCE: Duration = Duration::from_millis(50);


const RULES_AFTER_RELOAD: usize = 2;


const ONE_RULE: &str = "rules:\n  - id: disk\n    metric: disk.used\n    condition: {kind: threshold, direction: above, threshold: 90}\n    close_after: 60\n    severity: high\n    runbook: https://r.example.org\n";


const TWO_RULES: &str = "rules:\n  - id: disk\n    metric: disk.used\n    condition: {kind: threshold, direction: above, threshold: 90}\n    close_after: 60\n    severity: high\n    runbook: https://r.example.org\n  - id: cpu\n    metric: cpu.used\n    condition: {kind: threshold, direction: above, threshold: 90}\n    close_after: 60\n    severity: high\n    runbook: https://r.example.org\n";


#[tokio::test]
async fn a_sighup_queued_before_the_engines_exist_reloads_and_a_reload_in_flight_finishes_before_the_stop_returns() -> TestResult {
    tracing::subscriber::set_global_default(tracing_subscriber::fmt().with_test_writer().finish())?;
    let dir = tempdir()?;
    let rules_file = dir.path().join("rules.yaml");
    fs::write(&rules_file, ONE_RULE)?;
    let streams = early_reload_streams()?;
    raise(SIGHUP)?;
    let Gate {
        audit,
        entered,
        release,
        audited,
    } = gated_audit();
    let engine = Arc::new(open_rules(&rules_file, Box::new(|| MIN_ROUND_SECONDS), audit)?);
    fs::write(&rules_file, TWO_RULES)?;
    let mut reloaders = Reloaders {
        stoppers: signal_stoppers(streams, Arc::clone(&engine), Arc::clone(&engine), production_spawn())?,
    };
    reloaders.stoppers.push(watch_stopper(Arc::clone(&engine), &[rules_file], DEBOUNCE)?);
    entered.recv_timeout(HANG_GUARD)?;
    assert!(!audited.load(Ordering::SeqCst));
    reloaders.stoppers.insert(0, Box::new(move || assert!(release.send(()).is_ok())));
    stop_reloaders(reloaders).await;
    assert!(audited.load(Ordering::SeqCst), "the stop returned before the reload in flight audited");
    drain_reloads(&engine);
    assert_eq!(current_config(&engine).rules.len(), RULES_AFTER_RELOAD);
    Ok(())
}
