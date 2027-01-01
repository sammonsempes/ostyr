use crate::pack_support::{brute_events, good_pack, other_event, put, GOOD_MANIFEST};
use crate::support::{context, failed_login, init_logging, login_at_ms, ruleset, BRUTE_FORCE, LOGIN, SEC_400};
use crate::types::{Recorded, TestResult};
use core_audit::log::{append, genesis_log};
use core_audit::model::{NewEntry, Outcome};
use core_config::error::ConfigError;
use core_config::reload::{current_config, reload, ReloadEngine, ReloadOutcome};
use core_config::types::SharedAuditFn;
use core_config::watch::{stop_watcher, watch_directory};
use serde_json::json;
use std::sync::atomic::AtomicUsize;
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::Duration;
use stream_correlation::cli::start_pack_engine;
use stream_correlation::engine::step;
use stream_correlation::pack::PackError;
use stream_correlation::pack_reload::{build_pack, build_pack_after, open_pack, pack_refusal};
use stream_correlation::rules_cli::{run_check, RulesError};
use stream_correlation::ruleset::RuleSet;
use stream_correlation::window::State;


const DEBOUNCE: Duration = Duration::from_millis(200);


const POLL: Duration = Duration::from_millis(50);


const MAX_POLLS: usize = 200;


const FOUR: u64 = 4;


const THREE: i64 = 3;


fn recording() -> (Box<SharedAuditFn>, Recorded) {
    let recorded: Recorded = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&recorded);
    let log = genesis_log(std::io::sink());
    let audit: Box<SharedAuditFn> = Box::new(move |entry: NewEntry| {
        sink.lock().unwrap_or_else(PoisonError::into_inner).push(entry.clone());
        append(&log, entry)
    });
    (audit, recorded)
}


fn opened(dir: &std::path::Path) -> Result<(ReloadEngine<RuleSet>, Recorded), Box<dyn std::error::Error>> {
    init_logging();
    let (audit, recorded) = recording();
    Ok((open_pack(dir.to_path_buf(), audit, context())?, recorded))
}


fn wait_for(condition: impl Fn() -> bool) -> bool {
    (0..MAX_POLLS).any(|_| {
        let done = condition();
        if !done {
            thread::sleep(POLL);
        }
        done
    })
}


#[test]
fn a_pack_that_fails_after_an_edit_is_refused_audited_and_the_old_rules_stay() -> TestResult {
    let dir = good_pack()?;
    let (engine, recorded) = opened(dir.path())?;
    let before = current_config(&engine)
        .correlations
        .iter()
        .map(|rule| rule.fingerprint.clone())
        .collect::<Vec<_>>();
    put(dir.path(), "pack.yaml", &GOOD_MANIFEST.replace("count: 1", "count: 2"))?;
    let outcome = reload(&engine);
    assert!(
        matches!(&outcome, ReloadOutcome::Refused { reason } if reason.contains("case brute")),
        "{outcome:?}"
    );
    let entries = recorded.lock().unwrap_or_else(PoisonError::into_inner);
    assert!(entries
        .iter()
        .any(|entry| entry.outcome == Outcome::Denied && entry.parameters.get("reason").is_some_and(|text| text.contains("case brute"))));
    let after = current_config(&engine)
        .correlations
        .iter()
        .map(|rule| rule.fingerprint.clone())
        .collect::<Vec<_>>();
    assert_eq!(before, after);
    Ok(())
}


#[test]
fn a_corpus_that_passes_on_the_old_rules_and_fails_on_the_new_is_refused() -> TestResult {
    let dir = good_pack()?;
    let (engine, _recorded) = opened(dir.path())?;
    put(
        dir.path(),
        "rules.yml",
        &[LOGIN, &BRUTE_FORCE.replace("gte: 3", "gte: 4")].join("\n---\n"),
    )?;
    assert!(matches!(reload(&engine), ReloadOutcome::Refused { .. }));
    let kept = current_config(&engine);
    let alerts = (0..THREE)
        .map(|second| failed_login(second, "x", "h1"))
        .fold((State::default(), 0usize), |(mut state, count), event| {
            let raised = step(&mut state, &kept, "x", &event).len();
            (state, count + raised)
        });
    assert_eq!(alerts.1, 1);
    Ok(())
}


#[test]
fn a_corpus_only_edit_shows_in_the_reload_diff() -> TestResult {
    let dir = good_pack()?;
    let (engine, recorded) = opened(dir.path())?;
    put(dir.path(), "brute.jsonl", &format!("{}{}", brute_events(), other_event()))?;
    let outcome = reload(&engine);
    assert!(
        matches!(&outcome, ReloadOutcome::Applied { keys } if keys.contains(&"corpus.brute".to_string())
        && keys.contains(&"pack.brute.jsonl".to_string())),
        "{outcome:?}"
    );
    assert_eq!(recorded.lock().unwrap_or_else(PoisonError::into_inner).len(), 1);
    assert_eq!(reload(&engine), ReloadOutcome::Unchanged);
    Ok(())
}


#[test]
fn a_file_created_after_the_manifest_names_it_is_seen_by_the_directory_watch() -> TestResult {
    let dir = good_pack()?;
    let (engine, recorded) = opened(dir.path())?;
    let shared = Arc::new(engine);
    let watcher = watch_directory(Arc::clone(&shared), dir.path(), DEBOUNCE, Arc::new(AtomicUsize::new(0)))?;
    let two_cases = format!("{GOOD_MANIFEST}  - name: second\n    events: second.jsonl\n    expect:\n      - rule: brute-force\n        count: 1\n");
    put(dir.path(), "pack.yaml", &two_cases)?;
    assert!(wait_for(|| {
        recorded
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .any(|entry| entry.outcome == Outcome::Denied)
    }));
    put(dir.path(), "second.jsonl", &brute_events())?;
    assert!(wait_for(|| current_config(&shared).evidence.contains_key("corpus.second")));
    stop_watcher(watcher);
    Ok(())
}


#[test]
fn a_manifest_naming_a_missing_file_is_refused_until_the_file_exists() -> TestResult {
    let dir = good_pack()?;
    let (engine, _recorded) = opened(dir.path())?;
    let two_cases = format!("{GOOD_MANIFEST}  - name: second\n    events: second.jsonl\n    expect: []\n");
    put(dir.path(), "pack.yaml", &two_cases)?;
    assert!(matches!(reload(&engine), ReloadOutcome::Refused { .. }));
    put(dir.path(), "second.jsonl", "")?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { .. }));
    Ok(())
}


#[test]
fn a_pack_refusal_travels_as_fixed_text_and_a_config_error_passes_through() -> TestResult {
    let refused = pack_refusal(PackError::Refused {
        file: "pack.yaml".to_string(),
        reason: "too many cases",
    });
    assert!(matches!(&refused, ConfigError::Parse { message, .. } if message.contains("too many cases")));
    let passed = pack_refusal(PackError::Config(ConfigError::TooLarge {
        file: "x".to_string(),
        max: 1,
    }));
    assert!(matches!(passed, ConfigError::TooLarge { .. }));
    Ok(())
}


#[test]
fn the_production_step_counts_the_events_no_window_keeps() -> TestResult {
    let rules = ruleset(&[LOGIN, BRUTE_FORCE])?;
    let mut state = State::default();
    step(&mut state, &rules, "a", &failed_login(SEC_400, "a", "h1"));
    step(&mut state, &rules, "kept", &failed_login(1, "kept", "h1"));
    assert_eq!(state.counters.late, 0);
    step(&mut state, &rules, "b", &login_at_ms(0, "h1")?);
    step(&mut state, &rules, "c", &json!({"event": {"id": "c"}}));
    assert_eq!((state.counters.late, state.counters.invalid, state.counters.processed), (1, 1, FOUR));
    Ok(())
}


#[test]
fn the_check_command_writes_one_line_per_case_and_refuses_with_a_fixed_line() -> TestResult {
    let dir = good_pack()?;
    let base = dir.path().parent().map(std::path::Path::to_path_buf).ok_or("no parent")?;
    let name = dir.path().file_name().and_then(|name| name.to_str()).ok_or("no name")?.to_string();
    let mut out = Vec::new();
    run_check(&["check".to_string(), name.clone()], &base, &mut out)?;
    assert_eq!(String::from_utf8(out)?, "case brute ok events 3 alerts 1\n");
    let mut sink = Vec::new();
    assert!(matches!(
        run_check(&["verify".to_string(), name.clone()], &base, &mut sink),
        Err(RulesError::Usage)
    ));
    assert!(matches!(run_check(&[], &base, &mut sink), Err(RulesError::Usage)));
    put(dir.path(), "pack.yaml", &GOOD_MANIFEST.replace("count: 1", "count: 2"))?;
    let refused = run_check(&["check".to_string(), name], &base, &mut sink).err().ok_or("accepted")?;
    assert!(refused.to_string().starts_with("ostyr-rules: pack refused: ") && sink.is_empty());
    Ok(())
}


struct Broken;


impl std::io::Write for Broken {
    fn write(&mut self, _buffer: &[u8]) -> std::io::Result<usize> {
        Err(std::io::Error::other("broken"))
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}


#[test]
fn a_failing_report_writer_is_an_output_error() -> TestResult {
    let dir = good_pack()?;
    let result = run_check(
        &["check".to_string(), dir.path().display().to_string()],
        std::path::Path::new("/"),
        &mut Broken,
    );
    assert!(matches!(result, Err(RulesError::Output(_))));
    Ok(())
}


#[test]
fn a_pack_engine_starts_from_a_checkpoint_and_refuses_a_bad_pack_or_checkpoint() -> TestResult {
    let dir = good_pack()?;
    let checkpoint = dir.path().join("checkpoint.json");
    let (first_audit, _first) = recording();
    let engine = start_pack_engine(dir.path().to_path_buf(), &checkpoint, first_audit, context())?;
    assert_eq!(current_config(&engine.rules).correlations.len(), 1);
    put(dir.path(), "checkpoint.json", "not json")?;
    let (second_audit, _second) = recording();
    assert!(start_pack_engine(dir.path().to_path_buf(), &checkpoint, second_audit, context()).is_err());
    std::fs::remove_file(&checkpoint)?;
    put(dir.path(), "pack.yaml", &GOOD_MANIFEST.replace("count: 1", "count: 2"))?;
    let (third_audit, _third) = recording();
    assert!(start_pack_engine(dir.path().to_path_buf(), &checkpoint, third_audit, context()).is_err());
    Ok(())
}


#[test]
fn an_unchanged_pack_skips_the_replay_and_an_edited_one_runs_it() -> TestResult {
    let dir = good_pack()?;
    let first = build_pack(dir.path())?;
    assert!(!first.cases.is_empty());
    let same = build_pack_after(dir.path(), Some(&first.rules))?;
    assert!(same.cases.is_empty());
    assert_eq!(same.rules.evidence, first.rules.evidence);
    put(dir.path(), "brute.jsonl", &format!("{}{}", brute_events(), other_event()))?;
    let edited = build_pack_after(dir.path(), Some(&first.rules))?;
    assert!(!edited.cases.is_empty());
    assert_ne!(edited.rules.evidence, first.rules.evidence);
    Ok(())
}
