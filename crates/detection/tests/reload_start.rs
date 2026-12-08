#![cfg(unix)]

#[path = "common/gate.rs"]
mod gate;
#[path = "retro_cursor/types.rs"]
mod types;


use agent_channel::app::reload_context;
use core_audit::tenant::AUDIT_TENANT;
use core_config::reload::ReloadEngine;
use core_config::signal::spawn_named;
use core_config::types::ReloadBody;
use detection::error::ReloadStartError;
use detection::model::MODULE;
use detection::reload_signals::{
    early_reloads, reload_slot, start_reloads, stop_reloads, STREAMS, STREAM_INGEST, STREAM_PG, STREAM_RETRO, STREAM_RULES,
};
use detection::settings::{fixed_paths, load_detection_file, open_rules_engine};
use detection::types::StartReloadFn;
use gate::{gated_audit, Gate};
use std::error::Error;
use std::fs;
use std::io;
use std::path::Path;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::{Arc, LazyLock};
use std::thread::JoinHandle;
use std::time::Duration;
use stream_correlation::ruleset::RuleSet;
use tempfile::{tempdir, TempDir};
use types::TestResult;


const OS_MARKER: &str = "OS-TEXT-MARKER-4242";


const MAPPING: &str = include_str!("../../sigma-sql/mappings/ecs.yaml");


const ONE_RULE: &str = "title: One\nid: one\nlogsource:\n  category: process_creation\ndetection:\n  selection:\n    Image|endswith: /whoami\n  condition: selection\nlevel: low\n";


const WORDS: [&str; STREAMS] = [STREAM_INGEST, STREAM_RULES, STREAM_PG, STREAM_RETRO];


const NEVER: usize = 0;


const POLLS: usize = 3000;


const POLL: Duration = Duration::from_millis(10);


const CALLS: &str = "calls";


const REFUSE_AT: &str = "refuse_at";


const TWO: usize = 2;


static STATE: LazyLock<io::Result<TempDir>> = LazyLock::new(tempdir);


fn state_file(name: &str) -> io::Result<PathBuf> {
    STATE
        .as_ref()
        .map(|dir| dir.path().join(name))
        .map_err(|failed| io::Error::new(failed.kind(), "the state directory"))
}


fn read_number(name: &str) -> io::Result<usize> {
    fs::read_to_string(state_file(name)?)?
        .trim()
        .parse::<usize>()
        .map_err(|_| io::Error::other("not a number"))
}


fn write_number(name: &str, value: usize) -> io::Result<()> {
    fs::write(state_file(name)?, value.to_string())
}


fn counting_spawn(body: ReloadBody) -> io::Result<JoinHandle<()>> {
    let call = read_number(CALLS)? + 1;
    write_number(CALLS, call)?;
    if call == read_number(REFUSE_AT)? {
        Err(io::Error::other(OS_MARKER))
    } else {
        spawn_named(body)
    }
}


fn settled(expected: usize) -> io::Result<usize> {
    (0..POLLS).try_fold(threads()?, |count, _| {
        if count == expected {
            Ok(count)
        } else {
            std::thread::sleep(POLL);
            threads()
        }
    })
}


fn threads() -> Result<usize, io::Error> {
    fs::read_dir("/proc/self/task").map(|entries| entries.count())
}


fn engine_in(dir: &Path) -> Result<Arc<ReloadEngine<RuleSet>>, Box<dyn Error>> {
    let base = dir.display();
    fs::write(dir.join("mapping.yaml"), MAPPING)?;
    fs::write(dir.join("rules.yaml"), ONE_RULE)?;
    let path = dir.join("detection.yaml");
    fs::write(
        &path,
        format!("audit_file: {base}/audit.log\ncheckpoint_dir: {base}/checkpoints\nalerts_file: {base}/alerts.jsonl\nmapping_file: {base}/mapping.yaml\nrule_files:\n  - {base}/rules.yaml\n"),
    )?;
    let file = load_detection_file(&path)?;
    let Gate {
        audit,
        entered,
        release,
        audited,
    } = gated_audit();
    let engine = open_rules_engine(
        path.clone(),
        fixed_paths(&file),
        audit,
        reload_context(&path, MODULE, AUDIT_TENANT, "rules"),
    )?;
    assert!(entered.try_recv().is_err() && !audited.load(Ordering::SeqCst));
    drop(release);
    Ok(Arc::new(engine))
}


fn slots(engine: &Arc<ReloadEngine<RuleSet>>, optional: bool) -> Result<[(&'static str, Option<StartReloadFn>); STREAMS], io::Error> {
    let early = early_reloads()?;
    let extra = optional.then_some(engine);
    Ok([
        (STREAM_INGEST, reload_slot(early.ingest, Some(engine))),
        (STREAM_RULES, reload_slot(early.rules, Some(engine))),
        (STREAM_PG, reload_slot(early.pg, extra)),
        (STREAM_RETRO, reload_slot(early.retro, extra)),
    ])
}


fn refused_at(engine: &Arc<ReloadEngine<RuleSet>>, position: usize) -> Result<ReloadStartError, Box<dyn Error>> {
    let baseline = threads()?;
    write_number(CALLS, 0)?;
    write_number(REFUSE_AT, position)?;
    let refused = start_reloads(slots(engine, true)?, counting_spawn)
        .err()
        .ok_or("the start accepted a refused spawn")?;
    assert_eq!(read_number(CALLS)?, position);
    assert_eq!(
        settled(baseline)?,
        baseline,
        "a reload thread outlived the refusal at position {position}"
    );
    assert_eq!(
        Arc::strong_count(engine),
        1,
        "an engine is still held after the refusal at position {position}"
    );
    Ok(refused)
}


#[test]
fn a_refusal_at_each_position_is_named_and_leaves_no_thread_and_no_handler_and_the_accepted_start_keeps_them() -> TestResult {
    let dir = tempdir()?;
    let engine = engine_in(dir.path())?;
    WORDS.iter().enumerate().try_for_each(|(index, word)| -> TestResult {
        let refused = refused_at(&engine, index + 1)?;
        assert_eq!(refused.stream, *word);
        assert_eq!(refused.source.kind(), io::ErrorKind::Other);
        let shown = format!("{refused} {refused:?} {:?}", Error::source(&refused));
        assert!(!shown.contains(OS_MARKER), "{shown}");
        assert!(shown.contains(word));
        Ok(())
    })?;
    let baseline = threads()?;
    write_number(CALLS, 0)?;
    write_number(REFUSE_AT, NEVER)?;
    let two = start_reloads(slots(&engine, false)?, counting_spawn)
        .ok()
        .ok_or("a plain start was refused")?;
    assert_eq!(read_number(CALLS)?, TWO);
    assert_eq!(two.len(), TWO);
    assert!(stop_reloads(two));
    let four = start_reloads(slots(&engine, true)?, counting_spawn)
        .ok()
        .ok_or("a plain start was refused")?;
    assert_eq!(four.len(), STREAMS);
    assert_eq!(settled(baseline + STREAMS)?, baseline + STREAMS);
    assert!(stop_reloads(four));
    assert_eq!(settled(baseline)?, baseline);
    assert_eq!(Arc::strong_count(&engine), 1);
    Ok(())
}
