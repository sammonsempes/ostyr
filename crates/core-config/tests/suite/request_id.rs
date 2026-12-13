use crate::common::reload::{context, engine_for, entries, module_text, recording_audit, replace_file};
use crate::common::types::TestResult;
use core_audit::model::{NewEntry, Outcome};
use core_config::reload::{reload, reload_entry, reload_from, ReloadOutcome, ReloadTrigger};
use std::sync::{Arc, Mutex};
use tempfile::tempdir;


const UUID_TEXT_LENGTH: usize = 36;


#[test]
fn two_records_of_one_context_get_distinct_uuid_request_ids() -> TestResult {
    let reload_context = context();
    let first = reload_entry(
        &reload_context,
        Outcome::Success,
        [("result", "applied".to_owned()), ("diff", "d".to_owned())],
    );
    let second = reload_entry(
        &reload_context,
        Outcome::Success,
        [("result", "applied".to_owned()), ("diff", "d".to_owned())],
    );
    assert_ne!(first.request_id, second.request_id);
    assert_eq!(first.request_id.len(), UUID_TEXT_LENGTH);
    assert_eq!(second.request_id.len(), UUID_TEXT_LENGTH);
    assert_ne!(first.request_id, reload_context.origin);
    assert_eq!(reload_context.origin, "config-reload");
    assert_eq!(first.parameters.get("origin").map(String::as_str), Some("config-reload"));
    assert_eq!(second.parameters.get("origin").map(String::as_str), Some("config-reload"));
    Ok(())
}


fn origins(recorded: &Arc<Mutex<Vec<NewEntry>>>) -> std::io::Result<Vec<String>> {
    Ok(entries(recorded)?
        .iter()
        .filter_map(|entry| entry.parameters.get("result").zip(entry.parameters.get("origin")))
        .map(|(result, origin)| format!("{result} {origin}"))
        .collect())
}


#[test]
fn each_trigger_names_itself_and_the_engine_origin_is_never_mutated() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("module.yaml");
    replace_file(&path, &module_text("30d"))?;
    let (audit, recorded) = recording_audit();
    let engine = engine_for(&path, audit, Vec::new())?;
    replace_file(&path, &module_text("60d"))?;
    assert!(matches!(reload_from(&engine, ReloadTrigger::Watch), ReloadOutcome::Applied { .. }));
    replace_file(&path, &module_text("90d"))?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { .. }));
    replace_file(&path, &module_text("120d"))?;
    assert!(matches!(reload_from(&engine, ReloadTrigger::Signal), ReloadOutcome::Applied { .. }));
    replace_file(&path, &module_text("150d"))?;
    assert!(matches!(reload_from(&engine, ReloadTrigger::Direct), ReloadOutcome::Applied { .. }));
    let expected = ["config-reload/watch", "config-reload", "config-reload/sighup", "config-reload"];
    let seen = origins(&recorded)?;
    assert_eq!(seen.len(), expected.len());
    assert_eq!(seen, expected.map(|origin| format!("applied {origin}")));
    assert_eq!(engine.context.origin, "config-reload");
    Ok(())
}


#[test]
fn a_refused_reload_is_audited_with_its_trigger() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("module.yaml");
    replace_file(&path, &module_text("30d"))?;
    let (audit, recorded) = recording_audit();
    let engine = engine_for(&path, audit, Vec::new())?;
    replace_file(&path, "not: [valid")?;
    assert!(matches!(reload_from(&engine, ReloadTrigger::Watch), ReloadOutcome::Refused { .. }));
    assert!(matches!(reload_from(&engine, ReloadTrigger::Signal), ReloadOutcome::Refused { .. }));
    assert!(matches!(reload(&engine), ReloadOutcome::Refused { .. }));
    let seen = origins(&recorded)?;
    let expected = ["config-reload/watch", "config-reload/sighup", "config-reload"];
    assert_eq!(seen.len(), expected.len());
    assert_eq!(seen, expected.map(|origin| format!("refused {origin}")));
    Ok(())
}
