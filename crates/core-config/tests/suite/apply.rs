use crate::common::types::TestResult;
use core_audit::error::AuditError;
use core_audit::log::{append, append_declared, genesis_log};
use core_audit::model::{Actor, ActorKind, Outcome};
use core_audit::verify::verify;
use core_config::apply::{apply, audit_entry, ApplyContext, APPLY_DECLARED_KEYS};
use core_config::error::ApplyError;
use core_config::plan::{change_of, plan, Change, ChangeKind};
use core_config::reload::{
    bounded_parameter, bounded_value, changed_files_text, changed_settings_text, diff_digest, diff_text, full_diff, reload_entry, with_changes,
    ReloadContext, MAX_DIFF_CHARS, MAX_DIFF_ENTRIES, MAX_KEY_ENTRIES, MAX_VALUE_CHARS, RELOAD_DECLARED_KEYS,
};
use core_config::types::{BoxError, ConfigState};
use std::cell::RefCell;
use std::io::{self, Write};
use std::sync::{Arc, Mutex};


#[derive(Clone)]
struct SharedBuffer(Arc<Mutex<Vec<u8>>>);


impl Write for SharedBuffer {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.0.lock().map_err(|_| io::Error::other("poisoned")).map(|mut inner| {
            inner.extend_from_slice(buffer);
            buffer.len()
        })
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


struct FailingWriter;


impl Write for FailingWriter {
    fn write(&mut self, _buffer: &[u8]) -> io::Result<usize> {
        Err(io::Error::other("injected"))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


const THREE_CHANGES: usize = 3;


const CHANGED_KEYS: usize = 300;


const UUID_TEXT_LENGTH: usize = 36;


fn state(items: &[(&str, &str)]) -> ConfigState {
    items.iter().map(|(key, text)| ((*key).to_owned(), (*text).to_owned())).collect()
}


fn context() -> ApplyContext {
    ApplyContext {
        actor: Actor {
            kind: ActorKind::User,
            id: "alice".to_owned(),
        },
        tenant: "t".to_owned(),
        module: "core-config".to_owned(),
        origin: "r1".to_owned(),
        justification: "ticket 42".to_owned(),
    }
}


fn apply_to(store: &RefCell<ConfigState>, change: &Change) -> io::Result<()> {
    let mut map = store.borrow_mut();
    match change.kind {
        ChangeKind::Delete => {
            map.remove(&change.key);
        }
        ChangeKind::Create | ChangeKind::Update => {
            map.insert(change.key.clone(), change.after.clone());
        }
    }
    Ok(())
}


fn shared() -> SharedBuffer {
    SharedBuffer(Arc::new(Mutex::new(Vec::new())))
}


#[test]
fn apply_writes_audit_records_and_verifies_read_back() -> TestResult {
    let desired = state(&[("a", "1\n"), ("b", "2\n")]);
    let store = RefCell::new(state(&[("b", "old\n"), ("c", "3\n")]));
    let changes = plan(&desired, &store.borrow());
    let buffer = shared();
    let log = genesis_log(buffer.clone());
    let report = apply(
        &changes,
        &desired,
        &context(),
        &mut |entry| append(&log, entry),
        &mut |change| apply_to(&store, change).map_err(BoxError::from),
        &mut || Ok(store.borrow().clone()),
    )?;
    assert_eq!(report.applied, vec!["a", "b", "c"]);
    assert_eq!(*store.borrow(), desired);
    let bytes = buffer.0.lock().map_err(|_| "poisoned")?.clone();
    let text = String::from_utf8(bytes.clone())?;
    assert_eq!(verify(bytes.as_slice(), None)?.records, THREE_CHANGES);
    assert!(text.contains("config.create") && text.contains("config.update") && text.contains("config.delete"));
    assert!(text.contains("alice") && text.contains("ticket 42") && text.contains("--- a/b"));
    Ok(())
}


#[test]
fn each_apply_record_has_its_own_uuid_and_keeps_the_origin_as_a_parameter() -> TestResult {
    let change = plan(&state(&[("a", "1\n")]), &state(&[])).into_iter().next().ok_or("no change")?;
    let first = audit_entry(&context(), &change);
    let second = audit_entry(&context(), &change);
    assert_ne!(first.request_id, second.request_id);
    assert_eq!(first.request_id.len(), UUID_TEXT_LENGTH);
    assert_eq!(first.parameters.get("origin").map(String::as_str), Some("r1"));
    Ok(())
}


#[test]
fn empty_plan_applies_nothing() -> TestResult {
    let desired = state(&[("a", "1\n")]);
    let log = genesis_log(Vec::new());
    let report = apply(
        &Vec::new(),
        &desired,
        &context(),
        &mut |entry| append(&log, entry),
        &mut |_| Err(io::Error::other("never").into()),
        &mut || Ok(desired.clone()),
    )?;
    assert!(report.applied.is_empty());
    Ok(())
}


#[test]
fn failure_midway_stops_and_reports_applied() -> TestResult {
    let desired = state(&[("a", "1\n"), ("b", "2\n"), ("c", "3\n")]);
    let changes = plan(&desired, &ConfigState::new());
    let store = RefCell::new(ConfigState::new());
    let buffer = shared();
    let log = genesis_log(buffer.clone());
    let outcome = apply(
        &changes,
        &desired,
        &context(),
        &mut |entry| append(&log, entry),
        &mut |change| {
            if change.key == "b" {
                Err(io::Error::other("disk full").into())
            } else {
                apply_to(&store, change).map_err(BoxError::from)
            }
        },
        &mut || Ok(store.borrow().clone()),
    );
    match outcome {
        Err(ApplyError::Applier { key, applied, source }) => {
            assert_eq!(key, "b");
            assert_eq!(applied, vec!["a"]);
            assert!(source.to_string().contains("disk full"));
        }
        other => Err(format!("unexpected {other:?}"))?,
    }
    assert_eq!(store.borrow().len(), 1);
    assert_eq!(verify(buffer.0.lock().map_err(|_| "poisoned")?.as_slice(), None)?.records, 1);
    Ok(())
}


#[test]
fn applier_error_message_names_key_and_count() -> TestResult {
    let error = ApplyError::Applier {
        key: "k".to_owned(),
        applied: vec!["x".to_owned()],
        source: Box::new(io::Error::other("boom")),
    };
    assert_eq!(error.to_string(), "applying `k` failed after 1 change(s): boom");
    Ok(())
}


#[test]
fn read_back_mismatch_is_an_error() -> TestResult {
    let desired = state(&[("a", "1\n"), ("b", "2\n")]);
    let changes = plan(&desired, &ConfigState::new());
    let outcome = apply(
        &changes,
        &desired,
        &context(),
        &mut |entry| append(&genesis_log(Vec::new()), entry),
        &mut |_| Ok(()),
        &mut || Ok(state(&[("a", "1\n")])),
    );
    match outcome {
        Err(error @ ApplyError::Mismatch { .. }) => assert!(error.to_string().contains('b')),
        other => Err(format!("unexpected {other:?}"))?,
    }
    Ok(())
}


#[test]
fn read_back_failure_is_an_error() -> TestResult {
    let desired = state(&[("a", "1\n")]);
    let outcome = apply(
        &Vec::new(),
        &desired,
        &context(),
        &mut |entry| append(&genesis_log(Vec::new()), entry),
        &mut |_| Ok(()),
        &mut || Err(io::Error::other("unreadable").into()),
    );
    match outcome {
        Err(error @ ApplyError::ReadBack(_)) => assert!(error.to_string().contains("unreadable")),
        other => Err(format!("unexpected {other:?}"))?,
    }
    Ok(())
}


#[test]
fn audit_failure_is_an_error() -> TestResult {
    let desired = state(&[("a", "1\n")]);
    let changes = plan(&desired, &ConfigState::new());
    let outcome = apply(
        &changes,
        &desired,
        &context(),
        &mut |entry| append(&genesis_log(FailingWriter), entry),
        &mut |_| Ok(()),
        &mut || Ok(desired.clone()),
    );
    match outcome {
        Err(
            error @ ApplyError::Audit {
                source: AuditError::Io(_), ..
            },
        ) => assert!(error.to_string().contains("audit failed")),
        other => Err(format!("unexpected {other:?}"))?,
    }
    Ok(())
}


#[test]
fn undeclared_apply_and_reload_parameters_are_redacted_and_declared_ones_kept() -> TestResult {
    let change = change_of(ChangeKind::Create, "k", "", "v");
    let mut apply_entry = audit_entry(&context(), &change);
    apply_entry.parameters.insert("password".to_owned(), "hunter2".to_owned());
    let reload_context = ReloadContext {
        actor_id: "system".to_owned(),
        tenant: "t".to_owned(),
        module: "m".to_owned(),
        target: "x".to_owned(),
        origin: "r".to_owned(),
    };
    let mut reload = reload_entry(
        &reload_context,
        Outcome::Success,
        [("result", "applied".to_owned()), ("diff", "d".to_owned())],
    );
    reload.parameters.insert("token".to_owned(), "hunter3".to_owned());
    let log = genesis_log(Vec::new());
    let applied = append_declared(&log, apply_entry, &APPLY_DECLARED_KEYS)?;
    let reloaded = append_declared(&log, reload, &RELOAD_DECLARED_KEYS)?;
    assert_eq!(applied.parameters.get("password").map(String::as_str), Some("[REDACTED]"));
    assert_eq!(applied.parameters.get("diff"), Some(&change.diff));
    assert_eq!(reloaded.parameters.get("token").map(String::as_str), Some("[REDACTED]"));
    assert_eq!(reloaded.parameters.get("result").map(String::as_str), Some("applied"));
    Ok(())
}


const LONG_KEY: usize = 100;


const OVERSIZE: usize = 100;


fn reload_context() -> ReloadContext {
    ReloadContext {
        actor_id: "system".to_owned(),
        tenant: "t".to_owned(),
        module: "m".to_owned(),
        target: "x".to_owned(),
        origin: "r".to_owned(),
    }
}


#[test]
fn oversized_values_are_cut_with_a_visible_marker() -> TestResult {
    let long = "x".repeat(MAX_DIFF_CHARS + OVERSIZE);
    let change = change_of(ChangeKind::Create, "k", "", &long);
    let entry = audit_entry(&context(), &change);
    let diff = entry.parameters.get("diff").ok_or("no diff")?;
    let omitted = change.diff.chars().count() - MAX_DIFF_CHARS;
    assert!(diff.ends_with(&format!("[diff truncated, {omitted} characters omitted]")));
    assert_eq!(entry.parameters.get("diff_sha256"), Some(&diff_digest(&change.diff)));
    assert_eq!(bounded_value("short"), "short");
    let reload = reload_entry(
        &reload_context(),
        Outcome::Failure,
        [("result", "refused".to_owned()), ("reason", long.clone())],
    );
    let reason = reload.parameters.get("reason").ok_or("no reason")?;
    assert!(reason.starts_with(&"x".repeat(MAX_VALUE_CHARS)));
    assert!(reason.ends_with(&format!("[value truncated, {} characters omitted]", long.len() - MAX_VALUE_CHARS)));
    assert!(bounded_parameter("diff", &long).contains("[diff truncated, "));
    Ok(())
}


#[test]
fn a_reload_with_many_changes_lists_every_key_marks_the_cut_and_carries_the_digest() -> TestResult {
    let total = MAX_KEY_ENTRIES + OVERSIZE;
    let changes: Vec<Change> = (0..total)
        .map(|index| change_of(ChangeKind::Create, &format!("key{index:04}"), "", "v"))
        .collect();
    let shown = diff_text(&changes);
    assert!(shown.starts_with(&changes.first().ok_or("no changes")?.diff));
    assert!(shown.contains(&changes.get(MAX_DIFF_ENTRIES - 1).ok_or("no change")?.diff));
    assert!(!shown.contains(&changes.get(MAX_DIFF_ENTRIES).ok_or("no change")?.diff));
    assert!(shown.ends_with(&format!("[{} more changes omitted]\n", total - MAX_DIFF_ENTRIES)));
    let keys = changed_settings_text(&changes);
    let listed: Vec<String> = serde_json::from_str(&keys)?;
    assert_eq!(listed.first().map(String::as_str), Some("key0000"));
    assert!(listed.contains(&format!("key{:04}", MAX_KEY_ENTRIES - 1)));
    assert_eq!(listed.last(), Some(&format!("[{OVERSIZE} more keys omitted]")));
    assert_eq!(diff_text(&[]), "");
    let entry = with_changes(
        reload_entry(
            &reload_context(),
            Outcome::Success,
            [("result", "applied".to_owned()), ("diff", shown.clone())],
        ),
        &changes,
    );
    assert_eq!(entry.parameters.get("diff_sha256"), Some(&diff_digest(&full_diff(&changes))));
    assert_ne!(diff_digest(&full_diff(&changes)), diff_digest(&shown));
    assert!(entry.parameters.get("changed_settings").is_some_and(|text| text.contains("key0000")));
    Ok(())
}


#[test]
fn changed_files_lists_each_file_once_from_the_full_change_list() -> TestResult {
    let mut changes: Vec<Change> = (0..CHANGED_KEYS)
        .map(|index| change_of(ChangeKind::Update, &format!("a.yaml::k{index}"), "1", "2"))
        .collect();
    changes.push(change_of(ChangeKind::Update, "b.yaml::z", "1", "2"));
    changes.push(change_of(ChangeKind::Update, "plain", "1", "2"));
    let files: Vec<String> = serde_json::from_str(&changed_files_text(&changes))?;
    assert_eq!(files, vec!["a.yaml".to_owned(), "b.yaml".to_owned()]);
    let entry = with_changes(
        reload_entry(
            &reload_context(),
            Outcome::Success,
            [("result", "applied".to_owned()), ("diff", String::new())],
        ),
        &changes,
    );
    assert_eq!(entry.parameters.get("changed_files").map(String::as_str), Some(r#"["a.yaml","b.yaml"]"#));
    let long = bounded_parameter("changed_files", &"x".repeat(MAX_DIFF_CHARS + 1));
    assert!(long.contains("[changed_files truncated, 1 characters omitted]"));
    Ok(())
}


#[test]
fn a_long_key_list_is_cut_with_a_marker() -> TestResult {
    let changes = vec![change_of(ChangeKind::Create, &"k".repeat(MAX_DIFF_CHARS + 1), "", "v")];
    let entry = with_changes(
        reload_entry(
            &reload_context(),
            Outcome::Success,
            [("result", "applied".to_owned()), ("diff", String::new())],
        ),
        &changes,
    );
    assert!(entry
        .parameters
        .get("changed_settings")
        .is_some_and(|text| text.contains("more keys omitted")));
    Ok(())
}


#[test]
fn a_key_list_over_the_bound_keeps_its_marker_and_parses() -> TestResult {
    let changes: Vec<Change> = (0..MAX_KEY_ENTRIES)
        .map(|index| change_of(ChangeKind::Create, &format!("{index:04}{}", "k".repeat(LONG_KEY)), "", "v"))
        .collect();
    let listed: Vec<String> = serde_json::from_str(&changed_settings_text(&changes))?;
    let marker = listed.last().ok_or("empty")?;
    assert!(marker.ends_with(" more keys omitted]"));
    assert!(listed.len() < MAX_KEY_ENTRIES);
    Ok(())
}


#[test]
fn a_directly_bounded_key_list_is_still_valid_json() -> TestResult {
    let long = bounded_parameter("changed_settings", &"x".repeat(MAX_DIFF_CHARS + 1));
    let listed: Vec<String> = serde_json::from_str(&long)?;
    assert_eq!(listed, vec!["[changed_settings truncated, 1 characters omitted]".to_owned()]);
    assert_eq!(bounded_parameter("changed_settings", "[]"), "[]");
    Ok(())
}


#[test]
fn the_digest_ignores_a_secret_pasted_into_a_value() -> TestResult {
    let first = change_of(ChangeKind::Create, "settings.note", "", "Authorization: Bearer first-secret-value\n");
    let second = change_of(ChangeKind::Create, "settings.note", "", "Authorization: Bearer second-secret-value\n");
    assert_ne!(first.diff, second.diff);
    assert_eq!(diff_digest(&first.diff), diff_digest(&second.diff));
    let other = change_of(ChangeKind::Create, "settings.note", "", "plain\n");
    assert_ne!(diff_digest(&first.diff), diff_digest(&other.diff));
    Ok(())
}


#[test]
fn the_entry_marker_survives_the_character_bound_and_the_omitted_count_covers_the_full_diff() -> TestResult {
    let value = "y".repeat(MAX_DIFF_CHARS);
    let total = MAX_DIFF_ENTRIES + OVERSIZE;
    let changes: Vec<Change> = (0..total)
        .map(|index| change_of(ChangeKind::Create, &format!("key{index:04}"), "", &value))
        .collect();
    let shown = diff_text(&changes);
    assert!(shown.ends_with(&format!("[{} more changes omitted]\n", total - MAX_DIFF_ENTRIES)));
    assert!(shown.chars().count() <= MAX_DIFF_CHARS);
    assert_eq!(bounded_parameter("diff", &shown), shown);
    let kept = shown.split("[diff truncated, ").next().ok_or("no body")?.chars().count();
    let full = full_diff(&changes).chars().count();
    assert!(shown.contains(&format!("[diff truncated, {} characters omitted]", full - kept)));
    Ok(())
}
