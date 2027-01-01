#![cfg(windows)]


#[path = "common/types.rs"]
mod types;


use agent_windows::agent_log::{open_append, open_rotated};
use agent_windows::release::{open_existing_audit_file, RELEASE_OPENS};
use agent_windows::serve::CREATING_OPENS;
use core_audit::error::AuditError;
use core_audit::log::append_declared;
use core_audit::model::{Actor, ActorKind, NewEntry, Outcome};
use core_audit::verify::verify;
use std::collections::BTreeMap;
use std::fs;
use std::io::{ErrorKind, Read};
use std::path::Path;
use tempfile::tempdir;
use time::OffsetDateTime;
use types::TestResult;


const CAP: u64 = 16;


const LOG_AND_COPY: usize = 2;


const THREE_RECORDS: usize = 3;


#[test]
fn a_held_agent_log_can_be_neither_removed_nor_renamed_but_still_read() -> TestResult {
    let root = tempdir()?;
    let path = root.path().join("agent.log");
    let held = open_append(&path)?;
    assert!(fs::remove_file(&path).is_err(), "the held log was removed");
    assert!(fs::rename(&path, root.path().join("moved.log")).is_err(), "the held log was renamed");
    let mut text = String::new();
    fs::File::open(&path)?.read_to_string(&mut text)?;
    assert!(text.is_empty());
    drop(held);
    fs::remove_file(&path)?;
    Ok(())
}


#[test]
fn a_log_at_the_cap_rotates_when_no_handle_is_held() -> TestResult {
    let root = tempdir()?;
    let path = root.path().join("agent.log");
    let previous = root.path().join("agent.log.1");
    fs::write(&path, vec![b'x'; usize::try_from(CAP)?])?;
    let fresh = open_rotated(&path, &previous, CAP)?;
    assert_eq!(fs::read(&previous)?.len(), usize::try_from(CAP)?);
    assert!(fs::remove_file(&path).is_err(), "the fresh log was removed");
    drop(fresh);
    Ok(())
}


#[test]
fn a_held_audit_file_can_be_neither_removed_nor_renamed() -> TestResult {
    let root = tempdir()?;
    let path = root.path().join("audit-log");
    drop((CREATING_OPENS.audit)(&path)?);
    let held = open_existing_audit_file(&path)?;
    assert!(fs::remove_file(&path).is_err(), "the held audit file was removed");
    assert!(fs::rename(&path, root.path().join("moved")).is_err(), "the held audit file was renamed");
    drop(held);
    let release = (RELEASE_OPENS.audit)(&path)?;
    assert!(fs::remove_file(&path).is_err(), "the release hook audit file was removed");
    drop(release);
    let service = (CREATING_OPENS.audit)(&path)?;
    assert!(
        fs::rename(&path, root.path().join("moved")).is_err(),
        "the service hook audit file was renamed"
    );
    drop(service);
    fs::remove_file(&path)?;
    Ok(())
}


fn sample_entry() -> NewEntry {
    NewEntry {
        timestamp: OffsetDateTime::UNIX_EPOCH,
        actor: Actor {
            kind: ActorKind::System,
            id: "agent-windows".to_owned(),
        },
        tenant: "lab".to_owned(),
        module: "agent-windows".to_owned(),
        action: "command.isolate".to_owned(),
        target: "sequence 1".to_owned(),
        outcome: Outcome::Success,
        request_id: "command-isolate-1".to_owned(),
        justification: None,
        parameters: BTreeMap::new(),
    }
}


fn names_of(directory: &Path) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let mut names = fs::read_dir(directory)?
        .map(|entry| Ok(entry?.file_name().to_string_lossy().into_owned()))
        .collect::<Result<Vec<String>, std::io::Error>>()?;
    names.sort();
    Ok(names)
}


#[test]
fn the_release_opens_a_log_with_a_cut_end_and_keeps_the_end_aside() -> TestResult {
    let root = tempdir()?;
    let path = root.path().join("audit-log");
    let service = (CREATING_OPENS.audit)(&path)?;
    append_declared(&service, sample_entry(), &[])?;
    let first = fs::metadata(&path)?.len();
    append_declared(&service, sample_entry(), &[])?;
    drop(service);
    let whole = fs::read(&path)?;
    let kept = usize::try_from(first)? + usize::try_from(CAP)?;
    let cut = whole.get(..kept).ok_or("short log")?;
    fs::write(&path, cut)?;
    let release = (RELEASE_OPENS.audit)(&path)?;
    append_declared(&release, sample_entry(), &[])?;
    drop(release);
    let names = names_of(root.path())?;
    let copies: Vec<&String> = names.iter().filter(|name| name.starts_with("audit-log.torn-")).collect();
    assert_eq!(copies.len(), 1, "{names:?}");
    assert_eq!(names.len(), LOG_AND_COPY, "{names:?}");
    let copy = copies.first().ok_or("no copy")?;
    assert_eq!(fs::read(root.path().join(copy))?, cut.get(usize::try_from(first)?..).ok_or("short cut")?);
    let text = fs::read_to_string(&path)?;
    assert_eq!(text.matches("\"audit.torn_tail\"").count(), 1, "{text}");
    assert_eq!(verify(text.as_bytes(), None)?.records, THREE_RECORDS);
    Ok(())
}


#[test]
fn the_release_open_of_an_absent_log_is_not_found_and_creates_nothing() -> TestResult {
    let root = tempdir()?;
    let refused = (RELEASE_OPENS.audit)(&root.path().join("audit-log")).err().ok_or("a log was made")?;
    assert!(
        matches!(&refused, AuditError::Io(missing) if missing.kind() == ErrorKind::NotFound),
        "{refused:?}"
    );
    assert_eq!(names_of(root.path())?, Vec::<String>::new());
    Ok(())
}
