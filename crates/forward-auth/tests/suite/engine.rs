use crate::common::{base, file, service};
use crate::types::{Recorded, TestResult};
use core_audit::error::AuditError;
use core_audit::log::{append, genesis_log};
use core_audit::model::{NewEntry, Outcome};
use core_config::reload::{current_config, reload, ReloadContext, ReloadOutcome};
use core_config::trusted_dir::TrustedDirError;
use core_config::trusted_file::TrustedFileError;
use core_config::types::SharedAuditFn;
use forward_auth::decide::decide;
use forward_auth::limits::MAX_FILE_BYTES;
use forward_auth::load::{load_rights, open_rights_engine, read_reason};
use forward_auth::types::{Decision, Reason};
use std::fs;
use std::io;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};


const FILE: &str = "rights.yaml";


const WORLD_WRITABLE: u32 = 0o666;


const BASE_SERVICES: usize = 3;


const NOT_UTF8: [u8; 2] = [0xff, 0xfe];


const MARKER: &str = "zq7marker";


fn context() -> ReloadContext {
    ReloadContext {
        actor_id: "forward-auth".to_owned(),
        tenant: "none".to_owned(),
        module: "forward-auth".to_owned(),
        target: FILE.to_owned(),
        origin: "rights-reload".to_owned(),
    }
}


fn recording_audit() -> (Box<SharedAuditFn>, Recorded) {
    let recorded: Recorded = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&recorded);
    let log = genesis_log(io::sink());
    let audit = move |entry: NewEntry| {
        sink.lock().map_err(|_| AuditError::LogPoisoned)?.push(entry.clone());
        append(&log, entry)
    };
    (Box::new(audit), recorded)
}


fn recorded_entries(recorded: &Recorded) -> Result<Vec<NewEntry>, io::Error> {
    recorded.lock().map(|guard| guard.clone()).map_err(|_| io::Error::other("poisoned"))
}


fn write_in(dir: &Path, bytes: &[u8]) -> Result<PathBuf, io::Error> {
    let path = dir.join(FILE);
    fs::write(&path, bytes)?;
    Ok(path)
}


fn load_refusal(path: &Path) -> Result<String, io::Error> {
    load_rights(path)
        .err()
        .map(|error| error.to_string())
        .ok_or_else(|| io::Error::other("the file was accepted"))
}


fn allowed(rights: &forward_auth::types::Rights, groups: &[&str]) -> bool {
    let owned: Vec<String> = groups.iter().map(|group| (*group).to_owned()).collect();
    matches!(decide(rights, "wiki.example.org", "/", &owned), Decision::Allow { .. })
}


#[test]
fn a_file_is_read_through_the_trusted_path_and_each_refusal_has_fixed_text() -> TestResult {
    let dir = tempfile::tempdir()?;
    let path = write_in(dir.path(), base().as_bytes())?;
    assert_eq!(load_rights(&path)?.services.len(), BASE_SERVICES);
    assert!(load_refusal(&dir.path().join("absent.yaml"))?.contains("cannot be read"));
    assert!(load_refusal(&dir.path().join("absent").join(FILE))?.contains("directory is refused"));
    let subdirectory = dir.path().join("sub.yaml");
    fs::create_dir(&subdirectory)?;
    assert!(load_refusal(&subdirectory)?.contains("not a regular file"));
    let link = dir.path().join("link.yaml");
    symlink(&path, &link)?;
    assert!(load_refusal(&link)?.contains("symlink"));
    let second = dir.path().join("second.yaml");
    fs::hard_link(&path, &second)?;
    assert!(load_refusal(&path)?.contains("more than one link"));
    fs::remove_file(&second)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(WORLD_WRITABLE))?;
    assert!(load_refusal(&path)?.contains("writable by group or others"));
    let other = tempfile::tempdir()?;
    assert!(load_refusal(&write_in(other.path(), &NOT_UTF8)?)?.contains("not valid UTF-8"));
    Ok(())
}


#[test]
fn a_file_over_the_cap_is_refused_by_the_read_itself() -> TestResult {
    let dir = tempfile::tempdir()?;
    let over = vec![b'a'; usize::try_from(MAX_FILE_BYTES)? + 1];
    let shown = load_refusal(&write_in(dir.path(), &over)?)?;
    assert!(shown.contains("too_large"), "{shown}");
    Ok(())
}


#[test]
fn owner_directory_and_io_reasons_are_fixed_text() -> TestResult {
    assert!(read_reason(&TrustedFileError::Owner).contains("not owned by root"));
    assert_eq!(
        read_reason(&TrustedFileError::Directory(TrustedDirError::Refused("/secret/path"))),
        "the directory is refused"
    );
    assert!(!read_reason(&TrustedFileError::Io(io::Error::other(MARKER))).contains(MARKER));
    Ok(())
}


#[test]
fn a_bad_first_file_gives_no_engine_and_a_bad_reload_keeps_the_old_rights() -> TestResult {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join(FILE);
    fs::write(&path, "services:\n")?;
    assert!(open_rights_engine(path.clone(), recording_audit().0, context()).is_err());
    assert!(open_rights_engine(dir.path().join("absent.yaml"), recording_audit().0, context()).is_err());
    fs::write(&path, base())?;
    let (audit, recorded) = recording_audit();
    let engine = open_rights_engine(path.clone(), audit, context())?;
    assert!(allowed(&current_config(&engine), &["staff"]));
    fs::write(&path, base().replace("- staff", "- bad group"))?;
    let outcome = reload(&engine);
    assert!(
        matches!(&outcome, ReloadOutcome::Refused { reason } if reason.contains("bad_group")),
        "{outcome:?}"
    );
    assert!(allowed(&current_config(&engine), &["staff"]));
    let entries = recorded_entries(&recorded)?;
    assert_eq!(entries.len(), 1);
    assert!(entries.iter().all(|entry| entry.outcome == Outcome::Denied));
    Ok(())
}


#[test]
fn a_changed_group_is_an_audited_applied_reload_and_takes_effect_at_once() -> TestResult {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join(FILE);
    fs::write(&path, base())?;
    let (audit, recorded) = recording_audit();
    let engine = open_rights_engine(path.clone(), audit, context())?;
    fs::write(&path, file(&[service("wiki", &["wiki.example.org"], &[], &["family"])]))?;
    let outcome = reload(&engine);
    assert!(
        matches!(&outcome, ReloadOutcome::Applied { keys } if keys.iter().any(|key| key == "services.wiki")),
        "{outcome:?}"
    );
    let now = current_config(&engine);
    assert!(allowed(&now, &["family"]));
    assert!(!allowed(&now, &["staff"]));
    assert_eq!(
        decide(&now, "api.example.org", "/api", &["dev".to_owned()]),
        Decision::Deny(Reason::NoService)
    );
    assert_eq!(reload(&engine), ReloadOutcome::Unchanged);
    let entries = recorded_entries(&recorded)?;
    assert_eq!(entries.len(), 1);
    assert!(entries.iter().all(|entry| entry.outcome == Outcome::Success
        && entry
            .parameters
            .get("changed_settings")
            .is_some_and(|text| text.contains("services.wiki"))));
    Ok(())
}


#[test]
fn a_file_replaced_by_a_symlink_is_refused_and_the_old_rights_stay() -> TestResult {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join(FILE);
    fs::write(&path, base())?;
    let target = dir.path().join("elsewhere.yaml");
    fs::write(&target, file(&[service("wiki", &["wiki.example.org"], &[], &["everyone"])]))?;
    let (audit, _) = recording_audit();
    let engine = open_rights_engine(path.clone(), audit, context())?;
    fs::remove_file(&path)?;
    symlink(&target, &path)?;
    let outcome = reload(&engine);
    assert!(
        matches!(&outcome, ReloadOutcome::Refused { reason } if reason.contains("symlink")),
        "{outcome:?}"
    );
    assert!(allowed(&current_config(&engine), &["staff"]));
    assert!(!allowed(&current_config(&engine), &["everyone"]));
    Ok(())
}
