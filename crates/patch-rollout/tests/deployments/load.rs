use crate::common::{with, EXAMPLE};
use crate::types::{Recorded, TestResult};
use core_audit::error::AuditError;
use core_audit::log::{append, genesis_log};
use core_audit::model::{NewEntry, Outcome};
use core_config::reload::{current_config, reload, ReloadContext, ReloadEngine, ReloadOutcome};
use core_config::types::SharedAuditFn;
use patch_rollout::deploy_file::digest_of;
use patch_rollout::deploy_load::{load_deployments, open_deployments_engine};
use patch_rollout::types::LoadedDeployments;
use std::fs;
use std::io;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tempfile::tempdir;


const FILE: &str = "deployments.yaml";


const GROUP_WRITABLE: u32 = 0o664;


const OVER_BYTES: usize = 65_537;


fn context() -> ReloadContext {
    ReloadContext {
        actor_id: "platform".to_owned(),
        tenant: "acme".to_owned(),
        module: "deployments".to_owned(),
        target: FILE.to_owned(),
        origin: "deployments-reload".to_owned(),
    }
}


fn engine_with_audit(path: &Path) -> (ReloadEngine<LoadedDeployments>, Recorded) {
    let recorded: Recorded = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&recorded);
    let log = genesis_log(io::sink());
    let audit: Box<SharedAuditFn> = Box::new(move |entry: NewEntry| {
        sink.lock().map_err(|_| AuditError::LogPoisoned)?.push(entry.clone());
        append(&log, entry)
    });
    (open_deployments_engine(path.to_path_buf(), audit, context()), recorded)
}


fn outcomes(recorded: &Recorded) -> Result<Vec<Outcome>, io::Error> {
    recorded
        .lock()
        .map(|entries| entries.iter().map(|entry| entry.outcome).collect())
        .map_err(|_| io::Error::other("poisoned"))
}


fn last_parameter(recorded: &Recorded, key: &str) -> Result<String, io::Error> {
    recorded
        .lock()
        .map_err(|_| io::Error::other("poisoned"))?
        .last()
        .and_then(|entry| entry.parameters.get(key).cloned())
        .ok_or_else(|| io::Error::other("no such parameter"))
}


fn loaded_digest(engine: &ReloadEngine<LoadedDeployments>) -> Option<String> {
    current_config(engine).as_ref().as_ref().map(|file| file.file_digest.clone())
}


fn write_in(dir: &Path, text: &str) -> Result<PathBuf, io::Error> {
    let path = dir.join(FILE);
    fs::write(&path, text)?;
    Ok(path)
}


fn load_refusal(path: &Path) -> Result<String, io::Error> {
    load_deployments(path)
        .err()
        .map(|error| error.to_string())
        .ok_or_else(|| io::Error::other("the file was accepted"))
}


#[test]
fn the_file_is_read_through_the_trusted_path_and_a_refusal_never_names_it() -> TestResult {
    let dir = tempdir()?;
    let path = write_in(dir.path(), EXAMPLE)?;
    assert_eq!(load_deployments(&path)?.file_digest, digest_of(EXAMPLE.as_bytes()));
    let link = dir.path().join("link.yaml");
    symlink(&path, &link)?;
    assert!(load_refusal(&link)?.ends_with("symlink"));
    let absent = load_refusal(&dir.path().join("absent.yaml"))?;
    assert!(absent.contains("io: "));
    assert!(!absent.contains("absent.yaml"));
    fs::set_permissions(&path, fs::Permissions::from_mode(GROUP_WRITABLE))?;
    assert!(load_refusal(&path)?.ends_with("mode"));
    let other = tempdir()?;
    assert!(load_refusal(&write_in(other.path(), &"\n".repeat(OVER_BYTES))?)?.ends_with("refused: read: too_large"));
    Ok(())
}


#[test]
fn a_bad_first_file_gives_no_deployments_until_a_good_one_loads() -> TestResult {
    let dir = tempdir()?;
    let path = write_in(dir.path(), &with("name: 7zip", "name: 7Zip")?)?;
    let (engine, recorded) = engine_with_audit(&path);
    assert_eq!(loaded_digest(&engine), None);
    assert_eq!(outcomes(&recorded)?, [Outcome::Denied]);
    assert!(last_parameter(&recorded, "reason")?.ends_with("deployments[1]: bad_name"));
    fs::write(&path, EXAMPLE)?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { .. }));
    assert_eq!(loaded_digest(&engine), Some(digest_of(EXAMPLE.as_bytes())));
    assert_eq!(outcomes(&recorded)?, [Outcome::Denied, Outcome::Success]);
    Ok(())
}


#[test]
fn a_good_first_file_is_loaded_and_audited_at_the_open() -> TestResult {
    let dir = tempdir()?;
    let (engine, recorded) = engine_with_audit(&write_in(dir.path(), EXAMPLE)?);
    assert_eq!(loaded_digest(&engine), Some(digest_of(EXAMPLE.as_bytes())));
    assert_eq!(outcomes(&recorded)?, [Outcome::Success]);
    assert!(last_parameter(&recorded, "diff")?.contains("package=nginx version=1.26.3-3+deb13u1"));
    assert_eq!(reload(&engine), ReloadOutcome::Unchanged);
    Ok(())
}


#[test]
fn a_bad_reload_keeps_the_old_file_and_is_audited_with_its_reason() -> TestResult {
    let dir = tempdir()?;
    let path = write_in(dir.path(), EXAMPLE)?;
    let (engine, recorded) = engine_with_audit(&path);
    fs::write(&path, with("          - PC01", "          - pc01.corp")?)?;
    assert!(matches!(reload(&engine), ReloadOutcome::Refused { reason } if reason.ends_with("deployments[1]: waves[0]: bad_device")));
    assert_eq!(loaded_digest(&engine), Some(digest_of(EXAMPLE.as_bytes())));
    assert_eq!(outcomes(&recorded)?, [Outcome::Success, Outcome::Denied]);
    let target = dir.path().join("target.yaml");
    fs::write(&target, with("          - PC01", "          - PC02")?)?;
    fs::remove_file(&path)?;
    symlink(&target, &path)?;
    assert!(matches!(reload(&engine), ReloadOutcome::Refused { reason } if reason.ends_with("symlink")));
    assert_eq!(loaded_digest(&engine), Some(digest_of(EXAMPLE.as_bytes())));
    Ok(())
}


#[test]
fn a_changed_byte_is_an_audited_reload_and_a_held_snapshot_does_not_move() -> TestResult {
    let dir = tempdir()?;
    let path = write_in(dir.path(), EXAMPLE)?;
    let (engine, _) = engine_with_audit(&path);
    let held = current_config(&engine);
    fs::write(&path, format!("{EXAMPLE}\n"))?;
    assert_eq!(
        reload(&engine),
        ReloadOutcome::Applied {
            keys: vec!["file_digest".to_owned()]
        }
    );
    fs::write(&path, with("package: nginx", "package: apache2")?)?;
    assert_eq!(
        reload(&engine),
        ReloadOutcome::Applied {
            keys: vec!["deployments.nginx-security".to_owned(), "file_digest".to_owned()]
        }
    );
    assert_eq!(
        held.as_ref().as_ref().map(|file| file.file_digest.clone()),
        Some(digest_of(EXAMPLE.as_bytes()))
    );
    Ok(())
}
