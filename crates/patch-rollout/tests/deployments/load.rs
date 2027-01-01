use crate::common::{deployment_of, entry, file_of, wave_of, with, EXAMPLE};
use crate::types::{Recorded, TestResult};
use core_audit::error::AuditError;
use core_audit::log::{append, genesis_log};
use core_audit::model::{NewEntry, Outcome};
use core_config::error::ConfigError;
use core_config::reload::{current_config, reload, ReloadContext, ReloadEngine, ReloadOutcome};
use core_config::trusted_file::TrustedFileError;
use core_config::types::SharedAuditFn;
use patch_rollout::deploy_file::{digest_of, file_key, parse_deployments};
use patch_rollout::deploy_load::{load_at_start, load_deployments, open_deployments_engine, read_refusal};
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


const WIDE_WAVE: usize = 256;


const WIDE_REST: usize = 44;


const NEW_ENTRY: &str = "entry_sha256=";


const CUT: &str = "[diff truncated, ";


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
        let sealed = append(&log, entry)?;
        sink.lock().map_err(|_| AuditError::LogPoisoned)?.push(sealed.clone());
        Ok(sealed)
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
    let first = digest_of(EXAMPLE.as_bytes());
    let spaced = digest_of(format!("{EXAMPLE}\n").as_bytes());
    fs::write(&path, format!("{EXAMPLE}\n"))?;
    assert_eq!(
        reload(&engine),
        ReloadOutcome::Applied {
            keys: vec![file_key(&spaced), file_key(&first)]
        }
    );
    let apache = with("package: nginx", "package: apache2")?;
    fs::write(&path, &apache)?;
    assert_eq!(
        reload(&engine),
        ReloadOutcome::Applied {
            keys: vec![
                file_key(&digest_of(apache.as_bytes())),
                "deployments.nginx-security".to_owned(),
                file_key(&spaced)
            ]
        }
    );
    assert_eq!(
        held.as_ref().as_ref().map(|file| file.file_digest.clone()),
        Some(digest_of(EXAMPLE.as_bytes()))
    );
    Ok(())
}


fn first_entry_digest(text: &str) -> Result<String, Box<dyn std::error::Error>> {
    Ok(entry(&parse_deployments(text.as_bytes())?, 0)?.entry_digest.clone())
}


fn wide_file(package: &str, version: &str) -> String {
    let waves = [
        wave_of("workstation-of-the-first-floor-", WIDE_WAVE),
        wave_of("workstation-of-the-other-floor-", WIDE_REST),
    ];
    file_of(&[deployment_of("a", &waves)])
        .replace("package: nginx", &format!("package: {package}"))
        .replace("version: 1.2.3", &format!("version: {version}"))
}


#[test]
fn the_sealed_record_of_a_first_load_says_what_will_be_installed() -> TestResult {
    let dir = tempdir()?;
    let (_, recorded) = engine_with_audit(&write_in(dir.path(), EXAMPLE)?);
    let diff = last_parameter(&recorded, "diff")?;
    assert!(diff.starts_with(&format!("--- a/{}\n", file_key(&digest_of(EXAMPLE.as_bytes())))));
    assert!(diff.contains(&format!(
        "+{NEW_ENTRY}{} manager=apt package=nginx version=1.26.3-3+deb13u1 service=nginx.service settle_seconds=30 stop_after_failures=1\n\
         +waves:\n+devices=pilot-1,pilot-2 soak_seconds=3600\n+devices=srv-1,srv-2,srv-3 soak_seconds=0\n",
        first_entry_digest(EXAMPLE)?
    )));
    assert!(diff.contains("+devices=PC01 soak_seconds=0\n"));
    assert!(diff.contains("+acme\n"));
    assert!(!diff.contains("REDACTED"), "{diff}");
    Ok(())
}


#[test]
fn the_sealed_record_of_a_reload_says_the_old_and_the_new_install() -> TestResult {
    let dir = tempdir()?;
    let path = write_in(dir.path(), EXAMPLE)?;
    let (engine, recorded) = engine_with_audit(&path);
    let edited = with("package: nginx\n    version: 1.26.3-3+deb13u1", "package: apache2\n    version: 2.4.65-2")?.replace("pilot-2", "pilot-3");
    fs::write(&path, &edited)?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { .. }));
    let key = file_key(&digest_of(edited.as_bytes()));
    let old_key = file_key(&digest_of(EXAMPLE.as_bytes()));
    let expected = format!(
        "--- a/{key}\n+++ b/{key}\n@@ -0,0 +1 @@\n+loaded\n\
         --- a/deployments.nginx-security\n+++ b/deployments.nginx-security\n@@ -1,4 +1,4 @@\n\
         -{NEW_ENTRY}{} manager=apt package=nginx version=1.26.3-3+deb13u1 service=nginx.service settle_seconds=30 stop_after_failures=1\n\
         +{NEW_ENTRY}{} manager=apt package=apache2 version=2.4.65-2 service=nginx.service settle_seconds=30 stop_after_failures=1\n \
         waves:\n-devices=pilot-1,pilot-2 soak_seconds=3600\n+devices=pilot-1,pilot-3 soak_seconds=3600\n \
         devices=srv-1,srv-2,srv-3 soak_seconds=0\n\
         --- a/{old_key}\n+++ b/{old_key}\n@@ -1 +0,0 @@\n-loaded\n",
        first_entry_digest(EXAMPLE)?,
        first_entry_digest(&edited)?
    );
    assert_eq!(last_parameter(&recorded, "diff")?, expected);
    Ok(())
}


#[test]
fn a_cut_of_300_devices_is_visible_and_hides_neither_a_digest_nor_the_install() -> TestResult {
    let dir = tempdir()?;
    let first = wide_file("nginx", "1.2.3");
    let path = write_in(dir.path(), &first)?;
    let (engine, recorded) = engine_with_audit(&path);
    let shown = |text: &str, install: &str| -> TestResult {
        let diff = last_parameter(&recorded, "diff")?;
        assert!(diff.starts_with(&format!("--- a/{}\n", file_key(&digest_of(text.as_bytes())))));
        assert!(diff.contains(&format!("+{NEW_ENTRY}{} manager=apt {install} service=- ", first_entry_digest(text)?)));
        assert!(diff.contains("devices=workstation-of-the-first-floor-0,"));
        assert!(diff.contains(CUT));
        assert!(diff.ends_with(" characters omitted]"));
        assert!(!diff.contains("REDACTED"));
        Ok(())
    };
    shown(&first, "package=nginx version=1.2.3")?;
    let second = wide_file("backdoor", "6.6.6")
        .replace("first-floor-0\n", "first-floor-0\n          - added\n")
        .replace(&format!("          - workstation-of-the-first-floor-{}\n", WIDE_WAVE - 1), "");
    fs::write(&path, &second)?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { .. }));
    shown(&second, "package=backdoor version=6.6.6")?;
    Ok(())
}


#[test]
fn a_wide_new_deployment_never_cuts_the_file_digest() -> TestResult {
    let dir = tempdir()?;
    let path = write_in(dir.path(), EXAMPLE)?;
    let (engine, recorded) = engine_with_audit(&path);
    let wide = [wave_of("workstation-of-the-first-floor-", WIDE_WAVE)];
    let grown = format!("{EXAMPLE}{}", deployment_of("a", &wide));
    fs::write(&path, &grown)?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { .. }));
    let diff = last_parameter(&recorded, "diff")?;
    assert!(diff.contains(CUT));
    assert!(diff.starts_with(&format!("--- a/{}\n", file_key(&digest_of(grown.as_bytes())))));
    Ok(())
}


#[test]
fn a_name_read_as_a_secret_loses_its_own_line_and_nothing_else() -> TestResult {
    let dir = tempdir()?;
    let text = with("package: nginx", "package: token")?
        .replace("name: nginx-security", "name: basic")
        .replace("srv-3", "ws-digest");
    let (_, recorded) = engine_with_audit(&write_in(dir.path(), &text)?);
    let diff = last_parameter(&recorded, "diff")?;
    assert!(diff.starts_with(&format!("--- a/{}\n", file_key(&digest_of(text.as_bytes())))));
    assert!(diff.contains(&format!(
        "+{NEW_ENTRY}{} manager=apt package=token [REDACTED]\n+waves:\n\
         +devices=pilot-1,pilot-2 soak_seconds=3600\n+devices=srv-1,srv-2,ws-digest [REDACTED]\n--- a/tenant\n",
        first_entry_digest(&text)?
    )));
    assert!(diff.contains(" package=7zip.7zip version=24.09 "));
    Ok(())
}


#[test]
fn a_name_read_as_a_private_key_never_erases_the_file_digest() -> TestResult {
    let dir = tempdir()?;
    let text = with("name: 7zip", "name: a-----begin")?;
    let (_, recorded) = engine_with_audit(&write_in(dir.path(), &text)?);
    let diff = last_parameter(&recorded, "diff")?;
    assert!(diff.starts_with(&format!("--- a/{}\n", file_key(&digest_of(text.as_bytes())))));
    assert!(diff.ends_with("--- a/deployments.a[REDACTED]"));
    Ok(())
}


#[test]
fn a_file_absent_at_the_start_is_no_refusal_and_loads_once_it_is_there() -> TestResult {
    let dir = tempdir()?;
    let (engine, recorded) = engine_with_audit(&dir.path().join(FILE));
    assert_eq!(load_at_start(&engine), None);
    assert_eq!(loaded_digest(&engine), None);
    assert_eq!(outcomes(&recorded)?, []);
    write_in(dir.path(), EXAMPLE)?;
    assert!(matches!(load_at_start(&engine), Some(ReloadOutcome::Applied { .. })));
    assert_eq!(loaded_digest(&engine), Some(digest_of(EXAMPLE.as_bytes())));
    assert_eq!(outcomes(&recorded)?, [Outcome::Success]);
    Ok(())
}


#[test]
fn a_file_removed_after_a_load_is_refused_at_the_start_and_at_a_reload() -> TestResult {
    let dir = tempdir()?;
    let path = write_in(dir.path(), EXAMPLE)?;
    let (engine, recorded) = engine_with_audit(&path);
    fs::remove_file(&path)?;
    assert!(matches!(load_at_start(&engine), Some(ReloadOutcome::Refused { .. })));
    assert!(matches!(reload(&engine), ReloadOutcome::Refused { .. }));
    assert_eq!(loaded_digest(&engine), Some(digest_of(EXAMPLE.as_bytes())));
    assert_eq!(outcomes(&recorded)?, [Outcome::Success, Outcome::Denied, Outcome::Denied]);
    assert!(!last_parameter(&recorded, "reason")?.contains(FILE));
    Ok(())
}


#[test]
fn a_reload_after_the_start_still_refuses_a_file_that_never_was() -> TestResult {
    let dir = tempdir()?;
    let (engine, recorded) = engine_with_audit(&dir.path().join(FILE));
    assert!(matches!(reload(&engine), ReloadOutcome::Refused { .. }));
    assert_eq!(outcomes(&recorded)?, [Outcome::Denied]);
    Ok(())
}


#[test]
fn everything_but_an_absent_file_is_refused_and_audited_at_the_start() -> TestResult {
    let dir = tempdir()?;
    let at = |name: &str| dir.path().join(name);
    fs::write(at("bad"), "tenant: acme\n")?;
    fs::write(at("open"), EXAMPLE)?;
    fs::set_permissions(at("open"), fs::Permissions::from_mode(GROUP_WRITABLE))?;
    fs::create_dir(at("folder"))?;
    symlink(at("nowhere"), at("link"))?;
    for name in ["bad", "open", "folder", "link", "no-parent/deployments.yaml", "bad/deployments.yaml"] {
        let (engine, recorded) = engine_with_audit(&at(name));
        assert!(matches!(load_at_start(&engine), Some(ReloadOutcome::Refused { .. })), "{name}");
        assert_eq!(loaded_digest(&engine), None, "{name}");
        assert_eq!(outcomes(&recorded)?, [Outcome::Denied, Outcome::Denied], "{name}");
    }
    Ok(())
}


#[test]
fn a_file_that_cannot_be_opened_is_a_refusal_at_the_start_never_an_absent_one() -> TestResult {
    let denied = || io::Error::from(io::ErrorKind::PermissionDenied);
    let refusal = read_refusal(TrustedFileError::Io(denied()));
    assert!(
        matches!(&refusal, ConfigError::WatchedFile { reason, .. } if reason.starts_with("read: io: ")),
        "{refusal}"
    );
    let absent = read_refusal(TrustedFileError::Io(io::Error::from(io::ErrorKind::NotFound)));
    assert!(
        matches!(&absent, ConfigError::Io { source, .. } if source.kind() == io::ErrorKind::NotFound),
        "{absent}"
    );
    let dir = tempdir()?;
    let (opened, recorded) = engine_with_audit(&dir.path().join(FILE));
    let engine = ReloadEngine {
        loader: Box::new(move || {
            Err(ConfigError::Io {
                file: "deployments".to_owned(),
                source: denied(),
            })
        }),
        ..opened
    };
    assert!(matches!(load_at_start(&engine), Some(ReloadOutcome::Refused { .. })));
    assert_eq!(outcomes(&recorded)?, [Outcome::Denied]);
    Ok(())
}
