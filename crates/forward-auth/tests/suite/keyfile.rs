use crate::types::{Recorded, TestResult};
use core_audit::error::AuditError;
use core_audit::log::{append, genesis_log};
use core_audit::model::NewEntry;
use core_auth::random::os_random;
use core_config::reload::{current_config, reload, ReloadContext, ReloadOutcome};
use core_config::types::SharedAuditFn;
use forward_auth::key::session_settings;
use forward_auth::keyfile::{keys_loader, keys_state, load_session_keys, open_keys_engine, read_session_key};
use forward_auth::session::{mint_cookie, verify_cookie};
use forward_auth::session_error::SessionError;
use forward_auth::types::{KeyFile, KeyFiles, KeyFilesFn, MintRequest};
use secrecy::ExposeSecret;
use std::ffi::OsString;
use std::fs;
use std::io;
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};


const KEY_LEN: usize = 32;


const SHORT_KEY: usize = 31;


const TINY_KEY: usize = 3;


const PAIR: usize = 2;


const FIRST_FILL: u8 = 1;


const SECOND_FILL: u8 = 2;


const THIRD_FILL: u8 = 3;


const FOURTH_FILL: u8 = 4;


const FIFTH_FILL: u8 = 5;


const INVALID_BYTE: u8 = 0xff;


const NOW: u64 = 1_000;


const LIFETIME: u64 = 3_600;


const YEAR: u64 = 31_536_000;


const OWNER_ONLY: u32 = 0o600;


const GROUP_READABLE: u32 = 0o640;


fn write_key(dir: &Path, name: &str, byte: u8, length: usize) -> Result<std::path::PathBuf, io::Error> {
    let path = dir.join(name);
    fs::write(&path, vec![byte; length])?;
    fs::set_permissions(&path, fs::Permissions::from_mode(OWNER_ONLY))?;
    Ok(path)
}


fn fixed(files: KeyFiles) -> Box<KeyFilesFn> {
    Box::new(move || Ok(files.clone()))
}


fn file(id: &str, path: &Path) -> KeyFile {
    KeyFile {
        id: id.to_owned(),
        path: path.to_path_buf(),
    }
}


fn context() -> ReloadContext {
    ReloadContext {
        actor_id: "forward-auth".to_owned(),
        tenant: "none".to_owned(),
        module: "forward-auth".to_owned(),
        target: "keys".to_owned(),
        origin: "keys-reload".to_owned(),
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


fn refusal(files: &KeyFiles) -> Result<String, io::Error> {
    load_session_keys(files)
        .err()
        .map(|error| error.to_string())
        .ok_or_else(|| io::Error::other("accepted"))
}


#[test]
fn two_key_files_are_read_through_the_trusted_path() -> TestResult {
    let dir = tempfile::tempdir()?;
    let current = write_key(dir.path(), "cur.key", FIRST_FILL, KEY_LEN)?;
    let previous = write_key(dir.path(), "old.key", SECOND_FILL, KEY_LEN)?;
    let files = KeyFiles {
        current: file("cur", &current),
        previous: Some(file("old", &previous)),
    };
    let keys = load_session_keys(&files)?;
    assert_eq!(keys.current.id, "cur");
    assert_eq!(keys.current.key.expose_secret(), &[FIRST_FILL; KEY_LEN]);
    assert_eq!(keys.previous.map(|key| key.id), Some("old".to_owned()));
    let alone = KeyFiles {
        current: files.current.clone(),
        previous: None,
    };
    assert!(load_session_keys(&alone)?.previous.is_none());
    assert_eq!(read_session_key(&files.current)?.id, "cur");
    assert!(keys_loader(fixed(files))().is_ok());
    Ok(())
}


#[test]
fn a_bad_key_file_is_refused_with_fixed_text() -> TestResult {
    let dir = tempfile::tempdir()?;
    let good = write_key(dir.path(), "cur.key", FIRST_FILL, KEY_LEN)?;
    let same = write_key(dir.path(), "same.key", FIRST_FILL, KEY_LEN)?;
    let short = write_key(dir.path(), "short.key", THIRD_FILL, SHORT_KEY)?;
    let readable = write_key(dir.path(), "group.key", FOURTH_FILL, KEY_LEN)?;
    fs::set_permissions(&readable, fs::Permissions::from_mode(GROUP_READABLE))?;
    let link = dir.path().join("link.key");
    symlink(&good, &link)?;
    let only = |id: &str, path: &Path| KeyFiles {
        current: file(id, path),
        previous: None,
    };
    assert!(refusal(&only("cur", &short))?.contains("not exactly 32 bytes"));
    assert!(refusal(&only("cur", &readable))?.contains("key file is refused"));
    assert!(refusal(&only("cur", &link))?.contains("key file is refused"));
    assert!(refusal(&only("cur", &dir.path().join("absent.key")))?.contains("key file is refused"));
    let reused = KeyFiles {
        current: file("cur", &good),
        previous: Some(file("old", &same)),
    };
    assert!(refusal(&reused)?.contains("duplicate_key"));
    let bad_previous = KeyFiles {
        current: file("cur", &good),
        previous: Some(file("old", &readable)),
    };
    assert!(refusal(&bad_previous)?.contains("key file is refused"));
    assert!(!refusal(&only("cur", &link))?.contains(dir.path().to_string_lossy().as_ref()));
    Ok(())
}


#[test]
fn the_engine_needs_a_good_first_file_keeps_old_keys_and_shows_labels_only() -> TestResult {
    let dir = tempfile::tempdir()?;
    let current = write_key(dir.path(), "cur.key", FIRST_FILL, KEY_LEN)?;
    let previous = write_key(dir.path(), "old.key", SECOND_FILL, KEY_LEN)?;
    let files = KeyFiles {
        current: file("cur", &current),
        previous: Some(file("old", &previous)),
    };
    let broken = write_key(dir.path(), "broken.key", FIFTH_FILL, TINY_KEY)?;
    let first_bad = KeyFiles {
        current: file("cur", &broken),
        previous: None,
    };
    assert!(open_keys_engine(fixed(first_bad), recording_audit().0, context()).is_err());
    let (audit, recorded) = recording_audit();
    let engine = open_keys_engine(fixed(files), audit, context())?;
    let state = keys_state(&current_config(&engine));
    assert!(state.get("session-key.current").is_some_and(|value| value.starts_with("id=cur;file=")));
    assert!(state.get("session-key.previous").is_some_and(|value| value.starts_with("id=old;file=")));
    assert_eq!(state.len(), PAIR);
    assert_eq!(reload(&engine), ReloadOutcome::Unchanged);
    fs::set_permissions(&previous, fs::Permissions::from_mode(GROUP_READABLE))?;
    assert!(matches!(reload(&engine), ReloadOutcome::Refused { .. }));
    assert_eq!(current_config(&engine).current.id, "cur");
    assert!(current_config(&engine).previous.is_some());
    let entries = recorded.lock().map_err(|_| io::Error::other("poisoned"))?;
    assert_eq!(entries.len(), 1);
    assert!(!format!("{entries:?}").contains(dir.path().to_string_lossy().as_ref()));
    Ok(())
}


#[test]
fn a_key_replaced_in_place_is_applied_and_audited_by_label() -> TestResult {
    let dir = tempfile::tempdir()?;
    let current = write_key(dir.path(), "cur.key", FIRST_FILL, KEY_LEN)?;
    let files = KeyFiles {
        current: file("cur", &current),
        previous: None,
    };
    let (audit, recorded) = recording_audit();
    let engine = open_keys_engine(fixed(files), audit, context())?;
    assert_eq!(reload(&engine), ReloadOutcome::Unchanged);
    fs::write(&current, [SECOND_FILL; KEY_LEN])?;
    let handle = fs::OpenOptions::new().write(true).open(&current)?;
    handle.set_modified(std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(YEAR))?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { .. }));
    assert_eq!(current_config(&engine).current.key.expose_secret(), &[SECOND_FILL; KEY_LEN]);
    assert_eq!(current_config(&engine).current.id, "cur");
    assert_eq!(reload(&engine), ReloadOutcome::Unchanged);
    let entries = recorded.lock().map_err(|_| io::Error::other("poisoned"))?;
    assert_eq!(entries.len(), 1);
    assert!(!format!("{entries:?}").contains(dir.path().to_string_lossy().as_ref()));
    Ok(())
}


#[test]
fn labels_and_paths_are_read_from_the_settings_on_every_reload() -> TestResult {
    let dir = tempfile::tempdir()?;
    let first = write_key(dir.path(), "a.key", FIRST_FILL, KEY_LEN)?;
    let second = write_key(dir.path(), "b.key", SECOND_FILL, KEY_LEN)?;
    let settings = Arc::new(Mutex::new(KeyFiles {
        current: file("cur", &first),
        previous: None,
    }));
    let shared = Arc::clone(&settings);
    let source: Box<KeyFilesFn> = Box::new(move || {
        shared
            .lock()
            .map(|files| files.clone())
            .map_err(|_| core_config::strict::refuse("forward-auth-keys", "poisoned".to_owned()))
    });
    let engine = open_keys_engine(source, recording_audit().0, context())?;
    assert_eq!(current_config(&engine).current.key.expose_secret(), &[FIRST_FILL; KEY_LEN]);
    *settings.lock().map_err(|_| io::Error::other("poisoned"))? = KeyFiles {
        current: file("next", &second),
        previous: Some(file("cur", &first)),
    };
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { .. }));
    let keys = current_config(&engine);
    assert_eq!(keys.current.id, "next");
    assert_eq!(keys.current.key.expose_secret(), &[SECOND_FILL; KEY_LEN]);
    assert_eq!(keys.previous.as_ref().map(|key| key.id.as_str()), Some("cur"));
    Ok(())
}


#[test]
fn a_path_that_is_not_utf8_is_refused_by_name() -> TestResult {
    let dir = tempfile::tempdir()?;
    let mut name = dir.path().as_os_str().to_owned().into_vec();
    name.extend_from_slice(b"/");
    name.push(INVALID_BYTE);
    let path = PathBuf::from(OsString::from_vec(name));
    fs::write(&path, [FIRST_FILL; KEY_LEN])?;
    fs::set_permissions(&path, fs::Permissions::from_mode(OWNER_ONLY))?;
    let files = KeyFiles {
        current: file("cur", &path),
        previous: None,
    };
    assert!(refusal(&files)?.contains("path is not UTF-8"));
    Ok(())
}


#[test]
fn a_key_replaced_in_place_with_the_old_size_and_mtime_is_still_applied() -> TestResult {
    let dir = tempfile::tempdir()?;
    let current = write_key(dir.path(), "cur.key", FIRST_FILL, KEY_LEN)?;
    let files = KeyFiles {
        current: file("cur", &current),
        previous: None,
    };
    let engine = open_keys_engine(fixed(files), recording_audit().0, context())?;
    let settings = session_settings(LIFETIME)?;
    let request = MintRequest {
        subject: "user-1",
        groups: &[],
        host: "app.example.org",
        sign_in_end: None,
    };
    let old_cookie = mint_cookie(&current_config(&engine), &settings, &request, &|| NOW, os_random)?.value;
    let old_mtime = fs::metadata(&current)?.modified()?;
    fs::write(&current, [SECOND_FILL; KEY_LEN])?;
    fs::OpenOptions::new().write(true).open(&current)?.set_modified(old_mtime)?;
    assert_eq!(fs::metadata(&current)?.modified()?, old_mtime);
    assert_eq!(fs::metadata(&current)?.len(), KEY_LEN as u64);
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { .. }));
    let keys = current_config(&engine);
    assert_eq!(
        verify_cookie(&keys, &settings, "app.example.org", &old_cookie, &|| NOW),
        Err(SessionError::BadSignature)
    );
    let new_cookie = mint_cookie(&keys, &settings, &request, &|| NOW, os_random)?.value;
    assert!(verify_cookie(&keys, &settings, "app.example.org", &new_cookie, &|| NOW).is_ok());
    Ok(())
}
