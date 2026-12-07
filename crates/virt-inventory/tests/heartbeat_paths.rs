#![cfg(unix)]


#[path = "common/types.rs"]
mod types;


use core_audit::log::{append_declared, open_file_log};
use core_config::heartbeat::HeartbeatError;
use core_config::reload::{current_config, reload, ReloadOutcome, RELOAD_DECLARED_KEYS};
use std::fs;
use std::os::unix::fs::{symlink, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tempfile::{tempdir, TempDir};
use types::TestResult;
use virt_inventory::heartbeat::{check_path, remove_stale_heartbeat};
use virt_inventory::limits::Limits;
use virt_inventory::model::Live;
use virt_inventory::service::{load_live, open_live_engine, ServiceSettings};
use virt_inventory::settings::FetchSettings;


const OWNER_ONLY: u32 = 0o600;


const LONG: usize = 5_000;


const INTERVAL_SECONDS: u64 = 60;


const TIMEOUT_MS: u64 = 5000;


fn paths_in(root: &Path) -> (ServiceSettings, FetchSettings) {
    let service = ServiceSettings {
        fetch_settings: root.join("fetch/fetch.yaml"),
        pg_settings: root.join("pg/pg.yaml"),
        audit_file: root.join("audit/audit.log"),
        interval_seconds: INTERVAL_SECONDS,
        max_assets: 1,
        max_child_rows: 1,
        heartbeat_file: None,
    };
    let fetch = FetchSettings {
        api_url: "https://localhost:8006".to_owned(),
        ca_file: root.join("ca/ca.pem"),
        token_file: root.join("tok/token"),
        tenant: "acme".to_owned(),
        cluster: "pve-1".to_owned(),
        timeout_ms: TIMEOUT_MS,
        limits: Limits::default(),
    };
    (service, fetch)
}


fn verdict_of(root: &Path, heartbeat: &Path) -> Result<(), &'static str> {
    let (service, fetch) = paths_in(root);
    check_path(heartbeat, &root.join("svc/service.yaml"), &service, &fetch)
}


#[test]
fn a_path_apart_from_every_protected_file_and_directory_is_accepted() -> TestResult {
    let root = Path::new("/srv/virt");
    assert_eq!(verdict_of(root, &root.join("hb/beat")), Ok(()));
    Ok(())
}


#[test]
fn the_service_file_alone_refuses_the_heartbeat() -> TestResult {
    let root = Path::new("/srv/virt");
    assert!(verdict_of(root, &root.join("svc/service.yaml")).is_err());
    Ok(())
}


#[test]
fn the_fetch_file_alone_refuses_the_heartbeat() -> TestResult {
    let root = Path::new("/srv/virt");
    assert!(verdict_of(root, &root.join("fetch/fetch.yaml")).is_err());
    Ok(())
}


#[test]
fn the_pg_settings_alone_refuse_the_heartbeat() -> TestResult {
    let root = Path::new("/srv/virt");
    assert!(verdict_of(root, &root.join("pg/pg.yaml")).is_err());
    Ok(())
}


#[test]
fn the_audit_file_alone_refuses_the_heartbeat() -> TestResult {
    let root = Path::new("/srv/virt");
    assert!(verdict_of(root, &root.join("audit/audit.log")).is_err());
    Ok(())
}


#[test]
fn the_token_directory_alone_refuses_the_heartbeat_at_it_and_below_it() -> TestResult {
    let root = Path::new("/srv/virt");
    assert!(verdict_of(root, &root.join("tok/token")).is_err());
    assert!(verdict_of(root, &root.join("tok/beat")).is_err());
    assert!(verdict_of(root, &root.join("tok/deeper/beat")).is_err());
    assert!(verdict_of(root, &root.join("tok")).is_err());
    Ok(())
}


#[test]
fn the_ca_directory_alone_refuses_the_heartbeat_at_it_and_below_it() -> TestResult {
    let root = Path::new("/srv/virt");
    assert!(verdict_of(root, &root.join("ca/ca.pem")).is_err());
    assert!(verdict_of(root, &root.join("ca/beat")).is_err());
    assert!(verdict_of(root, &root.join("ca/deeper/beat")).is_err());
    assert!(verdict_of(root, &root.join("ca")).is_err());
    Ok(())
}


#[test]
fn a_relative_a_parent_component_and_a_too_long_path_are_refused() -> TestResult {
    let root = Path::new("/srv/virt");
    assert!(verdict_of(root, Path::new("hb/beat")).is_err());
    assert!(verdict_of(root, &root.join("hb/../tok/beat")).is_err());
    assert!(verdict_of(root, &root.join("x".repeat(LONG))).is_err());
    Ok(())
}


fn verdict_with(token: &str, ca: &str, heartbeat: &Path) -> Result<(), &'static str> {
    let root = Path::new("/srv/virt");
    let (service, mut fetch) = paths_in(root);
    fetch.token_file = PathBuf::from(token);
    fetch.ca_file = PathBuf::from(ca);
    check_path(heartbeat, &root.join("svc/service.yaml"), &service, &fetch)
}


#[test]
fn a_relative_token_file_is_resolved_and_its_directory_guarded() -> TestResult {
    let here = std::env::current_dir()?;
    assert!(verdict_with("token", "/srv/virt/ca/ca.pem", &here.join("beat")).is_err());
    assert!(verdict_with("token", "/srv/virt/ca/ca.pem", &here.join("token")).is_err());
    assert_eq!(verdict_with("token", "/srv/virt/ca/ca.pem", Path::new("/srv/virt/hb/beat")), Ok(()));
    Ok(())
}


#[test]
fn a_relative_ca_file_is_resolved_and_its_directory_guarded() -> TestResult {
    let here = std::env::current_dir()?;
    assert!(verdict_with("/srv/virt/tok/token", "ca.pem", &here.join("beat")).is_err());
    assert!(verdict_with("/srv/virt/tok/token", "ca.pem", &here.join("ca.pem")).is_err());
    assert_eq!(verdict_with("/srv/virt/tok/token", "ca.pem", Path::new("/srv/virt/hb/beat")), Ok(()));
    Ok(())
}


#[test]
fn a_token_file_at_the_root_is_refused_by_equality_alone() -> TestResult {
    assert!(verdict_with("/", "/srv/virt/ca/ca.pem", Path::new("/")).is_err());
    assert_eq!(verdict_with("/", "/srv/virt/ca/ca.pem", Path::new("/srv/virt/hb/beat")), Ok(()));
    Ok(())
}


#[test]
fn a_ca_file_at_the_root_is_refused_by_equality_alone() -> TestResult {
    assert!(verdict_with("/srv/virt/tok/token", "/", Path::new("/")).is_err());
    assert_eq!(verdict_with("/srv/virt/tok/token", "/", Path::new("/srv/virt/hb/beat")), Ok(()));
    Ok(())
}


#[test]
fn a_token_or_ca_file_with_a_parent_component_or_empty_is_refused() -> TestResult {
    let beat = Path::new("/srv/virt/hb/beat");
    assert!(verdict_with("/srv/virt/hb/../tok/token", "/srv/virt/ca/ca.pem", beat).is_err());
    assert!(verdict_with("/srv/virt/tok/token", "/srv/virt/hb/../ca/ca.pem", beat).is_err());
    assert!(verdict_with("", "/srv/virt/ca/ca.pem", beat).is_err());
    assert!(verdict_with("/srv/virt/tok/token", "", beat).is_err());
    Ok(())
}


struct Files {
    _dir: TempDir,
    beat: PathBuf,
    live: Live,
    service_file: PathBuf,
}


fn private(path: &Path) -> TestResult {
    fs::create_dir_all(path.parent().ok_or("no parent")?)?;
    fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(OWNER_ONLY)
        .open(path)?;
    Ok(())
}


fn files() -> Result<Files, Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let root = dir.path();
    let (mut service, fetch) = paths_in(root);
    let service_file = root.join("svc/service.yaml");
    let beat = root.join("hb/beat");
    service.heartbeat_file = Some(beat.clone());
    [
        &service_file,
        &service.fetch_settings,
        &service.pg_settings,
        &service.audit_file,
        &fetch.ca_file,
        &fetch.token_file,
    ]
    .into_iter()
    .try_for_each(|path| private(path))?;
    fs::create_dir_all(root.join("hb"))?;
    Ok(Files {
        _dir: dir,
        beat,
        live: Live {
            limits: virt_inventory::service::limits_of(&service),
            service,
            fetch,
        },
        service_file,
    })
}


fn linked_to(pick: fn(&Files) -> PathBuf) -> TestResult {
    let found = files()?;
    let target = pick(&found);
    fs::hard_link(&target, &found.beat)?;
    assert_eq!(remove_stale_heartbeat(&found.live, &found.service_file), Err(HeartbeatError::Shared));
    assert!(fs::symlink_metadata(&found.beat).is_ok());
    assert!(fs::symlink_metadata(&target).is_ok());
    Ok(())
}


#[test]
fn a_heartbeat_hard_linked_to_the_service_file_is_refused_and_kept() -> TestResult {
    linked_to(|found| found.service_file.clone())
}


#[test]
fn a_heartbeat_hard_linked_to_the_fetch_file_is_refused_and_kept() -> TestResult {
    linked_to(|found| found.live.service.fetch_settings.clone())
}


#[test]
fn a_heartbeat_hard_linked_to_the_pg_settings_is_refused_and_kept() -> TestResult {
    linked_to(|found| found.live.service.pg_settings.clone())
}


#[test]
fn a_heartbeat_hard_linked_to_the_audit_file_is_refused_and_kept() -> TestResult {
    linked_to(|found| found.live.service.audit_file.clone())
}


#[test]
fn a_heartbeat_hard_linked_to_the_ca_file_is_refused_and_kept() -> TestResult {
    linked_to(|found| found.live.fetch.ca_file.clone())
}


#[test]
fn a_heartbeat_hard_linked_to_the_token_file_is_refused_and_kept() -> TestResult {
    linked_to(|found| found.live.fetch.token_file.clone())
}


#[test]
fn a_stale_empty_heartbeat_is_removed_and_no_heartbeat_removes_nothing() -> TestResult {
    let mut found = files()?;
    private(&found.beat)?;
    assert_eq!(remove_stale_heartbeat(&found.live, &found.service_file), Ok(()));
    assert!(fs::symlink_metadata(&found.beat).is_err());
    assert_eq!(remove_stale_heartbeat(&found.live, &found.service_file), Ok(()));
    private(&found.beat)?;
    found.live.service.heartbeat_file = None;
    assert_eq!(remove_stale_heartbeat(&found.live, &found.service_file), Ok(()));
    assert!(fs::symlink_metadata(&found.beat).is_ok());
    Ok(())
}


struct Site {
    settings_file: PathBuf,
}


fn site_with(extra: &str, beat_dir: &Path) -> Result<(TempDir, Site), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let root = dir.path();
    fs::write(
        root.join("fetch.yaml"),
        format!(
            "api_url: https://localhost:8006\nca_file: {}\ntoken_file: {}\ntenant: acme\ncluster: pve-1\ntimeout_ms: 5000\n",
            root.join("ca.pem").display(),
            root.join("token").display()
        ),
    )?;
    let settings_file = root.join("service.yaml");
    fs::write(
        &settings_file,
        format!(
            "fetch_settings: {}\npg_settings: {}\naudit_file: {}\ninterval_seconds: 60\n{}",
            root.join("fetch.yaml").display(),
            root.join("pg.yaml").display(),
            root.join("audit.log").display(),
            extra.replace("BEAT", &beat_dir.join("beat").display().to_string())
        ),
    )?;
    Ok((dir, Site { settings_file }))
}


#[test]
fn a_service_file_with_a_heartbeat_inside_the_token_directory_is_refused_by_name() -> TestResult {
    let beats = tempdir()?;
    let (_kept, accepted) = site_with("heartbeat_file: BEAT\n", beats.path())?;
    assert!(load_live(&accepted.settings_file).is_ok());
    let (dir, site) = site_with("", beats.path())?;
    fs::write(
        &site.settings_file,
        format!(
            "{}heartbeat_file: {}\n",
            fs::read_to_string(&site.settings_file)?,
            dir.path().join("beat").display()
        ),
    )?;
    let text = load_live(&site.settings_file).err().map(|error| error.to_string()).ok_or("accepted")?;
    assert!(text.contains("heartbeat_file"), "{text}");
    Ok(())
}


#[test]
fn a_token_symlink_is_never_unlinked_as_a_heartbeat_and_the_start_is_refused() -> TestResult {
    let beats = tempdir()?;
    let (dir, site) = site_with("", beats.path())?;
    let projected = dir.path().join("projected-token");
    private(&projected)?;
    symlink(&projected, dir.path().join("token"))?;
    fs::write(
        &site.settings_file,
        format!(
            "{}heartbeat_file: {}\n",
            fs::read_to_string(&site.settings_file)?,
            dir.path().join("token").display()
        ),
    )?;
    let text = load_live(&site.settings_file).err().map(|error| error.to_string()).ok_or("accepted")?;
    assert!(text.contains("heartbeat_file"), "{text}");
    assert!(fs::symlink_metadata(dir.path().join("token"))?.file_type().is_symlink());
    assert!(projected.exists());
    Ok(())
}


#[test]
fn a_reload_moving_the_token_file_onto_the_heartbeat_path_is_refused_and_changes_nothing() -> TestResult {
    let beats = tempdir()?;
    let (dir, site) = site_with("heartbeat_file: BEAT\n", beats.path())?;
    let baseline = load_live(&site.settings_file)?;
    let audit = Arc::new(open_file_log(&baseline.service.audit_file)?);
    let sink = Arc::clone(&audit);
    let engine = open_live_engine(
        &site.settings_file,
        baseline,
        Box::new(move |entry| append_declared(&sink, entry, &RELOAD_DECLARED_KEYS)),
    )?;
    let fetch_file = dir.path().join("fetch.yaml");
    let token = dir.path().join("token");
    let moved = fs::read_to_string(&fetch_file)?.replace(&token.display().to_string(), &beats.path().join("beat").display().to_string());
    fs::write(&fetch_file, moved)?;
    let outcome = reload(&engine);
    assert!(matches!(outcome, ReloadOutcome::Refused { .. }), "{outcome:?}");
    assert_eq!(current_config(&engine).fetch.token_file, token);
    Ok(())
}
