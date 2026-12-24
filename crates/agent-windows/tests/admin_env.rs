#![cfg(windows)]

#[path = "common/agent.rs"]
mod agent;
#[path = "common/types.rs"]
mod types;


use agent::{install_agent_file, PKI_FILES};
use agent_channel::spool_dirs::platform_entries_judge;
use agent_windows::agent_file::platform_openers;
use agent_windows::dispatch::REASON_SETTINGS_REFUSED;
use agent_windows::error::RunError;
use agent_windows::install::hex_text;
use agent_windows::lock::lock_path;
use agent_windows::metrics_system::production_metrics;
use agent_windows::model::{RunEnd, RunRequest};
use agent_windows::policy::{POLICY_FILE, POLICY_PREV_FILE, WORD_STATE_UNREADABLE};
use agent_windows::policy_change::{change_policy, version_path, PolicyEnv, PolicyRequest, POLICY_DIR, REPLACE_FN, WORD_APPLY_FAILED};
use agent_windows::release::{run_isolation_mode, IsolationAction};
use agent_windows::serve::{admin_env, serve_rounds, start_site, ServeError, Stop};
use std::collections::VecDeque;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::AtomicBool;
use std::sync::mpsc::channel;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;
use sys_windows::service_plan::executable_digest;
use tempfile::TempDir;
use types::TestResult;


const PROGRAM_DATA: &str = "C:\\ProgramData";


const ICACLS_HOST: &str = "icacls";


const SYSTEM_GRANT: &str = "SYSTEM:F";


const ADMINISTRATORS_GRANT: &str = "Administrators:F";


const DIRECTORY_SYSTEM_GRANT: &str = "SYSTEM:(OI)(CI)F";


const DIRECTORY_ADMINISTRATORS_GRANT: &str = "Administrators:(OI)(CI)F";


const ADMINISTRATORS_OWNER: &str = "*S-1-5-32-544";


const USERS_WRITE_GRANT: &str = "*S-1-5-32-545:W";


const SETTINGS: &str = "audit_file: audit-log\n";


fn icacls(target: &Path, arguments: &[&str]) -> TestResult {
    let status = Command::new(ICACLS_HOST).arg(target).args(arguments).status()?;
    assert!(status.success(), "icacls {arguments:?} failed: {status}");
    Ok(())
}


fn lock_directory(directory: &Path) -> TestResult {
    icacls(
        directory,
        &["/inheritance:r", "/grant:r", DIRECTORY_SYSTEM_GRANT, DIRECTORY_ADMINISTRATORS_GRANT],
    )?;
    icacls(directory, &["/setowner", ADMINISTRATORS_OWNER])
}


fn lock_file(file: &Path) -> TestResult {
    icacls(file, &["/inheritance:r", "/grant:r", SYSTEM_GRANT, ADMINISTRATORS_GRANT])?;
    icacls(file, &["/setowner", ADMINISTRATORS_OWNER])
}


struct Site {
    _parent: TempDir,
    state: PathBuf,
    spool: PathBuf,
}


fn installer_site() -> Result<Site, Box<dyn std::error::Error>> {
    let parent = tempfile::Builder::new().prefix("ostyr-env-").tempdir_in(PROGRAM_DATA)?;
    lock_directory(parent.path())?;
    let state = parent.path().join("state");
    let pki = parent.path().join("pki");
    let spool_dir = parent.path().join("spool");
    let spool = spool_dir.join("spool");
    let policy_directory = state.join(POLICY_DIR);
    [&state, &spool_dir, &policy_directory].iter().try_for_each(std::fs::create_dir)?;
    std::fs::write(state.join("settings.yaml"), SETTINGS)?;
    install_agent_file(&state, &spool)?;
    std::fs::File::create(lock_path(&state))?;
    [&state, &pki, &spool_dir, &policy_directory]
        .iter()
        .try_for_each(|directory| lock_directory(directory))?;
    PKI_FILES.iter().try_for_each(|name| lock_file(&pki.join(name)))?;
    ["settings.yaml", "agent.yaml"].iter().try_for_each(|name| lock_file(&state.join(name)))?;
    lock_file(&lock_path(&state))?;
    Ok(Site {
        _parent: parent,
        state,
        spool,
    })
}


#[test]
fn the_production_admin_env_judges_the_settings_read() -> TestResult {
    let site = installer_site()?;
    let started = std::sync::Arc::new(start_site(&site.state, &site.spool, platform_entries_judge)?);
    let env = admin_env(
        &started,
        &site.state,
        &site.spool,
        platform_entries_judge,
        std::sync::Arc::new(tokio::sync::Notify::new()),
    );
    let status = (env.status)(&env.state_dir)?;
    assert!(status.starts_with("version="), "{status}");
    icacls(&site.state.join("settings.yaml"), &["/grant", USERS_WRITE_GRANT])?;
    assert_eq!((env.status)(&env.state_dir), Err(REASON_SETTINGS_REFUSED));
    Ok(())
}


#[test]
fn a_lock_file_owned_by_the_runner_account_is_refused_at_start() -> TestResult {
    let site = installer_site()?;
    let account = std::env::var("USERNAME")?;
    icacls(&lock_path(&site.state), &["/setowner", &account])?;
    let refused = start_site(&site.state, &site.spool, platform_entries_judge)
        .err()
        .map(|error| format!("{error:?}"));
    assert!(refused.is_some_and(|text| text.contains("UntrustedOwner") && text.contains("agent.lock")));
    Ok(())
}


#[test]
fn a_release_on_an_installer_site_without_a_lock_is_refused_and_creates_no_lock() -> TestResult {
    let site = installer_site()?;
    std::fs::remove_file(lock_path(&site.state))?;
    let refused = run_isolation_mode(IsolationAction::Release, &site.state, &site.spool).err();
    assert!(matches!(refused, Some(ServeError::SiteNotStarted)), "{refused:?}");
    assert!(!lock_path(&site.state).exists());
    assert!(!site.state.join("audit-log").exists());
    Ok(())
}


const MKLINK_HOST: &str = "cmd";


const MKLINK_RUN: &str = "/C";


const FIRST_POLICY: &str = "poll_interval_seconds: 7\n";


const SECOND_POLICY: &str = "poll_interval_seconds: 9\n";


const FIRST_VERSION: u64 = 1;


const SECOND_VERSION: u64 = 2;


fn production_policy_env(site: &Site) -> PolicyEnv {
    let state = site.state.clone();
    PolicyEnv {
        state_dir: site.state.clone(),
        open: platform_openers().trusted,
        replace: REPLACE_FN,
        reload: Arc::new(|| ()),
        in_force: Arc::new(move || {
            std::fs::read(state.join(POLICY_FILE))
                .ok()
                .map(|bytes| hex_text(&executable_digest(&bytes)))
        }),
        clock: Arc::new(|| 0),
        pause: Arc::new(|| ()),
        stop: Arc::new(AtomicBool::new(false)),
        busy: AtomicBool::new(false),
        pending: Mutex::new(VecDeque::new()),
    }
}


static ANCHOR: LazyLock<tracing::Dispatch> = LazyLock::new(|| tracing::Dispatch::new(tracing_subscriber::fmt().with_writer(std::io::sink).finish()));


struct CaptureWriter(Arc<Mutex<Vec<u8>>>);


impl Write for CaptureWriter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .map_err(|_poisoned| std::io::Error::other("capture poisoned"))
            .map(|mut held| {
                held.extend_from_slice(bytes);
                bytes.len()
            })
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}


pub fn explained_failure(word: &str, captured: &Mutex<Vec<u8>>) -> String {
    let logs = captured
        .lock()
        .map(|held| String::from_utf8_lossy(&held).into_owned())
        .unwrap_or_else(|_poisoned| "capture poisoned".to_owned());
    format!("change_policy refused with {word}; the warnings behind it:\n{logs}")
}


pub fn explained_change(env: &PolicyEnv, request: &PolicyRequest) -> Result<agent_windows::policy_change::Applied, String> {
    LazyLock::force(&ANCHOR);
    let captured = Arc::new(Mutex::new(Vec::new()));
    let writer = Arc::clone(&captured);
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(move || CaptureWriter(Arc::clone(&writer)))
        .finish();
    tracing::subscriber::with_default(subscriber, || change_policy(env, request)).map_err(|word| explained_failure(word, &captured))
}


fn policy_request(version: u64, policy: &str) -> PolicyRequest {
    PolicyRequest {
        sequence: version,
        version,
        policy: policy.to_owned(),
    }
}


#[test]
fn a_change_on_an_installer_site_replaces_through_the_judged_directory() -> TestResult {
    let site = installer_site()?;
    let env = production_policy_env(&site);
    let first = explained_change(&env, &policy_request(FIRST_VERSION, FIRST_POLICY))?;
    assert_eq!(first.version, FIRST_VERSION);
    assert_eq!(std::fs::read_to_string(site.state.join(POLICY_FILE))?, FIRST_POLICY);
    explained_change(&env, &policy_request(SECOND_VERSION, SECOND_POLICY))?;
    assert_eq!(std::fs::read_to_string(site.state.join(POLICY_FILE))?, SECOND_POLICY);
    assert_eq!(std::fs::read_to_string(site.state.join(POLICY_PREV_FILE))?, FIRST_POLICY);
    assert_eq!(std::fs::read_to_string(version_path(&site.state))?, format!("{SECOND_VERSION}\n"));
    Ok(())
}


#[test]
fn a_junction_at_the_overlay_is_refused_and_never_replaced_through() -> TestResult {
    let site = installer_site()?;
    let env = production_policy_env(&site);
    let target = site.state.join("elsewhere");
    std::fs::create_dir(&target)?;
    let status = Command::new(MKLINK_HOST)
        .args([MKLINK_RUN, "mklink", "/J"])
        .arg(site.state.join(POLICY_FILE))
        .arg(&target)
        .status()?;
    assert!(status.success());
    let refused = change_policy(&env, &policy_request(FIRST_VERSION, FIRST_POLICY));
    assert_eq!(refused.err(), Some(WORD_STATE_UNREADABLE));
    assert_eq!(std::fs::read_dir(&target)?.count(), 0);
    Ok(())
}


#[test]
fn a_junction_as_the_version_directory_is_refused_by_the_judged_replace() -> TestResult {
    let site = installer_site()?;
    let env = production_policy_env(&site);
    let target = site.state.join("elsewhere");
    std::fs::create_dir(&target)?;
    std::fs::remove_dir(site.state.join(POLICY_DIR))?;
    let status = Command::new(MKLINK_HOST)
        .args([MKLINK_RUN, "mklink", "/J"])
        .arg(site.state.join(POLICY_DIR))
        .arg(&target)
        .status()?;
    assert!(status.success());
    let refused = change_policy(&env, &policy_request(FIRST_VERSION, FIRST_POLICY));
    assert_eq!(refused.err(), Some(WORD_APPLY_FAILED));
    assert!(!site.state.join(POLICY_FILE).exists());
    assert_eq!(std::fs::read_dir(&target)?.count(), 0);
    Ok(())
}


fn empty_output(_request: &RunRequest<'_>, _sink: &mut dyn FnMut(&[u8])) -> Result<RunEnd, RunError> {
    Ok(RunEnd::Done)
}


fn no_pause(_seconds: u64) -> Duration {
    Duration::ZERO
}


#[test]
fn the_production_rounds_spool_a_host_metrics_line_through_serve_rounds() -> TestResult {
    let site = installer_site()?;
    let started = start_site(&site.state, &site.spool, platform_entries_judge)?;
    let (_keep, stop_receiver) = channel::<()>();
    let stopping = AtomicBool::new(false);
    let ended = serve_rounds(
        &started,
        (&site.state, &site.spool),
        (1, empty_output, no_pause),
        (&stop_receiver, &stopping),
        (None, production_metrics, &agent_windows::types::WingetLock::default()),
    );
    assert_eq!(ended, Stop::RoundCap);
    let spooled = std::fs::read_to_string(&site.spool)?;
    assert!(spooled.contains("ostyr.host_metrics"), "{spooled}");
    Ok(())
}
