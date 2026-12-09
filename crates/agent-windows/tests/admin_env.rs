#![cfg(windows)]

#[path = "common/agent.rs"]
mod agent;
#[path = "common/types.rs"]
mod types;


use agent::{install_agent_file, PKI_FILES};
use agent_channel::spool_dirs::platform_entries_judge;
use agent_windows::dispatch::REASON_SETTINGS_REFUSED;
use agent_windows::lock::lock_path;
use agent_windows::release::{run_isolation_mode, IsolationAction};
use agent_windows::serve::{admin_env, start_site, ServeError};
use std::path::{Path, PathBuf};
use std::process::Command;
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
    [&state, &spool_dir].iter().try_for_each(std::fs::create_dir)?;
    std::fs::write(state.join("settings.yaml"), SETTINGS)?;
    install_agent_file(&state, &spool)?;
    std::fs::File::create(lock_path(&state))?;
    [&state, &pki, &spool_dir].iter().try_for_each(|directory| lock_directory(directory))?;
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
