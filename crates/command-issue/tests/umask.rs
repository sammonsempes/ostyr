#![cfg(unix)]
use command_issue::error::IssueError;
use command_issue::queue::{open_agent_directory, open_command_dirs};
use rustix::fs::Mode;
use rustix::process::{getuid, umask};
use std::error::Error;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use tempfile::tempdir;


const STRICT_UMASK: u32 = 0o077;


const PERMISSION_BITS: u32 = 0o7777;


const AGENT_MODE: u32 = 0o750;


const PRIVATE_MODE: u32 = 0o700;


struct UmaskGuard {
    previous: Mode,
}


impl Drop for UmaskGuard {
    fn drop(&mut self) {
        umask(self.previous);
    }
}


#[test]
fn a_new_agent_directory_is_0750_under_a_strict_umask_and_a_wrong_mode_is_refused() -> Result<(), Box<dyn Error>> {
    let dir = tempdir()?;
    let root = dir.path().join("commands");
    fs::create_dir(&root)?;
    let guard = UmaskGuard {
        previous: umask(Mode::from_raw_mode(STRICT_UMASK)),
    };
    let dirs = open_command_dirs(&root, getuid().as_raw())?;
    open_agent_directory(&dirs, "acme", "agent1")?;
    let path = root.join("acme@agent1");
    assert_eq!(fs::metadata(&path)?.permissions().mode() & PERMISSION_BITS, AGENT_MODE);
    open_agent_directory(&dirs, "acme", "agent1")?;
    fs::set_permissions(&path, fs::Permissions::from_mode(PRIVATE_MODE))?;
    let refused = open_agent_directory(&dirs, "acme", "agent1").err().ok_or("opened")?;
    assert!(
        matches!(refused, IssueError::DirectoryRefused(text) if text.contains("0750")),
        "{refused}"
    );
    drop(guard);
    Ok(())
}
