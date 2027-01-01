//! The agent file of the channel session: read from its judged handle, its fixed paths checked byte for byte, its five trusted files judged at start.

use crate::types::OpenFn;
use agent_channel::agent_app::AgentFile;
use agent_channel::error::AppError;
use core_config::error::ConfigError;
use core_config::parse::{parse_document, read_text};
use std::path::{Path, PathBuf};
use sys_windows::types::DirAclError;
use thiserror::Error;
use tracing::warn;


pub const AGENT_FILE_NAME: &str = "agent.yaml";


pub const CHANNEL_AUDIT_NAME: &str = "channel-audit.log";


pub const COMMAND_STATE_NAME: &str = "command.state";


pub const EXECUTED_NAME: &str = "executed.log";


pub const SEQUENCE_NAME: &str = "spool.sequence";


/// The two judged opens: trusted files (no untrusted writer) and the private key (no untrusted reader).
#[derive(Clone, Copy)]
pub struct Openers {
    pub trusted: OpenFn,
    pub secret: OpenFn,
}


#[derive(Debug, Error)]
pub enum AgentFileError {
    #[error("agent file refused")]
    Refused(#[source] DirAclError),
    #[error("agent file unreadable")]
    Read(#[source] ConfigError),
    #[error("agent file endpoints refused")]
    Endpoints(#[source] AppError),
    #[error("spool_file differs from the spool argument (spool_mismatch)")]
    SpoolMismatch,
    #[error("{field} is not the expected path (path_not_expected)")]
    PathNotExpected { field: &'static str },
    #[error("{field} refused")]
    Judge {
        field: &'static str,
        #[source]
        source: DirAclError,
    },
}


pub fn agent_file_path(state_dir: &Path) -> PathBuf {
    state_dir.join(AGENT_FILE_NAME)
}


/// The platform's opens: the judged ones on Windows.
#[cfg(not(unix))]
pub fn platform_openers() -> Openers {
    Openers {
        trusted: sys_windows::native::open_judged_trusted,
        secret: sys_windows::native::open_judged_secret,
    }
}


/// The platform's opens: a plain open off Windows, where the service never runs and tests inject the judges.
#[cfg(unix)]
pub fn platform_openers() -> Openers {
    Openers {
        trusted: open_plain,
        secret: open_plain,
    }
}


#[cfg(unix)]
pub fn open_plain(path: &Path) -> Result<std::fs::File, DirAclError> {
    std::fs::File::open(path).map_err(|source| DirAclError::Open {
        path: path.to_path_buf(),
        kind: source.kind(),
    })
}


/// Reads the agent file from its judged handle (capped, unknown fields refused) and checks its fixed paths.
pub fn read_agent_file(state_dir: &Path, spool: &Path, openers: &Openers) -> Result<AgentFile, AgentFileError> {
    let path = agent_file_path(state_dir);
    let name = path.display().to_string();
    let mut handle = (openers.trusted)(&path).map_err(AgentFileError::Refused)?;
    let text = read_text(&mut handle, &name).map_err(AgentFileError::Read)?;
    let file = parse_document::<AgentFile>(&text, &name).map_err(AgentFileError::Read)?;
    agent_channel::relay::endpoint_addresses(&file).map_err(AgentFileError::Endpoints)?;
    check_paths(&file, state_dir, spool).map(|()| file)
}


/// The spool is the argument byte for byte and every other fixed file is `<state-dir>\<const>`: no forbidden-path text list (NTFS case, 8.3 names, `\\?\` defeat it).
pub fn check_paths(file: &AgentFile, state_dir: &Path, spool: &Path) -> Result<(), AgentFileError> {
    if file.spool_file.as_os_str() != spool.as_os_str() {
        Err(AgentFileError::SpoolMismatch)
    } else {
        [
            ("audit_file", &file.audit_file, CHANNEL_AUDIT_NAME),
            ("state_file", &file.state_file, COMMAND_STATE_NAME),
            ("executed_file", &file.executed_file, EXECUTED_NAME),
            ("sequence_file", &file.sequence_file, SEQUENCE_NAME),
        ]
        .into_iter()
        .try_for_each(|(field, found, name)| {
            if found.as_os_str() == state_dir.join(name).as_os_str() {
                Ok(())
            } else {
                Err(AgentFileError::PathNotExpected { field })
            }
        })
    }
}


/// Opens `keys_file`, `certificate` and `platform_ca` as trusted files and `key` as a secret, each judged on its own handle, then drops them.
pub fn judge_files(file: &AgentFile, openers: &Openers) -> Result<(), AgentFileError> {
    [
        ("keys_file", &file.keys_file, openers.trusted),
        ("key", &file.key, openers.secret),
        ("certificate", &file.certificate, openers.trusted),
        ("platform_ca", &file.platform_ca, openers.trusted),
    ]
    .into_iter()
    .try_for_each(|(field, path, open)| open(path).map(drop).map_err(|source| AgentFileError::Judge { field, source }))
}


/// One warning when the verifier's state file does not exist yet.
pub fn note_absent_state(state_file: &Path) -> bool {
    let absent = matches!(std::fs::symlink_metadata(state_file), Err(ref error) if error.kind() == std::io::ErrorKind::NotFound);
    if absent {
        warn!("verifier state absent, commands issued before the floor are refused");
    }
    absent
}
