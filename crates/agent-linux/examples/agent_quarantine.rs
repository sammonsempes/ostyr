//! Usage: `agent_quarantine <state_dir> <audit_file> <path> <sha256> <size> [protected file...]`. Runs one quarantine as the admin worker does and prints the audit file. Linux only.
#[cfg(target_os = "linux")]
use agent_channel::app::shared_log_audit;
#[cfg(target_os = "linux")]
use agent_command::model::KeyClass;
#[cfg(target_os = "linux")]
use agent_linux::cursor::open_state_dir;
#[cfg(target_os = "linux")]
use agent_linux::dispatch::{spool_sink, ticket_of, AdminKind, AdminOrder};
#[cfg(target_os = "linux")]
use agent_linux::quarantine::{
    production_quarantine_env, settle_quarantine, QuarantineTarget, INIT_EXE_PATH, PROGRAM_PATHS, SELF_EXE_PATH, SYSTEM_FILES,
};
#[cfg(target_os = "linux")]
use core_audit::log::open_file_log;
#[cfg(target_os = "linux")]
use std::error::Error;
#[cfg(target_os = "linux")]
use std::io::{stdout, Write};
#[cfg(target_os = "linux")]
use std::path::PathBuf;
#[cfg(target_os = "linux")]
use std::sync::Arc;


#[cfg(target_os = "linux")]
const USAGE: &str = "usage: agent_quarantine <state_dir> <audit_file> <path> <sha256> <size> [protected file...]";


#[cfg(target_os = "linux")]
const ARGUMENTS: usize = 5;


#[cfg(target_os = "linux")]
const WAIT_POLLS: usize = 100;


#[cfg(target_os = "linux")]
const WAIT_MILLIS: u64 = 100;


#[cfg(target_os = "linux")]
const RUNNING_ACTION: &str = "command.quarantine.running";


#[cfg(target_os = "linux")]
const STARTED_COUNT: &str = "count=started";


#[cfg(target_os = "linux")]
#[tokio::main]
async fn main() -> Result<(), Box<dyn Error + Send + Sync>> {
    tracing_subscriber::fmt().with_writer(std::io::stderr).try_init()?;
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let [state_dir, audit_file, path, sha256, size] = arguments.get(..ARGUMENTS).ok_or(USAGE)?.to_vec().try_into().map_err(|_| USAGE)?;
    let protected: Vec<PathBuf> = [SELF_EXE_PATH, INIT_EXE_PATH]
        .iter()
        .chain(PROGRAM_PATHS.iter())
        .chain(SYSTEM_FILES.iter())
        .map(PathBuf::from)
        .chain(arguments.iter().skip(ARGUMENTS).map(PathBuf::from))
        .collect();
    let state = open_state_dir(&PathBuf::from(&state_dir).join("cursor"))?;
    let log = Arc::new(open_file_log(&PathBuf::from(&audit_file))?);
    let audit = shared_log_audit(&log);
    let target = QuarantineTarget {
        path,
        sha256,
        size: size.parse()?,
    };
    let running_audit: Arc<core_config::types::SharedAuditFn> = Arc::from(shared_log_audit(&log));
    let sink = spool_sink(&PathBuf::from(&state_dir));
    let order = AdminOrder {
        kind: AdminKind::Quarantine(target.clone()),
        sequence: 1,
        key_class: KeyClass::Sensitive,
        issued_at: 0,
    };
    settle_quarantine(
        &production_quarantine_env(protected, None, running_audit),
        &state,
        "lab",
        &*audit,
        1,
        target,
        &ticket_of(&sink, &order),
    )
    .await;
    let text = (0..WAIT_POLLS).find_map(|_| {
        std::thread::sleep(std::time::Duration::from_millis(WAIT_MILLIS));
        std::fs::read_to_string(&audit_file)
            .ok()
            .filter(|text| text.contains(RUNNING_ACTION) || !text.contains(STARTED_COUNT))
    });
    writeln!(stdout(), "{}", text.map_or_else(|| std::fs::read_to_string(&audit_file), Ok)?)?;
    Ok(())
}


#[cfg(not(target_os = "linux"))]
fn main() {}
