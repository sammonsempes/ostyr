//! Usage: `agent_restore <state_dir> <audit_file> <entry> <sha256>`. Runs one restore as the admin worker does and prints the audit file. Linux only.
#[cfg(target_os = "linux")]
use agent_channel::app::shared_log_audit;
#[cfg(target_os = "linux")]
use agent_command::model::KeyClass;
#[cfg(target_os = "linux")]
use agent_linux::cursor::open_state_dir;
#[cfg(target_os = "linux")]
use agent_linux::dispatch::{spool_sink, ticket_of, AdminKind, AdminOrder};
#[cfg(target_os = "linux")]
use agent_linux::quarantine::production_quarantine_env;
#[cfg(target_os = "linux")]
use agent_linux::restore::{settle_restore, RestoreTarget};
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
const USAGE: &str = "usage: agent_restore <state_dir> <audit_file> <entry> <sha256>";


#[cfg(target_os = "linux")]
const ARGUMENTS: usize = 4;


#[cfg(target_os = "linux")]
#[tokio::main]
async fn main() -> Result<(), Box<dyn Error + Send + Sync>> {
    tracing_subscriber::fmt().with_writer(std::io::stderr).try_init()?;
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let [state_dir, audit_file, entry, sha256] = arguments.get(..ARGUMENTS).ok_or(USAGE)?.to_vec().try_into().map_err(|_| USAGE)?;
    let state = open_state_dir(&PathBuf::from(&state_dir).join("cursor"))?;
    let log = Arc::new(open_file_log(&PathBuf::from(&audit_file))?);
    let audit = shared_log_audit(&log);
    let running_audit: Arc<core_config::types::SharedAuditFn> = Arc::from(shared_log_audit(&log));
    let target = RestoreTarget {
        entry: entry.parse()?,
        sha256,
    };
    let sink = spool_sink(&PathBuf::from(&state_dir));
    let order = AdminOrder {
        kind: AdminKind::RestoreQuarantine(target.clone()),
        sequence: 1,
        key_class: KeyClass::Sensitive,
        issued_at: 0,
    };
    settle_restore(
        &production_quarantine_env(Vec::new(), None, running_audit),
        &state,
        "lab",
        &*audit,
        1,
        target,
        &ticket_of(&sink, &order),
    )
    .await;
    writeln!(stdout(), "{}", std::fs::read_to_string(&audit_file)?)?;
    Ok(())
}


#[cfg(not(target_os = "linux"))]
fn main() {}
