//! The start of the agent after a deployment that was cut: it is reported from its state file, and nothing is run or undone.

use crate::deploy_slot::{corrupt_entry, interrupted_entry, DeployEnv};
use crate::deploy_state::{parse_deploy_state, parse_identity, read_state_bytes, remove_state, set_aside_state, DEPLOY_STATE_FILE};
use crate::deploy_words::WORD_INTERRUPTED;
use crate::outcome::OutcomeSink;
use crate::serve::error_line;
use crate::update_stage::{audit_logged, entry_exists, settle_with};
use core_audit::log::AuditLog;
use core_config::reload::ReloadContext;
use std::fs::File;
use sys_windows::types::ProtectedDir;
use tracing::{error, warn};


/// Run before any order can arrive: a name that is there is a run that was never reported; the directory is held while the file is judged, read and ended.
pub fn settle_interrupted(env: &DeployEnv, sinks: (&AuditLog<File>, &ReloadContext, &OutcomeSink)) {
    let absent = entry_exists(&env.state_dir.join(DEPLOY_STATE_FILE))
        .inspect_err(|failure| warn!(kind = ?failure.kind(), "the deploy state file cannot be looked up at start"))
        .is_ok_and(|there| !there);
    if !absent {
        match (env.protect)(&env.state_dir) {
            Ok(held) => report_state(env, sinks, &held),
            Err(failure) => {
                error!(%failure, "the state directory is refused, the deploy state stays");
                audit_logged(sinks.0, corrupt_entry(sinks.1, None));
            }
        }
    }
}


/// The file is judged and read once; one that is refused is never read for a sequence.
fn report_state(env: &DeployEnv, sinks: (&AuditLog<File>, &ReloadContext, &OutcomeSink), held: &ProtectedDir) {
    match read_state_bytes(held, (env.open, env.links)) {
        Ok(bytes) => report_text(sinks, held, &String::from_utf8_lossy(&bytes)),
        Err(refused) => {
            let said = error_line(&refused);
            error!(said, "the deploy state file is refused at start");
            audit_logged(sinks.0, corrupt_entry(sinks.1, None));
            set_aside_state(held);
        }
    }
}


/// The record, the outcome line where the text names an order, then the end of the file; a lost line leaves the file to the next start.
fn report_text(sinks: (&AuditLog<File>, &ReloadContext, &OutcomeSink), held: &ProtectedDir, text: &str) {
    let state = parse_deploy_state(text);
    let named = parse_identity(text);
    let whole = state.is_some();
    let entry = state.map_or_else(|| corrupt_entry(sinks.1, named), |known| interrupted_entry(sinks.1, &known));
    let sequence = named.map(|order| order.sequence);
    warn!(sequence, whole, "a deploy was interrupted by the end of the service");
    let reported = match named {
        Some(order) => settle_with(sinks, order, entry, Err(WORD_INTERRUPTED)),
        None => {
            audit_logged(sinks.0, entry);
            true
        }
    };
    match (reported, whole) {
        (true, true) => remove_state(held),
        (true, false) => set_aside_state(held),
        (false, _) => warn!("the interrupted line was lost, the state file stays for the next start"),
    }
}
