//! The start of the agent after a deployment that was cut: it is reported from its state file and never undone.
use crate::deploy_slot::{audit_or_log, claim_slot, corrupt_entry, interrupted_entry, DeployEnv};
use crate::deploy_state::{forget_deploy_state, parse_deploy_state, parse_identity, read_state_bytes, set_aside_deploy_state, DeployIdentity};
use crate::deploy_words::WORD_INTERRUPTED;
use crate::dispatch::publish_outcome;
use crate::model::OutcomeTicket;
use crate::osquery::no_pause;
use agent_channel::model::CommandKind;
use agent_channel::outcome::kind_word;
use agent_command::model::KeyClass;
use rustix::process::geteuid;


/// Run before any order is taken, and under the deploy slot, so that no deployment writes the file it reads.
pub async fn settle_interrupted(env: &DeployEnv) {
    match claim_slot(&env.slot) {
        Some(guard) => {
            report_state(env).await;
            drop(guard);
        }
        None => tracing::warn!("deploy slot held, interrupted deploy not looked for"),
    }
}


/// The file is judged and read once; one the agent did not write is never read for a sequence.
async fn report_state(env: &DeployEnv) {
    match read_state_bytes(&env.state, geteuid().as_raw(), no_pause) {
        Ok(None) => {}
        Ok(Some(bytes)) => report_text(env, &String::from_utf8_lossy(&bytes)).await,
        Err(error) => {
            tracing::error!(%error, "deploy state refused at start");
            audit_or_log(env, corrupt_entry(env, None));
            set_aside_deploy_state(&env.state);
        }
    }
}


/// Record, outcome line, then the end of the file; a text out of its grammar is kept under another name.
async fn report_text(env: &DeployEnv, text: &str) {
    if let Some(state) = parse_deploy_state(text) {
        audit_or_log(env, interrupted_entry(env, &state));
        publish_interrupted(env, state.sequence, state.issued_at).await;
        forget_deploy_state(&env.state);
    } else {
        let identity = parse_identity(text);
        audit_or_log(env, corrupt_entry(env, identity.map(|known| known.sequence)));
        if let Some(DeployIdentity { sequence, issued_at }) = identity {
            publish_interrupted(env, sequence, issued_at).await;
        }
        set_aside_deploy_state(&env.state);
    }
}


async fn publish_interrupted(env: &DeployEnv, sequence: u64, issued_at: u64) {
    let ticket = OutcomeTicket {
        sink: &env.sink,
        command: CommandKind::DeployPackage,
        kind: kind_word(CommandKind::DeployPackage),
        key_class: KeyClass::Sensitive,
        sequence,
        issued_at,
    };
    tracing::warn!(sequence, "deploy_package interrupted by the end of the agent");
    publish_outcome(&ticket, Err(WORD_INTERRUPTED)).await;
}
