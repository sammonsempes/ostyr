//! What follows a failed install: the return to the version recorded in the state file, at most once.
use crate::deploy::{check_name, known_version, package_state, probe, run_installer, APT_CACHE_PATH, INSTALL_OPTIONS};
use crate::deploy_policy::{offered_versions, POLICY_CAP_BYTES};
use crate::deploy_slot::{audit_or_log, rollback_entry, DeployEnv, DeployOrder};
use crate::deploy_state::{parse_deploy_state, read_state_bytes, DeployState};
use crate::deploy_words::{
    WORD_HEALTH_SERVICE, WORD_HEALTH_VERSION, WORD_HELD_PACKAGE, WORD_INSTALL_FAILED, WORD_INSTALL_UNRECOGNISED, WORD_POLICY_UNREADABLE,
    WORD_ROLLBACK_FAILED, WORD_ROLLBACK_UNAVAILABLE, WORD_ROLLED_BACK, WORD_STATE_CORRUPT, WORD_STATE_MISMATCH, WORD_UNCHANGED, WORD_WOULD_DOWNGRADE,
};
use crate::osquery::no_pause;
use secrecy::ExposeSecret;


/// The failures after which the package may have changed and dpkg is at rest.
const UNDONE_WORDS: [&str; 4] = [WORD_INSTALL_FAILED, WORD_INSTALL_UNRECOGNISED, WORD_HEALTH_VERSION, WORD_HEALTH_SERVICE];


/// The refusals whose unchanged state is noted; the install step has already read it again before it believed them.
const UNCHANGED_WORDS: [&str; 2] = [WORD_WOULD_DOWNGRADE, WORD_HELD_PACKAGE];


/// How a rollback ended: the outcome word, none to keep the one of the failure, and the word of its audit record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Undone {
    pub outcome: Option<&'static str>,
    pub note: &'static str,
}


const NOTHING_CHANGED: Undone = Undone {
    outcome: None,
    note: WORD_UNCHANGED,
};


/// The versions the repositories offer, read before the install; none when the table is not readable.
pub fn read_offered(env: &DeployEnv, package: &str) -> Option<Vec<String>> {
    probe(env, APT_CACHE_PATH, &["policy", "--", package], POLICY_CAP_BYTES)
        .filter(|step| step.exit == 0)
        .and_then(|step| offered_versions(&String::from_utf8_lossy(step.head.expose_secret()), package))
}


/// The outcome word of a failed install; a rollback, or the reason for none, has its own audit record, which names the failure.
pub fn after_failure(env: &DeployEnv, order: &DeployOrder, offered: Option<&[String]>, cause: &'static str) -> &'static str {
    let undone = if UNDONE_WORDS.contains(&cause) {
        Some(undo(env, order, offered).unwrap_or_else(|refused| refused))
    } else {
        UNCHANGED_WORDS.contains(&cause).then_some(NOTHING_CHANGED)
    };
    undone.map_or(cause, |ended| {
        audit_or_log(env, rollback_entry(env, order.sequence, ended.note, cause));
        ended.outcome.unwrap_or(cause)
    })
}


fn failed(note: &'static str) -> Undone {
    Undone {
        outcome: Some(WORD_ROLLBACK_FAILED),
        note,
    }
}


fn unavailable(note: &'static str) -> Undone {
    Undone {
        outcome: Some(WORD_ROLLBACK_UNAVAILABLE),
        note,
    }
}


/// The state file first, then the package's real state: the word of a failure alone never starts a rollback.
fn undo(env: &DeployEnv, order: &DeployOrder, offered: Option<&[String]>) -> Result<Undone, Undone> {
    let state = recorded_run(env, order)?;
    if is_previous(env, &state) {
        Ok(NOTHING_CHANGED)
    } else {
        restore(env, &state, offered)
    }
}


/// The run as the state file tells it, which must be the one in memory.
fn recorded_run(env: &DeployEnv, order: &DeployOrder) -> Result<DeployState, Undone> {
    let state = read_state_bytes(&env.state, no_pause)
        .inspect_err(|error| tracing::error!(%error, "deploy state refused before a rollback"))
        .ok()
        .flatten()
        .and_then(|bytes| parse_deploy_state(&String::from_utf8_lossy(&bytes)))
        .ok_or(failed(WORD_STATE_CORRUPT))?;
    let target = &order.target;
    let same = state.sequence == order.sequence && state.package == target.package && state.version == target.version;
    same.then_some(state).ok_or(failed(WORD_STATE_MISMATCH))
}


fn is_previous(env: &DeployEnv, state: &DeployState) -> bool {
    known_version(package_state(env, &state.package)).as_ref() == Some(&state.previous)
}


/// One `apt-get`, then dpkg's records decide: apt also fails for another package that is half configured.
fn restore(env: &DeployEnv, state: &DeployState, offered: Option<&[String]>) -> Result<Undone, Undone> {
    if let Some(version) = &state.previous {
        let versions = offered.ok_or(unavailable(WORD_POLICY_UNREADABLE))?;
        versions.contains(version).then_some(()).ok_or(unavailable(WORD_ROLLBACK_UNAVAILABLE))?;
    }
    check_name(env, &state.package).map_err(failed)?;
    run_restorer(env, state).ok_or(failed(WORD_ROLLBACK_FAILED))?;
    is_previous(env, state)
        .then_some(Undone {
            outcome: Some(WORD_ROLLED_BACK),
            note: WORD_ROLLED_BACK,
        })
        .ok_or(failed(WORD_ROLLBACK_FAILED))
}


/// Installs the previous version, or removes the package when there was none (never a purge); none when apt gave no exit code.
fn run_restorer(env: &DeployEnv, state: &DeployState) -> Option<i32> {
    let ended = match &state.previous {
        Some(version) => {
            let wanted = format!("{}={version}", state.package);
            let options: Vec<&str> = INSTALL_OPTIONS.into_iter().chain(["--allow-downgrades"]).collect();
            run_installer(env, "install", &options, &wanted)
        }
        None => run_installer(env, "remove", &["-y"], &state.package),
    };
    ended
        .inspect_err(|error| tracing::warn!(%error, "deploy rollback gave no exit code"))
        .ok()
        .map(|step| step.exit)
}
