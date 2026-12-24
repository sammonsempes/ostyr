//! What follows a failed install: the return to the version recorded in the state file, at most once.
use crate::deploy::{check_name, known_version, package_state, probe, run_installer, APT_CACHE_PATH, INSTALL_OPTIONS};
use crate::deploy_policy::{offered_versions, POLICY_CAP_BYTES};
use crate::deploy_remove::take_back;
use crate::deploy_slot::{audit_or_log, rollback_entry, DeployEnv};
use crate::deploy_state::{parse_deploy_state, read_state_bytes, DeployState};
use crate::deploy_words::{
    WORD_HEALTH_SERVICE, WORD_HEALTH_VERSION, WORD_HELD_PACKAGE, WORD_INSTALL_FAILED, WORD_INSTALL_UNRECOGNISED, WORD_POLICY_UNREADABLE,
    WORD_ROLLBACK_FAILED, WORD_ROLLBACK_UNAVAILABLE, WORD_ROLLED_BACK, WORD_STATE_CORRUPT, WORD_STATE_MISMATCH, WORD_UNCHANGED, WORD_WOULD_DOWNGRADE,
};
use crate::osquery::no_pause;
use rustix::process::geteuid;
use secrecy::ExposeSecret;


/// The failures after which the package may have changed and dpkg is at rest.
const UNDONE_WORDS: [&str; 4] = [WORD_INSTALL_FAILED, WORD_INSTALL_UNRECOGNISED, WORD_HEALTH_VERSION, WORD_HEALTH_SERVICE];


/// The refusals whose unchanged state is noted; the install step has already read it again before it believed them.
const UNCHANGED_WORDS: [&str; 2] = [WORD_WOULD_DOWNGRADE, WORD_HELD_PACKAGE];


/// How a rollback ended: the outcome word, none to keep the one of the failure, the word of its audit record, and whether a first install stayed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Undone {
    pub outcome: Option<&'static str>,
    pub note: &'static str,
    pub kept: bool,
}


const NOTHING_CHANGED: Undone = Undone {
    outcome: None,
    note: WORD_UNCHANGED,
    kept: false,
};


const BROUGHT_BACK: Undone = Undone {
    outcome: Some(WORD_ROLLED_BACK),
    note: WORD_ROLLED_BACK,
    kept: false,
};


/// The versions the repositories offer, read before the install; none when the table is not readable.
pub fn read_offered(env: &DeployEnv, package: &str) -> Option<Vec<String>> {
    probe(env, APT_CACHE_PATH, &["policy", "--", package], POLICY_CAP_BYTES)
        .filter(|step| step.exit == 0)
        .and_then(|step| offered_versions(&String::from_utf8_lossy(step.head.expose_secret()), package))
}


/// The outcome word of a failed install; a rollback, or the reason for none, has its own audit record, which names the failure.
pub fn after_failure(env: &DeployEnv, run: &DeployState, offered: Option<&[String]>, cause: &'static str) -> &'static str {
    let undone = if UNDONE_WORDS.contains(&cause) {
        Some(undo(env, run, offered).unwrap_or_else(|refused| refused))
    } else {
        UNCHANGED_WORDS.contains(&cause).then_some(NOTHING_CHANGED)
    };
    undone.map_or(cause, |ended| {
        let kept = ended.kept.then_some(run.package.as_str());
        audit_or_log(env, rollback_entry(env, run.sequence, ended.note, cause, kept));
        ended.outcome.unwrap_or(cause)
    })
}


fn failed(note: &'static str) -> Undone {
    Undone {
        outcome: Some(WORD_ROLLBACK_FAILED),
        note,
        kept: false,
    }
}


fn unavailable(note: &'static str) -> Undone {
    Undone {
        outcome: Some(WORD_ROLLBACK_UNAVAILABLE),
        note,
        kept: false,
    }
}


/// The state file first, then the package's real state: the word of a failure alone never starts a rollback.
fn undo(env: &DeployEnv, run: &DeployState, offered: Option<&[String]>) -> Result<Undone, Undone> {
    let state = recorded_run(env, run)?;
    if is_previous(env, &state) {
        Ok(NOTHING_CHANGED)
    } else {
        restore(env, &state, offered)
    }
}


/// The run as the state file tells it, which must be the one in memory in every field, the previous version included.
fn recorded_run(env: &DeployEnv, run: &DeployState) -> Result<DeployState, Undone> {
    let state = read_state_bytes(&env.state, geteuid().as_raw(), no_pause)
        .inspect_err(|error| tracing::error!(%error, "deploy state refused before a rollback"))
        .ok()
        .flatten()
        .and_then(|bytes| parse_deploy_state(&String::from_utf8_lossy(&bytes)))
        .ok_or(failed(WORD_STATE_CORRUPT))?;
    (state == *run).then_some(state).ok_or(failed(WORD_STATE_MISMATCH))
}


fn is_previous(env: &DeployEnv, state: &DeployState) -> bool {
    known_version(package_state(env, &state.package)).as_ref() == Some(&state.previous)
}


/// The exact name, then the way back that fits what was there.
fn restore(env: &DeployEnv, state: &DeployState, offered: Option<&[String]>) -> Result<Undone, Undone> {
    match &state.previous {
        Some(version) => {
            let versions = offered.ok_or(unavailable(WORD_POLICY_UNREADABLE))?;
            versions.contains(version).then_some(()).ok_or(unavailable(WORD_ROLLBACK_UNAVAILABLE))?;
            check_name(env, &state.package).map_err(failed)?;
            put_back(env, state, version)
        }
        None => {
            check_name(env, &state.package).map_err(failed)?;
            take_back(env, &state.package).map(|()| BROUGHT_BACK).map_err(|stayed| Undone {
                kept: stayed.kept,
                ..failed(stayed.note)
            })
        }
    }
}


/// One `apt-get`, then dpkg's records decide: apt also fails for another package that is half configured. Without an exit code nothing is known.
fn put_back(env: &DeployEnv, state: &DeployState, version: &str) -> Result<Undone, Undone> {
    let wanted = format!("{}={version}", state.package);
    let options: Vec<&str> = INSTALL_OPTIONS.into_iter().chain(["--allow-downgrades"]).collect();
    run_installer(env, "install", &options, &wanted)
        .inspect_err(|error| tracing::warn!(%error, "deploy rollback gave no exit code"))
        .is_ok_and(|_step| is_previous(env, state))
        .then_some(BROUGHT_BACK)
        .ok_or(failed(WORD_ROLLBACK_FAILED))
}
