//! What follows a failed deployment: one install of the previous version over the commanded one where that is safe, never an uninstall.

use crate::deploy::{check_service, failed, forced_arguments, judge_shown, package_state, probe, run_installer, settle, show_arguments};
use crate::deploy::{PackageState, Run, STEP_SHOW};
use crate::deploy_marker::Marker;
use crate::deploy_slot::{note, DeployEnd};
use crate::deploy_state::{parse_deploy_state, read_state_bytes, DeployState};
use crate::deploy_words::{
    NOTE_CAUSE, NOTE_FOUND, NOTE_LEFT_IN_PLACE, NOTE_ROLLBACK_UNSUPPORTED, WORD_HEALTH_SERVICE, WORD_HEALTH_VERSION, WORD_INSTALLER_ABORTED,
    WORD_INSTALL_FAILED, WORD_REPAIR_AFTER_RESTART, WORD_ROLLBACK_FAILED, WORD_ROLLBACK_UNAVAILABLE, WORD_ROLLED_BACK, WORD_STATE_CORRUPT,
    WORD_STATE_MISMATCH, WORD_STILL_BROKEN, WORD_UNCHANGED, WORD_UNREADABLE,
};
use crate::error::DeployRunError;
use crate::serve::error_line;
use secrecy::ExposeSecret;
use tracing::error;


/// The only installer type measured to go back when its older version is installed over the newer one.
pub const ROLLBACK_TYPE: &str = "nullsoft";


/// winget started the installer and it did not end well.
pub const EXIT_INSTALLER_START: u32 = 0x8A15_0006;


/// The installer ran and gave an error of its own.
pub const EXIT_INSTALLER_FAILED: u32 = 0x8A15_0049;


/// The codes that say this order's own installer ran: with any other one, the commanded version can be somebody else's install.
const INSTALLER_RAN: [u32; 2] = [EXIT_INSTALLER_START, EXIT_INSTALLER_FAILED];


/// The failures after which the package may have changed; every other one is winget's refusal to start.
const CHANGED_WORDS: [&str; 4] = [WORD_INSTALL_FAILED, WORD_INSTALLER_ABORTED, WORD_HEALTH_VERSION, WORD_HEALTH_SERVICE];


pub const STEP_ROLLBACK: &str = "rollback";


/// What a failure calls for: its word stays with this note, nothing safe can be run, or this version is put back.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Way {
    Keep(String),
    Refuse,
    PutBack(String),
}


fn state_text(found: &PackageState) -> &str {
    match found {
        PackageState::Installed(version) => version,
        PackageState::Absent => "absent",
        PackageState::Unreadable => WORD_UNREADABLE,
    }
}


fn found_note(found: &PackageState) -> String {
    format!("{NOTE_FOUND}={}", state_text(found))
}


/// The table of the way back, first match wins: from the run, what is installed now, the word of the failure and the exit code of the install.
pub fn way_back(state: &DeployState, found: &PackageState, cause: &str, exit: Option<u32>) -> Way {
    let changed = CHANGED_WORDS.contains(&cause);
    let goes_back = state.installer_type == ROLLBACK_TYPE;
    let own_install = cause == WORD_HEALTH_SERVICE || exit.is_some_and(|code| INSTALLER_RAN.contains(&code));
    match (&state.previous, found) {
        _ if cause == WORD_REPAIR_AFTER_RESTART => Way::Keep(found_note(found)),
        (None, _) => Way::Keep(format!("{NOTE_LEFT_IN_PLACE}={}", state_text(found))),
        (Some(previous), PackageState::Installed(version)) if version == previous => Way::Keep(WORD_UNCHANGED.to_owned()),
        (Some(previous), PackageState::Absent) if goes_back && changed => Way::PutBack(previous.clone()),
        (Some(_), PackageState::Absent | PackageState::Unreadable) => Way::Refuse,
        _ if !changed => Way::Keep(found_note(found)),
        _ if !goes_back => Way::Keep(format!("{NOTE_ROLLBACK_UNSUPPORTED}={} {}", state.installer_type, found_note(found))),
        (Some(_), PackageState::Installed(version)) if *version != state.version => Way::Refuse,
        (Some(previous), _) if own_install => Way::PutBack(previous.clone()),
        _ => Way::Keep(found_note(found)),
    }
}


/// The end of a failed run: the machine is read again, and the word of the failure alone never starts a rollback. A stop stays a stop.
pub fn after_failure(run: &Run<'_>, state: &DeployState, end: DeployEnd, exit: Option<u32>) -> DeployEnd {
    match end {
        DeployEnd::Settled(Err(cause)) => recover(run, state, cause, exit).map_or_else(|stopped| stopped, failed),
        other => other,
    }
}


/// The outcome word; a word that stands for another failure leaves that one in the settled record. The error is a stop.
fn recover(run: &Run<'_>, state: &DeployState, cause: &'static str, exit: Option<u32>) -> Result<&'static str, DeployEnd> {
    let found = package_state(run)?;
    let word = match way_back(state, &found, cause, exit) {
        Way::Keep(said) => {
            let marked = run.trail.marker.get() == Marker::Found;
            let shown = if marked && said == WORD_UNCHANGED {
                WORD_STILL_BROKEN.to_owned()
            } else {
                said
            };
            note(run.trail, shown);
            cause
        }
        Way::Refuse => {
            note(run.trail, found_note(&found));
            WORD_ROLLBACK_FAILED
        }
        Way::PutBack(previous) => put_back(run, state, (&previous, &found), cause)?,
    };
    if word != cause {
        note(run.trail, format!("{NOTE_CAUSE}={cause}"));
    }
    Ok(word)
}


/// The checks before the step, the intent record, then the step: without one of them nothing is run.
fn put_back(run: &Run<'_>, state: &DeployState, target: (&str, &PackageState), cause: &'static str) -> Result<&'static str, DeployEnd> {
    let (previous, found) = target;
    if let Err(word) = recorded_run(run, state) {
        note(run.trail, word.to_owned());
        note(run.trail, found_note(found));
        Ok(WORD_ROLLBACK_FAILED)
    } else if !is_offered(run, previous)? {
        note(run.trail, found_note(found));
        Ok(WORD_ROLLBACK_UNAVAILABLE)
    } else {
        let again = package_state(run)?;
        if again == *found && (run.trail.rollback)(state, cause) {
            install_previous(run, previous)
        } else {
            note(run.trail, found_note(&again));
            Ok(WORD_ROLLBACK_FAILED)
        }
    }
}


/// The run as the state file tells it, read once, which must be the one in memory in every field.
fn recorded_run(run: &Run<'_>, state: &DeployState) -> Result<(), &'static str> {
    let env = run.env;
    let bytes = (env.protect)(&env.state_dir)
        .map_err(|refused| error_line(&refused))
        .and_then(|held| read_state_bytes(&held, (env.open, env.links)).map_err(|refused| error_line(&refused)))
        .inspect_err(|said| error!(said, "the deploy state file is refused before a rollback"));
    let recorded = bytes
        .ok()
        .and_then(|read| parse_deploy_state(&String::from_utf8_lossy(&read)))
        .ok_or(WORD_STATE_CORRUPT)?;
    (recorded == *state).then_some(()).ok_or(WORD_STATE_MISMATCH)
}


/// Whether winget still offers exactly this version, with an installer of the type that goes back.
fn is_offered(run: &Run<'_>, version: &str) -> Result<bool, DeployEnd> {
    let package = &run.deploy.package;
    probe(run, STEP_SHOW, &show_arguments(package, version))
        .map(|shown| shown.is_some_and(|step| judge_shown(step.exit, step.head.expose_secret(), package, version) == Ok(ROLLBACK_TYPE)))
}


/// The install of the previous version over a newer one.
pub fn rollback_arguments(package: &str, version: &str) -> Vec<String> {
    forced_arguments(package, version, ROLLBACK_TYPE)
}


/// One step, never tried again: only a clean exit, the settle wait, the version read back and the service running make it `rolled_back`.
fn install_previous(run: &Run<'_>, previous: &str) -> Result<&'static str, DeployEnd> {
    let clean = match run_installer(run, STEP_ROLLBACK, &rollback_arguments(&run.deploy.package, previous)) {
        Err(DeployRunError::Stopped) => Err(DeployEnd::Stopped),
        ended => Ok(ended.is_ok_and(|done| done.exit == 0 && !done.tree_running)),
    }?;
    if clean {
        settle(run.env, u64::from(run.deploy.settle_seconds))?;
    }
    let shown = package_state(run)?;
    if clean && shown == PackageState::Installed(previous.to_owned()) && check_service(run).is_ok() {
        Ok(WORD_ROLLED_BACK)
    } else {
        note(run.trail, found_note(&shown));
        Ok(WORD_ROLLBACK_FAILED)
    }
}
