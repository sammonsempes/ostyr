//! Takes a first install back with dpkg itself: it refuses as soon as another package needs the one to remove, where apt would remove both.
use crate::deploy::{known_version, package_state, run_changing, DPKG_PATH};
use crate::deploy_records::{is_marked, is_present, read_records, DpkgRecord};
use crate::deploy_run::{StepResult, DEPLOY_INSTALL_SECONDS, PROBE_DEADLINE_SECONDS};
use crate::deploy_slot::DeployEnv;
use crate::deploy_words::{WORD_ESSENTIAL_PACKAGE, WORD_LOCKED, WORD_MARKED_FOR_REMOVAL, WORD_NEEDED_BY_ANOTHER, WORD_ROLLBACK_FAILED};
use secrecy::ExposeSecret;


pub const APT_MARK_PATH: &str = "/usr/bin/apt-mark";


/// Beats a `force-depends` in the configuration of dpkg, with which it would remove a package others need.
const NO_FORCE: &str = "--no-force-depends";


/// Without it `apt-mark` reads a name it does not know as a regular expression and clears the hold of another package.
const EXACT_NAME: &str = "APT::Cmd::Pattern-Only=true";


/// How the lines of a refusal of dpkg begin under `LC_ALL=C`.
const REFUSAL_TEXTS: [(&str, &str); 5] = [
    ("dpkg: dependency problems prevent removal of ", WORD_NEEDED_BY_ANOTHER),
    (" this is an essential package;", WORD_ESSENTIAL_PACKAGE),
    (" this is a protected package;", WORD_ESSENTIAL_PACKAGE),
    ("dpkg: error: dpkg frontend lock was locked by ", WORD_LOCKED),
    ("dpkg: error: dpkg database lock was locked by ", WORD_LOCKED),
];


/// Why a package was not taken back; `kept` when dpkg still records something of it on the machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stayed {
    pub note: &'static str,
    pub kept: bool,
}


/// A run without effect first, since a refused removal leaves the package marked for the next run of apt; then the removal, judged by dpkg's records.
pub fn take_back(env: &DeployEnv, package: &str) -> Result<(), Stayed> {
    let rehearsed = run_dpkg(env, &[NO_FORCE, "--no-act", "--remove", "--", package]);
    match refusal_word(rehearsed.as_ref()) {
        Some(note) => Err(Stayed { note, kept: true }),
        None => remove(env, package),
    }
}


fn remove(env: &DeployEnv, package: &str) -> Result<(), Stayed> {
    let removed = run_dpkg(env, &[NO_FORCE, "--remove", "--", package]);
    if known_version(package_state(env, package)) == Some(None) {
        Ok(())
    } else {
        Err(unmark(env, package, refusal_word(removed.as_ref()).unwrap_or(WORD_ROLLBACK_FAILED)))
    }
}


fn run_dpkg(env: &DeployEnv, arguments: &[&str]) -> Option<StepResult> {
    run_changing(env, DPKG_PATH, arguments, DEPLOY_INSTALL_SECONDS)
        .inspect_err(|error| tracing::warn!(%error, "deploy removal gave no exit code"))
        .ok()
}


/// None after an exit of 0; the general word for a text that is not known, or when there was no exit code.
fn refusal_word(step: Option<&StepResult>) -> Option<&'static str> {
    match step {
        Some(done) if done.exit == 0 => None,
        Some(refused) => Some(cause_of(&String::from_utf8_lossy(refused.head.expose_secret()))),
        None => Some(WORD_ROLLBACK_FAILED),
    }
}


/// Names a cause and decides nothing: a script of the package can print any of these lines.
pub fn cause_of(text: &str) -> &'static str {
    REFUSAL_TEXTS
        .iter()
        .find(|(start, _word)| text.lines().any(|line| line.starts_with(start)))
        .map_or(WORD_ROLLBACK_FAILED, |(_start, word)| word)
}


/// Takes the mark of a failed removal away, once, and reads it back; records that cannot be read count as marked.
fn unmark(env: &DeployEnv, package: &str, cause: &'static str) -> Stayed {
    let read = || read_records(env, &["--", package]);
    let found = read();
    let left = if any_marked(found.as_deref()) {
        run_changing(env, APT_MARK_PATH, &["install", "-o", EXACT_NAME, "--", package], PROBE_DEADLINE_SECONDS)
            .inspect_err(|error| tracing::warn!(%error, "deploy removal mark not taken away"))
            .ok();
        read()
    } else {
        found
    };
    Stayed {
        note: if any_marked(left.as_deref()) { WORD_MARKED_FOR_REMOVAL } else { cause },
        kept: left.is_some_and(|records| records.iter().any(is_present)),
    }
}


fn any_marked(records: Option<&[DpkgRecord]>) -> bool {
    records.is_none_or(|known| known.iter().any(is_marked))
}
