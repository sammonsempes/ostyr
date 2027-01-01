//! The apt executor of a verified `DeployPackage`: exact name, previous version, install, health check. `deploy_rollback` undoes a failed one.
use crate::deploy_records::{half_installed_text, lost_text, protected_levels, protected_text, read_records, record_of};
use crate::deploy_rollback::{after_failure, read_offered};
use crate::deploy_run::{
    run_deploy_step, CaptureMode, DeploySpec, StepResult, APT_LOCK_TIMEOUT_SECONDS, DEPLOY_INSTALL_SECONDS, MUTATING_CAP_BYTES, PROBE_CAP_BYTES,
    PROBE_DEADLINE_SECONDS,
};
use crate::deploy_slot::{started_entry, DeployEnv, DeployOrder, DeployProgress, DeployTarget};
use crate::deploy_state::{create_deploy_state, DeployState};
use crate::deploy_words::{
    WORD_ALREADY_INSTALLED, WORD_APPLY_FAILED, WORD_DPKG_INTERRUPTED, WORD_HEALTH_SERVICE, WORD_HEALTH_VERSION, WORD_HELD_PACKAGE,
    WORD_INSTALL_DEADLINE, WORD_INSTALL_FAILED, WORD_INSTALL_KILLED, WORD_INSTALL_UNRECOGNISED, WORD_LOCK_BUSY, WORD_NAME_UNVERIFIED, WORD_OK,
    WORD_PREVIOUS_UNREADABLE, WORD_PROTECTED_PACKAGE, WORD_PROTECTED_PACKAGE_LOST, WORD_UNKNOWN_PACKAGE, WORD_UNKNOWN_VERSION, WORD_WOULD_DOWNGRADE,
    WORD_WOULD_REMOVE, WORD_WRONG_MANAGER,
};
use crate::error::DeployRunError;
use crate::model::SYSTEMCTL_PATH;
use crate::sensor::kill_group;
use crate::types::{DeployEnded, ProtectedLevels};
use agent_command::action::valid_apt_version;
use agent_command::model::PackageManager;
use secrecy::ExposeSecret;
use std::sync::atomic::Ordering;
use std::time::Duration;


pub const APT_GET_PATH: &str = "/usr/bin/apt-get";


pub const APT_CACHE_PATH: &str = "/usr/bin/apt-cache";


pub const DPKG_QUERY_PATH: &str = "/usr/bin/dpkg-query";


pub const DPKG_PATH: &str = "/usr/bin/dpkg";


/// Everything a deploy child finds in its environment.
pub const DEPLOY_ENVIRONMENT: &[(&str, &str)] = &[
    ("LC_ALL", "C"),
    ("PATH", "/usr/sbin:/usr/bin:/sbin:/bin"),
    ("DEBIAN_FRONTEND", "noninteractive"),
];


/// Cap of a package name listing: twice the longest one measured, the whole index of the lab's Ubuntu 24.04.
pub const PKGNAMES_CAP_BYTES: usize = 4_113_534;


/// Prefix of every package of this agent.
pub const OWN_PACKAGE_PREFIX: &str = "ostyr-agent";


/// Packages no order touches: another version of one blinds detection, breaks isolation or cuts the device off.
pub const PROTECTED_PACKAGES: [&str; 10] = [
    "apt",
    "dpkg",
    "libc6",
    "systemd",
    "openssh-server",
    "tetragon",
    "auditd",
    "nftables",
    "osquery",
    "suricata",
];


/// One line per package and architecture: the three characters of its state, its version, its architecture.
const STATE_FORMAT: &str = "-f=${db:Status-Abbrev}|${Version}|${Architecture}\n";


const INSTALLED_MARK: &str = "ii ";


/// Installed, with a removal asked for: what our own refused removal can leave.
const DESELECTED_MARK: &str = "ri ";


const REMOVED_MARK: &str = "rc ";


/// A name another package mentions, with nothing of it on this machine.
const MENTIONED_LINE: &str = "un ||";


/// The architecture word of a package that fits every machine.
pub const ANY_ARCHITECTURE: &str = "all";


/// What dpkg-query answers, with exit 1, for a name it has no record of.
const NOT_FOUND_TEXT: &str = "dpkg-query: no packages found matching ";


const NOT_FOUND_EXIT: i32 = 1;


const ACTIVE_TEXT: &[u8] = b"active\n";


/// Starts every error line of apt.
const APT_ERROR_MARK: &str = "E: ";


/// dpkg ran and failed. Searched anywhere in the output: a script that prints without a newline has it glued to its own text.
const DPKG_FAILED_TEXT: &str = "Sub-process /usr/bin/dpkg returned an error code";


/// What apt says when dpkg ended by a signal or without a status.
const DPKG_KILLED_TEXTS: [&str; 2] = ["Sub-process /usr/bin/dpkg exited unexpectedly", "Sub-process /usr/bin/dpkg received"];


/// How the error lines of apt that change nothing begin under `LC_ALL=C`, right after the mark.
const APT_REFUSALS: [(&str, &str); 7] = [
    ("dpkg was interrupted", WORD_DPKG_INTERRUPTED),
    ("Could not get lock", WORD_LOCK_BUSY),
    ("Unable to acquire the dpkg frontend lock", WORD_LOCK_BUSY),
    ("Packages need to be removed but remove is disabled", WORD_WOULD_REMOVE),
    ("Packages were downgraded and -y was used", WORD_WOULD_DOWNGRADE),
    ("Held packages were changed and -y was used", WORD_HELD_PACKAGE),
    ("Unable to locate package", WORD_UNKNOWN_PACKAGE),
];


/// A dependency that cannot be met.
const BROKEN_TEXT: &str = "Unable to correct problems, you have held broken packages";


/// What dpkg knows of a package for this machine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PackageState {
    Installed(String),
    Absent,
    Unreadable,
}


/// Why an installer that ran to its end did not install: a refusal claims that nothing changed, which is checked before it is believed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InstallFault {
    Refused(&'static str),
    Failed(&'static str),
}


/// The production runner of a step: the deploy runner with the real group kill.
pub fn run_step(spec: &DeploySpec, mode: CaptureMode) -> Result<StepResult, DeployRunError> {
    run_deploy_step(spec, mode, kill_group)
}


/// The body of the deploy thread; none when the install could not be announced in the audit, so nothing was run and nothing may be reported.
pub fn deploy_body(env: &DeployEnv, order: &DeployOrder, progress: &DeployProgress) -> Option<DeployEnded> {
    let target = &order.target;
    match judge_target(env, target) {
        Err(word) => Some(Err(word)),
        Ok(Some(present)) if same_version(env, &present, &target.version) => Some(check_present(env, target).map(|()| WORD_ALREADY_INSTALLED)),
        Ok(previous) => match read_records(env, &[]).as_deref().and_then(protected_levels) {
            Some(protected) => install_announced(env, order, progress, previous, &protected),
            None => Some(Err(WORD_PREVIOUS_UNREADABLE)),
        },
    }
}


/// Every check before a change, then the previous version.
fn judge_target(env: &DeployEnv, target: &DeployTarget) -> Result<Option<String>, &'static str> {
    (target.manager == PackageManager::Apt).then_some(()).ok_or(WORD_WRONG_MANAGER)?;
    (!is_protected(&target.package)).then_some(()).ok_or(WORD_PROTECTED_PACKAGE)?;
    check_name(env, &target.package)?;
    known_version(package_state(env, &target.package)).ok_or(WORD_PREVIOUS_UNREADABLE)
}


/// The version was there before the order: only its service has something to show over the settle wait.
fn check_present(env: &DeployEnv, target: &DeployTarget) -> Result<(), &'static str> {
    if target.service.is_some() {
        check_health(env, target)
    } else {
        Ok(())
    }
}


pub fn is_protected(package: &str) -> bool {
    package.starts_with(OWN_PACKAGE_PREFIX) || PROTECTED_PACKAGES.contains(&package)
}


fn spec(env: &DeployEnv, program: &'static str, arguments: &[&str], seconds: u64) -> DeploySpec {
    DeploySpec {
        program,
        arguments: arguments.iter().map(Into::into).collect(),
        environment: DEPLOY_ENVIRONMENT,
        directory: env.directory.clone(),
        deadline: Duration::from_secs(seconds),
    }
}


/// A run that only reads; none when it gave no exit code or when its output may be cut short.
pub fn probe(env: &DeployEnv, program: &'static str, arguments: &[&str], cap: usize) -> Option<StepResult> {
    (env.run)(&spec(env, program, arguments, PROBE_DEADLINE_SECONDS), CaptureMode::Probe(cap))
        .inspect_err(|error| tracing::warn!(program, %error, "deploy probe failed"))
        .ok()
        .filter(|step| !step.pipe_held)
}


/// The barrier against apt reading an unknown name as something else, before every `apt-get`: one line of the listing must equal the name.
pub fn check_name(env: &DeployEnv, package: &str) -> Result<(), &'static str> {
    let listing = probe(env, APT_CACHE_PATH, &["pkgnames", "--", package], PKGNAMES_CAP_BYTES)
        .filter(|step| step.exit == 0)
        .ok_or(WORD_NAME_UNVERIFIED)?;
    listing
        .head
        .expose_secret()
        .split(|byte| *byte == b'\n')
        .any(|line| line == package.as_bytes())
        .then_some(())
        .ok_or(WORD_UNKNOWN_PACKAGE)
}


/// The one reading of dpkg's records: before the install, after a refusal, in the health check and around a rollback.
pub fn package_state(env: &DeployEnv, package: &str) -> PackageState {
    probe(env, DPKG_QUERY_PATH, &["-W", STATE_FORMAT, "--", package], PROBE_CAP_BYTES).map_or(PackageState::Unreadable, |step| {
        let text = String::from_utf8_lossy(step.head.expose_secret());
        parse_package_state(step.exit, &text, package, dpkg_architecture(std::env::consts::ARCH))
    })
}


/// The name dpkg gives to the architecture this agent was built for; any other keeps its own name.
pub fn dpkg_architecture(machine: &str) -> &str {
    match machine {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    }
}


/// Exactly one line: installed, removed with its files left, or no record of the name; anything else, another architecture included, is unreadable.
pub fn parse_package_state(exit: i32, text: &str, package: &str, native: &str) -> PackageState {
    match (exit, text.strip_suffix('\n')) {
        (0, Some(MENTIONED_LINE)) => PackageState::Absent,
        (0, Some(line)) => recorded_state(line, native),
        (NOT_FOUND_EXIT, Some(line)) if line.strip_prefix(NOT_FOUND_TEXT) == Some(package) => PackageState::Absent,
        _ => PackageState::Unreadable,
    }
}


fn recorded_state(line: &str, native: &str) -> PackageState {
    let fits = |architecture: &str| architecture == native || architecture == ANY_ARCHITECTURE;
    let known = record_of(line).filter(|record| fits(&record.architecture));
    known.map_or(PackageState::Unreadable, |record| match record.state.as_str() {
        INSTALLED_MARK | DESELECTED_MARK if valid_apt_version(&record.value) => PackageState::Installed(record.value),
        REMOVED_MARK => PackageState::Absent,
        _ => PackageState::Unreadable,
    })
}


/// The installed version, `None` inside when absent; none when the state is unreadable.
pub fn known_version(state: PackageState) -> Option<Option<String>> {
    match state {
        PackageState::Installed(version) => Some(Some(version)),
        PackageState::Absent => Some(None),
        PackageState::Unreadable => None,
    }
}


/// dpkg records `0:3.0` as `3.0`, so a version written otherwise is compared by dpkg itself.
fn same_version(env: &DeployEnv, recorded: &str, commanded: &str) -> bool {
    recorded == commanded
        || probe(env, DPKG_PATH, &["--compare-versions", recorded, "eq", commanded], PROBE_CAP_BYTES).is_some_and(|step| step.exit == 0)
}


/// Reads what a rollback could install, writes the state file, then the intent record, then installs; without the record nothing is run.
fn install_announced(
    env: &DeployEnv,
    order: &DeployOrder,
    progress: &DeployProgress,
    previous: Option<String>,
    protected: &ProtectedLevels,
) -> Option<DeployEnded> {
    let offered = previous.as_ref().and_then(|_version| read_offered(env, &order.target.package));
    let state = DeployState {
        sequence: order.sequence,
        issued_at: order.issued_at,
        package: order.target.package.clone(),
        version: order.target.version.clone(),
        previous,
    };
    match create_deploy_state(&env.state, &state, &progress.state_created) {
        Err(word) => Some(Err(word)),
        Ok(()) => (env.audit)(started_entry(env, &state, &protected_text(protected)))
            .inspect_err(|error| tracing::error!(%error, "deploy intent not audited"))
            .ok()
            .map(|_record| {
                let ended = install_and_check(env, &order.target, progress, state.previous.clone())
                    .map_err(|cause| after_failure(env, &state, offered.as_deref(), cause));
                look_for_losses(env, &state.package, progress, protected, ended)
            }),
    }
}


/// The second reading, after everything the order ran: a protected package lost meanwhile replaces the word, which the findings keep.
fn look_for_losses(env: &DeployEnv, package: &str, progress: &DeployProgress, protected: &ProtectedLevels, ended: DeployEnded) -> DeployEnded {
    let records = read_records(env, &[]);
    let lost = lost_text(protected, records.as_deref().and_then(protected_levels).as_ref());
    if lost.is_some() || ended.is_err() {
        let word = ended.unwrap_or_else(|failure| failure);
        let loss = lost
            .as_ref()
            .map(|names| format!("{names} cause={word} "))
            .into_iter()
            .collect::<String>();
        let half = half_installed_text(env, package, records.as_deref());
        progress.findings.get_or_init(|| format!("{loss}{half}"));
    }
    lost.map_or(ended, |_names| Err(WORD_PROTECTED_PACKAGE_LOST))
}


fn install_and_check(env: &DeployEnv, target: &DeployTarget, progress: &DeployProgress, previous: Option<String>) -> DeployEnded {
    install(env, target, progress, previous)?;
    check_health(env, target).map(|()| WORD_OK)
}


/// The settle wait, then the version and the service; the restarts are counted on both sides of the wait.
fn check_health(env: &DeployEnv, target: &DeployTarget) -> Result<(), &'static str> {
    let before = target.service.as_deref().and_then(|service| restarts(env, service));
    (env.sleep)(Duration::from_secs(u64::from(target.settle_seconds)));
    let state = package_state(env, &target.package);
    matches!(state, PackageState::Installed(version) if same_version(env, &version, &target.version))
        .then_some(())
        .ok_or(WORD_HEALTH_VERSION)?;
    target
        .service
        .as_deref()
        .is_none_or(|service| is_active(env, service) && before.is_some() && before == restarts(env, service))
        .then_some(())
        .ok_or(WORD_HEALTH_SERVICE)
}


/// Every install: no question, nothing more than what is needed, nothing removed, the configuration files of the machine kept.
pub const INSTALL_OPTIONS: [&str; 5] = ["-y", "--no-install-recommends", "--no-remove", "-o", "Dpkg::Options::=--force-confold"];


/// One `apt-get` that changes packages, never killed at the output cap; `subject` is the package, or the package and its version.
pub fn run_installer(env: &DeployEnv, action: &str, options: &[&str], subject: &str) -> Result<StepResult, DeployRunError> {
    let lock = format!("DPkg::Lock::Timeout={APT_LOCK_TIMEOUT_SECONDS}");
    let settings = [
        "-o",
        lock.as_str(),
        "-o",
        "Dpkg::Use-Pty=0",
        "-o",
        "APT::Cmd::Pattern-Only=true",
        "--",
        subject,
    ];
    let arguments: Vec<&str> = std::iter::once(action).chain(options.iter().copied()).chain(settings).collect();
    run_changing(env, APT_GET_PATH, &arguments, DEPLOY_INSTALL_SECONDS)
}


/// One run that changes packages: the environment of every deploy child, its own deadline, never killed at the output cap.
pub fn run_changing(env: &DeployEnv, program: &'static str, arguments: &[&str], seconds: u64) -> Result<StepResult, DeployRunError> {
    (env.run)(&spec(env, program, arguments, seconds), CaptureMode::Mutating(MUTATING_CAP_BYTES))
}


/// The install of the exact version: nothing is removed nor downgraded. The text is read only after a failed exit.
fn install(env: &DeployEnv, target: &DeployTarget, progress: &DeployProgress, previous: Option<String>) -> Result<(), &'static str> {
    let wanted = format!("{}={}", target.package, target.version);
    progress.install_started.store(true, Ordering::SeqCst);
    match run_installer(env, "install", &INSTALL_OPTIONS, &wanted) {
        Ok(done) if done.exit == 0 => Ok(()),
        Ok(failed) => Err(confirmed_word(env, target, previous, install_fault(&failed, target))),
        Err(error) => {
            tracing::warn!(%error, "deploy install gave no exit code");
            Err(lost_install_word(&error))
        }
    }
}


/// A refusal is believed only when dpkg still records the previous state: any package script can print the text of one.
fn confirmed_word(env: &DeployEnv, target: &DeployTarget, previous: Option<String>, fault: InstallFault) -> &'static str {
    match fault {
        InstallFault::Failed(word) => word,
        InstallFault::Refused(word) if known_version(package_state(env, &target.package)) == Some(previous) => word,
        InstallFault::Refused(_) => WORD_INSTALL_UNRECOGNISED,
    }
}


/// The word of an install that gave no exit code: never started, killed at its deadline, or ended without a result.
pub fn lost_install_word(error: &DeployRunError) -> &'static str {
    match error {
        DeployRunError::Program(_) | DeployRunError::Pipe(_) | DeployRunError::Spawn(_) => WORD_APPLY_FAILED,
        DeployRunError::Deadline => WORD_INSTALL_DEADLINE,
        DeployRunError::Signalled(_) | DeployRunError::Wait(_) | DeployRunError::TooLarge(_) => WORD_INSTALL_KILLED,
    }
}


/// Reads the output of a failed install: dpkg's own end first, then, in an output read to its end only, the refusals of apt.
pub fn install_fault(step: &StepResult, target: &DeployTarget) -> InstallFault {
    let text = String::from_utf8_lossy(step.head.expose_secret());
    if text.contains(DPKG_FAILED_TEXT) {
        InstallFault::Failed(WORD_INSTALL_FAILED)
    } else if DPKG_KILLED_TEXTS.iter().any(|part| text.contains(part)) {
        InstallFault::Failed(WORD_INSTALL_KILLED)
    } else if step.dropped > 0 || step.pipe_held {
        InstallFault::Failed(WORD_INSTALL_UNRECOGNISED)
    } else {
        refusal(&text, target)
    }
}


/// A refusal is matched from the start of its line: a fetch error carries text the repository chose.
fn refusal(text: &str, target: &DeployTarget) -> InstallFault {
    let errors: Vec<&str> = text.lines().filter_map(|line| line.strip_prefix(APT_ERROR_MARK)).collect();
    let begins = |start: &str| errors.iter().any(|error| error.starts_with(start));
    let no_version = format!("Version '{}' for '{}' was not found", target.version, target.package);
    if let Some((_start, word)) = APT_REFUSALS.iter().find(|(start, _word)| begins(start)) {
        InstallFault::Refused(word)
    } else if errors.contains(&no_version.as_str()) {
        InstallFault::Refused(WORD_UNKNOWN_VERSION)
    } else if begins(BROKEN_TEXT) {
        InstallFault::Failed(WORD_INSTALL_FAILED)
    } else {
        InstallFault::Failed(WORD_INSTALL_UNRECOGNISED)
    }
}


/// The service must be active; its state is read, the unit is never started nor restarted.
fn is_active(env: &DeployEnv, service: &str) -> bool {
    probe(env, SYSTEMCTL_PATH, &["is-active", "--", service], PROBE_CAP_BYTES)
        .is_some_and(|step| step.exit == 0 && step.head.expose_secret() == ACTIVE_TEXT)
}


/// What systemd counts of the restarts of a unit, compared and never read: a unit that restarts in a loop is active most of the time.
fn restarts(env: &DeployEnv, service: &str) -> Option<Vec<u8>> {
    probe(env, SYSTEMCTL_PATH, &["show", "-p", "NRestarts", "--", service], PROBE_CAP_BYTES)
        .filter(|step| step.exit == 0)
        .map(|step| step.head.expose_secret().to_vec())
}
