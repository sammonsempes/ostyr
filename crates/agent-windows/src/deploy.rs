//! The winget executor of a verified `DeployPackage`: resolve, previous version, install, health check. `deploy_rollback` follows a failed one.

use crate::deploy_marker::{create_marker, is_marked, Marker};
use crate::deploy_pending::{judge_pending, known_before, PENDING_TYPES};
use crate::deploy_restart::{make_key, refuse_waiting};
use crate::deploy_rollback::after_failure;
use crate::deploy_run::{
    run_deploy_step, CaptureMode, DeployStep, StepResult, DEPLOY_INSTALL_SECONDS, MUTATING_CAP_BYTES, PROBE_CAP_BYTES, WINGET_PROBE_SECONDS,
};
use crate::deploy_show::{parse_show, Shown};
use crate::deploy_slot::{install_end, lock_winget, note, DeployEnd, DeployEnv, DeployOrder, DeployTrail};
use crate::deploy_state::{create_deploy_state, DeployState};
use crate::deploy_words::{
    WORD_ALREADY_INSTALLED, WORD_APPLY_FAILED, WORD_DOWNLOAD_FAILED, WORD_FORCED, WORD_HEALTH_SERVICE, WORD_HEALTH_VERSION, WORD_INSTALLER_ABORTED,
    WORD_INSTALL_DEADLINE, WORD_INSTALL_FAILED, WORD_NEWER_INSTALLED, WORD_NO_APPLICABLE_INSTALLER, WORD_PREVIOUS_UNREADABLE, WORD_PROTECTED_PACKAGE,
    WORD_REPAIR_AFTER_RESTART, WORD_SERVICE_NAME_REFUSED, WORD_SHOW_UNREADABLE, WORD_UNKNOWN_PACKAGE, WORD_UNKNOWN_VERSION, WORD_WRONG_MANAGER,
};
use crate::desktop_unit::READ_DEADLINE_SECONDS;
use crate::error::DeployRunError;
use crate::types::{DeployStepFn, PendingTexts};
use crate::winget_find::{finding_name, Located};
use agent_command::action::valid_winget_version;
use agent_command::model::PackageManager;
use patch_inventory::limits::default_limits;
use patch_inventory::winget_list::{parse_winget_list, Software};
use secrecy::ExposeSecret;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use sys_windows::sysmon_read::check_service_name;
use sys_windows::types::ServiceState;
use tracing::warn;


/// No package has this Id; from `list`, it is not installed.
pub const EXIT_NO_PACKAGE: u32 = 0x8A15_0014;


pub const EXIT_NO_VERSION: u32 = 0x8A15_0017;


pub const EXIT_NO_APPLICABLE_INSTALLER: u32 = 0x8A15_0010;


/// What is installed is not older than the commanded version.
pub const EXIT_NOT_AN_UPGRADE: u32 = 0x8A15_002B;


/// The installer could not fetch what it needs.
pub const EXIT_INSTALLER_DOWNLOAD: u32 = 0x8A15_0110;


/// The installer was cancelled: in session 0 nobody can, it stopped by itself.
pub const EXIT_INSTALLER_ABORTED: u32 = 0x8A15_010C;


/// The installer found files in use and ends its work at the next restart.
pub const EXIT_RESTART_TO_FINISH: u32 = 0x8A15_0109;


/// The installer started the restart that ends its work.
pub const EXIT_RESTART_STARTED: u32 = 0x8A15_010B;


pub const EXIT_NAME_NOT_RESOLVED: u32 = 0x8007_2EE7;


/// The certificate of the source is not the expected one: no installer ran.
pub const EXIT_SOURCE_CERTIFICATE: u32 = 0x8A15_005E;


/// Packages no order touches, in lower case: the agent finds and runs winget through the first two, and the third is its event source.
pub const PROTECTED_PACKAGES: [&str; 3] = ["microsoft.appinstaller", "microsoft.vclibs.desktop.14", "microsoft.sysinternals.sysmon"];


/// The same by how the Id begins: this product, and the runtimes App Installer is built on.
pub const PROTECTED_PREFIXES: [&str; 3] = ["ostyr.", "microsoft.ui.xaml.", "microsoft.windowsappruntime."];


/// The installer type that waits for an answer nobody can give when it finds the program open.
const ASKING_TYPE: &str = "inno";


/// Hands the next word to the installer itself.
const CUSTOM_SWITCH: &str = "--custom";


/// Inno Setup answers its own boxes: it aborts instead of waiting. A newer winget gives it too, twice changes nothing.
const INNO_NO_BOXES: &str = "/SUPPRESSMSGBOXES";


pub const STEP_SHOW: &str = "show";


pub const STEP_LIST: &str = "list";


pub const STEP_INSTALL: &str = "install";


const MILLIS_PER_SECOND: u64 = 1_000;


/// What winget says of a package on this machine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PackageState {
    Installed(String),
    Absent,
    Unreadable,
}


/// One order on its way: every winget run of it uses the program found once.
pub struct Run<'a> {
    pub env: &'a DeployEnv,
    pub deploy: &'a DeployOrder,
    pub trail: &'a DeployTrail<'a>,
    pub located: &'a Located,
}


/// The production runner of a step.
pub fn deploy_step_fn() -> Arc<DeployStepFn> {
    Arc::new(run_deploy_step)
}


pub fn failed(word: &'static str) -> DeployEnd {
    DeployEnd::Settled(Err(word))
}


/// The body of the deploy thread.
pub fn deploy_body(env: &DeployEnv, deploy: &DeployOrder, trail: &DeployTrail<'_>) -> DeployEnd {
    deploy_steps(env, deploy, trail).map_or_else(|end| end, |()| DeployEnd::Settled(Ok(())))
}


fn deploy_steps(env: &DeployEnv, deploy: &DeployOrder, trail: &DeployTrail<'_>) -> Result<(), DeployEnd> {
    judge_order(deploy).map_err(failed)?;
    refuse_waiting(env, &deploy.package, trail)?;
    let _winget = lock_winget(env)?;
    let located = (env.locate)().map_err(|error| {
        note(trail, finding_name(&error).to_owned());
        failed(WORD_APPLY_FAILED)
    })?;
    let run = Run {
        env,
        deploy,
        trail,
        located: &located,
    };
    let installer_type = resolve(&run)?;
    let found = package_state(&run)?;
    let marked = is_marked(&env.state_dir, env.protect, &deploy.package);
    if marked {
        trail.marker.set(Marker::Found);
    }
    match found {
        PackageState::Unreadable => Err(failed(WORD_PREVIOUS_UNREADABLE)),
        PackageState::Installed(present) if present == deploy.version && !marked => {
            note(trail, WORD_ALREADY_INSTALLED.to_owned());
            check_service(&run)
        }
        PackageState::Installed(previous) => install_recorded(&run, installer_type, Some(previous)),
        PackageState::Absent => install_recorded(&run, installer_type, None),
    }
}


/// Every refusal that needs no run: a service name the manager can never be asked about would otherwise fail the health check of a good install.
pub fn judge_order(deploy: &DeployOrder) -> Result<(), &'static str> {
    (deploy.manager == PackageManager::Winget).then_some(()).ok_or(WORD_WRONG_MANAGER)?;
    (!is_protected(&deploy.package)).then_some(()).ok_or(WORD_PROTECTED_PACKAGE)?;
    deploy
        .service
        .as_deref()
        .map_or(Ok(()), check_service_name)
        .map_err(|_refused| WORD_SERVICE_NAME_REFUSED)
}


pub fn is_protected(package: &str) -> bool {
    let folded = package.to_ascii_lowercase();
    PROTECTED_PACKAGES.contains(&folded.as_str()) || PROTECTED_PREFIXES.iter().any(|prefix| folded.starts_with(prefix))
}


fn owned(arguments: &[&str]) -> Vec<String> {
    arguments.iter().map(|argument| (*argument).to_owned()).collect()
}


/// The scope is the one of the install, so both choose the same installer.
pub fn show_arguments(package: &str, version: &str) -> Vec<String> {
    owned(&[
        "show",
        "--id",
        package,
        "--exact",
        "--source",
        "winget",
        "--version",
        version,
        "--scope",
        "machine",
        "--accept-source-agreements",
        "--disable-interactivity",
    ])
}


pub fn list_arguments(package: &str) -> Vec<String> {
    owned(&[
        "list",
        "--id",
        package,
        "--exact",
        "--source",
        "winget",
        "--accept-source-agreements",
        "--disable-interactivity",
    ])
}


pub fn install_arguments(package: &str, version: &str, installer_type: &'static str) -> Vec<String> {
    let extra: &[&str] = if installer_type == ASKING_TYPE {
        &[CUSTOM_SWITCH, INNO_NO_BOXES]
    } else {
        &[]
    };
    let line = owned(&[
        "install",
        "--id",
        package,
        "--exact",
        "--source",
        "winget",
        "--version",
        version,
        "--scope",
        "machine",
        "--installer-type",
        installer_type,
        "--silent",
        "--accept-package-agreements",
        "--accept-source-agreements",
        "--disable-interactivity",
    ]);
    line.into_iter().chain(owned(extra)).collect()
}


/// The same install over what is there, whatever its version: only for the way back and for the repair of a marked package at the version it shows.
pub fn forced_arguments(package: &str, version: &str, installer_type: &'static str) -> Vec<String> {
    install_arguments(package, version, installer_type)
        .into_iter()
        .chain(["--force".to_owned()])
        .collect()
}


/// The sleeps taken out of the time of a step, when there was one.
pub fn slept_note(sleeps: u32) -> String {
    if sleeps == 0 {
        String::new()
    } else {
        format!("+slept={sleeps}")
    }
}


/// What a step leaves in the settled audit record: its name, its exit code or why it has none and its sleeps, never a byte it printed.
pub fn step_note(name: &str, ended: &Result<StepResult, DeployRunError>) -> String {
    match ended {
        Ok(done) => {
            let tree = if done.tree_running { "+tree_running" } else { "" };
            let pipe = if done.pipe_held { "+pipe_held" } else { "" };
            format!("{name}=0x{:08X}{tree}{pipe}{}", done.exit, slept_note(done.sleeps))
        }
        Err(DeployRunError::Deadline(sleeps)) => format!("{name}=deadline{}", slept_note(*sleeps)),
        Err(DeployRunError::Stopped) => format!("{name}=stopped"),
        Err(DeployRunError::TooLarge(_)) => format!("{name}=output_capped"),
        Err(DeployRunError::Job(_)) => format!("{name}=no_exit_code"),
    }
}


fn run_step(run: &Run<'_>, name: &str, arguments: &[String], limits: (CaptureMode, u64)) -> Result<StepResult, DeployRunError> {
    let (mode, deadline_seconds) = limits;
    let step = DeployStep {
        program: &run.located.winget,
        arguments,
        vclibs_dir: &run.located.vclibs_dir,
        deadline_seconds,
    };
    let ended = (run.env.run)(&step, mode, &run.env.stop);
    let said = step_note(name, &ended);
    if ended.is_err() {
        warn!(said, "deploy step gave no exit code");
    }
    note(run.trail, said);
    ended
}


/// A run that only reads; none when it gave no exit code or when its output may be cut short. A stop ends the order.
pub fn probe(run: &Run<'_>, name: &str, arguments: &[String]) -> Result<Option<StepResult>, DeployEnd> {
    match run_step(run, name, arguments, (CaptureMode::Probe(PROBE_CAP_BYTES), WINGET_PROBE_SECONDS)) {
        Err(DeployRunError::Stopped) => Err(DeployEnd::Stopped),
        Err(_) => Ok(None),
        Ok(step) => Ok((!step.pipe_held).then_some(step)),
    }
}


/// Asks the source index for the exact Id and version, and for the installer the install will choose; winget itself takes `1.0` for `1.0.0`.
fn resolve(run: &Run<'_>) -> Result<&'static str, DeployEnd> {
    let DeployOrder { package, version, .. } = run.deploy;
    let shown = probe(run, STEP_SHOW, &show_arguments(package, version))?;
    shown
        .map_or(Err(WORD_SHOW_UNREADABLE), |step| {
            judge_shown(step.exit, step.head.expose_secret(), package, version)
        })
        .map_err(failed)
}


pub fn judge_shown(exit: u32, output: &[u8], package: &str, version: &str) -> Result<&'static str, &'static str> {
    match exit {
        0 => parse_show(output).map_or(Err(WORD_SHOW_UNREADABLE), |shown| match shown {
            Shown { id, .. } if id != package => Err(WORD_UNKNOWN_PACKAGE),
            Shown { version: found, .. } if found != version => Err(WORD_UNKNOWN_VERSION),
            Shown { installer_type, .. } => installer_type.ok_or(WORD_NO_APPLICABLE_INSTALLER),
        }),
        EXIT_NO_PACKAGE => Err(WORD_UNKNOWN_PACKAGE),
        EXIT_NO_VERSION => Err(WORD_UNKNOWN_VERSION),
        _ => Err(WORD_SHOW_UNREADABLE),
    }
}


/// The one reading of what is installed: before the install, in the health check and around a rollback.
pub fn package_state(run: &Run<'_>) -> Result<PackageState, DeployEnd> {
    let package = &run.deploy.package;
    probe(run, STEP_LIST, &list_arguments(package)).map(|listed| {
        listed.map_or(PackageState::Unreadable, |step| {
            judge_listed(step.exit, step.head.expose_secret(), package)
        })
    })
}


/// Exactly one whole row with this Id and a version a later order could name; anything else is unreadable.
pub fn judge_listed(exit: u32, output: &[u8], package: &str) -> PackageState {
    match exit {
        0 => parse_winget_list(output, 0, &default_limits())
            .ok()
            .filter(|list| list.skipped.is_empty())
            .and_then(|list| only_version(&list.items, package))
            .map_or(PackageState::Unreadable, PackageState::Installed),
        EXIT_NO_PACKAGE => PackageState::Absent,
        _ => PackageState::Unreadable,
    }
}


fn only_version(items: &[Software], package: &str) -> Option<String> {
    match items {
        [only] if only.id == package => only.version.clone().filter(|version| valid_winget_version(version)),
        _ => None,
    }
}


/// `--force` only when the package is marked and shows exactly the ordered version: over any other one it could go back to an older version.
fn install_line(run: &Run<'_>, installer_type: &'static str, previous: Option<&str>) -> Vec<String> {
    let DeployOrder { package, version, .. } = run.deploy;
    if run.trail.marker.get() == Marker::Found && previous == Some(version.as_str()) {
        note(run.trail, WORD_FORCED.to_owned());
        forced_arguments(package, version, installer_type)
    } else {
        install_arguments(package, version, installer_type)
    }
}


/// Writes the state file, the marker, the restart key, then the intent record, then installs; without one of them nothing is run.
fn install_recorded(run: &Run<'_>, installer_type: &'static str, previous: Option<String>) -> Result<(), DeployEnd> {
    let Run { env, deploy, trail, .. } = run;
    let state = DeployState {
        order: deploy.order,
        package: deploy.package.clone(),
        version: deploy.version.clone(),
        installer_type,
        previous,
    };
    create_deploy_state(&env.state_dir, env.protect, &state).map_err(failed)?;
    trail.state_created.set(true);
    if trail.marker.get() == Marker::Absent {
        create_marker(&env.state_dir, env.protect, &deploy.package).map_err(failed)?;
        trail.marker.set(Marker::Created);
    }
    make_key(run)?;
    (trail.announce)(&state).then_some(()).ok_or(failed(WORD_APPLY_FAILED))?;
    let known = known_before(run, installer_type);
    let ended = run_installer(run, STEP_INSTALL, &install_line(run, installer_type, state.previous.as_deref()));
    let exit = ended.as_ref().ok().map(|done| done.exit);
    let at_work = ended.as_ref().map_or(true, |done| done.tree_running);
    match judge_install(ended) {
        Err(end) if end == failed(WORD_INSTALL_DEADLINE) => check_health(run, known.as_ref()).map_err(after_deadline),
        installed => installed
            .map_err(|end| judge_failure(run, known.as_ref(), (end, at_work), installer_type))
            .and_then(|()| check_health(run, known.as_ref()))
            .map_err(|end| after_failure(run, &state, end, exit)),
    }
}


/// The end of an install that failed: an MSI that left files for the restart, or that Windows Installer may still be working on, waits for that restart whatever its exit code; a stop stays a stop.
fn judge_failure(run: &Run<'_>, known: Option<&PendingTexts>, failure: (DeployEnd, bool), installer_type: &str) -> DeployEnd {
    let (end, at_work) = failure;
    if end == DeployEnd::Stopped || !PENDING_TYPES.contains(&installer_type) {
        end
    } else {
        let judged = judge_pending(run, known).err().unwrap_or(end);
        if at_work {
            failed(WORD_REPAIR_AFTER_RESTART)
        } else {
            judged
        }
    }
}


/// The settle wait, then what the machine shows: nothing left for a restart (first, or a wrong version hides it), exactly the commanded version, and the service running.
fn check_health(run: &Run<'_>, known: Option<&PendingTexts>) -> Result<(), DeployEnd> {
    settle(run.env, u64::from(run.deploy.settle_seconds))?;
    judge_pending(run, known)?;
    (package_state(run)? == PackageState::Installed(run.deploy.version.clone()))
        .then_some(())
        .ok_or(failed(WORD_HEALTH_VERSION))?;
    check_service(run)
}


/// Windows Installer may finish after the job is ended, or never have started: only a healthy machine makes the order a success, and only files that wait for a restart keep their own word.
fn after_deadline(end: DeployEnd) -> DeployEnd {
    match end {
        DeployEnd::Stopped => DeployEnd::Stopped,
        waiting if waiting == failed(WORD_REPAIR_AFTER_RESTART) => waiting,
        DeployEnd::Settled(_) => failed(WORD_INSTALL_DEADLINE),
    }
}


/// One run of winget that changes the machine.
pub fn run_installer(run: &Run<'_>, name: &str, arguments: &[String]) -> Result<StepResult, DeployRunError> {
    run_step(run, name, arguments, (CaptureMode::Mutating(MUTATING_CAP_BYTES), DEPLOY_INSTALL_SECONDS))
}


/// An exit 0 is no success yet, the health check reads the machine.
fn judge_install(ended: Result<StepResult, DeployRunError>) -> Result<(), DeployEnd> {
    match ended {
        Ok(done) if done.exit == 0 => Ok(()),
        Ok(done) => Err(failed(install_word(done.exit))),
        Err(error) => Err(install_end(&error).unwrap_or(failed(WORD_INSTALL_FAILED))),
    }
}


/// The word of a failed install; a code winget gives for an installer that ran, or one not known here, is `install_failed`.
pub fn install_word(exit: u32) -> &'static str {
    match exit {
        EXIT_NO_PACKAGE => WORD_UNKNOWN_PACKAGE,
        EXIT_NO_VERSION => WORD_UNKNOWN_VERSION,
        EXIT_NOT_AN_UPGRADE => WORD_NEWER_INSTALLED,
        EXIT_NO_APPLICABLE_INSTALLER => WORD_NO_APPLICABLE_INSTALLER,
        EXIT_INSTALLER_DOWNLOAD | EXIT_NAME_NOT_RESOLVED | EXIT_SOURCE_CERTIFICATE => WORD_DOWNLOAD_FAILED,
        EXIT_INSTALLER_ABORTED => WORD_INSTALLER_ABORTED,
        EXIT_RESTART_TO_FINISH | EXIT_RESTART_STARTED => WORD_REPAIR_AFTER_RESTART,
        _ => WORD_INSTALL_FAILED,
    }
}


/// Waits before the health check; a stop ends the wait and the order.
pub fn settle(env: &DeployEnv, seconds: u64) -> Result<(), DeployEnd> {
    let limit = seconds.saturating_mul(MILLIS_PER_SECOND);
    let started = (env.clock)();
    (0..=limit)
        .find_map(|_| {
            if env.stop.load(Ordering::SeqCst) {
                Some(Err(DeployEnd::Stopped))
            } else if (env.clock)().saturating_sub(started) >= limit {
                Some(Ok(()))
            } else {
                (env.pause)();
                None
            }
        })
        .unwrap_or(Ok(()))
}


/// The optional service must be running; its state is read, it is never started nor restarted.
pub fn check_service(run: &Run<'_>) -> Result<(), DeployEnd> {
    run.deploy
        .service
        .as_deref()
        .is_none_or(|service| {
            (run.env.service)(service, Duration::from_secs(READ_DEADLINE_SECONDS))
                .inspect_err(|error| warn!(%error, "the service of the deploy cannot be read"))
                .is_ok_and(|info| info.state == ServiceState::Running)
        })
        .then_some(())
        .ok_or(failed(WORD_HEALTH_SERVICE))
}
