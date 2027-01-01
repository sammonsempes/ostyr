use crate::deploy::{line_for, order, slot_taken, text_of, Site, FIRST};
use crate::deploy_executor::{
    ended, fails, job_error, records, result, run_on, says, scripted, steps, Captured, CAP, GH, INSTALL_SECONDS, LIST_ABSENT, LIST_NEWER,
    LOOK_MILLIS, MARKER, NOT_AN_UPGRADE, NO_PACKAGE, PROBE_SECONDS, SETTLE_LOOKS, SETTLE_SECONDS, SHOW_WIX, STATE,
};
use crate::executor_support::{Asked, Place, Reply};
use crate::types::TestResult;
use agent_command::deploy::{DEPLOY_FAILURE_WORDS, DEPLOY_MAX_RUN_SECONDS, MAX_SETTLE_SECONDS};
use agent_command::model::PackageManager;
use agent_windows::deploy::{deploy_body, judge_listed, PackageState};
use agent_windows::deploy_marker::Marker;
use agent_windows::deploy_pending::PENDING_READS;
use agent_windows::deploy_rollback::{way_back, Way};
use agent_windows::deploy_run::{CaptureMode, StepResult, DRAIN_GRACE_SECONDS};
use agent_windows::deploy_show::INSTALLER_TYPES;
use agent_windows::deploy_slot::{begin_deploy, try_winget, DeployEnd, DeployOrder, DeployTrail, LOCK_WAIT_SECONDS};
use agent_windows::deploy_state::DeployState;
use agent_windows::desktop_unit::READ_DEADLINE_SECONDS;
use agent_windows::dispatch::AdminKind;
use agent_windows::error::DeployRunError;
use agent_windows::service::KILL_AND_REAP_SECONDS;
use core_audit::log::genesis_log;
use serde_json::{json, Value};
use std::cell::{Cell, RefCell};
use std::error::Error;
use std::fs::{self, File};
#[cfg(unix)]
use std::io::Read;
#[cfg(unix)]
use std::net::Shutdown;
#[cfg(unix)]
use std::os::fd::OwnedFd;
#[cfg(unix)]
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use sys_windows::types::{DirAclError, ServiceError, ServiceInfo, ServiceState, StartType, SysmonReadError};


/// The version ordered in every test here.
pub const NEW: &str = "2.108.0";


/// The version that was there before.
pub const OLD: &str = "2.107.0";


const INSTALLER_START: u32 = 0x8A15_0006;


const INSTALLER_FAILED: u32 = 0x8A15_0049;


const DOWNLOAD: u32 = 0x8A15_0110;


const NO_INSTALLER: u32 = 0x8A15_0010;


const NO_VERSION: u32 = 0x8A15_0017;


const REFUSED: u32 = 0x8A15_010D;


/// The installer was cancelled.
const ABORTED: u32 = 0x8A15_010C;


/// The steps of an upgrade up to the reading that follows its failed health check.
const UP_TO_FOUND: &str = "show list install list list";


/// The same when the install itself failed: no health check.
pub const FAILED_UP_TO_FOUND: &str = "show list install list";


const WHOLE_WAY: &str = "show list install list list show list install list";


const LONGEST_SHOWS: usize = 2;


const LONGEST_LISTS: usize = 5;


const LONGEST_INSTALLS: usize = 2;


/// The settle waits and the service reads of the longest path.
const EACH_TWICE: u64 = 2;


/// The run before the record of the first install: the reading of what is there.
#[cfg(unix)]
const ANNOUNCE_RUN: usize = 1;


/// The run before the record of the rollback: the `show` of the previous version.
#[cfg(unix)]
const ROLLBACK_SHOW_RUN: usize = 5;


/// The file of a test's own directory that says its service runs.
const SERVICE_UP: &str = "service-up";


/// The file of a state directory that makes its judge refuse it.
const REFUSE: &str = "refuse";


pub fn text(exit: u32, output: String) -> Reply {
    Box::new(move |_stop| Ok(result(exit, output.as_bytes())))
}


pub fn shown(version: &str, kind: &str) -> Reply {
    let whole = String::from_utf8_lossy(SHOW_WIX)
        .replace(OLD, version)
        .replace("Installer Type: wix", &format!("Installer Type: {kind}"));
    text(0, whole)
}


pub fn listed(version: &str) -> Reply {
    text(0, String::from_utf8_lossy(LIST_NEWER).replace(NEW, version))
}


pub fn absent() -> Reply {
    says(NO_PACKAGE, LIST_ABSENT)
}


pub fn exits(exit: u32) -> Reply {
    says(exit, b"")
}


fn with_tree_running() -> Reply {
    Box::new(|_stop| {
        Ok(StepResult {
            tree_running: true,
            ..result(0, b"")
        })
    })
}


pub fn order_of(service: Option<&str>) -> DeployOrder {
    DeployOrder {
        order: order(AdminKind::DeployPackage, FIRST),
        manager: PackageManager::Winget,
        package: GH.to_owned(),
        version: NEW.to_owned(),
        service: service.map(str::to_owned),
        settle_seconds: 0,
    }
}


/// An upgrade from `OLD` to `NEW` with an installer of this type, then these runs.
pub fn upgrade(kind: &str, then: Vec<Reply>) -> Vec<Reply> {
    [shown(NEW, kind), listed(OLD)].into_iter().chain(then).collect()
}


/// A good install of `NEW` whose service is down, up to the step back; then these runs.
fn sick_until_the_step(then: Vec<Reply>) -> Vec<Reply> {
    let before = vec![exits(0), listed(NEW), listed(NEW), shown(OLD, "nullsoft"), listed(NEW)];
    upgrade("nullsoft", before.into_iter().chain(then).collect())
}


/// How many runs carried `--force`; none may ever uninstall.
pub fn forced(asked: &Asked) -> Result<usize, Box<dyn Error>> {
    let list = asked.lock().map_err(|_poisoned| "poisoned")?;
    assert!(list.iter().all(|(arguments, _mode, _deadline)| !arguments.contains("uninstall")));
    Ok(list.iter().filter(|(arguments, _mode, _deadline)| arguments.contains("--force")).count())
}


/// Runs one order to its end: the word, the notes, the steps and the number of forced installs; no state file may be left.
fn settled(replies: Vec<Reply>, service: Option<&str>) -> Result<(String, String, String, usize), Box<dyn Error>> {
    let (made, asked) = scripted(replies)?;
    run_on(&made, &order_of(service));
    let (word, notes, left) = ended(&made)?;
    assert!(!left && DEPLOY_FAILURE_WORDS.contains(&word.as_str()), "{word}");
    let intents = records(&made)?
        .iter()
        .filter(|record| record.get("action") == Some(&json!("command.deploy.rollback")))
        .count();
    let count = forced(&asked)?;
    assert_eq!(intents, count, "each step back has its intent record, and nothing else has one");
    Ok((word, notes, steps(&asked)?, count))
}


/// The word, the end of the notes and the steps of an order that puts nothing back.
fn nothing_run(replies: Vec<Reply>, service: Option<&str>, expected: (&str, &str, &str)) -> TestResult {
    let (word, notes, ran, count) = settled(replies, service)?;
    let (outcome, said, all) = expected;
    assert_eq!((word.as_str(), ran.as_str(), count), (outcome, all, 0), "{notes}");
    last_step(&notes, said)?;
    Ok(())
}


/// The words come last, right after the note of the last step.
fn last_step(notes: &str, said: &str) -> TestResult {
    let before = notes.strip_suffix(said).ok_or_else(|| format!("{notes} does not end with {said}"))?;
    let step = before.trim_end().rsplit(' ').next().ok_or("no step")?;
    assert!(step.contains("=0x"), "{notes}");
    Ok(())
}


#[test]
fn a_service_down_after_an_upgrade_puts_the_previous_version_back() -> TestResult {
    let place: Place = Arc::default();
    let seen = Arc::new(Mutex::new(String::new()));
    let (directory, noted) = (Arc::clone(&place), Arc::clone(&seen));
    let step: Reply = Box::new(move |_stop| {
        let root = directory.lock().map_err(|_poisoned| job_error())?.clone();
        *noted.lock().map_err(|_poisoned| job_error())? = text_of(&root.join("channel.log"));
        Ok(result(0, MARKER))
    });
    let (made, asked) = scripted(sick_until_the_step(vec![step, listed(OLD)]))?;
    *place.lock().map_err(|_poisoned| "poisoned")? = made.root.path().to_path_buf();
    run_late(made, asked, &seen)
}


/// Runs until its clock has settled twice; the service runs from then on only.
fn run_late(site: Site, asked: Asked, seen: &Arc<Mutex<String>>) -> TestResult {
    let mut made = site;
    settling(&mut made)?;
    run_on(&made, &patient(Some(&own_service(&made)?)));
    let (word, notes, left) = ended(&made)?;
    assert_eq!((word.as_str(), left), ("rolled_back", false), "{notes}");
    assert_eq!(
        notes,
        "show=0x00000000 list=0x00000000 install=0x00000000 list=0x00000000 list=0x00000000 show=0x00000000 list=0x00000000 rollback=0x00000000 list=0x00000000 cause=health_service"
    );
    let audit = seen.lock().map_err(|_poisoned| "poisoned")?.clone();
    assert!(audit.contains("command.deploy.rollback"), "the intent record is written before the step");
    let intent = records(&made)?
        .into_iter()
        .find(|record| record.get("action") == Some(&json!("command.deploy.rollback")))
        .ok_or("no intent")?;
    let kept = |key: &str| intent.get(key).cloned().unwrap_or(Value::Null);
    assert_eq!((kept("target"), kept("outcome")), (json!("sequence 11"), json!("success")));
    assert_eq!(
        (kept("parameters"), kept("request_id")),
        (json!({"result": "started"}), json!("command-deploy_package-11"))
    );
    assert_eq!(
        kept("justification"),
        json!("package=GitHub.cli version=2.108.0 installer=nullsoft previous=2.107.0 cause=health_service")
    );
    let list = asked.lock().map_err(|_poisoned| "poisoned")?;
    let lines: Vec<&str> = list.iter().map(|(arguments, _mode, _deadline)| arguments.as_str()).collect();
    let listing = "list --id GitHub.cli --exact --source winget --accept-source-agreements --disable-interactivity";
    let show = |version: &str| {
        format!("show --id GitHub.cli --exact --source winget --version {version} --scope machine --accept-source-agreements --disable-interactivity")
    };
    let install = |version: &str, end: &str| {
        format!("install --id GitHub.cli --exact --source winget --version {version} --scope machine --installer-type nullsoft --silent --accept-package-agreements --accept-source-agreements --disable-interactivity{end}")
    };
    let expected = [
        show(NEW),
        listing.to_owned(),
        install(NEW, ""),
        listing.to_owned(),
        listing.to_owned(),
        show(OLD),
        listing.to_owned(),
        install(OLD, " --force"),
        listing.to_owned(),
    ];
    assert_eq!(lines, expected);
    let limits: Vec<(CaptureMode, u64)> = list.iter().map(|(_arguments, mode, deadline)| (*mode, *deadline)).collect();
    let probe = (CaptureMode::Probe(CAP), PROBE_SECONDS);
    let changing = (CaptureMode::Mutating(CAP), INSTALL_SECONDS);
    assert_eq!(limits, [probe, probe, changing, probe, probe, probe, probe, changing, probe]);
    Ok(())
}


/// A clock only the pauses move; the late service starts at the last look of the second settle wait.
pub fn settling(made: &mut Site) -> TestResult {
    let up = made.root.path().join(SERVICE_UP);
    let looks = Arc::new(AtomicU64::new(0));
    let (counted, now) = (Arc::clone(&looks), Arc::clone(&looks));
    let env = Arc::get_mut(&mut made.env.deploy).ok_or("the environment is shared")?;
    env.clock = Arc::new(move || crate::isolation_common::CLOCK_START + now.load(Ordering::SeqCst) * LOOK_MILLIS);
    env.pause = Arc::new(move || {
        let taken = counted.fetch_add(1, Ordering::SeqCst) + 1;
        if taken >= SETTLE_LOOKS * EACH_TWICE {
            assert!(fs::write(&up, "").is_ok());
        }
    });
    env.service = up_if_told;
    Ok(())
}


/// The service of a test is named after its directory, so parallel tests never share one.
pub fn own_service(made: &Site) -> Result<String, Box<dyn Error>> {
    let name = made.root.path().file_name().and_then(|name| name.to_str()).ok_or("no name")?;
    Ok(name.to_owned())
}


fn up_if_told(name: &str, _wait: Duration) -> Result<ServiceInfo, SysmonReadError> {
    let up = std::env::temp_dir().join(name).join(SERVICE_UP).exists();
    Ok(ServiceInfo {
        state: if up { ServiceState::Running } else { ServiceState::Stopped },
        start_type: StartType::Auto,
        service_type: 0,
        image_path: String::new(),
    })
}


pub fn patient(service: Option<&str>) -> DeployOrder {
    DeployOrder {
        settle_seconds: SETTLE_SECONDS,
        ..order_of(service)
    }
}


#[test]
fn an_installer_that_failed_after_it_changed_the_package_is_undone() -> TestResult {
    [INSTALLER_START, INSTALLER_FAILED].into_iter().try_for_each(|exit| -> TestResult {
        let then = vec![exits(exit), listed(NEW), shown(OLD, "nullsoft"), listed(NEW), exits(0), listed(OLD)];
        let (word, notes, ran, count) = settled(upgrade("nullsoft", then), Some("running"))?;
        assert_eq!((word.as_str(), count), ("rolled_back", 1));
        assert_eq!(ran, "show list install list show list install list");
        assert!(notes.ends_with("rollback=0x00000000 list=0x00000000 cause=install_failed"), "{notes}");
        Ok(())
    })
}


#[test]
fn a_package_the_upgrade_lost_is_put_back() -> TestResult {
    let back = || vec![absent(), shown(OLD, "nullsoft"), absent(), exits(0), listed(OLD)];
    let failed = |install: Reply| [install].into_iter().chain(back()).collect::<Vec<Reply>>();
    let lost = |then: Vec<Reply>, cause: &str| -> TestResult {
        let (word, notes, _ran, count) = settled(upgrade("nullsoft", then), None)?;
        assert_eq!((word.as_str(), count), ("rolled_back", 1));
        assert!(notes.ends_with(&format!("cause={cause}")), "{notes}");
        Ok(())
    };
    lost(failed(exits(REFUSED)), "install_failed")?;
    lost(failed(fails(job_error())), "install_failed")?;
    lost([exits(0), absent()].into_iter().chain(back()).collect(), "health_version")
}


#[test]
fn a_failed_first_install_is_left_in_place() -> TestResult {
    let first = |then: Vec<Reply>| [shown(NEW, "nullsoft"), absent()].into_iter().chain(then).collect::<Vec<Reply>>();
    let sick = first(vec![exits(0), listed(NEW), listed(NEW)]);
    nothing_run(sick, Some("stopped"), ("health_service", "left_in_place=2.108.0", UP_TO_FOUND))?;
    let other = first(vec![exits(0), listed("2.108.0.1000"), listed("2.108.0.1000")]);
    nothing_run(other, None, ("health_version", "left_in_place=2.108.0.1000", UP_TO_FOUND))?;
    let gone = first(vec![exits(INSTALLER_FAILED), absent()]);
    nothing_run(gone, None, ("install_failed", "left_in_place=absent", FAILED_UP_TO_FOUND))?;
    let blind = first(vec![exits(INSTALLER_FAILED), says(0, b"garbage")]);
    nothing_run(blind, None, ("install_failed", "left_in_place=unreadable", FAILED_UP_TO_FOUND))
}


#[test]
fn a_version_already_there_with_its_service_down_is_never_rolled_back() -> TestResult {
    let (word, notes, ran, count) = settled(vec![shown(NEW, "nullsoft"), listed(NEW), listed(NEW)], Some("stopped"))?;
    assert_eq!((word.as_str(), ran.as_str(), count), ("health_service", "show list", 0));
    assert!(notes.ends_with(" already_installed"), "{notes}");
    Ok(())
}


#[test]
fn an_unchanged_machine_keeps_the_word_and_runs_nothing() -> TestResult {
    [
        (INSTALLER_FAILED, "install_failed"),
        (REFUSED, "install_failed"),
        (NOT_AN_UPGRADE, "newer_installed"),
        (DOWNLOAD, "download_failed"),
    ]
    .into_iter()
    .try_for_each(|(exit, word)| {
        let then = vec![exits(exit), listed(OLD), shown(OLD, "nullsoft")];
        nothing_run(upgrade("nullsoft", then), None, (word, "unchanged", FAILED_UP_TO_FOUND))
    })?;
    let silent = vec![exits(0), listed(OLD), listed(OLD), shown(OLD, "nullsoft")];
    nothing_run(upgrade("nullsoft", silent), None, ("health_version", "unchanged", UP_TO_FOUND))
}


#[test]
fn a_new_version_this_order_did_not_install_is_left_alone() -> TestResult {
    [
        (exits(NOT_AN_UPGRADE), "newer_installed"),
        (exits(NO_PACKAGE), "unknown_package"),
        (exits(NO_VERSION), "unknown_version"),
        (exits(DOWNLOAD), "download_failed"),
        (exits(NO_INSTALLER), "no_applicable_installer"),
        (exits(REFUSED), "install_failed"),
        (fails(job_error()), "install_failed"),
    ]
    .into_iter()
    .try_for_each(|(install, word)| {
        let then = vec![install, listed(NEW), shown(OLD, "nullsoft"), listed(NEW), exits(0), listed(OLD)];
        nothing_run(upgrade("nullsoft", then), None, (word, "found=2.108.0", FAILED_UP_TO_FOUND))
    })?;
    let late = vec![
        exits(0),
        listed(OLD),
        listed(NEW),
        shown(OLD, "nullsoft"),
        listed(NEW),
        exits(0),
        listed(OLD),
    ];
    nothing_run(upgrade("nullsoft", late), None, ("health_version", "found=2.108.0", UP_TO_FOUND))
}


#[test]
fn only_a_nullsoft_upgrade_goes_back() -> TestResult {
    INSTALLER_TYPES
        .into_iter()
        .filter(|kind| *kind != "nullsoft")
        .try_for_each(|kind| -> TestResult {
            let printed = if kind == "zip" { "portable (zip)" } else { kind };
            let sick = vec![
                exits(0),
                listed(NEW),
                listed(NEW),
                shown(OLD, printed),
                listed(NEW),
                exits(0),
                listed(OLD),
            ];
            let note = format!("rollback_unsupported={kind} found=2.108.0");
            nothing_run(upgrade(printed, sick), Some("stopped"), ("health_service", &note, UP_TO_FOUND))?;
            let gone = vec![exits(INSTALLER_FAILED), absent(), shown(OLD, printed), absent(), exits(0), listed(OLD)];
            let lost = ("rollback_failed", "found=absent cause=install_failed", FAILED_UP_TO_FOUND);
            nothing_run(upgrade(printed, gone), None, lost)
        })
}


#[test]
fn a_machine_that_shows_neither_version_is_rollback_failed() -> TestResult {
    let other = |version: &str| vec![exits(0), listed(version), listed(version), shown(OLD, "nullsoft"), listed(version)];
    ["2.108.0.1000", "2.108", "2.107.0.1", "12.108.0", "3.0.0"]
        .into_iter()
        .try_for_each(|version| {
            let note = format!("found={version} cause=health_version");
            nothing_run(upgrade("nullsoft", other(version)), None, ("rollback_failed", &note, UP_TO_FOUND))
        })?;
    let blind = vec![exits(INSTALLER_FAILED), says(0, b"garbage"), shown(OLD, "nullsoft")];
    let unread = ("rollback_failed", "found=unreadable cause=install_failed", FAILED_UP_TO_FOUND);
    nothing_run(upgrade("nullsoft", blind), None, unread)?;
    let refused = vec![exits(DOWNLOAD), absent(), shown(OLD, "nullsoft")];
    let lost = ("rollback_failed", "found=absent cause=download_failed", FAILED_UP_TO_FOUND);
    nothing_run(upgrade("nullsoft", refused), None, lost)
}


#[test]
fn a_previous_version_winget_no_longer_offers_with_that_installer_is_unavailable() -> TestResult {
    let other_id = String::from_utf8_lossy(SHOW_WIX)
        .replace("[GitHub.cli]", "[GitHub.other]")
        .replace("Type: wix", "Type: nullsoft");
    [
        text(0, other_id),
        exits(NO_VERSION),
        shown(OLD, "inno"),
        shown("2.107", "nullsoft"),
        fails(DeployRunError::Deadline(0)),
    ]
    .into_iter()
    .try_for_each(|answer| -> TestResult {
        let then = vec![exits(0), listed(NEW), listed(NEW), answer, listed(NEW), exits(0), listed(OLD)];
        let (word, notes, ran, count) = settled(upgrade("nullsoft", then), Some("stopped"))?;
        assert_eq!((word.as_str(), count), ("rollback_unavailable", 0));
        assert_eq!(ran, "show list install list list show");
        assert!(notes.ends_with("found=2.108.0 cause=health_service"), "{notes}");
        Ok(())
    })
}


#[test]
fn a_machine_that_changes_before_the_step_stops_it() -> TestResult {
    [
        (listed(OLD), "2.107.0"),
        (listed("3.0.0"), "3.0.0"),
        (absent(), "absent"),
        (says(0, b"garbage"), "unreadable"),
    ]
    .into_iter()
    .try_for_each(|(again, version)| {
        let then = vec![exits(0), listed(NEW), listed(NEW), shown(OLD, "nullsoft"), again, exits(0), listed(OLD)];
        let note = format!("found={version} cause=health_service");
        let expected = ("rollback_failed", note.as_str(), "show list install list list show list");
        nothing_run(upgrade("nullsoft", then), Some("stopped"), expected)
    })
}


/// A run whose state file this edit changes just before the machine is read again.
fn edited(edit: impl Fn(&str) -> Vec<u8> + Send + 'static) -> Result<(String, String, usize), Box<dyn Error>> {
    let place: Place = Arc::default();
    let directory = Arc::clone(&place);
    let read: Reply = Box::new(move |_stop| {
        let path = directory.lock().map_err(|_poisoned| job_error())?.join(STATE);
        fs::write(&path, edit(&text_of(&path))).map_err(|_error| job_error())?;
        Ok(result(0, LIST_NEWER))
    });
    let then = vec![exits(0), listed(NEW), read, shown(OLD, "nullsoft"), listed(NEW), exits(0), listed(OLD)];
    let (made, asked) = scripted(upgrade("nullsoft", then))?;
    *place.lock().map_err(|_poisoned| "poisoned")? = made.root.path().to_path_buf();
    run_on(&made, &order_of(Some("stopped")));
    let (word, notes, _left) = ended(&made)?;
    Ok((word, notes, forced(&asked)?))
}


#[test]
fn a_state_file_that_is_not_the_run_in_memory_stops_the_step() -> TestResult {
    let line = "11 sensitive 21 GitHub.cli 2.108.0 nullsoft 2.107.0\n";
    let after = [line.as_bytes(), &[u8::MAX]].concat();
    let before = [&[u8::MAX], line.as_bytes()].concat();
    let unreadable = [(before, "state_corrupt"), (after, "state_corrupt")];
    [
        ("12 sensitive 21 GitHub.cli 2.108.0 nullsoft 2.107.0\n", "state_mismatch"),
        ("11 sensitive 22 GitHub.cli 2.108.0 nullsoft 2.107.0\n", "state_mismatch"),
        ("11 sensitive 21 GitHub.other 2.108.0 nullsoft 2.107.0\n", "state_mismatch"),
        ("11 sensitive 21 GitHub.cli 2.108.1 nullsoft 2.107.0\n", "state_mismatch"),
        ("11 sensitive 21 GitHub.cli 2.108.0 wix 2.107.0\n", "state_mismatch"),
        ("11 sensitive 21 GitHub.cli 2.108.0 nullsoft 2.106.0\n", "state_mismatch"),
        ("11 sensitive 21 GitHub.cli 2.108.0 nullsoft -\n", "state_mismatch"),
        ("11 routine 21 GitHub.cli 2.108.0 nullsoft 2.107.0\n", "state_corrupt"),
        ("", "state_corrupt"),
    ]
    .into_iter()
    .map(|(text, note)| (text.as_bytes().to_vec(), note))
    .chain(unreadable)
    .try_for_each(|(bytes, note)| -> TestResult {
        let shown = String::from_utf8_lossy(&bytes).into_owned();
        let (word, notes, count) = edited(move |found| {
            assert_eq!(found, line);
            bytes.clone()
        })?;
        assert_eq!((word.as_str(), count), ("rollback_failed", 0), "{shown}");
        assert!(notes.ends_with(&format!(" {note} found=2.108.0 cause=health_service")), "{shown} {notes}");
        Ok(())
    })?;
    let (word, _notes, count) = edited(|found| found.as_bytes().to_vec())?;
    assert_eq!((word.as_str(), count), ("rollback_failed", 1), "the same file lets the step run");
    Ok(())
}


fn protect_until_refused(path: &Path) -> Result<sys_windows::types::ProtectedDir, ServiceError> {
    if path.join(REFUSE).exists() {
        Err(ServiceError::NotElevated)
    } else {
        crate::isolation_common::protect_plain(path)
    }
}


#[test]
fn a_state_directory_or_file_the_judge_refuses_stops_the_step() -> TestResult {
    let place: Place = Arc::default();
    let directory = Arc::clone(&place);
    let refusing: Reply = Box::new(move |_stop| {
        let root = directory.lock().map_err(|_poisoned| job_error())?.clone();
        fs::write(root.join(REFUSE), "").map_err(|_error| job_error())?;
        Ok(result(0, LIST_NEWER))
    });
    let then = vec![
        exits(0),
        listed(NEW),
        refusing,
        shown(OLD, "nullsoft"),
        listed(NEW),
        exits(0),
        listed(OLD),
    ];
    let (mut made, asked) = scripted(upgrade("nullsoft", then))?;
    Arc::get_mut(&mut made.env.deploy).ok_or("the environment is shared")?.protect = protect_until_refused;
    *place.lock().map_err(|_poisoned| "poisoned")? = made.root.path().to_path_buf();
    run_on(&made, &order_of(Some("stopped")));
    let (word, notes, _left) = ended(&made)?;
    assert_eq!((word.as_str(), forced(&asked)?), ("rollback_failed", 0));
    assert!(notes.contains(" state_corrupt found=2.108.0"), "{notes}");
    let (mut linked, ran) = scripted(sick_until_the_step(vec![exits(0), listed(OLD)]))?;
    Arc::get_mut(&mut linked.env.deploy).ok_or("the environment is shared")?.links = |_file| Ok(EACH_TWICE);
    run_on(&linked, &order_of(Some("stopped")));
    assert_eq!((ended(&linked)?.0.as_str(), forced(&ran)?), ("rollback_failed", 0));
    Ok(())
}


fn refusing_open(path: &Path) -> Result<File, DirAclError> {
    Err(DirAclError::ReparsePoint { path: path.to_path_buf() })
}


#[test]
fn a_state_file_the_judged_open_refuses_stops_the_step() -> TestResult {
    let (mut made, asked) = scripted(sick_until_the_step(vec![exits(0), listed(OLD)]))?;
    Arc::get_mut(&mut made.env.deploy).ok_or("the environment is shared")?.open = refusing_open;
    run_on(&made, &order_of(Some("stopped")));
    let (word, notes, _left) = ended(&made)?;
    assert_eq!((word.as_str(), forced(&asked)?), ("rollback_failed", 0));
    assert_eq!(steps(&asked)?, "show list install list list");
    assert!(notes.ends_with(" state_corrupt found=2.108.0 cause=health_service"), "{notes}");
    Ok(())
}


/// Every write of the audit fails from the run of this reply on; before it the records must be `written`.
#[cfg(unix)]
fn cutting_audit(cut: usize, mut replies: Vec<Reply>, written: &'static [&'static str]) -> Result<(Site, Asked), Box<dyn Error>> {
    let (writer, mut reader) = UnixStream::pair()?;
    let cutter = writer.try_clone()?;
    let answer = replies.remove(cut);
    let cutting: Reply = Box::new(move |stop| {
        let mut bytes = vec![0; CAP];
        let length = if written.is_empty() {
            0
        } else {
            reader.read(&mut bytes).map_err(|_error| job_error())?
        };
        let records = String::from_utf8_lossy(bytes.get(..length).ok_or_else(job_error)?).into_owned();
        assert_eq!(records.lines().count(), written.len(), "{records}");
        assert!(written.iter().all(|action| records.contains(action)), "{records}");
        cutter.shutdown(Shutdown::Write).map_err(|_error| job_error())?;
        answer(stop)
    });
    replies.insert(cut, cutting);
    let (mut made, asked) = scripted(replies)?;
    made.env.audit = Arc::new(genesis_log(File::from(OwnedFd::from(writer))));
    Ok((made, asked))
}


#[cfg(unix)]
#[test]
fn an_audit_that_refuses_an_intent_record_of_the_production_run_stops_its_step() -> TestResult {
    refused_record(ANNOUNCE_RUN, &[], "apply_failed", "show list")?;
    let ran = "show list install list list show list";
    refused_record(ROLLBACK_SHOW_RUN, &["command.deploy.started"], "rollback_failed", ran)
}


/// The order whose audit fails from this run on: its word and its steps, none of them a forced install.
#[cfg(unix)]
fn refused_record(cut: usize, written: &'static [&'static str], word: &str, ran: &str) -> TestResult {
    let (made, asked) = cutting_audit(cut, sick_until_the_step(vec![exits(0), listed(OLD)]), written)?;
    run_on(&made, &order_of(Some("stopped")));
    let line = line_for(&made, "deploy_package", FIRST).ok_or("no line")?;
    assert_eq!(line.pointer("/agent/command/reason"), Some(&json!(word)));
    assert_eq!((steps(&asked)?.as_str(), forced(&asked)?), (ran, 0));
    Ok(())
}


/// The version ordered where only the case of a letter differs.
const CASED_NEW: &str = "2.0-RC";


/// The version that was there before, in the same tests.
const CASED_OLD: &str = "1.0-RC";


/// Runs an order for `CASED_NEW` with a running service: the word and the steps.
fn cased(replies: Vec<Reply>) -> Result<(String, String), Box<dyn Error>> {
    let (made, asked) = scripted(replies)?;
    let deploy = DeployOrder {
        version: CASED_NEW.to_owned(),
        ..order_of(Some("running"))
    };
    run_on(&made, &deploy);
    Ok((ended(&made)?.0, steps(&asked)?))
}


#[test]
fn every_version_and_id_is_compared_case_included() -> TestResult {
    let failed_upgrade = |then: Vec<Reply>| -> Vec<Reply> {
        let before = [
            shown(CASED_NEW, "nullsoft"),
            listed(CASED_OLD),
            exits(INSTALLER_FAILED),
            listed(CASED_NEW),
        ];
        before.into_iter().chain([shown(CASED_OLD, "nullsoft")]).chain(then).collect()
    };
    let lower_read_back = failed_upgrade(vec![listed(CASED_NEW), exits(0), listed("1.0-rc")]);
    let lower_second_list = failed_upgrade(vec![listed("2.0-rc"), exits(0), listed(CASED_OLD)]);
    let lower_health = vec![
        shown(CASED_NEW, "nullsoft"),
        listed(CASED_OLD),
        exits(0),
        listed("2.0-rc"),
        listed("2.0-rc"),
    ];
    let lower_present = vec![shown(CASED_NEW, "nullsoft"), listed("2.0-rc"), exits(NOT_AN_UPGRADE), listed("2.0-rc")];
    let cases = [
        (lower_read_back, "rollback_failed", "show list install list show list install list"),
        (lower_second_list, "rollback_failed", "show list install list show list"),
        (lower_health, "rollback_failed", "show list install list list"),
        (lower_present, "newer_installed", FAILED_UP_TO_FOUND),
        (vec![shown("2.0-rc", "nullsoft")], "unknown_version", "show"),
    ];
    cases.into_iter().try_for_each(|(replies, word, ran)| -> TestResult {
        assert_eq!(cased(replies)?, (word.to_owned(), ran.to_owned()));
        Ok(())
    })?;
    let lower_id = String::from_utf8_lossy(SHOW_WIX)
        .replace("[GitHub.cli]", "[github.cli]")
        .replace(OLD, CASED_NEW);
    assert_eq!(cased(vec![text(0, lower_id)])?, ("unknown_package".to_owned(), "show".to_owned()));
    let row = String::from_utf8_lossy(LIST_NEWER).replace("GitHub.cli", "github.cli");
    assert_eq!(judge_listed(0, row.as_bytes(), GH), PackageState::Unreadable);
    let run = DeployState {
        order: order(AdminKind::DeployPackage, FIRST),
        package: GH.to_owned(),
        version: CASED_NEW.to_owned(),
        installer_type: "nullsoft",
        previous: Some(CASED_OLD.to_owned()),
    };
    ["1.0-rc", "2.0-rc"].into_iter().for_each(|found| {
        let shown_now = PackageState::Installed(found.to_owned());
        assert_eq!(way_back(&run, &shown_now, "health_service", Some(0)), Way::Refuse, "{found}");
    });
    Ok(())
}


#[test]
fn without_its_intent_record_nothing_is_put_back() -> TestResult {
    let (made, asked) = scripted(sick_until_the_step(vec![exits(0), listed(OLD)]))?;
    let trail = DeployTrail {
        announce: &|_state| true,
        rollback: &|_state, cause| cause != "health_service",
        state_created: Cell::new(false),
        marker: Cell::new(Marker::Absent),
        key_made: Cell::new(false),
        notes: RefCell::new(Vec::new()),
    };
    let end = deploy_body(&made.env.deploy, &order_of(Some("stopped")), &trail);
    assert_eq!(end, DeployEnd::Settled(Err("rollback_failed")));
    assert_eq!((forced(&asked)?, steps(&asked)?.as_str()), (0, "show list install list list show list"));
    let notes = trail.notes.take().join(" ");
    assert!(notes.ends_with("found=2.108.0 cause=health_service"), "{notes}");
    Ok(())
}


#[test]
fn a_step_back_that_is_not_clean_or_not_shown_is_rollback_failed_and_never_repeated() -> TestResult {
    [
        (exits(0), listed(NEW), "rollback=0x00000000 list=0x00000000 found=2.108.0"),
        (exits(0), listed("2.107.0.1"), "rollback=0x00000000 list=0x00000000 found=2.107.0.1"),
        (exits(0), absent(), "rollback=0x00000000 list=0x8A150014 found=absent"),
        (exits(INSTALLER_FAILED), listed(OLD), "rollback=0x8A150049 list=0x00000000 found=2.107.0"),
        (
            with_tree_running(),
            listed(OLD),
            "rollback=0x00000000+tree_running list=0x00000000 found=2.107.0",
        ),
        (
            fails(DeployRunError::Deadline(0)),
            listed(OLD),
            "rollback=deadline list=0x00000000 found=2.107.0",
        ),
        (fails(job_error()), listed(OLD), "rollback=no_exit_code list=0x00000000 found=2.107.0"),
    ]
    .into_iter()
    .try_for_each(|(step, after, said)| -> TestResult {
        let then = vec![
            exits(INSTALLER_FAILED),
            listed(NEW),
            shown(OLD, "nullsoft"),
            listed(NEW),
            step,
            after,
            exits(0),
            listed(OLD),
        ];
        let (word, notes, ran, count) = settled(upgrade("nullsoft", then), Some("running"))?;
        assert_eq!((word.as_str(), count), ("rollback_failed", 1), "{said}");
        assert_eq!(ran, "show list install list show list install list");
        assert!(notes.ends_with(&format!("{said} cause=install_failed")), "{notes}");
        Ok(())
    })
}


#[test]
fn the_previous_version_with_its_service_still_down_is_rollback_failed() -> TestResult {
    let (word, notes, ran, count) = settled(sick_until_the_step(vec![exits(0), listed(OLD), exits(0)]), Some("stopped"))?;
    assert_eq!((word.as_str(), ran.as_str(), count), ("rollback_failed", WHOLE_WAY, 1));
    assert!(notes.ends_with("found=2.107.0 cause=health_service"), "{notes}");
    Ok(())
}


#[test]
fn an_install_past_its_deadline_is_never_rolled_back() -> TestResult {
    [(listed(NEW), Some("stopped")), (listed("3.0.0"), None), (absent(), None)]
        .into_iter()
        .try_for_each(|(after, service)| -> TestResult {
            let then = vec![
                fails(DeployRunError::Deadline(0)),
                after,
                listed(NEW),
                shown(OLD, "nullsoft"),
                listed(NEW),
                exits(0),
            ];
            let (word, _notes, ran, count) = settled(upgrade("nullsoft", then), service)?;
            assert_eq!((word.as_str(), ran.as_str(), count), ("install_deadline", FAILED_UP_TO_FOUND, 0));
            Ok(())
        })
}


#[test]
fn a_stop_at_any_step_of_the_way_back_writes_no_line_and_keeps_the_state() -> TestResult {
    let stop = || fails(DeployRunError::Stopped);
    let flagged: Reply = Box::new(|stopping| {
        stopping.store(true, Ordering::SeqCst);
        Ok(result(0, b""))
    });
    let before = || upgrade("nullsoft", vec![exits(0), listed(NEW)]);
    let cases: Vec<(Vec<Reply>, &str)> = vec![
        (vec![stop()], UP_TO_FOUND),
        (vec![listed(NEW), stop()], "show list install list list show"),
        (vec![listed(NEW), shown(OLD, "nullsoft"), stop()], "show list install list list show list"),
        (
            vec![listed(NEW), shown(OLD, "nullsoft"), listed(NEW), stop()],
            "show list install list list show list install",
        ),
        (
            vec![listed(NEW), shown(OLD, "nullsoft"), listed(NEW), flagged],
            "show list install list list show list install",
        ),
        (vec![listed(NEW), shown(OLD, "nullsoft"), listed(NEW), exits(0), stop()], WHOLE_WAY),
    ];
    cases.into_iter().try_for_each(|(then, expected)| -> TestResult {
        let (made, asked) = scripted(before().into_iter().chain(then).chain([listed(OLD)]).collect())?;
        run_on(&made, &order_of(Some("stopped")));
        assert_eq!((text_of(&made.spool).as_str(), steps(&asked)?.as_str()), ("", expected));
        assert!(!text_of(&made.log_path).contains("\"command.deploy_package\""));
        assert!(made.root.path().join(STATE).exists());
        Ok(())
    })
}


#[test]
fn the_winget_lock_is_held_during_every_step_of_the_way_back() -> TestResult {
    let lock: Arc<Mutex<Option<agent_windows::types::WingetLock>>> = Arc::default();
    let guarded = |inner: Reply| -> Reply {
        let shared = Arc::clone(&lock);
        Box::new(move |stop| {
            let taken = shared
                .lock()
                .ok()
                .and_then(|kept| kept.as_ref().map(|winget| try_winget(winget).is_none()));
            (taken == Some(true)).then_some(()).ok_or_else(job_error)?;
            inner(stop)
        })
    };
    let place: Place = Arc::default();
    let directory = Arc::clone(&place);
    let starting: Reply = Box::new(move |_stop| {
        let root = directory.lock().map_err(|_poisoned| job_error())?.clone();
        fs::write(root.join(SERVICE_UP), "").map_err(|_error| job_error())?;
        Ok(result(0, b""))
    });
    let replies = sick_until_the_step(vec![starting, listed(OLD)]).into_iter().map(guarded).collect();
    let (mut made, asked) = scripted(replies)?;
    *lock.lock().map_err(|_poisoned| "poisoned")? = Some(Arc::clone(&made.env.deploy.winget));
    let reads = Arc::get_mut(&mut made.env.deploy).ok_or("the environment is shared")?;
    reads.service = up_if_told;
    *place.lock().map_err(|_poisoned| "poisoned")? = made.root.path().to_path_buf();
    run_on(&made, &order_of(Some(&own_service(&made)?)));
    assert_eq!((ended(&made)?.0.as_str(), steps(&asked)?.as_str()), ("rolled_back", WHOLE_WAY));
    assert!(made.env.deploy.winget.try_lock().is_ok() && !slot_taken(&made));
    Ok(())
}


#[test]
fn no_byte_winget_prints_on_the_way_back_reaches_a_log_the_audit_or_the_line() -> TestResult {
    let marked_show = || {
        text(
            0,
            format!("{}  PEERBYTES\r\n", String::from_utf8_lossy(SHOW_WIX)).replace("Type: wix", "Type: nullsoft"),
        )
    };
    let marked_list = |version: &str| {
        text(
            0,
            String::from_utf8_lossy(LIST_NEWER)
                .replace(NEW, version)
                .replace("GitHub CLI", "PEERBYTES "),
        )
    };
    let until = |then: Vec<Reply>| {
        let before = vec![says(0, MARKER), marked_list(NEW), marked_list(NEW)];
        upgrade("nullsoft", before.into_iter().chain(then).collect())
    };
    let cases = vec![
        (until(vec![says(1, MARKER)]), "rollback_unavailable"),
        (until(vec![marked_show(), says(0, MARKER)]), "rollback_failed"),
        (
            until(vec![marked_show(), marked_list(NEW), says(1, MARKER), says(1, MARKER)]),
            "rollback_failed",
        ),
        (
            until(vec![marked_show(), marked_list(NEW), says(0, MARKER), marked_list(OLD)]),
            "rollback_failed",
        ),
    ];
    cases.into_iter().try_for_each(|(replies, word)| -> TestResult {
        let (made, _asked) = scripted(replies)?;
        let captured = Captured(Arc::new(Mutex::new(Vec::new())));
        let log = logged(&captured, || run_on(&made, &order_of(Some("stopped"))))?;
        assert_eq!(ended(&made)?.0, word);
        assert!(log.contains("deploy settled") && log.contains(word), "{log}");
        [log, text_of(&made.log_path), text_of(&made.spool)]
            .iter()
            .for_each(|said| assert!(!said.contains("PEERBYTES"), "{said}"));
        Ok(())
    })
}


/// Every log line of this thread while `work` runs.
pub fn logged(captured: &Captured, work: impl FnOnce()) -> Result<String, Box<dyn Error>> {
    let writer = captured.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    tracing::subscriber::with_default(subscriber, work);
    Ok(String::from_utf8(captured.0.lock().map_err(|_poisoned| "poisoned")?.clone())?)
}


#[test]
fn the_longest_path_fits_the_time_of_a_deployment() -> TestResult {
    let (mut made, asked) = scripted(sick_until_the_step(vec![exits(0), listed(OLD)]))?;
    let env = Arc::get_mut(&mut made.env.deploy).ok_or("the environment is shared")?;
    env.service = |_name, _wait| Err(SysmonReadError::WorkerFailed);
    run_on(&made, &order_of(Some("unread")));
    assert_eq!(ended(&made)?.0, "rollback_failed");
    let list = asked.lock().map_err(|_poisoned| "poisoned")?;
    let made_of = |word: &str| list.iter().filter(|(arguments, _mode, _deadline)| arguments.starts_with(word)).count();
    assert_eq!(
        (made_of("show "), made_of("list "), made_of("install ")),
        (LONGEST_SHOWS, LONGEST_LISTS, LONGEST_INSTALLS)
    );
    let steps: u64 = list
        .iter()
        .map(|(_arguments, _mode, deadline)| deadline + DRAIN_GRACE_SECONDS + KILL_AND_REAP_SECONDS)
        .sum();
    let waits = EACH_TWICE * (u64::from(MAX_SETTLE_SECONDS) + READ_DEADLINE_SECONDS);
    let looks = EACH_TWICE * u64::try_from(PENDING_READS)? * (READ_DEADLINE_SECONDS + 1);
    let total = LOCK_WAIT_SECONDS + steps + waits + looks;
    assert!(total <= DEPLOY_MAX_RUN_SECONDS, "{total}");
    Ok(())
}


#[test]
fn each_row_of_the_table_wins_over_the_ones_below_it() -> TestResult {
    let state = |kind, previous: Option<&str>| DeployState {
        order: order(AdminKind::DeployPackage, FIRST),
        package: GH.to_owned(),
        version: NEW.to_owned(),
        installer_type: kind,
        previous: previous.map(str::to_owned),
    };
    let at = |version: &str| PackageState::Installed(version.to_owned());
    let keep = |note: &str| Way::Keep(note.to_owned());
    let nullsoft = state("nullsoft", Some(OLD));
    let wix = state("wix", Some(OLD));
    let back = || Way::PutBack(OLD.to_owned());
    let ran = Some(INSTALLER_FAILED);
    let cases = [
        (
            &state("nullsoft", None),
            at(NEW),
            "health_service",
            Some(0),
            keep("left_in_place=2.108.0"),
        ),
        (&nullsoft, at(OLD), "health_service", Some(0), keep("unchanged")),
        (&wix, at(OLD), "download_failed", Some(DOWNLOAD), keep("unchanged")),
        (&nullsoft, PackageState::Absent, "health_service", Some(0), back()),
        (&nullsoft, PackageState::Absent, "newer_installed", Some(NOT_AN_UPGRADE), Way::Refuse),
        (&wix, PackageState::Unreadable, "health_version", Some(0), Way::Refuse),
        (&wix, at("3.0.0"), "newer_installed", Some(NOT_AN_UPGRADE), keep("found=3.0.0")),
        (&wix, at("3.0.0"), "install_failed", ran, keep("rollback_unsupported=wix found=3.0.0")),
        (&nullsoft, at("3.0.0"), "health_service", Some(0), Way::Refuse),
        (&nullsoft, at(NEW), "health_service", Some(0), back()),
        (&nullsoft, at(NEW), "install_failed", ran, back()),
        (&nullsoft, at(NEW), "install_failed", None, keep("found=2.108.0")),
    ];
    cases.into_iter().for_each(|(run, found, cause, exit, expected)| {
        assert_eq!(way_back(run, &found, cause, exit), expected, "{cause} {found:?} {exit:?}");
    });
    Ok(())
}


#[test]
fn an_update_is_looked_for_in_its_slot_before_its_marker() -> TestResult {
    let (made, _asked) = scripted(Vec::new())?;
    fs::write(made.root.path().join("update"), "a file where the directory should be")?;
    let looked = |held: bool| -> Result<bool, Box<dyn Error>> {
        made.env.update.slot.store(held, Ordering::SeqCst);
        let captured = Captured(Arc::new(Mutex::new(Vec::new())));
        let log = logged(&captured, || assert_eq!(begin_deploy(&made.env, order_of(None)), Err("busy")))?;
        Ok(log.contains("the pending marker cannot be looked up"))
    };
    assert!(looked(false)?, "the marker is read once the slot is free");
    assert!(!looked(true)?, "a held slot answers before the marker is read");
    assert!(line_for(&made, "deploy_package", FIRST).is_none());
    Ok(())
}


#[test]
fn an_installer_that_stops_by_itself_has_its_word_and_the_way_back_of_a_failed_install() -> TestResult {
    let aborted = |kind: &str, now: Reply| upgrade(kind, vec![exits(ABORTED), now, shown(OLD, "nullsoft"), absent(), exits(0), listed(OLD)]);
    let kept: Vec<(Reply, &str)> = vec![(listed(OLD), "unchanged"), (listed(NEW), "rollback_unsupported=inno found=2.108.0")];
    kept.into_iter()
        .try_for_each(|(now, said)| -> TestResult { nothing_run(aborted("inno", now), None, ("installer_aborted", said, FAILED_UP_TO_FOUND)) })?;
    let gone = ("rollback_failed", "found=absent cause=installer_aborted", FAILED_UP_TO_FOUND);
    nothing_run(aborted("inno", absent()), None, gone)?;
    let (word, notes, _ran, count) = settled(aborted("nullsoft", absent()), None)?;
    assert_eq!((word.as_str(), count), ("rolled_back", 1));
    assert!(notes.ends_with(" cause=installer_aborted"), "{notes}");
    let first = vec![shown(NEW, "inno"), absent(), exits(ABORTED), absent()];
    nothing_run(first, None, ("installer_aborted", "left_in_place=absent", FAILED_UP_TO_FOUND))
}


#[test]
fn an_aborted_inno_install_is_asked_once_and_waits_for_nothing() -> TestResult {
    let (mut made, asked) = scripted(upgrade("inno", vec![exits(ABORTED), listed(OLD)]))?;
    settling(&mut made)?;
    let before = (made.env.deploy.clock)();
    run_on(&made, &patient(None));
    let (word, notes, _left) = ended(&made)?;
    assert_eq!((word.as_str(), (made.env.deploy.clock)()), ("installer_aborted", before));
    assert!(notes.ends_with(" install=0x8A15010C list=0x00000000 unchanged"), "{notes}");
    let list = asked.lock().map_err(|_poisoned| "poisoned")?;
    let installs: Vec<&String> = list
        .iter()
        .map(|(arguments, _mode, _deadline)| arguments)
        .filter(|line| line.starts_with("install "))
        .collect();
    assert!(
        installs.len() == 1 && installs.iter().all(|line| line.ends_with(" --custom /SUPPRESSMSGBOXES")),
        "{installs:?}"
    );
    Ok(())
}
