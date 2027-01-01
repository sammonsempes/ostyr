use crate::deploy::{
    command, deploy_action, drain, line_for, mark, order, reason_of, site_over, slot_freed, slot_taken, text_of, until, wait_for, Site,
};
use crate::deploy::{FIRST, SECOND, THIRD};
use crate::executor_support::{Asked, Reply};
use crate::types::TestResult;
use agent_channel::blocking::spawn_named;
use agent_command::model::{KeyClass, PackageManager};
use agent_windows::deploy::deploy_body;
use agent_windows::deploy_interrupted::settle_interrupted;
use agent_windows::deploy_run::{CaptureMode, DeployStep, StepResult};
use agent_windows::deploy_slot::{begin_deploy, run_deploy, DeployEnd, DeployEnv, DeployOrder, DeployTrail};
use agent_windows::deploy_state::{create_deploy_state, DeployState};
use agent_windows::dispatch::AdminKind;
use agent_windows::error::DeployRunError;
use agent_windows::outcome::OutcomeSink;
use agent_windows::update_stage::{begin_update, update_order};
use agent_windows::winget_find::{FindError, Located};
use secrecy::SecretSlice;
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::fs::{self, File};
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use sys_windows::types::{ConsoleError, ProtectedDir, ServiceError, ServiceInfo, ServiceState, StartType, SysmonReadError};
use tempfile::tempdir;


pub const SHOW_WIX: &[u8] = include_bytes!("../fixtures/winget-show-wix.bin");


pub const LIST_ABSENT: &[u8] = include_bytes!("../fixtures/winget-list-absent.bin");


/// 2.108.0 installed.
pub const LIST_NEWER: &[u8] = include_bytes!("../fixtures/winget-list-current.bin");


/// 2.107.0 installed, the version `SHOW_WIX` resolves.
pub const LIST_WANTED: &[u8] = include_bytes!("../fixtures/winget-list-old.bin");


pub const GH: &str = "GitHub.cli";


const WANTED: &str = "2.107.0";


pub const NO_PACKAGE: u32 = 0x8A15_0014;


pub const NOT_AN_UPGRADE: u32 = 0x8A15_002B;


pub const STATE: &str = "deploy-state";


pub const MARKER: &[u8] = b"PEERBYTES";


pub const SETTLE_SECONDS: u32 = 300;


pub const SETTLE_LOOKS: u64 = 3_000;


pub const LOOK_MILLIS: u64 = 100;


pub const PROBE_SECONDS: u64 = 60;


pub const INSTALL_SECONDS: u64 = 900;


pub const CAP: usize = 65_536;


const READ_SECONDS: u64 = 5;


const UPDATE_BYTES: u64 = 1;


const DIGEST_CHARS: usize = 64;


const SIGNATURE_BYTES: usize = 64;


const UNKNOWN_STATE: u32 = 8;


const LEN_TWO: usize = 2;


pub fn result(exit: u32, output: &[u8]) -> StepResult {
    StepResult {
        exit,
        head: SecretSlice::from(output.to_vec()),
        dropped: 0,
        pipe_held: false,
        tree_running: false,
        sleeps: 0,
    }
}


pub fn says(exit: u32, output: &'static [u8]) -> Reply {
    Box::new(move |_stop| Ok(result(exit, output)))
}


pub fn fails(error: DeployRunError) -> Reply {
    Box::new(move |_stop| Err(error))
}


pub fn job_error() -> DeployRunError {
    DeployRunError::Job(ConsoleError::Windows { operation: "x", code: 1 })
}


fn located() -> Result<Located, FindError> {
    Ok(Located {
        winget: "winget-path".to_owned(),
        vclibs_dir: "vclibs-path".to_owned(),
    })
}


pub fn service_double(name: &str, wait: Duration) -> Result<ServiceInfo, SysmonReadError> {
    let state = match name {
        "running" => Ok(ServiceState::Running),
        "stopped" => Ok(ServiceState::Stopped),
        "start_pending" => Ok(ServiceState::StartPending),
        "stop_pending" => Ok(ServiceState::StopPending),
        "continue_pending" => Ok(ServiceState::ContinuePending),
        "pause_pending" => Ok(ServiceState::PausePending),
        "paused" => Ok(ServiceState::Paused),
        "other" => Ok(ServiceState::Other(UNKNOWN_STATE)),
        _ => Err(SysmonReadError::WorkerFailed),
    }?;
    (wait == Duration::from_secs(READ_SECONDS))
        .then_some(())
        .ok_or(SysmonReadError::WorkerFailed)?;
    Ok(ServiceInfo {
        state,
        start_type: StartType::Auto,
        service_type: 0,
        image_path: String::new(),
    })
}


/// A site whose winget runs are `replies` in order; a run past the last one fails.
pub fn scripted(replies: Vec<Reply>) -> Result<(Site, Asked), Box<dyn std::error::Error>> {
    let asked: Asked = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&asked);
    let script = Mutex::new(VecDeque::from(replies));
    let run = move |step: &DeployStep<'_>, mode: CaptureMode, stop: &AtomicBool| {
        let found = step.program == "winget-path" && step.vclibs_dir == "vclibs-path";
        found.then_some(()).ok_or_else(job_error)?;
        if let Ok(mut list) = seen.lock() {
            list.push((step.arguments.join(" "), mode, step.deadline_seconds));
        }
        let reply = script.lock().ok().and_then(|mut waiting| waiting.pop_front());
        reply.map_or_else(|| Err(job_error()), |answer| answer(stop))
    };
    let made = site_over(
        |base| DeployEnv {
            body: deploy_body,
            run: Arc::new(run),
            locate: located,
            service: service_double,
            ..base
        },
        spawn_named,
        None,
    )?;
    Ok((made, asked))
}


fn deploy_of(version: &str, service: Option<&str>) -> DeployOrder {
    DeployOrder {
        order: order(AdminKind::DeployPackage, FIRST),
        manager: PackageManager::Winget,
        package: GH.to_owned(),
        version: version.to_owned(),
        service: service.map(str::to_owned),
        settle_seconds: 0,
    }
}


pub fn run_on(made: &Site, deploy: &DeployOrder) {
    run_deploy(&made.env.deploy, (&made.env.audit, &made.env.context, &made.env.outcomes), deploy);
}


/// The steps that ran, by their first word.
pub fn steps(asked: &Asked) -> Result<String, Box<dyn std::error::Error>> {
    let list = asked.lock().map_err(|_poisoned| "poisoned")?;
    let words: Vec<&str> = list
        .iter()
        .filter_map(|(arguments, _mode, _deadline)| arguments.split(' ').next())
        .collect();
    Ok(words.join(" "))
}


pub fn records(made: &Site) -> Result<Vec<Value>, Box<dyn std::error::Error>> {
    Ok(text_of(&made.log_path).lines().map(serde_json::from_str).collect::<Result<_, _>>()?)
}


/// The reason of the only outcome line, the notes of the last audit record, and whether the state file is still there.
pub fn ended(made: &Site) -> Result<(String, String, bool), Box<dyn std::error::Error>> {
    assert_eq!(text_of(&made.spool).lines().count(), 1);
    let line = line_for(made, "deploy_package", FIRST).ok_or("no line")?;
    let text = |value: &Value, pointer: &str| value.pointer(pointer).and_then(Value::as_str).unwrap_or("none").to_owned();
    let reason = text(&line, "/agent/command/reason");
    let outcome = if reason == "ok" { "success" } else { "failure" };
    assert_eq!(text(&line, "/event/outcome"), outcome);
    let all = records(made)?;
    let marker = json!("command.deploy.marker");
    let last = all.iter().rfind(|record| record.get("action") != Some(&marker)).ok_or("no record")?;
    assert_eq!(
        (text(last, "/action"), text(last, "/outcome")),
        ("command.deploy_package".to_owned(), outcome.to_owned())
    );
    Ok((reason, text(last, "/justification"), made.root.path().join(STATE).exists()))
}


/// Runs one order to its end: the reason, the notes and the steps; no state file may be left.
fn settled(replies: Vec<Reply>, deploy: &DeployOrder) -> Result<(String, String, String), Box<dyn std::error::Error>> {
    let (made, asked) = scripted(replies)?;
    run_on(&made, deploy);
    let (reason, notes, left) = ended(&made)?;
    assert!(!left, "a settled order left its state file");
    Ok((reason, notes, steps(&asked)?))
}


pub fn wanted() -> DeployOrder {
    deploy_of(WANTED, None)
}


#[test]
fn a_first_install_writes_its_state_then_its_intent_then_installs_reads_back_and_reports() -> TestResult {
    let spy = Arc::new(Mutex::new((String::new(), String::new(), String::new())));
    let root = Arc::new(Mutex::new(std::path::PathBuf::new()));
    let (writer, place) = (Arc::clone(&spy), Arc::clone(&root));
    let install: Reply = Box::new(move |_stop| {
        let directory = place.lock().map_err(|_poisoned| job_error())?.clone();
        let read = |name: &str| text_of(&directory.join(name));
        *writer.lock().map_err(|_poisoned| job_error())? = (read(STATE), read("channel.log"), read("spool"));
        Ok(result(0, MARKER))
    });
    let (made, asked) = scripted(vec![says(0, SHOW_WIX), says(NO_PACKAGE, LIST_ABSENT), install, says(0, LIST_WANTED)])?;
    *root.lock().map_err(|_poisoned| "poisoned")? = made.root.path().to_path_buf();
    run_on(&made, &deploy_of(WANTED, Some("running")));
    let (reason, notes, left) = ended(&made)?;
    assert_eq!((reason.as_str(), left), ("ok", false));
    assert_eq!(notes, "show=0x00000000 list=0x8A150014 install=0x00000000 list=0x00000000");
    let (state, audit, spool) = spy.lock().map_err(|_poisoned| "poisoned")?.clone();
    assert_eq!(state, "11 sensitive 21 GitHub.cli 2.107.0 wix -\n");
    assert!(audit.contains("command.deploy.started") && !audit.contains("\"command.deploy_package\""));
    assert_eq!(spool, "");
    let all = records(&made)?;
    let started = all.first().ok_or("no record")?;
    assert_eq!(started.get("action"), Some(&json!("command.deploy.started")));
    assert_eq!(started.get("target"), Some(&json!("sequence 11")));
    assert_eq!(started.get("parameters"), Some(&json!({"result": "started"})));
    assert_eq!(
        started.get("justification"),
        Some(&json!("package=GitHub.cli version=2.107.0 installer=wix previous=-"))
    );
    let list = asked.lock().map_err(|_poisoned| "poisoned")?;
    let limits: Vec<(CaptureMode, u64)> = list.iter().map(|(_arguments, mode, deadline)| (*mode, *deadline)).collect();
    let probe = (CaptureMode::Probe(CAP), PROBE_SECONDS);
    assert_eq!(limits, [probe, probe, (CaptureMode::Mutating(CAP), INSTALL_SECONDS), probe]);
    let lines: Vec<&str> = list.iter().map(|(arguments, _mode, _deadline)| arguments.as_str()).collect();
    let listing = "list --id GitHub.cli --exact --source winget --accept-source-agreements --disable-interactivity";
    assert_eq!(
        lines,
        [
            "show --id GitHub.cli --exact --source winget --version 2.107.0 --scope machine --accept-source-agreements --disable-interactivity",
            listing,
            "install --id GitHub.cli --exact --source winget --version 2.107.0 --scope machine --installer-type wix --silent --accept-package-agreements --accept-source-agreements --disable-interactivity",
            listing
        ]
    );
    Ok(())
}


#[test]
fn the_previous_version_is_in_the_state_and_in_the_intent() -> TestResult {
    let (made, _asked) = scripted(vec![
        says(0, SHOW_WIX),
        says(0, LIST_NEWER),
        says(NOT_AN_UPGRADE, b""),
        says(0, LIST_NEWER),
    ])?;
    run_on(&made, &wanted());
    assert_eq!(ended(&made)?.0, "newer_installed");
    let started = records(&made)?.first().cloned().ok_or("no record")?;
    assert_eq!(
        started.get("justification"),
        Some(&json!("package=GitHub.cli version=2.107.0 installer=wix previous=2.108.0"))
    );
    Ok(())
}


#[test]
fn a_version_already_there_is_ok_at_once_and_never_installed() -> TestResult {
    let replies = || vec![says(0, SHOW_WIX), says(0, LIST_WANTED)];
    let patient = DeployOrder {
        settle_seconds: SETTLE_SECONDS,
        ..deploy_of(WANTED, Some("running"))
    };
    let (made, asked) = scripted(replies())?;
    run_on(&made, &patient);
    let (reason, notes, left) = ended(&made)?;
    assert_eq!((reason.as_str(), left), ("ok", false));
    assert_eq!(notes, "show=0x00000000 list=0x00000000 already_installed");
    assert_eq!((steps(&asked)?.as_str(), records(&made)?.len()), ("show list", 1));
    let (sick, noted, ran) = settled(replies(), &deploy_of(WANTED, Some("stopped")))?;
    assert_eq!((sick.as_str(), ran.as_str()), ("health_service", "show list"));
    assert!(noted.ends_with("already_installed"));
    Ok(())
}


#[test]
fn a_service_in_any_state_but_running_is_not_healthy() -> TestResult {
    [
        "stopped",
        "start_pending",
        "stop_pending",
        "continue_pending",
        "pause_pending",
        "paused",
        "other",
    ]
    .iter()
    .try_for_each(|state| -> TestResult {
        let replies = vec![says(0, SHOW_WIX), says(0, LIST_WANTED)];
        let (reason, _notes, ran) = settled(replies, &deploy_of(WANTED, Some(state)))?;
        assert_eq!((reason.as_str(), ran.as_str()), ("health_service", "show list"), "{state}");
        Ok(())
    })
}


#[test]
fn a_refused_order_runs_nothing() -> TestResult {
    let apt = DeployOrder {
        manager: PackageManager::Apt,
        ..wanted()
    };
    let protected = DeployOrder {
        package: "Microsoft.AppInstaller".to_owned(),
        ..wanted()
    };
    [
        (apt, "wrong_manager"),
        (protected, "protected_package"),
        (deploy_of(WANTED, Some("a@b")), "service_name_refused"),
    ]
    .iter()
    .try_for_each(|(deploy, word)| -> TestResult {
        let replies = vec![says(0, SHOW_WIX), says(NO_PACKAGE, LIST_ABSENT), says(0, b""), says(0, LIST_WANTED)];
        let (reason, notes, ran) = settled(replies, deploy)?;
        assert_eq!((reason.as_str(), notes.as_str(), ran.as_str()), (*word, "none", ""));
        Ok(())
    })
}


#[test]
fn an_unresolved_target_or_an_unreadable_machine_installs_nothing() -> TestResult {
    let held = |exit, output: &'static [u8]| -> Reply {
        Box::new(move |_stop| {
            Ok(StepResult {
                pipe_held: true,
                ..result(exit, output)
            })
        })
    };
    let resolved = || says(0, SHOW_WIX);
    let cases: Vec<(Vec<Reply>, &str, &str, &str)> = vec![
        (vec![says(0, SHOW_WIX)], "2.107", "unknown_version", "show"),
        (vec![says(NO_PACKAGE, b"")], WANTED, "unknown_package", "show"),
        (vec![held(0, SHOW_WIX)], WANTED, "show_unreadable", "show"),
        (vec![fails(DeployRunError::TooLarge(CAP))], WANTED, "show_unreadable", "show"),
        (vec![fails(DeployRunError::Deadline(0))], WANTED, "show_unreadable", "show"),
        (vec![resolved(), says(0, b"garbage")], WANTED, "previous_unreadable", "show list"),
        (vec![resolved(), held(0, LIST_NEWER)], WANTED, "previous_unreadable", "show list"),
        (
            vec![resolved(), held(NO_PACKAGE, LIST_ABSENT)],
            WANTED,
            "previous_unreadable",
            "show list",
        ),
        (vec![resolved(), fails(job_error())], WANTED, "previous_unreadable", "show list"),
    ];
    cases.into_iter().try_for_each(|(replies, version, word, expected)| -> TestResult {
        let (reason, _notes, ran) = settled(replies, &deploy_of(version, None))?;
        assert_eq!((reason.as_str(), ran.as_str()), (word, expected));
        Ok(())
    })
}


#[test]
fn a_failed_first_install_has_its_word_no_health_check_and_one_more_reading() -> TestResult {
    let cases: Vec<(Reply, &str, &str)> = vec![
        (says(NOT_AN_UPGRADE, b""), "newer_installed", "install=0x8A15002B"),
        (says(1, b""), "install_failed", "install=0x00000001"),
        (fails(job_error()), "repair_after_restart", "install=no_exit_code"),
    ];
    cases.into_iter().try_for_each(|(install, word, note)| -> TestResult {
        let (reason, notes, ran) = settled(
            vec![says(0, SHOW_WIX), says(NO_PACKAGE, LIST_ABSENT), install, says(NO_PACKAGE, LIST_ABSENT)],
            &wanted(),
        )?;
        assert_eq!((reason.as_str(), ran.as_str()), (word, "show list install list"));
        let left = if word == "repair_after_restart" { "found" } else { "left_in_place" };
        assert!(notes.ends_with(&format!("{note} list=0x8A150014 {left}=absent")), "{notes}");
        Ok(())
    })
}


/// One order whose install ends at its deadline, then these runs of `list`.
fn past_the_deadline(after: Vec<Reply>, service: Option<&str>) -> Result<(String, String, String), Box<dyn std::error::Error>> {
    let before = vec![says(0, SHOW_WIX), says(NO_PACKAGE, LIST_ABSENT), fails(DeployRunError::Deadline(0))];
    settled(before.into_iter().chain(after).collect(), &deploy_of(WANTED, service))
}


#[test]
fn an_install_past_its_deadline_is_a_success_only_when_the_machine_shows_it_healthy() -> TestResult {
    let cases: Vec<(Reply, Option<&str>, &str)> = vec![
        (says(0, LIST_WANTED), None, "ok"),
        (says(0, LIST_WANTED), Some("running"), "ok"),
        (says(0, LIST_WANTED), Some("stopped"), "install_deadline"),
        (says(0, LIST_NEWER), None, "install_deadline"),
        (says(NO_PACKAGE, LIST_ABSENT), None, "install_deadline"),
        (says(0, b"garbage"), None, "install_deadline"),
        (fails(DeployRunError::Deadline(0)), None, "install_deadline"),
    ];
    cases.into_iter().try_for_each(|(after, service, word)| -> TestResult {
        let (reason, notes, ran) = past_the_deadline(vec![after, says(0, LIST_WANTED)], service)?;
        assert_eq!((reason.as_str(), ran.as_str()), (word, "show list install list"));
        assert!(notes.contains(" install=deadline list="), "{notes}");
        Ok(())
    })
}


#[test]
fn a_stop_after_the_deadline_is_a_stop() -> TestResult {
    let replies = vec![
        says(0, SHOW_WIX),
        says(NO_PACKAGE, LIST_ABSENT),
        fails(DeployRunError::Deadline(0)),
        fails(DeployRunError::Stopped),
    ];
    let (made, _asked) = scripted(replies)?;
    run_on(&made, &wanted());
    assert_eq!(text_of(&made.spool), "");
    assert!(made.root.path().join(STATE).exists());
    Ok(())
}


#[test]
fn a_lost_outcome_line_keeps_the_state_file_and_the_next_start_reports_the_order() -> TestResult {
    let replies = vec![says(0, SHOW_WIX), says(NO_PACKAGE, LIST_ABSENT), says(1, b"")];
    let (made, _asked) = scripted(replies)?;
    fs::create_dir(&made.spool)?;
    run_on(&made, &wanted());
    assert_eq!(records(&made)?.len(), LEN_TWO);
    assert_eq!(text_of(&made.root.path().join(STATE)), "11 sensitive 21 GitHub.cli 2.107.0 wix -\n");
    settle_interrupted(&made.env.deploy, (&made.env.audit, &made.env.context, &made.env.outcomes));
    assert!(made.root.path().join(STATE).exists(), "a start whose line is lost too keeps the file");
    fs::remove_dir(&made.spool)?;
    settle_interrupted(&made.env.deploy, (&made.env.audit, &made.env.context, &made.env.outcomes));
    let line = line_for(&made, "deploy_package", FIRST).ok_or("no line")?;
    assert_eq!(line.pointer("/agent/command/reason"), Some(&json!("interrupted")));
    assert!(!made.root.path().join(STATE).exists());
    Ok(())
}


#[test]
fn an_exit_0_is_a_success_only_when_the_machine_shows_the_version() -> TestResult {
    let tree = || -> Reply {
        Box::new(|_stop| {
            Ok(StepResult {
                tree_running: true,
                pipe_held: true,
                ..result(0, b"")
            })
        })
    };
    let run = |installs: Reply, after: Reply, service| {
        settled(
            vec![says(0, SHOW_WIX), says(NO_PACKAGE, LIST_ABSENT), installs, after],
            &deploy_of(WANTED, service),
        )
    };
    let cases: Vec<(Reply, Reply, Option<&str>, &str)> = vec![
        (says(0, b""), says(0, LIST_NEWER), None, "health_version"),
        (says(0, b""), says(NO_PACKAGE, LIST_ABSENT), None, "health_version"),
        (tree(), says(NO_PACKAGE, LIST_ABSENT), None, "health_version"),
        (tree(), says(0, b"garbage"), None, "health_version"),
        (tree(), says(0, LIST_WANTED), None, "ok"),
        (says(0, b""), says(0, LIST_WANTED), Some("stopped"), "health_service"),
        (says(0, b""), says(0, LIST_WANTED), Some("absent"), "health_service"),
    ];
    cases.into_iter().try_for_each(|(installs, after, service, word)| -> TestResult {
        let (reason, _notes, ran) = run(installs, after, service)?;
        assert_eq!(
            (reason.as_str(), ran.as_str()),
            (
                word,
                if word == "ok" {
                    "show list install list"
                } else {
                    "show list install list list"
                }
            )
        );
        Ok(())
    })
}


#[test]
fn a_version_that_only_holds_the_commanded_one_is_not_healthy() -> TestResult {
    let newer = std::str::from_utf8(LIST_NEWER)?;
    ["12.107.0", "2.107.0.1", "2.107.01", "2.107", "2.107.0"]
        .iter()
        .try_for_each(|version| -> TestResult {
            let shown = newer.replace("2.108.0", version);
            let after: Reply = Box::new(move |_stop| Ok(result(0, shown.as_bytes())));
            let (reason, _notes, _ran) = settled(vec![says(0, SHOW_WIX), says(NO_PACKAGE, LIST_ABSENT), says(0, b""), after], &wanted())?;
            assert_eq!(reason, if *version == WANTED { "ok" } else { "health_version" }, "{version}");
            Ok(())
        })
}


#[test]
fn a_stop_at_any_step_writes_no_line_and_keeps_the_state_of_a_started_install() -> TestResult {
    let show = || says(0, SHOW_WIX);
    let absent = || says(NO_PACKAGE, LIST_ABSENT);
    let stop = || fails(DeployRunError::Stopped);
    let cases = vec![
        (vec![stop()], false),
        (vec![show(), stop()], false),
        (vec![show(), absent(), stop()], true),
        (vec![show(), absent(), says(0, b""), stop()], true),
    ];
    cases.into_iter().try_for_each(|(replies, kept)| -> TestResult {
        let (made, asked) = scripted(replies)?;
        run_on(&made, &wanted());
        assert_eq!(text_of(&made.spool), "");
        assert!(!text_of(&made.log_path).contains("\"command.deploy_package\""));
        assert_eq!(made.root.path().join(STATE).exists(), kept, "{}", steps(&asked)?);
        Ok(())
    })
}


#[test]
fn a_stop_during_the_settle_wait_ends_it() -> TestResult {
    let install: Reply = Box::new(|stop| {
        stop.store(true, Ordering::SeqCst);
        Ok(result(0, b""))
    });
    let (made, asked) = scripted(vec![says(0, SHOW_WIX), says(NO_PACKAGE, LIST_ABSENT), install, says(0, LIST_WANTED)])?;
    run_on(&made, &wanted());
    assert_eq!((text_of(&made.spool).as_str(), steps(&asked)?.as_str()), ("", "show list install"));
    assert!(made.root.path().join(STATE).exists());
    Ok(())
}


#[test]
fn the_settle_wait_lasts_its_seconds_and_no_longer_on_a_frozen_clock() -> TestResult {
    let root = tempdir()?;
    crate::isolation_common::force_logging()?;
    let (now, pauses) = (
        Arc::new(AtomicU64::new(crate::isolation_common::CLOCK_START)),
        Arc::new(AtomicU64::new(0)),
    );
    let (clock_now, paused_now, counted) = (Arc::clone(&now), Arc::clone(&now), Arc::clone(&pauses));
    let env = DeployEnv {
        clock: Arc::new(move || clock_now.load(Ordering::SeqCst)),
        pause: Arc::new(move || {
            paused_now.fetch_add(LOOK_MILLIS, Ordering::SeqCst);
            counted.fetch_add(1, Ordering::SeqCst);
        }),
        ..crate::isolation_common::deploy_base(root.path())
    };
    assert_eq!(agent_windows::deploy::settle(&env, u64::from(SETTLE_SECONDS)), Ok(()));
    assert_eq!(pauses.load(Ordering::SeqCst), SETTLE_LOOKS);
    assert_eq!(agent_windows::deploy::settle(&env, 0), Ok(()));
    assert_eq!(pauses.load(Ordering::SeqCst), SETTLE_LOOKS);
    let frozen = crate::isolation_common::deploy_base(root.path());
    assert_eq!(agent_windows::deploy::settle(&frozen, 1), Ok(()));
    Ok(())
}


/// The looks the settle wait had taken when the last `list` of an order ran, after this install.
fn looks_at_the_health_check(install: Reply) -> Result<(String, u64), Box<dyn std::error::Error>> {
    let looks = Arc::new(AtomicU64::new(0));
    let (counted, now) = (Arc::clone(&looks), Arc::clone(&looks));
    let at_check = Arc::clone(&looks);
    let seen = Arc::new(AtomicU64::new(0));
    let noted = Arc::clone(&seen);
    let last: Reply = Box::new(move |_stop| {
        noted.store(at_check.load(Ordering::SeqCst), Ordering::SeqCst);
        Ok(result(0, LIST_WANTED))
    });
    let (mut made, _asked) = scripted(vec![says(0, SHOW_WIX), says(NO_PACKAGE, LIST_ABSENT), install, last])?;
    let env = Arc::get_mut(&mut made.env.deploy).ok_or("the environment is shared")?;
    env.clock = Arc::new(move || crate::isolation_common::CLOCK_START + now.load(Ordering::SeqCst) * LOOK_MILLIS);
    env.pause = Arc::new(move || {
        counted.fetch_add(1, Ordering::SeqCst);
    });
    let patient = DeployOrder {
        settle_seconds: SETTLE_SECONDS,
        ..wanted()
    };
    run_on(&made, &patient);
    Ok((ended(&made)?.0, seen.load(Ordering::SeqCst)))
}


#[test]
fn an_order_settles_before_its_health_check() -> TestResult {
    [says(0, b""), fails(DeployRunError::Deadline(0))]
        .into_iter()
        .try_for_each(|install| -> TestResult {
            assert_eq!(looks_at_the_health_check(install)?, ("ok".to_owned(), SETTLE_LOOKS));
            Ok(())
        })
}


/// The audit log as it was each time an outcome line was about to be written.
pub fn audit_at_each_line(made: &mut Site) -> Arc<Mutex<Vec<String>>> {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let (noted, log_path) = (Arc::clone(&seen), made.log_path.clone());
    made.env.outcomes = Arc::new(OutcomeSink {
        spool: made.spool.clone(),
        limit: Arc::new(move || {
            if let Ok(mut logs) = noted.lock() {
                logs.push(text_of(&log_path));
            }
            crate::isolation_common::SINK_LIMIT
        }),
        lock_attempts: crate::isolation_common::SINK_ATTEMPTS,
        pause: Arc::new(crate::isolation_common::no_pause),
        now: crate::isolation_common::fixed_now,
        failed: AtomicU64::new(0),
    });
    seen
}


#[test]
fn a_settled_run_is_in_the_audit_before_its_line() -> TestResult {
    let (mut made, _asked) = scripted(vec![says(0, SHOW_WIX), says(0, LIST_WANTED)])?;
    let seen = audit_at_each_line(&mut made);
    run_on(&made, &wanted());
    assert_eq!(ended(&made)?.0, "ok");
    let logs = seen.lock().map_err(|_poisoned| "poisoned")?;
    assert_eq!(logs.len(), 1);
    assert!(logs.iter().all(|log| log.contains("\"command.deploy_package\"")), "{logs:?}");
    Ok(())
}


#[test]
fn a_state_file_already_there_or_unwritable_stops_the_install_and_is_left_alone() -> TestResult {
    let replies = || vec![says(0, SHOW_WIX), says(NO_PACKAGE, LIST_ABSENT), says(0, b""), says(0, LIST_WANTED)];
    let (made, asked) = scripted(replies())?;
    fs::write(made.root.path().join(STATE), "10 routine 1 A.B 1 wix -\n")?;
    run_on(&made, &wanted());
    assert_eq!((ended(&made)?.0.as_str(), steps(&asked)?.as_str()), ("state_unwritable", "show list"));
    assert_eq!(text_of(&made.root.path().join(STATE)), "10 routine 1 A.B 1 wix -\n");
    let (mut refused, ran) = scripted(replies())?;
    let env = Arc::get_mut(&mut refused.env.deploy).ok_or("the environment is shared")?;
    env.protect = |_path| Err(ServiceError::NotElevated);
    run_on(&refused, &wanted());
    let (reason, _notes, left) = ended(&refused)?;
    assert_eq!((reason.as_str(), left, steps(&ran)?.as_str()), ("state_unwritable", false, "show list"));
    Ok(())
}


/// The directory handed back is a file: nothing in it can be looked up.
fn protect_a_file(path: &Path) -> Result<ProtectedDir, ServiceError> {
    let file = path.join("command.state");
    let handle = File::open(&file).map_err(|_error| ServiceError::NotElevated)?;
    Ok(ProtectedDir { path: file, handle })
}


#[test]
fn a_state_directory_that_cannot_be_looked_into_is_state_unwritable_and_a_failed_removal_is_only_logged() -> TestResult {
    let made = site_over(|base| base, spawn_named, None)?;
    let state = DeployState {
        order: order(AdminKind::DeployPackage, FIRST),
        package: GH.to_owned(),
        version: WANTED.to_owned(),
        installer_type: "wix",
        previous: None,
    };
    assert_eq!(create_deploy_state(made.root.path(), protect_a_file, &state), Err("state_unwritable"));
    fs::write(made.root.path().join(STATE), "kept")?;
    agent_windows::deploy_state::forget_deploy_state(made.root.path(), protect_a_file);
    agent_windows::deploy_state::forget_deploy_state(made.root.path(), |_path| Err(ServiceError::NotElevated));
    assert_eq!(text_of(&made.root.path().join(STATE)), "kept");
    agent_windows::deploy_state::forget_deploy_state(made.root.path(), crate::isolation_common::protect_plain);
    assert!(!made.root.path().join(STATE).exists());
    Ok(())
}


#[test]
fn without_its_intent_record_nothing_is_installed() -> TestResult {
    let (mut made, asked) = scripted(vec![says(0, SHOW_WIX), says(NO_PACKAGE, LIST_ABSENT), says(0, b""), says(0, LIST_WANTED)])?;
    made.env.audit = Arc::new(core_audit::log::genesis_log(File::open("/dev/null")?));
    run_on(&made, &wanted());
    let line = line_for(&made, "deploy_package", FIRST).ok_or("no line")?;
    assert_eq!(line.pointer("/agent/command/reason"), Some(&json!("apply_failed")));
    assert_eq!(steps(&asked)?, "show list");
    assert!(!made.root.path().join(STATE).exists());
    Ok(())
}


#[test]
fn a_winget_that_is_not_found_or_a_lock_that_stays_held_runs_nothing() -> TestResult {
    let (mut made, asked) = scripted(vec![says(0, SHOW_WIX)])?;
    Arc::get_mut(&mut made.env.deploy).ok_or("the environment is shared")?.locate = || Err(FindError::NotFound);
    run_on(&made, &wanted());
    let (reason, notes, _left) = ended(&made)?;
    assert_eq!((reason.as_str(), notes.as_str()), ("apply_failed", "winget_not_found"));
    assert_eq!(steps(&asked)?, "");
    let (busy, ran) = scripted(vec![says(0, SHOW_WIX)])?;
    let round = Arc::clone(&busy.env.deploy.winget);
    let held = round.lock().map_err(|_poisoned| "poisoned")?;
    run_on(&busy, &wanted());
    drop(held);
    assert_eq!((ended(&busy)?.0.as_str(), steps(&ran)?.as_str()), ("lock_busy", ""));
    Ok(())
}


#[test]
fn the_winget_lock_is_held_during_every_step_and_freed_at_the_end() -> TestResult {
    let lock = Arc::new(Mutex::new(None));
    let looks = |output: &'static [u8], exit| -> Reply {
        let shared: Arc<Mutex<Option<agent_windows::types::WingetLock>>> = Arc::clone(&lock);
        Box::new(move |_stop| {
            let held = shared
                .lock()
                .ok()
                .and_then(|kept| kept.as_ref().map(|winget| agent_windows::deploy_slot::try_winget(winget).is_none()));
            if held == Some(true) {
                Ok(result(exit, output))
            } else {
                Err(job_error())
            }
        })
    };
    let replies = vec![looks(SHOW_WIX, 0), looks(LIST_ABSENT, NO_PACKAGE), looks(b"", 0), looks(LIST_WANTED, 0)];
    let (made, _asked) = scripted(replies)?;
    *lock.lock().map_err(|_poisoned| "poisoned")? = Some(Arc::clone(&made.env.deploy.winget));
    run_on(&made, &wanted());
    assert_eq!(ended(&made)?.0, "ok");
    assert!(made.env.deploy.winget.try_lock().is_ok());
    Ok(())
}


/// Creates its state file, then unwinds.
fn unwinding_body(env: &DeployEnv, deploy: &DeployOrder, trail: &DeployTrail<'_>) -> DeployEnd {
    let state = DeployState {
        order: deploy.order,
        package: deploy.package.clone(),
        version: deploy.version.clone(),
        installer_type: "wix",
        previous: None,
    };
    let created = create_deploy_state(&env.state_dir, env.protect, &state).is_ok();
    trail.state_created.set(created);
    std::panic::resume_unwind(Box::new(0u8))
}


#[tokio::test]
async fn a_body_that_unwinds_leaves_its_state_file_and_no_line() -> TestResult {
    let made = site_over(
        |base| DeployEnv {
            body: unwinding_body,
            ..base
        },
        spawn_named,
        None,
    )?;
    drain(&made, &[(AdminKind::DeployPackage, FIRST)]).await?;
    slot_freed(&made).await?;
    assert_eq!(text_of(&made.root.path().join(STATE)), "11 sensitive 21 Git.Git 2.56.1 wix -\n");
    assert_eq!(text_of(&made.spool), "");
    Ok(())
}


#[tokio::test]
async fn an_isolate_settles_and_a_second_deploy_is_busy_during_a_held_install() -> TestResult {
    let gate = Arc::new(Mutex::new(None));
    let inside: Arc<Mutex<Option<Arc<DeployEnv>>>> = Arc::clone(&gate);
    let install: Reply = Box::new(move |_stop| {
        let env = inside.lock().ok().and_then(|kept| kept.clone()).ok_or_else(job_error)?;
        (mark(&env, "held") && wait_for(&env, "release")).then_some(()).ok_or_else(job_error)?;
        Ok(result(NOT_AN_UPGRADE, b""))
    });
    let shown = std::str::from_utf8(SHOW_WIX)?
        .replace("GitHub.cli", "Git.Git")
        .replace("2.107.0", "2.56.1");
    let show: Reply = Box::new(move |_stop| Ok(result(0, shown.as_bytes())));
    let (mut made, _asked) = scripted(vec![show, says(NO_PACKAGE, LIST_ABSENT), install])?;
    Arc::get_mut(&mut made.env.deploy).ok_or("the environment is shared")?.service = service_double;
    *gate.lock().map_err(|_poisoned| "poisoned")? = Some(Arc::clone(&made.env.deploy));
    drain(
        &made,
        &[
            (AdminKind::DeployPackage, FIRST),
            (AdminKind::Isolate, SECOND),
            (AdminKind::DeployPackage, THIRD),
        ],
    )
    .await?;
    until("the install never ran", || made.root.path().join("held").exists()).await?;
    assert_eq!(reason_of(&made, "isolate", SECOND).await?, "ok");
    assert_eq!(reason_of(&made, "deploy_package", THIRD).await?, "busy");
    assert!(line_for(&made, "deploy_package", FIRST).is_none() && slot_taken(&made));
    fs::write(made.root.path().join("release"), "")?;
    assert_eq!(reason_of(&made, "deploy_package", FIRST).await?, "newer_installed");
    slot_freed(&made).await?;
    Ok(())
}


#[test]
fn a_deploy_is_busy_during_an_update_and_an_update_during_a_deploy() -> TestResult {
    let (made, asked) = scripted(Vec::new())?;
    made.env.update.slot.store(true, Ordering::SeqCst);
    assert_eq!(begin_deploy(&made.env, wanted()), Err("busy"));
    made.env.update.slot.store(false, Ordering::SeqCst);
    let marker = made.root.path().join("update");
    fs::create_dir(&marker)?;
    fs::write(marker.join("pending"), "")?;
    assert_eq!(begin_deploy(&made.env, wanted()), Err("busy"));
    fs::remove_dir_all(&marker)?;
    fs::write(&marker, "a file where the directory should be")?;
    assert_eq!(begin_deploy(&made.env, wanted()), Err("busy"));
    assert!(!slot_taken(&made));
    assert_eq!((steps(&asked)?.as_str(), text_of(&made.log_path).as_str()), ("", ""));
    fs::remove_file(&marker)?;
    let update = update_order(command(
        SECOND,
        agent_command::model::Action::Update {
            version: "9.0.0".to_owned(),
            sha256: "a".repeat(DIGEST_CHARS),
            size: UPDATE_BYTES,
            release_signature: [0; SIGNATURE_BYTES],
        },
    ))
    .map_err(|refused| refused.to_string())?;
    let runtime = tokio::runtime::Builder::new_current_thread().build()?;
    made.env.deploy.slot.store(true, Ordering::SeqCst);
    assert_eq!(
        begin_update(&made.env, order(AdminKind::Update, SECOND), update, runtime.handle().clone()),
        Err("busy")
    );
    assert!(!made.env.update.slot.load(Ordering::SeqCst));
    assert_eq!(text_of(&made.log_path), "");
    Ok(())
}


/// Keeps every log line of the thread that runs under it.
#[derive(Clone)]
pub struct Captured(pub Arc<Mutex<Vec<u8>>>);


impl Write for Captured {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let mut held = self.0.lock().map_err(|_poisoned| std::io::Error::other("poisoned"))?;
        held.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}


#[test]
fn no_byte_winget_prints_reaches_a_log_the_audit_or_the_line() -> TestResult {
    let marked = || says(1, MARKER);
    let shown = [SHOW_WIX, b"  PEERBYTES\r\n"].concat();
    let show = || -> Reply {
        let text = shown.clone();
        Box::new(move |_stop| Ok(result(0, &text)))
    };
    let cases: Vec<(Vec<Reply>, &str)> = vec![
        (vec![marked()], "show_unreadable"),
        (vec![show(), says(0, MARKER)], "previous_unreadable"),
        (vec![show(), says(NO_PACKAGE, MARKER), marked()], "install_failed"),
        (vec![show(), says(NO_PACKAGE, MARKER), says(0, MARKER), says(0, MARKER)], "health_version"),
    ];
    cases.into_iter().try_for_each(|(replies, word)| -> TestResult {
        let (made, _asked) = scripted(replies)?;
        let captured = Captured(Arc::new(Mutex::new(Vec::new())));
        let writer = captured.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        tracing::subscriber::with_default(subscriber, || run_on(&made, &deploy_of(WANTED, Some("absent"))));
        assert_eq!(ended(&made)?.0, word);
        let log = String::from_utf8(captured.0.lock().map_err(|_poisoned| "poisoned")?.clone())?;
        assert!(log.contains("deploy settled") && log.contains(word), "{log}");
        [log, text_of(&made.log_path), text_of(&made.spool)]
            .iter()
            .for_each(|text| assert!(!text.contains("PEERBYTES"), "{text}"));
        Ok(())
    })
}


#[test]
fn the_test_order_is_the_order_the_channel_hands_over() -> TestResult {
    let built = agent_windows::deploy_slot::deploy_order(command(FIRST, deploy_action())).map_err(|refused| refused.to_string())?;
    assert_eq!((built.order, built.order.key_class), (wanted().order, KeyClass::Sensitive));
    Ok(())
}
