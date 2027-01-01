use crate::deploy::{
    ends_with, installs, machine, order, outcomes, plant, records, rollback_causes, served, state_text, Machine, DPKG_FAILED, LOCK_TEXT, OLDER,
    PACKAGE, REPOSITORY, VERSION,
};
use crate::deploy_machine::{
    calls, fault_file, installed, list_call, machine_run, names_call, native, policy_text, record_call, rehearsal_call, remove_call, restore_call,
    MARK_STAYS, MEDDLE, NAMES, OTHERS, POLICY, RECORD, RECORD_AFTER, RECORD_RESTORED, REFUSED, REMOVAL_REFUSED, RESTORE_FAULT, RESTORE_REFUSED,
    SERVICE,
};
use crate::support::{captured_logs_at, scoped_logging, LEN_TWO};
use crate::types::TestResult;
use agent_command::deploy::{DEPLOY_MAX_RUN_SECONDS, MAX_SETTLE_SECONDS};
use agent_linux::deploy::{APT_CACHE_PATH, APT_GET_PATH, DPKG_PATH, DPKG_QUERY_PATH};
use agent_linux::deploy_remove::APT_MARK_PATH;
use agent_linux::deploy_rollback::read_offered;
use agent_linux::deploy_run::{CaptureMode, DeploySpec, StepResult, DRAIN_GRACE_SECONDS};
use agent_linux::deploy_slot::{run_deploy_order, DeployEnv, DeployOrder, DeployTarget};
use agent_linux::error::DeployRunError;
use std::error::Error;
use std::fs;


const EVEN_OLDER: &str = "1:0.9-1";


/// What apt 2.8.4 prints when the package to put back would take another one away.
const SPLIT_REFUSAL: &str = "The following packages will be REMOVED:\n  tree-user\nE: Packages need to be removed but remove is disabled.\n";


const DPKG_STATUS: &str = "/var/lib/dpkg/status";


/// A machine where the install of the commanded version over `OLDER` ends half configured.
fn broken_upgrade() -> Result<Machine, Box<dyn Error>> {
    let machine = machine()?;
    plant(&machine, RECORD, &installed(OLDER))?;
    plant(&machine, REFUSED, DPKG_FAILED)?;
    plant(&machine, RECORD_AFTER, &format!("iF |{VERSION}|{}\n", native()))?;
    Ok(machine)
}


/// A machine where the first install of the package ends half configured.
pub fn broken_first_install() -> Result<Machine, Box<dyn Error>> {
    let machine = machine()?;
    plant(&machine, REFUSED, DPKG_FAILED)?;
    plant(&machine, RECORD_AFTER, &format!("iF |{VERSION}|{}\n", native()))?;
    Ok(machine)
}


/// The calls after the install itself.
pub fn later_calls(machine: &Machine) -> Vec<String> {
    let all = calls(machine.dir.path());
    all.into_iter().skip_while(|call| !call.starts_with(APT_GET_PATH)).skip(1).collect()
}


pub fn rollback_rows(machine: &Machine) -> Result<Vec<String>, Box<dyn Error>> {
    Ok(records(machine)?
        .into_iter()
        .filter(|row| row.starts_with("command.deploy.rollback "))
        .collect())
}


#[test]
fn a_failed_install_brings_the_recorded_version_back_and_says_so() -> TestResult {
    let _logging = scoped_logging();
    let machine = broken_upgrade()?;
    ends_with(&machine, &order(), "rolled_back")?;
    let wanted = [
        record_call(PACKAGE),
        names_call(PACKAGE),
        restore_call("tree=1.8.0-1"),
        record_call(PACKAGE),
        list_call(),
    ];
    assert_eq!(later_calls(&machine), wanted);
    assert_eq!(
        records(&machine)?,
        [
            "command.deploy.started - -",
            "command.deploy.rollback ok rolled_back",
            "command.deploy_package failed rolled_back"
        ]
    );
    assert_eq!(rollback_causes(&machine)?, ["cause=install_failed"]);
    assert_eq!(fs::read_to_string(machine.dir.path().join(RECORD))?, installed(OLDER));
    Ok(())
}


#[test]
fn a_package_that_was_not_there_is_removed_and_never_purged() -> TestResult {
    let _logging = scoped_logging();
    for left in ["un ||\n".to_owned(), format!("rc |{VERSION}|{}\n", native())] {
        let machine = broken_first_install()?;
        plant(&machine, RECORD_RESTORED, &left)?;
        ends_with(&machine, &order(), "rolled_back")?;
        let wanted = [
            record_call(PACKAGE),
            names_call(PACKAGE),
            rehearsal_call(PACKAGE),
            remove_call(PACKAGE),
            record_call(PACKAGE),
            list_call(),
        ];
        assert_eq!(later_calls(&machine), wanted);
    }
    let kept = broken_first_install()?;
    plant(&kept, RECORD_RESTORED, &installed(VERSION))?;
    ends_with(&kept, &order(), "rollback_failed")
}


#[test]
fn each_failure_that_may_have_changed_the_package_is_undone() -> TestResult {
    let _logging = scoped_logging();
    let hook = format!("{LOCK_TEXT}E: Sub-process returned an error code\n");
    for (refused, after, service, cause) in [
        (Some(DPKG_FAILED), installed(VERSION), "active\n", "install_failed"),
        (Some(hook.as_str()), installed(VERSION), "active\n", "install_unrecognised"),
        (None, installed(EVEN_OLDER), "active\n", "health_version"),
        (None, installed(VERSION), "failed\n", "health_service"),
    ] {
        for (restored, word) in [(None, "rolled_back"), (Some(installed(VERSION)), "rollback_failed")] {
            let machine = machine()?;
            plant(&machine, RECORD, &installed(OLDER))?;
            plant(&machine, RECORD_AFTER, &after)?;
            plant(&machine, SERVICE, service)?;
            if let Some(text) = refused {
                plant(&machine, REFUSED, text)?;
            }
            if let Some(record) = restored {
                plant(&machine, RECORD_RESTORED, &record)?;
            }
            ends_with(&machine, &served(), word)?;
            assert_eq!(rollback_causes(&machine)?, [format!("cause={cause}")]);
            assert_eq!(installs(&machine), LEN_TWO, "{cause}");
        }
    }
    Ok(())
}


#[test]
fn a_failure_with_an_unknown_state_or_no_change_runs_no_second_apt() -> TestResult {
    let _logging = scoped_logging();
    let changed = format!("iF |{VERSION}|{}\n", native());
    for (fault, word) in [
        ("deadline", "install_deadline"),
        ("killed", "install_killed"),
        ("not_started", "apply_failed"),
    ] {
        let machine = machine()?;
        plant(&machine, RECORD, &installed(OLDER))?;
        plant(&machine, RECORD_AFTER, &changed)?;
        plant(&machine, &fault_file(APT_GET_PATH), fault)?;
        ends_with(&machine, &order(), word)?;
        assert_eq!(later_calls(&machine), [list_call()], "{word}");
        assert!(rollback_rows(&machine)?.is_empty());
    }
    let killed = machine()?;
    plant(&killed, RECORD, &installed(OLDER))?;
    plant(&killed, RECORD_AFTER, &changed)?;
    plant(&killed, REFUSED, "E: Sub-process /usr/bin/dpkg exited unexpectedly\n")?;
    ends_with(&killed, &order(), "install_killed")?;
    assert_eq!(later_calls(&killed), [list_call()]);
    for (text, word) in [
        ("E: dpkg was interrupted, you must manually run\n", "dpkg_interrupted"),
        (LOCK_TEXT, "lock_busy"),
        ("E: Version '2.1.1-2' for 'tree' was not found\n", "unknown_version"),
        ("E: Packages need to be removed but remove is disabled.\n", "would_remove"),
    ] {
        let machine = machine()?;
        plant(&machine, RECORD, &installed(OLDER))?;
        plant(&machine, REFUSED, text)?;
        ends_with(&machine, &order(), word)?;
        assert_eq!(later_calls(&machine), [record_call(PACKAGE), list_call()], "{word}");
        assert!(rollback_rows(&machine)?.is_empty());
    }
    Ok(())
}


#[test]
fn a_failure_that_changed_nothing_keeps_its_word_and_runs_no_rollback() -> TestResult {
    let _logging = scoped_logging();
    for previous in [Some(installed(OLDER)), Some(format!("rc |{OLDER}|{}\n", native())), None] {
        let machine = machine()?;
        if let Some(record) = previous {
            plant(&machine, RECORD, &record)?;
        }
        plant(&machine, REFUSED, DPKG_FAILED)?;
        ends_with(&machine, &order(), "install_failed")?;
        assert_eq!(later_calls(&machine), [record_call(PACKAGE), list_call()]);
        assert_eq!(rollback_rows(&machine)?, ["command.deploy.rollback ok unchanged"]);
        assert_eq!(rollback_causes(&machine)?, ["cause=install_failed"]);
    }
    Ok(())
}


/// Runs a broken upgrade whose installer also changes the state file, and checks that nothing at all follows.
fn refused_after(meddle: &str, note: &str) -> TestResult {
    let machine = broken_upgrade()?;
    plant(&machine, MEDDLE, meddle)?;
    run_deploy_order(&machine.env, &order());
    assert_eq!(outcomes(&machine)?, ["failure rollback_failed"], "{meddle}");
    assert_eq!(rollback_rows(&machine)?, [format!("command.deploy.rollback failed {note}")], "{meddle}");
    assert_eq!(later_calls(&machine), [list_call()], "{meddle}");
    assert_eq!(state_text(&machine), None);
    Ok(())
}


#[test]
fn a_state_file_that_cannot_be_trusted_runs_nothing() -> TestResult {
    let _logging = scoped_logging();
    for meddle in [
        "missing",
        "open mode",
        "hard link",
        "symlink",
        "fifo",
        "long",
        "",
        "41 sensitive 1800000000 tree 2.1.1-2\n",
        "41 sensitive 1800000000 tree 2.1.1-2 1.8.0-1;id\n",
        "41 sensitive 1800000000 tree 2.1.1-2 -oDebug\n",
    ] {
        refused_after(meddle, "state_corrupt")?;
    }
    Ok(())
}


#[test]
fn a_state_file_of_another_run_runs_nothing() -> TestResult {
    let _logging = scoped_logging();
    for meddle in [
        "42 sensitive 1800000000 tree 2.1.1-2 1.8.0-1\n",
        "41 sensitive 1800000000 treeline 2.1.1-2 1.8.0-1\n",
        "41 sensitive 1800000000 tree 2.1.1-3 1.8.0-1\n",
        "41 sensitive 1800000001 tree 2.1.1-2 1.8.0-1\n",
        "41 sensitive 1800000000 tree 2.1.1-2 1:0.9-1\n",
        "41 sensitive 1800000000 tree 2.1.1-2 -\n",
    ] {
        refused_after(meddle, "state_mismatch")?;
    }
    Ok(())
}


#[test]
fn a_package_marked_for_removal_takes_a_newer_version_and_is_rolled_back() -> TestResult {
    let _logging = scoped_logging();
    let marked = format!("ri |{OLDER}|{}\n", native());
    let healthy = machine()?;
    plant(&healthy, RECORD, &marked)?;
    run_deploy_order(&healthy.env, &order());
    assert_eq!(outcomes(&healthy)?, ["success ok"]);
    let failing = broken_upgrade()?;
    plant(&failing, RECORD, &marked)?;
    ends_with(&failing, &order(), "rolled_back")?;
    assert!(later_calls(&failing).contains(&restore_call("tree=1.8.0-1")));
    Ok(())
}


#[test]
fn a_version_no_repository_offers_is_not_asked_for() -> TestResult {
    let _logging = scoped_logging();
    let dropped = policy_text(PACKAGE, &[(VERSION, &[REPOSITORY]), (OLDER, &[DPKG_STATUS])]);
    for (policy, fault, note) in [
        (dropped.as_str(), None, "rollback_unavailable"),
        ("W: something new\n", None, "policy_unreadable"),
        ("", Some("exit"), "policy_unreadable"),
        ("", Some("held"), "policy_unreadable"),
        ("", Some("too_large"), "policy_unreadable"),
    ] {
        let machine = broken_upgrade()?;
        if let Some(name) = fault {
            plant(&machine, &fault_file("policy"), name)?;
        } else {
            plant(&machine, POLICY, policy)?;
        }
        ends_with(&machine, &order(), "rollback_unavailable")?;
        assert_eq!(rollback_rows(&machine)?, [format!("command.deploy.rollback failed {note}")]);
        assert_eq!(later_calls(&machine), [record_call(PACKAGE), list_call()]);
    }
    let healthy = machine()?;
    plant(&healthy, RECORD, &installed(OLDER))?;
    plant(&healthy, POLICY, "W: something new\n")?;
    run_deploy_order(&healthy.env, &order());
    assert_eq!(outcomes(&healthy)?, ["success ok"]);
    Ok(())
}


#[test]
fn a_whole_table_with_a_failed_exit_or_a_held_pipe_is_not_read() -> TestResult {
    let _logging = scoped_logging();
    let machine = machine()?;
    assert_eq!(read_offered(&machine.env, PACKAGE), Some(vec![VERSION.to_owned(), OLDER.to_owned()]));
    for fault in ["exit", "held", "deadline"] {
        plant(&machine, &fault_file("policy"), fault)?;
        assert_eq!(read_offered(&machine.env, PACKAGE), None, "{fault}");
    }
    Ok(())
}


/// The package leaves the lists while the installer runs.
fn vanishing_run(spec: &DeploySpec, mode: CaptureMode) -> Result<StepResult, DeployRunError> {
    let answered = machine_run(spec, mode)?;
    if spec.program == APT_GET_PATH {
        fs::write(spec.directory.join(NAMES), "tree-puzzle\n").map_err(|error| DeployRunError::Pipe(error.kind()))?;
    }
    Ok(answered)
}


#[test]
fn the_name_is_checked_again_before_the_rollback_calls_apt() -> TestResult {
    let _logging = scoped_logging();
    for built in [broken_upgrade()?, broken_first_install()?] {
        let Machine { dir, env } = built;
        let machine = Machine {
            dir,
            env: DeployEnv { run: vanishing_run, ..env },
        };
        ends_with(&machine, &order(), "rollback_failed")?;
        assert_eq!(rollback_rows(&machine)?, ["command.deploy.rollback failed unknown_package"]);
        assert_eq!(later_calls(&machine), [record_call(PACKAGE), names_call(PACKAGE), list_call()]);
    }
    Ok(())
}


#[test]
fn a_rollback_is_tried_once_and_judged_by_the_records_of_dpkg_alone() -> TestResult {
    let _logging = scoped_logging();
    let refused = broken_upgrade()?;
    plant(&refused, RESTORE_REFUSED, DPKG_FAILED)?;
    ends_with(&refused, &order(), "rollback_failed")?;
    assert_eq!(installs(&refused), LEN_TWO);
    assert_eq!(rollback_rows(&refused)?, ["command.deploy.rollback failed rollback_failed"]);
    let split = broken_upgrade()?;
    plant(&split, RESTORE_REFUSED, SPLIT_REFUSAL)?;
    plant(&split, OTHERS, "iU |tree-user|all\n")?;
    ends_with(&split, &order(), "rollback_failed")?;
    assert_eq!(rollback_rows(&split)?, ["command.deploy.rollback failed rollback_failed"]);
    assert_eq!(rollback_causes(&split)?, ["cause=install_failed"]);
    let elsewhere = broken_upgrade()?;
    plant(&elsewhere, RESTORE_REFUSED, DPKG_FAILED)?;
    plant(&elsewhere, RECORD_RESTORED, &installed(OLDER))?;
    ends_with(&elsewhere, &order(), "rolled_back")?;
    for fault in ["deadline", "killed", "not_started"] {
        let ended = broken_upgrade()?;
        plant(&ended, RESTORE_FAULT, fault)?;
        ends_with(&ended, &order(), "rollback_failed")?;
        assert_eq!(installs(&ended), LEN_TWO, "{fault}");
        assert!(later_calls(&ended).ends_with(&[restore_call("tree=1.8.0-1"), list_call()]), "{fault}");
    }
    let half = broken_upgrade()?;
    plant(&half, RECORD_RESTORED, &format!("iF |{OLDER}|{}\n", native()))?;
    ends_with(&half, &order(), "rollback_failed")
}


#[test]
fn no_word_of_a_file_or_of_apt_reaches_a_log_or_a_record() -> TestResult {
    let machine = broken_upgrade()?;
    plant(&machine, MEDDLE, "41 sensitive FILE-MARKER tree\n")?;
    plant(&machine, POLICY, "POLICY-MARKER\n")?;
    let logs = captured_logs_at(tracing::Level::TRACE, || run_deploy_order(&machine.env, &order()))?;
    let audit = fs::read_to_string(machine.dir.path().join(crate::deploy_machine::AUDIT))?;
    for text in [logs, audit] {
        assert!(!text.contains("MARKER"), "{text}");
    }
    let linked = broken_upgrade()?;
    plant(&linked, MEDDLE, "hard link")?;
    let refused = captured_logs_at(tracing::Level::INFO, || run_deploy_order(&linked.env, &order()))?;
    assert!(refused.contains("deploy state refused before a rollback"));
    Ok(())
}


/// The time a call may take, from the deadline the runner was given, and the grace of its pipe.
fn longest(call: &str) -> Result<u64, Box<dyn Error>> {
    match call.strip_prefix("sleep ") {
        Some(_pause) => Ok(u64::from(MAX_SETTLE_SECONDS)),
        None => {
            let deadline = call.rsplit(' ').next().and_then(|word| word.strip_suffix('s')).ok_or("no deadline")?;
            Ok(deadline.parse::<u64>()? + DRAIN_GRACE_SECONDS)
        }
    }
}


/// The time every call of the run may take, and how many calls each program got.
fn cost(machine: &Machine) -> Result<(u64, Vec<usize>), Box<dyn Error>> {
    let made = calls(machine.dir.path());
    let count = |program: &str| made.iter().filter(|call| call.starts_with(&format!("{program} "))).count();
    let total = made.iter().map(|call| longest(call)).sum::<Result<u64, _>>()?;
    let programs = [APT_GET_PATH, APT_CACHE_PATH, DPKG_QUERY_PATH, DPKG_PATH, APT_MARK_PATH];
    Ok((total, programs.into_iter().map(count).collect()))
}


/// A service that runs, but restarted during the wait: the failure found last.
fn failing_last(machine: &Machine) -> TestResult {
    plant(machine, RECORD_AFTER, &installed(VERSION))?;
    plant(machine, SERVICE, "active\n")?;
    plant(machine, crate::deploy_machine::RESTARTS, "NRestarts=1\nNRestarts=2\n")?;
    let half: String = HALF_NAMES.iter().map(|name| format!("iF |{name}|all\n")).collect();
    plant(machine, OTHERS, &half)?;
    plant(machine, NAMES, &format!("tree\n{}\n", HALF_NAMES.join("\n")))?;
    Ok(())
}


#[test]
fn the_longest_run_fits_in_the_bound_the_platform_waits_for() -> TestResult {
    let _logging = scoped_logging();
    let written = DeployOrder {
        target: DeployTarget {
            version: "0:2.1.1-2".to_owned(),
            ..served().target
        },
        ..served()
    };
    let upgrade = machine()?;
    plant(&upgrade, RECORD, &installed(OLDER))?;
    failing_last(&upgrade)?;
    ends_with(&upgrade, &written, "rolled_back")?;
    let first = machine()?;
    failing_last(&first)?;
    plant(&first, REMOVAL_REFUSED, "a script failed\n")?;
    plant(&first, MARK_STAYS, "")?;
    ends_with(&first, &written, "rollback_failed")?;
    for (machine, counts) in [(upgrade, UPGRADE_CALLS), (first, FIRST_CALLS)] {
        let (total, made) = cost(&machine)?;
        assert_eq!(made, counts);
        assert!(total <= DEPLOY_MAX_RUN_SECONDS, "{total}");
    }
    Ok(())
}


const HALF_NAMES: [&str; 5] = ["half-a", "half-b", "half-c", "half-d", "half-e"];


/// The install and the rollback; two checks of the name, the table and five other names; four readings and the list twice; two comparisons.
const UPGRADE_CALLS: [usize; 5] = [2, 8, 6, 2, 0];


/// The install; two checks of the name and five other names; six readings and the list twice; a comparison and the two removals; the mark.
const FIRST_CALLS: [usize; 5] = [1, 7, 8, 3, 1];
