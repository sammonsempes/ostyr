use crate::deploy_machine::{
    calls, compare_call, fault_file, install_call, installed, list_call, machine_run, names_call, native, policy_call, policy_text, record_call,
    restarts_call, service_call, AUDIT, CALLS, EVENTS, NAMES, POLICY, PRINTED, RECORD, RECORD_AFTER, REFUSED, RESTARTS, SEEN_AUDIT, SEEN_LINE,
    SEEN_STATE, SERVICE,
};
use crate::support::{append, captured_logs_at, epoch_now, scoped_logging, slot_freed, LEN_THREE, LEN_TWO};
use crate::types::TestResult;
use agent_channel::app::shared_log_audit;
use agent_channel::blocking::spawn_named;
use agent_channel::model::CommandKind;
use agent_channel::outcome::kind_word;
use agent_command::model::{KeyClass, PackageManager};
use agent_linux::cursor::open_state_directory;
use agent_linux::deploy::{
    dpkg_architecture, install_fault, is_protected, lost_install_word, parse_package_state, InstallFault, PackageState, APT_CACHE_PATH, APT_GET_PATH,
    DPKG_PATH, DPKG_QUERY_PATH, OWN_PACKAGE_PREFIX, PKGNAMES_CAP_BYTES, PROTECTED_PACKAGES,
};
use agent_linux::deploy_run::{CaptureMode, DeploySpec, StepResult, PROBE_DEADLINE_SECONDS};
use agent_linux::deploy_slot::{production_deploy_env, run_deploy_order, settle_deploy, DeployEnv, DeployOrder, DeployTarget};
use agent_linux::deploy_state::{DEPLOY_STAGED_FILE, DEPLOY_STATE_FILE};
use agent_linux::error::{DeployRunError, OsqueryError};
use agent_linux::model::{OutcomeSink, OutcomeTicket, SourceSettings, SYSTEMCTL_PATH};
use agent_linux::types::SpoolLock;
use arc_swap::ArcSwap;
use core_audit::error::AuditError;
use core_audit::log::open_file_log;
use secrecy::SecretSlice;
use serde_json::Value;
use std::error::Error;
use std::ffi::OsString;
use std::fs;
use std::io::ErrorKind;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tempfile::{tempdir, TempDir};


pub const PACKAGE: &str = "tree";


pub const VERSION: &str = "2.1.1-2";


pub const OLDER: &str = "1.8.0-1";


pub const REPOSITORY: &str = "http://repo.test noble/main amd64 Packages";


pub const UNIT: &str = "tree.service";


pub const SEQUENCE: u64 = 41;


pub const ISSUED_AT: u64 = 1_800_000_000;


const SETTLE: u32 = 7;


const APT_FAILURE: i32 = 100;


const DPKG_ERROR: i32 = 2;


const LEFT_BEHIND_EXIT: i32 = 3;


const SIGKILL: i32 = 9;


const WHOLE_INDEX_BYTES: usize = 2_056_767;


const OLD_STATE: &str = "7 sensitive 1 other 1.0 -\n";


const SEEN_BYTES: &str = "DEPLOY-OUTPUT-MARKER";


pub const DPKG_FAILED: &str = "E: Sub-process /usr/bin/dpkg returned an error code (1)\n";


const DPKG_ENDED: &str = "E: Sub-process /usr/bin/dpkg exited unexpectedly\n";


pub const LOCK_TEXT: &str = "E: Could not get lock /var/cache/apt/archives/lock. It is held by process 5589 (perl)\n";


/// Every refusal of apt that changes nothing, as measured, with its word.
const REFUSALS: [(&str, &str); 8] = [
    (LOCK_TEXT, "lock_busy"),
    (
        "E: Unable to acquire the dpkg frontend lock (/var/lib/dpkg/lock-frontend), is another process using it?\n",
        "lock_busy",
    ),
    ("E: Packages need to be removed but remove is disabled.\n", "would_remove"),
    (
        "E: Packages were downgraded and -y was used without --allow-downgrades.\n",
        "would_downgrade",
    ),
    (
        "E: Held packages were changed and -y was used without --allow-change-held-packages.\n",
        "held_package",
    ),
    ("E: Version '2.1.1-2' for 'tree' was not found\n", "unknown_version"),
    ("E: Unable to locate package tree\n", "unknown_package"),
    (
        "E: dpkg was interrupted, you must manually run 'dpkg --configure -a' to correct the problem. \n",
        "dpkg_interrupted",
    ),
];


pub struct Machine {
    pub dir: TempDir,
    pub env: DeployEnv,
}


pub fn machine() -> Result<Machine, Box<dyn Error>> {
    let dir = tempdir()?;
    let root = dir.path();
    let log = Arc::new(open_file_log(&root.join(AUDIT))?);
    let sink = OutcomeSink {
        settings: Arc::new(ArcSwap::from_pointee(SourceSettings::default())),
        lock: SpoolLock::default(),
        spool: root.join(EVENTS),
        sending: root.join("events.sending"),
        now: epoch_now,
        failed: AtomicU64::new(0),
        spawn: spawn_named,
    };
    let base = production_deploy_env(
        "t1".to_owned(),
        Arc::from(shared_log_audit(&log)),
        Arc::new(sink),
        root.to_path_buf(),
        open_state_directory(root)?,
        machine_run,
    );
    let noted = root.join(CALLS);
    let env = DeployEnv {
        sleep: Box::new(move |pause| {
            append(&noted, &format!("sleep {pause:?}\n"))
                .inspect_err(|error| tracing::error!(%error, "sleep not noted"))
                .ok();
        }),
        ..base
    };
    fs::write(root.join(NAMES), "tree-puzzle\ntreeline\ntree\n")?;
    fs::write(
        root.join(POLICY),
        policy_text(PACKAGE, &[(VERSION, &[REPOSITORY]), (OLDER, &[REPOSITORY])]),
    )?;
    Ok(Machine { dir, env })
}


pub fn plant(machine: &Machine, name: &str, text: &str) -> std::io::Result<()> {
    fs::write(machine.dir.path().join(name), text)
}


pub fn order() -> DeployOrder {
    DeployOrder {
        sequence: SEQUENCE,
        key_class: KeyClass::Sensitive,
        issued_at: ISSUED_AT,
        target: DeployTarget {
            manager: PackageManager::Apt,
            package: PACKAGE.to_owned(),
            version: VERSION.to_owned(),
            service: None,
            settle_seconds: SETTLE,
        },
    }
}


pub fn served() -> DeployOrder {
    DeployOrder {
        target: DeployTarget {
            service: Some(UNIT.to_owned()),
            ..order().target
        },
        ..order()
    }
}


pub fn json_lines(path: &Path) -> Result<Vec<Value>, Box<dyn Error>> {
    match fs::read_to_string(path) {
        Ok(text) => text.lines().map(|line| Ok(serde_json::from_str(line)?)).collect(),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => Err(error.into()),
    }
}


pub fn text_at(value: &Value, pointer: &str) -> String {
    value.pointer(pointer).and_then(Value::as_str).unwrap_or("-").to_owned()
}


/// Each audit record as `<action> <result> <reason>`.
pub fn records(machine: &Machine) -> Result<Vec<String>, Box<dyn Error>> {
    Ok(json_lines(&machine.dir.path().join(AUDIT))?
        .iter()
        .map(|row| {
            [
                text_at(row, "/action"),
                text_at(row, "/parameters/result"),
                text_at(row, "/parameters/reason"),
            ]
            .join(" ")
        })
        .collect())
}


/// Each outcome line as `<outcome> <reason>`.
pub fn outcomes(machine: &Machine) -> Result<Vec<String>, Box<dyn Error>> {
    Ok(json_lines(&machine.dir.path().join(EVENTS))?
        .iter()
        .map(|line| [text_at(line, "/event/outcome"), text_at(line, "/agent/command/reason")].join(" "))
        .collect())
}


pub fn state_text(machine: &Machine) -> Option<String> {
    fs::read_to_string(machine.dir.path().join(DEPLOY_STATE_FILE)).ok()
}


pub fn installs(machine: &Machine) -> usize {
    calls(machine.dir.path()).iter().filter(|call| call.starts_with(APT_GET_PATH)).count()
}


/// Runs the order and checks what every settled run leaves: one record of the word, one line, no state file of its own.
pub fn ends_with(machine: &Machine, order: &DeployOrder, word: &str) -> TestResult {
    run_deploy_order(&machine.env, order);
    let settled = records(machine)?;
    let finals: Vec<_> = settled.iter().filter(|row| row.starts_with("command.deploy_package ")).collect();
    assert_eq!(finals, [&format!("command.deploy_package failed {word}")]);
    assert_eq!(outcomes(machine)?, [format!("failure {word}")]);
    assert_eq!(state_text(machine), None);
    Ok(())
}


#[test]
fn a_deploy_checks_the_name_and_the_previous_version_installs_waits_and_checks_the_result() -> TestResult {
    let _logging = scoped_logging();
    let machine = machine()?;
    plant(&machine, RECORD, &installed(OLDER))?;
    plant(&machine, SERVICE, "active\n")?;
    run_deploy_order(&machine.env, &served());
    let root = machine.dir.path();
    let wanted = [
        names_call(PACKAGE),
        record_call(PACKAGE),
        compare_call(OLDER, VERSION),
        list_call(),
        policy_call(PACKAGE),
        install_call("tree=2.1.1-2"),
        restarts_call(UNIT),
        "sleep 7s".to_owned(),
        record_call(PACKAGE),
        service_call(UNIT),
        restarts_call(UNIT),
        list_call(),
    ];
    assert_eq!(calls(root), wanted);
    assert_eq!(
        fs::read_to_string(root.join(SEEN_STATE))?,
        "41 sensitive 1800000000 tree 2.1.1-2 1.8.0-1\n"
    );
    assert!(!root.join(SEEN_LINE).exists());
    let before = json_lines(&root.join(SEEN_AUDIT))?;
    assert_eq!(before.len(), 1);
    let started = before.first().ok_or("no intent record")?;
    assert_eq!(text_at(started, "/action"), "command.deploy.started");
    assert_eq!(text_at(started, "/tenant"), "t1");
    assert_eq!(text_at(started, "/target"), "sequence 41");
    assert_eq!(text_at(started, "/request_id"), "command-deploy_package-41");
    assert_eq!(text_at(started, "/parameters/version"), VERSION);
    assert_eq!(text_at(started, "/justification"), "package=tree previous=1.8.0-1 protected=- others=0");
    assert_eq!(records(&machine)?, ["command.deploy.started - -", "command.deploy_package ok -"]);
    assert_eq!(outcomes(&machine)?, ["success ok"]);
    assert_eq!(state_text(&machine), None);
    Ok(())
}


#[test]
fn a_first_install_records_that_nothing_was_there_and_needs_no_service() -> TestResult {
    let _logging = scoped_logging();
    let machine = machine()?;
    run_deploy_order(&machine.env, &order());
    let root = machine.dir.path();
    assert_eq!(fs::read_to_string(root.join(SEEN_STATE))?, "41 sensitive 1800000000 tree 2.1.1-2 -\n");
    assert!(fs::read_to_string(root.join(SEEN_AUDIT))?.contains("package=tree previous=-"));
    assert!(calls(root).iter().all(|call| !call.starts_with(SYSTEMCTL_PATH)));
    assert_eq!(outcomes(&machine)?, ["success ok"]);
    Ok(())
}


#[test]
fn a_name_that_no_line_of_the_listing_equals_is_never_given_to_apt() -> TestResult {
    let _logging = scoped_logging();
    for (names, package) in [("tree-puzzle\ntreeline\n", PACKAGE), ("", PACKAGE), ("oslab-tool\ntree\n", "oslab-too.")] {
        let machine = machine()?;
        plant(&machine, NAMES, names)?;
        let named = DeployOrder {
            target: DeployTarget {
                package: package.to_owned(),
                ..order().target
            },
            ..order()
        };
        ends_with(&machine, &named, "unknown_package")?;
        assert_eq!(calls(machine.dir.path()), [names_call(package)]);
    }
    Ok(())
}


#[test]
fn a_listing_that_may_be_cut_short_verifies_no_name() -> TestResult {
    let _logging = scoped_logging();
    for fault in ["exit", "held", "deadline", "killed", "too_large", "not_started"] {
        let machine = machine()?;
        plant(&machine, &fault_file(APT_CACHE_PATH), fault)?;
        ends_with(&machine, &order(), "name_unverified")?;
        assert_eq!(calls(machine.dir.path()), [names_call(PACKAGE)], "{fault}");
    }
    assert_eq!(PKGNAMES_CAP_BYTES, WHOLE_INDEX_BYTES * LEN_TWO);
    Ok(())
}


#[test]
fn a_protected_package_and_another_manager_run_nothing() -> TestResult {
    let _logging = scoped_logging();
    assert_eq!(OWN_PACKAGE_PREFIX, "ostyr-agent");
    assert_eq!(
        PROTECTED_PACKAGES,
        [
            "apt",
            "dpkg",
            "libc6",
            "systemd",
            "openssh-server",
            "tetragon",
            "auditd",
            "nftables",
            "osquery",
            "suricata"
        ]
    );
    for package in PROTECTED_PACKAGES.iter().chain(&["ostyr-agent", "ostyr-agent-linux"]) {
        let machine = machine()?;
        plant(&machine, NAMES, &format!("{package}\n"))?;
        let named = DeployOrder {
            target: DeployTarget {
                package: (*package).to_owned(),
                ..order().target
            },
            ..order()
        };
        ends_with(&machine, &named, "protected_package")?;
        assert!(calls(machine.dir.path()).is_empty());
    }
    for free in ["aptitude", "systemd-timesyncd", "ostyr-tool", PACKAGE] {
        assert!(!is_protected(free), "{free}");
    }
    let machine = machine()?;
    let other = DeployOrder {
        target: DeployTarget {
            manager: PackageManager::Winget,
            ..order().target
        },
        ..order()
    };
    ends_with(&machine, &other, "wrong_manager")?;
    assert!(calls(machine.dir.path()).is_empty());
    Ok(())
}


#[test]
fn the_records_of_dpkg_are_read_for_this_architecture_only() -> TestResult {
    let read = |exit, text: &str| parse_package_state(exit, text, PACKAGE, "amd64");
    let version = |text: &str| PackageState::Installed(text.to_owned());
    assert_eq!(read(0, "ii |1:2.0-1|amd64\n"), version("1:2.0-1"));
    assert_eq!(read(0, "ii |1.0|all\n"), version("1.0"));
    assert_eq!(read(0, "ri |1:2.0-1|amd64\n"), version("1:2.0-1"));
    for absent in ["rc |1.0|amd64\n", "rc |1.0|all\n", "un ||\n"] {
        assert_eq!(read(0, absent), PackageState::Absent, "{absent}");
    }
    assert_eq!(read(1, "dpkg-query: no packages found matching tree\n"), PackageState::Absent);
    for unreadable in [
        "ii |1.0|i386\n",
        "rc |1.0|i386\n",
        "ii |1.0|amd64\nii |1.0|i386\n",
        "ii |1.0|amd64",
        "ii |1.0+|amd64\n",
        "ii ||amd64\n",
        "ii |1.0\n",
        "ii |1.0|amd64|\n",
        "hi |1.0|amd64\n",
        "hi |1.0|all\n",
        "ri |1.0|i386\n",
        "ri |1.0+|amd64\n",
        "rF |1.0|amd64\n",
        "rU |1.0|amd64\n",
        "rHR|1.0|amd64\n",
        "iU |1.0|amd64\n",
        "iF |1.0|amd64\n",
        "iHR|1.0|amd64\n",
        "pn ||\n",
        "pn ||amd64\n",
        "un |1.0|\n",
        "un ||\nun ||\n",
        "warning\nii |1.0|amd64\n",
        "dpkg-query: no packages found matching tree\n",
        "\n",
        "",
    ] {
        assert_eq!(read(0, unreadable), PackageState::Unreadable, "{unreadable}");
    }
    for unreadable in [
        "dpkg-query: no packages found matching tree-puzzle\n",
        "dpkg-query: no packages found matching tree",
        "dpkg-query: error: failed to open package info file\n",
        "un ||\n",
        "ii |1.0|amd64\n",
        "",
    ] {
        assert_eq!(read(1, unreadable), PackageState::Unreadable, "{unreadable}");
    }
    assert_eq!(
        read(DPKG_ERROR, "dpkg-query: no packages found matching tree\n"),
        PackageState::Unreadable
    );
    assert_eq!(["x86_64", "aarch64", "riscv64"].map(dpkg_architecture), ["amd64", "arm64", "riscv64"]);
    Ok(())
}


#[test]
fn a_previous_state_that_cannot_be_returned_to_stops_the_run_before_anything_is_written() -> TestResult {
    let _logging = scoped_logging();
    for record in [
        "ii |2.1.1-2|i386\n".to_owned(),
        format!("hi |{VERSION}|{}\n", native()),
        format!("iU |{OLDER}|{}\n", native()),
        installed("2.0+"),
        format!("{}{}", installed(OLDER), "ii |1.8.0-1|i386\n"),
    ] {
        let machine = machine()?;
        plant(&machine, RECORD, &record)?;
        ends_with(&machine, &order(), "previous_unreadable")?;
        assert_eq!(calls(machine.dir.path()), [names_call(PACKAGE), record_call(PACKAGE)]);
        assert_eq!(records(&machine)?.len(), 1);
    }
    for fault in ["held", "deadline", "too_large"] {
        let machine = machine()?;
        plant(&machine, RECORD, &installed(OLDER))?;
        plant(&machine, &fault_file(DPKG_QUERY_PATH), fault)?;
        ends_with(&machine, &order(), "previous_unreadable")?;
        assert_eq!(installs(&machine), 0);
    }
    Ok(())
}


#[test]
fn the_commanded_version_already_there_is_watched_over_the_wait_and_never_installed() -> TestResult {
    let _logging = scoped_logging();
    let healthy = machine()?;
    plant(&healthy, RECORD, &installed(VERSION))?;
    plant(&healthy, SERVICE, "active\n")?;
    run_deploy_order(&healthy.env, &served());
    let wanted = [
        names_call(PACKAGE),
        record_call(PACKAGE),
        restarts_call(UNIT),
        "sleep 7s".to_owned(),
        record_call(PACKAGE),
        service_call(UNIT),
        restarts_call(UNIT),
    ];
    assert_eq!(calls(healthy.dir.path()), wanted);
    assert_eq!(records(&healthy)?, ["command.deploy_package ok already_installed"]);
    assert_eq!(outcomes(&healthy)?, ["success ok"]);
    assert_eq!(state_text(&healthy), None);
    let stopped = machine()?;
    plant(&stopped, RECORD, &installed(VERSION))?;
    plant(&stopped, SERVICE, "inactive\n")?;
    ends_with(&stopped, &served(), "health_service")?;
    assert_eq!(calls(stopped.dir.path()).last(), Some(&service_call(UNIT)));
    assert_eq!(records(&stopped)?.len(), 1);
    let bare = machine()?;
    plant(&bare, RECORD, &installed(VERSION))?;
    run_deploy_order(&bare.env, &order());
    assert_eq!(calls(bare.dir.path()), [names_call(PACKAGE), record_call(PACKAGE)]);
    assert_eq!(records(&bare)?, ["command.deploy_package ok already_installed"]);
    Ok(())
}


#[test]
fn a_refusal_of_apt_keeps_its_word_while_dpkg_still_records_the_previous_state() -> TestResult {
    let _logging = scoped_logging();
    for (text, word) in REFUSALS {
        for previous in [Some(OLDER), None] {
            let machine = machine()?;
            if let Some(version) = previous {
                plant(&machine, RECORD, &installed(version))?;
            }
            plant(&machine, REFUSED, &format!("Reading package lists...\n{text}"))?;
            ends_with(&machine, &order(), word)?;
            let read_before = previous.map_or_else(
                || vec![list_call()],
                |version| vec![compare_call(version, VERSION), list_call(), policy_call(PACKAGE)],
            );
            let wanted: Vec<_> = [names_call(PACKAGE), record_call(PACKAGE)]
                .into_iter()
                .chain(read_before)
                .chain([install_call("tree=2.1.1-2"), record_call(PACKAGE), list_call()])
                .collect();
            assert_eq!(calls(machine.dir.path()), wanted, "{word}");
            let noted = records(&machine)?.contains(&"command.deploy.rollback ok unchanged".to_owned());
            assert_eq!(noted, ["would_downgrade", "held_package"].contains(&word), "{word}");
        }
    }
    Ok(())
}


#[test]
fn a_refusal_is_not_believed_once_the_package_has_changed_or_cannot_be_read() -> TestResult {
    let _logging = scoped_logging();
    let hook_failed = format!("{LOCK_TEXT}E: Problem executing scripts DPkg::Post-Invoke 'false'\nE: Sub-process returned an error code\n");
    for after in [installed(VERSION), format!("iF |{VERSION}|{}\n", native()), "un ||\n".to_owned()] {
        let machine = machine()?;
        plant(&machine, RECORD, &installed(OLDER))?;
        plant(&machine, REFUSED, &hook_failed)?;
        plant(&machine, RECORD_AFTER, &after)?;
        ends_with(&machine, &order(), "rolled_back")?;
        assert_eq!(rollback_causes(&machine)?, ["cause=install_unrecognised"]);
    }
    Ok(())
}


/// What each rollback record says led to it.
pub fn rollback_causes(machine: &Machine) -> Result<Vec<String>, Box<dyn Error>> {
    Ok(json_lines(&machine.dir.path().join(AUDIT))?
        .iter()
        .filter(|row| text_at(row, "/action") == "command.deploy.rollback")
        .map(|row| text_at(row, "/justification"))
        .collect())
}


fn printed(text: &str) -> StepResult {
    StepResult {
        exit: APT_FAILURE,
        head: SecretSlice::from(text.as_bytes().to_vec()),
        dropped: 0,
        pipe_held: false,
    }
}


#[test]
fn the_end_of_dpkg_is_found_anywhere_and_wins_over_any_printed_refusal() -> TestResult {
    let target = order().target;
    let read = |text: &str| install_fault(&printed(text), &target);
    for (refusal, _word) in REFUSALS {
        assert_eq!(read(&format!("{refusal}{DPKG_FAILED}")), InstallFault::Failed("install_failed"));
        assert_eq!(read(&format!("{refusal}{DPKG_ENDED}")), InstallFault::Failed("install_killed"));
        assert_eq!(read(&format!("{refusal}no newline{DPKG_ENDED}")), InstallFault::Failed("install_killed"));
        assert_eq!(read(&format!("{refusal}no newline{DPKG_FAILED}")), InstallFault::Failed("install_failed"));
    }
    assert_eq!(
        read("E: Sub-process /usr/bin/dpkg received a segmentation fault.\n"),
        InstallFault::Failed("install_killed")
    );
    assert_eq!(read(&format!("{DPKG_ENDED}{DPKG_FAILED}")), InstallFault::Failed("install_failed"));
    let mut cut = printed(DPKG_FAILED);
    cut.dropped = 1;
    assert_eq!(install_fault(&cut, &target), InstallFault::Failed("install_failed"));
    Ok(())
}


#[test]
fn a_refusal_counts_only_from_the_start_of_its_line_and_in_a_whole_output() -> TestResult {
    let target = order().target;
    let unknown = InstallFault::Failed("install_unrecognised");
    for (refusal, word) in REFUSALS {
        assert_eq!(install_fault(&printed(refusal), &target), InstallFault::Refused(word));
        let said = refusal.trim_start_matches("E: ");
        for text in [
            format!("E: Failed to fetch http://repo.test/tree.deb  {said}"),
            format!("W: {said}"),
            said.to_owned(),
            format!(" {refusal}"),
        ] {
            assert_eq!(install_fault(&printed(&text), &target), unknown, "{text}");
        }
        let dropped = StepResult {
            dropped: 1,
            ..printed(refusal)
        };
        assert_eq!(install_fault(&dropped, &target), unknown);
        let held = StepResult {
            pipe_held: true,
            ..printed(refusal)
        };
        assert_eq!(install_fault(&held, &target), unknown);
    }
    for other in [
        "E: Version '2.1.1-2' for 'libtree' was not found\n",
        "E: Version '9.9' for 'tree' was not found\n",
        "E: Version '2.1.1-2' for 'tree' was not found, or was it\n",
        "E: Some new text\n",
        "",
    ] {
        assert_eq!(install_fault(&printed(other), &target), unknown, "{other}");
    }
    assert_eq!(
        install_fault(&printed("E: Unable to correct problems, you have held broken packages.\n"), &target),
        InstallFault::Failed("install_failed")
    );
    Ok(())
}


#[test]
fn a_failed_dpkg_and_a_cut_output_end_with_their_word_through_the_run() -> TestResult {
    let _logging = scoped_logging();
    for (text, fault, word) in [
        (format!("{LOCK_TEXT}{DPKG_FAILED}"), None, "install_failed"),
        (DPKG_ENDED.to_owned(), None, "install_killed"),
        (LOCK_TEXT.to_owned(), Some("held"), "install_unrecognised"),
        (LOCK_TEXT.to_owned(), Some("dropped"), "install_unrecognised"),
    ] {
        let machine = machine()?;
        plant(&machine, REFUSED, &text)?;
        if let Some(name) = fault {
            plant(&machine, &fault_file(APT_GET_PATH), name)?;
        }
        ends_with(&machine, &order(), word)?;
        assert_eq!(installs(&machine), 1);
    }
    Ok(())
}


#[test]
fn the_text_of_a_successful_install_is_never_read() -> TestResult {
    let _logging = scoped_logging();
    let machine = machine()?;
    plant(&machine, PRINTED, &format!("{LOCK_TEXT}{DPKG_FAILED}{DPKG_ENDED}"))?;
    plant(&machine, &fault_file(APT_GET_PATH), "held")?;
    run_deploy_order(&machine.env, &order());
    assert_eq!(outcomes(&machine)?, ["success ok"]);
    Ok(())
}


#[test]
fn an_install_without_an_exit_code_has_its_own_word() -> TestResult {
    let _logging = scoped_logging();
    for (fault, word) in [
        ("deadline", "install_deadline"),
        ("killed", "install_killed"),
        ("not_started", "apply_failed"),
    ] {
        let machine = machine()?;
        plant(&machine, &fault_file(APT_GET_PATH), fault)?;
        ends_with(&machine, &order(), word)?;
        let made = calls(machine.dir.path());
        assert!(made.ends_with(&[install_call("tree=2.1.1-2"), list_call()]), "{fault}");
    }
    for (error, word) in [
        (DeployRunError::Program(OsqueryError::Untrusted("why")), "apply_failed"),
        (DeployRunError::Pipe(ErrorKind::Other), "apply_failed"),
        (DeployRunError::Spawn(ErrorKind::Other), "apply_failed"),
        (DeployRunError::Deadline, "install_deadline"),
        (DeployRunError::Signalled(SIGKILL), "install_killed"),
        (DeployRunError::Wait(ErrorKind::Other), "install_killed"),
        (DeployRunError::TooLarge(1), "install_killed"),
    ] {
        assert_eq!(lost_install_word(&error), word, "{error}");
    }
    Ok(())
}


#[test]
fn an_install_that_leaves_another_version_or_a_stopped_service_is_not_healthy() -> TestResult {
    let _logging = scoped_logging();
    for after in [installed(OLDER), "ii |2.1.1-2|i386\n".to_owned(), format!("iF |{VERSION}|{}\n", native())] {
        let machine = machine()?;
        plant(&machine, RECORD_AFTER, &after)?;
        plant(&machine, SERVICE, "active\n")?;
        ends_with(&machine, &served(), "rolled_back")?;
        assert_eq!(rollback_causes(&machine)?, ["cause=health_version"], "{after}");
        assert!(!calls(machine.dir.path()).contains(&service_call(UNIT)), "{after}");
    }
    for (state, fault) in [
        (Some("inactive\n"), None),
        (Some("failed\n"), None),
        (None, None),
        (Some("active\n"), Some("exit")),
        (Some("active\n"), Some("held")),
        (Some("active\n"), Some("deadline")),
    ] {
        let machine = machine()?;
        if let Some(word) = state {
            plant(&machine, SERVICE, word)?;
        }
        if let Some(name) = fault {
            plant(&machine, &fault_file(SYSTEMCTL_PATH), name)?;
        }
        ends_with(&machine, &served(), "rolled_back")?;
        assert_eq!(rollback_causes(&machine)?, ["cause=health_service"]);
    }
    Ok(())
}


/// Exit 0 with another word than `active`, which only a runner of its own can give.
fn reloading_run(spec: &DeploySpec, mode: CaptureMode) -> Result<StepResult, DeployRunError> {
    let answered = machine_run(spec, mode)?;
    Ok(if spec.program == SYSTEMCTL_PATH {
        StepResult {
            exit: 0,
            ..printed("reloading\n")
        }
    } else {
        answered
    })
}


#[test]
fn a_service_is_healthy_on_the_exact_word_only() -> TestResult {
    let _logging = scoped_logging();
    let Machine { dir, env } = machine()?;
    let machine = Machine {
        dir,
        env: DeployEnv { run: reloading_run, ..env },
    };
    ends_with(&machine, &served(), "rolled_back")?;
    assert_eq!(rollback_causes(&machine)?, ["cause=health_service"]);
    Ok(())
}


#[test]
fn a_service_that_restarts_during_the_wait_is_not_healthy() -> TestResult {
    let _logging = scoped_logging();
    for (counts, fault) in [
        ("NRestarts=4\nNRestarts=5\n", None),
        ("NRestarts=4\n", Some("exit")),
        ("NRestarts=4\n", Some("held")),
    ] {
        let machine = machine()?;
        plant(&machine, RECORD, &installed(VERSION))?;
        plant(&machine, SERVICE, "active\n")?;
        plant(&machine, RESTARTS, counts)?;
        if let Some(name) = fault {
            plant(&machine, &fault_file("show"), name)?;
        }
        ends_with(&machine, &served(), "health_service")?;
        assert_eq!(installs(&machine), 0);
    }
    let steady = machine()?;
    plant(&steady, SERVICE, "active\n")?;
    plant(&steady, RESTARTS, "NRestarts=4\n")?;
    run_deploy_order(&steady.env, &served());
    assert_eq!(outcomes(&steady)?, ["success ok"]);
    Ok(())
}


#[test]
fn a_version_written_with_an_epoch_of_zero_is_the_one_dpkg_records_without_it() -> TestResult {
    let _logging = scoped_logging();
    let written = DeployOrder {
        target: DeployTarget {
            version: "0:2.1.1-2".to_owned(),
            ..order().target
        },
        ..order()
    };
    let first = machine()?;
    plant(&first, RECORD_AFTER, &installed(VERSION))?;
    run_deploy_order(&first.env, &written);
    assert_eq!(outcomes(&first)?, ["success ok"]);
    assert!(calls(first.dir.path()).ends_with(&[compare_call(VERSION, "0:2.1.1-2"), list_call()]));
    let again = machine()?;
    plant(&again, RECORD, &installed(VERSION))?;
    run_deploy_order(&again.env, &written);
    assert_eq!(records(&again)?, ["command.deploy_package ok already_installed"]);
    assert_eq!(installs(&again), 0);
    let unsure = machine()?;
    plant(&unsure, RECORD, &installed(VERSION))?;
    plant(&unsure, RECORD_AFTER, &installed(VERSION))?;
    plant(&unsure, &fault_file(DPKG_PATH), "deadline")?;
    ends_with(&unsure, &written, "health_version")?;
    assert_eq!(installs(&unsure), 1);
    Ok(())
}


#[test]
fn a_state_file_of_an_earlier_run_stops_the_order_and_stays_as_it_was() -> TestResult {
    let machine = machine()?;
    plant(&machine, DEPLOY_STATE_FILE, OLD_STATE)?;
    let logs = captured_logs_at(tracing::Level::INFO, || run_deploy_order(&machine.env, &order()))?;
    assert!(logs.contains("state file of an earlier deploy still there"));
    assert_eq!(outcomes(&machine)?, ["failure state_pending"]);
    assert_eq!(records(&machine)?, ["command.deploy_package failed state_pending"]);
    assert_eq!(state_text(&machine).as_deref(), Some(OLD_STATE));
    assert!(!machine.dir.path().join(DEPLOY_STAGED_FILE).exists());
    assert_eq!(installs(&machine), 0);
    Ok(())
}


#[test]
fn a_state_file_that_cannot_be_written_stops_the_order() -> TestResult {
    let _logging = scoped_logging();
    let machine = machine()?;
    fs::create_dir(machine.dir.path().join(DEPLOY_STAGED_FILE))?;
    ends_with(&machine, &order(), "state_unwritable")?;
    assert_eq!(installs(&machine), 0);
    assert_eq!(records(&machine)?.len(), 1);
    Ok(())
}


#[test]
fn an_intent_that_cannot_be_audited_runs_nothing_reports_nothing_and_leaves_no_state_file() -> TestResult {
    let Machine { dir, env } = machine()?;
    let state = dir.path().join(DEPLOY_STATE_FILE);
    let machine = Machine {
        dir,
        env: DeployEnv {
            audit: Arc::new(move |_entry| {
                Err(if state.exists() {
                    AuditError::LogPoisoned
                } else {
                    AuditError::NotRegularFile
                })
            }),
            ..env
        },
    };
    let logs = captured_logs_at(tracing::Level::INFO, || run_deploy_order(&machine.env, &order()))?;
    assert_eq!(logs.matches("deploy intent not audited").count(), 1);
    assert!(logs.contains(&AuditError::LogPoisoned.to_string()));
    assert!(!logs.contains("deploy audit failed"));
    assert_eq!(installs(&machine), 0);
    assert!(outcomes(&machine)?.is_empty());
    assert_eq!(state_text(&machine), None);
    Ok(())
}


#[test]
fn the_state_file_ends_after_the_final_record_and_the_line() -> TestResult {
    let _logging = scoped_logging();
    let Machine { dir, env } = machine()?;
    let root = dir.path().to_path_buf();
    let inner = Arc::clone(&env.audit);
    let machine = Machine {
        dir,
        env: DeployEnv {
            audit: Arc::new(move |entry| {
                let seen = format!(
                    "{} state={} line={}\n",
                    entry.action,
                    root.join(DEPLOY_STATE_FILE).exists(),
                    root.join(EVENTS).exists()
                );
                append(&root.join(CALLS), &seen).map_err(|_| AuditError::LogPoisoned)?;
                inner(entry)
            }),
            ..env
        },
    };
    run_deploy_order(&machine.env, &order());
    let noted = calls(machine.dir.path());
    let seen: Vec<_> = noted.iter().filter(|call| call.starts_with("command.")).collect();
    assert_eq!(
        seen,
        [
            "command.deploy.started state=true line=false",
            "command.deploy_package state=true line=false"
        ]
    );
    assert_eq!(noted.iter().position(|call| call.starts_with("command.deploy.started")), Some(LEN_THREE));
    assert_eq!(outcomes(&machine)?, ["success ok"]);
    assert_eq!(state_text(&machine), None);
    Ok(())
}


#[test]
fn a_line_that_cannot_be_written_changes_neither_the_result_nor_the_end_of_the_state_file() -> TestResult {
    let machine = machine()?;
    fs::create_dir(machine.dir.path().join(EVENTS))?;
    let logs = captured_logs_at(tracing::Level::INFO, || run_deploy_order(&machine.env, &order()))?;
    assert!(logs.contains("deploy_package settled"));
    assert_eq!(machine.env.sink.failed.load(Ordering::SeqCst), 1);
    assert_eq!(records(&machine)?, ["command.deploy.started - -", "command.deploy_package ok -"]);
    assert_eq!(state_text(&machine), None);
    Ok(())
}


/// Puts a directory in the place of the state file while the installer runs, so that its deletion fails.
fn blocking_run(spec: &DeploySpec, mode: CaptureMode) -> Result<StepResult, DeployRunError> {
    let answered = machine_run(spec, mode)?;
    if spec.program == APT_GET_PATH {
        let state = spec.directory.join(DEPLOY_STATE_FILE);
        fs::remove_file(&state)
            .and_then(|()| fs::create_dir(&state))
            .map_err(|error| DeployRunError::Pipe(error.kind()))?;
    }
    Ok(answered)
}


#[test]
fn a_state_file_that_cannot_be_deleted_is_logged_and_stops_every_later_order() -> TestResult {
    let Machine { dir, env } = machine()?;
    let machine = Machine {
        dir,
        env: DeployEnv { run: blocking_run, ..env },
    };
    let logs = captured_logs_at(tracing::Level::INFO, || run_deploy_order(&machine.env, &order()))?;
    assert!(logs.contains("deploy state not deleted"));
    plant(&machine, RECORD, &installed(OLDER))?;
    run_deploy_order(&machine.env, &order());
    assert_eq!(outcomes(&machine)?, ["success ok", "failure state_pending"]);
    assert_eq!(installs(&machine), 1);
    Ok(())
}


async fn hand_over(env: &Arc<DeployEnv>) {
    let ticket = OutcomeTicket {
        sink: &env.sink,
        command: CommandKind::DeployPackage,
        kind: kind_word(CommandKind::DeployPackage),
        key_class: KeyClass::Sensitive,
        sequence: SEQUENCE,
        issued_at: ISSUED_AT,
    };
    settle_deploy(env, order(), &ticket).await;
}


/// A run whose program unwinds, then a second order on the same slot once the fault is gone.
async fn panics_then_runs(program: &str, older_state: Option<&str>, word: &str) -> Result<Vec<String>, Box<dyn Error>> {
    let Machine { dir, env: built } = machine()?;
    let env = Arc::new(built);
    let fault = dir.path().join(fault_file(program));
    fs::write(&fault, "panic")?;
    if let Some(text) = older_state {
        fs::write(dir.path().join(DEPLOY_STATE_FILE), text)?;
    }
    hand_over(&env).await;
    assert!(slot_freed(&env.slot.0));
    let left = fs::read_to_string(dir.path().join(DEPLOY_STATE_FILE)).ok();
    assert_eq!(left.as_deref(), older_state);
    let finals = fs::read_to_string(dir.path().join(AUDIT))?;
    assert_eq!(finals.matches("\"command.deploy_package\"").count(), 1);
    let settled = fs::read_to_string(dir.path().join(EVENTS))?;
    assert_eq!(settled.lines().count(), 1);
    assert!(settled.contains(&format!("\"reason\":\"{word}\"")), "{settled}");
    fs::remove_file(&fault)?;
    hand_over(&env).await;
    assert!(slot_freed(&env.slot.0));
    let reasons = json_lines(&dir.path().join(EVENTS))?;
    Ok(reasons.iter().map(|line| text_at(line, "/agent/command/reason")).collect())
}


#[tokio::test]
async fn a_panic_before_the_install_settles_once_and_spares_the_state_file_of_another_run() -> TestResult {
    let _logging = scoped_logging();
    let kept = panics_then_runs(DPKG_QUERY_PATH, Some(OLD_STATE), "apply_failed").await?;
    assert_eq!(kept, ["apply_failed", "state_pending"]);
    let free = panics_then_runs(APT_CACHE_PATH, None, "apply_failed").await?;
    assert_eq!(free, ["apply_failed", "ok"]);
    Ok(())
}


#[tokio::test]
async fn a_panic_inside_the_install_is_an_unknown_state_settled_once() -> TestResult {
    let _logging = scoped_logging();
    let settled = panics_then_runs(APT_GET_PATH, None, "install_killed").await?;
    assert_eq!(settled, ["install_killed", "ok"]);
    Ok(())
}


/// The environment with an audit that unwinds on one action.
fn unwinding_on(env: DeployEnv, action: &'static str) -> DeployEnv {
    let inner = Arc::clone(&env.audit);
    DeployEnv {
        audit: Arc::new(move |entry| {
            if entry.action == action {
                std::panic::resume_unwind(Box::new("the audit unwinds"));
            }
            inner(entry)
        }),
        ..env
    }
}


#[test]
fn a_panic_between_the_state_file_and_the_install_deletes_the_file_of_this_run() -> TestResult {
    let _logging = scoped_logging();
    let Machine { dir, env } = machine()?;
    let machine = Machine {
        dir,
        env: unwinding_on(env, "command.deploy.started"),
    };
    ends_with(&machine, &order(), "apply_failed")?;
    assert_eq!(installs(&machine), 0);
    Ok(())
}


#[tokio::test]
async fn a_panic_in_the_final_record_writes_no_line_and_leaves_the_state_file_for_the_next_start() -> TestResult {
    let _logging = scoped_logging();
    let Machine { dir, env } = machine()?;
    let unwinding = Arc::new(unwinding_on(env, "command.deploy_package"));
    hand_over(&unwinding).await;
    assert!(slot_freed(&unwinding.slot.0));
    let state = fs::read_to_string(dir.path().join(DEPLOY_STATE_FILE))?;
    assert_eq!(state, "41 sensitive 1800000000 tree 2.1.1-2 -\n");
    assert!(!dir.path().join(EVENTS).exists());
    assert_eq!(fs::read_to_string(dir.path().join(AUDIT))?.lines().count(), 1);
    Ok(())
}


fn unwinding_now() -> time::OffsetDateTime {
    std::panic::resume_unwind(Box::new("the clock of the line unwinds"))
}


#[tokio::test]
async fn a_panic_in_the_outcome_line_leaves_one_record_and_the_state_file_for_the_next_start() -> TestResult {
    let _logging = scoped_logging();
    let Machine { dir, env } = machine()?;
    let sink = Arc::new(OutcomeSink {
        now: unwinding_now,
        ..crate::support::same_sink(&env.sink)
    });
    let unwinding = Arc::new(DeployEnv { sink, ..env });
    hand_over(&unwinding).await;
    assert!(slot_freed(&unwinding.slot.0));
    assert!(dir.path().join(DEPLOY_STATE_FILE).exists());
    assert!(!dir.path().join(EVENTS).exists());
    assert_eq!(fs::read_to_string(dir.path().join(AUDIT))?.lines().count(), LEN_TWO);
    Ok(())
}


/// Every program prints the marker beside its real answer.
fn marked_run(spec: &DeploySpec, mode: CaptureMode) -> Result<StepResult, DeployRunError> {
    let answered = machine_run(spec, mode)?;
    let text = format!("{SEEN_BYTES}\n{PACKAGE}\n");
    Ok(StepResult {
        head: SecretSlice::from(text.into_bytes()),
        ..answered
    })
}


#[test]
fn no_byte_a_program_prints_reaches_a_record_a_line_or_a_log() -> TestResult {
    let failed = machine()?;
    plant(&failed, REFUSED, &format!("{SEEN_BYTES}\nE: {SEEN_BYTES}\n{DPKG_FAILED}"))?;
    let Machine { dir, env } = machine()?;
    let unread = Machine {
        dir,
        env: DeployEnv { run: marked_run, ..env },
    };
    for (machine, word) in [(failed, "install_failed"), (unread, "previous_unreadable")] {
        let logs = captured_logs_at(tracing::Level::TRACE, || run_deploy_order(&machine.env, &order()))?;
        assert_eq!(outcomes(&machine)?, [format!("failure {word}")]);
        let everything = [
            logs,
            fs::read_to_string(machine.dir.path().join(AUDIT))?,
            fs::read_to_string(machine.dir.path().join(EVENTS))?,
        ];
        assert!(everything.iter().all(|text| !text.contains(SEEN_BYTES)));
    }
    Ok(())
}


#[test]
fn the_production_environment_really_waits() -> TestResult {
    let dir = tempdir()?;
    let log = Arc::new(open_file_log(&dir.path().join(AUDIT))?);
    let env = production_deploy_env(
        "t1".to_owned(),
        Arc::from(shared_log_audit(&log)),
        Arc::new(crate::support::same_sink(&machine()?.env.sink)),
        dir.path().to_path_buf(),
        open_state_directory(dir.path())?,
        machine_run,
    );
    let pause = CHILD_POLL;
    let before = Instant::now();
    (env.sleep)(pause);
    assert!(before.elapsed() >= pause);
    Ok(())
}


const CHILD_POLLS: u64 = 1_000;


const CHILD_POLL: Duration = Duration::from_millis(10);


fn has_ended(pid: &str) -> bool {
    fs::read_to_string(format!("/proc/{pid}/stat")).map_or(true, |stat| stat.contains(") Z "))
}


#[test]
fn the_production_runner_ends_what_the_program_left_in_its_group() -> TestResult {
    let dir = tempdir()?;
    let leave = "$p = fork // die; if (!$p) { close STDOUT; close STDERR; sleep 20; exit 0 } open F, '>', 'pid'; print F $p; close F; exit 3";
    let step = DeploySpec {
        program: "/usr/bin/perl",
        arguments: ["-e", leave].iter().map(OsString::from).collect(),
        environment: &[],
        directory: dir.path().to_path_buf(),
        deadline: Duration::from_secs(PROBE_DEADLINE_SECONDS),
    };
    let ended = (agent_linux::app::production_update().deploy_run)(&step, CaptureMode::Probe(1))?;
    assert_eq!(ended.exit, LEFT_BEHIND_EXIT);
    let pid = fs::read_to_string(dir.path().join("pid"))?;
    let gone = (0..CHILD_POLLS).any(|_| {
        let ended_now = has_ended(&pid);
        if !ended_now {
            std::thread::sleep(CHILD_POLL);
        }
        ended_now
    });
    assert!(gone);
    Ok(())
}
