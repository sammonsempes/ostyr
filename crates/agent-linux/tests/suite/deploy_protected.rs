//! A protected package lost during a deployment: two readings of dpkg's records, one before the install and one after everything the order ran.
use crate::deploy::{
    ends_with, installs, json_lines, machine, order, outcomes, plant, records, served, state_text, text_at, Machine, PACKAGE, VERSION,
};
use crate::deploy_machine::{
    calls, fault_file, installed, list_call, names_call, native, nth_list_fault, record_call, AUDIT, LIST_FAULT, OTHERS, OTHERS_AFTER,
    OTHERS_RESTORED, RECORD, RECORD_RESTORED, REFUSED, SEEN_STATE, SERVICE,
};
use crate::deploy_records::settled_text;
use crate::deploy_rollback::{broken_first_install, rollback_rows};
use crate::support::{scoped_logging, LEN_TWO};
use crate::types::TestResult;
use agent_command::action::valid_apt_package;
use agent_linux::deploy::{APT_GET_PATH, PROTECTED_PACKAGES};
use agent_linux::deploy_slot::run_deploy_order;
use std::error::Error;


const LOST: &str = "protected_package_lost";


const SURICATA: &str = "ii |suricata|all\n";


const NOTHING_HALF: &str = "half_installed=- others=0";


/// More names of the agent's own prefix than a record gives.
const OWN_NAMES: usize = 12;


/// A machine with these other packages before the order, and those once the installer has run.
fn changed(before: &str, after: &str) -> Result<Machine, Box<dyn Error>> {
    let machine = machine()?;
    plant(&machine, OTHERS, before)?;
    plant(&machine, OTHERS_AFTER, after)?;
    Ok(machine)
}


/// The justification of the intent record.
fn started_text(machine: &Machine) -> Result<String, Box<dyn Error>> {
    json_lines(&machine.dir.path().join(AUDIT))?
        .iter()
        .find(|row| text_at(row, "/action") == "command.deploy.started")
        .map(|row| text_at(row, "/justification"))
        .ok_or_else(|| "no intent record".into())
}


fn loses(before: &str, after: &str, names: &str) -> TestResult {
    let machine = changed(before, after)?;
    ends_with(&machine, &order(), LOST)?;
    let text = settled_text(&machine)?;
    assert!(
        text.starts_with(&format!("protected_lost={names} cause=ok half_installed=")),
        "{before}{after}{text}"
    );
    Ok(())
}


fn keeps(before: &str, after: &str) -> TestResult {
    let machine = changed(before, after)?;
    run_deploy_order(&machine.env, &order());
    assert_eq!(outcomes(&machine)?, ["success ok"], "{before}{after}");
    assert_eq!(settled_text(&machine)?, "-");
    Ok(())
}


#[test]
fn a_protected_package_lost_by_a_healthy_install_is_named_and_nothing_is_repaired() -> TestResult {
    let _logging = scoped_logging();
    let machine = changed(SURICATA, "un |suricata|\n")?;
    plant(&machine, SERVICE, "active\n")?;
    ends_with(&machine, &served(), LOST)?;
    assert_eq!(started_text(&machine)?, "package=tree previous=- protected=suricata others=0");
    assert_eq!(
        settled_text(&machine)?,
        format!("protected_lost=suricata others=0 cause=ok {NOTHING_HALF}")
    );
    assert_eq!(
        records(&machine)?,
        ["command.deploy.started - -", "command.deploy_package failed protected_package_lost"]
    );
    assert_eq!(installs(&machine), 1);
    let made = calls(machine.dir.path());
    assert_eq!(made.iter().filter(|call| **call == list_call()).count(), LEN_TWO);
    assert_eq!(made.last(), Some(&list_call()));
    Ok(())
}


#[test]
fn a_loss_is_named_when_the_ordered_package_was_rolled_back() -> TestResult {
    let _logging = scoped_logging();
    let taken = broken_first_install()?;
    plant(&taken, OTHERS, SURICATA)?;
    plant(&taken, OTHERS_AFTER, "")?;
    ends_with(&taken, &order(), LOST)?;
    let late = broken_first_install()?;
    plant(&late, OTHERS, SURICATA)?;
    plant(&late, OTHERS_RESTORED, "")?;
    ends_with(&late, &order(), LOST)?;
    for machine in [taken, late] {
        assert_eq!(rollback_rows(&machine)?, ["command.deploy.rollback ok rolled_back"]);
        assert_eq!(
            settled_text(&machine)?,
            format!("protected_lost=suricata others=0 cause=rolled_back {NOTHING_HALF}")
        );
    }
    let back = broken_first_install()?;
    plant(&back, OTHERS, SURICATA)?;
    plant(&back, OTHERS_AFTER, "")?;
    plant(&back, OTHERS_RESTORED, SURICATA)?;
    ends_with(&back, &order(), "rolled_back")?;
    assert_eq!(settled_text(&back)?, NOTHING_HALF);
    Ok(())
}


#[test]
fn the_word_that_is_replaced_stays_in_the_record() -> TestResult {
    let _logging = scoped_logging();
    let late = changed(SURICATA, "")?;
    plant(&late, &fault_file(APT_GET_PATH), "deadline")?;
    let stayed = broken_first_install()?;
    plant(&stayed, OTHERS, SURICATA)?;
    plant(&stayed, OTHERS_AFTER, "")?;
    plant(&stayed, RECORD_RESTORED, &installed(VERSION))?;
    let refused = changed(SURICATA, "")?;
    plant(&refused, REFUSED, "E: Packages need to be removed but remove is disabled.\n")?;
    for (machine, cause) in [(late, "install_deadline"), (stayed, "rollback_failed"), (refused, "would_remove")] {
        ends_with(&machine, &order(), LOST)?;
        assert_eq!(
            settled_text(&machine)?,
            format!("protected_lost=suricata others=0 cause={cause} {NOTHING_HALF}")
        );
    }
    Ok(())
}


#[test]
fn a_package_that_was_not_there_or_is_not_protected_is_never_lost() -> TestResult {
    let _logging = scoped_logging();
    for before in [
        "",
        "un |suricata|\n",
        "rc |suricata|all\n",
        "pn |suricata|all\n",
        "ii |suricata-update|all\n",
    ] {
        keeps(before, "")?;
        let machine = changed(before, "")?;
        run_deploy_order(&machine.env, &order());
        assert_eq!(started_text(&machine)?, "package=tree previous=- protected=- others=0", "{before}");
    }
    Ok(())
}


#[test]
fn a_protected_package_damaged_before_the_order_is_in_the_intent_record_and_a_gone_one_is_not() -> TestResult {
    let _logging = scoped_logging();
    for (before, protected) in [
        ("iF |suricata|all\n", "suricata"),
        ("iU |suricata|all\n", "suricata"),
        ("iHR|suricata|all\n", "suricata"),
        ("rc |suricata|all\n", "-"),
        ("un |suricata|\n", "-"),
    ] {
        let machine = changed(before, before)?;
        run_deploy_order(&machine.env, &order());
        let expected = format!("package=tree previous=- protected={protected} others=0");
        assert_eq!(started_text(&machine)?, expected, "{before}");
    }
    Ok(())
}


#[test]
fn a_package_whose_status_did_not_fall_is_kept_whatever_was_asked_for_it() -> TestResult {
    let _logging = scoped_logging();
    let own = native();
    for (before, after) in [
        ("hi |suricata|all\n", "hi |suricata|all\n"),
        (SURICATA, "hi |suricata|all\n"),
        (SURICATA, "ri |suricata|all\n"),
        (SURICATA, "iW |suricata|all\n"),
        (SURICATA, "it |suricata|all\n"),
        ("iW |suricata|all\n", SURICATA),
        ("it |suricata|all\n", SURICATA),
        ("iU |suricata|all\n", SURICATA),
        ("iF |suricata|all\n", "iHR|suricata|all\n"),
    ] {
        keeps(before, after)?;
    }
    keeps(SURICATA, &format!("ii |suricata|{own}\n"))?;
    keeps(&format!("ii |suricata|{own}\n"), SURICATA)?;
    let both = format!("ii |libc6|{own}\nii |libc6|i386\n");
    keeps(&both, &both)
}


#[test]
fn a_status_that_falls_is_a_loss_in_every_architecture() -> TestResult {
    let _logging = scoped_logging();
    let own = native();
    for (before, after) in [
        ("hi |suricata|all\n", "un |suricata|\n"),
        ("hi |suricata|all\n", "hc |suricata|all\n"),
        (SURICATA, "rc |suricata|all\n"),
        (SURICATA, "in |suricata|all\n"),
        (SURICATA, "iU |suricata|all\n"),
        (SURICATA, "iF |suricata|all\n"),
        (SURICATA, "iHR|suricata|all\n"),
        ("iW |suricata|all\n", "iF |suricata|all\n"),
        ("it |suricata|all\n", "iU |suricata|all\n"),
        ("iF |suricata|all\n", "ic |suricata|all\n"),
        ("iU |suricata|all\n", ""),
        ("iHR|suricata|all\n", ""),
        (SURICATA, "ii |suricata|i386\n"),
    ] {
        loses(before, after, "suricata others=0")?;
    }
    let both = format!("ii |libc6|{own}\nii |libc6|i386\n");
    loses(&both, &format!("ii |libc6|{own}\n"), "libc6 others=0")?;
    loses(&both, "", "libc6 others=0")?;
    loses("ii |ostyr-agent-x|all\n", "", "ostyr-agent-x others=0")
}


#[test]
fn at_most_ten_names_are_given_the_fixed_list_first_and_the_others_are_counted() -> TestResult {
    let _logging = scoped_logging();
    let rows = |names: &[&str]| names.iter().map(|name| format!("ii |{name}|all\n")).collect::<String>();
    assert!(PROTECTED_PACKAGES.iter().all(|name| valid_apt_package(name)));
    let own: Vec<String> = (0..OWN_NAMES).map(|i| format!("ostyr-agent-{i:02}")).collect();
    let prefixed: Vec<&str> = own.iter().map(String::as_str).collect();
    let everything = [prefixed.as_slice(), &PROTECTED_PACKAGES].concat();
    let fixed = PROTECTED_PACKAGES.join(",");
    loses(&rows(&everything), "", &format!("{fixed} others=12"))?;
    let few = [prefixed.as_slice(), &["ostyr-agent UPPER", "suricata", "apt"]].concat();
    let shown = [
        ["apt", "suricata"].as_slice(),
        prefixed.get(..PROTECTED_PACKAGES.len() - LEN_TWO).ok_or("too few names")?,
    ]
    .concat();
    let machine = changed(&rows(&few), "")?;
    ends_with(&machine, &order(), LOST)?;
    let text = format!("{} others=5", shown.join(","));
    assert_eq!(started_text(&machine)?, format!("package=tree previous=- protected={text}"));
    assert_eq!(settled_text(&machine)?, format!("protected_lost={text} cause=ok {NOTHING_HALF}"));
    loses("ii |ostyr-agent UPPER|all\n", "", "- others=1")
}


#[test]
fn records_unreadable_before_the_install_refuse_the_order_and_run_no_apt_get() -> TestResult {
    let _logging = scoped_logging();
    let refused = |machine: &Machine, why: &str| -> TestResult {
        ends_with(machine, &order(), "previous_unreadable")?;
        assert_eq!(
            calls(machine.dir.path()),
            [names_call(PACKAGE), record_call(PACKAGE), list_call()],
            "{why}"
        );
        assert_eq!(records(machine)?.len(), 1);
        assert_eq!(settled_text(machine)?, "-");
        assert!(!machine.dir.path().join(SEEN_STATE).exists());
        assert_eq!(state_text(machine), None);
        Ok(())
    };
    for fault in ["exit", "held", "deadline", "killed", "too_large", "not_started"] {
        let machine = machine()?;
        plant(&machine, &nth_list_fault(1), fault)?;
        refused(&machine, fault)?;
    }
    for odd in ["half a line\n", "i? |suricata|all\n"] {
        let machine = changed(odd, "")?;
        refused(&machine, odd)?;
    }
    Ok(())
}


#[test]
fn records_unreadable_after_the_install_are_the_word_without_a_name() -> TestResult {
    let _logging = scoped_logging();
    let machine = changed(SURICATA, SURICATA)?;
    plant(&machine, &nth_list_fault(LEN_TWO), "exit")?;
    ends_with(&machine, &order(), LOST)?;
    assert_eq!(settled_text(&machine)?, "protected_lost_unreadable cause=ok half_installed_unreadable");
    let odd = changed(SURICATA, "i? |suricata|all\n")?;
    ends_with(&odd, &order(), LOST)?;
    assert_eq!(settled_text(&odd)?, "protected_lost_unreadable cause=ok half_installed=- others=1");
    keeps("ii |other|all\n", "i? |other|all\n")
}


#[test]
fn an_order_that_installs_nothing_reads_no_list() -> TestResult {
    let _logging = scoped_logging();
    let machine = machine()?;
    plant(&machine, RECORD, &installed(VERSION))?;
    plant(&machine, LIST_FAULT, "exit")?;
    run_deploy_order(&machine.env, &order());
    assert_eq!(outcomes(&machine)?, ["success ok"]);
    assert!(!calls(machine.dir.path()).contains(&list_call()));
    Ok(())
}
