use crate::deploy::{ends_with, json_lines, machine, order, plant, text_at, Machine, PACKAGE, VERSION};
use crate::deploy_machine::{
    calls, fault_file, installed, letters_call, list_call, names_call, native, nth_list_fault, AUDIT, NAMES, OTHERS, OTHERS_AFTER, RECORD,
    RECORD_AFTER, REFUSED,
};
use crate::deploy_rollback::{broken_first_install, rollback_rows};
use crate::support::{scoped_logging, LEN_TWO};
use crate::types::TestResult;
use agent_linux::deploy::APT_CACHE_PATH;
use agent_linux::deploy_records::{half_installed_text, is_marked, is_present, read_records, record_of, DpkgRecord, MAX_HALF_NAMES};
use agent_linux::deploy_slot::run_deploy_order;
use std::error::Error;


const TOO_LONG_NAME: usize = 65;


const UNREADABLE_AFTER: &str = "protected_lost_unreadable cause=rolled_back half_installed_unreadable";


fn record(state: &str) -> DpkgRecord {
    DpkgRecord {
        state: state.to_owned(),
        value: PACKAGE.to_owned(),
        architecture: "all".to_owned(),
    }
}


fn half_now(machine: &Machine, package: &str) -> String {
    half_installed_text(&machine.env, package, read_records(&machine.env, &[]).as_deref())
}


/// The justification of the settled record of a run.
pub fn settled_text(machine: &Machine) -> Result<String, Box<dyn Error>> {
    json_lines(&machine.dir.path().join(AUDIT))?
        .iter()
        .find(|row| text_at(row, "/action") == "command.deploy_package")
        .map(|row| text_at(row, "/justification"))
        .ok_or_else(|| "no settled record".into())
}


#[test]
fn a_record_is_three_fields_and_its_second_letter_is_the_status() -> TestResult {
    assert_eq!(record_of("iF |tree|all"), Some(record("iF ")));
    assert_eq!(record_of("un |tree|").map(|found| found.architecture), Some(String::new()));
    for line in ["", "ii |tree", "ii |tree|all|", "ii|tree|all", "ii  |tree|all", "dpkg-query: warning"] {
        assert_eq!(record_of(line), None, "{line}");
    }
    for (state, present, marked) in [
        ("ii ", true, false),
        ("hi ", true, false),
        ("iF ", true, false),
        ("ri ", true, true),
        ("rF ", true, true),
        ("rHR", true, true),
        ("rc ", false, false),
        ("rn ", false, false),
        ("un ", false, false),
        ("ic ", false, false),
        ("in ", false, false),
        ("pi ", true, false),
    ] {
        assert_eq!((is_present(&record(state)), is_marked(&record(state))), (present, marked), "{state}");
    }
    Ok(())
}


#[test]
fn the_records_of_one_package_and_of_the_machine_are_read_the_same_way() -> TestResult {
    let _logging = scoped_logging();
    let machine = machine()?;
    plant(&machine, RECORD, &installed(VERSION))?;
    plant(&machine, OTHERS, "iU |other|all\n")?;
    let named = |records: Option<Vec<DpkgRecord>>| records.map(|known| known.into_iter().map(|one| one.value).collect::<Vec<_>>());
    assert_eq!(named(read_records(&machine.env, &["--", PACKAGE])), Some(vec![PACKAGE.to_owned()]));
    let all = ["base-files", PACKAGE, "other"].map(str::to_owned).to_vec();
    assert_eq!(named(read_records(&machine.env, &[])), Some(all));
    assert_eq!(calls(machine.dir.path()), [letters_call(PACKAGE), list_call()]);
    plant(&machine, RECORD, "")?;
    assert_eq!(read_records(&machine.env, &["--", PACKAGE]), None);
    plant(&machine, OTHERS, "a warning\n")?;
    assert_eq!(read_records(&machine.env, &[]), None);
    Ok(())
}


#[test]
fn the_record_of_a_failure_names_the_other_packages_that_are_half_installed() -> TestResult {
    let _logging = scoped_logging();
    let half = "iU |tree-user|all\niHR|tree-broken|amd64\niW |tree-waits|all\nrF |tree-left|all\nii |tree-fine|all\nri |tree-marked|all\n\
                hi |tree-held|all\nrc |tree-gone|all\nun |tree-named|\npn |tree-purged|\n";
    let machine = broken_first_install()?;
    plant(&machine, OTHERS, half)?;
    plant(
        &machine,
        NAMES,
        "tree\ntree-user\ntree-broken\ntree-waits\ntree-left\ntree-fine\ntree-marked\ntree-held\n",
    )?;
    ends_with(&machine, &order(), "rolled_back")?;
    assert_eq!(
        settled_text(&machine)?,
        "half_installed=tree-user,tree-broken,tree-waits,tree-left others=0"
    );
    let killed = broken_first_install()?;
    plant(&killed, OTHERS, half)?;
    plant(&killed, NAMES, "tree\ntree-user\n")?;
    plant(&killed, REFUSED, "E: Sub-process /usr/bin/dpkg exited unexpectedly\n")?;
    plant(&killed, RECORD_AFTER, &format!("iF |{VERSION}|{}\n", native()))?;
    ends_with(&killed, &order(), "install_killed")?;
    assert_eq!(settled_text(&killed)?, "half_installed=tree-user others=3");
    Ok(())
}


#[test]
fn the_ordered_package_is_not_named_and_a_success_names_nothing() -> TestResult {
    let _logging = scoped_logging();
    let machine = machine()?;
    plant(&machine, RECORD, &format!("iF |{VERSION}|{}\n", native()))?;
    assert_eq!(half_now(&machine, PACKAGE), "half_installed=- others=0");
    assert_eq!(half_now(&machine, "other"), "half_installed=tree others=0");
    let healthy = crate::deploy::machine()?;
    plant(&healthy, OTHERS, "iF |tree-user|all\n")?;
    run_deploy_order(&healthy.env, &order());
    assert_eq!(settled_text(&healthy)?, "-");
    Ok(())
}


#[test]
fn at_most_five_checked_names_are_given_and_the_others_are_counted() -> TestResult {
    let _logging = scoped_logging();
    let machine = machine()?;
    let names: Vec<String> = (0..MAX_HALF_NAMES + LEN_TWO).map(|i| format!("half-{i}")).collect();
    let lines: String = names.iter().map(|name| format!("iF |{name}|all\n")).collect();
    let long = "a".repeat(TOO_LONG_NAME);
    plant(&machine, OTHERS, &format!("iF |-oX|all\niF |UPPER marker|all\niF |{long}|all\n{lines}"))?;
    plant(&machine, NAMES, &format!("-oX\nUPPER marker\n{long}\n{}\n", names.join("\n")))?;
    assert_eq!(half_now(&machine, PACKAGE), "half_installed=half-0,half-1,half-2,half-3,half-4 others=5");
    let checks: Vec<String> = names.iter().take(MAX_HALF_NAMES).map(|name| names_call(name)).collect();
    assert_eq!(calls(machine.dir.path()), [vec![list_call()], checks].concat());
    plant(&machine, NAMES, "half-1\nhalf-6\n")?;
    assert_eq!(half_now(&machine, PACKAGE), "half_installed=half-1 others=9");
    plant(&machine, &fault_file(APT_CACHE_PATH), "exit")?;
    assert_eq!(half_now(&machine, PACKAGE), "half_installed=- others=10");
    Ok(())
}


#[test]
fn records_that_cannot_be_read_are_a_word_and_never_an_empty_list() -> TestResult {
    let _logging = scoped_logging();
    for fault in ["exit", "held", "deadline", "too_large"] {
        let machine = broken_first_install()?;
        plant(&machine, &nth_list_fault(LEN_TWO), fault)?;
        ends_with(&machine, &order(), "protected_package_lost")?;
        assert_eq!(settled_text(&machine)?, UNREADABLE_AFTER, "{fault}");
        assert_eq!(rollback_rows(&machine)?, ["command.deploy.rollback ok rolled_back"]);
    }
    let odd = broken_first_install()?;
    plant(&odd, OTHERS_AFTER, "half a line\n")?;
    ends_with(&odd, &order(), "protected_package_lost")?;
    assert_eq!(settled_text(&odd)?, UNREADABLE_AFTER);
    Ok(())
}
