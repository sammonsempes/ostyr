use crate::deploy::{ends_with, installs, order, plant, rollback_causes, Machine, PACKAGE, VERSION};
use crate::deploy_machine::{
    fault_file, installed, letters_call, list_call, mark_call, names_call, native, record_call, rehearsal_call, remove_call, LETTERS_FAULT,
    MARK_STAYS, RECORD, RECORD_RESTORED, REHEARSAL_FAULT, REHEARSAL_REFUSED, REMOVAL_FAULT, REMOVAL_REFUSED,
};
use crate::deploy_rollback::{broken_first_install, later_calls, rollback_rows};
use crate::support::scoped_logging;
use crate::types::TestResult;
use agent_linux::deploy_remove::{cause_of, APT_MARK_PATH};
use std::fs;


const NEEDED: &str = "dpkg: dependency problems prevent removal of tree:\n tree-user depends on tree (= 2.1.1-2).\n\n\
                      dpkg: error processing package tree (--remove):\n dependency problems - not removing\n\
                      Errors were encountered while processing:\n tree\n";


const ESSENTIAL: &str = "dpkg: error processing package tree (--remove):\n this is an essential package; it should not be removed\n";


const PROTECTED: &str = "dpkg: error processing package tree (--remove):\n this is a protected package; it should not be removed\n";


const FRONTEND_LOCK: &str = "dpkg: error: dpkg frontend lock was locked by another process with pid 1748\n\
                             Note: removing the lock file is always wrong, can damage the locked area\n";


const NAMED_LOCK: &str = "dpkg: error: dpkg frontend lock was locked by /usr/bin/python3.14 process with pid 13218\n";


const DATABASE_LOCK: &str = "dpkg: error: dpkg database lock was locked by another process with pid 1754\n";


const BAD_STATE: &str = "dpkg: error processing package tree (--remove):\n package is in a very bad inconsistent state; you should\n \
                         reinstall it before attempting a removal\n";


const PRERM_FAILED: &str = "Removing tree (2.1.1-2) ...\ndpkg: error processing package tree (--remove):\n \
                            installed tree package pre-removal script subprocess returned error exit status 1\n";


/// The single rollback record of the run, and its justification.
fn noted(machine: &Machine, note: &str, justification: &str) -> TestResult {
    assert_eq!(rollback_rows(machine)?, [format!("command.deploy.rollback failed {note}")]);
    assert_eq!(rollback_causes(machine)?, [justification]);
    Ok(())
}


#[test]
fn each_measured_refusal_has_its_word() -> TestResult {
    for (text, word) in [
        (NEEDED, "needed_by_another"),
        (ESSENTIAL, "essential_package"),
        (PROTECTED, "essential_package"),
        (FRONTEND_LOCK, "locked"),
        (NAMED_LOCK, "locked"),
        (DATABASE_LOCK, "locked"),
        (BAD_STATE, "rollback_failed"),
        (PRERM_FAILED, "rollback_failed"),
        ("", "rollback_failed"),
        ("W: dpkg: dependency problems prevent removal of tree:\n", "rollback_failed"),
    ] {
        assert_eq!(cause_of(text), word, "{text}");
    }
    Ok(())
}


#[test]
fn a_refusal_without_effect_ends_the_rollback_before_anything_is_written() -> TestResult {
    let _logging = scoped_logging();
    for (text, word) in [
        (NEEDED, "needed_by_another"),
        (ESSENTIAL, "essential_package"),
        (BAD_STATE, "rollback_failed"),
    ] {
        let machine = broken_first_install()?;
        plant(&machine, REHEARSAL_REFUSED, text)?;
        ends_with(&machine, &order(), "rollback_failed")?;
        noted(&machine, word, "cause=install_failed kept=tree")?;
        let wanted = [record_call(PACKAGE), names_call(PACKAGE), rehearsal_call(PACKAGE), list_call()];
        assert_eq!(later_calls(&machine), wanted);
        let left = fs::read_to_string(machine.dir.path().join(RECORD))?;
        assert_eq!(left, format!("iF |{VERSION}|{}\n", native()));
        assert_eq!(installs(&machine), 1);
    }
    for fault in ["exit", "deadline", "killed", "not_started"] {
        let machine = broken_first_install()?;
        plant(&machine, REHEARSAL_FAULT, fault)?;
        ends_with(&machine, &order(), "rollback_failed")?;
        noted(&machine, "rollback_failed", "cause=install_failed kept=tree")?;
        assert!(!later_calls(&machine).contains(&remove_call(PACKAGE)), "{fault}");
    }
    Ok(())
}


#[test]
fn a_removal_refused_late_has_its_mark_taken_away_once_and_read_back() -> TestResult {
    let _logging = scoped_logging();
    for (text, word) in [(NEEDED, "needed_by_another"), (PRERM_FAILED, "rollback_failed")] {
        let machine = broken_first_install()?;
        plant(&machine, REMOVAL_REFUSED, text)?;
        ends_with(&machine, &order(), "rollback_failed")?;
        noted(&machine, word, "cause=install_failed kept=tree")?;
        let wanted = [
            record_call(PACKAGE),
            names_call(PACKAGE),
            rehearsal_call(PACKAGE),
            remove_call(PACKAGE),
            record_call(PACKAGE),
            letters_call(PACKAGE),
            mark_call(PACKAGE),
            letters_call(PACKAGE),
            list_call(),
        ];
        assert_eq!(later_calls(&machine), wanted);
        let left = fs::read_to_string(machine.dir.path().join(RECORD))?;
        assert_eq!(left, format!("iF |{VERSION}|{}\n", native()));
    }
    Ok(())
}


#[test]
fn a_mark_that_stays_is_said_in_the_record() -> TestResult {
    let _logging = scoped_logging();
    for fault in [None, Some("deadline")] {
        let machine = broken_first_install()?;
        plant(&machine, REMOVAL_REFUSED, NEEDED)?;
        plant(&machine, MARK_STAYS, "")?;
        if let Some(name) = fault {
            plant(&machine, &fault_file(APT_MARK_PATH), name)?;
        }
        ends_with(&machine, &order(), "rollback_failed")?;
        noted(&machine, "marked_for_removal", "cause=install_failed kept=tree")?;
        let marks = later_calls(&machine).iter().filter(|call| **call == mark_call(PACKAGE)).count();
        assert_eq!(marks, 1);
    }
    Ok(())
}


#[test]
fn a_held_lock_changes_nothing_and_needs_no_repair() -> TestResult {
    let _logging = scoped_logging();
    let machine = broken_first_install()?;
    plant(&machine, REMOVAL_REFUSED, FRONTEND_LOCK)?;
    ends_with(&machine, &order(), "rollback_failed")?;
    noted(&machine, "locked", "cause=install_failed kept=tree")?;
    let made = later_calls(&machine);
    assert!(!made.contains(&mark_call(PACKAGE)));
    assert_eq!(made.iter().filter(|call| **call == remove_call(PACKAGE)).count(), 1);
    Ok(())
}


#[test]
fn letters_that_cannot_be_read_count_as_a_mark_and_claim_no_package() -> TestResult {
    let _logging = scoped_logging();
    let machine = broken_first_install()?;
    plant(&machine, REMOVAL_REFUSED, NEEDED)?;
    plant(&machine, LETTERS_FAULT, "held")?;
    ends_with(&machine, &order(), "rollback_failed")?;
    noted(&machine, "marked_for_removal", "cause=install_failed")?;
    assert!(later_calls(&machine).contains(&mark_call(PACKAGE)));
    Ok(())
}


#[test]
fn the_records_of_dpkg_judge_the_removal_and_not_its_exit() -> TestResult {
    let _logging = scoped_logging();
    for fault in ["exit", "deadline", "killed"] {
        let gone = broken_first_install()?;
        plant(&gone, REMOVAL_FAULT, fault)?;
        ends_with(&gone, &order(), "rolled_back")?;
    }
    let stayed = broken_first_install()?;
    plant(&stayed, RECORD_RESTORED, &installed(VERSION))?;
    ends_with(&stayed, &order(), "rollback_failed")?;
    noted(&stayed, "rollback_failed", "cause=install_failed kept=tree")?;
    let killed = broken_first_install()?;
    plant(&killed, REMOVAL_FAULT, "killed")?;
    plant(&killed, RECORD_RESTORED, &format!("rH |{VERSION}|{}\n", native()))?;
    ends_with(&killed, &order(), "rollback_failed")?;
    noted(&killed, "rollback_failed", "cause=install_failed kept=tree")?;
    assert!(later_calls(&killed).contains(&mark_call(PACKAGE)));
    let purged = broken_first_install()?;
    plant(&purged, RECORD_RESTORED, &format!("rn |{VERSION}|{}\n", native()))?;
    ends_with(&purged, &order(), "rollback_failed")?;
    noted(&purged, "rollback_failed", "cause=install_failed")
}
