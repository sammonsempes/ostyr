use crate::deploy::{order, text_of, Site, FIRST};
use crate::deploy_executor::{ended, fails, job_error, records, run_on, says, scripted, steps, GH, NOT_AN_UPGRADE, STATE};
use crate::deploy_repair::{over, printed, unread, waiting, WAITING};
use crate::deploy_rollback::{absent, exits, forced, listed, order_of, shown, upgrade, FAILED_UP_TO_FOUND, NEW, OLD};
use crate::executor_support::{Asked, Place, Read, Reply, Told};
use crate::isolation_common::protect_plain;
use crate::types::TestResult;
use agent_windows::deploy_interrupted::settle_interrupted;
use agent_windows::deploy_marker::{create_marker, forget_marker, is_marked, marker_goes, marker_name, Marker, MAX_MARKERS};
use agent_windows::deploy_show::INSTALLER_TYPES;
use agent_windows::deploy_slot::DeployOrder;
use agent_windows::deploy_words::DEPLOY_WORDS;
use agent_windows::dispatch::AdminKind;
use agent_windows::error::DeployRunError;
use serde_json::{json, Value};
use std::error::Error;
use std::fs::{self, File};
use std::path::Path;
use std::sync::{Arc, Mutex};
use sys_windows::types::{ProtectedDir, ServiceError};
use tempfile::tempdir;


/// How the marker of `github.cli` begins, its SHA-256 computed outside this crate.
const GH_MARKER: &str = "repair-2072bb98114ef4b0";


const NEWER: &str = "2.109.0";


const INSTALLER_FAILED: u32 = 0x8A15_0049;


const RESTART: u32 = 0x8A15_0109;


const FORCED_END: &str = "--accept-package-agreements --accept-source-agreements --disable-interactivity --force";


const NAME_CHARS: usize = 71;


const MOST_MARKERS: usize = 64;


fn marked(made: &Site) -> bool {
    made.root.path().join(marker_name(GH)).exists()
}


/// A site whose package holds the marker of an earlier run, with these reads of the registry.
fn marked_over(replies: Vec<Reply>, reads: Vec<Read>) -> Result<(Site, Asked), Box<dyn Error>> {
    let (made, asked, _count) = over(replies, reads)?;
    fs::write(made.root.path().join(marker_name(GH)), "GitHub.cli\n")?;
    Ok((made, asked))
}


fn told(site: (Site, Asked), service: Option<&str>) -> Result<Told, Box<dyn Error>> {
    let (made, asked) = site;
    run_on(&made, &order_of(service));
    let (word, notes, left) = ended(&made)?;
    assert!(!left, "a settled order left its state file");
    Ok((word, notes, steps(&asked)?, forced(&asked)?, marked(&made)))
}


#[test]
fn the_name_holds_the_digest_of_the_id_in_lower_case_and_never_the_id() -> TestResult {
    let name = marker_name(GH);
    assert!(name.starts_with(GH_MARKER), "{name}");
    assert_eq!(name.len(), NAME_CHARS);
    assert_eq!(marker_name("GITHUB.CLI"), name);
    assert_ne!(marker_name("GitHub.cl\u{130}"), name);
    let hostile = marker_name(r"CON.x\..\..\y");
    assert!(
        hostile.chars().all(|character| character.is_ascii_alphanumeric() || character == '-'),
        "{hostile}"
    );
    Ok(())
}


#[test]
fn the_marker_is_there_before_the_record_and_the_install_and_goes_after_the_line() -> TestResult {
    let place: Place = Arc::default();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let (directory, noted) = (Arc::clone(&place), Arc::clone(&seen));
    let install: Reply = Box::new(move |_stop| {
        let root = directory.lock().map_err(|_poisoned| job_error())?.clone();
        noted.lock().map_err(|_poisoned| job_error())?.push(text_of(&root.join(marker_name(GH))));
        Ok(crate::deploy_executor::result(0, b""))
    });
    let (mut made, _asked, _count) = over(upgrade("wix", vec![install, listed(NEW)]), vec![waiting(&[]), waiting(&[])])?;
    *place.lock().map_err(|_poisoned| "poisoned")? = made.root.path().to_path_buf();
    let (at_line, marker) = (Arc::clone(&seen), made.root.path().join(marker_name(GH)));
    let outcomes = Arc::get_mut(&mut made.env.outcomes).ok_or("the sink is shared")?;
    let limit = Arc::clone(&outcomes.limit);
    outcomes.limit = Arc::new(move || {
        if let Ok(mut list) = at_line.lock() {
            list.push(text_of(&marker));
        }
        limit()
    });
    run_on(&made, &order_of(None));
    assert_eq!(ended(&made)?.0, "ok");
    let expected = ["GitHub.cli\n", "GitHub.cli\n"];
    assert_eq!(*seen.lock().map_err(|_poisoned| "poisoned")?, expected);
    assert!(!marked(&made));
    Ok(())
}


#[test]
fn a_marker_of_this_run_stays_while_the_program_may_still_break_and_goes_otherwise() -> TestResult {
    DEPLOY_WORDS.into_iter().for_each(|word| {
        let stays = word == "repair_after_restart" || word == "install_deadline";
        assert_eq!(marker_goes(Marker::Created, Err(word)), !stays, "{word}");
        assert!(
            !marker_goes(Marker::Found, Err(word)) && !marker_goes(Marker::Absent, Err(word)),
            "{word}"
        );
    });
    assert!(marker_goes(Marker::Created, Ok(())) && marker_goes(Marker::Found, Ok(())));
    assert!(!marker_goes(Marker::Absent, Ok(())));
    let late = || vec![fails(DeployRunError::Deadline(0)), listed(OLD)];
    let cases: Vec<(Vec<Reply>, &str, bool)> = vec![
        (vec![exits(0), listed(NEW)], "ok", false),
        (vec![exits(RESTART), listed(NEW)], "repair_after_restart", true),
        (late(), "install_deadline", true),
        (vec![exits(INSTALLER_FAILED), listed(OLD)], "install_failed", false),
        (vec![exits(NOT_AN_UPGRADE), listed(NEWER)], "newer_installed", false),
        (vec![exits(0), listed(OLD), listed(OLD)], "health_version", false),
    ];
    cases.into_iter().try_for_each(|(then, expected, stays)| -> TestResult {
        let (word, _notes, _ran, count, left) = told(scripted(upgrade("wix", then))?, None)?;
        assert_eq!((word.as_str(), count, left), (expected, 0, stays));
        Ok(())
    })
}


#[test]
fn a_marked_version_is_installed_once_more_with_force_for_every_type() -> TestResult {
    INSTALLER_TYPES.into_iter().try_for_each(|kind| -> TestResult {
        let replies = vec![shown(NEW, printed(kind)), listed(NEW), exits(0), listed(NEW)];
        let (made, asked) = marked_over(replies, vec![waiting(&[])])?;
        run_on(&made, &order_of(Some("running")));
        let (word, notes, left) = ended(&made)?;
        assert_eq!((word.as_str(), left, marked(&made)), ("ok", false, false), "{kind} {notes}");
        assert!(
            notes.contains(" forced install=0x00000000") && !notes.contains("already_installed"),
            "{notes}"
        );
        let list = asked.lock().map_err(|_poisoned| "poisoned")?;
        let installs: Vec<&str> = list
            .iter()
            .map(|(arguments, _mode, _deadline)| arguments.as_str())
            .filter(|arguments| arguments.starts_with("install "))
            .collect();
        let line = installs.first().ok_or("no install")?;
        assert_eq!((installs.len(), line.matches("--force").count()), (1, 1), "{line}");
        assert!(
            line.contains(&format!("--version {NEW} --scope machine --installer-type {kind} ")),
            "{line}"
        );
        assert!(line.ends_with(FORCED_END) || kind == "inno" && line.ends_with(" --force"), "{line}");
        let started = records(&made)?.first().cloned().ok_or("no record")?;
        let text = format!("package=GitHub.cli version={NEW} installer={kind} previous={NEW}");
        assert_eq!(started.get("justification"), Some(&json!(text)));
        Ok(())
    })
}


#[test]
fn any_other_state_of_a_marked_package_is_installed_without_force() -> TestResult {
    let cases: Vec<(Reply, Vec<Reply>, &str, bool)> = vec![
        (listed(NEWER), vec![exits(NOT_AN_UPGRADE), listed(NEWER)], "newer_installed", true),
        (
            listed("2.108.0.0"),
            vec![exits(NOT_AN_UPGRADE), listed("2.108.0.0")],
            "newer_installed",
            true,
        ),
        (listed(OLD), vec![exits(0), listed(NEW)], "ok", false),
        (absent(), vec![exits(0), listed(NEW)], "ok", false),
    ];
    cases.into_iter().try_for_each(|(before, then, expected, stays)| -> TestResult {
        let replies = [shown(NEW, "wix"), before].into_iter().chain(then).collect();
        let (word, notes, _ran, count, left) = told(marked_over(replies, vec![waiting(&[])])?, None)?;
        assert_eq!((word.as_str(), count, left), (expected, 0, stays), "{notes}");
        assert!(!notes.contains("forced"), "{notes}");
        Ok(())
    })?;
    let blind = vec![shown(NEW, "wix"), says(0, b"garbage"), exits(0), listed(NEW)];
    let (word, _notes, ran, _count, left) = told(marked_over(blind, Vec::new())?, None)?;
    assert_eq!((word.as_str(), ran.as_str(), left), ("previous_unreadable", "show list", true));
    Ok(())
}


#[test]
fn every_entry_of_a_marked_package_counts_old_ones_included_and_whatever_its_type() -> TestResult {
    INSTALLER_TYPES.into_iter().try_for_each(|kind| -> TestResult {
        let replies = || vec![shown(NEW, printed(kind)), listed(NEW), exits(0), listed(NEW), listed(OLD)];
        let (word, notes, ran, count, left) = told(marked_over(replies(), vec![waiting(&[WAITING]), waiting(&[])])?, None)?;
        assert_eq!((word.as_str(), count, left), ("repair_after_restart", 1, true), "{kind} {notes}");
        assert_eq!(ran, FAILED_UP_TO_FOUND, "nothing is put back");
        assert!(notes.ends_with(" pending=1 list=0x00000000 found=2.108.0"), "{notes}");
        let blind = vec![unread(), unread(), unread(), waiting(&[])];
        let (unseen, said, _ran, _count, stays) = told(marked_over(replies(), blind)?, None)?;
        assert_eq!((unseen.as_str(), stays), ("repair_after_restart", true), "{kind} {said}");
        let ignored = waiting(&[r"*1\??\C:\Config.Msi\1.rbf"]);
        assert_eq!(told(marked_over(replies(), vec![ignored])?, None)?.0, "ok", "{kind}");
        Ok(())
    })
}


#[test]
fn an_upgrade_of_a_marked_package_also_waits_for_the_old_entries() -> TestResult {
    let replies = upgrade("nullsoft", vec![exits(0), listed(NEW), listed(NEW)]);
    let (word, notes, ran, count, left) = told(marked_over(replies, vec![waiting(&[WAITING])])?, Some("stopped"))?;
    assert_eq!(
        (word.as_str(), ran.as_str(), count, left),
        ("repair_after_restart", FAILED_UP_TO_FOUND, 0, true),
        "{notes}"
    );
    Ok(())
}


#[test]
fn the_same_order_before_the_restart_and_after_it() -> TestResult {
    let (made, _asked, _count) = over(upgrade("wix", vec![exits(0), listed(NEW)]), vec![waiting(&[]), waiting(&[WAITING])])?;
    let line = |replies: Vec<Reply>, reads, restarted: bool| -> Result<(String, bool), Box<dyn Error>> {
        let (mut next, asked, _reads) = over(replies, reads)?;
        let env = Arc::get_mut(&mut next.env.deploy).ok_or("the environment is shared")?;
        env.state_dir = made.root.path().to_path_buf();
        if !restarted {
            env.restart = made.env.deploy.restart.clone();
        }
        run_on(&next, &order_of(None));
        let word = crate::deploy::line_for(&next, "deploy_package", FIRST)
            .and_then(|line| line.pointer("/agent/command/reason").and_then(Value::as_str).map(str::to_owned))
            .ok_or("no line")?;
        Ok((word, forced(&asked)? == 1))
    };
    run_on(&made, &order_of(None));
    assert_eq!((ended(&made)?.0.as_str(), marked(&made)), ("repair_after_restart", true));
    let again = || vec![shown(NEW, "wix"), listed(NEW), exits(0), listed(NEW)];
    assert_eq!(
        line(again(), vec![waiting(&[])], false)?,
        ("repair_after_restart".to_owned(), false),
        "nothing is run before the restart"
    );
    assert_eq!(
        line(again(), vec![waiting(&[WAITING])], true)?,
        ("repair_after_restart".to_owned(), true),
        "entries of another cause still count after it"
    );
    assert!(marked(&made));
    assert_eq!(line(again(), vec![waiting(&[])], true)?, ("ok".to_owned(), true));
    assert!(!marked(&made));
    assert_eq!(
        line(again(), vec![waiting(&[])], true)?,
        ("ok".to_owned(), false),
        "without a marker nothing is run"
    );
    Ok(())
}


#[test]
fn an_install_cut_by_a_stop_or_a_kill_keeps_the_marker_and_the_same_order_repairs() -> TestResult {
    let (made, _asked) = scripted(upgrade("wix", vec![fails(DeployRunError::Stopped)]))?;
    run_on(&made, &order_of(None));
    assert_eq!((text_of(&made.spool).as_str(), marked(&made)), ("", true));
    settle_interrupted(&made.env.deploy, (&made.env.audit, &made.env.context, &made.env.outcomes));
    assert!(marked(&made) && !made.root.path().join(STATE).exists());
    let (mut next, asked) = scripted(vec![shown(NEW, "wix"), listed(NEW), exits(0), listed(NEW)])?;
    Arc::get_mut(&mut next.env.deploy).ok_or("the environment is shared")?.state_dir = made.root.path().to_path_buf();
    run_on(&next, &order_of(None));
    assert_eq!((forced(&asked)?, marked(&made)), (1, false));
    Ok(())
}


#[test]
fn a_marker_that_cannot_be_written_stops_the_install() -> TestResult {
    let replies = || upgrade("exe", vec![exits(0), listed(NEW)]);
    let refused = |made: (Site, Asked)| -> TestResult {
        let (word, _notes, ran, _count, left) = told(made, None)?;
        assert_eq!((word.as_str(), ran.as_str(), left), ("state_unwritable", "show list", false));
        Ok(())
    };
    let blocked = scripted(replies())?;
    fs::create_dir(blocked.0.root.path().join(format!("{}.update", marker_name(GH))))?;
    run_on(&blocked.0, &order_of(None));
    assert!(!text_of(&blocked.0.log_path).contains("command.deploy.started"));
    assert_eq!(
        (ended(&blocked.0)?.0.as_str(), steps(&blocked.1)?.as_str()),
        ("state_unwritable", "show list")
    );
    assert_eq!(MAX_MARKERS, MOST_MARKERS);
    let full = scripted(replies())?;
    fill(full.0.root.path(), MAX_MARKERS)?;
    refused(full)?;
    let room = scripted(replies())?;
    fill(room.0.root.path(), MAX_MARKERS - 1)?;
    ["repair-", "repair-short", "other"]
        .iter()
        .try_for_each(|name| fs::write(room.0.root.path().join(name), ""))?;
    fs::write(room.0.root.path().join(format!("{}.update", marker_name("A.B"))), "")?;
    assert_eq!(told(room, None)?.0, "ok");
    let own = marked_over(vec![shown(NEW, "exe"), listed(NEW), exits(0), listed(NEW)], vec![waiting(&[])])?;
    fill(own.0.root.path(), MAX_MARKERS)?;
    assert_eq!(told(own, None)?.0, "ok", "a package that has its marker needs no room");
    Ok(())
}


/// This many markers of other packages.
fn fill(directory: &Path, count: usize) -> TestResult {
    (0..count).try_for_each(|index| fs::write(directory.join(marker_name(&format!("Other.p{index}"))), ""))?;
    Ok(())
}


#[test]
fn a_directory_that_cannot_be_judged_or_listed_is_a_marker_and_takes_none() -> TestResult {
    let root = tempdir()?;
    let refusing = |_path: &Path| -> Result<ProtectedDir, ServiceError> { Err(ServiceError::NotElevated) };
    let a_file = |path: &Path| -> Result<ProtectedDir, ServiceError> {
        let file = path.join("file");
        let handle = File::create(&file).map_err(|_error| ServiceError::NotElevated)?;
        Ok(ProtectedDir { path: file, handle })
    };
    assert!(!is_marked(root.path(), protect_plain, GH));
    assert!(is_marked(root.path(), refusing, GH) && is_marked(root.path(), a_file, GH));
    assert_eq!(create_marker(root.path(), refusing, GH), Err("state_unwritable"));
    assert_eq!(create_marker(root.path(), a_file, GH), Err("state_unwritable"));
    assert!(!forget_marker(root.path(), refusing, GH) && !forget_marker(root.path(), a_file, GH));
    assert!(forget_marker(root.path(), protect_plain, GH), "a marker that is not there is gone");
    assert_eq!(create_marker(root.path(), protect_plain, GH), Ok(()));
    assert!(is_marked(root.path(), protect_plain, "github.CLI") && !is_marked(root.path(), protect_plain, "GitHub.cl"));
    let (mut made, asked) = scripted(vec![shown(NEW, "wix"), listed(NEW)])?;
    Arc::get_mut(&mut made.env.deploy).ok_or("the environment is shared")?.protect = |_path| Err(ServiceError::NotElevated);
    run_on(&made, &order_of(None));
    assert_eq!((ended(&made)?.0.as_str(), steps(&asked)?.as_str()), ("state_unwritable", "show list"));
    Ok(())
}


#[test]
fn a_marker_that_cannot_be_deleted_is_told_in_a_record_after_the_line() -> TestResult {
    let (made, asked, _count) = over(vec![shown(NEW, "wix"), listed(NEW), exits(0), listed(NEW)], vec![waiting(&[])])?;
    fs::create_dir(made.root.path().join(marker_name(GH)))?;
    run_on(&made, &order_of(None));
    assert_eq!((forced(&asked)?, marked(&made)), (1, true), "anything at the name is a marker");
    let all = records(&made)?;
    let actions: Vec<&str> = all.iter().filter_map(|record| record.get("action").and_then(Value::as_str)).collect();
    assert_eq!(actions, ["command.deploy.started", "command.deploy_package", "command.deploy.marker"]);
    let last = all.last().ok_or("no record")?;
    let kept = |key: &str| last.get(key).cloned().unwrap_or(Value::Null);
    assert_eq!((kept("target"), kept("justification")), (json!("sequence 11"), json!("marker=kept")));
    assert_eq!(kept("parameters"), json!({"result": "kept"}));
    Ok(())
}


#[test]
fn a_lost_line_or_a_lost_record_keeps_or_frees_the_marker_as_the_state_file() -> TestResult {
    let (made, _asked) = scripted(upgrade("wix", vec![exits(0), listed(NEW)]))?;
    fs::create_dir(&made.spool)?;
    run_on(&made, &order_of(None));
    assert!(marked(&made), "an ok nobody was told keeps the marker");
    let (mut unheard, asked) = scripted(upgrade("wix", vec![exits(0), listed(NEW)]))?;
    unheard.env.audit = Arc::new(core_audit::log::genesis_log(File::open(unheard.root.path())?));
    run_on(&unheard, &order_of(None));
    assert_eq!((steps(&asked)?.as_str(), marked(&unheard)), ("show list", false), "nothing was installed");
    Ok(())
}


#[test]
fn a_run_without_its_state_file_writes_no_marker() -> TestResult {
    let (made, asked) = scripted(upgrade("wix", vec![exits(0), listed(NEW)]))?;
    fs::create_dir(made.root.path().join(format!("{STATE}.update")))?;
    fs::create_dir(&made.spool)?;
    run_on(&made, &order_of(None));
    assert_eq!((steps(&asked)?.as_str(), marked(&made)), ("show list", false));
    Ok(())
}


#[test]
fn a_marked_package_that_shows_its_previous_version_is_never_called_unchanged() -> TestResult {
    let repair = vec![shown(NEW, "wix"), listed(NEW), exits(INSTALLER_FAILED), listed(NEW)];
    let (word, notes, _ran, count, left) = told(marked_over(repair, vec![waiting(&[])])?, None)?;
    assert_eq!((word.as_str(), count, left), ("install_failed", 1, true));
    assert!(notes.ends_with(" still_broken"), "{notes}");
    let older = upgrade("wix", vec![exits(INSTALLER_FAILED), listed(OLD)]);
    let (_word, said, _steps, _forced, stays) = told(marked_over(older, vec![waiting(&[])])?, None)?;
    assert!(said.ends_with(" still_broken") && stays, "{said}");
    let plain = upgrade("wix", vec![exits(INSTALLER_FAILED), listed(OLD)]);
    assert!(told(scripted(plain)?, None)?.1.ends_with(" unchanged"));
    Ok(())
}


#[test]
fn the_marker_of_another_package_changes_nothing() -> TestResult {
    let (made, asked) = scripted(vec![shown(NEW, "wix"), listed(NEW)])?;
    let other = made.root.path().join(marker_name("GitHub.other"));
    fs::write(&other, "")?;
    let deploy = DeployOrder {
        order: order(AdminKind::DeployPackage, FIRST),
        ..order_of(None)
    };
    run_on(&made, &deploy);
    let (word, notes, _left) = ended(&made)?;
    assert_eq!((word.as_str(), steps(&asked)?.as_str()), ("ok", "show list"));
    assert!(notes.ends_with(" already_installed") && other.exists(), "{notes}");
    Ok(())
}
