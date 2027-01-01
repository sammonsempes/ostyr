use crate::deploy::{line_for, text_of, Site, FIRST};
use crate::deploy_executor::{ended, fails, job_error, records, result, run_on, says, scripted, steps, GH, NOT_AN_UPGRADE, STATE};
use crate::deploy_repair::{over, printed, unread, waiting, WAITING};
use crate::deploy_rollback::{absent, exits, forced, listed, order_of, shown, upgrade, FAILED_UP_TO_FOUND, NEW, OLD};
use crate::executor_support::{Asked, Halves, Judged, Read, Reply, Seen, Shown};
use crate::isolation_common::KEY_SECONDS;
use crate::types::TestResult;
use agent_windows::deploy_marker::{marker_name, package_digest};
use agent_windows::deploy_pending::PENDING_TYPES;
use agent_windows::deploy_restart::{key_goes, RestartKeys};
use agent_windows::deploy_show::INSTALLER_TYPES;
use agent_windows::deploy_slot::DeployOrder;
use agent_windows::deploy_words::DEPLOY_WORDS;
use agent_windows::error::DeployRunError;
use agent_windows::types::RestartKeyFn;
use serde_json::{json, Value};
use std::error::Error;
use std::fs;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use sys_windows::types::SysmonReadError;


const FAILED: u32 = 0x8A15_0049;


const DOWNLOAD: u32 = 0x8A15_0110;


const CASES: usize = 3;


const BEFORE_AND_AFTER: u64 = 2;


const WAIT: Duration = Duration::from_secs(KEY_SECONDS);


/// The SHA-256 of `github.cli`, as far as another test pins it.
const GH_DIGEST: &str = "2072bb98114ef4b0";


/// The marker and the restart key of the package of every order here.
fn halves(made: &Site) -> Result<Halves, Box<dyn Error>> {
    let key = (made.env.deploy.restart.exists)(&package_digest(GH), WAIT)?;
    Ok((made.root.path().join(marker_name(GH)).exists(), key))
}


fn with_marker(made: Site) -> Result<Site, Box<dyn Error>> {
    fs::write(made.root.path().join(marker_name(GH)), "GitHub.cli\n")?;
    Ok(made)
}


fn with_key(made: Site) -> Result<Site, Box<dyn Error>> {
    (made.env.deploy.restart.make)(&package_digest(GH), WAIT)?;
    Ok(made)
}


/// The calls on the key, any of them replaced.
fn rekey(made: &mut Site, change: impl FnOnce(RestartKeys) -> RestartKeys) -> TestResult {
    let env = Arc::get_mut(&mut made.env.deploy).ok_or("the environment is shared")?;
    env.restart = change(env.restart.clone());
    Ok(())
}


fn refusing<Answer: 'static>() -> RestartKeyFn<Answer> {
    Arc::new(|_digest, _wait| Err(SysmonReadError::WorkerFailed))
}


fn at_work(exit: u32) -> Reply {
    let mut done = result(exit, b"");
    done.tree_running = true;
    Box::new(move |_stop| Ok(done))
}


/// The word, the notes, the steps, the reads of the list and both halves after an order that ends.
fn told(replies: Vec<Reply>, reads: Vec<Read>, marked: bool) -> Result<Judged, Box<dyn Error>> {
    let (fresh, asked, count) = over(replies, reads)?;
    let made = if marked { with_marker(fresh)? } else { fresh };
    run_on(&made, &order_of(None));
    let (word, notes, left) = ended(&made)?;
    assert!(!left, "a settled order left its state file");
    Ok((word, notes, steps(&asked)?, count.load(Ordering::SeqCst), halves(&made)?))
}


#[test]
fn a_failed_msi_that_left_files_for_the_restart_waits_for_it_and_one_that_left_none_does_not() -> TestResult {
    let machine: [Shown; CASES] = [
        (|| listed(OLD), "found=2.107.0", "install_failed"),
        (|| listed(NEW), "found=2.108.0", "install_failed"),
        (absent, "found=absent", "rollback_failed"),
    ];
    PENDING_TYPES.into_iter().try_for_each(|kind| {
        machine.into_iter().try_for_each(|(now, found, plain)| -> TestResult {
            let failed = || upgrade(kind, vec![exits(FAILED), now()]);
            let left = vec![waiting(&["old"]), waiting(&["old", WAITING, WAITING])];
            let (word, notes, ran, reads, kept) = told(failed(), left, false)?;
            assert_eq!(
                (word.as_str(), ran.as_str()),
                ("repair_after_restart", FAILED_UP_TO_FOUND),
                "{kind} {notes}"
            );
            assert_eq!((reads, kept), (BEFORE_AND_AFTER, (true, true)), "{kind}");
            assert!(notes.contains(" install=0x8A150049 pending=2 ") && notes.ends_with(found), "{notes}");
            let none = vec![waiting(&[WAITING]), waiting(&[WAITING, r"\??\C:\Config.Msi\1.rbf"])];
            let (bare, said, _ran, looked, gone) = told(failed(), none, false)?;
            assert_eq!((bare.as_str(), looked, gone), (plain, BEFORE_AND_AFTER, (false, false)), "{kind} {said}");
            assert!(!said.contains("pending"), "{said}");
            Ok(())
        })
    })
}


#[test]
fn a_list_that_cannot_be_read_after_a_failure_waits_and_one_unreadable_before_it_is_empty() -> TestResult {
    let failed = || upgrade("wix", vec![exits(FAILED), listed(OLD)]);
    let blind = || vec![unread(), unread(), unread()];
    let after: Vec<Read> = [waiting(&[])].into_iter().chain(blind()).collect();
    let (word, notes, _ran, _reads, kept) = told(failed(), after, false)?;
    assert_eq!((word.as_str(), kept), ("repair_after_restart", (true, true)));
    assert!(notes.contains(" pending=unreadable "), "{notes}");
    let before = |last: Read| -> Vec<Read> { blind().into_iter().chain([last]).collect() };
    let (plain, said, _steps, _count, gone) = told(failed(), before(waiting(&[])), false)?;
    assert_eq!((plain.as_str(), gone), ("install_failed", (false, false)), "{said}");
    assert_eq!(told(failed(), before(waiting(&[WAITING])), false)?.0, "repair_after_restart");
    Ok(())
}


#[test]
fn an_msi_that_may_still_be_at_work_waits_even_without_an_entry() -> TestResult {
    let ends: [fn() -> Reply; CASES] = [|| fails(job_error()), || fails(DeployRunError::TooLarge(1)), || at_work(FAILED)];
    let empty = || vec![waiting(&[]), waiting(&[])];
    ends.into_iter().try_for_each(|end| -> TestResult {
        PENDING_TYPES.into_iter().try_for_each(|kind| -> TestResult {
            let (word, notes, ran, _reads, kept) = told(upgrade(kind, vec![end(), listed(OLD)]), empty(), false)?;
            assert_eq!(
                (word.as_str(), ran.as_str(), kept),
                ("repair_after_restart", FAILED_UP_TO_FOUND, (true, true))
            );
            assert!(!notes.contains("pending"), "{kind} {notes}");
            Ok(())
        })?;
        let (word, _notes, _ran, reads, gone) = told(upgrade("exe", vec![end(), listed(OLD)]), empty(), false)?;
        assert_eq!(
            (word.as_str(), reads, gone),
            ("install_failed", 0, (false, false)),
            "another type is not judged so"
        );
        Ok(())
    })?;
    let clean = told(upgrade("wix", vec![at_work(0), listed(NEW)]), empty(), false)?;
    assert_eq!((clean.0.as_str(), clean.4), ("ok", (false, false)), "an exit 0 is judged by the machine");
    Ok(())
}


#[test]
fn a_failure_of_another_type_never_reads_the_list_and_frees_the_key() -> TestResult {
    let others = INSTALLER_TYPES.into_iter().filter(|kind| !PENDING_TYPES.contains(kind));
    others.into_iter().try_for_each(|kind| {
        [false, true].into_iter().try_for_each(|marked| -> TestResult {
            let failed = upgrade(printed(kind), vec![exits(FAILED), listed(OLD)]);
            let (word, notes, _ran, reads, kept) = told(failed, vec![waiting(&[WAITING])], marked)?;
            assert_eq!((word.as_str(), reads, kept), ("install_failed", 0, (marked, false)), "{kind} {notes}");
            Ok(())
        })
    })
}


#[test]
fn a_file_of_an_earlier_run_outlives_a_failed_download_and_the_key_of_this_one_does_not() -> TestResult {
    let failed = |exit| upgrade("wix", vec![exits(exit), listed(OLD)]);
    let (word, _notes, _ran, _reads, kept) = told(failed(DOWNLOAD), vec![waiting(&[])], true)?;
    assert_eq!((word.as_str(), kept), ("download_failed", (true, false)));
    let (waits, notes, _steps, _count, both) = told(failed(FAILED), vec![waiting(&[WAITING])], true)?;
    assert_eq!(
        (waits.as_str(), both),
        ("repair_after_restart", (true, true)),
        "old entries count: {notes}"
    );
    let (refused, _said, _runs, _looks, left) = told(failed(NOT_AN_UPGRADE), vec![waiting(&[])], true)?;
    assert_eq!((refused.as_str(), left), ("newer_installed", (true, false)));
    Ok(())
}


#[test]
fn a_deadline_a_stop_and_a_lost_line_keep_both_halves() -> TestResult {
    INSTALLER_TYPES.into_iter().try_for_each(|kind| -> TestResult {
        let late = upgrade(printed(kind), vec![fails(DeployRunError::Deadline(0)), listed(OLD)]);
        let (word, notes, _ran, _reads, kept) = told(late, vec![waiting(&[]), waiting(&[])], false)?;
        assert_eq!((word.as_str(), kept), ("install_deadline", (true, true)), "{kind} {notes}");
        let (made, asked, count) = over(
            upgrade(printed(kind), vec![fails(DeployRunError::Stopped), listed(OLD)]),
            vec![waiting(&[]), waiting(&[])],
        )?;
        run_on(&made, &order_of(None));
        assert_eq!((text_of(&made.spool).as_str(), steps(&asked)?.as_str()), ("", "show list install"));
        assert_eq!(
            count.load(Ordering::SeqCst),
            u64::from(PENDING_TYPES.contains(&kind)),
            "a stop reads nothing more"
        );
        assert_eq!(halves(&made)?, (true, true));
        Ok(())
    })?;
    let (lost, _asked) = scripted(upgrade("wix", vec![exits(0), listed(NEW)]))?;
    fs::create_dir(&lost.spool)?;
    run_on(&lost, &order_of(None));
    assert_eq!(halves(&lost)?, (true, true));
    Ok(())
}


#[test]
fn the_key_goes_after_every_word_but_the_two_that_leave_something_behind() -> TestResult {
    DEPLOY_WORDS.into_iter().for_each(|word| {
        let stays = word == "repair_after_restart" || word == "install_deadline";
        assert_eq!(key_goes(true, Err(word)), !stays, "{word}");
        assert!(!key_goes(false, Err(word)), "{word}: not the key of this run");
    });
    assert!(key_goes(true, Ok(())) && !key_goes(false, Ok(())));
    Ok(())
}


/// The word, the notes and the steps of an order for a package whose key is there.
fn waits(replies: Vec<Reply>, deploy: &DeployOrder, marked: bool) -> TestResult {
    let (fresh, asked, count) = over(replies, vec![waiting(&[])])?;
    let made = with_key(if marked { with_marker(fresh)? } else { fresh })?;
    let _busy = made.env.deploy.winget.lock().map_err(|_poisoned| "poisoned")?;
    run_on(&made, deploy);
    let (word, notes, left) = ended(&made)?;
    assert_eq!((word.as_str(), notes.as_str(), left), ("repair_after_restart", "still_waiting", false));
    assert_eq!(
        (steps(&asked)?.as_str(), count.load(Ordering::SeqCst)),
        ("", 0),
        "nothing is run nor read"
    );
    assert_eq!(halves(&made)?, (marked, true));
    assert!(!text_of(&made.log_path).contains("command.deploy.started"));
    Ok(())
}


#[test]
fn while_the_key_is_there_nothing_is_run_whatever_the_version_and_the_marker() -> TestResult {
    let present = || vec![shown(NEW, "wix"), listed(NEW), exits(0), listed(NEW)];
    waits(present(), &order_of(None), true)?;
    waits(present(), &order_of(Some("running")), false)?;
    let older = DeployOrder {
        version: OLD.to_owned(),
        ..order_of(None)
    };
    waits(upgrade("nullsoft", vec![exits(0), listed(NEW)]), &older, true)?;
    let cased = DeployOrder {
        package: "GITHUB.CLI".to_owned(),
        ..order_of(None)
    };
    waits(present(), &cased, true)
}


#[test]
fn an_order_refused_by_itself_keeps_its_word_over_the_key() -> TestResult {
    let (fresh, asked, _count) = over(Vec::new(), Vec::new())?;
    let made = with_key(fresh)?;
    let refused = DeployOrder {
        service: Some("-x".to_owned()),
        ..order_of(None)
    };
    run_on(&made, &refused);
    assert_eq!((ended(&made)?.0.as_str(), steps(&asked)?.as_str()), ("service_name_refused", ""));
    Ok(())
}


/// A site on the state directory of another one, after a restart of the PC.
fn restarted(before: &Site, replies: Vec<Reply>) -> Result<(Site, Asked), Box<dyn Error>> {
    let (mut next, asked, _count) = over(replies, vec![waiting(&[])])?;
    Arc::get_mut(&mut next.env.deploy).ok_or("the environment is shared")?.state_dir = before.root.path().to_path_buf();
    Ok((next, asked))
}


#[test]
fn after_the_restart_the_same_order_installs_with_force_only_over_its_own_version() -> TestResult {
    let machine: [(fn() -> Reply, usize); CASES] = [(|| listed(NEW), 1), (|| listed(OLD), 0), (absent, 0)];
    machine.into_iter().try_for_each(|(now, forces)| -> TestResult {
        let (made, _asked, _count) = over(upgrade("wix", vec![exits(FAILED), now()]), vec![waiting(&[]), waiting(&[WAITING])])?;
        run_on(&made, &order_of(None));
        assert_eq!(halves(&made)?, (true, true));
        let (next, asked) = restarted(&made, vec![shown(NEW, "wix"), now(), exits(0), listed(NEW)])?;
        run_on(&next, &order_of(None));
        let line = line_for(&next, "deploy_package", FIRST).ok_or("no line")?;
        assert_eq!(line.pointer("/agent/command/reason").and_then(Value::as_str), Some("ok"));
        assert_eq!((steps(&asked)?.as_str(), forced(&asked)?), (FAILED_UP_TO_FOUND, forces));
        let key = (next.env.deploy.restart.exists)(&package_digest(GH), WAIT)?;
        assert_eq!((halves(&made)?.0, key), (false, false));
        Ok(())
    })
}


/// A call on the key that first leaves in the list what the machine holds at that moment, then goes on.
fn seeing<Answer: 'static>(seen: &Seen, what: &'static str, places: (&Site, &str), inner: RestartKeyFn<Answer>) -> RestartKeyFn<Answer> {
    let (made, list) = (places.0, Arc::clone(seen));
    let (state, marker) = (made.root.path().join(STATE), made.root.path().join(marker_name(places.1)));
    let (log, spool) = (made.log_path.clone(), made.spool.clone());
    Arc::new(move |digest, wait| {
        let started = text_of(&log).contains("command.deploy.started");
        let line = !text_of(&spool).is_empty();
        let said = format!(
            "{what} {} state={} marker={} started={started} line={line}",
            digest.starts_with(GH_DIGEST),
            state.exists(),
            marker.exists()
        );
        list.lock().map_err(|_poisoned| SysmonReadError::WorkerFailed)?.push(said);
        inner(digest, wait)
    })
}


#[test]
fn the_key_is_made_after_the_file_and_goes_before_it_once_the_line_is_written() -> TestResult {
    let seen: Seen = Arc::new(Mutex::new(Vec::new()));
    let (mut made, _asked) = scripted(upgrade("exe", vec![exits(0), listed(NEW)]))?;
    let keys = made.env.deploy.restart.clone();
    let watched = RestartKeys {
        exists: seeing(&seen, "look", (&made, GH), Arc::clone(&keys.exists)),
        make: seeing(&seen, "make", (&made, GH), Arc::clone(&keys.make)),
        forget: seeing(&seen, "forget", (&made, GH), Arc::clone(&keys.forget)),
    };
    rekey(&mut made, |_plain| watched)?;
    run_on(&made, &order_of(None));
    assert_eq!(ended(&made)?.0, "ok");
    let expected = [
        "look true state=false marker=false started=false line=false",
        "make true state=true marker=true started=false line=false",
        "forget true state=false marker=true started=true line=true",
    ];
    assert_eq!(*seen.lock().map_err(|_poisoned| "poisoned")?, expected);
    assert!(!(keys.exists)(&package_digest(GH), WAIT)?);
    Ok(())
}


#[test]
fn a_key_that_cannot_be_made_or_looked_up_runs_nothing() -> TestResult {
    [false, true].into_iter().try_for_each(|marked| -> TestResult {
        let ready = || -> Result<(Site, Asked), Box<dyn Error>> {
            let (fresh, asked) = scripted(upgrade("wix", vec![exits(0), listed(NEW)]))?;
            Ok((if marked { with_marker(fresh)? } else { fresh }, asked))
        };
        let (mut unmade, asked) = ready()?;
        rekey(&mut unmade, |keys| RestartKeys { make: refusing(), ..keys })?;
        run_on(&unmade, &order_of(None));
        let (word, _notes, left) = ended(&unmade)?;
        assert_eq!((word.as_str(), left, steps(&asked)?.as_str()), ("state_unwritable", false, "show list"));
        assert!(!text_of(&unmade.log_path).contains("command.deploy.started"));
        assert_eq!(halves(&unmade)?, (marked, false));
        let (mut blind, unasked) = ready()?;
        rekey(&mut blind, |keys| RestartKeys { exists: refusing(), ..keys })?;
        run_on(&blind, &order_of(None));
        assert_eq!((ended(&blind)?.0.as_str(), steps(&unasked)?.as_str()), ("state_unwritable", ""));
        assert_eq!(blind.root.path().join(marker_name(GH)).exists(), marked);
        Ok(())
    })
}


#[test]
fn a_key_that_cannot_be_deleted_is_told_in_a_record_and_the_file_still_goes() -> TestResult {
    let (mut made, _asked) = scripted(upgrade("wix", vec![exits(0), listed(NEW)]))?;
    rekey(&mut made, |keys| RestartKeys { forget: refusing(), ..keys })?;
    run_on(&made, &order_of(None));
    assert_eq!((ended(&made)?.0.as_str(), halves(&made)?), ("ok", (false, true)));
    let all = records(&made)?;
    let kept: Vec<&Value> = all
        .iter()
        .filter(|record| record.get("action") == Some(&json!("command.deploy.marker")))
        .filter_map(|record| record.get("justification"))
        .collect();
    assert_eq!(kept, [&json!("restart_key=kept")]);
    Ok(())
}


#[test]
fn the_key_of_another_package_changes_nothing() -> TestResult {
    let (made, asked) = scripted(upgrade("wix", vec![exits(0), listed(NEW)]))?;
    let other = package_digest("GitHub.other");
    (made.env.deploy.restart.make)(&other, WAIT)?;
    run_on(&made, &order_of(None));
    assert_eq!((ended(&made)?.0.as_str(), steps(&asked)?.as_str()), ("ok", FAILED_UP_TO_FOUND));
    assert_eq!((halves(&made)?, (made.env.deploy.restart.exists)(&other, WAIT)?), ((false, false), true));
    let (present, unasked) = scripted(vec![shown(NEW, "wix"), says(0, b"garbage")])?;
    (present.env.deploy.restart.make)(&other, WAIT)?;
    run_on(&present, &order_of(None));
    assert_eq!(
        (ended(&present)?.0.as_str(), steps(&unasked)?.as_str()),
        ("previous_unreadable", "show list")
    );
    assert_eq!(halves(&present)?, (false, false), "no key before the install");
    Ok(())
}
