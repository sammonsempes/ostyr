use crate::deploy::{order, text_of, FIRST};
use crate::deploy_executor::{ended, fails, records, run_on, says, scripted, service_double, steps, Captured, GH, LOOK_MILLIS, SETTLE_LOOKS, STATE};
use crate::deploy_rollback::{
    absent, exits, forced, listed, logged, order_of, own_service, patient, settling, shown, upgrade, FAILED_UP_TO_FOUND, NEW, OLD,
};
use crate::executor_support::{Asked, Machine, Read, Reply, Seen};
use crate::isolation_common::{empty_registry, CLOCK_START};
use crate::types::TestResult;
use agent_windows::deploy::PackageState;
use agent_windows::deploy_pending::{counted_entries, is_ignored, pending_texts, PENDING_TYPES};
use agent_windows::deploy_rollback::{way_back, Way};
use agent_windows::deploy_show::INSTALLER_TYPES;
use agent_windows::deploy_state::DeployState;
use agent_windows::dispatch::AdminKind;
use agent_windows::error::DeployRunError;
use agent_windows::types::PendingTexts;
use serde_json::json;
use std::collections::VecDeque;
use std::error::Error;
use std::fs;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use sys_windows::types::{RefusedEntry, RegistrySnapshot, RegistryValue, ServiceInfo, SysmonReadError};


/// The raw list before and after PDFsam 6.0.11.0 was installed over the open 6.0.10.0, winget 1.11.510.
const PDFSAM_BEFORE: &[u8] = include_bytes!("../fixtures/pending-pdfsam-before.bin");


const PDFSAM_AFTER: &[u8] = include_bytes!("../fixtures/pending-pdfsam-after.bin");


/// The new entries of that install outside `Config.Msi`, as measured.
const PDFSAM_COUNTED: usize = 73;


/// The five of nomacs were there before.
const BOTH_COUNTED: usize = 78;


const BOTH_ENTRIES: usize = 140;


const FIRST_LIST: &str = "PendingFileRenameOperations";


const SECOND_LIST: &str = "PendingFileRenameOperations2";


const MULTI_TEXT: u32 = 7;


const PLAIN_TEXT: u32 = 1;


pub const KEY: &str = r"SYSTEM\CurrentControlSet\Control\Session Manager";


const READ_SECONDS: u64 = 5;


/// An entry in the directory of the program every order here names.
pub const WAITING: &str = r"*1\??\C:\Program Files\GitHub CLI\gh.exe";


const RESTART: u32 = 0x8A15_0109;


/// Six reads, and a pause before each but the first of a round.
const TWO_ROUNDS: u64 = 6;


/// One read before the install and one after it.
const BOTH_READS: u64 = 2;


/// The reads of one round, and one that answers at once.
const ONE_MORE: u64 = 4;


const PAUSES: u64 = 4;


const TWICE: usize = 2;


const LONE_SURROGATE: u16 = 0xD800;


/// The file of a test's own directory that says the state of its service was asked for.
const SERVICE_ASKED: &str = "service-asked";


fn value(name: &str, kind: u32, data: &[u8]) -> RegistryValue {
    RegistryValue {
        name: name.to_owned(),
        kind,
        data: data.to_vec(),
    }
}


/// The bytes of a list of texts: each ended by a NUL, one more at the end.
fn bytes_of(texts: &[&str]) -> Vec<u8> {
    let whole: String = texts.iter().map(|text| format!("{text}\0")).chain(["\0".to_owned()]).collect();
    whole.encode_utf16().flat_map(u16::to_le_bytes).collect()
}


fn holding(values: Vec<RegistryValue>) -> RegistrySnapshot {
    RegistrySnapshot { values, ..empty_registry() }
}


/// A machine whose first list holds these texts.
pub fn waiting(texts: &[&str]) -> Read {
    Ok(holding(vec![value(FIRST_LIST, MULTI_TEXT, &bytes_of(texts))]))
}


pub fn unread() -> Read {
    Err(SysmonReadError::WorkerFailed)
}


fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().collect()
}


fn counted(before: &[&str], after: &[&str]) -> usize {
    let texts = |list: &[&str]| -> PendingTexts { list.iter().map(|text| wide(text)).collect() };
    counted_entries(&texts(before), &texts(after))
}


#[test]
fn the_entries_measured_on_a_real_install_are_counted_as_measured() -> TestResult {
    let read = |data: &[u8]| pending_texts(&holding(vec![value(FIRST_LIST, MULTI_TEXT, data)])).ok_or("unreadable");
    let (before, after) = (read(PDFSAM_BEFORE)?, read(PDFSAM_AFTER)?);
    assert_eq!(after.len(), BOTH_ENTRIES);
    assert_eq!(counted_entries(&before, &after), PDFSAM_COUNTED);
    assert_eq!(counted_entries(&[], &after), BOTH_COUNTED);
    assert_eq!((counted_entries(&after, &after), counted_entries(&after, &before)), (0, 0));
    Ok(())
}


#[test]
fn an_entry_counts_unless_it_begins_with_one_of_the_three_places() -> TestResult {
    [
        r"\??\C:\Config.Msi\340e0.rbf",
        r"*1\??\C:\Config.Msi\340e0.rbf",
        r"*12\??\D:\CONFIG.MSI\x",
        r"*2\??\C:\WINDOWS\TEMP\_iu14D2N.tmp",
        r"!\??\c:\windows\SystemTemp\x",
        r"*1!\??\C:\Windows\Temp\x",
    ]
    .iter()
    .for_each(|text| assert!(is_ignored(&wide(text)), "{text}"));
    [
        WAITING,
        r"*1!\??\C:\Program Files\7-Zip\7-zip.dll",
        r"\??\C:\Program Files\Config.Msi\x",
        r"\??\C:\Windows\Temporary\x",
        r"\??\C:\Windows\Temp",
        r"\??\C:\Windows\System32\x",
        r"\??\CC:\Windows\Temp\x",
        r"\??\1:\Windows\Temp\x",
        r"\??\\Windows\Temp\x",
        r"C:\Windows\Temp\x",
        r"*\??\C:\Windows\Temp\x",
        r"*a\??\C:\Windows\Temp\x",
        r"!*1\??\C:\Windows\Temp\x",
        r"!!\??\C:\Windows\Temp\x",
        r"x\??\C:\Windows\Temp\x",
        "\\??\\C:\\Windows\\Tem\u{0440}\\x",
        r"\??\C:\Config.Msé\x",
        r"\??\",
    ]
    .iter()
    .for_each(|text| assert!(!is_ignored(&wide(text)), "{text}"));
    assert!(!is_ignored(&[LONE_SURROGATE]));
    Ok(())
}


#[test]
fn entries_are_compared_with_the_number_of_times_each_appears() -> TestResult {
    let ignored = r"*1\??\C:\Config.Msi\1.rbf";
    let forty_two: Vec<String> = (0..BOTH_ENTRIES).map(|index| format!(r"\??\C:\Config.Msi\{index}.rbf")).collect();
    assert_eq!(counted(&[], &forty_two.iter().map(String::as_str).collect::<Vec<_>>()), 0);
    [
        (vec![], vec![], 0),
        (vec![WAITING], vec![WAITING], 0),
        (vec![], vec![WAITING], 1),
        (vec![WAITING], vec![WAITING, WAITING], 1),
        (vec![WAITING], vec![WAITING, WAITING, WAITING], TWICE),
        (vec![WAITING, WAITING], vec![WAITING], 0),
        (vec![WAITING], vec![], 0),
        (vec![WAITING], vec!["another"], 1),
        (vec![], vec![ignored, r"!\??\C:\Program Files\x"], 1),
        (vec![ignored], vec![WAITING], 1),
    ]
    .iter()
    .for_each(|(before, after, count)| assert_eq!(counted(before, after), *count, "{before:?} {after:?}"));
    assert_eq!(counted_entries(&[], &[vec![LONE_SURROGATE]]), 1);
    assert_eq!(counted_entries(&[vec![LONE_SURROGATE]], &[vec![LONE_SURROGATE]]), 0);
    Ok(())
}


#[test]
fn both_lists_are_read_whatever_the_case_of_their_names_and_a_broken_one_is_no_answer() -> TestResult {
    let texts = |values: Vec<RegistryValue>| pending_texts(&holding(values));
    let list = |name: &str, held: &[&str]| value(name, MULTI_TEXT, &bytes_of(held));
    let empty = Some(PendingTexts::new());
    assert_eq!(texts(Vec::new()), empty, "an absent list is the ordinary case");
    assert_eq!(texts(vec![value(FIRST_LIST, MULTI_TEXT, &[])]), empty);
    assert_eq!(texts(vec![value("Other", PLAIN_TEXT, &[0])]), empty, "another value is not looked at");
    assert_eq!(texts(vec![list(SECOND_LIST, &["b"])]), Some(vec![wide("b")]));
    assert_eq!(
        texts(vec![list("PENDINGFILERENAMEOPERATIONS", &["a", "", "c"]), list(SECOND_LIST, &["b"])]),
        Some(vec![wide("a"), wide("c"), wide("b")])
    );
    assert_eq!(texts(vec![value(FIRST_LIST, PLAIN_TEXT, &bytes_of(&["a"]))]), None);
    assert_eq!(texts(vec![value(SECOND_LIST, MULTI_TEXT, &[b'a', 0, 0])]), None);
    assert_eq!(
        texts(vec![list(FIRST_LIST, &["a"]), value(SECOND_LIST, PLAIN_TEXT, &[])]),
        None,
        "one broken list is enough"
    );
    let refusing = |what| RegistrySnapshot {
        refused: vec![RefusedEntry { what, index: 0 }],
        ..holding(vec![list(FIRST_LIST, &["a"])])
    };
    assert_eq!(
        pending_texts(&refusing("registry value name")),
        None,
        "the refused name can be the one of a list"
    );
    assert_eq!(pending_texts(&refusing("registry subkey name")), Some(vec![wide("a")]));
    Ok(())
}


/// One order over these runs and these reads of the registry, in order; a read past the last one fails, as does one of another key or with another limit.
pub fn over(replies: Vec<Reply>, reads: Vec<Read>) -> Result<(crate::deploy::Site, Asked, Arc<AtomicU64>), Box<dyn Error>> {
    let (mut made, asked) = scripted(replies)?;
    let count = Arc::new(AtomicU64::new(0));
    let (counting, script) = (Arc::clone(&count), Mutex::new(VecDeque::from(reads)));
    let env = Arc::get_mut(&mut made.env.deploy).ok_or("the environment is shared")?;
    env.registry = Arc::new(move |subkey, wait| {
        counting.fetch_add(1, Ordering::SeqCst);
        let asked_right = subkey == KEY && wait == Duration::from_secs(READ_SECONDS);
        asked_right.then_some(()).ok_or(SysmonReadError::WorkerFailed)?;
        script
            .lock()
            .ok()
            .and_then(|mut waiting| waiting.pop_front())
            .unwrap_or(Err(SysmonReadError::WorkerFailed))
    });
    Ok((made, asked, count))
}


/// The word, the notes, the steps and the number of reads of an order that ends; it never forces an install.
fn told(replies: Vec<Reply>, reads: Vec<Read>, service: Option<&str>) -> Result<(String, String, String, u64), Box<dyn Error>> {
    let (made, asked, count) = over(replies, reads)?;
    run_on(&made, &order_of(service));
    let (word, notes, left) = ended(&made)?;
    assert!(!left);
    assert_eq!(forced(&asked)?, 0);
    let rolled = records(&made)?
        .iter()
        .any(|record| record.get("action") == Some(&json!("command.deploy.rollback")));
    assert!(!rolled, "nothing is put back");
    Ok((word, notes, steps(&asked)?, count.load(Ordering::SeqCst)))
}


/// How winget prints a type.
pub fn printed(kind: &str) -> &str {
    if kind == "zip" {
        "portable (zip)"
    } else {
        kind
    }
}


#[test]
fn one_new_entry_after_an_install_of_a_type_that_breaks_is_a_repair_after_the_restart() -> TestResult {
    let other = r"\??\C:\Program Files\Other\x.dll";
    let reads = || vec![waiting(&[other]), waiting(&[other, WAITING])];
    let first = |kind: &str| vec![shown(NEW, printed(kind)), absent(), exits(0), listed(NEW), listed(NEW)];
    let over_old = |kind: &str| upgrade(printed(kind), vec![exits(0), listed(NEW), listed(NEW)]);
    INSTALLER_TYPES.into_iter().try_for_each(|kind| {
        [first(kind), over_old(kind)].into_iter().try_for_each(|replies| -> TestResult {
            let (word, notes, ran, count) = told(replies, reads(), Some("running"))?;
            if PENDING_TYPES.contains(&kind) {
                assert_eq!(
                    (word.as_str(), ran.as_str(), count),
                    ("repair_after_restart", FAILED_UP_TO_FOUND, BOTH_READS),
                    "{kind}"
                );
                assert!(
                    notes.ends_with(" install=0x00000000 pending=1 list=0x00000000 found=2.108.0"),
                    "{kind} {notes}"
                );
            } else {
                assert_eq!((word.as_str(), ran.as_str(), count), ("ok", FAILED_UP_TO_FOUND, 0), "{kind}");
                assert!(!notes.contains("pending"), "{kind} {notes}");
            }
            Ok(())
        })
    })?;
    assert_eq!(PENDING_TYPES, ["burn", "msi", "wix"]);
    Ok(())
}


#[test]
fn the_waiting_entries_win_over_a_wrong_version_and_a_stopped_service() -> TestResult {
    let machine: Vec<Machine> = vec![
        (|| listed(OLD), "list=0x00000000 found=2.107.0"),
        (absent, "list=0x8A150014 found=absent"),
        (|| says(0, b"garbage"), "list=0x00000000 found=unreadable"),
    ];
    machine.into_iter().try_for_each(|(now, said)| -> TestResult {
        let reads = vec![waiting(&[]), waiting(&[WAITING, WAITING])];
        let (word, notes, ran, _count) = told(upgrade("msi", vec![exits(0), now(), now()]), reads, Some("stopped"))?;
        assert_eq!((word.as_str(), ran.as_str()), ("repair_after_restart", FAILED_UP_TO_FOUND));
        assert!(notes.ends_with(&format!(" pending=2 {said}")), "{notes}");
        Ok(())
    })
}


#[test]
fn no_new_entry_leaves_the_words_of_the_health_check() -> TestResult {
    let same = || vec![waiting(&[WAITING]), waiting(&[WAITING, r"\??\C:\Config.Msi\1.rbf"])];
    let good = || upgrade("wix", vec![exits(0), listed(NEW), listed(NEW)]);
    let (word, notes, ran, count) = told(good(), same(), Some("running"))?;
    assert_eq!((word.as_str(), ran.as_str(), count), ("ok", FAILED_UP_TO_FOUND, BOTH_READS));
    assert!(!notes.contains("pending"), "{notes}");
    assert_eq!(told(good(), same(), Some("stopped"))?.0, "health_service");
    let old = upgrade("wix", vec![exits(0), listed(OLD), listed(OLD)]);
    assert_eq!(told(old, same(), None)?.0, "health_version");
    Ok(())
}


#[test]
fn a_list_that_cannot_be_read_never_stops_the_install_and_never_gives_ok_after_it() -> TestResult {
    let good = || upgrade("burn", vec![exits(0), listed(NEW), listed(NEW)]);
    let blind = || vec![unread(), unread(), unread()];
    let broken = || Ok(holding(vec![value(FIRST_LIST, PLAIN_TEXT, &[])]));
    let joined = |before: Vec<Read>, after: Vec<Read>| -> Vec<Read> { before.into_iter().chain(after).collect() };
    let cases: Vec<(Vec<Read>, &str, &str, u64)> = vec![
        (
            joined(vec![waiting(&[])], blind()),
            "repair_after_restart",
            "pending=unreadable",
            ONE_MORE,
        ),
        (joined(blind(), blind()), "repair_after_restart", "pending=unreadable", TWO_ROUNDS),
        (joined(blind(), vec![waiting(&[WAITING])]), "repair_after_restart", "pending=1", ONE_MORE),
        (joined(blind(), vec![waiting(&[])]), "ok", "pending_before=unreadable", ONE_MORE),
        (
            vec![unread(), broken(), waiting(&[WAITING]), broken(), unread(), waiting(&[WAITING])],
            "ok",
            "install=0x00000000",
            TWO_ROUNDS,
        ),
    ];
    cases.into_iter().try_for_each(|(reads, expected, said, asked)| -> TestResult {
        let (word, notes, ran, count) = told(good(), reads, None)?;
        assert_eq!((word.as_str(), ran.as_str(), count), (expected, FAILED_UP_TO_FOUND, asked), "{notes}");
        assert!(notes.split(' ').any(|note| note == said), "{notes}");
        Ok(())
    })
}


#[test]
fn past_the_deadline_the_waiting_entries_keep_their_word_and_the_rest_stays_as_it_was() -> TestResult {
    let late = |now: Reply| upgrade("wix", vec![fails(DeployRunError::Deadline(0)), now, listed(NEW)]);
    let none = || vec![waiting(&[]), waiting(&[])];
    let one = || vec![waiting(&[]), waiting(&[WAITING])];
    let (word, notes, ran, _count) = told(late(listed(NEW)), one(), None)?;
    assert_eq!((word.as_str(), ran.as_str()), ("repair_after_restart", "show list install"));
    assert!(notes.ends_with(" install=deadline pending=1"), "{notes}");
    assert_eq!(told(late(listed(OLD)), one(), None)?.0, "repair_after_restart");
    assert_eq!(told(late(listed(NEW)), none(), None)?.0, "ok");
    assert_eq!(told(late(listed(OLD)), none(), None)?.0, "install_deadline");
    assert_eq!(told(late(listed(NEW)), none(), Some("stopped"))?.0, "install_deadline");
    Ok(())
}


fn seen_at(seen: &Seen, what: &str) {
    if let Ok(mut list) = seen.lock() {
        list.push(what.to_owned());
    }
}


/// A winget run that leaves its name in the list.
fn seeing(seen: &Seen, what: &'static str, inner: Reply) -> Reply {
    let list = Arc::clone(seen);
    Box::new(move |stop| {
        seen_at(&list, what);
        inner(stop)
    })
}


#[test]
fn the_list_is_read_once_the_intent_is_recorded_and_again_after_the_settle_wait() -> TestResult {
    let seen: Seen = Arc::default();
    let replies = vec![
        seeing(&seen, "show", shown(NEW, "wix")),
        seeing(&seen, "list", listed(OLD)),
        seeing(&seen, "install", exits(0)),
        seeing(&seen, "list", listed(NEW)),
    ];
    let (mut made, _asked) = scripted(replies)?;
    let (reading, log_path) = (Arc::clone(&seen), made.log_path.clone());
    let looks = Arc::new(AtomicU64::new(0));
    let (counted, now, at_read) = (Arc::clone(&looks), Arc::clone(&looks), Arc::clone(&looks));
    let env = Arc::get_mut(&mut made.env.deploy).ok_or("the environment is shared")?;
    env.clock = Arc::new(move || CLOCK_START + now.load(Ordering::SeqCst) * LOOK_MILLIS);
    env.pause = Arc::new(move || {
        counted.fetch_add(1, Ordering::SeqCst);
    });
    env.registry = Arc::new(move |_subkey, _wait| {
        let recorded = text_of(&log_path).contains("command.deploy.started");
        seen_at(&reading, &format!("read recorded={recorded} looks={}", at_read.load(Ordering::SeqCst)));
        Ok(empty_registry())
    });
    run_on(&made, &patient(None));
    assert_eq!(ended(&made)?.0, "ok");
    let settled = format!("read recorded=true looks={SETTLE_LOOKS}");
    let expected = ["show", "list", "read recorded=true looks=0", "install", settled.as_str(), "list"];
    assert_eq!(*seen.lock().map_err(|_poisoned| "poisoned")?, expected);
    Ok(())
}


#[test]
fn a_read_that_fails_is_tried_again_one_pause_apart() -> TestResult {
    let good = upgrade("wix", vec![exits(0), listed(NEW)]);
    let reads = vec![unread(), unread(), waiting(&[]), unread(), unread(), unread()];
    let (mut made, _asked, count) = over(good, reads)?;
    let pauses = Arc::new(AtomicU64::new(0));
    let counted = Arc::clone(&pauses);
    Arc::get_mut(&mut made.env.deploy).ok_or("the environment is shared")?.pause = Arc::new(move || {
        counted.fetch_add(1, Ordering::SeqCst);
    });
    run_on(&made, &order_of(None));
    assert_eq!(ended(&made)?.0, "repair_after_restart");
    assert_eq!((count.load(Ordering::SeqCst), pauses.load(Ordering::SeqCst)), (TWO_ROUNDS, PAUSES));
    Ok(())
}


#[test]
fn a_version_already_there_never_reads_the_registry() -> TestResult {
    let (word, notes, ran, count) = told(vec![shown(NEW, "wix"), listed(NEW)], vec![waiting(&[WAITING])], None)?;
    assert_eq!((word.as_str(), ran.as_str(), count), ("ok", "show list", 0));
    assert!(notes.ends_with(" already_installed"), "{notes}");
    Ok(())
}


#[test]
fn no_text_of_an_entry_reaches_a_log_the_audit_or_the_line() -> TestResult {
    let hostile = "\\??\\C:\\PEERBYTES\u{1b}[31m $(calc) \"\r\n";
    let reads = vec![unread(), waiting(&[]), waiting(&[hostile])];
    let (made, _asked, _count) = over(upgrade("wix", vec![exits(0), listed(NEW)]), reads)?;
    let captured = Captured(Arc::new(Mutex::new(Vec::new())));
    let log = logged(&captured, || run_on(&made, &order_of(None)))?;
    assert_eq!(ended(&made)?.0, "repair_after_restart");
    assert!(log.contains("the files pending at restart cannot be read"), "{log}");
    [log, text_of(&made.log_path), text_of(&made.spool)]
        .iter()
        .for_each(|said| assert!(!said.contains("PEERBYTES") && !said.contains("calc"), "{said}"));
    Ok(())
}


/// The order of an installer that asks for a restart: one install, nothing put back, the registry not needed for the word.
fn restart_needed(replies: Vec<Reply>, said: &str) -> TestResult {
    let (word, notes, ran, _count) = told(replies, vec![waiting(&[]), waiting(&[])], None)?;
    assert_eq!((word.as_str(), ran.as_str()), ("repair_after_restart", FAILED_UP_TO_FOUND), "{notes}");
    assert!(notes.ends_with(said), "{notes}");
    Ok(())
}


#[test]
fn an_install_that_ends_at_the_next_restart_keeps_its_word_whatever_the_machine_shows() -> TestResult {
    let after = |now: fn() -> Reply| vec![exits(RESTART), now(), shown(OLD, "nullsoft"), now(), exits(0), listed(OLD)];
    let machine: Vec<Machine> = vec![
        (|| listed(NEW), "install=0x8A150109 list=0x00000000 found=2.108.0"),
        (|| listed(OLD), "install=0x8A150109 list=0x00000000 found=2.107.0"),
        (absent, "install=0x8A150109 list=0x8A150014 found=absent"),
        (|| says(0, b"garbage"), "install=0x8A150109 list=0x00000000 found=unreadable"),
    ];
    machine.into_iter().try_for_each(|(now, said)| {
        INSTALLER_TYPES.into_iter().map(printed).try_for_each(|kind| {
            let first = [shown(NEW, kind), absent()].into_iter().chain(after(now)).collect();
            restart_needed(upgrade(kind, after(now)), said)?;
            restart_needed(first, said)
        })
    })
}


/// A service whose state is asked for leaves a file in the directory of its test.
fn told_when_asked(name: &str, _wait: Duration) -> Result<ServiceInfo, SysmonReadError> {
    fs::write(std::env::temp_dir().join(name).join(SERVICE_ASKED), "").map_err(|_error| SysmonReadError::WorkerFailed)?;
    service_double("running", Duration::from_secs(READ_SECONDS))
}


#[test]
fn neither_the_settle_wait_nor_the_service_is_looked_at_before_a_restart() -> TestResult {
    let run = |exit: u32| -> Result<(String, bool, bool), Box<dyn Error>> {
        let (mut made, _asked) = scripted(upgrade("wix", vec![exits(exit), listed(NEW)]))?;
        settling(&mut made)?;
        Arc::get_mut(&mut made.env.deploy).ok_or("the environment is shared")?.service = told_when_asked;
        let before = (made.env.deploy.clock)();
        run_on(&made, &patient(Some(&own_service(&made)?)));
        let waited = (made.env.deploy.clock)() != before;
        Ok((ended(&made)?.0, waited, made.root.path().join(SERVICE_ASKED).exists()))
    };
    assert_eq!(run(RESTART)?, ("repair_after_restart".to_owned(), false, false));
    assert_eq!(run(0)?, ("ok".to_owned(), true, true), "a clean install waits and asks");
    Ok(())
}


#[test]
fn a_stop_while_the_machine_is_read_before_a_restart_writes_no_line_and_keeps_the_state() -> TestResult {
    let (made, asked) = scripted(upgrade("wix", vec![exits(RESTART), fails(DeployRunError::Stopped), listed(NEW)]))?;
    run_on(&made, &order_of(None));
    assert_eq!((text_of(&made.spool).as_str(), steps(&asked)?.as_str()), ("", FAILED_UP_TO_FOUND));
    assert!(!text_of(&made.log_path).contains("\"command.deploy_package\""));
    assert!(made.root.path().join(STATE).exists());
    Ok(())
}


#[test]
fn the_word_wins_over_every_row_of_the_way_back() -> TestResult {
    let state = |kind, previous: Option<&str>| DeployState {
        order: order(AdminKind::DeployPackage, FIRST),
        package: GH.to_owned(),
        version: NEW.to_owned(),
        installer_type: kind,
        previous: previous.map(str::to_owned),
    };
    let at = |version: &str| PackageState::Installed(version.to_owned());
    [
        (state("nullsoft", None), at(NEW), "found=2.108.0"),
        (state("wix", Some(OLD)), at(OLD), "found=2.107.0"),
        (state("nullsoft", Some(OLD)), PackageState::Absent, "found=absent"),
        (state("wix", Some(OLD)), PackageState::Unreadable, "found=unreadable"),
    ]
    .into_iter()
    .for_each(|(run, found, said)| {
        [Some(RESTART), Some(0), None].into_iter().for_each(|exit| {
            assert_eq!(way_back(&run, &found, "repair_after_restart", exit), Way::Keep(said.to_owned()));
        });
    });
    Ok(())
}
