use crate::file_group::{
    at, deliver_at, files_of, in_container, many, opened, opened_by, rig, rig_of, thread_of, Rig, CONTAINER_NAMESPACE, SMALL_BOUND, TEN, USER,
};
use crate::support::{fill_lane, hold_spool, TWO};
use crate::types::{Failure, TestResult};
use agent_linux::file_document::{
    common_folder, is_document, OtherDocuments, DOCUMENTS_TOLD, DOCUMENTS_TOLD_TOGETHER, DOCUMENT_EXTENSIONS, DOCUMENT_WINDOW_SECONDS,
    HARMLESS_ENDINGS, MAX_DOCUMENT_WRITERS, REWRITTEN_ACTION, REWRITTEN_BY_MANY_ACTION,
};
use agent_linux::file_events::{file_cap, watched_cap, ACTION_CREATED, ACTION_REWRITTEN, FMODE_CREATED, FMODE_NOACCOUNT, MAX_FILE_LINE_BYTES};
use agent_linux::file_group::Writer;
use agent_linux::lanes::{lanes_root, FILE_LANE, FILE_WATCHED_LANE};
use ebpf_probes::record::{FileRecord, FILE_PATH_BYTES};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::fs;
use std::ops::Range;


const VERDICTS: &str = include_str!("../fixtures/documents.txt");


const TOLD: u32 = 300;


const TOGETHER: u32 = 600;


const WINDOW: u64 = 300;


const PLACES: u32 = 8;


const UNDER: u32 = TOLD - 1;


const HALF: u32 = 150;


const MOST: u32 = 200;


const LATER: u64 = 10;


const FIRST_OF_THE_OTHERS: u32 = 20_000;


const NEWCOMERS: u32 = 1_000;


const FAMILY: u32 = 32;


const EVERY_UID: u32 = 65_536;


const BUSY_WRITERS: u32 = 20;


const LAST_PID: u32 = 77;


const STAMP: &str = "2023-11-14T22:13:21Z";


const ONE_TEXT: &str = "300 documents were rewritten, or written under a second extension, under this folder in 5 minutes by one user";


const MANY_TEXT: &str = concat!(
    "600 documents or more were rewritten, or written under a second extension, under this folder in 5 minutes ",
    "by several users: one of them may hide another"
);


fn second_0() -> u64 {
    WINDOW * WINDOW
}


fn second_10() -> u64 {
    second_0() + LATER
}


fn second_299() -> u64 {
    second_0() + WINDOW - 1
}


fn second_300() -> u64 {
    second_0() + WINDOW
}


fn second_301() -> u64 {
    second_300() + 1
}


fn second_309() -> u64 {
    second_10() + WINDOW - 1
}


fn second_310() -> u64 {
    second_10() + WINDOW
}


fn second_600() -> u64 {
    second_300() + WINDOW
}


fn documents_in(uid: u32, folder: &str, numbers: Range<u32>) -> Vec<FileRecord> {
    numbers.map(|number| opened_by(uid, &format!("{folder}/{number}.jpg"))).collect()
}


fn photos_of(uid: u32, numbers: Range<u32>) -> Vec<FileRecord> {
    documents_in(uid, "/srv/photos", numbers)
}


/// Every line about documents that waits, the oldest first.
fn told_lines(rig: &Rig) -> Result<Vec<Value>, Failure> {
    let about = [json!(REWRITTEN_ACTION), json!(REWRITTEN_BY_MANY_ACTION)];
    Ok(files_of(rig)?
        .into_iter()
        .filter(|event| about.contains(at(event, "/event/action")))
        .collect())
}


/// Who each line names and which folder; nobody is `*`.
fn told(rig: &Rig) -> Result<Vec<(String, String)>, Failure> {
    let text = |event: &Value, pointer: &str| at(event, pointer).as_str().unwrap_or("*").to_owned();
    Ok(told_lines(rig)?
        .iter()
        .map(|event| (text(event, "/process/real_user/id"), text(event, "/file/path")))
        .collect())
}


fn line(uid: u32, folder: &str) -> (String, String) {
    (uid.to_string(), folder.to_owned())
}


fn together(folder: &str) -> (String, String) {
    ("*".to_owned(), folder.to_owned())
}


/// The eight places are taken, each by a writer with one document.
fn full_rig() -> Result<Rig, Failure> {
    let mut rig = rig()?;
    let holders = (0..PLACES).flat_map(|name| photos_of(FIRST_OF_THE_OTHERS + name, 0..1)).collect();
    deliver_at(&mut rig, second_0, holders)?;
    assert_eq!(
        (rig.documents.writers.len(), &rig.documents.others),
        (PLACES as usize, &OtherDocuments::default())
    );
    Ok(rig)
}


#[test]
fn the_bounds_are_the_ones_of_the_calls() -> TestResult {
    let bounds = [DOCUMENTS_TOLD, DOCUMENTS_TOLD_TOGETHER, MAX_DOCUMENT_WRITERS].map(|bound| bound as u32);
    assert_eq!(bounds, [TOLD, TOGETHER, PLACES]);
    assert_eq!(DOCUMENT_WINDOW_SECONDS, WINDOW);
    Ok(())
}


/// Whether a name counts when its file is created, then when it is rewritten.
#[test]
fn every_name_of_the_table_has_its_verdict() -> TestResult {
    const ROWS: usize = 155;
    let rows: Vec<(&str, &str, &str)> = VERDICTS
        .lines()
        .filter_map(|line| {
            let mut columns = line.split('\t');
            let row = (columns.next()?, columns.next()?, columns.next()?);
            columns.next().is_none().then_some(row)
        })
        .collect();
    assert_eq!((VERDICTS.lines().count(), rows.len()), (ROWS, ROWS));
    let word = |sent: bool| if sent { "yes" } else { "no" };
    rows.iter().for_each(|(created, rewritten, path)| {
        let found = [ACTION_CREATED, ACTION_REWRITTEN].map(|action| word(is_document(path, action)));
        assert_eq!(found, [*created, *rewritten], "{path}");
        assert!(!is_document(path, "open"), "{path}");
    });
    let names: BTreeSet<&str> = rows.iter().map(|(_, _, path)| *path).collect();
    DOCUMENT_EXTENSIONS.iter().for_each(|extension| {
        assert!(names.contains(format!("/srv/d/name.{extension}").as_str()), "{extension}");
        assert!(names.contains(format!("/srv/d/name.{extension}.locked").as_str()), "{extension}");
    });
    HARMLESS_ENDINGS
        .iter()
        .for_each(|ending| assert!(names.contains(format!("/srv/d/photo.jpg.{ending}").as_str()), "{ending}"));
    Ok(())
}


/// 299 documents, then one record more: whether it was the document that makes the line.
fn completes(next: FileRecord, created_unseen: bool) -> Result<bool, Failure> {
    let mut rig = rig()?;
    deliver_at(&mut rig, second_0, photos_of(USER, 0..UNDER))?;
    rig.sink.created_unseen = created_unseen;
    deliver_at(&mut rig, second_0, vec![next])?;
    Ok(told(&rig)?.len() == 1)
}


#[test]
fn the_action_of_the_record_and_its_path_decide_what_is_counted() -> TestResult {
    let with = |mode: u32, path: &str| FileRecord {
        mode,
        ..opened_by(USER, path)
    };
    let decoy = FileRecord {
        decoy: true,
        ..opened_by(USER, "/srv/a.jpg")
    };
    let too_long = FileRecord {
        too_long: true,
        ..opened_by(USER, "/srv/a.jpg")
    };
    let path_error = FileRecord {
        path_error: true,
        ..opened_by(USER, "/srv/a.jpg")
    };
    let cases = [
        (with(0, "/srv/a.jpg"), true),
        (with(FMODE_CREATED, "/srv/a.jpg"), false),
        (with(FMODE_CREATED, "/srv/a.jpg.locked"), true),
        (with(FMODE_NOACCOUNT, "/srv/a.jpg"), false),
        (with(FMODE_CREATED | FMODE_NOACCOUNT, "/srv/a.jpg.locked"), false),
        (with(0, "/srv/a.bin"), false),
        (with(0, "/home/x/etc/a.pdf"), true),
        (decoy, false),
        (too_long, false),
        (path_error, false),
    ];
    cases.into_iter().try_for_each(|(record, counted)| -> TestResult {
        assert_eq!(completes(record.clone(), false)?, counted, "{record:?}");
        assert!(!completes(record.clone(), true)?, "{record:?}");
        Ok(())
    })
}


#[test]
fn a_document_in_a_watched_place_is_counted_and_has_its_line_as_before() -> TestResult {
    let mut rig = rig()?;
    let path = |number: u32| format!("/home/x/etc/{number}.pdf");
    deliver_at(&mut rig, second_0, many(TOLD, |number| opened_by(USER, &path(number))))?;
    assert_eq!(told(&rig)?, [line(USER, "/home/x/etc/")]);
    assert_eq!(files_of(&rig)?.len(), TOLD as usize + 1);
    Ok(())
}


/// The line has every field of a writer, those of his last document, and leaves at the 300th different path.
#[test]
fn three_hundred_documents_of_one_writer_are_one_line_with_every_field() -> TestResult {
    let mut rig = rig()?;
    rig.sink.host = Some("nas".into());
    deliver_at(&mut rig, second_0, vec![opened_by(USER, "/srv/photos/x.jpg"); TOLD as usize])?;
    deliver_at(&mut rig, second_0, photos_of(USER, 0..UNDER - 1))?;
    assert_eq!(told(&rig)?, []);
    let last = FileRecord {
        pid: LAST_PID,
        ..opened_by(USER, "/srv/photos/last.jpg")
    };
    deliver_at(&mut rig, second_0, vec![last.clone()])?;
    let wanted = json!({
        "@timestamp": STAMP,
        "ecs": {"version": core_audit::ecs::ECS_VERSION},
        "event": {"kind": "event", "category": ["file"], "type": ["info"], "action": "documents_rewritten", "dataset": "ostyr.file"},
        "message": ONE_TEXT,
        "file": {"path": "/srv/photos/"},
        "process": {"pid": LAST_PID, "real_user": {"id": "1000"}},
        "ostyr": {"file": {"mount_namespace": last.mount_namespace}},
        "host": {"name": "nas", "hostname": "nas"},
    });
    assert_eq!(told_lines(&rig)?, [wanted]);
    Ok(())
}


#[test]
fn the_line_of_a_container_says_that_it_sees_another_disk() -> TestResult {
    let mut rig = rig()?;
    deliver_at(&mut rig, second_0, many(TOLD, |number| in_container(&format!("/data/{number}.pdf"))))?;
    let lines = told_lines(&rig)?;
    let view = lines.first().map(|event| at(event, "/ostyr/file").clone());
    assert_eq!(view, Some(json!({"mount_namespace": CONTAINER_NAMESPACE, "other_mount": 1})));
    assert_eq!(told(&rig)?, [line(0, "/data/")]);
    Ok(())
}


#[test]
fn six_hundred_documents_of_all_together_are_one_line_that_names_nobody() -> TestResult {
    let mut rig = full_rig()?;
    rig.sink.host = Some("nas".into());
    deliver_at(&mut rig, second_0, documents_in(USER, "/srv/docs", 0..TOGETHER - PLACES - 1))?;
    assert_eq!(told(&rig)?, []);
    deliver_at(&mut rig, second_0, documents_in(USER, "/srv/docs", TOGETHER..TOGETHER + 1))?;
    let wanted = json!({
        "@timestamp": STAMP,
        "ecs": {"version": core_audit::ecs::ECS_VERSION},
        "event": {"kind": "event", "category": ["file"], "type": ["info"], "action": "documents_rewritten_by_many", "dataset": "ostyr.file"},
        "message": MANY_TEXT,
        "file": {"path": "/srv/"},
        "host": {"name": "nas", "hostname": "nas"},
    });
    assert_eq!(told_lines(&rig)?, [wanted]);
    Ok(())
}


/// The line is made at the record that reaches the number, not at the end of the drain.
#[test]
fn the_line_names_the_folder_and_the_program_of_its_own_documents_not_of_the_rest_of_the_drain() -> TestResult {
    let mut rig = rig()?;
    let after = many(TOLD, |number| FileRecord {
        pid: LAST_PID,
        ..opened_by(USER, &format!("/home/a/{number}.jpg"))
    });
    deliver_at(&mut rig, second_0, photos_of(USER, 0..TOLD).into_iter().chain(after).collect())?;
    assert_eq!(told(&rig)?, [line(USER, "/srv/photos/")]);
    let lines = told_lines(&rig)?;
    assert_ne!(lines.first().map(|event| at(event, "/process/pid")), Some(&json!(LAST_PID)));
    Ok(())
}


#[test]
fn the_five_minutes_slide_with_each_document() -> TestResult {
    let mut inside = rig()?;
    deliver_at(&mut inside, second_0, photos_of(USER, 0..HALF))?;
    deliver_at(&mut inside, second_299, photos_of(USER, HALF..TOLD))?;
    assert_eq!(told(&inside)?.len(), 1);
    let mut outside = rig()?;
    deliver_at(&mut outside, second_0, photos_of(USER, 0..HALF))?;
    deliver_at(&mut outside, second_300, photos_of(USER, HALF..TOLD))?;
    assert_eq!(told(&outside)?.len(), 0);
    deliver_at(&mut outside, second_301, photos_of(USER, TOLD..TOLD + HALF))?;
    assert_eq!(told(&outside)?.len(), 1);
    Ok(())
}


#[test]
fn a_document_seen_again_stays_five_minutes_more() -> TestResult {
    let mut rig = rig()?;
    deliver_at(&mut rig, second_0, photos_of(USER, 0..HALF))?;
    deliver_at(&mut rig, second_299, photos_of(USER, 0..HALF))?;
    deliver_at(&mut rig, second_301, photos_of(USER, HALF..TOLD))?;
    assert_eq!(told(&rig)?.len(), 1);
    Ok(())
}


#[test]
fn the_others_slide_too() -> TestResult {
    let mut rig = full_rig()?;
    deliver_at(&mut rig, second_0, photos_of(USER, 0..TOGETHER - PLACES - 1))?;
    let again = (0..PLACES).flat_map(|name| photos_of(FIRST_OF_THE_OTHERS + name, 0..1)).collect();
    deliver_at(&mut rig, second_299, again)?;
    deliver_at(&mut rig, second_300, Vec::new())?;
    assert_eq!(
        (rig.documents.writers.len(), &rig.documents.others),
        (PLACES as usize, &OtherDocuments::default())
    );
    assert_eq!(told(&rig)?, []);
    Ok(())
}


#[test]
fn a_writer_without_a_place_is_told_with_the_others() -> TestResult {
    let mut rig = full_rig()?;
    deliver_at(&mut rig, second_0, photos_of(USER, 0..TOGETHER))?;
    assert_eq!(told(&rig)?, [together("/srv/photos/")]);
    Ok(())
}


#[test]
fn nobody_takes_the_place_of_a_writer_who_has_one() -> TestResult {
    let mut rig = rig()?;
    deliver_at(&mut rig, second_0, photos_of(USER, 0..MOST))?;
    let newcomers = (0..NEWCOMERS).flat_map(|name| photos_of(FIRST_OF_THE_OTHERS + name, 0..1)).collect();
    deliver_at(&mut rig, second_0, newcomers)?;
    assert_eq!(rig.documents.writers.len(), PLACES as usize);
    deliver_at(&mut rig, second_0, photos_of(USER, MOST..TOLD))?;
    assert_eq!(told(&rig)?, [line(USER, "/srv/photos/")]);
    assert_eq!(rig.state.losses.groups_full, 0);
    Ok(())
}


#[test]
fn one_person_behind_many_users_is_told_and_two_busy_users_are_not() -> TestResult {
    let mut family = rig()?;
    let all = (0..FAMILY).flat_map(|name| documents_in(FIRST_OF_THE_OTHERS + name, &format!("/srv/{name}"), 0..UNDER));
    deliver_at(&mut family, second_0, all.collect())?;
    assert_eq!(told(&family)?, [together("/srv/")]);
    let mut two = rig()?;
    let both = photos_of(USER, 0..UNDER).into_iter().chain(photos_of(USER + 1, 0..UNDER)).collect();
    deliver_at(&mut two, second_0, both)?;
    assert_eq!(told(&two)?, []);
    Ok(())
}


/// Who is told by name is out of the sum before it is read.
#[test]
fn writers_told_by_name_are_not_told_together() -> TestResult {
    let mut rig = rig()?;
    let first = photos_of(USER, 0..UNDER).into_iter().chain(photos_of(USER + 1, 0..UNDER));
    let third = photos_of(USER + TWO as u32, 0..1);
    deliver_at(&mut rig, second_0, first.chain(third).collect())?;
    assert_eq!(told(&rig)?, []);
    deliver_at(&mut rig, second_0, photos_of(USER, UNDER..TOLD))?;
    deliver_at(&mut rig, second_0, photos_of(USER + 1, UNDER..TOLD))?;
    let wanted = [line(USER, "/srv/photos/"), line(USER + 1, "/srv/photos/")];
    assert_eq!(told(&rig)?, wanted);
    deliver_at(&mut rig, second_600, Vec::new())?;
    assert_eq!(told(&rig)?, wanted);
    Ok(())
}


#[test]
fn the_root_of_the_host_has_his_place_when_all_are_taken() -> TestResult {
    let mut rig = full_rig()?;
    deliver_at(&mut rig, second_0, photos_of(0, 0..TOLD))?;
    assert_eq!(told(&rig)?, [line(0, "/srv/photos/")]);
    Ok(())
}


#[test]
fn the_root_of_the_host_takes_no_place_of_the_others() -> TestResult {
    let mut rig = rig()?;
    deliver_at(&mut rig, second_0, photos_of(0, 0..1))?;
    let holders = (0..PLACES).flat_map(|name| photos_of(FIRST_OF_THE_OTHERS + name, 0..1)).collect();
    deliver_at(&mut rig, second_0, holders)?;
    assert_eq!((rig.documents.writers.len(), rig.documents.others.paths.len()), (PLACES as usize + 1, 0));
    Ok(())
}


/// The same user number in a container never uses up the count of the one on the host.
#[test]
fn a_container_does_not_take_the_count_of_the_same_user_of_the_host() -> TestResult {
    let mut rig = rig()?;
    let inside = |folder: &'static str| {
        move |number: u32| FileRecord {
            uid: USER,
            ..in_container(&format!("/{folder}/{number}.jpg"))
        }
    };
    let spread = many(HALF, inside("a")).into_iter().chain(many(HALF, inside("b"))).collect();
    deliver_at(&mut rig, second_0, spread)?;
    deliver_at(&mut rig, second_10, photos_of(USER, 0..TOLD))?;
    assert_eq!(told(&rig)?, [line(USER, "/"), line(USER, "/srv/photos/")]);
    let marks: Vec<Value> = told_lines(&rig)?
        .iter()
        .map(|event| at(event, "/ostyr/file/other_mount").clone())
        .collect();
    assert_eq!(marks, [json!(1), Value::Null]);
    Ok(())
}


/// 65 536 users, nine of them with a count of their own, the others with 300 documents or one: ten lines in five minutes.
#[test]
fn however_many_users_there_are_ten_lines_leave_in_five_minutes() -> TestResult {
    let mut rig = rig()?;
    let busy = (0..BUSY_WRITERS)
        .flat_map(|name| documents_in(name, &format!("/srv/{name}"), 0..TOLD))
        .collect::<Vec<_>>();
    let crowd = (BUSY_WRITERS..EVERY_UID).map(|uid| opened_by(uid, &format!("/srv/photos/{uid}.jpg")));
    deliver_at(&mut rig, second_0, busy.iter().cloned().chain(crowd).collect())?;
    deliver_at(&mut rig, second_10, busy.clone())?;
    deliver_at(&mut rig, second_299, busy)?;
    let lines = told(&rig)?;
    let by_name = lines.iter().filter(|(who, _)| who != "*").count();
    assert_eq!((by_name, lines.len()), (PLACES as usize + 1, PLACES as usize + TWO as usize));
    Ok(())
}


#[test]
fn a_writer_who_goes_on_is_told_again_after_five_minutes_of_silence() -> TestResult {
    let mut rig = rig()?;
    deliver_at(&mut rig, second_0, photos_of(USER, 0..TOLD))?;
    deliver_at(&mut rig, second_299, photos_of(USER, TOLD..TOGETHER))?;
    deliver_at(&mut rig, second_300, Vec::new())?;
    assert_eq!(told(&rig)?.len(), 1);
    deliver_at(&mut rig, second_301, photos_of(USER, TOLD..TOGETHER))?;
    assert_eq!(told(&rig)?, [line(USER, "/srv/photos/"), line(USER, "/srv/photos/")]);
    Ok(())
}


/// 300 worthless files first: what the same user rewrites elsewhere meanwhile is held, then told.
#[test]
fn a_folder_that_was_told_does_not_cover_another_one() -> TestResult {
    let mut rig = rig()?;
    let junk = line(USER, "/tmp/x/");
    deliver_at(&mut rig, second_0, documents_in(USER, "/tmp/x", 0..TOLD))?;
    deliver_at(&mut rig, second_10, documents_in(USER, "/tmp/x", TOLD..TOGETHER))?;
    deliver_at(&mut rig, second_10, documents_in(USER, "/home/a", 0..TOLD))?;
    deliver_at(&mut rig, second_10, documents_in(USER, "/home/b", 0..TOLD))?;
    deliver_at(&mut rig, second_299, Vec::new())?;
    assert_eq!(told(&rig)?, std::slice::from_ref(&junk));
    deliver_at(&mut rig, second_300, Vec::new())?;
    let both = [junk, line(USER, "/home/a/")];
    assert_eq!(told(&rig)?, both);
    let stamps: Vec<Value> = told_lines(&rig)?.iter().map(|event| at(event, "/event/action").clone()).collect();
    assert_eq!(stamps, [REWRITTEN_ACTION, REWRITTEN_ACTION]);
    deliver_at(&mut rig, second_600, Vec::new())?;
    assert_eq!(told(&rig)?, both);
    Ok(())
}


/// The line of all empties nothing: what a user without a place rewrites in the silence is told at its end.
#[test]
fn who_sets_off_the_line_of_all_covers_nobody() -> TestResult {
    let mut rig = full_rig()?;
    deliver_at(&mut rig, second_0, documents_in(FIRST_OF_THE_OTHERS + PLACES, "/tmp/x", 0..TOGETHER))?;
    assert_eq!(told(&rig)?, [together("/")]);
    deliver_at(&mut rig, second_10, documents_in(USER, "/home/a", 0..TOGETHER))?;
    deliver_at(&mut rig, second_299, Vec::new())?;
    assert_eq!(told(&rig)?.len(), 1);
    deliver_at(&mut rig, second_300, Vec::new())?;
    assert_eq!(told(&rig)?, [together("/"), together("/home/a/")]);
    deliver_at(&mut rig, second_600, Vec::new())?;
    assert_eq!(told(&rig)?.len(), TWO as usize);
    Ok(())
}


#[test]
fn the_line_of_all_leaves_the_count_of_a_writer_as_it_was() -> TestResult {
    let mut rig = rig()?;
    deliver_at(&mut rig, second_0, photos_of(USER, 0..MOST))?;
    let others = (0..PLACES).flat_map(|name| photos_of(FIRST_OF_THE_OTHERS + name, 0..MOST)).collect();
    deliver_at(&mut rig, second_0, others)?;
    assert_eq!(told(&rig)?, [together("/srv/photos/")]);
    deliver_at(&mut rig, second_10, photos_of(USER, MOST..TOLD))?;
    assert_eq!(told(&rig)?, [together("/srv/photos/"), line(USER, "/srv/photos/")]);
    Ok(())
}


/// 601 documents of a writer without a place: the oldest one goes, never the number.
#[test]
fn the_others_hold_six_hundred_documents_and_give_up_the_oldest() -> TestResult {
    let mut rig = full_rig()?;
    deliver_at(&mut rig, second_0, documents_in(USER, "/srv/old", 0..1))?;
    deliver_at(&mut rig, second_10, photos_of(USER, 0..TOGETHER))?;
    assert_eq!(rig.documents.others.paths.len(), TOGETHER as usize);
    assert!(rig.documents.others.paths.keys().all(|path| path.starts_with("/srv/photos/")));
    deliver_at(&mut rig, second_299, photos_of(USER, 1..TWO as u32))?;
    assert_eq!(rig.documents.others.paths.len(), TOGETHER as usize);
    Ok(())
}


/// A document seen again is a young one: the next to give way is another, and each stands once in the order of age.
#[test]
fn a_document_of_the_others_seen_again_is_not_the_oldest() -> TestResult {
    let mut rig = full_rig()?;
    deliver_at(&mut rig, second_0, photos_of(USER, 0..TOGETHER))?;
    deliver_at(&mut rig, second_10, photos_of(USER, 0..1))?;
    deliver_at(&mut rig, second_10, photos_of(USER, TOGETHER..TOGETHER + 1))?;
    let others = &rig.documents.others;
    let held = |number: u32| others.paths.contains_key(&format!("/srv/photos/{number}.jpg"));
    assert_eq!([held(0), held(1), held(TOGETHER)], [true, false, true]);
    let ages = others.paths.iter().map(|(path, seen)| (*seen, path.clone())).collect::<BTreeSet<_>>();
    assert_eq!((ages.len(), &ages), (TOGETHER as usize, &others.ages));
    Ok(())
}


#[test]
fn a_place_is_free_after_five_minutes_without_a_document() -> TestResult {
    let mut early = full_rig()?;
    deliver_at(&mut early, second_299, photos_of(USER, 0..TOLD))?;
    assert_eq!(told(&early)?, []);
    let mut late = full_rig()?;
    deliver_at(&mut late, second_300, photos_of(USER, 0..TOLD))?;
    assert_eq!(told(&late)?, [line(USER, "/srv/photos/")]);
    Ok(())
}


#[test]
fn a_writer_keeps_his_place_while_his_line_waits_and_during_his_silence() -> TestResult {
    let mut rig = small_rig()?;
    hold_everything(&rig)?;
    deliver_at(&mut rig, second_0, photos_of(USER, 0..TOLD))?;
    deliver_at(&mut rig, second_300, Vec::new())?;
    let mine = |seen: &Rig| seen.documents.writers.keys().copied().collect::<Vec<_>>() == [(Writer::User(USER), false)];
    assert!(mine(&rig));
    fs::write(&rig.sink.sending, "")?;
    deliver_at(&mut rig, second_310, Vec::new())?;
    deliver_at(&mut rig, second_600, Vec::new())?;
    assert!(mine(&rig));
    deliver_at(&mut rig, second_900, Vec::new())?;
    assert!(rig.documents.writers.is_empty());
    Ok(())
}


fn second_900() -> u64 {
    second_600() + WINDOW
}


fn small_rig() -> Result<Rig, Failure> {
    rig_of(SMALL_BOUND)
}


/// The spool stands at its bound: it takes no line at all.
fn hold_everything(rig: &Rig) -> TestResult {
    fs::write(&rig.sink.sending, vec![b'x'; usize::try_from(SMALL_BOUND)?])?;
    Ok(())
}


#[test]
fn full_lanes_do_not_hold_a_line_back() -> TestResult {
    let mut rig = small_rig()?;
    fill_lane(&rig.sink.spool, &FILE_LANE, file_cap(SMALL_BOUND))?;
    fill_lane(&rig.sink.spool, &FILE_WATCHED_LANE, watched_cap(SMALL_BOUND))?;
    hold_spool(&rig.sink.sending)?;
    deliver_at(&mut rig, second_0, photos_of(USER, 0..TOLD))?;
    let spool = fs::read_to_string(&rig.sink.spool)?;
    assert_eq!(spool.lines().filter(|text| text.contains(ONE_TEXT)).count(), 1);
    assert_eq!(spool.lines().count(), 1);
    Ok(())
}


/// Both kinds of line are refused, stay as they were made, and leave once when there is room, without a new record.
#[test]
fn lines_that_the_spool_refuses_are_owed_and_leave_once() -> TestResult {
    let mut rig = small_rig()?;
    hold_everything(&rig)?;
    let holders = (0..PLACES).flat_map(|name| photos_of(FIRST_OF_THE_OTHERS + name, 0..TOLD));
    let others = documents_in(USER, "/srv/photos", 0..TOGETHER);
    deliver_at(&mut rig, second_0, holders.chain(others).collect())?;
    deliver_at(&mut rig, second_10, documents_in(FIRST_OF_THE_OTHERS, "/home", 0..TOLD))?;
    assert_eq!(told(&rig)?, []);
    fs::write(&rig.sink.sending, "")?;
    deliver_at(&mut rig, second_600, Vec::new())?;
    let named = (0..PLACES).map(|name| line(FIRST_OF_THE_OTHERS + name, "/srv/photos/"));
    let wanted: Vec<(String, String)> = named.chain([together("/srv/photos/")]).collect();
    assert_eq!(told(&rig)?, wanted);
    assert!(told_lines(&rig)?.iter().all(|event| at(event, "/@timestamp") == STAMP));
    deliver_at(&mut rig, second_900, Vec::new())?;
    assert_eq!(told(&rig)?, wanted);
    Ok(())
}


/// The five minutes of silence start at the accepted write, not when the line was made.
#[test]
fn the_silence_starts_when_the_line_is_accepted() -> TestResult {
    let mut rig = small_rig()?;
    hold_everything(&rig)?;
    let holders = (0..PLACES).flat_map(|name| photos_of(FIRST_OF_THE_OTHERS + name, 0..TOLD));
    deliver_at(&mut rig, second_0, holders.chain(photos_of(USER, 0..TOGETHER)).collect())?;
    fs::write(&rig.sink.sending, "")?;
    deliver_at(&mut rig, second_10, Vec::new())?;
    let sent = told(&rig)?.len();
    assert_eq!(sent, PLACES as usize + 1);
    let more = || {
        photos_of(FIRST_OF_THE_OTHERS, 0..TOLD)
            .into_iter()
            .chain(photos_of(USER, 0..TOGETHER))
            .collect::<Vec<_>>()
    };
    deliver_at(&mut rig, second_309, more())?;
    assert_eq!(told(&rig)?.len(), sent);
    deliver_at(&mut rig, second_310, more())?;
    let after = told(&rig)?;
    let folder = "/srv/photos/";
    let wanted = [line(USER, folder), line(FIRST_OF_THE_OTHERS, folder), together(folder)];
    assert_eq!(after.get(sent..), Some(wanted.as_slice()));
    Ok(())
}


#[test]
fn the_line_is_written_before_a_lane_that_fails() -> TestResult {
    let mut rig = small_rig()?;
    let root = lanes_root(&rig.sink.spool);
    fs::create_dir_all(&root)?;
    fs::write(root.join(FILE_WATCHED_LANE.name), "")?;
    let records = [opened("/etc/passwd")].into_iter().chain(photos_of(USER, 0..TOLD)).collect();
    assert!(deliver_at(&mut rig, second_0, records).is_err());
    let spool = fs::read_to_string(&rig.sink.spool)?;
    assert_eq!(spool.lines().map(|text| text.contains(ONE_TEXT)).collect::<Vec<_>>(), [true]);
    Ok(())
}


#[test]
fn the_folder_told_is_the_longest_common_one_with_its_last_slash() -> TestResult {
    const CASES: [(&[&str], &str); 9] = [
        (&["/srv/thumbs/a/1.jpg", "/srv/thumbs/b/2.jpg"], "/srv/thumbs/"),
        (&["/srv/ab/1.jpg", "/srv/ac/1.jpg"], "/srv/"),
        (&["/srv/a/1.jpg", "/srv/ab/1.jpg"], "/srv/"),
        (&["/srv/a/1.jpg", "/srv/a/b/1.jpg", "/srv/a/c.jpg"], "/srv/a/"),
        (&["/srv/a/1.jpg"], "/srv/a/"),
        (&["/a.jpg", "/srv/a.jpg"], "/"),
        (&["a.jpg", "b.jpg"], "/"),
        (&["/srv/é/a.jpg", "/srv/è/a.jpg"], "/srv/"),
        (&[], "/"),
    ];
    CASES
        .iter()
        .for_each(|(paths, folder)| assert_eq!(common_folder(paths), *folder, "{paths:?}"));
    Ok(())
}


#[test]
fn a_document_that_left_the_window_does_not_widen_the_folder() -> TestResult {
    let mut rig = rig()?;
    deliver_at(&mut rig, second_0, documents_in(USER, "/home/a", 0..1))?;
    deliver_at(&mut rig, second_300, photos_of(USER, 0..TOLD))?;
    assert_eq!(told(&rig)?, [line(USER, "/srv/photos/")]);
    Ok(())
}


/// Counting takes nothing from the lines of the files: ten of the folder, then a number.
#[test]
fn the_documents_are_files_of_their_folder_as_any_other() -> TestResult {
    let mut rig = rig()?;
    deliver_at(&mut rig, second_0, photos_of(USER, 0..TOLD))?;
    let plain = files_of(&rig)?
        .iter()
        .filter(|event| at(event, "/event/action") == ACTION_REWRITTEN)
        .count();
    assert_eq!((plain, rig.state.losses.grouped), (TEN, u64::from(TOLD) - TEN as u64));
    assert_eq!(told(&rig)?.len(), 1);
    Ok(())
}


#[test]
fn the_longest_line_is_within_the_bound_of_a_file_line() -> TestResult {
    const LONGEST_NAME: usize = 7;
    let mut rig = rig()?;
    let folder = "\u{1}".repeat(FILE_PATH_BYTES - LONGEST_NAME - 1);
    let records = many(TOLD, |number| FileRecord {
        pid: u32::MAX,
        uid: u32::MAX,
        mount_namespace: u32::MAX,
        ..opened(&format!("{folder}/{number:03}.jpg"))
    });
    assert!(records.iter().all(|record| record.path.len() == FILE_PATH_BYTES));
    deliver_at(&mut rig, second_0, records)?;
    let widest = told_lines(&rig)?.iter().map(|event| event.to_string().len()).max().ok_or("no line")?;
    assert!(widest > FILE_PATH_BYTES && widest <= MAX_FILE_LINE_BYTES, "{widest}");
    Ok(())
}


/// At the end of the thread a line that waits and one that is held leave before the last status; an open count is forgotten.
#[test]
fn the_end_of_the_thread_sends_the_lines_that_wait_or_are_held() -> TestResult {
    let mut rig = rig()?;
    deliver_at(&mut rig, second_0, documents_in(USER, "/tmp/x", 0..TOLD))?;
    deliver_at(&mut rig, second_10, documents_in(USER, "/home/a", 0..TOLD))?;
    deliver_at(&mut rig, second_10, photos_of(USER + 1, 0..UNDER))?;
    crate::file_group::empty_everything(&rig)?;
    rig.state.own_agent = 1;
    let (directory, thread) = thread_of(rig);
    drop(thread);
    let text = fs::read_to_string(directory.path().join("spool"))?;
    let left: Vec<Value> = text.lines().map(serde_json::from_str).collect::<Result<_, _>>()?;
    let sent: Vec<&Value> = left
        .iter()
        .filter(|event| at(event, "/event/action") != agent_linux::file_group::COUNTED_ACTION)
        .map(|event| at(event, if event.get("file").is_some() { "/file/path" } else { "/event/dataset" }))
        .collect();
    assert_eq!(sent, ["/home/a/", "ostyr.file_probe.status"]);
    Ok(())
}
