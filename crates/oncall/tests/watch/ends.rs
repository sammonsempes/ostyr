use super::{
    arguments, at, bodies, containers, double, field, is_accepted, last_body, line, logged, path_of, put, record, sent, started, state, store_state,
    text_of, Host, BOOT, COMPLETE, MAX_FILE_PATH, NOT_SENT, NOT_SERVING_AFTER, OPEN_BITS, SETTINGS, SETTLED_AFTER, TICK, WALL_SECONDS,
};
use crate::types::TestResult;
use oncall::error::FileFault;
use oncall::stack_ends::{days_left, judge_ends_file, parse_end, step_of, wall_seconds};
use oncall::stack_model::EndRecord;
use oncall::stack_run::watch;
use oncall::stack_state::load_state;
use oncall::types::WallFn;
use rustix::fs::{chown, mkfifoat, Mode, Uid, CWD};
use std::error::Error;
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tracing::Level;


const DAY: u64 = 86_400;


const YEAR_DAYS: u64 = 365;


const LAST_SECOND: u64 = 253_402_300_799;


const MOST_LINES: usize = 64;


const MOST_BYTES: usize = 16_384;


const LONGEST: usize = 140;


const MANY: usize = 40;


/// The messages sent in all after each of the `EIGHT_DAYS`.
const EIGHT_DAYS_COUNTS: [usize; 8] = [0, 1, 1, 2, 2, 3, 4, 4];


/// The day on which an end a year after `TODAY` has five days left.
const YEAR_LESS_FIVE: u64 = 360;


const EVE: u64 = 4;


const FAR: u64 = 31;


const NEAR: u64 = 5;


const WEEK: u64 = 7;


const MONTH: u64 = 30;


const NOBODY: u32 = 65_534;


const SOMEBODY: u32 = 1_000;


const PIPE_BITS: u32 = 0o600;


const BODY_CHARS: usize = 800;


const WHAT_TO_DO: &str = "\nWhat to do: deploy/compose/README.md, section \"What ends, and when\"";


const WHAT_TO_DO_FR: &str = "\nQue faire : deploy/compose/README.md, partie \"What ends, and when\"";


const UNREAD: &str = "Some end dates of certificates and keys cannot be read for 35 min";


/// The wall clock some days after the one of the other tests, with a few seconds more.
fn after<const DAYS: u64, const SECONDS: u64>() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(WALL_SECONDS + DAYS * DAY + SECONDS)
}


fn a_year_ago() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(WALL_SECONDS - YEAR_DAYS * DAY)
}


const TODAY: WallFn = after::<0, 0>;


/// The days on which an end 31 days after `TODAY` has 31, 30, 29, 7, 6, 1, 0 and -1 days left.
const EIGHT_DAYS: [WallFn; 8] = [
    after::<0, 0>,
    after::<1, 0>,
    after::<2, 0>,
    after::<24, 0>,
    after::<25, 0>,
    after::<30, 0>,
    after::<31, 0>,
    after::<32, 0>,
];


/// The end of a name, in days after `TODAY`.
fn in_days(days: u64) -> u64 {
    WALL_SECONDS + days * DAY
}


fn entry(name: &str, end: u64) -> String {
    format!("{name} {end}\n")
}


fn with_ends(path: &str) -> String {
    format!("{SETTINGS}ends_file: \"{path}\"\n")
}


/// A started host that reads the end dates in the file `ends`.
fn watched(text: &str) -> Result<Host, Box<dyn Error>> {
    let host = started(&[])?;
    put(&host, "settings.yaml", with_ends(&path_of(&host, "ends")))?;
    put(&host, "ends", text)?;
    Ok(host)
}


fn run(host: &Host, now: u64, wall: WallFn) -> Result<u8, Box<dyn Error>> {
    put(host, "clock", format!("{now}.99 12.34\n"))?;
    Ok(watch(&arguments(host), &host.tools, &at(host, "clock"), wall, double))
}


/// The bodies as the owner reads them, without the escapes of Discord.
fn plain_bodies(host: &Host) -> Result<Vec<String>, Box<dyn Error>> {
    Ok(bodies(host)?.iter().map(|body| body.replace('\\', "")).collect())
}


fn told_step(host: &Host, name: &str) -> Result<Option<u64>, Box<dyn Error>> {
    Ok(state(host)?.ends.get(name).ok_or("no such end")?.told)
}


/// A first run, one a second before the 35 minutes after which an unread file is told, and one at that time.
fn until_unread(host: &Host) -> TestResult {
    run(host, BOOT, TODAY)?;
    run(host, BOOT + NOT_SERVING_AFTER - 1, TODAY)?;
    assert!(!plain_bodies(host)?.join("\n").contains("cannot be read for"));
    run(host, BOOT + NOT_SERVING_AFTER, TODAY)?;
    Ok(())
}


#[test]
fn an_end_is_told_at_30_7_1_and_0_days_and_on_no_other_day() -> TestResult {
    let languages = [
        (
            "",
            WHAT_TO_DO,
            [
                "certificate/ca ends in 30 days",
                "certificate/ca ends in 7 days",
                "certificate/ca ends tomorrow at the latest",
                "certificate/ca has ended",
            ],
            "Ostyr: 1 end date to look at",
        ),
        (
            "language: fr\n",
            WHAT_TO_DO_FR,
            [
                "certificate/ca expire dans 30 jours",
                "certificate/ca expire dans 7 jours",
                "certificate/ca expire demain au plus tard",
                "certificate/ca a expiré",
            ],
            "Ostyr : 1 date de fin à voir",
        ),
    ];
    for (setting, pointer, lines, subject) in languages {
        let host = watched(&entry("certificate/ca", in_days(FAR)))?;
        put(&host, "settings.yaml", format!("{}{setting}", with_ends(&path_of(&host, "ends"))))?;
        let mut counts = Vec::new();
        for (wall, now) in EIGHT_DAYS.iter().zip((BOOT..).step_by(DAY as usize)) {
            assert_eq!(run(&host, now, *wall)?, COMPLETE);
            assert_eq!(run(&host, now + TICK, *wall)?, COMPLETE);
            counts.push(sent(&host)?.len());
        }
        assert_eq!(counts, EIGHT_DAYS_COUNTS);
        assert_eq!(plain_bodies(&host)?, lines.map(|line| format!("{line}{pointer}")));
        assert!(sent(&host)?.iter().all(|message| field(message, "subject") == subject));
    }
    Ok(())
}


#[test]
fn a_step_is_reached_at_its_exact_second() -> TestResult {
    let end = in_days(MONTH);
    assert_eq!(days_left(end + 1, WALL_SECONDS), FAR);
    assert_eq!(days_left(end, WALL_SECONDS), MONTH);
    assert_eq!((days_left(1, 0), days_left(1, 1), days_left(1, WEEK)), (1, 0, 0));
    let steps: Vec<Option<u64>> = [0, 1, 1 + 1, WEEK, WEEK + 1, MONTH, FAR].iter().map(|days| step_of(*days)).collect();
    assert_eq!(steps, [Some(0), Some(1), Some(WEEK), Some(WEEK), Some(MONTH), Some(MONTH), None]);
    assert_eq!(
        (wall_seconds(TODAY()), wall_seconds(UNIX_EPOCH - Duration::from_secs(1))),
        (WALL_SECONDS, 0)
    );
    let host = watched(&entry("ca", end + 1))?;
    run(&host, BOOT, TODAY)?;
    assert!(sent(&host)?.is_empty());
    run(&host, BOOT + 1, after::<0, 1>)?;
    assert!(last_body(&host)?.starts_with("ca ends in 30 days"));
    Ok(())
}


#[test]
fn a_name_first_seen_at_five_days_is_told_once() -> TestResult {
    let host = watched(&entry("ca", in_days(NEAR)))?;
    run(&host, BOOT, TODAY)?;
    run(&host, BOOT + TICK, TODAY)?;
    run(&host, BOOT + DAY, after::<1, 0>)?;
    assert_eq!(plain_bodies(&host)?, [format!("ca ends in 5 days{WHAT_TO_DO}")]);
    assert_eq!(told_step(&host, "ca")?, Some(WEEK));
    Ok(())
}


#[test]
fn an_end_whose_message_was_refused_is_told_at_the_next_run() -> TestResult {
    let host = watched(&entry("ca", in_days(NEAR)))?;
    put(&host, "answer", "limited")?;
    let (code, log) = logged(Level::INFO, || run(&host, BOOT, TODAY))?;
    assert_eq!((code, told_step(&host, "ca")?), (NOT_SENT, None));
    assert!(log.contains(" WARN ") && log.contains(": ca ends in 5 days\n"), "{log}");
    put(&host, "answer", "ok")?;
    assert_eq!(run(&host, BOOT + TICK, TODAY)?, COMPLETE);
    assert_eq!(sent(&host)?.len(), 1 + 1);
    let during = field(sent(&host)?.last().ok_or("nothing sent")?, "state");
    assert!(during.contains(r#""told":null"#), "{during}");
    assert_eq!(told_step(&host, "ca")?, Some(WEEK));
    let (_, quiet) = logged(Level::INFO, || run(&host, BOOT + TICK + TICK, TODAY))?;
    assert_eq!((sent(&host)?.len(), quiet.as_str()), (1 + 1, ""));
    Ok(())
}


#[test]
fn a_renewed_end_is_told_again_a_year_later() -> TestResult {
    let host = watched(&entry("ca", in_days(NEAR)))?;
    run(&host, BOOT, TODAY)?;
    put(&host, "ends", entry("ca", in_days(YEAR_DAYS)))?;
    run(&host, BOOT + TICK, TODAY)?;
    assert_eq!((sent(&host)?.len(), told_step(&host, "ca")?), (1, None));
    run(&host, BOOT + DAY, after::<YEAR_LESS_FIVE, 0>)?;
    assert_eq!(sent(&host)?.len(), 1 + 1);
    assert!(last_body(&host)?.starts_with("ca ends in 5 days"));
    put(&host, "ends", "")?;
    run(&host, BOOT + DAY + TICK, after::<YEAR_LESS_FIVE, 0>)?;
    assert!(state(&host)?.ends.is_empty());
    assert!(!text_of(&host, "run/state.json")?.contains("\"ends\""));
    assert_eq!(record(&host, "(ends)")?.not_serving_since, None);
    Ok(())
}


#[test]
fn an_end_that_comes_sooner_keeps_its_step() -> TestResult {
    let host = watched(&entry("ca", in_days(NEAR)))?;
    run(&host, BOOT, TODAY)?;
    put(&host, "ends", entry("ca", in_days(NEAR) - 1))?;
    run(&host, BOOT + TICK, TODAY)?;
    assert_eq!(sent(&host)?.len(), 1);
    put(&host, "ends", entry("ca", in_days(1)))?;
    run(&host, BOOT + TICK + TICK, TODAY)?;
    assert!(last_body(&host)?.starts_with("ca ends tomorrow at the latest"));
    Ok(())
}


#[test]
fn two_names_are_two_lines_of_one_message_the_soonest_first() -> TestResult {
    let host = watched(&format!(
        "{}{}",
        entry("agent/lab/pc01", in_days(NEAR)),
        entry("command-key/k1", in_days(1))
    ))?;
    run(&host, BOOT, TODAY)?;
    run(&host, BOOT + TICK, TODAY)?;
    let lines = "command-key/k1 ends tomorrow at the latest\nagent/lab/pc01 ends in 5 days";
    assert_eq!(plain_bodies(&host)?, [format!("{lines}{WHAT_TO_DO}")]);
    let subject = field(sent(&host)?.first().ok_or("nothing sent")?, "subject");
    assert_eq!(subject, "Ostyr: 2 end dates to look at");
    Ok(())
}


#[test]
fn the_names_cut_from_a_long_message_are_told_by_the_next_ones() -> TestResult {
    let names: Vec<String> = (0..MANY).map(|number| format!("certificate/{number:0>20}")).collect();
    let text: String = names.iter().map(|name| entry(name, in_days(NEAR))).collect();
    let host = watched(&text)?;
    run(&host, BOOT, TODAY)?;
    let first = plain_bodies(&host)?.pop().ok_or("nothing sent")?;
    let shown = first.matches("ends in 5 days").count();
    assert!(shown > 1 && shown < MANY, "{first}");
    assert!(first.ends_with(&format!("\nand {} more{WHAT_TO_DO}", MANY - shown)), "{first}");
    assert!(first.chars().count() <= BODY_CHARS);
    let marked = state(&host)?.ends.values().filter(|kept| kept.told.is_some()).count();
    assert_eq!(marked, shown);
    for now in (BOOT + TICK..).step_by(TICK as usize).take(NEAR as usize) {
        run(&host, now, TODAY)?;
    }
    let all = plain_bodies(&host)?.join("\n");
    assert!(names.iter().all(|name| all.matches(name.as_str()).count() == 1), "{all}");
    assert!(plain_bodies(&host)?.last().is_some_and(|last| !last.contains(" more")));
    Ok(())
}


/// The reasons of each refused line are its own: every other line of the file is good.
#[test]
fn a_bad_line_is_refused_alone_and_the_file_is_told() -> TestResult {
    let near = in_days(NEAR);
    let bad = [
        "nospace\n".to_string(),
        entry("Capital", near),
        entry(&"n".repeat(LONGEST + 1), near),
        entry("zero", 0),
        entry("past", LAST_SECOND + 1),
        entry("ca", near),
        entry("new\nline", near),
        entry("-dash", near),
        entry(".dot", near),
        entry("two words", near),
        format!("two  {near}\n"),
        format!("plus +{near}\n"),
        "nothing \n".to_string(),
        format!(" {near}\n"),
        entry("unreadable/", near),
        entry("<@everyone>", near),
        entry("[x](https://e.example)", near),
        entry("caf\u{e9}", near),
        entry("return", near).replace('\n', "\r\n"),
        "\n".to_string(),
        "huge 99999999999999999999999\n".to_string(),
    ];
    for text in bad {
        let host = watched(&format!("{}{text}{}", entry("ca", near), entry("zz", near)))?;
        until_unread(&host)?;
        let all = plain_bodies(&host)?;
        let first = all.first().ok_or("nothing sent")?;
        assert!(
            first.contains("ca ends in 5 days") && first.contains("zz ends in 5 days"),
            "{text}{first}"
        );
        assert_eq!(all.last().map(String::as_str), Some(UNREAD), "{text}");
        assert!(
            state(&host)?.ends.keys().all(|name| ["ca", "zz", "line"].contains(&name.as_str())),
            "{text}"
        );
    }
    let bytes = [entry("ca", near).as_bytes(), b"\xff\xfe 5\n", entry("zz", near).as_bytes()].concat();
    let host = watched("")?;
    put(&host, "ends", bytes)?;
    let (_, log) = logged(Level::INFO, || until_unread(&host).map(|()| COMPLETE))?;
    assert_eq!((sent(&host)?.len(), plain_bodies(&host)?.pop().as_deref()), (1 + 1, Some(UNREAD)));
    let journal = format!(
        "(ends): the end dates or some of them cannot be read for 35 min, {}: 1 of its lines cannot be used\n",
        path_of(&host, "ends")
    );
    assert!(log.ends_with(&journal), "{log}");
    Ok(())
}


#[test]
fn the_longest_name_and_the_last_second_are_good() -> TestResult {
    let long = "n".repeat(LONGEST);
    let good = [(long.as_str(), LAST_SECOND), ("0a.b_c-d/e", 1), ("a", LAST_SECOND - 1)];
    for (name, end) in good {
        assert_eq!(parse_end(entry(name, end).as_bytes()), Some((name.to_string(), end)));
    }
    assert_eq!(parse_end(b"cut 17"), None);
    let host = watched(&entry(&long, in_days(NEAR)))?;
    until_unread(&host)?;
    assert_eq!(plain_bodies(&host)?, [format!("{long} ends in 5 days{WHAT_TO_DO}")]);
    Ok(())
}


#[test]
fn a_name_written_twice_has_its_soonest_end() -> TestResult {
    let (soon, late) = (entry("ca", in_days(NEAR)), entry("ca", in_days(MONTH)));
    for text in [format!("{soon}{late}"), format!("{late}{soon}")] {
        let host = watched(&text)?;
        run(&host, BOOT, TODAY)?;
        assert!(last_body(&host)?.starts_with("ca ends in 5 days"), "{text}");
    }
    Ok(())
}


#[test]
fn an_empty_file_is_a_good_file_and_so_are_64_lines() -> TestResult {
    let full = |count: usize| -> String { (0..count).map(|number| entry(&format!("n{number:0>139}"), in_days(FAR + 1))).collect() };
    for (text, count) in [(String::new(), 0), (full(MOST_LINES), MOST_LINES)] {
        let host = watched(&text)?;
        until_unread(&host)?;
        assert!(sent(&host)?.is_empty());
        assert_eq!(state(&host)?.ends.len(), count);
    }
    let host = watched(&format!("{}{}", full(MOST_LINES), entry("last", in_days(1))))?;
    until_unread(&host)?;
    assert_eq!(plain_bodies(&host)?, [UNREAD]);
    assert_eq!(state(&host)?.ends.len(), MOST_LINES);
    Ok(())
}


/// The one message at 35 minutes, and the reason in the journal.
fn assert_unread(host: &Host, reason: &str) -> TestResult {
    let (_, log) = logged(Level::INFO, || until_unread(host).map(|()| COMPLETE))?;
    assert_eq!(plain_bodies(host)?, [UNREAD], "{reason}");
    assert!(log.ends_with(&format!("{}: {reason}\n", path_of(host, "ends"))), "{log}");
    assert!(state(host)?.ends.is_empty());
    Ok(())
}


#[test]
fn a_file_that_cannot_be_trusted_is_told_and_never_blocks() -> TestResult {
    let good = entry("ca", in_days(NEAR));
    let absent = watched("")?;
    fs::remove_file(at(&absent, "ends"))?;
    assert_unread(&absent, "cannot be read (entity not found)")?;

    let linked = watched("")?;
    fs::remove_file(at(&linked, "ends"))?;
    put(&linked, "real", &good)?;
    symlink(at(&linked, "real"), at(&linked, "ends"))?;
    assert_unread(&linked, "cannot be read (filesystem loop or indirection limit (e.g. symlink loop))")?;

    let pipe = watched("")?;
    fs::remove_file(at(&pipe, "ends"))?;
    mkfifoat(CWD, at(&pipe, "ends"), Mode::from_raw_mode(PIPE_BITS))?;
    assert_unread(&pipe, "not a regular file")?;

    let directory = watched("")?;
    fs::remove_file(at(&directory, "ends"))?;
    fs::create_dir(at(&directory, "ends"))?;
    assert_unread(&directory, "not a regular file")?;

    let long = |size: usize| format!("{good}{}\n", "x".repeat(size - good.len() - 1));
    let over = watched(&long(MOST_BYTES + 1))?;
    assert_unread(&over, "longer than 16384 bytes")?;
    let most = watched(&long(MOST_BYTES))?;
    run(&most, BOOT, TODAY)?;
    assert!(last_body(&most)?.starts_with("ca ends in 5 days"));
    Ok(())
}


#[test]
fn a_file_of_another_user_is_not_trusted() -> TestResult {
    assert_eq!(judge_ends_file(true, SOMEBODY, 0), Err(FileFault::Owner));
    assert_eq!(judge_ends_file(true, 0, SOMEBODY), Ok(()));
    assert_eq!(judge_ends_file(true, SOMEBODY, SOMEBODY), Ok(()));
    assert_eq!(judge_ends_file(false, 0, 0), Err(FileFault::NotRegular));
    if rustix::process::geteuid().is_root() {
        let host = watched(&entry("ca", in_days(NEAR)))?;
        fs::set_permissions(at(&host, "ends"), PermissionsExt::from_mode(OPEN_BITS))?;
        chown(at(&host, "ends"), Some(Uid::from_raw(NOBODY)), None)?;
        assert_unread(&host, "not owned by root")?;
    }
    Ok(())
}


#[test]
fn the_ends_are_told_without_docker_and_with_a_refused_settings_file() -> TestResult {
    let host = watched("")?;
    run(&host, BOOT, TODAY)?;
    put(&host, "ends", entry("ca", in_days(NEAR)))?;
    put(&host, "mode", "down")?;
    put(&host, "settings.yaml", "expected: [\n")?;
    run(&host, BOOT + TICK, TODAY)?;
    assert_eq!(plain_bodies(&host)?, [format!("ca ends in 5 days{WHAT_TO_DO}")]);
    Ok(())
}


#[test]
fn an_unreadable_source_is_told_once_whatever_its_date() -> TestResult {
    let host = watched("")?;
    let days = (0..MONTH).map(|day| (day, in_days(day)));
    for (day, present) in days {
        put(&host, "ends", entry("unreadable/zitadel", present))?;
        run(&host, BOOT + day * DAY, TODAY)?;
    }
    assert_eq!(plain_bodies(&host)?, [format!("zitadel: its end date cannot be read{WHAT_TO_DO}")]);
    put(&host, "ends", "")?;
    run(&host, BOOT + MONTH * DAY, TODAY)?;
    put(&host, "ends", entry("unreadable/zitadel", in_days(MONTH)))?;
    put(&host, "settings.yaml", format!("{}language: fr\n", with_ends(&path_of(&host, "ends"))))?;
    let (_, log) = logged(Level::INFO, || run(&host, BOOT + MONTH * DAY + TICK, TODAY))?;
    assert!(log.ends_with(": zitadel: its end date cannot be read\n"), "{log}");
    assert_eq!(
        plain_bodies(&host)?.pop(),
        Some(format!("zitadel : sa date de fin est illisible{WHAT_TO_DO_FR}"))
    );
    Ok(())
}


#[test]
fn the_entry_beyond_the_limit_has_words_of_its_own() -> TestResult {
    let host = watched(&entry("others", in_days(NEAR)))?;
    run(&host, BOOT, TODAY)?;
    put(&host, "settings.yaml", format!("{}language: fr\n", with_ends(&path_of(&host, "ends"))))?;
    run(&host, BOOT + NEAR * DAY, after::<NEAR, 0>)?;
    let expected = [
        format!("The first of the others ends in 5 days{WHAT_TO_DO}"),
        format!("Le premier des autres a expiré{WHAT_TO_DO_FR}"),
    ];
    assert_eq!(plain_bodies(&host)?, expected);
    Ok(())
}


#[test]
fn an_unread_file_keeps_every_record_and_tells_nothing_twice() -> TestResult {
    let good = format!("{}{}", entry("ca", in_days(NEAR)), entry("web", in_days(NEAR)));
    let host = watched(&good)?;
    run(&host, BOOT, TODAY)?;
    let kept = state(&host)?.ends;
    fs::remove_file(at(&host, "ends"))?;
    run(&host, BOOT + TICK, TODAY)?;
    assert_eq!(state(&host)?.ends, kept);
    put(&host, "ends", good.replace("web ", "Web "))?;
    run(&host, BOOT + TICK + TICK, TODAY)?;
    assert_eq!(state(&host)?.ends, kept);
    put(&host, "ends", &good)?;
    run(&host, BOOT + TICK + TICK + TICK, TODAY)?;
    assert_eq!((sent(&host)?.len(), state(&host)?.ends), (1, kept));
    Ok(())
}


#[test]
fn a_file_with_a_bad_line_and_ever_new_names_never_fills_the_state() -> TestResult {
    let host = watched("")?;
    for round in 0..MOST_LINES {
        let text: String = (0..NEAR).map(|number| entry(&format!("r{round}-{number}"), in_days(FAR + 1))).collect();
        put(&host, "ends", format!("{text}bad\n"))?;
        run(&host, BOOT + round as u64, TODAY)?;
        assert!(state(&host)?.ends.contains_key(&format!("r{round}-0")));
    }
    assert_eq!(state(&host)?.ends.len(), MOST_LINES);
    Ok(())
}


#[test]
fn a_state_with_more_than_64_ends_is_refused() -> TestResult {
    let host = watched("")?;
    let path = at(&host, "run/state.json");
    let mut full = state(&host)?;
    full.ends = (0..MOST_LINES)
        .map(|number| (format!("n{number}"), EndRecord { end: 1, told: None }))
        .collect();
    store_state(&path, &full)?;
    assert_eq!(load_state(&path)?, full);
    full.ends.insert("one-more".to_string(), EndRecord { end: 1, told: None });
    store_state(&path, &full)?;
    let refused = load_state(&path).err().ok_or("the state was read")?;
    assert_eq!(refused.to_string(), "more than 64 end dates");
    Ok(())
}


#[test]
fn a_readable_file_after_an_unread_one_is_told_once() -> TestResult {
    let host = watched("bad\n")?;
    until_unread(&host)?;
    put(&host, "ends", "")?;
    let good = BOOT + NOT_SERVING_AFTER + TICK;
    run(&host, good, TODAY)?;
    run(&host, good + SETTLED_AFTER, TODAY)?;
    run(&host, good + SETTLED_AFTER + TICK, TODAY)?;
    assert_eq!(plain_bodies(&host)?, [UNREAD, "Every end date can be read again"]);
    let french = watched("bad\n")?;
    put(
        &french,
        "settings.yaml",
        format!("{}language: fr\n", with_ends(&path_of(&french, "ends"))),
    )?;
    until_unread(&french)?;
    put(&french, "ends", "")?;
    run(&french, good, TODAY)?;
    run(&french, good + SETTLED_AFTER, TODAY)?;
    let words = [
        "Des dates de fin de certificats et de clés sont illisibles depuis 35 min",
        "Toutes les dates de fin peuvent de nouveau être lues",
    ];
    assert_eq!(plain_bodies(&french)?, words);
    Ok(())
}


#[test]
fn an_end_never_takes_the_room_of_a_service() -> TestResult {
    let services: Vec<String> = (0..MANY)
        .map(|number| line(number, "running starting", 0, &format!("service-{number:0>30}")))
        .collect();
    let bodies_of = |text: &str| -> Result<(Host, String), Box<dyn Error>> {
        let host = watched("")?;
        containers(&host, &services)?;
        run(&host, BOOT, TODAY)?;
        put(&host, "ends", text)?;
        run(&host, BOOT + NOT_SERVING_AFTER, TODAY)?;
        let body = plain_bodies(&host)?.pop().ok_or("nothing sent")?;
        Ok((host, body))
    };
    let (_, without) = bodies_of("")?;
    let (host, with) = bodies_of(&entry("ca", in_days(NEAR)))?;
    let shown = |body: &str| body.matches("keeps restarting").count();
    assert!(shown(&without) > 1 && shown(&with) == shown(&without), "{with}");
    assert!(!with.contains("ends in") && !with.contains("What to do"), "{with}");
    let subject = field(sent(&host)?.last().ok_or("nothing sent")?, "subject");
    assert_eq!(subject, "Ostyr: 40 services do not work, 1 end date to look at");
    assert_eq!(told_step(&host, "ca")?, None);
    run(&host, BOOT + NOT_SERVING_AFTER + TICK, TODAY)?;
    assert_eq!(plain_bodies(&host)?.pop(), Some(format!("ca ends in 5 days{WHAT_TO_DO}")));
    Ok(())
}


#[test]
fn an_end_beside_one_failed_service_has_its_line_and_the_way_to_the_readme() -> TestResult {
    let host = watched("")?;
    containers(&host, &[line(1, "running starting", 0, "web")])?;
    run(&host, BOOT, TODAY)?;
    put(&host, "ends", entry("ca", in_days(NEAR)))?;
    run(&host, BOOT + NOT_SERVING_AFTER, TODAY)?;
    let body = plain_bodies(&host)?.pop().ok_or("nothing sent")?;
    assert!(
        body.starts_with(&format!(
            "Ostyr's pages (web): keeps restarting for 35 min\nca ends in 5 days{WHAT_TO_DO}\nRestart nothing"
        )),
        "{body}"
    );
    assert_eq!(told_step(&host, "ca")?, Some(WEEK));
    Ok(())
}


#[test]
fn a_clock_set_back_a_year_tells_nothing_twice() -> TestResult {
    let host = watched(&entry("ca", in_days(NEAR)))?;
    run(&host, BOOT, TODAY)?;
    run(&host, BOOT + TICK, a_year_ago)?;
    run(&host, BOOT + TICK + TICK, TODAY)?;
    assert_eq!(sent(&host)?.len(), 1);
    run(&host, BOOT + DAY, after::<EVE, 0>)?;
    assert_eq!(sent(&host)?.len(), 1 + 1);
    assert!(last_body(&host)?.starts_with("ca ends tomorrow at the latest"));
    Ok(())
}


/// The named residual: after a clock that was a year ahead, only a renewal tells this name again.
#[test]
fn a_clock_a_year_ahead_tells_every_end_as_passed_once() -> TestResult {
    let host = watched(&entry("ca", in_days(NEAR)))?;
    run(&host, BOOT, after::<YEAR_DAYS, 0>)?;
    run(&host, BOOT + TICK, TODAY)?;
    run(&host, BOOT + DAY, after::<NEAR, 0>)?;
    assert_eq!(plain_bodies(&host)?, [format!("ca has ended{WHAT_TO_DO}")]);
    Ok(())
}


#[test]
fn without_the_setting_nothing_is_read_and_the_state_is_the_one_of_before() -> TestResult {
    let host = watched(&entry("ca", in_days(NEAR)))?;
    run(&host, BOOT, TODAY)?;
    assert!(state(&host)?.records.contains_key("(ends)"));
    put(&host, "settings.yaml", SETTINGS)?;
    let (_, log) = logged(Level::INFO, || run(&host, BOOT + TICK, TODAY))?;
    assert!(log.contains("settings accepted, changed: ends_file\n"), "{log}");
    let text = text_of(&host, "run/state.json")?;
    assert!(!text.contains("ends") && text.contains(r#""files":[]},"started_sent""#), "{text}");
    put(&host, "settings.yaml", with_ends("/absent"))?;
    run(&host, BOOT + TICK + TICK, TODAY)?;
    let after = text_of(&host, "run/state.json")?;
    assert!(
        after.contains(r#""accepted":{"expected":["#) && after.contains(r#""files":[],"ends_file":"/absent"}"#),
        "{after}"
    );
    Ok(())
}


#[test]
fn the_path_of_the_ends_has_the_grammar_of_a_watched_file() -> TestResult {
    let host = watched("")?;
    let long = |bytes: usize| format!("/{}", "a".repeat(bytes - 1));
    for path in ["/var/lib/ostyr-ends/ends", &long(MAX_FILE_PATH)] {
        assert!(is_accepted(&host, with_ends(path).as_bytes())?, "{path}");
    }
    let bad = [
        "",
        "ends",
        "/",
        "/a/",
        "/a//b",
        "/a/../b",
        "/a/./b",
        "/a b",
        "/\u{e9}",
        &long(MAX_FILE_PATH + 1),
    ];
    for path in bad {
        let (_, log) = logged(Level::INFO, || Ok(u8::from(is_accepted(&host, with_ends(path).as_bytes())?)))?;
        assert!(log.contains("the settings file is refused") && log.contains("ends_file"), "{path}: {log}");
        assert_eq!(state(&host)?.accepted, None);
    }
    assert!(Path::new(&path_of(&host, "ends")).exists());
    Ok(())
}
