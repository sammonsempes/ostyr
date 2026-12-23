use crate::kea::private_directory;
use crate::logging::captured;
use crate::types::TestResult;
use ndr::error::NdrError;
use ndr::follow::{follower_on, load_state, store_state};
use ndr::model::Cursor;
use rustix::fs::{mknodat, FileType, Mode, CWD};
use serde_json::{json, Value};
use site_collector::canary::{absorb_line, canary_round, canary_step, finish, note_cursor, totals_summary, CURSOR_NAME};
use site_collector::canary_line::{hit_event_line, parse_canary_line};
use site_collector::canary_model::{
    CanaryCounts, CanaryIo, CanaryLine, CanaryRuntime, CanarySettings, LogFault, CANARY_DEDUPE_MS, CANARY_LINES_PER_TICK,
    CANARY_MAX_EVENTS_PER_WINDOW, CANARY_MAX_LINE_BYTES, CANARY_MAX_SOURCES, CANARY_SUMMARY_MS, MAX_TICKS_PER_ROUND,
};
use site_collector::kea::append_lines;
use site_collector::kea_model::MAX_OUTBOX_BYTES;
use site_collector::serve_canary::open_runtime;
use site_collector::types::DirHandle;
use std::cell::Cell;
use std::error::Error;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::net::Ipv4Addr;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tempfile::{tempdir, TempDir};
use time::OffsetDateTime;


const MIXED: &str = include_str!("../fixtures/opencanary/mixed.log");


const REDIS_SECRETS: &str = include_str!("../fixtures/opencanary/redis_secrets.log");


const ADDRESS: &str = "10.0.0.5";


const NOW_SECONDS: i64 = 1_800_000_000;


const YEAR_BEFORE_ZERO_SECONDS: i64 = -62_167_219_201;


const DEFAULT_INTERVAL: u64 = 5;


const START_MS: u64 = 1_000;


const SSH_BARE: u32 = 4_000;


const SSH_LOGIN: u32 = 4_002;


const SNMP: u32 = 13_001;


const SSH_PORT: u16 = 22;


const PEER_PORT: u16 = 40_000;


const BOOT: u32 = 1_001;


const TWO: usize = 2;


const THREE: usize = 3;


const HUNDRED: usize = 100;


const FLOOD: usize = 100_000;


const MANY_PEERS: usize = 5_000;


const FIRST_PEER: u32 = 0x0a01_0000;


const TEN_MIB: u64 = 10_485_760;


const PRIVATE_FILE: u32 = 0o600;


pub struct CanaryLab {
    pub root: TempDir,
    pub log: PathBuf,
}


pub fn canary_lab() -> Result<CanaryLab, Box<dyn Error>> {
    let root = tempdir()?;
    ["outbox", "state", "log"]
        .iter()
        .try_for_each(|name| private_directory(&root.path().join(name)))?;
    let log = root.path().join("log/opencanary.log");
    Ok(CanaryLab { root, log })
}


pub fn canary_settings(lab: &CanaryLab) -> CanarySettings {
    let path = |name: &str| lab.root.path().join(name).display().to_string();
    CanarySettings {
        tenant: "acme".to_owned(),
        address: ADDRESS.to_owned(),
        log_file: lab.log.display().to_string(),
        agent_spool_file: path("outbox/events"),
        audit_file: path("audit.log"),
        state_dir: path("state"),
        interval_seconds: DEFAULT_INTERVAL,
    }
}


pub fn outbox(lab: &CanaryLab) -> Result<Vec<String>, Box<dyn Error>> {
    let file = lab.root.path().join("outbox/events");
    let text = if file.exists() { fs::read_to_string(file)? } else { String::new() };
    Ok(text.lines().map(str::to_owned).collect())
}


pub fn wall() -> OffsetDateTime {
    OffsetDateTime::UNIX_EPOCH + time::Duration::seconds(NOW_SECONDS)
}


fn wall_before_year_zero() -> OffsetDateTime {
    OffsetDateTime::UNIX_EPOCH + time::Duration::seconds(YEAR_BEFORE_ZERO_SECONDS)
}


fn log_line(peer: &str, logtype: u32, logdata: &Value) -> String {
    json!({"dst_host": "172.17.0.2", "dst_port": SSH_PORT, "logdata": logdata, "logtype": logtype, "node_id": "n", "src_host": peer, "src_port": PEER_PORT})
        .to_string()
}


pub fn login(peer: &str) -> String {
    log_line(peer, SSH_LOGIN, &json!({"USERNAME": "root", "PASSWORD": "hunter2"}))
}


fn bare(peer: &str) -> String {
    log_line(peer, SSH_BARE, &json!({}))
}


fn peer_name(index: usize) -> Result<String, Box<dyn Error>> {
    Ok(Ipv4Addr::from(FIRST_PEER + u32::try_from(index)?).to_string())
}


pub fn write_log(path: &Path, lines: &[String]) -> io::Result<()> {
    let mut file = OpenOptions::new().append(true).create(true).open(path)?;
    lines.iter().try_for_each(|line| writeln!(file, "{line}"))
}


fn rotate(log: &Path) -> io::Result<()> {
    let name = |index: usize| PathBuf::from(format!("{}.{index}", log.display()));
    (1..=TWO)
        .rev()
        .filter(|index| name(*index).exists())
        .try_for_each(|index| fs::rename(name(index), name(index + 1)))?;
    fs::rename(log, name(1))
}


fn event_of(line: &str, repeats: u64) -> Result<String, Box<dyn Error>> {
    match parse_canary_line(line)? {
        CanaryLine::Hit(record) => Ok(hit_event_line(&record, ADDRESS.parse()?, repeats, wall())?),
        CanaryLine::NotAHit => Err("not a hit".into()),
    }
}


fn labels(line: &str) -> Result<Value, Box<dyn Error>> {
    let event = serde_json::from_str::<Value>(line)?;
    Ok(event.get("labels").ok_or("no labels")?.clone())
}


fn io_at<'a>(monotonic: &'a dyn Fn() -> u64) -> CanaryIo<'a> {
    CanaryIo {
        append: append_lines,
        store_cursor: store_state,
        monotonic,
        wall: &wall,
    }
}


fn stored_cursor(runtime: &CanaryRuntime) -> Result<Option<Cursor>, NdrError> {
    load_state(&runtime.state_dir, CURSOR_NAME)
}


#[test]
fn the_real_log_gives_its_first_line_of_each_key_in_order_until_the_window_is_full() -> TestResult {
    let lab = canary_lab()?;
    fs::write(&lab.log, MIXED)?;
    let mut runtime = open_runtime(&canary_settings(&lab))?;
    assert_eq!(canary_round(&mut runtime, &io_at(&|| START_MS)), None);
    let hits = MIXED.lines().filter(|line| event_of(line, 0).is_ok()).collect::<Vec<_>>();
    let first_bare = hits.first().ok_or("no hit")?;
    let events = outbox(&lab)?;
    assert_eq!(events.first(), Some(&event_of(first_bare, 0)?));
    let keys = events
        .iter()
        .map(|line| {
            let label = labels(line)?;
            let secret = label.get("canary_username").is_some() || label.get("canary_credential").is_some();
            Ok((label.get("canary_service") == Some(&json!("snmp")), secret))
        })
        .collect::<Result<Vec<_>, Box<dyn Error>>>()?;
    let distinct = keys.iter().collect::<std::collections::BTreeSet<_>>();
    assert_eq!(distinct.len(), keys.len(), "{events:?}");
    let folded = runtime.window.counts.suppressed;
    assert_eq!(usize::try_from(folded)? + events.len(), hits.len());
    assert_eq!(usize::try_from(runtime.totals.ignored)? + hits.len(), MIXED.lines().count());
    Ok(())
}


#[test]
fn a_redis_hello_with_a_password_is_not_hidden_by_a_bare_connection() -> TestResult {
    let lab = canary_lab()?;
    let hello = REDIS_SECRETS.lines().next().ok_or("no line")?.to_owned();
    write_log(&lab.log, &[bare("10.99.0.2"), hello.clone()])?;
    let mut runtime = open_runtime(&canary_settings(&lab))?;
    canary_round(&mut runtime, &io_at(&|| START_MS));
    assert_eq!(outbox(&lab)?, vec![event_of(&bare("10.99.0.2"), 0)?, event_of(&hello, 0)?]);
    Ok(())
}


#[test]
fn a_rename_rotation_delivers_every_line_once_and_misses_nothing() -> TestResult {
    let lab = canary_lab()?;
    let now = Cell::new(START_MS);
    let clock = || now.get();
    let io = io_at(&clock);
    write_log(&lab.log, &[login("10.0.0.1")])?;
    let mut runtime = open_runtime(&canary_settings(&lab))?;
    canary_round(&mut runtime, &io);
    write_log(&lab.log, &[login("10.0.0.2")])?;
    rotate(&lab.log)?;
    write_log(&lab.log, &[login("10.0.0.3")])?;
    canary_round(&mut runtime, &io);
    write_log(&lab.log, &[login("10.0.0.4")])?;
    canary_round(&mut runtime, &io);
    let expected = ["10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4"]
        .map(|peer| event_of(&login(peer), 0))
        .into_iter()
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(outbox(&lab)?, expected);
    assert_eq!(runtime.window.counts, CanaryCounts::default());
    Ok(())
}


#[test]
fn a_file_that_came_and_went_between_two_rounds_is_counted_as_missed() -> TestResult {
    let lab = canary_lab()?;
    let io = io_at(&|| START_MS);
    write_log(&lab.log, &[login("10.0.0.1")])?;
    let mut runtime = open_runtime(&canary_settings(&lab))?;
    canary_round(&mut runtime, &io);
    ["10.0.0.2", "10.0.0.3", "10.0.0.4"].iter().try_for_each(|peer| -> io::Result<()> {
        rotate(&lab.log)?;
        write_log(&lab.log, &[login(peer)])
    })?;
    canary_round(&mut runtime, &io);
    assert_eq!(outbox(&lab)?, vec![event_of(&login("10.0.0.1"), 0)?, event_of(&login("10.0.0.4"), 0)?]);
    assert_eq!(runtime.window.counts.missed, TWO as u64);
    Ok(())
}


#[test]
fn a_restart_goes_on_from_the_cursor_and_a_rotation_while_down_is_counted() -> TestResult {
    let lab = canary_lab()?;
    let io = io_at(&|| START_MS);
    let settings = canary_settings(&lab);
    write_log(&lab.log, &[login("10.0.0.1")])?;
    canary_round(&mut open_runtime(&settings)?, &io);
    write_log(&lab.log, &[login("10.0.0.2")])?;
    let mut again = open_runtime(&settings)?;
    canary_round(&mut again, &io);
    assert_eq!(again.window.counts, CanaryCounts::default());
    assert_eq!(outbox(&lab)?.len(), TWO);
    drop(again);
    rotate(&lab.log)?;
    write_log(&lab.log, &[login("10.0.0.3")])?;
    let mut rotated = open_runtime(&settings)?;
    canary_round(&mut rotated, &io);
    assert_eq!(rotated.window.counts.missed, 1);
    assert_eq!(outbox(&lab)?.last(), Some(&event_of(&login("10.0.0.3"), 0)?));
    assert_eq!(outbox(&lab)?.len(), THREE);
    Ok(())
}


#[test]
fn a_truncated_log_is_read_from_its_start_and_counted() -> TestResult {
    let lab = canary_lab()?;
    let io = io_at(&|| START_MS);
    write_log(&lab.log, &[login("10.0.0.1"), login("10.0.0.2")])?;
    let mut runtime = open_runtime(&canary_settings(&lab))?;
    canary_round(&mut runtime, &io);
    File::options().write(true).open(&lab.log)?.set_len(0)?;
    write_log(&lab.log, &[login("10.0.0.3")])?;
    canary_round(&mut runtime, &io);
    assert_eq!(runtime.window.counts.missed, 1);
    assert_eq!(outbox(&lab)?.last(), Some(&event_of(&login("10.0.0.3"), 0)?));
    Ok(())
}


fn assert_refused_then_read(plant: impl Fn(&CanaryLab) -> TestResult) -> TestResult {
    let lab = canary_lab()?;
    let io = io_at(&|| START_MS);
    plant(&lab)?;
    let mut runtime = open_runtime(&canary_settings(&lab))?;
    let (_, log) = captured(|| (0..THREE).for_each(|_| assert_eq!(canary_round(&mut runtime, &io), None)));
    assert_eq!(runtime.fault, Some(LogFault::Refused));
    assert_eq!(runtime.window.counts.missed, THREE as u64);
    assert_eq!(
        log.matches("the canary log is not a regular file with one name and is refused").count(),
        1,
        "{log}"
    );
    assert!(outbox(&lab)?.is_empty());
    fs::remove_file(&lab.log)?;
    write_log(&lab.log, &[login("10.0.0.1")])?;
    let (_, resumed) = captured(|| canary_round(&mut runtime, &io));
    assert_eq!(resumed.matches("the canary log is read again").count(), 1, "{resumed}");
    assert_eq!((runtime.fault, outbox(&lab)?.len()), (None, 1));
    Ok(())
}


#[test]
fn a_symlink_a_fifo_or_a_hard_link_at_the_log_path_is_refused_and_tried_again() -> TestResult {
    let secret = |lab: &CanaryLab| -> Result<PathBuf, Box<dyn Error>> {
        let target = lab.root.path().join("secret");
        write_log(&target, &[login("10.9.9.9")])?;
        Ok(target)
    };
    assert_refused_then_read(|lab| Ok(symlink(secret(lab)?, &lab.log)?))?;
    assert_refused_then_read(|lab| Ok(fs::hard_link(secret(lab)?, &lab.log)?))?;
    assert_refused_then_read(|lab| Ok(mknodat(CWD, &lab.log, FileType::Fifo, Mode::from_raw_mode(PRIVATE_FILE), 0)?))
}


#[test]
fn a_log_that_does_not_exist_yet_is_waited_for_without_an_alert() -> TestResult {
    let lab = canary_lab()?;
    let io = io_at(&|| START_MS);
    let mut runtime = open_runtime(&canary_settings(&lab))?;
    let (_, log) = captured(|| (0..THREE).for_each(|_| assert_eq!(canary_round(&mut runtime, &io), None)));
    assert_eq!(log.matches("the canary log does not exist yet").count(), 1, "{log}");
    assert_eq!((runtime.fault, runtime.window.counts), (Some(LogFault::Absent), CanaryCounts::default()));
    write_log(&lab.log, &[login("10.0.0.1")])?;
    canary_round(&mut runtime, &io);
    assert_eq!(outbox(&lab)?.len(), 1);
    Ok(())
}


#[test]
fn a_log_that_cannot_be_read_is_counted_and_the_held_file_is_kept() -> TestResult {
    let lab = canary_lab()?;
    let io = io_at(&|| START_MS);
    let mut runtime = open_runtime(&canary_settings(&lab))?;
    let write_only = OpenOptions::new().write(true).create(true).truncate(true).open(&lab.log)?;
    writeln!(&write_only, "{}", login("10.0.0.1"))?;
    runtime.reader.follower = Some(follower_on(Arc::new(write_only))?);
    let (_, log) = captured(|| canary_round(&mut runtime, &io));
    assert_eq!(log.matches("the canary log cannot be read").count(), 1, "{log}");
    assert_eq!((runtime.fault, runtime.window.counts.missed), (Some(LogFault::Unreadable), 1));
    assert!(runtime.reader.follower.is_some());
    Ok(())
}


#[test]
fn a_line_over_the_limit_is_counted_and_the_next_one_is_read() -> TestResult {
    let lab = canary_lab()?;
    let io = io_at(&|| START_MS);
    let file = File::create(&lab.log)?;
    file.set_len(TEN_MIB)?;
    let mut runtime = open_runtime(&canary_settings(&lab))?;
    (0..THREE).for_each(|_| {
        canary_round(&mut runtime, &io);
        assert_eq!(runtime.window.counts.oversize, 1, "a line that never ends counts once per window");
    });
    write_log(&lab.log, &[String::new(), login("10.0.0.1")])?;
    canary_round(&mut runtime, &io);
    assert_eq!(runtime.window.counts.oversize, TWO as u64);
    assert_eq!(outbox(&lab)?, vec![event_of(&login("10.0.0.1"), 0)?]);
    let padding = CANARY_MAX_LINE_BYTES - login("10.0.0.2").len();
    write_log(
        &lab.log,
        &[
            format!("{}{}", login("10.0.0.2"), " ".repeat(padding)),
            format!("{}{}", login("10.0.0.3"), " ".repeat(padding + 1)),
        ],
    )?;
    canary_round(&mut runtime, &io);
    assert_eq!(outbox(&lab)?.last(), Some(&event_of(&login("10.0.0.2"), 0)?));
    assert_eq!(runtime.window.counts.oversize, THREE as u64);
    Ok(())
}


#[test]
fn a_line_is_read_only_once_its_newline_is_there() -> TestResult {
    let lab = canary_lab()?;
    let io = io_at(&|| START_MS);
    let line = login("10.0.0.1");
    let (start, end) = line.split_at_checked(TWO).ok_or("short")?;
    fs::write(&lab.log, start)?;
    let mut runtime = open_runtime(&canary_settings(&lab))?;
    canary_round(&mut runtime, &io);
    assert_eq!((outbox(&lab)?.len(), runtime.window.counts), (0, CanaryCounts::default()));
    write_log(&lab.log, &[end.to_owned()])?;
    canary_round(&mut runtime, &io);
    assert_eq!(outbox(&lab)?, vec![event_of(&line, 0)?]);
    Ok(())
}


#[test]
fn each_line_that_is_no_event_is_in_the_counter_that_says_why() -> TestResult {
    let lab = canary_lab()?;
    let io = io_at(&|| START_MS);
    let mut runtime = open_runtime(&canary_settings(&lab))?;
    let lines = [
        (login("10.0.0.1"), 1),
        (login("10.0.0.1"), TWO),
        (log_line("10.0.0.1", BOOT, &json!({})), THREE),
        ("garbage".to_owned(), 1),
        (" ".repeat(CANARY_MAX_LINE_BYTES + 1), 1),
    ];
    lines
        .iter()
        .for_each(|(line, times)| (0..*times).for_each(|_| absorb_line(&mut runtime, &io, line, START_MS)));
    let expected = CanaryCounts {
        suppressed: TWO as u64,
        skipped: 1,
        oversize: 1,
        capped: 0,
        missed: 0,
    };
    assert_eq!(
        (runtime.window.counts, runtime.totals.ignored, runtime.pending.len()),
        (expected, THREE as u64, 1)
    );
    Ok(())
}


#[test]
fn a_repeat_storm_is_one_event_a_window_and_the_next_carries_the_count() -> TestResult {
    let lab = canary_lab()?;
    let now = Cell::new(START_MS);
    let clock = || now.get();
    let io = io_at(&clock);
    write_log(&lab.log, &vec![login("10.0.0.1"); HUNDRED])?;
    let mut runtime = open_runtime(&canary_settings(&lab))?;
    canary_round(&mut runtime, &io);
    now.set(START_MS + CANARY_DEDUPE_MS - 1);
    write_log(&lab.log, &[login("10.0.0.1")])?;
    assert_eq!(canary_round(&mut runtime, &io), None);
    now.set(START_MS + CANARY_DEDUPE_MS);
    write_log(&lab.log, &[login("10.0.0.1")])?;
    let summary = canary_round(&mut runtime, &io).ok_or("no summary")?;
    assert_eq!(summary.suppressed, HUNDRED as u64);
    let events = outbox(&lab)?;
    assert_eq!(events.len(), THREE);
    assert_eq!(events.first(), Some(&event_of(&login("10.0.0.1"), 0)?));
    assert_eq!(events.get(1), Some(&event_of(&login("10.0.0.1"), HUNDRED as u64)?));
    Ok(())
}


#[test]
fn snmp_lines_of_many_addresses_are_one_event_a_window() -> TestResult {
    let lab = canary_lab()?;
    let io = io_at(&|| START_MS);
    let lines = (0..MANY_PEERS)
        .map(|index| {
            Ok(log_line(
                &peer_name(index)?,
                SNMP,
                &json!({"COMMUNITY_STRING": "public", "REQUESTS": ["1.3"]}),
            ))
        })
        .collect::<Result<Vec<_>, Box<dyn Error>>>()?;
    write_log(&lab.log, &lines)?;
    let mut runtime = open_runtime(&canary_settings(&lab))?;
    (0..TWO).for_each(|_| assert_eq!(canary_round(&mut runtime, &io), None));
    assert_eq!(outbox(&lab)?, vec![event_of(lines.first().ok_or("no line")?, 0)?]);
    assert_eq!(runtime.window.counts.suppressed, MANY_PEERS as u64 - 1);
    assert_eq!(runtime.window.counts.capped, 0);
    Ok(())
}


#[test]
fn a_hundred_peers_in_one_window_fill_it_and_the_rest_is_counted() -> TestResult {
    let lab = canary_lab()?;
    let io = io_at(&|| START_MS);
    let lines = (0..HUNDRED)
        .map(|index| Ok(login(&peer_name(index)?)))
        .collect::<Result<Vec<_>, Box<dyn Error>>>()?;
    write_log(&lab.log, &lines)?;
    let mut runtime = open_runtime(&canary_settings(&lab))?;
    canary_round(&mut runtime, &io);
    assert_eq!(outbox(&lab)?.len() as u64, CANARY_MAX_EVENTS_PER_WINDOW);
    assert_eq!(runtime.window.counts.capped + CANARY_MAX_EVENTS_PER_WINDOW, HUNDRED as u64);
    Ok(())
}


#[test]
fn a_flood_is_read_to_its_end_with_a_bounded_table_and_every_line_is_accounted_for() -> TestResult {
    let lab = canary_lab()?;
    let io = io_at(&|| START_MS);
    let lines = (0..FLOOD)
        .map(|index| {
            let peer = peer_name(index % HUNDRED)?;
            Ok(if (index / HUNDRED).is_multiple_of(TWO) {
                bare(&peer)
            } else {
                login(&peer)
            })
        })
        .collect::<Result<Vec<_>, Box<dyn Error>>>()?;
    write_log(&lab.log, &lines)?;
    let mut runtime = open_runtime(&canary_settings(&lab))?;
    canary_round(&mut runtime, &io);
    let first_round = (CANARY_LINES_PER_TICK * MAX_TICKS_PER_ROUND) as u64;
    let handled = |state: &CanaryRuntime| state.totals.appended + state.window.counts.suppressed + state.window.counts.capped;
    assert_eq!(handled(&runtime), first_round);
    let rounds = (FLOOD as u64).div_ceil(first_round);
    (1..rounds).for_each(|_| assert_eq!(canary_round(&mut runtime, &io), None));
    assert_eq!(handled(&runtime), FLOOD as u64);
    assert_eq!(runtime.totals.appended, CANARY_MAX_EVENTS_PER_WINDOW);
    assert!(runtime.table.keys.len() <= HUNDRED * TWO && runtime.table.keys.len() < CANARY_MAX_SOURCES);
    Ok(())
}


#[test]
fn idle_keys_leave_the_table_at_the_next_tick() -> TestResult {
    let lab = canary_lab()?;
    let now = Cell::new(START_MS);
    let clock = || now.get();
    write_log(&lab.log, &[login("10.0.0.1"), login("10.0.0.2")])?;
    let mut runtime = open_runtime(&canary_settings(&lab))?;
    canary_round(&mut runtime, &io_at(&clock));
    assert_eq!(runtime.table.keys.len(), TWO);
    now.set(START_MS + CANARY_DEDUPE_MS);
    canary_round(&mut runtime, &io_at(&clock));
    assert!(runtime.table.keys.is_empty());
    Ok(())
}


#[test]
fn a_summary_is_written_once_a_window_with_its_counters_and_never_when_all_are_zero() -> TestResult {
    let lab = canary_lab()?;
    let now = Cell::new(START_MS);
    let clock = || now.get();
    let io = io_at(&clock);
    write_log(&lab.log, &[login("10.0.0.1"), login("10.0.0.1"), "garbage".to_owned()])?;
    let mut runtime = open_runtime(&canary_settings(&lab))?;
    assert_eq!(canary_round(&mut runtime, &io), None);
    now.set(START_MS + CANARY_SUMMARY_MS - 1);
    assert_eq!(canary_round(&mut runtime, &io), None);
    now.set(START_MS + CANARY_SUMMARY_MS);
    let expected = CanaryCounts {
        suppressed: 1,
        skipped: 1,
        ..CanaryCounts::default()
    };
    assert_eq!(canary_round(&mut runtime, &io), Some(expected));
    assert_eq!(runtime.window.counts, CanaryCounts::default());
    assert_eq!(runtime.window.started_ms, Some(now.get()));
    let line = outbox(&lab)?.last().ok_or("no line")?.clone();
    assert_eq!(
        labels(&line)?,
        json!({"canary_capped": "0", "canary_missed": "0", "canary_oversize": "0", "canary_skipped": "1", "canary_suppressed": "1"})
    );
    let after_summary = outbox(&lab)?.len();
    now.set(now.get() + CANARY_SUMMARY_MS);
    assert_eq!(canary_round(&mut runtime, &io), None);
    assert_eq!(runtime.window.started_ms, Some(now.get()));
    assert_eq!(finish(&mut runtime, &io), None);
    assert_eq!(outbox(&lab)?.len(), after_summary);
    write_log(&lab.log, &["garbage".to_owned()])?;
    assert_eq!(canary_round(&mut runtime, &io), None);
    assert_eq!(finish(&mut runtime, &io).map(|counts| counts.skipped), Some(1));
    assert_eq!(outbox(&lab)?.len(), after_summary + 1);
    Ok(())
}


#[test]
fn a_full_outbox_pauses_the_reader_keeps_the_cursor_and_drops_nothing() -> TestResult {
    let lab = canary_lab()?;
    let now = Cell::new(START_MS);
    let clock = || now.get();
    let io = io_at(&clock);
    write_log(&lab.log, &[login("10.0.0.1"), login("10.0.0.1")])?;
    let mut runtime = open_runtime(&canary_settings(&lab))?;
    let sending = lab.root.path().join("outbox/events.sending");
    let line_bytes = event_of(&login("10.0.0.1"), 0)?.len() as u64 + 1;
    File::create(&sending)?.set_len(MAX_OUTBOX_BYTES - line_bytes + 1)?;
    let (_, log) = captured(|| (0..THREE).for_each(|_| assert_eq!(canary_round(&mut runtime, &io), None)));
    assert_eq!(log.matches("the outbox is full").count(), 1, "{log}");
    assert!(!log.contains("room again"), "{log}");
    assert_eq!((runtime.pending.len(), runtime.totals.outbox_pauses), (1, 1));
    assert_eq!(stored_cursor(&runtime)?, None);
    now.set(START_MS + CANARY_SUMMARY_MS);
    assert_eq!(canary_round(&mut runtime, &io), None, "no summary is queued behind a full outbox");
    write_log(&lab.log, &[login("10.0.0.2")])?;
    File::options().write(true).open(&sending)?.set_len(MAX_OUTBOX_BYTES - line_bytes)?;
    let (_, resumed) = captured(|| canary_step(&mut runtime, &io));
    assert_eq!(resumed.matches("the outbox has room again").count(), 1, "{resumed}");
    assert_eq!(outbox(&lab)?.len(), 1);
    fs::remove_file(&sending)?;
    canary_round(&mut runtime, &io);
    assert_eq!(outbox(&lab)?.get(1), Some(&event_of(&login("10.0.0.2"), 0)?));
    assert!(stored_cursor(&runtime)?.is_some());
    Ok(())
}


fn failing_append(_lines: &[String], _spool: &Path) -> io::Result<bool> {
    Err(io::Error::other("no space"))
}


#[test]
fn an_append_that_fails_leaves_the_cursor_and_is_tried_again() -> TestResult {
    let lab = canary_lab()?;
    let clock = || START_MS;
    write_log(&lab.log, &[login("10.0.0.1")])?;
    let mut runtime = open_runtime(&canary_settings(&lab))?;
    let broken = CanaryIo {
        append: failing_append,
        ..io_at(&clock)
    };
    canary_round(&mut runtime, &broken);
    assert_eq!(stored_cursor(&runtime)?, None);
    assert!(runtime.totals.append_failures > 0);
    canary_round(&mut runtime, &io_at(&clock));
    assert_eq!(outbox(&lab)?, vec![event_of(&login("10.0.0.1"), 0)?]);
    assert!(stored_cursor(&runtime)?.is_some());
    Ok(())
}


fn failing_store(_dir: &DirHandle, _temporary: &str, _name: &str, _cursor: &Cursor) -> Result<(), NdrError> {
    Err(NdrError::State(io::Error::other("no space")))
}


#[test]
fn a_cursor_that_cannot_be_stored_stops_the_reading_and_repeats_no_line() -> TestResult {
    let lab = canary_lab()?;
    let clock = || START_MS;
    write_log(&lab.log, &[login("10.0.0.1")])?;
    let mut runtime = open_runtime(&canary_settings(&lab))?;
    let broken = CanaryIo {
        store_cursor: failing_store,
        ..io_at(&clock)
    };
    canary_round(&mut runtime, &broken);
    write_log(&lab.log, &[login("10.0.0.2")])?;
    canary_round(&mut runtime, &broken);
    assert_eq!(outbox(&lab)?.len(), 1);
    assert!(runtime.totals.cursor_failures > 0);
    canary_round(&mut runtime, &io_at(&clock));
    assert_eq!(outbox(&lab)?.len(), TWO);
    let failures = runtime.totals.cursor_failures;
    note_cursor(&mut runtime, Err(io::ErrorKind::UnexpectedEof.into()));
    assert_eq!((runtime.awaiting.as_ref(), runtime.totals.cursor_failures), (None, failures + 1));
    Ok(())
}


fn recording_append(lines: &[String], spool: &Path) -> io::Result<bool> {
    let cursor = spool.with_file_name("cursor_at_append");
    let state = spool.with_file_name("state").join(CURSOR_NAME);
    let mut record = OpenOptions::new().append(true).create(true).open(&cursor)?;
    writeln!(
        record,
        "{} {}",
        lines.len(),
        fs::read_to_string(state).unwrap_or_else(|_| "none".to_owned())
    )?;
    append_lines(lines, spool)
}


#[test]
fn each_tick_is_appended_and_its_cursor_stored_before_the_next_is_read() -> TestResult {
    let lab = canary_lab()?;
    let clock = || START_MS;
    let state = lab.root.path().join("state");
    symlink(&state, lab.root.path().join("outbox/state"))?;
    let tick = |peer: &str| {
        let mut lines = vec!["{}".to_owned(); CANARY_LINES_PER_TICK - 1];
        lines.push(login(peer));
        lines
    };
    let (first, second) = (tick("10.0.0.1"), tick("10.0.0.2"));
    write_log(&lab.log, &first)?;
    let first_end = fs::metadata(&lab.log)?.len();
    write_log(&lab.log, &second)?;
    let mut runtime = open_runtime(&canary_settings(&lab))?;
    let recording = CanaryIo {
        append: recording_append,
        ..io_at(&clock)
    };
    canary_round(&mut runtime, &recording);
    let appends = fs::read_to_string(lab.root.path().join("outbox/cursor_at_append"))?;
    let seen = appends.lines().collect::<Vec<_>>();
    assert_eq!(seen.first(), Some(&"1 none"));
    assert_eq!(seen.len(), TWO);
    assert!(
        seen.get(1).is_some_and(|text| text.contains(&format!("\"offset\":{first_end}"))),
        "{appends}"
    );
    assert_eq!(runtime.written.as_ref().map(|cursor| cursor.offset), Some(fs::metadata(&lab.log)?.len()));
    Ok(())
}


#[test]
fn a_line_that_is_not_utf8_counts_in_the_full_tick_that_asks_for_the_next_one() -> TestResult {
    let lab = canary_lab()?;
    let clock = || START_MS;
    let lines = format!("{}\n", login("10.0.0.1")).repeat(CANARY_LINES_PER_TICK);
    fs::write(&lab.log, [b"\xff\n".as_slice(), lines.as_bytes()].concat())?;
    let mut runtime = open_runtime(&canary_settings(&lab))?;
    canary_round(&mut runtime, &io_at(&clock));
    assert_eq!(runtime.window.counts.oversize, 1);
    assert_eq!(stored_cursor(&runtime)?.map(|cursor| cursor.offset), Some(fs::metadata(&lab.log)?.len()));
    Ok(())
}


#[test]
fn a_cursor_that_did_not_move_is_not_written_again() -> TestResult {
    let lab = canary_lab()?;
    let clock = || START_MS;
    write_log(&lab.log, &[login("10.0.0.1")])?;
    let mut runtime = open_runtime(&canary_settings(&lab))?;
    canary_round(&mut runtime, &io_at(&clock));
    let refusing = CanaryIo {
        store_cursor: failing_store,
        ..io_at(&clock)
    };
    canary_round(&mut runtime, &refusing);
    assert_eq!(runtime.totals.cursor_failures, 0);
    Ok(())
}


#[test]
fn an_event_the_contract_refuses_is_dropped_alone_with_one_error_a_round_and_no_counter_is_lost() -> TestResult {
    let lab = canary_lab()?;
    let now = Cell::new(START_MS);
    let clock = || now.get();
    write_log(&lab.log, &[login("10.0.0.1"), login("10.0.0.2"), login("10.0.0.2")])?;
    let mut runtime = open_runtime(&canary_settings(&lab))?;
    let broken = CanaryIo {
        wall: &wall_before_year_zero,
        ..io_at(&clock)
    };
    let (_, log) = captured(|| canary_round(&mut runtime, &broken));
    assert_eq!(log.matches("canary events were refused by the line contract").count(), 1, "{log}");
    assert!(log.contains("refused=2"), "{log}");
    now.set(START_MS + CANARY_SUMMARY_MS);
    let (summary, second) = captured(|| canary_round(&mut runtime, &broken));
    assert_eq!(summary, None);
    assert!(second.contains("refused=1"), "{second}");
    assert_eq!(runtime.window.counts.suppressed, 1);
    let (last, quiet) = captured(|| finish(&mut runtime, &io_at(&clock)));
    assert_eq!(last.map(|counts| counts.suppressed), Some(1));
    assert!(!quiet.contains("refused=") && !quiet.contains("room again"), "{quiet}");
    assert_eq!(outbox(&lab)?.len(), 1);
    assert_eq!(
        totals_summary(&runtime),
        "appended=1 ignored=0 refused_contract=3 outbox_pauses=0 append_failures=0 cursor_failures=0 pending=0"
    );
    Ok(())
}


#[test]
fn a_log_replaced_by_many_peers_then_garbage_then_hits_is_followed_to_its_end() -> TestResult {
    let lab = canary_lab()?;
    let now = Cell::new(START_MS);
    let clock = || now.get();
    let io = io_at(&clock);
    let peers = (0..=CANARY_MAX_SOURCES)
        .map(|index| Ok(login(&peer_name(index)?)))
        .collect::<Result<Vec<_>, Box<dyn Error>>>()?;
    write_log(&lab.log, &peers)?;
    let mut runtime = open_runtime(&canary_settings(&lab))?;
    (0..TWO).for_each(|_| assert_eq!(canary_round(&mut runtime, &io), None));
    assert_eq!(runtime.window.counts.capped, CANARY_MAX_SOURCES as u64 + 1 - CANARY_MAX_EVENTS_PER_WINDOW);
    fs::remove_file(&lab.log)?;
    fs::write(&lab.log, b"\xff\xfe\x00[[[[[[\n{\"a\":\n\n")?;
    canary_round(&mut runtime, &io);
    assert_eq!((runtime.window.counts.skipped, runtime.window.counts.oversize), (TWO as u64, 1));
    fs::remove_file(&lab.log)?;
    now.set(START_MS + CANARY_DEDUPE_MS);
    write_log(&lab.log, &[login("10.0.0.1")])?;
    canary_round(&mut runtime, &io);
    assert!(outbox(&lab)?.contains(&event_of(&login("10.0.0.1"), 0)?));
    assert!(runtime.table.keys.len() <= CANARY_MAX_SOURCES);
    Ok(())
}


#[test]
fn no_log_line_holds_a_word_of_a_peer() -> TestResult {
    let lab = canary_lab()?;
    let io = io_at(&|| START_MS);
    let marked = json!({"USERNAME": "zqmarker", "PASSWORD": "zqmarker"});
    write_log(
        &lab.log,
        &[
            log_line("10.77.66.55", SSH_LOGIN, &marked),
            log_line("10.77.66.55", SSH_LOGIN, &marked),
            log_line("zqmarker", SSH_LOGIN, &marked),
            "zqmarker".to_owned(),
        ],
    )?;
    let mut runtime = open_runtime(&canary_settings(&lab))?;
    let (_, log) = captured(|| {
        canary_round(&mut runtime, &io);
        finish(&mut runtime, &io);
    });
    assert_eq!(outbox(&lab)?.len(), TWO);
    assert!(!log.contains("zqmarker") && !log.contains("10.77.66.55"), "{log}");
    Ok(())
}
