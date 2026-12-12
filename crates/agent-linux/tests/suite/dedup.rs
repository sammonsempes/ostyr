use crate::support::{append, captured_logs, lines, poll_with, scoped_logging, setup, EXEC, LINE_LIMIT};
use crate::types::TestResult;
use agent_linux::cursor::read_cursor;
use agent_linux::dedup::{apply, observe, register, with_suffix, DedupGroup, DedupTable, Verdict, DEDUP_SUFFIX_MAX_BYTES, MAX_DEDUP_KEYS};
use agent_linux::follow::log_dedup_full;
use agent_linux::model::{Notes, SourceSettings, Stop};
use std::fs;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;


const FLOOD: usize = 10_000;


const REPEATS: usize = 10;


const SMALL_CAP: u64 = 100;


const OVER_CAP: usize = 150;


const ONE_PERCENT: u64 = 1;


const PERCENT: u64 = 100;


const MIN_SUFFIX: usize = 20;


const KEY_BYTES: usize = agent_linux::types::DEDUP_KEY_BYTES;


const BYTE_ZERO: u8 = 0;


const BYTE_ONE: u8 = 1;


const BYTE_TWO: u8 = 2;


const DOUBLE: u64 = 2;


const PAIR: usize = 2;


const PID: u32 = 5;


const OTHER_PID: u32 = 6;


const PORT_ONE: u16 = 1;


const PORT_TWO: u16 = 2;


const EXTRA_REFUSED: u64 = 3;


const EXTRA_KEYS: usize = 3;


const ATTACK_LINES: u64 = 5;


const COLLAPSED_NINE: u64 = 9;


const LONGEST_TIME: &str = "9999-12-31T23:59:59.999999999+23:59";


const PAIRS: usize = 40;


const PAIR_SPOOL_CAP: u64 = 2000;


const BASE_TIME: &str = "2026-11-03T00:00:00Z";


const LATER_TIME: &str = "2026-11-03T00:00:09Z";


const EARLIER_TIME: &str = "2026-11-03T00:00:01Z";


fn dedup_on() -> SourceSettings {
    SourceSettings {
        dedup: true,
        ..SourceSettings::default()
    }
}


fn file_line(path: &str, pid: u32, time: &str) -> String {
    format!(
        r#"{{"process_kprobe":{{"process":{{"pid":{pid},"binary":"/usr/bin/cat"}},"function_name":"security_file_permission","args":[{{"file_arg":{{"path":"{path}"}}}}]}},"node_name":"node-1","time":"{time}"}}"#
    )
}


fn net_line(source_port: u16, time: &str) -> String {
    format!(
        r#"{{"process_kprobe":{{"process":{{"pid":{PID},"binary":"/usr/bin/curl"}},"function_name":"tcp_connect","args":[{{"sock_arg":{{"saddr":"10.0.0.1","daddr":"10.0.0.2","sport":{source_port},"dport":{PORT_TWO}}}}}]}},"node_name":"node-1","time":"{time}"}}"#
    )
}


fn micro_time(index: usize) -> String {
    format!("2026-11-03T00:00:00.{index:06}Z")
}


fn stamp(text: &str) -> Result<OffsetDateTime, time::error::Parse> {
    OffsetDateTime::parse(text, &Rfc3339)
}


fn group(count: u32) -> Result<DedupGroup, time::error::Parse> {
    Ok(DedupGroup {
        index: 0,
        count,
        last_seen: stamp(BASE_TIME)?,
    })
}


fn repeated(path: &str, times: usize) -> String {
    format!("{}\n", file_line(path, PID, BASE_TIME)).repeat(times)
}


#[test]
fn identical_file_events_are_one_counted_line() -> TestResult {
    let _log = scoped_logging();
    let mut plain = setup()?;
    let mut folded = setup()?;
    let text: String = (0..FLOOD)
        .map(|i| format!("{}\n", file_line("/etc/passwd", PID, &micro_time(i))))
        .collect();
    append(&plain.paths.export, &text)?;
    append(&folded.paths.export, &text)?;
    let wide = SourceSettings {
        max_lines_per_poll: FLOOD as u64 + 1,
        ..SourceSettings::default()
    };
    poll_with(&mut plain, &wide, LINE_LIMIT)?;
    let settings = SourceSettings { dedup: true, ..wide };
    let report = poll_with(&mut folded, &settings, LINE_LIMIT)?;
    assert_eq!((report.spooled, report.collapsed), (1, FLOOD as u64 - 1));
    let spooled = lines(&folded.paths.spool)?;
    assert_eq!(spooled.len(), 1);
    let line = spooled.first().ok_or("no line")?;
    let expected = format!(r#""ostyr":{{"dedup":{{"count":{FLOOD},"last_seen":"2026-11-03T00:00:00.009999Z"}}}}"#);
    assert!(line.contains(&expected));
    assert!(line.contains(r#""@timestamp":"2026-11-03T00:00:00Z""#));
    let before = fs::metadata(&plain.paths.spool)?.len();
    let after = fs::metadata(&folded.paths.spool)?.len();
    assert!(after * PERCENT <= before * ONE_PERCENT);
    Ok(())
}


#[test]
fn events_differing_in_any_field_are_never_collapsed() -> TestResult {
    let _log = scoped_logging();
    let mut fixture = setup()?;
    let paths: String = (0..FLOOD)
        .map(|i| format!("{}\n", file_line(&format!("/tmp/f{i}"), PID, BASE_TIME)))
        .collect();
    let attacks = [
        file_line("/etc/passwd", PID, BASE_TIME),
        file_line("/etc/passwd ", PID, BASE_TIME),
        file_line("/etc/passwd", OTHER_PID, BASE_TIME),
        net_line(PORT_ONE, BASE_TIME),
        net_line(PORT_TWO, BASE_TIME),
    ]
    .join("\n");
    append(&fixture.paths.export, &format!("{paths}{attacks}\n"))?;
    let settings = SourceSettings {
        max_lines_per_poll: FLOOD as u64 * DOUBLE,
        ..dedup_on()
    };
    let report = poll_with(&mut fixture, &settings, LINE_LIMIT)?;
    assert_eq!((report.spooled, report.collapsed), (FLOOD as u64 + ATTACK_LINES, 0));
    assert!(!fs::read_to_string(&fixture.paths.spool)?.contains("ostyr"));
    Ok(())
}


#[test]
fn process_events_are_never_collapsed() -> TestResult {
    let _log = scoped_logging();
    let mut fixture = setup()?;
    append(&fixture.paths.export, &format!("{EXEC}\n").repeat(REPEATS))?;
    let report = poll_with(&mut fixture, &dedup_on(), LINE_LIMIT)?;
    assert_eq!((report.spooled, report.collapsed), (REPEATS as u64, 0));
    Ok(())
}


#[test]
fn without_the_setting_the_spool_is_byte_equal_with_or_without_repeats() -> TestResult {
    let _log = scoped_logging();
    let mut off = setup()?;
    append(&off.paths.export, &repeated("/etc/passwd", REPEATS))?;
    let report = poll_with(&mut off, &SourceSettings::default(), LINE_LIMIT)?;
    assert_eq!((report.spooled, report.collapsed), (REPEATS as u64, 0));
    assert!(!fs::read_to_string(&off.paths.spool)?.contains("ostyr"));
    let distinct: String = (0..REPEATS)
        .map(|i| format!("{}\n", file_line(&format!("/tmp/{i}"), PID, &micro_time(i))))
        .collect();
    let mut left = setup()?;
    let mut right = setup()?;
    append(&left.paths.export, &distinct)?;
    append(&right.paths.export, &distinct)?;
    poll_with(&mut left, &SourceSettings::default(), LINE_LIMIT)?;
    poll_with(&mut right, &dedup_on(), LINE_LIMIT)?;
    assert_eq!(fs::read(&left.paths.spool)?, fs::read(&right.paths.spool)?);
    Ok(())
}


#[test]
fn a_hostile_ostyr_object_in_the_export_never_reaches_the_output() -> TestResult {
    let _log = scoped_logging();
    let mut fixture = setup()?;
    let line = file_line("/etc/passwd", PID, BASE_TIME).replacen('{', r#"{"ostyr":{"dedup":{"count":9}},"#, 1);
    append(&fixture.paths.export, &format!("{line}\n"))?;
    poll_with(&mut fixture, &dedup_on(), LINE_LIMIT)?;
    assert!(!fs::read_to_string(&fixture.paths.spool)?.contains("ostyr"));
    Ok(())
}


#[test]
fn the_table_holds_at_most_the_cap_and_counts_what_it_refuses() -> TestResult {
    let mut table = DedupTable::default();
    let seen = stamp(BASE_TIME)?;
    let verdicts: Vec<Verdict> = (0..MAX_DEDUP_KEYS + EXTRA_KEYS)
        .map(|i| {
            let mut key = [BYTE_ZERO; KEY_BYTES];
            key.iter_mut().zip((i as u64).to_le_bytes()).for_each(|(slot, byte)| *slot = byte);
            let verdict = observe(&mut table, &key, seen);
            if verdict == Verdict::New {
                register(&mut table, key, i, seen);
            }
            verdict
        })
        .collect();
    assert_eq!(table.groups.len(), MAX_DEDUP_KEYS);
    assert_eq!(table.full, EXTRA_REFUSED);
    assert_eq!(verdicts.iter().filter(|verdict| **verdict == Verdict::Full).count(), EXTRA_KEYS);
    Ok(())
}


#[test]
fn a_full_table_spools_the_rest_uncollapsed_and_counts_them() -> TestResult {
    let _log = scoped_logging();
    let mut fixture = setup()?;
    let distinct: String = (0..=MAX_DEDUP_KEYS)
        .map(|i| format!("{}\n", file_line(&format!("/tmp/{i}"), PID, BASE_TIME)))
        .collect();
    let again = repeated(&format!("/tmp/{MAX_DEDUP_KEYS}"), 1);
    let malicious = repeated("/etc/shadow", 1);
    append(&fixture.paths.export, &format!("{distinct}{again}{malicious}"))?;
    let settings = SourceSettings {
        max_lines_per_poll: MAX_DEDUP_KEYS as u64 * DOUBLE,
        ..dedup_on()
    };
    let report = poll_with(&mut fixture, &settings, LINE_LIMIT)?;
    assert_eq!((report.collapsed, report.dedup_table_full), (0, EXTRA_REFUSED));
    assert_eq!(report.spooled, MAX_DEDUP_KEYS as u64 + EXTRA_REFUSED);
    assert!(fs::read_to_string(&fixture.paths.spool)?.contains("/etc/shadow"));
    Ok(())
}


#[test]
fn the_count_saturates_and_the_latest_time_wins() -> TestResult {
    let mut table = DedupTable::default();
    let key = [BYTE_ONE; KEY_BYTES];
    let later = stamp(LATER_TIME)?;
    table.groups.insert(
        key,
        DedupGroup {
            count: u32::MAX,
            last_seen: later,
            ..group(1)?
        },
    );
    assert_eq!(observe(&mut table, &key, stamp(EARLIER_TIME)?), Verdict::Collapsed(u32::MAX));
    assert_eq!(table.groups.get(&key).map(|held| held.last_seen), Some(later));
    Ok(())
}


#[test]
fn the_longest_suffix_fits_its_reserve_and_a_group_of_one_is_untouched() -> TestResult {
    let longest = DedupGroup {
        last_seen: stamp(LONGEST_TIME)?,
        ..group(u32::MAX)?
    };
    let line = with_suffix("{}".to_owned(), &longest)?;
    let added = line.len() - 1;
    assert!(added <= DEDUP_SUFFIX_MAX_BYTES && added > MIN_SUFFIX);
    assert!(serde_json::from_str::<serde_json::Value>(&with_suffix(r#"{"a":1}"#.to_owned(), &longest)?).is_ok());
    let mut table = DedupTable::default();
    table.groups.insert([BYTE_TWO; KEY_BYTES], group(1)?);
    assert_eq!(apply(vec!["{}".to_owned()], &table)?, vec!["{}".to_owned()]);
    Ok(())
}


#[test]
fn the_reserve_is_tested_at_exactly_the_line_limit() -> TestResult {
    let _log = scoped_logging();
    let text = repeated("/etc/passwd", PAIR);
    let mut probe = setup()?;
    append(&probe.paths.export, &text)?;
    poll_with(&mut probe, &SourceSettings::default(), LINE_LIMIT)?;
    let length = lines(&probe.paths.spool)?.first().ok_or("no line")?.len();
    let mut exact = setup()?;
    append(&exact.paths.export, &text)?;
    let report = poll_with(&mut exact, &dedup_on(), length + DEDUP_SUFFIX_MAX_BYTES)?;
    assert_eq!((report.spooled, report.collapsed), (1, 1));
    assert!(lines(&exact.paths.spool)?.first().ok_or("no line")?.len() <= length + DEDUP_SUFFIX_MAX_BYTES);
    let mut under = setup()?;
    append(&under.paths.export, &text)?;
    let refused = poll_with(&mut under, &dedup_on(), length + DEDUP_SUFFIX_MAX_BYTES - 1)?;
    assert_eq!((refused.spooled, refused.collapsed), (DOUBLE, 0));
    Ok(())
}


#[test]
fn a_capped_flood_moves_the_cursor_only_over_the_lines_read() -> TestResult {
    let _log = scoped_logging();
    let mut fixture = setup()?;
    let line = repeated("/etc/passwd", 1);
    append(&fixture.paths.export, &line.repeat(OVER_CAP))?;
    let settings = SourceSettings {
        max_lines_per_poll: SMALL_CAP,
        ..dedup_on()
    };
    let report = poll_with(&mut fixture, &settings, LINE_LIMIT)?;
    assert_eq!((report.stop, report.spooled, report.collapsed), (Stop::Capped, 1, SMALL_CAP - 1));
    let cursor = read_cursor(&fixture.state, &fixture.paths.cursor_file)?;
    assert_eq!(cursor.offset, line.len() as u64 * SMALL_CAP);
    Ok(())
}


#[test]
fn a_full_spool_still_pauses_reading_after_the_first_line() -> TestResult {
    let _log = scoped_logging();
    let mut fixture = setup()?;
    append(&fixture.paths.export, &repeated("/etc/passwd", REPEATS))?;
    let settings = SourceSettings {
        max_spool_bytes: 1,
        ..dedup_on()
    };
    let report = poll_with(&mut fixture, &settings, LINE_LIMIT)?;
    assert_eq!((report.stop, report.spooled, report.collapsed), (Stop::Full, 1, 0));
    Ok(())
}


#[test]
fn a_poll_that_collapsed_logs_the_counts_and_the_table_full_state_logs_once_per_change() -> TestResult {
    let mut fixture = setup()?;
    append(&fixture.paths.export, &repeated("/etc/passwd", REPEATS))?;
    let mut polled = None;
    let collapsed = captured_logs(|| polled = Some(poll_with(&mut fixture, &dedup_on(), LINE_LIMIT)))?;
    assert_eq!(polled.ok_or("no poll")?.map_err(|error| error.to_string())?.collapsed, COLLAPSED_NINE);
    assert!(collapsed.contains("identical events collapsed") && collapsed.contains("collapsed=9"));
    let mut notes = Notes::default();
    let entered = captured_logs(|| {
        log_dedup_full(&mut notes, true, 1);
        log_dedup_full(&mut notes, true, 1);
    })?;
    assert_eq!(entered.matches("dedup table full").count(), 1);
    let left = captured_logs(|| log_dedup_full(&mut notes, false, 0))?;
    assert!(left.contains("dedup table has room again"));
    Ok(())
}


#[test]
fn pairs_of_repeats_reserve_their_suffix_so_a_tight_spool_still_drains() -> TestResult {
    let _log = scoped_logging();
    let mut fixture = setup()?;
    let text: String = (0..PAIRS).map(|index| repeated(&format!("/etc/pair{index:02}"), PAIR)).collect();
    append(&fixture.paths.export, &text)?;
    let settings = SourceSettings {
        max_spool_bytes: PAIR_SPOOL_CAP,
        ..dedup_on()
    };
    let report = poll_with(&mut fixture, &settings, LINE_LIMIT)?;
    let cursor = read_cursor(&fixture.state, &fixture.paths.cursor_file)?;
    assert_eq!(report.stop, Stop::Full);
    assert!(report.spooled > 0);
    assert_eq!(report.collapsed, report.spooled);
    assert!(cursor.offset > 0);
    Ok(())
}
