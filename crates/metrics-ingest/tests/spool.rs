#![cfg(unix)]
mod spool_support;


use core_audit::log::genesis_log;
use core_audit::model::NewEntry;
use core_config::types::SharedAuditFn;
use metrics_ingest::consumer_settings::{open_consumer, validate_spool, ConsumerSettingsError, Engines, OpenError, SpoolSettings};
use metrics_ingest::insert::InsertError;
use metrics_ingest::model::MetricKind;
use metrics_ingest::settings::MetricsSettings;
use metrics_ingest::spool::{
    admit_window, inspect, log_dropped, open_spool, parse_line, poll_file, poll_spool, read_chunk, row_of, run_spool_loop, split_lines, spool_cycle,
    start_of, take_rows, Parsed, Seen, SpoolHooks, SpoolState, HEAD_BYTES, MAX_LINE_BYTES, MAX_READ_BYTES, MAX_ROWS_PER_POLL, MAX_ROW_AGE_NANOS,
    SERIES, SERIES_COUNT, SPOOL_FILE, WINDOW_NANOS,
};
use metrics_ingest::types::{Tally, Windows};
use rustix::fs::{mknodat, FileType, Mode, CWD};
use spool_support::types::TestResult;
use std::fs::{create_dir, write, File, OpenOptions};
use std::io::{self, Write};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tempfile::{tempdir, TempDir};


const CONSUMED_BEFORE_TAIL: usize = 9;


const REST_AND_OK_BYTES: usize = 8;


const TWO_LABELS: usize = 2;


const ONE_MILLI: u64 = 1_000_000;


const VALUE: f64 = 1.0;


const TWO_WINDOWS: u64 = 2 * WINDOW_NANOS;


const TWO_WINDOWS_ROWS: u64 = 2 * SERIES_COUNT as u64;


const EXTRA_LINES: usize = 5;


const BACKFILL_MINUTES: u64 = 10;


const STALE_MINUTES: u64 = 5;


const TWO_ROWS: usize = 2;


const IDENTITY: (u64, u64) = (1, 2);


const OTHER_IDENTITY: (u64, u64) = (1, 3);


const LENGTH: u64 = 10;


const PAST_LENGTH: u64 = 11;


const TWO_CHUNKS: u64 = 2 * MAX_READ_BYTES as u64;


const SPARE_POLLS: usize = 3;


const TAIL_BYTES: usize = 10;


const CYCLES: u64 = 2;


const TOO_LONG_NAME: usize = 64;


const RELAY: &str = "edge-1";


const SHORT_GARBAGE: &str = "not json\n";


const NOW: u64 = 1_700_000_040_000_000_000;


const BASE: &str = "audit_file: /var/lib/metrics/audit.log\ningest:\n  nats_consumer: metrics-ingest\n  clickhouse_table: metric_samples\nlimits:\n  max_batch_rows: 100\n";


const TEN_MEGABYTES: usize = 10_000_000;


const SPARSE_BYTES: u64 = 1 << 30;


fn stamp(minutes_ago: u64) -> u64 {
    NOW - minutes_ago * WINDOW_NANOS
}


fn line_of(index: usize, timestamp: u64, relay: &str) -> String {
    let (name, unit, reason) = SERIES.get(index).copied().unwrap_or(("", "", ""));
    let reason_label = if reason.is_empty() {
        String::new()
    } else {
        format!(",\"reason\":\"{reason}\"")
    };
    format!(
        "{{\"@timestamp\":{timestamp},\"name\":\"{name}\",\"unit\":\"{unit}\",\"kind\":\"gauge\",\"value\":2,\"labels\":{{\"relay\":\"{relay}\"{reason_label}}}}}\n"
    )
}


fn window_text(timestamp: u64) -> String {
    (0..SERIES_COUNT).map(|index| line_of(index, timestamp, RELAY)).collect()
}


fn settings_for(dir: &Path) -> SpoolSettings {
    SpoolSettings {
        dir: dir.to_path_buf(),
        relay_name: RELAY.to_owned(),
    }
}


fn dropped(reason: &str, tally: &Tally) -> u64 {
    tally.get(reason).copied().unwrap_or(0)
}


fn appender(dir: &Path) -> io::Result<File> {
    OpenOptions::new().create(true).append(true).open(dir.join(SPOOL_FILE))
}


fn ok_send(_settings: &MetricsSettings, _batches: &[metrics_ingest::insert::Batch]) -> Result<usize, InsertError> {
    Ok(1)
}


fn failing_send(_settings: &MetricsSettings, _batches: &[metrics_ingest::insert::Batch]) -> Result<usize, InsertError> {
    Err(InsertError { sent: 0 })
}


fn no_sleep(_delay: Duration) {}


fn fixed_now() -> u64 {
    NOW
}


fn audit() -> Arc<SharedAuditFn> {
    let log = genesis_log(io::sink());
    Arc::new(move |entry: NewEntry| metrics_ingest_audit(&log, entry))
}


fn metrics_ingest_audit(
    log: &core_audit::log::AuditLog<io::Sink>,
    entry: NewEntry,
) -> Result<core_audit::model::Record, core_audit::error::AuditError> {
    core_audit::log::append(log, entry)
}


fn engines_in(dir: &TempDir, extra: &str) -> Result<Engines, Box<dyn std::error::Error>> {
    let path = dir.path().join("metrics.yaml");
    write(&path, format!("{BASE}{extra}"))?;
    Ok(open_consumer(path, &audit())?)
}


fn metrics_view_of(engines: &Engines) -> MetricsSettings {
    metrics_ingest::consumer_settings::metrics_view(
        &core_config::reload::current_config(&engines.ingest),
        &core_config::reload::current_config(&engines.limits),
    )
}


#[test]
fn split_keeps_complete_lines_and_leaves_a_short_tail() -> TestResult {
    let split = split_lines(b"one\n\ntwo\npart", false);
    assert_eq!(split.lines, vec![b"one".as_slice(), b"two".as_slice()]);
    assert_eq!((split.too_long, split.consumed, split.skipping), (0, CONSUMED_BEFORE_TAIL, false));
    let none = split_lines(b"part", false);
    assert!(none.lines.is_empty());
    assert_eq!((none.consumed, none.skipping), (0, false));
    let empty = split_lines(b"", false);
    assert_eq!((empty.consumed, empty.skipping), (0, false));
    Ok(())
}


#[test]
fn split_skips_an_oversized_line_without_buffering_it() -> TestResult {
    let long = vec![b'a'; MAX_LINE_BYTES + 1];
    let inside = [long.as_slice(), b"\nok\n"].concat();
    let split = split_lines(&inside, false);
    assert_eq!(split.lines, vec![b"ok".as_slice()]);
    assert_eq!((split.too_long, split.skipping), (1, false));
    let tail = split_lines(&long, false);
    assert_eq!((tail.too_long, tail.consumed, tail.skipping), (1, long.len(), true));
    let continuing = split_lines(&long, true);
    assert_eq!((continuing.too_long, continuing.consumed, continuing.skipping), (0, long.len(), true));
    let ending = split_lines(b"rest\nok\n", true);
    assert_eq!(ending.lines, vec![b"ok".as_slice()]);
    assert_eq!((ending.too_long, ending.skipping, ending.consumed), (0, false, REST_AND_OK_BYTES));
    let at_cap = vec![b'a'; MAX_LINE_BYTES];
    let at_cap_line = [at_cap.as_slice(), b"\n"].concat();
    let kept = split_lines(&at_cap_line, false);
    assert_eq!((kept.lines.len(), kept.too_long), (1, 0));
    Ok(())
}


#[test]
fn a_line_is_parsed_into_its_series() -> TestResult {
    let parsed = parse_line(line_of(0, NOW, RELAY).as_bytes(), RELAY)?;
    assert_eq!((parsed.series, parsed.timestamp), (0, NOW));
    let last = parse_line(line_of(SERIES_COUNT - 1, NOW, RELAY).as_bytes(), RELAY)?;
    assert_eq!(last.series, SERIES_COUNT - 1);
    let row = row_of(&parsed, RELAY).ok_or("no row")?;
    assert_eq!((row.tenant.as_str(), row.kind, row.monotonic), ("default", MetricKind::Gauge, false));
    assert_eq!(row.labels.len(), TWO_LABELS);
    let single = row_of(&last, RELAY).ok_or("no row")?;
    assert_eq!(single.labels.len(), 1);
    assert!(row_of(
        &Parsed {
            series: SERIES_COUNT,
            ..parsed
        },
        RELAY
    )
    .is_none());
    Ok(())
}


fn refusal(text: &str) -> Result<&'static str, Box<dyn std::error::Error>> {
    parse_line(text.as_bytes(), RELAY).err().ok_or_else(|| "the line was accepted".into())
}


#[test]
fn every_bad_line_has_a_fixed_reason() -> TestResult {
    let good = line_of(0, NOW, RELAY);
    assert_eq!(refusal("{")?, "bad_json");
    assert_eq!(
        refusal(&good.replace("\"relay\":\"edge-1\"", "\"relay\":\"edge-1\",\"relay\":\"edge-1\""))?,
        "bad_json"
    );
    assert_eq!(
        refusal(&good.replace("\"relay\":\"edge-1\"", "\"relay\":\"edge-1\",\"rel\\u0061y\":\"other\""))?,
        "bad_json"
    );
    assert_eq!(
        refusal(&good.replace("\"kind\":\"gauge\"", "\"kind\":\"gauge\",\"kind\":\"gauge\""))?,
        "bad_json"
    );
    assert_eq!(refusal(&good.replace("\"kind\"", "\"extra\":1,\"kind\""))?, "bad_json");
    assert_eq!(refusal(&good.replace("\"reason\"", "\"third\":\"x\",\"reason\""))?, "bad_json");
    assert_eq!(refusal(&good.replace("\"value\":2", "\"value\":1e999"))?, "bad_json");
    assert_eq!(refusal(&good.replace("\"gauge\"", "\"sum\""))?, "bad_kind");
    assert_eq!(parse_line(good.as_bytes(), "other").err(), Some("bad_relay"));
    assert_eq!(refusal(&good.replace("\"value\":2", "\"value\":-1"))?, "bad_value");
    assert_eq!(refusal(&good.replace("\"value\":2", "\"value\":1e300"))?, "bad_value");
    assert_eq!(refusal(&line_of(0, NOW + ONE_MILLI, RELAY))?, "unaligned");
    assert_eq!(refusal(&good.replace("\"total\"", "\"weird\""))?, "bad_series");
    assert_eq!(refusal(&good.replace("{connection}", "{window}"))?, "bad_series");
    assert_eq!(refusal(&good.replace("ostyr.relay.refused", "ostyr.agent.up"))?, "bad_series");
    Ok(())
}


#[test]
fn the_error_text_never_holds_line_bytes() -> TestResult {
    let reason = refusal("{\"marker-secret-xyz\":1}")?;
    assert!(!reason.contains("marker"));
    Ok(())
}


#[test]
fn the_window_must_be_recent_not_far_ahead_and_later_than_the_last() -> TestResult {
    let parsed = Parsed {
        series: 0,
        timestamp: NOW,
        value: VALUE,
    };
    let mut windows = Windows::new();
    assert_eq!(admit_window(&parsed, &windows, NOW), Ok(()));
    assert_eq!(admit_window(&parsed, &windows, NOW + WINDOW_NANOS), Ok(()));
    assert_eq!(admit_window(&parsed, &windows, NOW + MAX_ROW_AGE_NANOS), Ok(()));
    assert_eq!(admit_window(&parsed, &windows, NOW + MAX_ROW_AGE_NANOS + 1), Err("too_old"));
    assert_eq!(
        admit_window(
            &Parsed {
                timestamp: NOW + WINDOW_NANOS,
                ..parsed
            },
            &windows,
            NOW
        ),
        Ok(())
    );
    assert_eq!(
        admit_window(
            &Parsed {
                timestamp: NOW + TWO_WINDOWS,
                ..parsed
            },
            &windows,
            NOW
        ),
        Err("too_new")
    );
    windows.insert(0, NOW);
    assert_eq!(admit_window(&parsed, &windows, NOW), Err("not_later"));
    assert_eq!(
        admit_window(
            &Parsed {
                timestamp: NOW - WINDOW_NANOS,
                ..parsed
            },
            &windows,
            NOW
        ),
        Err("not_later")
    );
    assert_eq!(
        admit_window(
            &Parsed {
                timestamp: NOW + WINDOW_NANOS,
                ..parsed
            },
            &windows,
            NOW
        ),
        Ok(())
    );
    assert_eq!(admit_window(&Parsed { series: 1, ..parsed }, &windows, NOW), Ok(()));
    Ok(())
}


#[test]
fn rows_are_kept_once_per_series_and_window() -> TestResult {
    let text = format!("{}{}{}", window_text(NOW), window_text(NOW), window_text(NOW - WINDOW_NANOS));
    let lines: Vec<&[u8]> = text.lines().map(str::as_bytes).collect();
    let taken = take_rows(&lines, RELAY, &Windows::new(), NOW);
    assert_eq!(taken.rows.len(), SERIES_COUNT);
    assert_eq!(dropped("not_later", &taken.dropped), TWO_WINDOWS_ROWS);
    assert_eq!(taken.windows.len(), SERIES_COUNT);
    Ok(())
}


fn many_lines(count: usize) -> String {
    (0..count)
        .map(|index| {
            line_of(
                index % SERIES_COUNT,
                stamp(BACKFILL_MINUTES) + (index / SERIES_COUNT) as u64 * WINDOW_NANOS,
                RELAY,
            )
        })
        .collect()
}


#[test]
fn a_poll_stops_at_the_per_poll_cap_and_reads_the_rest_next_poll() -> TestResult {
    let many = many_lines(MAX_ROWS_PER_POLL + EXTRA_LINES);
    let many_lines: Vec<&[u8]> = many.lines().map(str::as_bytes).collect();
    let capped = take_rows(&many_lines, RELAY, &Windows::new(), NOW);
    assert_eq!(capped.rows.len(), MAX_ROWS_PER_POLL);
    assert_eq!(capped.used, MAX_ROWS_PER_POLL);
    assert_eq!(dropped("poll_cap", &capped.dropped), 0);
    Ok(())
}


#[test]
fn every_window_of_a_backlog_is_stored_once_over_several_polls() -> TestResult {
    let dir = tempdir()?;
    let settings = settings_for(dir.path());
    let long = format!("{}\n", "x".repeat(MAX_LINE_BYTES + 1));
    let text = format!("{long}{}", many_lines(MAX_ROWS_PER_POLL * TWO_ROWS + EXTRA_LINES));
    write(dir.path().join(SPOOL_FILE), text)?;
    let first = poll_spool(&settings, &SpoolState::default(), NOW);
    assert_eq!(first.rows.len(), MAX_ROWS_PER_POLL);
    assert_eq!(dropped("line_too_long", &first.dropped), 1);
    assert!(first.dropped.keys().all(|reason| reason == "line_too_long"));
    let second = poll_spool(&settings, &first.next, NOW);
    assert_eq!(second.rows.len(), MAX_ROWS_PER_POLL);
    assert_eq!(dropped("line_too_long", &second.dropped), 0);
    let third = poll_spool(&settings, &second.next, NOW);
    assert_eq!(third.rows.len(), EXTRA_LINES);
    assert!(third.dropped.is_empty());
    let fourth = poll_spool(&settings, &third.next, NOW);
    assert!(fourth.rows.is_empty() && fourth.dropped.is_empty());
    let stamps: Vec<u64> = [first, second, third]
        .iter()
        .flat_map(|polled| polled.rows.iter().map(|row| row.timestamp_nanos))
        .collect();
    assert_eq!(stamps.len(), MAX_ROWS_PER_POLL * TWO_ROWS + EXTRA_LINES);
    Ok(())
}


#[test]
fn a_missing_file_is_quiet_and_a_present_one_is_read_once() -> TestResult {
    let dir = tempdir()?;
    let settings = settings_for(dir.path());
    let quiet = poll_spool(&settings, &SpoolState::default(), NOW);
    assert!(quiet.rows.is_empty() && quiet.dropped.is_empty());
    write(dir.path().join(SPOOL_FILE), window_text(NOW))?;
    let first = poll_spool(&settings, &SpoolState::default(), NOW);
    assert_eq!(first.rows.len(), SERIES_COUNT);
    assert!(first.dropped.is_empty());
    let second = poll_spool(&settings, &first.next, NOW);
    assert!(second.rows.is_empty() && second.dropped.is_empty());
    appender(dir.path())?.write_all(window_text(NOW + WINDOW_NANOS).as_bytes())?;
    let third = poll_spool(&settings, &second.next, NOW + WINDOW_NANOS);
    assert_eq!(third.rows.len(), SERIES_COUNT);
    Ok(())
}


#[test]
fn a_replayed_or_rewritten_spool_stores_nothing_twice() -> TestResult {
    let dir = tempdir()?;
    let settings = settings_for(dir.path());
    write(dir.path().join(SPOOL_FILE), window_text(NOW))?;
    let first = poll_spool(&settings, &SpoolState::default(), NOW);
    let replaced = dir.path().join("new");
    write(&replaced, window_text(NOW))?;
    std::fs::rename(&replaced, dir.path().join(SPOOL_FILE))?;
    let again = poll_spool(&settings, &first.next, NOW);
    assert!(again.rows.is_empty());
    assert_eq!(dropped("not_later", &again.dropped), SERIES_COUNT as u64);
    assert_ne!(first.next.identity, again.next.identity);
    assert_eq!(again.next.offset, first.next.offset);
    Ok(())
}


fn replace_spool_with(dir: &Path, text: &str) -> TestResult {
    let staged = dir.join("staged");
    write(&staged, text)?;
    std::fs::rename(&staged, dir.join(SPOOL_FILE))?;
    Ok(())
}


#[test]
fn a_rotation_that_skipped_windows_names_the_gap_and_one_that_kept_them_does_not() -> TestResult {
    let dir = tempdir()?;
    let settings = settings_for(dir.path());
    write(dir.path().join(SPOOL_FILE), window_text(stamp(STALE_MINUTES)))?;
    let first = poll_spool(&settings, &SpoolState::default(), NOW);
    assert_eq!(dropped("relay_spool_gap", &first.dropped), 0);
    replace_spool_with(dir.path(), &(window_text(stamp(STALE_MINUTES)) + &window_text(stamp(STALE_MINUTES - 1))))?;
    let kept = poll_spool(&settings, &first.next, NOW);
    assert_eq!(dropped("relay_spool_gap", &kept.dropped), 0);
    assert_eq!(kept.rows.len(), SERIES_COUNT);
    replace_spool_with(dir.path(), &window_text(stamp(0)))?;
    let lost = poll_spool(&settings, &first.next, NOW);
    assert_eq!(dropped("relay_spool_gap", &lost.dropped), STALE_MINUTES - 1);
    assert_eq!(lost.rows.len(), SERIES_COUNT);
    assert_eq!(dropped("relay_spool_gap", &poll_spool(&settings, &lost.next, NOW).dropped), 0);
    Ok(())
}


#[test]
fn an_append_after_a_pause_is_not_a_gap_of_the_same_file() -> TestResult {
    let dir = tempdir()?;
    let settings = settings_for(dir.path());
    write(dir.path().join(SPOOL_FILE), window_text(stamp(STALE_MINUTES)))?;
    let first = poll_spool(&settings, &SpoolState::default(), NOW);
    appender(dir.path())?.write_all(window_text(stamp(0)).as_bytes())?;
    let next = poll_spool(&settings, &first.next, NOW);
    assert_eq!(dropped("relay_spool_gap", &next.dropped), 0);
    assert_eq!(next.rows.len(), SERIES_COUNT);
    Ok(())
}


#[test]
fn a_short_spool_that_grows_past_the_fingerprint_is_the_same_file() -> TestResult {
    let dir = tempdir()?;
    let settings = settings_for(dir.path());
    write(dir.path().join(SPOOL_FILE), SHORT_GARBAGE)?;
    let first = poll_spool(&settings, &SpoolState::default(), NOW);
    assert_eq!(dropped("bad_json", &first.dropped), 1);
    assert!(first.next.head.len() < HEAD_BYTES as usize);
    appender(dir.path())?.write_all(window_text(NOW).as_bytes())?;
    let second = poll_spool(&settings, &first.next, NOW);
    assert_eq!(dropped("relay_spool_gap", &second.dropped), 0);
    assert_eq!(dropped("bad_json", &second.dropped), 0);
    assert_eq!(second.rows.len(), SERIES_COUNT);
    Ok(())
}


#[test]
fn a_replaced_file_differing_only_in_its_first_byte_is_read_from_its_start() -> TestResult {
    let dir = tempdir()?;
    let settings = settings_for(dir.path());
    let old_text = format!(" {}", window_text(stamp(STALE_MINUTES)));
    write(dir.path().join(SPOOL_FILE), &old_text)?;
    let first = poll_spool(&settings, &SpoolState::default(), NOW);
    let new_text = format!("\t{}{}", old_text.get(1..).ok_or("short text")?, window_text(stamp(0)));
    replace_spool_with(dir.path(), &new_text)?;
    let seen = inspect(&open_spool(dir.path())?)?.ok_or("not a regular file")?;
    let reused = SpoolState {
        identity: Some(seen.identity),
        ..first.next
    };
    let again = poll_spool(&settings, &reused, NOW);
    assert_eq!(dropped("not_later", &again.dropped), SERIES_COUNT as u64);
    assert_eq!(again.rows.len(), SERIES_COUNT);
    Ok(())
}


#[test]
fn a_file_shorter_than_the_offset_starts_again_from_zero() -> TestResult {
    let dir = tempdir()?;
    let settings = settings_for(dir.path());
    write(dir.path().join(SPOOL_FILE), window_text(NOW))?;
    let first = poll_spool(&settings, &SpoolState::default(), NOW);
    write(
        dir.path().join(SPOOL_FILE),
        window_text(NOW + WINDOW_NANOS)
            .lines()
            .take(TWO_ROWS)
            .map(|line| format!("{line}\n"))
            .collect::<String>(),
    )?;
    let truncated = poll_spool(&settings, &first.next, NOW + WINDOW_NANOS);
    assert_eq!(truncated.rows.len(), TWO_ROWS);
    let seen = Seen {
        identity: IDENTITY,
        head: Vec::new(),
        len: LENGTH,
    };
    let state = SpoolState {
        identity: Some(IDENTITY),
        head: Vec::new(),
        offset: PAST_LENGTH,
        skipping: true,
        windows: Windows::new(),
    };
    assert_eq!(start_of(&state, &seen), (0, false));
    assert_eq!(
        start_of(
            &SpoolState {
                offset: LENGTH,
                ..state.clone()
            },
            &seen
        ),
        (LENGTH, true)
    );
    assert_eq!(
        start_of(
            &SpoolState {
                head: vec![1],
                offset: LENGTH,
                ..state.clone()
            },
            &seen
        ),
        (0, false)
    );
    assert_eq!(
        start_of(
            &SpoolState {
                identity: Some(OTHER_IDENTITY),
                offset: 1,
                ..state
            },
            &seen
        ),
        (0, false)
    );
    Ok(())
}


#[test]
fn a_symlink_a_fifo_and_a_directory_are_refused_by_reason() -> TestResult {
    let dir = tempdir()?;
    let settings = settings_for(dir.path());
    let target = dir.path().join("secret");
    write(&target, window_text(NOW))?;
    std::os::unix::fs::symlink(&target, dir.path().join(SPOOL_FILE))?;
    let linked = poll_spool(&settings, &SpoolState::default(), NOW);
    assert!(linked.rows.is_empty());
    assert_eq!(dropped("open_failed", &linked.dropped), 1);
    std::fs::remove_file(dir.path().join(SPOOL_FILE))?;
    std::os::unix::fs::symlink("/dev/zero", dir.path().join(SPOOL_FILE))?;
    assert_eq!(dropped("open_failed", &poll_spool(&settings, &SpoolState::default(), NOW).dropped), 1);
    std::fs::remove_file(dir.path().join(SPOOL_FILE))?;
    mknodat(CWD, dir.path().join(SPOOL_FILE), FileType::Fifo, Mode::RWXU, 0)?;
    let fifo = poll_spool(&settings, &SpoolState::default(), NOW);
    assert_eq!(dropped("not_regular", &fifo.dropped), 1);
    std::fs::remove_file(dir.path().join(SPOOL_FILE))?;
    create_dir(dir.path().join(SPOOL_FILE))?;
    assert_eq!(dropped("not_regular", &poll_spool(&settings, &SpoolState::default(), NOW).dropped), 1);
    Ok(())
}


#[test]
fn a_handle_that_cannot_be_read_is_a_counted_reason() -> TestResult {
    let dir = tempdir()?;
    let settings = settings_for(dir.path());
    let write_only = File::create(dir.path().join("w"))?;
    write(dir.path().join("w"), "x")?;
    let polled = poll_file(&write_only, &settings, &SpoolState::default(), NOW);
    assert_eq!(dropped("read_failed", &polled.dropped), 1);
    assert!(inspect(&write_only).is_err());
    assert!(read_chunk(&write_only, 0, 1).is_err());
    assert!(open_spool(&dir.path().join("absent")).is_err());
    Ok(())
}


#[test]
fn a_sparse_gigabyte_is_read_one_chunk_per_poll() -> TestResult {
    let dir = tempdir()?;
    let settings = settings_for(dir.path());
    File::create(dir.path().join(SPOOL_FILE))?.set_len(SPARSE_BYTES)?;
    let first = poll_spool(&settings, &SpoolState::default(), NOW);
    assert!(first.rows.is_empty());
    assert_eq!(first.next.offset, MAX_READ_BYTES as u64);
    assert!(first.next.skipping);
    assert_eq!(dropped("line_too_long", &first.dropped), 1);
    let second = poll_spool(&settings, &first.next, NOW);
    assert_eq!(second.next.offset, TWO_CHUNKS);
    assert!(second.dropped.is_empty());
    Ok(())
}


#[test]
fn a_ten_megabyte_line_is_skipped_and_the_next_row_still_arrives() -> TestResult {
    let dir = tempdir()?;
    let settings = settings_for(dir.path());
    let mut file = File::create(dir.path().join(SPOOL_FILE))?;
    file.write_all(&vec![b'a'; TEN_MEGABYTES])?;
    file.write_all(b"\n")?;
    file.write_all(window_text(NOW).as_bytes())?;
    let polls = TEN_MEGABYTES / MAX_READ_BYTES + SPARE_POLLS;
    let (state, stored) = (0..polls).fold((SpoolState::default(), 0), |(state, stored), _poll| {
        let polled = poll_spool(&settings, &state, NOW);
        (polled.next, stored + polled.rows.len())
    });
    assert_eq!(stored, SERIES_COUNT);
    assert!(!state.skipping);
    Ok(())
}


#[test]
fn an_unterminated_tail_waits_for_its_newline() -> TestResult {
    let dir = tempdir()?;
    let settings = settings_for(dir.path());
    let text = window_text(NOW);
    let (head, tail) = text.split_at(text.len() - TAIL_BYTES);
    write(dir.path().join(SPOOL_FILE), head)?;
    let first = poll_spool(&settings, &SpoolState::default(), NOW);
    assert_eq!(first.rows.len(), SERIES_COUNT - 1);
    appender(dir.path())?.write_all(tail.as_bytes())?;
    let second = poll_spool(&settings, &first.next, NOW);
    assert_eq!(second.rows.len(), 1);
    assert!(second.dropped.is_empty());
    Ok(())
}


#[test]
fn an_unknown_relay_and_timestamps_a_millisecond_apart_are_refused() -> TestResult {
    let dir = tempdir()?;
    let settings = settings_for(dir.path());
    let text = format!(
        "{}{}{}",
        line_of(0, NOW, "other"),
        line_of(0, NOW + ONE_MILLI, RELAY),
        line_of(0, NOW, RELAY)
    );
    write(dir.path().join(SPOOL_FILE), text)?;
    let polled = poll_spool(&settings, &SpoolState::default(), NOW);
    assert_eq!(polled.rows.len(), 1);
    assert_eq!(dropped("bad_relay", &polled.dropped), 1);
    assert_eq!(dropped("unaligned", &polled.dropped), 1);
    Ok(())
}


#[test]
fn a_cycle_commits_its_state_only_after_the_rows_were_stored() -> TestResult {
    let dir = tempdir()?;
    let tmp = tempdir()?;
    let engines = engines_in(&tmp, "")?;
    let metrics = metrics_view_of(&engines);
    let settings = settings_for(dir.path());
    write(dir.path().join(SPOOL_FILE), window_text(NOW))?;
    let mut state = SpoolState::default();
    assert!(spool_cycle(&settings, &metrics, &mut state, (NOW, failing_send)).is_err());
    assert_eq!(state, SpoolState::default());
    assert_eq!(spool_cycle(&settings, &metrics, &mut state, (NOW, ok_send))?, SERIES_COUNT);
    assert_ne!(state, SpoolState::default());
    assert_eq!(spool_cycle(&settings, &metrics, &mut state, (NOW, ok_send))?, 0);
    log_dropped(&Tally::from([("poll_cap".to_owned(), 1)]));
    Ok(())
}


#[test]
fn rows_the_encoder_refuses_are_counted_and_nothing_is_sent() -> TestResult {
    let dir = tempdir()?;
    let tmp = tempdir()?;
    let engines = engines_in(&tmp, "")?;
    let metrics = MetricsSettings {
        limits: metrics_ingest::model::Limits {
            raw_retention_seconds: 1,
            ..metrics_view_of(&engines).limits
        },
        ..metrics_view_of(&engines)
    };
    write(dir.path().join(SPOOL_FILE), window_text(stamp(STALE_MINUTES)))?;
    let mut state = SpoolState::default();
    assert_eq!(
        spool_cycle(&settings_for(dir.path()), &metrics, &mut state, (NOW, failing_send))?,
        SERIES_COUNT
    );
    let zero_batch = MetricsSettings {
        limits: metrics_ingest::model::Limits {
            max_batch_rows: 0,
            ..metrics.limits
        },
        ..metrics
    };
    assert!(spool_cycle(&settings_for(dir.path()), &zero_batch, &mut SpoolState::default(), (NOW, ok_send)).is_err());
    Ok(())
}


#[test]
fn the_loop_polls_until_stopped_or_capped() -> TestResult {
    let dir = tempdir()?;
    let tmp = tempdir()?;
    let engines = engines_in(&tmp, "")?;
    write(dir.path().join(SPOOL_FILE), window_text(NOW))?;
    let hooks = SpoolHooks {
        now: fixed_now,
        sleep: no_sleep,
        send: ok_send,
        max_cycles: CYCLES,
    };
    let mut state = SpoolState::default();
    assert_eq!(
        run_spool_loop(&settings_for(dir.path()), &engines, &mut state, (&hooks, &|| false)),
        CYCLES
    );
    assert_eq!(state.windows.len(), SERIES_COUNT);
    let failing = SpoolHooks { send: failing_send, ..hooks };
    let mut fresh = SpoolState::default();
    assert_eq!(
        run_spool_loop(&settings_for(dir.path()), &engines, &mut fresh, (&failing, &|| false)),
        CYCLES
    );
    assert_eq!(fresh, SpoolState::default());
    assert_eq!(run_spool_loop(&settings_for(dir.path()), &engines, &mut fresh, (&hooks, &|| true)), 0);
    Ok(())
}


#[test]
fn the_spool_settings_are_validated_and_refused_at_open() -> TestResult {
    assert!(validate_spool(&None).is_ok());
    assert!(validate_spool(&Some(settings_for(Path::new("/spool")))).is_ok());
    let relative = validate_spool(&Some(settings_for(Path::new("spool"))));
    assert!(matches!(
        relative,
        Err(ConsumerSettingsError::Refused {
            field: "relay_spool.dir",
            ..
        })
    ));
    ["", "-a", "A", "a_b", &"a".repeat(TOO_LONG_NAME)]
        .iter()
        .try_for_each(|name| -> TestResult {
            let refused = validate_spool(&Some(SpoolSettings {
                dir: "/spool".into(),
                relay_name: (*name).to_owned(),
            }));
            assert!(
                matches!(
                    refused,
                    Err(ConsumerSettingsError::Refused {
                        field: "relay_spool.relay_name",
                        ..
                    })
                ),
                "{name}"
            );
            Ok(())
        })?;
    let tmp = tempdir()?;
    let path = tmp.path().join("metrics.yaml");
    write(&path, format!("{BASE}relay_spool:\n  dir: relative\n  relay_name: edge\n"))?;
    assert!(matches!(open_consumer(path, &audit()), Err(OpenError::Ingest(_))));
    let accepted = engines_in(&tmp, "relay_spool:\n  dir: /spool\n  relay_name: edge\n");
    assert!(accepted.is_ok());
    Ok(())
}


#[test]
fn a_new_file_that_reuses_the_inode_and_size_is_read_from_its_start() -> TestResult {
    let dir = tempdir()?;
    let settings = settings_for(dir.path());
    write(dir.path().join(SPOOL_FILE), window_text(stamp(STALE_MINUTES)))?;
    let first = poll_spool(&settings, &SpoolState::default(), NOW);
    let reused = SpoolState {
        identity: None,
        ..first.next.clone()
    };
    replace_spool_with(dir.path(), &window_text(stamp(0)))?;
    let seen = inspect(&open_spool(dir.path())?)?.ok_or("not a file")?;
    let same_identity = SpoolState {
        identity: Some(seen.identity),
        ..reused
    };
    let lost = poll_spool(&settings, &same_identity, NOW);
    assert_eq!(same_identity.offset, seen.len);
    assert_eq!(dropped("relay_spool_gap", &lost.dropped), STALE_MINUTES - 1);
    assert_eq!(lost.rows.len(), SERIES_COUNT);
    Ok(())
}
