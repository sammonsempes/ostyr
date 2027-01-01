use crate::support::{rig, TestResult, BASE_YAML, FIXED_NOW};
use core_config::reload::current_config;
use relay::admission::new_admission;
use relay::model::{
    Beating, Counters, End, RelaySettings, Sampling, Server, Summary, MAX_SPOOL_FILE_BYTES, SPOOL_FILE, SPOOL_TMP_FILE, WINDOW_NANOS,
};
use relay::samples::{
    dispatch_window, nanos_of, new_sampling, real_sampling, replace_spool, row_line, spool_len, target_of, wall_nanos, window_lines, window_start,
    write_spool, Target, BACKFILL_LINES, MAX_ROWS_PER_WINDOW,
};
use relay::server::{bump, heartbeat_tick, record, take_summary};
use std::fs::{create_dir, metadata, read_to_string, write};
use std::io::{self, ErrorKind};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::watch;


const SPOOL_YAML: &str = "relay_name: edge-1\n";


const SKIPPED_BEFORE: u64 = 3;


const COUNTS: [u64; 13] = [2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14];


const SKIPPED_ROW: u64 = 15;


const ROW_VALUE: u64 = 3;


const MINUTES: u64 = 3;


const OFFSET: u64 = 17;


const NANOS_PER_SECOND: u64 = 1_000_000_000;


const HEADROOM: usize = 4;


const OVER_CAP_LINES: usize = 300;


const BYTES_PER_FILLER_LINE: usize = 2;


fn target() -> Target {
    Target {
        dir: "/spool".into(),
        relay: "edge-1".to_owned(),
    }
}


fn summary() -> Summary {
    let [refused_source, completed, idle_end, lifetime_end, copy_error, connect_failed, connect_timeout, header_failed, shutdown_cut, accept_error, peer_unknown, live, sources] =
        COUNTS;
    Summary {
        refused_total: 1,
        refused_source,
        completed,
        idle_end,
        lifetime_end,
        copy_error,
        connect_failed,
        connect_timeout,
        header_failed,
        shutdown_cut,
        accept_error,
        peer_unknown,
        live: usize::try_from(live).unwrap_or(0),
        sources: usize::try_from(sources).unwrap_or(0),
    }
}


fn failing_spool(_dir: &Path, _bytes: &[u8]) -> io::Result<()> {
    Err(io::Error::from(ErrorKind::StorageFull))
}


fn now() -> Option<u64> {
    Some(FIXED_NOW + 1)
}


fn no_clock() -> Option<u64> {
    None
}


fn yaml_for(spool: &Path) -> String {
    format!("{BASE_YAML}spool_dir: {}\n{SPOOL_YAML}", spool.display())
}


fn server_with(yaml: &str, sampling: Sampling) -> Result<Server, Box<dyn std::error::Error>> {
    let engine = Arc::clone(&rig(yaml)?.engine);
    let (cut, _receiver) = watch::channel(false);
    Ok(Server {
        sampling,
        engine,
        admission: new_admission(),
        counters: Counters::default(),
        connect: Box::new(|_address| Box::pin(async { Err(io::Error::from(ErrorKind::Other)) })),
        cut,
        heartbeat: None,
    })
}


#[test]
fn a_window_is_fifteen_lines_in_the_fixed_shape() -> TestResult {
    let text = window_lines(&target(), &summary(), SKIPPED_ROW, FIXED_NOW);
    assert_eq!(text.lines().count(), MAX_ROWS_PER_WINDOW);
    let first = text.lines().next().ok_or("no line")?;
    assert_eq!(
        first,
        format!(
            "{{\"@timestamp\":{FIXED_NOW},\"name\":\"ostyr.relay.refused\",\"unit\":\"{{connection}}\",\"kind\":\"gauge\",\"value\":1,\"labels\":{{\"relay\":\"edge-1\",\"reason\":\"total\"}}}}"
        )
    );
    let last = text.lines().last().ok_or("no line")?;
    assert!(last.contains("\"name\":\"ostyr.relay.samples_skipped\",\"unit\":\"{window}\"") && last.contains("\"value\":15,"));
    assert!(last.ends_with("\"labels\":{\"relay\":\"edge-1\"}}"));
    assert!(text.ends_with('\n'));
    Ok(())
}


#[test]
fn a_row_without_a_reason_has_one_label() -> TestResult {
    let line = row_line(&target(), ("ostyr.relay.live", "{connection}", None, ROW_VALUE), WINDOW_NANOS);
    assert!(line.contains("\"labels\":{\"relay\":\"edge-1\"}}"));
    assert!(!line.contains("reason"));
    Ok(())
}


#[test]
fn the_stamp_is_the_start_of_the_minute() -> TestResult {
    assert_eq!(window_start(0), 0);
    assert_eq!(window_start(WINDOW_NANOS - 1), 0);
    assert_eq!(window_start(WINDOW_NANOS), WINDOW_NANOS);
    assert_eq!(window_start(WINDOW_NANOS * MINUTES + OFFSET), WINDOW_NANOS * MINUTES);
    Ok(())
}


#[test]
fn the_clock_reading_is_none_when_it_cannot_be_used() -> TestResult {
    assert_eq!(nanos_of(Ok(Duration::from_secs(1))), Some(NANOS_PER_SECOND));
    assert_eq!(nanos_of(Ok(Duration::MAX)), None);
    assert_eq!(nanos_of(UNIX_EPOCH.duration_since(SystemTime::now())), None);
    assert!(wall_nanos().is_some_and(|nanos| nanos > FIXED_NOW));
    Ok(())
}


#[test]
fn samples_need_both_start_settings() -> TestResult {
    let both = current_config(&rig(&yaml_for(Path::new("/spool")))?.engine);
    assert_eq!(target_of(&both), Some(target()));
    let neither = current_config(&rig(BASE_YAML)?.engine);
    assert_eq!(target_of(&neither), None);
    let only_dir = RelaySettings {
        relay_name: None,
        ..both.as_ref().clone()
    };
    assert_eq!(target_of(&only_dir), None);
    Ok(())
}


#[test]
fn the_spool_appends_then_replaces_the_file_at_its_cap() -> TestResult {
    let dir = tempfile::tempdir()?;
    assert_eq!(spool_len(&dir.path().join(SPOOL_FILE))?, 0);
    write_spool(dir.path(), b"one\n")?;
    write_spool(dir.path(), b"two\n")?;
    assert_eq!(read_to_string(dir.path().join(SPOOL_FILE))?, "one\ntwo\n");
    let filler = "x\n".repeat((usize::try_from(MAX_SPOOL_FILE_BYTES)? - HEADROOM) / BYTES_PER_FILLER_LINE);
    write(dir.path().join(SPOOL_FILE), &filler)?;
    write_spool(dir.path(), b"new\n")?;
    assert_eq!(spool_len(&dir.path().join(SPOOL_FILE))?, MAX_SPOOL_FILE_BYTES);
    let before = metadata(dir.path().join(SPOOL_FILE))?.ino();
    write_spool(dir.path(), b"more\n")?;
    let expected = "x\n".repeat(BACKFILL_LINES - 1) + "new\nmore\n";
    assert_eq!(read_to_string(dir.path().join(SPOOL_FILE))?, expected);
    assert_ne!(metadata(dir.path().join(SPOOL_FILE))?.ino(), before);
    assert!(!dir.path().join(SPOOL_TMP_FILE).exists());
    Ok(())
}


#[test]
fn a_rotation_keeps_the_last_backfill_windows_and_drops_an_unterminated_tail() -> TestResult {
    let dir = tempfile::tempdir()?;
    let numbered: String = (0..OVER_CAP_LINES).map(|i| format!("{i:0>255}\n")).collect();
    write(dir.path().join(SPOOL_FILE), format!("{numbered}partial"))?;
    write_spool(dir.path(), b"fresh\n")?;
    let rotated = read_to_string(dir.path().join(SPOOL_FILE))?;
    let lines: Vec<&str> = rotated.lines().collect();
    assert_eq!(lines.len(), BACKFILL_LINES + 1);
    assert_eq!(
        lines.first().copied(),
        Some(format!("{:0>255}", OVER_CAP_LINES - BACKFILL_LINES).as_str())
    );
    assert_eq!(lines.last().copied(), Some("fresh"));
    assert!(!rotated.contains("partial"));
    Ok(())
}


#[test]
fn a_rotation_that_cannot_stage_keeps_the_old_spool() -> TestResult {
    let dir = tempfile::tempdir()?;
    let numbered: String = (0..OVER_CAP_LINES).map(|i| format!("{i:0>255}\n")).collect();
    write(dir.path().join(SPOOL_FILE), &numbered)?;
    create_dir(dir.path().join(SPOOL_TMP_FILE))?;
    assert!(write_spool(dir.path(), b"fresh\n").is_err());
    assert_eq!(read_to_string(dir.path().join(SPOOL_FILE))?, numbered);
    Ok(())
}


#[test]
fn a_replaced_spool_is_a_new_file() -> TestResult {
    let dir = tempfile::tempdir()?;
    write_spool(dir.path(), b"one\n")?;
    let before = metadata(dir.path().join(SPOOL_FILE))?.ino();
    replace_spool(dir.path(), b"two\n")?;
    let after = metadata(dir.path().join(SPOOL_FILE))?.ino();
    assert_ne!(before, after);
    Ok(())
}


#[test]
fn spool_errors_are_returned() -> TestResult {
    let dir = tempfile::tempdir()?;
    let missing = dir.path().join("absent");
    assert!(write_spool(&missing, b"x\n").is_err());
    assert!(replace_spool(&missing, b"x\n").is_err());
    let file = dir.path().join("file");
    write(&file, b"x")?;
    assert!(spool_len(&file.join("child")).is_err());
    create_dir(dir.path().join(SPOOL_FILE))?;
    assert!(write_spool(dir.path(), b"x\n").is_err());
    Ok(())
}


#[tokio::test]
async fn a_window_is_written_under_the_minute_start() -> TestResult {
    let spool = tempfile::tempdir()?;
    let server = server_with(&yaml_for(spool.path()), new_sampling(now, write_spool))?;
    dispatch_window(&server, &summary());
    let text = read_to_string(spool.path().join(SPOOL_FILE))?;
    let stamp = format!("{{\"@timestamp\":{},", window_start(FIXED_NOW + 1));
    assert_eq!(text.lines().count(), MAX_ROWS_PER_WINDOW);
    assert!(text.lines().all(|line| line.starts_with(&stamp)));
    Ok(())
}


#[tokio::test]
async fn nothing_is_written_without_a_spool_dir() -> TestResult {
    let server = server_with(BASE_YAML, new_sampling(now, failing_spool))?;
    dispatch_window(&server, &summary());
    assert_eq!(server.sampling.skipped.load(Ordering::Relaxed), 0);
    Ok(())
}


#[tokio::test]
async fn failed_windows_are_counted_into_the_next_row() -> TestResult {
    let spool = tempfile::tempdir()?;
    let yaml = yaml_for(spool.path());
    let failing = server_with(&yaml, new_sampling(now, failing_spool))?;
    (0..SKIPPED_BEFORE).for_each(|_| dispatch_window(&failing, &summary()));
    assert_eq!(failing.sampling.skipped.load(Ordering::Relaxed), SKIPPED_BEFORE);
    let recovered = server_with(&yaml, new_sampling(now, write_spool))?;
    recovered.sampling.skipped.store(SKIPPED_BEFORE, Ordering::Relaxed);
    dispatch_window(&recovered, &summary());
    let text = read_to_string(spool.path().join(SPOOL_FILE))?;
    let last = text.lines().last().ok_or("no line")?;
    assert!(last.contains("\"value\":3,"));
    assert_eq!(recovered.sampling.skipped.load(Ordering::Relaxed), 0);
    Ok(())
}


#[tokio::test]
async fn a_clock_before_the_epoch_loses_the_window() -> TestResult {
    let spool = tempfile::tempdir()?;
    let server = server_with(&yaml_for(spool.path()), new_sampling(no_clock, write_spool))?;
    dispatch_window(&server, &summary());
    assert_eq!(server.sampling.skipped.load(Ordering::Relaxed), 1);
    assert!(!spool.path().join(SPOOL_FILE).exists());
    Ok(())
}


#[test]
fn the_real_sampling_writes_the_real_spool() -> TestResult {
    let sampling = real_sampling();
    let dir = tempfile::tempdir()?;
    (sampling.spool)(dir.path(), b"x\n")?;
    assert_eq!(read_to_string(dir.path().join(SPOOL_FILE))?, "x\n");
    assert!((sampling.wall)().is_some());
    Ok(())
}


#[test]
fn a_heartbeat_tick_and_a_sample_window_do_not_reset_each_other() -> TestResult {
    let spool = tempfile::tempdir()?;
    let server = server_with(&yaml_for(spool.path()), new_sampling(now, write_spool))?;
    let unreached = Beating {
        reached: false,
        ..Beating::default()
    };
    bump(&server.counters.window_upstream_ok);
    record(&server.counters, End::Completed);
    let window = take_summary(&server);
    assert_eq!(window.completed, 1);
    dispatch_window(&server, &window);
    assert!(spool.path().join(SPOOL_FILE).exists());
    assert!(heartbeat_tick(&server, unreached, SystemTime::now()).reached);
    record(&server.counters, End::ConnectFailed);
    let beating = heartbeat_tick(&server, Beating::default(), SystemTime::now());
    assert!(!beating.reached);
    assert_eq!(take_summary(&server).connect_failed, 1);
    Ok(())
}
