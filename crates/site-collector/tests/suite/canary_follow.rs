use crate::types::TestResult;
use ndr::error::NdrError;
use ndr::follow::{follower_at_start, open_eve};
use ndr::model::{FollowCounts, Follower};
use site_collector::canary_follow::{fault_of, follow_limits, missed_of, unseen_files};
use site_collector::canary_model::{
    LogFault, CANARY_DEDUPE_MS, CANARY_LINES_PER_TICK, CANARY_MAX_ELEMENTS, CANARY_MAX_EVENTS_PER_WINDOW, CANARY_MAX_LINE_BYTES, CANARY_MAX_SOURCES,
    CANARY_SUMMARY_MS, LOG_BACKUPS, MAX_TICKS_PER_ROUND,
};
use std::error::Error;
use std::fs;
use std::io;
use std::path::Path;
use std::sync::Arc;
use tempfile::tempdir;


const MINUTE_MS: u64 = 60_000;


const LINE_BYTES: usize = 262_144;


const LINES: usize = 256;


const TICKS: usize = 16;


const SOURCES: usize = 4_096;


const ELEMENTS: usize = 4_096;


const EVENTS: u64 = 15;


const BACKUPS: usize = 3;


const FIVE: u64 = 5;


const DISTINCT: [u64; 7] = [1, 10, 100, 1_000, 10_000, 100_000, 1_000_000];


fn follower(path: &Path) -> Result<Follower, Box<dyn Error>> {
    Ok(follower_at_start(open_eve(path)?.ok_or("no file")?)?)
}


#[test]
fn the_production_limits_are_the_documented_ones() -> TestResult {
    let limits = follow_limits();
    assert_eq!(
        (limits.max_line_bytes, limits.max_lines_per_tick, limits.max_files_per_tick),
        (LINE_BYTES, LINES, LINES)
    );
    assert_eq!(
        (CANARY_MAX_LINE_BYTES, CANARY_LINES_PER_TICK, MAX_TICKS_PER_ROUND),
        (LINE_BYTES, LINES, TICKS)
    );
    assert_eq!((CANARY_DEDUPE_MS, CANARY_SUMMARY_MS), (MINUTE_MS, MINUTE_MS));
    assert_eq!((CANARY_MAX_SOURCES, CANARY_MAX_EVENTS_PER_WINDOW), (SOURCES, EVENTS));
    assert_eq!((CANARY_MAX_ELEMENTS, LOG_BACKUPS), (ELEMENTS, BACKUPS));
    Ok(())
}


#[test]
fn every_loss_the_follower_reports_is_in_the_sum_and_the_rest_is_not() -> TestResult {
    let [unread, bytes, missed, refused, truncated, down, device] = DISTINCT;
    let counts = FollowCounts {
        malformed: FIVE,
        rotations: FIVE,
        rotated_unread_bytes: unread,
        missed_bytes: bytes,
        successors_missed: missed,
        successors_refused: refused,
        eve_truncated: truncated,
        rotated_while_down: down,
        device_changed: device,
    };
    assert_eq!(missed_of(&counts), DISTINCT.iter().sum::<u64>());
    let endless = FollowCounts {
        missed_bytes: u64::MAX,
        ..counts
    };
    assert_eq!(missed_of(&endless), u64::MAX);
    Ok(())
}


#[test]
fn the_files_between_two_rotations_are_read_off_their_names() -> TestResult {
    let dir = tempdir()?;
    let log = dir.path().join("opencanary.log");
    let name = |index: usize| dir.path().join(format!("opencanary.log.{index}"));
    fs::write(&log, "new\n")?;
    (1..=LOG_BACKUPS).try_for_each(|index| fs::write(name(index), "old\n"))?;
    let newest = follower(&log)?;
    (1..=LOG_BACKUPS).try_for_each(|index| -> TestResult {
        let held = follower(&name(index))?;
        assert_eq!(unseen_files(&log, &held, &newest), index as u64 - 1, "{index}");
        let waiting = Follower {
            next: Some(Arc::clone(&newest.file)),
            next_inode: newest.inode,
            ..held.clone()
        };
        assert_eq!(unseen_files(&log, &held, &waiting), index as u64 - 1, "{index}");
        assert_eq!(unseen_files(&log, &waiting, &newest), 0);
        assert_eq!(unseen_files(&log, &held, &held), 0);
        Ok(())
    })?;
    let gone = follower(&name(LOG_BACKUPS))?;
    fs::remove_file(name(LOG_BACKUPS))?;
    assert_eq!(unseen_files(&log, &gone, &newest), 1);
    let shifted = follower(&name(1))?;
    assert_eq!(unseen_files(&log, &newest, &shifted), 1, "names in the wrong order prove nothing");
    Ok(())
}


#[test]
fn a_missing_a_refused_and_an_unreadable_log_are_told_apart() -> TestResult {
    let cases = [
        (NdrError::EveMissing, LogFault::Absent),
        (NdrError::EveNotRegular, LogFault::Refused),
        (NdrError::EveShared, LogFault::Refused),
        (NdrError::Eve(io::ErrorKind::PermissionDenied.into()), LogFault::Unreadable),
    ];
    cases.into_iter().for_each(|(error, fault)| assert_eq!(fault_of(&error), fault));
    Ok(())
}
