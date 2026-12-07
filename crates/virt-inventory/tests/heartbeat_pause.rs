#![cfg(unix)]


#[path = "common/types.rs"]
mod types;


use std::fs;
use std::future::{pending, ready};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, SystemTime};
use tempfile::tempdir;
use types::TestResult;
use virt_inventory::cmdb_sync::SyncReport;
use virt_inventory::heartbeat::{conclude_round, initial_heartbeat, pause_beating, Heartbeat, MAX_WAIT_STEPS};
use virt_inventory::model::{RoundReport, Skipped};
use virt_inventory::types::{InterruptWait, WaitFuture};


const A_DAY: Duration = Duration::from_secs(86_400);


const FRESH_AFTER: Duration = Duration::from_secs(172_800);


const OWNER_ONLY: u32 = 0o600;


const LONGEST_SECONDS: u64 = 86_400;


const SIXTY: u64 = 60;


const THIRTY: u64 = 30;


const TWO_PERIODS_AND_A_SECOND: u64 = 121;


const A_STEP_AND_A_HALF: u64 = 90;


static ROOT: OnceLock<PathBuf> = OnceLock::new();


fn beat_of(root: &Path) -> PathBuf {
    root.join("beat")
}


fn age(path: &Path) -> TestResult {
    fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(OWNER_ONLY)
        .open(path)?
        .set_modified(SystemTime::UNIX_EPOCH + A_DAY)?;
    Ok(())
}


fn fresh(path: &Path) -> bool {
    fs::metadata(path)
        .and_then(|metadata| metadata.modified())
        .is_ok_and(|time| time > SystemTime::UNIX_EPOCH + FRESH_AFTER)
}


fn marks_of(root: &Path) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let mut names = fs::read_dir(root.join("marks"))?
        .map(|entry| entry.map(|found| found.file_name().to_string_lossy().into_owned()))
        .collect::<Result<Vec<String>, _>>()?;
    names.sort();
    Ok(names)
}


fn record(root: &Path, duration: Duration) -> TestResult {
    let seen = marks_of(root)?.len();
    let touched = if fresh(&beat_of(root)) { "touched" } else { "untouched" };
    age(&beat_of(root))?;
    fs::write(root.join("marks").join(format!("{seen:05}-{}-{touched}", duration.as_secs())), b"")?;
    Ok(())
}


fn recording_wait(duration: Duration) -> WaitFuture {
    match ROOT.get().map_or(Ok(()), |root| record(root, duration)) {
        Ok(()) => Box::pin(ready(())),
        Err(_) => Box::pin(pending()),
    }
}


fn good() -> Result<RoundReport, virt_inventory::error::RoundError> {
    Ok(RoundReport {
        sync: SyncReport::default(),
        skipped: Skipped::default(),
    })
}


fn healthy(path: Option<&Path>) -> Heartbeat {
    let mut heartbeat = initial_heartbeat(path.map(Path::to_path_buf));
    conclude_round(&mut heartbeat, &good());
    heartbeat
}


fn restart_marks(root: &Path) -> TestResult {
    fs::remove_dir_all(root.join("marks"))?;
    fs::create_dir(root.join("marks"))?;
    age(&beat_of(root))
}


#[test]
fn the_pause_is_cut_in_heartbeat_periods_and_touches_after_each_step() -> TestResult {
    let dir = tempdir()?;
    let root = ROOT.get_or_init(|| dir.path().to_path_buf());
    fs::create_dir(root.join("marks"))?;
    age(&beat_of(root))?;
    let runtime = tokio::runtime::Builder::new_current_thread().enable_time().build()?;
    let mut never: InterruptWait = Box::pin(pending());
    let mut heartbeat = healthy(Some(&beat_of(root)));
    age(&beat_of(root))?;
    let seconds = Duration::from_secs(SIXTY + A_STEP_AND_A_HALF);
    runtime.block_on(pause_beating(recording_wait, seconds, &mut never, &mut heartbeat))?;
    assert_eq!(
        marks_of(root)?,
        [
            format!("00000-{SIXTY}-untouched"),
            format!("00001-{SIXTY}-touched"),
            format!("00002-{THIRTY}-touched")
        ]
    );
    assert!(fresh(&beat_of(root)));
    restart_marks(root)?;
    let mut longest = healthy(Some(&beat_of(root)));
    runtime.block_on(pause_beating(
        recording_wait,
        Duration::from_secs(LONGEST_SECONDS),
        &mut never,
        &mut longest,
    ))?;
    assert_eq!(marks_of(root)?.len() as u64, MAX_WAIT_STEPS);
    restart_marks(root)?;
    let mut without = healthy(None);
    runtime.block_on(pause_beating(recording_wait, seconds, &mut never, &mut without))?;
    assert_eq!(marks_of(root)?, [format!("00000-{}-untouched", SIXTY + A_STEP_AND_A_HALF)]);
    restart_marks(root)?;
    let mut remainder = healthy(Some(&beat_of(root)));
    age(&beat_of(root))?;
    runtime.block_on(pause_beating(
        recording_wait,
        Duration::from_secs(TWO_PERIODS_AND_A_SECOND),
        &mut never,
        &mut remainder,
    ))?;
    assert_eq!(
        marks_of(root)?,
        [
            format!("00000-{SIXTY}-untouched"),
            format!("00001-{SIXTY}-touched"),
            "00002-1-touched".to_string()
        ]
    );
    Ok(())
}
