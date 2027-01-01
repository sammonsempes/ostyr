use crate::run::{no_systemctl, write_files};
use crate::support::{captured_logs, lines, scoped_logging, unused_root};
use crate::types::TestResult;
use agent_channel::blocking::spawn_named;
use agent_channel::types::PauseFuture;
use agent_linux::app::{production_injected, run_linux_with};
use agent_linux::error::SourceError;
use agent_linux::model::{RulesEnv, RulesMemory, RulesState, SourceSettings, SuricataSettings};
use agent_linux::sensor::SENSOR_DATASET;
use agent_linux::suricata_rules::{
    is_told, look, parse_date, read_date, remembered, rules_action, rules_line, run_rules, state_at, RULES_DATASET, RULES_DATE_PATH,
};
use agent_linux::types::{SharedSource, SharedSuricata, SpoolLock};
use arc_swap::ArcSwap;
use rustix::fs::{mkfifoat, Mode, CWD};
use serde_json::Value;
use std::fs::{self, Permissions};
use std::io;
use std::os::unix::fs::{chown, symlink, PermissionsExt};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tempfile::{tempdir, TempDir};


const HOUR: u64 = 3_600;


const DAY: u64 = 86_400;


/// 2026-12-26, a wall clock no test reads from the host.
const WALL: u64 = 1_798_243_200;


const MINUTES_IN_AN_HOUR: u64 = 60;


const TWO: u64 = 2;


const THREE: u64 = 3;


const SIX: u64 = 6;


const SEVEN: u64 = 7;


const EIGHT: u64 = 8;


const TEN: u64 = 10;


const HOURS_23: u64 = 23;


const HOURS_25: u64 = 25;


const HOURS_IN_TWO_DAYS: u64 = 48;


const NOBODY: u32 = 65_534;


const ALL_WRITE: u32 = 0o666;


const GROUP_WRITES: u32 = 0o775;


const ENVELOPE_LIMIT: usize = 1_000_000;


struct Rig {
    dir: TempDir,
    env: Arc<RulesEnv>,
    monotonic: Arc<AtomicU64>,
    suricata: SharedSuricata,
    source: SharedSource,
}


fn rig() -> Result<Rig, Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let env = RulesEnv {
        path: dir.path().join("updated"),
        spool: dir.path().join("spool"),
        sending: dir.path().join("spool.sending"),
        lock: SpoolLock::default(),
        spawn: spawn_named,
        host: Some("pc-1".to_owned()),
    };
    Ok(Rig {
        dir,
        env: Arc::new(env),
        monotonic: Arc::default(),
        suricata: Arc::new(ArcSwap::from_pointee(section(true))),
        source: Arc::new(ArcSwap::from_pointee(SourceSettings::default())),
    })
}


fn section(enabled: bool) -> SuricataSettings {
    SuricataSettings {
        enabled,
        ..SuricataSettings::default()
    }
}


fn dated(rig: &Rig, date: u64) -> io::Result<()> {
    fs::write(&rig.env.path, format!("{date}\n"))
}


/// The production loop for `hours` hours of a clock that moves with its pauses only.
async fn run_hours(rig: &Rig, hours: u64) -> Result<(), SourceError> {
    let (clock, wall, moved) = (Arc::clone(&rig.monotonic), Arc::clone(&rig.monotonic), Arc::clone(&rig.monotonic));
    let pause = move |delay: Duration| -> PauseFuture {
        moved.fetch_add(delay.as_secs(), Ordering::SeqCst);
        Box::pin(async {})
    };
    run_rules(
        &rig.suricata,
        &rig.source,
        &rig.env,
        hours * MINUTES_IN_AN_HOUR,
        &pause,
        &move || clock.load(Ordering::SeqCst),
        &move || WALL + wall.load(Ordering::SeqCst),
    )
    .await
}


fn actions(rig: &Rig) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    if rig.env.spool.exists() {
        lines(&rig.env.spool)?
            .iter()
            .map(|line| {
                let event: Value = serde_json::from_str(line)?;
                Ok(event.pointer("/event/action").and_then(Value::as_str).ok_or("no action")?.to_owned())
            })
            .collect()
    } else {
        Ok(Vec::new())
    }
}


#[test]
fn seven_days_are_fresh_and_a_date_more_than_a_day_ahead_says_nothing() -> TestResult {
    for (date, state) in [
        (Some(WALL), RulesState::Fresh),
        (Some(WALL - SIX * DAY), RulesState::Fresh),
        (Some(WALL - SEVEN * DAY), RulesState::Fresh),
        (Some(WALL - SEVEN * DAY - 1), RulesState::Old),
        (Some(WALL - EIGHT * DAY), RulesState::Old),
        (Some(0), RulesState::Old),
        (Some(WALL + HOURS_23 * HOUR), RulesState::Fresh),
        (Some(WALL + DAY), RulesState::Fresh),
        (Some(WALL + DAY + 1), RulesState::Unknown),
        (Some(WALL + HOURS_25 * HOUR), RulesState::Unknown),
        (Some(u64::MAX), RulesState::Unknown),
        (None, RulesState::Unknown),
    ] {
        assert_eq!(state_at(date, WALL), state, "{date:?}");
    }
    Ok(())
}


#[test]
fn a_date_is_digits_and_at_most_one_line_feed() -> TestResult {
    for (bytes, date) in [
        (b"1798243200\n".as_slice(), Some(WALL)),
        (b"1798243200", Some(WALL)),
        (b"1798243200\n\n", None),
        (b"", None),
        (b"\n", None),
        (b"17982432x0\n", None),
        (b"+1798243200\n", None),
        (b" 1798243200\n", None),
        (b"1798243200\r\n", None),
        (b"99999999999999999999999\n", None),
        (b"\xff\n", None),
    ] {
        assert_eq!(parse_date(bytes), date, "{bytes:?}");
    }
    Ok(())
}


#[test]
fn a_file_of_33_bytes_a_link_a_pipe_a_directory_and_another_owner_give_no_date_and_no_wait() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    let path = &rig.env.path;
    assert_eq!(read_date(path), None);
    fs::write(path, format!("{WALL:032}"))?;
    assert_eq!(read_date(path), Some(WALL));
    fs::write(path, format!("{WALL:033}"))?;
    assert_eq!(read_date(path), None);
    fs::remove_file(path)?;
    let real = rig.dir.path().join("real");
    fs::write(&real, format!("{WALL}\n"))?;
    symlink(&real, path)?;
    assert_eq!(read_date(path), None);
    fs::remove_file(path)?;
    mkfifoat(CWD, path, Mode::from_raw_mode(ALL_WRITE))?;
    assert_eq!(read_date(path), None);
    fs::remove_file(path)?;
    fs::create_dir(path)?;
    assert_eq!(read_date(path), None);
    fs::remove_dir(path)?;
    fs::rename(&real, path)?;
    assert_eq!(read_date(path), Some(WALL));
    fs::set_permissions(path, Permissions::from_mode(ALL_WRITE))?;
    assert_eq!(read_date(path), None);
    fs::remove_file(path)?;
    dated(&rig, WALL)?;
    chown(path, Some(NOBODY), None)?;
    assert_eq!(read_date(path), None);
    fs::remove_file(path)?;
    dated(&rig, WALL)?;
    fs::set_permissions(rig.dir.path(), Permissions::from_mode(GROUP_WRITES))?;
    assert_eq!(read_date(path), None);
    Ok(())
}


#[test]
fn a_refused_file_is_logged_without_its_text() -> TestResult {
    let rig = rig()?;
    fs::write(&rig.env.path, "SECRETMARK-SECRETMARK-SECRETMARK-SECRETMARK")?;
    let mut date = Some(0);
    let logs = captured_logs(|| date = read_date(&rig.env.path))?;
    assert_eq!(date, None);
    assert!(logs.contains("date of the Suricata rules not read") && !logs.contains("SECRETMARK"));
    Ok(())
}


#[tokio::test]
async fn old_rules_are_told_at_once_and_then_once_a_day() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    dated(&rig, WALL - EIGHT * DAY)?;
    run_hours(&rig, 1).await?;
    assert_eq!(actions(&rig)?, ["rules_old"]);
    run_hours_from_the_start(&rig, HOURS_IN_TWO_DAYS).await?;
    assert_eq!(actions(&rig)?, ["rules_old", "rules_old"]);
    Ok(())
}


async fn run_hours_from_the_start(rig: &Rig, hours: u64) -> Result<(), Box<dyn std::error::Error>> {
    fs::remove_file(&rig.env.spool)?;
    rig.monotonic.store(0, Ordering::SeqCst);
    run_hours(rig, hours).await?;
    Ok(())
}


#[tokio::test]
async fn a_missing_date_waits_an_hour_and_is_told_once_a_day() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    run_hours(&rig, 1).await?;
    assert!(actions(&rig)?.is_empty());
    let rig_two = self::rig()?;
    run_hours(&rig_two, TWO).await?;
    assert_eq!(actions(&rig_two)?, ["rules_unknown"]);
    let rig_long = self::rig()?;
    run_hours(&rig_long, HOURS_25).await?;
    assert_eq!(actions(&rig_long)?, ["rules_unknown"]);
    let rig_longer = self::rig()?;
    run_hours(&rig_longer, HOURS_25 + 1).await?;
    assert_eq!(actions(&rig_longer)?, ["rules_unknown", "rules_unknown"]);
    Ok(())
}


/// The setting is read each minute, the file each hour.
#[tokio::test]
async fn the_file_is_looked_at_once_an_hour() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    dated(&rig, WALL)?;
    let (clock, moved, wall_reads) = (Arc::clone(&rig.monotonic), Arc::clone(&rig.monotonic), Arc::new(AtomicU64::new(0)));
    let counted = Arc::clone(&wall_reads);
    let pause = move |delay: Duration| -> PauseFuture {
        moved.fetch_add(delay.as_secs(), Ordering::SeqCst);
        Box::pin(async {})
    };
    run_rules(
        &rig.suricata,
        &rig.source,
        &rig.env,
        TWO * MINUTES_IN_AN_HOUR + 1,
        &pause,
        &move || clock.load(Ordering::SeqCst),
        &move || {
            counted.fetch_add(1, Ordering::SeqCst);
            WALL
        },
    )
    .await?;
    assert_eq!(wall_reads.load(Ordering::SeqCst), THREE);
    assert!(actions(&rig)?.is_empty());
    Ok(())
}


/// The states of the looks in order, a look an hour, and whether each queue took its line; the actions told.
fn told(looks: &[(RulesState, bool)]) -> Vec<&'static str> {
    let (_, words) = looks
        .iter()
        .zip(0..)
        .fold((RulesMemory::default(), Vec::new()), |(memory, mut words), ((state, room), hour)| {
            let now = hour * HOUR;
            let queued = is_told(&memory, *state, now) && *room;
            if queued {
                words.push(rules_action(*state));
            }
            (remembered(memory, *state, queued, now), words)
        });
    words
}


#[test]
fn a_change_is_told_once_and_a_line_the_queue_refused_at_the_next_look() -> TestResult {
    use RulesState::{Fresh, Old, Unknown};
    for (looks, expected) in [
        (vec![(Fresh, true), (Fresh, true)], vec![]),
        (vec![(Old, true), (Fresh, true), (Fresh, true)], vec!["rules_old", "rules_fresh"]),
        (vec![(Fresh, true), (Old, true), (Old, true)], vec!["rules_old"]),
        (vec![(Fresh, true), (Unknown, true), (Unknown, true)], vec!["rules_unknown"]),
        (vec![(Fresh, true), (Unknown, true), (Fresh, true)], vec!["rules_unknown", "rules_fresh"]),
        (vec![(Unknown, true), (Fresh, true), (Fresh, true)], vec![]),
        (vec![(Unknown, true), (Old, true)], vec!["rules_old"]),
        (
            vec![(Unknown, true), (Unknown, false), (Unknown, true), (Unknown, true)],
            vec!["rules_unknown"],
        ),
        (vec![(Old, false), (Old, true), (Old, true)], vec!["rules_old"]),
        (
            vec![(Old, true), (Fresh, false), (Fresh, true), (Fresh, true)],
            vec!["rules_old", "rules_fresh"],
        ),
        (vec![(Old, true), (Fresh, false), (Old, true)], vec!["rules_old"]),
        (
            vec![(Old, true), (Unknown, true), (Old, true), (Unknown, true)],
            vec!["rules_old", "rules_unknown", "rules_old", "rules_unknown"],
        ),
    ] {
        assert_eq!(told(&looks), expected, "{looks:?}");
    }
    Ok(())
}


/// The hold is an hour of its own, whatever the time between two looks.
#[test]
fn a_first_unknown_waits_the_whole_hour() -> TestResult {
    let memory = RulesMemory {
        unknown_since: Some(TEN),
        ..RulesMemory::default()
    };
    assert!(!is_told(&memory, RulesState::Unknown, TEN + HOUR - 1));
    assert!(is_told(&memory, RulesState::Unknown, TEN + HOUR));
    assert!(!is_told(&RulesMemory::default(), RulesState::Unknown, HOUR));
    let later = remembered(memory, RulesState::Unknown, false, HOUR);
    assert_eq!((later.unknown_since, later.looked_at), (Some(TEN), Some(HOUR)));
    Ok(())
}


#[tokio::test]
async fn a_full_queue_keeps_the_line_for_the_next_look() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    dated(&rig, WALL - EIGHT * DAY)?;
    rig.source.store(Arc::new(SourceSettings {
        max_spool_bytes: 1,
        ..SourceSettings::default()
    }));
    run_hours(&rig, 1).await?;
    assert!(actions(&rig)?.is_empty());
    let first = look(&rig.env, RulesMemory::default(), 1, 0, WALL)?;
    assert_eq!((first.looked_at, first.told), (Some(0), None));
    let second = look(&rig.env, first, SourceSettings::default().max_spool_bytes, HOUR, WALL)?;
    assert_eq!(second.told, Some((RulesState::Old, HOUR)));
    assert_eq!(actions(&rig)?, ["rules_old"]);
    Ok(())
}


/// Off: the date is never read (the wall clock is not either), what was known is forgotten; on again by a reload: told within a minute.
#[tokio::test]
async fn a_section_off_reads_nothing_and_a_reload_turns_the_look_on() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    dated(&rig, WALL - EIGHT * DAY)?;
    rig.suricata.store(Arc::new(section(false)));
    run_rules(&rig.suricata, &rig.source, &rig.env, TEN, &|_| Box::pin(async {}), &|| 0, &|| u64::MAX).await?;
    assert!(actions(&rig)?.is_empty());
    let (switched, polls) = (Arc::clone(&rig.suricata), AtomicU64::new(0));
    let pause = move |_delay: Duration| -> PauseFuture {
        let poll = polls.fetch_add(1, Ordering::SeqCst);
        switched.store(Arc::new(section(poll != 1)));
        Box::pin(async {})
    };
    run_rules(&rig.suricata, &rig.source, &rig.env, THREE + 1, &pause, &|| 0, &|| WALL).await?;
    assert_eq!(actions(&rig)?, ["rules_old", "rules_old"]);
    Ok(())
}


/// Fresh and old in turn, once because the file changes and once because the wall clock jumps: one line a look, the first fresh one has none.
#[tokio::test]
async fn a_file_or_a_clock_that_changes_at_each_look_gives_at_most_one_line_a_look() -> TestResult {
    let _log = scoped_logging();
    for (file_step, clock_step) in [(EIGHT * DAY, 0), (0, EIGHT * DAY)] {
        let rig = rig()?;
        dated(&rig, WALL)?;
        let (clock, wall, moved, path) = (
            Arc::clone(&rig.monotonic),
            Arc::clone(&rig.monotonic),
            Arc::clone(&rig.monotonic),
            rig.env.path.clone(),
        );
        let pause = move |delay: Duration| -> PauseFuture {
            let next = moved.fetch_add(delay.as_secs(), Ordering::SeqCst) + delay.as_secs();
            let written = fs::write(&path, format!("{}\n", WALL - (next / HOUR) % TWO * file_step));
            assert!(written.is_ok());
            Box::pin(async {})
        };
        run_rules(
            &rig.suricata,
            &rig.source,
            &rig.env,
            HOURS_25 * MINUTES_IN_AN_HOUR,
            &pause,
            &move || clock.load(Ordering::SeqCst),
            &move || WALL + (wall.load(Ordering::SeqCst) / HOUR) % TWO * clock_step,
        )
        .await?;
        assert_eq!(actions(&rig)?.len(), usize::try_from(HOURS_25 - 1)?);
    }
    Ok(())
}


fn refuse_thread(_name: &'static str, _job: Box<dyn FnOnce() + Send + 'static>) -> io::Result<()> {
    Err(io::Error::other("no threads"))
}


#[tokio::test]
async fn a_look_whose_thread_is_refused_is_tried_again_and_a_failing_write_ends_the_loop() -> TestResult {
    let mut rig = rig()?;
    dated(&rig, WALL - EIGHT * DAY)?;
    let refused = RulesEnv {
        spawn: refuse_thread,
        ..RulesEnv::clone(&rig.env)
    };
    let kept = std::mem::replace(&mut rig.env, Arc::new(refused));
    let runtime = tokio::runtime::Handle::current();
    let _log = scoped_logging();
    assert!(runtime.runtime_flavor() == tokio::runtime::RuntimeFlavor::CurrentThread);
    run_hours(&rig, 1).await?;
    assert!(actions(&rig)?.is_empty());
    rig.env = kept;
    fs::create_dir(&rig.env.spool)?;
    assert!(run_hours(&rig, 1).await.is_err());
    Ok(())
}


#[test]
fn the_line_passes_the_check_of_the_store_and_holds_fixed_words() -> TestResult {
    for (state, action) in [
        (RulesState::Fresh, "rules_fresh"),
        (RulesState::Old, "rules_old"),
        (RulesState::Unknown, "rules_unknown"),
    ] {
        let line = rules_line(state, "2026-12-26T10:00:00Z", Some("pc-1"));
        assert_eq!(
            serde_json::from_str::<Value>(&line)?,
            serde_json::json!({
                "@timestamp": "2026-12-26T10:00:00Z",
                "ecs": {"version": core_audit::ecs::ECS_VERSION},
                "event": {"kind": "event", "category": ["host"], "type": ["info"], "dataset": "ostyr.suricata_rules", "action": action},
                "host": {"name": "pc-1", "hostname": "pc-1"},
            })
        );
        assert!(siem_ingest::parse::check_message(line.as_bytes(), ENVELOPE_LIMIT).is_ok());
        assert!(!action.starts_with("sensor_"));
    }
    assert_ne!(RULES_DATASET, SENSOR_DATASET);
    Ok(())
}


#[tokio::test]
async fn the_running_agent_tells_that_the_rules_are_old_only_with_the_section_on() -> TestResult {
    let _log = scoped_logging();
    let dir = tempdir()?;
    let config = write_files(dir.path())?;
    let date = dir.path().join("updated");
    fs::write(&date, format!("{}\n", agent_channel::agent_app::now_seconds() - TEN * DAY))?;
    let text = fs::read_to_string(&config)?;
    for (enabled, expected) in [(false, 0), (true, 1)] {
        fs::write(
            &config,
            format!("{text}suricata: {{enabled: {enabled}, eve_path: {}/absent}}\n", dir.path().display()),
        )?;
        let injected = agent_linux::app::Injected {
            rules_date: date.clone(),
            ..production_injected(unused_root())
        };
        run_linux_with(&config, 1, &|_| Box::pin(async {}), no_systemctl, std::future::pending(), injected).await?;
        let found = lines(&dir.path().join("spool"))?;
        assert_eq!(found.iter().filter(|line| line.contains("rules_old")).count(), expected);
    }
    Ok(())
}


#[test]
fn the_production_agent_reads_the_date_the_job_writes() -> TestResult {
    assert_eq!(production_injected(unused_root()).rules_date, PathBuf::from(RULES_DATE_PATH));
    assert_eq!(RULES_DATE_PATH, "/var/lib/ostyr-suricata-rules/updated");
    Ok(())
}
