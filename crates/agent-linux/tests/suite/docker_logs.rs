use crate::support::{captured_logs, scoped_logging};
use crate::types::TestResult;
use agent_channel::app::{reload_context, shared_log_audit};
use agent_channel::blocking::spawn_named;
use agent_channel::types::PauseFuture;
use agent_linux::cursor::open_state_dir;
use agent_linux::docker_logs::{
    add_counts, admit, age_cursors, cursor_base, cursor_names, docker_limits, docker_pause, docker_round, docker_spool_cap, first_follower,
    follow_counts, handle_trusted, idle_after, is_container_id, judge_dir, log_counts, log_path, newcomers, release_idle, run_docker, scan_dir,
    share_lines, tick_budgets, CURSOR_GRACE_ROUNDS, DOCKER_CURSOR_SUFFIX, DOCKER_DISABLED_RECHECK_SECONDS, DOCKER_IDLE_RELEASE_ROUNDS,
    DOCKER_LINE_BYTES, DOCKER_SPOOL_DIVISOR, MAX_DIR_ENTRIES, MAX_STATE_ENTRIES,
};
use agent_linux::error::SourceError;
use agent_linux::model::{DockerCounts, DockerEnv, DockerFollowed, DockerHeld, DockerLogsSettings, DockerNames, SourceSettings};
use agent_linux::settings::{add_docker_subscriber, invalid_docker_logs_settings, open_settings_engine};
use agent_linux::suricata::{tick_lines, SURICATA_TICK_LINES as DOCKER_TICK_LINES};
use agent_linux::types::{SharedDocker, SharedSource};
use arc_swap::ArcSwap;
use core_audit::log::open_file_log;
use core_config::reload::{reload, ReloadOutcome};
use ndr::model::FollowCounts;
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{chown, symlink};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tempfile::{tempdir, TempDir};


const BIG_SPOOL: u64 = 100_000_000;


const LINE_LIMIT: usize = 100_000;


const MODEST_CAP: u64 = 10_000;


const FILLER_BYTES: usize = 9_900;


const SECOND_ROUNDS: usize = 12;


const FLEET: usize = 128;


const BIG_MESSAGE_BYTES: usize = 2_000;


const CAP_BELOW_BIG: u64 = 1_000;


const WIDE_LINE_LIMIT: usize = 20_000;


const TENS: usize = 10;


const TWO: u64 = 2;


const THREE: u64 = 3;


const FOUR: u64 = 4;


const FIVE: u64 = 5;


const SIX: u64 = 6;


const NOBODY: u32 = 65_534;


const ELAPSED: u64 = 4;


const MANY_LINES: usize = 1_200;


const EVENTS_SHARE: u64 = 10;


const FLOOD: usize = 200;


const SMALL_FILES: u64 = 3;


const RECORD_BYTES: usize = 70_000;


const HUGE_RECORD_BYTES: usize = 140_000;


const SMALL_LINE_LIMIT: usize = 100;


const OPEN_MODE: u32 = 0o600;


const ONE_SECOND: Duration = Duration::from_secs(1);


const MARKER: &str = "SECRETMARK";


const CURSOR_NAME: &str = "cursor.docker-cursor";


const ID_CHARS: usize = 64;


const MAX_INTERVAL: u64 = 3_600;


const MAX_EVENTS: u64 = 100_000;


const MAX_FILES: u64 = 512;


const MAX_EXCLUDED: usize = 64;


const THREAD_NAME_LIMIT: usize = 15;


struct Rig {
    dir: TempDir,
    env: DockerEnv,
    containers: PathBuf,
}


fn rig() -> Result<Rig, Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let state = open_state_dir(&dir.path().join("cursor"))?;
    let containers = dir.path().join("containers");
    fs::create_dir(&containers)?;
    let env = DockerEnv {
        spool: dir.path().join("spool"),
        sending: dir.path().join("spool.sending"),
        cursor_file: dir.path().join(CURSOR_NAME),
        state: Arc::new(state),
        lock: Default::default(),
        line_limit: LINE_LIMIT,
        spawn: spawn_named,
        host: None,
    };
    Ok(Rig { dir, env, containers })
}


fn enabled(rig: &Rig) -> DockerLogsSettings {
    DockerLogsSettings {
        enabled: true,
        containers_dir: rig.containers.clone(),
        ..DockerLogsSettings::default()
    }
}


fn id_of(letter: char) -> String {
    letter.to_string().repeat(ID_CHARS)
}


fn record(number: usize) -> String {
    format!(r#"{{"log":"hello {number}\n","stream":"stdout","time":"2026-12-20T21:32:06.123456789Z"}}"#)
}


fn records(count: usize) -> Vec<String> {
    (0..count).map(record).collect()
}


fn log_file(rig: &Rig, id: &str) -> PathBuf {
    rig.containers.join(id).join(format!("{id}-json.log"))
}


fn container(rig: &Rig, id: &str, lines: &[String]) -> io::Result<()> {
    fs::create_dir_all(rig.containers.join(id))?;
    let mut text = lines.join("\n");
    if !lines.is_empty() {
        text.push('\n');
    }
    fs::write(log_file(rig, id), text)
}


fn append(path: &Path, lines: &[String]) -> io::Result<()> {
    let mut file = OpenOptions::new().append(true).open(path)?;
    file.write_all(format!("{}\n", lines.join("\n")).as_bytes())
}


fn spooled(rig: &Rig) -> Result<Vec<Value>, Box<dyn std::error::Error>> {
    match fs::read_to_string(&rig.env.spool) {
        Ok(text) => Ok(text.lines().map(serde_json::from_str).collect::<Result<_, _>>()?),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => Err(error.into()),
    }
}


fn messages(rig: &Rig) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    Ok(spooled(rig)?
        .iter()
        .filter_map(|event| event.pointer("/message").and_then(|text| text.as_str()).map(str::to_owned))
        .collect())
}


fn round(rig: &Rig, settings: &DockerLogsSettings, held: Option<DockerHeld>) -> Result<(DockerCounts, DockerHeld), SourceError> {
    let done = docker_round(&rig.env, settings, BIG_SPOOL, held)?;
    Ok((done.counts, done.held))
}


fn cursor_files(rig: &Rig) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let mut names: Vec<String> = fs::read_dir(rig.dir.path())?
        .map(|entry| entry.map(|found| found.file_name().to_string_lossy().into_owned()))
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .filter(|name| name.starts_with(CURSOR_NAME))
        .collect();
    names.sort();
    Ok(names)
}


#[test]
fn a_container_log_is_spooled_with_its_id_and_the_host_and_the_cursor_is_kept() -> TestResult {
    let _log = scoped_logging();
    let mut rig = rig()?;
    rig.env.host = Some("web-1".to_owned());
    let id = id_of('a');
    container(&rig, &id, &records(THREE as usize))?;
    let (counts, held) = round(&rig, &enabled(&rig), None)?;
    assert_eq!(counts.spooled, THREE);
    assert_eq!(held.followers.len(), 1);
    let events = spooled(&rig)?;
    let first = events.first().ok_or("no event")?;
    assert_eq!(first.pointer("/container/id").and_then(|text| text.as_str()), Some(id.as_str()));
    assert_eq!(first.pointer("/container/runtime").and_then(|text| text.as_str()), Some("docker"));
    assert_eq!(first.pointer("/host/name").and_then(|text| text.as_str()), Some("web-1"));
    assert_eq!(first.pointer("/event/dataset").and_then(|text| text.as_str()), Some("docker.log"));
    assert_eq!(cursor_files(&rig)?, vec![format!("{CURSOR_NAME}.{id}")]);
    let (again, _held) = round(&rig, &enabled(&rig), Some(held))?;
    assert_eq!(again.spooled, 0);
    Ok(())
}


#[test]
fn a_restart_replays_nothing_and_a_rotation_loses_nothing() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    let id = id_of('b');
    container(&rig, &id, &records(THREE as usize))?;
    let (_counts, _held) = round(&rig, &enabled(&rig), None)?;
    let (restarted, held) = round(&rig, &enabled(&rig), None)?;
    assert_eq!(restarted.spooled, 0);
    let path = log_file(&rig, &id);
    append(&path, &[record(FOUR as usize)])?;
    fs::rename(&path, path.with_extension("log.1"))?;
    fs::write(&path, format!("{}\n", record(FIVE as usize)))?;
    let (rotated, _held_again) = round(&rig, &enabled(&rig), Some(held))?;
    assert_eq!(rotated.spooled, TWO);
    assert_eq!(rotated.rotations, 1);
    assert_eq!(messages(&rig)?.len(), FIVE as usize);
    Ok(())
}


#[test]
fn a_restart_with_a_rotated_file_reads_the_new_one_from_its_start() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    let id = id_of('c');
    container(&rig, &id, &records(THREE as usize))?;
    let (_counts, _held) = round(&rig, &enabled(&rig), None)?;
    let path = log_file(&rig, &id);
    fs::rename(&path, path.with_extension("log.1"))?;
    fs::write(&path, format!("{}\n", record(FIVE as usize)))?;
    let (counts, _held_again) = round(&rig, &enabled(&rig), None)?;
    assert_eq!((counts.spooled, counts.rotated_while_down), (1, 1));
    Ok(())
}


#[test]
fn a_garbage_cursor_is_counted_and_the_log_read_from_the_start() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    let id = id_of('d');
    container(&rig, &id, &records(TWO as usize))?;
    let cursor = rig.dir.path().join(format!("{CURSOR_NAME}.{id}"));
    fs::write(&cursor, "garbage")?;
    let (garbage, _held) = round(&rig, &enabled(&rig), None)?;
    assert_eq!((garbage.spooled, garbage.cursor_invalid), (TWO, 1));
    fs::write(
        &cursor,
        r#"{"inode":1,"device":1,"head_len":5,"head_sha256":"x","offset":0,"tail_len":0,"tail_sha256":"x"}"#,
    )?;
    let (impossible, _held_again) = round(&rig, &enabled(&rig), None)?;
    assert_eq!((impossible.spooled, impossible.cursor_invalid), (TWO, 1));
    Ok(())
}


#[test]
fn directories_that_are_not_trusted_containers_are_refused_and_counted_alone() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    let good = id_of('a');
    container(&rig, &good, &records(1))?;
    let elsewhere = rig.dir.path().join("elsewhere");
    fs::create_dir(&elsewhere)?;
    symlink(&elsewhere, rig.containers.join(id_of('b')))?;
    for bad in [
        id_of('c')[1..].to_owned(),
        format!("{}c", id_of('c')),
        id_of('d').to_uppercase(),
        format!("{}.", &id_of('e')[1..]),
    ] {
        fs::create_dir(rig.containers.join(bad))?;
    }
    fs::write(rig.containers.join(id_of('f')), "a file")?;
    let foreign = id_of('9');
    container(&rig, &foreign, &records(1))?;
    chown(rig.containers.join(&foreign), Some(NOBODY), Some(NOBODY))?;
    let (counts, held) = round(&rig, &enabled(&rig), None)?;
    assert_eq!((counts.spooled, counts.dir_refused), (1, SIX + 1));
    assert_eq!(held.followers.keys().collect::<Vec<_>>(), vec![&good]);
    Ok(())
}


#[test]
fn log_files_that_are_not_trusted_are_refused_and_never_read() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    let target = rig.dir.path().join("secret");
    fs::write(&target, format!("{}\n", record(1)))?;
    let linked = id_of('1');
    fs::create_dir(rig.containers.join(&linked))?;
    symlink(&target, log_file(&rig, &linked))?;
    let fifo = id_of('2');
    fs::create_dir(rig.containers.join(&fifo))?;
    rustix::fs::mknodat(
        rustix::fs::CWD,
        log_file(&rig, &fifo),
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::from_raw_mode(OPEN_MODE),
        0,
    )?;
    let shared = id_of('3');
    container(&rig, &shared, &records(1))?;
    fs::hard_link(log_file(&rig, &shared), rig.dir.path().join("second-link"))?;
    let foreign = id_of('4');
    container(&rig, &foreign, &records(1))?;
    chown(log_file(&rig, &foreign), Some(NOBODY), Some(NOBODY))?;
    fs::create_dir(rig.containers.join(id_of('5')))?;
    let (counts, held) = round(&rig, &enabled(&rig), None)?;
    assert_eq!((counts.spooled, counts.open_refused, counts.no_log), (0, FOUR, 1));
    assert!(held.followers.is_empty());
    assert!(spooled(&rig)?.is_empty());
    Ok(())
}


#[test]
fn a_missing_containers_directory_a_symlinked_one_and_a_file_are_counted() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    let settings = DockerLogsSettings {
        containers_dir: rig.dir.path().join("absent"),
        ..enabled(&rig)
    };
    assert_eq!(round(&rig, &settings, None)?.0.dir_missing, 1);
    let link = rig.dir.path().join("link");
    symlink(&rig.containers, &link)?;
    let linked = DockerLogsSettings {
        containers_dir: link,
        ..enabled(&rig)
    };
    assert_eq!(round(&rig, &linked, None)?.0.dir_refused, 1);
    let file = rig.dir.path().join("plain");
    fs::write(&file, "x")?;
    let plain = DockerLogsSettings {
        containers_dir: file,
        ..enabled(&rig)
    };
    assert_eq!(round(&rig, &plain, None)?.0.dir_refused, 1);
    let (found, counts, parent) = scan_dir(&plain, 0);
    assert!(parent.is_none());
    assert!(found.is_empty());
    assert_eq!(counts.dir_refused, 1);
    Ok(())
}


#[test]
fn a_directory_of_ten_thousand_entries_is_read_to_the_cap_and_counted() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    (0..MAX_DIR_ENTRIES + TWO as usize).try_for_each(|number| fs::write(rig.containers.join(format!("junk{number}")), ""))?;
    let (counts, held) = round(&rig, &enabled(&rig), None)?;
    assert_eq!((counts.scan_truncated, counts.dir_refused), (1, MAX_DIR_ENTRIES as u64));
    assert!(held.followers.is_empty());
    Ok(())
}


#[test]
fn a_listing_is_truncated_only_when_more_than_the_cap_is_left() -> TestResult {
    let rig = rig()?;
    let listed = rig.dir.path().join("listed");
    fs::create_dir(&listed)?;
    (0..THREE).try_for_each(|number| fs::write(listed.join(format!("entry{number}")), ""))?;
    let handle = std::os::fd::OwnedFd::from(File::open(&listed)?);
    let shape = |cap: u64| -> io::Result<(usize, bool)> {
        agent_linux::docker_logs::list_names(&handle, cap as usize).map(|(names, truncated)| (names.len(), truncated))
    };
    assert_eq!(shape(TWO)?, (TWO as usize, true));
    assert_eq!(shape(THREE)?, (THREE as usize, false));
    assert_eq!(shape(FOUR)?, (THREE as usize, false));
    Ok(())
}


#[test]
fn a_containers_handle_that_cannot_be_listed_is_counted_refused() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    let file = rig.dir.path().join("plain");
    fs::write(&file, "x")?;
    let handle = std::os::fd::OwnedFd::from(File::open(&file)?);
    let (found, counts) = agent_linux::docker_logs::scan_open(&handle, &enabled(&rig), 0);
    assert!(found.is_empty());
    assert_eq!(counts.dir_refused, 1);
    Ok(())
}


#[test]
fn an_excluded_id_is_never_opened() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    let skipped = id_of('a');
    container(&rig, &skipped, &records(1))?;
    container(&rig, &id_of('b'), &records(1))?;
    let settings = DockerLogsSettings {
        exclude_ids: vec![skipped],
        ..enabled(&rig)
    };
    let (counts, held) = round(&rig, &settings, None)?;
    assert_eq!((counts.spooled, counts.excluded), (1, 1));
    assert_eq!(held.followers.keys().collect::<Vec<_>>(), vec![&id_of('b')]);
    Ok(())
}


fn hex_id(number: usize) -> String {
    format!("{number:064x}")
}


#[test]
fn a_flood_of_containers_never_evicts_a_follower_and_the_overflow_is_counted() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    let settings = DockerLogsSettings {
        max_files: SMALL_FILES,
        ..enabled(&rig)
    };
    container(&rig, &hex_id(0), &records(1))?;
    let (_counts, first) = round(&rig, &settings, None)?;
    (1..=FLOOD).try_for_each(|number| container(&rig, &hex_id(number), &records(1)))?;
    let (counts, held) = round(&rig, &settings, Some(first))?;
    assert_eq!(counts.files_over_cap, FLOOD as u64 + 1 - SMALL_FILES);
    assert_eq!(held.followers.len(), SMALL_FILES as usize);
    assert!(held.followers.contains_key(&hex_id(0)));
    Ok(())
}


#[test]
fn an_idle_follower_gives_its_slot_to_a_waiting_container() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    let settings = DockerLogsSettings {
        max_files: 1,
        ..enabled(&rig)
    };
    container(&rig, &id_of('a'), &records(1))?;
    let (_counts, first) = round(&rig, &settings, None)?;
    container(&rig, &id_of('b'), &records(1))?;
    let held = (0..=DOCKER_IDLE_RELEASE_ROUNDS).try_fold(first, |kept, _| round(&rig, &settings, Some(kept)).map(|(_, next)| next))?;
    assert!(held.followers.contains_key(&id_of('b')) && !held.followers.contains_key(&id_of('a')));
    let (counts, _held) = round(&rig, &settings, Some(held))?;
    assert_eq!(counts.files_over_cap, 1);
    Ok(())
}


#[test]
fn the_oldest_waiting_directory_is_admitted_first() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    container(&rig, &id_of('a'), &records(1))?;
    container(&rig, &id_of('b'), &records(1))?;
    let (found, _counts, _parent) = scan_dir(&enabled(&rig), 0);
    let ordered: Vec<String> = newcomers(&found, &BTreeMap::new()).iter().map(|entry| entry.id.clone()).collect();
    assert_eq!(ordered.len(), TWO as usize);
    assert_eq!(ordered.first(), Some(&id_of('a')));
    Ok(())
}


#[test]
fn release_idle_keeps_growing_followers_and_frees_only_the_deficit() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    container(&rig, &id_of('a'), &records(1))?;
    container(&rig, &id_of('b'), &records(1))?;
    container(&rig, &id_of('c'), &records(1))?;
    let (found, _counts, scanned_parent) = scan_dir(&enabled(&rig), 0);
    let parent = scanned_parent.ok_or("no parent")?;
    let limits = docker_limits(1);
    let followers: BTreeMap<String, DockerFollowed> = found
        .iter()
        .enumerate()
        .map(|(index, entry)| {
            let (handle, _stat) = judge_dir(&parent, entry.device, 0, &entry.id).ok_or("not trusted")?;
            let dir = Arc::new(handle);
            let (follower, _seen) = ndr::follow::resume(&log_path(&dir, &entry.id), None, &limits)?;
            Ok::<_, Box<dyn std::error::Error>>((
                entry.id.clone(),
                DockerFollowed {
                    follower,
                    dir,
                    idle_rounds: if index == 0 { 0 } else { DOCKER_IDLE_RELEASE_ROUNDS },
                    names: DockerNames::default(),
                },
            ))
        })
        .collect::<Result<_, _>>()?;
    let kept = release_idle(followers.clone(), 1);
    assert_eq!(kept.len(), TWO as usize);
    assert!(kept.values().any(|entry| entry.idle_rounds == 0));
    assert_eq!(release_idle(followers.clone(), 0).len(), THREE as usize);
    assert_eq!(release_idle(followers, THREE as usize).len(), 1);
    Ok(())
}


#[test]
fn a_removed_container_keeps_its_cursor_for_the_grace_rounds_then_loses_it() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    let id = id_of('a');
    container(&rig, &id, &records(THREE as usize))?;
    let (_counts, held) = round(&rig, &enabled(&rig), None)?;
    fs::remove_dir_all(rig.containers.join(&id))?;
    let (_gone, mut kept) = round(&rig, &enabled(&rig), Some(held))?;
    assert!(kept.followers.is_empty());
    (TWO..u64::from(CURSOR_GRACE_ROUNDS)).try_for_each(|_| {
        let (counts, next) = round(&rig, &enabled(&rig), Some(kept.clone()))?;
        kept = next;
        assert_eq!(counts.cursors_dropped, 0);
        Ok::<(), SourceError>(())
    })?;
    assert_eq!(cursor_files(&rig)?.len(), 1);
    let (counts, dropped) = round(&rig, &enabled(&rig), Some(kept))?;
    assert_eq!(counts.cursors_dropped, 1);
    assert!(cursor_files(&rig)?.is_empty() && dropped.gone.is_empty());
    Ok(())
}


#[test]
fn a_returning_container_resets_its_grace_and_keeps_its_cursor() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    let id = id_of('a');
    container(&rig, &id, &records(THREE as usize))?;
    let (_counts, held) = round(&rig, &enabled(&rig), None)?;
    let moved = rig.dir.path().join("moved");
    fs::rename(rig.containers.join(&id), &moved)?;
    let (_counts_again, away) = round(&rig, &enabled(&rig), Some(held))?;
    let (_counts_third, still) = round(&rig, &enabled(&rig), Some(away))?;
    assert_eq!(still.gone.get(&id), Some(&TWO.try_into()?));
    fs::rename(&moved, rig.containers.join(&id))?;
    let (counts, back) = round(&rig, &enabled(&rig), Some(still))?;
    assert_eq!(counts.spooled, 0);
    assert!(back.gone.is_empty());
    Ok(())
}


#[test]
fn a_cursor_file_that_cannot_be_removed_is_counted() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    let stuck = rig.dir.path().join(format!("{CURSOR_NAME}.{}", id_of('a')));
    fs::create_dir(&stuck)?;
    let state = BTreeMap::new();
    let before: BTreeMap<String, u32> = BTreeMap::from([(id_of('a'), CURSOR_GRACE_ROUNDS)]);
    let (gone, counts) = age_cursors(&rig.env, &cursor_base(&rig.env)?, &Default::default(), &state, &before)?;
    assert_eq!((counts.cursor_failed, counts.cursors_dropped), (1, 0));
    assert!(gone.is_empty());
    Ok(())
}


#[test]
fn a_full_spool_leaves_the_cursor_and_the_next_round_reads_the_same_lines() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    container(&rig, &id_of('a'), &records(THREE as usize))?;
    fs::write(&rig.env.spool, "x".repeat(FILLER_BYTES))?;
    let full = docker_round(&rig.env, &enabled(&rig), MODEST_CAP, None)?;
    assert_eq!((full.counts.spooled, full.counts.spool_full), (0, 1));
    assert!(cursor_files(&rig)?.is_empty());
    fs::remove_file(&rig.env.spool)?;
    let (later, _held) = round(&rig, &enabled(&rig), Some(full.held))?;
    assert_eq!(later.spooled, THREE);
    assert_eq!(messages(&rig)?.len(), THREE as usize);
    Ok(())
}


#[test]
fn a_full_spool_ends_the_round_for_every_container() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    container(&rig, &id_of('a'), &records(THREE as usize))?;
    container(&rig, &id_of('b'), &records(THREE as usize))?;
    fs::write(&rig.env.spool, "x".repeat(FILLER_BYTES))?;
    let full = docker_round(&rig.env, &enabled(&rig), MODEST_CAP, None)?;
    assert_eq!((full.counts.spooled, full.counts.spool_full), (0, 1));
    Ok(())
}


#[test]
fn a_busy_container_does_not_starve_a_quiet_one() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    container(&rig, &id_of('a'), &records(MANY_LINES))?;
    container(&rig, &id_of('b'), &[record(MANY_LINES)])?;
    let settings = DockerLogsSettings {
        max_events_per_round: EVENTS_SHARE,
        ..enabled(&rig)
    };
    let (counts, _held) = round(&rig, &settings, None)?;
    assert_eq!(counts.spooled, EVENTS_SHARE / TWO + 1);
    let quiet = spooled(&rig)?
        .iter()
        .filter(|event| event.pointer("/container/id").and_then(|text| text.as_str()) == Some(id_of('b').as_str()))
        .count();
    assert_eq!(quiet, 1);
    Ok(())
}


#[test]
fn the_round_budget_is_split_between_the_followers_in_whole_ticks() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    container(&rig, &id_of('a'), &records(MANY_LINES))?;
    container(&rig, &id_of('b'), &[record(MANY_LINES)])?;
    let two_ticks = DOCKER_TICK_LINES as u64 * TWO;
    let shared = DockerLogsSettings {
        max_events_per_round: two_ticks,
        ..enabled(&rig)
    };
    assert_eq!(share_lines(&shared, 1), two_ticks as usize);
    assert_eq!(share_lines(&shared, TWO as usize), DOCKER_TICK_LINES);
    let (counts, _held) = round(&rig, &shared, None)?;
    assert_eq!(counts.spooled, DOCKER_TICK_LINES as u64 + 1);
    let alone = rig_with_one_busy_container()?;
    let (counts_alone, _held_alone) = round(
        &alone,
        &DockerLogsSettings {
            max_events_per_round: two_ticks,
            ..enabled(&alone)
        },
        None,
    )?;
    assert_eq!(counts_alone.spooled, two_ticks);
    Ok(())
}


fn rig_with_one_busy_container() -> Result<Rig, Box<dyn std::error::Error>> {
    let rig = rig()?;
    container(&rig, &id_of('a'), &records(MANY_LINES))?;
    Ok(rig)
}


#[test]
fn long_and_broken_records_are_counted_by_kind_and_never_kept() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    let escaped = "x".repeat(RECORD_BYTES);
    let big = format!(r#"{{"log":"{escaped}\n","stream":"stdout","time":"2026-12-20T21:32:06Z"}}"#);
    let huge = format!(
        r#"{{"log":"{}\n","stream":"stdout","time":"2026-12-20T21:32:06Z"}}"#,
        "y".repeat(HUGE_RECORD_BYTES)
    );
    container(&rig, &id_of('a'), &[big, huge, format!("{{{MARKER} not json"), record(1)])?;
    let (counts, _held) = round(&rig, &enabled(&rig), None)?;
    assert_eq!((counts.too_long, counts.malformed, counts.unparsed, counts.spooled), (1, 1, 1, 1));
    Ok(())
}


#[test]
fn an_event_over_the_batch_limit_is_counted_oversized() -> TestResult {
    let _log = scoped_logging();
    let mut rig = rig()?;
    rig.env.line_limit = SMALL_LINE_LIMIT;
    container(&rig, &id_of('a'), &records(1))?;
    let (counts, _held) = round(&rig, &enabled(&rig), None)?;
    assert_eq!((counts.oversized, counts.spooled), (1, 0));
    Ok(())
}


#[test]
fn a_cursor_that_cannot_be_stored_is_counted_and_the_lines_are_still_spooled() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    let id = id_of('a');
    fs::create_dir(rig.dir.path().join(format!("{CURSOR_NAME}.{id}.tmp")))?;
    container(&rig, &id, &records(1))?;
    let (counts, _held) = round(&rig, &enabled(&rig), None)?;
    assert_eq!((counts.spooled, counts.cursor_failed), (1, 1));
    Ok(())
}


#[test]
fn a_read_failure_ends_the_container_counted_and_keeps_the_follower() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    let id = id_of('a');
    container(&rig, &id, &records(1))?;
    let (_counts, held) = round(&rig, &enabled(&rig), None)?;
    let entry = held.followers.get(&id).ok_or("not followed")?;
    let broken = DockerFollowed {
        follower: ndr::follow::follower_on(Arc::new(File::open(rig.dir.path())?))?,
        dir: Arc::clone(&entry.dir),
        idle_rounds: 0,
        names: DockerNames::default(),
    };
    let kept = DockerHeld {
        followers: BTreeMap::from([(id.clone(), broken)]),
        ..held
    };
    let (counts, next) = round(&rig, &enabled(&rig), Some(kept))?;
    assert_eq!((counts.read_failed, counts.spooled), (1, 0));
    assert!(next.followers.contains_key(&id));
    Ok(())
}


#[test]
fn a_failing_spool_write_and_a_nameless_cursor_file_are_errors() -> TestResult {
    let _log = scoped_logging();
    let mut rig = rig()?;
    container(&rig, &id_of('a'), &records(1))?;
    fs::create_dir(&rig.env.spool)?;
    assert!(round(&rig, &enabled(&rig), None).is_err());
    rig.env.cursor_file = PathBuf::from("/");
    assert!(matches!(cursor_base(&rig.env), Err(SourceError::Cursor(_))));
    assert!(matches!(round(&rig, &enabled(&rig), None), Err(SourceError::Cursor(_))));
    Ok(())
}


#[test]
fn a_container_removed_while_followed_is_drained_then_dropped() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    let id = id_of('a');
    container(&rig, &id, &records(1))?;
    let (_counts, held) = round(&rig, &enabled(&rig), None)?;
    append(&log_file(&rig, &id), &[record(TWO as usize)])?;
    fs::rename(rig.containers.join(&id), rig.dir.path().join("gone"))?;
    let (counts, next) = round(&rig, &enabled(&rig), Some(held))?;
    assert!(counts.spooled <= 1 && next.followers.is_empty());
    Ok(())
}


#[test]
fn a_changed_containers_directory_drops_the_held_followers() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    container(&rig, &id_of('a'), &records(1))?;
    let (_counts, held) = round(&rig, &enabled(&rig), None)?;
    let other = rig.dir.path().join("other");
    fs::create_dir(&other)?;
    let moved = DockerLogsSettings {
        containers_dir: other,
        ..enabled(&rig)
    };
    let (_counts_again, next) = round(&rig, &moved, Some(held))?;
    assert!(next.followers.is_empty());
    Ok(())
}


#[test]
fn the_pure_rules_follow_the_task() -> TestResult {
    assert!(is_container_id(&id_of('a')) && !is_container_id(&id_of('g')) && !is_container_id(&id_of('A')) && !is_container_id("abc"));
    assert!(handle_trusted(0, NOBODY, 1, 1) && handle_trusted(NOBODY, NOBODY, 1, 1));
    assert!(!handle_trusted(1, NOBODY, 1, 1) && !handle_trusted(0, NOBODY, 1, TWO));
    assert_eq!(
        (
            idle_after(THREE as u32, true, false),
            idle_after(THREE as u32, false, true),
            idle_after(THREE as u32, false, false)
        ),
        (0, THREE as u32, FOUR as u32)
    );
    let settings = DockerLogsSettings::default();
    assert_eq!(share_lines(&settings, 0), settings.max_events_per_round as usize);
    assert_eq!(
        share_lines(
            &DockerLogsSettings {
                max_events_per_round: 1,
                ..settings.clone()
            },
            THREE as usize
        ),
        1
    );
    assert_eq!(
        tick_budgets(DOCKER_TICK_LINES * TWO as usize + THREE as usize, DOCKER_TICK_LINES),
        vec![DOCKER_TICK_LINES, DOCKER_TICK_LINES, THREE as usize]
    );
    assert_eq!(tick_budgets(THREE as usize, DOCKER_TICK_LINES), vec![THREE as usize]);
    assert_eq!(tick_budgets(1, 1), vec![1]);
    assert_eq!(
        (
            first_follower(FIVE, THREE as usize),
            first_follower(THREE, THREE as usize),
            first_follower(1, 0)
        ),
        (TWO as usize, 0, 0)
    );
    assert_eq!(
        (
            tick_lines(BIG_SPOOL, LINE_LIMIT, usize::MAX),
            tick_lines(BIG_SPOOL, LINE_LIMIT, THREE as usize),
            tick_lines(1, LINE_LIMIT, usize::MAX)
        ),
        (DOCKER_TICK_LINES, THREE as usize, 1)
    );
    assert_eq!(tick_lines(THREE * (LINE_LIMIT as u64 + 1), LINE_LIMIT, usize::MAX), THREE as usize);
    assert_eq!(tick_lines(THREE * LINE_LIMIT as u64 + TWO, LINE_LIMIT, usize::MAX), TWO as usize);
    assert_eq!(
        docker_pause(
            &DockerLogsSettings {
                enabled: true,
                ..settings.clone()
            },
            ELAPSED
        ),
        settings.interval_seconds - ELAPSED
    );
    assert_eq!(docker_pause(&settings, ELAPSED), DOCKER_DISABLED_RECHECK_SECONDS);
    assert_eq!(
        docker_spool_cap(&SourceSettings::default()),
        SourceSettings::default().max_spool_bytes / DOCKER_SPOOL_DIVISOR
    );
    let limits = docker_limits(THREE as usize);
    assert_eq!((limits.max_lines_per_tick, limits.max_line_bytes), (THREE as usize, DOCKER_LINE_BYTES));
    let names = cursor_names("cur", "id");
    assert_eq!((names.name.as_str(), names.temporary.as_str()), ("cur.id", "cur.id.tmp"));
    assert!(DOCKER_CURSOR_SUFFIX.starts_with('.') && THREAD_NAME_LIMIT > "docker-logs-round".len() - THREE as usize);
    Ok(())
}


fn ones() -> DockerCounts {
    DockerCounts {
        spooled: 1,
        unparsed: 1,
        too_long: 1,
        malformed: 1,
        oversized: 1,
        over_cap: 1,
        spool_full: 1,
        dir_missing: 1,
        dir_refused: 1,
        scan_truncated: 1,
        files_over_cap: 1,
        excluded: 1,
        no_log: 1,
        open_refused: 1,
        cursor_invalid: 1,
        cursor_failed: 1,
        cursors_dropped: 1,
        rotations: 1,
        truncated: 1,
        rotated_while_down: 1,
        successors_refused: 1,
        successors_missed: 1,
        rotated_unread_bytes: 1,
        missed_bytes: 1,
        read_failed: 1,
        names_unreadable: 1,
        names_too_big: 1,
        names_bad_json: 1,
        names_mismatch: 1,
        names_too_many_labels: 1,
        names_refused: 1,
    }
}


#[test]
fn counts_add_field_by_field() -> TestResult {
    let doubled = add_counts(ones(), ones());
    let expected = DockerCounts {
        spooled: TWO,
        unparsed: TWO,
        too_long: TWO,
        malformed: TWO,
        oversized: TWO,
        over_cap: TWO,
        spool_full: TWO,
        dir_missing: TWO,
        dir_refused: TWO,
        scan_truncated: TWO,
        files_over_cap: TWO,
        excluded: TWO,
        no_log: TWO,
        open_refused: TWO,
        cursor_invalid: TWO,
        cursor_failed: TWO,
        cursors_dropped: TWO,
        rotations: TWO,
        truncated: TWO,
        rotated_while_down: TWO,
        successors_refused: TWO,
        successors_missed: TWO,
        rotated_unread_bytes: TWO,
        missed_bytes: TWO,
        read_failed: TWO,
        names_unreadable: TWO,
        names_too_big: TWO,
        names_bad_json: TWO,
        names_mismatch: TWO,
        names_too_many_labels: TWO,
        names_refused: TWO,
    };
    assert_eq!(doubled, expected);
    let followed = follow_counts(&FollowCounts {
        malformed: 1,
        eve_truncated: TWO,
        rotated_while_down: THREE,
        rotations: FOUR,
        successors_refused: FIVE,
        successors_missed: SIX,
        rotated_unread_bytes: SIX + 1,
        missed_bytes: SIX + TWO,
        ..FollowCounts::default()
    });
    assert_eq!(
        (
            followed.malformed,
            followed.truncated,
            followed.rotated_while_down,
            followed.rotations,
            followed.successors_refused
        ),
        (1, TWO, THREE, FOUR, FIVE)
    );
    assert_eq!(
        (followed.successors_missed, followed.rotated_unread_bytes, followed.missed_bytes),
        (SIX, SIX + 1, SIX + TWO)
    );
    Ok(())
}


#[test]
fn a_lossy_round_is_logged_with_numbers_only() -> TestResult {
    let logs = captured_logs(|| {
        log_counts(&ones());
        log_counts(&DockerCounts::default());
        log_counts(&DockerCounts {
            missed_bytes: 1,
            ..DockerCounts::default()
        });
    })?;
    assert!(logs.contains("docker round lost lines") && logs.contains("docker refusals") && logs.contains("docker round faults"));
    assert!(logs.contains("docker round totals") && logs.contains("docker logs lost, bytes never read"));
    let quiet = captured_logs(|| log_counts(&DockerCounts::default()))?;
    assert!(quiet.is_empty());
    let rig = rig()?;
    container(&rig, &id_of('a'), &[format!("{{{MARKER} not json"), record(1)])?;
    let traced = captured_logs(|| {
        if let Ok((counts, _held)) = round(&rig, &enabled(&rig), None) {
            log_counts(&counts);
        }
    })?;
    assert!(!traced.contains(MARKER));
    Ok(())
}


#[test]
fn every_lost_count_alone_is_logged_and_nothing_else_is() -> TestResult {
    let lost: &[fn(&mut DockerCounts)] = &[
        |counts| counts.unparsed = 1,
        |counts| counts.too_long = 1,
        |counts| counts.malformed = 1,
        |counts| counts.oversized = 1,
        |counts| counts.over_cap = 1,
        |counts| counts.spool_full = 1,
        |counts| counts.open_refused = 1,
        |counts| counts.cursor_invalid = 1,
        |counts| counts.cursor_failed = 1,
        |counts| counts.successors_refused = 1,
        |counts| counts.successors_missed = 1,
        |counts| counts.read_failed = 1,
        |counts| counts.dir_refused = 1,
        |counts| counts.files_over_cap = 1,
        |counts| counts.scan_truncated = 1,
    ];
    lost.iter().try_for_each(|set| -> TestResult {
        let mut counts = DockerCounts::default();
        set(&mut counts);
        let logs = captured_logs(|| log_counts(&counts))?;
        assert!(logs.contains("docker round lost lines") && !logs.contains("bytes never read") && !logs.contains("round totals"));
        Ok(())
    })?;
    let bytes: &[fn(&mut DockerCounts)] = &[|counts| counts.rotated_unread_bytes = 1, |counts| counts.missed_bytes = 1];
    bytes.iter().try_for_each(|set| -> TestResult {
        let mut counts = DockerCounts::default();
        set(&mut counts);
        let logs = captured_logs(|| log_counts(&counts))?;
        assert!(logs.contains("bytes never read") && !logs.contains("lost lines") && !logs.contains("round totals"));
        Ok(())
    })?;
    let totals: &[fn(&mut DockerCounts)] = &[
        |counts| counts.spooled = 1,
        |counts| counts.no_log = 1,
        |counts| counts.excluded = 1,
        |counts| counts.cursors_dropped = 1,
    ];
    totals.iter().try_for_each(|set| -> TestResult {
        let mut counts = DockerCounts::default();
        set(&mut counts);
        let logs = captured_logs(|| log_counts(&counts))?;
        assert!(logs.contains("docker round totals") && !logs.contains("lost lines") && !logs.contains("bytes never read"));
        Ok(())
    })?;
    Ok(())
}


#[test]
fn the_settings_are_validated_and_refuse_unknown_keys() -> TestResult {
    assert!(invalid_docker_logs_settings(&DockerLogsSettings::default()).is_empty());
    let bad = |settings: DockerLogsSettings| invalid_docker_logs_settings(&settings);
    let base = DockerLogsSettings::default();
    assert_eq!(
        bad(DockerLogsSettings {
            containers_dir: PathBuf::from("relative"),
            ..base.clone()
        }),
        vec!["docker_logs.containers_dir"]
    );
    assert_eq!(
        bad(DockerLogsSettings {
            containers_dir: PathBuf::from("/a/../b"),
            ..base.clone()
        }),
        vec!["docker_logs.containers_dir"]
    );
    assert_eq!(
        bad(DockerLogsSettings {
            interval_seconds: 1,
            ..base.clone()
        }),
        vec!["docker_logs.interval_seconds"]
    );
    assert_eq!(
        bad(DockerLogsSettings {
            interval_seconds: MAX_INTERVAL + 1,
            ..base.clone()
        }),
        vec!["docker_logs.interval_seconds"]
    );
    assert_eq!(
        bad(DockerLogsSettings {
            max_events_per_round: 0,
            ..base.clone()
        }),
        vec!["docker_logs.max_events_per_round"]
    );
    assert_eq!(
        bad(DockerLogsSettings {
            max_events_per_round: MAX_EVENTS + 1,
            ..base.clone()
        }),
        vec!["docker_logs.max_events_per_round"]
    );
    assert_eq!(
        bad(DockerLogsSettings {
            max_files: 0,
            ..base.clone()
        }),
        vec!["docker_logs.max_files"]
    );
    assert_eq!(
        bad(DockerLogsSettings {
            max_files: MAX_FILES + 1,
            ..base.clone()
        }),
        vec!["docker_logs.max_files"]
    );
    assert_eq!(
        bad(DockerLogsSettings {
            exclude_ids: vec!["short".to_owned()],
            ..base.clone()
        }),
        vec!["docker_logs.exclude_ids"]
    );
    assert_eq!(
        bad(DockerLogsSettings {
            exclude_ids: vec![id_of('a'); MAX_EXCLUDED + 1],
            ..base.clone()
        }),
        vec!["docker_logs.exclude_ids"]
    );
    assert!(bad(DockerLogsSettings {
        exclude_ids: vec![id_of('a'); MAX_EXCLUDED],
        ..base
    })
    .is_empty());
    assert!(serde_yaml_ng_or_json("{\"enabled\":true,\"surprise\":1}").is_err());
    Ok(())
}


fn serde_yaml_ng_or_json(text: &str) -> Result<DockerLogsSettings, serde_json::Error> {
    serde_json::from_str(text)
}


#[test]
fn a_reload_swaps_the_shared_docker_settings_and_an_invalid_one_keeps_the_old() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("agent-linux.yaml");
    let base = "agent_file: /a\nexport_path: /e\ncursor_file: /c\naudit_file: /l\n";
    fs::write(&path, base)?;
    let log = Arc::new(open_file_log(&dir.path().join("audit.log"))?);
    let context = reload_context(&path, "agent_linux", "tenant", "reload");
    let (mut engine, _shared, _sensor, _updates, _osquery, _metrics, _exec, _packages) =
        open_settings_engine(path.clone(), shared_log_audit(&log), context)?;
    let docker = add_docker_subscriber(&mut engine);
    assert!(!docker.load().enabled);
    fs::write(&path, format!("{base}docker_logs:\n  enabled: true\n  max_files: 7\n  exclude_ids: []\n"))?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { .. }));
    assert_eq!((docker.load().enabled, docker.load().max_files), (true, FIVE + TWO));
    fs::write(&path, format!("{base}docker_logs:\n  enabled: true\n  max_files: 0\n"))?;
    assert!(matches!(reload(&engine), ReloadOutcome::Refused { reason } if reason.contains("docker_logs.max_files")));
    assert_eq!(docker.load().max_files, FIVE + TWO);
    fs::write(&path, format!("{base}docker_logs:\n  enabled: true\n  program: /bin/sh\n"))?;
    assert!(matches!(reload(&engine), ReloadOutcome::Refused { .. }));
    Ok(())
}


fn immediate(_delay: Duration) -> PauseFuture {
    Box::pin(async {})
}


fn clock_zero() -> u64 {
    0
}


fn shared(settings: DockerLogsSettings) -> (SharedDocker, SharedSource) {
    (
        Arc::new(ArcSwap::from_pointee(settings)),
        Arc::new(ArcSwap::from_pointee(SourceSettings::default())),
    )
}


#[tokio::test]
async fn a_disabled_source_reads_nothing_and_a_live_reload_turns_it_on_and_off() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    container(&rig, &id_of('a'), &records(1))?;
    let (docker, source) = shared(DockerLogsSettings {
        containers_dir: rig.containers.clone(),
        ..DockerLogsSettings::default()
    });
    let none = run_docker(&docker, &source, &rig.env, TWO, &|_| immediate(ONE_SECOND), &clock_zero).await?;
    assert_eq!(none, 0);
    assert!(cursor_files(&rig)?.is_empty());
    let steps = Arc::new(AtomicU64::new(0));
    let flipped = Arc::clone(&docker);
    let counter = Arc::clone(&steps);
    let containers = rig.containers.clone();
    let pause = move |_delay: Duration| -> PauseFuture {
        let step = counter.fetch_add(1, Ordering::SeqCst);
        flipped.store(Arc::new(DockerLogsSettings {
            enabled: step == 0 || step == TWO,
            containers_dir: containers.clone(),
            ..DockerLogsSettings::default()
        }));
        Box::pin(async {})
    };
    docker.store(Arc::new(enabled(&rig)));
    let first = run_docker(&docker, &source, &rig.env, FOUR, &pause, &clock_zero).await?;
    assert_eq!(first, 1);
    append(&log_file(&rig, &id_of('a')), &[record(TWO as usize)])?;
    steps.store(0, Ordering::SeqCst);
    docker.store(Arc::new(enabled(&rig)));
    let again = run_docker(&docker, &source, &rig.env, FOUR, &pause, &clock_zero).await?;
    assert_eq!(again, 1);
    assert_eq!(messages(&rig)?.len(), TWO as usize);
    Ok(())
}


fn refuse_thread(_name: &'static str, _job: Box<dyn FnOnce() + Send + 'static>) -> io::Result<()> {
    Err(io::Error::other("no threads"))
}


#[tokio::test]
async fn a_round_whose_thread_cannot_start_is_logged_and_a_failing_spool_ends_the_loop() -> TestResult {
    let _log = scoped_logging();
    let mut rig = rig()?;
    container(&rig, &id_of('a'), &records(1))?;
    let (docker, source) = shared(enabled(&rig));
    rig.env.spawn = refuse_thread;
    let total = run_docker(&docker, &source, &rig.env, THREE, &|_| immediate(ONE_SECOND), &clock_zero).await?;
    assert_eq!(total, 0);
    rig.env.spawn = spawn_named;
    fs::create_dir(&rig.env.spool)?;
    assert!(run_docker(&docker, &source, &rig.env, THREE, &|_| immediate(ONE_SECOND), &clock_zero)
        .await
        .is_err());
    Ok(())
}


#[test]
fn a_container_that_vanishes_between_the_scan_and_the_open_is_counted_refused() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    let id = id_of('a');
    container(&rig, &id, &records(1))?;
    let (found, _counts, parent) = scan_dir(&enabled(&rig), 0);
    fs::remove_dir_all(rig.containers.join(&id))?;
    let (followers, counts) = admit(
        &rig.env,
        &cursor_base(&rig.env)?,
        &docker_limits(1),
        &enabled(&rig),
        &found,
        parent.as_ref(),
        BTreeMap::new(),
    )?;
    assert!(followers.is_empty());
    assert_eq!(counts.open_refused, 1);
    Ok(())
}


#[test]
fn a_log_rewritten_in_place_under_a_saved_cursor_is_read_again_and_counted_truncated() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    let id = id_of('a');
    container(&rig, &id, &records(THREE as usize))?;
    let (_counts, _held) = round(&rig, &enabled(&rig), None)?;
    let rewritten: Vec<String> = (0..THREE as usize).map(|number| record(number + MANY_LINES)).collect();
    let mut text = rewritten.join("\n");
    text.push('\n');
    OpenOptions::new().write(true).open(log_file(&rig, &id))?.write_all(text.as_bytes())?;
    let (counts, _held_again) = round(&rig, &enabled(&rig), None)?;
    assert_eq!((counts.truncated, counts.spooled), (1, THREE));
    Ok(())
}


#[test]
fn a_cursor_of_a_container_still_on_disk_is_never_aged_and_a_followed_one_neither() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    let id = id_of('a');
    container(&rig, &id, &records(1))?;
    let (_counts, held) = round(&rig, &enabled(&rig), None)?;
    let base = cursor_base(&rig.env)?;
    let before: BTreeMap<String, u32> = BTreeMap::from([(id.clone(), CURSOR_GRACE_ROUNDS)]);
    let on_disk = std::collections::BTreeSet::from([id.as_str()]);
    let (gone, counts) = age_cursors(&rig.env, &base, &on_disk, &BTreeMap::new(), &before)?;
    assert!(gone.is_empty() && counts.cursors_dropped == 0);
    assert_eq!(cursor_files(&rig)?.len(), 1);
    let (gone_again, counts_again) = age_cursors(&rig.env, &base, &Default::default(), &held.followers, &before)?;
    assert!(gone_again.is_empty() && counts_again.cursors_dropped == 0);
    assert_eq!(cursor_files(&rig)?.len(), 1);
    Ok(())
}


#[test]
fn a_state_directory_over_the_listing_cap_is_counted_truncated() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    (0..=MAX_STATE_ENTRIES).try_for_each(|number| fs::write(rig.dir.path().join(format!("junk-{number}")), ""))?;
    let (_gone, counts) = age_cursors(&rig.env, &cursor_base(&rig.env)?, &Default::default(), &BTreeMap::new(), &BTreeMap::new())?;
    assert_eq!(counts.scan_truncated, 1);
    Ok(())
}


fn numbered(first: usize, count: usize) -> Vec<String> {
    (first..first + count).map(record).collect()
}


fn event_bytes() -> Result<usize, Box<dyn std::error::Error>> {
    let probe = rig()?;
    container(&probe, &id_of('f'), &numbered(TENS, 1))?;
    round(&probe, &enabled(&probe), None)?;
    let line = fs::read_to_string(&probe.env.spool)?;
    Ok(line.trim_end().len())
}


fn take_messages(rig: &Rig) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let found = messages(rig)?;
    fs::remove_file(&rig.env.spool).or_else(|error| if error.kind() == io::ErrorKind::NotFound { Ok(()) } else { Err(error) })?;
    Ok(found)
}


#[test]
fn a_tick_that_exceeds_the_share_arrives_whole_over_several_rounds_with_no_line_lost_or_doubled() -> TestResult {
    let _log = scoped_logging();
    let mut rig = rig()?;
    let width = event_bytes()?;
    rig.env.line_limit = width;
    let cap = THREE * (width as u64 + 1);
    container(&rig, &id_of('a'), &numbered(TENS, TENS))?;
    let (first, held) = round_capped(&rig, cap, None)?;
    assert_eq!((first.spooled, first.spool_full), (THREE, 1));
    let (mut seen, mut current, mut counted) = (take_messages(&rig)?, held, first.spooled);
    for _ in 0..SECOND_ROUNDS {
        let (counts, next) = round_capped(&rig, cap, Some(current))?;
        assert!(counts.spooled <= THREE);
        counted += counts.spooled;
        seen.extend(take_messages(&rig)?);
        current = next;
    }
    let expected: Vec<String> = (TENS..TENS * TWO as usize).map(|number| format!("hello {number}")).collect();
    assert_eq!((seen, counted), (expected, TENS as u64));
    Ok(())
}


fn round_capped(rig: &Rig, cap: u64, held: Option<DockerHeld>) -> Result<(DockerCounts, DockerHeld), SourceError> {
    let done = docker_round(&rig.env, &enabled(rig), cap, held)?;
    Ok((done.counts, done.held))
}


#[test]
fn a_full_spool_lets_the_other_follower_go_first_within_two_rounds() -> TestResult {
    let _log = scoped_logging();
    let mut rig = rig()?;
    let width = event_bytes()?;
    rig.env.line_limit = width;
    let cap = THREE * (width as u64 + 1);
    container(&rig, &id_of('a'), &numbered(TENS, TENS))?;
    container(&rig, &id_of('b'), &numbered(TENS, THREE as usize))?;
    let (first, held) = round_capped(&rig, cap, None)?;
    assert_eq!(first.spool_full, 1);
    let first_ids = take_ids(&rig)?;
    assert_eq!(first_ids, vec![id_of('a'); THREE as usize]);
    let (second, next) = round_capped(&rig, cap, Some(held))?;
    assert_eq!(second.spool_full, 1);
    assert_eq!(take_ids(&rig)?, vec![id_of('b'); THREE as usize]);
    assert_eq!(next.rounds, TWO);
    Ok(())
}


fn take_ids(rig: &Rig) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let ids = spooled(rig)?
        .iter()
        .filter_map(|event| event.pointer("/container/id").and_then(|text| text.as_str()).map(str::to_owned))
        .collect();
    fs::remove_file(&rig.env.spool)?;
    Ok(ids)
}


#[test]
fn a_line_that_can_never_fit_the_share_is_passed_and_counted_and_the_next_line_is_spooled() -> TestResult {
    let _log = scoped_logging();
    let mut rig = rig()?;
    rig.env.line_limit = WIDE_LINE_LIMIT;
    let big = format!(
        r#"{{"log":"{}\n","stream":"stdout","time":"2026-12-20T21:32:06Z"}}"#,
        "z".repeat(BIG_MESSAGE_BYTES)
    );
    container(&rig, &id_of('a'), &[big, record(1)])?;
    let (counts, held) = round_capped(&rig, CAP_BELOW_BIG, None)?;
    assert_eq!((counts.over_cap, counts.spooled, counts.spool_full), (1, 1, 0));
    assert_eq!(messages(&rig)?, vec!["hello 1".to_owned()]);
    let (again, _held) = round_capped(&rig, CAP_BELOW_BIG, Some(held))?;
    assert_eq!((again.over_cap, again.spooled), (0, 0));
    Ok(())
}


#[test]
fn a_fleet_reads_at_most_one_line_each_when_the_round_budget_is_smaller_than_the_fleet() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    (0..FLEET).try_for_each(|number| container(&rig, &hex_id(number), &records(THREE as usize)))?;
    let settings = DockerLogsSettings {
        max_events_per_round: 1,
        ..enabled(&rig)
    };
    let (counts, held) = round(&rig, &settings, None)?;
    assert_eq!((counts.spooled, held.followers.len()), (FLEET as u64, FLEET));
    let (next, _held) = round(&rig, &settings, Some(held))?;
    assert_eq!(next.spooled, FLEET as u64);
    Ok(())
}


#[test]
fn a_line_one_byte_over_the_share_with_its_newline_is_over_cap_and_never_a_full_spool() -> TestResult {
    let _log = scoped_logging();
    let mut rig = rig()?;
    let width = event_bytes()?;
    rig.env.line_limit = width;
    container(&rig, &id_of('a'), &numbered(TENS, 1))?;
    let (counts, _held) = round_capped(&rig, width as u64, None)?;
    assert_eq!((counts.over_cap, counts.spool_full, counts.spooled), (1, 0, 0));
    Ok(())
}


const SEVEN: u64 = 7;


#[test]
fn the_last_tick_of_a_share_is_cut_to_the_round_budget() -> TestResult {
    let _log = scoped_logging();
    let mut rig = rig()?;
    let width = event_bytes()?;
    rig.env.line_limit = width * FOUR as usize;
    let cap = THREE * (rig.env.line_limit as u64 + 1);
    container(&rig, &id_of('a'), &numbered(TENS, TENS * TWO as usize))?;
    let settings = DockerLogsSettings {
        max_events_per_round: SEVEN,
        ..enabled(&rig)
    };
    let done = docker_round(&rig.env, &settings, cap, None)?;
    assert_eq!(done.counts.spooled, SEVEN);
    assert_eq!(messages(&rig)?.len(), SEVEN as usize);
    Ok(())
}
