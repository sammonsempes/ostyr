use crate::docker_names::{config, id_of, LABEL_EDGE};
use crate::support::{captured_logs, fill_lane, scoped_logging, waiting_text};
use crate::types::TestResult;
use agent_channel::app::{reload_context, shared_log_audit};
use agent_channel::blocking::spawn_named;
use agent_channel::types::PauseFuture;
use agent_linux::cursor::open_state_dir;
use agent_linux::docker_left_out::{
    directory_gone, first_parked, follower_at_end, joined_unnamed, park_waiting, reason_out, sort_waiting, warn_unnamed, DockerPlace, LeftOut,
};
use agent_linux::docker_logs::{cursor_base, docker_round, log_counts, run_docker, scan_dir, store_cursor};
use agent_linux::docker_names::{read_names, CONFIG_FILE};
use agent_linux::error::SourceError;
use agent_linux::lanes::DOCKER_LANE;
use agent_linux::model::{DockerCounts, DockerEnv, DockerHeld, DockerLogsSettings, DockerNames, SourceSettings};
use agent_linux::settings::{add_docker_subscriber, invalid_docker_logs_settings, open_settings_engine};
use agent_linux::types::{SharedDocker, SharedSource};
use arc_swap::ArcSwap;
use core_audit::log::open_file_log;
use core_config::reload::{reload, ReloadOutcome};
use ndr::model::Follower;
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::symlink;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tempfile::{tempdir, TempDir};


const BIG_SPOOL: u64 = 100_000_000;


const FULL_SHARE: u64 = 10_000;


const LINE_LIMIT: usize = 100_000;


const MAX_LISTED: usize = 64;


const MANY_ROUNDS: usize = 100;


const NAME_REFRESH: usize = 30;


const BIG_FILE: u64 = 2_097_152;


const LONG_LOG_LINES: usize = 100;


const TAIL_BYTES: usize = 4_096;


const TWO: u64 = 2;


const THREE: u64 = 3;


const FOUR: u64 = 4;


const FIVE: u64 = 5;


const SIX: u32 = 6;


const CURSOR_NAME: &str = "cursor.docker-cursor";


const STORES: &str = "stores";


const REFUSE_STORES: &str = "refuse-stores";


const BASE_SETTINGS: &str = "agent_file: /a\nexport_path: /e\ncursor_file: /c\naudit_file: /l\n";


struct Rig {
    dir: TempDir,
    env: DockerEnv,
    containers: PathBuf,
}


/// Notes every store beside the cursors; while the file `refuse-stores` is there it stores nothing and says so.
fn noted_store(env: &DockerEnv, base: &str, id: &str, follower: &Follower) -> Result<u64, SourceError> {
    let mut notes = OpenOptions::new()
        .create(true)
        .append(true)
        .open(env.cursor_file.with_file_name(STORES))?;
    writeln!(notes, "{id}")?;
    if env.cursor_file.with_file_name(REFUSE_STORES).exists() {
        Ok(1)
    } else {
        store_cursor(env, base, id, follower)
    }
}


fn dead_store(env: &DockerEnv, _base: &str, _id: &str, _follower: &Follower) -> Result<u64, SourceError> {
    Err(SourceError::Cursor(env.cursor_file.clone()))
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
        store: noted_store,
        read_names,
    };
    Ok(Rig { dir, env, containers })
}


fn without(rig: &Rig, names: &[&str]) -> DockerLogsSettings {
    DockerLogsSettings {
        enabled: true,
        containers_dir: rig.containers.clone(),
        exclude_names: names.iter().map(|name| (*name).to_owned()).collect(),
        ..DockerLogsSettings::default()
    }
}


fn without_id(rig: &Rig, id: &str) -> DockerLogsSettings {
    DockerLogsSettings {
        exclude_ids: vec![id.to_owned()],
        ..without(rig, &[])
    }
}


fn record(word: &str) -> String {
    format!("{{\"log\":\"{word}\\n\",\"stream\":\"stdout\",\"time\":\"2026-12-20T21:32:06.123456789Z\"}}\n")
}


fn labels(service: &str) -> String {
    format!(r#"{{"com.docker.compose.project":"home","com.docker.compose.service":"{service}"}}"#)
}


fn log_file(rig: &Rig, id: &str) -> PathBuf {
    rig.containers.join(id).join(format!("{id}-json.log"))
}


fn write_config(rig: &Rig, id: &str, text: &str) -> io::Result<()> {
    fs::write(rig.containers.join(id).join(CONFIG_FILE), text)
}


fn say(rig: &Rig, id: &str, word: &str) -> io::Result<()> {
    let mut file = OpenOptions::new().create(true).append(true).open(log_file(rig, id))?;
    file.write_all(record(word).as_bytes())
}


/// A container with a whole configuration and one line, the word given.
fn container(rig: &Rig, id: &str, name: &str, label_text: &str, word: &str) -> io::Result<()> {
    fs::create_dir_all(rig.containers.join(id))?;
    write_config(rig, id, &config(id, &format!("\"/{name}\""), label_text))?;
    say(rig, id, word)
}


fn round(rig: &Rig, settings: &DockerLogsSettings, held: Option<DockerHeld>) -> Result<(DockerCounts, DockerHeld), SourceError> {
    let done = docker_round(&rig.env, settings, BIG_SPOOL, held)?;
    Ok((done.counts, done.held))
}


/// The words that left, in the order of the spool.
fn words(rig: &Rig) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    waiting_text(&rig.env.spool)?
        .lines()
        .map(|line| {
            let event: Value = serde_json::from_str(line)?;
            let text = event.pointer("/message").and_then(|found| found.as_str()).ok_or("no message")?;
            Ok(text.trim().to_owned())
        })
        .collect()
}


fn stores(rig: &Rig) -> usize {
    fs::read_to_string(rig.dir.path().join(STORES)).map_or(0, |text| text.lines().count())
}


fn stored_offset(rig: &Rig, id: &str) -> Result<u64, Box<dyn std::error::Error>> {
    let cursor: Value = serde_json::from_slice(&fs::read(rig.dir.path().join(format!("{CURSOR_NAME}.{id}")))?)?;
    Ok(cursor.get("offset").and_then(|value| value.as_u64()).ok_or("no offset")?)
}


fn log_length(rig: &Rig, id: &str) -> io::Result<u64> {
    fs::metadata(log_file(rig, id)).map(|meta| meta.len())
}


#[test]
fn a_container_is_left_out_by_its_name_or_its_service_and_still_after_an_update_of_its_image() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    let settings = without(&rig, &["photos", "vault"]);
    container(&rig, &id_of('a'), "home-photos-1", &labels("photos"), "service-secret")?;
    container(&rig, &id_of('b'), "vault", "{}", "name-secret")?;
    container(&rig, &id_of('c'), "home-web-1", &labels("web"), "web-line")?;
    let (counts, first) = round(&rig, &settings, None)?;
    assert_eq!((counts.excluded, counts.excluded_unnamed, counts.spooled), (TWO, 0, 1));
    assert_eq!(first.followers.keys().collect::<Vec<_>>(), vec![&id_of('c')]);
    fs::remove_dir_all(rig.containers.join(id_of('a')))?;
    fs::remove_dir_all(rig.containers.join(id_of('b')))?;
    container(&rig, &id_of('d'), "home-photos-1", &labels("photos"), "new-service-secret")?;
    container(&rig, &id_of('e'), "vault", "{}", "new-name-secret")?;
    let (updated, _held) = round(&rig, &settings, Some(first))?;
    assert_eq!((updated.excluded, updated.excluded_unnamed, updated.spooled), (TWO, 0, 0));
    assert_eq!(words(&rig)?, vec!["web-line"]);
    Ok(())
}


#[test]
fn a_name_matches_whole_and_byte_for_byte_only() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    ["photos2", "Photos", "my-photos", "photo"]
        .iter()
        .zip(['a', 'b', 'c', 'd'])
        .try_for_each(|(name, letter)| container(&rig, &id_of(letter), name, &labels(name), name))?;
    let (counts, _held) = round(&rig, &without(&rig, &["photos"]), None)?;
    assert_eq!((counts.excluded, counts.excluded_unnamed, counts.spooled), (0, 0, FOUR));
    Ok(())
}


/// What each fault writes as `config.v2.json`; `None` leaves the file out.
fn faulty_configs(id: &str) -> Vec<(&'static str, Option<String>)> {
    let flood = (0..LABEL_EDGE).map(|number| format!(r#""k{number}":"v""#)).collect::<Vec<_>>().join(",");
    let long = "s".repeat(MAX_LISTED + 1);
    let web = r#""/home-photos-1""#;
    vec![
        ("no file", None),
        ("not json", Some("{".to_owned())),
        ("another id", Some(config(&id_of('f'), web, "{}"))),
        ("a refused name", Some(config(id, r#""/a\u001bb""#, "{}"))),
        ("a long name", Some(config(id, &format!("\"/{long}\""), "{}"))),
        ("an empty name", Some(config(id, r#""""#, "{}"))),
        ("too many labels", Some(config(id, web, &format!("{{{flood}}}")))),
        ("a long service", Some(config(id, web, &labels(&long)))),
        ("a service that is a number", Some(config(id, web, r#"{"com.docker.compose.service":7}"#))),
        ("an empty service", Some(config(id, web, &labels("")))),
        ("labels that are a text", Some(config(id, web, r#""text""#))),
        ("no config object", Some(format!(r#"{{"ID":"{id}","Name":"/home-photos-1"}}"#))),
        (
            "a config that is a text",
            Some(format!(r#"{{"ID":"{id}","Name":"/home-photos-1","Config":"text"}}"#)),
        ),
    ]
}


#[test]
fn a_container_whose_names_are_not_read_whole_is_left_out_only_while_a_list_is_set() -> TestResult {
    let _log = scoped_logging();
    let id = id_of('a');
    faulty_configs(&id).into_iter().try_for_each(|(label, text)| -> TestResult {
        let rig = rig()?;
        fs::create_dir(rig.containers.join(&id))?;
        text.iter().try_for_each(|content| write_config(&rig, &id, content))?;
        say(&rig, &id, "secret")?;
        let (counts, held) = round(&rig, &without(&rig, &["photos"]), None)?;
        assert_eq!((counts.excluded, counts.excluded_unnamed, counts.spooled), (0, 1, 0), "{label}");
        assert!(held.followers.is_empty() && held.unnamed_rounds == 1, "{label}");
        let plain = self::rig()?;
        fs::create_dir(plain.containers.join(&id))?;
        text.iter().try_for_each(|content| write_config(&plain, &id, content))?;
        say(&plain, &id, "line")?;
        let (open, kept) = round(&plain, &without(&plain, &[]), None)?;
        assert_eq!((open.excluded, open.excluded_unnamed, open.spooled), (0, 0, 1), "{label}");
        assert_eq!(kept.unnamed_rounds, 0, "{label}");
        Ok(())
    })
}


#[test]
fn a_configuration_too_big_or_a_link_leaves_the_container_out() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    let (big, link) = (id_of('a'), id_of('b'));
    container(&rig, &big, "web", "{}", "big-secret")?;
    container(&rig, &link, "web", "{}", "link-secret")?;
    File::create(rig.containers.join(&big).join(CONFIG_FILE))?.set_len(BIG_FILE)?;
    let elsewhere = rig.dir.path().join("elsewhere.json");
    fs::rename(rig.containers.join(&link).join(CONFIG_FILE), &elsewhere)?;
    symlink(&elsewhere, rig.containers.join(&link).join(CONFIG_FILE))?;
    let (counts, _held) = round(&rig, &without(&rig, &["photos"]), None)?;
    assert_eq!(
        (counts.excluded_unnamed, counts.names_too_big, counts.names_unreadable, counts.spooled),
        (TWO, 1, 1, 0)
    );
    Ok(())
}


#[test]
fn a_container_without_a_service_label_is_read_by_its_name() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    container(&rig, &id_of('a'), "by-hand", "{}", "one")?;
    container(&rig, &id_of('b'), "no-labels", "null", "two")?;
    let (counts, _held) = round(&rig, &without(&rig, &["photos"]), None)?;
    assert_eq!((counts.excluded_unnamed, counts.spooled), (0, TWO));
    Ok(())
}


#[test]
fn a_new_container_known_by_a_provisional_name_is_judged_again_before_its_first_line() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    let id = id_of('a');
    let settings = without(&rig, &["vault"]);
    fs::create_dir(rig.containers.join(&id))?;
    write_config(&rig, &id, &config(&id, r#""/0123_vault""#, "{}"))?;
    File::create(log_file(&rig, &id))?;
    let (counts, held) = round(&rig, &settings, None)?;
    assert_eq!((counts.excluded, held.followers.len()), (0, 1));
    write_config(&rig, &id, &config(&id, r#""/vault""#, "{}"))?;
    say(&rig, &id, "secret")?;
    let (renamed, after) = round(&rig, &settings, Some(held))?;
    assert_eq!((renamed.excluded, renamed.spooled, after.followers.len()), (1, 0, 0));
    assert_eq!(stored_offset(&rig, &id)?, log_length(&rig, &id)?);
    Ok(())
}


#[test]
fn a_rename_and_a_changed_list_count_before_the_next_line() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    let id = id_of('a');
    container(&rig, &id, "web", "{}", "one")?;
    let (_first, followed) = round(&rig, &without(&rig, &["vault"]), None)?;
    write_config(&rig, &id, &config(&id, r#""/vault""#, "{}"))?;
    say(&rig, &id, "renamed-in")?;
    let (into, out) = round(&rig, &without(&rig, &["vault"]), Some(followed))?;
    assert_eq!((into.excluded, into.spooled), (1, 0));
    write_config(&rig, &id, &config(&id, r#""/web""#, "{}"))?;
    say(&rig, &id, "renamed-out")?;
    let (back, again) = round(&rig, &without(&rig, &["vault"]), Some(out))?;
    assert_eq!((back.excluded, back.spooled), (0, 1));
    say(&rig, &id, "listed")?;
    let (listed, out_again) = round(&rig, &without(&rig, &["web"]), Some(again))?;
    assert_eq!((listed.excluded, listed.spooled), (1, 0));
    let (_open, free) = round(&rig, &without(&rig, &[]), Some(out_again))?;
    say(&rig, &id, "by-id")?;
    let (by_id, _held) = round(&rig, &without_id(&rig, &id), Some(free))?;
    assert_eq!((by_id.excluded, by_id.spooled), (1, 0));
    assert_eq!(words(&rig)?, vec!["one", "renamed-out"]);
    Ok(())
}


#[test]
fn a_list_set_while_a_container_is_followed_reads_its_names_at_once() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    let id = id_of('a');
    container(&rig, &id, "web", "{}", "one")?;
    let (_first, followed) = round(&rig, &without(&rig, &[]), None)?;
    fs::remove_file(rig.containers.join(&id).join(CONFIG_FILE))?;
    say(&rig, &id, "secret")?;
    let (counts, held) = round(&rig, &without(&rig, &["vault"]), Some(followed))?;
    assert_eq!((counts.excluded_unnamed, counts.spooled, held.followers.len()), (1, 0, 0));
    assert_eq!(stored_offset(&rig, &id)?, log_length(&rig, &id)?);
    Ok(())
}


#[test]
fn without_a_list_the_names_are_still_read_now_and_then_only() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    let id = id_of('a');
    container(&rig, &id, "web", "{}", "one")?;
    let open = without(&rig, &[]);
    let (_first, followed) = round(&rig, &open, None)?;
    write_config(&rig, &id, &config(&id, r#""/web2""#, "{}"))?;
    let name_of = |held: &DockerHeld| held.followers.get(&id).and_then(|entry| entry.names.container.clone());
    let early = (0..NAME_REFRESH - TWO as usize).try_fold(followed, |held, _| round(&rig, &open, Some(held)).map(|(_, next)| next))?;
    assert_eq!(name_of(&early).as_deref(), Some("web"));
    let (_counts, due) = round(&rig, &open, Some(early))?;
    assert_eq!(name_of(&due).as_deref(), Some("web2"));
    Ok(())
}


#[test]
fn a_list_of_ids_alone_reads_no_name_of_another_container() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    container(&rig, &id_of('a'), "vault", "{}", "secret")?;
    container(&rig, &id_of('b'), "web", "{}", "line")?;
    write_config(&rig, &id_of('b'), "{")?;
    let (counts, _held) = round(&rig, &without_id(&rig, &id_of('a')), None)?;
    assert_eq!((counts.excluded, counts.excluded_unnamed, counts.names_bad_json), (1, 0, 1));
    assert_eq!(words(&rig)?, vec!["line"]);
    Ok(())
}


/// Out for a hundred rounds with a line at each, then taken off: the settings of both times.
fn out_then_in(rig: &Rig, id: &str, listed: &DockerLogsSettings, open: &DockerLogsSettings, restart: bool, rotate: bool) -> TestResult {
    let held = (0..MANY_ROUNDS).try_fold(None, |kept, number| -> Result<_, Box<dyn std::error::Error>> {
        if rotate && number == MANY_ROUNDS / TWO as usize {
            fs::rename(log_file(rig, id), log_file(rig, id).with_extension("log.1"))?;
        }
        say(rig, id, &format!("private-{number}"))?;
        Ok(Some(round(rig, listed, kept)?.1))
    })?;
    assert!(words(rig)?.is_empty());
    say(rig, id, "after")?;
    let (counts, next) = round(rig, open, held.filter(|_| !restart))?;
    assert_eq!((counts.spooled, counts.excluded, counts.cursor_invalid), (1, 0, 0));
    say(rig, id, "later")?;
    round(rig, open, Some(next))?;
    assert_eq!(words(rig)?, vec!["after", "later"]);
    Ok(())
}


#[test]
fn a_container_taken_off_the_list_gives_only_the_lines_written_after() -> TestResult {
    let _log = scoped_logging();
    [(false, false), (true, false), (false, true), (true, true)]
        .into_iter()
        .try_for_each(|(restart, rotate)| -> TestResult {
            let id = id_of('a');
            let by_name = rig()?;
            container(&by_name, &id, "home-photos-1", &labels("photos"), "private")?;
            out_then_in(
                &by_name,
                &id,
                &without(&by_name, &["photos"]),
                &without(&by_name, &["other"]),
                restart,
                rotate,
            )?;
            let by_id = rig()?;
            container(&by_id, &id, "home-photos-1", &labels("photos"), "private")?;
            out_then_in(&by_id, &id, &without_id(&by_id, &id), &without(&by_id, &[]), restart, rotate)?;
            let unnamed = rig()?;
            container(&unnamed, &id, "home-photos-1", &labels(""), "private")?;
            out_then_in(&unnamed, &id, &without(&unnamed, &["photos"]), &without(&unnamed, &[]), restart, rotate)
        })
}


#[test]
fn a_quiet_container_left_out_keeps_its_cursor_for_as_long_as_it_is_on_disk() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    let id = id_of('a');
    let settings = without(&rig, &["vault"]);
    container(&rig, &id, "vault", "{}", "secret")?;
    (0..MANY_ROUNDS).try_fold(None, |held, _| round(&rig, &settings, held).map(|(_, next)| Some(next)))?;
    assert_eq!((stores(&rig), stored_offset(&rig, &id)?), (1, log_length(&rig, &id)?));
    say(&rig, &id, "after")?;
    round(&rig, &without(&rig, &[]), None)?;
    assert_eq!(words(&rig)?, vec!["after"]);
    Ok(())
}


#[test]
fn a_log_rewritten_in_place_to_the_same_length_moves_the_cursor_again() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    let id = id_of('a');
    let settings = without(&rig, &["vault"]);
    container(&rig, &id, "vault", "{}", "secret-1")?;
    let (_first, held) = round(&rig, &settings, None)?;
    fs::write(log_file(&rig, &id), record("secret-2"))?;
    let (_second, next) = round(&rig, &settings, Some(held))?;
    assert_eq!(stores(&rig), TWO as usize);
    say(&rig, &id, "after")?;
    let (counts, _held) = round(&rig, &without(&rig, &[]), Some(next))?;
    assert_eq!((counts.spooled, counts.truncated), (1, 0));
    assert_eq!(words(&rig)?, vec!["after"]);
    Ok(())
}


#[test]
fn an_end_inside_a_line_never_gives_the_rest_of_that_line() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    let id = id_of('a');
    container(&rig, &id, "vault", "{}", "secret")?;
    let whole = record("half-secret");
    let (begin, rest) = whole.split_at(whole.len() / TWO as usize);
    let mut log = OpenOptions::new().append(true).open(log_file(&rig, &id))?;
    log.write_all(begin.as_bytes())?;
    let (_out, held) = round(&rig, &without(&rig, &["vault"]), None)?;
    log.write_all(rest.as_bytes())?;
    say(&rig, &id, "after")?;
    let (counts, _held) = round(&rig, &without(&rig, &[]), Some(held))?;
    assert_eq!((counts.unparsed, counts.spooled), (1, 1));
    assert_eq!(words(&rig)?, vec!["after"]);
    Ok(())
}


#[test]
fn the_end_of_a_log_is_marked_by_its_last_bytes_alone() -> TestResult {
    let rig = rig()?;
    let path = rig.dir.path().join("log");
    fs::write(&path, "")?;
    let empty = follower_at_end(File::open(&path)?)?;
    assert_eq!((empty.offset, empty.tail_len), (0, 0));
    let text = record("line").repeat(LONG_LOG_LINES);
    fs::write(&path, &text)?;
    let long = follower_at_end(File::open(&path)?)?;
    assert_eq!((long.offset, long.tail_len), (text.len() as u64, TAIL_BYTES));
    assert_eq!(
        Some(long.tail_sha256.as_str()),
        text.get(text.len() - TAIL_BYTES..)
            .map(|tail| ndr::follow::digest_hex(tail.as_bytes()))
            .as_deref()
    );
    Ok(())
}


#[test]
fn a_container_left_out_costs_a_store_only_when_its_log_grew() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    let (written, silent) = (id_of('a'), id_of('b'));
    let settings = without(&rig, &["vault"]);
    container(&rig, &written, "vault", "{}", "secret")?;
    fs::create_dir(rig.containers.join(&silent))?;
    write_config(&rig, &silent, &config(&silent, r#""/vault""#, "{}"))?;
    let (first, held) = round(&rig, &settings, None)?;
    assert_eq!((first.excluded, first.no_log, stores(&rig)), (TWO, 0, 1));
    let (_quiet, next) = round(&rig, &settings, Some(held))?;
    assert_eq!(stores(&rig), 1);
    say(&rig, &written, "more")?;
    round(&rig, &settings, Some(next))?;
    assert_eq!(stores(&rig), TWO as usize);
    assert_eq!(stored_offset(&rig, &written)?, log_length(&rig, &written)?);
    Ok(())
}


#[test]
fn a_store_that_fails_for_a_container_left_out_is_counted_and_tried_again() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    let id = id_of('a');
    let settings = without(&rig, &["vault"]);
    container(&rig, &id, "vault", "{}", "secret")?;
    File::create(rig.dir.path().join(REFUSE_STORES))?;
    let (failed, held) = round(&rig, &settings, None)?;
    assert_eq!((failed.excluded, failed.cursor_failed, held.parked.len()), (1, 1, 0));
    fs::remove_file(rig.dir.path().join(REFUSE_STORES))?;
    let (stored, _held) = round(&rig, &settings, Some(held))?;
    assert_eq!(stored.cursor_failed, 0);
    assert_eq!(stored_offset(&rig, &id)?, log_length(&rig, &id)?);
    Ok(())
}


#[test]
fn a_store_that_ends_the_agent_ends_the_round_for_a_container_left_out_too() -> TestResult {
    let _log = scoped_logging();
    let mut rig = rig()?;
    let id = id_of('a');
    container(&rig, &id, "vault", "{}", "secret")?;
    let (_counts, followed) = round(&rig, &without(&rig, &[]), None)?;
    rig.env.store = dead_store;
    assert!(round(&rig, &without(&rig, &["vault"]), None).is_err());
    assert!(round(&rig, &without(&rig, &["vault"]), Some(followed)).is_err());
    Ok(())
}


#[test]
fn a_log_that_is_a_link_is_refused_for_a_container_left_out() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    let id = id_of('a');
    container(&rig, &id, "vault", "{}", "secret")?;
    let elsewhere = rig.dir.path().join("elsewhere.log");
    fs::rename(log_file(&rig, &id), &elsewhere)?;
    symlink(&elsewhere, log_file(&rig, &id))?;
    let (counts, held) = round(&rig, &without(&rig, &["vault"]), None)?;
    assert_eq!((counts.excluded, counts.open_refused, held.parked.len(), stores(&rig)), (1, 1, 0, 0));
    Ok(())
}


#[test]
fn containers_left_out_over_the_cap_are_counted_and_have_their_turn_at_the_next_rounds() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    let settings = DockerLogsSettings {
        max_files: 1,
        ..without(&rig, &["vault"])
    };
    let letters = ['a', 'b', 'c'];
    letters
        .iter()
        .try_for_each(|letter| container(&rig, &id_of(*letter), "vault", "{}", "secret"))?;
    container(&rig, &id_of('d'), "web", "{}", "line")?;
    let (first, held) = round(&rig, &settings, None)?;
    assert_eq!((first.excluded, first.files_over_cap, first.spooled), (THREE, TWO, 1));
    assert_eq!((held.parked.len(), held.followers.len()), (1, 1));
    let last = (0..TWO).try_fold(held, |kept, _| round(&rig, &settings, Some(kept)).map(|(_, next)| next))?;
    assert_eq!(last.parked.len(), THREE as usize);
    let open = without(&rig, &[]);
    letters.iter().try_for_each(|letter| say(&rig, &id_of(*letter), "after"))?;
    round(&rig, &open, Some(last))?;
    assert_eq!(words(&rig)?, vec!["line", "after", "after", "after"]);
    Ok(())
}


#[test]
fn the_turns_go_on_when_every_container_is_left_out() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    let settings = DockerLogsSettings {
        max_files: 1,
        ..without(&rig, &["vault"])
    };
    ['a', 'b', 'c']
        .iter()
        .try_for_each(|letter| container(&rig, &id_of(*letter), "vault", "{}", "secret"))?;
    let held = (0..THREE).try_fold(None, |kept, _| round(&rig, &settings, kept).map(|(_, next)| Some(next)))?;
    assert_eq!(held.map(|kept| (kept.rounds, kept.parked.len())), Some((THREE, THREE as usize)));
    Ok(())
}


#[test]
fn the_turns_go_on_where_the_last_round_stopped() -> TestResult {
    assert_eq!((first_parked(0, 1, 0), first_parked(FIVE, 1, 1)), (0, 0));
    assert_eq!(
        (
            first_parked(1, TWO as usize, FIVE as usize),
            first_parked(TWO, TWO as usize, FIVE as usize)
        ),
        (TWO as usize, FOUR as usize)
    );
    assert_eq!(first_parked(THREE, TWO as usize, FIVE as usize), 1);
    assert_eq!(first_parked(u64::MAX, usize::MAX, TWO as usize), 1);
    Ok(())
}


#[test]
fn a_container_left_out_keeps_its_cursor_while_the_spool_is_full() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    let (busy, private) = (id_of('a'), id_of('b'));
    container(&rig, &busy, "web", "{}", "one")?;
    container(&rig, &private, "vault", "{}", "two")?;
    let (_counts, first) = round(&rig, &without(&rig, &[]), None)?;
    let (_quiet, held) = round(&rig, &without(&rig, &[]), Some(first))?;
    fill_lane(&rig.env.spool, &DOCKER_LANE, FULL_SHARE)?;
    say(&rig, &busy, "waits")?;
    say(&rig, &private, "secret")?;
    let done = docker_round(&rig.env, &without(&rig, &["vault"]), FULL_SHARE, Some(held))?;
    assert_eq!((done.counts.spool_full, done.counts.excluded, done.counts.spooled), (1, 1, 0));
    assert_eq!(done.held.followers.keys().collect::<Vec<_>>(), vec![&busy]);
    assert_eq!(stored_offset(&rig, &private)?, log_length(&rig, &private)?);
    Ok(())
}


#[test]
fn a_container_gone_before_its_directory_is_opened_again_is_left_out_unnamed() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    let settings = without(&rig, &["vault"]);
    container(&rig, &id_of('a'), "web", "{}", "line")?;
    let (found, _counts, parent) = scan_dir(&settings, rustix::process::geteuid().as_raw());
    fs::remove_dir_all(rig.containers.join(id_of('a')))?;
    let sorted = sort_waiting(read_names, &settings, found, parent.as_ref(), &BTreeMap::new());
    assert_eq!((sorted.shown.len(), sorted.out.len(), sorted.counts.excluded_unnamed), (0, 1, 1));
    let base = cursor_base(&rig.env)?;
    let (parked, counts) = park_waiting(&rig.env, &base, &settings, parent.as_ref(), &sorted.out, 0, BTreeMap::new())?;
    assert_eq!((parked.len(), counts), (0, DockerCounts::default()));
    Ok(())
}


#[test]
fn the_reason_follows_the_lists_then_the_names() -> TestResult {
    let rig = rig()?;
    let named = DockerNames {
        container: Some("home-photos-1".to_owned()),
        service: Some("photos".to_owned()),
        whole: true,
        age: 0,
    };
    let partly = DockerNames {
        whole: false,
        ..named.clone()
    };
    let id = id_of('a');
    assert_eq!(reason_out(&without(&rig, &["photos"]), &id, &named), Some(LeftOut::Listed));
    assert_eq!(reason_out(&without(&rig, &["home-photos-1"]), &id, &named), Some(LeftOut::Listed));
    assert_eq!(reason_out(&without(&rig, &["home"]), &id, &named), None);
    assert_eq!(reason_out(&without(&rig, &["home"]), &id, &partly), Some(LeftOut::Unnamed));
    assert_eq!(reason_out(&without(&rig, &[]), &id, &partly), None);
    assert_eq!(reason_out(&without_id(&rig, &id), &id, &partly), Some(LeftOut::Listed));
    assert_eq!(reason_out(&without_id(&rig, &id_of('b')), &id, &partly), None);
    Ok(())
}


fn immediate(_delay: Duration) -> PauseFuture {
    Box::pin(async {})
}


fn clock_zero() -> u64 {
    0
}


#[test]
fn the_source_thread_leaves_out_and_warns_at_powers_of_two_with_numbers_only() -> TestResult {
    let rig = rig()?;
    container(&rig, &id_of('a'), "home-photos-1", &labels("photos"), "service-secret")?;
    container(&rig, &id_of('b'), "SECRETNAME", &labels(""), "unnamed-secret")?;
    container(&rig, &id_of('c'), "web", "{}", "line")?;
    let docker: SharedDocker = Arc::new(ArcSwap::from_pointee(without(&rig, &["photos"])));
    let source: SharedSource = Arc::new(ArcSwap::from_pointee(SourceSettings::default()));
    let runtime = tokio::runtime::Builder::new_current_thread().build()?;
    let mut ended: Result<u64, SourceError> = Ok(0);
    let logs = captured_logs(|| {
        ended = runtime.block_on(run_docker(&docker, &source, &rig.env, FIVE, &|_| immediate(Duration::ZERO), &clock_zero));
    })?;
    assert_eq!(ended?, 1);
    let warned: Vec<&str> = logs
        .lines()
        .filter(|line| line.contains("docker containers left out, names not known"))
        .collect();
    assert_eq!(warned.len(), TWO as usize);
    assert!(warned.iter().all(|line| line.contains("WARN") && line.contains("unnamed=1")));
    assert!(warned.first().is_some_and(|line| line.contains("rounds=2")) && warned.last().is_some_and(|line| line.contains("rounds=4")));
    assert!(!logs.contains("docker names unread") && !logs.contains("SECRETNAME") && !logs.contains("photos"));
    assert!(logs.contains("excluded=1 excluded_unnamed=1"));
    assert_eq!(words(&rig)?, vec!["line"]);
    Ok(())
}


#[test]
fn one_round_without_a_name_is_told_by_its_total_alone() -> TestResult {
    let counts = DockerCounts {
        excluded_unnamed: 1,
        names_unreadable: 1,
        ..DockerCounts::default()
    };
    let logs = captured_logs(|| {
        log_counts(&counts);
        warn_unnamed(0, false, &counts);
        warn_unnamed(1, false, &counts);
        warn_unnamed(THREE as u32, false, &counts);
    })?;
    assert!(logs.contains("docker round totals") && !logs.contains("WARN"));
    let told = captured_logs(|| warn_unnamed(FOUR as u32, false, &counts))?;
    assert!(told.contains("docker names not known") && told.contains("docker names not read unreadable=1"));
    Ok(())
}


#[test]
fn the_rounds_without_a_name_start_again_once_every_name_is_read() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    let id = id_of('a');
    let settings = without(&rig, &["vault"]);
    container(&rig, &id, "web", "{}", "one")?;
    write_config(&rig, &id, "{")?;
    let held = (0..THREE).try_fold(None, |kept, _| round(&rig, &settings, kept).map(|(_, next)| Some(next)))?;
    assert_eq!(held.as_ref().map(|kept| kept.unnamed_rounds), Some(THREE as u32));
    write_config(&rig, &id, &config(&id, r#""/web""#, "{}"))?;
    let (_counts, next) = round(&rig, &settings, held)?;
    assert_eq!((next.unnamed_rounds, next.followers.len()), (0, 1));
    Ok(())
}


#[test]
fn another_container_without_a_name_is_told_at_its_second_round() -> TestResult {
    let rig = rig()?;
    let settings = without(&rig, &["vault"]);
    container(&rig, &id_of('a'), "web", &labels(""), "one")?;
    let mut held = None;
    let logs = captured_logs(|| {
        held = (0..FIVE)
            .try_fold(None, |kept, _| round(&rig, &settings, kept).map(|(_, next)| Some(next)))
            .ok()
            .flatten();
    })?;
    assert!(!logs.contains("WARN"));
    container(&rig, &id_of('b'), "shop", &labels(""), "two")?;
    let (_sixth, joining) = round(&rig, &settings, held)?;
    assert_eq!((joining.unnamed_rounds, joined_unnamed(&joining.unnamed)), (SIX, false));
    let (counts, joined) = round(&rig, &settings, Some(joining))?;
    assert_eq!((joined.unnamed_rounds, joined_unnamed(&joined.unnamed)), (SIX + 1, true));
    let told = captured_logs(|| warn_unnamed(joined.unnamed_rounds, joined_unnamed(&joined.unnamed), &counts))?;
    assert!(told.contains("docker containers left out, names not known") && told.contains("unnamed=2"));
    let (_eighth, after) = round(&rig, &settings, Some(joined))?;
    assert!(!joined_unnamed(&after.unnamed));
    assert_eq!(after.unnamed.values().copied().collect::<Vec<_>>(), vec![SIX + TWO as u32, THREE as u32]);
    Ok(())
}


#[test]
fn a_followed_container_that_loses_its_name_is_counted_with_the_unnamed_ones() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    let id = id_of('a');
    let settings = without(&rig, &["vault"]);
    let (_counts, followed) = (container(&rig, &id, "web", "{}", "one")?, round(&rig, &settings, None)?.1);
    write_config(&rig, &id, "{")?;
    let (_first, lost) = round(&rig, &settings, Some(followed))?;
    assert_eq!(lost.unnamed, BTreeMap::from([(id.clone(), 1)]));
    let (_second, again) = round(&rig, &settings, Some(lost))?;
    assert_eq!(again.unnamed, BTreeMap::from([(id, TWO as u32)]));
    Ok(())
}


/// Follows a container under a list for one round, writes its last line and removes its directory, then runs a round with the next list.
fn removed(rig: &Rig, name: &str, label_text: &str, first: &[&str], then: &[&str]) -> Result<(DockerCounts, DockerHeld), Box<dyn std::error::Error>> {
    let id = id_of('a');
    container(rig, &id, name, label_text, "early")?;
    let (_counts, held) = round(rig, &without(rig, first), None)?;
    say(rig, &id, "last")?;
    fs::remove_dir_all(rig.containers.join(&id))?;
    Ok(round(rig, &without(rig, then), Some(held))?)
}


#[test]
fn a_container_outside_the_list_gives_its_last_lines_when_it_is_removed() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    let settings = without(&rig, &["photos"]);
    let (counts, held) = removed(&rig, "home-web-1", &labels("web"), &["photos"], &["photos"])?;
    assert_eq!(
        (counts.spooled, counts.excluded, counts.excluded_unnamed, counts.names_unreadable),
        (1, 0, 0, 0)
    );
    assert_eq!(words(&rig)?, vec!["early", "last"]);
    let named = waiting_text(&rig.env.spool)?.lines().filter(|line| line.contains("home-web-1")).count();
    assert_eq!(named, TWO as usize);
    let (ended, after) = round(&rig, &settings, Some(held))?;
    assert_eq!((ended.spooled, ended.excluded_unnamed, after.followers.len()), (0, 0, 0));
    Ok(())
}


#[test]
fn the_new_list_judges_the_held_names_of_a_container_removed_in_the_same_round() -> TestResult {
    let _log = scoped_logging();
    [
        (vec!["photos"], vec!["web"]),
        (vec!["photos"], vec!["home-web-1"]),
        (vec![], vec!["web"]),
        (vec![], vec!["home-web-1"]),
    ]
    .into_iter()
    .try_for_each(|(first, then)| -> TestResult {
        let rig = rig()?;
        let (counts, held) = removed(&rig, "home-web-1", &labels("web"), &first, &then)?;
        assert_eq!(
            (counts.spooled, counts.excluded, counts.excluded_unnamed),
            (0, 1, 0),
            "{first:?} {then:?}"
        );
        assert!(held.followers.is_empty());
        assert_eq!(words(&rig)?, vec!["early"]);
        Ok(())
    })?;
    let set = rig()?;
    let (counts, _held) = removed(&set, "home-web-1", &labels("web"), &[], &["photos"])?;
    assert_eq!((counts.spooled, counts.excluded_unnamed), (1, 0));
    let by_id = rig()?;
    let id = id_of('a');
    container(&by_id, &id, "web", "{}", "early")?;
    let (_early, held) = round(&by_id, &without(&by_id, &["photos"]), None)?;
    say(&by_id, &id, "last")?;
    fs::remove_dir_all(by_id.containers.join(&id))?;
    let both = DockerLogsSettings {
        exclude_ids: vec![id],
        ..without(&by_id, &["photos"])
    };
    let (listed, _next) = round(&by_id, &both, Some(held))?;
    assert_eq!((listed.spooled, listed.excluded), (0, 1));
    Ok(())
}


#[test]
fn a_listed_container_that_is_removed_gives_nothing() -> TestResult {
    let _log = scoped_logging();
    ["photos", "home-photos-1"].into_iter().try_for_each(|listed| -> TestResult {
        let rig = rig()?;
        let (counts, held) = removed(&rig, "home-photos-1", &labels("photos"), &[listed], &[listed])?;
        assert_eq!((counts.spooled, held.followers.len()), (0, 0));
        assert!(words(&rig)?.is_empty());
        Ok(())
    })
}


#[test]
fn a_container_removed_before_its_names_were_read_whole_gives_nothing() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    let (counts, held) = removed(&rig, "home-photos-1", &labels(""), &[], &["photos"])?;
    assert_eq!((counts.spooled, counts.excluded_unnamed, counts.names_unreadable), (0, 1, 1));
    assert!(held.followers.is_empty());
    assert_eq!(words(&rig)?, vec!["early"]);
    Ok(())
}


/// What replaces the configuration of a container whose directory stays.
fn spoiled(rig: &Rig, id: &str, way: &str) -> io::Result<()> {
    let path = rig.containers.join(id).join(CONFIG_FILE);
    match way {
        "absent" => fs::remove_file(path),
        "too big" => File::create(path)?.set_len(BIG_FILE),
        "a link" => fs::remove_file(&path).and_then(|()| symlink("elsewhere", &path)),
        _ => fs::write(path, "{"),
    }
}


#[test]
fn a_file_that_cannot_be_read_in_a_directory_that_is_there_never_counts_as_a_removal() -> TestResult {
    let _log = scoped_logging();
    ["absent", "too big", "a link", "broken"].into_iter().try_for_each(|way| -> TestResult {
        let rig = rig()?;
        let id = id_of('a');
        let settings = without(&rig, &["photos"]);
        container(&rig, &id, "web", "{}", "early")?;
        let (_early, held) = round(&rig, &settings, None)?;
        spoiled(&rig, &id, way)?;
        say(&rig, &id, "secret")?;
        let (counts, next) = round(&rig, &settings, Some(held))?;
        assert_eq!((counts.spooled, counts.excluded_unnamed, next.followers.len()), (0, 1, 0), "{way}");
        assert_eq!(stored_offset(&rig, &id)?, log_length(&rig, &id)?, "{way}");
        assert_eq!(words(&rig)?, vec!["early"], "{way}");
        Ok(())
    })
}


/// Docker removes the container after the scan, just before its names are read.
fn read_after_removal(directory: &OwnedFd, id: &str) -> (DockerNames, DockerCounts) {
    let path = fs::read_link(format!("/proc/self/fd/{}", directory.as_raw_fd()));
    let gone = path.and_then(fs::remove_dir_all);
    let (names, counts) = read_names(directory, id);
    assert!(gone.is_ok() && !names.whole);
    (names, counts)
}


#[test]
fn a_directory_that_vanishes_between_the_scan_and_the_read_of_the_names_is_a_removal() -> TestResult {
    let _log = scoped_logging();
    [("photos", 1, 0), ("web", 0, 1)]
        .into_iter()
        .try_for_each(|(listed, spooled, excluded)| -> TestResult {
            let mut rig = rig()?;
            let id = id_of('a');
            container(&rig, &id, "web", "{}", "early")?;
            let (_early, held) = round(&rig, &without(&rig, &["photos"]), None)?;
            say(&rig, &id, "last")?;
            rig.env.read_names = read_after_removal;
            let (counts, _next) = round(&rig, &without(&rig, &[listed]), Some(held))?;
            assert_eq!(
                (counts.spooled, counts.excluded, counts.excluded_unnamed),
                (spooled, excluded, 0),
                "{listed}"
            );
            assert!(!rig.containers.join(&id).exists());
            Ok(())
        })
}


/// What a run of rounds gave: the counts and the followed containers of each round, then the words that left.
#[derive(Debug, PartialEq, Eq)]
struct Seen {
    rounds: Vec<(DockerCounts, Vec<String>)>,
    words: Vec<String>,
}


/// A container is followed and says `more` words, its directory goes, then three rounds; the first of them behind a full share when asked.
fn removed_with(names: &[&str], more: u64, full: bool) -> Result<Seen, Box<dyn std::error::Error>> {
    let rig = rig()?;
    let id = id_of('a');
    let settings = DockerLogsSettings {
        max_events_per_round: TWO,
        ..without(&rig, names)
    };
    container(&rig, &id, "web", &labels("shop"), "0")?;
    let (_early, held) = round(&rig, &settings, None)?;
    (1..=more).try_for_each(|number| say(&rig, &id, &number.to_string()))?;
    fs::remove_dir_all(rig.containers.join(&id))?;
    if full {
        fill_lane(&rig.env.spool, &DOCKER_LANE, FULL_SHARE)?;
    }
    let caps = [if full { FULL_SHARE } else { BIG_SPOOL }, BIG_SPOOL, BIG_SPOOL];
    let (rounds, _held) = caps.into_iter().try_fold((Vec::new(), held), |(mut rounds, kept), cap| {
        let done = docker_round(&rig.env, &settings, cap, Some(kept))?;
        rounds.push((done.counts, done.held.followers.keys().cloned().collect()));
        Ok::<_, SourceError>((rounds, done.held))
    })?;
    let left = if full { Vec::new() } else { words(&rig)? };
    Ok(Seen { rounds, words: left })
}


#[test]
fn a_removed_container_gives_with_a_list_exactly_what_it_gives_without_one() -> TestResult {
    let _log = scoped_logging();
    [
        (1, false, vec![1, 0, 0], vec!["0", "1"]),
        (FIVE, false, vec![TWO, 0, 0], vec!["0", "1", "2"]),
        (FIVE, true, vec![0, 0, 0], vec![]),
    ]
    .into_iter()
    .try_for_each(|(more, full, spooled, left)| -> TestResult {
        let open = removed_with(&[], more, full)?;
        let listed = removed_with(&["photos"], more, full)?;
        assert_eq!(open, listed, "{more} {full}");
        assert_eq!(
            listed.rounds.iter().map(|(counts, _)| counts.spooled).collect::<Vec<_>>(),
            spooled,
            "{more} {full}"
        );
        assert!(listed.rounds.iter().all(|(_, followed)| followed.is_empty()), "{more} {full}");
        assert_eq!(listed.words, left);
        Ok(())
    })
}


#[test]
fn a_container_that_vanishes_after_the_scan_is_drained_in_that_round_and_once_more() -> TestResult {
    let _log = scoped_logging();
    let mut rig = rig()?;
    let id = id_of('a');
    let settings = DockerLogsSettings {
        max_events_per_round: TWO,
        ..without(&rig, &["photos"])
    };
    container(&rig, &id, "web", "{}", "0")?;
    let (_early, held) = round(&rig, &settings, None)?;
    (1..=FIVE).try_for_each(|number| say(&rig, &id, &number.to_string()))?;
    rig.env.read_names = read_after_removal;
    let (first, one) = round(&rig, &settings, Some(held))?;
    rig.env.read_names = read_names;
    let (second, two) = round(&rig, &settings, Some(one.clone()))?;
    let (third, _three) = round(&rig, &settings, Some(two.clone()))?;
    assert_eq!((first.spooled, second.spooled, third.spooled), (TWO, TWO, 0));
    assert_eq!((one.followers.len(), two.followers.len()), (1, 0));
    assert_eq!(words(&rig)?, vec!["0", "1", "2", "3", "4"]);
    Ok(())
}


/// `max_files` containers are followed and removed with a backlog while a quiet one and a new one wait: what each of three rounds gave.
fn full_house(names: &[&str]) -> Result<Seen, Box<dyn std::error::Error>> {
    let rig = rig()?;
    let settings = DockerLogsSettings {
        max_files: THREE,
        max_events_per_round: THREE,
        ..without(&rig, names)
    };
    let crowd = ['a', 'b', 'c'].map(id_of);
    crowd.iter().try_for_each(|id| container(&rig, id, "shop", "{}", "early"))?;
    let (_early, held) = round(&rig, &settings, None)?;
    crowd.iter().try_for_each(|id| {
        (0..FIVE)
            .try_for_each(|_| say(&rig, id, "backlog"))
            .and_then(|()| fs::remove_dir_all(rig.containers.join(id)))
    })?;
    container(&rig, &id_of('d'), "web", "{}", "quiet")?;
    container(&rig, &id_of('e'), "later", "{}", "new")?;
    let (rounds, _held) = (0..THREE).try_fold((Vec::new(), held), |(mut rounds, kept), _| {
        let (counts, next) = round(&rig, &settings, Some(kept))?;
        rounds.push((counts, next.followers.keys().cloned().collect()));
        Ok::<_, SourceError>((rounds, next))
    })?;
    Ok(Seen { rounds, words: words(&rig)? })
}


#[test]
fn removed_containers_with_a_backlog_hold_no_place_against_a_quiet_and_a_new_one() -> TestResult {
    let _log = scoped_logging();
    let open = full_house(&[])?;
    let listed = full_house(&["photos"])?;
    assert_eq!(open, listed);
    let seen: Vec<_> = listed
        .rounds
        .iter()
        .map(|(counts, followed)| (counts.spooled, counts.files_over_cap, followed.len()))
        .collect();
    assert_eq!(seen, vec![(THREE, TWO, 0), (TWO, 0, TWO as usize), (0, 0, TWO as usize)]);
    assert_eq!(
        listed.words.iter().filter(|word| ["quiet", "new"].contains(&word.as_str())).count(),
        TWO as usize
    );
    Ok(())
}


#[test]
fn many_lives_of_one_container_leave_no_follower_behind() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    let settings = DockerLogsSettings {
        max_files: THREE,
        max_events_per_round: FOUR,
        ..without(&rig, &["photos"])
    };
    let quiet = id_of('f');
    container(&rig, &quiet, "web", "{}", "early")?;
    let (_early, start) = round(&rig, &settings, None)?;
    let held = ['a', 'b', 'c', 'd', 'e']
        .into_iter()
        .try_fold(start, |kept, digit| -> Result<DockerHeld, SourceError> {
            let id = id_of(digit);
            container(&rig, &id, "shop", "{}", "life")?;
            let (_counts, followed) = round(&rig, &settings, Some(kept))?;
            (0..FIVE).try_for_each(|_| say(&rig, &id, "backlog"))?;
            fs::remove_dir_all(rig.containers.join(&id))?;
            let (counts, after) = round(&rig, &settings, Some(followed))?;
            assert_eq!(
                (counts.spooled, after.followers.keys().collect::<Vec<_>>()),
                (TWO, vec![&quiet]),
                "{digit}"
            );
            Ok(after)
        })?;
    say(&rig, &quiet, "break-in")?;
    let (counts, _next) = round(&rig, &settings, Some(held))?;
    assert_eq!((counts.spooled, counts.files_over_cap), (1, 0));
    assert_eq!(words(&rig)?.last().map(String::as_str), Some("break-in"));
    Ok(())
}


#[test]
fn without_a_list_a_removed_container_is_still_read_for_one_round() -> TestResult {
    let _log = scoped_logging();
    [(1, 0, TWO as usize), (NAME_REFRESH - 1, 1, 0)]
        .into_iter()
        .try_for_each(|(rounds, unreadable, named)| -> TestResult {
            let rig = rig()?;
            let id = id_of('a');
            let open = DockerLogsSettings {
                max_events_per_round: TWO,
                ..without(&rig, &[])
            };
            container(&rig, &id, "web", "{}", "0")?;
            let held = (0..rounds).try_fold(None, |kept, _| round(&rig, &open, kept).map(|(_, next)| Some(next)))?;
            let before = waiting_text(&rig.env.spool)?.matches("\"web\"").count();
            (1..=FIVE).try_for_each(|number| say(&rig, &id, &number.to_string()))?;
            fs::remove_dir_all(rig.containers.join(&id))?;
            let (counts, next) = round(&rig, &open, held)?;
            assert_eq!((counts.spooled, counts.excluded_unnamed, next.followers.len()), (TWO, 0, 0), "{rounds}");
            assert_eq!(counts.names_unreadable, unreadable, "{rounds}");
            assert_eq!(waiting_text(&rig.env.spool)?.matches("\"web\"").count() - before, named, "{rounds}");
            Ok(())
        })
}


#[test]
fn only_a_directory_that_answers_not_found_is_gone() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    let id = id_of('a');
    fs::create_dir(rig.containers.join(&id))?;
    let place = |parent: Option<OwnedFd>, missing: bool| DockerPlace { parent, missing };
    let here = place(Some(File::open(&rig.containers)?.into()), false);
    assert!(!directory_gone(&here, &id) && directory_gone(&here, &id_of('b')));
    let no_directory = place(Some(File::open("/proc/self/stat")?.into()), false);
    assert!(!directory_gone(&no_directory, &id));
    assert!(!directory_gone(&place(None, false), &id) && directory_gone(&place(None, true), &id));
    Ok(())
}


#[test]
fn a_containers_directory_that_is_removed_whole_gives_the_last_lines_and_a_refused_one_none() -> TestResult {
    let _log = scoped_logging();
    [(true, 1), (false, 0)].into_iter().try_for_each(|(removed, spooled)| -> TestResult {
        let rig = rig()?;
        let id = id_of('a');
        let settings = without(&rig, &["photos"]);
        container(&rig, &id, "web", "{}", "early")?;
        let (_early, held) = round(&rig, &settings, None)?;
        say(&rig, &id, "last")?;
        fs::remove_dir_all(&rig.containers)?;
        if !removed {
            symlink("elsewhere", &rig.containers)?;
        }
        let (counts, _next) = round(&rig, &settings, Some(held))?;
        assert_eq!((counts.spooled, counts.excluded_unnamed), (spooled, 1 - spooled));
        Ok(())
    })
}


#[test]
fn a_list_left_empty_is_refused_by_name() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("agent-linux.yaml");
    let write = |names: &str| fs::write(&path, format!("{BASE_SETTINGS}docker_logs:\n  enabled: true\n{names}"));
    write("  exclude_names: [photos]\n")?;
    let log = Arc::new(open_file_log(&dir.path().join("audit.log"))?);
    let context = reload_context(&path, "agent_linux", "tenant", "reload");
    let (mut engine, _shared, _sensor, _updates, _osquery, _metrics, _exec, _packages) =
        open_settings_engine(path.clone(), shared_log_audit(&log), context)?;
    let docker = add_docker_subscriber(&mut engine);
    ["exclude_names", "exclude_ids"]
        .into_iter()
        .flat_map(|key| ["", " null", " ~"].map(|empty| (key, empty)))
        .try_for_each(|(key, empty)| -> TestResult {
            write(&format!("  {key}:{empty}\n"))?;
            let outcome = reload(&engine);
            let named = format!("docker_logs.{key}");
            assert!(
                matches!(&outcome, ReloadOutcome::Refused { reason } if reason.contains(&named) && reason.contains("write [] for none")),
                "{key} {empty:?} {outcome:?}"
            );
            assert_eq!(docker.load().exclude_names, vec!["photos"]);
            Ok(())
        })?;
    write("  exclude_names: []\n  exclude_ids: []\n")?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { .. }));
    assert!(docker.load().exclude_names.is_empty());
    write("  exclude_names: [web]\n")?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { .. }));
    write("")?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { .. }));
    assert!(docker.load().exclude_names.is_empty());
    Ok(())
}


#[test]
fn the_list_of_names_is_checked_whole() -> TestResult {
    let judged = |names: Vec<String>| {
        invalid_docker_logs_settings(&DockerLogsSettings {
            exclude_names: names,
            ..DockerLogsSettings::default()
        })
    };
    let good = ["a", "0", "home-photos-1", "A_b.c-d", &"n".repeat(MAX_LISTED)]
        .map(str::to_owned)
        .to_vec();
    assert!(judged(good).is_empty());
    assert!(judged(vec!["photos".to_owned(); MAX_LISTED]).is_empty());
    let refused = vec!["docker_logs.exclude_names"];
    assert_eq!(judged(vec!["photos".to_owned(); MAX_LISTED + 1]), refused);
    let long = "n".repeat(MAX_LISTED + 1);
    [
        "",
        "-photos",
        ".photos",
        "_photos",
        "/photos",
        "my photos",
        "photos\n",
        "phot\u{f6}s",
        "\u{e9}t\u{e9}",
        "a,b",
        long.as_str(),
    ]
    .into_iter()
    .for_each(|name| assert_eq!(judged(vec!["ok".to_owned(), name.to_owned()]), refused, "{name:?}"));
    Ok(())
}


#[test]
fn one_name_replaced_by_another_is_applied_live_and_never_told_by_name() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("agent-linux.yaml");
    let write = |names: &str| fs::write(&path, format!("{BASE_SETTINGS}docker_logs:\n  enabled: true\n  exclude_names: {names}\n"));
    write("[photos]")?;
    let audit = dir.path().join("audit.log");
    let log = Arc::new(open_file_log(&audit)?);
    let context = reload_context(&path, "agent_linux", "tenant", "reload");
    let (mut engine, _shared, _sensor, _updates, _osquery, _metrics, _exec, _packages) =
        open_settings_engine(path.clone(), shared_log_audit(&log), context)?;
    let docker = add_docker_subscriber(&mut engine);
    assert_eq!(docker.load().exclude_names, vec!["photos"]);
    write("[messages]")?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { .. }));
    assert_eq!(docker.load().exclude_names, vec!["messages"]);
    write("[messages]")?;
    assert!(!matches!(reload(&engine), ReloadOutcome::Applied { .. }));
    write("[-messages]")?;
    assert!(matches!(reload(&engine), ReloadOutcome::Refused { reason } if reason.contains("docker_logs.exclude_names")));
    assert_eq!(docker.load().exclude_names, vec!["messages"]);
    let audited = fs::read_to_string(&audit)?;
    assert!(audited.contains("docker_logs_exclude_names_sha256"));
    assert!(!audited.contains("photos") && !audited.contains("messages"));
    Ok(())
}
