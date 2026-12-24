#![cfg(unix)]


use crate::engine::replace_file;
use crate::retro_ignore::logged_during;
use crate::types::TestResult;
use core_config::reload::{current_config, reload, ReloadOutcome};
use intel_feeds::limits::MAX_PG_SETTINGS_BYTES;
use intel_feeds::serve::{open_service, Service, ServiceError};
use std::cell::RefCell;
use std::error::Error;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::Command;
use tempfile::{tempdir, TempDir};


const FEEDS: &str = "feeds:\n  - name: good\n    format: crowdsec\n    path: good.txt\n  - name: gone\n    format: crowdsec\n    path: gone.txt\n";


const TEXT_REFUSAL: &str = "must differ from";


const SAME_FILE: &str = "is the same file as another file of the service";


const NOT_INSPECTED: &str = "cannot be inspected";


const MARKER: &str = "PGCONTENT-90aa1c";


const PRESENT: [&str; 11] = [
    "settings.yaml",
    "audit.jsonl",
    "feeds.yaml",
    "good.txt",
    "absolute.txt",
    "loader.pw",
    "loader.ca",
    "reader.pw",
    "reader.ca",
    "pg.pw",
    "pg.ca",
];


/// `conf` holds every file of the service, `state` its state file and `linked` is another name of `conf`.
struct Rig {
    dir: TempDir,
}


fn conf(rig: &Rig) -> PathBuf {
    rig.dir.path().join("conf")
}


fn state(rig: &Rig) -> PathBuf {
    rig.dir.path().join("state").join("retro.state")
}


fn linked(rig: &Rig) -> PathBuf {
    rig.dir.path().join("linked")
}


fn beat(rig: &Rig) -> PathBuf {
    rig.dir.path().join("beats").join("beat")
}


fn section(rig: &Rig, name: &str, user: &str) -> String {
    let at = conf(rig).display().to_string();
    format!(
        "url: http://127.0.0.1:9\n    user: {user}\n    password_file: {at}/{name}.pw\n    ca_file: {at}/{name}.ca\n    \
         database: d\n    table: t\n    dictionary: dd\n    tenant: tenant-a\n"
    )
}


fn loader_text(rig: &Rig) -> String {
    format!("clickhouse:\n    {}", section(rig, "loader", "ostyr"))
}


fn retro_text(rig: &Rig, pg: &Path) -> String {
    format!(
        "retro:\n  reader:\n    {}  events_database: d\n  events_table: events\n  interval_seconds: 60\n  window_seconds: 600\n  pg_settings: {}\n",
        section(rig, "reader", "reader"),
        pg.display()
    )
}


fn absolute_feed(rig: &Rig) -> String {
    format!("  - name: abs\n    format: crowdsec\n    path: {}/absolute.txt\n", conf(rig).display())
}


fn feeds_with(rig: &Rig, extra_feed: &str) -> String {
    format!(
        "{FEEDS}{}{extra_feed}{}{}",
        absolute_feed(rig),
        loader_text(rig),
        retro_text(rig, &conf(rig).join("pg.yaml"))
    )
}


fn pg_text(rig: &Rig) -> String {
    let at = conf(rig).display().to_string();
    format!("host: db.lab.test\ndatabase: ostyr\nuser: intel\npassword_file: {at}/pg.pw\nca_file: {at}/pg.ca\n")
}


fn rig() -> Result<Rig, Box<dyn Error>> {
    let rig = Rig { dir: tempdir()? };
    ["conf", "state", "beats"]
        .iter()
        .try_for_each(|name| fs::create_dir(rig.dir.path().join(name)))?;
    symlink(conf(&rig), linked(&rig))?;
    PRESENT
        .iter()
        .filter(|name| !name.ends_with(".yaml") && !name.ends_with(".jsonl"))
        .try_for_each(|name| fs::write(conf(&rig).join(name), "192.0.2.1\n"))?;
    fs::write(conf(&rig).join("pg.yaml"), pg_text(&rig))?;
    fs::write(conf(&rig).join("feeds.yaml"), feeds_with(&rig, ""))?;
    Ok(rig)
}


fn open_with(rig: &Rig, state_file: Option<&Path>) -> Result<Result<Service, ServiceError>, Box<dyn Error>> {
    let at = conf(rig).display().to_string();
    let extra = state_file.map_or_else(String::new, |path| format!("retro_state_file: {}\n", path.display()));
    let settings = conf(rig).join("settings.yaml");
    fs::write(
        &settings,
        format!(
            "feeds_file: {at}/feeds.yaml\naudit_file: {at}/audit.jsonl\ninterval_seconds: 60\nheartbeat_file: {}\n{extra}",
            beat(rig).display()
        ),
    )?;
    Ok(open_service(&[settings.display().to_string()]))
}


fn refusal(rig: &Rig, state_file: Option<&Path>) -> Result<String, Box<dyn Error>> {
    Ok(open_with(rig, state_file)?.err().ok_or("the start was accepted")?.to_string())
}


fn audit_text(rig: &Rig) -> Result<String, Box<dyn Error>> {
    Ok(fs::read_to_string(conf(rig).join("audit.jsonl"))?)
}


#[test]
fn a_state_file_apart_from_every_other_file_is_accepted_present_or_not() -> TestResult {
    let rig = rig()?;
    let first = open_with(&rig, Some(&state(&rig)))??;
    assert_eq!(first.settings.retro_state_file, Some(state(&rig)));
    let pg = first.retro_pg.ok_or("no PostgreSQL settings")?;
    assert_eq!(
        (pg.host.as_str(), pg.database.as_str(), pg.user.as_str()),
        ("db.lab.test", "ostyr", "intel")
    );
    fs::write(state(&rig), "tenant-a 1")?;
    open_with(&rig, Some(&state(&rig)))??;
    assert_eq!(fs::read_to_string(state(&rig))?, "tenant-a 1");
    open_with(&rig, Some(&conf(&rig).join("retro.state")))??;
    Ok(())
}


#[test]
fn the_state_path_is_never_the_path_of_a_file_of_the_service() -> TestResult {
    let rig = rig()?;
    PRESENT
        .iter()
        .chain(["pg.yaml", "gone.txt"].iter())
        .map(|name| conf(&rig).join(name))
        .chain([beat(&rig)])
        .try_for_each(|path| {
            let text = refusal(&rig, Some(&path))?;
            assert!(
                text.contains("retro_state_file") && text.contains(TEXT_REFUSAL),
                "{}: {text}",
                path.display()
            );
            Ok::<(), Box<dyn Error>>(())
        })?;
    let relative = refusal(&rig, Some(Path::new("retro.state")))?;
    assert!(relative.contains("retro_state_file") && relative.contains("absolute"), "{relative}");
    Ok(())
}


#[test]
fn another_name_of_a_file_of_the_service_is_refused_by_its_identity() -> TestResult {
    let rig = rig()?;
    fs::write(beat(&rig), "")?;
    symlink(rig.dir.path().join("beats"), rig.dir.path().join("linked-beats"))?;
    let hard = rig.dir.path().join("state").join("hard");
    fs::hard_link(conf(&rig).join("good.txt"), &hard)?;
    let soft = rig.dir.path().join("state").join("soft");
    symlink(conf(&rig).join("feeds.yaml"), &soft)?;
    PRESENT
        .iter()
        .chain(["pg.yaml"].iter())
        .map(|name| linked(&rig).join(name))
        .chain([rig.dir.path().join("linked-beats").join("beat"), hard, soft])
        .try_for_each(|path| {
            let text = refusal(&rig, Some(&path))?;
            assert!(
                text.contains("retro_state_file") && text.contains(SAME_FILE),
                "{}: {text}",
                path.display()
            );
            Ok::<(), Box<dyn Error>>(())
        })
}


/// `path` as a relative path from the working directory.
fn from_here(path: &Path) -> Result<PathBuf, Box<dyn Error>> {
    let up: PathBuf = std::env::current_dir()?.components().skip(1).map(|_| "..").collect();
    Ok(up.join(path.strip_prefix("/")?))
}


#[test]
fn a_relative_postgresql_file_and_a_feed_path_with_dots_are_seen_through() -> TestResult {
    let rig = rig()?;
    let pg = conf(&rig).join("pg.yaml");
    let relative = from_here(&pg)?;
    assert!(relative.is_relative() && relative.exists());
    fs::write(
        conf(&rig).join("feeds.yaml"),
        format!("{FEEDS}{}{}", loader_text(&rig), retro_text(&rig, &relative)),
    )?;
    let text = refusal(&rig, Some(&pg))?;
    assert!(text.contains(SAME_FILE), "{text}");
    fs::write(state(&rig), "192.0.2.1\n")?;
    let dotted = "  - name: dotted\n    format: crowdsec\n    path: ../state/retro.state\n";
    fs::write(conf(&rig).join("feeds.yaml"), feeds_with(&rig, dotted))?;
    let through_dots = refusal(&rig, Some(&state(&rig)))?;
    assert!(through_dots.contains(SAME_FILE), "{through_dots}");
    Ok(())
}


#[test]
fn a_state_file_that_cannot_be_inspected_is_refused_and_a_broken_feed_path_is_only_logged() -> TestResult {
    let rig = rig()?;
    let below_a_file = conf(&rig).join("good.txt").join("retro.state");
    let text = refusal(&rig, Some(&below_a_file))?;
    assert!(text.contains(NOT_INSPECTED), "{text}");
    fs::write(state(&rig), "tenant-a 1")?;
    let broken = "  - name: broken\n    format: crowdsec\n    path: \"good.txt/\\e[31m\"\n";
    fs::write(conf(&rig).join("feeds.yaml"), feeds_with(&rig, broken))?;
    let started = RefCell::new(None);
    let logged = logged_during(&|| *started.borrow_mut() = open_with(&rig, Some(&state(&rig))).ok())?;
    started.into_inner().ok_or("the settings were not written")??;
    assert_eq!(logged.matches("not compared with retro_state_file").count(), 1, "{logged}");
    assert!(!logged.contains('\u{1b}'));
    Ok(())
}


fn refused_reload(rig: &Rig, service: &Service, reason: &str) -> TestResult {
    let before = current_config(&service.engine);
    let denied = audit_text(rig)?.matches("denied").count();
    assert!(matches!(reload(&service.engine), ReloadOutcome::Refused { .. }), "{reason}");
    assert_eq!(current_config(&service.engine), before);
    let audit = audit_text(rig)?;
    assert_eq!(audit.matches("denied").count(), denied + 1);
    assert!(audit.lines().last().is_some_and(|line| line.contains(reason)), "{reason}: {audit}");
    Ok(())
}


#[test]
fn a_reload_that_brings_a_file_onto_the_state_path_is_refused() -> TestResult {
    let rig = rig()?;
    let named = conf(&rig).join("later.txt");
    let feeds = conf(&rig).join("feeds.yaml");
    let by_text = open_with(&rig, Some(&named))??;
    replace_file(&feeds, &feeds_with(&rig, "  - name: later\n    format: crowdsec\n    path: later.txt\n"))?;
    refused_reload(&rig, &by_text, TEXT_REFUSAL)?;
    replace_file(&feeds, &feeds_with(&rig, ""))?;
    let by_identity = open_with(&rig, Some(&state(&rig)))??;
    assert!(matches!(reload(&by_identity.engine), ReloadOutcome::Unchanged));
    fs::hard_link(conf(&rig).join("pg.pw"), state(&rig))?;
    refused_reload(&rig, &by_identity, SAME_FILE)
}


#[test]
fn a_reader_on_other_rows_than_the_loader_is_refused_at_start_and_at_reload() -> TestResult {
    let rig = rig()?;
    let service = open_with(&rig, Some(&state(&rig)))??;
    let feeds = conf(&rig).join("feeds.yaml");
    let good = feeds_with(&rig, "");
    let (head, retro) = good.split_once("retro:").ok_or("no retro section")?;
    [
        ("tenant: tenant-a", "tenant: tenant-b"),
        ("    database: d\n", "    database: other\n"),
        ("    table: t\n", "    table: other\n"),
        ("dictionary: dd", "dictionary: other"),
    ]
    .iter()
    .try_for_each(|(from, to)| {
        let field = from
            .trim()
            .split(':')
            .next()
            .map(|name| format!("retro.reader.{name}"))
            .ok_or("no field")?;
        assert_eq!(retro.matches(from).count(), 1);
        replace_file(&feeds, &format!("{head}retro:{}", retro.replace(from, to)))?;
        refused_reload(&rig, &service, &field)?;
        let at_start = refusal(&rig, Some(&state(&rig)))?;
        assert!(at_start.contains(&field), "{at_start}");
        Ok::<(), Box<dyn Error>>(())
    })?;
    replace_file(&feeds, &format!("{FEEDS}{}", retro_text(&rig, &conf(&rig).join("pg.yaml"))))?;
    assert!(refusal(&rig, Some(&state(&rig)))?.contains("no clickhouse section"));
    Ok(())
}


#[test]
fn the_section_and_its_state_file_come_together_and_the_start_says_which() -> TestResult {
    let rig = rig()?;
    assert!(refusal(&rig, None)?.contains("retro_state_file is required"));
    let logged = |state_file: Option<&Path>| {
        logged_during(&|| {
            let opened = open_with(&rig, state_file).is_ok_and(|service| service.is_ok());
            tracing::info!(opened, "tried");
        })
    };
    let on = logged(Some(&state(&rig)))?;
    assert!(on.contains("retro on") && on.contains("opened=true") && !on.contains("retro off"), "{on}");
    fs::write(conf(&rig).join("feeds.yaml"), format!("{FEEDS}{}", loader_text(&rig)))?;
    assert!(refusal(&rig, Some(&state(&rig)))?.contains("no retro section"));
    let off = logged(None)?;
    assert!(
        off.contains("retro off") && off.contains("opened=true") && !off.contains("retro on"),
        "{off}"
    );
    assert!(open_with(&rig, None)??.retro_pg.is_none());
    Ok(())
}


#[test]
fn a_bad_postgresql_file_stops_the_start_by_name_and_shows_none_of_its_text() -> TestResult {
    let rig = rig()?;
    let pg = conf(&rig).join("pg.yaml");
    let state_file = state(&rig);
    let padded = |size: usize| {
        let text = pg_text(&rig);
        format!("{text}#{}", "x".repeat(size - text.len() - 1))
    };
    fs::write(&pg, padded(MAX_PG_SETTINGS_BYTES))?;
    open_with(&rig, Some(&state_file))??;
    let not_utf8 = [pg_text(&rig).as_bytes(), MARKER.as_bytes(), &[u8::MAX]].concat();
    [
        padded(MAX_PG_SETTINGS_BYTES + 1).into_bytes(),
        not_utf8,
        format!("{}port: {MARKER}\n", pg_text(&rig)).into_bytes(),
        format!("{}{MARKER}: 1\n", pg_text(&rig)).into_bytes(),
    ]
    .iter()
    .try_for_each(|bytes| {
        fs::write(&pg, bytes)?;
        let error = open_with(&rig, Some(&state_file))?.err().ok_or("accepted")?;
        let shown = format!("{error} {error:?}");
        assert!(error.to_string().starts_with("retro.pg_settings") && !shown.contains(MARKER), "{shown}");
        Ok::<(), Box<dyn Error>>(())
    })?;
    fs::remove_file(&pg)?;
    assert!(refusal(&rig, Some(&state_file))?.starts_with("retro.pg_settings cannot be read"));
    assert!(Command::new("mkfifo").arg(&pg).status()?.success());
    assert!(refusal(&rig, Some(&state_file))?.starts_with("retro.pg_settings cannot be read"));
    Ok(())
}
