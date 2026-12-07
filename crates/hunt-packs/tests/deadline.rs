#![cfg(unix)]
mod common;
#[path = "common/sample.rs"]
mod sample;
#[path = "common/stub.rs"]
mod stub;


use common::types::TestResult;
use hunt_packs::events::{MILLIS_PER_SECOND, TIMEOUT_MARGIN_MS};
use hunt_packs::model::{EntityKind, HuntPack};
use hunt_packs::run::{check_deadline, failure_line, run_pack, RunError};
use hunt_packs::serve::{run_one, run_with_reader};
use hunt_packs::stat_model::{StatHunt, Statistic};
use hunt_packs::stat_run::run_stat;
use metric_alerts::fetch::{agent_for, FetchSettings};
use sample::{pack, param, settings, NOW, PASSWORD};
use std::fs;
use std::io;
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;
use stub::reply;
use tempfile::tempdir;


const LONG: Duration = Duration::from_secs(60);


const DEADLINE_MS: u64 = 30_000;


const FITS_SECONDS: u64 = 29;


const OVER_SECONDS: u64 = 30;


const SLOW_SECONDS: u64 = 60;


const RAISED_MS: u64 = 61_000;


const LOWERED_MS: u64 = 1_000;


const OWNER_ONLY: u32 = 0o600;


const STAT_ROWS: u32 = 10;


const MARKER: &str = "SECRET-QUERY-MARKER";


const NOT_SENT: &str = "a connection was made";


fn with_seconds(seconds: u64) -> HuntPack {
    let mut candidate = pack();
    candidate.cost.max_seconds = seconds;
    candidate
}


fn stat_hunt(seconds: u64) -> StatHunt {
    let mut cost = pack().cost;
    cost.max_seconds = seconds;
    StatHunt {
        id: "rare".to_owned(),
        statistic: Statistic::Rarity { max_entities: 1 },
        entity_kind: EntityKind::Host,
        query: sample::QUERY.to_owned(),
        schedule_seconds: sample::WINDOW,
        window_seconds: sample::WINDOW,
        cost,
        max_rows: STAT_ROWS,
        max_matches: 0,
    }
}


fn idle_listener() -> Result<TcpListener, io::Error> {
    let bound = TcpListener::bind("127.0.0.1:0")?;
    bound.set_nonblocking(true)?;
    Ok(bound)
}


fn nothing_sent(listener: &TcpListener) -> bool {
    listener.accept().err().map(|found| found.kind()) == Some(io::ErrorKind::WouldBlock)
}


fn write_files(dir: &Path, port: u16, timeout_ms: u64) -> Result<PathBuf, Box<dyn std::error::Error>> {
    fs::write(dir.join("ch.pass"), b"HUNTPW")?;
    fs::set_permissions(dir.join("ch.pass"), fs::Permissions::from_mode(OWNER_ONLY))?;
    let file = dir.join("ch.yaml");
    fs::write(
        &file,
        format!(
            "url: http://127.0.0.1:{port}\nuser: ostyr\npassword_file: {}\ntimeout_ms: {timeout_ms}\n",
            dir.join("ch.pass").display()
        ),
    )?;
    Ok(file)
}


fn refused_numbers(error: &RunError) -> Option<(u64, u64)> {
    match error {
        RunError::PackOutlivesDeadline { max_seconds, timeout_ms } => Some((*max_seconds, *timeout_ms)),
        _ => None,
    }
}


fn deadline_settings(port: u16, timeout_ms: u64) -> FetchSettings {
    let mut config = settings(port);
    config.timeout_ms = timeout_ms;
    config
}


#[test]
fn the_deadline_check_pins_both_sides_of_the_boundary() -> TestResult {
    let exact = FITS_SECONDS * MILLIS_PER_SECOND + TIMEOUT_MARGIN_MS;
    assert_eq!(exact, DEADLINE_MS);
    assert!(check_deadline(FITS_SECONDS, exact).is_ok());
    let over = check_deadline(FITS_SECONDS, exact - 1).err().ok_or("accepted")?;
    assert_eq!(refused_numbers(&over), Some((FITS_SECONDS, exact - 1)));
    assert!(check_deadline(1, 1).is_err());
    assert!(check_deadline(SLOW_SECONDS, DEADLINE_MS).is_err());
    assert!(check_deadline(SLOW_SECONDS, RAISED_MS).is_ok());
    Ok(())
}


#[test]
fn an_overflow_is_refused_without_a_panic() -> TestResult {
    assert!(check_deadline(u64::MAX, u64::MAX).is_err());
    assert!(check_deadline(u64::MAX / MILLIS_PER_SECOND, u64::MAX).is_err());
    assert!(check_deadline(u64::MAX / MILLIS_PER_SECOND - 1, u64::MAX).is_ok());
    Ok(())
}


#[test]
fn the_refusal_text_holds_numbers_only() -> TestResult {
    let error = check_deadline(SLOW_SECONDS, DEADLINE_MS).err().ok_or("accepted")?;
    assert_eq!(
        error.to_string(),
        "pack refused: max_seconds 60 does not fit the client timeout_ms 30000 (it needs max_seconds plus one second)"
    );
    assert_eq!(format!("{error:?}"), "PackOutlivesDeadline { max_seconds: 60, timeout_ms: 30000 }");
    Ok(())
}


#[test]
fn a_pack_that_fits_runs_and_one_millisecond_less_does_not() -> TestResult {
    let bound = TcpListener::bind("127.0.0.1:0")?;
    let port = bound.local_addr()?.port();
    let server = reply(bound, "200 OK", "", b"0\n".to_vec());
    let config = deadline_settings(port, DEADLINE_MS);
    let agent = agent_for(&config)?;
    let outcome = run_pack(&agent, &config, PASSWORD, &with_seconds(FITS_SECONDS), "acme", NOW, LONG)?;
    let seen = server.join().map_err(|_| "server thread")??;
    assert_eq!(outcome.matches, 0);
    assert_eq!(param(&seen, "param_tenant")?, "acme");
    let idle = idle_listener()?;
    let tight = deadline_settings(idle.local_addr()?.port(), DEADLINE_MS - 1);
    let refused = run_pack(&agent, &tight, PASSWORD, &with_seconds(FITS_SECONDS), "acme", NOW, LONG)
        .err()
        .ok_or("accepted")?;
    assert_eq!(refused_numbers(&refused), Some((FITS_SECONDS, DEADLINE_MS - 1)));
    assert!(nothing_sent(&idle), "{NOT_SENT}");
    Ok(())
}


#[test]
fn a_pack_of_sixty_seconds_against_thirty_is_refused_before_any_connection() -> TestResult {
    let idle = idle_listener()?;
    let config = deadline_settings(idle.local_addr()?.port(), DEADLINE_MS);
    let agent = agent_for(&config)?;
    let refused = run_pack(&agent, &config, PASSWORD, &with_seconds(SLOW_SECONDS), "acme", NOW, LONG)
        .err()
        .ok_or("accepted")?;
    assert_eq!(refused_numbers(&refused), Some((SLOW_SECONDS, DEADLINE_MS)));
    assert!(nothing_sent(&idle), "{NOT_SENT}");
    let over = run_pack(&agent, &config, PASSWORD, &with_seconds(OVER_SECONDS), "acme", NOW, LONG);
    assert!(over.is_err());
    assert!(nothing_sent(&idle), "{NOT_SENT}");
    let one_millisecond = deadline_settings(idle.local_addr()?.port(), 1);
    assert!(run_pack(&agent, &one_millisecond, PASSWORD, &with_seconds(1), "acme", NOW, LONG).is_err());
    assert!(nothing_sent(&idle), "{NOT_SENT}");
    Ok(())
}


#[test]
fn a_reload_of_the_settings_file_lets_the_next_run_through() -> TestResult {
    let dir = tempdir()?;
    let bound = TcpListener::bind("127.0.0.1:0")?;
    bound.set_nonblocking(true)?;
    let port = bound.local_addr()?.port();
    let file = write_files(dir.path(), port, DEADLINE_MS)?;
    let slow = with_seconds(SLOW_SECONDS);
    let first = run_one(&file, &slow, "acme", i64::try_from(NOW)?).err().ok_or("accepted")?;
    assert_eq!(refused_numbers(&first), Some((SLOW_SECONDS, DEADLINE_MS)));
    assert!(nothing_sent(&bound), "{NOT_SENT}");
    write_files(dir.path(), port, RAISED_MS)?;
    let server = reply(bound, "200 OK", "", b"0\n".to_vec());
    let second = run_one(&file, &slow, "acme", i64::try_from(NOW)?)?;
    server.join().map_err(|_| "server thread")??;
    assert_eq!(second.matches, 0);
    Ok(())
}


#[test]
fn a_run_keeps_the_snapshot_it_checked_when_the_file_is_lowered_in_flight() -> TestResult {
    let dir = tempdir()?;
    let bound = TcpListener::bind("127.0.0.1:0")?;
    let port = bound.local_addr()?.port();
    let file = write_files(dir.path(), port, RAISED_MS)?;
    let server = reply(bound, "200 OK", "", b"0\n".to_vec());
    let slow = with_seconds(SLOW_SECONDS);
    let outcome = run_with_reader(&file, i64::try_from(NOW)?, &|agent, config, password, seconds, remaining| {
        write_files(dir.path(), port, LOWERED_MS).map_err(|_| RunError::Window)?;
        run_pack(agent, config, password, &slow, "acme", seconds, remaining)
    })?;
    server.join().map_err(|_| "server thread")??;
    assert_eq!(outcome.matches, 0);
    Ok(())
}


#[test]
fn a_statistical_hunt_gets_the_same_refusal() -> TestResult {
    let idle = idle_listener()?;
    let config = deadline_settings(idle.local_addr()?.port(), DEADLINE_MS);
    let agent = agent_for(&config)?;
    let refused = run_stat(&agent, &config, PASSWORD, &stat_hunt(SLOW_SECONDS), "acme", NOW, LONG)
        .err()
        .ok_or("accepted")?;
    assert_eq!(refused_numbers(&refused), Some((SLOW_SECONDS, DEADLINE_MS)));
    assert!(nothing_sent(&idle), "{NOT_SENT}");
    Ok(())
}


#[test]
fn the_log_line_names_the_shown_id_and_numbers_never_the_query_or_control_characters() -> TestResult {
    let mut candidate = with_seconds(SLOW_SECONDS);
    candidate.id = "evil\u{1b}[31m".to_owned();
    candidate.query = format!("SELECT '{MARKER}'");
    let error = check_deadline(candidate.cost.max_seconds, DEADLINE_MS).err().ok_or("accepted")?;
    let line = failure_line(&candidate, "acme", &error);
    assert!(line.starts_with("hunt run failed: pack #"), "{line}");
    assert!(line.contains("tenant acme") && line.contains("60") && line.contains("30000"), "{line}");
    let shown = format!("{line} {error:?} {error}");
    assert!(!shown.contains(MARKER) && !shown.contains('\u{1b}') && !shown.contains("evil"), "{shown}");
    Ok(())
}
