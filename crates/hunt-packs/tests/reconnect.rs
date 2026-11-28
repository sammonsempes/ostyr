#![cfg(unix)]


mod common;


use common::types::TestResult;
use core_config::load::load_file;
use core_pg::connect::connect;
use core_pg::error::PgError;
use core_pg::settings::PgSettings;
use hunt_packs::reconnect::{
    backing_off, backoff, live_client, Link, BACKING_OFF_CLASS, BACKING_OFF_CODE, BACKOFF_BASE_SECONDS, BACKOFF_MAX_SECONDS,
};
use pg_fake::certs::{loopback, make_pki};
use pg_fake::fake::{self, Mode, Reply};
use rcgen::SanType;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tempfile::tempdir;
use tokio::time::Instant;


const PG_PASSWORD: &str = "p";


const OWNER_ONLY: u32 = 0o600;


const CLOSED_PORT: u16 = 1;


const CLOSE_POLLS: u32 = 3_000;


const CLOSE_POLL: Duration = Duration::from_millis(10);


const HANG_GUARD: Duration = Duration::from_secs(60);


fn settings_for(dir: &Path, port: u16, ca_pem: &str) -> Result<PgSettings, Box<dyn std::error::Error>> {
    fs::write(dir.join("pg.pass"), PG_PASSWORD)?;
    fs::set_permissions(dir.join("pg.pass"), fs::Permissions::from_mode(OWNER_ONLY))?;
    fs::write(dir.join("ca.pem"), ca_pem)?;
    fs::write(
        dir.join("pg.yaml"),
        format!(
            "host: 127.0.0.1\nport: {port}\ndatabase: ostyr\nuser: ostyr\npassword_file: {}\nca_file: {}\n",
            dir.join("pg.pass").display(),
            dir.join("ca.pem").display()
        ),
    )?;
    Ok(load_file::<PgSettings>(&dir.join("pg.yaml"))?)
}


fn empty_link() -> Mutex<Link> {
    Mutex::new(Link {
        client: None,
        failures: 0,
        retry_at: None,
    })
}


fn state_of(link: &Mutex<Link>) -> Result<(u32, bool), Box<dyn std::error::Error>> {
    let state = link.lock().map_err(|_| "poisoned")?;
    Ok((state.failures, state.retry_at.is_some()))
}


const SECOND_FAILURE: u32 = 2;


const FIFTH_FAILURE: u32 = 5;


const FIRST_CAPPED_FAILURE: u32 = 6;


const FIFTH_WAIT_SECONDS: u64 = 32;


#[test]
fn the_backoff_doubles_from_the_base_and_stops_at_the_cap() -> TestResult {
    let base = BACKOFF_BASE_SECONDS;
    assert_eq!(backoff(0), Duration::from_secs(base));
    assert_eq!(backoff(1), Duration::from_secs(base));
    assert_eq!(backoff(SECOND_FAILURE), Duration::from_secs(base * u64::from(SECOND_FAILURE)));
    assert_eq!(backoff(FIFTH_FAILURE), Duration::from_secs(FIFTH_WAIT_SECONDS));
    assert_eq!(backoff(FIRST_CAPPED_FAILURE), Duration::from_secs(BACKOFF_MAX_SECONDS));
    assert_eq!(backoff(u32::MAX), Duration::from_secs(BACKOFF_MAX_SECONDS));
    Ok(())
}


#[test]
fn the_backing_off_refusal_is_a_connection_class_error() -> TestResult {
    assert!(matches!(backing_off(), PgError::Server { code, class } if code == BACKING_OFF_CODE && class == BACKING_OFF_CLASS));
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_dead_connection_is_replaced_once_and_a_live_one_is_kept() -> TestResult {
    let dir = tempdir()?;
    let pki = make_pki(SanType::IpAddress(loopback()))?;
    let mut fake = fake::start(
        Mode::Tls(pki.server),
        PG_PASSWORD,
        Arc::new(|sql| if sql.contains("drop-me") { Reply::Drop } else { Reply::Done }),
    )
    .await?;
    let settings = settings_for(dir.path(), fake.port, &pki.ca_pem)?;
    let first = Arc::new(connect(&settings).await?);
    let link = Mutex::new(Link {
        client: Some(Arc::clone(&first)),
        failures: 0,
        retry_at: None,
    });
    let kept = live_client(&link, &settings, Instant::now()).await?;
    assert!(Arc::ptr_eq(&first, &kept));
    assert!(first.simple_query("drop-me").await.is_err());
    let mut polls = 0;
    while !first.is_closed() && polls < CLOSE_POLLS {
        tokio::time::sleep(CLOSE_POLL).await;
        polls += 1;
    }
    assert!(first.is_closed());
    let fresh = tokio::time::timeout(HANG_GUARD, live_client(&link, &settings, Instant::now())).await??;
    assert!(!Arc::ptr_eq(&first, &fresh));
    assert!(!fresh.is_closed());
    assert_eq!(state_of(&link)?, (0, false));
    let passwords = (fake.passwords.recv().await, fake.passwords.recv().await);
    assert!(passwords.0.is_some() && passwords.1.is_some());
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_failed_reconnect_waits_out_its_backoff_then_tries_again() -> TestResult {
    let dir = tempdir()?;
    let settings = settings_for(dir.path(), CLOSED_PORT, "")?;
    let link = empty_link();
    let now = Instant::now();
    assert!(live_client(&link, &settings, now).await.is_err());
    assert_eq!(state_of(&link)?, (1, true));
    let refused = live_client(&link, &settings, now).await.err().ok_or("expected a refusal")?;
    assert!(matches!(refused, PgError::Server { .. }), "{refused}");
    assert_eq!(state_of(&link)?, (1, true));
    let later = Instant::now() + backoff(1);
    assert!(live_client(&link, &settings, later).await.is_err());
    assert_eq!(state_of(&link)?, (SECOND_FAILURE, true));
    Ok(())
}


const LONG_AGO: Duration = Duration::from_secs(3_600);


#[tokio::test(flavor = "multi_thread")]
async fn the_backoff_is_measured_from_the_end_of_the_failed_connect() -> TestResult {
    let dir = tempdir()?;
    let settings = settings_for(dir.path(), CLOSED_PORT, "")?;
    let link = empty_link();
    let started = Instant::now() - LONG_AGO;
    assert!(live_client(&link, &settings, started).await.is_err());
    let retry_at = link.lock().map_err(|_| "poisoned")?.retry_at.ok_or("no retry time")?;
    assert!(retry_at > Instant::now(), "the backoff already ran out while the connect was failing");
    Ok(())
}
