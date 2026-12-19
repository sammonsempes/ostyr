use crate::fixture::{secret, world, World};
use crate::logging::{capture_debug, text_of};
use crate::serve::{
    forwarded_headers, real_cookie, start, status_until, stop, Running, HANG_GUARD, RELOAD_POLL, RELOAD_POLLS, SECOND_KEY, STATUS_FORBIDDEN,
    STATUS_FOUND,
};
use crate::types::TestResult;
use core_api::server::{listening_address, new_listener};
use core_config::signal::spawn_named;
use core_config::types::{ReloadBody, SpawnFn};
use forward_auth::serve::{serve_with, KEYS_REQUEST, RIGHTS_REQUEST};
use std::error::Error;
use std::fs;
use std::path::PathBuf;
use std::sync::{Once, OnceLock};


const REPLAYED_ENGINES: usize = 3;


const OTHER_RIGHTS: &[u8] = b"services:\n  - name: wiki\n    hosts:\n      - wiki.example.org\n    groups:\n      - admins\n";


static RIGHTS_WINDOW_FILE: OnceLock<PathBuf> = OnceLock::new();


static RIGHTS_WINDOW_ONCE: Once = Once::new();


static KEYS_WINDOW_FILE: OnceLock<PathBuf> = OnceLock::new();


static KEYS_WINDOW_ONCE: Once = Once::new();


fn audit_text(environment: &World) -> Result<String, Box<dyn Error>> {
    Ok(fs::read_to_string(environment.dir.path().join("audit.log"))?)
}


async fn audit_has(environment: &World, needle: &str) -> Result<bool, Box<dyn Error>> {
    let mut seen = audit_text(environment)?.contains(needle);
    let mut polls = 0;
    while !seen && polls < RELOAD_POLLS {
        tokio::time::sleep(RELOAD_POLL).await;
        seen = audit_text(environment)?.contains(needle);
        polls += 1;
    }
    Ok(seen)
}


fn write_once(once: &Once, file: &OnceLock<PathBuf>, bytes: &[u8]) {
    once.call_once(|| {
        if let Some(path) = file.get() {
            if let Err(error) = secret(path, bytes) {
                tracing::error!(%error, "the window write failed");
            }
        }
    });
}


fn rights_window_spawn(body: ReloadBody) -> std::io::Result<std::thread::JoinHandle<()>> {
    write_once(&RIGHTS_WINDOW_ONCE, &RIGHTS_WINDOW_FILE, OTHER_RIGHTS);
    spawn_named(body)
}


fn keys_window_spawn(body: ReloadBody) -> std::io::Result<std::thread::JoinHandle<()>> {
    write_once(&KEYS_WINDOW_ONCE, &KEYS_WINDOW_FILE, &SECOND_KEY);
    spawn_named(body)
}


async fn run_with_spawn(environment: &World, spawn: SpawnFn) -> Result<Running, Box<dyn Error>> {
    let listener = new_listener();
    let running = listener.clone();
    let arguments = environment.arguments.clone();
    let task = tokio::spawn(async move { serve_with(&arguments, running, None, spawn).await });
    let address = tokio::time::timeout(HANG_GUARD, listening_address(&listener))
        .await?
        .ok_or("the server did not start")?;
    Ok(Running { listener, task, address })
}


#[tokio::test(flavor = "multi_thread")]
async fn a_rights_first_load_that_failed_is_audited_as_refused_through_the_startup_replay() -> TestResult {
    let environment = world()?;
    fs::write(&environment.rights_file, "services: [")?;
    let running = start(environment.arguments.clone()).await?;
    assert!(audit_has(&environment, RIGHTS_REQUEST).await?, "{}", audit_text(&environment)?);
    stop(running).await
}


#[tokio::test(flavor = "multi_thread")]
async fn a_keys_first_load_that_failed_is_audited_as_refused_through_the_startup_replay() -> TestResult {
    let environment = world()?;
    secret(&environment.key_file, b"short")?;
    let running = start(environment.arguments.clone()).await?;
    assert!(audit_has(&environment, KEYS_REQUEST).await?, "{}", audit_text(&environment)?);
    stop(running).await
}


#[tokio::test(flavor = "multi_thread")]
async fn a_rights_file_written_before_the_watch_is_registered_is_applied_by_the_startup_replay() -> TestResult {
    let environment = world()?;
    RIGHTS_WINDOW_FILE
        .set(environment.rights_file.clone())
        .map_err(|_| "the window file was set twice")?;
    let cookie = real_cookie(&environment, &["staff"])?;
    let headers = forwarded_headers(&cookie, &[]);
    let running = run_with_spawn(&environment, rights_window_spawn).await?;
    assert_eq!(status_until(running.address, &headers, STATUS_FORBIDDEN).await?, STATUS_FORBIDDEN);
    stop(running).await
}


#[tokio::test(flavor = "multi_thread")]
async fn a_key_file_written_before_the_watch_is_registered_is_applied_by_the_startup_replay() -> TestResult {
    let environment = world()?;
    KEYS_WINDOW_FILE
        .set(environment.key_file.clone())
        .map_err(|_| "the window file was set twice")?;
    let cookie = real_cookie(&environment, &["staff"])?;
    let headers = forwarded_headers(&cookie, &[]);
    let running = run_with_spawn(&environment, keys_window_spawn).await?;
    assert_eq!(status_until(running.address, &headers, STATUS_FOUND).await?, STATUS_FOUND);
    stop(running).await
}


#[tokio::test(flavor = "current_thread")]
async fn the_three_engines_are_replayed_once_at_start() -> TestResult {
    let (dispatch, captured) = capture_debug();
    let _guard = tracing::dispatcher::set_default(&dispatch);
    let environment = world()?;
    let running = start(environment.arguments.clone()).await?;
    let line = text_of(&captured)
        .lines()
        .find(|line| line.contains("startup reload of the extra engines"))
        .map(str::to_owned)
        .ok_or("no startup replay line")?;
    assert_eq!(line.matches("Unchanged").count(), REPLAYED_ENGINES, "{line}");
    stop(running).await
}
