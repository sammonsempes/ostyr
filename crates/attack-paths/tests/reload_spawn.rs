#![cfg(unix)]


#[path = "support/types.rs"]
mod types;


use attack_paths::serve::{listen_for_hangups, start_spawning, RELOAD_THREAD};
use attack_paths::types::InterruptWait;
use core_config::thread::ThreadRefused;
use pg_fake::certs::{loopback, make_pki};
use rcgen::SanType;
use std::error::Error;
use std::fs;
use std::future::{pending, ready, Future};
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::thread::JoinHandle;
use std::time::Duration;
use tempfile::tempdir;
use types::TestResult;


const OWNER_ONLY: u32 = 0o600;


const OS_TEXT_MARKER: &str = "OS-TEXT-MARKER-7731";


const ROUNDS: u64 = 1;


const MAX_POLLS: usize = 1_000;


const POLL_PAUSE: Duration = Duration::from_millis(10);


const MIN_INTERVAL: u64 = 3_600;


fn refusing(_name: &'static str, job: Box<dyn FnOnce() + Send + 'static>) -> io::Result<JoinHandle<()>> {
    drop(job);
    Err(io::Error::new(io::ErrorKind::WouldBlock, OS_TEXT_MARKER))
}


fn never() -> io::Result<InterruptWait> {
    Ok(Box::pin(pending()))
}


fn instant(_duration: Duration) -> Pin<Box<dyn Future<Output = ()>>> {
    Box::pin(ready(()))
}


fn write_site(dir: &Path, extra: &str) -> Result<PathBuf, Box<dyn Error>> {
    let pki = make_pki(SanType::IpAddress(loopback()))?;
    fs::write(dir.join("pg.pass"), "p")?;
    fs::set_permissions(dir.join("pg.pass"), fs::Permissions::from_mode(OWNER_ONLY))?;
    fs::write(dir.join("ca.pem"), pki.ca_pem)?;
    fs::write(
        dir.join("pg.yaml"),
        format!(
            "host: 127.0.0.1\nport: 1\ndatabase: ostyr\nuser: ostyr\npassword_file: {}\nca_file: {}\n",
            dir.join("pg.pass").display(),
            dir.join("ca.pem").display()
        ),
    )?;
    let settings_file = dir.join("attack.yaml");
    fs::write(
        &settings_file,
        format!(
            "pg_settings: {}\naudit_file: {}\ntenants:\n  - tenant: acme\n    snapshot_file: {}\n    tags_file: {}\n    require_seal: false\n\
             interval_seconds: {MIN_INTERVAL}\ndeadline_seconds: 5\nmax_depth: 8\nmax_paths: 1000\n{extra}",
            dir.join("pg.yaml").display(),
            dir.join("audit.log").display(),
            dir.join("acme.json").display(),
            dir.join("acme.tags.yaml").display()
        ),
    )?;
    Ok(settings_file)
}


const REPEATS: usize = 4;


const SAMPLES: usize = 20;


fn lowest_descriptor_count() -> Result<usize, Box<dyn Error>> {
    let counts = (0..SAMPLES)
        .map(|_sample| {
            std::thread::sleep(POLL_PAUSE);
            open_descriptors()
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(counts.into_iter().min().unwrap_or(0))
}


fn open_descriptors() -> Result<usize, Box<dyn Error>> {
    Ok(fs::read_dir("/proc/self/fd")?.count())
}


fn reload_threads() -> Result<usize, Box<dyn Error>> {
    let names = fs::read_dir("/proc/self/task")?
        .map(|task| task.map(|entry| fs::read_to_string(entry.path().join("comm"))))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(names
        .into_iter()
        .filter(|name| name.as_ref().is_ok_and(|text| text.trim() == RELOAD_THREAD))
        .count())
}


async fn refused_start(settings_file: &Path) -> Result<ThreadRefused, Box<dyn Error>> {
    let failure = start_spawning(settings_file, ROUNDS, never, listen_for_hangups, instant, refusing)
        .await
        .err()
        .ok_or("the start was accepted")?;
    let shown = format!("{failure} {failure:?} {:?}", failure.source());
    assert!(!shown.contains(OS_TEXT_MARKER), "{shown}");
    Ok(*failure.downcast::<ThreadRefused>().map_err(|other| other.to_string())?)
}


#[tokio::test(flavor = "multi_thread")]
async fn a_refused_reload_thread_fails_the_start_with_a_named_error_and_leaks_nothing() -> TestResult {
    let dir = tempdir()?;
    let settings_file = write_site(dir.path(), "")?;
    let warm = refused_start(&settings_file).await?;
    assert_eq!(warm.thread, RELOAD_THREAD);
    assert_eq!(warm.kind, io::ErrorKind::WouldBlock);
    let before = lowest_descriptor_count()?;
    for _repeat in 0..REPEATS {
        let again = refused_start(&settings_file).await?;
        assert_eq!(again.kind, io::ErrorKind::WouldBlock);
    }
    let settled = (0..MAX_POLLS).find_map(|_attempt| {
        std::thread::sleep(POLL_PAUSE);
        open_descriptors().ok().filter(|count| *count <= before)
    });
    assert!(settled.is_some(), "descriptors stayed above {before}");
    assert_eq!(reload_threads()?, 0);
    let beat = dir.path().join("beat");
    fs::write(&beat, "")?;
    fs::set_permissions(&beat, fs::Permissions::from_mode(OWNER_ONLY))?;
    let beating_site = write_site(dir.path(), &format!("heartbeat_file: {}\n", beat.display()))?;
    let refused = refused_start(&beating_site).await?;
    assert_eq!(refused.thread, RELOAD_THREAD);
    assert!(!beat.exists(), "a heartbeat file claims a service that never started");
    signal_hook::low_level::raise(signal_hook::consts::SIGHUP)?;
    assert_eq!(reload_threads()?, 0);
    assert!(beating_site.exists());
    Ok(())
}
