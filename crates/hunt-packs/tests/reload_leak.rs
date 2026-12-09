#![cfg(unix)]


mod common;


use common::types::TestResult;
use core_audit::log::{append, genesis_log};
use core_audit::model::NewEntry;
use core_config::load::load_file as load_settings_file;
use core_config::signal::EarlySignals;
use hunt_packs::reload_signal::stop_reload_thread;
use hunt_packs::serve::start_audited;
use hunt_packs::settings::HuntSettings;
use hunt_packs::types::{InterruptWait, ReloadHooks};
use pg_fake::certs::{loopback, make_pki};
use rcgen::SanType;
use signal_hook::consts::SIGUSR1;
use signal_hook::iterator::Signals;
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use tempfile::tempdir;


const PRIVATE_MODE: u32 = 0o600;


fn plain_audit() -> impl Fn(NewEntry) -> Result<core_audit::model::Record, core_audit::error::AuditError> + Send + Sync + 'static {
    let log = genesis_log(io::sink());
    move |entry: NewEntry| append(&log, entry)
}


fn refuse_spawn(body: Box<dyn FnOnce() + Send + 'static>) -> io::Result<std::thread::JoinHandle<()>> {
    drop(body);
    Err(io::Error::from(io::ErrorKind::WouldBlock))
}


fn write_site(dir: &Path, ca_pem: &str) -> Result<PathBuf, Box<dyn std::error::Error>> {
    fs::write(dir.join("pg.pass"), b"p")?;
    fs::set_permissions(dir.join("pg.pass"), fs::Permissions::from_mode(PRIVATE_MODE))?;
    fs::write(dir.join("ca.pem"), ca_pem)?;
    fs::write(
        dir.join("pg.yaml"),
        format!(
            "host: 127.0.0.1\nport: 1\ndatabase: ostyr\nuser: ostyr\npassword_file: {}\nca_file: {}\n",
            dir.join("pg.pass").display(),
            dir.join("ca.pem").display()
        ),
    )?;
    fs::create_dir_all(dir.join("packs"))?;
    fs::copy(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/packs/clickhouse-rare-parent-child.yaml"),
        dir.join("packs/sample.yaml"),
    )?;
    let settings_file = dir.join("hunt.yaml");
    fs::write(
        &settings_file,
        format!(
            "pg_settings: {}\nclickhouse_settings: {}\npacks_dir: {}\naudit_file: {}\ntenants: [acme]\ntick_seconds: 10\n",
            dir.join("pg.yaml").display(),
            dir.join("absent-ch.yaml").display(),
            dir.join("packs").display(),
            dir.join("audit.log").display(),
        ),
    )?;
    Ok(settings_file)
}


async fn refused_start(settings_file: &Path) -> TestResult {
    let first = load_settings_file::<HuntSettings>(settings_file)?;
    let interrupt: InterruptWait = Box::pin(std::future::pending::<io::Result<()>>());
    let early = EarlySignals {
        reload: Signals::new([SIGUSR1])?,
    };
    let hooks = ReloadHooks {
        spawn: refuse_spawn,
        stop: stop_reload_thread,
    };
    let outcome = start_audited(settings_file, first, u64::MAX, interrupt, early, hooks, Box::new(plain_audit())).await;
    let text = format!("{:?}", outcome.as_ref().err());
    assert!(text.contains("reload thread"), "{text}");
    Ok(())
}


fn open_descriptors() -> io::Result<usize> {
    Ok(fs::read_dir("/proc/self/fd")?.count())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_refused_start_releases_the_reload_stream() -> TestResult {
    let dir = tempdir()?;
    let pki = make_pki(SanType::IpAddress(loopback()))?;
    let settings_file = write_site(dir.path(), &pki.ca_pem)?;
    refused_start(&settings_file).await?;
    let before = open_descriptors()?;
    refused_start(&settings_file).await?;
    assert_eq!(open_descriptors()?, before);
    Ok(())
}
