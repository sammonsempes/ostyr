#![cfg(unix)]


#[path = "common/types.rs"]
mod types;


use core_audit::log::{append_declared, open_file_log};
use core_config::reload::{current_config, RELOAD_DECLARED_KEYS};
use dhcp_kea::ingest::production_link;
use dhcp_kea::serve::{load_settings, open_known, open_service_settings_from, reload_audit, start};
use dhcp_kea::signals::{early_reloads, production_spawn, signal_stoppers, stop_all};
use pg_fake::certs::{loopback, make_pki};
use pg_fake::fake::{self, Fake, Mode, Reply};
use pg_fake::types::Handler;
use rcgen::SanType;
use std::fs;
use std::future::ready;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::AtomicBool;
use std::sync::mpsc::channel;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tempfile::tempdir;
use types::TestResult;


const HANG_GUARD: Duration = Duration::from_secs(60);


const NOT_DONE_YET: Duration = Duration::from_millis(200);


const PG_PASSWORD: &str = "p";


const OWNER_ONLY: u32 = 0o600;


const MIN_INTERVAL: u64 = 10;


const CHANGED_INTERVAL: u64 = 30;


const HEADER: &str = "address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,fqdn_rev,hostname,state,user_context";


const KNOWN_ROW: &str = "10.0.0.1,aa:bb:cc:dd:ee:01,01,3600,1700003600,1,0,0,host1.example.,0,";


fn replace_whole(path: &Path, text: &str) -> TestResult {
    let staged = path.with_extension("staged");
    fs::write(&staged, text)?;
    fs::rename(&staged, path)?;
    Ok(())
}


fn settings_text(dir: &Path, interval: u64) -> String {
    format!(
        "tenant: acme\npg_settings: {}\nlease_file: {}\nknown_file: {}\naudit_file: {}\ninterval_seconds: {interval}\nstatement_deadline_seconds: 30\n",
        dir.join("pg.yaml").display(),
        dir.join("leases.csv").display(),
        dir.join("known.txt").display(),
        dir.join("audit.log").display(),
    )
}


fn write_site(dir: &Path, port: u16, ca_pem: &str) -> Result<PathBuf, Box<dyn std::error::Error>> {
    fs::write(dir.join("pg.pass"), PG_PASSWORD.as_bytes())?;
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
    fs::write(dir.join("leases.csv"), format!("{HEADER}\n{KNOWN_ROW}\n"))?;
    fs::write(dir.join("known.txt"), "aa:bb:cc:dd:ee:01\n\n")?;
    let settings_file = dir.join("dhcp.yaml");
    fs::write(&settings_file, settings_text(dir, MIN_INTERVAL))?;
    Ok(settings_file)
}


async fn fake_with(handler: Handler) -> Result<(Fake, String), Box<dyn std::error::Error>> {
    let pki = make_pki(SanType::IpAddress(loopback()))?;
    let fake = fake::start(Mode::Tls(pki.server), PG_PASSWORD, handler).await?;
    Ok((fake, pki.ca_pem))
}


fn answering() -> Handler {
    Arc::new(|sql| {
        if sql.contains("dhcp_history_store") {
            Reply::Rows(vec![["0", "2", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0"]
                .iter()
                .map(|cell| (*cell).to_owned())
                .collect()])
        } else if sql.contains("dhcp_lookup_cursor") {
            Reply::Rows(vec![vec!["0".to_owned()]])
        } else if sql.contains("rule_id = 'dhcp.unknown_device'") {
            Reply::Rows(Vec::new())
        } else if sql.contains("INSERT INTO alerts") {
            Reply::Rows(vec![vec!["1".to_owned()]])
        } else {
            Reply::Done
        }
    })
}


fn hangup_own_process() -> TestResult {
    assert!(Command::new("kill").arg("-HUP").arg(std::process::id().to_string()).status()?.success());
    Ok(())
}


async fn queued_before_the_engines_exist() -> TestResult {
    let dir = tempdir()?;
    let (fake, ca_pem) = fake_with(answering()).await?;
    let settings_file = write_site(dir.path(), fake.port, &ca_pem)?;
    let early = early_reloads()?;
    hangup_own_process()?;
    start(&settings_file, usize::MAX, Box::pin(ready(Ok(()))), (early, production_link)).await?;
    Ok(())
}


async fn stop_waits_for_the_running_reload() -> TestResult {
    let dir = tempdir()?;
    let (fake, ca_pem) = fake_with(answering()).await?;
    let settings_file = write_site(dir.path(), fake.port, &ca_pem)?;
    let baseline = load_settings(&settings_file)?;
    let log = Arc::new(open_file_log(&baseline.audit_file)?);
    let (entered_sender, entered_receiver) = channel();
    let (release_sender, release_receiver) = channel();
    let held = Mutex::new(release_receiver);
    let audit_log = Arc::clone(&log);
    let audit = Box::new(move |entry| {
        if entered_sender.send(()).is_err() {
            tracing::warn!("nobody waits for the audit");
        }
        if let Ok(receiver) = held.lock() {
            if let Err(error) = receiver.recv_timeout(HANG_GUARD) {
                tracing::warn!(%error, "the audit was not released");
            }
        }
        append_declared(&audit_log, entry, &RELOAD_DECLARED_KEYS)
    });
    let settings_engine = Arc::new(open_service_settings_from(&settings_file, baseline, audit)?);
    let known_engine = Arc::new(open_known(
        &current_config(&settings_engine).known_file,
        reload_audit(&log, &Arc::new(AtomicBool::new(false))),
    )?);
    let early = early_reloads()?;
    let stoppers = signal_stoppers(early, Arc::clone(&settings_engine), known_engine, production_spawn())?;
    replace_whole(&settings_file, &settings_text(dir.path(), CHANGED_INTERVAL))?;
    hangup_own_process()?;
    tokio::task::block_in_place(|| entered_receiver.recv_timeout(HANG_GUARD))?;
    let (done_sender, done_receiver) = channel();
    let stopping = std::thread::spawn(move || done_sender.send(stop_all(stoppers)));
    let returned_early = tokio::task::block_in_place(|| done_receiver.recv_timeout(NOT_DONE_YET).is_ok());
    release_sender.send(())?;
    assert!(!returned_early, "the stop returned while a SIGHUP reload held the audit");
    assert!(tokio::task::block_in_place(|| done_receiver.recv_timeout(HANG_GUARD))?);
    stopping.join().map_err(|_panic| "the stop thread panicked")??;
    assert_eq!(current_config(&settings_engine).interval_seconds, CHANGED_INTERVAL);
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_sighup_is_queued_early_and_a_stop_waits_for_the_reload_it_runs() -> TestResult {
    queued_before_the_engines_exist().await?;
    stop_waits_for_the_running_reload().await?;
    Ok(())
}
