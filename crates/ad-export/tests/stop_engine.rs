#![cfg(target_os = "linux")]
#[path = "common/types.rs"]
mod types;


use ad_export::reload::{first_then_file, load_served, reload_context, served_state, start_only_of, subscriber};
use ad_export::serve::{attach_engine, install_signals};
use ad_export::types::SALT_BYTES;
use core_audit::log::{append_declared, genesis_log};
use core_config::reload::{open_engine, RELOAD_DECLARED_KEYS};
use signal_hook::consts::SIGTERM;
use signal_hook::low_level::raise;
use std::fs;
use std::io;
use std::sync::atomic::Ordering;
use std::sync::mpsc::channel;
use std::sync::Arc;
use std::thread;
use std::time::Duration;
use types::TestResult;


const SALT: [u8; SALT_BYTES] = [3; SALT_BYTES];


const POLL: Duration = Duration::from_millis(20);


const MAX_POLLS: u32 = 6_000;


const HANG_GUARD: Duration = Duration::from_secs(150);


#[test]
fn the_first_real_interrupt_tells_the_attached_reload_engine_to_stop() -> TestResult {
    let root = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
    let file = root.path().join("settings.yaml");
    fs::write(
        &file,
        format!(
            "audit_file: '{0}/audit.log'\nsecrets_dir: '/etc/secrets'\nage_key_file: '/etc/age.key'\ninterval_seconds: 3600\ndeadline_seconds: 20\ntenants:\n  - name: 'acme'\n    snapshot_file: '{0}/acme.json'\n    ldaps_url: 'ldaps://dc.example'\n    bind_dn: 'CN=svc'\n    base_dn: 'DC=x'\n    ca_file: '/etc/ca.pem'\n    bind_password: 'sops:ad.enc.yaml#bind.password'\n",
            root.path().display()
        ),
    )?;
    let first = load_served(&file, SALT)?;
    let start = start_only_of(&first.settings);
    let log = Arc::new(genesis_log(io::sink()));
    let engine = Arc::new(open_engine(
        first_then_file(first, file.clone()),
        served_state,
        vec![subscriber(start)],
        Box::new(move |entry| append_declared(&log, entry, &RELOAD_DECLARED_KEYS)),
        reload_context(),
    )?);
    let listener = install_signals()?;
    attach_engine(&listener, &engine);
    assert!(!engine.stopping.load(Ordering::SeqCst));
    raise(SIGTERM)?;
    let (done, seen) = channel();
    let watched = Arc::clone(&engine);
    thread::spawn(move || {
        let stopped = (0..MAX_POLLS).any(|_| {
            watched.stopping.load(Ordering::SeqCst) || {
                thread::sleep(POLL);
                false
            }
        });
        if done.send(stopped).is_err() {
            tracing::error!("the test stopped listening");
        }
    });
    assert!(
        seen.recv_timeout(HANG_GUARD).map_err(|_| "the interrupt never reached begin_stop")?,
        "begin_stop was not called"
    );
    Ok(())
}
