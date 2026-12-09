#![cfg(target_os = "linux")]
#[path = "common/types.rs"]
mod types;


use ad_export::serve::{run_service, Environment, EXIT_OK};
use core_config::sops_run::SopsRun;
use signal_hook::consts::{SIGHUP, SIGTERM};
use signal_hook::low_level::raise;
use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::Duration;
use types::TestResult;


const BINARY: &str = env!("CARGO_BIN_EXE_ostyr-ad-export");


const NO_ROOT: u32 = 1_000;


const POLL: Duration = Duration::from_millis(20);


const MAX_POLLS: u32 = 3_000;


const GUARD_FACTOR: u32 = 2;


#[derive(Clone)]
struct Capture(Arc<Mutex<Vec<u8>>>);


impl Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


fn log_text(store: &Arc<Mutex<Vec<u8>>>) -> String {
    String::from_utf8_lossy(&store.lock().unwrap_or_else(PoisonError::into_inner)).into_owned()
}


fn wait_for(store: &Arc<Mutex<Vec<u8>>>, text: &str) -> bool {
    (0..MAX_POLLS).any(|_| {
        log_text(store).contains(text) || {
            thread::sleep(POLL);
            false
        }
    })
}


fn not_root() -> u32 {
    NO_ROOT
}


#[test]
fn real_signals_hangup_is_ignored_and_the_first_interrupt_stops_the_service() -> TestResult {
    let store = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&store);
    tracing::subscriber::set_global_default(
        tracing_subscriber::fmt()
            .with_writer(move || Capture(Arc::clone(&sink)))
            .with_ansi(false)
            .finish(),
    )?;
    let root = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
    fs::create_dir(root.path().join("out"))?;
    let file = root.path().join("settings.yaml");
    let text = format!(
        "audit_file: '{}/audit.log'\nsecrets_dir: '/nonexistent/secrets'\nage_key_file: '/nonexistent/age.key'\ninterval_seconds: 3600\ndeadline_seconds: 20\ntenants:\n  - name: 'acme'\n    snapshot_file: '{}/out/acme.json'\n    ldaps_url: 'ldaps://dc.example'\n    bind_dn: 'CN=svc'\n    base_dn: 'DC=x'\n    ca_file: '/etc/ca.pem'\n    bind_password: 'sops:ad.enc.yaml#bind.password'\n",
        root.path().display(),
        root.path().display()
    );
    fs::write(&file, text)?;
    let watched = Arc::clone(&store);
    let signaller = thread::spawn(move || -> Result<bool, io::Error> {
        let started = wait_for(&watched, "the tenant snapshot was not written");
        raise(SIGHUP)?;
        let hangup = wait_for(&watched, "SIGHUP ignored");
        raise(SIGTERM)?;
        let first = wait_for(&watched, "stop requested");
        Ok(started && hangup && first)
    });
    let environment = Environment {
        current: Ok(PathBuf::from(BINARY)),
        euid: not_root,
        sops: SopsRun {
            program: "/nonexistent/sops".into(),
            home: "/nonexistent".into(),
            deadline: Duration::from_secs(1),
        },
    };
    let finished = Arc::new(AtomicBool::new(false));
    let watched_finish = Arc::clone(&finished);
    let guard = thread::spawn(move || -> Result<bool, io::Error> {
        let expired = !(0..MAX_POLLS * GUARD_FACTOR).any(|_| {
            watched_finish.load(Ordering::SeqCst) || {
                thread::sleep(POLL);
                false
            }
        });
        if expired {
            raise(SIGTERM)?;
        }
        Ok(expired)
    });
    let code = run_service(&[file.display().to_string()], (&mut io::empty(), &mut io::sink()), environment)?;
    finished.store(true, Ordering::SeqCst);
    assert!(
        !guard.join().map_err(|_| "the guard thread panicked")??,
        "run_service never saw SIGTERM: the hang guard fired"
    );
    assert_eq!(code, EXIT_OK);
    assert!(signaller.join().map_err(|_| "the signal thread panicked")??);
    let log = log_text(&store);
    assert!(log.contains("class=\"credential\"") || log.contains("class=credential"));
    assert!(log.contains("serving"));
    let audit = fs::read_to_string(root.path().join("audit.log"))?;
    assert_eq!(audit.matches("ad_export.snapshot.failed").count(), 1, "{audit}");
    assert!(audit.contains("credential") && audit.contains("acme"));
    Ok(())
}
