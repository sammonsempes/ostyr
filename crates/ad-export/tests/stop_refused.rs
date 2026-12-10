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
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::Duration;
use types::TestResult;


const BINARY: &str = env!("CARGO_BIN_EXE_ostyr-ad-export");


const NO_ROOT: u32 = 1_000;


const POLL: Duration = Duration::from_millis(20);


const MAX_POLLS: u32 = 3_000;


const HANG_GUARD: Duration = Duration::from_secs(180);


const ROUND_MARKER: &str = "the tenant snapshot was not written";


struct Gate {
    reached: Sender<()>,
    release: Receiver<()>,
}


#[derive(Clone)]
struct Capture {
    store: Arc<Mutex<Vec<u8>>>,
    gate: Arc<Mutex<Gate>>,
}


impl Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.store.lock().unwrap_or_else(PoisonError::into_inner).extend_from_slice(bytes);
        if String::from_utf8_lossy(bytes).contains(ROUND_MARKER) {
            let gate = self.gate.lock().unwrap_or_else(PoisonError::into_inner);
            if gate.reached.send(()).is_ok() && gate.release.recv().is_err() {
                tracing::debug!("the gate was released by its owner going away");
            }
        }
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
fn a_reload_after_the_first_interrupt_is_refused_as_stopping_through_the_service_entry_point() -> TestResult {
    let store = Arc::new(Mutex::new(Vec::new()));
    let (reached_sender, reached) = channel();
    let (release, release_receiver) = channel::<()>();
    let capture = Capture {
        store: Arc::clone(&store),
        gate: Arc::new(Mutex::new(Gate {
            reached: reached_sender,
            release: release_receiver,
        })),
    };
    tracing::subscriber::set_global_default(tracing_subscriber::fmt().with_writer(move || capture.clone()).with_ansi(false).finish())?;
    let root = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
    fs::create_dir(root.path().join("out"))?;
    let file = root.path().join("settings.yaml");
    fs::write(
        &file,
        format!(
            "audit_file: '{0}/audit.log'\nsecrets_dir: '/nonexistent/secrets'\nage_key_file: '/nonexistent/age.key'\ninterval_seconds: 3600\ndeadline_seconds: 20\ntenants:\n  - name: 'acme'\n    snapshot_file: '{0}/out/acme.json'\n    ldaps_url: 'ldaps://dc.example'\n    bind_dn: 'CN=svc'\n    base_dn: 'DC=x'\n    ca_file: '/etc/ca.pem'\n    bind_password: 'sops:ad.enc.yaml#bind.password'\n",
            root.path().display()
        ),
    )?;
    let environment = Environment {
        current: Ok(PathBuf::from(BINARY)),
        euid: not_root,
        sops: SopsRun {
            program: "/nonexistent/sops".into(),
            home: "/nonexistent".into(),
            deadline: Duration::from_secs(1),
        },
    };
    let (finished, outcome) = channel();
    let arguments = [file.display().to_string()];
    thread::spawn(move || {
        let code = run_service(&arguments, (&mut io::empty(), &mut io::sink()), environment).map_err(|error| error.to_string());
        if finished.send(code).is_err() {
            tracing::error!("the test stopped listening");
        }
    });
    reached.recv_timeout(HANG_GUARD).map_err(|_| "the first round never ran")?;
    raise(SIGTERM)?;
    let stop_seen = wait_for(&store, "stop requested");
    raise(SIGHUP)?;
    let refused = wait_for(&store, "reload skipped: stopping");
    drop(release);
    let code = outcome
        .recv_timeout(HANG_GUARD)
        .map_err(|_| "run_service never returned after SIGTERM")?
        .map_err(|error| format!("run_service failed: {error}"))?;
    assert!(stop_seen, "the interrupt was not seen");
    assert!(refused, "a reload after the first interrupt was not refused as stopping");
    assert_eq!(code, EXIT_OK);
    Ok(())
}
