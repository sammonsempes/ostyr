#![cfg(target_os = "linux")]
#[path = "common/types.rs"]
mod types;


use ad_export::serve::{run_service, Environment, EXIT_OK};
use core_config::sops_run::SopsRun;
use signal_hook::consts::SIGTERM;
use signal_hook::low_level::raise;
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{channel, Receiver};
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


const PRIVATE: u32 = 0o600;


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


fn not_root() -> u32 {
    NO_ROOT
}


fn environment() -> Environment {
    Environment {
        current: Ok(PathBuf::from(BINARY)),
        euid: not_root,
        sops: SopsRun {
            program: "/nonexistent/sops".into(),
            home: "/nonexistent".into(),
            deadline: Duration::from_secs(1),
        },
    }
}


fn logged(store: &Arc<Mutex<Vec<u8>>>, text: &str) -> bool {
    String::from_utf8_lossy(&store.lock().unwrap_or_else(PoisonError::into_inner)).contains(text)
}


fn wait_for(store: &Arc<Mutex<Vec<u8>>>, text: &str) -> bool {
    (0..MAX_POLLS).any(|_| {
        logged(store, text) || {
            thread::sleep(POLL);
            false
        }
    })
}


fn serve_in_thread(arguments: Vec<String>) -> Receiver<Result<u8, String>> {
    let (finished, outcome) = channel();
    thread::spawn(move || {
        let code = run_service(&arguments, (&mut io::empty(), &mut io::sink()), environment()).map_err(|error| error.to_string());
        if finished.send(code).is_err() {
            tracing::error!("the test stopped listening");
        }
    });
    outcome
}


fn settings_file(root: &Path) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let file = root.join("cfg").join("settings.yaml");
    fs::write(
        &file,
        format!(
            "audit_file: '{0}/cfg/audit.log'\nsecrets_dir: '/nonexistent/secrets'\nage_key_file: '/nonexistent/age.key'\nheartbeat_file: '{0}/run/heartbeat'\ninterval_seconds: 3600\ndeadline_seconds: 20\ntenants:\n  - name: 'acme'\n    snapshot_file: '{0}/out/acme.json'\n    ldaps_url: 'ldaps://dc.example'\n    bind_dn: 'CN=svc'\n    base_dn: 'DC=x'\n    ca_file: '/etc/ca.pem'\n    bind_password: 'sops:ad.enc.yaml#bind.password'\n",
            root.display()
        ),
    )?;
    Ok(file)
}


#[test]
fn the_service_start_refuses_a_shared_heartbeat_and_removes_a_stale_one_before_the_first_round() -> TestResult {
    let store = Arc::new(Mutex::new(Vec::new()));
    let capture = Capture(Arc::clone(&store));
    tracing::subscriber::set_global_default(tracing_subscriber::fmt().with_writer(move || capture.clone()).with_ansi(false).finish())?;
    let root = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
    ["out", "run", "cfg"].iter().try_for_each(|name| fs::create_dir(root.path().join(name)))?;
    let file = settings_file(root.path())?;
    let snapshot = root.path().join("out").join("acme.json");
    let heartbeat = root.path().join("run").join("heartbeat");
    fs::write(&snapshot, b"precious")?;
    fs::hard_link(&snapshot, &heartbeat)?;
    let arguments = vec![file.display().to_string()];
    let refused = serve_in_thread(arguments.clone())
        .recv_timeout(HANG_GUARD)
        .map_err(|_| "a heartbeat shared with a snapshot did not stop the start")?
        .err();
    assert!(
        refused.as_ref().is_some_and(|text| text.starts_with("heartbeat_file_refused:")),
        "{refused:?}"
    );
    assert_eq!(fs::read(&snapshot)?, b"precious");
    fs::remove_file(&heartbeat)?;
    fs::remove_file(&snapshot)?;
    fs::write(&heartbeat, b"")?;
    fs::set_permissions(&heartbeat, fs::Permissions::from_mode(PRIVATE))?;
    let outcome = serve_in_thread(arguments);
    assert!(wait_for(&store, ROUND_MARKER), "the first round never ran");
    assert!(!heartbeat.exists(), "a stale heartbeat file must be gone before the first round ends");
    raise(SIGTERM)?;
    let code = outcome
        .recv_timeout(HANG_GUARD)
        .map_err(|_| "run_service never returned after SIGTERM")?
        .map_err(|error| format!("run_service failed: {error}"))?;
    assert_eq!(code, EXIT_OK);
    assert!(!heartbeat.exists(), "a failed round never touches the heartbeat");
    Ok(())
}
