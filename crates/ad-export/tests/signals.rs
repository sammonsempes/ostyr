#![cfg(target_os = "linux")]
#[path = "common/types.rs"]
mod types;


use ad_export::serve::{run_service, Environment, EXIT_OK};
use core_config::sops_run::SopsRun;
use rustix::io::Errno;
use signal_hook::consts::{SIGHUP, SIGTERM};
use signal_hook::low_level::raise;
use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::mpsc::channel;
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::Duration;
use types::TestResult;


const BINARY: &str = env!("CARGO_BIN_EXE_ostyr-ad-export");


const NO_ROOT: u32 = 1_000;


const POLL: Duration = Duration::from_millis(20);


const MAX_POLLS: u32 = 3_000;


const RELOADS: usize = 2;


const HANG_GUARD: Duration = Duration::from_secs(180);


const RELOAD_THREAD_PREFIX: &str = "core-config-rel";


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


fn settings_text(root: &std::path::Path, password: &str, snapshot: &str) -> String {
    format!(
        "audit_file: '{}/audit.log'\nsecrets_dir: '/nonexistent/secrets'\nage_key_file: '/nonexistent/age.key'\ninterval_seconds: 3600\ndeadline_seconds: 20\ntenants:\n  - name: 'acme'\n    snapshot_file: '{}/out/{snapshot}.json'\n    ldaps_url: 'ldaps://dc.example'\n    bind_dn: 'CN=svc'\n    base_dn: 'DC=x'\n    ca_file: '/etc/ca.pem'\n    bind_password: '{password}'\n",
        root.display(),
        root.display()
    )
}


fn reload_threads() -> Result<usize, io::Error> {
    let names = fs::read_dir("/proc/self/task")?
        .map(|task| {
            task.and_then(|found| fs::read_to_string(found.path().join("comm"))).or_else(|error| {
                (error.kind() == io::ErrorKind::NotFound || error.raw_os_error() == Some(Errno::SRCH.raw_os_error()))
                    .then(String::new)
                    .ok_or(error)
            })
        })
        .collect::<Result<Vec<String>, io::Error>>()?;
    Ok(names.iter().filter(|name| name.starts_with(RELOAD_THREAD_PREFIX)).count())
}


fn reload_threads_after_stop() -> Result<usize, io::Error> {
    (0..MAX_POLLS).try_fold(reload_threads()?, |count, _| {
        if count == 0 {
            Ok(0)
        } else {
            thread::sleep(POLL);
            reload_threads()
        }
    })
}


fn reload_threads_after_start() -> Result<usize, io::Error> {
    (0..MAX_POLLS).try_fold(reload_threads()?, |count, _| {
        if count == 1 {
            Ok(1)
        } else {
            thread::sleep(POLL);
            reload_threads()
        }
    })
}


#[test]
fn real_signals_hangup_reloads_the_settings_and_the_first_interrupt_stops_the_service() -> TestResult {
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
    fs::write(&file, settings_text(root.path(), "sops:ad.enc.yaml#bind.password", "acme"))?;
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
    assert!(wait_for(&store, "the tenant snapshot was not written"), "the first round never ran");
    assert_eq!(reload_threads_after_start()?, 1, "the reload thread runs while the service serves");
    fs::write(&file, settings_text(root.path(), "sops:wrong.enc.yaml#bind.password", "acme"))?;
    raise(SIGHUP)?;
    assert!(wait_for(&store, "configuration reloaded"), "SIGHUP did not reload");
    fs::write(&file, settings_text(root.path(), "sops:wrong.enc.yaml#bind.password", "other"))?;
    raise(SIGHUP)?;
    assert!(
        wait_for(&store, "configuration reload refused"),
        "a swapped snapshot_file was not refused"
    );
    raise(SIGTERM)?;
    let code = outcome
        .recv_timeout(HANG_GUARD)
        .map_err(|_| "run_service never returned after SIGTERM: the stop path dropped it")?
        .map_err(|error| format!("run_service failed: {error}"))?;
    assert_eq!(code, EXIT_OK);
    assert!(wait_for(&store, "stop requested"));
    assert_eq!(reload_threads_after_stop()?, 0, "the reload thread was not joined at stop");
    let log = log_text(&store);
    assert!(log.contains("class=\"credential\"") || log.contains("class=credential"));
    assert!(log.contains("serving"));
    let audit = fs::read_to_string(root.path().join("audit.log"))?;
    assert_eq!(audit.matches("ad_export.snapshot.failed").count(), 1, "{audit}");
    assert!(audit.contains("credential") && audit.contains("acme"));
    assert_eq!(audit.matches("config.reload").count(), RELOADS, "{audit}");
    assert!(audit.contains("tenants[0].bind_password") && audit.contains("\"denied\""));
    assert!(audit.contains("settings.tenants[0].snapshot_file is start-only"));
    assert!(!audit.contains("wrong.enc") && !log.contains("wrong.enc"));
    Ok(())
}
