#![cfg(target_os = "linux")]


#[path = "common/types.rs"]
mod types;


use core_config::types::ReloadBody;
use metrics_ingest::insert::Batch;
use metrics_ingest::settings::MetricsSettings;
use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::thread;
use std::time::Duration;
use synthetic_checks::probe::{FetchCaps, HttpRequest, HttpResponse, Presented};
use synthetic_checks::samples::{SampleTotals, SendFailure};
use synthetic_checks::serve::{load_service, start_spawning, ProbeTools, RunControl};
use synthetic_checks::types::Clock;
use tempfile::tempdir;
use types::TestResult;


const WATCHER_COMM: &str = "notify-rs debou";


const OS_REFUSAL: i32 = 11;


const STATUS_OK: u16 = 200;


const ESRCH: i32 = 3;


const WATCHER_POLLS: usize = 200_000;


const WATCHER_POLL_PAUSE: Duration = Duration::from_millis(1);


fn vanished_thread(error: io::Error) -> io::Result<String> {
    if error.kind() == io::ErrorKind::NotFound || error.raw_os_error() == Some(ESRCH) {
        Ok(String::new())
    } else {
        Err(error)
    }
}


fn watcher_threads() -> Result<usize, io::Error> {
    let names = fs::read_dir("/proc/self/task")?
        .map(|task| task.map(|entry| fs::read_to_string(entry.path().join("comm"))))
        .map(|read| read.and_then(|comm| comm.or_else(vanished_thread)))
        .collect::<io::Result<Vec<String>>>()?;
    Ok(names.iter().filter(|name| name.trim_end() == WATCHER_COMM).count())
}


fn watcher_gone() -> io::Result<()> {
    let reached = (0..WATCHER_POLLS).try_fold(false, |seen, _| {
        if seen {
            Ok(seen)
        } else {
            thread::sleep(WATCHER_POLL_PAUSE);
            watcher_threads().map(|count| count == 0)
        }
    })?;
    if reached {
        Ok(())
    } else {
        Err(io::Error::new(io::ErrorKind::TimedOut, "the watcher thread count never reached 0"))
    }
}


fn refuse(_body: ReloadBody) -> io::Result<thread::JoinHandle<()>> {
    Err(io::Error::from_raw_os_error(OS_REFUSAL))
}


fn no_send(_settings: &MetricsSettings, _elapsed: &Clock, batches: &[Batch]) -> Result<usize, SendFailure> {
    Ok(batches.len())
}


fn write_settings(dir: &Path) -> Result<PathBuf, io::Error> {
    fs::write(
        dir.join("checks.yaml"),
        "scope: [127.0.0.0/8]\nchecks:\n  - name: one\n    kind: tcp\n    target: 127.0.0.1:80\n    interval_seconds: 10\n    locations: [paris]\n",
    )?;
    let settings_file = dir.join("synthetic.yaml");
    fs::write(
        &settings_file,
        format!(
            "tenant: acme\nlocation: paris\nchecks_file: {}\npg_settings: {}\naudit_file: {}\n",
            dir.join("checks.yaml").display(),
            dir.join("pg.yaml").display(),
            dir.join("audit.log").display()
        ),
    )?;
    Ok(settings_file)
}


#[test]
fn a_refused_reload_thread_leaves_no_watcher_thread_when_the_error_returns() -> TestResult {
    let dir = tempdir()?;
    let file = write_settings(dir.path())?;
    let stop = AtomicBool::new(false);
    let sleep = |_slice: Duration| ();
    let control = RunControl {
        rounds: 1,
        stop: &stop,
        sleep: &sleep,
    };
    let resolve = |_name: &str, _left: Duration, _cap: usize| Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]);
    let fetch = |_request: &HttpRequest, _left: Duration, _caps: FetchCaps, _roots: &[Vec<u8>]| {
        Ok(HttpResponse {
            status: STATUS_OK,
            location: None,
            body: Vec::new(),
            certificate_chain: Vec::new(),
            certificate_verified: None,
        })
    };
    let connect = |_socket: SocketAddr, _left: Duration| Ok(());
    let ping = |_address: IpAddr, _left: Duration| Ok(());
    let handshake = |_socket: SocketAddr, _name: &str, _left: Duration, _certs: usize, _bytes: usize, _roots: &[Vec<u8>]| {
        Ok(Presented {
            chain: Vec::new(),
            verified: true,
        })
    };
    let clock = || Duration::ZERO;
    let wall = || Some(0);
    let samples = SampleTotals::default();
    let tools = ProbeTools {
        resolve: &resolve,
        fetch: &fetch,
        connect: &connect,
        ping: &ping,
        handshake: &handshake,
        clock: &clock,
        wall_nanos: &wall,
        send: &no_send,
        samples: &samples,
    };
    let refused = start_spawning(load_service, &file, &control, &tools, refuse).err();
    assert!(refused.is_some());
    watcher_gone()?;
    Ok(())
}
