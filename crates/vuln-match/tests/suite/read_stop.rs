#![cfg(unix)]
use crate::fake_store;
use crate::site;
use crate::types;
use core_pg::scope::tenant_scope;
use fake_store::{executor, FakeStore};
use site::{write_site, TENANT, VULNERABLE};
use std::collections::BTreeMap;
use std::io::Write;
use std::path::PathBuf;
use std::sync::mpsc::{channel as std_channel, Sender};
use std::sync::{Arc, LazyLock, Mutex, OnceLock};
use std::time::Duration;
use tempfile::tempdir;
use tokio::sync::watch::{channel, Sender as WatchSender};
use tracing::Dispatch;
use types::TestResult;
use vuln_match::error::SourceError;
use vuln_match::service::{load_settings, refresh, scan_round, Inputs, InventorySource, Loaded, ServiceSettings};
use vuln_match::source::{read_inventory, Call, ReadLimits, Scan, MIN_MAX_AGE_SECONDS};
use vuln_match::types::StopProbe;


const NOW: u64 = 1_700_000_000_000_000;


const GAPS_OF_A_MOVED_DEVICE: usize = 2;


const HANG_GUARD: Duration = Duration::from_secs(120);


const MARKER: &str = "PANIC-MARKER-77c1";


static ENTERED: OnceLock<Sender<()>> = OnceLock::new();


static GATE: OnceLock<WatchSender<bool>> = OnceLock::new();


static ANCHOR: LazyLock<Dispatch> = LazyLock::new(|| Dispatch::new(tracing_subscriber::fmt().with_writer(std::io::sink).finish()));


fn line(fields: &[(&'static str, &str)]) -> Result<String, SourceError> {
    let map: BTreeMap<&str, &str> = fields.iter().copied().collect();
    serde_json::to_string(&map)
        .map(|text| format!("{text}\n"))
        .map_err(|_error| SourceError::Setup)
}


fn summary(agent: &str) -> Result<String, SourceError> {
    line(&[
        ("out_agent", agent),
        ("out_devices", "3"),
        ("out_summaries", "3"),
        ("out_newest_moved", "0"),
        ("out_newest_outcome", "ok"),
        ("out_newest_truncated", "0"),
        ("out_newest_skipped", "0"),
        ("out_newest_count", "1"),
        ("out_newest_complete", "1"),
        ("out_complete_rows", "3"),
        ("out_stamp_ms", "1699999000123"),
        ("out_run_id", "7"),
        ("out_run_count", "1"),
        ("out_platform", "debian"),
        ("out_version", "12"),
    ])
}


fn package() -> Result<String, SourceError> {
    line(&[
        ("out_name", "curl"),
        ("out_architecture", "amd64"),
        ("out_version", "7.88.1-10"),
        ("out_source_name", "curl"),
        ("out_source_version", "7.88.1-10"),
    ])
}


fn hold_pass_b() -> Result<(), SourceError> {
    ENTERED.get().ok_or(SourceError::Setup)?.send(()).map_err(|_closed| SourceError::Setup)?;
    let mut released = GATE.get().ok_or(SourceError::Setup)?.subscribe();
    let wait = async { released.wait_for(|open| *open).await.map(|_open| ()) };
    let waited = tokio::runtime::Handle::current().block_on(tokio::time::timeout(HANG_GUARD, wait));
    waited.map_err(|_timeout| SourceError::Unavailable)?.map_err(|_closed| SourceError::Setup)
}


fn held_reader(_file: PathBuf, tenant: String, now_secs: i64, max_age: i64, stop: StopProbe) -> Result<Scan, SourceError> {
    let profile = |_limits: &[(&'static str, String)]| Ok(());
    let send = |call: &Call| {
        if call.statement.starts_with("SELECT DISTINCT") {
            hold_pass_b()?;
            Ok(package()?.into_bytes())
        } else {
            Ok(format!("{}{}{}", summary("dev1")?, summary("dev2")?, summary("dev3")?).into_bytes())
        }
    };
    read_inventory(&profile, &send, &tenant, now_secs, max_age, &ReadLimits::default(), &stop)
}


/// The first device has only a summary dated elsewhere, the second an ordinary one.
fn moved_reader(_file: PathBuf, tenant: String, now_secs: i64, max_age: i64, stop: StopProbe) -> Result<Scan, SourceError> {
    let profile = |_limits: &[(&'static str, String)]| Ok(());
    let send = |call: &Call| {
        if call.statement.starts_with("SELECT DISTINCT") {
            Ok(package()?.into_bytes())
        } else {
            let moved = summary("dev1")?
                .replace(r#""out_newest_moved":"0""#, r#""out_newest_moved":"1""#)
                .replace(r#""out_newest_complete":"1""#, r#""out_newest_complete":"0""#)
                .replace(r#""out_complete_rows":"3""#, r#""out_complete_rows":"0""#);
            Ok(format!("{moved}{}", summary("dev2")?).into_bytes())
        }
    };
    read_inventory(&profile, &send, &tenant, now_secs, max_age, &ReadLimits::default(), &stop)
}


fn panicking_reader(_file: PathBuf, _tenant: String, _now: i64, _max_age: i64, _stop: StopProbe) -> Result<Scan, SourceError> {
    std::panic::resume_unwind(Box::new(MARKER))
}


fn settings_in(dir: &std::path::Path) -> Result<ServiceSettings, Box<dyn std::error::Error>> {
    let site = write_site(dir, 1, "ca")?;
    std::fs::write(site.inventory.join("web-1.json"), VULNERABLE)?;
    Ok(ServiceSettings {
        inventory_source: Some(InventorySource::ClickHouse(dir.join("reader.yaml"))),
        inventory_max_age_seconds: MIN_MAX_AGE_SECONDS,
        ..load_settings(&site.settings)?
    })
}


#[derive(Clone, Default)]
struct Capture {
    bytes: Arc<Mutex<Vec<u8>>>,
}


impl Write for Capture {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        let mut bytes = self.bytes.lock().map_err(|_poisoned| std::io::Error::other("poisoned"))?;
        bytes.extend_from_slice(buffer);
        Ok(buffer.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}


#[tokio::test]
async fn a_stop_during_pass_b_ends_the_read_before_the_next_device() -> TestResult {
    let dir = tempdir()?;
    let settings = settings_in(dir.path())?;
    let (loaded, _degraded) = refresh(Loaded::default(), &settings);
    let (entered_tx, entered_rx) = std_channel::<()>();
    let (release_tx, _release_rx) = channel(false);
    assert!(ENTERED.set(entered_tx).is_ok() && GATE.set(release_tx).is_ok());
    let inputs = Inputs {
        settings: &settings,
        read_source: held_reader,
        pulse: &|| (),
    };
    let store = FakeStore::default();
    let exec = executor(&store);
    let (sender, stop) = channel(false);
    let scope = tenant_scope(TENANT)?;
    let round = scan_round(&exec, &exec, &scope, &inputs, loaded, NOW, &stop);
    let driver = async {
        let reached = tokio::task::spawn_blocking(move || (entered_rx.recv_timeout(HANG_GUARD).is_ok(), entered_rx)).await;
        let (inside, entered_back) = reached.map_err(|_joined| "join")?;
        assert!(inside, "the read never reached pass B");
        sender.send_replace(true);
        assert!(GATE.get().is_some_and(|gate| gate.send(true).is_ok()));
        Ok::<_, Box<dyn std::error::Error>>(entered_back)
    };
    let ((report, _kept), entered_back) = tokio::join!(round, driver);
    assert_eq!(entered_back?.try_iter().count(), 0, "a second pass B call was made");
    assert!(report.stopped && report.skipped);
    assert_eq!((report.unhealthy, report.scanned, report.findings, report.failed_assets), (None, 0, 0, 0));
    assert!(report.gaps.is_empty());
    assert!(store.scans.lock().map_err(|_poisoned| "poisoned")?.is_empty());
    Ok(())
}


#[tokio::test]
async fn a_round_names_a_device_with_only_moved_summaries_and_scans_the_next_one() -> TestResult {
    let dir = tempdir()?;
    let settings = settings_in(dir.path())?;
    let (loaded, _degraded) = refresh(Loaded::default(), &settings);
    let inputs = Inputs {
        settings: &settings,
        read_source: moved_reader,
        pulse: &|| (),
    };
    let store = FakeStore::default();
    let exec = executor(&store);
    let (_sender, stop) = channel(false);
    let (report, _kept) = scan_round(&exec, &exec, &tenant_scope(TENANT)?, &inputs, loaded, NOW, &stop).await;
    assert_eq!(report.gaps.get("newest_moved"), Some(&(1, "dev1".to_owned())));
    assert_eq!(report.gaps.get("stale"), Some(&(1, "dev1".to_owned())));
    assert_eq!((report.gaps.len(), report.scanned, report.skipped), (GAPS_OF_A_MOVED_DEVICE, 1, false));
    let open = store.open.lock().map_err(|_poisoned| "poisoned")?;
    assert!(open.contains_key("dev2") && !open.contains_key("dev1"));
    Ok(())
}


#[tokio::test]
async fn a_panicking_reader_is_a_counted_skip_with_a_fixed_line() -> TestResult {
    LazyLock::force(&ANCHOR);
    let dir = tempdir()?;
    let settings = settings_in(dir.path())?;
    let (loaded, _degraded) = refresh(Loaded::default(), &settings);
    let inputs = Inputs {
        settings: &settings,
        read_source: panicking_reader,
        pulse: &|| (),
    };
    let capture = Capture::default();
    let writer = capture.clone();
    let dispatch = Dispatch::new(tracing_subscriber::fmt().with_writer(move || writer.clone()).with_ansi(false).finish());
    let store = FakeStore::default();
    let exec = executor(&store);
    let (_sender, stop) = channel(false);
    let report = {
        let _guard = tracing::dispatcher::set_default(&dispatch);
        scan_round(&exec, &exec, &tenant_scope(TENANT)?, &inputs, loaded, NOW, &stop).await.0
    };
    assert!(report.skipped && !report.stopped);
    assert_eq!(report.unhealthy, Some(vuln_match::heartbeat::INVENTORY_UNREADABLE));
    let text = String::from_utf8_lossy(&capture.bytes.lock().map_err(|_poisoned| "poisoned")?).into_owned();
    assert!(text.contains("the inventory read task failed, nothing is scanned"), "{text}");
    assert!(!text.contains(MARKER) && !format!("{report:?}").contains(MARKER));
    assert!(store.scans.lock().map_err(|_poisoned| "poisoned")?.is_empty());
    Ok(())
}


#[test]
fn the_stop_error_text_is_fixed() -> TestResult {
    assert_eq!(SourceError::Stopped.to_string(), "the read stopped before it finished");
    assert_eq!(format!("{:?}", SourceError::Stopped), "Stopped");
    Ok(())
}
