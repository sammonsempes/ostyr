#![cfg(unix)]


#[path = "common/chain.rs"]
mod chain;
#[path = "common/private.rs"]
mod private;
#[path = "common/types.rs"]
mod types;


use core_config::heartbeat::{
    round_start, unreached_only, HeartbeatState, StoreName, Verdict, VerdictState, HEARTBEAT_PERIOD_SECONDS, UNREACHED_RETRY_SECONDS,
};
use core_config::reload::{current_config, reload, ReloadOutcome};
use core_pg::scope::tenant_scope;
use core_pg::settings::load_settings as load_pg_settings;
use metrics_ingest::insert::Batch;
use metrics_ingest::settings::MetricsSettings;
use pg_fake::certs::{loopback, make_pki};
use pg_fake::fake::{self, Mode, Reply};
use pg_fake::types::Handler;
use private::write_private;
use rcgen::SanType;
use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::time::Duration;
use synthetic_checks::heartbeat::{
    begin_round, check_heartbeat, clickhouse_call, conclude_round, note_clickhouse, note_connect, note_pg, pause_for, prepare_heartbeat,
    touch_if_due, touch_served, Beat, Heartbeat, INSIDE,
};
use synthetic_checks::load::load_checks;
use synthetic_checks::model::CheckFile;
use synthetic_checks::probe::{FetchCaps, HttpRequest, HttpResponse};
use synthetic_checks::round::new_runner;
use synthetic_checks::samples::{SampleReport, SampleTotals, SendFailure};
use synthetic_checks::serve::{
    boxed_reload_audit, load_service, open_live, pause, serve_beating, start_with, store_alerts, Finish, ProbeTools, RunControl, ServiceSettings,
    ROUND_PAUSE,
};
use synthetic_checks::types::{Clock, SendBatches};
use tempfile::tempdir;
use tracing::dispatcher::with_default;
use tracing::Dispatch;
use types::TestResult;


const PG_PASSWORD: &str = "p";


const CLOSED_PORT: u16 = 1;


const FOUR_ROUNDS: usize = 4;


const TWO_ROUNDS: usize = 2;


const TWO: u32 = 2;


const TEN_SECONDS: u64 = 10;


const HUNDRED_SECONDS: u64 = 100;


const ONE_HOUR: u64 = 3600;


const WALL_NOW: u64 = 1_700_000_000_000_000_000;


const PERIOD: Duration = Duration::from_secs(HEARTBEAT_PERIOD_SECONDS);


const PRIVATE_MODE: u32 = 0o600;


const FAILING_TCP: &str = "scope: [127.0.0.0/8]\nchecks:\n  - name: down\n    kind: tcp\n    target: 127.0.0.1:80\n    interval_seconds: 10\n    consecutive_failures: 2\n    locations: [paris]\n";


const SLOW_TCP: &str =
    "scope: [127.0.0.0/8]\nchecks:\n  - name: up\n    kind: tcp\n    target: 127.0.0.1:80\n    interval_seconds: 3600\n    locations: [paris]\n";


const TWO_TCP: &str = "scope: [127.0.0.0/8]\nchecks:\n  - name: a\n    kind: tcp\n    target: 127.0.0.1:80\n    interval_seconds: 10\n    locations: [paris]\n  - name: b\n    kind: tcp\n    target: 127.0.0.1:81\n    interval_seconds: 10\n    locations: [paris]\n";


const ONE_TLS: &str =
    "scope: [127.0.0.0/8]\nchecks:\n  - name: web\n    kind: tls\n    target: 127.0.0.1\n    interval_seconds: 10\n    locations: [paris]\n";


static ANCHOR: LazyLock<Dispatch> = LazyLock::new(|| Dispatch::new(tracing_subscriber::fmt().with_writer(io::sink).finish()));


struct Capture(Arc<Mutex<Vec<u8>>>);


impl io::Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


fn captured() -> (Dispatch, Arc<Mutex<Vec<u8>>>) {
    LazyLock::force(&ANCHOR);
    let buffer = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&buffer);
    (
        Dispatch::new(
            tracing_subscriber::fmt()
                .with_writer(move || Capture(Arc::clone(&sink)))
                .with_ansi(false)
                .finish(),
        ),
        buffer,
    )
}


fn text_of(buffer: &Mutex<Vec<u8>>) -> String {
    String::from_utf8_lossy(&buffer.lock().unwrap_or_else(PoisonError::into_inner)).into_owned()
}


fn fixed_wall() -> Option<u64> {
    Some(WALL_NOW)
}


fn send_ok(_settings: &MetricsSettings, _elapsed: &Clock, batches: &[Batch]) -> Result<usize, SendFailure> {
    Ok(batches.len())
}


fn send_refused(_settings: &MetricsSettings, _elapsed: &Clock, _batches: &[Batch]) -> Result<usize, SendFailure> {
    Err(SendFailure { sent: 0, category: "send" })
}


fn send_without_sender(_settings: &MetricsSettings, _elapsed: &Clock, _batches: &[Batch]) -> Result<usize, SendFailure> {
    Err(SendFailure { sent: 0, category: "sender" })
}


fn no_inventory(
    _pending: &[synthetic_checks::inventory::Pending],
    _now: i64,
) -> Result<Vec<cert_inventory::model::StoreCounts>, cert_inventory::error::InventoryStoreError> {
    Ok(Vec::new())
}


struct Doubles {
    connect_down: bool,
    chain: Vec<Vec<u8>>,
    advance_per_connect: u64,
    seen_at_connect: Mutex<Vec<bool>>,
    watched: PathBuf,
    clear_on_probe: bool,
}


fn doubles(connect_down: bool) -> Doubles {
    Doubles {
        connect_down,
        chain: Vec::new(),
        advance_per_connect: 0,
        seen_at_connect: Mutex::new(Vec::new()),
        watched: PathBuf::new(),
        clear_on_probe: false,
    }
}


fn with_tools<Output>(fake: &Doubles, clock_seconds: &AtomicU64, send: &SendBatches, body: impl FnOnce(&ProbeTools) -> Output) -> Output {
    let totals = SampleTotals::default();
    let resolve = |_name: &str, _left: Duration, _cap: usize| Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]);
    let fetch = |_request: &HttpRequest, _left: Duration, _caps: FetchCaps, _roots: &[Vec<u8>]| -> io::Result<HttpResponse> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    };
    let clear = || {
        if fake.clear_on_probe && fake.watched.exists() {
            if let Err(failure) = fs::remove_file(&fake.watched) {
                tracing::warn!("{failure}");
            }
        }
    };
    let connect = |_socket: SocketAddr, _left: Duration| {
        clear();
        fake.seen_at_connect
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(fake.watched.exists());
        clock_seconds.fetch_add(fake.advance_per_connect, Ordering::SeqCst);
        if fake.connect_down {
            Err(io::Error::from(io::ErrorKind::TimedOut))
        } else {
            Ok(())
        }
    };
    let ping = |_address: IpAddr, _left: Duration| Ok(());
    let handshake = |_socket: SocketAddr, _name: &str, _left: Duration, _certs: usize, _bytes: usize| {
        clear();
        Ok(fake.chain.clone())
    };
    let clock = || Duration::from_secs(clock_seconds.load(Ordering::SeqCst));
    body(&ProbeTools {
        resolve: &resolve,
        fetch: &fetch,
        connect: &connect,
        ping: &ping,
        handshake: &handshake,
        clock: &clock,
        wall_nanos: &fixed_wall,
        send,
        samples: &totals,
    })
}


struct Layout {
    root: PathBuf,
    settings: PathBuf,
    checks: PathBuf,
    pg: PathBuf,
    audit: PathBuf,
    clickhouse: PathBuf,
    pg_pass: PathBuf,
    pg_ca: PathBuf,
    clickhouse_pass: PathBuf,
    clickhouse_ca: PathBuf,
    checks_ca: PathBuf,
    heartbeat: PathBuf,
}


fn slot(root: &Path, directory: &str, name: &str) -> Result<PathBuf, Box<dyn std::error::Error>> {
    fs::create_dir_all(root.join(directory))?;
    Ok(root.join(directory).join(name))
}


fn layout(root: &Path, pg_port: u16, checks_text: &str) -> Result<Layout, Box<dyn std::error::Error>> {
    let found = Layout {
        root: root.to_path_buf(),
        settings: slot(root, "service", "synthetic.yaml")?,
        checks: slot(root, "checks", "checks.yaml")?,
        pg: slot(root, "pgfile", "pg.yaml")?,
        audit: slot(root, "audit", "audit.log")?,
        clickhouse: slot(root, "chfile", "clickhouse.yaml")?,
        pg_pass: slot(root, "pgpass", "pg.pass")?,
        pg_ca: slot(root, "pgca", "pg-ca.pem")?,
        clickhouse_pass: slot(root, "chpass", "ch.pass")?,
        clickhouse_ca: slot(root, "chca", "ch-ca.pem")?,
        checks_ca: slot(root, "checksca", "checks-ca.pem")?,
        heartbeat: slot(root, "beat", "heartbeat")?,
    };
    write_private(&found.pg_pass, PG_PASSWORD.as_bytes())?;
    write_private(&found.clickhouse_pass, b"CHPW-77aa")?;
    fs::write(&found.pg_ca, "")?;
    fs::write(&found.clickhouse_ca, "")?;
    fs::write(&found.checks_ca, "")?;
    fs::write(
        &found.pg,
        format!(
            "host: 127.0.0.1\nport: {pg_port}\ndatabase: ostyr\nuser: ostyr\npassword_file: {}\nca_file: {}\nstatement_timeout_secs: 1\n",
            found.pg_pass.display(),
            found.pg_ca.display()
        ),
    )?;
    fs::write(
        &found.clickhouse,
        format!(
            "url: https://127.0.0.1:{CLOSED_PORT}\nuser: synthetic\npassword_file: {}\nca_file: {}\ndatabase: ostyr\ntable: metric_samples\n",
            found.clickhouse_pass.display(),
            found.clickhouse_ca.display()
        ),
    )?;
    fs::write(&found.checks, checks_text)?;
    Ok(found)
}


fn service_text(found: &Layout, with_clickhouse: bool, with_heartbeat: bool) -> String {
    let mut text = format!(
        "tenant: acme\nlocation: paris\nchecks_file: {}\npg_settings: {}\naudit_file: {}\n",
        found.checks.display(),
        found.pg.display(),
        found.audit.display()
    );
    if with_clickhouse {
        text.push_str(&format!("clickhouse_settings: {}\n", found.clickhouse.display()));
    }
    if with_heartbeat {
        text.push_str(&format!("heartbeat_file: {}\n", found.heartbeat.display()));
    }
    text
}


fn write_service(found: &Layout, with_clickhouse: bool, with_heartbeat: bool) -> TestResult {
    fs::write(&found.settings, service_text(found, with_clickhouse, with_heartbeat))?;
    Ok(())
}


fn settings_with(found: &Layout, heartbeat: &Path) -> ServiceSettings {
    ServiceSettings {
        tenant: "acme".to_owned(),
        location: "paris".to_owned(),
        checks_file: found.checks.clone(),
        pg_settings: found.pg.clone(),
        audit_file: found.audit.clone(),
        clickhouse_settings: Some(found.clickhouse.clone()),
        heartbeat_file: Some(heartbeat.to_path_buf()),
    }
}


fn checks_with_ca(found: &Layout) -> Result<CheckFile, Box<dyn std::error::Error>> {
    fs::write(&found.checks, format!("ca_file: {}\n{SLOW_TCP}", found.checks_ca.display()))?;
    Ok(load_checks(&found.checks)?)
}


fn refusal_of(found: &Layout, candidate: &Path, checks: &CheckFile) -> Option<String> {
    check_heartbeat(&settings_with(found, candidate), &found.settings, checks)
        .err()
        .map(|failure| failure.to_string())
}


#[test]
fn each_protected_file_alone_refuses_the_heartbeat_path() -> TestResult {
    let dir = tempdir()?;
    let found = layout(dir.path(), CLOSED_PORT, SLOW_TCP)?;
    let checks = checks_with_ca(&found)?;
    let protected = [
        ("service file", &found.settings),
        ("checks file", &found.checks),
        ("pg settings", &found.pg),
        ("audit file", &found.audit),
        ("clickhouse settings", &found.clickhouse),
        ("pg password", &found.pg_pass),
        ("pg ca", &found.pg_ca),
        ("clickhouse password", &found.clickhouse_pass),
        ("clickhouse ca", &found.clickhouse_ca),
        ("checks ca", &found.checks_ca),
    ];
    protected.iter().for_each(|(label, file)| {
        let refusal = refusal_of(&found, file, &checks);
        assert!(
            refusal.as_deref().is_some_and(|text| text.contains("must differ")),
            "{label}: {refusal:?}"
        );
    });
    let clear = found.root.join("elsewhere").join("heartbeat");
    assert_eq!(refusal_of(&found, &clear, &checks), None);
    Ok(())
}


#[test]
fn a_directory_that_is_not_a_secret_directory_does_not_refuse_a_sibling() -> TestResult {
    let dir = tempdir()?;
    let found = layout(dir.path(), CLOSED_PORT, SLOW_TCP)?;
    let checks = checks_with_ca(&found)?;
    let siblings = [&found.settings, &found.checks, &found.pg, &found.audit, &found.clickhouse];
    siblings.iter().for_each(|file| {
        let sibling = file.with_file_name("heartbeat");
        assert_eq!(refusal_of(&found, &sibling, &checks), None, "{}", sibling.display());
    });
    Ok(())
}


#[test]
fn each_secret_directory_alone_refuses_a_path_below_it() -> TestResult {
    let dir = tempdir()?;
    let found = layout(dir.path(), CLOSED_PORT, SLOW_TCP)?;
    let checks = checks_with_ca(&found)?;
    let secrets = [
        ("pg password", &found.pg_pass),
        ("pg ca", &found.pg_ca),
        ("clickhouse password", &found.clickhouse_pass),
        ("clickhouse ca", &found.clickhouse_ca),
        ("checks ca", &found.checks_ca),
    ];
    secrets.iter().for_each(|(label, file)| {
        let parent = file.parent().unwrap_or(&found.root);
        let below = parent.join("heartbeat");
        let nested = parent.join("sub").join("heartbeat");
        let dotted = parent.join(".").join("heartbeat");
        [below, nested, dotted].iter().for_each(|candidate| {
            let refusal = refusal_of(&found, candidate, &checks);
            assert_eq!(
                refusal.as_deref().map(|text| text.contains(INSIDE)),
                Some(true),
                "{label}: {}: {refusal:?}",
                candidate.display()
            );
        });
    });
    Ok(())
}


#[test]
fn a_dotdot_spelling_below_a_secret_directory_is_refused() -> TestResult {
    let dir = tempdir()?;
    let found = layout(dir.path(), CLOSED_PORT, SLOW_TCP)?;
    let checks = checks_with_ca(&found)?;
    let spelled = found.root.join("beat").join("..").join("pgpass").join("heartbeat");
    assert!(refusal_of(&found, &spelled, &checks).is_some());
    Ok(())
}


#[test]
fn a_relative_heartbeat_path_is_refused_at_load() -> TestResult {
    let dir = tempdir()?;
    let found = layout(dir.path(), CLOSED_PORT, SLOW_TCP)?;
    fs::write(
        &found.settings,
        format!("{}heartbeat_file: pgpass/heartbeat\n", service_text(&found, false, false)),
    )?;
    let refusal = load_service(&found.settings).err().ok_or("accepted")?.to_string();
    assert!(refusal.contains("heartbeat_file"), "{refusal}");
    Ok(())
}


#[test]
fn an_unreadable_settings_file_refuses_a_heartbeat_and_not_without_one() -> TestResult {
    let dir = tempdir()?;
    let found = layout(dir.path(), CLOSED_PORT, SLOW_TCP)?;
    let checks = load_checks(&found.checks)?;
    fs::remove_file(&found.pg)?;
    let refusal = refusal_of(&found, &found.root.join("beat").join("heartbeat"), &checks);
    assert!(refusal.as_deref().is_some_and(|text| text.contains("must be readable")), "{refusal:?}");
    let without = ServiceSettings {
        heartbeat_file: None,
        ..settings_with(&found, &found.heartbeat)
    };
    assert!(check_heartbeat(&without, &found.settings, &checks).is_ok());
    fs::write(&found.pg, "host: 127.0.0.1\n")?;
    let missing_pg = refusal_of(&found, &found.root.join("beat").join("heartbeat"), &checks);
    assert!(
        missing_pg.as_deref().is_some_and(|text| text.contains("must be readable")),
        "{missing_pg:?}"
    );
    let restored = layout(dir.path(), CLOSED_PORT, SLOW_TCP)?;
    fs::remove_file(&restored.clickhouse)?;
    let missing_clickhouse = refusal_of(&found, &found.root.join("beat").join("heartbeat"), &checks);
    assert!(
        missing_clickhouse.as_deref().is_some_and(|text| text.contains("must be readable")),
        "{missing_clickhouse:?}"
    );
    let unprepared = prepare_heartbeat(&settings_with(&found, &found.heartbeat), &found.settings, &checks);
    assert!(unprepared.is_err());
    Ok(())
}


#[test]
fn a_reload_whose_checks_ca_is_the_heartbeat_path_is_refused_and_a_change_of_the_path_too() -> TestResult {
    let dir = tempdir()?;
    let found = layout(dir.path(), CLOSED_PORT, SLOW_TCP)?;
    write_service(&found, true, true)?;
    let log = Arc::new(core_audit::log::open_file_log(&found.audit)?);
    let engine = open_live(&found.settings, load_service(&found.settings)?, boxed_reload_audit(&log))?;
    assert!(matches!(reload(&engine), ReloadOutcome::Unchanged));
    fs::write(&found.checks, format!("ca_file: {}\n{SLOW_TCP}", found.heartbeat.display()))?;
    let refused = reload(&engine);
    assert!(
        matches!(&refused, ReloadOutcome::Refused { reason } if reason.contains("heartbeat_file")),
        "{refused:?}"
    );
    assert_eq!(current_config(&engine).checks.ca_file, None);
    fs::write(&found.checks, SLOW_TCP)?;
    fs::write(
        &found.settings,
        format!(
            "{}heartbeat_file: {}\n",
            service_text(&found, true, false),
            found.root.join("beat").join("other").display()
        ),
    )?;
    let moved = reload(&engine);
    assert!(
        matches!(&moved, ReloadOutcome::Refused { reason } if reason.contains("start-only")),
        "{moved:?}"
    );
    Ok(())
}


#[test]
fn the_first_load_refuses_a_heartbeat_that_is_a_secret_directory_member() -> TestResult {
    let dir = tempdir()?;
    let found = layout(dir.path(), CLOSED_PORT, SLOW_TCP)?;
    fs::write(
        &found.settings,
        format!(
            "{}heartbeat_file: {}\n",
            service_text(&found, true, false),
            found.pg_pass.with_file_name("heartbeat").display()
        ),
    )?;
    let baseline = load_service(&found.settings)?;
    let log = Arc::new(core_audit::log::open_file_log(&found.audit)?);
    let refusal = open_live(&found.settings, baseline, boxed_reload_audit(&log))
        .err()
        .ok_or("accepted")?
        .to_string();
    assert!(refusal.contains("heartbeat_file"), "{refusal}");
    Ok(())
}


#[test]
fn a_symlink_at_the_path_is_removed_and_its_secret_kept() -> TestResult {
    let dir = tempdir()?;
    let found = layout(dir.path(), CLOSED_PORT, SLOW_TCP)?;
    let checks = checks_with_ca(&found)?;
    symlink(&found.pg_pass, &found.heartbeat)?;
    let prepared = prepare_heartbeat(&settings_with(&found, &found.heartbeat), &found.settings, &checks)?;
    assert_eq!(prepared.as_deref(), Some(found.heartbeat.as_path()));
    assert!(found.heartbeat.symlink_metadata().is_err());
    assert_eq!(fs::read_to_string(&found.pg_pass)?, PG_PASSWORD);
    Ok(())
}


#[test]
fn a_hard_link_to_a_secret_at_the_path_is_refused_and_both_names_kept() -> TestResult {
    let dir = tempdir()?;
    let found = layout(dir.path(), CLOSED_PORT, SLOW_TCP)?;
    let checks = checks_with_ca(&found)?;
    fs::hard_link(&found.pg_pass, &found.heartbeat)?;
    assert!(prepare_heartbeat(&settings_with(&found, &found.heartbeat), &found.settings, &checks).is_err());
    assert_eq!(fs::read_to_string(&found.pg_pass)?, PG_PASSWORD);
    assert!(found.heartbeat.exists());
    Ok(())
}


#[test]
fn a_hard_link_to_each_guarded_file_is_refused() -> TestResult {
    let dir = tempdir()?;
    let found = layout(dir.path(), CLOSED_PORT, SLOW_TCP)?;
    let checks = checks_with_ca(&found)?;
    fs::write(&found.audit, "")?;
    write_service(&found, true, false)?;
    let guarded = [
        &found.settings,
        &found.checks,
        &found.pg,
        &found.audit,
        &found.clickhouse,
        &found.pg_pass,
        &found.pg_ca,
        &found.clickhouse_pass,
        &found.clickhouse_ca,
        &found.checks_ca,
    ];
    guarded.iter().try_for_each(|file| -> TestResult {
        fs::hard_link(file, &found.heartbeat)?;
        let refused = prepare_heartbeat(&settings_with(&found, &found.heartbeat), &found.settings, &checks);
        assert!(refused.is_err(), "{}", file.display());
        assert!(file.exists());
        fs::remove_file(&found.heartbeat)?;
        Ok(())
    })
}


#[test]
fn a_symlink_below_a_secret_directory_is_refused_before_anything_is_removed() -> TestResult {
    let dir = tempdir()?;
    let found = layout(dir.path(), CLOSED_PORT, SLOW_TCP)?;
    let checks = checks_with_ca(&found)?;
    let planted = found.pg_pass.with_file_name("heartbeat");
    symlink(&found.pg_pass, &planted)?;
    let refused = prepare_heartbeat(&settings_with(&found, &planted), &found.settings, &checks);
    assert!(refused.is_err());
    assert!(planted.symlink_metadata().is_ok());
    assert_eq!(fs::read_to_string(&found.pg_pass)?, PG_PASSWORD);
    Ok(())
}


#[test]
fn a_symlink_below_each_secret_directory_is_kept_by_the_refusal() -> TestResult {
    let dir = tempdir()?;
    let found = layout(dir.path(), CLOSED_PORT, SLOW_TCP)?;
    let checks = checks_with_ca(&found)?;
    let secrets = [
        &found.pg_pass,
        &found.pg_ca,
        &found.clickhouse_pass,
        &found.clickhouse_ca,
        &found.checks_ca,
    ];
    secrets.iter().try_for_each(|secret| -> TestResult {
        let planted = secret.with_file_name("heartbeat");
        symlink(secret, &planted)?;
        assert!(prepare_heartbeat(&settings_with(&found, &planted), &found.settings, &checks).is_err());
        assert!(planted.symlink_metadata().is_ok(), "{}", secret.display());
        fs::remove_file(&planted)?;
        Ok(())
    })
}


#[test]
fn a_fifo_at_the_path_is_refused_or_replaced_and_never_blocks() -> TestResult {
    let dir = tempdir()?;
    let found = layout(dir.path(), CLOSED_PORT, SLOW_TCP)?;
    let checks = checks_with_ca(&found)?;
    let made = std::process::Command::new("mkfifo").arg(&found.heartbeat).status()?;
    assert!(made.success());
    let outcome = prepare_heartbeat(&settings_with(&found, &found.heartbeat), &found.settings, &checks);
    let kept = found.heartbeat.symlink_metadata().is_ok();
    assert!(outcome.is_err() || !kept, "{outcome:?} kept={kept}");
    Ok(())
}


#[test]
fn no_heartbeat_path_prepares_nothing() -> TestResult {
    let dir = tempdir()?;
    let found = layout(dir.path(), CLOSED_PORT, SLOW_TCP)?;
    let checks = load_checks(&found.checks)?;
    let settings = ServiceSettings {
        heartbeat_file: None,
        ..settings_with(&found, &found.heartbeat)
    };
    assert_eq!(prepare_heartbeat(&settings, &found.settings, &checks)?, None);
    Ok(())
}


#[test]
fn a_clean_path_prepares_and_leaves_the_directory_alone() -> TestResult {
    let dir = tempdir()?;
    let found = layout(dir.path(), CLOSED_PORT, SLOW_TCP)?;
    let checks = checks_with_ca(&found)?;
    write_private(&found.heartbeat, "")?;
    let prepared = prepare_heartbeat(&settings_with(&found, &found.heartbeat), &found.settings, &checks)?;
    assert_eq!(prepared, Some(found.heartbeat.clone()));
    assert!(!found.heartbeat.exists());
    let mode = fs::metadata(found.heartbeat.parent().ok_or("no parent")?)?.permissions().mode();
    assert_ne!(mode & PRIVATE_MODE, 0);
    Ok(())
}


#[test]
fn clickhouse_is_called_only_when_a_request_or_its_settings_were_due() -> TestResult {
    let report = |sent: u64, category: Option<&'static str>| SampleReport {
        sent,
        failed: 1,
        refused: 0,
        category,
    };
    assert_eq!(clickhouse_call(&report(1, None)), Some(true));
    assert_eq!(clickhouse_call(&report(1, Some("send"))), Some(true));
    assert_eq!(clickhouse_call(&report(0, Some("send"))), Some(false));
    assert_eq!(clickhouse_call(&report(0, Some("sender"))), Some(false));
    assert_eq!(clickhouse_call(&report(0, Some("settings"))), Some(false));
    assert_eq!(clickhouse_call(&report(0, Some("encode"))), None);
    assert_eq!(clickhouse_call(&report(0, Some("refused"))), None);
    assert_eq!(clickhouse_call(&report(0, None)), None);
    Ok(())
}


fn beat_of(path: Option<PathBuf>) -> (Mutex<Heartbeat>, Mutex<core_config::heartbeat::RoundRecord>) {
    (
        Mutex::new(Heartbeat {
            path,
            state: HeartbeatState::default(),
            verdict: VerdictState::default(),
            last_touch: None,
        }),
        Mutex::new(round_start()),
    )
}


#[test]
fn a_connect_error_is_a_not_ok_call_and_a_connect_alone_is_no_call() -> TestResult {
    let (heartbeat, record) = beat_of(None);
    let beat = Beat {
        heartbeat: &heartbeat,
        record: &record,
    };
    note_connect(&record, &Ok::<(), ()>(()));
    conclude_round(&beat, Duration::ZERO);
    assert_eq!(heartbeat.lock().map_err(|_poisoned| "poisoned")?.verdict.verdict, Verdict::Reached);
    note_connect(&record, &Err::<(), ()>(()));
    conclude_round(&beat, Duration::ZERO);
    assert_eq!(
        heartbeat.lock().map_err(|_poisoned| "poisoned")?.verdict.verdict,
        unreached_only(StoreName::Pg)
    );
    begin_round(&beat);
    note_pg(&record, &Ok::<(), ()>(()));
    note_clickhouse(&record, None);
    conclude_round(&beat, Duration::ZERO);
    assert_eq!(heartbeat.lock().map_err(|_poisoned| "poisoned")?.verdict.verdict, Verdict::Reached);
    note_clickhouse(&record, Some(false));
    conclude_round(&beat, Duration::ZERO);
    assert_eq!(
        heartbeat.lock().map_err(|_poisoned| "poisoned")?.verdict.verdict,
        unreached_only(StoreName::ClickHouse)
    );
    Ok(())
}


#[test]
fn a_between_probe_touch_happens_once_a_period_and_only_while_reached() -> TestResult {
    let dir = tempdir()?;
    let file = dir.path().join("heartbeat");
    let (heartbeat, record) = beat_of(Some(file.clone()));
    let beat = Beat {
        heartbeat: &heartbeat,
        record: &record,
    };
    touch_served(&beat, Duration::ZERO);
    assert!(file.exists());
    fs::remove_file(&file)?;
    touch_if_due(&beat, PERIOD - Duration::from_secs(1));
    assert!(!file.exists());
    touch_if_due(&beat, PERIOD);
    assert!(file.exists());
    fs::remove_file(&file)?;
    touch_if_due(&beat, PERIOD + Duration::from_secs(1));
    assert!(!file.exists());
    note_pg(&record, &Err::<(), ()>(()));
    conclude_round(&beat, PERIOD + Duration::from_secs(1));
    touch_if_due(&beat, PERIOD * TWO + Duration::from_secs(u64::from(TWO)));
    assert!(!file.exists());
    Ok(())
}


#[test]
fn a_retry_after_an_unreached_round_is_capped_and_the_steps_sum_to_the_pause() -> TestResult {
    let (heartbeat, record) = beat_of(None);
    let beat = Beat {
        heartbeat: &heartbeat,
        record: &record,
    };
    let interval = Duration::from_secs(ONE_HOUR);
    assert_eq!(pause_for(&beat, interval), interval);
    note_pg(&record, &Err::<(), ()>(()));
    conclude_round(&beat, Duration::ZERO);
    let capped = pause_for(&beat, interval);
    assert_eq!(capped, Duration::from_secs(UNREACHED_RETRY_SECONDS));
    assert_eq!(pause_for(&beat, Duration::from_secs(1)), Duration::from_secs(1));
    let steps = Mutex::new(Vec::new());
    let sleep = |step: Duration| steps.lock().unwrap_or_else(PoisonError::into_inner).push(step);
    let stop = AtomicBool::new(false);
    let control = RunControl {
        rounds: 1,
        stop: &stop,
        sleep: &sleep,
    };
    pause(&control, capped);
    let seen = steps.lock().map_err(|_poisoned| "poisoned")?.clone();
    assert_eq!(seen.iter().sum::<Duration>(), capped);
    assert!(seen.iter().all(|step| *step <= PERIOD));
    Ok(())
}


struct Observed {
    finish: Finish,
    touched: usize,
    sleeps: Vec<Duration>,
    sent: usize,
    connects: Vec<bool>,
}


struct Plan<'a> {
    checks: &'a str,
    pg_port: u16,
    samples: bool,
    send: &'a SendBatches<'a>,
    connect_down: bool,
    verdict: VerdictState,
    advance: u64,
    start_seconds: u64,
    last_touch: u64,
    ca_pem: &'a str,
}


fn plan<'a>(checks: &'a str, pg_port: u16, send: &'a SendBatches<'a>) -> Plan<'a> {
    Plan {
        checks,
        pg_port,
        samples: false,
        send,
        connect_down: true,
        verdict: VerdictState::default(),
        advance: 0,
        start_seconds: TEN_SECONDS,
        last_touch: TEN_SECONDS,
        ca_pem: "",
    }
}


fn rounds(dir: &Path, plan: &Plan, count: usize) -> Result<Observed, Box<dyn std::error::Error>> {
    let found = layout(dir, plan.pg_port, plan.checks)?;
    fs::write(&found.pg_ca, plan.ca_pem)?;
    write_service(&found, plan.samples, false)?;
    run_prepared(&found, plan, count)
}


fn take_touch(file: &Path, touched: &AtomicUsize) {
    if file.exists() {
        touched.fetch_add(1, Ordering::SeqCst);
        if let Err(failure) = fs::remove_file(file) {
            tracing::warn!("{failure}");
        }
    }
}


fn planned_pause_sum(count: usize) -> Duration {
    ROUND_PAUSE * u32::try_from(count).unwrap_or(u32::MAX)
}


#[test]
fn a_down_postgres_with_a_pending_outage_stops_the_touches_and_logs_one_line() -> TestResult {
    let dir = tempdir()?;
    let (dispatch, buffer) = captured();
    let observed = with_default(&dispatch, || rounds(dir.path(), &plan(FAILING_TCP, CLOSED_PORT, &send_ok), FOUR_ROUNDS))?;
    assert_eq!(observed.finish, Finish::RoundCap);
    assert_eq!(observed.touched, 1);
    assert_eq!(observed.sleeps.iter().sum::<Duration>(), planned_pause_sum(FOUR_ROUNDS));
    assert!(observed.sleeps.iter().all(|step| *step <= PERIOD));
    let text = text_of(&buffer);
    assert_eq!(text.matches("store unreached, heartbeat paused").count(), 1, "{text}");
    assert!(!text.contains(PG_PASSWORD) || !text.contains("password"), "{text}");
    assert!(!text.contains("127.0.0.1"), "{text}");
    Ok(())
}


fn alert_handler() -> Handler {
    Arc::new(|sql| {
        if sql.contains("jsonb_to_recordset") {
            Reply::Rows(vec![vec!["1".to_owned()]])
        } else {
            Reply::Done
        }
    })
}


#[tokio::test(flavor = "multi_thread")]
async fn a_reached_postgres_touches_after_every_round_and_a_stored_outage_clears_the_flag() -> TestResult {
    let dir = tempdir()?;
    let pki = make_pki(SanType::IpAddress(loopback()))?;
    let fake = fake::start(Mode::Tls(pki.server), PG_PASSWORD, alert_handler()).await?;
    let path = dir.path().to_path_buf();
    let port = fake.port;
    let pem = pki.ca_pem.clone();
    let observed = tokio::task::spawn_blocking(move || -> Result<Observed, String> {
        let mut base = plan(FAILING_TCP, port, &send_ok);
        base.ca_pem = &pem;
        rounds(&path, &base, FOUR_ROUNDS).map_err(|failure| failure.to_string())
    })
    .await??;
    assert_eq!(observed.touched, FOUR_ROUNDS);
    assert_eq!(observed.sleeps.iter().sum::<Duration>(), planned_pause_sum(FOUR_ROUNDS));
    Ok(())
}


fn run_prepared(found: &Layout, plan: &Plan, count: usize) -> Result<Observed, Box<dyn std::error::Error>> {
    let settings = load_service(&found.settings)?;
    let log = Arc::new(core_audit::log::open_file_log(&found.audit)?);
    let engine = open_live(&found.settings, settings, boxed_reload_audit(&log))?;
    let scope = tenant_scope("acme")?;
    let mut runner = new_runner(&scope, "paris")?;
    let pg = load_pg_settings(&found.pg)?;
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    let session = Mutex::new(None);
    let heartbeat = Mutex::new(Heartbeat {
        path: Some(found.heartbeat.clone()),
        state: HeartbeatState::default(),
        verdict: plan.verdict,
        last_touch: Some(Duration::from_secs(plan.last_touch)),
    });
    let record = Mutex::new(round_start());
    let beat = Beat {
        heartbeat: &heartbeat,
        record: &record,
    };
    let store = |alerts: &[alerts::model::Alert]| store_alerts(&runtime, &session, &pg, &scope, alerts, &record);
    let stop = AtomicBool::new(false);
    let clock = AtomicU64::new(plan.start_seconds);
    let touched = AtomicUsize::new(0);
    let sleeps = Mutex::new(Vec::new());
    let sleep = |slice: Duration| {
        clock.fetch_add(1, Ordering::SeqCst);
        sleeps.lock().unwrap_or_else(PoisonError::into_inner).push(slice);
        take_touch(&found.heartbeat, &touched);
    };
    let fake = Doubles {
        advance_per_connect: plan.advance,
        watched: found.heartbeat.clone(),
        ..doubles(plan.connect_down)
    };
    let sent = AtomicUsize::new(0);
    let counting = |limits: &MetricsSettings, elapsed: &Clock, batches: &[Batch]| {
        sent.fetch_add(1, Ordering::SeqCst);
        (plan.send)(limits, elapsed, batches)
    };
    let finish = with_tools(&fake, &clock, &counting, |tools| {
        let control = RunControl {
            rounds: count,
            stop: &stop,
            sleep: &sleep,
        };
        let samples = plan.samples.then_some(found.clickhouse.as_path());
        serve_beating(&mut runner, &engine, &scope, (&store, &no_inventory), (tools, &control), (samples, &beat))
    });
    let connects = fake.seen_at_connect.lock().map_err(|_poisoned| "poisoned")?.clone();
    let slept = sleeps.lock().map_err(|_poisoned| "poisoned")?.clone();
    let observed = Observed {
        finish,
        touched: touched.load(Ordering::SeqCst),
        sleeps: slept,
        sent: sent.load(Ordering::SeqCst),
        connects,
    };
    Ok(observed)
}


fn sampled(checks: &str, send: &SendBatches) -> Result<Observed, Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let mut base = plan(checks, CLOSED_PORT, send);
    base.samples = true;
    base.connect_down = false;
    rounds(dir.path(), &base, FOUR_ROUNDS)
}


#[test]
fn an_accepted_batch_keeps_the_heartbeat_and_a_refused_request_or_sender_stops_it() -> TestResult {
    assert_eq!(sampled(TWO_TCP, &send_ok)?.touched, FOUR_ROUNDS);
    assert_eq!(sampled(TWO_TCP, &send_refused)?.touched, 0);
    assert_eq!(sampled(TWO_TCP, &send_without_sender)?.touched, 0);
    Ok(())
}


#[test]
fn a_refused_clickhouse_settings_file_stops_the_heartbeat_without_any_send() -> TestResult {
    let dir = tempdir()?;
    let found = layout(dir.path(), CLOSED_PORT, TWO_TCP)?;
    fs::write(&found.clickhouse, "url: nothing\n")?;
    let mut base = plan(TWO_TCP, CLOSED_PORT, &send_ok);
    base.samples = true;
    base.connect_down = false;
    let observed = run_prepared_with(&found, &base)?;
    assert_eq!(observed.touched, 0);
    assert_eq!(observed.sent, 0);
    Ok(())
}


fn run_prepared_with(found: &Layout, plan: &Plan) -> Result<Observed, Box<dyn std::error::Error>> {
    write_service(found, plan.samples, false)?;
    run_prepared(found, plan, FOUR_ROUNDS)
}


#[test]
fn rounds_with_no_probe_make_no_clickhouse_call_and_keep_the_heartbeat() -> TestResult {
    let observed = sampled(SLOW_TCP, &send_ok)?;
    assert_eq!(observed.sent, 1);
    assert_eq!(observed.touched, FOUR_ROUNDS);
    let refused = sampled(SLOW_TCP, &send_refused)?;
    assert_eq!(refused.sent, 1);
    assert_eq!(refused.touched, 0);
    Ok(())
}


#[test]
fn a_probe_touches_between_probes_when_a_period_passed_and_only_while_reached() -> TestResult {
    let dir = tempdir()?;
    let mut base = plan(TWO_TCP, CLOSED_PORT, &send_ok);
    base.connect_down = false;
    base.advance = HUNDRED_SECONDS;
    base.start_seconds = HUNDRED_SECONDS;
    base.last_touch = HUNDRED_SECONDS;
    let observed = rounds(dir.path(), &base, 1)?;
    assert_eq!(observed.connects, vec![false, true]);
    let other = tempdir()?;
    let mut held = plan(TWO_TCP, CLOSED_PORT, &send_ok);
    held.connect_down = false;
    held.advance = HUNDRED_SECONDS;
    held.start_seconds = HUNDRED_SECONDS;
    held.last_touch = HUNDRED_SECONDS;
    held.verdict = VerdictState {
        verdict: unreached_only(StoreName::Pg),
        changes: 1,
    };
    let unreached = rounds(other.path(), &held, 1)?;
    assert_eq!(unreached.connects, vec![false, false]);
    Ok(())
}


#[test]
fn an_unreached_round_waits_the_planned_pause_in_slices_below_the_period() -> TestResult {
    let dir = tempdir()?;
    let observed = rounds(dir.path(), &plan(FAILING_TCP, CLOSED_PORT, &send_ok), FOUR_ROUNDS)?;
    assert_eq!(observed.sleeps.iter().sum::<Duration>(), planned_pause_sum(FOUR_ROUNDS));
    Ok(())
}


struct Served {
    touched: usize,
    result: Result<Finish, String>,
    file_seen: bool,
    handshakes_chain: bool,
}


fn serve_site(found: &Layout, rounds_count: usize, chain: Vec<Vec<u8>>, stale_before: bool) -> Result<Served, Box<dyn std::error::Error>> {
    if stale_before {
        write_private(&found.heartbeat, "")?;
    }
    let stop = AtomicBool::new(false);
    let clock = AtomicU64::new(TEN_SECONDS);
    let touched = AtomicUsize::new(0);
    let sleep = |_slice: Duration| {
        clock.fetch_add(1, Ordering::SeqCst);
        take_touch(&found.heartbeat, &touched);
    };
    let fake = Doubles {
        chain,
        watched: found.heartbeat.clone(),
        clear_on_probe: true,
        ..doubles(true)
    };
    let result = with_tools(&fake, &clock, &send_ok, |tools| {
        let control = RunControl {
            rounds: rounds_count,
            stop: &stop,
            sleep: &sleep,
        };
        start_with(load_service, &found.settings, &control, tools).map_err(|failure| failure.to_string())
    });
    Ok(Served {
        touched: touched.load(Ordering::SeqCst),
        result,
        file_seen: found.heartbeat.exists(),
        handshakes_chain: !fake.chain.is_empty(),
    })
}


#[tokio::test(flavor = "multi_thread")]
async fn the_service_entry_point_touches_the_heartbeat_file_it_was_given() -> TestResult {
    let dir = tempdir()?;
    let pki = make_pki(SanType::IpAddress(loopback()))?;
    let fake = fake::start(Mode::Tls(pki.server), PG_PASSWORD, alert_handler()).await?;
    let found = layout(dir.path(), fake.port, FAILING_TCP)?;
    fs::write(&found.pg_ca, &pki.ca_pem)?;
    write_service(&found, false, true)?;
    let served =
        tokio::task::spawn_blocking(move || serve_site(&found, FOUR_ROUNDS, Vec::new(), false).map_err(|failure| failure.to_string())).await??;
    assert_eq!(served.result, Ok(Finish::RoundCap));
    assert_eq!(served.touched, FOUR_ROUNDS);
    assert!(!served.handshakes_chain);
    assert!(!served.file_seen);
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn the_service_entry_point_without_a_path_writes_no_file() -> TestResult {
    let dir = tempdir()?;
    let pki = make_pki(SanType::IpAddress(loopback()))?;
    let fake = fake::start(Mode::Tls(pki.server), PG_PASSWORD, alert_handler()).await?;
    let found = layout(dir.path(), fake.port, FAILING_TCP)?;
    fs::write(&found.pg_ca, &pki.ca_pem)?;
    write_service(&found, false, false)?;
    let served =
        tokio::task::spawn_blocking(move || serve_site(&found, FOUR_ROUNDS, Vec::new(), false).map_err(|failure| failure.to_string())).await??;
    assert_eq!(served.touched, 0);
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_failing_migration_writes_no_heartbeat_and_removes_a_stale_file() -> TestResult {
    let dir = tempdir()?;
    let pki = make_pki(SanType::IpAddress(loopback()))?;
    let failing: Handler = Arc::new(|sql| {
        if sql.contains("CREATE TABLE IF NOT EXISTS public.schema_migrations") {
            Reply::Error("XX000")
        } else {
            Reply::Done
        }
    });
    let fake = fake::start(Mode::Tls(pki.server), PG_PASSWORD, failing).await?;
    let found = layout(dir.path(), fake.port, FAILING_TCP)?;
    fs::write(&found.pg_ca, &pki.ca_pem)?;
    write_service(&found, false, true)?;
    let served =
        tokio::task::spawn_blocking(move || serve_site(&found, FOUR_ROUNDS, Vec::new(), true).map_err(|failure| failure.to_string())).await??;
    assert!(served.result.is_err());
    assert_eq!(served.touched, 0);
    assert!(!served.file_seen);
    Ok(())
}


#[test]
fn an_unreachable_postgres_at_start_writes_no_heartbeat() -> TestResult {
    let dir = tempdir()?;
    let found = layout(dir.path(), CLOSED_PORT, FAILING_TCP)?;
    write_service(&found, false, true)?;
    let served = serve_site(&found, FOUR_ROUNDS, Vec::new(), true)?;
    assert!(served.result.is_err());
    assert_eq!(served.touched, 0);
    assert!(!served.file_seen);
    Ok(())
}


#[test]
fn a_heartbeat_path_that_is_a_secret_stops_the_start_before_serving() -> TestResult {
    let dir = tempdir()?;
    let found = layout(dir.path(), CLOSED_PORT, FAILING_TCP)?;
    fs::write(
        &found.settings,
        format!("{}heartbeat_file: {}\n", service_text(&found, false, false), found.pg_pass.display()),
    )?;
    let served = serve_site(&found, 1, Vec::new(), false)?;
    let reason = served.result.err().ok_or("started")?;
    assert!(reason.contains("heartbeat_file"), "{reason}");
    assert_eq!(fs::read_to_string(&found.pg_pass)?, PG_PASSWORD);
    Ok(())
}


fn inventory_handler(failing: bool) -> Handler {
    Arc::new(move |sql| {
        if sql.contains("cert_inventory_room($1)") {
            if failing {
                Reply::Error("insert refused")
            } else {
                Reply::Rows(vec![["1", "0", "0"].map(str::to_owned).to_vec()])
            }
        } else if sql.contains("jsonb_to_recordset") {
            Reply::Rows(vec![vec!["1".to_owned()]])
        } else {
            Reply::Done
        }
    })
}


const TLS_AND_DOWN: &str = "scope: [127.0.0.0/8]\nchecks:\n  - name: web\n    kind: tls\n    target: 127.0.0.1\n    interval_seconds: 10\n    locations: [paris]\n  - name: down\n    kind: tcp\n    target: 127.0.0.1:80\n    interval_seconds: 3600\n    consecutive_failures: 1\n    locations: [paris]\n";


async fn tls_site(checks: &str, failing: bool, rounds_count: usize) -> Result<Served, Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let pki = make_pki(SanType::IpAddress(loopback()))?;
    let fake = fake::start(Mode::Tls(pki.server), PG_PASSWORD, inventory_handler(failing)).await?;
    let found = layout(dir.path(), fake.port, checks)?;
    fs::write(&found.pg_ca, &pki.ca_pem)?;
    write_service(&found, false, true)?;
    let leaf = chain::chain_of("web.example", &[])?;
    let served = tokio::task::spawn_blocking(move || serve_site(&found, rounds_count, leaf, false).map_err(|failure| failure.to_string())).await??;
    Ok(served)
}


#[tokio::test(flavor = "multi_thread")]
async fn a_leaf_insert_error_after_an_ok_statement_of_the_round_reads_reached() -> TestResult {
    let after_alert = tls_site(TLS_AND_DOWN, true, 1).await?;
    assert_eq!(after_alert.result, Ok(Finish::RoundCap));
    assert_eq!(after_alert.touched, 1);
    let accepted = tls_site(ONE_TLS, false, FOUR_ROUNDS).await?;
    assert_eq!(accepted.touched, FOUR_ROUNDS);
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_leaf_insert_error_with_no_ok_statement_reads_unreached_and_clears_with_an_ok_one() -> TestResult {
    let alone = tls_site(ONE_TLS, true, FOUR_ROUNDS).await?;
    assert_eq!(alone.result, Ok(Finish::RoundCap));
    assert_eq!(alone.touched, 0);
    let later = tls_site(TLS_AND_DOWN, true, TWO_ROUNDS).await?;
    assert_eq!(later.touched, 1);
    Ok(())
}


#[test]
fn the_heartbeat_file_is_a_service_setting_and_a_change_of_it_is_start_only() -> TestResult {
    let dir = tempdir()?;
    let found = layout(dir.path(), CLOSED_PORT, SLOW_TCP)?;
    write_service(&found, false, true)?;
    assert_eq!(load_service(&found.settings)?.heartbeat_file, Some(found.heartbeat.clone()));
    write_service(&found, false, false)?;
    assert_eq!(load_service(&found.settings)?.heartbeat_file, None);
    Ok(())
}


fn bare_checks(ca_file: &str) -> CheckFile {
    CheckFile {
        scope: Vec::new(),
        ca_file: Some(ca_file.to_owned()),
        checks: Vec::new(),
    }
}


#[test]
fn a_dotdot_in_a_guarded_path_is_applied_and_a_root_directory_guards_everything() -> TestResult {
    let dir = tempdir()?;
    let found = layout(dir.path(), CLOSED_PORT, SLOW_TCP)?;
    let spelled = format!("{}/beat/../checksca/checks-ca.pem", found.root.display());
    let below = found.root.join("checksca").join("heartbeat");
    let refusal = refusal_of(&found, &below, &bare_checks(&spelled));
    assert!(refusal.as_deref().is_some_and(|text| text.contains(INSIDE)), "{refusal:?}");
    let rooted = refusal_of(&found, &below, &bare_checks("/"));
    assert!(rooted.as_deref().is_some_and(|text| text.contains(INSIDE)), "{rooted:?}");
    Ok(())
}


#[test]
fn a_path_that_cannot_be_made_absolute_refuses_the_heartbeat() -> TestResult {
    let dir = tempdir()?;
    let found = layout(dir.path(), CLOSED_PORT, SLOW_TCP)?;
    let clear = found.root.join("beat").join("heartbeat");
    let empty_secret = refusal_of(&found, &clear, &bare_checks(""));
    assert!(
        empty_secret.as_deref().is_some_and(|text| text.contains("cannot be made absolute")),
        "{empty_secret:?}"
    );
    let empty_audit = ServiceSettings {
        audit_file: PathBuf::new(),
        ..settings_with(&found, &clear)
    };
    let refusal = check_heartbeat(&empty_audit, &found.settings, &bare_checks("/etc/x"))
        .err()
        .ok_or("accepted")?
        .to_string();
    assert!(refusal.contains("cannot be made absolute"), "{refusal}");
    let checks = load_checks(&found.checks)?;
    let no_settings = check_heartbeat(&settings_with(&found, &clear), Path::new(""), &checks)
        .err()
        .ok_or("accepted")?
        .to_string();
    assert!(no_settings.contains("cannot be made absolute"), "{no_settings}");
    let unprepared = prepare_heartbeat(&settings_with(&found, &clear), Path::new(""), &checks);
    assert!(unprepared.is_err());
    Ok(())
}
