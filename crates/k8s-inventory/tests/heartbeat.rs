#![cfg(unix)]

#[path = "common/types.rs"]
mod types;


use core_audit::log::open_file_log;
use core_config::reload::{reload, ReloadEngine, ReloadOutcome};
use core_pg::error::PgError;
use core_pg::settings::load_settings as load_pg;
use k8s_inventory::cmdb_sync::SyncReport;
use k8s_inventory::error::{FetchError, SyncError};
use k8s_inventory::heartbeat::{
    adopt_health, conclude_round, health_of, pause_beating, pause_seconds, remove_stale_heartbeat, touch_heartbeat, validate_heartbeat, Health,
    Heartbeat, MAX_PAUSE_STEPS, NOT_READ_YET,
};
use k8s_inventory::round::RoundFault;
use k8s_inventory::serve::{boxed_reload_audit, serve, serving_with, Stop};
use k8s_inventory::service::{load_service_settings, open_service_settings_from, LiveSettings, MAX_INTERVAL_SECONDS};
use k8s_inventory::settings::load_settings;
use k8s_inventory::signals::Reloaders;
use k8s_inventory::types::{InterruptWait, RoundFn};
use std::fs;
use std::future::{pending, ready, Future};
use std::io::Write;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::time::Duration;
use tempfile::{tempdir, TempDir};
use tracing::Dispatch;
use types::TestResult;


const OWNER_ONLY: u32 = 0o600;


const PRIVATE_DIR: u32 = 0o700;


const SERVER_ERROR: u16 = 500;


const FORBIDDEN: u16 = 403;


const THREE_CHANGES: usize = 3;


const TWO_PAUSES: usize = 2;


const MARKER: &str = "TOKEN-MARKER-9f3c71";


const LONG_INTERVAL: u64 = 3_600;


const RETRY_CAP: u64 = 300;


const TWO_PERIODS: u64 = 120;


/// Half a heartbeat period, to make a pause that is not a whole number of periods.
const HALF_PERIOD: u64 = 30;


const SHARED: &str = "heartbeat file is the same file as another file of the service";


const OTHER_FILE: &str = "must differ from the settings, pg_settings and audit_file paths";


const OK_ROUND: RoundFn = |_pg, _live| Box::pin(ready(Ok(SyncReport::default())));


const FETCH_ROUND: RoundFn = |_pg, _live| Box::pin(ready(Err(RoundFault::Fetch(FetchError::Status { status: SERVER_ERROR }))));


const READ_ONLY_ROUND: RoundFn = |_pg, _live| {
    Box::pin(ready(Err(RoundFault::Fetch(FetchError::WritableCredential {
        verb: "create".to_owned(),
        group: String::new(),
        resource: "pods".to_owned(),
    }))))
};


const PG_ROUND: RoundFn = |_pg, _live| Box::pin(ready(Err(RoundFault::Pg(PgError::NotRegular { file: "x".to_owned() }))));


const SYNC_ROUND: RoundFn = |_pg, _live| Box::pin(ready(Err(RoundFault::Sync(SyncError::BadIdentity))));


static ANCHOR: LazyLock<Dispatch> = LazyLock::new(|| Dispatch::new(tracing_subscriber::fmt().with_writer(std::io::sink).finish()));


struct Capture(Arc<Mutex<Vec<u8>>>);


impl Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}


struct Layout {
    root: TempDir,
    service: PathBuf,
    fetch: PathBuf,
    pg: PathBuf,
    audit: PathBuf,
    ca: PathBuf,
    token: PathBuf,
    beat: PathBuf,
}


fn sleeping(duration: Duration) -> Pin<Box<dyn Future<Output = ()>>> {
    Box::pin(tokio::time::sleep(duration))
}


fn at_once(_duration: Duration) -> Pin<Box<dyn Future<Output = ()>>> {
    Box::pin(ready(()))
}


fn layout() -> Result<Layout, Box<dyn std::error::Error>> {
    LazyLock::force(&ANCHOR);
    let root = tempdir()?;
    let base = root.path().to_path_buf();
    ["svc", "fetch", "pg", "audit", "ca", "tok", "hb"]
        .iter()
        .try_for_each(|name| fs::create_dir(base.join(name)))?;
    fs::set_permissions(base.join("hb"), fs::Permissions::from_mode(PRIVATE_DIR))?;
    let layout = Layout {
        service: base.join("svc/service.yaml"),
        fetch: base.join("fetch/fetch.yaml"),
        pg: base.join("pg/pg.yaml"),
        audit: base.join("audit/audit.log"),
        ca: base.join("ca/ca.pem"),
        token: base.join("tok/token"),
        beat: base.join("hb/beat"),
        root,
    };
    fs::write(
        &layout.pg,
        "host: 127.0.0.1\nport: 1\ndatabase: d\nuser: u\npassword_file: /p\nca_file: /c\n",
    )?;
    [&layout.ca, &layout.token].iter().try_for_each(|file| fs::write(file, "x"))?;
    Ok(layout)
}


fn write_files(layout: &Layout, beat: Option<&Path>) -> TestResult {
    let line = beat.map_or_else(String::new, |path| format!("heartbeat_file: {}\n", path.display()));
    fs::write(
        &layout.service,
        format!(
            "fetch_settings: {}\npg_settings: {}\naudit_file: {}\ninterval_seconds: 60\n{line}",
            layout.fetch.display(),
            layout.pg.display(),
            layout.audit.display()
        ),
    )?;
    fs::write(
        &layout.fetch,
        format!(
            "api_url: https://127.0.0.1:1\nca_file: {}\ntoken_file: {}\ntenant: a\ncluster: c1\n",
            layout.ca.display(),
            layout.token.display()
        ),
    )?;
    Ok(())
}


fn live_of(layout: &Layout, beat: Option<&Path>) -> Result<LiveSettings, Box<dyn std::error::Error>> {
    write_files(layout, beat)?;
    Ok(LiveSettings {
        service: load_service_settings(&layout.service)?,
        fetch: load_settings(&layout.fetch)?,
    })
}


fn refusal(layout: &Layout, beat: &Path) -> Result<String, Box<dyn std::error::Error>> {
    let live = live_of(layout, Some(beat))?;
    Ok(validate_heartbeat(&live, &layout.service, &layout.fetch)
        .err()
        .ok_or("the heartbeat path was accepted")?
        .to_string())
}


fn beating(path: &Path, health: Health) -> Heartbeat {
    Heartbeat {
        path: Some(path.to_path_buf()),
        state: core_config::heartbeat::HeartbeatState::default(),
        health,
    }
}


fn engine_of(layout: &Layout, live: LiveSettings) -> Result<Arc<ReloadEngine<LiveSettings>>, Box<dyn std::error::Error>> {
    let log = Arc::new(open_file_log(&layout.audit)?);
    Ok(Arc::new(open_service_settings_from(
        &layout.service,
        &layout.fetch,
        live,
        boxed_reload_audit(&log),
    )?))
}


fn serve_once(layout: &Layout, round: RoundFn) -> TestResult {
    let live = live_of(layout, Some(&layout.beat))?;
    let engine = engine_of(layout, live)?;
    let pg = load_pg(&layout.pg)?;
    let runtime = tokio::runtime::Builder::new_current_thread().enable_time().build()?;
    let mut stop: InterruptWait = Box::pin(pending());
    let stopped = runtime.block_on(serve(&engine, &pg, 1, at_once, round, &mut stop, Reloaders::default()))?;
    assert_eq!(stopped, Stop::Capped(1));
    Ok(())
}


#[test]
fn a_heartbeat_path_that_is_one_of_the_protected_files_is_refused_each_alone() -> TestResult {
    let layout = layout()?;
    [&layout.service, &layout.fetch, &layout.pg, &layout.audit]
        .iter()
        .try_for_each(|file| -> TestResult {
            assert!(refusal(&layout, file)?.contains(OTHER_FILE), "{}", file.display());
            Ok(())
        })?;
    assert!(refusal(&layout, &layout.ca)?.contains("must differ from ca_file"));
    assert!(refusal(&layout, &layout.token)?.contains("must differ from token_file"));
    assert!(refusal(&layout, &layout.root.path().join("tok/other"))?.contains("must not be in the directory of token_file"));
    assert!(refusal(&layout, &layout.root.path().join("ca/other"))?.contains("must not be in the directory of ca_file"));
    assert!(refusal(&layout, &layout.root.path().join("tok"))?.contains("directory of token_file"));
    Ok(())
}


#[test]
fn a_configured_path_that_cannot_be_made_absolute_is_a_named_refusal() -> TestResult {
    let layout = layout()?;
    let live = live_of(&layout, Some(&layout.beat))?;
    let mut pg = live.clone();
    pg.service.pg_settings = PathBuf::new();
    let mut audit = live.clone();
    audit.service.audit_file = PathBuf::new();
    let mut ca = live.clone();
    ca.fetch.ca_file = PathBuf::new();
    let mut token = live.clone();
    token.fetch.token_file = PathBuf::new();
    [pg, audit, ca, token].iter().try_for_each(|broken| -> TestResult {
        let refused = validate_heartbeat(broken, &layout.service, &layout.fetch)
            .err()
            .ok_or("an empty path was accepted")?
            .to_string();
        assert!(refused.contains("cannot resolve a configured path"), "{refused}");
        Ok(())
    })
}


#[test]
fn a_relative_dotdot_or_long_heartbeat_path_is_refused_and_a_private_one_accepted() -> TestResult {
    let layout = layout()?;
    assert!(refusal(&layout, Path::new("beat"))?.contains("absolute"));
    assert!(refusal(&layout, &layout.root.path().join("hb/../tok/token"))?.contains(".."));
    assert!(refusal(
        &layout,
        &PathBuf::from(format!("/{}", "a".repeat(core_config::heartbeat::MAX_HEARTBEAT_PATH_BYTES)))
    )?
    .contains("too long"));
    let live = live_of(&layout, Some(&layout.beat))?;
    validate_heartbeat(&live, &layout.service, &layout.fetch)?;
    let none = live_of(&layout, None)?;
    validate_heartbeat(&none, &layout.service, &layout.fetch)?;
    assert!(none.service.heartbeat_file.is_none());
    Ok(())
}


#[tokio::test]
async fn a_heartbeat_on_a_token_symlink_fails_the_start_and_removes_nothing() -> TestResult {
    let layout = layout()?;
    let real = layout.root.path().join("tok/real");
    fs::write(&real, "x")?;
    fs::remove_file(&layout.token)?;
    symlink(&real, &layout.token)?;
    write_files(&layout, Some(&layout.token))?;
    let refused = serving_with(
        load_service_settings,
        &layout.service,
        1,
        at_once,
        Box::pin(pending()),
        k8s_inventory::signals::quiet_reload_signals()?,
    )
    .await
    .err()
    .ok_or("the start was accepted")?;
    assert!(refused.to_string().contains("must differ from token_file"), "{refused}");
    assert!(fs::symlink_metadata(&layout.token)?.file_type().is_symlink());
    assert!(real.exists());
    Ok(())
}


#[test]
fn a_reload_moving_a_credential_onto_the_heartbeat_path_or_changing_it_is_refused() -> TestResult {
    let layout = layout()?;
    let live = live_of(&layout, Some(&layout.beat))?;
    let engine = engine_of(&layout, live)?;
    let moved = fs::read_to_string(&layout.fetch)?.replace(&layout.token.display().to_string(), &layout.beat.display().to_string());
    fs::write(&layout.fetch, moved)?;
    let outcome = reload(&engine);
    assert!(
        matches!(&outcome, ReloadOutcome::Refused { reason } if reason.contains("heartbeat_file") && reason.contains("token_file")),
        "{outcome:?}"
    );
    live_of(&layout, Some(&layout.root.path().join("hb/other")))?;
    let changed = reload(&engine);
    assert!(
        matches!(&changed, ReloadOutcome::Refused { reason } if reason.contains("start-only")),
        "{changed:?}"
    );
    Ok(())
}


#[test]
fn a_heartbeat_hard_linked_to_each_protected_file_alone_is_refused_and_the_file_kept() -> TestResult {
    let layout = layout()?;
    let live = live_of(&layout, Some(&layout.beat))?;
    [&layout.service, &layout.fetch, &layout.pg, &layout.audit, &layout.ca, &layout.token]
        .iter()
        .try_for_each(|file| -> TestResult {
            fs::write(file, "")?;
            fs::set_permissions(file, fs::Permissions::from_mode(OWNER_ONLY))?;
            fs::hard_link(file, &layout.beat)?;
            let refused = remove_stale_heartbeat(&live, &layout.service, &layout.fetch)
                .err()
                .ok_or("the link was removed")?
                .to_string();
            assert_eq!(refused, SHARED, "{}", file.display());
            assert!(layout.beat.exists());
            fs::remove_file(&layout.beat)?;
            Ok(())
        })
}


#[test]
fn a_stale_file_is_removed_and_no_path_removes_nothing() -> TestResult {
    let layout = layout()?;
    let live = live_of(&layout, Some(&layout.beat))?;
    fs::write(&layout.beat, "")?;
    fs::set_permissions(&layout.beat, fs::Permissions::from_mode(OWNER_ONLY))?;
    remove_stale_heartbeat(&live, &layout.service, &layout.fetch)?;
    assert!(!layout.beat.exists());
    remove_stale_heartbeat(&live, &layout.service, &layout.fetch)?;
    let none = live_of(&layout, None)?;
    remove_stale_heartbeat(&none, &layout.service, &layout.fetch)?;
    Ok(())
}


#[test]
fn an_ok_round_touches_and_each_failing_class_does_not() -> TestResult {
    let layout = layout()?;
    serve_once(&layout, OK_ROUND)?;
    assert!(layout.beat.exists());
    fs::remove_file(&layout.beat)?;
    [FETCH_ROUND, READ_ONLY_ROUND, PG_ROUND, SYNC_ROUND]
        .into_iter()
        .try_for_each(|round| -> TestResult {
            serve_once(&layout, round)?;
            assert!(!layout.beat.exists());
            Ok(())
        })
}


#[test]
fn a_round_is_unhealthy_exactly_when_it_failed_with_its_class() -> TestResult {
    assert_eq!(health_of(&Ok(SyncReport::default())), Health::Healthy);
    assert_eq!(
        health_of(&Err(RoundFault::Fetch(FetchError::Status { status: SERVER_ERROR }))),
        Health::Unhealthy("fetch")
    );
    assert_eq!(
        health_of(&Err(RoundFault::Pg(PgError::NotRegular { file: "x".to_owned() }))),
        Health::Unhealthy("cmdb_store")
    );
    assert_eq!(health_of(&Err(RoundFault::Sync(SyncError::BadIdentity))), Health::Unhealthy("cmdb_sync"));
    Ok(())
}


#[tokio::test]
async fn an_ok_round_then_a_refused_fetch_touches_nothing_during_the_next_pause() -> TestResult {
    let layout = layout()?;
    let mut heartbeat = beating(&layout.beat, Health::Unhealthy(NOT_READ_YET));
    conclude_round(&mut heartbeat, &Ok(SyncReport::default()));
    assert!(layout.beat.exists());
    fs::remove_file(&layout.beat)?;
    conclude_round(&mut heartbeat, &Err(RoundFault::Fetch(FetchError::Status { status: FORBIDDEN })));
    let mut open: InterruptWait = Box::pin(pending());
    assert!(!pause_beating(at_once, &mut open, LONG_INTERVAL, &mut heartbeat).await?);
    assert!(!layout.beat.exists());
    touch_heartbeat(&mut heartbeat);
    assert!(!layout.beat.exists());
    Ok(())
}


#[tokio::test]
async fn a_healthy_pause_touches_each_period_and_an_interrupt_ends_it() -> TestResult {
    let layout = layout()?;
    let mut heartbeat = beating(&layout.beat, Health::Healthy);
    let mut stop: InterruptWait = Box::pin(ready(Ok(())));
    assert!(pause_beating(at_once, &mut stop, TWO_PERIODS, &mut heartbeat).await?);
    assert!(!layout.beat.exists());
    let mut open: InterruptWait = Box::pin(pending());
    assert!(!pause_beating(at_once, &mut open, 0, &mut heartbeat).await?);
    assert!(!layout.beat.exists());
    assert!(!pause_beating(at_once, &mut open, TWO_PERIODS, &mut heartbeat).await?);
    assert!(layout.beat.exists());
    let mut broken: InterruptWait = Box::pin(ready(Err(std::io::Error::other("no signal"))));
    assert!(pause_beating(at_once, &mut broken, TWO_PERIODS, &mut heartbeat).await.is_err());
    let mut longest = beating(&layout.root.path().join("missing/beat"), Health::Healthy);
    assert!(!pause_beating(at_once, &mut open, MAX_INTERVAL_SECONDS, &mut longest).await?);
    assert_eq!(longest.state.failures, MAX_PAUSE_STEPS);
    Ok(())
}


#[test]
fn the_retry_after_an_unhealthy_round_is_capped_and_a_healthy_one_waits_the_interval() -> TestResult {
    assert_eq!(pause_seconds(Health::Healthy, LONG_INTERVAL), LONG_INTERVAL);
    assert_eq!(pause_seconds(Health::Unhealthy("fetch"), LONG_INTERVAL), RETRY_CAP);
    assert_eq!(pause_seconds(Health::Unhealthy("fetch"), RETRY_CAP - 1), RETRY_CAP - 1);
    Ok(())
}


#[test]
fn one_line_per_change_of_health_or_class_and_no_secret_in_it() -> TestResult {
    LazyLock::force(&ANCHOR);
    let layout = layout()?;
    let buffer = Arc::new(Mutex::new(Vec::new()));
    let writer = buffer.clone();
    let guard = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || Capture(writer.clone()))
            .finish(),
    );
    let mut heartbeat = beating(&layout.beat, Health::Unhealthy(NOT_READ_YET));
    let leaking = || {
        Err(RoundFault::Fetch(FetchError::WritableCredential {
            verb: MARKER.to_owned(),
            group: MARKER.to_owned(),
            resource: MARKER.to_owned(),
        }))
    };
    conclude_round(&mut heartbeat, &leaking());
    conclude_round(&mut heartbeat, &leaking());
    conclude_round(&mut heartbeat, &Err(RoundFault::Pg(PgError::NotRegular { file: MARKER.to_owned() })));
    conclude_round(&mut heartbeat, &Ok(SyncReport::default()));
    conclude_round(&mut heartbeat, &Ok(SyncReport::default()));
    adopt_health(&mut heartbeat, Health::Healthy);
    drop(guard);
    let text = String::from_utf8(buffer.lock().unwrap_or_else(PoisonError::into_inner).clone())?;
    assert_eq!(text.lines().count(), THREE_CHANGES, "{text}");
    assert_eq!(text.matches("touching paused").count(), TWO_PAUSES, "{text}");
    assert_eq!(text.matches("touching resumed").count(), 1, "{text}");
    assert!(!text.contains(MARKER), "{text}");
    Ok(())
}


#[test]
fn the_service_starts_unhealthy_so_the_first_ok_round_is_a_logged_change() -> TestResult {
    LazyLock::force(&ANCHOR);
    let layout = layout()?;
    let buffer = Arc::new(Mutex::new(Vec::new()));
    let writer = buffer.clone();
    let guard = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || Capture(writer.clone()))
            .finish(),
    );
    serve_once(&layout, OK_ROUND)?;
    drop(guard);
    let text = String::from_utf8(buffer.lock().unwrap_or_else(PoisonError::into_inner).clone())?;
    assert_eq!(text.matches("touching resumed").count(), 1, "{text}");
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn each_pause_waits_its_whole_length_in_steps_of_at_most_one_period() -> TestResult {
    let layout = layout()?;
    let mut open: InterruptWait = Box::pin(pending());
    let unhealthy = Health::Unhealthy("fetch");
    let cases = [
        (Health::Healthy, LONG_INTERVAL + HALF_PERIOD),
        (Health::Healthy, TWO_PERIODS - HALF_PERIOD),
        (Health::Healthy, TWO_PERIODS + 1),
        (unhealthy, TWO_PERIODS + 1),
        (unhealthy, LONG_INTERVAL),
        (unhealthy, RETRY_CAP - 1),
    ];
    for (health, interval) in cases {
        let mut heartbeat = beating(&layout.beat, health);
        let seconds = pause_seconds(health, interval);
        let started = tokio::time::Instant::now();
        assert!(!pause_beating(sleeping, &mut open, seconds, &mut heartbeat).await?);
        assert_eq!(started.elapsed(), Duration::from_secs(seconds), "{health:?} {interval}");
    }
    Ok(())
}


#[test]
fn a_dotdot_in_the_token_or_ca_path_is_refused() -> TestResult {
    let layout = layout()?;
    let live = live_of(&layout, Some(&layout.beat))?;
    let mut ca = live.clone();
    ca.fetch.ca_file = layout.root.path().join("tok/../ca");
    let mut token = live.clone();
    token.fetch.token_file = layout.root.path().join("tok/../token");
    [(ca, "ca_file"), (token, "token_file")]
        .iter()
        .try_for_each(|(broken, name)| -> TestResult {
            let refused = validate_heartbeat(broken, &layout.service, &layout.fetch)
                .err()
                .ok_or("a dotdot path was accepted")?
                .to_string();
            assert!(refused.contains(name) && refused.contains(".."), "{refused}");
            Ok(())
        })
}
