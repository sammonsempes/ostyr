use crate::harness::{state_with, TENANT};
use crate::types::TestResult;
use core_config::heartbeat::{HeartbeatError, HEARTBEAT_PERIOD_SECONDS, UNREACHED_RETRY_SECONDS};
use core_pg::scope::tenant_scope;
use metric_alerts::fetch::SeriesData;
use status_page::app::{run_app_with, start_publisher_beating, AppFile};
use status_page::error::{StateFault, StatusPageError, StoreError};
use status_page::heartbeat::{
    adopt_round, check_heartbeat_file, lexical, new_heartbeat, pause_beating, pause_seconds, pause_steps, prepare_heartbeat, protected_of,
    round_class, touch_if_healthy, Protected, RoundHealth, CLASS_INCIDENT_READ, CLASS_RENDER, CLASS_STATES_READ, NOT_READ_YET,
};
use status_page::model::{ComponentConfig, IncidentInput, PageConfig, PageSettings, RuleConfig, StateFetcher};
use status_page::publish::{publisher_beating, tick_with};
use status_page::store_model::PublishedRead;
use status_page::types::{IncidentReadFn, StateConnectFn};
use std::fs;
use std::io;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::time::{timeout, Instant};
use tracing::dispatcher::{set_default, Dispatch};


const OWNER_ONLY: u32 = 0o600;


const PRIVATE_DIRECTORY: u32 = 0o700;


const PAUSED_LINES: usize = 2;


const LAST_STEP: u64 = 30;


const DOWN_AFTER: u32 = 2;


const WINDOW_SECONDS: u32 = 300;


const UP_VALUE: f64 = 1.0;


const PROTECTED_FILES: usize = 10;


const PROTECTED_DIRECTORIES: usize = 5;


const NOW_SECONDS: u64 = 1_792_976_400;


const MILLIS: u64 = 1000;


const LONG_INTERVAL: u64 = 3600;


const THREE_ROUNDS: u64 = 3;


const TWO_ROUNDS: u64 = 2;


const LONG_PAUSE: u64 = 150;


const HANG_GUARD: Duration = Duration::from_secs(6000);


const PG_YAML: &str = "host: 127.0.0.1\nport: 5432\ndatabase: ostyr\nuser: ostyr\n";


static ANCHOR: LazyLock<Dispatch> = LazyLock::new(|| Dispatch::new(tracing_subscriber::fmt().with_writer(io::sink).finish()));


#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);


impl io::Write for Captured {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().map_err(|_poisoned| io::Error::other("poisoned"))?.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


fn capture() -> (Captured, tracing::subscriber::DefaultGuard) {
    LazyLock::force(&ANCHOR);
    let captured = Captured::default();
    let writer = captured.clone();
    let guard = set_default(&Dispatch::new(
        tracing_subscriber::fmt().with_writer(move || writer.clone()).with_ansi(false).finish(),
    ));
    (captured, guard)
}


fn logged(captured: &Captured) -> Result<String, Box<dyn std::error::Error>> {
    let bytes = captured.0.lock().map_err(|_poisoned| "poisoned")?.clone();
    Ok(String::from_utf8(bytes)?)
}


fn private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    fs::write(path, bytes)?;
    fs::set_permissions(path, fs::Permissions::from_mode(OWNER_ONLY))
}


fn present(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok()
}


struct Layout {
    _root: tempfile::TempDir,
    file: AppFile,
    run: PathBuf,
    secrets: PathBuf,
    conf: PathBuf,
}


fn layout() -> Result<Layout, Box<dyn std::error::Error>> {
    let root = tempfile::tempdir()?;
    let (conf, secrets, run) = (root.path().join("conf"), root.path().join("secrets"), root.path().join("run"));
    [&conf, &secrets, &run].into_iter().try_for_each(fs::create_dir)?;
    fs::set_permissions(&run, fs::Permissions::from_mode(PRIVATE_DIRECTORY))?;
    private(&secrets.join("pg.pass"), b"p\n")?;
    private(&secrets.join("pg-ca.pem"), b"ca\n")?;
    private(&secrets.join("ch.pass"), b"c\n")?;
    private(&secrets.join("ch-ca.pem"), b"ca\n")?;
    fs::write(
        conf.join("pg.yaml"),
        format!(
            "{PG_YAML}password_file: {}\nca_file: {}\n",
            secrets.join("pg.pass").display(),
            secrets.join("pg-ca.pem").display()
        ),
    )?;
    fs::write(
        conf.join("fetch.yaml"),
        format!(
            "url: http://127.0.0.1:8123\nuser: ostyr\npassword_file: {}\nca_file: {}\n",
            secrets.join("ch.pass").display(),
            secrets.join("ch-ca.pem").display()
        ),
    )?;
    fs::write(conf.join("page.yaml"), "x: 1\n")?;
    fs::write(conf.join("settings.yaml"), "burst: 30\n")?;
    fs::write(conf.join("server.yaml"), "x: 1\n")?;
    let file = AppFile {
        page_file: conf.join("page.yaml"),
        settings_file: conf.join("settings.yaml"),
        audit_file: conf.join("audit.log"),
        pg_file: Some(conf.join("pg.yaml")),
        checks_fetch: Some(conf.join("fetch.yaml")),
        listen_address: None,
        heartbeat_file: Some(run.join("beat")),
        server_file: Some(conf.join("server.yaml")),
    };
    Ok(Layout {
        _root: root,
        file,
        run,
        secrets,
        conf,
    })
}


fn refusal(result: Result<Option<PathBuf>, StatusPageError>) -> Option<String> {
    result.err().map(|error| error.to_string())
}


#[test]
fn the_initial_state_is_unhealthy_and_nothing_is_touched() -> TestResult {
    let rig = layout()?;
    let beat = rig.run.join("beat");
    let mut heartbeat = new_heartbeat(Some(beat.clone()));
    assert_eq!(heartbeat.class, Some(NOT_READ_YET));
    touch_if_healthy(&mut heartbeat);
    assert!(!present(&beat));
    adopt_round(&mut heartbeat, None);
    touch_if_healthy(&mut heartbeat);
    assert!(present(&beat));
    assert_eq!(heartbeat.state.failures, 0);
    Ok(())
}


#[test]
fn a_heartbeat_without_a_path_touches_nothing_and_a_failed_touch_is_counted() -> TestResult {
    let mut none = new_heartbeat(None);
    adopt_round(&mut none, None);
    touch_if_healthy(&mut none);
    assert_eq!(none.state.failures, 0);
    let rig = layout()?;
    let mut failing = new_heartbeat(Some(rig.run.join("missing").join("beat")));
    adopt_round(&mut failing, None);
    touch_if_healthy(&mut failing);
    assert_eq!(failing.state.failures, 1);
    Ok(())
}


#[test]
fn the_first_failing_part_names_the_class() -> TestResult {
    let healthy = RoundHealth {
        fetched: true,
        states: true,
        published: true,
    };
    assert_eq!(round_class(healthy), None);
    assert_eq!(round_class(RoundHealth { fetched: false, ..healthy }), Some(CLASS_INCIDENT_READ));
    assert_eq!(round_class(RoundHealth { states: false, ..healthy }), Some(CLASS_STATES_READ));
    assert_eq!(round_class(RoundHealth { published: false, ..healthy }), Some(CLASS_RENDER));
    assert_eq!(
        round_class(RoundHealth {
            fetched: false,
            states: false,
            published: false
        }),
        Some(CLASS_INCIDENT_READ)
    );
    Ok(())
}


#[test]
fn a_change_of_health_or_class_is_logged_once_with_a_fixed_label() -> TestResult {
    let (captured, _guard) = capture();
    let mut heartbeat = new_heartbeat(None);
    [Some(CLASS_STATES_READ), Some(CLASS_STATES_READ), Some(CLASS_RENDER), None, None]
        .into_iter()
        .for_each(|class| adopt_round(&mut heartbeat, class));
    let text = logged(&captured)?;
    assert_eq!(text.matches("heartbeat paused").count(), PAUSED_LINES, "{text}");
    assert_eq!(text.matches("heartbeat resumed").count(), 1, "{text}");
    assert!(text.contains("label=\"states_read\"") || text.contains("label=states_read"), "{text}");
    Ok(())
}


#[test]
fn the_pause_is_cut_into_heartbeat_periods_and_capped_while_unhealthy() -> TestResult {
    assert_eq!(
        pause_steps(LONG_PAUSE).collect::<Vec<_>>(),
        vec![HEARTBEAT_PERIOD_SECONDS, HEARTBEAT_PERIOD_SECONDS, LAST_STEP]
    );
    assert_eq!(pause_steps(0).count(), 0);
    let mut heartbeat = new_heartbeat(None);
    assert_eq!(pause_seconds(&heartbeat, LONG_INTERVAL), UNREACHED_RETRY_SECONDS);
    assert_eq!(pause_seconds(&heartbeat, 1), 1);
    adopt_round(&mut heartbeat, None);
    assert_eq!(pause_seconds(&heartbeat, LONG_INTERVAL), LONG_INTERVAL);
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_healthy_pause_touches_after_each_period_and_an_unhealthy_one_never() -> TestResult {
    let rig = layout()?;
    let beat = rig.run.join("beat");
    let mut healthy = new_heartbeat(Some(beat.clone()));
    adopt_round(&mut healthy, None);
    let cut = timeout(Duration::from_secs(HEARTBEAT_PERIOD_SECONDS + 1), pause_beating(&mut healthy, LONG_PAUSE)).await;
    assert!(cut.is_err());
    assert!(present(&beat), "the first period did not touch");
    fs::remove_file(&beat)?;
    let mut unhealthy = new_heartbeat(Some(beat.clone()));
    let started = Instant::now();
    timeout(HANG_GUARD, pause_beating(&mut unhealthy, LONG_INTERVAL)).await?;
    assert_eq!(started.elapsed(), Duration::from_secs(UNREACHED_RETRY_SECONDS));
    assert!(!present(&beat));
    Ok(())
}


fn config() -> PageConfig {
    PageConfig {
        id: "main".to_owned(),
        tenant: TENANT.to_owned(),
        title: "Acme status".to_owned(),
        checks: vec!["web".to_owned()],
        locations: vec!["eu".to_owned()],
        components: vec![ComponentConfig {
            name: "Website".to_owned(),
            service: "svc-web".to_owned(),
            objective_ppm: None,
            rule: Some(RuleConfig {
                checks: vec!["web".to_owned()],
                degraded_after: 1,
                down_after: DOWN_AFTER,
                recover_after: 1,
                window_seconds: WINDOW_SECONDS,
                unknown_state: None,
            }),
        }],
    }
}


fn incident(tenant: &str) -> IncidentInput {
    IncidentInput {
        tenant: tenant.to_owned(),
        service: "svc-web".to_owned(),
        published: true,
        public_title: "Checkout is down".to_owned(),
        started_at: 0,
        resolved_at: None,
        updates: Vec::new(),
        omitted_updates: 0,
        internal_note: String::new(),
        assignee: String::new(),
        asset_ids: Vec::new(),
        addresses: Vec::new(),
    }
}


#[derive(Clone)]
struct Switches {
    store_down: Arc<AtomicBool>,
    checks_down: Arc<AtomicBool>,
    foreign: Arc<AtomicBool>,
}


fn switches() -> Switches {
    Switches {
        store_down: Arc::new(AtomicBool::new(false)),
        checks_down: Arc::new(AtomicBool::new(false)),
        foreign: Arc::new(AtomicBool::new(false)),
    }
}


fn reader(switches: &Switches) -> IncidentReadFn {
    let (down, foreign) = (Arc::clone(&switches.store_down), Arc::clone(&switches.foreign));
    Box::new(move |_scope, _services| {
        let (failed, other) = (down.load(Ordering::SeqCst), foreign.load(Ordering::SeqCst));
        Box::pin(async move {
            if failed {
                Err(StoreError::BadRow { column: "down" })
            } else {
                Ok(PublishedRead {
                    incidents: vec![incident(if other { "other" } else { TENANT })],
                    total: 1,
                    ongoing: 1,
                })
            }
        })
    })
}


fn checks(switches: &Switches) -> StateConnectFn {
    let down = Arc::clone(&switches.checks_down);
    Arc::new(move || {
        if down.load(Ordering::SeqCst) {
            Err(StateFault::Settings)
        } else {
            Ok(StateFetcher {
                fetch: Box::new(|_query, _limit| {
                    Ok(SeriesData {
                        points: vec![(NOW_SECONDS - 1, UP_VALUE)],
                        non_finite: Vec::new(),
                    })
                }),
                elapsed: Box::new(|| Duration::ZERO),
            })
        }
    })
}


struct Round {
    state: Arc<status_page::model::PageState>,
    switches: Switches,
    read: IncidentReadFn,
    beat: PathBuf,
}


fn round_rig(dir: &Path, settings: PageSettings) -> Round {
    let (state, clock) = state_with(settings);
    clock.store(NOW_SECONDS * MILLIS, Ordering::SeqCst);
    let switches = switches();
    Round {
        state,
        read: reader(&switches),
        switches,
        beat: dir.join("beat"),
    }
}


async fn rounds(rig: &Round, heartbeat: &mut status_page::heartbeat::Heartbeat, count: u64) -> TestResult {
    let scope = tenant_scope(TENANT)?;
    timeout(
        HANG_GUARD,
        publisher_beating(&config(), &rig.state, &rig.read, &scope, (None, count, heartbeat)),
    )
    .await?;
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_round_that_read_everything_touches_and_each_fault_keeps_the_file_untouched() -> TestResult {
    let rig = layout()?;
    let round = round_rig(&rig.run, PageSettings::default());
    let mut first = new_heartbeat(Some(round.beat.clone()));
    rounds(&round, &mut first, 1).await?;
    assert_eq!(first.class, None);
    assert!(present(&round.beat), "a healthy round did not touch");
    assert!(round.state.held_read.load_full().is_some());
    let faults = [
        ("store", &round.switches.store_down, CLASS_INCIDENT_READ),
        ("render", &round.switches.foreign, CLASS_RENDER),
    ];
    fs::remove_file(&round.beat)?;
    for (name, switch, class) in faults {
        switch.store(true, Ordering::SeqCst);
        let mut beating = new_heartbeat(Some(round.beat.clone()));
        rounds(&round, &mut beating, 1).await?;
        assert_eq!(beating.class, Some(class), "{name}");
        assert!(!present(&round.beat), "{name}: a fault touched the file");
        switch.store(false, Ordering::SeqCst);
    }
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn an_unhealthy_run_logs_once_waits_at_most_the_retry_cap_and_recovers() -> TestResult {
    let rig = layout()?;
    let settings = PageSettings {
        publish_interval_seconds: LONG_INTERVAL,
        ..PageSettings::default()
    };
    let round = round_rig(&rig.run, settings);
    let (captured, _guard) = capture();
    round.switches.store_down.store(true, Ordering::SeqCst);
    let mut heartbeat = new_heartbeat(Some(round.beat.clone()));
    let started = Instant::now();
    rounds(&round, &mut heartbeat, THREE_ROUNDS).await?;
    assert_eq!(started.elapsed(), Duration::from_secs(THREE_ROUNDS * UNREACHED_RETRY_SECONDS));
    assert!(!present(&round.beat));
    let text = logged(&captured)?;
    assert_eq!(text.matches("heartbeat paused").count(), 1, "{text}");
    assert!(!text.contains("BadRow") && !text.contains("down"), "{text}");
    round.switches.store_down.store(false, Ordering::SeqCst);
    rounds(&round, &mut heartbeat, 1).await?;
    assert!(present(&round.beat));
    assert_eq!(logged(&captured)?.matches("heartbeat resumed").count(), 1);
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn the_spawned_publisher_touches_the_file_after_its_first_healthy_round() -> TestResult {
    let rig = layout()?;
    let round = round_rig(&rig.run, PageSettings::default());
    let handle = start_publisher_beating(
        Arc::new(config()),
        Arc::clone(&round.state),
        (reader(&round.switches), None),
        new_heartbeat(Some(round.beat.clone())),
    )?;
    assert!(!present(&round.beat), "touched before any round");
    tokio::time::sleep(Duration::from_secs(HEARTBEAT_PERIOD_SECONDS + TWO_ROUNDS)).await;
    handle.abort();
    assert!(present(&round.beat));
    Ok(())
}


#[test]
fn a_clean_layout_is_accepted_and_a_stale_plain_file_is_removed() -> TestResult {
    let rig = layout()?;
    let beat = rig.run.join("beat");
    assert_eq!(prepare_heartbeat(&rig.file)?, Some(beat.clone()));
    private(&beat, b"")?;
    assert_eq!(prepare_heartbeat(&rig.file)?, Some(beat.clone()));
    assert!(!present(&beat));
    let without = AppFile {
        heartbeat_file: None,
        ..rig.file.clone()
    };
    assert_eq!(prepare_heartbeat(&without)?, None);
    Ok(())
}


#[test]
fn every_protected_file_is_refused_as_the_heartbeat_path() -> TestResult {
    let rig = layout()?;
    let protected = protected_of(&rig.file)?;
    assert_eq!(protected.files.len(), PROTECTED_FILES);
    assert_eq!(protected.directories.len(), PROTECTED_DIRECTORIES);
    protected.files.iter().try_for_each(|path| -> TestResult {
        let file = AppFile {
            heartbeat_file: Some(path.clone()),
            ..rig.file.clone()
        };
        assert!(refusal(prepare_heartbeat(&file)).is_some(), "{} was accepted", path.display());
        Ok(())
    })?;
    assert!(check_heartbeat_file(&rig.run.join("beat"), &rig.file.settings_file, &Protected::default()).is_ok());
    Ok(())
}


#[test]
fn a_path_equal_to_or_below_the_directory_of_a_secret_or_the_audit_log_is_refused() -> TestResult {
    let rig = layout()?;
    let below = rig.secrets.join("deep");
    fs::create_dir(&below)?;
    [
        rig.secrets.join("beat"),
        below.join("beat"),
        rig.secrets.clone(),
        rig.conf.join("beat"),
        rig.conf.clone(),
    ]
    .into_iter()
    .try_for_each(|path| -> TestResult {
        let file = AppFile {
            heartbeat_file: Some(path.clone()),
            ..rig.file.clone()
        };
        let reason = refusal(prepare_heartbeat(&file)).ok_or("accepted")?;
        assert!(reason.contains("heartbeat_file"), "{} {reason}", path.display());
        Ok(())
    })?;
    Ok(())
}


#[test]
fn each_protected_directory_alone_refuses_a_heartbeat_inside_it() -> TestResult {
    let root = tempfile::tempdir()?;
    let names = ["pgpass", "pgca", "chpass", "chca", "audit", "conf", "run"];
    let dirs: Vec<PathBuf> = names.iter().map(|name| root.path().join(name)).collect();
    dirs.iter().try_for_each(fs::create_dir)?;
    let (pgpass, pgca, chpass, chca, audit, conf, run) = match dirs.as_slice() {
        [pgpass, pgca, chpass, chca, audit, conf, run] => (pgpass, pgca, chpass, chca, audit, conf, run),
        _other => Err("layout")?,
    };
    fs::set_permissions(run, fs::Permissions::from_mode(PRIVATE_DIRECTORY))?;
    private(&pgpass.join("pg.pass"), b"p\n")?;
    private(&pgca.join("pg-ca.pem"), b"ca\n")?;
    private(&chpass.join("ch.pass"), b"c\n")?;
    private(&chca.join("ch-ca.pem"), b"ca\n")?;
    fs::write(
        conf.join("pg.yaml"),
        format!(
            "{PG_YAML}password_file: {}\nca_file: {}\n",
            pgpass.join("pg.pass").display(),
            pgca.join("pg-ca.pem").display()
        ),
    )?;
    fs::write(
        conf.join("fetch.yaml"),
        format!(
            "url: http://127.0.0.1:8123\nuser: ostyr\npassword_file: {}\nca_file: {}\n",
            chpass.join("ch.pass").display(),
            chca.join("ch-ca.pem").display()
        ),
    )?;
    let file = AppFile {
        page_file: conf.join("page.yaml"),
        settings_file: conf.join("settings.yaml"),
        audit_file: audit.join("audit.log"),
        pg_file: Some(conf.join("pg.yaml")),
        checks_fetch: Some(conf.join("fetch.yaml")),
        listen_address: None,
        heartbeat_file: Some(run.join("beat")),
        server_file: Some(conf.join("server.yaml")),
    };
    assert!(prepare_heartbeat(&file).is_ok(), "the clean layout was refused");
    [pgpass, pgca, chpass, chca, audit].into_iter().try_for_each(|directory| -> TestResult {
        let inside = AppFile {
            heartbeat_file: Some(directory.join("beat")),
            ..file.clone()
        };
        let reason = refusal(prepare_heartbeat(&inside)).ok_or("accepted")?;
        assert!(reason.contains("directory"), "{} {reason}", directory.display());
        Ok(())
    })?;
    Ok(())
}


#[test]
fn a_relative_path_and_a_dot_dot_path_are_refused() -> TestResult {
    let rig = layout()?;
    let relative = AppFile {
        heartbeat_file: Some(PathBuf::from("secrets/beat")),
        ..rig.file.clone()
    };
    assert!(refusal(prepare_heartbeat(&relative)).ok_or("accepted")?.contains("absolute"));
    let dotted = AppFile {
        heartbeat_file: Some(rig.run.join("..").join("secrets").join("beat")),
        ..rig.file.clone()
    };
    assert!(refusal(prepare_heartbeat(&dotted)).ok_or("accepted")?.contains(".."));
    Ok(())
}


#[test]
fn a_secret_named_with_dot_dot_or_relatively_still_protects_its_directory() -> TestResult {
    let rig = layout()?;
    fs::write(
        rig.conf.join("pg.yaml"),
        format!(
            "{PG_YAML}password_file: {}/../secrets/pg.pass\nca_file: relative-ca.pem\n",
            rig.run.display()
        ),
    )?;
    let inside = AppFile {
        heartbeat_file: Some(rig.secrets.join("beat")),
        ..rig.file.clone()
    };
    assert!(refusal(prepare_heartbeat(&inside)).is_some());
    let working = std::env::current_dir()?;
    let relative = AppFile {
        heartbeat_file: Some(working.join("beat")),
        ..rig.file.clone()
    };
    assert!(refusal(prepare_heartbeat(&relative)).is_some());
    assert_eq!(lexical(Path::new("/a/b/../c")), PathBuf::from("/a/c"));
    assert_eq!(lexical(Path::new("")), PathBuf::new());
    Ok(())
}


#[test]
fn an_unreadable_pg_or_fetch_file_refuses_the_heartbeat() -> TestResult {
    let rig = layout()?;
    fs::write(rig.conf.join("pg.yaml"), "not: [valid\n")?;
    assert!(refusal(prepare_heartbeat(&rig.file)).ok_or("accepted")?.contains("pg file"));
    let second = layout()?;
    fs::write(second.conf.join("fetch.yaml"), "not: [valid\n")?;
    assert!(refusal(prepare_heartbeat(&second.file)).ok_or("accepted")?.contains("fetch file"));
    Ok(())
}


#[test]
fn a_symlink_to_a_secret_is_unlinked_alone_and_a_hard_link_to_it_is_refused() -> TestResult {
    let rig = layout()?;
    let beat = rig.run.join("beat");
    let secret = rig.secrets.join("pg.pass");
    symlink(&secret, &beat)?;
    assert_eq!(prepare_heartbeat(&rig.file)?, Some(beat.clone()));
    assert!(!present(&beat), "the symlink stayed");
    assert_eq!(fs::read(&secret)?, b"p\n");
    let alias = rig.run.join("alias");
    fs::hard_link(&secret, &alias)?;
    fs::rename(&alias, &beat)?;
    let linked = prepare_heartbeat(&rig.file).err().ok_or("accepted")?;
    assert!(matches!(linked, StatusPageError::HeartbeatFile(HeartbeatError::Shared)), "{linked}");
    assert_eq!(fs::read(&secret)?, b"p\n");
    fs::remove_file(&beat)?;
    let harmless = rig.run.join("harmless");
    private(&harmless, b"keep")?;
    symlink(&harmless, &beat)?;
    assert_eq!(prepare_heartbeat(&rig.file)?, Some(beat.clone()));
    assert!(!present(&beat));
    assert_eq!(fs::read(&harmless)?, b"keep");
    Ok(())
}


#[tokio::test]
async fn the_server_refuses_a_heartbeat_without_a_store_or_with_a_refused_path() -> TestResult {
    let rig = layout()?;
    let switches = switches();
    let stop = || -> status_page::types::ShutdownSignal { Box::pin(std::future::pending()) };
    let no_store = AppFile {
        pg_file: None,
        checks_fetch: None,
        ..rig.file.clone()
    };
    let missing = run_app_with(no_store, TcpListener::bind("127.0.0.1:0").await?, stop(), (None, None)).await;
    assert!(matches!(missing, Err(StatusPageError::HeartbeatWithoutStore)));
    let inside = AppFile {
        heartbeat_file: Some(rig.secrets.join("beat")),
        ..rig.file.clone()
    };
    let refused = run_app_with(inside, TcpListener::bind("127.0.0.1:0").await?, stop(), (Some(reader(&switches)), None)).await;
    assert!(matches!(refused, Err(StatusPageError::Heartbeat(_))));
    Ok(())
}


#[test]
fn the_server_file_accepts_heartbeat_file_and_refuses_server_file_as_a_key() -> TestResult {
    let rig = layout()?;
    let text = |extra: &str| format!("page_file: /a\nsettings_file: /b\naudit_file: /c\nheartbeat_file: /run/status/beat\n{extra}");
    let path = rig.conf.join("app.yaml");
    fs::write(&path, text(""))?;
    let loaded: AppFile = core_config::load::load_file(&path)?;
    assert_eq!(loaded.heartbeat_file, Some(PathBuf::from("/run/status/beat")));
    assert_eq!(loaded.server_file, None);
    fs::write(&path, text("server_file: /x\n"))?;
    assert!(core_config::load::load_file::<AppFile>(&path).is_err());
    Ok(())
}


#[tokio::test]
async fn a_failed_state_read_is_a_round_that_is_not_healthy_and_a_good_one_is() -> TestResult {
    let rig = layout()?;
    let round = round_rig(&rig.run, PageSettings::default());
    let connect = checks(&round.switches);
    let scope = tenant_scope(TENANT)?;
    let page = config();
    let play = || tick_with(&page, &round.state, &round.read, &scope, Some(&connect));
    let healthy = timeout(HANG_GUARD, play()).await?;
    assert_eq!(round_class(healthy), None);
    round.switches.checks_down.store(true, Ordering::SeqCst);
    let faulty = timeout(HANG_GUARD, play()).await?;
    assert_eq!(faulty, RoundHealth { states: false, ..healthy });
    assert_eq!(round_class(faulty), Some(CLASS_STATES_READ));
    assert!(round.state.held_read.load_full().is_some());
    Ok(())
}


const A_DAY_SECONDS: u64 = 86_400;


const TWO_PERIODS_AND_A_SECOND: u64 = 121;


#[test]
fn the_steps_sum_to_the_planned_pause_each_within_one_period() -> TestResult {
    let remainder = pause_steps(TWO_PERIODS_AND_A_SECOND).collect::<Vec<_>>();
    assert_eq!(remainder, vec![HEARTBEAT_PERIOD_SECONDS, HEARTBEAT_PERIOD_SECONDS, 1]);
    let day = pause_steps(A_DAY_SECONDS).collect::<Vec<_>>();
    assert_eq!(day.iter().sum::<u64>(), A_DAY_SECONDS);
    assert!(day.iter().all(|step| *step <= HEARTBEAT_PERIOD_SECONDS && *step > 0));
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_healthy_pause_lasts_exactly_the_interval_on_the_paused_clock() -> TestResult {
    let mut healthy = new_heartbeat(None);
    adopt_round(&mut healthy, None);
    let started = Instant::now();
    timeout(HANG_GUARD, pause_beating(&mut healthy, TWO_PERIODS_AND_A_SECOND)).await?;
    assert_eq!(started.elapsed(), Duration::from_secs(TWO_PERIODS_AND_A_SECOND));
    Ok(())
}
