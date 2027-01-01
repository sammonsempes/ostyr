#![cfg(unix)]


#[path = "common/fake.rs"]
mod fake;
#[path = "common/service.rs"]
mod service;
#[path = "common/types.rs"]
mod types;


use cloud_posture::cycle::CycleState;
use cloud_posture::declared::open_declarations_engine;
use cloud_posture::error::{PrivilegeError, ScanError};
use cloud_posture::model::{Cluster, Findings, Skipped};
use cloud_posture::serve::{
    check_program, engine_audit, exit_with, forward_stops, launch_service, micros_since_epoch, nothing, one_cycle, open_program, pause,
    pause_or_stop, plain_hooks, production_environment, same_audit, serve, serve_arguments, stopped, system_now_micros, trusted_scan, uptime,
    Environment, Hooks, Program, Running, ServeError, Stop, EXIT_CYCLE_CAP, MAX_CYCLES, PROGRAM_UID, STOP_QUEUE,
};
use cloud_posture::settings::{load_settings, open_secrets_directory, open_settings_engine, PostureSettings};
use core_audit::log::open_file_log;
use core_config::signal::{early_signals, spawn_named, EarlySignals};
use core_config::trusted_dir::TrustedDirError;
use core_config::trusted_program::TrustedProgramError;
use core_config::types::ReloadBody;
use core_config::types::SharedAuditFn;
use core_pg::scope::tenant_scope;
use core_pg::settings::load_settings as load_pg_settings;
use fake::install_script;
use service::{declarations_text, fake_pg, put_file, settings_text, write_site, Site, INTERVAL, TENANT};
use signal_hook::consts::SIGHUP;
use socket2::{Domain, Socket, Type};
use std::fs::Permissions;
use std::future::{pending, ready, Future};
use std::net::{Ipv4Addr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::ExitCode;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, LazyLock, Mutex, OnceLock};
use std::thread::spawn;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::{mpsc as stops_queue, watch};
use types::TestResult;


const NOW: u64 = 1_700_000_000_000_000;


const HANG_GUARD: Duration = Duration::from_secs(120);


const TWO_CYCLES: u64 = 2;


const THREE_STOPS: usize = 3;


const FOUR_STORES: usize = 4;


const CHANGED_INTERVAL: u64 = 7_200;


const GROUP_WRITABLE: u32 = 0o775;


const DRAIN_LIMIT: usize = 1_000;


const WORKERS: usize = 2;


const HELD_WINDOW: Duration = Duration::from_secs(3);


fn at_once(_duration: Duration) -> Pin<Box<dyn Future<Output = ()> + Send>> {
    Box::pin(ready(()))
}


fn never_wakes(_duration: Duration) -> Pin<Box<dyn Future<Output = ()> + Send>> {
    Box::pin(pending())
}


fn fixed_now() -> u64 {
    NOW
}


fn zero_uptime() -> Duration {
    Duration::ZERO
}


fn allowed() -> Result<(), PrivilegeError> {
    Ok(())
}


fn refused() -> Result<(), PrivilegeError> {
    Err(PrivilegeError::Root)
}


static ANCHOR: LazyLock<bool> =
    LazyLock::new(|| tracing::subscriber::set_global_default(tracing_subscriber::fmt().with_writer(std::io::sink).finish()).is_ok());


fn anchored() {
    assert!(*ANCHOR, "the tracing anchor is installed once, first");
}


fn environment<'a>(scan: &'a cloud_posture::types::ClusterScanFn<'a>, wait: &'a cloud_posture::types::WaitFn<'a>) -> Environment<'a> {
    anchored();
    Environment {
        privilege: allowed,
        service_uid: rustix::process::geteuid().as_raw(),
        scan,
        now_micros: &fixed_now,
        uptime: &zero_uptime,
        wait,
        first_read: &load_settings,
        signals: early_signals,
        spawn: spawn_named,
    }
}


fn scanned(seen: &Mutex<Vec<String>>, cluster: &Cluster) -> Result<Findings, ScanError> {
    seen.lock()
        .map(|mut names| names.push(cluster.name.clone()))
        .map_err(|_poisoned| ScanError::Spawn)?;
    Ok(Findings {
        tenant: tenant_scope(TENANT).map_err(|_refused| ScanError::Spawn)?,
        account: cluster.context.clone(),
        items: Vec::new(),
        skipped: Skipped::default(),
    })
}


fn names_of(seen: &Mutex<Vec<String>>) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    Ok(seen.lock().map_err(|_poisoned| "poisoned")?.clone())
}


fn closed_socket() -> std::io::Result<(Socket, u16)> {
    let socket = Socket::new(Domain::IPV4, Type::STREAM, None)?;
    socket.bind(&SocketAddr::from((Ipv4Addr::LOCALHOST, 0)).into())?;
    let port = socket
        .local_addr()?
        .as_socket()
        .ok_or_else(|| std::io::Error::other("not an inet address"))?
        .port();
    Ok((socket, port))
}


fn queue() -> (stops_queue::Sender<()>, stops_queue::Receiver<()>) {
    anchored();
    stops_queue::channel(STOP_QUEUE)
}


async fn serve_site(site: &Site, max_cycles: u64, seen: &Mutex<Vec<String>>) -> Result<Stop, ServeError> {
    let scan = |_program: &Program, _settings: &PostureSettings, cluster: &Cluster| scanned(seen, cluster);
    let env = environment(&scan, &at_once);
    let (_sender, stops) = queue();
    tokio::time::timeout(HANG_GUARD, serve(&site.settings, &site.program, &env, &plain_hooks(), stops, max_cycles))
        .await
        .unwrap_or(Err(ServeError::Usage))
}


fn drained(fake: &mut pg_fake::fake::Fake) -> Vec<String> {
    std::iter::repeat_with(|| fake.statements.try_recv())
        .take(DRAIN_LIMIT)
        .take_while(Result::is_ok)
        .flatten()
        .collect()
}


#[tokio::test(flavor = "multi_thread")]
async fn every_declared_cluster_is_stored_each_cycle_and_the_migrations_run_first() -> TestResult {
    let (mut fake, ca_pem) = fake_pg().await?;
    let site = write_site(fake.port, &ca_pem)?;
    let seen = Mutex::new(Vec::new());
    let ended = serve_site(&site, TWO_CYCLES, &seen).await?;
    assert_eq!(ended, Stop::Capped);
    assert_eq!(names_of(&seen)?, ["a", "b", "a", "b"]);
    let statements = drained(&mut fake);
    let replaces = statements.iter().filter(|sql| sql.contains("FROM posture_replace_run(")).count();
    assert_eq!(replaces, FOUR_STORES);
    let first_replace = statements
        .iter()
        .position(|sql| sql.contains("FROM posture_replace_run("))
        .ok_or("no replace")?;
    let migration = statements
        .iter()
        .position(|sql| sql.contains("cloud_posture_findings"))
        .ok_or("no migration")?;
    assert!(migration < first_replace);
    let audit = std::fs::read_to_string(&site.audit)?;
    assert!(
        audit.contains("\"result\":\"stored\"") && audit.contains("\"account\":\"ctx-a\"") && audit.contains("\"tenant\":\"all\""),
        "{audit}"
    );
    assert!(!site.ran.exists());
    Ok(())
}


fn connections(fake: &mut pg_fake::fake::Fake) -> usize {
    std::iter::repeat_with(|| fake.passwords.try_recv())
        .take(DRAIN_LIMIT)
        .take_while(Result::is_ok)
        .count()
}


#[tokio::test(flavor = "current_thread")]
async fn a_stop_queued_during_the_start_runs_no_cycle_and_connects_for_none() -> TestResult {
    let (mut migrating, migrating_ca) = fake_pg().await?;
    let baseline_site = write_site(migrating.port, &migrating_ca)?;
    let baseline_seen = Mutex::new(Vec::new());
    assert_eq!(serve_site(&baseline_site, 0, &baseline_seen).await?, Stop::Capped);
    let migration_connections = connections(&mut migrating);
    assert!(migration_connections > 0, "the migration connects");

    let (mut fake, ca_pem) = fake_pg().await?;
    let site = write_site(fake.port, &ca_pem)?;
    let seen = Mutex::new(Vec::new());
    let scan = |_program: &Program, _settings: &PostureSettings, cluster: &Cluster| scanned(&seen, cluster);
    let env = environment(&scan, &never_wakes);
    let (sender, stops) = queue();
    sender.send(()).await?;
    let ended = tokio::time::timeout(HANG_GUARD, serve(&site.settings, &site.program, &env, &plain_hooks(), stops, MAX_CYCLES)).await??;
    assert_eq!(ended, Stop::Interrupted);
    assert!(names_of(&seen)?.is_empty());
    assert_eq!(connections(&mut fake), migration_connections, "the cycle connected to the store");
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn run_answers_usage_cap_and_stop() -> TestResult {
    let (fake, ca_pem) = fake_pg().await?;
    let site = write_site(fake.port, &ca_pem)?;
    let seen = Mutex::new(Vec::new());
    let scan = |_program: &Program, _settings: &PostureSettings, cluster: &Cluster| scanned(&seen, cluster);
    let env = environment(&scan, &at_once);
    let file = site.settings.display().to_string();
    let (_none_sender, none_stops) = queue();
    let none = serve_arguments(&[], &site.program, &env, &plain_hooks(), none_stops, 1).await;
    assert!(matches!(none, Err(ServeError::Usage)));
    let (_two_sender, two_stops) = queue();
    let two = serve_arguments(&[file.clone(), file.clone()], &site.program, &env, &plain_hooks(), two_stops, 1).await;
    assert!(matches!(two, Err(ServeError::Usage)));
    let (_cap_sender, cap_stops) = queue();
    let capped = serve_arguments(std::slice::from_ref(&file), &site.program, &env, &plain_hooks(), cap_stops, 1).await;
    assert!(matches!(capped, Err(ServeError::CycleCap)));
    let (stop_sender, stop_stops) = queue();
    stop_sender.send(()).await?;
    let stopped_run = serve_arguments(std::slice::from_ref(&file), &site.program, &env, &plain_hooks(), stop_stops, MAX_CYCLES).await;
    assert!(stopped_run.is_ok());
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_process_with_a_root_id_or_a_capability_starts_nothing() -> TestResult {
    let (fake, ca_pem) = fake_pg().await?;
    let site = write_site(fake.port, &ca_pem)?;
    let seen = Mutex::new(Vec::new());
    let scan = |_program: &Program, _settings: &PostureSettings, cluster: &Cluster| scanned(&seen, cluster);
    let env = Environment {
        privilege: refused,
        ..environment(&scan, &at_once)
    };
    let (_sender, stops) = queue();
    let refusal = tokio::time::timeout(HANG_GUARD, serve(&site.settings, &site.program, &env, &plain_hooks(), stops, MAX_CYCLES))
        .await
        .unwrap_or(Err(ServeError::Usage));
    assert!(matches!(refusal, Err(ServeError::Privilege(PrivilegeError::Root))));
    assert!(!site.audit.exists(), "nothing was opened before the refusal");
    assert!(names_of(&seen)?.is_empty());
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn each_start_check_refuses_the_start_by_name() -> TestResult {
    let (fake, ca_pem) = fake_pg().await?;
    let seen = Mutex::new(Vec::new());

    let absent = write_site(fake.port, &ca_pem)?;
    std::fs::remove_file(&absent.program)?;
    assert!(matches!(serve_site(&absent, 1, &seen).await, Err(ServeError::Program(_))));

    let writable = write_site(fake.port, &ca_pem)?;
    std::fs::set_permissions(&writable.program, Permissions::from_mode(GROUP_WRITABLE))?;
    assert!(matches!(
        serve_site(&writable, 1, &seen).await,
        Err(ServeError::Program(TrustedProgramError::Refused(_)))
    ));

    let garbage = write_site(fake.port, &ca_pem)?;
    put_file(&garbage.settings, "tenant: lab\nunknown: 1\n")?;
    assert!(matches!(serve_site(&garbage, 1, &seen).await, Err(ServeError::Config(_))));

    let no_secrets = write_site(fake.port, &ca_pem)?;
    std::fs::remove_dir_all(&no_secrets.secrets)?;
    assert!(matches!(serve_site(&no_secrets, 1, &seen).await, Err(ServeError::Secrets(_))));

    let no_audit = write_site(fake.port, &ca_pem)?;
    let missing_audit = no_audit.dir.path().join("no-such-directory").join("audit.log");
    let moved = settings_text(&no_audit, INTERVAL).replace(&no_audit.audit.display().to_string(), &missing_audit.display().to_string());
    put_file(&no_audit.settings, &moved)?;
    assert!(matches!(serve_site(&no_audit, 1, &seen).await, Err(ServeError::Audit(_))));

    let other_tenant = write_site(fake.port, &ca_pem)?;
    put_file(&other_tenant.declarations, &declarations_text("other", &["a"]))?;
    assert!(matches!(serve_site(&other_tenant, 1, &seen).await, Err(ServeError::Config(_))));

    let no_pg = write_site(fake.port, &ca_pem)?;
    std::fs::remove_file(&no_pg.pg)?;
    assert!(matches!(serve_site(&no_pg, 1, &seen).await, Err(ServeError::Config(_))));

    let (_held, port) = closed_socket()?;
    let unreachable = write_site(port, &ca_pem)?;
    assert!(matches!(serve_site(&unreachable, 1, &seen).await, Err(ServeError::Store(_))));
    assert!(names_of(&seen)?.is_empty());
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_store_that_cannot_be_reached_runs_no_cluster() -> TestResult {
    let (_held, port) = closed_socket()?;
    let (fake, ca_pem) = fake_pg().await?;
    let site = write_site(port, &ca_pem)?;
    drop(fake);
    let settings = load_settings(&site.settings)?;
    let log = Arc::new(open_file_log(&site.audit)?);
    let settings_engine = open_settings_engine(&site.settings, settings.clone(), engine_audit(&log))?;
    let declarations_engine = open_declarations_engine(&settings, engine_audit(&log))?;
    let program = open_program(&site.program, PROGRAM_UID)?;
    let scope = tenant_scope(TENANT)?;
    let pg = load_pg_settings(&settings.pg_settings)?;
    let seen = Mutex::new(Vec::new());
    let scan = |_program: &Program, _settings: &PostureSettings, cluster: &Cluster| scanned(&seen, cluster);
    let env = environment(&scan, &at_once);
    let audit: Box<SharedAuditFn> = engine_audit(&log);
    let (_sender, flag) = watch::channel(false);
    let running = Running {
        settings_engine: &settings_engine,
        declarations_engine: &declarations_engine,
        pg: &pg,
        scope: &scope,
        audit: &*audit,
        environment: &env,
        program: &program,
        flag: &flag,
    };
    one_cycle(&running, &settings, &mut CycleState::default()).await;
    assert!(names_of(&seen)?.is_empty());
    Ok(())
}


fn counted(calls: &Arc<AtomicUsize>) -> Box<dyn Fn() + Send + Sync> {
    let owned = Arc::clone(calls);
    Box::new(move || {
        owned.fetch_add(1, Ordering::SeqCst);
    })
}


#[tokio::test(flavor = "multi_thread")]
async fn the_first_stop_ends_the_reloads_and_later_ones_are_ignored() -> TestResult {
    let calls = Arc::new(AtomicUsize::new(0));
    let (sender, stops) = queue();
    let (flag_sender, flag) = watch::channel(false);
    sender.send(()).await?;
    sender.send(()).await?;
    drop(sender);
    forward_stops(stops, false, flag_sender, counted(&calls)).await;
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(stopped(&flag));
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_stop_queued_before_the_forwarder_started_counts_as_the_first() -> TestResult {
    let calls = Arc::new(AtomicUsize::new(0));
    let (sender, stops) = queue();
    let (flag_sender, flag) = watch::channel(false);
    drop(sender);
    forward_stops(stops, true, flag_sender, counted(&calls)).await;
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(stopped(&flag));
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_closed_queue_with_no_request_stops_nothing() -> TestResult {
    let calls = Arc::new(AtomicUsize::new(0));
    let (sender, stops) = queue();
    let (flag_sender, flag) = watch::channel(false);
    drop(sender);
    forward_stops(stops, false, flag_sender, counted(&calls)).await;
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert!(!stopped(&flag));
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn the_pause_ends_with_its_sleep_or_with_a_stop() -> TestResult {
    let (sender, flag) = watch::channel(false);
    pause_or_stop(&at_once, Duration::from_secs(1), &flag).await;
    assert!(!stopped(&flag));
    sender.send_replace(true);
    pause_or_stop(&never_wakes, Duration::from_secs(1), &flag).await;
    assert!(stopped(&flag));
    pause(Duration::ZERO).await;
    Ok(())
}


#[test]
fn the_exit_code_names_the_cycle_cap() -> TestResult {
    let mut out = Vec::new();
    assert_eq!(exit_with(&Ok(()), &mut out)?, ExitCode::SUCCESS);
    assert_eq!(exit_with(&Err(ServeError::CycleCap), &mut out)?, ExitCode::from(EXIT_CYCLE_CAP));
    assert_eq!(exit_with(&Err(ServeError::Usage), &mut out)?, ExitCode::FAILURE);
    assert!(String::from_utf8(out)?.starts_with("stopped at the cycle cap"));
    Ok(())
}


#[test]
fn every_start_refusal_has_its_text() -> TestResult {
    let refusals = [
        ServeError::Usage,
        ServeError::Privilege(PrivilegeError::Root),
        ServeError::Config(cloud_posture::settings::setting_error("tenant", "x")),
        ServeError::Secrets(TrustedDirError::Refused("x")),
        ServeError::Program(TrustedProgramError::Refused("x")),
        ServeError::Audit(core_audit::error::AuditError::LogPoisoned),
        ServeError::Watch(core_config::error::WatchError::Failed),
        ServeError::Store(core_pg::error::PgError::InvalidTenant),
        ServeError::Signals(std::io::Error::other("x")),
    ];
    let scans = [ScanError::UntrustedProgram(TrustedProgramError::Refused("x")), ScanError::ProgramReplaced];
    assert!(scans.iter().all(|refusal| !refusal.to_string().is_empty()));
    let texts = refusals.iter().map(ToString::to_string).collect::<Vec<_>>();
    assert!(texts.iter().all(|text| !text.is_empty()));
    assert_eq!(texts.iter().collect::<std::collections::BTreeSet<_>>().len(), texts.len());
    Ok(())
}


#[test]
fn the_clock_before_the_epoch_or_beyond_u64_is_named_and_bounded() -> TestResult {
    anchored();
    let before = UNIX_EPOCH.duration_since(SystemTime::now());
    assert_eq!(micros_since_epoch(before), 0);
    assert_eq!(micros_since_epoch(Ok(Duration::MAX)), u64::MAX);
    assert_eq!(micros_since_epoch(Ok(Duration::from_micros(NOW))), NOW);
    assert!(system_now_micros() > NOW);
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn the_production_environment_holds_the_real_checks() -> TestResult {
    let env = production_environment();
    assert_eq!(env.service_uid, rustix::process::geteuid().as_raw());
    assert_eq!((env.privilege)().is_err(), cloud_posture::privilege::require_unprivileged().is_err());
    let first = uptime();
    assert!((env.uptime)() >= first);
    assert!((env.now_micros)() > NOW);
    (env.wait)(Duration::ZERO).await;
    let hooks = plain_hooks();
    (hooks.ready)();
    (hooks.before_drain)();
    nothing();
    let audit: Box<SharedAuditFn> = Box::new(|_entry| Err(core_audit::error::AuditError::LogPoisoned));
    assert!(same_audit(audit)(core_audit::model::NewEntry {
        timestamp: time::OffsetDateTime::now_utc(),
        actor: core_audit::model::Actor {
            kind: core_audit::model::ActorKind::System,
            id: "x".to_owned()
        },
        tenant: "all".to_owned(),
        module: "x".to_owned(),
        action: "x".to_owned(),
        target: "x".to_owned(),
        outcome: core_audit::model::Outcome::Success,
        request_id: "x".to_owned(),
        justification: None,
        parameters: Default::default(),
    })
    .is_err());
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn the_production_environment_scans_spawns_signals_and_reads_for_real() -> TestResult {
    anchored();
    let site = write_site(1, "")?;
    let env = production_environment();
    let program = open_program(&site.program, PROGRAM_UID)?;
    let settings = load_settings(&site.settings)?;
    let cluster = Cluster {
        name: "a".to_owned(),
        tenant_directory: site.secrets.join(TENANT),
        kubeconfig_file: "missing.yaml".into(),
        context: "ctx-a".to_owned(),
    };
    assert!(matches!((env.scan)(&program, &settings, &cluster), Err(ScanError::Kubeconfig { .. })));
    let replacement = install_script(site.dir.path(), "replacement", "exit 0")?;
    std::fs::rename(&replacement, &site.program)?;
    assert!(matches!((env.scan)(&program, &settings, &cluster), Err(ScanError::ProgramReplaced)));
    let (sender, received) = mpsc::channel::<()>();
    let handle = (env.spawn)(Box::new(move || assert!(sender.send(()).is_ok())))?;
    assert!(received.recv_timeout(HANG_GUARD).is_ok(), "the spawned body never ran");
    assert!(handle.join().is_ok());
    assert_eq!((env.first_read)(&site.settings)?.tenant, TENANT);
    assert!((env.first_read)(&site.dir.path().join("absent.yaml")).is_err());
    assert!((env.signals)().is_ok());
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn the_program_is_judged_at_the_start_and_again_before_each_spawn() -> TestResult {
    let (fake, ca_pem) = fake_pg().await?;
    let site = write_site(fake.port, &ca_pem)?;
    assert!(open_program(&site.dir.path().join("absent"), PROGRAM_UID).is_err());
    let program = open_program(&site.program, PROGRAM_UID)?;
    check_program(&program)?;
    let settings = load_settings(&site.settings)?;
    let cluster = Cluster {
        name: "a".to_owned(),
        tenant_directory: site.secrets.join(TENANT),
        kubeconfig_file: "missing.yaml".into(),
        context: "ctx-a".to_owned(),
    };
    assert!(matches!(trusted_scan(&program, &settings, &cluster), Err(ScanError::Kubeconfig { .. })));
    let other = install_script(site.dir.path(), "other", "exit 0")?;
    std::fs::rename(&other, &site.program)?;
    assert!(matches!(check_program(&program), Err(ScanError::ProgramReplaced)));
    assert!(matches!(trusted_scan(&program, &settings, &cluster), Err(ScanError::ProgramReplaced)));
    std::fs::remove_file(&site.program)?;
    assert!(matches!(check_program(&program), Err(ScanError::UntrustedProgram(_))));
    assert!(!site.ran.exists());
    Ok(())
}


#[test]
fn a_secrets_directory_is_kept_open_from_the_start() -> TestResult {
    let site = write_site(1, "")?;
    let settings = load_settings(&site.settings)?;
    assert!(open_secrets_directory(&settings, rustix::process::geteuid().as_raw()).is_ok());
    Ok(())
}


#[test]
fn a_cycle_in_flight_finishes_and_starts_no_further_cluster_after_a_stop() -> TestResult {
    let (entered_sender, entered) = mpsc::channel::<()>();
    let (release_sender, release_receiver) = mpsc::channel::<()>();
    let release = Mutex::new(release_receiver);
    let (ready_sender, ready) = mpsc::channel::<()>();
    let (stop_sender, stops) = stops_queue::channel::<()>(1);
    let setup = tokio::runtime::Builder::new_multi_thread().worker_threads(1).enable_all().build()?;
    let (fake, ca_pem) = setup.block_on(fake_pg())?;
    let site = write_site(fake.port, &ca_pem)?;
    let settings_file = site.settings.clone();
    let program = site.program.clone();
    let worker = spawn(move || -> Result<(Stop, Vec<String>), String> {
        let seen = Mutex::new(Vec::new());
        let scan = |_program: &Program, _settings: &PostureSettings, cluster: &Cluster| {
            if cluster.name == "a" {
                entered_sender.send(()).map_err(|_gone| ScanError::Spawn)?;
                release
                    .lock()
                    .map_err(|_poisoned| ScanError::Spawn)?
                    .recv_timeout(HANG_GUARD)
                    .map_err(|_late| ScanError::Spawn)?;
            }
            scanned(&seen, cluster)
        };
        let env = environment(&scan, &never_wakes);
        let announce = || assert!(ready_sender.send(()).is_ok());
        let hooks = Hooks {
            ready: &announce,
            ..plain_hooks()
        };
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(WORKERS)
            .enable_all()
            .build()
            .map_err(|error| error.to_string())?;
        let ended = runtime
            .block_on(serve(&settings_file, &program, &env, &hooks, stops, MAX_CYCLES))
            .map_err(|error| error.to_string())?;
        let names = seen.lock().map_err(|_poisoned| "poisoned")?.clone();
        Ok((ended, names))
    });
    assert!(ready.recv_timeout(HANG_GUARD).is_ok(), "the service never became ready");
    assert!(entered.recv_timeout(HANG_GUARD).is_ok(), "the first cluster was never scanned");
    put_file(&site.settings, &settings_text(&site, CHANGED_INTERVAL))?;
    assert!(signal_hook::low_level::raise(SIGHUP).is_ok());
    (0..THREE_STOPS).try_for_each(|_| stop_sender.blocking_send(()))?;
    assert!(release_sender.send(()).is_ok());
    let (ended, names) = worker.join().map_err(|_panic| "the worker panicked")??;
    assert_eq!(ended, Stop::Interrupted);
    assert_eq!(names, ["a"]);
    let audit = std::fs::read_to_string(&site.audit)?;
    assert!(
        audit.contains("\"account\":\"ctx-a\"") && !audit.contains("\"account\":\"ctx-b\""),
        "{audit}"
    );
    Ok(())
}


#[test]
fn a_reload_started_by_a_file_change_finishes_its_audit_record_before_the_service_returns() -> TestResult {
    held_reload(false)
}


#[test]
fn a_sighup_reload_with_no_file_event_finishes_its_audit_record_before_the_service_returns() -> TestResult {
    held_reload(true)
}


static REWRITE: OnceLock<(PathBuf, String)> = OnceLock::new();


fn rewritten_once(path: &Path, text: &str) -> std::io::Result<()> {
    if std::fs::read_to_string(path)? == text {
        Ok(())
    } else {
        put_file(path, text).map_err(|refused| std::io::Error::other(refused.to_string()))
    }
}


fn rewriting_spawn(body: ReloadBody) -> std::io::Result<std::thread::JoinHandle<()>> {
    REWRITE.get().map_or(Ok(()), |(path, text)| rewritten_once(path, text))?;
    spawn_named(body)
}


fn held_reload(rewritten_before_the_watch: bool) -> TestResult {
    let events: Arc<Mutex<Vec<&'static str>>> = Arc::new(Mutex::new(Vec::new()));
    let (entered_sender, entered) = mpsc::channel::<()>();
    let (release_sender, release_receiver) = mpsc::channel::<()>();
    let release = Arc::new(Mutex::new(release_receiver));
    let (ready_sender, ready) = mpsc::channel::<()>();
    let (draining_sender, draining) = mpsc::channel::<()>();
    let (returned_sender, returned) = mpsc::channel::<()>();
    let (stop_sender, stops) = stops_queue::channel::<()>(1);
    let setup = tokio::runtime::Builder::new_multi_thread().worker_threads(1).enable_all().build()?;
    let (fake, ca_pem) = setup.block_on(fake_pg())?;
    let site = write_site(fake.port, &ca_pem)?;
    let settings_file = site.settings.clone();
    let program = site.program.clone();
    let wrapper_events = Arc::clone(&events);
    let served_events = Arc::clone(&events);
    if rewritten_before_the_watch {
        assert!(REWRITE.set((site.settings.clone(), settings_text(&site, CHANGED_INTERVAL))).is_ok());
    }
    let worker = spawn(move || -> Result<(), String> {
        let wrap = move |inner: Box<SharedAuditFn>| -> Box<SharedAuditFn> {
            let release_in = Arc::clone(&release);
            let entered_in = entered_sender.clone();
            let events_in = Arc::clone(&wrapper_events);
            Box::new(move |entry| {
                assert!(entered_in.send(()).is_ok());
                if let Ok(gate) = release_in.lock() {
                    assert!(gate.recv_timeout(HANG_GUARD).is_err(), "released by a message instead of a drop");
                }
                let record = inner(entry);
                if let Ok(mut list) = events_in.lock() {
                    list.push("audit_written");
                }
                record
            })
        };
        let announce = || assert!(ready_sender.send(()).is_ok());
        let draining_hook = || assert!(draining_sender.send(()).is_ok());
        let hooks = Hooks {
            wrap_audit: &wrap,
            ready: &announce,
            before_drain: &draining_hook,
        };
        let seen = Mutex::new(Vec::new());
        let scan = |_program: &Program, _settings: &PostureSettings, cluster: &Cluster| scanned(&seen, cluster);
        let env = Environment {
            spawn: if rewritten_before_the_watch { rewriting_spawn } else { spawn_named },
            ..environment(&scan, &never_wakes)
        };
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(WORKERS)
            .enable_all()
            .build()
            .map_err(|error| error.to_string())?;
        let ended = runtime
            .block_on(serve(&settings_file, &program, &env, &hooks, stops, MAX_CYCLES))
            .map_err(|error| error.to_string())?;
        if let Ok(mut list) = served_events.lock() {
            list.push("served");
        }
        assert!(returned_sender.send(()).is_ok());
        assert_eq!(ended, Stop::Interrupted);
        Ok(())
    });
    assert!(ready.recv_timeout(HANG_GUARD).is_ok(), "the service never became ready");
    if !rewritten_before_the_watch {
        put_file(&site.settings, &settings_text(&site, CHANGED_INTERVAL))?;
    }
    assert!(signal_hook::low_level::raise(SIGHUP).is_ok());
    assert!(entered.recv_timeout(HANG_GUARD).is_ok(), "no reload reached its audit");
    stop_sender.blocking_send(())?;
    assert!(draining.recv_timeout(HANG_GUARD).is_ok(), "the service never reached its drain");
    assert!(
        returned.recv_timeout(HELD_WINDOW).is_err(),
        "the service returned while a reload was held inside its audit record"
    );
    drop(release_sender);
    worker.join().map_err(|_panic| "the worker panicked")??;
    let order = events.lock().map_err(|_poisoned| "poisoned")?.clone();
    assert_eq!(
        order,
        ["audit_written", "served"],
        "the service returned before the reload's record was written"
    );
    let audit = std::fs::read_to_string(&site.audit)?;
    assert!(audit.contains("config.reload") && audit.contains("\"all\""), "{audit}");
    Ok(())
}


fn refusing_signals() -> std::io::Result<EarlySignals> {
    Err(std::io::Error::other("signals refused"))
}


fn refusing_spawn(_body: ReloadBody) -> std::io::Result<std::thread::JoinHandle<()>> {
    Err(std::io::Error::other("spawn refused"))
}


#[tokio::test(flavor = "multi_thread")]
async fn a_refused_stream_thread_or_first_read_refuses_the_start() -> TestResult {
    let (fake, ca_pem) = fake_pg().await?;
    let seen = Mutex::new(Vec::new());
    let scan = |_program: &Program, _settings: &PostureSettings, cluster: &Cluster| scanned(&seen, cluster);

    let streams = write_site(fake.port, &ca_pem)?;
    let no_streams = Environment {
        signals: refusing_signals,
        ..environment(&scan, &at_once)
    };
    let (_streams_sender, streams_stops) = queue();
    let streams_refused = serve(&streams.settings, &streams.program, &no_streams, &plain_hooks(), streams_stops, 1).await;
    assert!(matches!(streams_refused, Err(ServeError::Signals(_))));

    let threads = write_site(fake.port, &ca_pem)?;
    let no_threads = Environment {
        spawn: refusing_spawn,
        ..environment(&scan, &at_once)
    };
    let (_threads_sender, threads_stops) = queue();
    let threads_refused = serve(&threads.settings, &threads.program, &no_threads, &plain_hooks(), threads_stops, 1).await;
    assert!(matches!(threads_refused, Err(ServeError::Signals(_))));

    let reads = write_site(fake.port, &ca_pem)?;
    let consuming = |file: &Path| {
        let loaded = load_settings(file);
        std::fs::remove_file(file).map_err(|_gone| cloud_posture::settings::setting_error("settings", "removed"))?;
        loaded
    };
    let one_read = Environment {
        first_read: &consuming,
        ..environment(&scan, &at_once)
    };
    let (_reads_sender, reads_stops) = queue();
    let reads_refused = serve(&reads.settings, &reads.program, &one_read, &plain_hooks(), reads_stops, 1).await;
    assert!(matches!(reads_refused, Err(ServeError::Config(_))));
    assert!(names_of(&seen)?.is_empty());
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn the_binary_entry_refuses_a_second_global_log() -> TestResult {
    anchored();
    assert!(matches!(launch_service(&[]).await, Err(ServeError::Logging(_))));
    Ok(())
}
