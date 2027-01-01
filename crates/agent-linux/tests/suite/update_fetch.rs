use crate::stage_support::{stage_order, stage_sha256, write_keys, STAGE_CONTENT, STAGE_FAR, STAGE_RUNNING, STAGE_SEED};
use crate::support::scoped_logging;
use crate::types::TestResult;
use agent_channel::agent_app::dialer;
use agent_channel::app::{reload_context, shared_log_audit};
use agent_channel::limits::system_now;
use agent_channel::model::{ChannelSettings, ClientTlsPaths, Counters, PackageRefusal, ServerState, ServerTlsPaths};
use agent_channel::packages::{new_packages, packages_router};
use agent_channel::revocation::open_revocation_engine;
use agent_channel::server::serve;
use agent_channel::settings::shared_settings;
use agent_channel::tls::{client_config, server_config};
use agent_channel::types::{PackageSource, PackageStream};
use agent_linux::cursor::open_state_dir;
use agent_linux::model::{OutcomeSink, SourceSettings};
use agent_linux::update_stage::{production_stage_env, run_update_order, stage_update, StageEnv, STAGE_DIR, UPDATE_DIR};
use arc_swap::ArcSwap;
use core_audit::log::open_file_log;
use core_config::types::SharedAuditFn;
use rcgen::string::Ia5String;
use rcgen::{BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose, SanType};
use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio_stream::wrappers::TcpListenerStream;


const PRIVATE_MODE: u32 = 0o600;


const PUBLIC_MODE: u32 = 0o644;


const DIR_MODE: u32 = 0o700;


const SERVER_NAME: &str = "localhost";


const AGENT_URI: &str = "urn:ostyr:agent:acme:agent-1";


const NEWER: &str = "0.2.0";


const FIRST: u64 = 1;


const FIXED_SECONDS: i64 = 1_700_000_000;


struct Authority {
    pem: String,
    issuer: Issuer<'static, KeyPair>,
}


fn authority() -> Result<Authority, Box<dyn std::error::Error>> {
    let key = KeyPair::generate()?;
    let mut params = CertificateParams::new(Vec::<String>::new())?;
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let certificate = params.self_signed(&key)?;
    Ok(Authority {
        pem: certificate.pem(),
        issuer: Issuer::new(params, key),
    })
}


fn leaf(authority: &Authority, dns: &[&str], uris: &[&str], dir: &Path, name: &str) -> Result<(PathBuf, PathBuf), Box<dyn std::error::Error>> {
    let key = KeyPair::generate()?;
    let mut params = CertificateParams::new(dns.iter().map(ToString::to_string).collect::<Vec<_>>())?;
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth, ExtendedKeyUsagePurpose::ServerAuth];
    uris.iter()
        .try_for_each(|uri| Ia5String::try_from(*uri).map(|san| params.subject_alt_names.push(SanType::URI(san))))?;
    let certificate = params.signed_by(&key, &authority.issuer)?;
    Ok((
        write_file(dir, &format!("{name}.crt"), &certificate.pem(), PUBLIC_MODE)?,
        write_file(dir, &format!("{name}.key"), &key.serialize_pem(), PRIVATE_MODE)?,
    ))
}


fn write_file(dir: &Path, name: &str, content: &str, mode: u32) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let path = dir.join(name);
    fs::write(&path, content)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(mode))?;
    Ok(path)
}


fn package(sha256: &str) -> Result<PackageStream, PackageRefusal> {
    if sha256 == stage_sha256(STAGE_CONTENT) {
        Ok(Box::pin(futures_util::stream::iter(vec![Ok(STAGE_CONTENT.to_vec())])))
    } else {
        Err(PackageRefusal::NotFound)
    }
}


struct Gateway {
    address: std::net::SocketAddr,
    stop: oneshot::Sender<()>,
    task: tokio::task::JoinHandle<()>,
    client: ClientTlsPaths,
    revocations: core_config::reload::ReloadEngine<agent_channel::model::Revocations>,
}


async fn gateway(dir: &Path, source: PackageSource) -> Result<Gateway, Box<dyn std::error::Error>> {
    let agent_ca = authority()?;
    let platform_ca = authority()?;
    let (certificate, key) = leaf(&platform_ca, &[SERVER_NAME], &[], dir, "server")?;
    let (agent_certificate, agent_key) = leaf(&agent_ca, &[], &[AGENT_URI], dir, "agent")?;
    let paths = ServerTlsPaths {
        certificate,
        key,
        agent_ca: write_file(dir, "agent-ca.pem", &agent_ca.pem, PUBLIC_MODE)?,
        device_ca: None,
    };
    let revoked = write_file(dir, "revoked.yaml", "revoked_serials: []\n", PUBLIC_MODE)?;
    let log = Arc::new(open_file_log(&dir.join("gateway-audit"))?);
    let (engine, watcher) = open_revocation_engine(
        revoked,
        shared_log_audit(&log),
        reload_context(dir, "agent-channel", "acme", "revocation-reload"),
    )?;
    let state = Arc::new(ServerState {
        settings: shared_settings(ChannelSettings::default()),
        counters: Counters::default(),
        load: Mutex::new(HashMap::new()),
        events: Box::new(|_identity, _batch| Box::pin(async { Ok(()) })),
        commands: Box::new(|_identity| Box::pin(futures_util::stream::empty())),
        presence: Mutex::new(HashMap::new()),
        audit: shared_log_audit(&log),
        now: Box::new(system_now),
        beats: None,
    });
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let (stop, stopped) = oneshot::channel::<()>();
    let router = packages_router(Arc::clone(&state), Arc::new(new_packages(source)));
    let task = tokio::spawn(serve(
        Box::pin(TcpListenerStream::new(listener)),
        server_config(&paths)?,
        router,
        state,
        watcher,
        Box::pin(async move {
            if stopped.await.is_err() {
                tracing::warn!("gateway stop sender dropped");
            }
        }),
    ));
    Ok(Gateway {
        revocations: engine,
        address,
        stop,
        task,
        client: ClientTlsPaths {
            certificate: agent_certificate,
            key: agent_key,
            platform_ca: write_file(dir, "platform-ca.pem", &platform_ca.pem, PUBLIC_MODE)?,
        },
    })
}


fn sink_in(dir: &Path) -> Arc<OutcomeSink> {
    Arc::new(OutcomeSink {
        settings: Arc::new(ArcSwap::from_pointee(SourceSettings::default())),
        lock: Arc::default(),
        spool: dir.join("events"),
        sending: dir.join("events.sending"),
        now: || time::OffsetDateTime::from_unix_timestamp(FIXED_SECONDS).unwrap_or(time::OffsetDateTime::UNIX_EPOCH),
        failed: AtomicU64::new(0),
        spawn: agent_channel::blocking::spawn_named,
    })
}


fn stage_env_for(dir: &Path, gateway: &Gateway) -> Result<StageEnv, Box<dyn std::error::Error>> {
    let state = open_state_dir(&dir.join("cursor"))?;
    let log = Arc::new(open_file_log(&dir.join("agent-audit"))?);
    let audit: Arc<SharedAuditFn> = Arc::from(shared_log_audit(&log));
    let dial = Arc::from(dialer(gateway.address, client_config(&gateway.client)?, SERVER_NAME.to_owned()));
    let keys_path = dir.join("release-keys.yaml");
    write_keys(&keys_path, &crate::stage_support::stage_keys_text(false, STAGE_FAR))?;
    let end = agent_linux::model::EndHandles {
        reason: Arc::new(parking_lot::Mutex::new(agent_linux::model::EndReason::None)),
        requested: Arc::new(tokio::sync::Notify::new()),
    };
    Ok(StageEnv {
        keys_path,
        now: crate::stage_support::stage_now,
        version: STAGE_RUNNING,
        hooks: crate::stage_support::fake_hooks(),
        install_root: crate::stage_support::fake_root(dir)?,
        ..production_stage_env(dir.to_path_buf(), Arc::new(state), "acme".to_owned(), audit, sink_in(dir), dial, end)
    })
}


#[tokio::test(flavor = "multi_thread")]
async fn the_real_executor_fetches_over_mutual_tls_and_stages_the_exact_file() -> TestResult {
    let _logging = scoped_logging();
    let dir = tempfile::tempdir()?;
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(DIR_MODE))?;
    let running = gateway(dir.path(), Box::new(package)).await?;
    let env = Arc::new(stage_env_for(dir.path(), &running)?);
    let order = stage_order(NEWER, STAGE_SEED, FIRST)?;
    let runtime = tokio::runtime::Handle::current();
    let worker = Arc::clone(&env);
    let order_copy = order.clone();
    let result = tokio::task::spawn_blocking(move || stage_update(&worker, &order_copy, &runtime)).await?;
    assert_eq!(result, Ok(()));
    let staged = dir.path().join(UPDATE_DIR).join(STAGE_DIR).join(&order.sha256);
    assert_eq!(fs::read(&staged)?, STAGE_CONTENT);
    let audited = Arc::clone(&env);
    let audited_order = order.clone();
    let audited_runtime = tokio::runtime::Handle::current();
    tokio::task::spawn_blocking(move || run_update_order(&audited, &audited_order, &audited_runtime)).await?;
    let audit_text = fs::read_to_string(dir.path().join("agent-audit"))?;
    let started = audit_text
        .lines()
        .find(|line| line.contains("update.stage_started"))
        .ok_or("no intent record")?;
    assert!(started.contains(&order.sha256) && started.contains(NEWER), "{started}");
    assert!(!started.contains("[REDACTED]"), "{started}");
    let again = Arc::clone(&env);
    let second = order.clone();
    let runtime_again = tokio::runtime::Handle::current();
    assert_eq!(
        tokio::task::spawn_blocking(move || stage_update(&again, &second, &runtime_again)).await?,
        Err("busy")
    );
    running.stop.send(()).map_err(|()| "gateway already stopped")?;
    running.task.await?;
    drop(running.revocations);
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_package_the_gateway_does_not_hold_is_a_fetch_failed_outcome_and_no_file() -> TestResult {
    let _logging = scoped_logging();
    let dir = tempfile::tempdir()?;
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(DIR_MODE))?;
    let running = gateway(dir.path(), Box::new(|_sha256| Err(PackageRefusal::NotFound))).await?;
    let env = Arc::new(stage_env_for(dir.path(), &running)?);
    let order = stage_order(NEWER, STAGE_SEED, FIRST)?;
    let runtime = tokio::runtime::Handle::current();
    let worker = Arc::clone(&env);
    tokio::task::spawn_blocking(move || run_update_order(&worker, &order, &runtime)).await?;
    let spooled = fs::read_to_string(dir.path().join("events"))?;
    assert!(spooled.contains("fetch_failed"), "{spooled}");
    assert!(fs::read_dir(dir.path().join(UPDATE_DIR).join(STAGE_DIR))?.next().is_none());
    running.stop.send(()).map_err(|()| "gateway already stopped")?;
    running.task.await?;
    Ok(())
}


#[test]
fn the_production_environment_carries_the_running_version_the_keys_const_and_the_wall_clock() -> TestResult {
    let dir = tempfile::tempdir()?;
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(DIR_MODE))?;
    let state = open_state_dir(&dir.path().join("cursor"))?;
    let log = Arc::new(open_file_log(&dir.path().join("agent-audit"))?);
    let audit: Arc<SharedAuditFn> = Arc::from(shared_log_audit(&log));
    let dial: Arc<agent_channel::types::DialFn> = Arc::new(|| {
        Box::pin(async {
            Err(agent_channel::error::ChannelError::Io {
                path: PathBuf::new(),
                source: std::io::Error::other("no dial"),
            })
        })
    });
    let end = agent_linux::model::EndHandles {
        reason: Arc::new(parking_lot::Mutex::new(agent_linux::model::EndReason::None)),
        requested: Arc::new(tokio::sync::Notify::new()),
    };
    let before = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let env = production_stage_env(
        dir.path().to_path_buf(),
        Arc::new(state),
        "acme".to_owned(),
        audit,
        sink_in(dir.path()),
        dial,
        end.clone(),
    );
    assert_eq!(env.install_root, PathBuf::from("/"));
    let running_exe = (env.hooks.open_exe)(&env.install_root)?.metadata()?;
    let proc_exe = fs::metadata("/proc/self/exe")?;
    assert_eq!((running_exe.dev(), running_exe.ino()), (proc_exe.dev(), proc_exe.ino()));
    assert!(Arc::ptr_eq(&env.end.reason, &end.reason) && Arc::ptr_eq(&env.end.requested, &end.requested));
    let read = (env.now)();
    let after = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    assert_eq!(env.version, agent_linux::dispatch::AGENT_LINUX_VERSION);
    assert_eq!(env.keys_path, PathBuf::from(agent_linux::update_stage::RELEASE_KEYS_PATH));
    assert_eq!(env.keys_path, PathBuf::from("/etc/ostyr/release-keys.yaml"));
    assert!(before <= read && read <= after, "{before} {read} {after}");
    Ok(())
}


#[test]
fn the_production_update_carries_the_health_deadline_the_wall_clock_and_the_production_hooks() -> TestResult {
    let before = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let update = agent_linux::app::production_update();
    let read = (update.now)();
    let after = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let hooks = agent_linux::update_swap::production_hooks();
    assert!(update.orders.is_empty());
    assert!(std::ptr::fn_addr_eq(
        update.run,
        agent_linux::sensor::run_update_command as agent_linux::types::UpdateRunFn
    ));
    assert!(std::ptr::fn_addr_eq(
        update.unit_run,
        agent_linux::sensor::run_update_command as agent_linux::types::UpdateRunFn
    ));
    assert_eq!(
        update.deadline,
        std::time::Duration::from_secs(agent_linux::model::HEALTH_DEADLINE_SECONDS)
    );
    assert!(before <= read && read <= after, "{before} {read} {after}");
    assert!(std::ptr::fn_addr_eq(update.hooks.lock, hooks.lock));
    assert!(std::ptr::fn_addr_eq(update.hooks.write, hooks.write));
    assert!(std::ptr::fn_addr_eq(update.hooks.open_exe, hooks.open_exe));
    assert!(std::ptr::fn_addr_eq(update.hooks.space, hooks.space));
    assert!(std::ptr::fn_addr_eq(update.hooks.chunk, hooks.chunk));
    assert!(std::ptr::fn_addr_eq(update.hooks.rename, hooks.rename));
    assert!(std::ptr::fn_addr_eq(update.hooks.sync_dir, hooks.sync_dir));
    Ok(())
}
