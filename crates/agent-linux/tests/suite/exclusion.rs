//! One claim for an update of the agent and a deployment, each case through the production entry point.
use crate::deploy_machine::{calls, machine_run, NAMES, RECORD, SERVICE};
use crate::run::{
    answer_heartbeat, joining_pause, marker_now, no_systemctl, pending_rig, probe_until_stopped, unit_reads_inactive, update_command, update_hook,
    write_files, PendingRig, OTHER_VERSION,
};
use crate::stage_support::{fake_hooks, fake_root, stage_keys_text, write_keys, STAGE_FAR};
use crate::support::{scoped_logging, unused_root};
use crate::types::{Job, SettledRow, TestResult};
use agent_channel::blocking::spawn_named;
use agent_channel::error::FetchError;
use agent_channel::types::SpawnFn;
use agent_command::model::{KeyClass, PackageManager};
use agent_linux::app::{production_update, run_linux_with, Injected, UpdateInjection};
use agent_linux::deploy::APT_GET_PATH;
use agent_linux::deploy_run::{CaptureMode, DeploySpec, StepResult};
use agent_linux::deploy_slot::{DeploySlot, DeployTarget, DEPLOY_THREAD};
use agent_linux::dispatch::{AdminKind, AdminOrder, AGENT_LINUX_VERSION};
use agent_linux::error::DeployRunError;
use agent_linux::model::{EndReason, StateDir, Totals};
use agent_linux::types::StageHookFn;
use agent_linux::update_confirm::SETTLE_THREAD;
use agent_linux::update_stage::{entry_exists, StageEnv, PENDING_FILE, UPDATE_DIR, UPDATE_THREAD};
use agent_linux::update_swap::{InstallHooks, PREVIOUS_NAME};
use serde_json::Value;
use std::error::Error;
use std::fs;
use std::future::Future;
use std::io;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tempfile::tempdir;


const AUDIT: &str = "linux-audit";


const DEPLOY: &str = "command.deploy_package";


const UPDATE: &str = "command.update";


const FIRST: u64 = 1;


const SECOND: u64 = 2;


const GUARD: Duration = Duration::from_secs(120);


const POLLS: u32 = 6_000;


const POLL: Duration = Duration::from_millis(10);


const PRIVATE: u32 = 0o700;


const SHARED: u32 = 0o777;


const ONE_HOUR: Duration = Duration::from_secs(3_600);


const FAILED_UPDATES: usize = 3;


const ENDINGS: usize = 5;


fn deploy_order(sequence: u64) -> AdminOrder {
    AdminOrder {
        kind: AdminKind::DeployPackage(DeployTarget {
            manager: PackageManager::Apt,
            package: "tree".to_owned(),
            version: "2.1.1-2".to_owned(),
            service: None,
            settle_seconds: 0,
        }),
        sequence,
        key_class: KeyClass::Sensitive,
        issued_at: 0,
    }
}


fn row_of(line: &str) -> Option<SettledRow> {
    let record: Value = serde_json::from_str(line).ok()?;
    let text = |pointer: &str| record.pointer(pointer).and_then(Value::as_str);
    let action = text("/action").filter(|name| [DEPLOY, UPDATE].contains(name))?;
    let sequence = text("/target")?.strip_prefix("sequence ")?.parse().ok()?;
    let word = text("/parameters/reason").or_else(|| text("/parameters/result"))?;
    Some((action.to_owned(), sequence, word.to_owned()))
}


/// The settled orders in the order of the audit log.
fn settled(dir: &Path) -> Vec<SettledRow> {
    let text = fs::read_to_string(dir.join(AUDIT)).into_iter().collect::<String>();
    text.lines().filter_map(row_of).collect()
}


fn row(action: &str, sequence: u64, word: &str) -> SettledRow {
    (action.to_owned(), sequence, word.to_owned())
}


fn is_settled(dir: &Path, action: &str) -> bool {
    settled(dir).iter().any(|(name, _sequence, _word)| name == action)
}


/// Waits on a thread of its own until the condition holds, or for a minute.
fn wait_until(holds: impl Fn() -> bool) -> bool {
    (0..POLLS).any(|_| {
        let now = holds();
        if !now {
            std::thread::sleep(POLL);
        }
        now
    })
}


async fn reached(holds: impl Fn() -> bool) -> bool {
    let mut found = false;
    let mut polls = 0;
    while !found && polls < POLLS {
        found = holds();
        tokio::time::sleep(POLL).await;
        polls += 1;
    }
    found
}


fn plant_machine(dir: &Path) -> TestResult {
    fs::write(dir.join(NAMES), "tree\n")?;
    fs::write(dir.join(SERVICE), "active\n")?;
    Ok(())
}


fn pending(dir: &Path) -> PathBuf {
    dir.join(UPDATE_DIR).join(PENDING_FILE)
}


/// Keeps a handle on the slot the update got, and whether it was already claimed before any order.
fn seen_slot(inner: StageHookFn) -> (StageHookFn, Arc<OnceLock<(DeploySlot, bool)>>) {
    let seen = Arc::new(OnceLock::new());
    let kept = Arc::clone(&seen);
    let hook: StageHookFn = Box::new(move |env| {
        kept.get_or_init(|| (env.slot.clone(), env.slot.0.load(Ordering::SeqCst)));
        inner(env)
    });
    (hook, seen)
}


fn is_held(seen: &OnceLock<(DeploySlot, bool)>) -> Option<bool> {
    seen.get().map(|(slot, _early)| slot.0.load(Ordering::SeqCst))
}


async fn agent_to_its_end(
    config: &Path,
    install_root: &Path,
    spawn: SpawnFn,
    update: UpdateInjection,
    terminate: impl Future<Output = ()>,
) -> Result<Totals, Box<dyn Error>> {
    let injected = Injected {
        desktop_root: unused_root(),
        desktop_handoff: agent_linux::desktop::PRODUCTION_HANDOFF,
        read_cgroup: agent_linux::kill::read_proc_file,
        monotonic: agent_linux::sensor::monotonic_seconds,
        rules_date: agent_linux::suricata_rules::RULES_DATE_PATH.into(),
        block_dir: unused_root(),
        smartctl: unused_root(),
        smart_runner: crate::disk_health::no_smartctl,
        probe: probe_until_stopped,
        spawn,
        site: agent_linux::site_drain::production_site_config(),
        journal: agent_linux::journal::run_journalctl,
        install_root: install_root.to_path_buf(),
        update,
    };
    let agent = run_linux_with(config, u64::MAX, &joining_pause, no_systemctl, terminate, injected);
    let ended = tokio::time::timeout(GUARD, agent)
        .await
        .map_err(|error| format!("hang guard: the agent never ended: {error}"))??;
    Ok(ended)
}


fn injection(orders: Vec<AdminOrder>, stage: StageHookFn) -> UpdateInjection {
    UpdateInjection {
        orders,
        stage,
        hooks: fake_hooks(),
        now: marker_now,
        deadline: ONE_HOUR,
        unit_run: unit_reads_inactive,
        deploy_run: machine_run,
        ..production_update()
    }
}


struct Fresh {
    dir: tempfile::TempDir,
    config: PathBuf,
    root: PathBuf,
    keys: PathBuf,
}


/// A machine with no update in flight, whose release keys accept the test's order.
fn fresh() -> Result<Fresh, Box<dyn Error>> {
    let dir = tempdir()?;
    let config = write_files(dir.path())?;
    plant_machine(dir.path())?;
    let keys = dir.path().join("release-keys.yaml");
    write_keys(&keys, &stage_keys_text(false, STAGE_FAR))?;
    let root = fake_root(dir.path())?;
    Ok(Fresh { dir, config, root, keys })
}


/// Runs the update on the admin worker itself, so that the next order meets the claim as the update left it.
fn update_inline(name: &'static str, job: Job) -> io::Result<()> {
    if name == UPDATE_THREAD {
        job();
        Ok(())
    } else {
        spawn_named(name, job)
    }
}


fn refuse_update(name: &'static str, job: Job) -> io::Result<()> {
    if name == UPDATE_THREAD {
        Err(io::ErrorKind::WouldBlock.into())
    } else {
        spawn_named(name, job)
    }
}


#[tokio::test]
async fn a_deployment_is_busy_during_the_fetch_of_an_update() -> TestResult {
    let _log = scoped_logging();
    let fresh = fresh()?;
    let watched = fresh.dir.path().to_path_buf();
    let inner = update_hook(fresh.keys.clone());
    let stage: StageHookFn = Box::new(move |env| {
        let base = inner(env);
        let fetch = base.fetch;
        StageEnv {
            fetch: Box::new(move |runtime, sha256, size, directory| {
                if wait_until(|| is_settled(&watched, DEPLOY)) {
                    fetch(runtime, sha256, size, directory)
                } else {
                    Err(FetchError::Idle)
                }
            }),
            ..base
        }
    });
    let orders = vec![update_command(FIRST)?, deploy_order(SECOND)];
    let ended = agent_to_its_end(&fresh.config, &fresh.root, spawn_named, injection(orders, stage), std::future::pending()).await?;
    assert_eq!(ended.end, EndReason::Update);
    assert_eq!(settled(fresh.dir.path()), [row(DEPLOY, SECOND, "busy"), row(UPDATE, FIRST, "installing")]);
    assert!(calls(fresh.dir.path()).is_empty());
    Ok(())
}


/// An installer that ends once the update order was answered.
fn held_installer(spec: &DeploySpec, mode: CaptureMode) -> Result<StepResult, DeployRunError> {
    if spec.program == APT_GET_PATH && !wait_until(|| is_settled(&spec.directory, UPDATE)) {
        Err(DeployRunError::Deadline)
    } else {
        machine_run(spec, mode)
    }
}


#[tokio::test]
async fn an_update_is_busy_during_the_installation_of_a_package() -> TestResult {
    let _log = scoped_logging();
    let fresh = fresh()?;
    let (stage, seen) = seen_slot(update_hook(fresh.keys.clone()));
    let watched = fresh.dir.path().to_path_buf();
    let slot = Arc::clone(&seen);
    let terminate = async move {
        let both = reached(|| is_settled(&watched, DEPLOY) && is_held(&slot) == Some(false)).await;
        tracing::info!(both, "deployment settled and slot free");
    };
    let update = UpdateInjection {
        deploy_run: held_installer,
        ..injection(vec![deploy_order(FIRST), update_command(SECOND)?], stage)
    };
    let ended = agent_to_its_end(&fresh.config, &fresh.root, spawn_named, update, terminate).await?;
    assert_eq!(ended.end, EndReason::None);
    assert_eq!(settled(fresh.dir.path()), [row(UPDATE, SECOND, "busy"), row(DEPLOY, FIRST, "ok")]);
    assert_eq!(is_held(&seen), Some(false));
    assert!(!pending(fresh.dir.path()).exists());
    Ok(())
}


#[tokio::test]
async fn a_deployment_runs_after_an_update_that_was_refused_or_failed_or_did_not_start() -> TestResult {
    let _log = scoped_logging();
    let cases: [(SpawnFn, bool, bool, &str); FAILED_UPDATES] = [
        (update_inline, true, true, "bad_signature"),
        (update_inline, false, true, "fetch_failed"),
        (refuse_update, false, false, "fetch_failed"),
    ];
    for (spawn, revoked_order, fetches, word) in cases {
        let fresh = fresh()?;
        let mut order = update_command(FIRST)?;
        if let AdminKind::Update { size, .. } = &mut order.kind {
            *size += u64::from(revoked_order);
        }
        let inner = update_hook(fresh.keys.clone());
        let stage: StageHookFn = Box::new(move |env| StageEnv {
            fetch: Box::new(|_runtime, _sha256, _size, _directory| Err(FetchError::Connect)),
            ..inner(env)
        });
        let (hook, seen) = seen_slot(stage);
        let watched = fresh.dir.path().to_path_buf();
        let slot = Arc::clone(&seen);
        let terminate = async move {
            let both = reached(|| is_settled(&watched, DEPLOY) && is_held(&slot) == Some(false)).await;
            tracing::info!(both, "deployment settled and slot free");
        };
        let ended = agent_to_its_end(
            &fresh.config,
            &fresh.root,
            spawn,
            injection(vec![order, deploy_order(SECOND)], hook),
            terminate,
        )
        .await?;
        assert_eq!(ended.end, EndReason::None);
        assert_eq!(settled(fresh.dir.path()), [row(UPDATE, FIRST, word), row(DEPLOY, SECOND, "ok")], "{word}");
        assert_eq!(fresh.dir.path().join(UPDATE_DIR).exists(), fetches && !revoked_order);
        assert_eq!(is_held(&seen), Some(false), "{word}");
    }
    Ok(())
}


#[tokio::test]
async fn the_claim_of_an_installed_update_is_kept_until_the_process_ends() -> TestResult {
    let _log = scoped_logging();
    let fresh = fresh()?;
    let (stage, seen) = seen_slot(update_hook(fresh.keys.clone()));
    let update = injection(vec![update_command(FIRST)?], stage);
    let ended = agent_to_its_end(&fresh.config, &fresh.root, update_inline, update, std::future::pending()).await?;
    assert_eq!(ended.end, EndReason::Update);
    assert_eq!(settled(fresh.dir.path()), [row(UPDATE, FIRST, "installing")]);
    assert_eq!(seen.get().map(|(_slot, early)| *early), Some(false));
    assert_eq!(is_held(&seen), Some(true));
    Ok(())
}


static ROLLED_BACK_DIR: OnceLock<PathBuf> = OnceLock::new();


/// The rollback cleared its marker: its last flush waits for the answer to the deployment.
fn flush_after_the_answer(directory: &StateDir) -> io::Result<()> {
    let cleared = ROLLED_BACK_DIR.get().filter(|dir| !pending(dir).exists());
    let answered = cleared.is_none_or(|dir| wait_until(|| is_settled(dir, DEPLOY)));
    tracing::info!(answered, "flush");
    agent_linux::update_swap::sync_directory(directory)
}


/// A deployment that got the claim starts once the marker is gone, so that only the claim can refuse it.
fn deploy_after_the_marker(name: &'static str, job: Job) -> io::Result<()> {
    if name == DEPLOY_THREAD {
        spawn_named(
            name,
            Box::new(move || {
                let gone = wait_until(|| ROLLED_BACK_DIR.get().is_some_and(|dir| !pending(dir).exists()));
                tracing::info!(gone, "deployment starts");
                job();
            }),
        )
    } else {
        spawn_named(name, job)
    }
}


#[tokio::test]
async fn a_deployment_between_the_end_of_a_rollback_and_the_end_of_the_agent_is_busy() -> TestResult {
    let _log = scoped_logging();
    let rig = pending_rig(OTHER_VERSION, 0)?;
    plant_machine(rig.dir.path())?;
    ROLLED_BACK_DIR.get_or_init(|| rig.dir.path().to_path_buf());
    let (stage, seen) = seen_slot(Box::new(|env| env));
    let update = UpdateInjection {
        hooks: InstallHooks {
            sync_dir: flush_after_the_answer,
            ..fake_hooks()
        },
        ..injection(vec![deploy_order(FIRST)], stage)
    };
    let ended = agent_to_its_end(&rig.config, &rig.root, deploy_after_the_marker, update, std::future::pending()).await?;
    assert_eq!(ended.end, EndReason::Update);
    assert!(!pending(rig.dir.path()).exists());
    assert_eq!(settled(rig.dir.path()), [row(DEPLOY, FIRST, "busy")]);
    assert!(calls(rig.dir.path()).is_empty());
    assert_eq!(seen.get().map(|(_slot, early)| *early), Some(true));
    assert_eq!(is_held(&seen), Some(true));
    Ok(())
}


fn refuse_settlement(name: &'static str, job: Job) -> io::Result<()> {
    if name == SETTLE_THREAD {
        Err(io::ErrorKind::WouldBlock.into())
    } else {
        spawn_named(name, job)
    }
}


/// Fails once the marker is gone, which only a confirmation does in these runs.
fn flush_fails_without_a_marker(directory: &StateDir) -> io::Result<()> {
    entry_exists(directory, PENDING_FILE)?
        .then_some(())
        .ok_or_else(|| io::ErrorKind::StorageFull.into())
}


fn rename_fails(_from: &StateDir, _name: &str, _to: &StateDir, _new_name: &str) -> io::Result<()> {
    Err(io::ErrorKind::PermissionDenied.into())
}


fn keep_previous(_rig: &PendingRig) -> io::Result<()> {
    Ok(())
}


fn lose_previous(rig: &PendingRig) -> io::Result<()> {
    fs::remove_file(rig.root.join("usr/local/lib/ostyr").join(PREVIOUS_NAME))
}


struct Ending {
    state: Option<&'static str>,
    version: &'static str,
    prepare: fn(&PendingRig) -> io::Result<()>,
    hooks: InstallHooks,
    spawn: SpawnFn,
    marker_left: bool,
}


fn endings() -> [Ending; ENDINGS] {
    let base = |state, version| Ending {
        state,
        version,
        prepare: keep_previous,
        hooks: fake_hooks(),
        spawn: spawn_named,
        marker_left: false,
    };
    [
        base(Some("update_confirmed"), AGENT_LINUX_VERSION),
        Ending {
            prepare: lose_previous,
            ..base(Some("update_rollback_impossible"), OTHER_VERSION)
        },
        Ending {
            hooks: InstallHooks {
                rename: rename_fails,
                ..fake_hooks()
            },
            marker_left: true,
            ..base(Some("update_rollback_failed"), OTHER_VERSION)
        },
        Ending {
            hooks: InstallHooks {
                sync_dir: flush_fails_without_a_marker,
                ..fake_hooks()
            },
            ..base(Some("update_state_corrupt"), AGENT_LINUX_VERSION)
        },
        Ending {
            spawn: refuse_settlement,
            marker_left: true,
            ..base(None, OTHER_VERSION)
        },
    ]
}


#[tokio::test]
async fn every_other_ending_of_a_pending_update_frees_the_claim_while_the_agent_runs() -> TestResult {
    let _log = scoped_logging();
    for ending in endings() {
        let rig = pending_rig(ending.version, 0)?;
        (ending.prepare)(&rig)?;
        let (stage, seen) = seen_slot(Box::new(|env| env));
        let slot = Arc::clone(&seen);
        let freed = Arc::new(AtomicBool::new(false));
        let noted = Arc::clone(&freed);
        let terminate = async move { noted.store(reached(|| is_held(&slot) == Some(false)).await, Ordering::SeqCst) };
        let update = UpdateInjection {
            hooks: ending.hooks,
            answer: answer_heartbeat(),
            ..injection(Vec::new(), stage)
        };
        let ended = agent_to_its_end(&rig.config, &rig.root, ending.spawn, update, terminate).await?;
        assert_eq!(ended.end, EndReason::None);
        assert_eq!(seen.get().map(|(_slot, early)| *early), Some(true), "{:?}", ending.state);
        assert!(freed.load(Ordering::SeqCst), "{:?}", ending.state);
        assert_eq!(pending(rig.dir.path()).exists(), ending.marker_left, "{:?}", ending.state);
        let spool = fs::read_to_string(rig.dir.path().join("spool"))?;
        assert!(ending.state.is_none_or(|state| spool.contains(state)), "{:?}", ending.state);
    }
    Ok(())
}


static BETWEEN_DIR: OnceLock<PathBuf> = OnceLock::new();


/// The marker appears once the deployment holds the claim, before its thread runs.
fn marker_after_the_claim(name: &'static str, job: Job) -> io::Result<()> {
    if name == DEPLOY_THREAD {
        let dir = BETWEEN_DIR.get().ok_or(io::ErrorKind::NotFound)?;
        fs::write(pending(dir), "")?;
    }
    spawn_named(name, job)
}


fn make_update_directory(dir: &Path, mode: u32) -> io::Result<()> {
    let update = dir.join(UPDATE_DIR);
    fs::create_dir(&update)?;
    fs::set_permissions(&update, fs::Permissions::from_mode(mode))
}


async fn deploy_alone(fresh: &Fresh, spawn: SpawnFn) -> Result<Vec<SettledRow>, Box<dyn Error>> {
    let watched = fresh.dir.path().to_path_buf();
    let terminate = async move {
        let answered = reached(|| is_settled(&watched, DEPLOY)).await;
        tracing::info!(answered, "deployment settled");
    };
    let update = injection(vec![deploy_order(FIRST)], Box::new(|env| env));
    agent_to_its_end(&fresh.config, &fresh.root, spawn, update, terminate).await?;
    Ok(settled(fresh.dir.path()))
}


#[tokio::test]
async fn a_marker_that_appears_after_the_claim_still_stops_the_deployment() -> TestResult {
    let _log = scoped_logging();
    let fresh = fresh()?;
    make_update_directory(fresh.dir.path(), PRIVATE)?;
    BETWEEN_DIR.get_or_init(|| fresh.dir.path().to_path_buf());
    assert_eq!(deploy_alone(&fresh, marker_after_the_claim).await?, [row(DEPLOY, FIRST, "busy")]);
    assert!(calls(fresh.dir.path()).is_empty());
    assert!(!fresh.dir.path().join(RECORD).exists());
    Ok(())
}


#[tokio::test]
async fn a_marker_or_an_update_directory_nobody_can_read_stops_a_deployment() -> TestResult {
    let _log = scoped_logging();
    let garbled = fresh()?;
    make_update_directory(garbled.dir.path(), PRIVATE)?;
    fs::write(pending(garbled.dir.path()), "not a marker")?;
    let open = fresh()?;
    make_update_directory(open.dir.path(), SHARED)?;
    let dangling = fresh()?;
    make_update_directory(dangling.dir.path(), PRIVATE)?;
    symlink("nothing-here", pending(dangling.dir.path()))?;
    for fresh in [garbled, open, dangling] {
        assert_eq!(deploy_alone(&fresh, spawn_named).await?, [row(DEPLOY, FIRST, "busy")]);
        assert!(calls(fresh.dir.path()).is_empty());
    }
    Ok(())
}
