use crate::av_scan::{end_av_scan, production_av_scan_env};
use crate::blocking::{on_thread, STATE_SITE, STATE_THREAD};
use crate::capabilities::{announce, read_bounded, SYSTEM_ROOT};
use crate::cgroup_walk::{CgroupEnv, CGROUP2_SUPER_MAGIC, CGROUP_ROOT_PATH, ROOT_UID};
use crate::clamav_state::{production_clamav_state_env, run_clamav_state};
use crate::cursor::open_state_dir;
use crate::deploy::run_step;
use crate::deploy_interrupted::settle_interrupted;
use crate::deploy_slot::production_deploy_env;
use crate::desktop::{production_desktop, DesktopHost, HandoffFns, PRODUCTION_HANDOFF};
use crate::desktop_handoff::RUNTIME_ROOT;
use crate::desktop_unit::announce_desktop;
use crate::disk_health::run_disk_health;
use crate::disks::open_table;
use crate::dispatch::{
    admin_execute_fn, admin_queue, outcome_sink, run_admin_worker, run_with_admin, until_end, AdminEnv, AdminOrder, AGENT_LINUX_VERSION,
};
use crate::docker_logs::{run_docker, DOCKER_CURSOR_SUFFIX};
use crate::error::SourceError;
use crate::exec_events::{now_text, system_offset, ExecSink, NANOS_PER_SECOND_U64};
use crate::exec_path::production_path_env;
use crate::exec_probe::{end_on_spool_error, run_exec_controller, spawn_thread, stop_exec_controller, Controller, ProbeEnv, PRODUCTION_PROBE};
use crate::file_canary::{open_canary, spawn_touch, CanaryEnv};
use crate::file_decoy::{real_resolve, DecoyEnv};
use crate::file_events::own_process;
use crate::fim::look_at_host;
use crate::hostmetrics::{list_names, path_exists, read_identity, statvfs_path};
use crate::journal::{run_journal, run_journalctl, JOURNALCTL_PATH, JOURNAL_CURSOR_SUFFIX};
use crate::kill::{pid_namespace_inode, production_kill_env, read_proc_file, read_self_cgroup_file};
use crate::lanes::{run_lanes, take_up, write_text};
use crate::metrics::run_metrics;
use crate::model::{
    DiskHealthEnv, DockerEnv, EndHandles, EndReason, JournalEnv, LaneEnv, LinuxFile, MetricsEnv, PackageEnv, Paths, RaidEnv, RemoteBook, RemoteEnv,
    RulesEnv, StateDir, SuricataEnv, Totals, UnitsEnv, UpdateEnv, HEALTH_DEADLINE_SECONDS, LINUX_MODULE, NFT_PATH, SYSTEMCTL_PATH,
};
use crate::mount_scan::{created_unseen, production_scan_env, release_unseen, run_mount_scan};
use crate::nft::run_nft;
use crate::packages::{run_packages, MAX_PACKAGE_EVENTS_PER_RUN, PACKAGES_COUNTER_SUFFIX};
use crate::policy::spool_policy_refused;
use crate::policy_change::production_policy_env;
use crate::quarantine::{production_quarantine_env, protected_files};
use crate::raid::{run_raid, BLOCK_DIR_PATH};
use crate::reboot::production_reboot_env;
use crate::remote_addresses::{end_remote, own_addresses, run_remote, END_WAIT_SECONDS, REMOTE_CURSOR_SUFFIX};
use crate::run::run_source;
use crate::sensor::{monotonic_seconds, run_package_command, run_sensor, run_update_command, SensorEnv};
use crate::settings::{
    add_clamav_subscriber, add_disks_subscriber, add_docker_subscriber, add_journal_subscriber, add_remote_subscriber, add_suricata_subscriber,
    add_units_subscriber, open_settings_engine,
};
use crate::shell::{shell_claim, shell_dial, store_path, switch_fn, switch_path};
use crate::site_drain::{production_site_config, run_site_drain, SiteConfig, SiteEnv};
use crate::stop::{consume_marker, end_reason_of, production_stop_env};
use crate::suricata::{run_suricata, store_cursor, SURICATA_CURSOR_SUFFIX};
use crate::suricata_rules::{run_rules, RULES_DATE_PATH};
use crate::types::{
    DeployRunFn, HealthHookFn, JournalRunFn, MonotonicFn, ProbeFn, ReadProcFn, RunFn, ScanHookFn, SharedNamespaces, SpoolLock, StageHookFn,
    UpdateRunFn,
};
use crate::update_confirm::{announce_start, check_start_held, claim_pending, settle_start, WatchEnv};
use crate::update_install::PRODUCTION_INSTALL_ROOT;
use crate::update_stage::{production_stage_env, reap_stage, wall_seconds, StageEnv};
use crate::update_swap::{production_hooks as install_hooks, InstallHooks};
use crate::updates::{run_updates, APT_LISTS_DIR, COUNTER_SUFFIX, MAX_UPDATE_EVENTS_PER_RUN};
use crate::watched_units::run_units;
use agent_channel::agent_app::{load_agent_file, now_seconds, run_agent, AgentFile};
use agent_channel::app::{debounce, keep_signals, reload_context, shared_log_audit};
use agent_channel::blocking::spawn_named;
use agent_channel::model::Executors;
use agent_channel::relay::{endpoint_addresses, HoldDown};
use agent_channel::spool::{line_limit, suffixed, SENDING_SUFFIX};
use agent_channel::spool_dirs::{open_parent, open_spool_dirs, SpoolDirs};
use agent_channel::types::{ExecuteFn, PauseFn, SpawnFn};
use agent_command::model::ResetMemory;
use agent_shell::compose::production_shared;
use agent_shell::hooks::production_hooks;
use agent_shell::model::{SharedHooks, SHELL_ACCOUNT};
use agent_shell::queue::{gated_execute_fn, new_slot, shell_execute_fn};
use agent_shell::session::{attach_fn, run_shell_worker_with, shell_queue};
use arc_swap::ArcSwap;
use core_audit::log::open_file_log;
use core_config::load::load_file;
use core_config::reload::current_config;
use core_config::watch::watch_files;
use hardware_health::smart_run::{run_smartctl, SMARTCTL_PROGRAM};
use hardware_health::types::RunnerFn;
use patch_inventory::limits::default_limits;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::signal::unix::{signal, SignalKind};
use tokio::sync::Notify;


/// Pause between two agent runs; a run ends when its streams end, the next one claims the events spooled meanwhile.
pub const AGENT_CYCLE_SECONDS: u64 = 5;


/// Runs the agent `max_runs` times, every run with the same executors; a failed run is logged and the next one starts after the pause. Returns the runs that succeeded.
pub async fn run_agent_cycles(agent: &AgentFile, checked: &SpoolDirs, max_runs: u64, pause: &PauseFn, executors: &Executors<'_>) -> u64 {
    let hold = HoldDown::default();
    let hold_ref = &hold;
    cycle_runs(max_runs, pause, |memory| run_once(agent, checked, pause, executors, hold_ref, memory)).await
}


/// One production agent run with the process's `ResetMemory`; true when it succeeded, a failure is logged.
pub async fn run_once(
    agent: &AgentFile,
    checked: &SpoolDirs,
    pause: &PauseFn,
    executors: &Executors<'_>,
    hold: &HoldDown,
    memory: Arc<ResetMemory>,
) -> bool {
    run_agent(agent, checked, pause, executors, hold, &memory)
        .await
        .inspect_err(|error| tracing::warn!(%error, "agent run failed"))
        .is_ok()
}


/// The loop of `run_agent_cycles`: one `ResetMemory` for the whole process, handed to every run; returns the runs that succeeded.
pub async fn cycle_runs<Run, Outcome>(max_runs: u64, pause: &PauseFn, run: Run) -> u64
where
    Run: Fn(Arc<ResetMemory>) -> Outcome,
    Outcome: Future<Output = bool>,
{
    let mut succeeded = 0;
    let memory = Arc::new(ResetMemory::default());
    for _ in 0..max_runs {
        succeeded += u64::from(run(Arc::clone(&memory)).await);
        pause(Duration::from_secs(AGENT_CYCLE_SECONDS)).await;
    }
    succeeded
}


pub fn source_paths(file: &LinuxFile, agent: &AgentFile, spawn: SpawnFn, host: Option<String>, monotonic: MonotonicFn) -> Paths {
    Paths {
        export: file.export_path.clone(),
        cursor_file: file.cursor_file.clone(),
        spool: agent.spool_file.clone(),
        sending: suffixed(&agent.spool_file, SENDING_SUFFIX),
        lock: SpoolLock::default(),
        spawn,
        host,
        monotonic,
        look: look_at_host,
    }
}


/// An authorised stop ends the agent with its own marker whatever else failed while it wound down (the errors are logged); any other end is as it was.
pub fn end_totals(reason: EndReason, ended: Result<Totals, SourceError>) -> Result<Totals, SourceError> {
    if reason != EndReason::None {
        ended
            .inspect_err(|error| tracing::error!(%error, "error while ending on an authorised stop"))
            .ok();
        Ok(Totals {
            end: reason,
            ..Totals::default()
        })
    } else {
        ended
    }
}


/// What a test replaces in `run_linux_with`: the probe, the thread spawner and the site collector drain's root and steps.
pub struct Injected {
    pub probe: ProbeFn,
    pub spawn: SpawnFn,
    pub site: SiteConfig,
    pub journal: JournalRunFn,
    pub install_root: PathBuf,
    pub update: UpdateInjection,
    pub desktop_root: PathBuf,
    pub desktop_handoff: HandoffFns,
    pub read_cgroup: ReadProcFn,
    pub monotonic: MonotonicFn,
    pub rules_date: PathBuf,
    pub block_dir: PathBuf,
    pub smartctl: PathBuf,
    pub smart_runner: RunnerFn,
}


/// What a test adds to the update path: verified orders queued before the workers start, a rewrite of the update environment, the install hooks of the start check and the watchdog, the wall clock, the health deadline, a rewrite of the scan environment and a call that answers the heartbeat through the executors' own notify.
pub struct UpdateInjection {
    pub orders: Vec<AdminOrder>,
    pub stage: StageHookFn,
    pub hooks: InstallHooks,
    pub now: fn() -> u64,
    pub deadline: Duration,
    pub answer: HealthHookFn,
    pub unit_run: UpdateRunFn,
    pub run: UpdateRunFn,
    pub deploy_run: DeployRunFn,
    pub scan: ScanHookFn,
}


/// The production update path: no queued order, the update environment as built.
pub fn production_update() -> UpdateInjection {
    UpdateInjection {
        orders: Vec::new(),
        stage: Box::new(|env| env),
        hooks: install_hooks(),
        now: wall_seconds,
        deadline: Duration::from_secs(HEALTH_DEADLINE_SECONDS),
        answer: Box::new(|_executors| ()),
        unit_run: run_update_command,
        run: run_update_command,
        deploy_run: run_step,
        scan: Box::new(|env| env),
    }
}


/// The Linux agent with the production probe, ended cleanly by SIGTERM (the systemd stop): the handler is installed before anything starts.
pub async fn run_linux(path: &Path, max_polls: u64, pause: &PauseFn, run: RunFn) -> Result<Totals, SourceError> {
    run_linux_rooted(path, max_polls, pause, run, Path::new(RUNTIME_ROOT)).await
}


/// `run_linux` with the runtime root the desktop handoff sweep and writes use (production: `RUNTIME_ROOT`, tests: a scratch directory).
pub async fn run_linux_rooted(path: &Path, max_polls: u64, pause: &PauseFn, run: RunFn, desktop_root: &Path) -> Result<Totals, SourceError> {
    let mut terminated = signal(SignalKind::terminate())?;
    run_linux_with(
        path,
        max_polls,
        pause,
        run,
        async move {
            terminated.recv().await;
        },
        production_injected(desktop_root.to_path_buf()),
    )
    .await
}


/// The production reader of `/proc/<pid>/cgroup` for exec events.
pub const PRODUCTION_READ_CGROUP: ReadProcFn = read_proc_file;


/// The cgroup side of the exec sink in production: the real cgroup2 mount, owned by root, on the monotonic clock.
pub fn production_cgroup_env() -> CgroupEnv {
    CgroupEnv {
        root: PathBuf::from(CGROUP_ROOT_PATH),
        fs_magic: CGROUP2_SUPER_MAGIC,
        trusted_uid: ROOT_UID,
        now_ns: monotonic_nanos,
    }
}


/// Monotonic nanoseconds from the kernel clock the exec records use.
pub fn monotonic_nanos(_root: &std::path::Path) -> u64 {
    let now = rustix::time::clock_gettime(rustix::time::ClockId::Monotonic);
    now.tv_sec
        .unsigned_abs()
        .saturating_mul(NANOS_PER_SECOND_U64)
        .saturating_add(now.tv_nsec.unsigned_abs())
}


/// The production injections `run_linux_rooted` hands to `run_linux_with`.
pub fn production_injected(desktop_root: PathBuf) -> Injected {
    Injected {
        probe: PRODUCTION_PROBE,
        spawn: spawn_named,
        site: production_site_config(),
        journal: run_journalctl,
        install_root: PathBuf::from(PRODUCTION_INSTALL_ROOT),
        update: production_update(),
        desktop_root,
        desktop_handoff: PRODUCTION_HANDOFF,
        read_cgroup: PRODUCTION_READ_CGROUP,
        monotonic: monotonic_seconds,
        rules_date: PathBuf::from(RULES_DATE_PATH),
        block_dir: PathBuf::from(BLOCK_DIR_PATH),
        smartctl: PathBuf::from(SMARTCTL_PROGRAM),
        smart_runner: run_smartctl,
    }
}


/// The executors the Linux agent routes commands to, carrying the compiled agent version the heartbeats report.
pub fn production_executors<'a>(
    shell: &'a ExecuteFn<'a>,
    desktop: &'a ExecuteFn<'a>,
    admin: &'a ExecuteFn<'a>,
    restart: &'a Notify,
    healthy: &'a Notify,
) -> Executors<'a> {
    Executors {
        shell: Some(shell),
        desktop: Some(desktop),
        ping: Some(admin),
        collect_status: Some(admin),
        isolate: Some(admin),
        kill: Some(admin),
        reboot: Some(admin),
        stop: Some(admin),
        quarantine: Some(admin),
        av_scan: Some(admin),
        update: Some(admin),
        change_policy: Some(admin),
        deploy: Some(admin),
        restart: Some(restart),
        healthy: Some(healthy),
        version: AGENT_LINUX_VERSION,
    }
}


/// The Linux agent: the Tetragon source and the agent channel side by side. Only `settings` of the file is live-reloaded (file watch and `SIGHUP`). Every end (streams done, a producer's error, `terminate`) goes through `stop_exec_controller`, so the probe is stopped and joined and its unload audited before this returns; `terminate` is a clean end.
pub async fn run_linux_with(
    path: &Path,
    max_polls: u64,
    pause: &PauseFn,
    run: RunFn,
    terminate: impl Future<Output = ()>,
    injected: Injected,
) -> Result<Totals, SourceError> {
    let Injected {
        probe,
        spawn,
        site,
        journal,
        install_root,
        update,
        desktop_root,
        desktop_handoff,
        read_cgroup,
        monotonic,
        rules_date,
        block_dir,
        smartctl,
        smart_runner,
    } = injected;
    let file = load_file::<LinuxFile>(path)?;
    let agent = load_agent_file(&file.agent_file)?;
    let dirs = open_spool_dirs(&agent)?;
    tracing::info!(version = AGENT_LINUX_VERSION, "agent started");
    let _audit_dir = open_parent(&file.audit_file)?;
    let log = Arc::new(open_file_log(&file.audit_file)?);
    let context = reload_context(path, LINUX_MODULE, &agent.tenant, "agent-linux-reload");
    let (mut engine, shared, sensor_settings, update_settings, _osquery, metrics_settings, exec_probe_settings, package_settings) =
        open_settings_engine(path.to_path_buf(), shared_log_audit(&log), context)?;
    let journal_settings = add_journal_subscriber(&mut engine);
    let suricata_settings = add_suricata_subscriber(&mut engine);
    let unit_settings = add_units_subscriber(&mut engine);
    let remote_settings = add_remote_subscriber(&mut engine);
    let clamav_settings = add_clamav_subscriber(&mut engine);
    let docker_settings = add_docker_subscriber(&mut engine);
    let disk_settings = add_disks_subscriber(&mut engine);
    let reloadable = Arc::new(engine);
    let _watch = watch_files(Arc::clone(&reloadable), std::slice::from_ref(&path.to_path_buf()), debounce())?;
    let _signals = keep_signals(Arc::clone(&reloadable))?;
    let host = read_identity(Path::new(SYSTEM_ROOT), read_bounded).name;
    let paths = source_paths(&file, &agent, spawn, host.clone(), monotonic);
    take_up(&paths.lock, &paths.spool, shared.load().max_spool_bytes)?;
    let stop_env = production_stop_env(paths.spool.clone(), Arc::clone(&paths.lock), now_text, host.clone());
    announce(
        Path::new(SYSTEM_ROOT),
        &paths.spool,
        &paths.lock,
        read_bounded,
        now_seconds(),
        host.as_deref(),
    )?;
    announce_desktop(update.unit_run, &paths.spool, &paths.lock).await?;
    spool_policy_refused(current_config(&reloadable).policy_refused, &paths.spool, &paths.lock)?;
    let source = Box::pin(async {
        run_source(&shared, &paths, line_limit(&agent), max_polls, pause)
            .await
            .inspect_err(|error| tracing::error!(%error, "source failed, the agent stops"))
    });
    let enabled = switch_fn(switch_path(path));
    let dial = shell_dial(&agent);
    let claim = shell_claim(&agent);
    let attach = attach_fn();
    let slot = new_slot();
    let (queue, orders) = shell_queue();
    let executor = gated_execute_fn(Arc::clone(&enabled), shell_execute_fn(Arc::clone(&slot), queue));
    let shell_shared = production_shared(
        agent.agent_id.clone(),
        store_path(&file.cursor_file),
        SharedHooks {
            clock: &now_seconds,
            dial: dial.as_ref(),
            claim: claim.as_ref(),
            attach: attach.as_ref(),
            enabled: enabled.as_ref(),
        },
    );
    let shell = Box::pin(async { Ok::<u64, SourceError>(run_shell_worker_with(orders, slot, &shell_shared, SHELL_ACCOUNT, production_hooks).await) });
    let (desktop_executor, desktop) = production_desktop(
        path,
        &agent,
        DesktopHost {
            root: desktop_root,
            handoff: desktop_handoff,
        },
        shared_log_audit(&log),
        update.unit_run,
        spawn,
        pause,
    );
    let (agent_ref, dirs_ref) = (&agent, &dirs);
    let restart = Notify::new();
    let restart_ref = &restart;
    let (admin_queue_sender, admin_orders) = admin_queue();
    let UpdateInjection {
        orders: queued,
        stage,
        hooks,
        now,
        deadline,
        answer,
        unit_run: clamav_run,
        run: update_run,
        deploy_run,
        scan,
    } = update;
    let healthy = Notify::new();
    let healthy_ref = &healthy;
    queued.into_iter().for_each(|order| {
        admin_queue_sender
            .try_send(order)
            .inspect_err(|error| tracing::warn!(%error, "injected order not queued"))
            .ok();
    });
    let admin_executor = admin_execute_fn(admin_queue_sender, Arc::clone(&stop_env.latch));
    let cycles = Box::pin(async move {
        let executors = production_executors(
            executor.as_ref(),
            desktop_executor.as_ref(),
            admin_executor.as_ref(),
            restart_ref,
            healthy_ref,
        );
        answer(&executors);
        let runs = run_agent_cycles(agent_ref, dirs_ref, max_polls, pause, &executors).await;
        drop(executor);
        drop(desktop_executor);
        drop(admin_executor);
        Ok::<u64, SourceError>(runs)
    });
    let env = SensorEnv {
        systemctl: PathBuf::from(SYSTEMCTL_PATH),
        export: file.export_path.clone(),
        spool: agent.spool_file.clone(),
        lock: Arc::clone(&paths.lock),
        tenant: agent.tenant.clone(),
        credentials_file: file.credentials_path.clone(),
        run,
        spawn,
        host: host.clone(),
        source: Arc::clone(&shared),
    };
    let sensor_audit = shared_log_audit(&log);
    let sensor = Box::pin(async {
        run_sensor(
            &sensor_settings,
            &env,
            sensor_audit.as_ref(),
            max_polls,
            pause,
            &monotonic_seconds,
            &now_seconds,
        )
        .await
        .map(|_| ())
    });
    let cursor_file = file.cursor_file.clone();
    let state = on_thread(spawn, STATE_SITE, STATE_THREAD, move || open_state_dir(&cursor_file)).await??;
    consume_marker(&stop_env, &state, rustix::process::geteuid().as_raw())?;
    let canary = CanaryEnv {
        target: open_canary(&state, &file.cursor_file),
        fallback: file.cursor_file.parent().map(|directory| directory.join(".")),
        spawn: spawn_touch,
    };
    let admin_state = StateDir {
        handle: state.handle.try_clone()?,
    };
    let package_state = StateDir {
        handle: state.handle.try_clone()?,
    };
    let site_state = StateDir {
        handle: state.handle.try_clone()?,
    };
    let journal_state = StateDir {
        handle: state.handle.try_clone()?,
    };
    let suricata_state = StateDir {
        handle: state.handle.try_clone()?,
    };
    let docker_state = StateDir {
        handle: state.handle.try_clone()?,
    };
    let policy_state = StateDir {
        handle: state.handle.try_clone()?,
    };
    let update_state = StateDir {
        handle: state.handle.try_clone()?,
    };
    let watch_state = StateDir {
        handle: state.handle.try_clone()?,
    };
    let deploy_state = StateDir {
        handle: state.handle.try_clone()?,
    };
    let scan_state = StateDir {
        handle: state.handle.try_clone()?,
    };
    let channel_addresses = endpoint_addresses(&agent)?;
    let kill_env = production_kill_env(read_self_cgroup_file);
    let reboot_env = production_reboot_env();
    let quarantine_audit: Arc<core_config::types::SharedAuditFn> = Arc::from(shared_log_audit(&log));
    let quarantine_env = production_quarantine_env(
        protected_files(path, &file, &agent, &file.agent_file),
        kill_env.own_cgroup.as_deref(),
        quarantine_audit,
    );
    let admin_audit = shared_log_audit(&log);
    let av_scan_env = Arc::new(scan(production_av_scan_env(
        clamav_settings,
        quarantine_env.clone(),
        scan_state,
        agent.tenant.clone(),
        Arc::from(shared_log_audit(&log)),
        Arc::new(outcome_sink(&paths, &shared)),
        host.clone(),
    )));
    let clamav_state_env = Arc::new(production_clamav_state_env(Arc::clone(&av_scan_env), clamav_run));
    let clamav_state = Box::pin(run_clamav_state(&clamav_state_env, max_polls, pause, &monotonic, &now_seconds));
    let policy_env = Arc::new(production_policy_env(
        Arc::clone(&reloadable),
        path.to_path_buf(),
        Arc::new(policy_state),
        agent.tenant.clone(),
        Arc::from(shared_log_audit(&log)),
        Arc::new(outcome_sink(&paths, &shared)),
    ));
    let update_state_path = file.cursor_file.parent().unwrap_or(Path::new(".")).to_path_buf();
    let deploy_env = Arc::new(production_deploy_env(
        agent.tenant.clone(),
        Arc::from(shared_log_audit(&log)),
        Arc::new(outcome_sink(&paths, &shared)),
        update_state_path.clone(),
        deploy_state,
        deploy_run,
    ));
    settle_interrupted(&deploy_env).await;
    let (start_outcome, start_lock) = check_start_held(&update_state, &install_root, &hooks);
    let start_claim = claim_pending(&start_outcome, &deploy_env.slot);
    announce_start(&start_outcome, &paths.spool, &paths.lock, &now_text());
    reap_stage(&update_state)
        .inspect_err(|error| tracing::warn!(%error, "update stage directory not emptied at start"))
        .ok();
    let watch_env = WatchEnv {
        state: Arc::new(watch_state),
        root: install_root.clone(),
        hooks,
        spool: paths.spool.clone(),
        lock: Arc::clone(&paths.lock),
        healthy: healthy_ref,
        deadline,
        now,
        version: AGENT_LINUX_VERSION,
        end: EndHandles {
            reason: Arc::clone(&stop_env.end_reason),
            requested: Arc::clone(&stop_env.end_requested),
        },
        spawn,
    };
    let watch = Box::pin(async {
        settle_start(&watch_env, &start_outcome, start_lock, start_claim).await;
        Ok::<(), SourceError>(())
    });
    let stage_env = Arc::new(stage(StageEnv {
        install_root: install_root.clone(),
        slot: deploy_env.slot.clone(),
        ..production_stage_env(
            update_state_path,
            Arc::new(update_state),
            agent.tenant.clone(),
            Arc::from(shared_log_audit(&log)),
            Arc::new(outcome_sink(&paths, &shared)),
            Arc::from(shell_dial(&agent)),
            EndHandles {
                reason: Arc::clone(&stop_env.end_reason),
                requested: Arc::clone(&stop_env.end_requested),
            },
        )
    }));
    let outcomes = outcome_sink(&paths, &shared);
    let admin_env = AdminEnv {
        run: run_nft,
        nft: Path::new(NFT_PATH),
        state: &admin_state,
        tenant: &agent.tenant,
        audit: admin_audit.as_ref(),
        settings_file: path,
        channel: &channel_addresses,
        restart: restart_ref,
        kill: &kill_env,
        reboot: &reboot_env,
        stop: &stop_env,
        quarantine: &quarantine_env,
        outcomes: &outcomes,
        policy: &policy_env,
        update: &stage_env,
        deploy: &deploy_env,
        av_scan: &av_scan_env,
    };
    let stopping = AtomicBool::new(false);
    let admin = run_admin_worker(admin_orders, &admin_env, &stopping);
    let update_env = UpdateEnv {
        lists_dir: APT_LISTS_DIR.into(),
        spool: paths.spool.clone(),
        sending: paths.sending.clone(),
        counter_file: suffixed(&file.cursor_file, COUNTER_SUFFIX),
        state: Arc::new(state),
        lock: Arc::clone(&paths.lock),
        tenant: agent.tenant.clone(),
        device_id: agent.agent_id.clone(),
        line_limit: line_limit(&agent),
        max_events: MAX_UPDATE_EVENTS_PER_RUN,
        limits: default_limits(),
        run: update_run,
        stamp: now_text,
        spawn,
        host: host.clone(),
    };
    let updates = Box::pin(async {
        run_updates(&update_settings, &shared, &update_env, max_polls, pause, &monotonic_seconds, &now_seconds)
            .await
            .map(|_| ())
    });
    let package_env = PackageEnv {
        root: PathBuf::from(SYSTEM_ROOT),
        read: read_bounded,
        spool: paths.spool.clone(),
        sending: paths.sending.clone(),
        counter_file: suffixed(&file.cursor_file, PACKAGES_COUNTER_SUFFIX),
        state: Arc::new(package_state),
        lock: Arc::clone(&paths.lock),
        line_limit: line_limit(&agent),
        max_events: MAX_PACKAGE_EVENTS_PER_RUN,
        run: run_package_command,
        stamp: now_text,
        spawn,
    };
    let packages = Box::pin(async {
        run_packages(
            &package_settings,
            &shared,
            &package_env,
            max_polls,
            pause,
            &monotonic_seconds,
            &now_seconds,
        )
        .await
        .map(|_| ())
    });
    let journal_env = JournalEnv {
        program: PathBuf::from(JOURNALCTL_PATH),
        spool: paths.spool.clone(),
        sending: paths.sending.clone(),
        cursor_file: suffixed(&file.cursor_file, JOURNAL_CURSOR_SUFFIX),
        state: Arc::new(journal_state),
        lock: Arc::clone(&paths.lock),
        line_limit: line_limit(&agent),
        run: journal,
        spawn,
        host: host.clone(),
    };
    let journal_source = Box::pin(async {
        run_journal(
            &journal_settings,
            &shared,
            &journal_env,
            max_polls,
            pause,
            &monotonic_seconds,
            &now_seconds,
        )
        .await
        .map(|_| ())
    });
    let suricata_env = SuricataEnv {
        spool: paths.spool.clone(),
        sending: paths.sending.clone(),
        cursor_file: suffixed(&file.cursor_file, SURICATA_CURSOR_SUFFIX),
        state: Arc::new(suricata_state),
        lock: Arc::clone(&paths.lock),
        line_limit: line_limit(&agent),
        spawn,
        host: host.clone(),
        store: store_cursor,
    };
    let remote_env = Arc::new(RemoteEnv {
        file: SuricataEnv {
            cursor_file: suffixed(&file.cursor_file, REMOTE_CURSOR_SUFFIX),
            ..suricata_env.clone()
        },
        book: parking_lot::Mutex::new(RemoteBook::default()),
        own: own_addresses,
    });
    let remote_source = Box::pin(run_remote(
        &remote_settings,
        &shared,
        &remote_env,
        max_polls,
        pause,
        &monotonic_seconds,
        &now_seconds,
    ));
    let suricata_source = Box::pin(async {
        run_suricata(&suricata_settings, &shared, &suricata_env, max_polls, pause, &monotonic_seconds)
            .await
            .map(|_| ())
    });
    let rules_env = Arc::new(RulesEnv {
        path: rules_date,
        spool: paths.spool.clone(),
        sending: paths.sending.clone(),
        lock: Arc::clone(&paths.lock),
        spawn,
        host: host.clone(),
    });
    let suricata_rules = Box::pin(run_rules(
        &suricata_settings,
        &shared,
        &rules_env,
        max_polls,
        pause,
        &monotonic,
        &now_seconds,
    ));
    let units_env = Arc::new(UnitsEnv {
        run,
        spool: paths.spool.clone(),
        sending: paths.sending.clone(),
        lock: Arc::clone(&paths.lock),
        spawn,
        host: host.clone(),
    });
    let watched_units = Box::pin(run_units(&unit_settings, &shared, &units_env, max_polls, pause, &monotonic));
    let raid_env = Arc::new(RaidEnv {
        block_dir,
        read: read_bounded,
        list: list_names,
        exists: path_exists,
        spool: paths.spool.clone(),
        sending: paths.sending.clone(),
        lock: Arc::clone(&paths.lock),
        spawn,
        host: host.clone(),
    });
    let raid = Box::pin(run_raid(&shared, &raid_env, max_polls, pause, &monotonic));
    let disk_env = Arc::new(DiskHealthEnv {
        program: smartctl,
        runner: smart_runner,
        spool: paths.spool.clone(),
        sending: paths.sending.clone(),
        lock: Arc::clone(&paths.lock),
        spawn,
        host: host.clone(),
    });
    let disk_health = Box::pin(run_disk_health(&disk_settings, &shared, &disk_env, max_polls, pause, &monotonic));
    let docker_env = DockerEnv {
        spool: paths.spool.clone(),
        sending: paths.sending.clone(),
        cursor_file: suffixed(&file.cursor_file, DOCKER_CURSOR_SUFFIX),
        state: Arc::new(docker_state),
        lock: Arc::clone(&paths.lock),
        line_limit: line_limit(&agent),
        spawn,
        host: host.clone(),
        store: crate::docker_logs::store_cursor,
        read_names: crate::docker_names::read_names,
    };
    let docker_source = Box::pin(async {
        run_docker(&docker_settings, &shared, &docker_env, max_polls, pause, &monotonic_seconds)
            .await
            .map(|_| ())
    });
    let metrics_env = MetricsEnv {
        root: PathBuf::from(SYSTEM_ROOT),
        spool: paths.spool.clone(),
        sending: paths.sending.clone(),
        lock: Arc::clone(&paths.lock),
        line_limit: line_limit(&agent),
        read: read_bounded,
        stat: statvfs_path,
        table: open_table,
        exists: path_exists,
        list: list_names,
        spawn,
    };
    let metrics = Box::pin(async {
        run_metrics(&metrics_settings, &shared, &metrics_env, max_polls, pause, &monotonic_seconds)
            .await
            .map(|_| ())
    });
    let site_env = Arc::new(SiteEnv {
        config: site,
        spool: paths.spool.clone(),
        sending: paths.sending.clone(),
        lock: Arc::clone(&paths.lock),
        state: Arc::new(site_state),
        settings: Arc::clone(&shared),
        line_limit: line_limit(&agent),
        spawn,
    });
    let lane_env = Arc::new(LaneEnv {
        spool: paths.spool.clone(),
        sending: paths.sending.clone(),
        lock: Arc::clone(&paths.lock),
        settings: Arc::clone(&shared),
        monotonic,
        spawn,
        write: write_text,
        host: host.clone(),
    });
    let lanes = Box::pin(run_lanes(lane_env, max_polls, pause));
    let site_drain = Box::pin(run_site_drain(site_env, max_polls, pause));
    let namespaces = SharedNamespaces::default();
    let mount_scan = Box::pin(run_mount_scan(production_scan_env(spawn), Arc::clone(&namespaces), max_polls, pause));
    let exec_env = ProbeEnv {
        tenant: agent.tenant.clone(),
        probe,
        spawn: spawn_thread,
        worker: spawn,
        canary,
        decoys: DecoyEnv {
            settings: Arc::clone(&exec_probe_settings),
            index: Arc::new(ArcSwap::from_pointee(Vec::new())),
            counts: Arc::default(),
            resolve: real_resolve,
        },
        sink: ExecSink {
            spool: paths.spool.clone(),
            sending: paths.sending.clone(),
            lock: Arc::clone(&paths.lock),
            settings: Arc::clone(&shared),
            offset: system_offset,
            monotonic: monotonic_seconds,
            line_limit: line_limit(&agent),
            own: own_process(pid_namespace_inode, std::process::id()),
            host: host.clone(),
            read_cgroup,
            paths: production_path_env(),
            cgroup: production_cgroup_env(),
            docker: Arc::clone(&docker_settings),
            namespaces: Arc::clone(&namespaces),
            created_unseen: created_unseen(release_unseen),
        },
    };
    let exec_audit = shared_log_audit(&log);
    let mut controller = Controller::default();
    let exec_probe = Box::pin(async {
        let ended = run_exec_controller(
            &mut controller,
            &exec_probe_settings,
            &exec_env,
            exec_audit.as_ref(),
            max_polls,
            pause,
            &monotonic_seconds,
        )
        .await;
        end_on_spool_error(ended)?;
        Ok::<(), SourceError>(())
    });
    let producers = async {
        tokio::try_join!(
            source,
            cycles,
            sensor,
            updates,
            packages,
            journal_source,
            suricata_source,
            suricata_rules,
            remote_source,
            docker_source,
            metrics,
            shell,
            desktop,
            exec_probe,
            site_drain,
            lanes,
            mount_scan,
            watched_units,
            raid,
            disk_health,
            clamav_state,
            watch
        )
    };
    let outcome = run_with_admin(producers, admin, until_end(terminate, &stop_env.end_requested), &stopping).await;
    end_av_scan(&av_scan_env, stopping.load(Ordering::SeqCst)).await;
    end_remote(&remote_env, shared.load().max_spool_bytes, Duration::from_secs(END_WAIT_SECONDS));
    let stopped = stop_exec_controller(controller, &exec_env, exec_audit.as_ref(), pause).await;
    let stop_result = end_on_spool_error(stopped);
    let finished = match outcome {
        Some(joined) => joined.map(
            |(totals, runs, (), (), (), (), (), (), (), (), (), _handled, _desktop_handled, (), (), (), (), (), (), (), (), ())| Totals {
                agent_runs: runs,
                ..totals
            },
        ),
        None => {
            tracing::info!("terminated, the agent stops");
            Ok(Totals::default())
        }
    };
    end_totals(
        end_reason_of(&stop_env.end_reason),
        finished.and_then(|totals| stop_result.map(|()| totals)),
    )
}
