use crate::support::scoped_logging;
use crate::types::{ExecStateRow, Job, StateRow, TestResult};
use agent_channel::app::{reload_context, shared_log_audit};
use agent_channel::blocking::spawn_named;
use agent_channel::types::PauseFuture;
use agent_linux::error::SourceError;
use agent_linux::exec_events::ThreadDelivery;
use agent_linux::exec_events::{status_timestamp, Delivery, ExecSink, STATUS_INTERVAL_SECONDS};
use agent_linux::exec_probe::{
    audit_file_loads, deliver_decoy_losses, end_on_spool_error, file_step, finish, join_ended, named_entry, not_built, observe, probe_entry, record,
    run_exec_controller, settle_ended, settle_file, spawn_thread, start, start_append, start_if_due, stop_exec_controller, tick, Attached,
    Controller, FileStep, ProbeEnv, ProbeRun, ACTION_EXEC_STATE, ACTION_FILE_LOAD, ACTION_FILE_STATE, ACTION_FILE_UNLOAD, ACTION_LOAD, ACTION_UNLOAD,
    AUDIT_TARGET, EXEC_PROBE_JOIN_POLL_MILLIS, EXEC_PROBE_LOAD_DEADLINE_SECONDS, EXEC_PROBE_RETRY_SECONDS, PRODUCTION_PROBE, RESULT_ABANDONED,
    RESULT_ATTACHED, RESULT_FAILED, RESULT_LOADED, RESULT_UNLOADED, RESULT_UNLOAD_UNKNOWN, STATUS_THREAD, THREAD_SILENT_SECONDS,
};
use agent_linux::file_canary::{spawn_touch, CanaryEnv, CanaryState, CanaryTarget, FILE_CANARY_DRAINS};
use agent_linux::file_decoy::{DecoyBook, DecoyEnv, DecoyOwed, DECOY_REFRESH_SECONDS};
use agent_linux::file_document::DocumentWindows;
use agent_linux::file_events::{FileDelivery, FileHealth, OwnProcess};
use agent_linux::file_group::FileGroups;
use agent_linux::file_program::StartTable;
use agent_linux::model::{ExecProbeSettings, SourceSettings};
use agent_linux::settings::{open_settings_engine, settings_state};
use agent_linux::types::{DecoyWanted, ProbeFn, ProbeJob, ProbeResult, SpoolLock};
use arc_swap::ArcSwap;
use core_audit::log::open_file_log;
use core_audit::model::Outcome;
use core_config::load::load_file;
use core_config::reload::{reload, ReloadOutcome};
use core_config::types::SharedAuditFn;
use ebpf_probes::decoy::DecoyHit;
use ebpf_probes::decoy_fs::{DecoyError, DecoyFile, DecoySet};
use ebpf_probes::drain::{DrainReport, Drained, KernelDropped, ProbeDrain, ProbeDrained, RecursionMisses};
use ebpf_probes::error::{FileProbeUnavailable, LoadError};
use ebpf_probes::object::ObjectError;
use ebpf_probes::record::{decode_exec, ExecRecord, FileRecord, FilenameStatus, EXEC_RECORD_BYTES};
use ebpf_probes::types::DecoyKey;
use std::fs;
use std::io;
use std::os::fd::AsFd;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::channel;
use std::sync::{Arc, OnceLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use tempfile::tempdir;


const THREE_RECORDS: u64 = 3;


const TWO_BAD_TIMES: u64 = 2;


const SPIN_CAP: u32 = 60_000;


const HANG_GUARD: Duration = Duration::from_secs(600);


const ENVELOPE_LIMIT: usize = 1_048_576;


const OWN_PID: u32 = 1_000_000;


const FILE_LIMITED: u64 = 5;


const FILE_DELIVERIES: usize = 2;


const FILE_SPOOL_BYTES: u64 = 1_048_576;


const FILE_PID: u32 = 7;


const FILE_UID: u32 = 1000;


const FILE_FLAGS: u32 = 2;


const FILE_DEVICE: u32 = 3;


const FILE_INODE: u64 = 4;


const FILE_NAMESPACE: u32 = 5;


const FILE_NANOS: u64 = 1_000_000_000;


const FIRST_DELIVERY: usize = 2;


const SECOND_DELIVERY: usize = 3;


const EPERM: i32 = 1;


const TICKS: u64 = 2;


const FIXED_OFFSET_NANOS: i128 = 1_700_000_000_000_000_000;


const HUNG_TICK_SECONDS: u64 = 10;


const SETTINGS_HEAD: &str = "agent_file: /a\nexport_path: /e\ncursor_file: /c\naudit_file: /l\n";


fn drained(count: usize) -> Result<Drained, Box<dyn std::error::Error>> {
    let record = ExecRecord {
        pid: 1,
        ..decode_exec(&[0; EXEC_RECORD_BYTES])?
    };
    Ok(Drained {
        records: vec![record; count],
        report: DrainReport {
            delivered: count,
            refused: 0,
            first_refused_len: None,
            limited: 0,
            kernel_dropped: KernelDropped::Counted(0),
            recursion_misses: RecursionMisses::Counted(0),
            more_pending: false,
        },
    })
}


fn poll_of(drained: Drained) -> Vec<ProbeDrain> {
    vec![ProbeDrain {
        name: "exec",
        drained: ProbeDrained::Exec(drained),
        own_skipped: None,
        decoy_hits: None,
        decoy_drained: None,
    }]
}


fn sleep_while(mut holding: impl FnMut() -> bool) {
    let deadline = Instant::now() + HANG_GUARD;
    std::iter::repeat(())
        .take_while(|()| holding() && Instant::now() < deadline)
        .for_each(|()| std::thread::sleep(Duration::from_millis(1)));
}


fn spin_until_stop(stop: &AtomicBool) {
    sleep_while(|| !stop.load(Ordering::Relaxed));
}


fn probe_loaded(
    stop: &AtomicBool,
    _max_polls: u32,
    _own_tgid: u32,
    _decoys: DecoyWanted<'_>,
    _attached: &mut dyn FnMut(&[FileProbeUnavailable], bool),
    deliver: &mut dyn FnMut(Vec<ProbeDrain>),
) -> ProbeResult {
    [FIRST_DELIVERY, SECOND_DELIVERY]
        .into_iter()
        .filter_map(|count| drained(count).ok())
        .map(poll_of)
        .for_each(&mut *deliver);
    spin_until_stop(stop);
    Ok(1)
}


fn probe_attached_only(
    stop: &AtomicBool,
    _max_polls: u32,
    _own_tgid: u32,
    _decoys: DecoyWanted<'_>,
    attached: &mut dyn FnMut(&[FileProbeUnavailable], bool),
    _deliver: &mut dyn FnMut(Vec<ProbeDrain>),
) -> ProbeResult {
    attached(&[], false);
    spin_until_stop(stop);
    Ok(0)
}


fn probe_slow(
    stop: &AtomicBool,
    _max_polls: u32,
    _own_tgid: u32,
    _decoys: DecoyWanted<'_>,
    _attached: &mut dyn FnMut(&[FileProbeUnavailable], bool),
    _deliver: &mut dyn FnMut(Vec<ProbeDrain>),
) -> ProbeResult {
    spin_until_stop(stop);
    Ok(0)
}


fn probe_failing(
    _stop: &AtomicBool,
    _max_polls: u32,
    _own_tgid: u32,
    _decoys: DecoyWanted<'_>,
    _attached: &mut dyn FnMut(&[FileProbeUnavailable], bool),
    _deliver: &mut dyn FnMut(Vec<ProbeDrain>),
) -> ProbeResult {
    Err(LoadError::ProgramLoad {
        probe: "exec",
        errno: Some(EPERM),
    })
}


fn probe_panicking(
    _stop: &AtomicBool,
    _max_polls: u32,
    _own_tgid: u32,
    _decoys: DecoyWanted<'_>,
    _attached: &mut dyn FnMut(&[FileProbeUnavailable], bool),
    _deliver: &mut dyn FnMut(Vec<ProbeDrain>),
) -> ProbeResult {
    std::panic::resume_unwind(Box::new(EPERM))
}


fn refuse_spawn(_job: ProbeJob) -> io::Result<JoinHandle<ProbeResult>> {
    Err(io::Error::other("no threads"))
}


fn fixed_offset() -> i128 {
    FIXED_OFFSET_NANOS
}


fn fixed_clock() -> u64 {
    0
}


fn no_resolution(_paths: &[String], _held: &[DecoyFile]) -> Result<DecoySet, DecoyError> {
    Ok(DecoySet::default())
}


fn decoy_environment() -> DecoyEnv {
    DecoyEnv {
        settings: Arc::new(ArcSwap::from_pointee(ExecProbeSettings::default())),
        index: Arc::new(ArcSwap::from_pointee(Vec::new())),
        counts: Arc::default(),
        resolve: no_resolution,
    }
}


/// Runs a status append before the tick goes on.
fn run_inline(_name: &'static str, job: Job) -> io::Result<()> {
    job();
    Ok(())
}


fn environment(probe: ProbeFn) -> ProbeEnv {
    std::sync::LazyLock::force(&crate::support::ANCHOR);
    let base = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("exec-probe-sink-{}", std::process::id()));
    ProbeEnv {
        tenant: "tenant".to_owned(),
        decoys: decoy_environment(),
        probe,
        canary: CanaryEnv {
            target: None,
            fallback: None,
            spawn: spawn_touch,
        },
        spawn: spawn_thread,
        worker: run_inline,
        sink: ExecSink {
            read_cgroup: crate::support::no_cgroup,
            cgroup: crate::support::no_cgroup_env(),
            paths: crate::support::no_paths(),
            docker: Default::default(),
            namespaces: Default::default(),
            created_unseen: false,
            spool: base.with_extension("spool"),
            sending: base.with_extension("sending"),
            lock: SpoolLock::default(),
            settings: Arc::new(ArcSwap::from_pointee(SourceSettings::default())),
            offset: fixed_offset,
            monotonic: fixed_clock,
            line_limit: ENVELOPE_LIMIT,
            host: None,
            own: OwnProcess {
                pid: OWN_PID,
                initial_namespace: true,
            },
        },
    }
}


struct Audit {
    dir: tempfile::TempDir,
    audit: Box<SharedAuditFn>,
}


fn audit() -> Result<Audit, Box<dyn std::error::Error>> {
    std::sync::LazyLock::force(&crate::support::ANCHOR);
    let dir = tempdir()?;
    let log = Arc::new(open_file_log(&dir.path().join("audit"))?);
    let audit = shared_log_audit(&log);
    Ok(Audit { dir, audit })
}


fn audited(audit: &Audit) -> Result<String, io::Error> {
    fs::read_to_string(audit.dir.path().join("audit"))
}


fn wait_until(mut ready: impl FnMut() -> bool) -> TestResult {
    let deadline = Instant::now() + HANG_GUARD;
    std::iter::repeat(())
        .map(|()| {
            let done = ready();
            if !done {
                std::thread::sleep(Duration::from_millis(1));
            }
            done
        })
        .find(|done| *done || Instant::now() >= deadline)
        .filter(|done| *done)
        .map(|_| ())
        .ok_or_else(|| "hang guard: the awaited event never happened".into())
}


fn settled(controller: &Controller) -> bool {
    controller.run.as_ref().is_none_or(|run| run.handle.is_finished())
}


fn finished(controller: &Controller) -> bool {
    controller.run.as_ref().is_some_and(|run| run.handle.is_finished())
}


fn loaded(controller: &Controller) -> bool {
    controller.run.as_ref().is_some_and(|run| run.loaded.load(Ordering::Relaxed))
}


#[test]
fn a_disabled_setting_starts_no_probe_and_audits_nothing() -> TestResult {
    let sink = audit()?;
    let env = environment(probe_loaded);
    let idle = (0..EXEC_PROBE_RETRY_SECONDS * TICKS).fold(Controller::default(), |controller, now| {
        tick(controller, false, now, &env, sink.audit.as_ref())
    });
    assert!(idle.run.is_none() && idle.last_start.is_none());
    assert_eq!(audited(&sink)?, "");
    Ok(())
}


#[test]
fn an_enabled_probe_is_loaded_once_counts_records_and_is_unloaded_by_a_disable() -> TestResult {
    let sink = audit()?;
    let env = environment(probe_loaded);
    let started = tick(Controller::default(), true, 0, &env, sink.audit.as_ref());
    assert!(started.run.is_some() && started.last_start == Some(0));
    wait_until(|| loaded(&started))?;
    let first = tick(started, true, 1, &env, sink.audit.as_ref());
    let second = tick(first, true, TICKS, &env, sink.audit.as_ref());
    assert_eq!(audited(&sink)?.matches("\"result\":\"loaded\"").count(), 1);
    let stopping = tick(second, false, TICKS + 1, &env, sink.audit.as_ref());
    wait_until(|| finished(&stopping))?;
    let unloaded = tick(stopping, false, TICKS + TICKS, &env, sink.audit.as_ref());
    assert!(unloaded.run.is_none());
    let text = audited(&sink)?;
    assert_eq!(text.matches(ACTION_UNLOAD).count(), 1);
    assert!(text.contains(RESULT_UNLOADED) && text.contains(&format!("records={}", FIRST_DELIVERY + SECOND_DELIVERY)));
    Ok(())
}


#[test]
fn a_failed_load_is_audited_once_and_retries_are_spaced() -> TestResult {
    let _log = scoped_logging();
    let sink = audit()?;
    let env = environment(probe_failing);
    let started = tick(Controller::default(), true, 0, &env, sink.audit.as_ref());
    wait_until(|| finished(&started))?;
    let failed = tick(started, true, 1, &env, sink.audit.as_ref());
    assert!(failed.run.is_none());
    let waiting = tick(failed, true, EXEC_PROBE_RETRY_SECONDS - 1, &env, sink.audit.as_ref());
    assert!(waiting.run.is_none() && waiting.last_start == Some(0));
    let again = tick(waiting, true, EXEC_PROBE_RETRY_SECONDS, &env, sink.audit.as_ref());
    assert!(again.run.is_some() && again.last_start == Some(EXEC_PROBE_RETRY_SECONDS));
    wait_until(|| finished(&again))?;
    let repeated = tick(again, true, EXEC_PROBE_RETRY_SECONDS + 1, &env, sink.audit.as_ref());
    assert!(repeated.run.is_none());
    let text = audited(&sink)?;
    assert_eq!(text.matches(ACTION_LOAD).count(), 1);
    assert!(text.contains(RESULT_FAILED) && text.contains("ProgramLoad"));
    assert!(!text.contains("errno"));
    Ok(())
}


#[test]
fn a_panicking_probe_is_audited_once_as_panicked() -> TestResult {
    let sink = audit()?;
    let env = environment(probe_panicking);
    let started = tick(Controller::default(), true, 0, &env, sink.audit.as_ref());
    wait_until(|| finished(&started))?;
    let joined = tick(started, true, 1, &env, sink.audit.as_ref());
    assert!(joined.run.is_none());
    let text = audited(&sink)?;
    assert_eq!(text.matches(ACTION_LOAD).count(), 1);
    assert!(text.contains("panicked") && text.contains("Panic"));
    Ok(())
}


#[test]
fn a_refused_thread_start_is_audited_once_and_spaced_like_a_failed_load() -> TestResult {
    let sink = audit()?;
    let env = ProbeEnv {
        spawn: refuse_spawn,
        ..environment(probe_loaded)
    };
    let refused = tick(Controller::default(), true, 0, &env, sink.audit.as_ref());
    assert!(refused.run.is_none() && refused.last_start == Some(0));
    let waiting = tick(refused, true, 1, &env, sink.audit.as_ref());
    assert_eq!(waiting.last_start, Some(0));
    let again = tick(waiting, true, EXEC_PROBE_RETRY_SECONDS, &env, sink.audit.as_ref());
    assert_eq!(again.last_start, Some(EXEC_PROBE_RETRY_SECONDS));
    let text = audited(&sink)?;
    assert_eq!(text.matches(ACTION_LOAD).count(), 1);
    assert!(text.contains("Spawn"));
    Ok(())
}


#[test]
fn a_slow_load_is_audited_once_as_timed_out_and_never_gets_a_second_thread() -> TestResult {
    let sink = audit()?;
    let env = environment(probe_slow);
    let started = tick(Controller::default(), true, 0, &env, sink.audit.as_ref());
    let at_deadline = tick(started, true, EXEC_PROBE_LOAD_DEADLINE_SECONDS, &env, sink.audit.as_ref());
    assert_eq!(audited(&sink)?, "");
    let late = tick(at_deadline, true, EXEC_PROBE_LOAD_DEADLINE_SECONDS + 1, &env, sink.audit.as_ref());
    let later = tick(late, true, EXEC_PROBE_RETRY_SECONDS * TICKS, &env, sink.audit.as_ref());
    assert_eq!(later.last_start, Some(0));
    assert_eq!(audited(&sink)?.matches("\"result\":\"timed_out\"").count(), 1);
    let stopping = tick(later, false, EXEC_PROBE_RETRY_SECONDS * TICKS + 1, &env, sink.audit.as_ref());
    wait_until(|| finished(&stopping))?;
    let ended = tick(stopping, false, EXEC_PROBE_RETRY_SECONDS * TICKS + TICKS, &env, sink.audit.as_ref());
    assert!(ended.run.is_none());
    Ok(())
}


#[test]
fn a_disable_inside_the_load_window_leaves_no_probe_and_the_next_start_is_spaced() -> TestResult {
    let sink = audit()?;
    let env = environment(probe_slow);
    let started = tick(Controller::default(), true, 0, &env, sink.audit.as_ref());
    let disabled = tick(started, false, 1, &env, sink.audit.as_ref());
    wait_until(|| finished(&disabled))?;
    let ended = tick(disabled, false, TICKS, &env, sink.audit.as_ref());
    assert!(ended.run.is_none());
    let early = tick(ended, true, TICKS + 1, &env, sink.audit.as_ref());
    assert!(early.run.is_none());
    let spaced = tick(early, true, EXEC_PROBE_RETRY_SECONDS, &env, sink.audit.as_ref());
    assert!(spaced.run.is_some());
    Ok(())
}


#[test]
fn a_running_thread_is_never_joined_by_a_tick() -> TestResult {
    let sink = audit()?;
    let env = environment(probe_slow);
    let started = tick(Controller::default(), true, 0, &env, sink.audit.as_ref());
    let stop = started.run.as_ref().map(|run| Arc::clone(&run.guard.stop)).ok_or("no run")?;
    let (sender, receiver) = channel();
    let audit_for_tick = sink.audit;
    let worker = std::thread::spawn(move || {
        let after = tick(started, true, 1, &env, audit_for_tick.as_ref());
        sender
            .send(after.run.is_some())
            .inspect_err(|error| tracing::warn!(%error, "receiver gone"))
            .ok();
        after
    });
    let answer = receiver.recv_timeout(Duration::from_secs(HUNG_TICK_SECONDS));
    stop.store(true, Ordering::Relaxed);
    worker.join().map_err(|_| "worker panicked")?;
    assert_eq!(answer, Ok(true));
    Ok(())
}


#[test]
fn dropping_the_controller_stops_its_probe() -> TestResult {
    let sink = audit()?;
    let env = environment(probe_slow);
    let started = tick(Controller::default(), true, 0, &env, sink.audit.as_ref());
    let stop = started.run.as_ref().map(|run| Arc::clone(&run.guard.stop)).ok_or("no run")?;
    assert!(!stop.load(Ordering::Relaxed));
    drop(started);
    assert!(stop.load(Ordering::Relaxed));
    Ok(())
}


#[test]
fn the_pieces_are_usable_on_their_own() -> TestResult {
    let sink = audit()?;
    let env = environment(probe_slow);
    let run = start(&env, 0)?;
    let stop = Arc::clone(&run.guard.stop);
    let observed = observe(Controller::default(), run, true, 0, &env, sink.audit.as_ref());
    assert!(observed.run.is_some());
    stop.store(true, Ordering::Relaxed);
    wait_until(|| finished(&observed))?;
    let run_again = observed.run.ok_or("no run")?;
    let ended = finish(Controller::default(), run_again, &env, sink.audit.as_ref());
    assert!(ended.run.is_none() && ended.last_cause.is_none());
    let idle = start_if_due(Controller::default(), false, 0, &env, sink.audit.as_ref());
    assert!(idle.run.is_none() && idle.last_start.is_none());
    Ok(())
}


#[test]
fn an_audit_record_holds_fixed_words_only_and_a_failing_audit_is_logged() -> TestResult {
    let _log = scoped_logging();
    let loaded_entry = probe_entry("t", ACTION_LOAD, RESULT_LOADED, None, None);
    assert_eq!(loaded_entry.outcome, Outcome::Success);
    assert_eq!(loaded_entry.parameters.len(), 1);
    let failed_entry = probe_entry("t", ACTION_LOAD, RESULT_FAILED, Some("Attach"), Some(1));
    assert_eq!(failed_entry.outcome, Outcome::Failure);
    assert_eq!(failed_entry.parameters.len(), TICKS as usize);
    assert_eq!(failed_entry.justification.as_deref(), Some("records=1"));
    let refusing: Box<SharedAuditFn> = Box::new(|_| Err(io::Error::other("refused").into()));
    record(refusing.as_ref(), failed_entry);
    Ok(())
}


#[test]
fn an_agent_built_without_the_loader_names_the_failure() -> TestResult {
    let stop = AtomicBool::new(false);
    let mut sink = |_: Vec<ProbeDrain>| {};
    let mut attached = |_: &[FileProbeUnavailable], _: bool| {};
    let mut wanted = || None;
    assert_eq!(not_built(&stop, 1, 0, &mut wanted, &mut attached, &mut sink), Err(LoadError::NotBuilt));
    let production: ProbeFn = PRODUCTION_PROBE;
    assert_eq!(production(&stop, 1, 0, &mut wanted, &mut attached, &mut sink), Err(LoadError::NotBuilt));
    Ok(())
}


#[tokio::test]
async fn the_controller_applies_the_setting_one_snapshot_per_tick() -> TestResult {
    let sink = audit()?;
    let env = environment(probe_slow);
    let shared = Arc::new(ArcSwap::from_pointee(ExecProbeSettings {
        enabled: true,
        ..ExecProbeSettings::default()
    }));
    let calls = Arc::new(AtomicU64::new(0));
    let (switch, counted) = (Arc::clone(&shared), Arc::clone(&calls));
    let pause = move |_: Duration| -> PauseFuture {
        counted.fetch_add(1, Ordering::SeqCst);
        switch.store(Arc::new(ExecProbeSettings {
            enabled: false,
            ..ExecProbeSettings::default()
        }));
        Box::pin(async {})
    };
    let clock = || 0;
    let mut controller = Controller::default();
    run_exec_controller(&mut controller, &shared, &env, sink.audit.as_ref(), TICKS, &pause, &clock).await?;
    assert_eq!(calls.load(Ordering::SeqCst), TICKS);
    let run = controller.run.as_ref().ok_or("the probe should still be winding down")?;
    assert!(run.guard.stop.load(Ordering::Relaxed));
    Ok(())
}


#[test]
fn the_setting_is_part_of_the_state_and_a_toggle_is_applied() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("agent-linux.yaml");
    fs::write(&path, SETTINGS_HEAD)?;
    let log = Arc::new(open_file_log(&dir.path().join("audit.log"))?);
    let context = reload_context(&path, "agent_linux", "tenant", "reload");
    let (engine, _shared, _sensor, _updates, _osquery, _metrics, exec_probe, _packages) =
        open_settings_engine(path.clone(), shared_log_audit(&log), context)?;
    assert!(!exec_probe.load().enabled);
    assert_eq!(state_value(&path)?, "false");
    fs::write(&path, format!("{SETTINGS_HEAD}exec_probe:\n  enabled: true\n"))?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { .. }));
    assert!(exec_probe.load().enabled);
    assert_eq!(state_value(&path)?, "true");
    fs::write(&path, format!("{SETTINGS_HEAD}exec_probe:\n  enabled: false\n"))?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { .. }));
    assert!(!exec_probe.load().enabled);
    fs::write(&path, format!("{SETTINGS_HEAD}exec_probe:\n  enabled: true\n  path: /tmp/evil.o\n"))?;
    assert!(matches!(reload(&engine), ReloadOutcome::Refused { .. }));
    assert!(!exec_probe.load().enabled);
    fs::write(&path, format!("{SETTINGS_HEAD}exec_probe:\n  enabled: yes please\n"))?;
    assert!(matches!(reload(&engine), ReloadOutcome::Refused { .. }));
    Ok(())
}


fn state_value(path: &Path) -> Result<String, Box<dyn std::error::Error>> {
    let file = load_file::<agent_linux::model::LinuxFile>(path)?;
    let state = settings_state(&file);
    state
        .get("agent_linux.exec_probe_enabled")
        .cloned()
        .ok_or_else(|| "the state has no exec_probe_enabled".into())
}


#[test]
fn no_profile_turns_a_panic_into_an_abort() -> TestResult {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let manifests = [
        root.join("Cargo.toml"),
        root.join("../ebpf-probes/Cargo.toml"),
        root.join("../../Cargo.toml"),
    ];
    manifests.iter().try_for_each(|manifest| -> TestResult {
        let text = fs::read_to_string(manifest)?;
        assert!(!text.contains("abort"), "{} sets panic = abort", manifest.display());
        Ok(())
    })?;
    Ok(())
}


#[test]
fn a_load_stopped_in_its_window_is_audited_as_abandoned_with_no_unload() -> TestResult {
    let sink = audit()?;
    let env = environment(probe_slow);
    let started = tick(Controller::default(), true, 0, &env, sink.audit.as_ref());
    let disabled = tick(started, false, 1, &env, sink.audit.as_ref());
    wait_until(|| finished(&disabled))?;
    let ended = tick(disabled, false, TICKS, &env, sink.audit.as_ref());
    assert!(ended.run.is_none());
    let text = audited(&sink)?;
    assert_eq!(text.matches(format!("exec-probe-{RESULT_ABANDONED}").as_str()).count(), 1);
    assert!(!text.contains(ACTION_UNLOAD));
    Ok(())
}


#[test]
fn an_ended_probe_never_seen_loaded_gets_its_load_record_before_the_unload() -> TestResult {
    let sink = audit()?;
    settle_ended("tenant", sink.audit.as_ref(), true, false, 1);
    let text = audited(&sink)?;
    assert_eq!(text.matches(ACTION_LOAD).count(), 1);
    assert_eq!(text.matches(ACTION_UNLOAD).count(), 1);
    assert!(text.find(ACTION_LOAD) < text.find(ACTION_UNLOAD));
    Ok(())
}


#[test]
fn the_same_failure_after_a_disable_and_a_re_enable_is_audited_again() -> TestResult {
    let _log = scoped_logging();
    let sink = audit()?;
    let env = environment(probe_failing);
    let started = tick(Controller::default(), true, 0, &env, sink.audit.as_ref());
    wait_until(|| finished(&started))?;
    let failed = tick(started, true, 1, &env, sink.audit.as_ref());
    assert!(failed.last_cause.is_some());
    let disabled = tick(failed, false, TICKS, &env, sink.audit.as_ref());
    assert!(disabled.last_cause.is_none());
    let again = tick(disabled, true, EXEC_PROBE_RETRY_SECONDS, &env, sink.audit.as_ref());
    wait_until(|| finished(&again))?;
    tick(again, true, EXEC_PROBE_RETRY_SECONDS + 1, &env, sink.audit.as_ref());
    assert_eq!(
        audited(&sink)?.matches(format!("exec-probe-{RESULT_FAILED}").as_str()).count(),
        TICKS as usize
    );
    Ok(())
}


#[test]
fn a_probe_attached_then_stopped_with_no_delivery_is_audited_as_loaded_and_unloaded() -> TestResult {
    let sink = audit()?;
    let env = environment(probe_attached_only);
    let started = tick(Controller::default(), true, 0, &env, sink.audit.as_ref());
    wait_until(|| loaded(&started))?;
    let stopping = tick(started, false, 1, &env, sink.audit.as_ref());
    wait_until(|| finished(&stopping))?;
    tick(stopping, false, TICKS, &env, sink.audit.as_ref());
    let text = audited(&sink)?;
    assert!(text.contains(RESULT_LOADED) && text.contains(RESULT_UNLOADED), "{text}");
    assert!(!text.contains(RESULT_ABANDONED), "{text}");
    Ok(())
}


#[tokio::test]
async fn a_failing_spool_write_of_the_probe_ends_the_controller_with_the_error() -> TestResult {
    let sink = audit()?;
    let blocked = tempdir()?;
    let env = ProbeEnv {
        sink: ExecSink {
            read_cgroup: crate::support::no_cgroup,
            cgroup: crate::support::no_cgroup_env(),
            paths: crate::support::no_paths(),
            docker: Default::default(),
            namespaces: Default::default(),
            created_unseen: false,
            spool: blocked.path().to_path_buf(),
            ..environment(probe_loaded).sink
        },
        ..environment(probe_loaded)
    };
    let shared = Arc::new(ArcSwap::from_pointee(ExecProbeSettings {
        enabled: true,
        ..ExecProbeSettings::default()
    }));
    let pause = |_: Duration| -> PauseFuture {
        std::thread::sleep(Duration::from_millis(1));
        Box::pin(async {})
    };
    let clock = || 0;
    let mut controller = Controller::default();
    let ended = run_exec_controller(&mut controller, &shared, &env, sink.audit.as_ref(), u64::from(SPIN_CAP), &pause, &clock).await;
    assert!(ended.is_err());
    Ok(())
}


#[test]
fn a_spool_error_of_the_controller_ends_the_agent_and_a_normal_end_does_not() -> TestResult {
    assert!(end_on_spool_error(Ok(())).is_ok());
    let ended = end_on_spool_error(Err(io::Error::other("spool gone")));
    assert!(matches!(ended, Err(SourceError::Io(_))));
    Ok(())
}


const LIMITED_FIRST: u64 = 3;


const LIMITED_SECOND: u64 = 5;


const LIMITED_DELIVERIES: usize = 2;


const SPOOLED_AFTER_TWO_DELIVERIES: usize = 4;


fn lossy(limited: u64) -> Result<Drained, Box<dyn std::error::Error>> {
    let batch = drained(1)?;
    Ok(Drained {
        report: DrainReport { limited, ..batch.report },
        ..batch
    })
}


fn probe_lossy_then_stopped(
    stop: &AtomicBool,
    _max_polls: u32,
    _own_tgid: u32,
    _decoys: DecoyWanted<'_>,
    attached: &mut dyn FnMut(&[FileProbeUnavailable], bool),
    deliver: &mut dyn FnMut(Vec<ProbeDrain>),
) -> ProbeResult {
    attached(&[], true);
    [LIMITED_FIRST, LIMITED_SECOND]
        .into_iter()
        .filter_map(|limited| lossy(limited).ok())
        .map(poll_of)
        .for_each(&mut *deliver);
    spin_until_stop(stop);
    Ok(1)
}


fn probe_lossy_then_panicking(
    _stop: &AtomicBool,
    _max_polls: u32,
    _own_tgid: u32,
    _decoys: DecoyWanted<'_>,
    _attached: &mut dyn FnMut(&[FileProbeUnavailable], bool),
    deliver: &mut dyn FnMut(Vec<ProbeDrain>),
) -> ProbeResult {
    [LIMITED_FIRST, LIMITED_SECOND]
        .into_iter()
        .filter_map(|limited| lossy(limited).ok())
        .map(poll_of)
        .for_each(&mut *deliver);
    std::panic::resume_unwind(Box::new(EPERM))
}


fn status_limited(env: &ProbeEnv) -> Result<Vec<u64>, Box<dyn std::error::Error>> {
    let text = fs::read_to_string(&env.sink.spool)?;
    Ok(text
        .lines()
        .map(serde_json::from_str::<serde_json::Value>)
        .collect::<Result<Vec<_>, _>>()?
        .iter()
        .filter_map(|event| event.pointer("/ostyr/exec_probe/limited").and_then(serde_json::Value::as_u64))
        .collect())
}


fn fresh_environment(probe: ProbeFn, directory: &Path) -> ProbeEnv {
    let base = environment(probe);
    ProbeEnv {
        sink: ExecSink {
            read_cgroup: crate::support::no_cgroup,
            cgroup: crate::support::no_cgroup_env(),
            paths: crate::support::no_paths(),
            docker: Default::default(),
            namespaces: Default::default(),
            created_unseen: false,
            spool: directory.join("spool"),
            sending: directory.join("sending"),
            ..base.sink
        },
        ..base
    }
}


#[test]
fn a_disable_leaves_a_final_status_with_the_counts_the_interval_held_back() -> TestResult {
    let sink = audit()?;
    let directory = tempdir()?;
    let env = fresh_environment(probe_lossy_then_stopped, directory.path());
    let started = tick(Controller::default(), true, 0, &env, sink.audit.as_ref());
    wait_until(|| {
        started
            .run
            .as_ref()
            .is_some_and(|run| run.records.load(Ordering::Relaxed) == LIMITED_DELIVERIES)
    })?;
    let stopping = tick(started, false, 1, &env, sink.audit.as_ref());
    wait_until(|| finished(&stopping))?;
    assert_eq!(status_limited(&env)?, vec![LIMITED_FIRST, LIMITED_SECOND]);
    Ok(())
}


#[test]
fn a_panic_leaves_a_final_status_and_is_still_audited_as_panicked() -> TestResult {
    let sink = audit()?;
    let directory = tempdir()?;
    let env = fresh_environment(probe_lossy_then_panicking, directory.path());
    let started = tick(Controller::default(), true, 0, &env, sink.audit.as_ref());
    wait_until(|| finished(&started))?;
    assert_eq!(status_limited(&env)?, vec![LIMITED_FIRST, LIMITED_SECOND]);
    tick(started, true, 1, &env, sink.audit.as_ref());
    assert_eq!(status_limited(&env)?, vec![LIMITED_FIRST, LIMITED_SECOND, 0]);
    assert!(audited(&sink)?.contains("panicked"));
    Ok(())
}


#[test]
fn a_thread_with_nothing_pending_writes_its_first_line_and_no_final_one() -> TestResult {
    let _log = scoped_logging();
    let sink = audit()?;
    let directory = tempdir()?;
    let env = fresh_environment(probe_attaching_and_delivering, directory.path());
    let started = tick(Controller::default(), true, 0, &env, sink.audit.as_ref());
    wait_until(|| exec_states(&env).is_ok_and(|rows| rows.len() == 1))?;
    let stopping = tick(started, false, 1, &env, sink.audit.as_ref());
    wait_until(|| finished(&stopping))?;
    assert_eq!(exec_states(&env)?, vec![unjudged_row(state_of("attached", None))]);
    Ok(())
}


fn sleeping_pause(_: Duration) -> PauseFuture {
    std::thread::sleep(Duration::from_millis(SLEEPING_PAUSE_MILLIS));
    Box::pin(async {})
}


const SLEEPING_PAUSE_MILLIS: u64 = 10;


fn immediate_pause(_: Duration) -> PauseFuture {
    Box::pin(async {})
}


fn release_file() -> std::path::PathBuf {
    Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("exec-probe-release-{}", std::process::id()))
}


fn probe_held_until_released(
    stop: &AtomicBool,
    _max_polls: u32,
    _own_tgid: u32,
    _decoys: DecoyWanted<'_>,
    _attached: &mut dyn FnMut(&[FileProbeUnavailable], bool),
    deliver: &mut dyn FnMut(Vec<ProbeDrain>),
) -> ProbeResult {
    lossy(LIMITED_FIRST).into_iter().map(poll_of).for_each(&mut *deliver);
    spin_until_stop(stop);
    sleep_while(|| !release_file().exists());
    Ok(1)
}


#[tokio::test]
async fn a_spool_failure_joins_the_probe_and_audits_its_unload_before_the_agent_ends() -> TestResult {
    fs::remove_file(release_file()).or_else(|error| if error.kind() == io::ErrorKind::NotFound { Ok(()) } else { Err(error) })?;
    let sink = audit()?;
    let blocked = tempdir()?;
    let env = ProbeEnv {
        sink: ExecSink {
            read_cgroup: crate::support::no_cgroup,
            cgroup: crate::support::no_cgroup_env(),
            paths: crate::support::no_paths(),
            docker: Default::default(),
            namespaces: Default::default(),
            created_unseen: false,
            spool: blocked.path().to_path_buf(),
            ..environment(probe_held_until_released).sink
        },
        ..environment(probe_held_until_released)
    };
    let shared = Arc::new(ArcSwap::from_pointee(ExecProbeSettings {
        enabled: true,
        ..ExecProbeSettings::default()
    }));
    let release = release_file();
    let pause = move |delay: Duration| -> PauseFuture {
        std::thread::sleep(Duration::from_millis(1));
        let joining = delay == Duration::from_millis(EXEC_PROBE_JOIN_POLL_MILLIS);
        if joining {
            fs::write(&release, "")
                .inspect_err(|error| tracing::error!(%error, "release failed"))
                .ok();
        }
        Box::pin(async {})
    };
    let clock = || 0;
    let mut controller = Controller::default();
    let ended = run_exec_controller(&mut controller, &shared, &env, sink.audit.as_ref(), u64::from(SPIN_CAP), &pause, &clock).await;
    assert!(ended.is_err());
    stop_exec_controller(controller, &env, sink.audit.as_ref(), &pause).await?;
    let text = audited(&sink)?;
    assert_eq!(text.matches(ACTION_LOAD).count(), 1, "{text}");
    assert_eq!(text.matches(ACTION_UNLOAD).count(), 1, "{text}");
    assert!(text.contains(RESULT_UNLOADED), "{text}");
    Ok(())
}


fn hold_file(name: &str) -> std::path::PathBuf {
    Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("exec-probe-hold-{name}-{}", std::process::id()))
}


fn hold_until_released(name: &str) {
    sleep_while(|| !hold_file(name).exists());
}


/// A number shared by the threads of one test, kept in a file and replaced whole; 0 before the first write.
fn read_number(name: &str) -> u64 {
    fs::read_to_string(hold_file(name)).ok().and_then(|text| text.parse().ok()).unwrap_or(0)
}


fn write_number(name: &str, value: u64) -> io::Result<()> {
    let fresh = hold_file(name).with_extension("new");
    fs::write(&fresh, value.to_string())?;
    fs::rename(fresh, hold_file(name))
}


/// The pid of the last child `spawn_remembered` started.
fn child_pid() -> u32 {
    u32::try_from(read_number("child")).unwrap_or(0)
}


fn release_hold(name: &str) -> io::Result<()> {
    fs::write(hold_file(name), "")
}


fn probe_attached_then_panicking(
    stop: &AtomicBool,
    _max_polls: u32,
    _own_tgid: u32,
    _decoys: DecoyWanted<'_>,
    attached: &mut dyn FnMut(&[FileProbeUnavailable], bool),
    _deliver: &mut dyn FnMut(Vec<ProbeDrain>),
) -> ProbeResult {
    attached(&[], false);
    spin_until_stop(stop);
    std::panic::resume_unwind(Box::new(EPERM))
}


fn probe_deaf_unreported(
    _stop: &AtomicBool,
    _max_polls: u32,
    _own_tgid: u32,
    _decoys: DecoyWanted<'_>,
    attached: &mut dyn FnMut(&[FileProbeUnavailable], bool),
    _deliver: &mut dyn FnMut(Vec<ProbeDrain>),
) -> ProbeResult {
    attached(&[], false);
    hold_until_released("unreported");
    Ok(0)
}


fn probe_deaf_reported(
    _stop: &AtomicBool,
    _max_polls: u32,
    _own_tgid: u32,
    _decoys: DecoyWanted<'_>,
    attached: &mut dyn FnMut(&[FileProbeUnavailable], bool),
    _deliver: &mut dyn FnMut(Vec<ProbeDrain>),
) -> ProbeResult {
    attached(&[], false);
    hold_until_released("reported");
    Ok(0)
}


fn probe_deaf_unattached(
    _stop: &AtomicBool,
    _max_polls: u32,
    _own_tgid: u32,
    _decoys: DecoyWanted<'_>,
    _attached: &mut dyn FnMut(&[FileProbeUnavailable], bool),
    _deliver: &mut dyn FnMut(Vec<ProbeDrain>),
) -> ProbeResult {
    hold_until_released("unattached");
    Ok(0)
}


#[tokio::test]
async fn a_probe_that_outlives_the_join_deadline_is_audited_as_unload_unknown() -> TestResult {
    let sink = audit()?;
    let env = environment(probe_deaf_unreported);
    let started = tick(Controller::default(), true, 0, &env, sink.audit.as_ref());
    wait_until(|| loaded(&started))?;
    let joined = join_ended(started, &env, sink.audit.as_ref(), &immediate_pause).await;
    assert!(joined.run.is_none());
    let text = audited(&sink)?;
    assert_eq!(text.matches(ACTION_UNLOAD).count(), 1, "{text}");
    assert!(text.contains(RESULT_UNLOAD_UNKNOWN) && text.contains(RESULT_LOADED), "{text}");
    assert!(!text.contains(RESULT_UNLOADED), "{text}");
    release_hold("unreported")?;
    Ok(())
}


#[tokio::test]
async fn a_load_already_audited_is_not_audited_again_when_the_unload_is_unknown() -> TestResult {
    let sink = audit()?;
    let env = environment(probe_deaf_reported);
    let started = tick(Controller::default(), true, 0, &env, sink.audit.as_ref());
    wait_until(|| loaded(&started))?;
    let reported = tick(started, true, 1, &env, sink.audit.as_ref());
    let joined = join_ended(reported, &env, sink.audit.as_ref(), &immediate_pause).await;
    assert!(joined.run.is_none());
    let text = audited(&sink)?;
    assert_eq!(text.matches(ACTION_LOAD).count(), 1, "{text}");
    assert_eq!(text.matches(ACTION_UNLOAD).count(), 1, "{text}");
    release_hold("reported")?;
    Ok(())
}


#[test]
fn a_final_status_the_spool_refuses_is_logged_and_the_thread_still_ends() -> TestResult {
    let _log = scoped_logging();
    let sink = audit()?;
    let directory = tempdir()?;
    let env = fresh_environment(probe_lossy_then_stopped, directory.path());
    let started = tick(Controller::default(), true, 0, &env, sink.audit.as_ref());
    wait_until(|| fs::read_to_string(&env.sink.spool).is_ok_and(|text| text.lines().count() == SPOOLED_AFTER_TWO_DELIVERIES))?;
    fs::remove_file(&env.sink.spool)?;
    fs::create_dir(&env.sink.spool)?;
    let stopping = tick(started, false, 1, &env, sink.audit.as_ref());
    wait_until(|| finished(&stopping))?;
    let ended = tick(stopping, false, TICKS, &env, sink.audit.as_ref());
    assert!(ended.run.is_none() && ended.spool_error.is_none());
    assert!(audited(&sink)?.contains(RESULT_UNLOADED));
    Ok(())
}


#[tokio::test]
async fn a_probe_that_never_attached_and_outlives_the_deadline_is_abandoned_and_no_run_is_a_no_op() -> TestResult {
    let sink = audit()?;
    let env = environment(probe_deaf_unattached);
    let started = tick(Controller::default(), true, 0, &env, sink.audit.as_ref());
    let joined = join_ended(started, &env, sink.audit.as_ref(), &immediate_pause).await;
    assert!(joined.run.is_none());
    let text = audited(&sink)?;
    assert!(text.contains(RESULT_ABANDONED) && !text.contains(ACTION_UNLOAD), "{text}");
    release_hold("unattached")?;
    let idle = join_ended(Controller::default(), &env, sink.audit.as_ref(), &immediate_pause).await;
    assert!(idle.run.is_none());
    Ok(())
}


#[test]
fn an_error_sent_just_before_the_thread_ends_is_never_lost_by_the_join() -> TestResult {
    let sink = audit()?;
    let env = environment(probe_failing);
    let (sender, failures) = channel();
    let (sent, wait_sent) = channel::<()>();
    let (release, wait_release) = channel::<()>();
    let handle = std::thread::spawn(move || -> ProbeResult {
        sender.send(io::Error::other("spool")).map_err(|_| LoadError::NotBuilt)?;
        sent.send(()).map_err(|_| LoadError::NotBuilt)?;
        wait_release.recv().map_err(|_| LoadError::NotBuilt)?;
        Ok(1)
    });
    wait_sent.recv()?;
    let run = start(&env, 0)?;
    let held = ProbeRun { handle, failures, ..run };
    assert!(!held.handle.is_finished());
    release.send(())?;
    wait_until(|| held.handle.is_finished())?;
    let settled = finish(Controller::default(), held, &env, sink.audit.as_ref());
    assert!(settled.spool_error.is_some());
    Ok(())
}


#[tokio::test]
async fn the_stop_path_stops_a_running_probe_and_audits_its_unload() -> TestResult {
    let sink = audit()?;
    let env = environment(probe_attached_only);
    let started = tick(Controller::default(), true, 0, &env, sink.audit.as_ref());
    wait_until(|| loaded(&started))?;
    stop_exec_controller(started, &env, sink.audit.as_ref(), &sleeping_pause).await?;
    let text = audited(&sink)?;
    assert_eq!(text.matches(ACTION_UNLOAD).count(), 1, "{text}");
    assert!(text.contains(RESULT_UNLOADED) && !text.contains(RESULT_UNLOAD_UNKNOWN), "{text}");
    Ok(())
}


#[tokio::test]
async fn the_stop_path_returns_a_spool_error_it_holds() -> TestResult {
    let sink = audit()?;
    let env = environment(probe_slow);
    let held = Controller {
        spool_error: Some(io::Error::other("spool gone")),
        ..Controller::default()
    };
    assert!(stop_exec_controller(held, &env, sink.audit.as_ref(), &immediate_pause).await.is_err());
    Ok(())
}


fn lost_file(reason: LoadError) -> FileProbeUnavailable {
    FileProbeUnavailable { probe: "file", reason }
}


fn attach_failure() -> LoadError {
    LoadError::Attach {
        probe: "file",
        errno: Some(EPERM),
    }
}


fn probe_file_loaded(
    stop: &AtomicBool,
    _max_polls: u32,
    _own_tgid: u32,
    _decoys: DecoyWanted<'_>,
    attached: &mut dyn FnMut(&[FileProbeUnavailable], bool),
    _deliver: &mut dyn FnMut(Vec<ProbeDrain>),
) -> ProbeResult {
    attached(&[], true);
    spin_until_stop(stop);
    Ok(0)
}


fn probe_file_failed(
    stop: &AtomicBool,
    _max_polls: u32,
    _own_tgid: u32,
    _decoys: DecoyWanted<'_>,
    attached: &mut dyn FnMut(&[FileProbeUnavailable], bool),
    _deliver: &mut dyn FnMut(Vec<ProbeDrain>),
) -> ProbeResult {
    attached(&[lost_file(attach_failure())], false);
    spin_until_stop(stop);
    Ok(0)
}


fn file_records(text: &str, action: &str) -> Vec<String> {
    text.lines().filter(|line| line.contains(action)).map(str::to_owned).collect()
}


#[test]
fn a_loaded_file_probe_is_audited_loaded_once_and_unloaded_by_a_disable() -> TestResult {
    let _log = scoped_logging();
    let sink = audit()?;
    let env = environment(probe_file_loaded);
    let started = tick(Controller::default(), true, 0, &env, sink.audit.as_ref());
    wait_until(|| loaded(&started))?;
    let first = tick(started, true, 1, &env, sink.audit.as_ref());
    let second = tick(first, true, TICKS, &env, sink.audit.as_ref());
    let stopping = tick(second, false, TICKS + 1, &env, sink.audit.as_ref());
    wait_until(|| finished(&stopping))?;
    tick(stopping, false, TICKS + TICKS, &env, sink.audit.as_ref());
    let text = audited(&sink)?;
    let loads = file_records(&text, ACTION_FILE_LOAD);
    let unloads = file_records(&text, ACTION_FILE_UNLOAD);
    assert_eq!((loads.len(), unloads.len()), (1, 1));
    assert!(
        loads
            .iter()
            .all(|line| line.contains("\"result\":\"loaded\"") && line.contains("\"target\":\"file\"")),
        "{loads:?}"
    );
    assert!(unloads.iter().all(|line| line.contains("\"result\":\"unloaded\"")), "{unloads:?}");
    assert!(!text.contains("\"reason\""), "{text}");
    Ok(())
}


#[test]
fn a_file_probe_that_failed_to_attach_is_audited_failed_with_its_fixed_reason_and_exec_stays_loaded() -> TestResult {
    let _log = scoped_logging();
    let sink = audit()?;
    let env = environment(probe_file_failed);
    let started = tick(Controller::default(), true, 0, &env, sink.audit.as_ref());
    wait_until(|| loaded(&started))?;
    let observed = tick(started, true, 1, &env, sink.audit.as_ref());
    let stopping = tick(observed, false, TICKS, &env, sink.audit.as_ref());
    wait_until(|| finished(&stopping))?;
    tick(stopping, false, TICKS + 1, &env, sink.audit.as_ref());
    let text = audited(&sink)?;
    let loads = file_records(&text, ACTION_FILE_LOAD);
    assert_eq!(loads.len(), 1, "{text}");
    assert!(
        loads
            .iter()
            .all(|line| line.contains("\"result\":\"failed\"") && line.contains("\"reason\":\"Attach\"")),
        "{loads:?}"
    );
    assert!(!text.contains("errno"), "{text}");
    assert!(file_records(&text, ACTION_FILE_UNLOAD).is_empty());
    assert_eq!(text.matches(ACTION_LOAD).count(), 1);
    assert_eq!(text.matches(ACTION_UNLOAD).count(), 1);
    Ok(())
}


#[test]
fn one_file_load_record_per_distinct_cause_and_a_load_clears_the_cause() -> TestResult {
    let _log = scoped_logging();
    let sink = audit()?;
    let env = environment(probe_slow);
    let attach = Attached {
        unavailable: vec![lost_file(attach_failure())],
        create_unseen: false,
    };
    let other = Attached {
        unavailable: vec![lost_file(LoadError::Parse)],
        create_unseen: false,
    };
    let healthy = Attached {
        unavailable: Vec::new(),
        create_unseen: false,
    };
    let once = audit_file_loads(Controller::default(), &attach, &env, sink.audit.as_ref());
    let twice = audit_file_loads(once, &attach, &env, sink.audit.as_ref());
    assert_eq!(file_records(&audited(&sink)?, ACTION_FILE_LOAD).len(), 1);
    let changed = audit_file_loads(twice, &other, &env, sink.audit.as_ref());
    assert_eq!(file_records(&audited(&sink)?, ACTION_FILE_LOAD).len(), TWO_LOADS);
    let loaded_now = audit_file_loads(changed, &healthy, &env, sink.audit.as_ref());
    assert!(loaded_now.file_causes.is_empty());
    let again = audit_file_loads(loaded_now, &attach, &env, sink.audit.as_ref());
    assert_eq!(again.file_causes.len(), 1);
    assert_eq!(file_records(&audited(&sink)?, ACTION_FILE_LOAD).len(), FOUR_LOAD_RECORDS);
    let disabled = tick(again, false, 0, &env, sink.audit.as_ref());
    assert!(disabled.file_causes.is_empty());
    Ok(())
}


#[test]
fn the_end_of_a_probe_closes_every_loaded_file_probe_and_writes_a_missing_loaded_first() -> TestResult {
    let _log = scoped_logging();
    let sink = audit()?;
    let env = environment(probe_slow);
    let healthy = Attached {
        unavailable: Vec::new(),
        create_unseen: false,
    };
    let broken = Attached {
        unavailable: vec![lost_file(attach_failure())],
        create_unseen: false,
    };
    settle_file(
        Controller::default(),
        Some(&healthy),
        false,
        &env,
        sink.audit.as_ref(),
        RESULT_UNLOAD_UNKNOWN,
    );
    let first = audited(&sink)?;
    assert!(
        first.find(ACTION_FILE_LOAD) < first.find(ACTION_FILE_UNLOAD) && first.contains(RESULT_UNLOAD_UNKNOWN),
        "{first}"
    );
    settle_file(Controller::default(), Some(&healthy), true, &env, sink.audit.as_ref(), RESULT_UNLOADED);
    assert_eq!(file_records(&audited(&sink)?, ACTION_FILE_LOAD).len(), 1);
    assert_eq!(file_records(&audited(&sink)?, ACTION_FILE_UNLOAD).len(), TWO_UNLOADS);
    settle_file(Controller::default(), Some(&broken), true, &env, sink.audit.as_ref(), RESULT_UNLOADED);
    settle_file(Controller::default(), None, false, &env, sink.audit.as_ref(), RESULT_UNLOADED);
    assert_eq!(file_records(&audited(&sink)?, ACTION_FILE_UNLOAD).len(), TWO_UNLOADS);
    Ok(())
}


#[test]
fn a_failing_exec_probe_audits_nothing_for_the_file_probe() -> TestResult {
    let _log = scoped_logging();
    let sink = audit()?;
    let env = environment(probe_failing);
    let started = tick(Controller::default(), true, 0, &env, sink.audit.as_ref());
    wait_until(|| finished(&started))?;
    tick(started, true, 1, &env, sink.audit.as_ref());
    let text = audited(&sink)?;
    assert!(text.contains(RESULT_FAILED) && !text.contains("file_probe"), "{text}");
    Ok(())
}


const FOUR_LOAD_RECORDS: usize = 4;


const TWO_UNLOADS: usize = 2;


const TWO_LOADS: usize = 2;


#[test]
fn a_panic_after_the_attach_closes_the_file_probe_loaded_record() -> TestResult {
    let _log = scoped_logging();
    let sink = audit()?;
    let env = environment(probe_attached_then_panicking);
    let started = tick(Controller::default(), true, 0, &env, sink.audit.as_ref());
    wait_until(|| loaded(&started))?;
    let first = tick(started, true, 1, &env, sink.audit.as_ref());
    let stopping = tick(first, false, TICKS, &env, sink.audit.as_ref());
    wait_until(|| finished(&stopping))?;
    tick(stopping, false, TICKS + 1, &env, sink.audit.as_ref());
    let text = audited(&sink)?;
    assert_eq!(file_records(&text, ACTION_FILE_LOAD).len(), 1, "{text}");
    let unloads = file_records(&text, ACTION_FILE_UNLOAD);
    assert_eq!(unloads.len(), 1, "{text}");
    assert!(unloads.iter().all(|line| line.contains(RESULT_UNLOAD_UNKNOWN)), "{unloads:?}");
    assert!(text.contains("panicked"), "{text}");
    Ok(())
}


fn probe_attached_then_failing(
    _stop: &AtomicBool,
    _max_polls: u32,
    _own_tgid: u32,
    _decoys: DecoyWanted<'_>,
    attached: &mut dyn FnMut(&[FileProbeUnavailable], bool),
    _deliver: &mut dyn FnMut(Vec<ProbeDrain>),
) -> ProbeResult {
    attached(&[], false);
    Err(attach_failure())
}


#[test]
fn a_probe_that_attached_and_then_failed_closes_the_file_probe_loaded_record() -> TestResult {
    let _log = scoped_logging();
    let sink = audit()?;
    let env = environment(probe_attached_then_failing);
    let started = tick(Controller::default(), true, 0, &env, sink.audit.as_ref());
    wait_until(|| finished(&started))?;
    tick(started, true, 1, &env, sink.audit.as_ref());
    let text = audited(&sink)?;
    assert_eq!(file_records(&text, ACTION_FILE_LOAD).len(), 1, "{text}");
    let unloads = file_records(&text, ACTION_FILE_UNLOAD);
    assert_eq!(unloads.len(), 1, "{text}");
    assert!(unloads.iter().all(|line| line.contains(RESULT_UNLOAD_UNKNOWN)), "{unloads:?}");
    Ok(())
}


fn file_record() -> FileRecord {
    FileRecord {
        pid: FILE_PID,
        uid: FILE_UID,
        flags: FILE_FLAGS,
        mode: 1,
        too_long: false,
        path_error: false,
        unlinked: false,
        decoy: false,
        monotonic_ns: FILE_NANOS,
        device: FILE_DEVICE,
        inode: FILE_INODE,
        mount_namespace: FILE_NAMESPACE,
        path: "/tmp/probe".to_owned(),
    }
}


fn file_poll() -> Vec<ProbeDrain> {
    file_poll_skipping(None)
}


fn file_poll_skipping(own_skipped: Option<KernelDropped>) -> Vec<ProbeDrain> {
    let report = DrainReport {
        delivered: 1,
        refused: 0,
        first_refused_len: None,
        limited: FILE_LIMITED,
        kernel_dropped: KernelDropped::Counted(0),
        recursion_misses: RecursionMisses::Unsupported,
        more_pending: false,
    };
    vec![ProbeDrain {
        name: "file",
        drained: ProbeDrained::File(Drained {
            records: vec![file_record()],
            report,
        }),
        own_skipped,
        decoy_hits: None,
        decoy_drained: None,
    }]
}


fn probe_echoing_the_tgid(
    stop: &AtomicBool,
    _max_polls: u32,
    own_tgid: u32,
    _decoys: DecoyWanted<'_>,
    attached: &mut dyn FnMut(&[FileProbeUnavailable], bool),
    deliver: &mut dyn FnMut(Vec<ProbeDrain>),
) -> ProbeResult {
    attached(&[], true);
    deliver(file_poll_skipping(Some(KernelDropped::Counted(u64::from(own_tgid)))));
    spin_until_stop(stop);
    Ok(1)
}


fn kernel_skip_in_status(initial_namespace: bool) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    let _log = scoped_logging();
    let sink = audit()?;
    let directory = tempdir()?;
    let fresh = fresh_environment(probe_echoing_the_tgid, directory.path());
    let env = ProbeEnv {
        sink: ExecSink {
            read_cgroup: crate::support::no_cgroup,
            cgroup: crate::support::no_cgroup_env(),
            paths: crate::support::no_paths(),
            docker: Default::default(),
            namespaces: Default::default(),
            created_unseen: false,
            settings: Arc::new(ArcSwap::from_pointee(SourceSettings {
                max_spool_bytes: FILE_SPOOL_BYTES,
                ..SourceSettings::default()
            })),
            host: None,
            own: OwnProcess {
                pid: OWN_PID,
                initial_namespace,
            },
            ..fresh.sink
        },
        ..fresh_environment(probe_echoing_the_tgid, directory.path())
    };
    let started = tick(Controller::default(), true, 0, &env, sink.audit.as_ref());
    wait_until(|| loaded(&started))?;
    let stopping = tick(started, false, 1, &env, sink.audit.as_ref());
    wait_until(|| finished(&stopping))?;
    let events = spooled_datasets(&env)?;
    events
        .into_iter()
        .find(|event| event.pointer("/event/dataset") == Some(&"ostyr.file_probe.status".into()))
        .ok_or_else(|| "no file status".into())
}


#[test]
fn the_probe_thread_gets_the_agents_tgid_only_in_the_initial_pid_namespace() -> TestResult {
    let initial = kernel_skip_in_status(true)?;
    assert_eq!(
        initial.pointer("/ostyr/file_probe/own_agent_kernel"),
        Some(&u64::from(OWN_PID).into()),
        "{initial}"
    );
    let other = kernel_skip_in_status(false)?;
    assert_eq!(other.pointer("/ostyr/file_probe/own_agent_kernel"), Some(&0.into()), "{other}");
    Ok(())
}


fn probe_file_records(
    stop: &AtomicBool,
    _max_polls: u32,
    _own_tgid: u32,
    _decoys: DecoyWanted<'_>,
    attached: &mut dyn FnMut(&[FileProbeUnavailable], bool),
    deliver: &mut dyn FnMut(Vec<ProbeDrain>),
) -> ProbeResult {
    attached(&[], true);
    deliver(file_poll());
    spin_until_stop(stop);
    Ok(1)
}


fn spooled_datasets(env: &ProbeEnv) -> Result<Vec<serde_json::Value>, Box<dyn std::error::Error>> {
    let text = fs::read_to_string(&env.sink.spool)?;
    Ok(text.lines().map(serde_json::from_str).collect::<Result<_, _>>()?)
}


#[test]
fn file_records_reach_the_spool_and_the_disable_leaves_a_final_file_status() -> TestResult {
    let _log = scoped_logging();
    let sink = audit()?;
    let directory = tempdir()?;
    let env = ProbeEnv {
        sink: ExecSink {
            read_cgroup: crate::support::no_cgroup,
            cgroup: crate::support::no_cgroup_env(),
            paths: crate::support::no_paths(),
            docker: Default::default(),
            namespaces: Default::default(),
            created_unseen: false,
            settings: Arc::new(ArcSwap::from_pointee(SourceSettings {
                max_spool_bytes: FILE_SPOOL_BYTES,
                ..SourceSettings::default()
            })),
            ..fresh_environment(probe_file_records, directory.path()).sink
        },
        ..fresh_environment(probe_file_records, directory.path())
    };
    let started = tick(Controller::default(), true, 0, &env, sink.audit.as_ref());
    wait_until(|| loaded(&started))?;
    let stopping = tick(started, false, 1, &env, sink.audit.as_ref());
    wait_until(|| finished(&stopping))?;
    let events = spooled_datasets(&env)?;
    let files = events
        .iter()
        .filter(|event| event.pointer("/event/dataset") == Some(&"ostyr.file".into()))
        .count();
    let status: Vec<u64> = events
        .iter()
        .filter(|event| event.pointer("/event/dataset") == Some(&"ostyr.file_probe.status".into()))
        .filter_map(|event| event.pointer("/ostyr/file_probe/limited").and_then(serde_json::Value::as_u64))
        .collect();
    assert_eq!(files, 1, "{events:?}");
    assert_eq!(status, vec![FILE_LIMITED], "{events:?}");
    Ok(())
}


/// Set once both deliveries have returned: after the last file line the second one still writes for the exec probe, and a spool replaced under it would end the thread before the stop.
static FILES_DELIVERED_TWICE: OnceLock<()> = OnceLock::new();


fn probe_file_records_twice(
    stop: &AtomicBool,
    _max_polls: u32,
    _own_tgid: u32,
    _decoys: DecoyWanted<'_>,
    attached: &mut dyn FnMut(&[FileProbeUnavailable], bool),
    deliver: &mut dyn FnMut(Vec<ProbeDrain>),
) -> ProbeResult {
    attached(&[], true);
    deliver(file_poll());
    deliver(file_poll());
    FILES_DELIVERED_TWICE.get_or_init(|| ());
    spin_until_stop(stop);
    Ok(1)
}


const POLL_FILES: usize = 6;


/// Two polls of six files of one folder.
fn probe_busy_folder_twice(
    stop: &AtomicBool,
    _max_polls: u32,
    _own_tgid: u32,
    _decoys: DecoyWanted<'_>,
    attached: &mut dyn FnMut(&[FileProbeUnavailable], bool),
    deliver: &mut dyn FnMut(Vec<ProbeDrain>),
) -> ProbeResult {
    attached(&[], true);
    deliver(file_poll_of(vec![file_record(); POLL_FILES]));
    deliver(file_poll_of(vec![file_record(); POLL_FILES]));
    spin_until_stop(stop);
    Ok(1)
}


#[test]
fn the_thread_keeps_the_counts_from_one_poll_to_the_next_and_writes_them_at_its_end() -> TestResult {
    const FOLDER_LINES: usize = 10;
    let _log = scoped_logging();
    let sink = audit()?;
    let directory = tempdir()?;
    let env = fresh_environment(probe_busy_folder_twice, directory.path());
    let started = tick(Controller::default(), true, 0, &env, sink.audit.as_ref());
    let stopping = tick(started, false, 1, &env, sink.audit.as_ref());
    wait_until(|| finished(&stopping))?;
    let files: Vec<serde_json::Value> = spooled_datasets(&env)?
        .into_iter()
        .filter(|event| event.pointer("/event/dataset") == Some(&"ostyr.file".into()))
        .collect();
    assert_eq!(files.len(), FOLDER_LINES + 1, "{files:?}");
    let counted = files.last().and_then(|event| event.pointer("/ostyr/file/counted"));
    assert_eq!(counted, Some(&(POLL_FILES + POLL_FILES - FOLDER_LINES).into()));
    Ok(())
}


#[test]
fn a_final_file_status_the_spool_refuses_is_logged_and_the_thread_still_ends() -> TestResult {
    let _log = scoped_logging();
    let sink = audit()?;
    let directory = tempdir()?;
    let base = fresh_environment(probe_file_records_twice, directory.path());
    let env = ProbeEnv {
        sink: ExecSink {
            read_cgroup: crate::support::no_cgroup,
            cgroup: crate::support::no_cgroup_env(),
            paths: crate::support::no_paths(),
            docker: Default::default(),
            namespaces: Default::default(),
            created_unseen: false,
            settings: Arc::new(ArcSwap::from_pointee(SourceSettings {
                max_spool_bytes: FILE_SPOOL_BYTES,
                ..SourceSettings::default()
            })),
            ..base.sink.clone()
        },
        ..base
    };
    let started = tick(Controller::default(), true, 0, &env, sink.audit.as_ref());
    wait_until(|| FILES_DELIVERED_TWICE.get().is_some())?;
    let files = spooled_datasets(&env)?
        .iter()
        .filter(|event| event.pointer("/event/dataset") == Some(&"ostyr.file".into()))
        .count();
    assert_eq!(files, FILE_DELIVERIES);
    fs::remove_file(&env.sink.spool)?;
    fs::create_dir(&env.sink.spool)?;
    let stopping = tick(started, false, 1, &env, sink.audit.as_ref());
    wait_until(|| finished(&stopping))?;
    let ended = tick(stopping, false, TICKS, &env, sink.audit.as_ref());
    assert!(ended.run.is_none());
    assert!(audited(&sink)?.contains(RESULT_UNLOADED));
    Ok(())
}


fn spooled_or_none(env: &ProbeEnv) -> Result<Vec<serde_json::Value>, Box<dyn std::error::Error>> {
    let text = fs::read_to_string(&env.sink.spool).or_else(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            Ok(String::new())
        } else {
            Err(error)
        }
    })?;
    Ok(text
        .lines()
        .map(serde_json::from_str::<serde_json::Value>)
        .collect::<Result<Vec<_>, _>>()?)
}


fn status_lines(env: &ProbeEnv) -> Result<Vec<serde_json::Value>, Box<dyn std::error::Error>> {
    Ok(spooled_or_none(env)?
        .into_iter()
        .filter(|event| event.pointer("/event/dataset") == Some(&"ostyr.file_probe.status".into()))
        .collect())
}


fn states(env: &ProbeEnv) -> Result<Vec<StateRow>, Box<dyn std::error::Error>> {
    Ok(status_lines(env)?
        .iter()
        .map(|event| {
            let word = |pointer: &str| event.pointer(pointer).and_then(serde_json::Value::as_str).map(str::to_owned);
            (
                word("/ostyr/file_probe/state").unwrap_or_else(|| "absent".to_owned()),
                word("/ostyr/file_probe/reason"),
            )
        })
        .collect())
}


fn state_of(word: &str, reason: Option<&str>) -> StateRow {
    (word.to_owned(), reason.map(str::to_owned))
}


fn probe_attaching_and_delivering(
    stop: &AtomicBool,
    _max_polls: u32,
    _own_tgid: u32,
    _decoys: DecoyWanted<'_>,
    attached: &mut dyn FnMut(&[FileProbeUnavailable], bool),
    deliver: &mut dyn FnMut(Vec<ProbeDrain>),
) -> ProbeResult {
    attached(&[], true);
    deliver(poll_of(lossy(0).map_err(|_| LoadError::Parse)?));
    spin_until_stop(stop);
    Ok(1)
}


fn probe_delivering_after_the_stop(
    stop: &AtomicBool,
    _max_polls: u32,
    _own_tgid: u32,
    _decoys: DecoyWanted<'_>,
    attached: &mut dyn FnMut(&[FileProbeUnavailable], bool),
    deliver: &mut dyn FnMut(Vec<ProbeDrain>),
) -> ProbeResult {
    attached(&[], true);
    spin_until_stop(stop);
    deliver(poll_of(lossy(0).map_err(|_| LoadError::Parse)?));
    Ok(1)
}


fn probe_delivering_unattached_after_the_stop(
    stop: &AtomicBool,
    _max_polls: u32,
    _own_tgid: u32,
    _decoys: DecoyWanted<'_>,
    _attached: &mut dyn FnMut(&[FileProbeUnavailable], bool),
    deliver: &mut dyn FnMut(Vec<ProbeDrain>),
) -> ProbeResult {
    spin_until_stop(stop);
    deliver(poll_of(lossy(0).map_err(|_| LoadError::Parse)?));
    Ok(1)
}


#[test]
fn a_spool_failure_after_the_controllers_stop_still_reaches_the_controller() -> TestResult {
    [probe_delivering_after_the_stop, probe_delivering_unattached_after_the_stop]
        .into_iter()
        .try_for_each(failure_after_the_stop_reaches_the_controller)
}


fn failure_after_the_stop_reaches_the_controller(probe: ProbeFn) -> TestResult {
    let _log = scoped_logging();
    let sink = audit()?;
    let directory = tempdir()?;
    let blocked = make_directory(&directory.path().join("blocked"))?;
    let base = fresh_environment(probe, directory.path());
    let env = ProbeEnv {
        sink: ExecSink {
            read_cgroup: crate::support::no_cgroup,
            cgroup: crate::support::no_cgroup_env(),
            paths: crate::support::no_paths(),
            docker: Default::default(),
            namespaces: Default::default(),
            created_unseen: false,
            spool: blocked,
            ..base.sink.clone()
        },
        ..base.clone()
    };
    let started = tick(Controller::default(), true, 0, &env, sink.audit.as_ref());
    let stopping = tick(started, false, 1, &env, sink.audit.as_ref());
    wait_until(|| finished(&stopping))?;
    let ended = tick(stopping, false, THIRD_TICK, &env, sink.audit.as_ref());
    assert!(ended.spool_error.is_some());
    Ok(())
}


#[test]
fn a_failing_probe_that_is_then_disabled_reports_disabled_at_once() -> TestResult {
    let _log = scoped_logging();
    let sink = audit()?;
    let directory = tempdir()?;
    let env = fresh_environment(probe_failing, directory.path());
    let started = tick(Controller::default(), true, 0, &env, sink.audit.as_ref());
    wait_until(|| finished(&started))?;
    let failed = tick(started, true, 1, &env, sink.audit.as_ref());
    let disabled = tick(failed, false, THIRD_TICK, &env, sink.audit.as_ref());
    assert_eq!(
        states(&env)?,
        vec![state_of("unavailable", Some("ProgramLoad")), state_of("disabled", None)]
    );
    assert!(disabled.run.is_none());
    Ok(())
}


#[test]
fn the_controller_is_silent_while_attached_and_disabled_reads_disabled_at_once() -> TestResult {
    let _log = scoped_logging();
    let sink = audit()?;
    let directory = tempdir()?;
    let env = fresh_environment(probe_attaching_and_delivering, directory.path());
    let started = tick(Controller::default(), true, 0, &env, sink.audit.as_ref());
    wait_until(|| states(&env).is_ok_and(|lines| lines.len() == 1))?;
    let stopping = tick(started, false, 1, &env, sink.audit.as_ref());
    wait_until(|| finished(&stopping))?;
    let ended = tick(stopping, false, THIRD_TICK, &env, sink.audit.as_ref());
    assert_eq!(states(&env)?.last(), Some(&state_of("disabled", None)));
    assert!(ended.run.is_none());
    Ok(())
}


fn probe_attaching_without_the_file_probe(
    stop: &AtomicBool,
    _max_polls: u32,
    _own_tgid: u32,
    _decoys: DecoyWanted<'_>,
    attached: &mut dyn FnMut(&[FileProbeUnavailable], bool),
    deliver: &mut dyn FnMut(Vec<ProbeDrain>),
) -> ProbeResult {
    attached(&[lost_file(attach_failure())], false);
    deliver(poll_of(lossy(0).map_err(|_| LoadError::Parse)?));
    spin_until_stop(stop);
    Ok(1)
}


fn probe_unattached_held_late(
    _stop: &AtomicBool,
    _max_polls: u32,
    _own_tgid: u32,
    _decoys: DecoyWanted<'_>,
    _attached: &mut dyn FnMut(&[FileProbeUnavailable], bool),
    _deliver: &mut dyn FnMut(Vec<ProbeDrain>),
) -> ProbeResult {
    hold_until_released("late");
    Ok(0)
}


fn far_offset() -> i128 {
    FAR_OFFSET_NANOS
}


const FAR_OFFSET_NANOS: i128 = 400_000_000_000_000_000_000;


const DISABLED_TICKS: u64 = 120;


const THIRD_TICK: u64 = 2;


fn make_directory(path: &Path) -> io::Result<std::path::PathBuf> {
    fs::create_dir(path).map(|()| path.to_path_buf())
}


#[test]
fn a_disabled_probe_writes_one_line_per_interval_over_120_ticks() -> TestResult {
    let _log = scoped_logging();
    let sink = audit()?;
    let directory = tempdir()?;
    let env = fresh_environment(probe_failing, directory.path());
    (0..DISABLED_TICKS).fold(Controller::default(), |controller, now| {
        tick(controller, false, now, &env, sink.audit.as_ref())
    });
    assert_eq!(states(&env)?, vec![state_of("disabled", None), state_of("disabled", None)]);
    assert_eq!(
        exec_states(&env)?,
        vec![controller_row("disabled", None), controller_row("disabled", None)]
    );
    let text = fs::read_to_string(&env.sink.spool)?;
    assert!(text
        .lines()
        .all(|line| siem_ingest::parse::check_message(line.as_bytes(), ENVELOPE_LIMIT).is_ok()));
    Ok(())
}


#[test]
fn not_built_is_its_own_state() -> TestResult {
    let _log = scoped_logging();
    let sink = audit()?;
    let directory = tempdir()?;
    let env = fresh_environment(not_built, directory.path());
    let started = tick(Controller::default(), true, 0, &env, sink.audit.as_ref());
    wait_until(|| finished(&started))?;
    let failed = tick(started, true, 1, &env, sink.audit.as_ref());
    tick(failed, true, TICKS, &env, sink.audit.as_ref());
    assert_eq!(states(&env)?, vec![state_of("not_built", Some("NotBuilt"))]);
    assert_eq!(exec_states(&env)?, vec![controller_row("not_built", Some("NotBuilt"))]);
    Ok(())
}


fn probe_of_a_writable_object(
    _stop: &AtomicBool,
    _max_polls: u32,
    _own_tgid: u32,
    _decoys: DecoyWanted<'_>,
    _attached: &mut dyn FnMut(&[FileProbeUnavailable], bool),
    _deliver: &mut dyn FnMut(Vec<ProbeDrain>),
) -> ProbeResult {
    Err(LoadError::Object(ObjectError::Writable))
}


fn probe_unparsable(
    _stop: &AtomicBool,
    _max_polls: u32,
    _own_tgid: u32,
    _decoys: DecoyWanted<'_>,
    _attached: &mut dyn FnMut(&[FileProbeUnavailable], bool),
    _deliver: &mut dyn FnMut(Vec<ProbeDrain>),
) -> ProbeResult {
    Err(LoadError::Parse)
}


#[test]
fn a_probe_that_does_not_run_writes_both_lines_with_its_reason_each_minute() -> TestResult {
    let _log = scoped_logging();
    let sink = audit()?;
    let directory = tempdir()?;
    let cases: Vec<(ProbeFn, &str)> = vec![
        (probe_of_a_writable_object, "Object"),
        (probe_unparsable, "Parse"),
        (probe_failing, "ProgramLoad"),
        (probe_panicking, "Panic"),
    ];
    cases.into_iter().try_for_each(|(probe, reason)| -> TestResult {
        let env = fresh_environment(probe, &make_directory(&directory.path().join(reason))?);
        let started = tick(Controller::default(), true, 0, &env, sink.audit.as_ref());
        wait_until(|| finished(&started))?;
        let waiting = (1..EXEC_PROBE_RETRY_SECONDS).fold(started, |controller, now| tick(controller, true, now, &env, sink.audit.as_ref()));
        assert_eq!(states(&env)?, vec![state_of("unavailable", Some(reason))]);
        assert_eq!(exec_states(&env)?, vec![controller_row("unavailable", Some(reason))]);
        let again = tick(waiting, true, EXEC_PROBE_RETRY_SECONDS, &env, sink.audit.as_ref());
        wait_until(|| finished(&again))?;
        tick(again, true, EXEC_PROBE_RETRY_SECONDS + 1, &env, sink.audit.as_ref());
        assert_eq!(states(&env)?, vec![state_of("unavailable", Some(reason)); FILE_DELIVERIES]);
        assert_eq!(exec_states(&env)?, vec![controller_row("unavailable", Some(reason)); FILE_DELIVERIES]);
        Ok(())
    })?;
    let refused = ProbeEnv {
        spawn: refuse_spawn,
        ..fresh_environment(probe_failing, directory.path())
    };
    (0..=EXEC_PROBE_RETRY_SECONDS).fold(Controller::default(), |controller, now| {
        tick(controller, true, now, &refused, sink.audit.as_ref())
    });
    assert_eq!(states(&refused)?, vec![state_of("unavailable", Some("Spawn")); FILE_DELIVERIES]);
    assert_eq!(
        exec_states(&refused)?,
        vec![controller_row("unavailable", Some("Spawn")); FILE_DELIVERIES]
    );
    Ok(())
}


/// The state, reason, cgroup state and cgroup reason of every exec status line.
fn exec_states(env: &ProbeEnv) -> Result<Vec<ExecStateRow>, Box<dyn std::error::Error>> {
    Ok(exec_status_lines(env)?
        .iter()
        .map(|event| {
            let word = |key: &str| {
                event
                    .pointer(&format!("/ostyr/exec_probe/{key}"))
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_owned)
            };
            (
                word("state").unwrap_or_else(|| "absent".to_owned()),
                word("reason"),
                word("cgroup_state"),
                word("cgroup_reason"),
            )
        })
        .collect())
}


fn exec_status_lines(env: &ProbeEnv) -> Result<Vec<serde_json::Value>, Box<dyn std::error::Error>> {
    Ok(spooled_or_none(env)?
        .into_iter()
        .filter(|event| event.pointer("/event/dataset") == Some(&"ostyr.exec_probe.status".into()))
        .collect())
}


/// A line of the controller: it never holds a word about the cgroup probe.
fn controller_row(state: &str, reason: Option<&str>) -> ExecStateRow {
    (state.to_owned(), reason.map(str::to_owned), None, None)
}


/// A line of the attached thread before any round could run, the cgroup probe being in this state.
fn unjudged_row(cgroup: StateRow) -> ExecStateRow {
    thread_row(state_of("unconfirmed", Some("canary_unavailable")), cgroup)
}


fn thread_row((state, reason): StateRow, (cgroup, cgroup_reason): StateRow) -> ExecStateRow {
    (state, reason, Some(cgroup), cgroup_reason)
}


fn minutes_clock() -> u64 {
    read_number("minutes")
}


const LAST_OF_THE_FIRST_MINUTE: u64 = 59;


const SECOND_MINUTE: u64 = 60;


const LAST_OF_THE_SECOND_MINUTE: u64 = 119;


const THIRD_MINUTE: u64 = 120;


fn probe_quiet_for_three_minutes(
    stop: &AtomicBool,
    _max_polls: u32,
    _own_tgid: u32,
    _decoys: DecoyWanted<'_>,
    attached: &mut dyn FnMut(&[FileProbeUnavailable], bool),
    deliver: &mut dyn FnMut(Vec<ProbeDrain>),
) -> ProbeResult {
    attached(&[], false);
    [0, LAST_OF_THE_FIRST_MINUTE, SECOND_MINUTE, LAST_OF_THE_SECOND_MINUTE, THIRD_MINUTE]
        .into_iter()
        .try_for_each(|second| -> TestResult {
            write_number("minutes", second)?;
            deliver(poll_of(lossy(0)?));
            Ok(())
        })
        .map_err(|_| LoadError::Parse)?;
    spin_until_stop(stop);
    Ok(1)
}


#[test]
fn a_healthy_probe_without_losses_writes_a_line_each_minute() -> TestResult {
    let sink = audit()?;
    let directory = tempdir()?;
    let base = fresh_environment(probe_quiet_for_three_minutes, directory.path());
    let env = ProbeEnv {
        sink: ExecSink {
            monotonic: minutes_clock,
            ..base.sink
        },
        ..base
    };
    let started = tick(Controller::default(), true, 0, &env, sink.audit.as_ref());
    wait_until(|| exec_states(&env).is_ok_and(|rows| rows.len() == FILE_DELIVERIES + 1))?;
    let stopping = tick(started, false, 1, &env, sink.audit.as_ref());
    wait_until(|| finished(&stopping))?;
    assert_eq!(exec_states(&env)?, vec![unjudged_row(state_of("attached", None)); FILE_DELIVERIES + 1]);
    let lines = exec_status_lines(&env)?;
    let stamps: Vec<Option<&str>> = lines
        .iter()
        .map(|event| event.pointer("/@timestamp").and_then(serde_json::Value::as_str))
        .collect();
    let expected: Vec<Option<String>> = [0, SECOND_MINUTE, THIRD_MINUTE]
        .into_iter()
        .map(|second| status_timestamp(FIXED_OFFSET_NANOS, second))
        .collect();
    assert_eq!(stamps, expected.iter().map(Option::as_deref).collect::<Vec<_>>());
    assert_eq!(status_limited(&env)?, [0, 0, 0]);
    Ok(())
}


fn lost_cgroup() -> FileProbeUnavailable {
    FileProbeUnavailable {
        probe: "cgroup",
        reason: LoadError::Parse,
    }
}


fn spawn_remembered(path: &Path) -> io::Result<std::process::Child> {
    let child = spawn_exited_true(path)?;
    write_number("child", u64::from(child.id()))?;
    Ok(child)
}


/// Attaches without the given probes, starts a canary round, then lets its child be seen until the verdict.
fn settle_without(
    lost: &[FileProbeUnavailable],
    stop: &AtomicBool,
    attached: &mut dyn FnMut(&[FileProbeUnavailable], bool),
    deliver: &mut dyn FnMut(Vec<ProbeDrain>),
) -> ProbeResult {
    let silent = lossy(0)
        .map(|drain| Drained {
            records: Vec::new(),
            ..drain
        })
        .map_err(|_| LoadError::Parse)?;
    let both = |canary: Vec<FileRecord>, exec: Drained| file_poll_of(canary).into_iter().chain(poll_of(exec)).collect::<Vec<_>>();
    attached(lost, false);
    deliver(both(Vec::new(), silent.clone()));
    (1..FILE_CANARY_DRAINS).for_each(|_| deliver(both(Vec::new(), silent.clone())));
    let pid = child_pid();
    let canary = FileRecord {
        pid,
        inode: FILE_INODE,
        ..file_record()
    };
    let child = Drained {
        records: vec![ExecRecord {
            pid,
            ..decode_exec(&[0; EXEC_RECORD_BYTES]).map_err(|_| LoadError::Parse)?
        }],
        ..silent
    };
    deliver(both(vec![canary], child));
    spin_until_stop(stop);
    Ok(1)
}


fn probe_with_both(
    stop: &AtomicBool,
    _max_polls: u32,
    _own_tgid: u32,
    _decoys: DecoyWanted<'_>,
    attached: &mut dyn FnMut(&[FileProbeUnavailable], bool),
    deliver: &mut dyn FnMut(Vec<ProbeDrain>),
) -> ProbeResult {
    settle_without(&[], stop, attached, deliver)
}


fn probe_without_cgroup(
    stop: &AtomicBool,
    _max_polls: u32,
    _own_tgid: u32,
    _decoys: DecoyWanted<'_>,
    attached: &mut dyn FnMut(&[FileProbeUnavailable], bool),
    deliver: &mut dyn FnMut(Vec<ProbeDrain>),
) -> ProbeResult {
    settle_without(&[lost_cgroup()], stop, attached, deliver)
}


fn probe_without_file(
    stop: &AtomicBool,
    _max_polls: u32,
    _own_tgid: u32,
    _decoys: DecoyWanted<'_>,
    attached: &mut dyn FnMut(&[FileProbeUnavailable], bool),
    deliver: &mut dyn FnMut(Vec<ProbeDrain>),
) -> ProbeResult {
    settle_without(&[lost_file(attach_failure())], stop, attached, deliver)
}


fn probe_without_either(
    stop: &AtomicBool,
    _max_polls: u32,
    _own_tgid: u32,
    _decoys: DecoyWanted<'_>,
    attached: &mut dyn FnMut(&[FileProbeUnavailable], bool),
    deliver: &mut dyn FnMut(Vec<ProbeDrain>),
) -> ProbeResult {
    settle_without(&[lost_cgroup(), lost_file(attach_failure())], stop, attached, deliver)
}


#[test]
fn each_optional_probe_is_told_under_its_own_name_and_only_the_file_probe_stops_its_check() -> TestResult {
    let _log = scoped_logging();
    let sink = audit()?;
    let directory = tempdir()?;
    let checked = vec![state_of("unconfirmed", None), state_of("attached", None)];
    let unchecked = vec![state_of("unavailable", Some("Attach"))];
    let cases: Vec<(&str, ProbeFn, Vec<StateRow>, StateRow)> = vec![
        ("both", probe_with_both, checked.clone(), state_of("attached", None)),
        ("no-cgroup", probe_without_cgroup, checked, state_of("unavailable", Some("Parse"))),
        ("no-file", probe_without_file, unchecked.clone(), state_of("attached", None)),
        ("neither", probe_without_either, unchecked, state_of("unavailable", Some("Parse"))),
    ];
    cases.into_iter().try_for_each(|(name, probe, file_rows, cgroup)| -> TestResult {
        let base = canary_environment(probe, &make_directory(&directory.path().join(name))?);
        let env = ProbeEnv {
            canary: CanaryEnv {
                spawn: spawn_remembered,
                ..base.canary
            },
            ..base
        };
        let started = tick(Controller::default(), true, 0, &env, sink.audit.as_ref());
        wait_until(|| exec_states(&env).is_ok_and(|rows| rows.len() == FILE_DELIVERIES))?;
        let stopping = tick(started, false, 1, &env, sink.audit.as_ref());
        wait_until(|| finished(&stopping))?;
        assert_eq!(states(&env)?, file_rows, "{name}");
        assert_eq!(
            exec_states(&env)?,
            vec![
                thread_row(state_of("unconfirmed", None), cgroup.clone()),
                thread_row(state_of("attached", None), cgroup),
            ],
            "{name}"
        );
        let spooled = spooled_datasets(&env)?;
        let child = spooled.iter().filter(|event| {
            event.pointer("/event/dataset") == Some(&"ostyr.exec".into()) && event.pointer("/process/pid") == Some(&child_pid().into())
        });
        assert_eq!(child.count(), 1, "{name}");
        Ok(())
    })
}


/// Room for one status line of the controller, not for two.
const ONE_LINE_BYTES: u64 = 1_000;


#[test]
fn a_spool_with_room_for_one_line_only_takes_neither_and_both_stay_due() -> TestResult {
    let _log = scoped_logging();
    let sink = audit()?;
    let directory = tempdir()?;
    let env = fresh_environment(probe_failing, directory.path());
    let tight = ProbeEnv {
        sink: ExecSink {
            settings: Arc::new(ArcSwap::from_pointee(SourceSettings {
                max_spool_bytes: ONE_LINE_BYTES,
                ..SourceSettings::default()
            })),
            ..env.sink.clone()
        },
        ..env.clone()
    };
    let refused = tick(Controller::default(), false, 0, &tight, sink.audit.as_ref());
    assert_eq!((states(&env)?.len(), exec_states(&env)?.len()), (0, 0));
    tick(refused, false, 1, &env, sink.audit.as_ref());
    assert_eq!((states(&env)?.len(), exec_states(&env)?.len()), (1, 1));
    let longest = fs::read_to_string(&env.sink.spool)?.lines().map(str::len).max().unwrap_or(0);
    assert!(u64::try_from(longest)? < ONE_LINE_BYTES);
    Ok(())
}


#[test]
fn a_switch_turned_off_and_on_is_told_at_once_and_waits_for_the_next_start() -> TestResult {
    let _log = scoped_logging();
    let sink = audit()?;
    let directory = tempdir()?;
    let env = fresh_environment(probe_attaching_and_delivering, directory.path());
    let started = tick(Controller::default(), true, 0, &env, sink.audit.as_ref());
    wait_until(|| exec_states(&env).is_ok_and(|rows| rows.len() == 1))?;
    let stopping = tick(started, false, 1, &env, sink.audit.as_ref());
    wait_until(|| finished(&stopping))?;
    let disabled = tick(stopping, false, THIRD_TICK, &env, sink.audit.as_ref());
    let waiting = (THIRD_TICK + 1..EXEC_PROBE_RETRY_SECONDS).fold(disabled, |controller, now| tick(controller, true, now, &env, sink.audit.as_ref()));
    assert!(waiting.run.is_none());
    let running = tick(waiting, true, EXEC_PROBE_RETRY_SECONDS, &env, sink.audit.as_ref());
    wait_until(|| exec_states(&env).is_ok_and(|rows| rows.len() == FILE_DELIVERIES + FILE_DELIVERIES))?;
    assert_eq!(
        exec_states(&env)?,
        vec![
            unjudged_row(state_of("attached", None)),
            controller_row("disabled", None),
            controller_row("unavailable", Some("waiting_retry")),
            unjudged_row(state_of("attached", None)),
        ]
    );
    assert_eq!(states(&env)?.get(FILE_DELIVERIES), Some(&state_of("unavailable", Some("waiting_retry"))));
    let ending = tick(running, false, EXEC_PROBE_RETRY_SECONDS + 1, &env, sink.audit.as_ref());
    wait_until(|| finished(&ending))?;
    Ok(())
}


#[test]
fn a_load_past_the_deadline_is_unavailable_and_nothing_is_written_inside_the_window() -> TestResult {
    let _log = scoped_logging();
    let sink = audit()?;
    let directory = tempdir()?;
    let env = fresh_environment(probe_unattached_held_late, directory.path());
    let started = tick(Controller::default(), true, 0, &env, sink.audit.as_ref());
    let inside = tick(started, true, EXEC_PROBE_LOAD_DEADLINE_SECONDS, &env, sink.audit.as_ref());
    assert_eq!(states(&env)?, Vec::new());
    let late = tick(inside, true, EXEC_PROBE_LOAD_DEADLINE_SECONDS + 1, &env, sink.audit.as_ref());
    assert_eq!(states(&env)?, vec![state_of("unavailable", Some("LoadDeadline"))]);
    assert_eq!(exec_states(&env)?, vec![controller_row("unavailable", Some("LoadDeadline"))]);
    let hung = tick(late, true, THREAD_SILENT_SECONDS, &env, sink.audit.as_ref());
    assert_eq!(
        exec_states(&env)?,
        vec![controller_row("unavailable", Some("LoadDeadline")); FILE_DELIVERIES]
    );
    release_hold("late")?;
    let stopping = tick(hung, false, THREAD_SILENT_SECONDS + 1, &env, sink.audit.as_ref());
    wait_until(|| settled(&stopping))?;
    Ok(())
}


#[test]
fn the_controller_is_silent_once_the_probe_attached_and_an_attached_probe_reads_unconfirmed() -> TestResult {
    let _log = scoped_logging();
    let sink = audit()?;
    let directory = tempdir()?;
    let env = fresh_environment(probe_attaching_and_delivering, directory.path());
    let started = tick(Controller::default(), true, 0, &env, sink.audit.as_ref());
    wait_until(|| exec_states(&env).is_ok_and(|rows| rows.len() == 1))?;
    let later = (1..DISABLED_TICKS).fold(started, |controller, now| tick(controller, true, now, &env, sink.audit.as_ref()));
    assert_eq!(states(&env)?, vec![state_of("unconfirmed", Some("canary_unavailable"))]);
    assert_eq!(exec_states(&env)?, vec![unjudged_row(state_of("attached", None))]);
    let stopping = tick(later, false, DISABLED_TICKS - 1, &env, sink.audit.as_ref());
    assert_eq!(states(&env)?, vec![state_of("unconfirmed", Some("canary_unavailable"))]);
    wait_until(|| finished(&stopping))?;
    Ok(())
}


#[test]
fn an_unavailable_file_probe_writes_a_status_line_with_no_losses() -> TestResult {
    let _log = scoped_logging();
    let sink = audit()?;
    let directory = tempdir()?;
    let env = fresh_environment(probe_attaching_without_the_file_probe, directory.path());
    let started = tick(Controller::default(), true, 0, &env, sink.audit.as_ref());
    wait_until(|| states(&env).is_ok_and(|lines| lines.len() == 1))?;
    assert_eq!(states(&env)?, vec![state_of("unavailable", Some("Attach"))]);
    let stopping = tick(started, false, 1, &env, sink.audit.as_ref());
    wait_until(|| finished(&stopping))?;
    Ok(())
}


#[test]
fn a_refused_status_stays_pending_and_a_failing_or_unstampable_one_is_not_remembered() -> TestResult {
    let _log = scoped_logging();
    let sink = audit()?;
    let directory = tempdir()?;
    let env = fresh_environment(probe_failing, directory.path());
    let full = ProbeEnv {
        sink: ExecSink {
            read_cgroup: crate::support::no_cgroup,
            cgroup: crate::support::no_cgroup_env(),
            paths: crate::support::no_paths(),
            docker: Default::default(),
            namespaces: Default::default(),
            created_unseen: false,
            settings: Arc::new(ArcSwap::from_pointee(SourceSettings {
                max_spool_bytes: 1,
                ..SourceSettings::default()
            })),
            ..env.sink.clone()
        },
        ..env.clone()
    };
    let refused = tick(Controller::default(), false, 0, &full, sink.audit.as_ref());
    assert_eq!((states(&full)?, exec_states(&full)?, refused.status), (Vec::new(), Vec::new(), None));
    let written = tick(refused, false, 1, &env, sink.audit.as_ref());
    assert_eq!(states(&env)?, vec![state_of("disabled", None)]);
    assert_eq!(exec_states(&env)?, vec![controller_row("disabled", None)]);
    assert!(written.status.is_some());
    let far = ProbeEnv {
        sink: ExecSink {
            read_cgroup: crate::support::no_cgroup,
            cgroup: crate::support::no_cgroup_env(),
            paths: crate::support::no_paths(),
            docker: Default::default(),
            namespaces: Default::default(),
            created_unseen: false,
            offset: far_offset,
            ..env.sink.clone()
        },
        ..env.clone()
    };
    assert!(tick(Controller::default(), false, 0, &far, sink.audit.as_ref()).status.is_none());
    let blocked = directory.path().join("blocked");
    fs::create_dir(&blocked)?;
    let broken = ProbeEnv {
        sink: ExecSink {
            read_cgroup: crate::support::no_cgroup,
            cgroup: crate::support::no_cgroup_env(),
            paths: crate::support::no_paths(),
            docker: Default::default(),
            namespaces: Default::default(),
            created_unseen: false,
            spool: blocked,
            ..env.sink.clone()
        },
        ..env.clone()
    };
    assert!(tick(Controller::default(), false, 0, &broken, sink.audit.as_ref()).status.is_none());
    Ok(())
}


fn spawn_exited_true(_path: &Path) -> io::Result<std::process::Child> {
    let mut child = std::process::Command::new("/usr/bin/true").spawn()?;
    child.wait()?;
    Ok(child)
}


fn canary_environment(probe: ProbeFn, directory: &Path) -> ProbeEnv {
    ProbeEnv {
        canary: CanaryEnv {
            target: Some(CanaryTarget {
                path: directory.join("file-probe-canary"),
                inode: FILE_INODE,
            }),
            fallback: None,
            spawn: spawn_exited_true,
        },
        ..fresh_environment(probe, directory)
    }
}


fn file_drained_of(records: Vec<FileRecord>) -> Drained<FileRecord> {
    Drained {
        records,
        report: DrainReport {
            delivered: 0,
            refused: 0,
            first_refused_len: None,
            limited: 0,
            kernel_dropped: KernelDropped::Counted(0),
            recursion_misses: RecursionMisses::Unsupported,
            more_pending: false,
        },
    }
}


fn file_poll_of(records: Vec<FileRecord>) -> Vec<ProbeDrain> {
    let drained = file_drained_of(records);
    vec![ProbeDrain {
        name: "file",
        drained: ProbeDrained::File(drained),
        own_skipped: None,
        decoy_hits: None,
        decoy_drained: None,
    }]
}


const QUIET_DRAINS: u32 = FILE_CANARY_DRAINS + 2;


fn probe_quiet_file_drains(
    stop: &AtomicBool,
    _max_polls: u32,
    _own_tgid: u32,
    _decoys: DecoyWanted<'_>,
    attached: &mut dyn FnMut(&[FileProbeUnavailable], bool),
    deliver: &mut dyn FnMut(Vec<ProbeDrain>),
) -> ProbeResult {
    attached(&[], true);
    (0..QUIET_DRAINS).for_each(|_| deliver(file_poll_of(Vec::new())));
    spin_until_stop(stop);
    Ok(1)
}


#[test]
fn the_canary_record_is_counted_never_written() -> TestResult {
    let _log = scoped_logging();
    let directory = tempdir()?;
    let env = canary_environment(probe_file_records, directory.path());
    let (state_sender, _states) = channel();
    let (failure_sender, _failures) = channel();
    let stop = AtomicBool::new(false);
    let step = FileStep {
        env: &env,
        stop: &stop,
        failures: &failure_sender,
        states: &state_sender,
    };
    let report = Attached {
        unavailable: Vec::new(),
        create_unseen: true,
    };
    let mut thread = ThreadDelivery {
        sink: env.sink.clone(),
        state: Delivery::default(),
        file_state: FileDelivery::default(),
        canary: CanaryState::default(),
        decoy: DecoyBook::default(),
        decoy_owed: DecoyOwed::default(),
        groups: FileGroups::default(),
        documents: DocumentWindows::default(),
        starts: StartTable::default(),
    };
    file_step(&step, &mut thread, &report, &mut file_poll_of(Vec::new()));
    let pid = thread.canary.round.as_ref().ok_or("no round")?.child.child.id();
    let canary = FileRecord {
        pid,
        inode: FILE_INODE,
        ..file_record()
    };
    file_step(&step, &mut thread, &report, &mut file_poll_of(vec![canary, file_record()]));
    assert_eq!(thread.file_state.losses.canary, 1);
    let text = fs::read_to_string(&env.sink.spool)?;
    let files = text.lines().filter(|line| line.contains("\"ostyr.file\"")).count();
    assert_eq!(files, 1, "{text}");
    Ok(())
}


#[test]
fn a_verdict_reaches_the_status_and_is_audited_once() -> TestResult {
    let _log = scoped_logging();
    let sink = audit()?;
    let directory = tempdir()?;
    let env = canary_environment(probe_quiet_file_drains, directory.path());
    let started = tick(Controller::default(), true, 0, &env, sink.audit.as_ref());
    wait_until(|| states(&env).is_ok_and(|rows| rows.contains(&state_of("stalled", Some("canary_unseen")))))?;
    let later = tick(started, true, 1, &env, sink.audit.as_ref());
    let stopping = tick(later, false, DISABLED_TICKS, &env, sink.audit.as_ref());
    wait_until(|| finished(&stopping))?;
    tick(stopping, false, THIRD_TICK, &env, sink.audit.as_ref());
    let text = audited(&sink)?;
    let lines: Vec<&str> = text.lines().filter(|line| line.contains(ACTION_FILE_STATE)).collect();
    assert_eq!(lines.len(), 1, "{text}");
    assert!(
        lines.iter().all(|line| line.contains("stalled") && line.contains("canary_unseen")),
        "{lines:?}"
    );
    let exec_lines: Vec<&str> = text.lines().filter(|line| line.contains(ACTION_EXEC_STATE)).collect();
    assert_eq!(exec_lines.len(), 1, "{text}");
    assert!(
        exec_lines
            .iter()
            .all(|line| line.contains("unconfirmed") && line.contains("\"loss\"") && line.contains(AUDIT_TARGET)),
        "{exec_lines:?}"
    );
    Ok(())
}


#[test]
fn an_attached_state_audits_as_a_success_and_a_stalled_one_as_a_failure() -> TestResult {
    let entry = |result| named_entry("tenant", "file", ACTION_FILE_STATE, result, None, None).outcome;
    assert_eq!(entry(RESULT_ATTACHED), Outcome::Success);
    assert_eq!(entry("stalled"), Outcome::Failure);
    Ok(())
}


#[tokio::test]
async fn an_error_sent_by_a_probe_stuck_past_the_join_deadline_still_ends_the_agent() -> TestResult {
    let _log = scoped_logging();
    let sink = audit()?;
    let env = environment(probe_attached_only);
    let (sender, failures) = channel();
    sender.send(io::Error::other("spool"))?;
    let (release, wait_release) = channel::<()>();
    let handle = std::thread::spawn(move || -> ProbeResult {
        wait_release.recv().map_err(|_| LoadError::NotBuilt)?;
        Ok(1)
    });
    let run = start(&env, 0)?;
    let held = ProbeRun { handle, failures, ..run };
    let controller = Controller {
        run: Some(held),
        ..Controller::default()
    };
    let joined = join_ended(controller, &env, sink.audit.as_ref(), &immediate_pause).await;
    release.send(())?;
    assert!(joined.spool_error.is_some());
    Ok(())
}


#[test]
fn a_file_only_probe_with_a_failing_spool_ends_the_thread_and_reaches_the_controller() -> TestResult {
    let _log = scoped_logging();
    let sink = audit()?;
    let directory = tempdir()?;
    let blocked = make_directory(&directory.path().join("blocked"))?;
    let base = fresh_environment(probe_file_records, directory.path());
    let env = ProbeEnv {
        sink: ExecSink {
            read_cgroup: crate::support::no_cgroup,
            cgroup: crate::support::no_cgroup_env(),
            paths: crate::support::no_paths(),
            docker: Default::default(),
            namespaces: Default::default(),
            created_unseen: false,
            spool: blocked,
            ..base.sink.clone()
        },
        ..base.clone()
    };
    let started = tick(Controller::default(), true, 0, &env, sink.audit.as_ref());
    wait_until(|| finished(&started))?;
    let ended = tick(started, true, 1, &env, sink.audit.as_ref());
    assert!(ended.spool_error.is_some());
    Ok(())
}


const TWO_INTERVALS: u64 = 2;


const DECOY_DEVICE: u32 = 77;


const DECOY_INODE: u64 = 9;


const DECOY_POSITION: usize = 2;


const DECOY_HITS: u64 = 10;


const DECOY_SEEN: usize = 4;


const DECOY_LOST: u64 = 6;


fn decoy_key_of(index: usize) -> DecoyKey {
    [DECOY_DEVICE, u32::try_from(index).unwrap_or(0) + 1, 0, 0]
}


fn two_decoys(paths: &[String], _held: &[DecoyFile]) -> Result<DecoySet, DecoyError> {
    let files = paths
        .iter()
        .enumerate()
        .map(|(index, _)| {
            std::io::stdin()
                .as_fd()
                .try_clone_to_owned()
                .map(|handle| DecoyFile {
                    index,
                    key: decoy_key_of(index),
                    handle,
                    dev: 0,
                    ino: 0,
                    skipped: 0,
                })
                .map_err(|_| DecoyError::MountId)
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(DecoySet {
        files,
        ..DecoySet::default()
    })
}


fn clock_at_the_interval() -> u64 {
    DECOY_REFRESH_SECONDS
}


fn clock_after_two_intervals() -> u64 {
    DECOY_REFRESH_SECONDS * TWO_INTERVALS
}


fn decoy_record() -> FileRecord {
    FileRecord {
        device: DECOY_DEVICE,
        inode: DECOY_INODE,
        decoy: true,
        ..file_record()
    }
}


fn ring_drained(records: Vec<FileRecord>, dropped: KernelDropped) -> Drained<FileRecord> {
    let mut drained = file_drained_of(records);
    drained.report.kernel_dropped = dropped;
    drained
}


fn decoy_poll_with(file_records: Vec<FileRecord>, ring: Drained<FileRecord>, hits: u64) -> Vec<ProbeDrain> {
    file_poll_of(file_records)
        .into_iter()
        .map(|entry| ProbeDrain {
            decoy_hits: Some(vec![DecoyHit {
                key: [DECOY_DEVICE, u32::try_from(DECOY_INODE).unwrap_or(0), 0, 0],
                hits,
            }]),
            decoy_drained: Some(ring.clone()),
            ..entry
        })
        .collect()
}


fn decoy_poll(records: Vec<FileRecord>, hits: u64) -> Vec<ProbeDrain> {
    decoy_poll_with(Vec::new(), ring_drained(records, KernelDropped::Counted(0)), hits)
}


fn decoy_step_env(directory: &Path, clock: fn() -> u64) -> ProbeEnv {
    let base = fresh_environment(probe_loaded, directory);
    ProbeEnv {
        decoys: DecoyEnv {
            index: Arc::new(ArcSwap::from_pointee(vec![(
                DECOY_POSITION,
                [DECOY_DEVICE, u32::try_from(DECOY_INODE).unwrap_or(0), 0, 0],
            )])),
            ..decoy_environment()
        },
        sink: ExecSink {
            read_cgroup: crate::support::no_cgroup,
            cgroup: crate::support::no_cgroup_env(),
            paths: crate::support::no_paths(),
            docker: Default::default(),
            namespaces: Default::default(),
            created_unseen: false,
            monotonic: clock,
            settings: Arc::new(ArcSwap::from_pointee(SourceSettings {
                max_spool_bytes: FILE_SPOOL_BYTES,
                ..SourceSettings::default()
            })),
            ..base.sink
        },
        ..fresh_environment(probe_loaded, directory)
    }
}


#[test]
fn a_decoy_whose_records_never_arrived_is_a_named_event_and_a_status_count_after_two_settles() -> TestResult {
    let _log = scoped_logging();
    let directory = tempdir()?;
    let first = decoy_step_env(directory.path(), fixed_clock);
    let second = decoy_step_env(directory.path(), clock_at_the_interval);
    let third = decoy_step_env(directory.path(), clock_after_two_intervals);
    let (state_sender, _states) = channel();
    let (failure_sender, _failures) = channel();
    let stop = AtomicBool::new(false);
    let report = Attached {
        unavailable: Vec::new(),
        create_unseen: true,
    };
    let mut thread = ThreadDelivery {
        sink: first.sink.clone(),
        state: Delivery::default(),
        file_state: FileDelivery::default(),
        canary: CanaryState::default(),
        decoy: DecoyBook::default(),
        decoy_owed: DecoyOwed::default(),
        groups: FileGroups::default(),
        documents: DocumentWindows::default(),
        starts: StartTable::default(),
    };
    let seen: Vec<FileRecord> = (0..DECOY_SEEN).map(|_| decoy_record()).collect();
    let steps = [
        (&first, seen, DECOY_HITS),
        (&second, Vec::new(), DECOY_HITS),
        (&third, Vec::new(), DECOY_HITS),
    ];
    steps.into_iter().for_each(|(env, records, hits)| {
        let step = FileStep {
            env,
            stop: &stop,
            failures: &failure_sender,
            states: &state_sender,
        };
        file_step(&step, &mut thread, &report, &mut decoy_poll(records, hits));
    });
    let events = spooled_datasets(&first)?;
    let decoy_lines: Vec<&serde_json::Value> = events
        .iter()
        .filter(|event| event.pointer("/ostyr/file/decoy") == Some(&1.into()))
        .collect();
    let records = decoy_lines.iter().filter(|event| event.pointer("/file/inode").is_some()).count();
    let lost: Vec<&str> = decoy_lines
        .iter()
        .filter_map(|event| event.pointer("/message").and_then(serde_json::Value::as_str))
        .collect();
    assert_eq!(records, DECOY_SEEN, "{events:?}");
    assert_eq!(lost, [format!("decoy index {DECOY_POSITION} opened {DECOY_LOST} times, records lost")]);
    let counted = events
        .iter()
        .filter_map(|event| event.pointer("/ostyr/file_probe/decoy_lost").and_then(serde_json::Value::as_u64))
        .sum::<u64>();
    assert_eq!(counted, DECOY_LOST, "{events:?}");
    assert!(!stop.load(Ordering::Relaxed));
    Ok(())
}


#[test]
fn a_decoy_read_that_was_delivered_is_never_reported_lost() -> TestResult {
    let _log = scoped_logging();
    let directory = tempdir()?;
    let first = decoy_step_env(directory.path(), fixed_clock);
    let second = decoy_step_env(directory.path(), clock_at_the_interval);
    let third = decoy_step_env(directory.path(), clock_after_two_intervals);
    let (state_sender, _states) = channel();
    let (failure_sender, _failures) = channel();
    let stop = AtomicBool::new(false);
    let report = Attached {
        unavailable: Vec::new(),
        create_unseen: true,
    };
    let mut thread = ThreadDelivery {
        sink: first.sink.clone(),
        state: Delivery::default(),
        file_state: FileDelivery::default(),
        canary: CanaryState::default(),
        decoy: DecoyBook::default(),
        decoy_owed: DecoyOwed::default(),
        groups: FileGroups::default(),
        documents: DocumentWindows::default(),
        starts: StartTable::default(),
    };
    [(&first, 1), (&second, 1), (&third, 1)].into_iter().for_each(|(env, hits)| {
        let step = FileStep {
            env,
            stop: &stop,
            failures: &failure_sender,
            states: &state_sender,
        };
        let records = if hits == 1 && std::ptr::eq(env, &first) {
            vec![decoy_record()]
        } else {
            Vec::new()
        };
        file_step(&step, &mut thread, &report, &mut decoy_poll(records, hits));
    });
    let text = fs::read_to_string(&first.sink.spool)?;
    assert!(!text.contains("records lost"), "{text}");
    assert_eq!(thread.file_state.losses.decoy.lost, 0);
    Ok(())
}


const SMALL_SPOOL_BYTES: u64 = 16_000;


const FLOOD_RECORDS: usize = 12;


const BACKLOG_LINES: usize = 100;


const RING_DROPPED: u64 = 5;


fn thread_for(env: &ProbeEnv) -> ThreadDelivery {
    ThreadDelivery {
        sink: env.sink.clone(),
        state: Delivery::default(),
        file_state: FileDelivery::default(),
        canary: CanaryState::default(),
        decoy: DecoyBook::default(),
        decoy_owed: DecoyOwed::default(),
        groups: FileGroups::default(),
        documents: DocumentWindows::default(),
        starts: StartTable::default(),
    }
}


fn attached_report() -> Attached {
    Attached {
        unavailable: Vec::new(),
        create_unseen: true,
    }
}


fn one_step(env: &ProbeEnv, thread: &mut ThreadDelivery, stop: &AtomicBool, drains: &mut [ProbeDrain]) -> std::sync::mpsc::Receiver<std::io::Error> {
    let (state_sender, _states) = channel();
    let (failure_sender, failures) = channel();
    let step = FileStep {
        env,
        stop,
        failures: &failure_sender,
        states: &state_sender,
    };
    file_step(&step, thread, &attached_report(), drains);
    failures
}


const HALF_THE_DOCUMENTS: u32 = 150;


/// One line of the first thread, one more of the second.
const LINES_AFTER_EACH_START: [usize; 2] = [1, 2];


fn documents_from(first: u32) -> Vec<FileRecord> {
    (first..first + HALF_THE_DOCUMENTS)
        .map(|number| FileRecord {
            path: format!("/srv/photos/{number}.jpg.locked"),
            ..file_record()
        })
        .collect()
}


fn lines_about_documents(env: &ProbeEnv) -> Result<usize, Box<dyn std::error::Error>> {
    let action = |event: &serde_json::Value| event.pointer("/event/action") == Some(&"documents_rewritten".into());
    Ok(spooled_datasets(env)?.iter().filter(|event| action(event)).count())
}


/// The counts belong to the thread: half of the documents in one drain and half in the next make the line.
#[test]
fn the_probe_thread_keeps_its_count_of_the_documents_from_one_drain_to_the_next() -> TestResult {
    let _log = scoped_logging();
    let directory = tempdir()?;
    let env = decoy_step_env(directory.path(), fixed_clock);
    let mut thread = thread_for(&env);
    let stop = AtomicBool::new(false);
    one_step(&env, &mut thread, &stop, &mut file_poll_of(documents_from(0)));
    assert_eq!(lines_about_documents(&env)?, 0);
    one_step(&env, &mut thread, &stop, &mut file_poll_of(documents_from(HALF_THE_DOCUMENTS)));
    assert_eq!(lines_about_documents(&env)?, 1);
    Ok(())
}


/// 300 documents that make a line, then 150 that wait for the others.
fn probe_documents(
    stop: &AtomicBool,
    _max_polls: u32,
    _own_tgid: u32,
    _decoys: DecoyWanted<'_>,
    attached: &mut dyn FnMut(&[FileProbeUnavailable], bool),
    deliver: &mut dyn FnMut(Vec<ProbeDrain>),
) -> ProbeResult {
    let elsewhere = documents_from(0).into_iter().map(|record| FileRecord {
        path: record.path.replace("photos", "other"),
        ..record
    });
    attached(&[], false);
    deliver(file_poll_of(documents_from(0)));
    deliver(file_poll_of(documents_from(HALF_THE_DOCUMENTS)));
    deliver(file_poll_of(elsewhere.collect()));
    spin_until_stop(stop);
    Ok(1)
}


/// A restart of the thread starts from empty counts: the line of before is not told twice, and what waited is forgotten.
#[test]
fn a_restart_of_the_thread_empties_the_counts_of_the_documents() -> TestResult {
    let _log = scoped_logging();
    let sink = audit()?;
    let directory = tempdir()?;
    let env = fresh_environment(probe_documents, directory.path());
    LINES_AFTER_EACH_START.into_iter().try_for_each(|lines| -> TestResult {
        let started = tick(Controller::default(), true, 0, &env, sink.audit.as_ref());
        let stopping = tick(started, false, 1, &env, sink.audit.as_ref());
        wait_until(|| finished(&stopping))?;
        assert_eq!(lines_about_documents(&env)?, lines);
        Ok(())
    })
}


fn small_spool_env(directory: &Path) -> ProbeEnv {
    let base = decoy_step_env(directory, fixed_clock);
    ProbeEnv {
        sink: ExecSink {
            settings: Arc::new(ArcSwap::from_pointee(SourceSettings {
                max_spool_bytes: SMALL_SPOOL_BYTES,
                ..SourceSettings::default()
            })),
            ..base.sink.clone()
        },
        ..base
    }
}


fn status_total(env: &ProbeEnv, field: &str) -> Result<u64, Box<dyn std::error::Error>> {
    Ok(spooled_datasets(env)?
        .iter()
        .filter_map(|event| event.pointer(&format!("/ostyr/file_probe/{field}")).and_then(serde_json::Value::as_u64))
        .sum())
}


fn decoy_ring_lines(env: &ProbeEnv) -> Result<Vec<serde_json::Value>, Box<dyn std::error::Error>> {
    Ok(spooled_datasets(env)?
        .into_iter()
        .filter(|event| event.pointer("/ostyr/file/decoy") == Some(&1.into()))
        .collect())
}


#[test]
fn a_decoy_record_reaches_the_spool_before_a_file_batch_the_file_cap_refuses() -> TestResult {
    let _log = scoped_logging();
    let directory = tempdir()?;
    let env = small_spool_env(directory.path());
    fs::write(&env.sink.spool, "{\"backlog\":1}\n".repeat(BACKLOG_LINES))?;
    let mut thread = thread_for(&env);
    let stop = AtomicBool::new(false);
    let flood: Vec<FileRecord> = (0..FLOOD_RECORDS).map(|_| file_record()).collect();
    let mut drains = decoy_poll_with(flood, ring_drained(vec![decoy_record()], KernelDropped::Counted(0)), 1);
    one_step(&env, &mut thread, &stop, &mut drains);
    let events = spooled_datasets(&env)?;
    let decoy_position = events.iter().position(|event| event.pointer("/ostyr/file/decoy") == Some(&1.into()));
    assert_eq!(decoy_position, Some(BACKLOG_LINES), "{events:?}");
    let waiting = crate::support::waiting_text(&env.sink.spool)?;
    let written = waiting.lines().filter(|line| line.contains("\"inode\"")).count() - 1;
    let refused = status_total(&env, "spool_full")?;
    assert!(refused > 0);
    assert_eq!(
        u64::try_from(written)? + refused + status_total(&env, "grouped")?,
        u64::try_from(FLOOD_RECORDS)?
    );
    assert_eq!(status_total(&env, "decoy_ring_dropped")?, 0);
    assert!(!stop.load(Ordering::Relaxed));
    Ok(())
}


fn exec_and_decoy_poll(starts: Vec<ExecRecord>, opens: Vec<FileRecord>) -> Vec<ProbeDrain> {
    let exec = ProbeDrain {
        name: "exec",
        drained: ProbeDrained::Exec(Drained {
            records: starts,
            report: file_drained_of(Vec::new()).report,
        }),
        own_skipped: None,
        decoy_hits: None,
        decoy_drained: None,
    };
    std::iter::once(exec).chain(decoy_poll(opens, 0)).collect()
}


fn start_at(monotonic_ns: u64, name: &str) -> Result<ExecRecord, Box<dyn std::error::Error>> {
    Ok(ExecRecord {
        pid: FILE_PID,
        monotonic_ns,
        comm: name.to_owned(),
        filename_status: FilenameStatus::Complete,
        filename: format!("/usr/bin/{name}"),
        ..decode_exec(&[0; EXEC_RECORD_BYTES])?
    })
}


#[test]
fn a_program_that_ended_is_named_by_a_start_of_the_same_poll_and_of_the_polls_before() -> TestResult {
    let _log = scoped_logging();
    let directory = tempdir()?;
    let env = decoy_step_env(directory.path(), fixed_clock);
    let mut thread = thread_for(&env);
    let stop = AtomicBool::new(false);
    let later = start_at(FILE_NANOS + 1, "later")?;
    let polls = [
        exec_and_decoy_poll(vec![start_at(FILE_NANOS, "cat")?], vec![decoy_record()]),
        exec_and_decoy_poll(vec![later], Vec::new()),
        exec_and_decoy_poll(Vec::new(), vec![decoy_record()]),
    ];
    polls.into_iter().for_each(|mut drains| {
        one_step(&env, &mut thread, &stop, &mut drains);
    });
    let named: Vec<serde_json::Value> = decoy_ring_lines(&env)?
        .iter()
        .map(|event| {
            let read = |pointer: &str| event.pointer(pointer).cloned().unwrap_or(serde_json::Value::Null);
            serde_json::json!([read("/process/name"), read("/process/executable"), read("/ostyr/file/program_source")])
        })
        .collect();
    let expected = serde_json::json!(["cat", "/usr/bin/cat", "exec"]);
    assert_eq!(named, [expected.clone(), expected]);
    Ok(())
}


#[test]
fn a_decoy_write_the_spool_refuses_is_not_counted_delivered_and_is_counted_spool_full() -> TestResult {
    let _log = scoped_logging();
    let directory = tempdir()?;
    let base = small_spool_env(directory.path());
    let tiny = ProbeEnv {
        sink: ExecSink {
            settings: Arc::new(ArcSwap::from_pointee(SourceSettings {
                max_spool_bytes: 1,
                ..SourceSettings::default()
            })),
            ..base.sink.clone()
        },
        ..base
    };
    let mut thread = thread_for(&tiny);
    let stop = AtomicBool::new(false);
    let mut drains = decoy_poll(vec![decoy_record()], 1);
    one_step(&tiny, &mut thread, &stop, &mut drains);
    let ledger = thread.decoy.ledgers.values().map(|ledger| ledger.delivered).sum::<u64>();
    assert_eq!(ledger, 0);
    assert_eq!(thread.file_state.losses.base.spool_full, 1);
    Ok(())
}


#[test]
fn a_decoy_record_left_on_the_file_ring_is_never_counted_delivered() -> TestResult {
    let _log = scoped_logging();
    let directory = tempdir()?;
    let env = decoy_step_env(directory.path(), fixed_clock);
    let mut thread = thread_for(&env);
    let stop = AtomicBool::new(false);
    let mut drains = decoy_poll_with(vec![decoy_record()], ring_drained(Vec::new(), KernelDropped::Counted(0)), 1);
    one_step(&env, &mut thread, &stop, &mut drains);
    let ledger = thread.decoy.ledgers.values().map(|ledger| ledger.delivered).sum::<u64>();
    assert_eq!(ledger, 0);
    Ok(())
}


#[test]
fn a_decoy_ring_drop_writes_one_named_decoy_line_and_counts_it() -> TestResult {
    let _log = scoped_logging();
    let cases = [
        (KernelDropped::Counted(RING_DROPPED), RING_DROPPED),
        (KernelDropped::Unknown, 1),
        (KernelDropped::CounterWentDown, 1),
    ];
    cases.into_iter().try_for_each(|(dropped, count)| -> TestResult {
        let directory = tempdir()?;
        let env = decoy_step_env(directory.path(), fixed_clock);
        let mut thread = thread_for(&env);
        let stop = AtomicBool::new(false);
        let mut drains = decoy_poll_with(Vec::new(), ring_drained(Vec::new(), dropped), 0);
        one_step(&env, &mut thread, &stop, &mut drains);
        let lines = decoy_ring_lines(&env)?;
        let messages: Vec<&str> = lines
            .iter()
            .filter_map(|event| event.pointer("/message").and_then(serde_json::Value::as_str))
            .collect();
        assert_eq!(messages, [format!("decoy ring dropped {count} records")]);
        assert_eq!(status_total(&env, "decoy_ring_dropped")?, count);
        assert_eq!(status_total(&env, "kernel_dropped")?, 0);
        assert_eq!(status_total(&env, "counter_unknown")?, 0);
        Ok(())
    })
}


fn offset_out_of_range() -> i128 {
    i128::MAX
}


#[test]
fn the_decoy_ring_counts_its_own_agent_records_and_its_bad_times_apart() -> TestResult {
    let _log = scoped_logging();
    let directory = tempdir()?;
    let base = decoy_step_env(directory.path(), fixed_clock);
    let env = ProbeEnv {
        sink: ExecSink {
            offset: offset_out_of_range,
            ..base.sink.clone()
        },
        ..base
    };
    let mut thread = thread_for(&env);
    let stop = AtomicBool::new(false);
    let own = FileRecord {
        pid: OWN_PID,
        ..decoy_record()
    };
    let mut drains = decoy_poll(vec![own, decoy_record(), decoy_record()], THREE_RECORDS);
    one_step(&env, &mut thread, &stop, &mut drains);
    assert_eq!(thread.file_state.own_agent, 1);
    assert_eq!(thread.file_state.losses.base.bad_time, TWO_BAD_TIMES);
    Ok(())
}


#[test]
fn a_quiet_decoy_ring_writes_nothing_and_counts_no_drop() -> TestResult {
    let _log = scoped_logging();
    let directory = tempdir()?;
    let env = decoy_step_env(directory.path(), fixed_clock);
    let mut thread = thread_for(&env);
    let stop = AtomicBool::new(false);
    one_step(&env, &mut thread, &stop, &mut decoy_poll(Vec::new(), 0));
    assert!(decoy_ring_lines(&env).is_err() || decoy_ring_lines(&env)?.is_empty());
    assert_eq!(status_total(&env, "decoy_ring_dropped")?, 0);
    Ok(())
}


#[test]
fn a_failing_decoy_ring_write_stops_the_probe_and_reports_the_error() -> TestResult {
    let _log = scoped_logging();
    let directory = tempdir()?;
    let base = decoy_step_env(directory.path(), fixed_clock);
    let broken = ProbeEnv {
        sink: ExecSink {
            spool: directory.path().to_path_buf(),
            ..base.sink.clone()
        },
        ..base
    };
    let mut thread = thread_for(&broken);
    let stop = AtomicBool::new(false);
    let failures = one_step(&broken, &mut thread, &stop, &mut decoy_poll(vec![decoy_record()], 1));
    assert!(stop.load(Ordering::Relaxed));
    assert!(failures.try_recv().is_ok());
    Ok(())
}


fn probe_asking_for_decoys(
    stop: &AtomicBool,
    _max_polls: u32,
    _own_tgid: u32,
    decoys: DecoyWanted<'_>,
    attached: &mut dyn FnMut(&[FileProbeUnavailable], bool),
    deliver: &mut dyn FnMut(Vec<ProbeDrain>),
) -> ProbeResult {
    let wanted = decoys();
    attached(&[], true);
    deliver(decoy_poll(Vec::new(), u64::try_from(wanted.map_or(0, |keys| keys.len())).unwrap_or(0)));
    spin_until_stop(stop);
    Ok(1)
}


#[test]
fn the_probe_thread_started_by_the_controller_resolves_the_settings_decoys_and_publishes_their_index() -> TestResult {
    let _log = scoped_logging();
    let sink = audit()?;
    let directory = tempdir()?;
    let base = fresh_environment(probe_asking_for_decoys, directory.path());
    let settings = Arc::new(ArcSwap::from_pointee(ExecProbeSettings {
        enabled: true,
        decoys: vec!["/one".to_owned(), "/two".to_owned()],
    }));
    let env = ProbeEnv {
        decoys: DecoyEnv {
            settings,
            resolve: two_decoys,
            ..decoy_environment()
        },
        ..base
    };
    let started = tick(Controller::default(), true, 0, &env, sink.audit.as_ref());
    wait_until(|| loaded(&started))?;
    assert_eq!(**env.decoys.index.load(), vec![(0, decoy_key_of(0)), (1, decoy_key_of(1))]);
    let stopping = tick(started, false, 1, &env, sink.audit.as_ref());
    wait_until(|| finished(&stopping))?;
    let changed: u64 = spooled_datasets(&env)?
        .iter()
        .filter_map(|event| event.pointer("/ostyr/file_probe/decoy_set_changed").and_then(serde_json::Value::as_u64))
        .sum();
    assert_eq!(changed, 1);
    Ok(())
}


#[test]
fn a_refused_decoy_loss_write_stops_the_probe_and_tells_the_controller_and_an_empty_list_writes_nothing() -> TestResult {
    let _log = scoped_logging();
    let blocked = tempdir()?;
    let env = ProbeEnv {
        sink: ExecSink {
            read_cgroup: crate::support::no_cgroup,
            cgroup: crate::support::no_cgroup_env(),
            paths: crate::support::no_paths(),
            docker: Default::default(),
            namespaces: Default::default(),
            created_unseen: false,
            spool: blocked.path().to_path_buf(),
            ..environment(probe_loaded).sink
        },
        ..environment(probe_loaded)
    };
    let (state_sender, _states) = channel();
    let (failure_sender, failures) = channel();
    let stop = AtomicBool::new(false);
    let step = FileStep {
        env: &env,
        stop: &stop,
        failures: &failure_sender,
        states: &state_sender,
    };
    let empty = deliver_decoy_losses(&step, DecoyOwed::default(), &[], 0);
    assert_eq!(empty, DecoyOwed::default());
    assert!(!stop.load(Ordering::Relaxed) && failures.try_recv().is_err());
    let owed = DecoyOwed {
        gone: 1,
        ..DecoyOwed::default()
    };
    let kept = deliver_decoy_losses(&step, owed.clone(), &[], 0);
    assert_eq!(kept, owed);
    assert!(stop.load(Ordering::Relaxed));
    assert!(failures.try_recv().is_ok());
    drop(failures);
    deliver_decoy_losses(&step, owed, &[], 0);
    Ok(())
}


const LATER_HITS: u64 = 15;


const THREE_INTERVALS: u64 = 3;


const MOVED_POSITION: usize = 5;


fn clock_after_three_intervals() -> u64 {
    DECOY_REFRESH_SECONDS * THREE_INTERVALS
}


/// One poll of the file probe with the given counter of the kernel; `bound` is what the spool may hold.
fn decoy_hits_at(base: &ProbeEnv, thread: &mut ThreadDelivery, clock: fn() -> u64, bound: u64, hits: u64) {
    let env = ProbeEnv {
        sink: ExecSink {
            monotonic: clock,
            settings: Arc::new(ArcSwap::from_pointee(SourceSettings {
                max_spool_bytes: bound,
                ..SourceSettings::default()
            })),
            ..base.sink.clone()
        },
        ..base.clone()
    };
    one_step(&env, thread, &AtomicBool::new(false), &mut decoy_poll(Vec::new(), hits));
}


fn lost_messages(env: &ProbeEnv) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    Ok(decoy_ring_lines(env)?
        .iter()
        .filter_map(|event| event.pointer("/message").and_then(serde_json::Value::as_str))
        .map(str::to_owned)
        .collect())
}


#[test]
fn decoy_losses_the_spool_refuses_twice_are_told_once_with_their_sum_and_the_index_of_that_moment() -> TestResult {
    let _log = scoped_logging();
    let directory = tempdir()?;
    let env = decoy_step_env(directory.path(), fixed_clock);
    let mut thread = thread_for(&env);
    let key: DecoyKey = [DECOY_DEVICE, u32::try_from(DECOY_INODE)?, 0, 0];
    decoy_hits_at(&env, &mut thread, fixed_clock, FILE_SPOOL_BYTES, DECOY_HITS);
    decoy_hits_at(&env, &mut thread, clock_at_the_interval, 1, LATER_HITS);
    assert_eq!(thread.decoy_owed.by_key.get(&key), Some(&DECOY_HITS));
    decoy_hits_at(&env, &mut thread, clock_after_two_intervals, 1, LATER_HITS);
    assert_eq!(thread.decoy_owed.by_key.get(&key), Some(&LATER_HITS));
    assert_eq!(lost_messages(&env)?, Vec::<String>::new());
    env.decoys
        .index
        .store(Arc::new(vec![(DECOY_POSITION, decoy_key_of(0)), (MOVED_POSITION, key)]));
    decoy_hits_at(&env, &mut thread, clock_after_two_intervals, FILE_SPOOL_BYTES, LATER_HITS);
    decoy_hits_at(&env, &mut thread, clock_after_three_intervals, FILE_SPOOL_BYTES, LATER_HITS);
    assert_eq!(
        lost_messages(&env)?,
        [format!("decoy index {MOVED_POSITION} opened {LATER_HITS} times, records lost")]
    );
    assert_eq!(thread.decoy_owed, DecoyOwed::default());
    assert_eq!(status_total(&env, "decoy_lost")? + thread.file_state.losses.decoy.lost, LATER_HITS);
    Ok(())
}


#[test]
fn decoy_losses_without_a_timestamp_are_kept_for_the_next_poll() -> TestResult {
    let _log = scoped_logging();
    let directory = tempdir()?;
    let base = decoy_step_env(directory.path(), fixed_clock);
    let timeless = ProbeEnv {
        sink: ExecSink {
            offset: offset_out_of_range,
            ..base.sink.clone()
        },
        ..base.clone()
    };
    let mut thread = thread_for(&base);
    thread.decoy_owed.gone = DECOY_LOST;
    one_step(&timeless, &mut thread, &AtomicBool::new(false), &mut decoy_poll(Vec::new(), 0));
    assert_eq!(thread.decoy_owed.gone, DECOY_LOST);
    one_step(&base, &mut thread, &AtomicBool::new(false), &mut decoy_poll(Vec::new(), 0));
    assert_eq!(
        lost_messages(&base)?,
        [format!("decoy no longer in the settings opened {DECOY_LOST} times, records lost")]
    );
    Ok(())
}


const WIRED_SCOPE: &str = "/system.slice/docker-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef.scope";


const WIRED_SHOWN: &str = "0123456789ab";


const WIRED_LEVEL: u32 = 2;


const WIRED_ID: u64 = crate::cgroup::STREAM_ONLY_ID;


const UNRESOLVED_KEY: &str = "/ostyr/exec_probe/cgroup/unresolved";


fn wired_poll(with_mkdir: bool) -> Result<Vec<ProbeDrain>, Box<dyn std::error::Error>> {
    let exec = Drained {
        records: vec![ExecRecord {
            pid: 1,
            cgroup_id: WIRED_ID,
            ..decode_exec(&[0; EXEC_RECORD_BYTES])?
        }],
        report: drained(1)?.report,
    };
    let mkdir = Drained {
        records: if with_mkdir {
            vec![ebpf_probes::record::CgroupRecord {
                id: WIRED_ID,
                level: WIRED_LEVEL,
                path_status: ebpf_probes::record::FilenameStatus::Complete,
                path_length: u32::try_from(WIRED_SCOPE.len() + 1)?,
                path: WIRED_SCOPE.to_owned(),
            }]
        } else {
            Vec::new()
        },
        report: drained(1)?.report,
    };
    Ok(vec![
        ProbeDrain {
            name: "exec",
            drained: ProbeDrained::Exec(exec),
            own_skipped: None,
            decoy_hits: None,
            decoy_drained: None,
        },
        ProbeDrain {
            name: "cgroup",
            drained: ProbeDrained::Cgroup(mkdir),
            own_skipped: None,
            decoy_hits: None,
            decoy_drained: None,
        },
    ])
}


fn wired_run(
    stop: &AtomicBool,
    attached: &mut dyn FnMut(&[FileProbeUnavailable], bool),
    deliver: &mut dyn FnMut(Vec<ProbeDrain>),
    (unavailable, mkdir): (bool, bool),
) -> ProbeResult {
    let lost = [FileProbeUnavailable {
        probe: "cgroup",
        reason: LoadError::NotBuilt,
    }];
    attached(if unavailable { &lost } else { &[] }, false);
    wired_poll(mkdir).into_iter().for_each(&mut *deliver);
    spin_until_stop(stop);
    Ok(1)
}


fn probe_host(
    stop: &AtomicBool,
    _max_polls: u32,
    _own_tgid: u32,
    _decoys: DecoyWanted<'_>,
    attached: &mut dyn FnMut(&[FileProbeUnavailable], bool),
    deliver: &mut dyn FnMut(Vec<ProbeDrain>),
) -> ProbeResult {
    wired_run(stop, attached, deliver, (false, false))
}


fn probe_with_mkdir(
    stop: &AtomicBool,
    _max_polls: u32,
    _own_tgid: u32,
    _decoys: DecoyWanted<'_>,
    attached: &mut dyn FnMut(&[FileProbeUnavailable], bool),
    deliver: &mut dyn FnMut(Vec<ProbeDrain>),
) -> ProbeResult {
    wired_run(stop, attached, deliver, (false, true))
}


fn probe_without_the_cgroup_probe(
    stop: &AtomicBool,
    _max_polls: u32,
    _own_tgid: u32,
    _decoys: DecoyWanted<'_>,
    attached: &mut dyn FnMut(&[FileProbeUnavailable], bool),
    deliver: &mut dyn FnMut(Vec<ProbeDrain>),
) -> ProbeResult {
    wired_run(stop, attached, deliver, (true, false))
}


fn wired_lines(probe: ProbeFn, directory: &Path, tree: &crate::cgroup::Tree) -> Result<Vec<serde_json::Value>, Box<dyn std::error::Error>> {
    let base = fresh_environment(probe, directory);
    let env = ProbeEnv {
        sink: ExecSink {
            cgroup: tree.env.clone(),
            paths: crate::support::no_paths(),
            ..base.sink
        },
        ..base
    };
    let run = start(&env, 0)?;
    let spool = env.sink.spool.clone();
    wait_until(|| fs::read_to_string(&spool).is_ok_and(|text| text.contains("ostyr.exec")))?;
    run.guard.stop.store(true, Ordering::Relaxed);
    wait_until(|| run.handle.is_finished())?;
    run.handle.join().map_err(|_| "the probe thread panicked")??;
    Ok(fs::read_to_string(&spool)?
        .lines()
        .map(serde_json::from_str::<serde_json::Value>)
        .collect::<Result<Vec<_>, _>>()?)
}


fn exec_rows(lines: &[serde_json::Value]) -> Vec<&serde_json::Value> {
    lines
        .iter()
        .filter(|event| event.pointer("/event/dataset").and_then(serde_json::Value::as_str) == Some("ostyr.exec"))
        .collect()
}


#[test]
fn the_probe_thread_labels_an_exec_through_the_mkdir_stream_and_reports_a_blind_cgroup_probe() -> TestResult {
    let tree = crate::cgroup::tree_parts()?;
    let host_dir = tempdir()?;
    let host = wired_lines(probe_host, host_dir.path(), &tree)?;
    assert_eq!(exec_rows(&host).first().and_then(|line| line.pointer("/container/id")), None);
    let streamed_dir = tempdir()?;
    let streamed = wired_lines(probe_with_mkdir, streamed_dir.path(), &tree)?;
    assert_eq!(
        exec_rows(&streamed)
            .first()
            .and_then(|line| line.pointer("/container/id"))
            .and_then(serde_json::Value::as_str),
        Some(WIRED_SHOWN)
    );
    let blind_dir = tempdir()?;
    let blind = wired_lines(probe_without_the_cgroup_probe, blind_dir.path(), &tree)?;
    assert_eq!(exec_rows(&blind).first().and_then(|line| line.pointer("/container/id")), None);
    let status = blind
        .iter()
        .filter_map(|line| line.pointer(UNRESOLVED_KEY).and_then(serde_json::Value::as_u64))
        .max();
    assert_eq!(status, Some(1));
    let quiet = host
        .iter()
        .filter_map(|line| line.pointer(UNRESOLVED_KEY).and_then(serde_json::Value::as_u64))
        .max();
    assert_eq!(quiet.unwrap_or(0), 0);
    Ok(())
}


fn silent_clock() -> u64 {
    read_number("silent-clock")
}


/// Attached, then no poll until the test releases it: one poll, and again none.
fn probe_silent_until_released(
    stop: &AtomicBool,
    _max_polls: u32,
    _own_tgid: u32,
    _decoys: DecoyWanted<'_>,
    attached: &mut dyn FnMut(&[FileProbeUnavailable], bool),
    deliver: &mut dyn FnMut(Vec<ProbeDrain>),
) -> ProbeResult {
    attached(&[], true);
    hold_until_released("silent");
    deliver(poll_of(lossy(0).map_err(|_| LoadError::Parse)?));
    spin_until_stop(stop);
    Ok(1)
}


const STARTED_SECOND: u64 = 150;


const ATTACHED_SECOND: u64 = 200;


#[test]
fn a_thread_that_stops_polling_is_told_on_both_lines_until_it_polls_again() -> TestResult {
    let _log = scoped_logging();
    let sink = audit()?;
    let directory = tempdir()?;
    let base = fresh_environment(probe_silent_until_released, directory.path());
    let env = ProbeEnv {
        sink: ExecSink {
            monotonic: silent_clock,
            ..base.sink
        },
        ..base
    };
    let ticks =
        |controller: Controller, from: u64, to: u64| (from..=to).fold(controller, |current, now| tick(current, true, now, &env, sink.audit.as_ref()));
    let told = || -> TestResult {
        assert_eq!(states(&env)?.last(), Some(&state_of("stalled", Some("thread_silent"))));
        assert_eq!(exec_states(&env)?.last(), Some(&controller_row("stalled", Some("thread_silent"))));
        Ok(())
    };
    write_number("silent-clock", ATTACHED_SECOND)?;
    let started = tick(Controller::default(), true, STARTED_SECOND, &env, sink.audit.as_ref());
    wait_until(|| loaded(&started))?;
    let first_told = ATTACHED_SECOND + THREAD_SILENT_SECONDS;
    let quiet = ticks(started, ATTACHED_SECOND, first_told - 1);
    assert_eq!((states(&env)?.len(), exec_states(&env)?.len()), (0, 0));
    let silent = ticks(quiet, first_told, first_told + LAST_OF_THE_FIRST_MINUTE);
    told()?;
    assert_eq!((states(&env)?.len(), exec_states(&env)?.len()), (1, 1));
    let again = ticks(silent, first_told + SECOND_MINUTE, first_told + SECOND_MINUTE);
    told()?;
    assert_eq!((states(&env)?.len(), exec_states(&env)?.len()), (FILE_DELIVERIES, FILE_DELIVERIES));
    let back = first_told + SECOND_MINUTE + 1;
    write_number("silent-clock", back)?;
    release_hold("silent")?;
    wait_until(|| exec_states(&env).is_ok_and(|rows| rows.last() == Some(&unjudged_row(state_of("attached", None)))))?;
    let healthy = ticks(again, back, back + THREAD_SILENT_SECONDS - 1);
    assert_eq!(exec_states(&env)?.len(), FILE_DELIVERIES + 1);
    let ended = back + THREAD_SILENT_SECONDS - 1;
    let stopping = tick(healthy, false, ended, &env, sink.audit.as_ref());
    wait_until(|| finished(&stopping))?;
    tick(stopping, false, ended + THREAD_SILENT_SECONDS, &env, sink.audit.as_ref());
    assert_eq!(exec_states(&env)?.last(), Some(&controller_row("disabled", None)));
    assert_eq!(states(&env)?.last(), Some(&state_of("disabled", None)));
    Ok(())
}


#[test]
fn a_thread_waiting_for_the_spool_file_is_not_called_silent() -> TestResult {
    use agent_channel::spool::{SPOOL_LOCK_ATTEMPTS, SPOOL_LOCK_PAUSE, SPOOL_REOPEN_ROUNDS};
    let longest_append = SPOOL_LOCK_PAUSE * SPOOL_LOCK_ATTEMPTS * SPOOL_REOPEN_ROUNDS;
    assert!(Duration::from_secs(THREAD_SILENT_SECONDS) > longest_append);
    assert_eq!(THREAD_SILENT_SECONDS, STATUS_INTERVAL_SECONDS + STATUS_INTERVAL_SECONDS);
    Ok(())
}


fn counted_thread(name: &'static str, job: Job) -> io::Result<()> {
    assert_eq!(name, STATUS_THREAD);
    write_number("appends", read_number("appends") + 1)?;
    spawn_named(name, job)
}


#[test]
fn a_tick_never_waits_for_the_spool_lock_and_starts_one_append_at_a_time() -> TestResult {
    let _log = scoped_logging();
    let sink = audit()?;
    let directory = tempdir()?;
    let env = ProbeEnv {
        worker: counted_thread,
        ..fresh_environment(probe_failing, directory.path())
    };
    let held = env.sink.lock.lock();
    let (sender, receiver) = channel();
    let (worker_env, worker_sink) = (env.clone(), sink.audit);
    let worker = std::thread::spawn(move || {
        let ticked = (0..=DISABLED_TICKS).fold(Controller::default(), |controller, now| {
            tick(controller, false, now, &worker_env, worker_sink.as_ref())
        });
        sender.send(ticked).inspect_err(|_| tracing::warn!("receiver gone")).ok();
        worker_sink
    });
    let waiting = receiver.recv_timeout(Duration::from_secs(HUNG_TICK_SECONDS))?;
    let audit_again = worker.join().map_err(|_| "worker panicked")?;
    assert_eq!((read_number("appends"), waiting.status), (1, None));
    assert_eq!(exec_states(&env)?, Vec::new());
    drop(held);
    wait_until(|| exec_states(&env).is_ok_and(|rows| rows == [controller_row("disabled", None)]))?;
    assert_eq!(states(&env)?, vec![state_of("disabled", None)]);
    let later = tick_until_answered(waiting, &env, audit_again.as_ref())?;
    assert!(later.status.is_some());
    Ok(())
}


/// The settings are shared with the append alone: their count falls once its thread is through.
#[test]
fn an_append_whose_controller_is_gone_still_writes_its_lines() -> TestResult {
    let _log = scoped_logging();
    let directory = tempdir()?;
    let env = ProbeEnv {
        worker: spawn_named,
        ..fresh_environment(probe_failing, directory.path())
    };
    let before = Arc::strong_count(&env.sink.settings);
    let held = env.sink.lock.lock();
    let append = start_append(&env, FileHealth::default(), 0);
    assert!(append.is_some());
    drop(append);
    drop(held);
    wait_until(|| Arc::strong_count(&env.sink.settings) == before)?;
    assert_eq!(exec_states(&env)?.len(), 1);
    Ok(())
}


/// Ticks in one same second until the append in flight has answered.
fn tick_until_answered(controller: Controller, env: &ProbeEnv, audit: &SharedAuditFn) -> Result<Controller, Box<dyn std::error::Error>> {
    let mut held = controller;
    wait_until(|| {
        held = tick(std::mem::take(&mut held), false, 0, env, audit);
        held.append.is_none()
    })?;
    Ok(held)
}


fn refuse_worker(_name: &'static str, _job: Job) -> io::Result<()> {
    Err(io::Error::other("no threads"))
}


fn lose_job(_name: &'static str, job: Job) -> io::Result<()> {
    drop(job);
    Ok(())
}


#[test]
fn a_refused_or_lost_append_leaves_both_lines_due() -> TestResult {
    let _log = scoped_logging();
    let sink = audit()?;
    [refuse_worker as agent_channel::types::SpawnFn, lose_job]
        .into_iter()
        .try_for_each(|worker| -> TestResult {
            let directory = tempdir()?;
            let env = fresh_environment(probe_failing, directory.path());
            let broken = ProbeEnv { worker, ..env.clone() };
            let refused = tick(Controller::default(), false, 0, &broken, sink.audit.as_ref());
            assert!(refused.status.is_none() && refused.append.is_none());
            assert_eq!(exec_states(&env)?, Vec::new());
            tick(refused, false, 0, &env, sink.audit.as_ref());
            assert_eq!(exec_states(&env)?, vec![controller_row("disabled", None)]);
            Ok(())
        })
}
