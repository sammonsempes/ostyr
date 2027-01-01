use crate::cgroup::CgroupInput;
use crate::error::SourceError;
use crate::exec_events::status_timestamp;
use crate::exec_events::{
    add_report, cgroup_drain, deliver_or_stop_with, exec_drain, exec_entry, status_due, Delivery, ExecHealth, ExecSink, Losses, ThreadDelivery,
};
use crate::file_canary::{canary_drain, publish_transition, CanaryEnv, CanaryPoll, CanaryState, StateChange};
use crate::file_decoy::{book_drain, owe, owed_texts, refresh, DecoyBook, DecoyEnv, DecoyOwed, DecoySource};
use crate::file_document::DocumentWindows;
use crate::file_events::{
    add_own_kernel, decoy_drain, decoy_lost_line, deliver_decoy_ring, deliver_file_or_stop, empty_file_drain, file_hits, file_own_skipped,
    kernel_own_tgid, state_name, stop_with_error, take_file_drain, write_health_status, DecoyLosses, DecoyRingOutcome, FileDelivery, FileHealth,
    FileLosses, FileState,
};
use crate::file_group::FileGroups;
use crate::file_program::{note_starts, StartTable};
use crate::spool::append_within;
use crate::types::{DecoyWanted, ProbeFn, ProbeJob, ProbeResult, SharedExecProbe, SpawnFn};
use agent_channel::types::{PauseFn, SpawnFn as WorkerFn};
use core_audit::model::{Actor, ActorKind, NewEntry, Outcome};
use core_config::types::SharedAuditFn;
use ebpf_probes::drain::{DrainReport, KernelDropped, ProbeDrain};
use ebpf_probes::error::{load_error_name, FileProbeUnavailable, LoadError};
use ebpf_probes::shape::{RecordKind, CGROUP_PROBE, FILE_PROBE, PROBE_TABLE};
use ebpf_probes::types::DecoyKey;
use std::collections::BTreeMap;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender, TryRecvError};
use std::sync::{Arc, OnceLock};
use std::thread::JoinHandle;
use std::time::Duration;
use time::OffsetDateTime;


pub const EXEC_PROBE_LOAD_DEADLINE_SECONDS: u64 = 30;


pub const EXEC_PROBE_RETRY_SECONDS: u64 = 60;


pub const EXEC_PROBE_TICK_SECONDS: u64 = 1;


pub const EXEC_PROBE_JOIN_POLLS: u32 = 50;


pub const EXEC_PROBE_JOIN_POLL_MILLIS: u64 = 100;


pub const EXEC_PROBE_MAX_POLLS: u32 = u32::MAX;


pub const EXEC_PROBE_MAX_TICKS: u64 = 1 << 40;


pub const AUDIT_MODULE: &str = "agent_linux_exec_probe";


pub const ACTION_LOAD: &str = "exec_probe.load";


pub const ACTION_UNLOAD: &str = "exec_probe.unload";


pub const ACTION_FILE_LOAD: &str = "file_probe.load";


pub const ACTION_FILE_UNLOAD: &str = "file_probe.unload";


pub const AUDIT_TARGET: &str = "sched_process_exec";


pub const RESULT_LOADED: &str = "loaded";


pub const RESULT_ATTACHED: &str = "attached";


pub const RESULT_FAILED: &str = "failed";


pub const RESULT_PANICKED: &str = "panicked";


pub const RESULT_TIMED_OUT: &str = "timed_out";


pub const RESULT_UNLOADED: &str = "unloaded";


pub const RESULT_ABANDONED: &str = "abandoned";


pub const RESULT_UNLOAD_UNKNOWN: &str = "unload_unknown";


pub const CAUSE_PANIC: &str = "Panic";


pub const CAUSE_SPAWN: &str = "Spawn";


pub const CAUSE_DEADLINE: &str = "LoadDeadline";


/// Enabled again before the next start is allowed: no probe runs and none has failed.
pub const CAUSE_WAITING: &str = "waiting_retry";


/// An attached probe thread that gave no sign of life for `THREAD_SILENT_SECONDS`.
pub const CAUSE_SILENT: &str = "thread_silent";


/// The seconds without a poll after which an attached probe thread is told as stuck: above the longest wait of one append for the lock of the spool file.
pub const THREAD_SILENT_SECONDS: u64 = 120;


/// The thread that appends the controller's status lines.
pub const STATUS_THREAD: &str = "probe-status";


pub const ACTION_CGROUP_LOAD: &str = "cgroup_probe.load";


pub const ACTION_CGROUP_UNLOAD: &str = "cgroup_probe.unload";


pub const ACTION_FILE_STATE: &str = "file_probe.state";


pub const ACTION_EXEC_STATE: &str = "exec_probe.state";


pub const THREAD_NAME: &str = "exec-probe";


/// Sets the stop flag of its probe thread when dropped, so an agent that ends or a controller that is dropped never leaves a probe loaded.
#[derive(Debug)]
pub struct ProbeGuard {
    pub stop: Arc<AtomicBool>,
}


impl Drop for ProbeGuard {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}


/// What the probe thread saw at the attach: the optional probes that did not load or attach, and whether file creation by a read-only open goes unseen.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Attached {
    pub unavailable: Vec<FileProbeUnavailable>,
    pub create_unseen: bool,
}


/// The one probe thread in flight and what the controller knows of it.
#[derive(Debug)]
pub struct ProbeRun {
    pub handle: JoinHandle<ProbeResult>,
    pub guard: ProbeGuard,
    pub loaded: Arc<AtomicBool>,
    pub attached: Arc<OnceLock<Attached>>,
    pub file_reported: bool,
    pub records: Arc<AtomicUsize>,
    pub failures: Receiver<io::Error>,
    pub states: Receiver<StateChange>,
    pub alive: Arc<AtomicU64>,
    pub started: u64,
    pub loaded_reported: bool,
    pub timeout_reported: bool,
}


/// The controller's status append in flight: its answer, the health it tells and the second it was started.
#[derive(Debug)]
pub struct StatusAppend {
    pub answer: Receiver<io::Result<bool>>,
    pub health: FileHealth,
    pub at: u64,
}


/// What the controller remembers between two ticks: the thread in flight, the monotonic second of the last start, the last audited cause.
#[derive(Debug, Default)]
pub struct Controller {
    pub run: Option<ProbeRun>,
    pub last_start: Option<u64>,
    pub last_cause: Option<String>,
    pub last_reason: Option<&'static str>,
    pub status: Option<(FileHealth, u64)>,
    pub append: Option<StatusAppend>,
    pub file_causes: BTreeMap<String, String>,
    pub spool_error: Option<io::Error>,
}


/// The tenant of the audit records and the injected steps: the probe, its thread start, and the thread start of a status append.
#[derive(Clone, Debug)]
pub struct ProbeEnv {
    pub tenant: String,
    pub probe: ProbeFn,
    pub spawn: SpawnFn,
    pub worker: WorkerFn,
    pub sink: ExecSink,
    pub canary: CanaryEnv,
    pub decoys: DecoyEnv,
}


/// What one file drain of the probe thread needs besides its state.
#[derive(Debug)]
pub struct FileStep<'a> {
    pub env: &'a ProbeEnv,
    pub stop: &'a AtomicBool,
    pub failures: &'a Sender<io::Error>,
    pub states: &'a Sender<StateChange>,
}


/// The probe of an agent built without the `ebpf` feature: a named failure, never a crash.
pub fn not_built(
    _stop: &AtomicBool,
    _max_polls: u32,
    _own_tgid: u32,
    _decoys: DecoyWanted<'_>,
    _attached: &mut dyn FnMut(&[FileProbeUnavailable], bool),
    _deliver: &mut dyn FnMut(Vec<ProbeDrain>),
) -> ProbeResult {
    Err(LoadError::NotBuilt)
}


#[cfg(feature = "ebpf")]
pub const PRODUCTION_PROBE: ProbeFn = ebpf_probes::loader::run_exec_probe;


#[cfg(not(feature = "ebpf"))]
pub const PRODUCTION_PROBE: ProbeFn = not_built;


pub fn spawn_thread(job: ProbeJob) -> io::Result<JoinHandle<ProbeResult>> {
    std::thread::Builder::new().name(THREAD_NAME.to_owned()).spawn(job)
}


/// One audit record: `result` and `reason` are fixed words (a `LoadError` variant name, never an errno or a path), the `records` count rides in the justification of an unload; the shared audit function keeps only the declared keys `result` and `reason`.
pub fn probe_entry(tenant: &str, action: &str, result: &str, cause: Option<&str>, records: Option<usize>) -> NewEntry {
    named_entry(tenant, AUDIT_TARGET, action, result, cause, records)
}


/// An audit record about one probe, the target being its name; the `request_id` carries the target so two probes never share one.
pub fn named_entry(tenant: &str, target: &str, action: &str, result: &str, cause: Option<&str>, records: Option<usize>) -> NewEntry {
    NewEntry {
        timestamp: OffsetDateTime::now_utc(),
        actor: Actor {
            kind: ActorKind::System,
            id: AUDIT_MODULE.to_owned(),
        },
        tenant: tenant.to_owned(),
        module: AUDIT_MODULE.to_owned(),
        action: action.to_owned(),
        target: target.to_owned(),
        outcome: if matches!(result, RESULT_LOADED | RESULT_UNLOADED | RESULT_ATTACHED) {
            Outcome::Success
        } else {
            Outcome::Failure
        },
        request_id: if target == AUDIT_TARGET {
            format!("exec-probe-{result}")
        } else {
            format!("file-probe-{target}-{result}")
        },
        justification: records.map(|count| format!("records={count}")),
        parameters: [("result", Some(result.to_owned())), ("reason", cause.map(str::to_owned))]
            .into_iter()
            .filter_map(|(key, text)| text.map(|present| (key.to_owned(), present)))
            .collect(),
    }
}


/// Appends one record; a failing audit is logged and never stops the controller.
pub fn record(audit: &SharedAuditFn, entry: NewEntry) {
    audit(entry).inspect_err(|error| tracing::error!(%error, "exec probe audit failed")).ok();
}


/// Starts the probe thread: it loads, then drains until its stop flag is set; the first delivery marks the probe loaded and every delivery adds its records.
pub fn start(env: &ProbeEnv, now: u64) -> io::Result<ProbeRun> {
    let stop = Arc::new(AtomicBool::new(false));
    let loaded = Arc::new(AtomicBool::new(false));
    let records = Arc::new(AtomicUsize::new(0));
    let (failure_sender, failures) = channel();
    let (state_sender, states) = channel();
    let attached = Arc::new(OnceLock::new());
    let (job_stop, job_loaded, attached_loaded, job_records) = (Arc::clone(&stop), Arc::clone(&loaded), Arc::clone(&loaded), Arc::clone(&records));
    let job_attached = Arc::clone(&attached);
    let alive = Arc::new(AtomicU64::new(now));
    let job_alive = Arc::clone(&alive);
    let (probe, sink, job_env) = (env.probe, env.sink.clone(), env.clone());
    let own_tgid = kernel_own_tgid(&sink.own);
    let job: ProbeJob = Box::new(move || {
        let mut thread_state = ThreadDelivery {
            sink: sink.clone(),
            state: Delivery::default(),
            file_state: FileDelivery::default(),
            canary: CanaryState::default(),
            decoy: DecoyBook::default(),
            decoy_owed: DecoyOwed::default(),
            groups: FileGroups::default(),
            documents: DocumentWindows::default(),
            starts: StartTable::default(),
        };
        let mut source = DecoySource::default();
        probe(
            &job_stop,
            EXEC_PROBE_MAX_POLLS,
            own_tgid,
            &mut || {
                let (next, wanted) = refresh(std::mem::take(&mut source), &job_env.decoys, (sink.monotonic)());
                source = next;
                wanted
            },
            &mut |unavailable, create_unseen| {
                let seen = Attached {
                    unavailable: unavailable.to_vec(),
                    create_unseen,
                };
                job_alive.store((sink.monotonic)(), Ordering::Relaxed);
                job_attached.get_or_init(|| seen);
                attached_loaded.store(true, Ordering::Relaxed);
            },
            &mut |mut drains| {
                job_alive.store((sink.monotonic)(), Ordering::Relaxed);
                thread_state.file_state = add_own_kernel(std::mem::take(&mut thread_state.file_state), file_own_skipped(&drains));
                let step = FileStep {
                    env: &job_env,
                    stop: &job_stop,
                    failures: &failure_sender,
                    states: &state_sender,
                };
                job_attached.get().iter().for_each(|report| {
                    file_step(&step, &mut thread_state, report, &mut drains);
                    thread_state.state.health = exec_health(report, thread_state.canary.exec_health);
                });
                let mkdir = cgroup_drain(&drains).cloned();
                let probe_attached = job_attached
                    .get()
                    .is_some_and(|report| unavailable_probe(report, CGROUP_PROBE.name).is_none());
                let drained = exec_drain(drains);
                job_loaded.store(true, Ordering::Relaxed);
                job_records.fetch_add(drained.records.len(), Ordering::Relaxed);
                let input = CgroupInput {
                    report: mkdir.as_ref().map(|found| &found.report),
                    records: mkdir.as_ref().map_or(&[], |found| found.records.as_slice()),
                    attached: probe_attached,
                };
                thread_state.state = deliver_or_stop_with(
                    &sink,
                    std::mem::take(&mut thread_state.state),
                    (&drained, &input),
                    &job_stop,
                    &failure_sender,
                );
            },
        )
    });
    let handle = (env.spawn)(job)?;
    Ok(ProbeRun {
        handle,
        guard: ProbeGuard { stop },
        loaded,
        attached,
        file_reported: false,
        records,
        failures,
        states,
        alive,
        started: now,
        loaded_reported: false,
        timeout_reported: false,
    })
}


/// One file drain of the probe thread: the canary round reads the exec and file drains, takes its own open out of the file one and gives the verdicts that become the status, a changed verdict goes to the controller.
pub fn file_step(step: &FileStep, thread: &mut ThreadDelivery, report: &Attached, drains: &mut [ProbeDrain]) {
    let drained = take_file_drain(drains).unwrap_or_else(empty_file_drain);
    let now = (step.env.sink.monotonic)();
    let held = std::mem::take(&mut thread.canary);
    let poll = CanaryPoll {
        file: drained,
        file_available: unavailable_probe(report, FILE_PROBE.name).is_none(),
        exec: exec_entry(drains),
    };
    let (judged, others, seen) = canary_drain(held, &step.env.canary, &step.env.sink.own, now, poll);
    let published = publish_transition(judged, step.states);
    let index = step.env.decoys.index.load();
    exec_entry(drains).iter().for_each(|exec| note_starts(&mut thread.starts, &exec.records));
    let ring = decoy_ring_step(step, drains, &thread.starts, now);
    let (book, lost) = book_drain(std::mem::take(&mut thread.decoy), file_hits(drains), &ring.delivered, now);
    thread.decoy = book;
    let owed = owe(std::mem::take(&mut thread.decoy_owed), &lost, &index);
    thread.decoy_owed = deliver_decoy_losses(step, owed, &index, now);
    let prior = std::mem::take(&mut thread.file_state);
    let counts = &step.env.decoys.counts;
    let decoy = DecoyLosses {
        set_changed: prior.losses.decoy.set_changed.saturating_add(counts.changed.swap(0, Ordering::Relaxed)),
        refused: prior.losses.decoy.refused.saturating_add(counts.refused.swap(0, Ordering::Relaxed)),
        duplicates: prior.losses.decoy.duplicates.saturating_add(counts.duplicates.swap(0, Ordering::Relaxed)),
        kept: prior.losses.decoy.kept.saturating_add(counts.kept.swap(0, Ordering::Relaxed)),
        skipped_lines: prior
            .losses
            .decoy
            .skipped_lines
            .saturating_add(counts.skipped_lines.swap(0, Ordering::Relaxed)),
        lost: lost
            .iter()
            .fold(prior.losses.decoy.lost, |total, (_, count)| total.saturating_add(*count)),
        ring_dropped: prior.losses.decoy.ring_dropped,
    };
    let ring_report = decoy_drain(drains).map(|found| found.report);
    let ring_losses = ring_report.map_or(prior.losses.base.clone(), |ring_counts| {
        add_report(
            prior.losses.base.clone(),
            &DrainReport {
                kernel_dropped: KernelDropped::Counted(0),
                ..ring_counts
            },
        )
    });
    let delivery = FileDelivery {
        health: published.health.unwrap_or_else(|| file_health(report)),
        losses: FileLosses {
            base: Losses {
                spool_full: ring_losses.spool_full.saturating_add(ring.spool_full),
                bad_time: ring_losses.bad_time.saturating_add(ring.batch.bad_time),
                ..ring_losses
            },
            oversized: prior.losses.oversized.saturating_add(ring.batch.oversized),
            pid_namespace: prior.losses.pid_namespace.saturating_add(ring.batch.pid_namespace),
            canary: prior.losses.canary.saturating_add(seen),
            decoy: DecoyLosses {
                ring_dropped: decoy.ring_dropped.saturating_add(ring.ring_dropped),
                ..decoy
            },
            grouped: prior.losses.grouped,
            groups_full: prior.losses.groups_full,
            watched_spool_full: prior.losses.watched_spool_full,
        },
        own_agent: prior.own_agent.saturating_add(ring.batch.own_agent),
        ..prior
    };
    thread.canary = published;
    thread.file_state = deliver_file_or_stop(
        &step.env.sink,
        delivery,
        &mut thread.groups,
        &mut thread.documents,
        &others,
        step.stop,
        step.failures,
    );
}


/// Writes the decoy ring of this poll before anything of the file ring; a failing write stops the probe like every file write and nothing counts as delivered.
pub fn decoy_ring_step(step: &FileStep, drains: &[ProbeDrain], starts: &StartTable, now: u64) -> DecoyRingOutcome {
    decoy_drain(drains).map_or_else(DecoyRingOutcome::default, |drained| {
        deliver_decoy_ring(&step.env.sink, drained, starts, now).unwrap_or_else(|error| {
            tracing::error!(%error, "decoy ring spool write failed, the probe stops");
            stop_with_error(step.stop, step.failures, error);
            DecoyRingOutcome::default()
        })
    })
}


/// One spool line per decoy whose opens the kernel counted and no record answers; what no accepted write told comes back for the next poll, and a failing write stops the probe as a file write does.
pub fn deliver_decoy_losses(step: &FileStep, owed: DecoyOwed, index: &[(usize, DecoyKey)], now: u64) -> DecoyOwed {
    let sink = &step.env.sink;
    let texts = owed_texts(&owed, index);
    let lines: Vec<String> = status_timestamp((sink.offset)(), now)
        .iter()
        .flat_map(|stamp| texts.iter().map(|text| decoy_lost_line(text, stamp, sink.host.as_deref())))
        .collect();
    let bound = sink.settings.load().max_spool_bytes;
    let told = !lines.is_empty()
        && append_within(&sink.lock, &sink.spool, &sink.sending, bound, &lines).unwrap_or_else(|error| {
            tracing::error!(%error, "decoy loss line not written, the probe stops");
            stop_with_error(step.stop, step.failures, error);
            false
        });
    if told {
        DecoyOwed::default()
    } else {
        owed
    }
}


/// The entry of one optional probe in the unavailable list, found by its own name.
pub fn unavailable_probe<'report>(attached: &'report Attached, name: &str) -> Option<&'report FileProbeUnavailable> {
    attached.unavailable.iter().find(|entry| entry.probe == name)
}


/// The health of one optional probe: `unavailable` with its own reason, else the given state.
pub fn probe_health(attached: &Attached, name: &str, available: FileState) -> FileHealth {
    unavailable_probe(attached, name).map_or(
        FileHealth {
            state: available,
            reason: None,
        },
        |entry| FileHealth {
            state: FileState::Unavailable,
            reason: Some(load_error_name(&entry.reason)),
        },
    )
}


/// What the probe thread says of the file probe once the attach report exists: its own unavailable reason, else `unconfirmed`.
pub fn file_health(attached: &Attached) -> FileHealth {
    probe_health(attached, FILE_PROBE.name, FileState::Unconfirmed)
}


/// What the probe thread says on its exec status line: the verdict of the last round (`unconfirmed` before the first), the cgroup probe under its own name.
pub fn exec_health(attached: &Attached, judged: Option<FileHealth>) -> ExecHealth {
    ExecHealth {
        probe: judged.unwrap_or(FileHealth {
            state: FileState::Unconfirmed,
            reason: None,
        }),
        cgroup: Some(probe_health(attached, CGROUP_PROBE.name, FileState::Attached)),
    }
}


/// Whether the attached thread of a run gave no sign of life for `THREAD_SILENT_SECONDS`.
pub fn is_silent(run: &ProbeRun, now: u64) -> bool {
    run.attached.get().is_some() && now.saturating_sub(run.alive.load(Ordering::Relaxed)) >= THREAD_SILENT_SECONDS
}


/// What the controller says: a thread that is stuck, else nothing while the current run is attached or inside the load window, else why no probe runs.
pub fn controller_health(controller: &Controller, enabled: bool, now: u64) -> Option<FileHealth> {
    let silent = controller.run.as_ref().is_some_and(|run| is_silent(run, now));
    let attached = controller.run.as_ref().is_some_and(|run| run.attached.get().is_some());
    let timed_out = controller.run.as_ref().is_some_and(|run| run.timeout_reported);
    let loading = controller.run.is_some();
    let not_built = load_error_name(&LoadError::NotBuilt);
    let failed = |reason: &'static str| FileHealth {
        state: if reason == not_built {
            FileState::NotBuilt
        } else {
            FileState::Unavailable
        },
        reason: Some(reason),
    };
    if silent {
        Some(FileHealth {
            state: FileState::Stalled,
            reason: Some(CAUSE_SILENT),
        })
    } else if attached {
        None
    } else if !enabled {
        Some(FileHealth {
            state: FileState::Disabled,
            reason: None,
        })
    } else if timed_out {
        Some(failed(CAUSE_DEADLINE))
    } else if loading {
        None
    } else {
        Some(failed(controller.last_reason.unwrap_or(CAUSE_WAITING)))
    }
}


/// Whether the controller's status write went through: a failing spool is logged and the line stays pending.
pub fn status_written(result: io::Result<bool>) -> bool {
    match result {
        Ok(done) => done,
        Err(error) => {
            tracing::warn!(%error, "probe status not written");
            false
        }
    }
}


/// The answer of the append in flight, when it is there: a written line is remembered with its second, a refused or lost one stays due.
pub fn collect_append(controller: Controller) -> Controller {
    match controller.append {
        None => controller,
        Some(append) => match append.answer.try_recv() {
            Err(TryRecvError::Empty) => Controller {
                append: Some(append),
                ..controller
            },
            received => {
                let result = received.unwrap_or_else(|_| Err(io::Error::other("the status append was lost")));
                let written = status_written(result).then_some((append.health, append.at));
                Controller {
                    append: None,
                    status: written.or(controller.status),
                    ..controller
                }
            }
        },
    }
}


/// Starts the append of both status lines on its own thread, because the locks of the spool can be held for long and a tick never waits; none, logged, when the thread is refused.
pub fn start_append(env: &ProbeEnv, health: FileHealth, now: u64) -> Option<StatusAppend> {
    let (sender, answer) = channel();
    let sink = env.sink.clone();
    let job = Box::new(move || {
        let result = write_health_status(&sink, &health, now);
        sender.send(result).inspect_err(|_| tracing::warn!("the controller is gone")).ok();
    });
    status_written((env.worker)(STATUS_THREAD, job).map(|()| true)).then_some(StatusAppend { answer, health, at: now })
}


/// The controller's status lines of a tick, both probes: started on a change of health and every `STATUS_INTERVAL_SECONDS`, one append at a time, due again when the spool refuses them.
pub fn report_health(controller: Controller, enabled: bool, now: u64, env: &ProbeEnv) -> Controller {
    let collected = collect_append(controller);
    let current = controller_health(&collected, enabled, now);
    let status = collected.status.filter(|_| current.is_some());
    let (last, at) = status.unzip();
    let due = current.filter(|health| status_due(health, last.as_ref(), at, now));
    let append = collected.append.or_else(|| due.and_then(|health| start_append(env, health, now)));
    collect_append(Controller { append, status, ..collected })
}


/// The names of the optional probes of the production table.
pub fn file_probe_names() -> Vec<&'static str> {
    PROBE_TABLE
        .iter()
        .filter(|spec| matches!(spec.kind, RecordKind::File | RecordKind::Cgroup))
        .map(|spec| spec.name)
        .collect()
}


/// The audit action of an optional probe's load: the cgroup probe has its own.
pub fn load_action(name: &str) -> &'static str {
    if name == CGROUP_PROBE.name {
        ACTION_CGROUP_LOAD
    } else {
        ACTION_FILE_LOAD
    }
}


/// The audit action of an optional probe's unload.
pub fn unload_action(name: &str) -> &'static str {
    if name == CGROUP_PROBE.name {
        ACTION_CGROUP_UNLOAD
    } else {
        ACTION_FILE_UNLOAD
    }
}


/// One `file_probe.load` record per optional probe from the attach report: `failed` with the fixed variant name for each probe in the unavailable list (once per distinct cause, through `file_causes`), `loaded` for the others.
pub fn audit_file_loads(controller: Controller, attached: &Attached, env: &ProbeEnv, audit: &SharedAuditFn) -> Controller {
    file_probe_names().into_iter().fold(controller, |current, name| {
        let mut causes = current.file_causes;
        match unavailable_probe(attached, name) {
            Some(entry) => {
                let reason = load_error_name(&entry.reason);
                let key = format!("{RESULT_FAILED}:{reason}");
                if causes.get(name) != Some(&key) {
                    tracing::warn!(probe = name, reason, "file probe is not running");
                    record(
                        audit,
                        named_entry(&env.tenant, name, load_action(name), RESULT_FAILED, Some(reason), None),
                    );
                }
                causes.insert(name.to_owned(), key);
            }
            None => {
                record(audit, named_entry(&env.tenant, name, load_action(name), RESULT_LOADED, None, None));
                causes.remove(name);
            }
        }
        Controller {
            file_causes: causes,
            ..current
        }
    })
}


/// The end of a probe thread seen from its file probes: the `loaded` records still owed first, then one `file_probe.unload` with `result` for every probe that loaded.
pub fn settle_file(
    controller: Controller,
    attached: Option<&Attached>,
    reported: bool,
    env: &ProbeEnv,
    audit: &SharedAuditFn,
    result: &str,
) -> Controller {
    match attached {
        Some(report) => {
            let current = if reported {
                controller
            } else {
                audit_file_loads(controller, report, env, audit)
            };
            file_probe_names()
                .into_iter()
                .filter(|name| !report.unavailable.iter().any(|entry| entry.probe == *name))
                .for_each(|name| record(audit, named_entry(&env.tenant, name, unload_action(name), result, None, None)));
            current
        }
        None => controller,
    }
}


/// A failed, panicked or timed out probe: one audit record per distinct cause, however many retries repeat it.
pub fn failure(controller: Controller, env: &ProbeEnv, audit: &SharedAuditFn, result: &str, cause: &'static str) -> Controller {
    let key = format!("{result}:{cause}");
    if controller.last_cause.as_deref() != Some(key.as_str()) {
        tracing::warn!(result, cause, "exec probe is not running");
        record(audit, probe_entry(&env.tenant, ACTION_LOAD, result, Some(cause), None));
    }
    Controller {
        last_cause: Some(key),
        last_reason: Some(cause),
        ..controller
    }
}


/// A probe that ended cleanly: one `unload` closes a `loaded` record (written first when the tick never saw the load), and a load stopped before its first poll is one `abandoned` record, so the pairs balance.
pub fn settle_ended(tenant: &str, audit: &SharedAuditFn, was_loaded: bool, load_reported: bool, records: usize) {
    if !was_loaded {
        record(audit, probe_entry(tenant, ACTION_LOAD, RESULT_ABANDONED, None, None));
    } else {
        if !load_reported {
            record(audit, probe_entry(tenant, ACTION_LOAD, RESULT_LOADED, None, None));
        }
        record(audit, probe_entry(tenant, ACTION_UNLOAD, RESULT_UNLOADED, None, Some(records)));
    }
}


/// A probe still running when the agent ends: `abandoned` when it never attached, else the `loaded` record when missing and one `unload_unknown` (the thread's unload is not seen).
pub fn settle_unjoined(tenant: &str, audit: &SharedAuditFn, was_loaded: bool, load_reported: bool, records: usize) {
    if !was_loaded {
        record(audit, probe_entry(tenant, ACTION_LOAD, RESULT_ABANDONED, None, None));
    } else {
        if !load_reported {
            record(audit, probe_entry(tenant, ACTION_LOAD, RESULT_LOADED, None, None));
        }
        record(audit, probe_entry(tenant, ACTION_UNLOAD, RESULT_UNLOAD_UNKNOWN, None, Some(records)));
    }
}


/// Joins a finished thread (it is finished, so the join never waits): the one place a panic becomes `panicked`, and the last read of its failure channel, so an error sent just before the thread ended is never lost.
pub fn finish(earlier: Controller, run: ProbeRun, env: &ProbeEnv, audit: &SharedAuditFn) -> Controller {
    let records = run.records.load(Ordering::Relaxed);
    audit_states(&run, env, audit);
    let late_error = run.failures.try_iter().next();
    let controller = Controller {
        spool_error: earlier.spool_error.or(late_error),
        ..earlier
    };
    let (attached, file_reported) = (run.attached.get().cloned(), run.file_reported);
    match run.handle.join() {
        Ok(Ok(_polls)) => {
            settle_ended(&env.tenant, audit, run.loaded.load(Ordering::Relaxed), run.loaded_reported, records);
            let settled = settle_file(controller, attached.as_ref(), file_reported, env, audit, RESULT_UNLOADED);
            Controller {
                last_cause: None,
                last_reason: None,
                ..settled
            }
        }
        Ok(Err(error)) => {
            let settled = settle_file(controller, attached.as_ref(), file_reported, env, audit, RESULT_UNLOAD_UNKNOWN);
            failure(settled, env, audit, RESULT_FAILED, load_error_name(&error))
        }
        Err(_payload) => {
            let settled = settle_file(controller, attached.as_ref(), file_reported, env, audit, RESULT_UNLOAD_UNKNOWN);
            failure(settled, env, audit, RESULT_PANICKED, CAUSE_PANIC)
        }
    }
}


/// The audit record of one verdict change, under the name of its probe.
pub fn state_entry(tenant: &str, change: &StateChange) -> NewEntry {
    let (result, reason) = (state_name(change.health.state), change.health.reason);
    if change.probe == FILE_PROBE.name {
        named_entry(tenant, FILE_PROBE.name, ACTION_FILE_STATE, result, reason, None)
    } else {
        probe_entry(tenant, ACTION_EXEC_STATE, result, reason, None)
    }
}


/// One `file_probe.state` or `exec_probe.state` record per verdict change the probe thread reported since the last read.
pub fn audit_states(run: &ProbeRun, env: &ProbeEnv, audit: &SharedAuditFn) {
    run.states.try_iter().for_each(|change| record(audit, state_entry(&env.tenant, &change)));
}


/// A thread still running: audit its load once, audit once a load past the deadline, and pass a disable on through its stop flag.
pub fn observe(controller: Controller, run: ProbeRun, enabled: bool, now: u64, env: &ProbeEnv, audit: &SharedAuditFn) -> Controller {
    audit_states(&run, env, audit);
    let is_loaded = run.loaded.load(Ordering::Relaxed);
    let announce = is_loaded && !run.loaded_reported;
    let late = !is_loaded && !run.timeout_reported && now.saturating_sub(run.started) > EXEC_PROBE_LOAD_DEADLINE_SECONDS;
    if !enabled {
        run.guard.stop.store(true, Ordering::Relaxed);
    }
    let file_owed = run.attached.get().filter(|_| !run.file_reported).cloned();
    let (loaded_reported, timeout_reported, last_cause) = match (announce, late) {
        (true, _) => {
            record(audit, probe_entry(&env.tenant, ACTION_LOAD, RESULT_LOADED, None, None));
            (true, run.timeout_reported, None)
        }
        (false, true) => {
            record(audit, probe_entry(&env.tenant, ACTION_LOAD, RESULT_TIMED_OUT, Some(CAUSE_DEADLINE), None));
            (run.loaded_reported, true, Some(format!("{RESULT_TIMED_OUT}:{CAUSE_DEADLINE}")))
        }
        (false, false) => (run.loaded_reported, run.timeout_reported, controller.last_cause),
    };
    let file_reported = run.file_reported || file_owed.is_some();
    let last_reason = if announce { None } else { controller.last_reason };
    let observed = Controller {
        last_reason,
        run: Some(ProbeRun {
            loaded_reported,
            timeout_reported,
            file_reported,
            ..run
        }),
        last_cause,
        ..controller
    };
    match file_owed {
        Some(seen) => audit_file_loads(observed, &seen, env, audit),
        None => observed,
    }
}


/// Starts a probe when enabled, none is in flight and the last start is at least `EXEC_PROBE_RETRY_SECONDS` back, whatever the setting did meanwhile.
pub fn start_if_due(controller: Controller, enabled: bool, now: u64, env: &ProbeEnv, audit: &SharedAuditFn) -> Controller {
    let spaced = controller
        .last_start
        .is_none_or(|last| now.saturating_sub(last) >= EXEC_PROBE_RETRY_SECONDS);
    let due = enabled && controller.run.is_none() && spaced;
    if due {
        match start(env, now) {
            Ok(run) => Controller {
                run: Some(run),
                last_start: Some(now),
                ..controller
            },
            Err(_refused) => failure(
                Controller {
                    last_start: Some(now),
                    ..controller
                },
                env,
                audit,
                RESULT_FAILED,
                CAUSE_SPAWN,
            ),
        }
    } else {
        controller
    }
}


/// One controller tick on the monotonic second `now`, from one snapshot of the setting.
pub fn tick(controller: Controller, enabled: bool, now: u64, env: &ProbeEnv, audit: &SharedAuditFn) -> Controller {
    let spool_error = controller.run.as_ref().and_then(|run| run.failures.try_iter().next());
    let settled = match controller.run {
        Some(run) if run.handle.is_finished() => finish(Controller { run: None, ..controller }, run, env, audit),
        Some(run) => observe(Controller { run: None, ..controller }, run, enabled, now, env, audit),
        None => controller,
    };
    let remembered = Controller {
        last_cause: settled.last_cause.filter(|_| enabled),
        last_reason: settled.last_reason.filter(|_| enabled),
        file_causes: settled.file_causes.into_iter().filter(|_| enabled).collect(),
        spool_error: spool_error.or(settled.spool_error),
        ..settled
    };
    let next = if remembered.spool_error.is_some() {
        remembered
    } else {
        start_if_due(remembered, enabled, now, env, audit)
    };
    report_health(next, enabled, now, env)
}


/// Runs `max_ticks` ticks one `EXEC_PROBE_TICK_SECONDS` apart on the caller's controller, reading the setting snapshot once per tick; the reload only stores the setting, this loop applies it. A failing spool write of the probe thread ends the loop with that error. The controller stays with the caller, so a dropped loop leaves it for `stop_exec_controller`.
pub async fn run_exec_controller(
    controller: &mut Controller,
    shared: &SharedExecProbe,
    env: &ProbeEnv,
    audit: &SharedAuditFn,
    max_ticks: u64,
    pause: &PauseFn,
    monotonic: &(dyn Fn() -> u64 + Sync),
) -> io::Result<()> {
    let mut ticks = 0;
    while controller.spool_error.is_none() && ticks < max_ticks.min(EXEC_PROBE_MAX_TICKS) {
        let enabled = shared.load().enabled;
        *controller = tick(std::mem::take(controller), enabled, monotonic(), env, audit);
        pause(Duration::from_secs(EXEC_PROBE_TICK_SECONDS)).await;
        ticks += 1;
    }
    controller.spool_error.take().map_or(Ok(()), Err)
}


/// The one stop path of every agent end (a normal end, a producer's error, SIGTERM): sets the probe's stop flag, joins it under the `EXEC_PROBE_JOIN_POLLS` deadline so its unload is audited, and returns a spool error the join found.
pub async fn stop_exec_controller(controller: Controller, env: &ProbeEnv, audit: &SharedAuditFn, pause: &PauseFn) -> io::Result<()> {
    let mut ended = join_ended(controller, env, audit, pause).await;
    ended.spool_error.take().map_or(Ok(()), Err)
}


/// The probe thread of an ended controller, stopped and joined under a deadline of `EXEC_PROBE_JOIN_POLLS` pauses so its unload is audited: `finish` when it ended, else `settle_unjoined`.
pub async fn join_ended(controller: Controller, env: &ProbeEnv, audit: &SharedAuditFn, pause: &PauseFn) -> Controller {
    if let Some(run) = controller.run.as_ref() {
        run.guard.stop.store(true, Ordering::Relaxed);
    }
    let mut polls = 0;
    while controller.run.as_ref().is_some_and(|run| !run.handle.is_finished()) && polls < EXEC_PROBE_JOIN_POLLS {
        pause(Duration::from_millis(EXEC_PROBE_JOIN_POLL_MILLIS)).await;
        polls += 1;
    }
    match controller.run {
        Some(run) if run.handle.is_finished() => finish(Controller { run: None, ..controller }, run, env, audit),
        Some(run) => {
            audit_states(&run, env, audit);
            let late_error = run.failures.try_iter().next();
            settle_unjoined(
                &env.tenant,
                audit,
                run.loaded.load(Ordering::Relaxed),
                run.loaded_reported,
                run.records.load(Ordering::Relaxed),
            );
            let settled = settle_file(
                Controller { run: None, ..controller },
                run.attached.get(),
                run.file_reported,
                env,
                audit,
                RESULT_UNLOAD_UNKNOWN,
            );
            Controller {
                spool_error: settled.spool_error.or(late_error),
                ..settled
            }
        }
        None => controller,
    }
}


/// The agent's view of the controller's end: a failing spool write of the probe thread is logged and ends the agent, a normal end is fine.
pub fn end_on_spool_error(ended: io::Result<()>) -> Result<(), SourceError> {
    ended
        .inspect_err(|error| tracing::error!(%error, "exec probe spool failed, the agent stops"))
        .map_err(SourceError::from)
}
