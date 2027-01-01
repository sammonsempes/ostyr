use crate::detect::{check_saved_states, checkpoint_if_dirty, detection_sink, new_detector, save_all, tell_held_losses};
use crate::error::DetectionError;
use crate::events_lost::{tell_lost_events, LOSS_TIMING};
use crate::heartbeat::{boundary, real_now, Beating, Pulse};
use crate::model::{
    AlertStore, CommitPolicy, Detector, LossTiming, RetroParts, RuleSource, SinkKind, INGEST_REQUEST_ID, MAX_ALERTS_PER_BATCH, MAX_COMMIT_ATTEMPTS,
    MAX_ROTATED_FILES, MAX_STORED_ALERTS, MAX_TENANTS, MODULE, PG_REQUEST_ID, RETRO_REQUEST_ID, RULES_REQUEST_ID,
};
use crate::pg::{open_pg_store, system_micros};
use crate::reload_signals::{
    early_reloads, reload_slot, start_reloads, stop_reloads, RELOAD_SPAWN, STREAM_INGEST, STREAM_PG, STREAM_RETRO, STREAM_RULES,
};
use crate::retro_start::{finish_retro, real_adapters, start_retro};
use crate::settings::{
    check_heartbeat_setting, check_rule_pack, fixed_paths, heartbeat_others, load_detection_file, open_ingest, open_pg_engine, open_retro_engine,
    open_rules_engine, rule_source,
};
use crate::state_dir::open_state_dir;
use crate::store::open_alert_store;
use crate::types::{AlertSinkFn, ClockFn, SharedStopFn, SleepFn, SpawnFn};
use agent_channel::app::{alerting_audit, debounce, reload_context, shared_log_audit};
use core_audit::log::open_file_log;
use core_audit::tenant::AUDIT_TENANT;
use core_config::heartbeat::{beat, remove_stale, round_start, VerdictState};
use core_config::reload::ReloadEngine;
use core_config::reload::ReloadEngine as Engine;
use core_config::types::WatchGuard;
use core_config::watch::{stop_watcher, watch_directory, watch_files};
use siem_ingest::batcher::{new_batcher, real_sleep, system_clock};
use siem_ingest::heartbeat::recording_fetch;
use siem_ingest::model::{LoopReport, Pipeline, Wiring};
use siem_ingest::nats::nats_wiring;
use siem_ingest::pipeline::{new_pipeline, run_loop};
use siem_ingest::settings::IngestSettings;
use siem_ingest::types::{SharedRecord, StopFn};
use std::cell::Cell;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicUsize;
use std::sync::{Arc, Mutex};


/// The batcher over the detection sink; the clock and the sleep are function pointers so tests can stand in for them.
pub fn detection_pipeline(
    settings: Arc<ReloadEngine<IngestSettings>>,
    detector: Arc<Detector>,
    wiring: Wiring,
    (clock, sleep): (ClockFn, SleepFn),
) -> Pipeline {
    new_pipeline(new_batcher(settings, detection_sink(detector), Box::new(clock), Box::new(sleep)), wiring)
}


/// Runs the bus loop until `stop`, saving the windows after every cycle that committed a batch (so after its acknowledgement) and once at the end.
pub fn run_detection(pipeline: &mut Pipeline, detector: Arc<Detector>, stop: Box<StopFn>) -> Result<LoopReport, DetectionError> {
    let beating = Beating {
        path: None,
        now: Box::new(real_now),
        touch: beat,
        record: Arc::new(Mutex::new(round_start())),
        retro_ended: None,
        unopened: Arc::clone(&detector.unopened),
    };
    run_detection_beating(pipeline, detector, stop, beating)
}


/// `run_detection` that also touches the heartbeat file at a cycle boundary once a period has passed: a cycle stuck in a commit never reaches it. The boundary and the end of the loop tell the losses held back and the events lost, the end once the windows are saved.
pub fn run_detection_beating(
    pipeline: &mut Pipeline,
    detector: Arc<Detector>,
    stop: Box<StopFn>,
    beating: Beating,
) -> Result<LoopReport, DetectionError> {
    let saver = Arc::clone(&detector);
    let beats = Cell::new((Pulse::default(), VerdictState::default()));
    let checkpointing = move || {
        checkpoint_if_dirty(&saver);
        tell_held_losses(&saver, false);
        tell_lost_events(&saver, false);
        let (pulse, verdicts) = beats.get();
        beats.set(boundary(pulse, verdicts, &beating));
        stop()
    };
    let summary = run_loop(pipeline, &checkpointing);
    tell_held_losses(&detector, true);
    let saved = save_all(&detector);
    tell_lost_events(&detector, true);
    saved?;
    Ok(summary)
}


/// What an engine over the rule source watches: the service file, and for the rules engine the mapping, rule files and exceptions file; a pack is watched as a directory, so a new file name is seen.
pub fn watch_source<Config: Send + Sync + 'static>(
    engine: &Arc<Engine<Config>>,
    (source, service, exceptions): (&RuleSource, &Path, Option<&Path>),
    with_rule_files: bool,
) -> Result<Vec<WatchGuard>, DetectionError> {
    let extra: Vec<PathBuf> = exceptions.filter(|_| with_rule_files).map(Path::to_path_buf).into_iter().collect();
    match source {
        RuleSource::Files { mapping_file, rule_files } => {
            let watched: Vec<PathBuf> = rule_files
                .iter()
                .filter(|_| with_rule_files)
                .cloned()
                .chain(extra)
                .chain([mapping_file.clone(), service.to_path_buf()])
                .collect();
            Ok(vec![watch_files(Arc::clone(engine), &watched, debounce())?])
        }
        RuleSource::Pack(dir) => {
            let watched: Vec<PathBuf> = std::iter::once(service.to_path_buf()).chain(extra).collect();
            Ok(vec![
                watch_files(Arc::clone(engine), &watched, debounce())?,
                watch_directory(Arc::clone(engine), dir, debounce(), Arc::new(AtomicUsize::new(0)))?,
            ])
        }
    }
}


/// The whole service: SIGHUP first, engines, wiring, the loop; then the retro thread, each watcher and each reload thread are stopped explicitly.
pub fn run_service(path: &Path, stop: Box<SharedStopFn>, commit: AlertSinkFn) -> Result<LoopReport, DetectionError> {
    run_service_with(path, stop, commit, RELOAD_SPAWN, LOSS_TIMING)
}


/// `run_service` over an injected reload spawn and the times of the alert of lost events: a refused spawn is a named start error and nothing stays registered.
pub fn run_service_with(
    path: &Path,
    stop: Box<SharedStopFn>,
    commit: AlertSinkFn,
    spawn: SpawnFn,
    timing: LossTiming,
) -> Result<LoopReport, DetectionError> {
    let early = early_reloads()?;
    let file = load_detection_file(path)?;
    check_rule_pack(&file, path, cfg!(unix))?;
    let source = rule_source(&file)?;
    check_heartbeat_setting(&file, path)?;
    file.heartbeat_file
        .iter()
        .try_for_each(|heartbeat| remove_stale(heartbeat, &heartbeat_others(&file)).map_err(DetectionError::from))?;
    let log = Arc::new(open_file_log(&file.audit_file)?);
    let ingest = Arc::new(open_ingest(
        path.to_path_buf(),
        fixed_paths(&file),
        alerting_audit(shared_log_audit(&log)),
        reload_context(path, MODULE, AUDIT_TENANT, INGEST_REQUEST_ID),
    )?);
    let rules = Arc::new(open_rules_engine(
        path.to_path_buf(),
        fixed_paths(&file),
        alerting_audit(shared_log_audit(&log)),
        reload_context(path, MODULE, AUDIT_TENANT, RULES_REQUEST_ID),
    )?);
    let state_dir = open_state_dir(&file.checkpoint_dir)?;
    let pg_engine = match file.sink {
        SinkKind::File => None,
        SinkKind::Postgres => Some(Arc::new(open_pg_engine(
            path.to_path_buf(),
            fixed_paths(&file),
            alerting_audit(shared_log_audit(&log)),
            reload_context(path, MODULE, AUDIT_TENANT, PG_REQUEST_ID),
        )?)),
    };
    let retro_opened = file
        .retro
        .as_ref()
        .map(|_| {
            open_retro_engine(
                path.to_path_buf(),
                fixed_paths(&file),
                alerting_audit(shared_log_audit(&log)),
                reload_context(path, MODULE, AUDIT_TENANT, RETRO_REQUEST_ID),
            )
            .map(Arc::new)
        })
        .transpose();
    let retro_engine = retro_opened?;
    let store = Arc::new(match &pg_engine {
        None => open_alert_store(&file.alerts_file, MAX_STORED_ALERTS, MAX_ROTATED_FILES)?,
        Some(engine) => AlertStore::Postgres(open_pg_store(Arc::clone(engine), system_micros)?),
    });
    let record: SharedRecord = Arc::new(Mutex::new(round_start()));
    let nats = nats_wiring(Arc::clone(&ingest))?;
    let wiring = Wiring {
        fetch: recording_fetch(nats.fetch, Arc::clone(&record)),
        ..nats
    };
    let shared_stop: Arc<SharedStopFn> = Arc::from(stop);
    let policy = CommitPolicy {
        ingest: Arc::clone(&ingest),
        progress: Arc::clone(&wiring.progress),
        stop: Arc::clone(&shared_stop),
        sleep: real_sleep,
        max_attempts: MAX_COMMIT_ATTEMPTS,
        record: Some(Arc::clone(&record)),
    };
    let detector = Arc::new(new_detector(
        Arc::clone(&rules),
        store,
        commit,
        (MAX_ALERTS_PER_BATCH, MAX_TENANTS),
        file.checkpoint_dir.clone(),
        policy,
        (Arc::clone(&wiring.pulls), timing),
    ));
    check_saved_states(&detector);
    let ingest_watch = watch_files(Arc::clone(&ingest), &[path.to_path_buf()], debounce())?;
    let rules_watch = watch_source(&rules, (&source, path, file.exceptions_file.as_deref()), true)?;
    let pg_watch = pg_engine
        .as_ref()
        .map(|engine| watch_files(Arc::clone(engine), &[path.to_path_buf()], debounce()))
        .transpose();
    let pg_watch_kept = pg_watch?;
    let retro_watch = retro_engine
        .as_ref()
        .map(|engine| watch_source(engine, (&source, path, None), false))
        .transpose();
    let retro_watch_kept = retro_watch?;
    let reload_start = start_reloads(
        [
            (STREAM_INGEST, reload_slot(early.ingest, Some(&ingest))),
            (STREAM_RULES, reload_slot(early.rules, Some(&rules))),
            (STREAM_PG, reload_slot(early.pg, pg_engine.as_ref())),
            (STREAM_RETRO, reload_slot(early.retro, retro_engine.as_ref())),
        ],
        spawn,
    );
    let (reload_guards, refusal) = match reload_start {
        Ok(guards) => (guards, None),
        Err(refused) => (Vec::new(), Some(refused)),
    };
    let retro_parts = file
        .retro
        .as_ref()
        .zip(retro_engine)
        .zip(pg_engine)
        .map(|((section, config), pg)| RetroParts {
            config,
            rules: Arc::clone(&rules),
            pg,
            tenants: section.tenants.clone(),
            state_dir,
        });
    let started = match refusal {
        Some(refused) => Err(DetectionError::from(refused)),
        None => start_retro(retro_parts, Arc::clone(&shared_stop), real_adapters()),
    };
    let outcome = started.and_then(|retro_handle| {
        let mut pipeline = detection_pipeline(ingest, Arc::clone(&detector), wiring, (system_clock, real_sleep));
        let beating = Beating {
            path: file.heartbeat_file.clone(),
            now: Box::new(real_now),
            touch: beat,
            record: Arc::clone(&record),
            retro_ended: retro_handle.as_ref().map(|handle| Arc::clone(&handle.ended)),
            unopened: Arc::clone(&detector.unopened),
        };
        let loop_outcome = run_detection_beating(&mut pipeline, detector, Box::new(move || (*shared_stop)()), beating);
        finish_retro(retro_handle);
        loop_outcome
    });
    stop_watcher(ingest_watch);
    rules_watch.into_iter().for_each(stop_watcher);
    pg_watch_kept
        .into_iter()
        .chain(retro_watch_kept.into_iter().flatten())
        .for_each(stop_watcher);
    stop_reloads(reload_guards);
    outcome
}
