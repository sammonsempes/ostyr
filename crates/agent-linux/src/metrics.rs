use crate::blocking::{on_thread, METRICS_SITE, METRICS_THREAD};
use crate::disks::{disks_wrong, points_to_measure, silent_disks, tell_disks};
use crate::error::SourceError;
use crate::hostmetrics::{cpu_busy_ratio, read_identity, read_interfaces, read_sample, stat_mounts};
use crate::model::{DiskNotes, HostIdentity, HostSample, MetricsEnv, MetricsMemory, MetricsSettings, MetricsTotals, MountStat, SourceSettings};
use crate::spool::append_within;
use crate::types::{SharedMetrics, SharedSource};
use crate::updates::{present, OUTCOME_OK, OUTCOME_SPOOL_FULL, SKIP_EVENT_TOO_LONG};
use agent_channel::types::{ClockFn, PauseFn};
use serde_json::{json, Map, Value};
use std::time::Duration;


pub const DATASET_HOST_METRICS: &str = "ostyr.host_metrics";


pub const IDENTITY_REFRESH_SECONDS: u64 = 3_600;


/// The outcome of a round whose thread could not run: nothing spooled, counted nowhere, the next round retries.
pub const OUTCOME_WORKER_UNAVAILABLE: &str = "worker_unavailable";


/// The CPU busy ratio, only between two samples of the same known boot; `None` on the first round, after a boot change and when the boot id is unknown.
pub fn busy_ratio(memory: &MetricsMemory, sample: &HostSample) -> Option<f64> {
    let same_boot = memory.boot_id.is_some() && memory.boot_id == sample.boot_id;
    let (previous, current) = memory.cpu.zip(sample.cpu)?;
    same_boot.then(|| cpu_busy_ratio(&previous, &current)).flatten()
}


/// One value per mount, each with its `mountpoint`; absent when no mount answered.
pub fn per_mount(mounts: &[MountStat], value: fn(&MountStat) -> u64) -> Option<Value> {
    (!mounts.is_empty()).then(|| {
        Value::Array(
            mounts
                .iter()
                .map(|mount| json!({"mountpoint": mount.mount, "value": value(mount)}))
                .collect(),
        )
    })
}


/// The ECS line of one sample: values that could not be read are absent keys, the mount survey counts always travel with it.
pub fn metrics_line(sample: &HostSample, identity: &HostIdentity, ratio: Option<f64>) -> String {
    let load = sample.load.as_ref();
    let values: Map<String, Value> = present(vec![
        ("system.cpu.utilization", ratio.map(|value| json!(value))),
        ("system.memory.limit", sample.mem_total_bytes.map(|value| json!(value))),
        ("system.memory.available", sample.mem_available_bytes.map(|value| json!(value))),
        ("system.paging.limit", sample.swap_total_bytes.map(|value| json!(value))),
        ("system.paging.free", sample.swap_free_bytes.map(|value| json!(value))),
        ("system.cpu.load_average.1m", load.map(|found| json!(found.one))),
        ("system.cpu.load_average.5m", load.map(|found| json!(found.five))),
        ("system.cpu.load_average.15m", load.map(|found| json!(found.fifteen))),
        ("system.oom_kills", sample.oom_kill.map(|value| json!(value))),
        ("system.uptime", sample.uptime_seconds.map(|value| json!(value))),
        ("system.filesystem.limit", per_mount(&sample.survey.mounts, |mount| mount.total_bytes)),
        ("system.filesystem.free", per_mount(&sample.survey.mounts, |mount| mount.available_bytes)),
        ("system.network.interfaces_up", sample.network.up.map(|value| json!(value))),
        ("system.network.interfaces_down", sample.network.down.map(|value| json!(value))),
        ("system.network.receive_bytes", sample.network.receive_bytes.map(|value| json!(value))),
        ("system.network.transmit_bytes", sample.network.transmit_bytes.map(|value| json!(value))),
    ]);
    let os = present(vec![
        ("type", Some(json!("linux"))),
        ("platform", identity.os_id.as_ref().map(|found| json!(found))),
        ("name", identity.os_name.as_ref().map(|found| json!(found))),
        ("version", identity.os_version.as_ref().map(|found| json!(found))),
    ]);
    let host = present(vec![
        ("boot_id", sample.boot_id.as_ref().map(|boot| json!(boot))),
        ("name", identity.name.as_ref().map(|found| json!(found))),
        ("hostname", identity.name.as_ref().map(|found| json!(found))),
        ("os", Some(Value::Object(os))),
    ]);
    json!({
        "event": {"kind": "metric", "category": ["host"], "type": ["info"], "dataset": DATASET_HOST_METRICS},
        "host": host,
        "metrics": values,
        "metrics_omitted": sample.survey.omitted,
        "metrics_failed": sample.survey.failed,
    })
    .to_string()
}


/// The identity to report at monotonic second `now`: read at start, then again at most once per `IDENTITY_REFRESH_SECONDS`.
pub fn current_identity(env: &MetricsEnv, memory: &MetricsMemory, now: u64) -> (HostIdentity, Option<u64>) {
    let due = memory
        .identity_read_at
        .is_none_or(|read_at| now.saturating_sub(read_at) >= IDENTITY_REFRESH_SECONDS);
    if due {
        (read_identity(&env.root, env.read), Some(now))
    } else {
        (memory.identity.clone(), memory.identity_read_at)
    }
}


/// One round on a blocking thread at monotonic second `now`: read the sample, append its line within the spool bound; the outcome name and what the next round remembers.
pub fn metrics_round(
    env: &MetricsEnv,
    settings: &MetricsSettings,
    source: &SourceSettings,
    memory: &MetricsMemory,
    now: u64,
) -> Result<(&'static str, MetricsMemory), SourceError> {
    let (list, notes) = points_to_measure(env, settings, &memory.disks);
    let survey = stat_mounts(&list.points, &list.places, env.stat);
    let disks = DiskNotes {
        silent: silent_disks(&list, &survey, memory.disks.silent),
        ..notes
    };
    let network = read_interfaces(&env.root, env.read, env.exists, env.list);
    let sample = HostSample {
        network,
        ..read_sample(&env.root, env.read, &survey)
    };
    let (identity, identity_read_at) = current_identity(env, memory, now);
    let told = memory.told_disks.clone();
    let told_disks = if settings.all_disks {
        tell_disks(env, &identity, &disks_wrong(&disks), told, source.max_spool_bytes, now)?
    } else {
        told
    };
    let line = metrics_line(&sample, &identity, busy_ratio(memory, &sample));
    let next = MetricsMemory {
        boot_id: sample.boot_id,
        cpu: sample.cpu,
        identity,
        identity_read_at,
        disks,
        told_disks,
    };
    let outcome = if line.len() > env.line_limit {
        SKIP_EVENT_TOO_LONG
    } else if append_within(&env.lock, &env.spool, &env.sending, source.max_spool_bytes, &[line])? {
        OUTCOME_OK
    } else {
        OUTCOME_SPOOL_FULL
    };
    Ok((outcome, next))
}


/// The totals after one more round of this outcome.
pub fn counted(totals: MetricsTotals, outcome: &str) -> MetricsTotals {
    MetricsTotals {
        published: totals.published + u64::from(outcome == OUTCOME_OK),
        spool_full: totals.spool_full + u64::from(outcome == OUTCOME_SPOOL_FULL),
        too_long: totals.too_long + u64::from(outcome == SKIP_EVENT_TOO_LONG),
    }
}


/// Runs `max_runs` rounds, the first at start, each next one `interval_seconds` after the start of the previous; a refused line is counted and logged and the round still pauses, a failing spool write ends the agent.
pub async fn run_metrics(
    metrics: &SharedMetrics,
    source: &SharedSource,
    env: &MetricsEnv,
    max_runs: u64,
    pause: &PauseFn,
    monotonic: &ClockFn,
) -> Result<MetricsTotals, SourceError> {
    let mut totals = MetricsTotals::default();
    let mut memory = MetricsMemory::default();
    for _ in 0..max_runs {
        let (settings, source_settings) = (metrics.load_full(), source.load_full());
        let started = monotonic();
        let (owned, previous) = (env.clone(), memory.clone());
        let (snapshot, bound) = (settings.clone(), source_settings.clone());
        let round = on_thread(env.spawn, METRICS_SITE, METRICS_THREAD, move || {
            metrics_round(&owned, &snapshot, &bound, &previous, started)
        })
        .await
        .inspect_err(|error| tracing::warn!(%error, "host metrics round could not run, nothing spooled"));
        let (outcome, next) = match round {
            Ok(done) => done.inspect_err(|error| tracing::error!(%error, "host metrics not spooled, the agent stops"))?,
            Err(_) => (OUTCOME_WORKER_UNAVAILABLE, memory),
        };
        if outcome != OUTCOME_OK && outcome != OUTCOME_WORKER_UNAVAILABLE {
            tracing::warn!(outcome, "host metrics line not spooled");
        }
        memory = next;
        totals = counted(totals, outcome);
        pause(Duration::from_secs(
            settings.interval_seconds.saturating_sub(monotonic().saturating_sub(started)),
        ))
        .await;
    }
    Ok(totals)
}
