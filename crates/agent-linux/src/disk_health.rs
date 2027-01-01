//! Tells the platform when a disk says that it is failing or worn: one round of `smartctl` a day, the first ten minutes after the start.

use crate::blocking::{on_thread, DISK_HEALTH_SITE, DISK_HEALTH_THREAD};
use crate::error::SourceError;
use crate::exec_events::{now_text, with_host};
use crate::model::{DiskHealth, DiskHealthEnv, DiskHealthMemory, DisksNotRead};
use crate::raid::RAID_DATASET;
use crate::spool::append_within;
use crate::types::{DiskHealths, SharedDisks, SharedSource};
use agent_channel::types::{ClockFn, PauseFn};
use core_audit::ecs::ECS_VERSION;
use hardware_health::assess::{assess, NVME_WEAR_CAUSE};
use hardware_health::limits::{DEFAULT_DEADLINE_SECONDS, DEFAULT_ROUND_DEADLINE_SECONDS};
use hardware_health::model::{FailureClass, Health, RunReport, SmartReport, SmartSettings};
use hardware_health::smart_run::{scan_and_report_with, system_clock};
use serde_json::json;
use std::io;
use std::sync::Arc;
use std::time::Duration;


/// The clock and the setting are read this often.
pub const DISK_POLL_SECONDS: u64 = 60;


/// An agent that restarts in a loop reads no disk.
pub const DISK_FIRST_SECONDS: u64 = 600;


/// A disk at rest is woken once a day at most.
pub const DISK_ROUND_SECONDS: u64 = 86_400;


/// The bounds of a round: 30 s a disk, ten minutes in all.
pub const DISK_BOUNDS: SmartSettings = SmartSettings {
    deadline_seconds: DEFAULT_DEADLINE_SECONDS,
    round_deadline_seconds: DEFAULT_ROUND_DEADLINE_SECONDS,
};


/// What a disk says of itself; an NVMe disk whose only fault is its age is worn, it is not failing.
pub fn health_of(report: &SmartReport) -> DiskHealth {
    match assess(report) {
        Health::Failing => DiskHealth::Failing,
        Health::PredictiveFailure(causes) if causes.iter().all(|cause| cause == NVME_WEAR_CAUSE) => DiskHealth::Worn,
        Health::PredictiveFailure(_) => DiskHealth::Failing,
        Health::Degraded(_) => DiskHealth::Worn,
        Health::Healthy => DiskHealth::Healthy,
        Health::BlindSpot(_) => DiskHealth::Unread,
    }
}


/// The state of each name: every disk behind some controllers has the same one, and the worst wins.
pub fn healths_of(report: &RunReport) -> DiskHealths {
    let read = report.reports.iter().map(|(name, found)| (name, health_of(found)));
    let failed = report.failed.iter().map(|(name, _)| (name, DiskHealth::Unread));
    read.chain(failed).fold(DiskHealths::new(), |mut healths, (name, health)| {
        let worst = healths.get(name).copied().unwrap_or(health).max(health);
        healths.insert(name.clone(), worst);
        healths
    })
}


/// Whether one disk at least gave an answer that can be judged.
pub fn is_any_read(report: &RunReport) -> bool {
    report.reports.iter().any(|(_, found)| health_of(found) != DiskHealth::Unread)
}


/// Why no disk of the machine was read, if none was.
pub fn not_read_of(report: &RunReport) -> Option<DisksNotRead> {
    match report.scan_failed {
        Some(FailureClass::ProgramRefused) => Some(DisksNotRead::Program),
        Some(FailureClass::TooManyDevices) => Some(DisksNotRead::TooMany),
        Some(_) => Some(DisksNotRead::Scan),
        None => (!is_any_read(report)).then_some(DisksNotRead::NoAnswer),
    }
}


/// Whether the state of a disk must be told: a change, each look at a failing disk, and at the first look what is no good news.
pub fn is_health_due(known: Option<DiskHealth>, health: DiskHealth, any_read: bool) -> bool {
    match (known, health) {
        (_, DiskHealth::Failing) | (None, DiskHealth::Worn) => true,
        (None, DiskHealth::Unread) => any_read,
        (None, DiskHealth::Healthy) => false,
        (Some(before), now) => before != now,
    }
}


/// The word of a state, the `event.action` of its line.
pub fn health_action(health: DiskHealth) -> &'static str {
    match health {
        DiskHealth::Healthy => "disk_healthy",
        DiskHealth::Unread => "disk_unread",
        DiskHealth::Worn => "disk_worn",
        DiskHealth::Failing => "disk_failing",
    }
}


pub fn health_message(name: &str, health: DiskHealth) -> String {
    match health {
        DiskHealth::Healthy => format!("disk {name} is healthy"),
        DiskHealth::Unread => format!("disk {name} cannot be read"),
        DiskHealth::Worn => format!("disk {name} shows wear or past errors"),
        DiskHealth::Failing => format!("disk {name} is failing"),
    }
}


pub const NOT_READ_ACTION: &str = "disks_not_read";


pub fn not_read_message(reason: DisksNotRead) -> &'static str {
    match reason {
        DisksNotRead::Program => "the disks of this machine are not read: smartctl is not installed or not trusted",
        DisksNotRead::Scan => "the disks of this machine are not read: smartctl did not list them",
        DisksNotRead::TooMany => "the disks of this machine are not read: there are more than 64",
        DisksNotRead::NoAnswer => "the disks of this machine are not read: none gave its health",
    }
}


/// A line about the disks: fixed text and a checked device name, never a text that a disk chose.
pub fn disk_line(action: &str, message: &str, timestamp: &str, host: Option<&str>) -> String {
    let event = json!({
        "@timestamp": timestamp,
        "ecs": {"version": ECS_VERSION},
        "event": {"kind": "event", "category": ["host"], "type": ["info"], "dataset": RAID_DATASET, "action": action},
        "message": message,
    });
    with_host(event, host).to_string()
}


/// Queues one line; false when the spool has no room, and the line is due again at the next look.
pub fn queue_disk_line(env: &DiskHealthEnv, action: &str, text: &str, max_spool_bytes: u64) -> io::Result<bool> {
    let line = disk_line(action, text, &now_text(), env.host.as_deref());
    let queued = append_within(&env.lock, &env.spool, &env.sending, max_spool_bytes, &[line])?;
    tracing::warn!(action, text, queued, "health of the disks");
    Ok(queued)
}


/// The state remembered of a disk after a look: the new one once its line is queued, or when there is nothing to tell.
pub fn tell_health(
    env: &DiskHealthEnv,
    name: &str,
    known: Option<DiskHealth>,
    (health, any_read): (DiskHealth, bool),
    max_spool_bytes: u64,
) -> io::Result<Option<DiskHealth>> {
    if is_health_due(known, health, any_read) {
        let queued = queue_disk_line(env, health_action(health), &health_message(name, health), max_spool_bytes)?;
        Ok(if queued { Some(health) } else { known })
    } else {
        Ok(known.or((health != DiskHealth::Unread).then_some(health)))
    }
}


/// One round: every disk read, then a line for each that must be told; a list that failed forgets nothing.
pub fn look_at_disks(env: &DiskHealthEnv, before: DiskHealthMemory, max_spool_bytes: u64) -> io::Result<DiskHealthMemory> {
    let report = scan_and_report_with(&DISK_BOUNDS, &env.program, env.runner, system_clock);
    let (read, refused, unread) = (report.reports.len(), report.refused_devices, report.failed.len());
    tracing::info!(read, refused, unread, "round of the disks ended");
    let any_read = is_any_read(&report);
    let told = healths_of(&report)
        .into_iter()
        .map(|(name, health)| {
            let known = before.disks.get(&name).copied();
            tell_health(env, &name, known, (health, any_read), max_spool_bytes).map(|after| after.map(|kept| (name, kept)))
        })
        .filter_map(Result::transpose)
        .collect::<io::Result<_>>()?;
    let not_read = match not_read_of(&report).filter(|_| !before.not_read_told) {
        Some(reason) => queue_disk_line(env, NOT_READ_ACTION, not_read_message(reason), max_spool_bytes)?,
        None => before.not_read_told,
    };
    Ok(DiskHealthMemory {
        disks: if report.scan_failed.is_some() { before.disks } else { told },
        not_read_told: not_read,
        thread_refused: false,
    })
}


/// One round on its own thread; a refused thread is a round without a look, told once in the journal.
pub async fn round_of_disks(env: &Arc<DiskHealthEnv>, before: DiskHealthMemory, max_spool_bytes: u64) -> io::Result<DiskHealthMemory> {
    let (shared, kept) = (Arc::clone(env), before.clone());
    let looked = on_thread(env.spawn, DISK_HEALTH_SITE, DISK_HEALTH_THREAD, move || {
        look_at_disks(&shared, kept, max_spool_bytes)
    })
    .await;
    match looked {
        Ok(after) => after.inspect_err(|error| tracing::error!(%error, "health of the disks not spooled, the agent stops")),
        Err(error) => {
            if !before.thread_refused {
                tracing::warn!(%error, "round of the disks not run, the next one is in a day");
            }
            Ok(DiskHealthMemory {
                thread_refused: true,
                ..before
            })
        }
    }
}


/// Polls `max_polls` times and reads the disks once a day while the setting is on. A failing spool write ends the agent.
pub async fn run_disk_health(
    settings: &SharedDisks,
    source: &SharedSource,
    env: &Arc<DiskHealthEnv>,
    max_polls: u64,
    pause: &PauseFn,
    monotonic: &ClockFn,
) -> Result<(), SourceError> {
    let mut memory = DiskHealthMemory::default();
    let mut due_at = monotonic().saturating_add(DISK_FIRST_SECONDS);
    for _ in 0..max_polls {
        let now = monotonic();
        if settings.load().enabled && now >= due_at {
            due_at = now.saturating_add(DISK_ROUND_SECONDS);
            memory = round_of_disks(env, memory, source.load().max_spool_bytes).await?;
        }
        pause(Duration::from_secs(DISK_POLL_SECONDS)).await;
    }
    Ok(())
}
