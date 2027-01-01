use crate::error::FileFault;
use crate::stack_model::{
    Cause, Container, ContainerState, DiskView, EventsView, FileView, Health, Judged, Parsed, Problem, Reading, RestartPolicy, ServiceRecord,
    StackSettings, StackView,
};
use crate::types::StackRecords;
use std::collections::BTreeMap;


/// Docker's state could not be read; the parentheses keep the five reserved names outside the service grammar.
pub const DOCKER_NAME: &str = "(docker)";


/// NATS may have stopped storing events since its disk was full.
pub const EVENTS_NAME: &str = "(events)";


/// The file of the end dates, or a part of it, cannot be used.
pub const ENDS_NAME: &str = "(ends)";


pub const LINES_NAME: &str = "(lines)";


pub const SETTINGS_NAME: &str = "(settings)";


/// A long-running service serves while it runs and is not failing its check; a one-shot serves while it runs or once it ended well.
pub fn serving(container: &Container) -> bool {
    match container.policy {
        RestartPolicy::Always | RestartPolicy::UnlessStopped => {
            container.state == ContainerState::Running && matches!(container.health, Health::Healthy | Health::Absent)
        }
        RestartPolicy::No | RestartPolicy::OnFailure => {
            container.state == ContainerState::Running || (container.state == ContainerState::Exited && container.exit_code == 0)
        }
    }
}


/// A restart loop reads `restarting` or `running`; an exited container starts again only by hand.
pub fn is_stopped(container: &Container) -> bool {
    matches!(container.state, ContainerState::Created | ContainerState::Exited | ContainerState::Dead)
}


pub fn is_recorded(record: &ServiceRecord, container: &Container) -> bool {
    record.container.as_ref() == Some(&container.id)
}


/// One that serves, else the recorded one if it is still listed, else the first line.
pub fn pick<'line>(lines: &[&'line Container], record: &ServiceRecord) -> Option<&'line Container> {
    lines
        .iter()
        .find(|container| serving(container))
        .or_else(|| lines.iter().find(|container| is_recorded(record, container)))
        .or_else(|| lines.first())
        .copied()
}


/// The record with the container and the count read now; the clocks start again only when the recorded container is on no line.
pub fn take_container(record: &ServiceRecord, lines: &[&Container], container: &Container) -> ServiceRecord {
    let listed = lines.iter().any(|line| is_recorded(record, line));
    let clocks = if listed {
        record.clone()
    } else {
        ServiceRecord {
            reported_at: record.reported_at,
            settled: record.settled,
            ..ServiceRecord::default()
        }
    };
    ServiceRecord {
        container: Some(container.id.clone()),
        restarts: container.restarts,
        ..clocks
    }
}


pub fn read_service(name: &str, lines: &[&Container], record: &ServiceRecord) -> Reading {
    match pick(lines, record) {
        Some(container) => Reading {
            name: name.to_string(),
            record: take_container(record, lines, container),
            bad: !serving(container) || (is_recorded(record, container) && container.restarts > record.restarts),
            unhealthy: container.state == ContainerState::Running && container.health == Health::Unhealthy,
            cause: if is_stopped(container) { Cause::Stopped } else { Cause::NotSteady },
        },
        None => Reading {
            name: name.to_string(),
            record: record.clone(),
            bad: true,
            unhealthy: false,
            cause: Cause::NoContainer,
        },
    }
}


pub fn recorded(records: &StackRecords, name: &str) -> ServiceRecord {
    records.get(name).map_or_else(ServiceRecord::default, Clone::clone)
}


/// The services of the lines and the expected ones, less the ignored ones.
pub fn read_services(records: &StackRecords, parsed: &Parsed, settings: &StackSettings) -> Vec<Reading> {
    let mut services: BTreeMap<&str, Vec<&Container>> = settings.expected.iter().map(|name| (name.as_str(), Vec::new())).collect();
    parsed
        .containers
        .iter()
        .for_each(|container| services.entry(container.service.as_str()).or_default().push(container));
    services
        .iter()
        .filter(|(name, _)| !settings.ignored.iter().any(|ignored| ignored == *name))
        .map(|(name, lines)| read_service(name, lines, &recorded(records, name)))
        .collect()
}


pub fn read_reserved(records: &StackRecords, name: &str, bad: bool, unhealthy: bool, cause: Cause) -> Reading {
    Reading {
        name: name.to_string(),
        record: recorded(records, name),
        bad,
        unhealthy,
        cause,
    }
}


/// The recorded and shown name of a watched disk or file: in parentheses, so it never meets a service.
pub fn file_record(name: &str) -> String {
    format!("({name})")
}


/// Never `unhealthy`: a file is told by the not-serving time, whatever its fault.
pub fn read_file_view(records: &StackRecords, file: &FileView) -> Reading {
    let cause = if file.fault == Some(FileFault::Old) {
        Cause::FileOld
    } else {
        Cause::FileUnread
    };
    read_reserved(records, &file_record(&file.name), file.fault.is_some(), false, cause)
}


/// Under its limit a disk is `unhealthy`, so it is told by the shorter time; one that cannot be read is told by the not-serving time.
pub fn read_disk_view(records: &StackRecords, disk: &DiskView) -> Reading {
    let (bad, unhealthy, cause) = match disk.free {
        Ok(free) => (free < disk.min_free_bytes, free < disk.min_free_bytes, Cause::DiskLow),
        Err(_) => (true, false, Cause::DiskUnread),
    };
    read_reserved(records, &file_record(&disk.name), bad, unhealthy, cause)
}


/// `unhealthy` until NATS was restarted, so it is told by the shorter time.
pub fn read_events_view(records: &StackRecords, events: EventsView) -> Reading {
    let bad = events != EventsView::Stored;
    let cause = if events == EventsView::BusStopped {
        Cause::BusStopped
    } else {
        Cause::EventsMaybeLost
    };
    read_reserved(records, EVENTS_NAME, bad, bad, cause)
}


/// Without a reading of Docker only the services and `(lines)` are kept; every other name in parentheses is judged at each run or has left the settings.
pub fn unread_records(records: &StackRecords) -> StackRecords {
    records
        .iter()
        .filter(|(name, _)| !name.starts_with('(') || name.as_str() == LINES_NAME)
        .map(|(name, record)| (name.clone(), record.clone()))
        .collect()
}


pub fn reached(since: Option<u64>, after: u64, now: u64) -> bool {
    since.is_some_and(|start| now.saturating_sub(start) >= after)
}


pub fn is_settled(record: &ServiceRecord, settings: &StackSettings, now: u64) -> bool {
    reached(record.serving_since, settings.settled_after_seconds, now)
}


/// Moves the three clocks of a record and notes a settled one; `reported_at` belongs to `mark_sent`.
pub fn advance(reading: &Reading, settings: &StackSettings, now: u64) -> ServiceRecord {
    let record = reading.record.clone();
    if reading.bad {
        ServiceRecord {
            not_serving_since: record.not_serving_since.or(Some(now)),
            unhealthy_since: reading.unhealthy.then(|| record.unhealthy_since.unwrap_or(now)),
            serving_since: None,
            ..record
        }
    } else {
        let steady = ServiceRecord {
            serving_since: record.serving_since.or(Some(now)),
            unhealthy_since: None,
            ..record
        };
        let settled = is_settled(&steady, settings, now);
        ServiceRecord {
            not_serving_since: steady.not_serving_since.filter(|_| !settled),
            settled: steady.settled || settled,
            ..steady
        }
    }
}


/// The problem to report now, if this bad name is over a limit and this failure was not reported lately.
pub fn due(reading: &Reading, record: &ServiceRecord, settings: &StackSettings, now: u64) -> Option<Problem> {
    let unhealthy = reached(record.unhealthy_since, settings.unhealthy_after_seconds, now);
    let not_serving = reached(record.not_serving_since, settings.not_serving_after_seconds, now);
    let untold = record.reported_at.is_none() || record.settled || reached(record.reported_at, settings.repeat_after_seconds, now);
    let since = if unhealthy { record.unhealthy_since } else { record.not_serving_since };
    let cause = if unhealthy && reading.cause == Cause::NotSteady {
        Cause::Unhealthy
    } else {
        reading.cause
    };
    since
        .filter(|_| reading.bad && (unhealthy || not_serving) && untold)
        .map(|start| Problem {
            name: reading.name.clone(),
            cause,
            seconds: now.saturating_sub(start),
            restarts: record.restarts,
        })
}


/// One run: the records to store before the send, what to report and what is healthy again; without a reading of Docker, what depends on it is unchanged.
pub fn judge(records: &StackRecords, view: &StackView, settings: &StackSettings, now: u64) -> Judged {
    let unread = view.docker.is_none();
    let docker = read_reserved(records, DOCKER_NAME, unread, unread, Cause::DockerUnread);
    let refused = read_reserved(records, SETTINGS_NAME, view.settings_refused, false, Cause::SettingsRefused);
    let from_docker = view.docker.as_ref().map_or_else(Vec::new, |parsed| {
        let lines = read_reserved(records, LINES_NAME, parsed.refused > 0, parsed.refused > 0, Cause::LinesRefused);
        std::iter::once(lines).chain(read_services(records, parsed, settings)).collect()
    });
    let disks = view.disks.iter().map(|disk| read_disk_view(records, disk));
    let events = view.events.map(|events| read_events_view(records, events));
    let files = view.files.iter().map(|file| read_file_view(records, file));
    let ends = view
        .ends
        .as_ref()
        .map(|ends| read_reserved(records, ENDS_NAME, ends.fault.is_some(), false, Cause::EndsUnread));
    let start = Judged {
        records: if unread { unread_records(records) } else { StackRecords::new() },
        problems: Vec::new(),
        recovered: Vec::new(),
    };
    [docker, refused]
        .into_iter()
        .chain(disks)
        .chain(events)
        .chain(ends)
        .chain(files)
        .chain(from_docker)
        .fold(start, |mut judged, reading| {
            let record = advance(&reading, settings, now);
            judged.problems.extend(due(&reading, &record, settings, now));
            if is_settled(&record, settings, now) && record.reported_at.is_some() {
                judged.recovered.push(reading.name.clone());
            }
            judged.records.insert(reading.name, record);
            judged
        })
}


/// Called after a send that succeeded: the problems are reported, the recovered names are forgotten.
pub fn mark_sent(records: &StackRecords, judged: &Judged, now: u64) -> StackRecords {
    records
        .iter()
        .map(|(name, record)| {
            let told = judged.problems.iter().any(|problem| problem.name == *name);
            let recovered = judged.recovered.contains(name);
            let reported_at = if told { Some(now) } else { record.reported_at.filter(|_| !recovered) };
            (
                name.clone(),
                ServiceRecord {
                    reported_at,
                    settled: record.settled && !told,
                    ..record.clone()
                },
            )
        })
        .collect()
}
