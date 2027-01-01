use crate::support::no_cgroup;
use crate::types::TestResult;
use agent_linux::cgroup::CgroupIndex;
use agent_linux::cgroup::CgroupInput;
use agent_linux::container::Container;
use agent_linux::exec_events::{
    add_report, deliver, deliver_or_stop, deliver_with, epoch_unless, exec_cap, exec_drain, exec_line, exec_lines, final_status, log_final_status,
    now_text, own_loss_text, status_due, status_line, status_timestamp, system_offset, timestamp_text, Delivery, ExecHealth, ExecSink, Losses,
    DATASET_EXEC, DATASET_STATUS, EPOCH_TEXT, EXEC_SPOOL_DIVISOR, STATUS_INTERVAL_SECONDS,
};
use agent_linux::exec_path::ExecPaths;
use agent_linux::file_events::{FileHealth, FileState, OwnProcess};
use agent_linux::lanes::{append_lane, lanes_root, listing_of, segment_name, waiting_bytes, EXEC_LANE, SPOOL_LOW_WATER_BYTES};
use agent_linux::model::SourceSettings;
use agent_linux::types::SpoolLock;
use arc_swap::ArcSwap;
use ebpf_probes::drain::{DrainReport, Drained, KernelDropped, ProbeDrain, ProbeDrained, RecursionMisses};
use ebpf_probes::record::{ExecRecord, FilenameStatus};
use serde_json::Value;
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::channel;
use std::sync::Arc;
use tempfile::tempdir;


const STATUS_STAMP: &str = "2023-11-14T22:13:21Z";


const ENVELOPE_LIMIT: usize = 1_048_576;


const OWN_PID: u32 = 1_000_000;


const OFFSET_NANOS: i128 = 1_700_000_000_000_000_000;


const MAX_SPOOL: u64 = 8000;


const UNPRIVILEGED_UID: u32 = 65534;


const SETUID_REAL_UID: u32 = 1000;


const FAR_FUTURE_NANOS: i128 = 400_000_000_000_000_000_000;


const FAR_PAST_NANOS: i128 = -100_000_000_000_000_000_000;


const WIDE_SPOOL: u64 = 2_097_152;


const RECORDS_PER_DRAIN: u32 = 100;


const SECOND_NANOS: u64 = 1_000_000_000;


const RECORDS_PER_STORM: usize = 40;


const PADDING_OVERHEAD: usize = 10;


const FIRST_PID: u32 = 2;


const SECOND_PID: u32 = 3;


const SETUID_PID: u32 = 77;


const LATER_PID: u32 = 10;


const REFUSED_PID: u32 = 5;


const PAIR: u64 = 2;


const HALF: u64 = 2;


const PAIR_LEN: usize = 2;


const TRIPLE_LEN: usize = 3;


const KERNEL_DROPPED: u64 = 5;


const BIG_DROP: u64 = 9;


const RECURSION_FIRST: u64 = 6;


const RECURSION_SECOND: u64 = 7;


const LIMITED_FIRST: u64 = 2;


const LIMITED_THIRD: u64 = 3;


const PENDING_LIMITED: u64 = 4;


const FAILING_DRAIN_LIMITED: u64 = 7;


const FAILING_DRAIN_DROPPED: u64 = 9;


const LAST_STATUS: u64 = 7;


static NULL: Value = Value::Null;


fn at<'a>(event: &'a Value, pointer: &str) -> &'a Value {
    event.pointer(pointer).unwrap_or(&NULL)
}


fn clock_zero() -> u64 {
    0
}


fn clock_thirty() -> u64 {
    STATUS_INTERVAL_SECONDS / HALF
}


fn clock_sixty() -> u64 {
    STATUS_INTERVAL_SECONDS
}


fn fixed_offset() -> i128 {
    OFFSET_NANOS
}


fn record(pid: u32, uid: u32, comm: &str) -> ExecRecord {
    ExecRecord {
        pid,
        ppid: 1,
        uid,
        gid: uid,
        monotonic_ns: SECOND_NANOS,
        comm: comm.to_owned(),
        filename_status: FilenameStatus::Unavailable,
        filename_length: 0,
        filename: String::new(),
        cgroup_id: 0,
    }
}


fn report(kernel_dropped: KernelDropped, limited: u64, refused: u64) -> DrainReport {
    DrainReport {
        delivered: 0,
        refused,
        first_refused_len: None,
        limited,
        kernel_dropped,
        recursion_misses: RecursionMisses::Counted(0),
        more_pending: false,
    }
}


fn drained(records: Vec<ExecRecord>, kernel_dropped: KernelDropped) -> Drained {
    Drained {
        records,
        report: report(kernel_dropped, 0, 0),
    }
}


struct Fixture {
    dir: tempfile::TempDir,
    sink: ExecSink,
}


fn fixture(monotonic: fn() -> u64) -> Result<Fixture, Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let sink = ExecSink {
        read_cgroup: crate::support::no_cgroup,
        cgroup: crate::support::no_cgroup_env(),
        paths: crate::support::no_paths(),
        docker: Default::default(),
        namespaces: Default::default(),
        created_unseen: false,
        spool: dir.path().join("spool"),
        sending: dir.path().join("sending"),
        lock: SpoolLock::default(),
        settings: Arc::new(ArcSwap::from_pointee(SourceSettings {
            max_spool_bytes: MAX_SPOOL,
            ..SourceSettings::default()
        })),
        offset: fixed_offset,
        monotonic,
        line_limit: ENVELOPE_LIMIT,
        host: None,
        own: OwnProcess {
            pid: OWN_PID,
            initial_namespace: true,
        },
    };
    Ok(Fixture { dir, sink })
}


fn spooled(path: &Path) -> Result<Vec<Value>, Box<dyn std::error::Error>> {
    let text = fs::read_to_string(path)?;
    Ok(text.lines().map(serde_json::from_str).collect::<Result<_, _>>()?)
}


fn padding(bytes: usize) -> String {
    format!("{{\"pad\":\"{}\"}}", "y".repeat(bytes.saturating_sub(PADDING_OVERHEAD)))
}


fn status_events(path: &Path) -> Result<Vec<Value>, Box<dyn std::error::Error>> {
    Ok(spooled(path)?
        .into_iter()
        .filter(|event| at(event, "/event/dataset") == DATASET_STATUS)
        .collect())
}


#[test]
fn an_exec_record_is_one_event_with_the_real_ids_and_no_identity_of_the_agent() -> TestResult {
    let stamp = timestamp_text(OFFSET_NANOS, SECOND_NANOS).ok_or("no timestamp")?;
    let event: Value = serde_json::from_str(&exec_line(
        &record(SETUID_PID, SETUID_REAL_UID, "pass\\x5cwd"),
        &stamp,
        None,
        None,
        &ExecPaths::default(),
    ))?;
    assert_eq!(at(&event, "/event/dataset"), DATASET_EXEC);
    assert_eq!(at(&event, "/ecs/version"), core_audit::ecs::ECS_VERSION);
    assert_eq!(at(&event, "/process/pid"), SETUID_PID);
    assert_eq!(at(&event, "/process/parent/pid"), 1);
    assert_eq!(at(&event, "/process/real_user/id"), "1000");
    assert_eq!(at(&event, "/process/real_group/id"), "1000");
    assert_eq!(at(&event, "/process/name"), "pass\\x5cwd");
    assert_eq!(at(&event, "/@timestamp"), "2023-11-14T22:13:21Z");
    assert!(event.get("user").is_none() && event.get("tenant").is_none() && event.get("agent").is_none());
    assert!(at(&event, "/process").get("user").is_none());
    Ok(())
}


#[test]
fn a_time_outside_rfc_3339_is_refused_and_counted_not_written() -> TestResult {
    assert_eq!(timestamp_text(FAR_FUTURE_NANOS, 0), None);
    assert_eq!(timestamp_text(FAR_PAST_NANOS, 0), None);
    assert_eq!(timestamp_text(i128::MAX, u64::MAX), None);
    let records = vec![record(FIRST_PID, 0, "a"), record(SECOND_PID, 0, "b")];
    let refused = exec_lines(&records, FAR_FUTURE_NANOS, None, no_cgroup);
    assert!(refused.lines.is_empty());
    assert_eq!(refused.bad_time, PAIR);
    let kept = exec_lines(&records, OFFSET_NANOS, None, no_cgroup);
    assert_eq!((kept.lines.len(), kept.bad_time), (PAIR_LEN, 0));
    Ok(())
}


#[test]
fn the_production_offset_places_a_record_of_now_within_a_year_of_the_wall_clock() -> TestResult {
    let monotonic = rustix::time::clock_gettime(rustix::time::ClockId::Monotonic);
    let nanos = u64::try_from(monotonic.tv_sec)? * SECOND_NANOS + u64::try_from(monotonic.tv_nsec)?;
    let stamp = timestamp_text(system_offset(), nanos).ok_or("no timestamp")?;
    assert!(stamp.starts_with("20"), "{stamp}");
    Ok(())
}


#[test]
fn losses_keep_the_counter_faults_apart_from_the_sums() -> TestResult {
    let first = add_report(Losses::default(), &report(KernelDropped::Counted(KERNEL_DROPPED), LIMITED_FIRST, 1));
    let second = add_report(first, &report(KernelDropped::Unknown, 0, 0));
    let third = add_report(second, &report(KernelDropped::CounterWentDown, LIMITED_THIRD, 0));
    assert_eq!(
        third,
        Losses {
            limited: LIMITED_FIRST + LIMITED_THIRD,
            kernel_dropped: KERNEL_DROPPED,
            refused: 1,
            spool_full: 0,
            bad_time: 0,
            counter_unknown: 1,
            counter_went_down: 1,
            ..Losses::default()
        }
    );
    let line: Value = serde_json::from_str(&status_line(&ExecHealth::default(), &third, STATUS_STAMP, None))?;
    let counts = at(&line, "/ostyr/exec_probe");
    assert_eq!(at(&line, "/event/dataset"), DATASET_STATUS);
    assert_eq!(at(&line, "/ecs/version"), core_audit::ecs::ECS_VERSION);
    assert_eq!(
        (
            at(counts, "/counter_unknown"),
            at(counts, "/counter_went_down"),
            at(counts, "/kernel_dropped")
        ),
        (&1.into(), &1.into(), &KERNEL_DROPPED.into())
    );
    assert_eq!(at(counts, "/limited"), LIMITED_FIRST + LIMITED_THIRD);
    assert_eq!(at(counts, "/refused"), 1);
    assert_eq!(at(counts, "/spool_full"), 0);
    assert_eq!(at(counts, "/bad_time"), 0);
    Ok(())
}


/// An attached exec probe whose cgroup probe is attached, or unavailable with this reason.
fn attached_health(cgroup_reason: Option<&'static str>) -> ExecHealth {
    ExecHealth {
        probe: FileHealth {
            state: FileState::Attached,
            reason: None,
        },
        cgroup: Some(FileHealth {
            state: cgroup_reason.map_or(FileState::Attached, |_| FileState::Unavailable),
            reason: cgroup_reason,
        }),
    }
}


#[test]
fn a_change_of_health_writes_a_status_line_in_the_same_second() -> TestResult {
    let fixture = fixture(clock_zero)?;
    let quiet = drained(vec![], KernelDropped::Counted(0));
    let first = deliver(&fixture.sink, Delivery::default(), &quiet)?;
    let same = deliver(&fixture.sink, first, &quiet)?;
    assert_eq!(status_events(&fixture.sink.spool)?.len(), 1);
    let changed = Delivery {
        health: attached_health(Some("Attach")),
        ..same
    };
    let told = deliver(&fixture.sink, changed, &quiet)?;
    let events = status_events(&fixture.sink.spool)?;
    assert_eq!(events.len(), PAIR_LEN);
    let words: Vec<Option<&str>> = ["state", "reason", "cgroup_state", "cgroup_reason"]
        .into_iter()
        .map(|key| {
            events
                .last()
                .and_then(|event| event.pointer(&format!("/ostyr/exec_probe/{key}")))
                .and_then(Value::as_str)
        })
        .collect();
    assert_eq!(words, [Some("attached"), None, Some("unavailable"), Some("Attach")]);
    assert_eq!(told.written, Some(attached_health(Some("Attach"))));
    Ok(())
}


#[test]
fn a_full_spool_keeps_the_line_due_and_adds_the_losses_up() -> TestResult {
    let fixture = fixture(clock_zero)?;
    fs::write(&fixture.sink.spool, padding(usize::try_from(MAX_SPOOL)?))?;
    let healthy = Delivery {
        health: attached_health(None),
        ..Delivery::default()
    };
    let refused = [PAIR, LIMITED_THIRD].into_iter().try_fold(healthy, |state, dropped| {
        deliver(&fixture.sink, state, &drained(vec![], KernelDropped::Counted(dropped)))
    })?;
    assert_eq!((refused.written, refused.last_status), (None, None));
    fs::write(&fixture.sink.spool, "")?;
    let told = deliver(&fixture.sink, refused, &drained(vec![], KernelDropped::Counted(0)))?;
    let events = status_events(&fixture.sink.spool)?;
    assert_eq!(events.len(), 1);
    assert_eq!(
        events.first().map(|event| at(event, "/ostyr/exec_probe/kernel_dropped")),
        Some(&(PAIR + LIMITED_THIRD).into())
    );
    assert_eq!(told.losses, Losses::default());
    Ok(())
}


#[test]
fn the_status_is_due_on_a_change_or_once_a_minute_losses_or_not() -> TestResult {
    let attached = attached_health(None);
    let blind = attached_health(Some("Attach"));
    assert!(status_due(&attached, None, None, 0));
    assert!(!status_due(&attached, Some(&attached), Some(1), STATUS_INTERVAL_SECONDS));
    assert!(status_due(&attached, Some(&attached), Some(1), STATUS_INTERVAL_SECONDS + 1));
    assert!(status_due(&blind, Some(&attached), Some(1), 1));
    assert_eq!(own_loss_text(0, 0), None);
    assert!(own_loss_text(LIMITED_THIRD, 0).is_some_and(|text| text.contains("spool_full=3")));
    assert!(own_loss_text(0, PAIR).is_some_and(|text| text.contains("bad_time=2")));
    Ok(())
}


#[test]
fn the_cap_is_a_fraction_of_the_source_bound() -> TestResult {
    assert_eq!(exec_cap(MAX_SPOOL), MAX_SPOOL / EXEC_SPOOL_DIVISOR);
    Ok(())
}


#[test]
fn a_delivered_drain_is_spooled_and_a_lost_record_is_never_an_event() -> TestResult {
    let fixture = fixture(clock_zero)?;
    let records = vec![
        record(LATER_PID, UNPRIVILEGED_UID, "true"),
        record(LATER_PID + 1, UNPRIVILEGED_UID, "true"),
    ];
    let state = deliver(&fixture.sink, Delivery::default(), &drained(records, KernelDropped::Counted(BIG_DROP)))?;
    let events = spooled(&fixture.sink.spool)?;
    let exec: Vec<&Value> = events.iter().filter(|event| at(event, "/event/dataset") == DATASET_EXEC).collect();
    assert_eq!(exec.len(), PAIR_LEN);
    assert_eq!(events.len(), TRIPLE_LEN);
    let status = status_events(&fixture.sink.spool)?;
    assert_eq!(status.len(), 1);
    assert_eq!(
        status.first().map(|event| at(event, "/ostyr/exec_probe/kernel_dropped")),
        Some(&BIG_DROP.into())
    );
    assert_eq!(state.losses, Losses::default());
    assert_eq!(state.last_status, Some(0));
    Ok(())
}


#[test]
fn a_status_per_drain_with_losses_but_at_most_one_a_minute() -> TestResult {
    let fixture = fixture(clock_zero)?;
    let lossy = drained(vec![], KernelDropped::Counted(1));
    let first = deliver(&fixture.sink, Delivery::default(), &lossy)?;
    let second = deliver(&fixture.sink, first, &lossy)?;
    assert_eq!(status_events(&fixture.sink.spool)?.len(), 1);
    assert_eq!(second.losses.kernel_dropped, 1);
    let later = ExecSink {
        read_cgroup: crate::support::no_cgroup,
        cgroup: crate::support::no_cgroup_env(),
        paths: crate::support::no_paths(),
        docker: Default::default(),
        namespaces: Default::default(),
        created_unseen: false,
        monotonic: clock_sixty,
        line_limit: ENVELOPE_LIMIT,
        host: None,
        own: OwnProcess {
            pid: OWN_PID,
            initial_namespace: true,
        },
        ..fixture.sink.clone()
    };
    let third = deliver(&later, second, &lossy)?;
    let events = status_events(&fixture.sink.spool)?;
    assert_eq!(events.len(), PAIR_LEN);
    assert_eq!(
        events.last().map(|event| at(event, "/ostyr/exec_probe/kernel_dropped")),
        Some(&PAIR.into())
    );
    assert_eq!(third.losses, Losses::default());
    let quiet = deliver(&later, third, &drained(vec![], KernelDropped::Counted(0)))?;
    assert_eq!(status_events(&fixture.sink.spool)?.len(), PAIR_LEN);
    assert_eq!(quiet.losses, Losses::default());
    let halfway = ExecSink {
        read_cgroup: crate::support::no_cgroup,
        cgroup: crate::support::no_cgroup_env(),
        paths: crate::support::no_paths(),
        docker: Default::default(),
        namespaces: Default::default(),
        created_unseen: false,
        monotonic: clock_thirty,
        line_limit: ENVELOPE_LIMIT,
        host: None,
        own: OwnProcess {
            pid: OWN_PID,
            initial_namespace: true,
        },
        ..fixture.sink.clone()
    };
    let held = deliver(&halfway, quiet, &lossy)?;
    assert_eq!(status_events(&fixture.sink.spool)?.len(), PAIR_LEN);
    assert_eq!(held.losses.kernel_dropped, 1);
    Ok(())
}


/// The fixture with a spool held at the low water, so an exec event waits in its lane.
fn held_fixture(bound: u64) -> Result<Fixture, Box<dyn std::error::Error>> {
    let base = fixture(clock_zero)?;
    base.sink.settings.store(Arc::new(SourceSettings {
        max_spool_bytes: bound,
        ..SourceSettings::default()
    }));
    let held = usize::try_from(bound.min(SPOOL_LOW_WATER_BYTES))?;
    fs::write(&base.sink.sending, padding(held))?;
    Ok(base)
}


/// Fills the exec lane to its share.
fn fill_exec_lane(sink: &ExecSink) -> TestResult {
    let share = exec_cap(sink.settings.load().max_spool_bytes);
    let full = [padding(usize::try_from(share)? - 1)];
    assert!(append_lane(&sink.lock, &sink.spool, &sink.sending, &EXEC_LANE, share, &full)?);
    Ok(())
}


#[test]
fn the_exec_producer_stops_at_the_share_of_its_own_lane_and_counts_what_it_refuses() -> TestResult {
    let fixture = held_fixture(WIDE_SPOOL)?;
    let share = WIDE_SPOOL / EXEC_SPOOL_DIVISOR;
    let state = (0..RECORDS_PER_STORM).try_fold(Delivery::default(), |state, _| {
        let records = (FIRST_PID..FIRST_PID + RECORDS_PER_DRAIN).map(|pid| record(pid, 0, "storm")).collect();
        deliver(&fixture.sink, state, &drained(records, KernelDropped::Counted(0)))
    })?;
    let listing = listing_of(&mut fixture.sink.lock.lock(), &fixture.sink.spool, &EXEC_LANE, WIDE_SPOOL)?;
    let waiting = waiting_bytes(&listing);
    assert!(waiting <= share && waiting > share / PAIR, "{waiting} against {share}");
    let kept = listing
        .segments
        .iter()
        .map(|segment| fs::read_to_string(lanes_root(&fixture.sink.spool).join(EXEC_LANE.name).join(segment_name(segment.number))))
        .collect::<Result<Vec<_>, _>>()?
        .iter()
        .map(|text| text.lines().count() as u64)
        .sum::<u64>();
    assert_eq!(kept + state.losses.spool_full, RECORDS_PER_STORM as u64 * u64::from(RECORDS_PER_DRAIN));
    assert!(state.losses.spool_full > 0);
    Ok(())
}


#[test]
fn a_producer_at_its_share_still_reports_the_refused_batch_in_a_status() -> TestResult {
    let fixture = held_fixture(WIDE_SPOOL)?;
    fill_exec_lane(&fixture.sink)?;
    let refused = deliver(
        &fixture.sink,
        Delivery::default(),
        &drained(vec![record(REFUSED_PID, 0, "a")], KernelDropped::Counted(0)),
    )?;
    let status = status_events(&fixture.sink.spool)?;
    assert_eq!(status.first().map(|event| at(event, "/ostyr/exec_probe/spool_full")), Some(&1.into()));
    assert_eq!(refused.losses, Losses::default());
    assert_eq!(refused.last_status, Some(0));
    assert_eq!(spooled(&fixture.sink.spool)?.len(), 1);
    Ok(())
}


#[test]
fn a_status_the_whole_bound_refuses_stays_pending_until_there_is_room() -> TestResult {
    let fixture = held_fixture(MAX_SPOOL)?;
    fill_exec_lane(&fixture.sink)?;
    let refused = deliver(
        &fixture.sink,
        Delivery::default(),
        &drained(vec![record(REFUSED_PID, 0, "a")], KernelDropped::Counted(0)),
    )?;
    assert_eq!(refused.losses.spool_full, 1);
    assert_eq!(refused.last_status, None);
    fs::write(&fixture.sink.sending, "")?;
    let recovered = deliver(&fixture.sink, refused, &drained(vec![], KernelDropped::Counted(0)))?;
    let status = status_events(&fixture.sink.spool)?;
    assert_eq!(status.first().map(|event| at(event, "/ostyr/exec_probe/spool_full")), Some(&1.into()));
    assert_eq!(recovered.losses, Losses::default());
    Ok(())
}


#[test]
fn a_time_refusal_is_counted_and_no_line_is_written_while_the_status_cannot_be_stamped() -> TestResult {
    let fixture = fixture(clock_zero)?;
    let far = ExecSink {
        read_cgroup: crate::support::no_cgroup,
        cgroup: crate::support::no_cgroup_env(),
        paths: crate::support::no_paths(),
        docker: Default::default(),
        namespaces: Default::default(),
        created_unseen: false,
        offset: far_offset,
        ..fixture.sink.clone()
    };
    let state = deliver(
        &far,
        Delivery::default(),
        &drained(vec![record(REFUSED_PID, 0, "a")], KernelDropped::Counted(0)),
    )?;
    assert!(!fixture.sink.spool.exists());
    assert_eq!(state.losses.bad_time, 1);
    assert_eq!(state.last_status, None);
    Ok(())
}


#[test]
fn a_final_status_that_cannot_be_stamped_is_not_written() -> TestResult {
    let fixture = fixture(clock_zero)?;
    let far = ExecSink {
        read_cgroup: crate::support::no_cgroup,
        cgroup: crate::support::no_cgroup_env(),
        paths: crate::support::no_paths(),
        docker: Default::default(),
        namespaces: Default::default(),
        created_unseen: false,
        offset: far_offset,
        ..fixture.sink.clone()
    };
    let losses = Losses {
        limited: 1,
        ..Losses::default()
    };
    assert!(!final_status(&far, &ExecHealth::default(), &losses)?);
    assert!(final_status(&fixture.sink, &ExecHealth::default(), &losses)?);
    assert_eq!(status_events(&fixture.sink.spool)?.len(), 1);
    assert_eq!(status_timestamp(FAR_FUTURE_NANOS, 0), None);
    Ok(())
}


#[test]
fn every_exec_and_status_line_passes_the_siem_ingest_envelope_check() -> TestResult {
    let stamp = timestamp_text(OFFSET_NANOS, SECOND_NANOS).ok_or("no timestamp")?;
    let exec = exec_line(&record(FIRST_PID, 0, "a"), &stamp, None, None, &ExecPaths::default());
    let status_stamp = status_timestamp(OFFSET_NANOS, 1).ok_or("no status timestamp")?;
    let status = status_line(&ExecHealth::default(), &Losses::default(), &status_stamp, None);
    assert!(siem_ingest::parse::check_message(exec.as_bytes(), ENVELOPE_LIMIT).is_ok());
    assert!(siem_ingest::parse::check_message(status.as_bytes(), ENVELOPE_LIMIT).is_ok());
    let blind = status_line(&attached_health(Some("Attach")), &Losses::default(), &status_stamp, None);
    assert!(siem_ingest::parse::check_message(blind.as_bytes(), ENVELOPE_LIMIT).is_ok());
    assert!(siem_ingest::parse::check_message(
        status_line(&ExecHealth::default(), &Losses::default(), "", None).as_bytes(),
        ENVELOPE_LIMIT
    )
    .is_err());
    Ok(())
}


fn far_offset() -> i128 {
    FAR_FUTURE_NANOS
}


#[test]
fn a_failing_spool_write_stops_the_probe_and_reaches_the_controller() -> TestResult {
    let fixture = fixture(clock_zero)?;
    fs::create_dir(fixture.dir.path().join("blocked"))?;
    let broken = ExecSink {
        read_cgroup: crate::support::no_cgroup,
        cgroup: crate::support::no_cgroup_env(),
        paths: crate::support::no_paths(),
        docker: Default::default(),
        namespaces: Default::default(),
        created_unseen: false,
        spool: fixture.dir.path().join("blocked"),
        ..fixture.sink.clone()
    };
    let batch = Drained {
        report: report(KernelDropped::Counted(FAILING_DRAIN_DROPPED), FAILING_DRAIN_LIMITED, 0),
        ..drained(vec![record(REFUSED_PID, 0, "a")], KernelDropped::Counted(0))
    };
    assert!(deliver(&broken, Delivery::default(), &batch).is_err());
    let stop = AtomicBool::new(false);
    let (sender, receiver) = channel();
    let pending = Delivery {
        losses: Losses {
            limited: PENDING_LIMITED,
            ..Losses::default()
        },
        health: ExecHealth::default(),
        written: Some(ExecHealth::default()),
        last_status: Some(LAST_STATUS),
        cgroup: CgroupIndex::default(),
        names: Default::default(),
    };
    let kept = Delivery {
        losses: Losses {
            limited: PENDING_LIMITED + FAILING_DRAIN_LIMITED,
            kernel_dropped: FAILING_DRAIN_DROPPED,
            ..Losses::default()
        },
        ..pending.clone()
    };
    let after = deliver_or_stop(&broken, pending.clone(), &batch, &stop, &sender);
    assert_eq!(after, kept);
    assert!(stop.load(Ordering::Relaxed));
    assert_eq!(receiver.try_iter().count(), 1);
    drop(receiver);
    let orphan_stop = AtomicBool::new(false);
    assert_eq!(deliver_or_stop(&broken, pending, &batch, &orphan_stop, &sender), kept);
    assert!(orphan_stop.load(Ordering::Relaxed));
    Ok(())
}


fn recursion_report(recursion_misses: RecursionMisses) -> DrainReport {
    DrainReport {
        recursion_misses,
        ..report(KernelDropped::Counted(0), 0, 0)
    }
}


#[test]
fn recursion_misses_are_counted_per_state_and_reach_the_status_line() -> TestResult {
    let counted = add_report(Losses::default(), &recursion_report(RecursionMisses::Counted(RECURSION_FIRST)));
    let summed = add_report(counted, &recursion_report(RecursionMisses::Counted(RECURSION_SECOND)));
    let unknown = add_report(summed, &recursion_report(RecursionMisses::Unknown));
    let down = add_report(unknown, &recursion_report(RecursionMisses::CounterWentDown));
    let quiet = add_report(down.clone(), &recursion_report(RecursionMisses::Unsupported));
    assert_eq!(quiet, down);
    assert_eq!(
        down,
        Losses {
            recursion_missed: RECURSION_FIRST + RECURSION_SECOND,
            recursion_unknown: 1,
            recursion_went_down: 1,
            ..Losses::default()
        }
    );
    let line: Value = serde_json::from_str(&status_line(&ExecHealth::default(), &down, STATUS_STAMP, None))?;
    let counts = at(&line, "/ostyr/exec_probe");
    assert_eq!(at(counts, "/recursion_missed"), RECURSION_FIRST + RECURSION_SECOND);
    assert_eq!(
        (at(counts, "/recursion_unknown"), at(counts, "/recursion_went_down")),
        (&1.into(), &1.into())
    );
    Ok(())
}


#[test]
fn the_exec_drain_of_a_poll_is_its_exec_entry_or_the_unknown_one() -> TestResult {
    let entry = ProbeDrain {
        name: "exec",
        drained: ProbeDrained::Exec(drained(Vec::new(), KernelDropped::Counted(KERNEL_DROPPED))),
        own_skipped: None,
        decoy_hits: None,
        decoy_drained: None,
    };
    let file = ProbeDrain {
        name: "file",
        drained: ProbeDrained::File(Drained {
            records: Vec::new(),
            report: report(KernelDropped::Counted(0), 0, 0),
        }),
        own_skipped: None,
        decoy_hits: None,
        decoy_drained: None,
    };
    let found = exec_drain(vec![file, entry]);
    assert_eq!(found.report.kernel_dropped, KernelDropped::Counted(KERNEL_DROPPED));
    let none = exec_drain(Vec::new());
    assert_eq!(none.report.kernel_dropped, KernelDropped::Unknown);
    assert_eq!(none.report.recursion_misses, RecursionMisses::Unknown);
    Ok(())
}


#[test]
fn a_line_built_now_is_stamped_and_an_unwritable_clock_falls_back_to_the_epoch() -> TestResult {
    assert!(time::OffsetDateTime::parse(&now_text(), &time::format_description::well_known::Rfc3339).is_ok());
    assert_eq!(epoch_unless(None), EPOCH_TEXT);
    assert_eq!(epoch_unless(Some("x".to_owned())), "x");
    Ok(())
}


#[test]
fn a_final_status_that_failed_or_was_refused_with_counts_pending_is_logged_not_fatal() -> TestResult {
    log_final_status(Err(std::io::Error::other("x")), false, "exec");
    log_final_status(Ok(false), true, "exec");
    log_final_status(Ok(false), false, "exec");
    log_final_status(Ok(true), true, "exec");
    Ok(())
}


const HOST_NAME: &str = "lab-host-1";


#[test]
fn every_exec_event_carries_the_host_name_and_none_is_absent_without_one() -> TestResult {
    let named = fixture(clock_zero)?;
    let sink = ExecSink {
        read_cgroup: crate::support::no_cgroup,
        cgroup: crate::support::no_cgroup_env(),
        paths: crate::support::no_paths(),
        docker: Default::default(),
        namespaces: Default::default(),
        created_unseen: false,
        host: Some(HOST_NAME.to_owned()),
        ..named.sink.clone()
    };
    let records = vec![record(LATER_PID, UNPRIVILEGED_UID, "true")];
    deliver(&sink, Delivery::default(), &drained(records.clone(), KernelDropped::Counted(BIG_DROP)))?;
    assert!(final_status(
        &sink,
        &ExecHealth::default(),
        &Losses {
            limited: 1,
            ..Losses::default()
        }
    )?);
    let events = spooled(&sink.spool)?;
    assert!(events.len() >= TRIPLE_LEN);
    events.iter().for_each(|event| {
        assert_eq!(at(event, "/host/name"), HOST_NAME);
        assert_eq!(at(event, "/host/hostname"), HOST_NAME);
    });
    let anonymous = fixture(clock_zero)?;
    deliver(&anonymous.sink, Delivery::default(), &drained(records, KernelDropped::Counted(BIG_DROP)))?;
    spooled(&anonymous.sink.spool)?
        .iter()
        .for_each(|event| assert!(event.pointer("/host").is_none()));
    let direct: Value = serde_json::from_str(&exec_line(
        &record(FIRST_PID, 0, "a"),
        STATUS_STAMP,
        Some(HOST_NAME),
        None,
        &ExecPaths::default(),
    ))?;
    assert_eq!(at(&direct, "/host/name"), HOST_NAME);
    let status: Value = serde_json::from_str(&status_line(&ExecHealth::default(), &Losses::default(), STATUS_STAMP, Some(HOST_NAME)))?;
    assert_eq!(at(&status, "/host/name"), HOST_NAME);
    Ok(())
}


const ROOMY_SPOOL: u64 = 100_000;


const QUAD_LEN: usize = 4;


const CONTAINER_PID: u32 = 21;


const GONE_CONTAINER_PID: u32 = 22;


const UNREADABLE_CONTAINER_PID: u32 = 23;


const CONTAINER_LINE: &str = "0::/system.slice/docker-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef.scope\n";


fn container_read(pid: rustix::process::Pid, _name: &str, _cap: usize) -> std::io::Result<Vec<u8>> {
    match pid.as_raw_nonzero().get().unsigned_abs() {
        CONTAINER_PID => Ok(CONTAINER_LINE.as_bytes().to_vec()),
        GONE_CONTAINER_PID => Err(std::io::Error::from(std::io::ErrorKind::NotFound)),
        UNREADABLE_CONTAINER_PID => Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied)),
        _ => Ok(Vec::new()),
    }
}


fn with_filename(status: FilenameStatus, filename: &str) -> ExecRecord {
    ExecRecord {
        filename_status: status,
        filename: filename.to_owned(),
        ..record(FIRST_PID, 0, "a")
    }
}


#[test]
fn the_executable_follows_the_filename_status() -> TestResult {
    let complete: Value = serde_json::from_str(&exec_line(
        &with_filename(FilenameStatus::Complete, "/bin/sleep"),
        STATUS_STAMP,
        None,
        None,
        &ExecPaths::default(),
    ))?;
    assert_eq!(at(&complete, "/process/executable"), "/bin/sleep");
    assert!(complete.pointer("/process/executable_cut").is_none());
    let cut: Value = serde_json::from_str(&exec_line(
        &with_filename(FilenameStatus::Cut, "/bin/sl"),
        STATUS_STAMP,
        None,
        None,
        &ExecPaths::default(),
    ))?;
    assert_eq!(at(&cut, "/process/executable"), "/bin/sl");
    assert_eq!(at(&cut, "/process/executable_cut"), 1);
    for status in [FilenameStatus::ReadError, FilenameStatus::Unavailable] {
        let event: Value = serde_json::from_str(&exec_line(&with_filename(status, ""), STATUS_STAMP, None, None, &ExecPaths::default()))?;
        assert!(event.pointer("/process/executable").is_none() && event.pointer("/process/executable_cut").is_none());
    }
    Ok(())
}


#[test]
fn a_container_is_written_only_when_found() -> TestResult {
    let container = Container {
        id: "0123456789ab".to_owned(),
        runtime: "docker",
        full_id: None,
        name: None,
    };
    let inside: Value = serde_json::from_str(&exec_line(
        &record(FIRST_PID, 0, "a"),
        STATUS_STAMP,
        None,
        Some(&container),
        &ExecPaths::default(),
    ))?;
    assert_eq!(at(&inside, "/container/id"), "0123456789ab");
    assert_eq!(at(&inside, "/container/runtime"), "docker");
    let host: Value = serde_json::from_str(&exec_line(&record(FIRST_PID, 0, "a"), STATUS_STAMP, None, None, &ExecPaths::default()))?;
    assert!(host.get("container").is_none());
    Ok(())
}


#[test]
fn the_sink_looks_up_each_written_record_and_counts_gone_and_unreadable() -> TestResult {
    let mut fixture = fixture(clock_zero)?;
    fixture.sink.read_cgroup = container_read;
    fixture.sink.settings = Arc::new(ArcSwap::from_pointee(SourceSettings {
        max_spool_bytes: ROOMY_SPOOL,
        ..SourceSettings::default()
    }));
    let records = vec![
        record(CONTAINER_PID, 0, "a"),
        record(GONE_CONTAINER_PID, 0, "b"),
        record(UNREADABLE_CONTAINER_PID, 0, "c"),
        record(FIRST_PID, 0, "d"),
    ];
    let batch = exec_lines(&records, OFFSET_NANOS, None, container_read);
    assert_eq!((batch.container_gone, batch.container_unreadable, batch.bad_time), (1, 1, 0));
    let state = deliver(&fixture.sink, Delivery::default(), &drained(records, KernelDropped::Counted(0)))?;
    let events = spooled(&fixture.sink.spool)?;
    let exec: Vec<&Value> = events.iter().filter(|event| at(event, "/event/dataset") == DATASET_EXEC).collect();
    assert_eq!(exec.len(), QUAD_LEN);
    assert_eq!(exec.iter().filter(|event| event.get("container").is_some()).count(), 1);
    assert_eq!(exec.first().map(|event| at(event, "/container/id")), Some(&"0123456789ab".into()));
    let status = status_events(&fixture.sink.spool)?;
    assert_eq!(status.first().map(|event| at(event, "/ostyr/exec_probe/container_gone")), Some(&1.into()));
    assert_eq!(
        status.first().map(|event| at(event, "/ostyr/exec_probe/container_unreadable")),
        Some(&1.into())
    );
    assert_eq!(state.losses, Losses::default());
    Ok(())
}


#[test]
fn a_record_refused_for_its_time_is_never_looked_up() -> TestResult {
    let records = vec![record(GONE_CONTAINER_PID, 0, "b")];
    let batch = exec_lines(&records, FAR_FUTURE_NANOS, None, container_read);
    assert_eq!((batch.lines.len(), batch.container_gone, batch.bad_time), (0, 0, 1));
    Ok(())
}


#[test]
fn pending_container_counts_are_on_the_status_line() -> TestResult {
    let losses = Losses {
        container_gone: 1,
        ..Losses::default()
    };
    assert!(status_line(&ExecHealth::default(), &losses, STATUS_STAMP, None).contains("\"container_gone\":1"));
    Ok(())
}


const RAW_STATUS_WORD: usize = 10;


const RAW_LENGTH_WORD: usize = 11;


const RAW_NAME_BYTE: usize = 56;


const RAW_WORD_BYTES: usize = 4;


const RAW_UNAVAILABLE: u32 = 4;


const MISCOUNT: usize = 2;


fn raw_exec(status: u32, length: u32, name: &[u8]) -> Result<ExecRecord, ebpf_probes::record::DecodeError> {
    let mut bytes = [0u8; ebpf_probes::record::EXEC_RECORD_BYTES];
    let words = [(RAW_STATUS_WORD, status), (RAW_LENGTH_WORD, length)];
    words.iter().for_each(|(word, value)| {
        bytes
            .get_mut(word * RAW_WORD_BYTES..(word + 1) * RAW_WORD_BYTES)
            .iter_mut()
            .for_each(|slot| slot.copy_from_slice(&value.to_le_bytes()));
    });
    bytes
        .get_mut(RAW_NAME_BYTE..RAW_NAME_BYTE + name.len())
        .iter_mut()
        .for_each(|slot| slot.copy_from_slice(name));
    ebpf_probes::record::decode_exec(&bytes)
}


#[test]
fn an_executable_the_kernel_could_not_name_writes_no_executable_field() -> TestResult {
    let name = b"/tmp/gone (deleted)";
    let unnamed = [
        raw_exec(0, u32::try_from(name.len() + MISCOUNT)?, name)?,
        raw_exec(RAW_UNAVAILABLE, 0, &[])?,
    ];
    assert_eq!(
        unnamed.iter().map(|record| record.filename_status).collect::<Vec<_>>(),
        [FilenameStatus::ReadError, FilenameStatus::Unavailable]
    );
    unnamed.iter().try_for_each(|record| {
        let event: Value = serde_json::from_str(&exec_line(record, STATUS_STAMP, None, None, &ExecPaths::default()))?;
        assert!(event.pointer("/process/executable").is_none() && event.pointer("/process/executable_cut").is_none());
        Ok::<(), serde_json::Error>(())
    })?;
    let named = raw_exec(0, u32::try_from(name.len() + 1)?, name)?;
    let event: Value = serde_json::from_str(&exec_line(&named, STATUS_STAMP, None, None, &ExecPaths::default()))?;
    assert_eq!(at(&event, "/process/executable"), "/tmp/gone (deleted)");
    Ok(())
}


#[test]
fn a_record_without_a_cgroup_id_is_labelled_through_proc_even_when_the_mkdir_stream_is_read() -> TestResult {
    let mut fixture = fixture(clock_zero)?;
    fixture.sink.read_cgroup = container_read;
    fixture.sink.settings = Arc::new(ArcSwap::from_pointee(SourceSettings {
        max_spool_bytes: ROOMY_SPOOL,
        ..SourceSettings::default()
    }));
    let report = report(KernelDropped::Counted(0), 0, 0);
    let input = CgroupInput {
        report: Some(&report),
        records: &[],
        attached: true,
    };
    let state = deliver_with(
        &fixture.sink,
        Delivery::default(),
        &drained(vec![record(CONTAINER_PID, 0, "a")], KernelDropped::Counted(0)),
        &input,
    )?;
    let events = spooled(&fixture.sink.spool)?;
    assert_eq!(events.first().map(|event| at(event, "/container/id")), Some(&"0123456789ab".into()));
    assert!(state.cgroup.probe_attached);
    Ok(())
}
