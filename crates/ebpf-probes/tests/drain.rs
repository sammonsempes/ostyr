use ebpf_probes::drain::{
    decode_batch, finish_drain, kernel_dropped, may_proceed, own_skipped, poll_loop, report_of, run_steps, sum_per_cpu, wait_after, warning_text,
    with_exec, Batch, Decoder, DrainReport, Drained, KernelDropped, LimitedUid, ProbeDrain, ProbeDrained, RecursionMisses, CGROUP_DECODER,
    DECOY_DECODER, EXEC_DECODER, FILE_DECODER, FILE_RING_BYTES, FILE_RING_ENTRY_BYTES, MAX_DRAIN_PER_POLL, MAX_FILE_DRAIN_PER_POLL,
    POLL_INTERVAL_MILLIS, REASON_UNKNOWN, REASON_WENT_DOWN,
};
use ebpf_probes::fdinfo::FdinfoRead;
use ebpf_probes::limiter::{
    Limiter, MAX_EXEC_EVENTS_PER_SECOND, MAX_NON_ROOT_EXEC_EVENTS_PER_SECOND, MAX_USER_EXEC_EVENTS_PER_SECOND, NANOS_PER_SECOND, ROOT_UID,
};
use ebpf_probes::record::{ExecRecord, EXEC_RECORD_BYTES, FILE_PATH_BYTES, FILE_RECORD_BYTES, FILE_RECORD_KIND};
use std::error::Error;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;


const EXEC_NAME: &str = "exec";


const EXEC_EVENTS: &str = "exec events";


const NO_MISSES: RecursionMisses = RecursionMisses::Counted(0);


const RING_RECORDS_PER_INTERVAL: usize = 1680;


const MILLIS_PER_SECOND: u64 = 1000;


const READ_CAP: usize = 3;


const AVAILABLE: u32 = 5;


const SHORT_LENGTH: usize = 7;


const FILL: u8 = 9;


const ANY_CAP: usize = 10;


const REFUSED_TWICE: u64 = 2;


const OVER_BUDGET: u64 = 5;


const FIRST_COUNT: u64 = 10;


const GROWN_COUNT: u64 = 25;


const GROWTH: u64 = 15;


const OLD_BASELINE: u64 = 100;


const RESET_COUNT: u64 = 4;


const AFTER_RESET_COUNT: u64 = 6;


const AFTER_RESET_GROWTH: u64 = 2;


const UNKNOWN_BASELINE: u64 = 7;


const DELIVERED: usize = 3;


const LOST_BY_KERNEL: u64 = 4;


const LOST_BY_LIMIT: u64 = 2;


const REFUSED_RECORDS: u64 = 3;


const FIRST_REFUSED: usize = 9;


const THREE_POLLS: u32 = 3;


const THREE: u64 = 3;


const CAP_ONE: usize = 1;


const STOP_AFTER: u32 = 2;


const SECOND_PID: u32 = 2;


fn raw(pid: u32, monotonic_ns: u64) -> Vec<u8> {
    raw_by(ROOT_UID, pid, monotonic_ns)
}


fn raw_by(uid: u32, pid: u32, monotonic_ns: u64) -> Vec<u8> {
    let mut bytes = Vec::new();
    [pid, 1, uid, 0].iter().for_each(|word| bytes.extend_from_slice(&word.to_le_bytes()));
    bytes.extend_from_slice(&monotonic_ns.to_le_bytes());
    bytes.extend_from_slice(b"true\0\0\0\0\0\0\0\0\0\0\0\0");
    [0u32, 1, 0, 0].iter().for_each(|word| bytes.extend_from_slice(&word.to_le_bytes()));
    bytes.extend_from_slice(&[0u8; FILE_PATH_BYTES]);
    bytes
}


fn report(kernel: KernelDropped) -> DrainReport {
    DrainReport {
        delivered: DELIVERED,
        refused: 0,
        first_refused_len: None,
        limited: 0,
        kernel_dropped: kernel,
        recursion_misses: NO_MISSES,
        more_pending: false,
    }
}


#[test]
fn the_sizing_covers_the_limiter_and_the_ring() -> Result<(), Box<dyn Error>> {
    let polls_per_second = MILLIS_PER_SECOND / POLL_INTERVAL_MILLIS;
    let per_second = u64::try_from(MAX_DRAIN_PER_POLL)? * polls_per_second;
    assert!(per_second > u64::from(MAX_EXEC_EVENTS_PER_SECOND));
    assert_eq!(MAX_DRAIN_PER_POLL.cmp(&RING_RECORDS_PER_INTERVAL), std::cmp::Ordering::Greater);
    assert_eq!(MILLIS_PER_SECOND % POLL_INTERVAL_MILLIS, 0);
    Ok(())
}


#[test]
fn a_batch_decodes_in_order_and_reads_at_most_the_cap() -> Result<(), Box<dyn Error>> {
    let mut limiter = Limiter::default();
    let mut source = (1..=AVAILABLE).map(|pid| raw(pid, u64::from(pid)));
    let batch = decode_batch(&mut source, &mut limiter, READ_CAP, &EXEC_DECODER);
    let expected: Vec<u32> = (1..=AVAILABLE).take(READ_CAP).collect();
    assert_eq!(batch.records.iter().map(|record| record.pid).collect::<Vec<_>>(), expected);
    assert_eq!(batch.read, READ_CAP);
    assert_eq!(source.count(), usize::try_from(AVAILABLE)? - READ_CAP);
    assert!(report_of(&batch, READ_CAP, KernelDropped::Counted(0), NO_MISSES).more_pending);
    assert!(!report_of(&batch, READ_CAP + 1, KernelDropped::Counted(0), NO_MISSES).more_pending);
    Ok(())
}


#[test]
fn a_refused_record_is_counted_with_its_length_only() -> Result<(), Box<dyn Error>> {
    let mut limiter = Limiter::default();
    let mut source = vec![vec![FILL; SHORT_LENGTH], raw(1, 1), vec![FILL; EXEC_RECORD_BYTES + 1]].into_iter();
    let batch = decode_batch(&mut source, &mut limiter, ANY_CAP, &EXEC_DECODER);
    assert_eq!(batch.refused, REFUSED_TWICE);
    assert_eq!(batch.first_refused_len, Some(SHORT_LENGTH));
    assert_eq!(batch.records.len(), 1);
    Ok(())
}


#[test]
fn the_limiter_runs_on_the_record_kernel_time() -> Result<(), Box<dyn Error>> {
    let mut limiter = Limiter::default();
    let allowed = usize::try_from(MAX_EXEC_EVENTS_PER_SECOND)?;
    let over = allowed + usize::try_from(OVER_BUDGET)?;
    let mut same_second = (0..over).map(|pid| raw(pid as u32, 1));
    let first = decode_batch(&mut same_second, &mut limiter, over, &EXEC_DECODER);
    assert_eq!(first.records.len(), allowed);
    assert_eq!(first.limited, OVER_BUDGET);
    assert_eq!(limiter.dropped, 0);
    let mut next_second = vec![raw(1, 1 + NANOS_PER_SECOND)].into_iter();
    let second = decode_batch(&mut next_second, &mut limiter, ANY_CAP, &EXEC_DECODER);
    assert_eq!((second.records.len(), second.limited), (1, 0));
    Ok(())
}


#[test]
fn the_kernel_counter_is_a_delta_against_the_baseline() -> Result<(), Box<dyn Error>> {
    let mut baseline = 0;
    assert_eq!(kernel_dropped(&mut baseline, Some(FIRST_COUNT)), KernelDropped::Counted(FIRST_COUNT));
    assert_eq!(kernel_dropped(&mut baseline, Some(FIRST_COUNT)), KernelDropped::Counted(0));
    assert_eq!(kernel_dropped(&mut baseline, Some(GROWN_COUNT)), KernelDropped::Counted(GROWTH));
    assert_eq!(baseline, GROWN_COUNT);
    Ok(())
}


#[test]
fn an_unreadable_counter_is_unknown_and_never_zero() -> Result<(), Box<dyn Error>> {
    let mut baseline = UNKNOWN_BASELINE;
    assert_eq!(kernel_dropped(&mut baseline, None), KernelDropped::Unknown);
    assert_eq!(baseline, UNKNOWN_BASELINE);
    assert!(warning_text(EXEC_NAME, EXEC_EVENTS, &report(KernelDropped::Unknown), None).is_some());
    Ok(())
}


#[test]
fn a_counter_that_went_down_is_named_and_becomes_the_baseline() -> Result<(), Box<dyn Error>> {
    let mut baseline = OLD_BASELINE;
    assert_eq!(kernel_dropped(&mut baseline, Some(RESET_COUNT)), KernelDropped::CounterWentDown);
    assert_eq!(baseline, RESET_COUNT);
    assert_eq!(
        kernel_dropped(&mut baseline, Some(AFTER_RESET_COUNT)),
        KernelDropped::Counted(AFTER_RESET_GROWTH)
    );
    assert!(warning_text(EXEC_NAME, EXEC_EVENTS, &report(KernelDropped::CounterWentDown), None).is_some());
    Ok(())
}


#[test]
fn a_quiet_drain_has_no_warning() -> Result<(), Box<dyn Error>> {
    assert_eq!(warning_text(EXEC_NAME, EXEC_EVENTS, &report(KernelDropped::Counted(0)), None), None);
    Ok(())
}


#[test]
fn every_loss_makes_one_line_of_counts() -> Result<(), Box<dyn Error>> {
    let kernel = warning_text(EXEC_NAME, EXEC_EVENTS, &report(KernelDropped::Counted(LOST_BY_KERNEL)), None);
    assert!(
        kernel
            .as_deref()
            .is_some_and(|text| text.contains(&format!("kernel_dropped={LOST_BY_KERNEL}"))),
        "{kernel:?}"
    );
    let limited = warning_text(
        EXEC_NAME,
        EXEC_EVENTS,
        &DrainReport {
            limited: LOST_BY_LIMIT,
            ..report(KernelDropped::Counted(0))
        },
        None,
    );
    assert!(
        limited.as_deref().is_some_and(|text| text.contains(&format!("limited={LOST_BY_LIMIT}"))),
        "{limited:?}"
    );
    let refused = warning_text(
        EXEC_NAME,
        EXEC_EVENTS,
        &DrainReport {
            refused: REFUSED_RECORDS,
            first_refused_len: Some(FIRST_REFUSED),
            ..report(KernelDropped::Counted(0))
        },
        None,
    );
    let refused_text = format!("refused={REFUSED_RECORDS} first_refused_len={FIRST_REFUSED}");
    assert!(refused.as_deref().is_some_and(|text| text.contains(&refused_text)), "{refused:?}");
    let unknown = warning_text(EXEC_NAME, EXEC_EVENTS, &report(KernelDropped::Unknown), None);
    assert!(
        unknown
            .as_deref()
            .is_some_and(|text| text.contains(REASON_UNKNOWN) && !text.contains('\n')),
        "{unknown:?}"
    );
    let down = warning_text(EXEC_NAME, EXEC_EVENTS, &report(KernelDropped::CounterWentDown), None);
    assert!(down.as_deref().is_some_and(|text| text.contains(REASON_WENT_DOWN)), "{down:?}");
    Ok(())
}


#[test]
fn the_wait_is_the_fixed_interval_even_when_more_is_pending() -> Result<(), Box<dyn Error>> {
    let pending = DrainReport {
        more_pending: true,
        ..report(KernelDropped::Counted(0))
    };
    let quiet = report(KernelDropped::Counted(0));
    let interval = Duration::from_millis(POLL_INTERVAL_MILLIS);
    assert_eq!(wait_after(), interval);
    assert_eq!((pending.more_pending, quiet.more_pending), (true, false));
    Ok(())
}


#[test]
fn the_report_copies_the_batch_counts() -> Result<(), Box<dyn Error>> {
    let batch = Batch {
        read: 1,
        refused: REFUSED_RECORDS,
        first_refused_len: Some(FIRST_REFUSED),
        limited: LOST_BY_LIMIT,
        ..Batch::<ExecRecord>::default()
    };
    let made = report_of(&batch, ANY_CAP, KernelDropped::Counted(LOST_BY_KERNEL), NO_MISSES);
    assert_eq!(
        (made.delivered, made.refused, made.first_refused_len, made.limited),
        (0, REFUSED_RECORDS, Some(FIRST_REFUSED), LOST_BY_LIMIT)
    );
    assert_eq!(made.kernel_dropped, KernelDropped::Counted(LOST_BY_KERNEL));
    Ok(())
}


fn pending_drain() -> Vec<ProbeDrain> {
    vec![ProbeDrain {
        name: EXEC_NAME,
        drained: ProbeDrained::Exec(Drained {
            records: Vec::new(),
            report: DrainReport {
                more_pending: true,
                ..report(KernelDropped::Counted(0))
            },
        }),
        own_skipped: None,
        decoy_hits: None,
        decoy_drained: None,
    }]
}


#[test]
fn every_poll_drains_once_and_waits_the_fixed_interval_even_when_more_is_pending() -> Result<(), Box<dyn Error>> {
    let stop = AtomicBool::new(false);
    let mut drains = 0;
    let mut delivered = 0;
    let mut waits = Vec::new();
    let done = poll_loop(
        &stop,
        THREE_POLLS,
        &mut || {
            drains += 1;
            pending_drain()
        },
        &mut |_| delivered += 1,
        &mut |wait| waits.push(wait),
    );
    let interval = Duration::from_millis(POLL_INTERVAL_MILLIS);
    assert_eq!((done, drains, delivered), (THREE_POLLS, THREE_POLLS, THREE_POLLS));
    assert_eq!(waits, vec![interval; usize::try_from(THREE_POLLS)?]);
    Ok(())
}


#[test]
fn a_stop_flag_ends_the_loop_before_or_between_polls() -> Result<(), Box<dyn Error>> {
    let stopped = AtomicBool::new(true);
    let mut drains = 0;
    let none = poll_loop(
        &stopped,
        THREE_POLLS,
        &mut || {
            drains += 1;
            pending_drain()
        },
        &mut |_| {},
        &mut |_| {},
    );
    assert_eq!((none, drains), (0, 0));
    let stop = AtomicBool::new(false);
    let mut delivered = 0;
    let done = poll_loop(
        &stop,
        THREE_POLLS + STOP_AFTER,
        &mut pending_drain,
        &mut |_| {
            delivered += 1;
            stop.store(delivered >= STOP_AFTER, Ordering::Relaxed);
        },
        &mut |_| {},
    );
    assert_eq!((done, delivered), (STOP_AFTER, STOP_AFTER));
    let capped = poll_loop(&AtomicBool::new(false), 0, &mut pending_drain, &mut |_| {}, &mut |_| {});
    assert_eq!(capped, 0);
    Ok(())
}


#[test]
fn a_finished_drain_carries_the_records_and_at_most_one_warning() -> Result<(), Box<dyn Error>> {
    let mut limiter = Limiter::default();
    let mut source = vec![raw(1, 1), raw(SECOND_PID, 1)].into_iter();
    let batch = decode_batch(&mut source, &mut limiter, CAP_ONE, &EXEC_DECODER);
    let mut baseline = 0;
    let (quiet, none) = finish_drain(
        EXEC_NAME,
        batch.clone(),
        CAP_ONE,
        &mut baseline,
        Some(0),
        EXEC_EVENTS,
        (&mut 0, FdinfoRead::Counted(0)),
    );
    assert_eq!(quiet.records.len(), 1);
    assert!(quiet.report.more_pending);
    assert_eq!(none, None);
    let (unknown, warning) = finish_drain(
        EXEC_NAME,
        batch.clone(),
        CAP_ONE,
        &mut baseline,
        None,
        EXEC_EVENTS,
        (&mut 0, FdinfoRead::Counted(0)),
    );
    assert_eq!(unknown.report.kernel_dropped, KernelDropped::Unknown);
    assert!(
        warning
            .as_deref()
            .is_some_and(|text| text.contains(REASON_UNKNOWN) && !text.contains('\n')),
        "{warning:?}"
    );
    let (lost, lost_warning) = finish_drain(
        EXEC_NAME,
        batch,
        CAP_ONE,
        &mut baseline,
        Some(LOST_BY_KERNEL),
        EXEC_EVENTS,
        (&mut 0, FdinfoRead::Counted(0)),
    );
    assert_eq!(lost.report.kernel_dropped, KernelDropped::Counted(LOST_BY_KERNEL));
    assert_eq!(baseline, LOST_BY_KERNEL);
    assert!(lost_warning.is_some());
    Ok(())
}


#[test]
fn the_kernel_dropped_names_print_fixed_text() -> Result<(), Box<dyn Error>> {
    assert_eq!(KernelDropped::Counted(LOST_BY_KERNEL).to_string(), LOST_BY_KERNEL.to_string());
    assert_eq!(KernelDropped::Unknown.to_string(), REASON_UNKNOWN);
    assert_eq!(KernelDropped::CounterWentDown.to_string(), REASON_WENT_DOWN);
    Ok(())
}


#[test]
fn the_per_cpu_drop_counter_is_summed_and_saturates() -> Result<(), Box<dyn Error>> {
    assert_eq!(sum_per_cpu(&[]), 0);
    assert_eq!(
        sum_per_cpu(&[AVAILABLE.into(), SHORT_LENGTH as u64]),
        u64::from(AVAILABLE) + SHORT_LENGTH as u64
    );
    assert_eq!(sum_per_cpu(&[u64::MAX, 1]), u64::MAX);
    Ok(())
}


#[test]
fn a_stop_seen_before_attach_refuses_the_attach() -> Result<(), Box<dyn Error>> {
    let stop = AtomicBool::new(false);
    assert!(may_proceed(&stop));
    stop.store(true, Ordering::Relaxed);
    assert!(!may_proceed(&stop));
    Ok(())
}


const FILE_NAME: &str = "file";


const EXEC_PAIR: usize = 2;


const CUSTOM_BUDGET: u32 = 2;


const FILE_TAIL_WORDS: usize = 4;


fn raw_file(pid: u32, monotonic_ns: u64, path: &[u8]) -> Vec<u8> {
    raw_file_by(ROOT_UID, pid, monotonic_ns, path)
}


fn raw_file_by(uid: u32, pid: u32, monotonic_ns: u64, path: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::new();
    [FILE_RECORD_KIND, pid, uid, 1, 0, 0]
        .iter()
        .for_each(|word| bytes.extend_from_slice(&word.to_le_bytes()));
    bytes.extend_from_slice(&monotonic_ns.to_le_bytes());
    [0u32; FILE_TAIL_WORDS]
        .iter()
        .for_each(|word| bytes.extend_from_slice(&word.to_le_bytes()));
    let mut field = path.to_vec();
    field.resize(FILE_PATH_BYTES, 0);
    bytes.extend_from_slice(&field);
    bytes
}


#[test]
fn a_file_batch_decodes_with_its_own_decoder_and_refuses_an_exec_record() -> Result<(), Box<dyn Error>> {
    let mut limiter = Limiter::default();
    let mut source = vec![raw_file(1, 1, b"/tmp/a"), raw(SECOND_PID, 1), raw_file(SECOND_PID, 1, b"/tmp/b")].into_iter();
    let batch = decode_batch(&mut source, &mut limiter, ANY_CAP, &FILE_DECODER);
    assert_eq!(
        batch.records.iter().map(|record| record.path.as_str()).collect::<Vec<_>>(),
        ["/tmp/a", "/tmp/b"]
    );
    assert_eq!(batch.refused, 1);
    assert_eq!(batch.first_refused_len, Some(EXEC_RECORD_BYTES));
    let mut exec_source = vec![raw_file(1, 1, b"/tmp/a")].into_iter();
    let wrong_way = decode_batch(&mut exec_source, &mut Limiter::default(), ANY_CAP, &EXEC_DECODER);
    assert_eq!(
        (wrong_way.records.len(), wrong_way.refused, wrong_way.first_refused_len),
        (0, 1, Some(FILE_RECORD_BYTES))
    );
    assert_ne!(EXEC_RECORD_BYTES, FILE_RECORD_BYTES);
    Ok(())
}


#[test]
fn a_storm_that_fills_the_file_ring_is_kept_whole_and_never_touches_the_exec_limiter() -> Result<(), Box<dyn Error>> {
    let mut file_limiter = Limiter::default();
    let mut exec_limiter = Limiter::default();
    let storm = FILE_RING_BYTES / FILE_RING_ENTRY_BYTES;
    let mut writes = (0..storm).map(|pid| raw_file(pid as u32, 1, b"/tmp/storm"));
    let files = decode_batch(&mut writes, &mut file_limiter, MAX_FILE_DRAIN_PER_POLL, &FILE_DECODER);
    assert_eq!((files.records.len(), files.limited, files.limited_uid), (storm, 0, None));
    let mut execs = vec![raw(1, 1), raw(SECOND_PID, 1)].into_iter();
    let exec = decode_batch(&mut execs, &mut exec_limiter, ANY_CAP, &EXEC_DECODER);
    assert_eq!((exec.records.len(), exec.limited), (EXEC_PAIR, 0));
    assert_eq!(exec_limiter.dropped, 0);
    let recursion = (&mut 0, FdinfoRead::Counted(0));
    let (drained, warning) = finish_drain(FILE_NAME, files, MAX_FILE_DRAIN_PER_POLL, &mut 0, Some(0), EXEC_EVENTS, recursion);
    assert_eq!((drained.report.more_pending, warning), (false, None));
    Ok(())
}


const KERNEL_SOURCE: &str = include_str!("../ebpf/src/main.rs");


const BYTES_PER_MIB: usize = 1024 * 1024;


#[test]
fn the_file_ring_is_sized_in_the_kernel_and_the_host_drains_all_of_it_every_poll() -> Result<(), Box<dyn Error>> {
    let mebibytes = FILE_RING_BYTES / BYTES_PER_MIB;
    assert!(KERNEL_SOURCE.contains(&format!("const FILE_RING_BYTES: u32 = {mebibytes} * 1024 * 1024;")));
    assert!(KERNEL_SOURCE.contains("static FILE_EVENTS: RingBuf = RingBuf::with_byte_size(FILE_RING_BYTES, 0);"));
    assert_eq!(FILE_RING_BYTES, (mebibytes * BYTES_PER_MIB).next_power_of_two());
    let entries = FILE_RING_BYTES / FILE_RING_ENTRY_BYTES;
    assert_eq!(MAX_FILE_DRAIN_PER_POLL, (entries + 1).next_power_of_two());
    Ok(())
}


#[test]
fn the_kernel_keeps_a_quarter_of_the_file_ring_for_root_and_the_decoy_ring_for_everyone() -> Result<(), Box<dyn Error>> {
    assert!(KERNEL_SOURCE.contains("const USER_FILE_RING_BYTES: u64 = (FILE_RING_BYTES - FILE_RING_BYTES.wrapping_shr(ROOT_PART_SHIFT)) as u64;"));
    assert!(KERNEL_SOURCE.contains("const ROOT_PART_SHIFT: u32 = 2;"));
    let refused =
        "        } else if decoy.is_none() && kept_for_root(&FILE_EVENTS, USER_FILE_RING_BYTES, charged) {\n            count_drop(&FILE_DROPS);\n";
    assert!(KERNEL_SOURCE.contains(refused));
    Ok(())
}


const AGENT_SOURCE: &str = include_str!("../../agent-linux/src/file_events.rs");


const NOACCOUNT_LINE: &str = "const FMODE_NOACCOUNT: u32 = 0x2000_0000;";


#[test]
fn the_kernel_charges_the_second_record_of_an_overlay_to_the_users_by_the_bit_the_agent_reads() -> Result<(), Box<dyn Error>> {
    assert!(KERNEL_SOURCE.contains(&format!("\n{NOACCOUNT_LINE}\n")));
    assert!(AGENT_SOURCE.contains(&format!("\npub {NOACCOUNT_LINE}\n")));
    assert!(KERNEL_SOURCE.contains("    let charged = is_user() || mode & FMODE_NOACCOUNT != 0;\n"));
    assert!(KERNEL_SOURCE.contains("    if kept_for_root(&EXEC_EVENTS, USER_RING_BYTES, is_user()) {\n"));
    Ok(())
}


#[test]
fn a_file_poll_that_reaches_its_cap_stops_there_and_says_so() -> Result<(), Box<dyn Error>> {
    let flood = MAX_FILE_DRAIN_PER_POLL + 1;
    let mut writes = (0..flood).map(|pid| raw_file(pid as u32, 1, b"/tmp/storm"));
    let files = decode_batch(&mut writes, &mut Limiter::default(), MAX_FILE_DRAIN_PER_POLL, &FILE_DECODER);
    assert_eq!((files.read, files.records.len()), (MAX_FILE_DRAIN_PER_POLL, MAX_FILE_DRAIN_PER_POLL));
    let recursion = (&mut 0, FdinfoRead::Counted(0));
    let (drained, warning) = finish_drain(FILE_NAME, files, MAX_FILE_DRAIN_PER_POLL, &mut 0, Some(1), EXEC_EVENTS, recursion);
    assert_eq!((drained.report.more_pending, drained.report.limited), (true, 0));
    assert!(warning.as_deref().is_some_and(|text| text.ends_with("more_pending=true")), "{warning:?}");
    assert_eq!(writes.count(), 1);
    Ok(())
}


#[test]
fn a_decoder_budget_is_the_one_the_batch_enforces() -> Result<(), Box<dyn Error>> {
    let small = Decoder {
        per_second: CUSTOM_BUDGET,
        ..FILE_DECODER
    };
    let mut source = (0..ANY_CAP).map(|pid| raw_file(pid as u32, 1, b"/x"));
    let batch = decode_batch(&mut source, &mut Limiter::default(), ANY_CAP, &small);
    assert_eq!(batch.records.len(), usize::try_from(CUSTOM_BUDGET)?);
    assert_eq!(batch.limited, u64::try_from(ANY_CAP)? - u64::from(CUSTOM_BUDGET));
    Ok(())
}


fn exec_report_of(drains: &[ProbeDrain]) -> Vec<DrainReport> {
    drains
        .iter()
        .filter_map(|entry| match &entry.drained {
            ProbeDrained::Exec(drained) => Some(drained.report),
            ProbeDrained::File(_) | ProbeDrained::Cgroup(_) => None,
        })
        .collect()
}


fn file_only() -> Vec<ProbeDrain> {
    vec![ProbeDrain {
        name: "file",
        drained: ProbeDrained::File(Drained {
            records: Vec::new(),
            report: report(KernelDropped::Counted(0)),
        }),
        own_skipped: Some(KernelDropped::Counted(0)),
        decoy_hits: None,
        decoy_drained: None,
    }]
}


#[test]
fn a_poll_without_an_exec_entry_is_delivered_with_an_unknown_exec_drain() -> Result<(), Box<dyn Error>> {
    let stop = AtomicBool::new(false);
    let mut seen = Vec::new();
    let done = poll_loop(&stop, 1, &mut file_only, &mut |drains| seen.push(drains), &mut |_| {});
    assert_eq!(done, 1);
    let delivered = seen.first().ok_or("nothing delivered")?;
    let names: Vec<&str> = delivered.iter().map(|entry| entry.name).collect();
    assert_eq!(names, vec![EXEC_NAME, "file"]);
    let reports = exec_report_of(delivered);
    let exec = reports.first().ok_or("no exec report")?;
    assert_eq!(exec.kernel_dropped, KernelDropped::Unknown);
    assert_eq!(exec.recursion_misses, RecursionMisses::Unknown);
    assert_eq!(exec.delivered, 0);
    let kept = with_exec(pending_drain());
    assert_eq!(kept.len(), 1);
    assert_eq!(
        exec_report_of(&kept).first().map(|found| found.kernel_dropped),
        Some(KernelDropped::Counted(0))
    );
    Ok(())
}


#[derive(Debug, Eq, PartialEq)]
struct StepFailure;


#[test]
fn the_attach_comes_before_the_attached_report_and_both_before_the_first_poll() -> Result<(), Box<dyn Error>> {
    let stop = AtomicBool::new(false);
    let order = std::cell::RefCell::new(Vec::new());
    let polls = run_steps(
        &stop,
        &mut || {
            order.borrow_mut().push("prepare");
            Ok::<u32, StepFailure>(0)
        },
        &mut |_| {
            order.borrow_mut().push("attach");
            Ok(())
        },
        &mut |_| order.borrow_mut().push("attached"),
        &mut |_| {
            order.borrow_mut().push("poll");
            THREE_POLLS
        },
    );
    assert_eq!(polls, Ok(THREE_POLLS));
    assert_eq!(*order.borrow(), vec!["prepare", "attach", "attached", "poll"]);
    Ok(())
}


#[test]
fn a_stop_seen_after_the_prepare_attaches_nothing_and_reports_nothing() -> Result<(), Box<dyn Error>> {
    let stop = AtomicBool::new(true);
    let order = std::cell::RefCell::new(Vec::new());
    let polls = run_steps(
        &stop,
        &mut || {
            order.borrow_mut().push("prepare");
            Ok::<u32, StepFailure>(0)
        },
        &mut |_| {
            order.borrow_mut().push("attach");
            Ok(())
        },
        &mut |_| order.borrow_mut().push("attached"),
        &mut |_| {
            order.borrow_mut().push("poll");
            1
        },
    );
    assert_eq!(polls, Ok(0));
    assert_eq!(*order.borrow(), vec!["prepare"]);
    Ok(())
}


#[test]
fn a_failing_prepare_or_attach_is_the_whole_failure_and_nothing_follows() -> Result<(), Box<dyn Error>> {
    let stop = AtomicBool::new(false);
    let mut later = 0;
    let prepared = run_steps(
        &stop,
        &mut || Err::<u32, StepFailure>(StepFailure),
        &mut |_| Ok(()),
        &mut |_| later += 1,
        &mut |_| 1,
    );
    assert_eq!(prepared, Err(StepFailure));
    let attached = run_steps(
        &stop,
        &mut || Ok::<u32, StepFailure>(0),
        &mut |_| Err(StepFailure),
        &mut |_| later += 1,
        &mut |_| 1,
    );
    assert_eq!(attached, Err(StepFailure));
    assert_eq!(later, 0);
    Ok(())
}


#[test]
fn a_failed_read_of_the_own_skip_map_is_unknown_never_zero_and_a_lower_value_is_named() -> Result<(), Box<dyn Error>> {
    let mut baseline = 0;
    assert_eq!(own_skipped(&mut baseline, Ok::<u64, ()>(THREE)), KernelDropped::Counted(THREE));
    assert_eq!(own_skipped(&mut baseline, Ok::<u64, ()>(THREE + 1)), KernelDropped::Counted(1));
    assert_eq!(own_skipped(&mut baseline, Err::<u64, ()>(())), KernelDropped::Unknown);
    assert_eq!(baseline, THREE + 1);
    assert_eq!(own_skipped(&mut baseline, Ok::<u64, ()>(1)), KernelDropped::CounterWentDown);
    assert_eq!(baseline, 1);
    Ok(())
}


#[test]
fn the_missing_exec_drain_carries_no_own_skip_count() -> Result<(), Box<dyn Error>> {
    let filled = with_exec(file_only());
    assert_eq!(filled.first().map(|entry| entry.own_skipped), Some(None));
    assert_eq!(filled.get(1).map(|entry| entry.own_skipped), Some(Some(KernelDropped::Counted(0))));
    Ok(())
}


const FLOODER: u32 = 1000;


const NEIGHBOUR: u32 = 1001;


const FLOOD: u32 = 2000;


const ROOT_PART: u32 = 250;


const USERS_PART: u32 = 750;


const USER_PART: u32 = 700;


const START_NS: u64 = 5 * NANOS_PER_SECOND;


const EARLIER_NS: u64 = 2 * NANOS_PER_SECOND;


const MANY_UIDS: u32 = 1000;


const RECORDS_EACH: u32 = 2;


const DRAIN_UIDS: u32 = 2047;


const LATE_UID: u32 = 1500;


const DRAINS: u32 = 4;


fn burst(uid: u32, count: u32, monotonic_ns: u64) -> Vec<Vec<u8>> {
    (0..count).map(|pid| raw_by(uid, pid, monotonic_ns)).collect()
}


fn drain_all(limiter: &mut Limiter, records: Vec<Vec<u8>>) -> Batch {
    let every = records.len();
    decode_batch(&mut records.into_iter(), limiter, every, &EXEC_DECODER)
}


fn kept_of(batch: &Batch, uid: u32) -> u32 {
    batch.records.iter().filter(|record| record.uid == uid).map(|_| 1).sum()
}


#[test]
fn one_user_who_floods_is_held_to_his_share_and_root_keeps_its_part() -> Result<(), Box<dyn Error>> {
    let mut limiter = Limiter::default();
    let records = [burst(FLOODER, FLOOD, START_NS), burst(ROOT_UID, ROOT_PART, START_NS)].concat();
    let batch = drain_all(&mut limiter, records);
    assert_eq!(kept_of(&batch, FLOODER), USER_PART);
    assert_eq!(kept_of(&batch, ROOT_UID), ROOT_PART);
    let lost = u64::from(FLOOD - USER_PART);
    assert_eq!(batch.limited, lost);
    assert_eq!(batch.limited_uid, Some(LimitedUid { uid: FLOODER, count: lost }));
    Ok(())
}


#[test]
fn many_users_together_never_take_the_part_of_root() -> Result<(), Box<dyn Error>> {
    let mut limiter = Limiter::default();
    let users = (FLOODER..FLOODER + MANY_UIDS)
        .flat_map(|uid| burst(uid, RECORDS_EACH, START_NS))
        .collect::<Vec<_>>();
    let batch = drain_all(&mut limiter, [users, burst(ROOT_UID, ROOT_PART, START_NS)].concat());
    assert_eq!(kept_of(&batch, ROOT_UID), ROOT_PART);
    assert_eq!(batch.records.len(), usize::try_from(USERS_PART + ROOT_PART)?);
    assert_eq!(limiter.by_uid.values().sum::<u32>(), USERS_PART);
    assert_eq!(batch.limited, u64::from(MANY_UIDS * RECORDS_EACH - USERS_PART));
    Ok(())
}


#[test]
fn a_user_at_his_limit_leaves_the_rest_of_the_users_part_to_another() -> Result<(), Box<dyn Error>> {
    let mut limiter = Limiter::default();
    let rest = USERS_PART - USER_PART;
    let batch = drain_all(&mut limiter, [burst(FLOODER, FLOOD, START_NS), burst(NEIGHBOUR, rest, START_NS)].concat());
    assert_eq!(kept_of(&batch, FLOODER), USER_PART);
    assert_eq!(kept_of(&batch, NEIGHBOUR), rest);
    Ok(())
}


#[test]
fn root_alone_takes_the_whole_budget_and_no_more() -> Result<(), Box<dyn Error>> {
    let mut limiter = Limiter::default();
    let batch = drain_all(&mut limiter, burst(ROOT_UID, MAX_EXEC_EVENTS_PER_SECOND + 1, START_NS));
    assert_eq!(kept_of(&batch, ROOT_UID), MAX_EXEC_EVENTS_PER_SECOND);
    assert_eq!((batch.limited, batch.limited_uid), (1, Some(LimitedUid { uid: ROOT_UID, count: 1 })));
    assert!(limiter.by_uid.is_empty());
    Ok(())
}


#[test]
fn the_shares_last_across_the_drains_of_one_window_and_start_again_in_the_next() -> Result<(), Box<dyn Error>> {
    let mut limiter = Limiter::default();
    let kept: u32 = (0..DRAINS)
        .map(|_| kept_of(&drain_all(&mut limiter, burst(FLOODER, FLOOD, START_NS)), FLOODER))
        .sum();
    assert_eq!(kept, USER_PART);
    let last = drain_all(&mut limiter, burst(FLOODER, FLOOD, START_NS + NANOS_PER_SECOND - 1));
    assert_eq!(kept_of(&last, FLOODER), 0);
    let users = [
        burst(FLOODER, FLOOD, START_NS + NANOS_PER_SECOND),
        burst(NEIGHBOUR, FLOOD, START_NS + NANOS_PER_SECOND),
    ]
    .concat();
    let next = drain_all(&mut limiter, users);
    assert_eq!(kept_of(&next, FLOODER), USER_PART);
    assert_eq!(kept_of(&next, NEIGHBOUR), USERS_PART - USER_PART);
    let quiet = drain_all(&mut limiter, burst(FLOODER, 1, START_NS + EARLIER_NS));
    assert_eq!((quiet.records.len(), quiet.limited, quiet.limited_uid), (1, 0, None));
    assert_eq!(limiter.by_uid.into_iter().collect::<Vec<_>>(), [(FLOODER, 1)]);
    Ok(())
}


#[test]
fn a_record_whose_time_goes_back_opens_no_window_and_is_counted() -> Result<(), Box<dyn Error>> {
    let mut limiter = Limiter::default();
    let records = [
        burst(FLOODER, FLOOD, START_NS),
        burst(FLOODER, FLOOD, START_NS - EARLIER_NS),
        burst(FLOODER, FLOOD, 0),
        vec![vec![FILL; SHORT_LENGTH]],
        burst(ROOT_UID, FLOOD, START_NS - EARLIER_NS),
    ]
    .concat();
    let batch = drain_all(&mut limiter, records);
    assert_eq!(kept_of(&batch, FLOODER), USER_PART);
    assert_eq!(kept_of(&batch, ROOT_UID), MAX_EXEC_EVENTS_PER_SECOND - USER_PART);
    assert_eq!(limiter.window_start_ns, START_NS);
    assert_eq!(
        u64::try_from(batch.records.len())? + batch.limited + batch.refused,
        u64::try_from(batch.read)?
    );
    Ok(())
}


#[test]
fn the_shipped_shares_are_for_exec_only_and_a_file_flood_names_no_uid() -> Result<(), Box<dyn Error>> {
    let shares = EXEC_DECODER.shares.ok_or("the exec decoder has no shares")?;
    assert_eq!((shares.all_users, shares.one_user), (USERS_PART, USER_PART));
    assert_eq!(
        (MAX_NON_ROOT_EXEC_EVENTS_PER_SECOND, MAX_USER_EXEC_EVENTS_PER_SECOND),
        (USERS_PART, USER_PART)
    );
    assert_eq!(EXEC_DECODER.per_second, USERS_PART + ROOT_PART);
    assert!(CGROUP_DECODER.shares.is_none() && DECOY_DECODER.shares.is_none());
    let mut writes = (0..FLOOD).map(|pid| raw_file_by(FLOODER, pid, START_NS, b"/tmp/a"));
    let files = decode_batch(&mut writes, &mut Limiter::default(), usize::try_from(FLOOD)?, &FILE_DECODER);
    assert_eq!(
        (files.records.len(), files.limited, files.limited_uid),
        (usize::try_from(FLOOD)?, 0, None)
    );
    Ok(())
}


#[test]
fn the_uid_named_is_the_one_refused_the_most_and_a_tie_gives_the_lowest() -> Result<(), Box<dyn Error>> {
    let mut limiter = Limiter::default();
    drain_all(&mut limiter, burst(ROOT_UID, MAX_EXEC_EVENTS_PER_SECOND, START_NS));
    let once_each = (1..=DRAIN_UIDS).rev().flat_map(|uid| burst(uid, 1, START_NS)).collect::<Vec<_>>();
    let tied = drain_all(&mut limiter, once_each.clone());
    assert_eq!(tied.limited_uid, Some(LimitedUid { uid: 1, count: 1 }));
    let named = drain_all(&mut limiter, [once_each, burst(LATE_UID, 1, START_NS)].concat());
    assert_eq!(named.read, MAX_DRAIN_PER_POLL);
    assert_eq!(
        named.limited_uid,
        Some(LimitedUid {
            uid: LATE_UID,
            count: u64::from(RECORDS_EACH)
        })
    );
    Ok(())
}


#[test]
fn the_warning_names_the_uid_most_limited() -> Result<(), Box<dyn Error>> {
    let mut limiter = Limiter::default();
    let batch = drain_all(&mut limiter, burst(FLOODER, FLOOD, START_NS));
    let lost = FLOOD - USER_PART;
    let recursion = (&mut 0, FdinfoRead::Counted(0));
    let (_, warning) = finish_drain(EXEC_NAME, batch, MAX_DRAIN_PER_POLL, &mut 0, Some(0), EXEC_EVENTS, recursion);
    let expected = format!(" limited={lost} limited_uid={FLOODER} limited_uid_count={lost} kernel_dropped=0 ");
    assert!(warning.as_deref().is_some_and(|text| text.contains(&expected)), "{warning:?}");
    Ok(())
}


#[test]
fn a_decoder_without_shares_gives_one_user_the_whole_budget() -> Result<(), Box<dyn Error>> {
    let open = Decoder {
        shares: None,
        ..EXEC_DECODER
    };
    let mut records = burst(FLOODER, FLOOD, START_NS).into_iter();
    let batch = decode_batch(&mut records, &mut Limiter::default(), usize::try_from(FLOOD)?, &open);
    assert_eq!(kept_of(&batch, FLOODER), MAX_EXEC_EVENTS_PER_SECOND);
    assert_eq!(batch.limited_uid, None);
    Ok(())
}
