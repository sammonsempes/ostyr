use crate::logging;
use crate::types::TestResult;
use arc_swap::ArcSwap;
use site_collector::error::DropsUnavailable;
use site_collector::flow_model::FlowLimits;
use site_collector::listen::count_reason;
use site_collector::listen::drain_queue;
use site_collector::listen::open_runtime;
use site_collector::listen_model::{Bound, ListenerStats, SharedSocket, READ_TIMEOUT_MS};
use site_collector::listen_model::{
    ListenerKind, ListenerSettings, Runtime, DEFAULT_BURST, DEFAULT_FORWARD_BATCH_RECORDS, DEFAULT_MAX_SOURCES, DEFAULT_RATE_PER_SECOND,
    DEFAULT_SOURCE_SHARE_PERCENT,
};
use site_collector::model::DropReason;
use site_collector::model::DEFAULT_UNKNOWN_SHARE_PERCENT;
use site_collector::serve::{
    absolute_target, admission_drops, drain_at_stop, drops_of, forward_tick, log_admission_drops, log_exit, log_losses, log_spool_drops,
    unix_millis_now,
};
use site_collector::serve_model::{
    AdmissionDrops, KernelMark, SocketDrops, SpoolDrops, TickMarks, ADMISSION_LOSSES, MAX_DRAIN_READS, MAX_TABLE_READS, NON_LOSS_FIELDS,
    OWN_LOG_LOSS_FIELDS,
};
use site_collector::spool::{append, open_spool, read_from};
use site_collector::spool_model::{Priority, SpoolConfig, MAX_FRAME_BYTES, MAX_PAYLOAD_BYTES};
use site_collector::syslog_frame::decode_syslog_frame;
use std::fs;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;


const SEGMENTS_IN_TOTAL: u64 = 3;


const RECORDS: usize = 8;


const FIVE: u64 = 5;


const TWO: u64 = 2;


const THREE: u64 = 3;


const SMALL_BATCH: usize = 2;


const NINE: u64 = 9;


const SEVEN: u64 = 7;


const LINE: &str = "<34>1 2003-10-11T22:14:15.003Z mymachine.example.com su - ID47 - hello";


const DISTINCT: [u64; 13] = [101, 102, 103, 104, 105, 106, 107, 108, 109, 110, 111, 112, 113];


const QUEUED: usize = 3;


const CAP: usize = 2;


const THREE_READS: usize = 3;


const YEAR: i32 = 2003;


const SOURCE_PORT: u16 = 5000;


const INODE: u64 = 77;


const OTHER_INODE: u64 = 78;


const QUEUED_BYTES: u64 = 4242;


fn settings() -> ListenerSettings {
    ListenerSettings {
        listen: "127.0.0.1:0".to_owned(),
        kind: ListenerKind::Syslog,
        flow: FlowLimits::default(),
        tenant: "acme".to_owned(),
        rate_per_second: DEFAULT_RATE_PER_SECOND,
        burst: DEFAULT_BURST,
        source_share_percent: DEFAULT_SOURCE_SHARE_PERCENT,
        unknown_share_percent: DEFAULT_UNKNOWN_SHARE_PERCENT,
        max_sources: DEFAULT_MAX_SOURCES,
        forward_batch_records: DEFAULT_FORWARD_BATCH_RECORDS,
        drop_unknown: false,
        sources: Vec::new(),
        audit_file: None,
        spool_dir: None,
        agent_spool_file: None,
        heartbeat_file: None,
        bind_failed: Arc::default(),
    }
}


fn runtime_in(dir: &Path) -> Result<Runtime, Box<dyn std::error::Error>> {
    let spool_dir = dir.join("spool");
    fs::create_dir_all(&spool_dir)?;
    let spool = open_spool(
        &spool_dir,
        SpoolConfig {
            segment_max_bytes: MAX_FRAME_BYTES,
            total_max_bytes: MAX_FRAME_BYTES * SEGMENTS_IN_TOTAL,
        },
    )?;
    Ok(open_runtime(Arc::new(settings()), spool)?)
}


fn rising(_socket: &UdpSocket) -> Result<SocketDrops, DropsUnavailable> {
    Ok(SocketDrops { inode: INODE, drops: NINE })
}


fn flat(_socket: &UdpSocket) -> Result<SocketDrops, DropsUnavailable> {
    Ok(SocketDrops { inode: INODE, drops: FIVE })
}


fn rebound(_socket: &UdpSocket) -> Result<SocketDrops, DropsUnavailable> {
    Ok(SocketDrops {
        inode: OTHER_INODE,
        drops: 1,
    })
}


fn absent(_socket: &UdpSocket) -> Result<SocketDrops, DropsUnavailable> {
    Err(DropsUnavailable::NotListed { reads: MAX_TABLE_READS })
}


fn socket() -> io::Result<Arc<Bound>> {
    let socket = UdpSocket::bind("127.0.0.1:0")?;
    socket.set_read_timeout(Some(Duration::from_millis(READ_TIMEOUT_MS)))?;
    Ok(Arc::new(Bound {
        listen: "127.0.0.1:0".to_owned(),
        socket,
        named: AtomicU64::new(0),
    }))
}


fn shared_of(bound: &Arc<Bound>) -> SharedSocket {
    SharedSocket {
        bound: ArcSwap::new(Arc::clone(bound)),
        rebind_failures: AtomicU64::new(0),
        kind: ListenerKind::Syslog,
        swap_lost: AtomicU64::new(0),
    }
}


fn queue_datagrams(bound: &Bound, count: usize) -> TestResult {
    let sender = UdpSocket::bind("127.0.0.1:0")?;
    let target = bound.socket.local_addr()?;
    (0..count).try_for_each(|_| sender.send_to(LINE.as_bytes(), target).map(|_| ()))?;
    Ok(())
}


fn source() -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, SOURCE_PORT))
}


fn fill_past_the_cap(runtime: &mut Runtime) -> TestResult {
    let payload = vec![b'x'; MAX_PAYLOAD_BYTES];
    (0..RECORDS).try_for_each(|_| append(&mut runtime.spool, Priority::Low, &payload).map(|_| ()))?;
    Ok(())
}


#[test]
fn spool_cap_drops_are_logged_by_name_when_there_is_no_agent_spool() -> TestResult {
    let dir = TempDir::new()?;
    let mut runtime = runtime_in(dir.path())?;
    fill_past_the_cap(&mut runtime)?;
    let dropped = drops_of(&runtime.spool);
    assert!(dropped.low > 0, "{dropped:?}");
    let socket = socket()?;
    let mut marks = TickMarks::default();
    let ((), warned) = logging::captured(|| forward_tick(&mut runtime, None, DEFAULT_FORWARD_BATCH_RECORDS, &mut marks, (&socket, flat)));
    assert!(
        warned.contains("WARN") && warned.contains("the spool is full: records were dropped"),
        "{warned}"
    );
    assert!(warned.contains(&format!("low={}", dropped.low)), "{warned}");
    assert_eq!(marks.spool, dropped);
    assert_eq!(marks.kernel, KernelMark::Counted(SocketDrops { inode: INODE, drops: FIVE }));
    let ((), quiet) = logging::captured(|| forward_tick(&mut runtime, None, DEFAULT_FORWARD_BATCH_RECORDS, &mut marks, (&socket, flat)));
    assert!(quiet.is_empty(), "{quiet}");
    Ok(())
}


#[test]
fn a_tick_with_an_agent_spool_forwards_and_names_the_template_counters() -> TestResult {
    let dir = TempDir::new()?;
    let mut runtime = runtime_in(dir.path())?;
    append(&mut runtime.spool, Priority::High, LINE.as_bytes())?;
    let agent_spool = dir.path().join("agent.spool");
    let socket = socket()?;
    let mut marks = TickMarks::default();
    let ((), logged) = logging::captured(|| {
        forward_tick(
            &mut runtime,
            Some(&agent_spool),
            DEFAULT_FORWARD_BATCH_RECORDS,
            &mut marks,
            (&socket, absent),
        )
    });
    assert!(fs::read_to_string(&agent_spool)?.contains("hello"));
    assert!(
        logged.contains("forward pass") && logged.contains("templates=\"TemplateStats"),
        "{logged}"
    );
    assert!(!logged.contains("spool is full"), "{logged}");
    assert_eq!(marks.kernel, KernelMark::Unavailable);
    Ok(())
}


#[test]
fn a_rise_of_the_listener_socket_drop_counter_is_logged_by_listener_and_a_loss_of_the_counter_once() -> TestResult {
    let dir = TempDir::new()?;
    let mut runtime = runtime_in(dir.path())?;
    let swapped = socket()?;
    let socket = socket()?;
    socket.named.store(FIVE, Ordering::SeqCst);
    let mut marks = TickMarks {
        kernel: KernelMark::Counted(SocketDrops { inode: INODE, drops: FIVE }),
        ..TickMarks::default()
    };
    let ((), warned) = logging::captured(|| forward_tick(&mut runtime, None, DEFAULT_FORWARD_BATCH_RECORDS, &mut marks, (&socket, rising)));
    assert!(
        warned.contains("WARN") && warned.contains("kernel dropped datagrams of this listener"),
        "{warned}"
    );
    assert!(warned.contains("lost=4") && warned.contains("127.0.0.1:0"), "{warned}");
    assert_eq!(marks.kernel_total, NINE - FIVE);
    assert_eq!(marks.kernel, KernelMark::Counted(SocketDrops { inode: INODE, drops: NINE }));
    let ((), stopped) = logging::captured(|| forward_tick(&mut runtime, None, DEFAULT_FORWARD_BATCH_RECORDS, &mut marks, (&socket, absent)));
    assert!(stopped.contains("WARN") && stopped.contains("reporting stopped"), "{stopped}");
    assert!(stopped.contains("not in the kernel UDP socket tables"), "{stopped}");
    assert_eq!(marks.kernel, KernelMark::Unavailable);
    let ((), quiet) = logging::captured(|| forward_tick(&mut runtime, None, DEFAULT_FORWARD_BATCH_RECORDS, &mut marks, (&socket, absent)));
    assert!(quiet.is_empty(), "{quiet}");
    let ((), back) = logging::captured(|| forward_tick(&mut runtime, None, DEFAULT_FORWARD_BATCH_RECORDS, &mut marks, (&socket, flat)));
    assert!(back.contains("available again"), "{back}");
    let ((), rebind) = logging::captured(|| forward_tick(&mut runtime, None, DEFAULT_FORWARD_BATCH_RECORDS, &mut marks, (&swapped, rebound)));
    assert!(rebind.contains("lost=1"), "{rebind}");
    assert_eq!(marks.kernel_total, FIVE);
    assert_eq!(
        marks.kernel,
        KernelMark::Counted(SocketDrops {
            inode: OTHER_INODE,
            drops: 1
        })
    );
    Ok(())
}


#[test]
fn every_admission_drop_reason_is_named_in_its_own_field_once_per_pass() -> TestResult {
    let dir = TempDir::new()?;
    let mut runtime = runtime_in(dir.path())?;
    let socket = socket()?;
    let reasons = [
        DropReason::SourceRate,
        DropReason::SourceTableFull,
        DropReason::UnknownSource,
        DropReason::FlowMalformed,
        DropReason::TooLarge,
        DropReason::UnknownRate,
    ];
    reasons
        .iter()
        .enumerate()
        .for_each(|(index, reason)| (0..=index).for_each(|_| count_reason(&mut runtime.stats, *reason)));
    let mut marks = TickMarks::default();
    let ((), warned) = logging::captured(|| forward_tick(&mut runtime, None, DEFAULT_FORWARD_BATCH_RECORDS, &mut marks, (&socket, flat)));
    assert!(
        warned.contains("WARN") && warned.contains("datagrams and records dropped by admission"),
        "{warned}"
    );
    [
        "dropped_rate: 1,",
        "dropped_table_full: 2",
        "dropped_unknown: 3",
        "dropped_parse: 4",
        "dropped_too_long: 5",
        "dropped_undeclared_rate: 6",
        "127.0.0.1:0",
    ]
    .iter()
    .for_each(|field| assert!(warned.contains(field), "{field} in {warned}"));
    let ((), quiet) = logging::captured(|| forward_tick(&mut runtime, None, DEFAULT_FORWARD_BATCH_RECORDS, &mut marks, (&socket, flat)));
    assert!(!quiet.contains("admission"), "{quiet}");
    count_reason(&mut runtime.stats, DropReason::UnknownRate);
    let ((), again) = logging::captured(|| forward_tick(&mut runtime, None, DEFAULT_FORWARD_BATCH_RECORDS, &mut marks, (&socket, flat)));
    assert!(
        again.contains("dropped_undeclared_rate: 1") && again.contains("dropped_rate: 0,"),
        "{again}"
    );
    Ok(())
}


#[test]
fn each_admission_counter_alone_makes_the_line() -> TestResult {
    ADMISSION_LOSSES.iter().for_each(|(name, _count_of)| {
        let single = AdmissionDrops { losses: vec![(*name, 1)] };
        let ((), logged) = logging::captured(|| log_admission_drops("l", &single));
        assert!(logged.contains("WARN") && logged.contains(&format!("{name}: 1")), "{name}: {logged}");
    });
    let ((), quiet) = logging::captured(|| log_admission_drops("l", &AdmissionDrops::default()));
    assert!(quiet.is_empty(), "{quiet}");
    let zeros = admission_drops(&ListenerStats::default(), &ListenerStats::default());
    assert_eq!(zeros.losses.len(), ADMISSION_LOSSES.len());
    let ((), still_quiet) = logging::captured(|| log_admission_drops("l", &zeros));
    assert!(still_quiet.is_empty(), "{still_quiet}");
    let before = ListenerStats {
        dropped_rate: TWO,
        ..ListenerStats::default()
    };
    let after = ListenerStats {
        dropped_rate: THREE,
        dropped_undeclared_rate: 1,
        ..before.clone()
    };
    let shown = admission_drops(&before, &after).to_string();
    assert!(
        shown.contains("dropped_rate: 1,") && shown.contains("dropped_undeclared_rate: 1"),
        "{shown}"
    );
    assert!(shown.contains("dropped_parse: 0"), "{shown}");
    Ok(())
}


#[test]
fn segments_the_spool_lost_are_named_per_pass() -> TestResult {
    let ((), missing) = logging::captured(|| {
        log_spool_drops(
            SpoolDrops::default(),
            SpoolDrops {
                missing_segments: TWO,
                ..SpoolDrops::default()
            },
        )
    });
    assert!(
        missing.contains("WARN") && missing.contains("missing_segments=2") && missing.contains("lost track"),
        "{missing}"
    );
    let ((), unlink) = logging::captured(|| {
        log_spool_drops(
            SpoolDrops::default(),
            SpoolDrops {
                unlink_failures: 1,
                ..SpoolDrops::default()
            },
        )
    });
    assert!(unlink.contains("unlink_failures=1") && !unlink.contains("spool is full"), "{unlink}");
    Ok(())
}


#[test]
fn the_delta_loggers_say_nothing_without_a_rise() -> TestResult {
    let ((), quiet) = logging::captured(|| {
        log_spool_drops(
            SpoolDrops {
                low: TWO,
                high: 1,
                ..SpoolDrops::default()
            },
            SpoolDrops {
                low: TWO,
                high: 1,
                ..SpoolDrops::default()
            },
        );
    });
    assert!(quiet.is_empty(), "{quiet}");
    let ((), high) = logging::captured(|| {
        log_spool_drops(
            SpoolDrops::default(),
            SpoolDrops {
                low: 0,
                high: THREE,
                ..SpoolDrops::default()
            },
        )
    });
    assert!(high.contains("high=3") && high.contains("low=0"), "{high}");
    Ok(())
}


#[test]
fn the_audit_target_is_absolute_and_the_exit_line_holds_the_template_counters() -> TestResult {
    assert!(absolute_target(Path::new("settings.yaml")).is_absolute());
    assert_eq!(absolute_target(Path::new("/etc/x.yaml")), Path::new("/etc/x.yaml"));
    let (kept, warned) = logging::captured(|| absolute_target(Path::new("")));
    assert_eq!(kept, Path::new(""));
    assert!(warned.contains("cannot be made absolute"), "{warned}");
    let dir = TempDir::new()?;
    let runtime = runtime_in(dir.path())?;
    let ((), logged) = logging::captured(|| log_exit(&runtime, Some(0), 0));
    assert!(logged.contains("templates=") && logged.contains("refused_templates"), "{logged}");
    assert!(logged.contains("kernel_total=0"), "{logged}");
    let ((), counted) = logging::captured(|| log_exit(&runtime, Some(SEVEN), 0));
    assert!(counted.contains("kernel_total=7"), "{counted}");
    let ((), unavailable) = logging::captured(|| log_exit(&runtime, None, 0));
    assert!(
        unavailable.contains("kernel_reporting=false") && !unavailable.contains("kernel_total"),
        "{unavailable}"
    );
    Ok(())
}


#[test]
fn the_final_pass_names_the_losses_since_the_last_one_and_adds_them_to_the_total() -> TestResult {
    let dir = TempDir::new()?;
    let mut runtime = runtime_in(dir.path())?;
    let socket = socket()?;
    let mut marks = TickMarks {
        kernel: KernelMark::Counted(SocketDrops { inode: INODE, drops: 0 }),
        ..TickMarks::default()
    };
    runtime.stats.dropped_rate = TWO;
    let ((), logged) = logging::captured(|| log_losses(&runtime, &mut marks, (&socket, rising)));
    assert!(logged.contains("lost=9") && logged.contains("rate: 2"), "{logged}");
    assert_eq!(marks.kernel_total, NINE);
    let ((), again) = logging::captured(|| log_losses(&runtime, &mut marks, (&socket, rising)));
    assert!(again.is_empty(), "{again}");
    assert_eq!(marks.kernel_total, NINE);
    Ok(())
}


#[test]
fn a_tick_forwards_more_than_one_batch_so_it_keeps_up_with_the_admission_rate() -> TestResult {
    let dir = TempDir::new()?;
    let mut runtime = runtime_in(dir.path())?;
    (0..RECORDS).try_for_each(|_| append(&mut runtime.spool, Priority::High, LINE.as_bytes()).map(|_| ()))?;
    let agent_spool = dir.path().join("agent.spool");
    let socket = socket()?;
    let mut marks = TickMarks::default();
    forward_tick(&mut runtime, Some(&agent_spool), SMALL_BATCH, &mut marks, (&socket, absent));
    assert_eq!(fs::read_to_string(&agent_spool)?.lines().count(), RECORDS);
    Ok(())
}


fn debug_value(shown: &str, name: &str) -> Option<String> {
    let prefix = format!("{name}: ");
    shown
        .lines()
        .map(str::trim)
        .find_map(|line| line.strip_prefix(&prefix))
        .map(|value| value.trim_end_matches(',').to_owned())
}


#[test]
fn every_loss_counter_of_the_listener_reaches_the_pass_warning() -> TestResult {
    let [received, accepted, rate, table_full, too_long, parse, unknown, undeclared, flows, records, over_budget, spool_errors, receive_errors] =
        DISTINCT;
    let stats = ListenerStats {
        received,
        accepted,
        dropped_rate: rate,
        dropped_table_full: table_full,
        dropped_too_long: too_long,
        dropped_parse: parse,
        dropped_unknown: unknown,
        dropped_undeclared_rate: undeclared,
        flows_accepted: flows,
        flow_records: records,
        flow_records_over_budget: over_budget,
        spool_errors,
        receive_errors,
    };
    let shown = format!("{stats:#?}");
    let drops = admission_drops(&ListenerStats::default(), &stats);
    let summed = drops.to_string();
    let ((), logged) = logging::captured(|| log_admission_drops("l", &drops));
    ADMISSION_LOSSES.iter().try_for_each(|(name, _count_of)| -> TestResult {
        let value = debug_value(&shown, name).ok_or("a listed loss is not a ListenerStats field")?;
        let text = format!("{name}: {value}");
        assert_ne!(value, "0");
        assert!(summed.split(", ").any(|entry| entry == text), "{text} in {summed}");
        assert!(logged.contains(&text), "{text} in {logged}");
        Ok(())
    })?;
    let ((), second) = logging::captured(|| log_admission_drops("l", &admission_drops(&stats, &stats)));
    assert!(second.is_empty(), "{second}");
    Ok(())
}


fn field_names<Value: std::fmt::Debug>(value: &Value) -> Vec<String> {
    format!("{value:#?}")
        .lines()
        .filter(|line| line.starts_with("    ") && !line.starts_with("     "))
        .filter_map(|line| line.trim().split(':').next().map(str::to_string))
        .collect()
}


#[test]
fn every_listener_stats_field_is_classified_exactly_once() -> TestResult {
    let admission = ADMISSION_LOSSES.iter().map(|(name, _count_of)| name.to_string());
    let mut listed: Vec<String> = admission
        .chain(
            [OWN_LOG_LOSS_FIELDS, NON_LOSS_FIELDS]
                .iter()
                .flat_map(|list| list.iter().map(|name| name.to_string())),
        )
        .collect();
    let mut actual = field_names(&ListenerStats::default());
    listed.sort();
    actual.sort();
    assert!(!actual.is_empty());
    assert_eq!(listed, actual);
    Ok(())
}


fn no_queue(_socket: &UdpSocket) -> Result<u64, DropsUnavailable> {
    Ok(0)
}


fn queued_bytes(_socket: &UdpSocket) -> Result<u64, DropsUnavailable> {
    Ok(QUEUED_BYTES)
}


fn unreadable_queue(_socket: &UdpSocket) -> Result<u64, DropsUnavailable> {
    Err(DropsUnavailable::NotListed { reads: MAX_TABLE_READS })
}


fn scripted(mut results: Vec<io::Result<usize>>) -> impl FnMut(&mut [u8]) -> io::Result<(usize, SocketAddr)> {
    move |target: &mut [u8]| {
        let next = if results.is_empty() { Ok(0) } else { results.remove(0) };
        next.map(|length| {
            let line = LINE.as_bytes();
            let copied = length.min(line.len()).min(target.len());
            target.iter_mut().zip(line.iter()).take(copied).for_each(|(slot, byte)| *slot = *byte);
            (copied, source())
        })
    }
}


#[test]
fn the_drain_reads_until_the_queue_is_empty_and_retries_an_interrupt() -> TestResult {
    let dir = TempDir::new()?;
    let mut runtime = runtime_in(dir.path())?;
    let mut buffer = vec![0u8; LINE.len() + 1];
    let mut recv = scripted(vec![
        Ok(LINE.len()),
        Err(io::Error::from(io::ErrorKind::Interrupted)),
        Ok(LINE.len()),
        Err(io::Error::from(io::ErrorKind::WouldBlock)),
        Ok(LINE.len()),
    ]);
    let (reads, logged) = logging::captured(|| drain_queue(&mut runtime, &mut buffer, &mut recv, (&|| 0, || None), &|| YEAR, MAX_DRAIN_READS));
    assert_eq!(reads, THREE_READS);
    assert_eq!(
        (runtime.stats.received, runtime.stats.accepted, runtime.stats.receive_errors),
        (TWO, TWO, 0)
    );
    assert!(logged.is_empty(), "{logged}");
    let mut timed_out = scripted(vec![Err(io::Error::from(io::ErrorKind::TimedOut)), Ok(LINE.len())]);
    assert_eq!(
        drain_queue(&mut runtime, &mut buffer, &mut timed_out, (&|| 0, || None), &|| YEAR, MAX_DRAIN_READS),
        0
    );
    Ok(())
}


#[test]
fn a_failing_read_in_the_drain_is_counted_and_logged_and_ends_it() -> TestResult {
    let dir = TempDir::new()?;
    let mut runtime = runtime_in(dir.path())?;
    let mut buffer = vec![0u8; LINE.len() + 1];
    let mut recv = scripted(vec![Err(io::Error::from(io::ErrorKind::PermissionDenied)), Ok(LINE.len())]);
    let (reads, logged) = logging::captured(|| drain_queue(&mut runtime, &mut buffer, &mut recv, (&|| 0, || None), &|| YEAR, MAX_DRAIN_READS));
    assert_eq!(reads, 0);
    assert_eq!((runtime.stats.received, runtime.stats.receive_errors), (0, 1));
    assert!(
        logged.contains("ERROR") && logged.contains("receive during the stop drain failed"),
        "{logged}"
    );
    Ok(())
}


#[test]
fn the_stop_drain_reads_the_datagrams_the_kernel_queued() -> TestResult {
    let dir = TempDir::new()?;
    let mut runtime = runtime_in(dir.path())?;
    let bound = socket()?;
    queue_datagrams(&bound, QUEUED)?;
    let ((), logged) = logging::captured(|| {
        drain_at_stop(
            &mut runtime,
            &shared_of(&bound),
            (UdpSocket::set_nonblocking, no_queue),
            (&|| 0, || None),
            MAX_DRAIN_READS,
        )
    });
    assert_eq!((runtime.stats.received, runtime.stats.accepted), (THREE, THREE));
    assert!(logged.is_empty(), "{logged}");
    Ok(())
}


#[test]
fn a_flood_that_outlasts_the_drain_cap_is_named() -> TestResult {
    let dir = TempDir::new()?;
    let mut runtime = runtime_in(dir.path())?;
    let bound = socket()?;
    queue_datagrams(&bound, QUEUED)?;
    let ((), logged) = logging::captured(|| {
        drain_at_stop(
            &mut runtime,
            &shared_of(&bound),
            (UdpSocket::set_nonblocking, queued_bytes),
            (&|| 0, || None),
            CAP,
        )
    });
    assert_eq!(runtime.stats.received, TWO);
    assert!(
        logged.contains("WARN") && logged.contains("reached its cap") && logged.contains("reads=2"),
        "{logged}"
    );
    Ok(())
}


fn refuse_nonblocking(_socket: &UdpSocket, _on: bool) -> io::Result<()> {
    Err(io::Error::from(io::ErrorKind::PermissionDenied))
}


#[test]
fn a_drain_that_cannot_go_non_blocking_is_skipped_by_name_and_reads_nothing() -> TestResult {
    let dir = TempDir::new()?;
    let mut runtime = runtime_in(dir.path())?;
    let bound = socket()?;
    queue_datagrams(&bound, QUEUED)?;
    let ((), logged) = logging::captured(|| {
        drain_at_stop(
            &mut runtime,
            &shared_of(&bound),
            (refuse_nonblocking, no_queue),
            (&|| 0, || None),
            MAX_DRAIN_READS,
        )
    });
    assert_eq!(runtime.stats.received, 0);
    assert!(logged.contains("WARN") && logged.contains("drain is skipped"), "{logged}");
    Ok(())
}


#[test]
fn the_cap_warning_carries_the_bytes_still_queued_or_why_they_are_unknown() -> TestResult {
    let dir = TempDir::new()?;
    let mut runtime = runtime_in(dir.path())?;
    let bound = socket()?;
    queue_datagrams(&bound, QUEUED)?;
    let ((), counted) = logging::captured(|| {
        drain_at_stop(
            &mut runtime,
            &shared_of(&bound),
            (UdpSocket::set_nonblocking, queued_bytes),
            (&|| 0, || None),
            CAP,
        )
    });
    assert!(counted.contains("pending_bytes=4242"), "{counted}");
    let other = socket()?;
    queue_datagrams(&other, QUEUED)?;
    let ((), unknown) = logging::captured(|| {
        drain_at_stop(
            &mut runtime,
            &shared_of(&other),
            (UdpSocket::set_nonblocking, unreadable_queue),
            (&|| 0, || None),
            CAP,
        )
    });
    assert!(
        unknown.contains("pending_bytes=unknown (") && unknown.contains("not in the kernel UDP socket tables"),
        "{unknown}"
    );
    Ok(())
}


#[test]
fn the_stop_drain_stamps_the_unix_clock_and_a_missing_one_gives_version_1() -> TestResult {
    let dir = TempDir::new()?;
    let mut runtime = runtime_in(dir.path())?;
    let mut buffer = vec![0u8; LINE.len() + 1];
    let mut recv = scripted(vec![Ok(LINE.len()), Err(io::Error::from(io::ErrorKind::WouldBlock))]);
    drain_queue(
        &mut runtime,
        &mut buffer,
        &mut recv,
        (&|| FIVE, || Some(UNIX_MS)),
        &|| YEAR,
        MAX_DRAIN_READS,
    );
    let mut again = scripted(vec![Ok(LINE.len()), Err(io::Error::from(io::ErrorKind::WouldBlock))]);
    drain_queue(&mut runtime, &mut buffer, &mut again, (&|| FIVE, || None), &|| YEAR, MAX_DRAIN_READS);
    let receipts = read_from(&runtime.spool, 0, RECORDS)?
        .iter()
        .map(|record| Ok(decode_syslog_frame(&record.payload)?.1))
        .collect::<Result<Vec<_>, Box<dyn std::error::Error>>>()?;
    assert_eq!(receipts, vec![Some(UNIX_MS), None]);
    Ok(())
}


const UNIX_MS: u64 = 1_800_000_000_123;


const FLOOR_MS: u64 = 1_700_000_000_000;


#[test]
fn the_production_unix_clock_reads_the_wall_clock() -> TestResult {
    let read = unix_millis_now().ok_or("no wall clock")?;
    assert!(read > FLOOR_MS);
    Ok(())
}
