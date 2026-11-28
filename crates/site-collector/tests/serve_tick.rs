#![cfg(unix)]

#[path = "support/logging.rs"]
mod logging;
#[path = "support/types.rs"]
mod types;


use site_collector::error::DropsUnavailable;
use site_collector::flow_model::FlowLimits;
use site_collector::listen::count_reason;
use site_collector::listen::open_runtime;
use site_collector::listen_model::ListenerStats;
use site_collector::listen_model::{
    ListenerKind, ListenerSettings, Runtime, DEFAULT_BURST, DEFAULT_FORWARD_BATCH_RECORDS, DEFAULT_MAX_SOURCES, DEFAULT_RATE_PER_SECOND,
    DEFAULT_SOURCE_SHARE_PERCENT,
};
use site_collector::model::DropReason;
use site_collector::model::DEFAULT_UNKNOWN_SHARE_PERCENT;
use site_collector::serve::{absolute_target, admission_drops, drops_of, forward_tick, log_admission_drops, log_exit, log_losses, log_spool_drops};
use site_collector::serve_model::{
    AdmissionDrops, KernelMark, SocketDrops, SpoolDrops, TickMarks, ADMISSION_LOSS_FIELDS, NON_LOSS_FIELDS, OWN_LOG_LOSS_FIELDS,
};
use site_collector::spool::{append, open_spool};
use site_collector::spool_model::{Priority, SpoolConfig, MAX_FRAME_BYTES, MAX_PAYLOAD_BYTES};
use std::fs;
use std::net::UdpSocket;
use std::path::Path;
use std::sync::Arc;
use tempfile::TempDir;
use types::TestResult;


const SEGMENTS_IN_TOTAL: u64 = 3;


const RECORDS: usize = 8;


const FIVE: u64 = 5;


const TWO: u64 = 2;


const THREE: u64 = 3;


const SMALL_BATCH: usize = 2;


const NINE: u64 = 9;


const SEVEN: u64 = 7;


const ELEVEN: u64 = 11;


const THIRTEEN: u64 = 13;


const SEVENTEEN: u64 = 17;


const LINE: &str = "<34>1 2003-10-11T22:14:15.003Z mymachine.example.com su - ID47 - hello";


const INODE: u64 = 77;


const OTHER_INODE: u64 = 78;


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
    Err(DropsUnavailable::NotListed)
}


fn socket() -> std::io::Result<UdpSocket> {
    UdpSocket::bind("127.0.0.1:0")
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
    let socket = socket()?;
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
    let ((), rebind) = logging::captured(|| forward_tick(&mut runtime, None, DEFAULT_FORWARD_BATCH_RECORDS, &mut marks, (&socket, rebound)));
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
        "{ rate: 1,",
        "table_full: 2",
        "unknown: 3",
        "parse: 4",
        "too_long: 5",
        "undeclared_rate: 6",
        "127.0.0.1:0",
    ]
    .iter()
    .for_each(|field| assert!(warned.contains(field), "{field} in {warned}"));
    let ((), quiet) = logging::captured(|| forward_tick(&mut runtime, None, DEFAULT_FORWARD_BATCH_RECORDS, &mut marks, (&socket, flat)));
    assert!(!quiet.contains("admission"), "{quiet}");
    count_reason(&mut runtime.stats, DropReason::UnknownRate);
    let ((), again) = logging::captured(|| forward_tick(&mut runtime, None, DEFAULT_FORWARD_BATCH_RECORDS, &mut marks, (&socket, flat)));
    assert!(again.contains("undeclared_rate: 1") && again.contains("rate: 0,"), "{again}");
    Ok(())
}


#[test]
fn each_admission_counter_alone_makes_the_line() -> TestResult {
    let single = [
        AdmissionDrops {
            rate: 1,
            ..AdmissionDrops::default()
        },
        AdmissionDrops {
            table_full: 1,
            ..AdmissionDrops::default()
        },
        AdmissionDrops {
            unknown: 1,
            ..AdmissionDrops::default()
        },
        AdmissionDrops {
            parse: 1,
            ..AdmissionDrops::default()
        },
        AdmissionDrops {
            too_long: 1,
            ..AdmissionDrops::default()
        },
        AdmissionDrops {
            undeclared_rate: 1,
            ..AdmissionDrops::default()
        },
        AdmissionDrops {
            flow_records_over_budget: 1,
            ..AdmissionDrops::default()
        },
    ];
    single.iter().for_each(|drops| {
        let ((), logged) = logging::captured(|| log_admission_drops("l", *drops));
        assert!(logged.contains("WARN"), "{drops:?}");
    });
    let ((), quiet) = logging::captured(|| log_admission_drops("l", AdmissionDrops::default()));
    assert!(quiet.is_empty(), "{quiet}");
    let before = ListenerStats {
        dropped_rate: TWO,
        ..ListenerStats::default()
    };
    let after = ListenerStats {
        dropped_rate: THREE,
        dropped_undeclared_rate: 1,
        ..before.clone()
    };
    assert_eq!(
        admission_drops(&before, &after),
        AdmissionDrops {
            rate: 1,
            undeclared_rate: 1,
            ..AdmissionDrops::default()
        }
    );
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
    let ((), logged) = logging::captured(|| log_exit(&runtime, 0, 0));
    assert!(logged.contains("templates=") && logged.contains("refused_templates"), "{logged}");
    assert!(logged.contains("kernel_total=0"), "{logged}");
    let ((), counted) = logging::captured(|| log_exit(&runtime, SEVEN, 0));
    assert!(counted.contains("kernel_total=7"), "{counted}");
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


#[test]
fn every_loss_counter_of_the_listener_reaches_the_pass_warning() -> TestResult {
    let stats = ListenerStats {
        received: 1,
        accepted: 1,
        dropped_rate: TWO,
        dropped_table_full: THREE,
        dropped_too_long: FIVE,
        dropped_parse: SEVEN,
        dropped_unknown: ELEVEN,
        dropped_undeclared_rate: THIRTEEN,
        flows_accepted: 1,
        flow_records: 1,
        flow_records_over_budget: SEVENTEEN,
        spool_errors: 0,
        receive_errors: 0,
    };
    let drops = admission_drops(&ListenerStats::default(), &stats);
    let expected = [
        ("rate: 2", drops.rate),
        ("table_full: 3", drops.table_full),
        ("too_long: 5", drops.too_long),
        ("parse: 7", drops.parse),
        ("unknown: 11", drops.unknown),
        ("undeclared_rate: 13", drops.undeclared_rate),
        ("flow_records_over_budget: 17", drops.flow_records_over_budget),
    ];
    let ((), logged) = logging::captured(|| log_admission_drops("l", drops));
    expected.iter().for_each(|(text, value)| {
        assert!(logged.contains(text), "{text} in {logged}");
        assert_eq!(text.rsplit(' ').next(), Some(value.to_string().as_str()));
    });
    let ((), second) = logging::captured(|| log_admission_drops("l", admission_drops(&stats, &stats)));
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
    let mut listed: Vec<String> = [ADMISSION_LOSS_FIELDS, OWN_LOG_LOSS_FIELDS, NON_LOSS_FIELDS]
        .iter()
        .flat_map(|list| list.iter().map(|name| name.to_string()))
        .collect();
    let mut actual = field_names(&ListenerStats::default());
    listed.sort();
    actual.sort();
    assert!(!actual.is_empty());
    assert_eq!(listed, actual);
    Ok(())
}


#[test]
fn the_admission_list_matches_the_fields_of_the_warning() -> TestResult {
    let mut listed: Vec<String> = ADMISSION_LOSS_FIELDS
        .iter()
        .map(|name| name.trim_start_matches("dropped_").to_string())
        .collect();
    let mut warned = field_names(&AdmissionDrops::default());
    listed.sort();
    warned.sort();
    assert_eq!(listed, warned);
    Ok(())
}
