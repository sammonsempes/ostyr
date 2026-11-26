#![cfg(unix)]

#[path = "support/logging.rs"]
mod logging;
#[path = "support/types.rs"]
mod types;


use site_collector::flow_model::FlowLimits;
use site_collector::listen::open_runtime;
use site_collector::listen_model::{
    ListenerKind, ListenerSettings, Runtime, DEFAULT_BURST, DEFAULT_FORWARD_BATCH_RECORDS, DEFAULT_MAX_SOURCES, DEFAULT_RATE_PER_SECOND,
    DEFAULT_SOURCE_SHARE_PERCENT,
};
use site_collector::model::DEFAULT_UNKNOWN_SHARE_PERCENT;
use site_collector::serve::{
    absolute_target, drops_of, forward_tick, log_exit, log_rcvbuf, log_spool_drops, parse_rcvbuf_errors, rcvbuf_errors_of, udp_rcvbuf_errors,
};
use site_collector::serve_model::{SpoolDrops, TickMarks};
use site_collector::spool::{append, open_spool};
use site_collector::spool_model::{Priority, SpoolConfig, MAX_FRAME_BYTES, MAX_PAYLOAD_BYTES};
use std::fs;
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


const COUNTER: u64 = 42;


const LINE: &str = "<34>1 2003-10-11T22:14:15.003Z mymachine.example.com su - ID47 - hello";


const SNMP_TEXT: &str = "Ip: Forwarding DefaultTTL\nIp: 1 64\nUdp: InDatagrams NoPorts InErrors OutDatagrams RcvbufErrors SndbufErrors InCsumErrors\nUdp: 10 2 0 7 42 0 0\nUdpLite: InDatagrams RcvbufErrors\nUdpLite: 1 99\n";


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


fn rising() -> Option<u64> {
    Some(NINE)
}


fn flat() -> Option<u64> {
    Some(FIVE)
}


fn absent() -> Option<u64> {
    None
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
    let mut marks = TickMarks::default();
    let ((), warned) = logging::captured(|| forward_tick(&mut runtime, None, DEFAULT_FORWARD_BATCH_RECORDS, &mut marks, flat));
    assert!(
        warned.contains("WARN") && warned.contains("the spool is full: records were dropped"),
        "{warned}"
    );
    assert!(warned.contains(&format!("low={}", dropped.low)), "{warned}");
    assert_eq!(
        marks,
        TickMarks {
            drops: dropped,
            rcvbuf: Some(FIVE)
        }
    );
    let ((), quiet) = logging::captured(|| forward_tick(&mut runtime, None, DEFAULT_FORWARD_BATCH_RECORDS, &mut marks, flat));
    assert!(quiet.is_empty(), "{quiet}");
    Ok(())
}


#[test]
fn a_tick_with_an_agent_spool_forwards_and_names_the_template_counters() -> TestResult {
    let dir = TempDir::new()?;
    let mut runtime = runtime_in(dir.path())?;
    append(&mut runtime.spool, Priority::High, LINE.as_bytes())?;
    let agent_spool = dir.path().join("agent.spool");
    let mut marks = TickMarks::default();
    let ((), logged) = logging::captured(|| forward_tick(&mut runtime, Some(&agent_spool), DEFAULT_FORWARD_BATCH_RECORDS, &mut marks, absent));
    assert!(fs::read_to_string(&agent_spool)?.contains("hello"));
    assert!(
        logged.contains("forward pass") && logged.contains("templates=\"TemplateStats"),
        "{logged}"
    );
    assert!(!logged.contains("spool is full"), "{logged}");
    assert_eq!(marks.rcvbuf, None);
    Ok(())
}


#[test]
fn a_rise_of_the_kernel_receive_buffer_counter_is_logged_once() -> TestResult {
    let dir = TempDir::new()?;
    let mut runtime = runtime_in(dir.path())?;
    let mut marks = TickMarks {
        rcvbuf: Some(FIVE),
        ..TickMarks::default()
    };
    let ((), warned) = logging::captured(|| forward_tick(&mut runtime, None, DEFAULT_FORWARD_BATCH_RECORDS, &mut marks, rising));
    assert!(warned.contains("UDP receive buffer full") && warned.contains("lost=4"), "{warned}");
    assert_eq!(marks.rcvbuf, Some(NINE));
    let ((), none) = logging::captured(|| forward_tick(&mut runtime, None, DEFAULT_FORWARD_BATCH_RECORDS, &mut marks, absent));
    assert!(none.is_empty(), "{none}");
    assert_eq!(marks.rcvbuf, Some(NINE));
    Ok(())
}


#[test]
fn the_delta_loggers_say_nothing_without_a_rise() -> TestResult {
    let ((), quiet) = logging::captured(|| {
        log_spool_drops(SpoolDrops { low: TWO, high: 1 }, SpoolDrops { low: TWO, high: 1 });
        log_rcvbuf(Some(NINE), Some(FIVE));
        log_rcvbuf(None, Some(FIVE));
        log_rcvbuf(Some(FIVE), None);
    });
    assert!(quiet.is_empty(), "{quiet}");
    let ((), high) = logging::captured(|| log_spool_drops(SpoolDrops::default(), SpoolDrops { low: 0, high: THREE }));
    assert!(high.contains("high=3") && high.contains("low=0"), "{high}");
    Ok(())
}


#[test]
fn the_kernel_counter_is_read_from_the_udp_lines_only() -> TestResult {
    assert_eq!(parse_rcvbuf_errors(SNMP_TEXT), Some(COUNTER));
    assert_eq!(parse_rcvbuf_errors(""), None);
    assert_eq!(parse_rcvbuf_errors("Udp: InDatagrams RcvbufErrors\n"), None);
    assert_eq!(parse_rcvbuf_errors("Udp: InDatagrams\nUdp: 1\n"), None);
    assert_eq!(parse_rcvbuf_errors("Udp: InDatagrams RcvbufErrors\nUdp: 1\n"), None);
    let (bad_number, noted) = logging::captured(|| parse_rcvbuf_errors("Udp: InDatagrams RcvbufErrors\nUdp: 1 many\n"));
    assert_eq!(bad_number, None);
    assert!(noted.contains("not a number"), "{noted}");
    let dir = TempDir::new()?;
    let file = dir.path().join("snmp");
    fs::write(&file, SNMP_TEXT)?;
    assert_eq!(rcvbuf_errors_of(&file), Some(COUNTER));
    let (missing, unread) = logging::captured(|| rcvbuf_errors_of(&dir.path().join("missing")));
    assert_eq!(missing, None);
    assert!(unread.contains("cannot be read"), "{unread}");
    assert!(udp_rcvbuf_errors().is_some());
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
    let ((), logged) = logging::captured(|| log_exit(&runtime, 0));
    assert!(logged.contains("templates=") && logged.contains("refused_templates"), "{logged}");
    Ok(())
}


#[test]
fn a_tick_forwards_more_than_one_batch_so_it_keeps_up_with_the_admission_rate() -> TestResult {
    let dir = TempDir::new()?;
    let mut runtime = runtime_in(dir.path())?;
    (0..RECORDS).try_for_each(|_| append(&mut runtime.spool, Priority::High, LINE.as_bytes()).map(|_| ()))?;
    let agent_spool = dir.path().join("agent.spool");
    let mut marks = TickMarks::default();
    forward_tick(&mut runtime, Some(&agent_spool), SMALL_BATCH, &mut marks, absent);
    assert_eq!(fs::read_to_string(&agent_spool)?.lines().count(), RECORDS);
    Ok(())
}
