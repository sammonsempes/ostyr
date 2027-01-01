use crate::types::TestResult;
use chrono::DateTime;
use serde_json::Value;
use site_collector::error::ParseError;
use site_collector::flow_model::FlowLimits;
use site_collector::forward::{forward_pass, receipt_moment, time_out_of_range, write_cursor};
use site_collector::forward_model::{ForwardLimits, ForwardReport};
use site_collector::listen::{handle_datagram, open_runtime};
use site_collector::listen_model::{
    ListenerKind, ListenerSettings, Runtime, DEFAULT_BURST, DEFAULT_FORWARD_BATCH_RECORDS, DEFAULT_MAX_SOURCES, DEFAULT_RATE_PER_SECOND,
    DEFAULT_SOURCE_SHARE_PERCENT,
};
use site_collector::model::DEFAULT_UNKNOWN_SHARE_PERCENT;
use site_collector::parse::{nearest_year, parse_syslog};
use site_collector::spool::{append, open_spool, spool_stats, sync_range};
use site_collector::spool_model::{Priority, SpoolConfig, MAX_FRAME_BYTES};
use site_collector::syslog_frame::encode_syslog_frame;
use site_collector::types::UnixMillis;
use std::error::Error;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use tempfile::TempDir;
use time::{Date, OffsetDateTime};


const PEER: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7));


const PORT: u16 = 5140;


const SEGMENTS: u64 = 3;


const MANY: usize = 100;


const ONE_MIB: u64 = 1 << 20;


const TWO: u64 = 2;


const THREE: u64 = 3;


const YEAR_10000: i32 = 10_000;


const NEW_YEAR: (u32, u32, u32, u32, u32) = (1, 1, 0, 0, 0);


/// Receipt, date of the line, the moment the line is given.
const DATED: &[(&str, &str, &str)] = &[
    ("2027-01-01T00:00:01Z", "Dec 31 23:59:59", "2026-12-31T23:59:59Z"),
    ("2026-12-31T23:30:00Z", "Jan  1 00:29:00", "2027-01-01T00:29:00Z"),
    ("2026-12-31T23:59:59Z", "Dec 31 23:59:59", "2026-12-31T23:59:59Z"),
    ("2027-01-01T00:00:00Z", "Jan  1 00:00:00", "2027-01-01T00:00:00Z"),
    ("2027-01-01T03:00:00Z", "Dec 31 19:00:00", "2026-12-31T19:00:00Z"),
    ("2026-12-31T19:00:00Z", "Jan  1 03:00:00", "2027-01-01T03:00:00Z"),
    ("2026-06-15T12:00:00Z", "Jun 15 20:00:00", "2026-06-15T20:00:00Z"),
    ("2026-06-15T12:00:00Z", "Jun 15 04:00:00", "2026-06-15T04:00:00Z"),
    ("2026-07-02T12:00:00Z", "Jan  1 00:00:00", "2026-01-01T00:00:00Z"),
    ("2026-07-03T12:00:00Z", "Jan  1 00:00:00", "2027-01-01T00:00:00Z"),
    ("2027-01-01T00:00:00Z", "Jul  2 13:00:00", "2026-07-02T13:00:00Z"),
    ("2027-01-01T00:00:00Z", "Jul  2 11:00:00", "2027-07-02T11:00:00Z"),
    ("2027-02-28T10:00:00Z", "Feb 28 10:00:00", "2027-02-28T10:00:00Z"),
    ("2028-02-28T10:00:00Z", "Feb 28 10:00:00", "2028-02-28T10:00:00Z"),
    ("2028-02-29T10:00:00Z", "Feb 29 10:00:00", "2028-02-29T10:00:00Z"),
    ("2028-03-01T00:00:10Z", "Feb 29 23:59:50", "2028-02-29T23:59:50Z"),
    ("2028-02-28T23:59:00Z", "Feb 29 00:59:00", "2028-02-29T00:59:00Z"),
    ("2028-08-31T10:00:00Z", "Feb 29 10:00:00", "2028-02-29T10:00:00Z"),
    ("2027-08-29T10:00:00Z", "Feb 29 10:00:00", "2028-02-29T10:00:00Z"),
    ("0001-06-01T00:00:00Z", "Jun  1 00:00:00", "0001-06-01T00:00:00Z"),
    ("9999-12-31T23:59:59Z", "Dec 31 23:59:59", "9999-12-31T23:59:59Z"),
];


/// Receipt and date of a line for which no year is near enough.
const REFUSED: &[(&str, &str)] = &[
    ("2025-03-01T10:00:00Z", "Feb 29 10:00:00"),
    ("2027-03-01T10:00:00Z", "Feb 29 10:00:00"),
    ("2028-12-01T10:00:00Z", "Feb 29 10:00:00"),
    ("2028-08-31T10:00:01Z", "Feb 29 10:00:00"),
    ("2027-08-29T09:59:59Z", "Feb 29 10:00:00"),
    ("2028-02-29T10:00:00Z", "Feb 30 10:00:00"),
    ("2027-01-01T00:00:00Z", "Feb 30 10:00:00"),
    ("2026-12-31T23:59:59Z", "Dec 32 00:00:00"),
    ("2026-12-31T23:59:59Z", "Dec 31 23:59:60"),
    ("2026-12-31T23:59:59Z", "Dec 31 24:00:00"),
];


const MONTHS: &[(&str, &str)] = &[
    ("Jan", "01"),
    ("Feb", "02"),
    ("Mar", "03"),
    ("Apr", "04"),
    ("May", "05"),
    ("Jun", "06"),
    ("Jul", "07"),
    ("Aug", "08"),
    ("Sep", "09"),
    ("Oct", "10"),
    ("Nov", "11"),
    ("Dec", "12"),
];


struct Rig {
    _dir: TempDir,
    runtime: Runtime,
    agent_spool: PathBuf,
}


fn at(text: &str) -> Result<OffsetDateTime, Box<dyn Error>> {
    Ok(OffsetDateTime::from_unix_timestamp(DateTime::parse_from_rfc3339(text)?.timestamp())?)
}


fn millis(text: &str) -> Result<Option<UnixMillis>, Box<dyn Error>> {
    Ok(Some(UnixMillis::try_from(DateTime::parse_from_rfc3339(text)?.timestamp_millis())?))
}


fn line(date: &str) -> String {
    format!("<34>{date} fw1 sshd: hello")
}


fn given(receipt: &str, date: &str) -> Result<Result<Option<i64>, ParseError>, Box<dyn Error>> {
    let moment = at(receipt)?;
    Ok(parse_syslog(line(date).as_bytes(), moment).map(|record| record.timestamp))
}


fn rig() -> Result<Rig, Box<dyn Error>> {
    let dir = TempDir::new()?;
    let spool_dir = dir.path().join("spool");
    fs::create_dir(&spool_dir)?;
    let config = SpoolConfig {
        segment_max_bytes: MAX_FRAME_BYTES,
        total_max_bytes: MAX_FRAME_BYTES * SEGMENTS,
    };
    let settings = ListenerSettings {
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
    };
    let runtime = open_runtime(Arc::new(settings), open_spool(&spool_dir, config)?)?;
    let agent_spool = dir.path().join("agent.spool");
    Ok(Rig {
        _dir: dir,
        runtime,
        agent_spool,
    })
}


fn receive(rig: &mut Rig, date: &str, received: Option<UnixMillis>) {
    handle_datagram(&mut rig.runtime, SocketAddr::new(PEER, PORT), line(date).as_bytes(), (0, received));
}


fn forward(rig: &mut Rig, now: &str) -> Result<(ForwardReport, Vec<String>), Box<dyn Error>> {
    let limits = ForwardLimits {
        kind: ListenerKind::Syslog,
        max_records: MANY,
        agent_spool_max_bytes: ONE_MIB,
    };
    let report = forward_pass(&mut rig.runtime.spool, &rig.agent_spool, &limits, at(now)?, write_cursor, sync_range)?;
    let stamps = fs::read_to_string(&rig.agent_spool)?
        .lines()
        .map(|event| {
            let value: Value = serde_json::from_str(event)?;
            Ok(value.pointer("/@timestamp").and_then(Value::as_str).ok_or("no timestamp")?.to_owned())
        })
        .collect::<Result<Vec<_>, Box<dyn Error>>>()?;
    Ok((report, stamps))
}


#[test]
fn a_date_gets_the_year_nearest_to_its_receipt() -> TestResult {
    DATED.iter().try_for_each(|(receipt, date, expected)| -> TestResult {
        assert_eq!(
            given(receipt, date)?,
            Ok(Some(at(expected)?.unix_timestamp())),
            "{date} received {receipt}"
        );
        Ok(())
    })
}


#[test]
fn a_date_with_no_year_near_enough_is_refused() -> TestResult {
    REFUSED.iter().try_for_each(|(receipt, date)| -> TestResult {
        assert_eq!(given(receipt, date)?, Err(ParseError::Malformed), "{date} received {receipt}");
        Ok(())
    })
}


#[test]
fn at_the_same_distance_the_year_of_the_receipt_wins() -> TestResult {
    assert_eq!(
        given("2028-03-02T12:00:00Z", "Sep  1 12:00:00")?,
        Ok(Some(at("2028-09-01T12:00:00Z")?.unix_timestamp()))
    );
    assert_eq!(
        given("2027-09-01T12:00:00Z", "Mar  2 12:00:00")?,
        Ok(Some(at("2027-03-02T12:00:00Z")?.unix_timestamp()))
    );
    Ok(())
}


#[test]
fn in_every_month_a_line_of_the_day_gets_the_present_year() -> TestResult {
    MONTHS.iter().try_for_each(|(name, number)| -> TestResult {
        let receipt = format!("2026-{number}-28T12:00:00Z");
        let expected = at(&receipt)?.unix_timestamp();
        assert_eq!(given(&receipt, &format!("{name} 28 12:00:00"))?, Ok(Some(expected)), "{name}");
        Ok(())
    })
}


#[test]
fn a_whole_date_ignores_the_receipt() -> TestResult {
    let whole = b"<34>1 2019-02-03T04:05:06Z fw1 sshd - - - hello";
    let record = parse_syslog(whole, at("2027-01-01T00:00:01Z")?)?;
    assert_eq!(record.timestamp, Some(at("2019-02-03T04:05:06Z")?.unix_timestamp()));
    Ok(())
}


#[test]
fn the_ends_of_the_calendar_do_not_panic() -> TestResult {
    let last = at("9999-12-31T23:59:59Z")?;
    assert_eq!(nearest_year(NEW_YEAR, last), Some(YEAR_10000));
    let record = parse_syslog(line("Jan  1 00:00:00").as_bytes(), last)?;
    assert!(time_out_of_range(record.timestamp));
    [Date::MIN, Date::MAX].iter().for_each(|date| {
        assert!(nearest_year(NEW_YEAR, date.midnight().assume_utc()).is_some());
    });
    assert_eq!(nearest_year((0, 0, 0, 0, 0), last), None);
    assert_eq!(nearest_year((u32::MAX, u32::MAX, u32::MAX, u32::MAX, u32::MAX), last), None);
    Ok(())
}


#[test]
fn the_moment_is_the_receipt_or_the_given_one_when_absent_or_out_of_range() -> TestResult {
    let absent = at("2026-12-25T00:00:00Z")?;
    let receipt = at("2027-01-01T00:00:01Z")?;
    assert_eq!(receipt_moment(millis("2027-01-01T00:00:01Z")?, absent), receipt);
    assert_eq!(receipt_moment(None, absent), absent);
    assert_eq!(receipt_moment(Some(UnixMillis::MAX), absent), absent);
    Ok(())
}


#[test]
fn lines_around_midnight_of_the_new_year_keep_their_year_to_the_event() -> TestResult {
    let mut rig = rig()?;
    receive(&mut rig, "Dec 31 23:59:59", millis("2027-01-01T00:00:01Z")?);
    receive(&mut rig, "Jan  1 00:29:00", millis("2026-12-31T23:30:00Z")?);
    let (report, stamps) = forward(&mut rig, "2027-01-01T00:02:00Z")?;
    assert_eq!((report.forwarded, report.skipped_unparsable), (TWO, 0));
    assert_eq!(stamps, vec!["2026-12-31T23:59:59Z", "2027-01-01T00:29:00Z"]);
    Ok(())
}


#[test]
fn a_line_received_in_december_and_forwarded_in_january_is_judged_at_its_receipt() -> TestResult {
    let mut rig = rig()?;
    receive(&mut rig, "Jul  2 10:00:00", millis("2026-12-31T00:00:00Z")?);
    receive(&mut rig, "Dec 31 23:59:59", millis("2026-12-31T23:59:59Z")?);
    let (report, stamps) = forward(&mut rig, "2027-01-02T00:00:00Z")?;
    assert_eq!((report.forwarded, report.skipped_unparsable), (TWO, 0));
    assert_eq!(stamps, vec!["2026-07-02T10:00:00Z", "2026-12-31T23:59:59Z"]);
    Ok(())
}


#[test]
fn a_line_accepted_at_its_receipt_is_never_refused_at_its_forwarding() -> TestResult {
    let mut rig = rig()?;
    receive(&mut rig, "Feb 29 10:00:00", millis("2028-08-31T10:00:00Z")?);
    assert_eq!(rig.runtime.stats.accepted, 1);
    let (report, stamps) = forward(&mut rig, "2028-12-01T00:00:00Z")?;
    assert_eq!((report.forwarded, report.skipped_unparsable), (1, 0));
    assert_eq!(stamps, vec!["2028-02-29T10:00:00Z"]);
    Ok(())
}


#[test]
fn a_refused_date_is_counted_and_never_stored() -> TestResult {
    let mut rig = rig()?;
    receive(&mut rig, "Feb 30 10:00:00", millis("2027-01-01T00:00:01Z")?);
    receive(&mut rig, "Feb 29 10:00:00", millis("2028-12-01T10:00:00Z")?);
    receive(&mut rig, "Feb 29 10:00:00", None);
    assert_eq!((rig.runtime.stats.dropped_parse, rig.runtime.stats.accepted), (THREE, 0));
    assert_eq!(spool_stats(&rig.runtime.spool).next_sequence, 0);
    Ok(())
}


#[test]
fn a_line_without_a_usable_receipt_is_judged_at_the_forwarding() -> TestResult {
    let mut rig = rig()?;
    receive(&mut rig, "Dec 31 23:59:59", None);
    assert_eq!(rig.runtime.stats.accepted, 1);
    append(&mut rig.runtime.spool, Priority::Low, line("Dec 31 23:59:59").as_bytes())?;
    let beyond = encode_syslog_frame(PEER, Some(UnixMillis::MAX), line("Dec 31 23:59:59").as_bytes());
    append(&mut rig.runtime.spool, Priority::Low, &beyond)?;
    let (report, stamps) = forward(&mut rig, "2027-01-01T00:02:00Z")?;
    assert_eq!((report.forwarded, report.skipped_unparsable), (THREE, 0));
    assert!(stamps.iter().all(|stamp| stamp == "2026-12-31T23:59:59Z"), "{stamps:?}");
    Ok(())
}
