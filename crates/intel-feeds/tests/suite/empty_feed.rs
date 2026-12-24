use crate::clock::now;
use crate::noload::no_load;
use crate::nostored::no_stored;
use crate::support::feed;
use crate::types::TestResult;
use core_config::load::load_file;
use intel_feeds::budget::Stored;
use intel_feeds::config::{FeedConfig, FeedFormat, FeedsFile};
use intel_feeds::error::TaxiiError;
use intel_feeds::formats::{parse_feed_into, EMPTY_DOCUMENT};
use intel_feeds::limits::MAX_LINE_BYTES;
use intel_feeds::model::{Digesting, FeedSummary, Merged, Restrictions, Sink};
use intel_feeds::restrict::read_restrictions;
use intel_feeds::round::{run_round, RoundHooks};
use intel_feeds::run::ingest;
use intel_feeds::types::Cursors;
use std::fs;
use std::hash::RandomState;
use std::io::{self, BufRead, Cursor, ErrorKind, Write};
use std::path::Path;
use std::sync::{Arc, LazyLock, Mutex};
use tempfile::tempdir;
use tracing::Dispatch;


const FEW_ROWS: usize = 100;


const MANY_ROWS: usize = 5_000;


const TWO: u64 = 2;


const THREE: u64 = 3;


const ONE_HOUR: u32 = 3_600;


const RETURN_KEY: &str = "carriage_return";


const HEADER: &str = "\"first_seen_utc\",\"dst_ip\",\"dst_port\",\"c2_status\",\"last_online\",\"malware\"\n";


const ALL_UNSUPPORTED: &str = r#"{"objects":[{"type":"indicator","pattern":"[a:b = 'c' AND d:e = 'f']"}]}"#;


const TWIN_FEEDS: &str = "feeds:\n  - name: origin\n    format: crowdsec\n    path: a.txt\n  - name: mirror\n    format: crowdsec\n    path: b.txt\n";


static ANCHOR: LazyLock<Dispatch> = LazyLock::new(|| Dispatch::new(tracing_subscriber::fmt().with_writer(io::sink).finish()));


#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);


impl Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().map_err(|_| io::Error::other("poisoned"))?.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


/// Both reads of a file feed, as a round does them.
fn read_feed(config: &FeedConfig, bytes: &[u8]) -> FeedSummary {
    let open = |_path: &Path, _room: u64| -> io::Result<Box<dyn BufRead>> { Ok(Box::new(Cursor::new(bytes.to_vec()))) };
    let mut merged = Merged::default();
    let first = read_restrictions(config, now(), &open, &merged.state);
    ingest(config, first, now(), &open, &mut merged, &Stored::default())
}


fn read_as(format: FeedFormat, text: &str) -> FeedSummary {
    read_feed(&feed("shape", format), text.as_bytes())
}


fn json_feed() -> FeedConfig {
    let mut config = feed("list", FeedFormat::Json);
    config.mapping.value = Some("ioc".to_owned());
    config.mapping.last_seen = Some("seen".to_owned());
    config
}


fn csv_feed() -> FeedConfig {
    let mut config = feed("table", FeedFormat::Csv);
    config.mapping.value = Some("ioc".to_owned());
    config
}


fn skips(summary: &FeedSummary) -> Vec<(&'static str, u64)> {
    summary.skipped.iter().map(|(reason, count)| (*reason, *count)).collect()
}


fn threatfox_rows(count: usize, ending: &str) -> String {
    (0..count).map(|number| format!(",,evil-{number}.example,domain{ending}")).collect()
}


#[test]
fn a_line_feed_that_yields_nothing_is_named() -> TestResult {
    let endless = "a".repeat(MAX_LINE_BYTES + 1);
    let shapes = ["", "# only\n# comments\n", "\n\n", &endless, "not a domain\n"];
    let warned = shapes.iter().map(|text| read_as(FeedFormat::Crowdsec, text).warning).collect::<Vec<_>>();
    assert_eq!(warned, vec![Some(EMPTY_DOCUMENT); shapes.len()]);
    let header_only = read_as(FeedFormat::AbuseChFeodo, HEADER);
    assert_eq!((header_only.warning, header_only.skipped.len()), (Some(EMPTY_DOCUMENT), 0));
    Ok(())
}


#[test]
fn a_document_whose_entries_are_all_refused_is_named_like_an_empty_one() -> TestResult {
    let shapes = [
        (FeedFormat::Json, "[]"),
        (FeedFormat::Json, "[5]"),
        (FeedFormat::Stix, r#"{"objects":[]}"#),
        (FeedFormat::Stix, r#"{"objects":[{"type":"identity"}]}"#),
        (FeedFormat::Stix, ALL_UNSUPPORTED),
        (FeedFormat::Misp, r#"{"Event":{}}"#),
        (FeedFormat::Misp, r#"{"Event":{"Object":[5]}}"#),
        (FeedFormat::OtxPulses, "{}"),
        (FeedFormat::OtxPulses, r#"{"detail":"error"}"#),
        (FeedFormat::OtxPulses, r#"{"results":[]}"#),
        (FeedFormat::OtxPulses, r#"{"results":[{"tlp":"white"}]}"#),
    ];
    let silent: Vec<_> = shapes
        .iter()
        .map(|(format, text)| (text, read_as(*format, text)))
        .filter(|(_, summary)| summary.failed.is_some() || summary.warning != Some(EMPTY_DOCUMENT))
        .collect();
    assert!(silent.is_empty(), "{silent:?}");
    assert_eq!(read_as(FeedFormat::Stix, ALL_UNSUPPORTED).unsupported, 1);
    Ok(())
}


#[test]
fn a_feed_whose_rows_are_all_expired_is_named_and_one_live_row_is_enough() -> TestResult {
    let mut config = json_feed();
    config.ttl_seconds = Some(ONE_HOUR);
    let old = r#"{"ioc":"192.0.2.1","seen":"2020-01-01T00:00:00Z"}"#;
    let expired = read_feed(&config, format!("[{old}]").as_bytes());
    assert_eq!((expired.parsed, expired.expired, expired.warning), (1, 1, Some(EMPTY_DOCUMENT)));
    let mixed = read_feed(&config, format!(r#"[{old},{{"ioc":"192.0.2.2"}}]"#).as_bytes());
    assert_eq!((mixed.parsed, mixed.expired, mixed.warning), (TWO, 1, None));
    Ok(())
}


#[test]
fn one_good_row_among_refused_ones_gives_no_warning() -> TestResult {
    let summary = read_as(FeedFormat::Crowdsec, "not a domain\n192.0.2.1\nx\ry\n");
    assert_eq!((summary.parsed, summary.warning), (1, None));
    assert_eq!(skips(&summary), vec![(RETURN_KEY, 1), ("invalid_value", 1)]);
    Ok(())
}


#[test]
fn the_restriction_read_never_flags_a_feed() -> TestResult {
    let (mut digests, state) = (Vec::new(), RandomState::new());
    let mut sink = Sink::Digest(Digesting {
        digests: &mut digests,
        state: &state,
        now: now(),
    });
    let good = parse_feed_into(&feed("good", FeedFormat::Crowdsec), &mut "192.0.2.1\n".as_bytes(), now(), &mut sink)?;
    let empty = parse_feed_into(&json_feed(), &mut "[]".as_bytes(), now(), &mut sink)?;
    assert_eq!((good.summary.parsed, good.summary.warning, empty.summary.warning), (1, None, None));
    Ok(())
}


#[test]
fn a_failed_feed_is_failed_only() -> TestResult {
    let refused = read_as(FeedFormat::Json, "{}");
    assert!(refused.failed.is_some());
    assert_eq!(refused.warning, None);
    let open = |_path: &Path, _room: u64| -> io::Result<Box<dyn BufRead>> { Err(io::Error::from(ErrorKind::NotFound)) };
    let config = feed("gone", FeedFormat::Crowdsec);
    let gone = ingest(&config, Restrictions::default(), now(), &open, &mut Merged::default(), &Stored::default());
    assert!(gone.failed.is_some());
    assert_eq!(gone.warning, None);
    Ok(())
}


#[test]
fn a_feed_left_out_by_the_stored_bound_is_failed_only() -> TestResult {
    let open = |_path: &Path, _room: u64| -> io::Result<Box<dyn BufRead>> { Ok(Box::new(Cursor::new("192.0.2.1\n"))) };
    let full = Stored {
        exceeded: true,
        ..Stored::default()
    };
    let config = feed("late", FeedFormat::Crowdsec);
    let summary = ingest(&config, Restrictions::default(), now(), &open, &mut Merged::default(), &full);
    assert!(summary.failed.is_some());
    assert_eq!(summary.warning, None);
    Ok(())
}


#[test]
fn a_file_with_old_line_endings_is_one_counted_line_and_named() -> TestResult {
    let few = read_as(FeedFormat::AbuseChThreatfox, &threatfox_rows(FEW_ROWS, "\r"));
    assert_eq!((few.parsed, few.warning), (0, Some(EMPTY_DOCUMENT)));
    assert_eq!(skips(&few), vec![(RETURN_KEY, 1)]);
    let commented = read_as(FeedFormat::AbuseChThreatfox, &format!("# abuse.ch\r{}", threatfox_rows(FEW_ROWS, "\r")));
    assert_eq!((skips(&commented), commented.warning), (vec![(RETURN_KEY, 1)], Some(EMPTY_DOCUMENT)));
    let many = read_as(FeedFormat::AbuseChThreatfox, &threatfox_rows(MANY_ROWS, "\r"));
    assert_eq!((skips(&many), many.warning), (vec![("line_too_long", 1)], Some(EMPTY_DOCUMENT)));
    Ok(())
}


#[test]
fn a_carriage_return_is_accepted_at_the_end_of_a_line_and_refused_inside_it() -> TestResult {
    let ends = read_as(FeedFormat::Crowdsec, "192.0.2.1\r\n192.0.2.2\r\r\n192.0.2.3\r");
    assert_eq!((ends.parsed, ends.skipped.len(), ends.warning), (THREE, 0, None));
    let quoted = read_feed(&csv_feed(), b"ioc,note\n192.0.2.1,\"a\rb\"\n192.0.2.2,c\n");
    assert_eq!((quoted.parsed, skips(&quoted)), (1, vec![(RETURN_KEY, 1)]));
    let sample = quoted.samples.first().map(|sample| (sample.line, sample.reason.as_str()));
    assert_eq!(sample, Some((TWO, "carriage return inside the line")));
    Ok(())
}


#[test]
fn a_generic_csv_whose_header_holds_a_carriage_return_yields_nothing_and_is_named() -> TestResult {
    let summary = read_feed(&csv_feed(), b"ioc,no\rte\n192.0.2.1,a\n192.0.2.2,b\n");
    assert_eq!((summary.parsed, summary.warning), (0, Some(EMPTY_DOCUMENT)));
    assert_eq!(skips(&summary), vec![(RETURN_KEY, 1), ("missing_field", 1)]);
    Ok(())
}


#[test]
fn a_feed_that_only_repeats_another_one_is_not_named() -> TestResult {
    LazyLock::force(&ANCHOR);
    let dir = tempdir()?;
    let path = dir.path().join("feeds.yaml");
    fs::write(&path, TWIN_FEEDS)?;
    let config: FeedsFile = load_file(&path)?;
    let open = |_path: &Path, _room: u64| -> io::Result<Box<dyn BufRead>> { Ok(Box::new(Cursor::new("192.0.2.1\n"))) };
    let hooks = RoundHooks {
        clock: &now,
        open: &open,
        poll: &|_, _, _| Err(TaxiiError::NoSection),
        load: &no_load,
        stored: &no_stored,
    };
    let capture = Capture::default();
    let writer = capture.clone();
    let subscriber = tracing_subscriber::fmt().with_ansi(false).with_writer(move || writer.clone()).finish();
    let report = tracing::subscriber::with_default(subscriber, || run_round(&config, &mut Cursors::new(), &hooks));
    let logged = String::from_utf8(capture.0.lock().map_err(|_| "poisoned")?.clone())?;
    let mirrored = "intel feed read feed=\"mirror\" parsed=1 skipped=0 expired=0 duplicates=1";
    assert!(logged.contains(mirrored), "{logged}");
    assert_eq!((report.warned, report.iocs), (0, 1), "{logged}");
    Ok(())
}
