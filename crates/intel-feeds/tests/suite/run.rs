use crate::clock::now;
use crate::fixtures::fixture;
use crate::memory::{open_from, FailingWriter};
use crate::support::feed;
use crate::types::TestResult;
use core_config::load::load_file;
use intel_feeds::cli::write_summaries;
use intel_feeds::config::{FeedFormat, FeedsFile};
use intel_feeds::dedup::{absorb, insert_ioc};
use intel_feeds::model::{Ioc, IocType, Source, Tags, Tlp};
use intel_feeds::run::{open_file, run_feeds, write_iocs};
use intel_feeds::timestamp::parse_timestamp;
use intel_feeds::types::IocIndex;
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use time::OffsetDateTime;


const TWO: u64 = 2;


const THREE: u64 = 3;


const LOW: u8 = 40;


const HIGH: u8 = 90;


const SHORT_TTL: u32 = 60;


fn run_text(config: &FeedsFile, files: &BTreeMap<&str, &str>) -> Result<(Vec<Value>, Vec<Value>), Box<dyn std::error::Error>> {
    let mut out = Vec::new();
    let summaries = run_feeds(config, now(), &|path, room| open_from(files, path, room), &mut out)?;
    let mut report = Vec::new();
    write_summaries(&summaries, &mut report)?;
    let parse =
        |bytes: &[u8]| -> Result<Vec<Value>, serde_json::Error> { String::from_utf8_lossy(bytes).lines().map(serde_json::from_str).collect() };
    Ok((parse(&out)?, parse(&report)?))
}


fn ioc(feed_name: &str, confidence: u8, tlp: Tlp, last_seen: OffsetDateTime, expires_at: Option<OffsetDateTime>, tag: &str) -> Ioc {
    Ioc {
        ioc_type: IocType::Ipv4,
        value: "192.0.2.1".to_owned(),
        sources: vec![Source {
            feed: feed_name.to_owned(),
            version: "1".to_owned(),
        }],
        first_seen: last_seen,
        last_seen,
        confidence,
        tlp,
        expires_at,
        tags: Tags {
            malware: vec![tag.to_owned()],
            actor: Vec::new(),
            campaign: Vec::new(),
        },
    }
}


#[test]
fn one_ioc_per_value_keeps_every_source_and_the_best_attributes() -> TestResult {
    let mut first = feed("first", FeedFormat::Crowdsec);
    first.default_confidence = LOW;
    first.tlp = Tlp::Green;
    first.ttl_seconds = Some(SHORT_TTL * SHORT_TTL);
    let mut second = feed("second", FeedFormat::Crowdsec);
    second.default_confidence = HIGH;
    second.tlp = Tlp::Amber;
    let config = FeedsFile {
        feeds: vec![first, second],
        ..FeedsFile::default()
    };
    let files = BTreeMap::from([("first", "192.0.2.1\n192.0.2.1\n"), ("second", "192.0.2.1\n")]);
    let (iocs, summaries) = run_text(&config, &files)?;
    assert_eq!(iocs.len(), 1);
    let merged = iocs.first().ok_or("no ioc")?;
    assert_eq!(merged["confidence"], HIGH);
    assert_eq!(merged["tlp"], "amber");
    assert_eq!(merged["expires_at"], Value::Null);
    assert_eq!(merged["sources"].as_array().map(Vec::len), Some(TWO as usize));
    assert_eq!(summaries.first().map(|summary| summary["duplicates"].clone()), Some(Value::from(1)));
    assert_eq!(summaries.get(1).map(|summary| summary["duplicates"].clone()), Some(Value::from(1)));
    Ok(())
}


#[test]
fn expired_iocs_are_dropped_and_counted_with_an_injected_clock() -> TestResult {
    let mut config = feed("old", FeedFormat::Csv);
    config.mapping.value = Some("indicator".to_owned());
    config.mapping.last_seen = Some("seen".to_owned());
    config.ttl_seconds = Some(SHORT_TTL);
    let text = "indicator,seen\n192.0.2.9,2026-01-01 00:00:00\n192.0.2.10,2026-11-03 11:59:00\n192.0.2.11,2026-11-03 11:59:01\n";
    let files = BTreeMap::from([("old", text)]);
    let (iocs, summaries) = run_text(
        &FeedsFile {
            feeds: vec![config],
            ..FeedsFile::default()
        },
        &files,
    )?;
    assert_eq!(
        iocs.iter().map(|line| line["value"].clone()).collect::<Vec<_>>(),
        vec![Value::from("192.0.2.11")]
    );
    assert_eq!(summaries.first().map(|summary| summary["expired"].clone()), Some(Value::from(TWO)));
    assert_eq!(summaries.first().map(|summary| summary["parsed"].clone()), Some(Value::from(THREE)));
    Ok(())
}


#[test]
fn an_unreadable_feed_is_reported_and_the_others_still_run() -> TestResult {
    let config = FeedsFile {
        feeds: vec![feed("missing", FeedFormat::Crowdsec), feed("present", FeedFormat::Crowdsec)],
        ..FeedsFile::default()
    };
    let files = BTreeMap::from([("present", "192.0.2.1\n")]);
    let (iocs, summaries) = run_text(&config, &files)?;
    assert_eq!(iocs.len(), 1);
    assert!(summaries.first().ok_or("no summary")?["failed"].is_string());
    assert_eq!(summaries.get(1).map(|summary| summary["failed"].clone()), Some(Value::Null));
    Ok(())
}


#[test]
fn a_failing_output_is_an_error() -> TestResult {
    let config = FeedsFile {
        feeds: vec![feed("present", FeedFormat::Crowdsec)],
        ..FeedsFile::default()
    };
    let files = BTreeMap::from([("present", "192.0.2.1\n")]);
    assert!(run_feeds(&config, now(), &|path, room| open_from(&files, path, room), &mut FailingWriter).is_err());
    assert!(write_iocs(&IocIndex::new(), &mut FailingWriter).is_ok());
    Ok(())
}


#[test]
fn merging_keeps_the_extremes_and_never_expires_without_a_ttl() -> TestResult {
    let early = parse_timestamp("2026-11-01 00:00:00")?;
    let late = parse_timestamp("2026-11-02 00:00:00")?;
    let later = parse_timestamp("2026-11-03 00:00:00")?;
    let mut index = IocIndex::new();
    assert!(!insert_ioc(&mut index, ioc("a", LOW, Tlp::Red, late, Some(late), "x")));
    assert!(insert_ioc(&mut index, ioc("b", HIGH, Tlp::Clear, early, Some(later), "y")));
    assert!(insert_ioc(&mut index, ioc("a", LOW, Tlp::Clear, late, Some(early), "x")));
    let merged = index.values().next();
    assert_eq!(merged.map(|found| found.first_seen), Some(early));
    assert_eq!(merged.map(|found| found.last_seen), Some(late));
    assert_eq!(merged.map(|found| found.confidence), Some(HIGH));
    assert_eq!(merged.map(|found| found.tlp), Some(Tlp::Red));
    assert_eq!(merged.and_then(|found| found.expires_at), Some(later));
    assert_eq!(merged.map(|found| found.sources.len()), Some(TWO as usize));
    assert_eq!(merged.map(|found| found.tags.malware.clone()), Some(vec!["x".to_owned(), "y".to_owned()]));
    let mut open_ended = ioc("c", LOW, Tlp::Clear, late, None, "z");
    absorb(&mut open_ended, ioc("d", LOW, Tlp::Clear, late, Some(late), "z"));
    assert_eq!(open_ended.expires_at, None);
    Ok(())
}


#[test]
fn fixture_feeds_produce_the_committed_snapshots() -> TestResult {
    let config: FeedsFile = load_file(&fixture("feeds.yaml"))?;
    let mut out = Vec::new();
    let summaries = run_feeds(&config, now(), &|path, room| open_file(&fixture(&path.to_string_lossy()), room), &mut out)?;
    let mut report = Vec::new();
    write_summaries(&summaries, &mut report)?;
    assert_eq!(String::from_utf8(out)?, fs::read_to_string(fixture("expected.jsonl"))?);
    assert_eq!(String::from_utf8(report)?, fs::read_to_string(fixture("expected-summary.jsonl"))?);
    assert!(open_file(&fixture("absent.csv"), u64::MAX).is_err());
    Ok(())
}


#[cfg(unix)]
const TWO_GIB: u64 = 2_147_483_648;


#[cfg(unix)]
fn refusal(path: &std::path::Path) -> Result<String, Box<dyn std::error::Error>> {
    Ok(open_file(path, u64::MAX).err().ok_or("the file was opened")?.to_string())
}


#[cfg(unix)]
#[test]
fn a_feed_file_that_is_not_a_regular_file_within_the_cap_is_refused_by_name() -> TestResult {
    let dir = tempfile::tempdir()?;
    let fifo = dir.path().join("a.csv");
    assert!(std::process::Command::new("mkfifo").arg(&fifo).status()?.success());
    assert_eq!(refusal(&fifo)?, intel_feeds::run::NOT_REGULAR);
    assert_eq!(refusal(std::path::Path::new("/dev/zero"))?, intel_feeds::run::NOT_REGULAR);
    let link = dir.path().join("zero.csv");
    std::os::unix::fs::symlink("/dev/zero", &link)?;
    assert_eq!(refusal(&link)?, intel_feeds::run::SYMLINK);
    let big = dir.path().join("big.csv");
    fs::File::create(&big)?.set_len(TWO_GIB)?;
    assert_eq!(refusal(&big)?, intel_feeds::run::TOO_LARGE);
    let small = dir.path().join("small.csv");
    fs::write(&small, "192.0.2.1\n")?;
    assert!(open_file(&small, u64::MAX).is_ok());
    let failing = intel_feeds::run::open_file_with(&small, u64::MAX, |_| Err(std::io::Error::other("inspect")));
    assert!(failing.is_err());
    Ok(())
}


#[cfg(unix)]
#[test]
fn a_file_grown_past_the_cap_after_the_size_check_is_refused_not_cut() -> TestResult {
    let dir = tempfile::tempdir()?;
    let grown = dir.path().join("grown.csv");
    fs::File::create(&grown)?.set_len(intel_feeds::limits::MAX_FEED_FILE_BYTES + 1)?;
    let refused = intel_feeds::run::read_within_cap(fs::File::open(&grown)?, u64::MAX)
        .err()
        .ok_or("the grown file was read")?;
    assert_eq!(refused.to_string(), intel_feeds::run::TOO_LARGE);
    let small = dir.path().join("small.csv");
    fs::write(&small, "192.0.2.1\n")?;
    assert!(intel_feeds::run::read_within_cap(fs::File::open(&small)?, u64::MAX).is_ok());
    Ok(())
}


#[cfg(unix)]
#[test]
fn a_file_over_the_room_is_refused_unread_and_one_grown_past_it_is_refused_not_cut() -> TestResult {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("hundred.csv");
    fs::write(&path, "x".repeat(ROOM_BYTES))?;
    let quota = |result: std::io::Result<Box<dyn std::io::BufRead>>| result.err().map(|error| (error.kind(), error.to_string()));
    let expected = Some((std::io::ErrorKind::QuotaExceeded, intel_feeds::run::ROOM_EXCEEDED.to_owned()));
    assert_eq!(quota(open_file(&path, ROOM_BYTES as u64 - 1)), expected);
    assert!(open_file(&path, ROOM_BYTES as u64).is_ok());
    assert_eq!(
        quota(intel_feeds::run::read_within_cap(fs::File::open(&path)?, ROOM_BYTES as u64 - 1)),
        expected
    );
    assert!(intel_feeds::run::read_within_cap(fs::File::open(&path)?, ROOM_BYTES as u64).is_ok());
    Ok(())
}


#[cfg(unix)]
const ROOM_BYTES: usize = 100;


#[cfg(unix)]
#[test]
fn a_file_of_exactly_the_byte_cap_is_read() -> TestResult {
    let dir = tempfile::tempdir()?;
    let exact = dir.path().join("exact.csv");
    fs::File::create(&exact)?.set_len(intel_feeds::limits::MAX_FEED_FILE_BYTES)?;
    assert!(intel_feeds::run::read_within_cap(fs::File::open(&exact)?, u64::MAX).is_ok());
    assert!(open_file(&exact, u64::MAX).is_ok());
    Ok(())
}


#[cfg(unix)]
const LARGER_FILE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml");


#[cfg(unix)]
#[test]
fn a_size_over_the_room_is_refused_before_any_read() -> TestResult {
    let dir = tempfile::tempdir()?;
    let small = dir.path().join("small.csv");
    fs::write(&small, "192.0.2.1\n")?;
    let room = fs::metadata(&small)?.len();
    assert!(fs::metadata(LARGER_FILE)?.len() > room);
    let refused = intel_feeds::run::open_file_with(&small, room, |_| fs::metadata(LARGER_FILE))
        .err()
        .map(|error| (error.kind(), error.to_string()));
    assert_eq!(
        refused,
        Some((std::io::ErrorKind::QuotaExceeded, intel_feeds::run::ROOM_EXCEEDED.to_owned()))
    );
    Ok(())
}
