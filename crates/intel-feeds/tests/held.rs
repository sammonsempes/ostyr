#[path = "common/clock.rs"]
mod clock;
#[path = "common/types.rs"]
mod types;


use clock::now;
use core_config::load::load_file;
use intel_feeds::budget::Stored;
use intel_feeds::config::{ClickhouseConfig, FeedConfig};
use intel_feeds::error::TaxiiError;
use intel_feeds::limits::MAX_STORED_IOCS;
use intel_feeds::load::{LoadError, LoadOutcome};
use intel_feeds::model::{Collector, FeedSummary, Ioc, IocType, Merged, Source, Tags, Tlp};
use intel_feeds::read::ReadError;
use intel_feeds::round::{run_round, RoundHooks};
use intel_feeds::run::{held_records, merge_collected};
use intel_feeds::store::{insert_plan, row_of, settings_for, RowOutcome, LEGACY_FEED_PREFIX};
use intel_feeds::taxii::PollOutcome;
use intel_feeds::types::Cursors;
use std::cell::RefCell;
use std::fs;
use std::io::{self, BufRead, Cursor, ErrorKind};
use std::path::Path;
use tempfile::tempdir;
use time::Duration;
use time::OffsetDateTime;
use types::TestResult;


const VALUE: &str = "203.0.113.5";


fn ioc_from(feed: &str, tlp: Tlp) -> Ioc {
    Ioc {
        ioc_type: IocType::Ipv4,
        value: VALUE.to_owned(),
        sources: vec![Source {
            feed: feed.to_owned(),
            version: "1".to_owned(),
        }],
        first_seen: now(),
        last_seen: now(),
        confidence: 1,
        tlp,
        expires_at: None,
        tags: Tags::default(),
    }
}


fn collector(feed: &str, iocs: Vec<Ioc>) -> Collector {
    Collector {
        iocs,
        summary: FeedSummary {
            feed: feed.to_owned(),
            ..FeedSummary::default()
        },
    }
}


fn over_the_bound() -> Stored {
    Stored {
        exceeded: true,
        ..Stored::default()
    }
}


#[test]
fn a_left_out_feed_still_restricts_the_value_it_carried_in_the_round() -> TestResult {
    let mut merged = Merged::default();
    let left = merge_collected(collector("tx", vec![ioc_from("tx", Tlp::Red)]), now(), &mut merged, &over_the_bound());
    assert!(left.failed.is_some());
    assert!(merged.records.is_empty() && merged.index.is_empty());
    assert_eq!(merged.held.get(&(IocType::Ipv4, VALUE.to_owned())), Some(&Tlp::Red));
    let kept = merge_collected(
        collector("pub", vec![ioc_from("pub", Tlp::Amber)]),
        now(),
        &mut merged,
        &Stored::default(),
    );
    assert_eq!(kept.failed, None);
    merged.records.extend(held_records(&merged.held, now()));
    let plan = insert_plan(&merged.records, &settings_for("t", &[]), now());
    assert_eq!((plan.rows, plan.unsourced), (1, 1));
    let body = plan.batches.first().ok_or("no batch")?.body.clone();
    assert!(body.contains("\"feed\":\"pub\"") && body.contains("\"tlp\":\"red\""));
    assert!(!body.contains("\"feed\":\"tx\""));
    Ok(())
}


#[test]
fn a_left_out_feed_keeps_the_most_restrictive_of_its_values_and_drops_expired_ones() -> TestResult {
    let mut merged = Merged::default();
    let mut expired = ioc_from("a", Tlp::Red);
    expired.expires_at = now().checked_sub(Duration::seconds(1));
    let first = collector("a", vec![ioc_from("a", Tlp::Green), expired]);
    merge_collected(first, now(), &mut merged, &over_the_bound());
    assert_eq!(merged.held.get(&(IocType::Ipv4, VALUE.to_owned())), Some(&Tlp::Green));
    merge_collected(collector("b", vec![ioc_from("b", Tlp::Amber)]), now(), &mut merged, &over_the_bound());
    merge_collected(collector("c", vec![ioc_from("c", Tlp::Clear)]), now(), &mut merged, &over_the_bound());
    assert_eq!(merged.held.get(&(IocType::Ipv4, VALUE.to_owned())), Some(&Tlp::Amber));
    let records = held_records(&merged.held, now());
    assert_eq!(records.len(), 1);
    assert!(records
        .iter()
        .all(|record| record.sources.is_empty() && record.tlp == Tlp::Amber && record.value == VALUE));
    Ok(())
}


#[test]
fn a_feed_write_never_replaces_a_legacy_row_and_the_reserved_name_is_never_written() -> TestResult {
    let ioc = ioc_from("pub", Tlp::Amber);
    let kept = row_of(&ioc, Tlp::Amber, &settings_for("t", &[]), now());
    assert!(matches!(kept.as_slice(), [RowOutcome::Kept(line)] if !line.contains(LEGACY_FEED_PREFIX)));
    let reserved = ioc_from("legacy:pub", Tlp::Clear);
    let refused = row_of(&reserved, Tlp::Clear, &settings_for("t", &[]), now());
    assert!(matches!(refused.as_slice(), [RowOutcome::Unsourced]));
    let plan = insert_plan(&[reserved], &settings_for("t", &[]), now());
    assert_eq!((plan.rows, plan.unsourced), (0, 1));
    Ok(())
}


const ROUND_FEEDS: &str = "feeds:\n  - name: tx\n    format: crowdsec\n    path: tx.txt\n    tlp: red\n  - name: pub\n    format: crowdsec\n    path: pub.txt\n    tlp: amber\n\
    clickhouse:\n  url: http://127.0.0.1:9\n  user: u\n  password_file: /x\n  database: d\n  table: t\n  dictionary: dd\n  tenant: tenant-a\n";


fn open(path: &Path) -> io::Result<Box<dyn BufRead>> {
    if path == Path::new("tx.txt") {
        Ok(Box::new(Cursor::new("203.0.113.5\n203.0.113.6\n")))
    } else if path == Path::new("pub.txt") {
        Ok(Box::new(Cursor::new("203.0.113.5\n")))
    } else {
        Err(io::Error::from(ErrorKind::NotFound))
    }
}


fn nearly_full(_config: &ClickhouseConfig, _now: OffsetDateTime) -> Result<Stored, ReadError> {
    Ok(Stored {
        live: MAX_STORED_IOCS - 1,
        ..Stored::default()
    })
}


fn no_poll(_feed: &FeedConfig, _cursor: Option<OffsetDateTime>, _now: OffsetDateTime) -> Result<PollOutcome, TaxiiError> {
    Err(TaxiiError::Unavailable)
}


#[test]
fn a_round_loads_the_left_out_feeds_tlp_into_the_other_feeds_rows() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("feeds.yaml");
    fs::write(&path, ROUND_FEEDS)?;
    let config = load_file(&path)?;
    let plans = RefCell::new(Vec::new());
    let load = |_config: &ClickhouseConfig, iocs: &[Ioc], feeds: &[FeedConfig], at: OffsetDateTime| -> Result<LoadOutcome, LoadError> {
        plans.borrow_mut().push(insert_plan(iocs, &settings_for("tenant-a", feeds), at));
        Ok(LoadOutcome::default())
    };
    let hooks = RoundHooks {
        clock: &now,
        open: &open,
        poll: &no_poll,
        load: &load,
        stored: &nearly_full,
    };
    let report = run_round(&config, &mut Cursors::new(), &hooks);
    assert_eq!(report.failed_feeds, vec!["tx".to_owned()]);
    let stored_plans = plans.borrow();
    let plan = stored_plans.first().ok_or("no load")?;
    let body = plan.batches.first().ok_or("no batch")?.body.clone();
    assert!(body.contains("\"feed\":\"pub\"") && body.contains("\"tlp\":\"red\""));
    assert_eq!(plan.rows, 1);
    Ok(())
}
