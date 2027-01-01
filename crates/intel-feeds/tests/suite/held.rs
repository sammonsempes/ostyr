use crate::clock::now;
use crate::support::feed;
use crate::types::TestResult;
use core_config::load::load_file;
use intel_feeds::budget::Stored;
use intel_feeds::config::{ClickhouseConfig, FeedConfig, FeedFormat};
use intel_feeds::error::{EntryError, FeedError, TaxiiError};
use intel_feeds::formats::{parse_feed, parse_feed_within, record_bounded};
use intel_feeds::limits::{
    FEED_HELD_BYTES, HELD_IOC_OVERHEAD, HELD_STRING_OVERHEAD, MAX_FEED_IOCS, MAX_ROUND_IOCS, MAX_STORED_IOCS, ROUND_HELD_BYTES, TLP_RANK_MASK,
};
use intel_feeds::load::{LoadError, LoadOutcome};
use intel_feeds::model::{held_bytes, Collector, FeedSummary, Ioc, IocType, Merged, Restrictions, Source, Tags, Tlp};
use intel_feeds::read::ReadError;
use intel_feeds::round::cursor_key;
use intel_feeds::round::{run_round, RoundHooks};
use intel_feeds::run::{
    held_digest, ingest, ingest_within, merge_charge, merge_collected, raise_held, refusal, round_bytes_text, settle_held, tlp_rank, ROOM_EXCEEDED,
};
use intel_feeds::store::{insert_plan, row_of, settings_for, RowOutcome, LEGACY_FEED_PREFIX};
use intel_feeds::taxii::{CursorStatus, PollOutcome};
use intel_feeds::types::Cursors;
use std::cell::{Cell, RefCell};
use std::collections::BTreeSet;
use std::fs;
use std::io::{self, BufRead, Cursor, ErrorKind};
use std::path::Path;
use tempfile::tempdir;
use time::macros::datetime;
use time::Duration;
use time::OffsetDateTime;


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
        held_bytes: 0,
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
    assert_eq!(merged.held.len(), 1);
    let kept = merge_collected(
        collector("pub", vec![ioc_from("pub", Tlp::Amber)]),
        now(),
        &mut merged,
        &Stored::default(),
    );
    assert_eq!(kept.failed, None);
    raise_held(&mut merged.records, merged.held, &merged.state);
    let plan = insert_plan(&merged.records, &settings_for("t", &[]), now());
    assert_eq!((plan.rows, plan.unsourced), (1, 0));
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
    merge_collected(
        collector("a", vec![ioc_from("a", Tlp::Green), expired]),
        now(),
        &mut merged,
        &over_the_bound(),
    );
    assert_eq!(merged.held.len(), 1);
    merge_collected(collector("b", vec![ioc_from("b", Tlp::Amber)]), now(), &mut merged, &over_the_bound());
    merge_collected(collector("c", vec![ioc_from("c", Tlp::Clear)]), now(), &mut merged, &over_the_bound());
    assert_eq!(merged.held.len(), THREE_ENTRIES);
    let mut records = vec![ioc_from("d", Tlp::Clear)];
    settle_held(&mut merged.held);
    assert_eq!(merged.held.len(), 1);
    raise_held(&mut records, merged.held, &merged.state);
    assert_eq!(records.iter().map(|record| record.tlp).collect::<Vec<_>>(), vec![Tlp::Amber]);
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


fn open(path: &Path, _room: u64) -> io::Result<Box<dyn BufRead>> {
    if path == Path::new("tx.txt") {
        Ok(Box::new(Cursor::new("203.0.113.5\n203.0.113.6\n")))
    } else if path == Path::new("pub.txt") {
        Ok(Box::new(Cursor::new("203.0.113.5\n")))
    } else {
        Err(io::Error::from(ErrorKind::NotFound))
    }
}


fn nearly_full(_config: &ClickhouseConfig, _feeds: &[FeedConfig], _now: OffsetDateTime) -> Result<Stored, ReadError> {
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


const PAD: usize = 7;


const THREE_ENTRIES: usize = 3;


const FOUR: u64 = 4;


const SEVEN: u64 = 7;


const TWO_ROWS: usize = 2;


const SECOND: u64 = 2;


const COPIES: u64 = 2;


const WIDE_PAD: usize = 2_000;


const MANY_FEEDS: usize = 32;


const BEFORE: u64 = 100;


const TINY_CAP: u64 = 10;


const FIRST_SLOT: u64 = 0x10;


const SECOND_SLOT: u64 = 0x18;


const THIRD_SLOT: u64 = 0x20;


const HELD: u64 = 5_000;


const ROOM_FILE_BYTES: usize = 600;


const BIG_VALUE_BYTES: usize = 62_914_560;


const NEXT_AT: OffsetDateTime = datetime!(2026-11-03 11:00:00 UTC);


fn one_ioc(value: &str) -> Ioc {
    Ioc {
        value: value.to_owned(),
        ..ioc_from("f", Tlp::Amber)
    }
}


#[test]
fn held_bytes_is_the_documented_sum() -> TestResult {
    let bare = Ioc {
        sources: Vec::new(),
        ..ioc_from("f", Tlp::Amber)
    };
    assert_eq!(held_bytes(&bare), HELD_IOC_OVERHEAD + VALUE.len() as u64);
    let one = ioc_from("feed", Tlp::Amber);
    assert_eq!(
        held_bytes(&one),
        HELD_IOC_OVERHEAD + VALUE.len() as u64 + HELD_STRING_OVERHEAD + "feed".len() as u64 + "1".len() as u64
    );
    let mut two = ioc_from("feed", Tlp::Amber);
    two.sources.push(Source {
        feed: "other".to_owned(),
        version: "22".to_owned(),
    });
    assert_eq!(
        held_bytes(&two),
        held_bytes(&one) + HELD_STRING_OVERHEAD + "other".len() as u64 + "22".len() as u64
    );
    let mut tagged = ioc_from("feed", Tlp::Amber);
    let names = ["m", "ac", "cam"];
    let [malware, actor, campaign] = names;
    tagged.tags.malware.push(malware.to_owned());
    tagged.tags.actor.push(actor.to_owned());
    tagged.tags.campaign.push(campaign.to_owned());
    let tag_bytes: u64 = names.iter().map(|name| HELD_STRING_OVERHEAD + name.len() as u64).sum();
    assert_eq!(held_bytes(&tagged), held_bytes(&one) + tag_bytes);
    Ok(())
}


#[test]
fn the_byte_cap_refuses_exactly_at_the_crossing_byte_before_the_iocs_are_kept() -> TestResult {
    let config = feed("crowdsec", FeedFormat::Crowdsec);
    let item = one_ioc("192.0.2.1");
    let size = held_bytes(&item);
    let cap = FOUR * size;
    let mut fits = Collector {
        held_bytes: cap - size,
        ..Collector::default()
    };
    assert!(record_bounded(&mut fits, MAX_FEED_IOCS, cap, 1, Ok(vec![item.clone()])).is_ok());
    assert_eq!((fits.held_bytes, fits.iocs.len(), fits.summary.parsed), (cap, 1, 1));
    let mut crosses = Collector {
        held_bytes: cap - size + 1,
        ..new_collector_for(&config)
    };
    let refused = record_bounded(&mut crosses, MAX_FEED_IOCS, cap, 1, Ok(vec![item.clone()]));
    assert!(matches!(refused, Err(FeedError::TooManyHeldBytes(refused_cap)) if refused_cap == cap));
    assert_eq!((crosses.held_bytes, crosses.iocs.len(), crosses.summary.parsed), (cap - size + 1, 0, 0));
    assert_eq!(
        refused.err().map(|error| error.to_string()),
        Some(format!(
            "too_many_held_bytes: the feed's IOCs would hold more than {cap} bytes, none kept"
        ))
    );
    Ok(())
}


fn new_collector_for(config: &FeedConfig) -> Collector {
    intel_feeds::formats::new_collector(config)
}


#[test]
fn the_count_error_comes_before_the_byte_error_and_a_skip_is_never_a_byte_refusal() -> TestResult {
    let item = one_ioc("192.0.2.1");
    let mut both = Collector {
        iocs: vec![item.clone()],
        held_bytes: u64::MAX - 1,
        ..Collector::default()
    };
    assert!(matches!(
        record_bounded(&mut both, 1, 1, 1, Ok(vec![item.clone()])),
        Err(FeedError::TooManyIocs(1))
    ));
    let mut skipped = Collector {
        held_bytes: SEVEN,
        ..Collector::default()
    };
    assert!(record_bounded(&mut skipped, 1, SEVEN, 1, Err(EntryError::NotAnObject)).is_ok());
    assert_eq!((skipped.held_bytes, skipped.summary.skipped.values().sum::<u64>()), (SEVEN, 1));
    let mut saturating = Collector {
        held_bytes: u64::MAX - 1,
        ..Collector::default()
    };
    assert!(record_bounded(&mut saturating, 1, u64::MAX, 1, Ok(vec![item])).is_ok());
    assert_eq!(saturating.held_bytes, u64::MAX);
    Ok(())
}


fn rows_urlhaus(values: &[&str]) -> String {
    values
        .iter()
        .map(|value| format!("\"1\",\"2026-12-21 00:00:00\",\"http://{value}/\",\"online\",\"None\",\"malware_download\",\"t\",\"l\",\"r\"\r\n"))
        .collect()
}


fn rows_csv(values: &[&str]) -> String {
    format!("value\n{}", values.iter().map(|value| format!("{value}\n")).collect::<String>())
}


fn rows_lines(values: &[&str]) -> String {
    values.iter().map(|value| format!("{value}\n")).collect()
}


fn rows_json(values: &[&str]) -> String {
    format!(
        "[{}]",
        values
            .iter()
            .map(|value| format!("{{\"ioc\":\"{value}\"}}"))
            .collect::<Vec<_>>()
            .join(",")
    )
}


fn rows_stix(values: &[&str]) -> String {
    let objects = values
        .iter()
        .map(|value| format!("{{\"type\":\"indicator\",\"pattern\":\"[ipv4-addr:value = '{value}']\",\"valid_from\":\"2026-11-01T00:00:00Z\"}}"))
        .collect::<Vec<_>>()
        .join(",");
    format!("{{\"objects\":[{objects}]}}")
}


fn rows_misp(values: &[&str]) -> String {
    let attributes = values
        .iter()
        .map(|value| format!("{{\"type\":\"ip-dst\",\"value\":\"{value}\",\"to_ids\":true}}"))
        .collect::<Vec<_>>()
        .join(",");
    format!("{{\"Event\":{{\"Attribute\":[{attributes}]}}}}")
}


fn rows_otx(values: &[&str]) -> String {
    let indicators = values
        .iter()
        .map(|value| {
            format!("{{\"indicator\":\"{value}\",\"type\":\"IPv4\",\"created\":\"2026-10-30T08:00:00\",\"expiration\":null,\"is_active\":1}}")
        })
        .collect::<Vec<_>>()
        .join(",");
    format!("{{\"results\":[{{\"tlp\":\"white\",\"modified\":\"2026-11-01T10:00:00.123456\",\"more_indicators\":false,\"indicators\":[{indicators}]}}],\"count\":1,\"next\":null,\"previous\":null}}")
}


pub struct Layout {
    pub config: FeedConfig,
    pub rows: fn(&[&str]) -> String,
}


pub fn layouts() -> Vec<Layout> {
    let mut csv = feed("csv", FeedFormat::Csv);
    csv.mapping.value = Some("value".to_owned());
    let mut json = feed("json", FeedFormat::Json);
    json.mapping.value = Some("ioc".to_owned());
    vec![
        Layout {
            config: feed("urlhaus", FeedFormat::AbuseChUrlhaus),
            rows: rows_urlhaus,
        },
        Layout { config: csv, rows: rows_csv },
        Layout {
            config: feed("lines", FeedFormat::Crowdsec),
            rows: rows_lines,
        },
        Layout {
            config: json,
            rows: rows_json,
        },
        Layout {
            config: feed("stix", FeedFormat::Stix),
            rows: rows_stix,
        },
        Layout {
            config: feed("misp", FeedFormat::Misp),
            rows: rows_misp,
        },
        Layout {
            config: feed("otx", FeedFormat::OtxPulses),
            rows: rows_otx,
        },
    ]
}


#[test]
fn every_format_refuses_the_second_row_at_a_byte_cap_and_loads_it_under_the_cap() -> TestResult {
    layouts().into_iter().try_for_each(|Layout { config, rows }| -> TestResult {
        let name = config.name.clone();
        let first = parse_feed_within(&config, &mut rows(&["192.0.2.1"]).as_bytes(), now(), u64::MAX)?;
        let both_rows = rows(&["192.0.2.1", "192.0.2.2"]);
        let both = parse_feed_within(&config, &mut both_rows.as_bytes(), now(), u64::MAX)?;
        assert_eq!((first.iocs.len(), both.iocs.len()), (1, TWO_ROWS), "{name}");
        assert_eq!(
            both.held_bytes,
            first.iocs.iter().chain(&both.iocs).skip(1).map(held_bytes).sum::<u64>(),
            "{name}"
        );
        let exact = both.held_bytes;
        assert!(parse_feed_within(&config, &mut both_rows.as_bytes(), now(), exact).is_ok(), "{name}");
        let refused = parse_feed_within(&config, &mut both_rows.as_bytes(), now(), exact - 1);
        assert!(matches!(refused, Err(FeedError::TooManyHeldBytes(cap)) if cap == exact - 1), "{name}");
        assert!(parse_feed(&config, &mut both_rows.as_bytes(), now())?.iocs.len() == TWO_ROWS, "{name}");
        Ok(())
    })
}


#[test]
fn the_real_feed_cap_is_the_edge_of_the_byte_check() -> TestResult {
    let config = feed("crowdsec", FeedFormat::Crowdsec);
    let wide = one_ioc(&format!("http://x/{}", "a".repeat(WIDE_PAD)));
    let size = held_bytes(&wide);
    let mut at_cap = Collector {
        held_bytes: FEED_HELD_BYTES - size,
        ..new_collector_for(&config)
    };
    assert!(record_bounded(&mut at_cap, MAX_FEED_IOCS, FEED_HELD_BYTES, 1, Ok(vec![wide.clone()])).is_ok());
    assert_eq!(at_cap.held_bytes, FEED_HELD_BYTES);
    let refused = record_bounded(&mut at_cap, MAX_FEED_IOCS, FEED_HELD_BYTES, SECOND, Ok(vec![wide]));
    assert!(matches!(refused, Err(FeedError::TooManyHeldBytes(FEED_HELD_BYTES))));
    Ok(())
}


#[test]
fn the_round_charge_is_two_copies_and_the_key_and_a_left_out_feed_is_not_charged() -> TestResult {
    let item = one_ioc("192.0.2.1");
    let charge = COPIES * held_bytes(&item) + item.value.len() as u64;
    assert_eq!(merge_charge(std::slice::from_ref(&item), now()), charge);
    let mut expired = one_ioc("192.0.2.2");
    expired.expires_at = now().checked_sub(Duration::seconds(1));
    assert_eq!(merge_charge(&[item.clone(), expired], now()), charge);
    let mut merged = Merged::default();
    merge_collected(collector("a", vec![item.clone()]), now(), &mut merged, &Stored::default());
    merge_collected(collector("b", vec![item.clone()]), now(), &mut merged, &Stored::default());
    assert_eq!(
        (merged.held_bytes, merged.records.len(), merged.index.len()),
        (COPIES * charge, TWO_ROWS, 1)
    );
    let before = merged.held_bytes;
    merge_collected(collector("c", vec![item]), now(), &mut merged, &over_the_bound());
    assert_eq!((merged.held_bytes, merged.held.len()), (before, 1));
    Ok(())
}


#[test]
fn a_feed_over_the_round_bytes_is_left_out_whole_by_name_one_byte_either_side() -> TestResult {
    let item = one_ioc("192.0.2.1");
    let charge = merge_charge(std::slice::from_ref(&item), now());
    let mut fits = Merged {
        held_bytes: ROUND_HELD_BYTES - charge,
        ..Merged::default()
    };
    let kept = merge_collected(collector("a", vec![item.clone()]), now(), &mut fits, &Stored::default());
    assert_eq!((kept.failed, fits.held_bytes, fits.records.len()), (None, ROUND_HELD_BYTES, 1));
    let mut over = Merged {
        held_bytes: ROUND_HELD_BYTES - charge + 1,
        ..Merged::default()
    };
    let left = merge_collected(collector("b", vec![ioc_from("b", Tlp::Red)]), now(), &mut over, &Stored::default());
    assert_eq!(left.failed, Some(round_bytes_text()));
    assert_eq!(
        round_bytes_text(),
        format!("round_ioc_bytes: the round would hold more than {ROUND_HELD_BYTES} bytes of IOCs, feed left out")
    );
    assert_eq!(
        (over.held_bytes, over.records.len(), over.index.len(), over.held.len()),
        (ROUND_HELD_BYTES - charge + 1, 0, 0, 1)
    );
    let mut records = vec![ioc_from("c", Tlp::Clear)];
    raise_held(&mut records, over.held, &over.state);
    assert_eq!(records.first().map(|record| record.tlp), Some(Tlp::Red));
    Ok(())
}


#[test]
fn the_refusal_order_is_stored_exceeded_then_count_then_bytes_then_the_stored_bounds() -> TestResult {
    let index = Merged::default().index;
    let none = BTreeSet::new();
    let many: BTreeSet<(IocType, String)> = (0..=MAX_ROUND_IOCS).map(|number| (IocType::Url, format!("http://x/{number}"))).collect();
    let starts = |reason: Option<String>, prefix: &str| reason.is_some_and(|text| text.starts_with(prefix));
    assert!(starts(
        refusal(&Stored::default(), &index, &many, 0, 0, ROUND_HELD_BYTES + 1, None),
        "round_ioc_cap"
    ));
    assert!(starts(
        refusal(&Stored::default(), &index, &none, 0, 0, ROUND_HELD_BYTES + 1, None),
        "round_ioc_bytes"
    ));
    assert!(starts(
        refusal(&Stored::default(), &index, &none, 0, MAX_STORED_IOCS + 1, ROUND_HELD_BYTES + 1, None),
        "round_ioc_bytes"
    ));
    assert!(starts(
        refusal(&Stored::default(), &index, &none, 0, MAX_STORED_IOCS + 1, ROUND_HELD_BYTES, None),
        "stored_ioc_cap:"
    ));
    assert_eq!(refusal(&Stored::default(), &index, &none, 0, 0, ROUND_HELD_BYTES, None), None);
    assert!(starts(
        refusal(&over_the_bound(), &index, &none, 0, 0, ROUND_HELD_BYTES + 1, None),
        "stored_ioc_cap_exceeded"
    ));
    Ok(())
}


#[test]
fn one_value_in_many_feeds_is_charged_once_per_record_not_once_per_key() -> TestResult {
    let item = one_ioc("192.0.2.1");
    let charge = merge_charge(std::slice::from_ref(&item), now());
    let mut merged = Merged::default();
    (0..MANY_FEEDS).for_each(|number| {
        merge_collected(
            collector(&format!("f{number}"), vec![item.clone()]),
            now(),
            &mut merged,
            &Stored::default(),
        );
    });
    assert_eq!(
        (merged.index.len(), merged.records.len(), merged.held_bytes),
        (1, MANY_FEEDS, MANY_FEEDS as u64 * charge)
    );
    Ok(())
}


fn tail_of(caps: (u64, u64), held: u64, file: &str) -> (FeedSummary, Merged, u64) {
    let seen = Cell::new(0);
    let text = file.to_owned();
    let reader = |_path: &Path, given: u64| -> io::Result<Box<dyn BufRead>> {
        seen.set(given);
        Ok(Box::new(Cursor::new(text.clone().into_bytes())))
    };
    let mut merged = Merged {
        held_bytes: held,
        ..Merged::default()
    };
    let summary = ingest_within(
        &feed("crowdsec", FeedFormat::Crowdsec),
        vec![FIRST_SLOT],
        now(),
        &reader,
        &mut merged,
        &Stored::default(),
        caps,
    );
    (summary, merged, seen.get())
}


#[test]
fn ingest_hands_the_file_the_room_left_and_the_collector_what_the_file_leaves() -> TestResult {
    let padding = format!("#{}\n", "p".repeat(ROOM_FILE_BYTES - PAD));
    let loaded = format!("{padding}192.0.2.1\n");
    let file = loaded.len() as u64;
    let size = parse_feed(&feed("crowdsec", FeedFormat::Crowdsec), &mut "192.0.2.1\n".as_bytes(), now())?.held_bytes;
    let (fits, merged, room) = tail_of((HELD, u64::MAX), BEFORE, &loaded);
    assert_eq!((room, fits.failed, merged.records.len()), (HELD - BEFORE, None, 1));
    let (feed_limited, limited, _) = tail_of((HELD, TINY_CAP), BEFORE, &loaded);
    assert_eq!(
        feed_limited.failed.as_deref(),
        Some("too_many_held_bytes: the feed's IOCs would hold more than 10 bytes, none kept")
    );
    assert!(limited.records.is_empty());
    let (shared, kept, _) = tail_of((BEFORE + file + size - 1, u64::MAX), BEFORE, &loaded);
    assert_eq!(shared.failed, Some(round_bytes_text()));
    assert!(kept.records.is_empty());
    assert_eq!(
        (merged.held.len(), limited.held.as_slice(), kept.held.as_slice()),
        (0, &[FIRST_SLOT][..], &[FIRST_SLOT][..])
    );
    let (alone, _, _) = tail_of((file + size - 1, u64::MAX), 0, &loaded);
    assert_eq!(
        alone.failed,
        Some(format!(
            "too_many_held_bytes: the feed's IOCs would hold more than {} bytes, none kept",
            size - 1
        ))
    );
    let (exact, _, _) = tail_of((file + size, u64::MAX), 0, &loaded);
    assert_eq!(exact.failed, None);
    Ok(())
}


#[test]
fn a_file_that_does_not_fit_the_room_is_left_out_by_name_unread() -> TestResult {
    let reader = |_path: &Path, _room: u64| -> io::Result<Box<dyn BufRead>> { Err(io::Error::new(ErrorKind::QuotaExceeded, ROOM_EXCEEDED)) };
    let mut merged = Merged::default();
    let summary = ingest(
        &feed("crowdsec", FeedFormat::Crowdsec),
        Restrictions::default(),
        now(),
        &reader,
        &mut merged,
        &Stored::default(),
    );
    assert_eq!(summary.failed, Some(round_bytes_text()));
    let other = |_path: &Path, _room: u64| -> io::Result<Box<dyn BufRead>> { Err(io::Error::from(ErrorKind::NotFound)) };
    let missing = ingest(
        &feed("crowdsec", FeedFormat::Crowdsec),
        Restrictions::default(),
        now(),
        &other,
        &mut merged,
        &Stored::default(),
    );
    assert!(missing.failed.is_some_and(|reason| !reason.starts_with("round_ioc_bytes")));
    Ok(())
}


#[test]
fn the_digest_keeps_the_rank_in_its_low_bits_and_the_key_changes_each_round() -> TestResult {
    let order = [Tlp::Clear, Tlp::Green, Tlp::Amber, Tlp::AmberStrict, Tlp::Red];
    let ranks: Vec<u64> = order.into_iter().map(tlp_rank).collect();
    assert_eq!(ranks, (0..order.len() as u64).collect::<Vec<_>>());
    let (first, second) = (Merged::default(), Merged::default());
    let digest = |merged: &Merged, tlp: Tlp| held_digest(&merged.state, IocType::Ipv4, VALUE, tlp);
    assert_eq!(digest(&first, Tlp::Red) & TLP_RANK_MASK, tlp_rank(Tlp::Red));
    assert_eq!(digest(&first, Tlp::Red) & !TLP_RANK_MASK, digest(&first, Tlp::Clear) & !TLP_RANK_MASK);
    assert_ne!(digest(&first, Tlp::Red) & !TLP_RANK_MASK, digest(&second, Tlp::Red) & !TLP_RANK_MASK);
    assert_ne!(
        held_digest(&first.state, IocType::Ipv4, VALUE, Tlp::Red) & !TLP_RANK_MASK,
        held_digest(&first.state, IocType::Domain, VALUE, Tlp::Red) & !TLP_RANK_MASK
    );
    Ok(())
}


#[test]
fn settling_keeps_one_digest_per_value_with_its_highest_rank() -> TestResult {
    let (amber, green, red, strict) = (tlp_rank(Tlp::Amber), tlp_rank(Tlp::Green), tlp_rank(Tlp::Red), tlp_rank(Tlp::AmberStrict));
    let mut held = vec![
        SECOND_SLOT | amber,
        FIRST_SLOT | green,
        SECOND_SLOT | red,
        FIRST_SLOT | strict,
        THIRD_SLOT,
    ];
    settle_held(&mut held);
    assert_eq!(held, vec![FIRST_SLOT | strict, SECOND_SLOT | red, THIRD_SLOT]);
    let mut empty = Vec::new();
    settle_held(&mut empty);
    assert!(empty.is_empty());
    Ok(())
}


#[test]
fn a_held_tlp_only_raises_a_record_and_unrelated_records_stay() -> TestResult {
    let mut merged = Merged::default();
    merge_collected(collector("tx", vec![ioc_from("tx", Tlp::Green)]), now(), &mut merged, &over_the_bound());
    let mut records = vec![ioc_from("a", Tlp::Clear), ioc_from("b", Tlp::Red), one_ioc("198.51.100.9")];
    records.iter_mut().skip(TWO_ROWS).for_each(|record| record.tlp = Tlp::Clear);
    raise_held(&mut records, merged.held, &merged.state);
    assert_eq!(
        records.iter().map(|record| record.tlp).collect::<Vec<_>>(),
        vec![Tlp::Green, Tlp::Red, Tlp::Clear]
    );
    let mut idle = records.clone();
    raise_held(&mut idle, Vec::new(), &merged.state);
    assert_eq!(idle, records);
    Ok(())
}


const TWO_TAXII: &str = "feeds:\n  - name: tx1\n    format: taxii21\n    taxii:\n      api_root: http://127.0.0.1:9\n      collection: c1\n      user: u\n      password_file: /x\n  \
    - name: tx2\n    format: taxii21\n    taxii:\n      api_root: http://127.0.0.1:9\n      collection: c1\n      user: u\n      password_file: /x\n  \
    - name: tx3\n    format: taxii21\n    taxii:\n      api_root: http://127.0.0.1:9\n      collection: c1\n      user: u\n      password_file: /x\n";


fn big_poll(feed: &FeedConfig, _cursor: Option<OffsetDateTime>, _now: OffsetDateTime) -> Result<PollOutcome, TaxiiError> {
    let value = format!("http://{}/{}", feed.name, "a".repeat(BIG_VALUE_BYTES));
    Ok(PollOutcome {
        iocs: vec![Ioc {
            ioc_type: IocType::Url,
            ..one_ioc(&value)
        }],
        summary: FeedSummary {
            feed: feed.name.clone(),
            ..FeedSummary::default()
        },
        next_added_after: Some(NEXT_AT),
        cursor: CursorStatus::Advanced,
        pages: 1,
        more_left: false,
        next_refused: false,
    })
}


fn no_open(_path: &Path, _room: u64) -> io::Result<Box<dyn BufRead>> {
    Err(io::Error::from(ErrorKind::NotFound))
}


#[test]
fn a_taxii_poll_that_would_take_the_round_over_its_bytes_is_left_out_and_its_cursor_stays() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("feeds.yaml");
    fs::write(&path, format!("{TWO_TAXII}{CLICKHOUSE_TAXII}"))?;
    let config = load_file(&path)?;
    let loaded = RefCell::new(Vec::new());
    let load = |_config: &ClickhouseConfig, iocs: &[Ioc], _feeds: &[FeedConfig], _now: OffsetDateTime| -> Result<LoadOutcome, LoadError> {
        loaded.borrow_mut().push(iocs.len());
        Ok(LoadOutcome {
            rows_per_batch: vec![iocs.len()],
            batches_planned: 1,
            ..LoadOutcome::default()
        })
    };
    let hooks = RoundHooks {
        clock: &now,
        open: &no_open,
        poll: &big_poll,
        load: &load,
        stored: &|_config, _feeds, _now| Ok(Stored::default()),
    };
    let mut cursors = Cursors::new();
    let report = run_round(&config, &mut cursors, &hooks);
    assert_eq!(report.failed_feeds, vec!["tx2".to_owned(), "tx3".to_owned()]);
    assert_eq!((report.iocs, report.load_error), (1, None));
    assert_eq!(*loaded.borrow(), vec![1]);
    let key_of = |name: &str| config.feeds.iter().find(|feed| feed.name == name).and_then(cursor_key);
    assert_eq!(key_of("tx1").and_then(|key| cursors.get(&key).copied()), Some(NEXT_AT));
    assert_eq!(key_of("tx2").and_then(|key| cursors.get(&key).copied()), None);
    assert_eq!(key_of("tx3").and_then(|key| cursors.get(&key).copied()), None);
    Ok(())
}


const CLICKHOUSE_TAXII: &str =
    "clickhouse:\n  url: http://127.0.0.1:9\n  user: u\n  password_file: /x\n  database: d\n  table: t\n  dictionary: dd\n  tenant: tenant-a\n";


#[test]
fn a_held_digest_of_another_value_never_raises_a_record() -> TestResult {
    let state = Merged::default().state;
    let own = held_digest(&state, IocType::Ipv4, VALUE, Tlp::Clear);
    let slot = TLP_RANK_MASK + 1;
    let neighbours = vec![own.wrapping_sub(slot) | tlp_rank(Tlp::Red), own.wrapping_add(slot) | tlp_rank(Tlp::Red)];
    let mut records = vec![ioc_from("a", Tlp::Clear)];
    raise_held(&mut records, neighbours, &state);
    assert_eq!(records.first().map(|record| record.tlp), Some(Tlp::Clear));
    Ok(())
}


#[test]
fn a_clear_held_digest_changes_no_record() -> TestResult {
    let merged = Merged::default();
    let held = vec![held_digest(&merged.state, IocType::Ipv4, VALUE, Tlp::Clear)];
    let mut records = vec![ioc_from("a", Tlp::Green)];
    raise_held(&mut records, held, &merged.state);
    assert_eq!(records.first().map(|record| record.tlp), Some(Tlp::Green));
    Ok(())
}
