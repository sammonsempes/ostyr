use crate::support::feed;
use crate::types::TestResult;
use core_config::load::load_file;
use intel_feeds::budget::{FeedRoom, Stored};
use intel_feeds::config::{ClickhouseConfig, FeedConfig, FeedFormat, FeedsFile};
use intel_feeds::error::TaxiiError;
use intel_feeds::limits::{MAX_READ_ROWS, MAX_ROUND_IOCS};
use intel_feeds::load::{LoadError, LoadOutcome};
use intel_feeds::model::{Collector, FeedSummary, Ioc, IocType, Merged, Source, Tags, Tlp};
use intel_feeds::read::ReadError;
use intel_feeds::round::{cursor_key, log_stored_cap, run_round, RoundHooks, RoundReport};
use intel_feeds::run::{merge_collected, refusal, row_digest, share_refusal};
use intel_feeds::taxii::{CursorStatus, PollOutcome};
use intel_feeds::types::{Cursors, IocIndex};
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, BufRead, Cursor, ErrorKind, Write};
use std::path::Path;
use std::sync::{Arc, LazyLock, Mutex};
use tempfile::tempdir;
use time::macros::datetime;
use time::{Duration, OffsetDateTime};
use tracing::Dispatch;


const NOW: OffsetDateTime = datetime!(2026-11-03 12:00:00 UTC);


const NEXT: OffsetDateTime = datetime!(2026-11-03 11:00:00 UTC);


const OLDER: OffsetDateTime = datetime!(2026-11-03 10:00:00 UTC);


const TWO: usize = 2;


const THREE: usize = 3;


const FOUR: usize = 4;


const FIVE: usize = 5;


const SEVEN: usize = 7;


const ROUNDS: usize = 5;


const FLOOD_SHARE: usize = 4;


const STEADY_SHARE: usize = 6;


const HASH_CHARS: usize = 64;


const CLICKHOUSE: &str =
    "clickhouse:\n  url: http://127.0.0.1:9\n  user: u\n  password_file: /x\n  database: d\n  table: t\n  dictionary: dd\n  tenant: tenant-a\n";


struct Table {
    rows: RefCell<BTreeMap<String, BTreeSet<String>>>,
    files: RefCell<BTreeMap<String, String>>,
}


fn table() -> Table {
    Table {
        rows: RefCell::new(BTreeMap::new()),
        files: RefCell::new(BTreeMap::new()),
    }
}


fn two_feeds(flood: usize, steady: usize) -> Result<FeedsFile, Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let path = dir.path().join("feeds.yaml");
    fs::write(
        &path,
        format!(
            "feeds:\n  - name: flood\n    format: crowdsec\n    path: flood\n    max_live_rows: {flood}\n  \
            - name: steady\n    format: crowdsec\n    path: steady\n    max_live_rows: {steady}\n{CLICKHOUSE}"
        ),
    )?;
    Ok(load_file(&path)?)
}


fn rooms(table: &Table, feeds: &[FeedConfig]) -> Stored {
    let rows = table.rows.borrow();
    let held = feeds.iter().filter_map(|entry| {
        entry.max_live_rows.map(|cap| {
            let digests = rows.get(&entry.name).map_or_else(BTreeSet::new, BTreeSet::clone);
            (
                entry.name.clone(),
                FeedRoom {
                    cap,
                    digests,
                    exceeded: false,
                },
            )
        })
    });
    Stored {
        feeds: held.collect(),
        live: rows.values().map(BTreeSet::len).sum(),
        ..Stored::default()
    }
}


fn no_poll(_feed: &FeedConfig, _cursor: Option<OffsetDateTime>, _now: OffsetDateTime) -> Result<PollOutcome, TaxiiError> {
    Err(TaxiiError::Unavailable)
}


fn round(config: &FeedsFile, table: &Table) -> RoundReport {
    round_storing(config, table, usize::MAX)
}


/// A round whose load stores the first `keep` records only.
fn round_storing(config: &FeedsFile, table: &Table, keep: usize) -> RoundReport {
    let open = |path: &Path, _room: u64| -> io::Result<Box<dyn BufRead>> {
        table
            .files
            .borrow()
            .get(path.to_string_lossy().as_ref())
            .map(|text| Box::new(Cursor::new(text.clone().into_bytes())) as Box<dyn BufRead>)
            .ok_or_else(|| io::Error::from(ErrorKind::NotFound))
    };
    let load = |_config: &ClickhouseConfig, iocs: &[Ioc], _feeds: &[FeedConfig], _now: OffsetDateTime| -> Result<LoadOutcome, LoadError> {
        let mut rows = table.rows.borrow_mut();
        iocs.iter().take(keep).for_each(|ioc| {
            ioc.sources.iter().for_each(|source| {
                rows.entry(source.feed.clone()).or_default().insert(row_digest(ioc.ioc_type, &ioc.value));
            });
        });
        Ok(LoadOutcome::default())
    };
    let stored = |_config: &ClickhouseConfig, feeds: &[FeedConfig], _now: OffsetDateTime| -> Result<Stored, ReadError> { Ok(rooms(table, feeds)) };
    let hooks = RoundHooks {
        clock: &|| NOW,
        open: &open,
        poll: &no_poll,
        load: &load,
        stored: &stored,
    };
    run_round(config, &mut Cursors::new(), &hooks)
}


fn send(table: &Table, name: &str, values: &[&str]) {
    table.files.borrow_mut().insert(name.to_owned(), values.join("\n"));
}


fn held_rows(table: &Table, name: &str) -> usize {
    table.rows.borrow().get(name).map_or(0, BTreeSet::len)
}


#[test]
fn a_feed_that_rotates_its_values_is_left_out_at_its_share_and_the_other_one_never_notices() -> TestResult {
    let config = two_feeds(FLOOD_SHARE, STEADY_SHARE)?;
    let table = table();
    send(&table, "flood", &["192.0.2.1", "192.0.2.2"]);
    send(&table, "steady", &["198.51.100.1", "198.51.100.2"]);
    assert!(round(&config, &table).failed_feeds.is_empty());
    send(&table, "flood", &["192.0.2.3", "192.0.2.4"]);
    send(&table, "steady", &["198.51.100.1", "198.51.100.3"]);
    assert!(round(&config, &table).failed_feeds.is_empty());
    assert_eq!((held_rows(&table, "flood"), held_rows(&table, "steady")), (FOUR, THREE));
    send(&table, "flood", &["192.0.2.5", "192.0.2.6"]);
    send(&table, "steady", &["198.51.100.1", "198.51.100.4"]);
    assert_eq!(round(&config, &table).failed_feeds, vec!["flood".to_owned()]);
    assert_eq!((held_rows(&table, "flood"), held_rows(&table, "steady")), (FOUR, FOUR));
    let fresh = row_digest(IocType::Ipv4, "198.51.100.4");
    assert!(table.rows.borrow().get("steady").is_some_and(|rows| rows.contains(&fresh)));
    Ok(())
}


#[test]
fn a_feed_exactly_at_its_share_that_sends_the_same_rows_is_admitted_for_ever() -> TestResult {
    let config = two_feeds(FLOOD_SHARE, STEADY_SHARE)?;
    let table = table();
    send(&table, "flood", &["192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4"]);
    send(&table, "steady", &["198.51.100.1"]);
    (0..ROUNDS).for_each(|number| {
        assert!(round(&config, &table).failed_feeds.is_empty(), "round {number}");
        assert_eq!(held_rows(&table, "flood"), FLOOD_SHARE);
    });
    Ok(())
}


#[test]
fn a_feed_with_a_missing_file_leaves_its_room_to_nobody_and_a_removed_feed_has_no_share() -> TestResult {
    let config = two_feeds(FLOOD_SHARE, TWO)?;
    let table = table();
    send(&table, "flood", &["192.0.2.1", "192.0.2.2", "192.0.2.3"]);
    send(&table, "steady", &["198.51.100.1"]);
    assert!(round(&config, &table).failed_feeds.is_empty());
    table.files.borrow_mut().remove("flood");
    send(&table, "steady", &["198.51.100.1", "198.51.100.2", "198.51.100.3"]);
    assert_eq!(round(&config, &table).failed_feeds, vec!["flood".to_owned(), "steady".to_owned()]);
    assert_eq!((held_rows(&table, "flood"), held_rows(&table, "steady")), (THREE, 1));
    let mut renamed = config.clone();
    renamed.feeds.iter_mut().filter(|entry| entry.name == "flood").for_each(|entry| {
        entry.name = "flood2".to_owned();
    });
    send(&table, "flood", &["192.0.2.5", "192.0.2.6", "192.0.2.7", "192.0.2.8"]);
    send(&table, "steady", &["198.51.100.1"]);
    assert!(round(&renamed, &table).failed_feeds.is_empty());
    assert_eq!((held_rows(&table, "flood"), held_rows(&table, "flood2")), (THREE, FOUR));
    Ok(())
}


#[test]
fn a_feed_whose_load_stored_only_a_part_is_admitted_again_and_never_counted_twice() -> TestResult {
    let config = two_feeds(FLOOD_SHARE, STEADY_SHARE)?;
    let table = table();
    send(&table, "flood", &["192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4"]);
    send(&table, "steady", &["198.51.100.1"]);
    assert!(round_storing(&config, &table, TWO).failed_feeds.is_empty());
    assert_eq!((held_rows(&table, "flood"), held_rows(&table, "steady")), (TWO, 0));
    (0..TWO).for_each(|number| {
        assert!(round(&config, &table).failed_feeds.is_empty(), "round {number}");
        assert_eq!((held_rows(&table, "flood"), held_rows(&table, "steady")), (FLOOD_SHARE, 1));
    });
    Ok(())
}


#[test]
fn a_feed_taken_back_has_its_whole_share_once_its_old_rows_expired() -> TestResult {
    let config = two_feeds(FLOOD_SHARE, STEADY_SHARE)?;
    let table = table();
    send(&table, "flood", &["192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4"]);
    send(&table, "steady", &["198.51.100.1"]);
    assert!(round(&config, &table).failed_feeds.is_empty());
    let mut without = config.clone();
    without.feeds.retain(|entry| entry.name != "flood");
    assert!(round(&without, &table).failed_feeds.is_empty());
    send(&table, "flood", &["192.0.2.5", "192.0.2.6", "192.0.2.7", "192.0.2.8"]);
    assert_eq!(round(&config, &table).failed_feeds, vec!["flood".to_owned()]);
    table.rows.borrow_mut().remove("flood");
    assert!(round(&config, &table).failed_feeds.is_empty());
    assert_eq!(held_rows(&table, "flood"), FLOOD_SHARE);
    Ok(())
}


#[test]
fn without_any_share_the_stored_read_and_the_round_are_unchanged() -> TestResult {
    let mut config = two_feeds(FLOOD_SHARE, STEADY_SHARE)?;
    config.feeds.iter_mut().for_each(|entry| entry.max_live_rows = None);
    let table = table();
    send(&table, "flood", &["192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4", "192.0.2.5"]);
    send(&table, "steady", &["198.51.100.1"]);
    assert!(round(&config, &table).failed_feeds.is_empty());
    assert_eq!(held_rows(&table, "flood"), FIVE);
    assert!(rooms(&table, &config.feeds).feeds.is_empty());
    Ok(())
}


#[test]
fn the_stored_read_gets_the_feeds_of_the_snapshot() -> TestResult {
    let config = two_feeds(FLOOD_SHARE, STEADY_SHARE)?;
    let seen = RefCell::new(Vec::new());
    let watching = |_config: &ClickhouseConfig, feeds: &[FeedConfig], _now: OffsetDateTime| {
        seen.borrow_mut().extend_from_slice(feeds);
        Ok::<Stored, ReadError>(Stored::default())
    };
    let hooks = RoundHooks {
        clock: &|| NOW,
        open: &|_path, _room| Err(io::Error::from(ErrorKind::NotFound)),
        poll: &no_poll,
        load: &|_config, _iocs, _feeds, _now| Ok(LoadOutcome::default()),
        stored: &watching,
    };
    run_round(&config, &mut Cursors::new(), &hooks);
    assert_eq!(*seen.borrow(), config.feeds);
    Ok(())
}


fn ioc(ioc_type: IocType, value: &str) -> Ioc {
    Ioc {
        ioc_type,
        value: value.to_owned(),
        sources: vec![Source {
            feed: "full".to_owned(),
            version: "1".to_owned(),
        }],
        first_seen: NOW,
        last_seen: NOW,
        confidence: 1,
        tlp: Tlp::Amber,
        expires_at: None,
        tags: Tags::default(),
    }
}


fn collector(name: &str, iocs: Vec<Ioc>) -> Collector {
    Collector {
        iocs,
        summary: FeedSummary {
            feed: name.to_owned(),
            ..FeedSummary::default()
        },
        held_bytes: 0,
    }
}


fn room(cap: usize, held: &[(IocType, &str)]) -> FeedRoom {
    FeedRoom {
        cap,
        digests: held.iter().map(|(ioc_type, value)| row_digest(*ioc_type, value)).collect(),
        exceeded: false,
    }
}


fn stored_of(entries: Vec<(&str, FeedRoom)>) -> Stored {
    Stored {
        feeds: entries.into_iter().map(|(name, entry)| (name.to_owned(), entry)).collect(),
        ..Stored::default()
    }
}


fn merge(name: &str, iocs: Vec<Ioc>, stored: &Stored) -> (Option<String>, usize) {
    let mut merged = Merged::default();
    let summary = merge_collected(collector(name, iocs), NOW, &mut merged, stored);
    (summary.failed, merged.records.len())
}


#[test]
fn repeated_lines_of_one_value_count_against_the_share() -> TestResult {
    let stored = stored_of(vec![("full", room(TWO, &[]))]);
    let same = |count: usize| (0..count).map(|_| ioc(IocType::Ipv4, "192.0.2.1")).collect::<Vec<_>>();
    let (reason, records) = merge("full", same(THREE), &stored);
    assert_eq!(
        reason.as_deref(),
        Some("stored_ioc_feed_cap: the feed would hold 1 live rows and sends 3, its max_live_rows is 2, feed left out")
    );
    assert_eq!(records, 0);
    assert_eq!(merge("full", same(TWO), &stored), (None, TWO));
    Ok(())
}


#[test]
fn a_feed_already_over_its_share_is_left_out_alone_whatever_it_sends() -> TestResult {
    let mut over = room(TWO, &[(IocType::Ipv4, "192.0.2.1")]);
    over.exceeded = true;
    let stored = stored_of(vec![("full", over), ("beside", room(TWO, &[]))]);
    let (reason, records) = merge("full", vec![ioc(IocType::Ipv4, "192.0.2.1")], &stored);
    assert_eq!(
        reason.as_deref(),
        Some("stored_ioc_feed_cap: the feed already holds more than its max_live_rows of 2 live rows, feed left out")
    );
    assert_eq!(records, 0);
    assert_eq!(merge("beside", vec![ioc(IocType::Ipv4, "192.0.2.1")], &stored), (None, 1));
    assert_eq!(merge("unknown", vec![ioc(IocType::Ipv4, "192.0.2.1")], &stored), (None, 1));
    Ok(())
}


#[test]
fn a_value_only_another_feed_holds_is_new_for_this_feed() -> TestResult {
    let stored = stored_of(vec![
        ("full", room(1, &[(IocType::Ipv4, "192.0.2.1")])),
        ("beside", room(TWO, &[(IocType::Ipv4, "192.0.2.2")])),
    ]);
    let (reason, _) = merge("full", vec![ioc(IocType::Ipv4, "192.0.2.2")], &stored);
    assert!(reason.is_some_and(|text| text.contains("would hold 2 live rows and sends 1, its max_live_rows is 1")));
    assert_eq!(merge("beside", vec![ioc(IocType::Ipv4, "192.0.2.2")], &stored), (None, 1));
    Ok(())
}


#[test]
fn urls_and_hashes_count_against_the_share() -> TestResult {
    let stored = stored_of(vec![("full", room(TWO, &[(IocType::Url, "http://x.example/1")]))]);
    let hash = "a".repeat(HASH_CHARS);
    let sent = vec![ioc(IocType::Url, "http://x.example/2"), ioc(IocType::Sha256, &hash)];
    let (reason, _) = merge("full", sent, &stored);
    assert!(reason.is_some_and(|text| text.contains("would hold 3 live rows and sends 2, its max_live_rows is 2")));
    assert_eq!(merge("full", vec![ioc(IocType::Sha256, &hash)], &stored), (None, 1));
    Ok(())
}


#[test]
fn expired_indicators_do_not_count_against_the_share() -> TestResult {
    let stored = stored_of(vec![("full", room(1, &[]))]);
    let mut gone = ioc(IocType::Ipv4, "192.0.2.1");
    gone.expires_at = NOW.checked_sub(Duration::seconds(1));
    let sent = vec![gone.clone(), gone, ioc(IocType::Ipv4, "192.0.2.2")];
    assert_eq!(merge("full", sent, &stored), (None, 1));
    Ok(())
}


#[test]
fn the_table_over_its_cap_is_named_first_and_the_share_before_the_round() -> TestResult {
    let broken = Stored {
        exceeded: true,
        live: MAX_READ_ROWS + 1,
        ..stored_of(vec![("full", room(1, &[]))])
    };
    let sent = vec![ioc(IocType::Ipv4, "192.0.2.1"), ioc(IocType::Ipv4, "192.0.2.2")];
    let (reason, _) = merge("full", sent.clone(), &broken);
    assert!(reason.is_some_and(|text| text.starts_with("stored_ioc_cap_exceeded: ")));
    let many: BTreeSet<(IocType, String)> = (0..=MAX_ROUND_IOCS).map(|number| (IocType::Url, number.to_string())).collect();
    let over = share_refusal(&room(1, &[]), &sent, NOW);
    assert!(over.is_some());
    let text = refusal(&Stored::default(), &IocIndex::new(), &many, 0, 0, 0, over).ok_or("admitted")?;
    assert!(text.starts_with("stored_ioc_feed_cap: "), "{text}");
    let round_only = refusal(&Stored::default(), &IocIndex::new(), &many, 0, 0, 0, None).ok_or("admitted")?;
    assert!(round_only.starts_with("round_ioc_cap: "), "{round_only}");
    Ok(())
}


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


#[test]
fn the_reason_holds_three_numbers_and_the_warning_names_the_feed() -> TestResult {
    LazyLock::force(&ANCHOR);
    let held: Vec<String> = (0..FIVE).map(|number| format!("192.0.2.{number}")).collect();
    let entries: Vec<(IocType, &str)> = held.iter().map(|value| (IocType::Ipv4, value.as_str())).collect();
    let stored = stored_of(vec![("full", room(FIVE, &entries))]);
    let sent = vec![
        ioc(IocType::Ipv4, "192.0.2.1"),
        ioc(IocType::Ipv4, "198.51.100.1"),
        ioc(IocType::Domain, "marker.example"),
    ];
    let summary = merge_collected(collector("full", sent), NOW, &mut Merged::default(), &stored);
    assert_eq!(held.len() + TWO, SEVEN);
    assert_eq!(
        summary.failed.as_deref(),
        Some("stored_ioc_feed_cap: the feed would hold 7 live rows and sends 3, its max_live_rows is 5, feed left out")
    );
    let capture = Capture::default();
    let writer = capture.clone();
    let subscriber = tracing_subscriber::fmt().with_ansi(false).with_writer(move || writer.clone()).finish();
    tracing::subscriber::with_default(subscriber, || log_stored_cap(&[summary], &stored));
    let logged = String::from_utf8(capture.0.lock().map_err(|_| "poisoned")?.clone())?;
    assert!(
        logged.contains("intel feeds left out: stored bound") && logged.contains("names=\"full\""),
        "{logged}"
    );
    Ok(())
}


#[test]
fn the_values_of_a_feed_over_its_share_still_restrict() -> TestResult {
    let stored = stored_of(vec![("full", room(1, &[]))]);
    let mut merged = Merged::default();
    let sent = vec![ioc(IocType::Ipv4, "192.0.2.1"), ioc(IocType::Ipv4, "192.0.2.2")];
    let summary = merge_collected(collector("full", sent), NOW, &mut merged, &stored);
    assert!(summary.failed.is_some());
    assert_eq!(merged.held.len(), TWO);
    Ok(())
}


#[test]
fn a_taxii_feed_over_its_share_keeps_its_cursor() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("feeds.yaml");
    fs::write(
        &path,
        format!(
            "feeds:\n  - name: tx\n    format: taxii21\n    max_live_rows: 1\n    taxii:\n      api_root: http://127.0.0.1:9\n      \
            collection: c1\n      user: u\n      password_file: /x\n{CLICKHOUSE}"
        ),
    )?;
    let config: FeedsFile = load_file(&path)?;
    let key = config.feeds.first().and_then(cursor_key).ok_or("no taxii feed")?;
    let sent = Cell::new(TWO);
    let poll = |_feed: &FeedConfig, _cursor: Option<OffsetDateTime>, _now: OffsetDateTime| {
        Ok(PollOutcome {
            iocs: (0..sent.get()).map(|number| ioc(IocType::Ipv4, &format!("192.0.2.{number}"))).collect(),
            summary: FeedSummary {
                feed: "tx".to_owned(),
                ..FeedSummary::default()
            },
            next_added_after: Some(NEXT),
            cursor: CursorStatus::Advanced,
            pages: 1,
            more_left: false,
            next_refused: false,
        })
    };
    let empty = |_config: &ClickhouseConfig, _feeds: &[FeedConfig], _now: OffsetDateTime| Ok(stored_of(vec![("tx", room(1, &[]))]));
    let hooks = RoundHooks {
        clock: &|| NOW,
        open: &|_path, _room| Err(io::Error::from(ErrorKind::NotFound)),
        poll: &poll,
        load: &|_config, _iocs, _feeds, _now| Ok(LoadOutcome::default()),
        stored: &empty,
    };
    let mut cursors = Cursors::from([(key.clone(), OLDER)]);
    let report = run_round(&config, &mut cursors, &hooks);
    assert_eq!((report.failed_feeds, report.iocs), (vec!["tx".to_owned()], 0));
    assert_eq!(cursors.get(&key), Some(&OLDER));
    sent.set(1);
    assert!(run_round(&config, &mut cursors, &hooks).failed_feeds.is_empty());
    assert_eq!(cursors.get(&key), Some(&NEXT));
    Ok(())
}


const VECTORS: [(IocType, &str, &str); 8] = [
    (
        IocType::Ipv4,
        "203.0.113.9",
        "9260567a33099e713dc596f6a3ba5e463bef4b9810f1a2e278c17d9577e6adc2",
    ),
    (
        IocType::Ipv6,
        "2001:db8::9",
        "b9d9b35249716609911896a216046e964009aa78a041edfbfc604c3c7c01cc68",
    ),
    (
        IocType::Cidr,
        "198.51.100.0/24",
        "a4ea308de60a155c1005e0d227280931adc5778cb5b75d32cbcbcdf12e927002",
    ),
    (
        IocType::Domain,
        "a.example",
        "04e218b7d117835037a08e74ac9b249908c0073bc9c0ff2a71aa521624411297",
    ),
    (
        IocType::Url,
        "http://a.example/\u{e9}/",
        "a3befd0d75ec8b12252ea240f697981c6e921c56a3fdde22084f08254344fdd0",
    ),
    (
        IocType::Md5,
        "d41d8cd98f00b204e9800998ecf8427e",
        "a5dc906dd3dde6e6f1c8ab1e193c0a13755f28afaf3293dfe738bb2f46010a92",
    ),
    (
        IocType::Sha1,
        "da39a3ee5e6b4b0d3255bfef95601890afd80709",
        "fe6b6c77566202597d59db29ace23c1ced3d6267a7f5c17054ffe87eddb237e0",
    ),
    (
        IocType::Sha256,
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "42584267975a25c521d5532a5b8312a93d47e51124471b4e4682d5280d81d7a2",
    ),
];


#[test]
fn the_digest_is_sha256_of_the_type_one_space_and_the_value_for_every_type() -> TestResult {
    VECTORS.iter().try_for_each(|(ioc_type, value, wanted)| -> TestResult {
        assert_eq!(row_digest(*ioc_type, value), *wanted);
        let written = serde_json::to_value(ioc_type)?;
        let label = written.as_str().ok_or("not text")?;
        assert_eq!(label, intel_feeds::export::type_label(*ioc_type));
        Ok(())
    })
}


#[test]
fn a_feed_has_no_share_by_default() -> TestResult {
    assert_eq!(feed("a", FeedFormat::Crowdsec).max_live_rows, None);
    let text = "feeds:\n  - name: a\n    format: crowdsec\n    path: a\n";
    let dir = tempdir()?;
    let path = dir.path().join("feeds.yaml");
    fs::write(&path, text)?;
    let config: FeedsFile = load_file(&path)?;
    assert!(config.feeds.iter().all(|entry| entry.max_live_rows.is_none()));
    Ok(())
}
