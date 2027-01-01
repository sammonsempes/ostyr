use crate::clock::now;
use crate::held::layouts;
use crate::line_cap::over_the_line_cap;
use crate::support::feed;
use crate::types::TestResult;
use core_config::load::load_file;
use intel_feeds::budget::Stored;
use intel_feeds::config::{ClickhouseConfig, FeedConfig, FeedFormat, FeedsFile};
use intel_feeds::error::{EntryError, FeedError, TaxiiError};
use intel_feeds::formats::{new_collector, parse_feed};
use intel_feeds::limits::{FEED_HELD_BYTES, MAX_FEED_FILE_BYTES, MAX_FEED_IOCS, ROUND_HELD_BYTES};
use intel_feeds::load::{LoadError, LoadOutcome};
use intel_feeds::model::{held_bytes, Digesting, FeedSummary, Ioc, IocType, Merged, Restrictions, Source, Tags, Tlp};
use intel_feeds::read::ReadError;
use intel_feeds::restrict::{read_restrictions, record_digests, restriction_pass};
use intel_feeds::round::{run_round, RoundHooks, RoundReport};
use intel_feeds::run::{held_digest, host_key, ingest, merge_charge, over_room, raise_held, round_bytes_text, ROOM_EXCEEDED, TOO_LARGE};
use intel_feeds::taxii::{CursorStatus, PollOutcome};
use intel_feeds::types::Cursors;
use std::cell::{Cell, RefCell};
use std::fs;
use std::hash::RandomState;
use std::io::{self, BufRead, BufReader, Cursor, ErrorKind, Read, Write};
use std::path::Path;
use std::sync::{Arc, LazyLock, Mutex};
use tempfile::tempdir;
use time::{Duration, OffsetDateTime};
use tracing::Dispatch;


const SHARED: &str = "203.0.113.5";


const SHORT_TTL: u32 = 60;


const TWO: usize = 2;


const THREE: usize = 3;


/// The bytes the filler feed leaves in the round, at most one empty tag more.
const ROOM_LEFT: u64 = 4_000;


/// Two copies of one empty tag.
const CHARGE_PER_TAG: u64 = 96;


const PADDING_BYTES: usize = 8_000;


const PARSED_ROWS: usize = 40;


const TAGS_PER_FIELD: usize = 16;


const CLICKHOUSE: &str = "feeds:\n  - name: a\n    format: crowdsec\n    path: a\n\
    clickhouse:\n  url: http://127.0.0.1:9\n  user: u\n  password_file: /x\n  database: d\n  table: t\n  dictionary: dd\n  tenant: tenant-a\n";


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


struct FailingReader;


impl Read for FailingReader {
    fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::other("injected read failure"))
    }
}


fn ioc(value: &str, tlp: Tlp) -> Ioc {
    Ioc {
        ioc_type: IocType::Ipv4,
        value: value.to_owned(),
        sources: vec![Source {
            feed: "f".to_owned(),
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


fn with_tlp(name: &str, format: FeedFormat, tlp: Tlp) -> FeedConfig {
    FeedConfig { tlp, ..feed(name, format) }
}


fn text_reader(text: &str) -> Box<dyn BufRead> {
    Box::new(Cursor::new(text.as_bytes().to_vec()))
}


#[test]
fn every_format_yields_the_digests_of_the_iocs_it_would_load() -> TestResult {
    let state = RandomState::new();
    layouts().into_iter().try_for_each(|layout| -> TestResult {
        let text = (layout.rows)(&["192.0.2.1", "192.0.2.2"]);
        let loaded = parse_feed(&layout.config, &mut text.as_bytes(), now())?;
        let expected: Vec<u64> = loaded
            .iocs
            .iter()
            .map(|ioc| held_digest(&state, ioc.ioc_type, &ioc.value, ioc.tlp))
            .collect();
        let room = Cell::new(0);
        let open = |_path: &Path, given: u64| {
            room.set(given);
            Ok(text_reader(&text))
        };
        let read = read_restrictions(&layout.config, now(), &open, &state);
        assert_eq!((expected.len(), read.failed), (TWO, None), "{}", layout.config.name);
        assert_eq!((read.digests, room.get()), (expected, MAX_FEED_FILE_BYTES), "{}", layout.config.name);
        Ok(())
    })
}


#[test]
fn clear_and_expired_values_are_skipped_and_a_tag_stricter_than_the_floor_is_not() -> TestResult {
    let state = RandomState::new();
    let clear = with_tlp("clear", FeedFormat::Misp, Tlp::Clear);
    let event = "{\"Event\":{\"Attribute\":[{\"type\":\"ip-dst\",\"value\":\"192.0.2.1\",\"to_ids\":true},\
        {\"type\":\"ip-dst\",\"value\":\"192.0.2.2\",\"to_ids\":true,\"Tag\":[{\"name\":\"tlp:red\"}]}]}}";
    let tagged = read_restrictions(&clear, now(), &|_, _| Ok(text_reader(event)), &state);
    assert_eq!(tagged.failed, None);
    assert_eq!(tagged.digests, vec![held_digest(&state, IocType::Ipv4, "192.0.2.2", Tlp::Red)]);
    let mut dated = with_tlp("dated", FeedFormat::Csv, Tlp::Red);
    dated.mapping.value = Some("value".to_owned());
    dated.mapping.last_seen = Some("seen".to_owned());
    dated.ttl_seconds = Some(SHORT_TTL);
    let rows = "value,seen\n192.0.2.9,2026-01-01 00:00:00\n192.0.2.11,2026-11-03 11:59:01\n";
    let live = read_restrictions(&dated, now(), &|_, _| Ok(text_reader(rows)), &state);
    assert_eq!(live.failed, None);
    assert_eq!(live.digests, vec![held_digest(&state, IocType::Ipv4, "192.0.2.11", Tlp::Red)]);
    Ok(())
}


#[test]
fn the_row_cap_counts_expired_and_clear_iocs_and_keeps_the_digests_gathered_before_it() -> TestResult {
    let state = RandomState::new();
    let mut digests = Vec::new();
    let mut collector = new_collector(&feed("f", FeedFormat::Crowdsec));
    let mut expired = ioc("192.0.2.1", Tlp::Red);
    expired.expires_at = now().checked_sub(Duration::seconds(1));
    let mut digesting = Digesting {
        digests: &mut digests,
        state: &state,
        now: now(),
    };
    record_digests(&mut collector, THREE, &mut digesting, Ok(vec![expired]))?;
    record_digests(&mut collector, THREE, &mut digesting, Ok(vec![ioc("192.0.2.2", Tlp::Clear)]))?;
    record_digests(&mut collector, THREE, &mut digesting, Err(EntryError::NotAnObject))?;
    record_digests(&mut collector, THREE, &mut digesting, Ok(vec![ioc("192.0.2.3", Tlp::Green)]))?;
    let over = record_digests(&mut collector, THREE, &mut digesting, Ok(vec![ioc("192.0.2.4", Tlp::Red)]));
    assert!(matches!(over, Err(FeedError::TooManyIocs(THREE))));
    assert_eq!(digests, vec![held_digest(&state, IocType::Ipv4, "192.0.2.3", Tlp::Green)]);
    assert_eq!((collector.summary.parsed, collector.iocs.len()), (THREE as u64, 0));
    assert_eq!(collector.summary.skipped.values().sum::<u64>(), 1);
    Ok(())
}


#[test]
fn the_real_row_cap_applies_to_the_restriction_pass_of_a_clear_feed() -> TestResult {
    let state = RandomState::new();
    let clear = with_tlp("clear", FeedFormat::Crowdsec, Tlp::Clear);
    let full = format!("{SHARED}\n").repeat(MAX_FEED_IOCS);
    let at_cap = read_restrictions(&clear, now(), &|_, _| Ok(text_reader(&full)), &state);
    assert_eq!(at_cap, Restrictions::default());
    let more = format!("{full}{SHARED}\n");
    let over = read_restrictions(&clear, now(), &|_, _| Ok(text_reader(&more)), &state);
    assert!(over.digests.is_empty());
    assert!(over.failed.is_some_and(|reason| reason.starts_with("too_many_iocs")));
    Ok(())
}


#[test]
fn a_taxii_feed_has_no_restriction_pass_and_an_unreadable_file_is_named() -> TestResult {
    let opened = RefCell::new(Vec::new());
    let open = |path: &Path, _room: u64| -> io::Result<Box<dyn BufRead>> {
        opened.borrow_mut().push(path.to_string_lossy().into_owned());
        Err(io::Error::new(ErrorKind::InvalidInput, TOO_LARGE))
    };
    let feeds = [feed("tx", FeedFormat::Taxii21), feed("file", FeedFormat::Crowdsec)];
    let read = restriction_pass(&feeds, now(), &open, &RandomState::new());
    assert_eq!(*opened.borrow(), vec!["file".to_owned()]);
    assert_eq!(read.first(), Some(&Restrictions::default()));
    let file = read.get(1).ok_or("no second feed")?;
    assert!(file.digests.is_empty() && file.failed.as_deref().is_some_and(|reason| reason.contains(TOO_LARGE)));
    Ok(())
}


#[test]
fn a_host_cidr_and_its_address_share_one_digest_both_ways() -> TestResult {
    let state = RandomState::new();
    let digest = |ioc_type: IocType, value: &str| held_digest(&state, ioc_type, value, Tlp::Red);
    assert_eq!(digest(IocType::Cidr, "203.0.113.5/32"), digest(IocType::Ipv4, SHARED));
    assert_eq!(digest(IocType::Cidr, "2001:db8::1/128"), digest(IocType::Ipv6, "2001:db8::1"));
    assert_ne!(digest(IocType::Cidr, "203.0.113.5/31"), digest(IocType::Ipv4, SHARED));
    assert_eq!(host_key(IocType::Cidr, "2001:db8::/32"), (IocType::Cidr, "2001:db8::/32"));
    assert_eq!(host_key(IocType::Url, "http://x.example/32"), (IocType::Url, "http://x.example/32"));
    assert_eq!(host_key(IocType::Url, "http://x.example/128"), (IocType::Url, "http://x.example/128"));
    let network = Ioc {
        ioc_type: IocType::Cidr,
        ..ioc("203.0.113.5/32", Tlp::Amber)
    };
    [(ioc(SHARED, Tlp::Amber), network.clone()), (network, ioc(SHARED, Tlp::Amber))]
        .into_iter()
        .for_each(|(held, loaded)| {
            let mut records = vec![loaded];
            raise_held(&mut records, vec![digest(held.ioc_type, &held.value)], &state);
            assert_eq!(records.first().map(|record| record.tlp), Some(Tlp::Red));
        });
    Ok(())
}


fn filler_ioc(tags: usize) -> Ioc {
    let mut wide = ioc("192.0.2.200", Tlp::Amber);
    wide.tags.malware = vec![String::new(); tags];
    wide
}


/// The room a round has left once the filler feed is merged, and the tags that leave it: an empty tag is charged twice what it takes.
fn filler_room() -> (usize, u64) {
    let bare = merge_charge(&[filler_ioc(0)], now());
    let tags = (ROUND_HELD_BYTES - ROOM_LEFT - bare) / CHARGE_PER_TAG;
    (tags as usize, ROUND_HELD_BYTES - bare - tags * CHARGE_PER_TAG)
}


fn filler_poll(config: &FeedConfig, _cursor: Option<OffsetDateTime>, _now: OffsetDateTime) -> Result<PollOutcome, TaxiiError> {
    let iocs = if config.name == "red" {
        let others = (0..PARSED_ROWS).map(|number| ioc(&format!("198.51.100.{number}"), config.tlp));
        std::iter::once(ioc(SHARED, config.tlp)).chain(others).collect()
    } else {
        vec![filler_ioc(filler_room().0)]
    };
    Ok(PollOutcome {
        iocs,
        summary: FeedSummary {
            feed: config.name.clone(),
            ..FeedSummary::default()
        },
        next_added_after: None,
        cursor: CursorStatus::Missing,
        pages: 1,
        more_left: false,
        next_refused: false,
    })
}


fn empty_store(_config: &ClickhouseConfig, _feeds: &[FeedConfig], _now: OffsetDateTime) -> Result<Stored, ReadError> {
    Ok(Stored::default())
}


struct Played {
    report: RoundReport,
    shared: Vec<(String, Tlp)>,
    calls: Vec<(String, u64)>,
    log: String,
}


/// One production round over `feeds`; `answer` gets the feed's name, how often it was opened before, and the room.
fn play<Answer>(feeds: Vec<FeedConfig>, answer: Answer) -> Result<Played, Box<dyn std::error::Error>>
where
    Answer: Fn(&str, usize, u64) -> io::Result<Box<dyn BufRead>>,
{
    LazyLock::force(&ANCHOR);
    let dir = tempdir()?;
    let path = dir.path().join("feeds.yaml");
    fs::write(&path, CLICKHOUSE)?;
    let mut config: FeedsFile = load_file(&path)?;
    config.feeds = feeds;
    let calls = RefCell::new(Vec::new());
    let open = |file: &Path, room: u64| {
        let name = file.to_string_lossy().into_owned();
        let before = calls.borrow().iter().filter(|(known, _)| *known == name).count();
        calls.borrow_mut().push((name.clone(), room));
        answer(&name, before, room)
    };
    let shared = RefCell::new(Vec::new());
    let load = |_config: &ClickhouseConfig, iocs: &[Ioc], _feeds: &[FeedConfig], _now: OffsetDateTime| -> Result<LoadOutcome, LoadError> {
        shared.borrow_mut().extend(
            iocs.iter()
                .filter(|record| record.value == SHARED)
                .flat_map(|record| record.sources.iter().map(|source| (source.feed.clone(), record.tlp))),
        );
        Ok(LoadOutcome::default())
    };
    let hooks = RoundHooks {
        clock: &now,
        open: &open,
        poll: &filler_poll,
        load: &load,
        stored: &empty_store,
    };
    let capture = Capture::default();
    let writer = capture.clone();
    let subscriber = tracing_subscriber::fmt().with_ansi(false).with_writer(move || writer.clone()).finish();
    let report = tracing::subscriber::with_default(subscriber, || run_round(&config, &mut Cursors::new(), &hooks));
    let log = String::from_utf8(capture.0.lock().map_err(|_| "poisoned")?.clone())?;
    Ok(Played {
        report,
        shared: shared.into_inner(),
        calls: calls.into_inner(),
        log,
    })
}


fn rooms_of(played: &Played, name: &str) -> Vec<u64> {
    played.calls.iter().filter(|(known, _)| known == name).map(|(_, room)| *room).collect()
}


/// As `open_file`: a file over the room is refused unread.
fn sized(text: &str, room: u64) -> io::Result<Box<dyn BufRead>> {
    if text.len() as u64 > room {
        Err(io::Error::new(ErrorKind::QuotaExceeded, ROOM_EXCEEDED))
    } else {
        Ok(text_reader(text))
    }
}


fn red() -> FeedConfig {
    with_tlp("red", FeedFormat::Crowdsec, Tlp::Red)
}


fn public() -> FeedConfig {
    feed("pub", FeedFormat::Crowdsec)
}


fn filler() -> FeedConfig {
    feed("filler", FeedFormat::Taxii21)
}


fn restricts_when_left_out_for_bytes(red_feed: &FeedConfig, red_text: &str) -> TestResult {
    let (_, room) = filler_room();
    let answer = |name: &str, _before: usize, given: u64| {
        if name == "red" {
            sized(red_text, given)
        } else {
            sized(&format!("{SHARED}\n"), given)
        }
    };
    let red_then_public = play(vec![filler(), red_feed.clone(), public()], answer)?;
    assert_eq!(rooms_of(&red_then_public, "red"), vec![MAX_FEED_FILE_BYTES, room]);
    let public_then_red = play(vec![filler(), public(), red_feed.clone()], answer)?;
    let public_iocs = parse_feed(&public(), &mut format!("{SHARED}\n").as_bytes(), now())?.iocs;
    let held = ROUND_HELD_BYTES - room + merge_charge(&public_iocs, now());
    let figures = format!("held_bytes={held} cap={ROUND_HELD_BYTES}");
    [red_then_public, public_then_red].iter().for_each(|played| {
        assert_eq!(played.report.failed_feeds, vec!["red".to_owned()]);
        assert_eq!(played.shared, vec![("pub".to_owned(), Tlp::Red)]);
        assert!(played.log.contains(&round_bytes_text()), "{}", played.log);
        assert!(played.log.contains("intel feeds left out: round bytes") && played.log.contains("feeds=\"red\""));
        assert!(played.log.contains(&figures), "{}", played.log);
    });
    Ok(())
}


#[test]
fn a_red_file_refused_unread_for_the_round_bytes_still_restricts_in_both_orders() -> TestResult {
    let padded = format!("#{}\n{SHARED}\n", "p".repeat(PADDING_BYTES));
    restricts_when_left_out_for_bytes(&red(), &padded)
}


#[test]
fn a_red_feed_stopped_while_parsing_still_restricts_in_both_orders() -> TestResult {
    let rows: String = (0..PARSED_ROWS).map(|number| format!("198.51.100.{number}\n")).collect();
    let text = format!("{rows}{SHARED}\n");
    assert!((text.len() as u64) < ROOM_LEFT);
    restricts_when_left_out_for_bytes(&red(), &text)
}


#[test]
fn a_red_tag_in_a_left_out_feed_with_a_weaker_floor_still_restricts() -> TestResult {
    let weaker = with_tlp("red", FeedFormat::Misp, Tlp::Green);
    let padding = "p".repeat(PADDING_BYTES);
    let event = format!(
        "{{\"Event\":{{\"info\":\"{padding}\",\"Attribute\":[{{\"type\":\"ip-dst\",\"value\":\"{SHARED}\",\"to_ids\":true,\"Tag\":[{{\"name\":\"tlp:red\"}}]}}]}}}}"
    );
    restricts_when_left_out_for_bytes(&weaker, &event)
}


#[test]
fn a_red_taxii_feed_left_out_for_the_round_bytes_still_restricts() -> TestResult {
    let taxii = with_tlp("red", FeedFormat::Taxii21, Tlp::Red);
    [vec![filler(), taxii.clone(), public()], vec![filler(), public(), taxii]]
        .into_iter()
        .try_for_each(|feeds| -> TestResult {
            let played = play(feeds, |_, _, room| sized(&format!("{SHARED}\n"), room))?;
            assert_eq!(played.report.failed_feeds, vec!["red".to_owned()]);
            assert_eq!(played.shared, vec![("pub".to_owned(), Tlp::Red)]);
            Ok(())
        })
}


#[test]
fn a_red_feed_listed_first_loads_and_restricts_the_control() -> TestResult {
    let played = play(vec![red(), filler(), public()], |_, _, room| sized(&format!("{SHARED}\n"), room))?;
    assert!(played.shared.contains(&("red".to_owned(), Tlp::Red)));
    assert_eq!(rooms_of(&played, "red"), vec![MAX_FEED_FILE_BYTES, ROUND_HELD_BYTES]);
    Ok(())
}


fn tagged_rows(rows: usize) -> String {
    let field = vec!["a"; TAGS_PER_FIELD].join(",");
    let row = format!("192.0.2.1,\"{field}\",\"{field}\",\"{field}\"\n");
    format!("value,m,a,c\n{SHARED},,,\n{}", row.repeat(rows))
}


fn tagged_feed() -> FeedConfig {
    let mut tagged = with_tlp("red", FeedFormat::Csv, Tlp::Red);
    tagged.mapping.value = Some("value".to_owned());
    tagged.mapping.malware = Some("m".to_owned());
    tagged.mapping.actor = Some("a".to_owned());
    tagged.mapping.campaign = Some("c".to_owned());
    tagged
}


#[test]
fn a_red_feed_over_its_own_byte_cap_is_named_by_the_production_cap_and_still_restricts() -> TestResult {
    let tagged = tagged_feed();
    let sample = parse_feed(&tagged, &mut tagged_rows(1).as_bytes(), now())?;
    let row_bytes = sample.iocs.last().map(held_bytes).ok_or("no row")?;
    let rows = FEED_HELD_BYTES / row_bytes + 1;
    assert!(rows < MAX_FEED_IOCS as u64);
    let text = tagged_rows(rows as usize);
    let answer = |name: &str, _before: usize, room: u64| {
        if name == "red" {
            sized(&text, room)
        } else {
            sized(&format!("{SHARED}\n"), room)
        }
    };
    [vec![tagged.clone(), public()], vec![public(), tagged]]
        .into_iter()
        .try_for_each(|feeds| -> TestResult {
            let played = play(feeds, answer)?;
            assert_eq!(played.report.failed_feeds, vec!["red".to_owned()]);
            assert!(
                played.log.contains(&format!(
                    "too_many_held_bytes: the feed's IOCs would hold more than {FEED_HELD_BYTES} bytes"
                )),
                "{}",
                played.log
            );
            assert_eq!(played.shared, vec![("pub".to_owned(), Tlp::Red)]);
            Ok(())
        })
}


#[test]
fn a_feed_that_loads_drops_what_its_restriction_pass_gathered() -> TestResult {
    let answer = |name: &str, before: usize, _room: u64| {
        if name == "red" && before > 0 {
            Ok(text_reader("192.0.2.77\n"))
        } else {
            Ok(text_reader(&format!("{SHARED}\n")))
        }
    };
    let played = play(vec![red(), public()], answer)?;
    assert!(played.report.failed_feeds.is_empty());
    assert_eq!(played.shared, vec![("pub".to_owned(), Tlp::Amber)]);
    Ok(())
}


#[test]
fn a_feed_that_fails_its_restriction_pass_is_not_read_again_and_what_it_gathered_restricts() -> TestResult {
    let over_the_cap = format!("{SHARED}\n").repeat(MAX_FEED_IOCS + 1);
    let answer = |name: &str, before: usize, _room: u64| match (name, before) {
        ("red", 0) => Ok(text_reader(&over_the_cap)),
        ("red", _) => Err(io::Error::from(ErrorKind::NotFound)),
        _ => Ok(text_reader(&format!("{SHARED}\n"))),
    };
    let played = play(vec![public(), red()], answer)?;
    assert_eq!(played.report.failed_feeds, vec!["red".to_owned()]);
    assert_eq!(rooms_of(&played, "red").len(), 1);
    assert_eq!(played.shared, vec![("pub".to_owned(), Tlp::Red)]);
    assert!(played.log.contains("reason=\"too_many_iocs"), "{}", played.log);
    assert_eq!(played.log.matches("feed skipped").count(), 1, "{}", played.log);
    Ok(())
}


#[test]
fn a_read_that_fails_in_the_second_pass_is_named_and_the_first_pass_stands() -> TestResult {
    let answer = |name: &str, before: usize, _room: u64| -> io::Result<Box<dyn BufRead>> {
        if name == "red" && before > 0 {
            Ok(Box::new(BufReader::new(FailingReader)))
        } else {
            Ok(text_reader(&format!("{SHARED}\n")))
        }
    };
    let played = play(vec![red(), public()], answer)?;
    assert_eq!(played.report.failed_feeds, vec!["red".to_owned()]);
    assert_eq!(played.shared, vec![("pub".to_owned(), Tlp::Red)]);
    assert!(played.log.contains("injected read failure"), "{}", played.log);
    Ok(())
}


#[test]
fn a_file_over_the_line_cap_in_the_second_read_only_is_named_and_its_first_read_still_restricts() -> TestResult {
    let grown = over_the_line_cap("192.0.2.77", b"192.0.2.78");
    let answer = |name: &str, before: usize, _room: u64| -> io::Result<Box<dyn BufRead>> {
        if name == "red" && before > 0 {
            Ok(Box::new(Cursor::new(grown.clone())))
        } else {
            Ok(text_reader(&format!("{SHARED}\n")))
        }
    };
    let played = play(vec![red(), public()], answer)?;
    assert_eq!(played.report.failed_feeds, vec!["red".to_owned()]);
    assert_eq!(rooms_of(&played, "red").len(), TWO);
    assert_eq!(played.report.iocs, 1);
    assert_eq!(played.shared, vec![("pub".to_owned(), Tlp::Red)]);
    assert!(played.log.contains("too_many_lines: more than 1000000 lines"), "{}", played.log);
    assert_eq!(played.log.matches("feed skipped").count(), 1, "{}", played.log);
    Ok(())
}


#[test]
fn a_failed_restriction_pass_is_the_summary_and_its_digests_are_held() -> TestResult {
    let mut merged = Merged::default();
    let digest = held_digest(&merged.state, IocType::Ipv4, SHARED, Tlp::Red);
    let first = Restrictions {
        digests: vec![digest],
        failed: Some("the first reason".to_owned()),
    };
    let opened = Cell::new(0);
    let open = |_path: &Path, _room: u64| {
        opened.set(opened.get() + 1);
        Ok(text_reader(SHARED))
    };
    let summary = ingest(&red(), first, now(), &open, &mut merged, &Stored::default());
    assert_eq!((summary.feed.as_str(), summary.failed.as_deref()), ("red", Some("the first reason")));
    assert_eq!((opened.get(), merged.held, merged.records.len()), (0, vec![digest], 0));
    Ok(())
}


#[test]
fn only_the_rounds_room_makes_a_round_refusal() -> TestResult {
    let cap = ROOM_LEFT;
    assert!(over_room(&FeedError::TooManyHeldBytes(cap - 1), true, cap));
    assert!(!over_room(&FeedError::TooManyHeldBytes(cap - 1), false, cap));
    assert!(!over_room(&FeedError::TooManyHeldBytes(cap), true, cap));
    assert!(over_room(&FeedError::Io(io::Error::from(ErrorKind::QuotaExceeded)), false, cap));
    assert!(!over_room(&FeedError::Io(io::Error::from(ErrorKind::NotFound)), true, cap));
    assert!(!over_room(&FeedError::DocumentTooLarge, true, cap));
    Ok(())
}
