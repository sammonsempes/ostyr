#![cfg(unix)]


use crate::clock::now;
use crate::guard::accept_guarded;
use crate::loader::{read_request, reply_body};
use crate::support::feed;
use crate::types::TestResult;
use intel_feeds::budget::{digest_row, read_room, read_stored, read_stored_timed, FeedRoom, Stored};
use intel_feeds::config::{ClickhouseConfig, FeedConfig, FeedFormat, FeedsFile};
use intel_feeds::error::TaxiiError;
use intel_feeds::limits::{MAX_LINE_BYTES, MAX_READER_SKEW_SECONDS, MAX_READ_BYTES};
use intel_feeds::load::LoadOutcome;
use intel_feeds::read::ReadError;
use intel_feeds::round::{run_round, RoundHooks};
use intel_feeds::store::{digest_statement, StoreError};
use intel_feeds::types::{Cursors, StoredFn};
use siem_ingest::clickhouse::new_agent;
use siem_ingest::error::InsertClass;
use std::cell::Cell;
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread::{spawn, JoinHandle};
use std::time::Duration;
use tempfile::{tempdir, TempDir};
use url::Url;


const SECRET_MODE: u32 = 0o600;


const DICTIONARY_PORT: u16 = 9440;


const LONG_MS: u64 = 120_000;


const PLAIN_REQUESTS: usize = 9;


const TWO: usize = 2;


const THREE: usize = 3;


const FIRST_SHARE: usize = 3;


const SECOND_SHARE: usize = 40;


const THOUSAND: usize = 1_000;


const CODE_ROWS: u32 = 396;


const CODE_SCAN: u32 = 158;


const CODE_PARSE: u32 = 27;


const CODE_PARTS: u32 = 252;


const BLOCK: usize = 65_536;


const OVERSHOOT: usize = 2;


const SPENT: Duration = Duration::from_millis(LONG_MS);


const ONE: &str = "9260567a33099e713dc596f6a3ba5e463bef4b9810f1a2e278c17d9577e6adc2";


const OTHER: &str = "04e218b7d117835037a08e74ac9b249908c0073bc9c0ff2a71aa521624411297";


const UPPER: &str = "9260567A33099E713DC596F6A3BA5E463BEF4B9810F1A2E278C17D9577E6ADC2";


const NOT_HEX: &str = "9260567a33099e713dc596f6a3ba5e463bef4b9810f1a2e278c17d9577e6adcg";


const SQL: &str =
    "SELECT lower(hex(SHA256(concat(`ioc_type`, ' ', `value`)))) AS `digest` FROM (SELECT DISTINCT `ioc_type`, `value` FROM `d`.`t_v2` \
    WHERE `tenant` = {tenant:String} AND `feed` = {feed:String} AND `expires_at` > toDateTime({now:UInt32}) LIMIT {limit:UInt64}) \
    SETTINGS max_rows_to_read = 4000000, max_result_rows = 41, timeout_overflow_mode = 'throw', timeout_overflow_mode_leaf = 'throw', \
    read_overflow_mode = 'throw', read_overflow_mode_leaf = 'throw', group_by_overflow_mode = 'throw', result_overflow_mode = 'throw', \
    sort_overflow_mode = 'throw', set_overflow_mode = 'throw', distinct_overflow_mode = 'throw', join_overflow_mode = 'throw', \
    transfer_overflow_mode = 'throw', limit = 0, offset = 0, additional_result_filter = '', filter = '', additional_table_filters = {}, \
    date_time_output_format = 'simple' FORMAT JSONEachRow";


const RANGE_ENDS: [char; 4] = ['0', '9', 'a', 'f'];


const RANGE_NEIGHBOURS: [char; 10] = ['/', ':', '`', 'g', 'A', 'B', 'C', 'D', 'E', 'F'];


#[derive(Clone, Copy, PartialEq, Eq)]
enum Sending {
    Whole,
    Endless,
    Nothing,
}


#[derive(Clone)]
struct Reply {
    status: &'static str,
    code: Option<u32>,
    body: String,
    missing: usize,
    sending: Sending,
}


fn body(text: String) -> Reply {
    Reply {
        status: "200 OK",
        code: None,
        body: text,
        missing: 0,
        sending: Sending::Whole,
    }
}


fn digests(values: &[&str]) -> Reply {
    body(values.iter().map(|value| format!("{{\"digest\":\"{value}\"}}\n")).collect())
}


fn refused(status: &'static str, code: Option<u32>) -> Reply {
    Reply {
        status,
        code,
        ..body(String::new())
    }
}


fn failing(code: u32) -> Reply {
    refused("500 Internal Server Error", Some(code))
}


fn endless() -> Reply {
    Reply {
        sending: Sending::Endless,
        ..body(String::new())
    }
}


fn hung_up() -> Reply {
    Reply {
        sending: Sending::Nothing,
        ..body(String::new())
    }
}


/// One reply on one connection; an endless one sends one line past the byte cap, until the reader leaves.
fn answer(stream: &mut TcpStream, reply: &Reply) -> io::Result<()> {
    let code = reply
        .code
        .map_or_else(String::new, |value| format!("X-ClickHouse-Exception-Code: {value}\r\n"));
    match reply.sending {
        Sending::Nothing => Ok(()),
        Sending::Endless => {
            stream.write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n")?;
            let block = vec![b'x'; BLOCK];
            let blocks = (MAX_READ_BYTES as usize / BLOCK) * OVERSHOOT;
            drop((0..blocks).try_for_each(|_| stream.write_all(&block)));
            Ok(())
        }
        Sending::Whole => {
            let length = reply.body.len() + reply.missing;
            stream.write_all(format!("HTTP/1.1 {}\r\n{code}Content-Length: {length}\r\nConnection: close\r\n\r\n", reply.status).as_bytes())?;
            stream.write_all(reply.body.as_bytes())
        }
    }
}


fn cut(values: &[&str]) -> Reply {
    Reply {
        missing: 1,
        ..digests(values)
    }
}


struct Rig {
    _dir: TempDir,
    config: ClickhouseConfig,
    listener: TcpListener,
}


fn rig() -> Result<Rig, Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let password = dir.path().join("password");
    fs::write(&password, "SHAREPW-52c8a1d0\n")?;
    fs::set_permissions(&password, PermissionsExt::from_mode(SECRET_MODE))?;
    let config = ClickhouseConfig {
        url: format!("http://127.0.0.1:{port}"),
        user: "ostyr".to_owned(),
        password_file: password,
        ca_file: None,
        database: "d".to_owned(),
        table: "t".to_owned(),
        dictionary: "dd".to_owned(),
        dictionary_user: "ostyr_dict".to_owned(),
        dictionary_port: DICTIONARY_PORT,
        timeout_ms: LONG_MS,
        tenant: "tenant-a".to_owned(),
    };
    Ok(Rig { _dir: dir, config, listener })
}


/// The target of a request as decoded query pairs.
fn pairs(request: &str) -> Result<BTreeMap<String, String>, Box<dyn std::error::Error>> {
    let target = request.split_whitespace().nth(1).ok_or("no target")?;
    let url = Url::parse(&format!("http://h{target}"))?;
    Ok(url.query_pairs().map(|(name, value)| (name.into_owned(), value.into_owned())).collect())
}


/// Answers `count` requests: a digest request with the next of `replies`, any other as a server that holds nothing.
fn serve(rig: &Rig, count: usize, replies: Vec<Reply>) -> Result<JoinHandle<io::Result<Vec<String>>>, Box<dyn std::error::Error>> {
    serve_counting(rig, count, replies, Arc::new(AtomicUsize::new(0)))
}


/// `serve`, with every digest request counted before it is answered.
fn serve_counting(
    rig: &Rig,
    count: usize,
    replies: Vec<Reply>,
    digest_requests: Arc<AtomicUsize>,
) -> Result<JoinHandle<io::Result<Vec<String>>>, Box<dyn std::error::Error>> {
    let listener = rig.listener.try_clone()?;
    let mut answers = replies.into_iter();
    Ok(spawn(move || {
        (0..count).try_fold(Vec::new(), |mut seen, _| {
            let mut stream = accept_guarded(&listener)?;
            let request = read_request(&mut stream)?;
            let reply = if request.contains("param_feed=") {
                digest_requests.fetch_add(1, Ordering::SeqCst);
                answers.next().ok_or_else(|| io::Error::other("one digest request too many"))?
            } else {
                body(reply_body(&request))
            };
            seen.push(request);
            answer(&mut stream, &reply)?;
            Ok(seen)
        })
    }))
}


/// The test's own last request, so a server waiting for one more digest request ends at once.
fn stop(rig: &Rig) -> io::Result<TcpStream> {
    let mut stream = TcpStream::connect(rig.listener.local_addr()?)?;
    stream.write_all(b"POST /stop HTTP/1.1\r\nContent-Length: 0\r\n\r\n")?;
    Ok(stream)
}


fn shared(name: &str, share: Option<usize>) -> FeedConfig {
    FeedConfig {
        max_live_rows: share,
        ..feed(name, FeedFormat::Crowdsec)
    }
}


fn two_shares() -> Vec<FeedConfig> {
    vec![shared("first", Some(FIRST_SHARE)), shared("second", Some(SECOND_SHARE))]
}


struct Ran {
    result: Result<Stored, ReadError>,
    seen: Vec<String>,
}


fn run(rig: &Rig, feeds: &[FeedConfig], replies: Vec<Reply>) -> Result<Ran, Box<dyn std::error::Error>> {
    let server = serve(rig, PLAIN_REQUESTS + replies.len(), replies)?;
    let result = read_stored_timed(&rig.config, feeds, now(), &|| Duration::ZERO);
    let seen = server.join().map_err(|_| "server panicked")??;
    Ok(Ran { result, seen })
}


#[test]
fn each_feed_with_a_share_gets_one_bound_request_after_the_others() -> TestResult {
    let rig = rig()?;
    let Ran { result, seen } = run(&rig, &two_shares(), vec![digests(&[ONE, OTHER]), digests(&[])])?;
    let expected = BTreeMap::from([
        (
            "first".to_owned(),
            FeedRoom {
                cap: FIRST_SHARE,
                digests: [ONE.to_owned(), OTHER.to_owned()].into(),
                exceeded: false,
            },
        ),
        (
            "second".to_owned(),
            FeedRoom {
                cap: SECOND_SHARE,
                digests: [].into(),
                exceeded: false,
            },
        ),
    ]);
    assert_eq!(result?.feeds, expected);
    let (plain, asked) = seen.split_at(PLAIN_REQUESTS);
    assert!(plain.iter().all(|request| !request.contains("param_feed=")));
    assert_eq!(asked.len(), TWO);
    let skewed = (now().unix_timestamp() - MAX_READER_SKEW_SECONDS).to_string();
    [("first", FIRST_SHARE), ("second", SECOND_SHARE)]
        .iter()
        .zip(asked)
        .try_for_each(|((name, share), request)| -> TestResult {
            let sent = pairs(request)?;
            let value = |key: &str| sent.get(key).map(String::as_str);
            let limit = (share + 1).to_string();
            assert_eq!(value("param_feed"), Some(*name));
            assert_eq!(value("param_tenant"), Some("tenant-a"));
            assert_eq!(value("param_now"), Some(skewed.as_str()));
            assert_eq!(value("param_limit"), Some(limit.as_str()));
            assert_eq!(value("query"), Some(digest_statement("d", "t", *share)?.as_str()));
            assert!(value("query").is_some_and(|text| text.contains(&format!("max_result_rows = {limit},")) && !text.contains(name)));
            Ok(())
        })
}


#[test]
fn a_file_without_shares_sends_no_digest_request() -> TestResult {
    let rig = rig()?;
    let feeds = [shared("first", None), shared("second", None)];
    let Ran { result, seen } = run(&rig, &feeds, Vec::new())?;
    assert!(result?.feeds.is_empty());
    assert_eq!(seen.len(), PLAIN_REQUESTS);
    Ok(())
}


#[test]
fn a_feed_over_its_share_is_exceeded_alone() -> TestResult {
    let rig = rig()?;
    let by_code = run(&rig, &two_shares(), vec![digests(&[ONE]), failing(CODE_ROWS)])?.result?;
    let flags = |stored: &Stored| stored.feeds.values().map(|room| room.exceeded).collect::<Vec<_>>();
    assert_eq!(flags(&by_code), vec![false, true]);
    assert!(by_code
        .feeds
        .get("second")
        .is_some_and(|room| room.digests.is_empty() && room.cap == SECOND_SHARE));
    let lines: Vec<String> = (0..=FIRST_SHARE).map(|number| format!("{number:064x}")).collect();
    let texts: Vec<&str> = lines.iter().map(String::as_str).collect();
    let by_lines = run(&rig, &two_shares(), vec![digests(&texts), digests(&[ONE])])?.result?;
    assert_eq!(flags(&by_lines), vec![true, false]);
    let at_the_share = texts.get(..FIRST_SHARE).ok_or("no lines")?;
    let full = run(&rig, &two_shares(), vec![digests(at_the_share), digests(&[ONE])])?.result?;
    assert_eq!(flags(&full), vec![false, false]);
    assert_eq!(full.feeds.get("first").map(|room| room.digests.len()), Some(THREE));
    Ok(())
}


#[test]
fn any_other_answer_fails_the_whole_read_and_the_round_touches_nothing() -> TestResult {
    let rig = rig()?;
    let short = ONE.get(1..).ok_or("short")?;
    let long = format!("{ONE}0");
    let cases: Vec<(Reply, &str)> = vec![
        (failing(CODE_SCAN), "ScanCapHit(4000000)"),
        (failing(CODE_PARSE), "Refused(ParseError)"),
        (failing(CODE_PARTS), "Refused(TooManyParts)"),
        (failing(1), "Refused(Unavailable)"),
        (refused("401 Unauthorized", None), "Refused(Unauthorized)"),
        (refused("504 Gateway Timeout", None), "Refused(Timeout)"),
        (refused("400 Bad Request", None), "Refused(Rejected)"),
        (hung_up(), "Refused(Unavailable)"),
        (endless(), "TooManyBytes(67108864)"),
        (digests(&[short]), "MalformedReply"),
        (digests(&[&long]), "MalformedReply"),
        (digests(&[UPPER]), "MalformedReply"),
        (digests(&[NOT_HEX]), "MalformedReply"),
        (body(format!("{}\n", "x".repeat(MAX_LINE_BYTES + 1))), "MalformedReply"),
        (digests(&["ZZMARKER\u{1b}[31m"]), "MalformedReply"),
        (body("{\"exception\":\"x\"}\n".to_owned()), "ExceptionInBody"),
        (cut(&[ONE]), "Body("),
    ];
    let config = FeedsFile {
        feeds: two_shares(),
        clickhouse: Some(rig.config.clone()),
        ..FeedsFile::default()
    };
    cases.into_iter().try_for_each(|(reply, named)| -> TestResult {
        let error = run(&rig, &two_shares(), vec![digests(&[ONE]), reply.clone()])?
            .result
            .err()
            .ok_or("read")?;
        let shown = format!("{error:?}");
        assert!(shown.starts_with(named), "{shown}");
        assert!(!shown.contains("ZZMARKER") && !error.to_string().contains("ZZMARKER"));
        let touched = Cell::new(0);
        let hooks = RoundHooks {
            clock: &now,
            open: &|_path, _room| {
                touched.set(touched.get() + 1);
                Err(io::Error::other("opened"))
            },
            poll: &|_feed, _cursor, _now| {
                touched.set(touched.get() + 1);
                Err(TaxiiError::Unavailable)
            },
            load: &|_config, _iocs, _feeds, _now| {
                touched.set(touched.get() + 1);
                Ok(LoadOutcome::default())
            },
            stored: &read_stored,
        };
        let server = serve(&rig, PLAIN_REQUESTS + TWO, vec![digests(&[ONE]), reply])?;
        let report = run_round(&config, &mut Cursors::new(), &hooks);
        server.join().map_err(|_| "server panicked")??;
        assert_eq!((report.load_error.as_deref(), touched.get()), (Some("stored_count_unreadable"), 0));
        Ok(())
    })
}


#[test]
fn the_digest_statement_counts_every_unexpired_version_of_one_feed() -> TestResult {
    let text = digest_statement("d", "t", SECOND_SHARE)?;
    assert_eq!(text, SQL);
    assert!(digest_statement("b d", "t", 1).is_err());
    let rig = rig()?;
    let mut broken = rig.config.clone();
    broken.table = "iocs".to_owned();
    let shares = [shared("first", Some(THOUSAND))];
    let server = serve(&rig, PLAIN_REQUESTS + 1, vec![digests(&[ONE])])?;
    let stored = read_stored_timed(&broken, &shares, now(), &|| Duration::ZERO)?;
    let seen = server.join().map_err(|_| "server panicked")??;
    assert_eq!(stored.feeds.len(), 1);
    let query = pairs(seen.last().ok_or("no request")?)?;
    assert!(query.get("query").is_some_and(|sent| sent.contains("FROM `d`.`iocs_v2` ")));
    Ok(())
}


#[test]
fn a_digest_line_is_exactly_sixty_four_lowercase_hexadecimal_characters() -> TestResult {
    assert_eq!(digest_row(&format!("{{\"digest\":\"{ONE}\"}}"))?, ONE);
    let head = ONE.get(1..).ok_or("short")?;
    RANGE_ENDS.iter().try_for_each(|end| -> TestResult {
        let line = format!("{head}{end}");
        assert_eq!(digest_row(&format!("{{\"digest\":\"{line}\"}}"))?, line);
        Ok(())
    })?;
    RANGE_NEIGHBOURS.iter().for_each(|neighbour| {
        let line = format!("{{\"digest\":\"{head}{neighbour}\"}}");
        assert!(matches!(digest_row(&line), Err(ReadError::MalformedReply)), "{neighbour}");
    });
    [
        UPPER.to_owned(),
        NOT_HEX.to_owned(),
        String::new(),
        format!("{ONE} "),
        "\u{e9}".repeat(ONE.len() / TWO),
    ]
    .iter()
    .for_each(|bad| {
        assert!(matches!(digest_row(&format!("{{\"digest\":\"{bad}\"}}")), Err(ReadError::MalformedReply)));
    });
    assert!(matches!(digest_row("[]"), Err(ReadError::MalformedReply)));
    Ok(())
}


#[test]
fn a_deadline_spent_after_one_digest_request_sends_no_other_and_the_round_touches_nothing() -> TestResult {
    let rig = rig()?;
    let asked = Arc::new(AtomicUsize::new(0));
    let late = || {
        if asked.load(Ordering::SeqCst) == 0 {
            Duration::ZERO
        } else {
            SPENT
        }
    };
    let both = || vec![digests(&[ONE]), digests(&[])];
    let server = serve_counting(&rig, PLAIN_REQUESTS + TWO, both(), Arc::clone(&asked))?;
    let result = read_stored_timed(&rig.config, &two_shares(), now(), &late);
    let stopper = stop(&rig)?;
    let seen = server.join().map_err(|_| "server panicked")??;
    assert!(matches!(result, Err(ReadError::Refused(InsertClass::Timeout))), "{result:?}");
    assert_eq!(seen.iter().filter(|request| request.contains("param_feed=")).count(), 1);
    drop(stopper);
    asked.store(0, Ordering::SeqCst);
    let config = FeedsFile {
        feeds: two_shares(),
        clickhouse: Some(rig.config.clone()),
        ..FeedsFile::default()
    };
    let touched = Cell::new(0);
    let stored: &StoredFn = &|clickhouse, feeds, at| read_stored_timed(clickhouse, feeds, at, &late);
    let hooks = RoundHooks {
        clock: &now,
        open: &|_path, _room| {
            touched.set(touched.get() + 1);
            Err(io::Error::other("opened"))
        },
        poll: &|_feed, _cursor, _now| {
            touched.set(touched.get() + 1);
            Err(TaxiiError::Unavailable)
        },
        load: &|_config, _iocs, _feeds, _now| {
            touched.set(touched.get() + 1);
            Ok(LoadOutcome::default())
        },
        stored,
    };
    let second = serve_counting(&rig, PLAIN_REQUESTS + TWO, both(), Arc::clone(&asked))?;
    let report = run_round(&config, &mut Cursors::new(), &hooks);
    let last = stop(&rig)?;
    let sent = second.join().map_err(|_| "server panicked")??;
    drop(last);
    assert_eq!((report.load_error.as_deref(), touched.get()), (Some("stored_count_unreadable"), 0));
    assert_eq!(sent.iter().filter(|request| request.contains("param_feed=")).count(), 1);
    Ok(())
}


#[test]
fn a_digest_statement_that_cannot_be_built_is_an_error_never_an_empty_room() -> TestResult {
    let rig = rig()?;
    let mut broken = rig.config.clone();
    broken.table = "b d".to_owned();
    let agent = new_agent(None, false)?;
    let result = read_room(&agent, &broken, "key", ("first", FIRST_SHARE), now(), &|| Duration::ZERO);
    assert!(matches!(result, Err(ReadError::Statement(StoreError::Identifier(_)))), "{result:?}");
    Ok(())
}
