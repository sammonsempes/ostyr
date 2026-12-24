#![cfg(unix)]


use crate::clock::now;
use crate::guard::accept_guarded;
use crate::loader::{read_request, reply_body};
use crate::support::feed;
use crate::types::TestResult;
use intel_feeds::budget::{digest_row, read_stored, read_stored_timed, FeedRoom, Stored};
use intel_feeds::config::{ClickhouseConfig, FeedConfig, FeedFormat, FeedsFile};
use intel_feeds::error::TaxiiError;
use intel_feeds::limits::MAX_READER_SKEW_SECONDS;
use intel_feeds::load::LoadOutcome;
use intel_feeds::read::ReadError;
use intel_feeds::round::{run_round, RoundHooks};
use intel_feeds::store::digest_statement;
use intel_feeds::types::Cursors;
use std::cell::Cell;
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Write};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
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


const ONE: &str = "9260567a33099e713dc596f6a3ba5e463bef4b9810f1a2e278c17d9577e6adc2";


const OTHER: &str = "04e218b7d117835037a08e74ac9b249908c0073bc9c0ff2a71aa521624411297";


const UPPER: &str = "9260567A33099E713DC596F6A3BA5E463BEF4B9810F1A2E278C17D9577E6ADC2";


const NOT_HEX: &str = "9260567a33099e713dc596f6a3ba5e463bef4b9810f1a2e278c17d9577e6adcg";


const SQL: &str =
    "SELECT lower(hex(SHA256(concat(`ioc_type`, ' ', `value`)))) AS `digest` FROM (SELECT DISTINCT `ioc_type`, `value` FROM `d`.`t_v2` \
    WHERE `tenant` = {tenant:String} AND `feed` = {feed:String} AND `expires_at` > toDateTime({now:UInt32}) LIMIT {limit:UInt64}) \
    SETTINGS max_rows_to_read = 4000000, max_result_rows = 41, ";


#[derive(Clone)]
struct Reply {
    status: &'static str,
    code: Option<u32>,
    body: String,
    missing: usize,
}


fn body(text: String) -> Reply {
    Reply {
        status: "200 OK",
        code: None,
        body: text,
        missing: 0,
    }
}


fn digests(values: &[&str]) -> Reply {
    body(values.iter().map(|value| format!("{{\"digest\":\"{value}\"}}\n")).collect())
}


fn failing(code: u32) -> Reply {
    Reply {
        status: "500 Internal Server Error",
        code: Some(code),
        body: String::new(),
        missing: 0,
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
    let listener = rig.listener.try_clone()?;
    let mut answers = replies.into_iter();
    Ok(spawn(move || {
        (0..count).try_fold(Vec::new(), |mut seen, _| {
            let mut stream = accept_guarded(&listener)?;
            let request = read_request(&mut stream)?;
            let answer = if request.contains("param_feed=") {
                answers.next().ok_or_else(|| io::Error::other("one digest request too many"))?
            } else {
                body(reply_body(&request))
            };
            seen.push(request);
            let code = answer
                .code
                .map_or_else(String::new, |value| format!("X-ClickHouse-Exception-Code: {value}\r\n"));
            let length = answer.body.len() + answer.missing;
            stream.write_all(
                format!(
                    "HTTP/1.1 {}\r\n{code}Content-Length: {length}\r\nConnection: close\r\n\r\n",
                    answer.status
                )
                .as_bytes(),
            )?;
            stream.write_all(answer.body.as_bytes())?;
            Ok(seen)
        })
    }))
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
        (failing(1), "Refused("),
        (digests(&[short]), "MalformedReply"),
        (digests(&[&long]), "MalformedReply"),
        (digests(&[UPPER]), "MalformedReply"),
        (digests(&[NOT_HEX]), "MalformedReply"),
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
    assert!(text.starts_with(SQL), "{text}");
    assert!(text.ends_with(" FORMAT JSONEachRow") && !text.contains("FINAL"), "{text}");
    assert!(
        text.contains("distinct_overflow_mode = 'throw'") && !text.contains("max_rows_to_group_by"),
        "{text}"
    );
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
