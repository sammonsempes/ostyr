use crate::common::types::TestResult;
use crate::hold::{endless, half_reply, release_and_join, stall};
use crate::stub::{accept_guarded, reply};
use metric_alerts::fetch::{
    agent_for, class_text, default_timeout_ms, escape_param, fetch_points, fetch_sets, left_of, load_fetch_settings, parse_line, parse_points,
    read_key, read_points, request_points_timed, validate_fetch_settings, FetchError, FetchSettings, LineFault, LineFaults, NonFiniteBucket,
    NonFiniteKind, DEFAULT_TIMEOUT_MS, MAX_CA_BYTES, MAX_FETCH_BYTES, MAX_FETCH_POINTS, MAX_TIMEOUT_MS, MAX_USER_BYTES,
};
use metric_alerts::model::{Condition, Direction, Rule, Severity};
use metric_alerts::query::{parse_tenant_id, rule_sql, MetricQuery, SetQuery};
use metric_alerts::types::FetchResult;
use siem_ingest::error::InsertClass;
use siem_schema::metrics::MetricsRetention;
use socket2::{Domain, Socket, Type};
use std::collections::BTreeMap;
use std::error::Error;
use std::fs;
use std::io::{self, Read};
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::sync::mpsc::channel;
use std::time::Duration;
use tempfile::tempdir;


const NOW: u64 = 1_000_000_000;


const POINT_VALUE: f64 = 2.0;


const OK: &str = "200 OK";


const PASSWORD: &str = "FETCHPW-91c3";


const HOSTILE_MOUNT: &str = "/\nx' OR 1=1 --";


const HOSTILE_PATH: &str = "C:\\tmp\tdir\r\0}";


const DEADLINE: Duration = Duration::from_millis(200);


const LONG: Duration = Duration::from_secs(60);


const THREE: usize = 3;


const TWO: usize = 2;


const FIVE: usize = 5;


const CLASS_COUNT: usize = 5;


const HOLD_FOR: u64 = 300;


const CLOSE_AFTER: u64 = 60;


const HEX_RADIX: u32 = 16;


const ESCAPE_DIGITS: usize = 2;


const FIRST: f64 = 1.5;


const SECOND: f64 = -2.0;


const THOUSAND: f64 = 1000.0;


const SINGLE: f64 = 2.5;


const TS_SECOND: u64 = 2;


const TS_THIRD: u64 = 3;


const BAD_BYTES: [u8; 2] = [0xff, 0xfe];


const PARSE_CODE: &str = "X-ClickHouse-Exception-Code: 27\r\n";


const THRESHOLD: f64 = 90.0;


const CODE_ROWS: u32 = 158;


const CODE_READONLY: u32 = 164;


const CODE_RESULT: u32 = 396;


const CODE_CONSTRAINT: u32 = 452;


const URL_SETTINGS: usize = 2;


const SPENT: Duration = Duration::from_secs(300);


const PIN_NAMES: [&str; 18] = [
    "max_result_rows",
    "timeout_overflow_mode",
    "timeout_overflow_mode_leaf",
    "read_overflow_mode",
    "read_overflow_mode_leaf",
    "group_by_overflow_mode",
    "result_overflow_mode",
    "sort_overflow_mode",
    "set_overflow_mode",
    "distinct_overflow_mode",
    "join_overflow_mode",
    "transfer_overflow_mode",
    "limit",
    "offset",
    "additional_result_filter",
    "filter",
    "additional_table_filters",
    "date_time_output_format",
];


fn settings(port: u16) -> FetchSettings {
    FetchSettings {
        url: format!("http://127.0.0.1:{port}"),
        user: "ostyr".to_string(),
        password_file: "unused".into(),
        ca_file: None,
        timeout_ms: DEFAULT_TIMEOUT_MS,
        database: None,
    }
}


fn query() -> Result<MetricQuery, Box<dyn Error>> {
    let selector: BTreeMap<String, String> = [("mount", HOSTILE_MOUNT), ("path", HOSTILE_PATH)]
        .iter()
        .map(|(name, value)| (name.to_string(), value.to_string()))
        .collect();
    let rule = Rule {
        id: "r".to_string(),
        metric: "disk.used".to_string(),
        selector,
        for_each: None,
        except: BTreeMap::new(),
        share_of: None,
        condition: Condition::Threshold {
            direction: Direction::Above,
            threshold: THRESHOLD,
            clear: None,
        },
        hold_for: HOLD_FOR,
        close_after: CLOSE_AFTER,
        severity: Severity::High,
        labels: BTreeMap::new(),
        runbook: "https://r.example.org".to_string(),
    };
    Ok(rule_sql(&rule, &parse_tenant_id("acme")?, NOW, &MetricsRetention::default())?)
}


fn percent_decode(text: &str) -> Result<String, Box<dyn Error>> {
    let mut parts = text.split('%');
    let head = parts.next().unwrap_or("").as_bytes().to_vec();
    let bytes = parts.try_fold(head, |mut decoded, part| {
        decoded.push(u8::from_str_radix(part.get(..ESCAPE_DIGITS).ok_or("short escape")?, HEX_RADIX)?);
        decoded.extend_from_slice(part.get(ESCAPE_DIGITS..).unwrap_or("").as_bytes());
        Ok::<_, Box<dyn Error>>(decoded)
    })?;
    Ok(String::from_utf8(bytes)?)
}


fn sent_params(request: &str) -> Result<Vec<(String, String)>, Box<dyn Error>> {
    let target = request
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .ok_or("no request line")?;
    let query_text = target.strip_prefix("/?").ok_or("no query")?;
    query_text
        .split('&')
        .map(|pair| {
            let (name, value) = pair.split_once('=').ok_or("no equals")?;
            Ok((percent_decode(name)?, percent_decode(value)?))
        })
        .collect()
}


struct Endless {
    served: usize,
    bound: usize,
}


impl Read for Endless {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let room = self.bound.saturating_sub(self.served);
        if room == 0 {
            Err(io::Error::other("bound reached"))
        } else {
            let length = buffer.len().min(room);
            buffer.get_mut(..length).ok_or_else(|| io::Error::other("short buffer"))?.fill(b'a');
            self.served += length;
            Ok(length)
        }
    }
}


struct Broken;


impl Read for Broken {
    fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::other("broken"))
    }
}


fn fetch(port: u16, remaining: Duration) -> Result<FetchResult, Box<dyn Error>> {
    let config = settings(port);
    let agent = agent_for(&config)?;
    Ok(fetch_points(&agent, &config, PASSWORD, &query()?, remaining))
}


/// A bound, never listening socket: connections to it are refused and its port stays taken while it lives.
fn closed_socket() -> Result<(Socket, u16), Box<dyn Error>> {
    let socket = Socket::new(Domain::IPV4, Type::STREAM, None)?;
    socket.bind(&SocketAddr::from((Ipv4Addr::LOCALHOST, 0)).into())?;
    let port = socket.local_addr()?.as_socket().ok_or("not an inet address")?.port();
    Ok((socket, port))
}


fn listener() -> Result<(TcpListener, u16), Box<dyn Error>> {
    let bound = TcpListener::bind("127.0.0.1:0")?;
    let port = bound.local_addr()?.port();
    Ok((bound, port))
}


#[test]
fn escape_param_table() -> TestResult {
    let cases = [
        ("plain", "plain"),
        ("a\\b", "a\\\\b"),
        ("a\tb", "a\\tb"),
        ("a\nb", "a\\nb"),
        ("a\rb", "a\\rb"),
        ("a\0b", "a\\0b"),
        ("it's", "it's"),
        ("{x}", "{x}"),
        ("", ""),
    ];
    cases.iter().for_each(|(raw, escaped)| assert_eq!(escape_param(raw), *escaped));
    Ok(())
}


#[test]
fn the_request_carries_every_param_escaped_and_the_format_suffix() -> TestResult {
    let (bound, port) = listener()?;
    let server = reply(bound, OK, "", format!("1\t{SINGLE}\n").into_bytes());
    let points = fetch(port, LONG)??;
    let request = server.join().map_err(|_| "server panicked")??;
    assert_eq!(points, vec![(1, SINGLE)].into());
    let wanted: Vec<(String, String)> = query()?
        .params
        .iter()
        .map(|(name, value)| (format!("param_{name}"), escape_param(value)))
        .collect();
    let sent = sent_params(&request)?;
    let only_params: Vec<(String, String)> = sent.iter().filter(|(name, _)| name.starts_with("param_")).cloned().collect();
    assert_eq!(only_params, wanted);
    assert_eq!(sent.len(), wanted.len() + URL_SETTINGS);
    assert!(wanted.iter().any(|(name, value)| name == "param_tenant" && value == "acme"));
    assert!(wanted.iter().any(|(_, value)| value.contains("\\nx' OR 1=1 --")));
    assert!(wanted.iter().any(|(_, value)| value.contains("\\\\tmp\\tdir\\r\\0}")));
    assert!(!request.lines().next().unwrap_or("").contains("%0A"));
    let lowered = request.to_lowercase();
    assert!(lowered.contains("x-clickhouse-user: ostyr"));
    assert!(lowered.contains(&format!("x-clickhouse-key: {}", PASSWORD.to_lowercase())));
    assert!(request.trim_end().ends_with("FORMAT TabSeparated"), "{request}");
    assert!(request.contains("{tenant:String}"));
    let head = request.lines().next().unwrap_or("");
    assert!(head.starts_with("POST /?readonly=2&http_write_exception_in_output_format=0&"), "{head}");
    PIN_NAMES
        .iter()
        .for_each(|name| assert!(request.contains(&format!("{name} = ")), "{name}: {request}"));
    assert!(!request.contains("break"));
    assert!(request.contains("max_result_rows = 100001, timeout_overflow_mode = 'throw', "));
    assert!(request.contains("additional_table_filters = {}, date_time_output_format = 'simple' FORMAT TabSeparated"));
    Ok(())
}


#[test]
fn three_rows_are_parsed() -> TestResult {
    let (bound, port) = listener()?;
    let server = reply(bound, OK, "", b"1\t1.5\n2\t-2\n3\t1e3\n".to_vec());
    let points = fetch(port, LONG)??;
    server.join().map_err(|_| "server panicked")??;
    assert_eq!(points, vec![(1, FIRST), (TS_SECOND, SECOND), (TS_THIRD, THOUSAND)].into());
    Ok(())
}


/// The reply of ClickHouse 26.8 to the data query of a rule with `for_each: [host.id, mountpoint]`, saved on the lab.
const REAL_SET_ROWS: &str = include_str!("../fixtures/clickhouse_set_rows.tsv");


const DISK_CHARACTERS: usize = 64;


#[test]
fn a_real_reply_about_sets_is_read_with_the_label_columns_of_the_query() -> TestResult {
    let (bound, port) = listener()?;
    let server = reply(bound, OK, "", REAL_SET_ROWS.as_bytes().to_vec());
    let config = settings(port);
    let asked = SetQuery {
        query: query()?,
        label_columns: TWO,
    };
    let data = fetch_sets(&agent_for(&config)?, &config, PASSWORD, &asked, LONG)?;
    server.join().map_err(|_| "server panicked")??;
    let disks = "\u{1F4BE}".repeat(DISK_CHARACTERS);
    let mounts = [
        "%41",
        "/",
        "/srv/100%",
        "C:\\data",
        "a\tb\nc",
        "host.id=x <script>",
        "it's \"quoted\"",
        disks.as_str(),
    ];
    let wanted: Vec<Vec<String>> = mounts.iter().map(|mount| vec!["pc01".to_owned(), (*mount).to_owned()]).collect();
    assert_eq!(data.keys().cloned().collect::<Vec<_>>(), wanted);
    let non_finite: usize = data.values().map(|series| series.non_finite.len()).sum();
    let finite: usize = data.values().map(|series| series.points.len()).sum();
    assert_eq!((finite, non_finite), (FIVE, THREE));
    Ok(())
}


#[test]
fn an_empty_reply_is_an_empty_series() -> TestResult {
    let (bound, port) = listener()?;
    let server = reply(bound, OK, "", Vec::new());
    let points = fetch(port, LONG)??;
    server.join().map_err(|_| "server panicked")??;
    assert!(points.points.is_empty());
    Ok(())
}


#[test]
fn one_row_past_the_cap_is_refused_not_cut() -> TestResult {
    let (bound, port) = listener()?;
    let server = reply(bound, OK, "", "1\t1\n".repeat(MAX_FETCH_POINTS + 1).into_bytes());
    let outcome = fetch(port, LONG)?;
    server.join().map_err(|_| "server panicked")??;
    assert!(matches!(outcome, Err(FetchError::TooManyPoints)));
    assert_eq!(parse_points(&"1\t1\n".repeat(MAX_FETCH_POINTS))?.points.len(), MAX_FETCH_POINTS);
    Ok(())
}


#[test]
fn a_body_past_the_byte_cap_is_refused_with_bounded_memory() -> TestResult {
    let bound = usize::try_from(MAX_FETCH_BYTES + MAX_FETCH_BYTES)?;
    let mut source = Endless { served: 0, bound };
    let outcome = read_points(&mut source);
    assert!(matches!(outcome, Err(FetchError::TooLarge)));
    assert_eq!(source.served as u64, MAX_FETCH_BYTES + 1);
    Ok(())
}


#[test]
fn an_endless_server_stream_stops_at_the_cap() -> TestResult {
    let (bound, port) = listener()?;
    let server = endless(bound);
    let outcome = fetch(port, LONG)?;
    let chunks = server.join().map_err(|_| "server panicked")??;
    assert!(matches!(outcome, Err(FetchError::TooLarge)));
    assert!(chunks > 0);
    Ok(())
}


#[test]
fn a_reply_that_never_comes_hits_the_deadline() -> TestResult {
    let (bound, port) = listener()?;
    let (release, held) = channel();
    let server = stall(bound, held);
    let outcome = fetch(port, DEADLINE)?;
    release_and_join(&release, server)?;
    assert!(matches!(outcome, Err(FetchError::Failed(InsertClass::Timeout))));
    Ok(())
}


#[test]
fn a_body_that_never_ends_hits_the_deadline() -> TestResult {
    let (bound, port) = listener()?;
    let (release, held) = channel();
    let server = half_reply(bound, held);
    let outcome = fetch(port, DEADLINE)?;
    release_and_join(&release, server)?;
    let ended = matches!(outcome, Err(FetchError::Body(_)) | Err(FetchError::Failed(InsertClass::Timeout)));
    assert!(ended, "{outcome:?}");
    Ok(())
}


#[test]
fn a_release_after_the_server_ended_is_a_clean_end() -> TestResult {
    let (release, held) = channel::<()>();
    drop(held);
    let server = std::thread::spawn(|| Ok(()));
    assert!(release.send(()).is_err());
    release_and_join(&release, server)?;
    Ok(())
}


#[test]
fn a_spent_deadline_sends_nothing() -> TestResult {
    let (bound, port) = listener()?;
    bound.set_nonblocking(true)?;
    let outcome = fetch(port, Duration::ZERO)?;
    assert!(matches!(outcome, Err(FetchError::Failed(InsertClass::Timeout))));
    assert_eq!(bound.accept().err().map(|error| error.kind()), Some(io::ErrorKind::WouldBlock));
    Ok(())
}


#[test]
fn an_exception_line_in_a_200_body_fails_the_fetch() -> TestResult {
    let (bound, port) = listener()?;
    let server = reply(
        bound,
        OK,
        "",
        format!("1\t{SINGLE}\n{{\"exception\": \"Code: 159. DB::Exception\"}}\n").into_bytes(),
    );
    let outcome = fetch(port, LONG)?;
    server.join().map_err(|_| "server panicked")??;
    assert!(matches!(outcome, Err(FetchError::Malformed(_))), "{outcome:?}");
    Ok(())
}


#[test]
fn a_dead_peer_is_unavailable() -> TestResult {
    let (_closed, port) = closed_socket()?;
    let outcome = fetch(port, LONG)?;
    assert!(matches!(outcome, Err(FetchError::Failed(InsertClass::Unavailable))));
    Ok(())
}


#[test]
fn malformed_lines_fail_the_whole_fetch_counted_by_kind() -> TestResult {
    let outcome = parse_points("1\t1\nx\t1\n-5\t1\n1\tabc\n1\tNaN\n1\tInfinity\n1\t+inf\n1\t2\t3\n\n7\n");
    let faults = match outcome {
        Err(FetchError::Malformed(faults)) => Some(faults),
        _ => None,
    }
    .ok_or("expected a malformed reply")?;
    assert_eq!(
        faults,
        LineFaults {
            columns: THREE,
            timestamp: TWO,
            value: 1,
            non_finite: THREE,
            label: 0
        }
    );
    let text = FetchError::Malformed(faults).to_string();
    assert!(text.contains(&format!("{THREE} wrong column count")) && text.contains(&format!("{TWO} bad timestamp")));
    assert!(text.contains("1 bad value"));
    assert_eq!(parse_line("1\t2.5"), Ok((1, SINGLE)));
    assert_eq!(parse_line("1\tnan"), Err(LineFault::NonFinite));
    Ok(())
}


#[test]
fn one_non_finite_bucket_never_fails_the_fetch() -> TestResult {
    let data = parse_points("1\t1.5\n2\tnan\n3\tinf\n3\t-inf\n")?;
    assert_eq!(data.points, vec![(1, FIRST)]);
    assert_eq!(
        data.non_finite,
        vec![
            NonFiniteBucket {
                ts: TS_SECOND,
                kind: NonFiniteKind::Undefined
            },
            NonFiniteBucket {
                ts: TS_THIRD,
                kind: NonFiniteKind::PositiveOverflow
            },
            NonFiniteBucket {
                ts: TS_THIRD,
                kind: NonFiniteKind::NegativeOverflow
            },
        ]
    );
    let (bound, port) = listener()?;
    let server = reply(bound, OK, "", b"1\t1.5\n2\tnan\n".to_vec());
    let fetched = fetch(port, LONG)??;
    server.join().map_err(|_| "server panicked")??;
    assert_eq!((fetched.points.len(), fetched.non_finite.len()), (1, 1));
    Ok(())
}


#[test]
fn other_non_finite_spellings_stay_malformed() -> TestResult {
    let spellings = ["Infinity", "+inf", "NaN", "INF", "-nan", "-Infinity", "inf ", "nan\t1", "-NaN"];
    spellings.iter().try_for_each(|spelling| {
        let outcome = parse_points(&format!("1\t1\n2\t{spelling}\n"));
        if matches!(outcome, Err(FetchError::Malformed(_))) {
            Ok(())
        } else {
            Err(format!("{spelling} was accepted"))
        }
    })?;
    assert!(matches!(
        parse_points("x\tnan\n"),
        Err(FetchError::Malformed(LineFaults { timestamp: 1, .. }))
    ));
    assert!(matches!(parse_points("-1\tinf\n"), Err(FetchError::Malformed(_))));
    Ok(())
}


#[test]
fn too_many_non_finite_lines_are_refused_before_anything_is_built() -> TestResult {
    let outcome = parse_points(&"1\tnan\n".repeat(MAX_FETCH_POINTS + 1));
    assert!(matches!(outcome, Err(FetchError::TooManyPoints)));
    Ok(())
}


#[test]
fn a_server_error_is_classified_and_its_text_never_surfaces() -> TestResult {
    let (bound, port) = listener()?;
    let server = reply(bound, "500 Internal Server Error", "", b"SECRET-SERVER-TEXT".to_vec());
    let outcome = fetch(port, LONG)?;
    server.join().map_err(|_| "server panicked")??;
    let error = outcome.err().ok_or("expected a failure")?;
    assert!(matches!(error, FetchError::Failed(InsertClass::Unavailable)));
    assert!(!format!("{error} {error:?}").contains("SECRET-SERVER-TEXT"));
    Ok(())
}


#[test]
fn status_and_exception_code_pick_the_class() -> TestResult {
    let cases = [
        ("401 Unauthorized", "", InsertClass::Unauthorized),
        ("400 Bad Request", PARSE_CODE, InsertClass::ParseError),
        ("404 Not Found", "", InsertClass::Rejected),
        ("504 Gateway Timeout", "", InsertClass::Timeout),
    ];
    cases.iter().try_for_each(|(status, extra, class)| -> TestResult {
        let (bound, port) = listener()?;
        let server = reply(bound, status, extra, b"SECRET-SERVER-TEXT".to_vec());
        let outcome = fetch(port, LONG)?;
        server.join().map_err(|_| "server panicked")??;
        assert!(matches!(outcome, Err(FetchError::Failed(found)) if found == *class), "{status}");
        Ok(())
    })
}


#[test]
fn a_failing_body_reader_is_a_body_error() -> TestResult {
    assert!(matches!(read_points(Broken), Err(FetchError::Body(_))));
    Ok(())
}


#[test]
fn invalid_utf8_is_malformed_not_a_panic() -> TestResult {
    assert!(matches!(read_points(&BAD_BYTES[..]), Err(FetchError::Malformed(_))));
    Ok(())
}


#[test]
fn class_texts_are_fixed() -> TestResult {
    let classes = [
        InsertClass::ParseError,
        InsertClass::Unavailable,
        InsertClass::Timeout,
        InsertClass::Unauthorized,
        InsertClass::Rejected,
    ];
    let texts: Vec<&str> = classes.iter().map(|class| class_text(*class)).collect();
    assert_eq!(texts.len(), CLASS_COUNT);
    assert!(texts.iter().all(|text| !text.is_empty()));
    Ok(())
}


#[test]
fn error_texts_are_fixed() -> TestResult {
    assert!(FetchError::TooLarge.to_string().contains(&MAX_FETCH_BYTES.to_string()));
    assert!(FetchError::TooManyPoints.to_string().contains(&MAX_FETCH_POINTS.to_string()));
    assert!(FetchError::User.to_string().contains(&MAX_USER_BYTES.to_string()));
    assert!(FetchError::Timeout.to_string().contains(&MAX_TIMEOUT_MS.to_string()));
    assert_eq!(default_timeout_ms(), DEFAULT_TIMEOUT_MS);
    Ok(())
}


#[test]
fn settings_are_bounded() -> TestResult {
    let good = settings(1);
    validate_fetch_settings(&good)?;
    let bad_url = |url: &str| FetchSettings {
        url: url.to_string(),
        ..settings(1)
    };
    assert!(matches!(validate_fetch_settings(&bad_url("http://example.com")), Err(FetchError::Url(_))));
    assert!(matches!(
        validate_fetch_settings(&bad_url("https://u@example.com")),
        Err(FetchError::Url(_))
    ));
    assert!(validate_fetch_settings(&bad_url("https://example.com")).is_ok());
    let bad_user = |user: String| FetchSettings { user, ..settings(1) };
    assert!(matches!(validate_fetch_settings(&bad_user(String::new())), Err(FetchError::User)));
    assert!(matches!(validate_fetch_settings(&bad_user("a b".to_string())), Err(FetchError::User)));
    assert!(matches!(
        validate_fetch_settings(&bad_user("a".repeat(MAX_USER_BYTES + 1))),
        Err(FetchError::User)
    ));
    let bad_timeout = |timeout_ms: u64| FetchSettings { timeout_ms, ..settings(1) };
    assert!(matches!(validate_fetch_settings(&bad_timeout(0)), Err(FetchError::Timeout)));
    assert!(matches!(
        validate_fetch_settings(&bad_timeout(MAX_TIMEOUT_MS + 1)),
        Err(FetchError::Timeout)
    ));
    assert!(validate_fetch_settings(&bad_timeout(MAX_TIMEOUT_MS)).is_ok());
    Ok(())
}


#[test]
fn settings_load_strictly() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("settings.yaml");
    fs::write(&path, "url: http://127.0.0.1:1\nuser: ostyr\npassword_file: /p\n")?;
    let loaded = load_fetch_settings(&path)?;
    assert_eq!(loaded.timeout_ms, DEFAULT_TIMEOUT_MS);
    assert_eq!(loaded.ca_file, None);
    fs::write(&path, "url: http://127.0.0.1:1\nuser: ostyr\npassword_file: /p\nextra: 1\n")?;
    assert!(matches!(load_fetch_settings(&path), Err(FetchError::Config(_))));
    fs::write(&path, "url: http://example.com\nuser: ostyr\npassword_file: /p\n")?;
    assert!(matches!(load_fetch_settings(&path), Err(FetchError::Url(_))));
    Ok(())
}


#[test]
fn the_agent_reads_the_ca_through_checked_handles() -> TestResult {
    let dir = tempdir()?;
    let ca = dir.path().join("ca.pem");
    let with_ca = |path: &std::path::Path| FetchSettings {
        url: "https://example.com".to_string(),
        ca_file: Some(path.to_path_buf()),
        ..settings(1)
    };
    assert!(matches!(agent_for(&with_ca(&ca)), Err(FetchError::CaFile(_))));
    fs::write(&ca, vec![b'a'; MAX_CA_BYTES as usize + 1])?;
    assert!(matches!(agent_for(&with_ca(&ca)), Err(FetchError::CaFile(_))));
    fs::write(&ca, "not a certificate")?;
    assert!(matches!(agent_for(&with_ca(&ca)), Err(FetchError::Agent(_))));
    assert!(agent_for(&FetchSettings {
        url: "https://example.com".to_string(),
        ..settings(1)
    })
    .is_ok());
    assert!(matches!(
        agent_for(&FetchSettings {
            url: "http://example.com".to_string(),
            ..settings(1)
        }),
        Err(FetchError::Url(_))
    ));
    Ok(())
}


#[test]
fn the_password_is_read_through_the_checked_reader() -> TestResult {
    let dir = tempdir()?;
    let file = dir.path().join("password");
    let with_file = FetchSettings {
        password_file: file.clone(),
        ..settings(1)
    };
    assert!(matches!(read_key(&with_file), Err(FetchError::Password(_))));
    write_secret(&file, format!("{PASSWORD}\n"))?;
    assert_eq!(read_key(&with_file)?.as_str(), PASSWORD);
    write_secret(&file, BAD_BYTES)?;
    assert!(matches!(read_key(&with_file), Err(FetchError::PasswordEncoding(_))));
    Ok(())
}


#[cfg(unix)]
const SECRET_MODE: u32 = 0o600;


#[cfg(unix)]
fn write_secret(path: impl AsRef<std::path::Path>, content: impl AsRef<[u8]>) -> std::io::Result<()> {
    std::fs::write(path.as_ref(), content)?;
    std::fs::set_permissions(path.as_ref(), std::os::unix::fs::PermissionsExt::from_mode(SECRET_MODE))
}


#[cfg(not(unix))]
fn write_secret(path: impl AsRef<std::path::Path>, content: impl AsRef<[u8]>) -> std::io::Result<()> {
    std::fs::write(path.as_ref(), content)
}


fn check_only(listener: TcpListener, head: String, body: String) -> std::thread::JoinHandle<io::Result<String>> {
    std::thread::spawn(move || {
        let mut stream = accept_guarded(&listener)?;
        let seen = crate::stub::read_request(&mut stream)?;
        io::Write::write_all(&mut stream, head.as_bytes())?;
        io::Write::write_all(&mut stream, body.as_bytes())?;
        Ok(seen)
    })
}


fn untouched(listener: &TcpListener) -> Result<bool, Box<dyn Error>> {
    listener.set_nonblocking(true)?;
    Ok(listener.accept().err().map(|error| error.kind()) == Some(io::ErrorKind::WouldBlock))
}


#[test]
fn a_profile_that_changed_a_setting_or_hides_one_refuses_before_the_query() -> TestResult {
    let clean = crate::stub::CLEAN_NAMES.join("\n");
    let hidden = crate::stub::CLEAN_NAMES
        .iter()
        .take(crate::stub::CLEAN_NAMES.len() - 1)
        .copied()
        .collect::<Vec<_>>()
        .join("\n");
    let bodies = [format!("{clean}\nmax_block_size\n"), String::new(), "filter\n".to_owned(), hidden];
    bodies.into_iter().try_for_each(|body| -> TestResult {
        let (bound, port) = listener()?;
        let server = check_only(bound.try_clone()?, "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".to_owned(), body);
        let outcome = fetch(port, LONG)?;
        let seen = server.join().map_err(|_| "server panicked")??;
        assert!(matches!(outcome, Err(FetchError::ReaderProfileChanged(_))), "{outcome:?}");
        assert!(outcome.is_err_and(|error| error.to_string().starts_with("reader_profile_changed: ")));
        assert!(seen.contains("system"), "{seen}");
        assert!(untouched(&bound)?);
        Ok(())
    })
}


#[test]
fn an_error_of_the_check_is_a_profile_refusal_only_for_the_profile_codes() -> TestResult {
    [CODE_ROWS, CODE_READONLY, CODE_RESULT, CODE_CONSTRAINT]
        .iter()
        .try_for_each(|code| -> TestResult {
            let (bound, port) = listener()?;
            let head = format!("HTTP/1.1 500 Internal Server Error\r\nX-ClickHouse-Exception-Code: {code}\r\nConnection: close\r\n\r\n");
            let server = check_only(bound.try_clone()?, head, "SECRET-SERVER-TEXT".to_owned());
            let outcome = fetch(port, LONG)?;
            server.join().map_err(|_| "server panicked")??;
            assert!(matches!(outcome, Err(FetchError::ReaderProfileChanged(1))), "{code}");
            assert!(!format!("{outcome:?}").contains("SECRET"));
            assert!(untouched(&bound)?);
            Ok(())
        })?;
    let (bound, port) = listener()?;
    let head = "HTTP/1.1 500 Internal Server Error\r\nX-ClickHouse-Exception-Code: 159\r\nConnection: close\r\n\r\n".to_owned();
    let server = check_only(bound, head, String::new());
    let outcome = fetch(port, LONG)?;
    server.join().map_err(|_| "server panicked")??;
    assert!(matches!(outcome, Err(FetchError::Failed(InsertClass::Unavailable))));
    Ok(())
}


#[test]
fn a_check_reply_cut_before_its_end_is_a_body_error() -> TestResult {
    let (bound, port) = listener()?;
    let server = check_only(
        bound,
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_owned(),
        "4\r\nlimi\r\n".to_owned(),
    );
    let outcome = fetch(port, LONG)?;
    server.join().map_err(|_| "server panicked")??;
    assert!(matches!(outcome, Err(FetchError::Body(_))), "{outcome:?}");
    Ok(())
}


#[test]
fn one_deadline_covers_the_check_and_the_query() -> TestResult {
    assert!(matches!(left_of(LONG, &|| SPENT), Err(FetchError::Failed(InsertClass::Timeout))));
    assert_eq!(left_of(LONG, &|| Duration::ZERO)?, LONG);
    let (bound, port) = listener()?;
    let config = settings(port);
    let agent = agent_for(&config)?;
    let calls = std::cell::Cell::new(0);
    let after_check = || {
        calls.set(calls.get() + 1);
        if calls.get() > 1 {
            SPENT
        } else {
            Duration::ZERO
        }
    };
    let server = check_only(
        bound.try_clone()?,
        "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".to_owned(),
        format!("{}\n", crate::stub::CLEAN_NAMES.join("\n")),
    );
    let outcome = request_points_timed(&agent, &config, PASSWORD, &query()?, LONG, &after_check);
    server.join().map_err(|_| "server panicked")??;
    assert!(matches!(outcome, Err(FetchError::Failed(InsertClass::Timeout))), "{outcome:?}");
    assert!(untouched(&bound)?);
    Ok(())
}


#[test]
fn a_database_must_be_a_plain_name_and_comes_from_the_settings_file() -> TestResult {
    let with = |database: &str| FetchSettings {
        database: Some(database.to_owned()),
        ..settings(1)
    };
    validate_fetch_settings(&with("events"))?;
    ["", "1a", "a-b", "a&b=c", "a.b"]
        .iter()
        .for_each(|name| assert!(matches!(validate_fetch_settings(&with(name)), Err(FetchError::Database)), "{name}"));
    let dir = tempdir()?;
    let path = dir.path().join("settings.yaml");
    fs::write(&path, "url: http://127.0.0.1:1\nuser: ostyr\npassword_file: /p\ndatabase: events\n")?;
    assert_eq!(load_fetch_settings(&path)?.database.as_deref(), Some("events"));
    Ok(())
}


#[test]
fn the_configured_database_goes_in_the_url_of_both_statements_and_a_profile_one_is_refused_otherwise() -> TestResult {
    let (bound, port) = listener()?;
    let config = FetchSettings {
        database: Some("events".to_owned()),
        ..settings(port)
    };
    let agent = agent_for(&config)?;
    let server = reply(bound, OK, "", b"1\t2\n".to_vec());
    let outcome = fetch_points(&agent, &config, PASSWORD, &query()?, LONG);
    let seen = server.join().map_err(|_| "server panicked")??;
    assert_eq!(outcome?, vec![(1, POINT_VALUE)].into());
    assert!(seen.lines().next().is_some_and(|line| line.contains("database=events")), "{seen}");
    let body = format!("{}\ndatabase\n", crate::stub::CLEAN_NAMES.join("\n"));
    let (unnamed, other_port) = listener()?;
    let other_server = check_only(unnamed, "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".to_owned(), body);
    let refused = fetch(other_port, LONG)?;
    other_server.join().map_err(|_| "server panicked")??;
    assert!(matches!(refused, Err(FetchError::ReaderProfileChanged(1))), "{refused:?}");
    Ok(())
}
