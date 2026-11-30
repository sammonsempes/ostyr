#[path = "common/guard.rs"]
mod guard;
#[path = "common/types.rs"]
mod types;


use guard::{accept_guarded, READ_GUARD};
use intel_feeds::config::{ClickhouseConfig, ClickhouseError};
use intel_feeds::error::EntryError;
use intel_feeds::limits::{MAX_READ_BYTES, MAX_READ_ROWS, MAX_SCAN_ROWS};
use intel_feeds::load::LoadError;
use intel_feeds::model::{Ioc, IocType, Tlp};
use intel_feeds::read::{
    clickhouse_time, collect_iocs_timed, count_bad, ioc_line, read_iocs, read_iocs_capped, reason_of, remaining_of, total_bad, BadReason, BadRows,
    ReadCaps, ReadError, ReadSummary, DEFAULT_CAPS,
};
use siem_ingest::error::InsertClass;
use socket2::{Domain, Socket, Type};
use std::fs;
use std::io::{self, Read, Write};
use std::net::{Ipv6Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::mpsc::{channel, Receiver};
use std::thread::{spawn, JoinHandle};
use std::time::Duration;
use tempfile::{tempdir, TempDir};
use time::macros::datetime;
use time::OffsetDateTime;
use types::TestResult;


const NOW: OffsetDateTime = datetime!(2026-11-03 12:00:00 UTC);


const SEEN: OffsetDateTime = datetime!(2026-11-03 00:00:00 UTC);


const EXPIRES: OffsetDateTime = datetime!(2026-12-03 00:00:00 UTC);


const ZERO: u8 = 0;


const DICTIONARY_PORT: u16 = 9440;


const GOOD_ROWS: usize = 3;


const BAD_ROWS: u64 = 5;


const TWO: u64 = 2;


const SMALL_ROWS: usize = 20;


const SMALL_BYTES: u64 = 1_024;


const SMALL_CAPS: ReadCaps = ReadCaps {
    rows: SMALL_ROWS,
    bytes: SMALL_BYTES,
};


const SMALL_BLOCKS: usize = 2;


const BAD_TYPE_ROW: &str = r#"{"ioc_type":"mystery","value":"d.example","feed":"f","feed_version":"v1","confidence":70,"tlp":"green","first_seen":"2026-11-03 00:00:00","last_seen":"2026-11-03 00:00:00","expires_at":"2026-12-03 00:00:00"}"#;


const PASSWORD: &str = "READPW-77c1d9e2";


const HEADER_END: &str = "\r\n\r\n";


const CHUNK: usize = 65_536;


const MAX_HEAD_READS: usize = 1_000;


const LONG_TIMEOUT_MS: u64 = 120_000;


const STALL_TIMEOUT_MS: u64 = 100;


const NOT_UTF8: [u8; 2] = [0xff, 0xfe];


const OVERSHOOT: usize = 2;


const CODE_ROWS: u32 = 158;


const CODE_READONLY: u32 = 164;


const CODE_RESULT: u32 = 396;


const CODE_CONSTRAINT: u32 = 452;


const PIN_NAMES: [&str; 19] = [
    "readonly",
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


const RUN_PIN_NAMES: [&str; 18] = [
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


const SPENT_MS: u64 = 200_000;


const EXTRA_ROWS: usize = 10;


const BAD_DATE_ROW: &str = r#"{"ioc_type":"domain","value":"d.example","feed":"f","feed_version":"v1","confidence":70,"tlp":"green","first_seen":"yesterday","last_seen":"2026-11-03 00:00:00","expires_at":"2026-12-03 00:00:00"}"#;


struct Rig {
    dir: TempDir,
    config: ClickhouseConfig,
    listener: TcpListener,
}


fn rig(timeout_ms: u64) -> Result<Rig, Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    write_secret(dir.path().join("password"), format!("{PASSWORD}\n"))?;
    let config = ClickhouseConfig {
        url: format!("http://127.0.0.1:{port}"),
        user: "ostyr".to_owned(),
        password_file: dir.path().join("password"),
        ca_file: None,
        database: "ostyr".to_owned(),
        table: "iocs".to_owned(),
        dictionary: "ioc_trie".to_owned(),
        dictionary_user: "ostyr_dict".to_owned(),
        dictionary_port: DICTIONARY_PORT,
        timeout_ms,
        tenant: "tenant-a".to_owned(),
    };
    Ok(Rig { dir, config, listener })
}


fn row(value: &str, tlp: &str) -> String {
    format!(
        r#"{{"ioc_type":"domain","value":"{value}","feed":"f","feed_version":"v1","confidence":70,"tlp":"{tlp}","first_seen":"2026-11-03 00:00:00","last_seen":"2026-11-03 00:00:00","expires_at":"2026-12-03 00:00:00"}}"#
    )
}


fn read_head(stream: &mut TcpStream) -> io::Result<String> {
    let mut received = Vec::new();
    let mut chunk = [ZERO; CHUNK];
    let mut reads = 0;
    while !String::from_utf8_lossy(&received).contains(HEADER_END) && reads < MAX_HEAD_READS {
        reads += 1;
        let count = stream.read(&mut chunk)?;
        received.extend_from_slice(chunk.get(..count).unwrap_or(&[]));
        if count == 0 {
            reads = MAX_HEAD_READS;
        }
    }
    Ok(String::from_utf8_lossy(&received).into_owned())
}


fn answer_with<Body>(listener: TcpListener, reply_head: String, body: Body) -> JoinHandle<io::Result<(String, bool)>>
where
    Body: FnOnce(&mut TcpStream) -> io::Result<()> + Send + 'static,
{
    spawn(move || {
        let mut check = accept_guarded(&listener)?;
        read_head(&mut check)?;
        check.write_all(format!("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{}\n", PIN_NAMES.join("\n")).as_bytes())?;
        drop(check);
        let mut stream = accept_guarded(&listener)?;
        let head = read_head(&mut stream)?;
        stream.write_all(reply_head.as_bytes())?;
        let sent = body(&mut stream).is_ok();
        Ok((head, sent))
    })
}


fn answer_check(listener: TcpListener, reply_head: String, body: String) -> JoinHandle<io::Result<String>> {
    spawn(move || {
        let mut stream = accept_guarded(&listener)?;
        let head = read_head(&mut stream)?;
        stream.write_all(reply_head.as_bytes())?;
        stream.write_all(body.as_bytes())?;
        Ok(head)
    })
}


fn answer<Body>(listener: TcpListener, status: &'static str, body: Body) -> JoinHandle<io::Result<(String, bool)>>
where
    Body: FnOnce(&mut TcpStream) -> io::Result<()> + Send + 'static,
{
    answer_with(listener, format!("HTTP/1.1 {status}\r\nConnection: close\r\n\r\n"), body)
}


fn text_body(text: String) -> impl FnOnce(&mut TcpStream) -> io::Result<()> + Send + 'static {
    move |stream| stream.write_all(text.as_bytes())
}


fn endless(first: Vec<u8>, filler: u8, blocks: usize) -> impl FnOnce(&mut TcpStream) -> io::Result<()> + Send + 'static {
    move |stream| {
        stream.write_all(&first)?;
        let block = vec![filler; CHUNK];
        (0..blocks).try_for_each(|_| stream.write_all(&block))
    }
}


fn full_blocks() -> usize {
    (MAX_READ_BYTES as usize / CHUNK) * OVERSHOOT
}


fn joined(handle: JoinHandle<io::Result<(String, bool)>>) -> Result<(String, bool), Box<dyn std::error::Error>> {
    Ok(handle.join().map_err(|_| "server thread panicked")??)
}


fn untouched(listener: &TcpListener) -> Result<bool, Box<dyn std::error::Error>> {
    listener.set_nonblocking(true)?;
    Ok(listener.accept().is_err_and(|error| error.kind() == io::ErrorKind::WouldBlock))
}


#[test]
fn rows_become_ioc_lines_and_the_request_carries_its_parameters() -> TestResult {
    let rig = rig(LONG_TIMEOUT_MS)?;
    let body = [
        row("a.example", "red"),
        row("b.example", "clear"),
        row("c.example", "weird"),
        row("d.example", "RED"),
        BAD_TYPE_ROW.to_owned(),
        row("e.example", "amber_strict"),
    ]
    .join("\n");
    let server = answer(rig.listener.try_clone()?, "200 OK", text_body(format!("{body}\n")));
    let mut out = Vec::new();
    let summary = read_iocs(&rig.config, NOW, &mut out)?;
    assert_eq!(total_bad(&summary.bad), BAD_ROWS - TWO);
    assert_eq!(
        summary,
        ReadSummary {
            rows: GOOD_ROWS,
            bad: BadRows {
                unknown_tlp: TWO,
                unknown_type: 1,
                bad_time: 0,
                bad_json: 0,
                too_broad: 0,
                not_canonical: 0,
            }
        }
    );
    let iocs: Vec<Ioc> = String::from_utf8(out)?.lines().map(serde_json::from_str).collect::<Result<_, _>>()?;
    let tlps: Vec<Tlp> = iocs.iter().map(|ioc| ioc.tlp).collect();
    assert_eq!(tlps, vec![Tlp::Red, Tlp::Clear, Tlp::AmberStrict]);
    let first = iocs.first().ok_or("no ioc")?;
    assert_eq!(first.ioc_type, IocType::Domain);
    assert_eq!(first.sources.first().map(|source| source.version.as_str()), Some("v1"));
    assert_eq!(first.first_seen, SEEN);
    assert_eq!(first.expires_at, Some(EXPIRES));
    let (head, _) = joined(server)?;
    let line = head.lines().next().ok_or("no head")?;
    assert!(line.starts_with("POST /?") && line.contains("&query=SELECT"), "{line}");
    assert!(line.contains("param_tenant=tenant-a"), "{line}");
    assert!(line.contains(&format!("param_now={}", NOW.unix_timestamp())), "{line}");
    assert!(line.contains(&format!("param_limit={}", MAX_READ_ROWS + 1)), "{line}");
    assert!(!line.contains(PASSWORD));
    assert!(line.contains("readonly=2&http_write_exception_in_output_format=0&query=SELECT"), "{line}");
    RUN_PIN_NAMES.iter().for_each(|name| assert!(line.contains(name), "{name}: {line}"));
    assert!(!line.contains("break"), "{line}");
    assert!(head.to_lowercase().contains(&format!("x-clickhouse-key: {}", PASSWORD.to_lowercase())));
    Ok(())
}


#[test]
fn a_profile_that_changed_a_setting_or_hides_one_refuses_before_the_read() -> TestResult {
    let clean = PIN_NAMES.join("\n");
    let hidden = PIN_NAMES.iter().take(PIN_NAMES.len() - 1).copied().collect::<Vec<_>>().join("\n");
    let bodies = [format!("{clean}\nmax_block_size\n"), String::new(), "filter\n".to_owned(), hidden];
    bodies.into_iter().try_for_each(|body| -> TestResult {
        let rig = rig(LONG_TIMEOUT_MS)?;
        let server = answer_check(rig.listener.try_clone()?, "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".to_owned(), body);
        let mut out = Vec::new();
        let failed = read_iocs(&rig.config, NOW, &mut out);
        assert!(matches!(failed, Err(ReadError::ReaderProfileChanged(_))), "{failed:?}");
        assert!(failed.is_err_and(|error| error.to_string().starts_with("reader_profile_changed: ")));
        assert!(out.is_empty());
        server.join().map_err(|_| "server thread panicked")??;
        assert!(untouched(&rig.listener)?);
        Ok(())
    })
}


#[test]
fn an_error_of_the_check_is_a_profile_refusal_only_for_the_profile_codes() -> TestResult {
    [CODE_ROWS, CODE_READONLY, CODE_RESULT, CODE_CONSTRAINT]
        .iter()
        .try_for_each(|code| -> TestResult {
            let rig = rig(LONG_TIMEOUT_MS)?;
            let head = format!("HTTP/1.1 500 Internal Server Error\r\nX-ClickHouse-Exception-Code: {code}\r\nConnection: close\r\n\r\n");
            let server = answer_check(rig.listener.try_clone()?, head, "SECRET-SERVER-TEXT".to_owned());
            let mut out = Vec::new();
            let failed = read_iocs(&rig.config, NOW, &mut out).err().ok_or("no error")?;
            assert!(matches!(failed, ReadError::ReaderProfileChanged(1)), "{code}");
            assert!(!format!("{failed:?}{failed}").contains("SECRET"));
            server.join().map_err(|_| "server thread panicked")??;
            assert!(untouched(&rig.listener)?);
            Ok(())
        })?;
    let rig = rig(LONG_TIMEOUT_MS)?;
    let head = "HTTP/1.1 500 Internal Server Error\r\nX-ClickHouse-Exception-Code: 159\r\nConnection: close\r\n\r\n".to_owned();
    let server = answer_check(rig.listener.try_clone()?, head, String::new());
    let mut out = Vec::new();
    assert!(matches!(
        read_iocs(&rig.config, NOW, &mut out),
        Err(ReadError::Refused(InsertClass::Unavailable))
    ));
    server.join().map_err(|_| "server thread panicked")??;
    Ok(())
}


#[test]
fn a_check_reply_cut_before_its_end_is_a_body_error() -> TestResult {
    let rig = rig(LONG_TIMEOUT_MS)?;
    let server = answer_check(
        rig.listener.try_clone()?,
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_owned(),
        "4\r\nlimi\r\n".to_owned(),
    );
    let mut out = Vec::new();
    let failed = read_iocs(&rig.config, NOW, &mut out);
    assert!(matches!(failed, Err(ReadError::Body(_))), "{failed:?}");
    server.join().map_err(|_| "server thread panicked")??;
    Ok(())
}


#[test]
fn one_deadline_covers_the_check_and_the_read() -> TestResult {
    let rig = rig(LONG_TIMEOUT_MS)?;
    let spent = || Duration::from_millis(SPENT_MS);
    assert!(matches!(
        collect_iocs_timed(&rig.config, NOW, DEFAULT_CAPS, &spent),
        Err(ReadError::Refused(InsertClass::Timeout))
    ));
    assert!(untouched(&rig.listener)?);
    assert!(matches!(remaining_of(&rig.config, &spent), Err(ReadError::Refused(InsertClass::Timeout))));
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let mut config = rig.config.clone();
    config.url = format!("http://127.0.0.1:{}", listener.local_addr()?.port());
    let server = answer_check(
        listener.try_clone()?,
        "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".to_owned(),
        format!("{}\n", PIN_NAMES.join("\n")),
    );
    let calls = std::cell::Cell::new(0);
    let after_check = || {
        calls.set(calls.get() + 1);
        Duration::from_millis(if calls.get() > 1 { SPENT_MS } else { 0 })
    };
    assert!(matches!(
        collect_iocs_timed(&config, NOW, DEFAULT_CAPS, &after_check),
        Err(ReadError::Refused(InsertClass::Timeout))
    ));
    server.join().map_err(|_| "server thread panicked")??;
    assert!(untouched(&listener)?);
    Ok(())
}


#[test]
fn rows_over_the_cap_fail_and_write_nothing() -> TestResult {
    let rig = rig(LONG_TIMEOUT_MS)?;
    let lines = (0..SMALL_ROWS + EXTRA_ROWS)
        .map(|_| row("x.example", "green"))
        .collect::<Vec<_>>()
        .join("\n");
    let server = answer(rig.listener.try_clone()?, "200 OK", text_body(lines));
    let mut out = Vec::new();
    let failed = read_iocs_capped(
        &rig.config,
        NOW,
        &mut out,
        ReadCaps {
            bytes: MAX_READ_BYTES,
            ..SMALL_CAPS
        },
    );
    assert!(matches!(failed, Err(ReadError::TooManyRows(SMALL_ROWS))));
    assert!(out.is_empty());
    assert!(failed.is_err_and(|error| error.to_string().contains("more than 20 rows")));
    assert!(server.join().is_ok());
    Ok(())
}


#[test]
fn exactly_the_cap_is_read_in_full() -> TestResult {
    let rig = rig(LONG_TIMEOUT_MS)?;
    let lines = (0..SMALL_ROWS).map(|_| row("x.example", "green")).collect::<Vec<_>>().join("\n");
    let server = answer(rig.listener.try_clone()?, "200 OK", text_body(format!("{lines}\n")));
    let mut out = Vec::new();
    let summary = read_iocs_capped(
        &rig.config,
        NOW,
        &mut out,
        ReadCaps {
            bytes: MAX_READ_BYTES,
            ..SMALL_CAPS
        },
    )?;
    assert_eq!(
        summary,
        ReadSummary {
            rows: SMALL_ROWS,
            bad: BadRows::default()
        }
    );
    joined(server)?;
    Ok(())
}


#[test]
fn a_body_over_the_byte_cap_without_newline_fails_bounded() -> TestResult {
    let rig = rig(LONG_TIMEOUT_MS)?;
    let server = answer(rig.listener.try_clone()?, "200 OK", endless(Vec::new(), b'a', full_blocks()));
    let mut out = Vec::new();
    let failed = read_iocs(&rig.config, NOW, &mut out);
    assert!(matches!(failed, Err(ReadError::TooManyBytes(MAX_READ_BYTES))));
    assert!(out.is_empty());
    assert!(server.join().is_ok());
    Ok(())
}


#[test]
fn valid_rows_followed_by_an_oversized_tail_still_fail() -> TestResult {
    let rig = rig(LONG_TIMEOUT_MS)?;
    let first = format!("{}\n", row("a.example", "green")).into_bytes();
    let server = answer(rig.listener.try_clone()?, "200 OK", endless(first, b'\n', SMALL_BLOCKS));
    let mut out = Vec::new();
    assert!(matches!(
        read_iocs_capped(&rig.config, NOW, &mut out, SMALL_CAPS),
        Err(ReadError::TooManyBytes(SMALL_BYTES))
    ));
    assert!(out.is_empty());
    assert!(server.join().is_ok());
    Ok(())
}


#[test]
fn a_chunked_reply_cut_before_its_end_fails_and_writes_nothing() -> TestResult {
    let rig = rig(LONG_TIMEOUT_MS)?;
    let rows = format!("{}\n{}\n", row("a.example", "green"), row("b.example", "green"));
    let chunk = format!("{:x}\r\n{rows}\r\n", rows.len());
    let server = answer_with(
        rig.listener.try_clone()?,
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_owned(),
        text_body(chunk),
    );
    let mut out = Vec::new();
    let failed = read_iocs(&rig.config, NOW, &mut out);
    assert!(matches!(failed, Err(ReadError::Body(_))), "{failed:?}");
    assert!(out.is_empty());
    joined(server)?;
    Ok(())
}


#[test]
fn an_exception_line_in_a_200_body_fails_and_writes_nothing() -> TestResult {
    let rig = rig(LONG_TIMEOUT_MS)?;
    let body = format!("{}\n{{\"exception\": \"Code: 396. DB::Exception: limit\"}}\n", row("a.example", "green"));
    let server = answer(rig.listener.try_clone()?, "200 OK", text_body(body));
    let mut out = Vec::new();
    let failed = read_iocs(&rig.config, NOW, &mut out);
    assert!(matches!(failed, Err(ReadError::ExceptionInBody)), "{failed:?}");
    assert!(!failed.map_or_else(|error| error.to_string(), |_| String::new()).contains("Code: 396"));
    assert!(out.is_empty());
    let (seen, _) = joined(server)?;
    assert!(seen.contains("http_write_exception_in_output_format=0"), "{seen}");
    Ok(())
}


#[test]
fn a_line_that_is_not_a_row_fails_and_writes_nothing() -> TestResult {
    let lines = [
        "{\"ioc_type\":\"domain\",\"value\":\"a.exa".to_owned(),
        "not json".to_owned(),
        String::new(),
        "{\"value\":\"a.example\"}".to_owned(),
        BAD_DATE_ROW.to_owned(),
        row("b.example", "green").replace("2026-11-03 00:00:00", "2026-11-03T00:00:00Z"),
    ];
    lines.into_iter().try_for_each(|bad| -> TestResult {
        let rig = rig(LONG_TIMEOUT_MS)?;
        let server = answer(
            rig.listener.try_clone()?,
            "200 OK",
            text_body(format!("{}\n{bad}\n", row("a.example", "green"))),
        );
        let mut out = Vec::new();
        let failed = read_iocs(&rig.config, NOW, &mut out);
        assert!(matches!(failed, Err(ReadError::MalformedReply)), "{failed:?}");
        assert!(out.is_empty());
        joined(server)?;
        Ok(())
    })
}


#[test]
fn a_server_error_is_classified_and_its_text_never_shown() -> TestResult {
    let rig = rig(LONG_TIMEOUT_MS)?;
    let server = answer(
        rig.listener.try_clone()?,
        "500 Internal Server Error",
        text_body("SECRET-SERVER-TEXT".to_owned()),
    );
    let mut out = Vec::new();
    let failed = read_iocs(&rig.config, NOW, &mut out).err().ok_or("no error")?;
    assert!(matches!(failed, ReadError::Refused(InsertClass::Unavailable)));
    assert!(!format!("{failed:?}{failed}").contains("SECRET"));
    assert!(out.is_empty());
    joined(server)?;
    Ok(())
}


#[test]
fn a_server_that_never_answers_hits_the_deadline() -> TestResult {
    let rig = rig(STALL_TIMEOUT_MS)?;
    let (release, held): (_, Receiver<()>) = channel();
    let listener = rig.listener.try_clone()?;
    let server = spawn(move || -> io::Result<String> {
        let mut stream = accept_guarded(&listener)?;
        let head = read_head(&mut stream)?;
        held.recv_timeout(READ_GUARD)
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "hang guard: the release signal never came"))?;
        Ok(head)
    });
    let mut out = Vec::new();
    let failed = read_iocs(&rig.config, NOW, &mut out);
    drop(TcpStream::connect(rig.listener.local_addr()?)?);
    release.send(())?;
    assert!(matches!(failed, Err(ReadError::Refused(InsertClass::Timeout))), "{failed:?}");
    assert!(out.is_empty());
    server.join().map_err(|_| "server thread panicked")??;
    Ok(())
}


/// A bound, never listening IPv6 socket: connections to it are refused and its port stays taken while it lives.
fn closed_socket() -> std::io::Result<(Socket, u16)> {
    let socket = Socket::new(Domain::IPV6, Type::STREAM, None)?;
    socket.bind(&SocketAddr::from((Ipv6Addr::LOCALHOST, 0)).into())?;
    let port = socket
        .local_addr()?
        .as_socket()
        .ok_or_else(|| std::io::Error::other("not an inet address"))?
        .port();
    Ok((socket, port))
}


#[test]
fn an_unreachable_server_is_refused_as_unavailable() -> TestResult {
    let mut rig = rig(LONG_TIMEOUT_MS)?;
    let (_free, port) = closed_socket()?;
    rig.config.url = format!("http://[::1]:{port}");
    let mut out = Vec::new();
    assert!(matches!(
        read_iocs(&rig.config, NOW, &mut out),
        Err(ReadError::Refused(InsertClass::Unavailable))
    ));
    Ok(())
}


#[test]
fn settings_and_secrets_are_refused_before_any_connection() -> TestResult {
    let mut rig = rig(LONG_TIMEOUT_MS)?;
    let mut out = Vec::new();
    rig.config.tenant = "a'b".to_owned();
    assert!(matches!(
        read_iocs(&rig.config, NOW, &mut out),
        Err(ReadError::Setup(LoadError::Settings(ClickhouseError::Tenant(_))))
    ));
    rig.config.tenant = "-x".to_owned();
    assert!(read_iocs(&rig.config, NOW, &mut out).is_err());
    rig.config.tenant = "tenant-a".to_owned();
    write_secret(&rig.config.password_file, NOT_UTF8)?;
    assert!(matches!(
        read_iocs(&rig.config, NOW, &mut out),
        Err(ReadError::Setup(LoadError::PasswordEncoding(_)))
    ));
    fs::remove_file(&rig.config.password_file)?;
    assert!(matches!(
        read_iocs(&rig.config, NOW, &mut out),
        Err(ReadError::Setup(LoadError::Password(_)))
    ));
    fs::write(
        rig.dir.path().join("junk.pem"),
        "-----BEGIN CERTIFICATE-----\nnot base64 !\n-----END CERTIFICATE-----\n",
    )?;
    write_secret(&rig.config.password_file, PASSWORD)?;
    rig.config.ca_file = Some(rig.dir.path().join("junk.pem"));
    assert!(matches!(
        read_iocs(&rig.config, NOW, &mut out),
        Err(ReadError::Setup(LoadError::Agent(_)))
    ));
    assert!(untouched(&rig.listener)?);
    assert!(out.is_empty());
    Ok(())
}


struct Broken;


impl Write for Broken {
    fn write(&mut self, _bytes: &[u8]) -> io::Result<usize> {
        Err(io::Error::other("closed"))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


#[test]
fn a_failing_output_is_an_error() -> TestResult {
    let rig = rig(LONG_TIMEOUT_MS)?;
    let server = answer(rig.listener.try_clone()?, "200 OK", text_body(format!("{}\n", row("a.example", "green"))));
    let failed = read_iocs(&rig.config, NOW, &mut Broken);
    assert!(matches!(failed, Err(ReadError::Output(_))));
    joined(server)?;
    Ok(())
}


#[test]
fn rows_parse_only_known_tlps_and_dates() -> TestResult {
    assert!(ioc_line(Ok(row("a.example", "amber"))).is_ok());
    assert!(ioc_line(Ok(row("a.example", "Amber"))).is_err());
    assert!(ioc_line(Ok(row("a.example", ""))).is_err());
    assert!(ioc_line(Err(EntryError::LineTooLong)).is_err());
    let mut deserializer = serde_json::Deserializer::from_str("\"2026-11-03 12:00:00\"");
    assert_eq!(clickhouse_time(&mut deserializer)?, NOW);
    let mut wrong = serde_json::Deserializer::from_str("\"2026-11-03T12:00:00Z\"");
    assert!(clickhouse_time(&mut wrong).is_err());
    Ok(())
}


#[test]
fn each_bad_row_is_counted_under_its_own_reason() -> TestResult {
    let reasons: Vec<BadReason> = [
        row("a.example", "weird"),
        BAD_TYPE_ROW.to_owned(),
        BAD_DATE_ROW.to_owned(),
        "not json".to_owned(),
    ]
    .into_iter()
    .map(|line| ioc_line(Ok(line)).err().map(|error| reason_of(&error)).ok_or("row accepted"))
    .collect::<Result<_, _>>()?;
    assert_eq!(
        reasons,
        vec![BadReason::UnknownTlp, BadReason::UnknownType, BadReason::BadTime, BadReason::BadJson]
    );
    let line_reason = ioc_line(Err(EntryError::LineTooLong)).err().map(|error| reason_of(&error));
    assert_eq!(line_reason, Some(BadReason::BadJson));
    let counted = reasons.into_iter().fold(BadRows::default(), count_bad);
    assert_eq!(
        counted,
        BadRows {
            unknown_tlp: 1,
            unknown_type: 1,
            bad_time: 1,
            bad_json: 1,
            too_broad: 0,
            not_canonical: 0
        }
    );
    assert_eq!(BadReason::UnknownTlp.to_string(), "unknown_tlp");
    assert_eq!(BadReason::UnknownType.to_string(), "unknown_type");
    assert_eq!(BadReason::BadTime.to_string(), "bad_time");
    assert_eq!(BadReason::BadJson.to_string(), "bad_json");
    Ok(())
}


#[test]
fn rows_stored_before_the_breadth_rule_are_skipped_and_counted() -> TestResult {
    let broad_network = row("0.0.0.0/0", "green").replace("\"domain\"", "\"cidr\"");
    let rows = [row("com", "green"), broad_network, row("example.com", "green")];
    let results: Vec<Result<String, _>> = rows.into_iter().map(|line| ioc_line(Ok(line))).collect();
    let reasons: Vec<Option<BadReason>> = results.iter().map(|result| result.as_ref().err().map(reason_of)).collect();
    assert_eq!(reasons, vec![Some(BadReason::TooBroad), Some(BadReason::TooBroad), None]);
    assert_eq!(BadReason::TooBroad.to_string(), "too_broad");
    let counted = [BadReason::TooBroad, BadReason::TooBroad].into_iter().fold(BadRows::default(), count_bad);
    assert_eq!(counted.too_broad, TWO);
    assert_eq!(total_bad(&counted), TWO);
    Ok(())
}


#[test]
fn rows_that_are_not_canonical_are_skipped_and_counted() -> TestResult {
    let typed = |ioc_type: &str, value: &str| row(value, "green").replace("\"domain\"", &format!("\"{ioc_type}\""));
    let rows = [
        typed("ipv4", "0.0.0.0/1"),
        typed("ipv6", "::ffff:0:0/97"),
        typed("cidr", "not a network"),
        typed("cidr", "10.0.0.1/8"),
        typed("domain", "Example.COM"),
        typed("ipv6", "10.1.2.3"),
        typed("cidr", "64:ff9b:1::/96"),
        typed("cidr", "10.0.0.0/8"),
    ];
    let reasons: Vec<Option<BadReason>> = rows
        .into_iter()
        .map(|line| ioc_line(Ok(line)).err().map(|error| reason_of(&error)))
        .collect();
    assert_eq!(
        reasons,
        vec![
            Some(BadReason::NotCanonical),
            Some(BadReason::NotCanonical),
            Some(BadReason::NotCanonical),
            Some(BadReason::NotCanonical),
            Some(BadReason::NotCanonical),
            Some(BadReason::NotCanonical),
            Some(BadReason::TooBroad),
            None
        ]
    );
    assert_eq!(BadReason::NotCanonical.to_string(), "not_canonical");
    let counted = [BadReason::NotCanonical, BadReason::NotCanonical]
        .into_iter()
        .fold(BadRows::default(), count_bad);
    assert_eq!(counted.not_canonical, TWO);
    assert_eq!(total_bad(&counted), TWO);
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


#[test]
fn a_result_cap_hit_by_the_read_stays_too_many_rows() -> TestResult {
    let rig = rig(LONG_TIMEOUT_MS)?;
    let head = "HTTP/1.1 500 Internal Server Error\r\nX-ClickHouse-Exception-Code: 396\r\nConnection: close\r\n\r\n".to_owned();
    let server = answer_with(rig.listener.try_clone()?, head, text_body("Code: 396 SECRET".to_owned()));
    let mut out = Vec::new();
    let failed = read_iocs(&rig.config, NOW, &mut out);
    assert!(matches!(failed, Err(ReadError::TooManyRows(MAX_READ_ROWS))), "{failed:?}");
    assert!(server.join().is_ok());
    Ok(())
}


#[test]
fn a_scan_cap_hit_by_the_read_is_a_named_error_and_writes_nothing() -> TestResult {
    let rig = rig(LONG_TIMEOUT_MS)?;
    let head = "HTTP/1.1 500 Internal Server Error\r\nX-ClickHouse-Exception-Code: 158\r\nConnection: close\r\n\r\n".to_owned();
    let server = answer_with(rig.listener.try_clone()?, head, text_body("Code: 158 SECRET".to_owned()));
    let mut out = Vec::new();
    let failed = read_iocs(&rig.config, NOW, &mut out);
    assert!(matches!(failed, Err(ReadError::ScanCapHit(MAX_SCAN_ROWS))), "{failed:?}");
    assert!(out.is_empty());
    assert!(server.join().is_ok());
    Ok(())
}
