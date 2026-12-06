#[path = "common/guard.rs"]
mod guard;
#[path = "common/types.rs"]
mod types;


use guard::accept_guarded;
use intel_feeds::api::{feed_label, ioc_page, ioc_page_statement, ioc_page_timed, ioc_params, page_view, time_text, tlp_name, type_of_hex, view_of};
use intel_feeds::api_model::{IocItem, IocKeyset, IocPage, IocRequest, IocSkips};
use intel_feeds::export_config::ExportReader;
use intel_feeds::export_page::hex_encode;
use intel_feeds::limits::{MAX_EXPORT_LIMIT, MAX_EXPORT_REPLY_BYTES, MAX_LINE_BYTES, MAX_READ_ROWS, MAX_URL_BYTES};
use intel_feeds::model::IocType;
use intel_feeds::read::ReadError;
use siem_ingest::error::InsertClass;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread::{spawn, JoinHandle};
use std::time::Duration;
use tempfile::{tempdir, TempDir};
use time::macros::datetime;
use time::OffsetDateTime;
use types::TestResult;


const NOW: OffsetDateTime = datetime!(2026-11-03 12:00:00 UTC);


const LONG_TIMEOUT_MS: u64 = 120_000;


const SPENT_MS: u64 = 200_000;


const ZERO: u8 = 0;


const CHUNK: usize = 65_536;


const MAX_HEAD_READS: usize = 1_000;


const HEADER_END: &str = "\r\n\r\n";


const PASSWORD: &str = "IOCPW-77aa";


const TWO: usize = 2;


const THREE: usize = 3;


const FOUR: usize = 4;


const CODE_SCAN: u32 = 158;


const CODE_RESULT: u32 = 396;


const CODE_SLOW: u32 = 159;


const BEFORE_EPOCH: OffsetDateTime = datetime!(1960-01-01 0:00 UTC);


const OVER_RED: u8 = 5;


const TWO_RANK: u8 = 2;


const CONFIDENCE: u8 = 70;


const HUGE_MARKER: usize = 200_000;


const BLOCKS_OVER_CAP: usize = (MAX_EXPORT_REPLY_BYTES as usize / CHUNK) + THREE;


const NOT_UTF8: [u8; 2] = [0xff, 0xfe];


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


struct Rig {
    dir: TempDir,
    reader: ExportReader,
    listener: TcpListener,
}


fn rig(timeout_ms: u64) -> Result<Rig, Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    write_secret(dir.path().join("password"), format!("{PASSWORD}\n"))?;
    let reader = ExportReader {
        url: format!("http://127.0.0.1:{port}"),
        user: "ioc_reader".to_owned(),
        password_file: dir.path().join("password"),
        ca_file: None,
        database: "ostyr".to_owned(),
        table: "iocs".to_owned(),
        timeout_ms,
    };
    Ok(Rig { dir, reader, listener })
}


#[cfg(unix)]
const SECRET_MODE: u32 = 0o600;


#[cfg(unix)]
fn write_secret(path: impl AsRef<std::path::Path>, content: impl AsRef<[u8]>) -> std::io::Result<()> {
    fs::write(path.as_ref(), content)?;
    fs::set_permissions(path.as_ref(), std::os::unix::fs::PermissionsExt::from_mode(SECRET_MODE))
}


#[cfg(not(unix))]
fn write_secret(path: impl AsRef<std::path::Path>, content: impl AsRef<[u8]>) -> std::io::Result<()> {
    fs::write(path.as_ref(), content)
}


fn request(limit: usize) -> IocRequest {
    IocRequest {
        limit,
        kind: None,
        after: None,
    }
}


fn row_of(label: &str, value: &[u8], utf8: u8, rank: u8, confidence: u8, winner: &str) -> String {
    format!(
        r#"{{"type_hex":"{}","value_hex":"{}","utf8":{utf8},"top_rank":{rank},"top_confidence":{confidence},"winner":"{winner}","seen_first":"2026-11-03 00:00:00","seen_last":"2026-11-03 01:00:00","expiry":"2026-12-03 00:00:00"}}"#,
        hex_encode(label.as_bytes()),
        hex_encode(value)
    )
}


fn domain_row(value: &str) -> String {
    row_of("domain", value.as_bytes(), 1, TWO_RANK, CONFIDENCE, "feed-a")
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


fn answer_with<Body>(listener: TcpListener, reply_head: String, body: Body) -> JoinHandle<io::Result<String>>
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
        body(&mut stream)?;
        Ok(head)
    })
}


fn answer(listener: TcpListener, rows: Vec<String>) -> JoinHandle<io::Result<String>> {
    let text = rows.iter().map(|line| format!("{line}\n")).collect::<String>();
    answer_with(listener, "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".to_owned(), move |stream| {
        stream.write_all(text.as_bytes())
    })
}


fn answer_code(listener: TcpListener, code: u32) -> JoinHandle<io::Result<String>> {
    answer_with(
        listener,
        format!("HTTP/1.1 500 Internal Server Error\r\nX-ClickHouse-Exception-Code: {code}\r\nConnection: close\r\n\r\n"),
        |stream| stream.write_all(b"Code: SECRET-SERVER-TEXT"),
    )
}


fn joined(handle: JoinHandle<io::Result<String>>) -> Result<String, Box<dyn std::error::Error>> {
    Ok(handle.join().map_err(|_| "server thread panicked")??)
}


fn untouched(listener: &TcpListener) -> Result<bool, Box<dyn std::error::Error>> {
    listener.set_nonblocking(true)?;
    Ok(listener.accept().is_err_and(|error| error.kind() == io::ErrorKind::WouldBlock))
}


fn page_with(rows: Vec<String>, wanted: &IocRequest) -> Result<Result<IocPage, ReadError>, Box<dyn std::error::Error>> {
    let rig = rig(LONG_TIMEOUT_MS)?;
    let server = answer(rig.listener.try_clone()?, rows);
    let result = ioc_page_timed(&rig.reader, "tenant-a", NOW, wanted, &|| Duration::ZERO);
    joined(server)?;
    drop(rig.dir);
    Ok(result)
}


fn item(value: &str, rank: u8) -> IocItem {
    IocItem {
        ioc_type: IocType::Domain,
        value: value.to_owned(),
        tlp_rank: rank,
        confidence: CONFIDENCE,
        feed: Some("feed-a".to_owned()),
        first_seen: NOW,
        last_seen: NOW,
        expires_at: NOW,
    }
}


#[test]
fn the_statement_binds_the_tenant_filters_live_checked_rows_and_pins_the_scan() -> TestResult {
    let statement = ioc_page_statement("ostyr", "iocs", None, false, TWO)?;
    assert!(statement.contains(".`iocs_v2` AS s FINAL WHERE s.`tenant` = {tenant:String} AND s.`ioc_type` IN ('ipv4', 'ipv6', 'cidr', 'domain', 'url', 'md5', 'sha1', 'sha256') AND s.`expires_at` > toDateTime({now:UInt32}) AND length(s.`value`) <= 2048 GROUP BY s.`ioc_type`, s.`value` HAVING max(s.`checked`) = 1) ORDER BY `row_type`, `row_value` LIMIT {limit:UInt64} SETTINGS "), "{statement}");
    assert!(statement.ends_with(" FORMAT JSONEachRow"));
    assert!(statement.contains(&format!("length(s.`value`) <= {MAX_URL_BYTES}")));
    assert!(statement.contains(&format!("max_rows_to_group_by = {}", MAX_READ_ROWS + 1)) && statement.contains("max_rows_to_read = "));
    assert!(statement.contains("max_result_rows = 3"), "{statement}");
    assert!(statement.contains("max(multiIf(s.`tlp` = 'clear', 0"));
    assert!(statement.contains("argMin(s.`feed`, tuple(4 - multiIf("));
    assert!(!statement.contains("after_type") && !statement.contains("{ceiling"));
    let keyset = ioc_page_statement("ostyr", "iocs", None, true, 1)?;
    assert!(
        keyset.contains(" AND (s.`ioc_type`, s.`value`) > ({after_type:String}, unhex({after_value:String})) GROUP BY"),
        "{keyset}"
    );
    let kind = ioc_page_statement("ostyr", "iocs", Some(IocType::Url), false, MAX_EXPORT_LIMIT)?;
    assert!(kind.contains("s.`ioc_type` IN ('url') AND"), "{kind}");
    assert!(kind.contains(&format!("max_result_rows = {}", MAX_EXPORT_LIMIT + 1)));
    assert!(ioc_page_statement("bad name", "iocs", None, false, 1).is_err());
    assert!(ioc_page_statement("ostyr", "9", None, false, 1).is_err());
    Ok(())
}


#[test]
fn the_values_travel_as_parameters_and_the_limit_counts_the_probe_row() -> TestResult {
    assert_eq!(
        ioc_params("tenant-a", NOW, &request(TWO)),
        vec![
            ("param_tenant", "tenant-a".to_owned()),
            ("param_now", NOW.unix_timestamp().to_string()),
            ("param_limit", THREE.to_string()),
        ]
    );
    let after = IocRequest {
        after: Some(IocKeyset {
            ioc_type: IocType::Url,
            value_hex: hex_encode(b"x"),
        }),
        ..request(1)
    };
    let params = ioc_params("tenant-a", NOW, &after);
    assert!(params.contains(&("param_after_type", "url".to_owned())) && params.contains(&("param_after_value", "78".to_owned())));
    let before_epoch = ioc_params("t", BEFORE_EPOCH, &request(1));
    assert!(before_epoch.contains(&("param_now", "0".to_owned())));
    Ok(())
}


#[test]
fn a_page_serves_the_rows_and_names_the_last_row_inside_the_page() -> TestResult {
    let rig = rig(LONG_TIMEOUT_MS)?;
    let rows = vec![domain_row("a.example"), domain_row("b.example"), domain_row("c.example")];
    let server = answer(rig.listener.try_clone()?, rows);
    let page = ioc_page_timed(&rig.reader, "tenant-a", NOW, &request(TWO), &|| Duration::ZERO)?;
    let head = joined(server)?;
    assert_eq!(
        page.items.iter().map(|found| found.value.as_str()).collect::<Vec<_>>(),
        vec!["a.example", "b.example"]
    );
    assert!(page.more);
    assert_eq!(page.next.as_ref().map(|keyset| keyset.value_hex.clone()), Some(hex_encode(b"b.example")));
    assert_eq!(page.skipped, IocSkips::default());
    let first = page.items.first().ok_or("no item")?;
    assert_eq!(
        (first.tlp_rank, first.confidence, first.ioc_type),
        (TWO_RANK, CONFIDENCE, IocType::Domain)
    );
    assert_eq!(first.feed.as_deref(), Some("feed-a"));
    let line = head.lines().next().ok_or("no head")?;
    assert!(
        line.starts_with("POST /?readonly=2&http_write_exception_in_output_format=0&query=SELECT"),
        "{line}"
    );
    assert!(line.contains("param_tenant=tenant-a") && line.contains("param_limit=3"), "{line}");
    assert!(!line.contains(PASSWORD));
    let view = page_view(&page)?;
    assert_eq!(view.items.len(), TWO);
    assert!(view.next_cursor.is_some());
    Ok(())
}


#[test]
fn a_short_or_exact_page_has_no_more_and_no_cursor_in_the_view() -> TestResult {
    let short = page_with(vec![domain_row("a.example")], &request(THREE))??;
    assert!(!short.more && short.next.is_some());
    assert!(page_view(&short)?.next_cursor.is_none());
    let exact = page_with(vec![domain_row("a.example"), domain_row("b.example")], &request(TWO))??;
    assert!(!exact.more && exact.items.len() == TWO);
    let empty = page_with(Vec::new(), &request(THREE))??;
    assert!(empty.items.is_empty() && empty.next.is_none() && !empty.more);
    assert!(page_view(&empty)?.next_cursor.is_none());
    Ok(())
}


#[test]
fn a_skipped_row_still_moves_the_cursor_and_is_counted_by_reason() -> TestResult {
    let rows = vec![
        row_of("domain", &NOT_UTF8, 0, TWO_RANK, CONFIDENCE, "feed-a"),
        domain_row("com"),
        domain_row("A.Example"),
        row_of("url", b"foo://h/a\tb", 1, TWO_RANK, CONFIDENCE, "feed-a"),
        domain_row("z.example"),
    ];
    let page = page_with(rows, &request(FOUR))??;
    assert_eq!(
        page.skipped,
        IocSkips {
            not_utf8: 1,
            too_broad: 1,
            not_canonical: TWO as u64,
            unnamed_feed: 0
        }
    );
    assert!(page.items.is_empty() && page.more);
    assert_eq!(page.next.map(|keyset| keyset.ioc_type), Some(IocType::Url));
    let flagged = row_of("domain", b"ok.example", 0, TWO_RANK, CONFIDENCE, "feed-a");
    assert_eq!(page_with(vec![flagged], &request(1))??.skipped.not_utf8, 1);
    let flag_set_but_bytes_bad = row_of("domain", &NOT_UTF8, 1, TWO_RANK, CONFIDENCE, "feed-a");
    assert_eq!(page_with(vec![flag_set_but_bytes_bad], &request(1))??.skipped.not_utf8, 1);
    Ok(())
}


#[test]
fn only_a_feed_name_is_served_and_any_other_text_is_withheld_and_counted() -> TestResult {
    assert_eq!(feed_label("feed-a.b:c_d"), Some("feed-a.b:c_d".to_owned()));
    assert_eq!(feed_label("legacy:old"), Some("legacy:old".to_owned()));
    [
        "",
        "legacy:",
        "bad name",
        "legacy:bad name",
        "a\u{1b}[31m",
        &"x".repeat(intel_feeds::limits::MAX_FEED_NAME_BYTES + 1),
    ]
    .iter()
    .for_each(|text| assert_eq!(feed_label(text), None, "{text:?}"));
    let rows = vec![
        row_of("domain", b"a.example", 1, TWO_RANK, CONFIDENCE, "bad name"),
        row_of("domain", b"b.example", 1, TWO_RANK, CONFIDENCE, "legacy:old"),
    ];
    let page = page_with(rows, &request(THREE))??;
    assert_eq!(page.skipped.unnamed_feed, 1);
    assert_eq!(
        page.items.iter().map(|found| found.feed.clone()).collect::<Vec<_>>(),
        vec![None, Some("legacy:old".to_owned())]
    );
    let view = page_view(&page)?;
    assert_eq!(view.items.first().map(|found| found.feed.clone()), Some(None));
    Ok(())
}


#[test]
fn the_tlp_is_the_rank_name_and_any_unknown_rank_is_red() -> TestResult {
    assert_eq!(
        (0..=FOUR as u8).map(tlp_name).collect::<Vec<_>>(),
        vec!["clear", "green", "amber", "amber_strict", "red"]
    );
    assert_eq!(tlp_name(u8::MAX), "red");
    let page = page_with(vec![row_of("domain", b"a.example", 1, FOUR as u8, CONFIDENCE, "f")], &request(1))??;
    assert_eq!(page_view(&page)?.items.first().map(|found| found.tlp.clone()), Some("red".to_owned()));
    Ok(())
}


#[test]
fn the_view_writes_rfc_3339_and_a_time_it_cannot_write_is_a_malformed_page() -> TestResult {
    let page = IocPage {
        items: vec![item("a.example", 1)],
        ..IocPage::default()
    };
    let view = page_view(&page)?;
    let shown = view.items.first().ok_or("no item")?;
    assert_eq!(
        (shown.ioc_type.as_str(), shown.tlp.as_str(), shown.first_seen.as_str()),
        ("domain", "green", "2026-11-03T12:00:00Z")
    );
    assert_eq!(time_text(NOW)?, "2026-11-03T12:00:00Z");
    let unwritable = IocItem {
        first_seen: NOW.to_offset(time::UtcOffset::from_hms(0, 0, 1)?),
        ..item("a.example", 1)
    };
    assert!(matches!(view_of(&unwritable), Err(ReadError::MalformedReply)));
    assert!(matches!(
        page_view(&IocPage {
            items: vec![unwritable],
            ..IocPage::default()
        }),
        Err(ReadError::MalformedReply)
    ));
    Ok(())
}


#[test]
fn a_row_the_request_would_have_refused_is_the_servers_abnormality() -> TestResult {
    let wanted = IocRequest {
        kind: Some(IocType::Domain),
        ..request(1)
    };
    let refused = [
        row_of("domain", b"a.example", 1, OVER_RED, CONFIDENCE, "f"),
        row_of("domain", b"a.example", 1, u8::MAX, CONFIDENCE, "f"),
        row_of("domain", b"a.example", 1, TWO_RANK, intel_feeds::limits::MAX_CONFIDENCE + 1, "f"),
        row_of("url", b"foo://h/a", 1, TWO_RANK, CONFIDENCE, "f"),
        row_of("mystery", b"a.example", 1, TWO_RANK, CONFIDENCE, "f"),
        domain_row("a.example").replace(&hex_encode(b"a.example"), "6"),
        domain_row("a.example").replace(&hex_encode(b"a.example"), "6a"),
    ];
    refused.into_iter().try_for_each(|row| -> TestResult {
        let result = page_with(vec![row], &wanted)?;
        assert!(matches!(result, Err(ReadError::MalformedReply)), "{result:?}");
        Ok(())
    })?;
    let any_kind = page_with(vec![row_of("url", b"foo://h/a", 1, TWO_RANK, CONFIDENCE, "f")], &request(1))??;
    assert_eq!(any_kind.items.len(), 1);
    assert_eq!(type_of_hex(&hex_encode(b"sha256")), Some(IocType::Sha256));
    assert_eq!(type_of_hex(&hex_encode(b"Domain")), None);
    assert_eq!(type_of_hex("6"), None);
    Ok(())
}


#[test]
fn a_line_that_is_not_a_row_never_puts_server_text_in_an_error() -> TestResult {
    let marker = "M".repeat(HUGE_MARKER);
    let bad_lines = [
        domain_row("a.example").replace("\"utf8\":1", &format!("\"utf8\":\"{marker}\"")),
        domain_row("a.example").replace("2026-11-03 00:00:00", "yesterday"),
        "not json".to_owned(),
        String::new(),
        format!("{{\"type_hex\":\"{marker}\"}}"),
        format!("{{\"type_hex\":\"{}\"}}", "x".repeat(MAX_LINE_BYTES)),
    ];
    bad_lines.into_iter().try_for_each(|line| -> TestResult {
        let result = page_with(vec![line], &request(1))?;
        let error = result.err().ok_or("no error")?;
        assert!(matches!(error, ReadError::MalformedReply), "{error:?}");
        let mut texts = vec![error.to_string(), format!("{error:?}")];
        std::iter::successors(std::error::Error::source(&error), |found| found.source()).for_each(|found| texts.push(format!("{found} {found:?}")));
        assert!(texts.iter().all(|text| !text.contains("MMMM")));
        Ok(())
    })
}


#[test]
fn an_exception_line_or_a_surplus_row_is_refused_by_name() -> TestResult {
    let result = page_with(
        vec![domain_row("a.example"), "{\"exception\":\"Code: 241. SECRET\"}".to_owned()],
        &request(THREE),
    )?;
    let error = result.err().ok_or("no error")?;
    assert!(matches!(error, ReadError::ExceptionInBody), "{error:?}");
    assert!(!format!("{error:?}{error}").contains("SECRET"));
    let rows = vec![domain_row("a.example"), domain_row("b.example"), domain_row("c.example")];
    let surplus = page_with(rows, &request(1))?;
    assert!(matches!(surplus, Err(ReadError::TooManyRows(1))), "{surplus:?}");
    Ok(())
}


#[test]
fn a_scan_cap_and_a_result_cap_are_named_errors_and_the_server_text_stays_out() -> TestResult {
    let codes: [(u32, bool); THREE] = [(CODE_SCAN, true), (CODE_RESULT, false), (CODE_SLOW, false)];
    codes.iter().try_for_each(|(code, scan)| -> TestResult {
        let rig = rig(LONG_TIMEOUT_MS)?;
        let server = answer_code(rig.listener.try_clone()?, *code);
        let result = ioc_page_timed(&rig.reader, "tenant-a", NOW, &request(TWO), &|| Duration::ZERO);
        joined(server)?;
        let error = result.err().ok_or("no error")?;
        assert_eq!(matches!(error, ReadError::ScanCapHit(_)), *scan, "{code}");
        assert_eq!(matches!(error, ReadError::TooManyRows(_)), *code == CODE_RESULT, "{code}");
        assert!(!format!("{error:?}{error}").contains("SECRET"));
        Ok(())
    })
}


#[test]
fn a_server_failure_is_classified() -> TestResult {
    let rig = rig(LONG_TIMEOUT_MS)?;
    let server = answer_with(
        rig.listener.try_clone()?,
        "HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n\r\n".to_owned(),
        |stream| stream.write_all(b"SECRET"),
    );
    let result = ioc_page_timed(&rig.reader, "tenant-a", NOW, &request(1), &|| Duration::ZERO);
    joined(server)?;
    assert!(matches!(result, Err(ReadError::Refused(InsertClass::Unavailable))), "{result:?}");
    Ok(())
}


#[test]
fn a_reply_over_the_byte_cap_fails_bounded() -> TestResult {
    let rig = rig(LONG_TIMEOUT_MS)?;
    let server = answer_with(
        rig.listener.try_clone()?,
        "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".to_owned(),
        |stream| {
            let block = vec![b'x'; CHUNK];
            (0..BLOCKS_OVER_CAP).try_for_each(|_| stream.write_all(&block)).or(Ok(()))
        },
    );
    let result = ioc_page_timed(&rig.reader, "tenant-a", NOW, &request(1), &|| Duration::ZERO);
    server.join().map_err(|_| "server thread panicked")??;
    assert!(matches!(result, Err(ReadError::TooManyBytes(MAX_EXPORT_REPLY_BYTES))), "{result:?}");
    Ok(())
}


#[test]
fn a_cut_chunked_reply_is_a_body_error_with_a_kind_only() -> TestResult {
    let rig = rig(LONG_TIMEOUT_MS)?;
    let server = answer_with(
        rig.listener.try_clone()?,
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_owned(),
        |stream| stream.write_all(b"4\r\nlimi\r\n"),
    );
    let result = ioc_page_timed(&rig.reader, "tenant-a", NOW, &request(1), &|| Duration::ZERO);
    joined(server)?;
    let error = result.err().ok_or("no error")?;
    let kept = match error {
        ReadError::Body(kept) => Ok(kept),
        other => Err(format!("{other:?}")),
    }?;
    assert!(kept.get_ref().is_none() && std::error::Error::source(&kept).is_none(), "{kept:?}");
    Ok(())
}


#[test]
fn a_changed_profile_refuses_before_the_read() -> TestResult {
    let rig = rig(LONG_TIMEOUT_MS)?;
    let listener = rig.listener.try_clone()?;
    let server = spawn(move || -> io::Result<String> {
        let mut stream = accept_guarded(&listener)?;
        let head = read_head(&mut stream)?;
        stream.write_all(format!("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{}\nmax_block_size\n", PIN_NAMES.join("\n")).as_bytes())?;
        Ok(head)
    });
    let result = ioc_page_timed(&rig.reader, "tenant-a", NOW, &request(1), &|| Duration::ZERO);
    joined(server)?;
    assert!(matches!(result, Err(ReadError::ReaderProfileChanged(1))), "{result:?}");
    assert!(untouched(&rig.listener)?);
    Ok(())
}


#[test]
fn a_dropped_connection_after_the_profile_check_is_a_classified_transport_failure() -> TestResult {
    let rig = rig(LONG_TIMEOUT_MS)?;
    let listener = rig.listener.try_clone()?;
    let server = spawn(move || -> io::Result<String> {
        let mut check = accept_guarded(&listener)?;
        read_head(&mut check)?;
        check.write_all(format!("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{}\n", PIN_NAMES.join("\n")).as_bytes())?;
        drop(check);
        let mut stream = accept_guarded(&listener)?;
        read_head(&mut stream)?;
        Ok(String::new())
    });
    let result = ioc_page_timed(&rig.reader, "tenant-a", NOW, &request(1), &|| Duration::ZERO);
    joined(server)?;
    assert!(matches!(result, Err(ReadError::Refused(_))), "{result:?}");
    Ok(())
}


#[test]
fn a_bad_statement_a_bad_password_a_bad_ca_and_a_spent_deadline_send_nothing() -> TestResult {
    let rig = rig(LONG_TIMEOUT_MS)?;
    let bad = ExportReader {
        database: "bad name".to_owned(),
        ..rig.reader.clone()
    };
    assert!(matches!(
        ioc_page_timed(&bad, "tenant-a", NOW, &request(1), &|| Duration::ZERO),
        Err(ReadError::Statement(_))
    ));
    let spent = ioc_page_timed(&rig.reader, "tenant-a", NOW, &request(1), &|| Duration::from_millis(SPENT_MS));
    assert!(matches!(spent, Err(ReadError::Refused(InsertClass::Timeout))), "{spent:?}");
    let missing = ExportReader {
        password_file: rig.dir.path().join("absent"),
        ..rig.reader.clone()
    };
    assert!(matches!(
        ioc_page_timed(&missing, "tenant-a", NOW, &request(1), &|| Duration::ZERO),
        Err(ReadError::Setup(_))
    ));
    write_secret(rig.dir.path().join("binary"), NOT_UTF8)?;
    let binary = ExportReader {
        password_file: rig.dir.path().join("binary"),
        ..rig.reader.clone()
    };
    assert!(matches!(
        ioc_page_timed(&binary, "tenant-a", NOW, &request(1), &|| Duration::ZERO),
        Err(ReadError::Setup(_))
    ));
    let with_ca = ExportReader {
        ca_file: Some(rig.dir.path().join("no-ca.pem")),
        ..rig.reader.clone()
    };
    assert!(matches!(
        ioc_page_timed(&with_ca, "tenant-a", NOW, &request(1), &|| Duration::ZERO),
        Err(ReadError::Setup(_))
    ));
    assert!(untouched(&rig.listener)?);
    Ok(())
}


#[test]
fn the_deadline_is_checked_again_before_the_statement() -> TestResult {
    let rig = rig(LONG_TIMEOUT_MS)?;
    let listener = rig.listener.try_clone()?;
    let server = spawn(move || -> io::Result<()> {
        let mut check = accept_guarded(&listener)?;
        read_head(&mut check)?;
        check.write_all(format!("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{}\n", PIN_NAMES.join("\n")).as_bytes())
    });
    let calls = AtomicUsize::new(0);
    let result = ioc_page_timed(&rig.reader, "tenant-a", NOW, &request(1), &|| {
        if calls.fetch_add(1, Ordering::SeqCst) == 0 {
            Duration::ZERO
        } else {
            Duration::from_millis(SPENT_MS)
        }
    });
    server.join().map_err(|_| "server thread panicked")??;
    assert!(matches!(result, Err(ReadError::Refused(InsertClass::Timeout))), "{result:?}");
    Ok(())
}


#[test]
fn the_wall_clock_wrapper_reads_a_page() -> TestResult {
    let rig = rig(LONG_TIMEOUT_MS)?;
    let server = answer(rig.listener.try_clone()?, vec![domain_row("a.example")]);
    let page = ioc_page(&rig.reader, "tenant-a", NOW, &request(1))?;
    joined(server)?;
    assert_eq!(page.items.len(), 1);
    Ok(())
}


const SHORT_TIMEOUT_MS: u64 = 300;


#[test]
fn a_hanging_clickhouse_ends_at_the_deadline_with_a_fixed_class() -> TestResult {
    let rig = rig(SHORT_TIMEOUT_MS)?;
    let listener = rig.listener.try_clone()?;
    let (release, held) = std::sync::mpsc::channel::<()>();
    let server = spawn(move || -> io::Result<()> {
        let mut stream = accept_guarded(&listener)?;
        read_head(&mut stream)?;
        held.recv_timeout(guard::READ_GUARD)
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "hang guard: the release signal never came"))
    });
    let result = ioc_page_timed(&rig.reader, "tenant-a", NOW, &request(1), &|| Duration::ZERO);
    release.send(())?;
    server.join().map_err(|_| "server thread panicked")??;
    assert!(matches!(result, Err(ReadError::Refused(InsertClass::Timeout))), "{result:?}");
    Ok(())
}
