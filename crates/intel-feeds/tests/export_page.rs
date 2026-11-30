#[path = "common/guard.rs"]
mod guard;
#[path = "common/types.rs"]
mod types;


use guard::accept_guarded;
use intel_feeds::export_config::{ExportConfigError, ExportReader, ServedPolicy};
use intel_feeds::export_page::{
    decode_cursor, encode_cursor, export_page, export_page_statement, export_page_timed, export_params, hex_decode, hex_encode, page_limit,
    rank_expression, rank_tlp, tlp_rank, tlp_rank_of, Cursor, CursorError, ExportError, ExportSkips, PageRequest, ALL_TYPES, RANKED, RED_RANK,
};
use intel_feeds::limits::{MAX_EXPORT_LIMIT, MAX_EXPORT_NEXT_BYTES, MAX_EXPORT_REPLY_BYTES, MAX_READ_ROWS};
use intel_feeds::model::{IocType, Tlp};
use intel_feeds::read::ReadError;
use siem_ingest::error::InsertClass;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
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


const PASSWORD: &str = "EXPORTPW-5a1c";


const TWO: usize = 2;


const TWO_ROWS: u64 = 2;


const CODE_KINDS: usize = 4;


const CODE_SCAN: u32 = 158;


const CODE_RESULT: u32 = 396;


const CODE_SLOW: u32 = 159;


const CODE_ARGUMENTS: u32 = 36;


const BEFORE_EPOCH: OffsetDateTime = datetime!(1960-01-01 0:00 UTC);


const EXPIRY: OffsetDateTime = datetime!(2026-12-03 0:00 UTC);


const LAST_SEEN: OffsetDateTime = datetime!(2026-11-03 1:00 UTC);


const THREE: usize = 3;


const FOUR: u8 = 4;


const FOUR_ROWS: usize = 4;


const THREE_RANK: u8 = 3;


const TWO_RANK: u8 = 2;


const CONFIDENCE: u8 = 70;


const MIN_CONFIDENCE: u8 = 80;


const DATE_ADDED: u32 = 1_700_000_000;


const LATER: u32 = 1_700_000_100;


const HUGE_MARKER: usize = 200_000;


const OVERSIZE_TOKEN: usize = MAX_EXPORT_NEXT_BYTES + 1;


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
        user: "export_reader".to_owned(),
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


fn request(limit: usize) -> PageRequest {
    PageRequest {
        limit,
        added_after: None,
        after: None,
    }
}


fn row_of(label: &str, value: &[u8], utf8: u8, rank: u8, confidence: u8, date_added: u32) -> String {
    format!(
        r#"{{"type_hex":"{}","value_hex":"{}","utf8":{utf8},"tlp_rank":{rank},"top_confidence":{confidence},"seen_first":"2026-11-03 00:00:00","seen_last":"2026-11-03 01:00:00","expiry":"2026-12-03 00:00:00","date_added":{date_added}}}"#,
        hex_encode(label.as_bytes()),
        hex_encode(value)
    )
}


fn domain_row(value: &str) -> String {
    row_of("domain", value.as_bytes(), 1, TWO_RANK, CONFIDENCE, DATE_ADDED)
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


fn token_of(date_added: u32, type_hex: &str, value_hex: &str) -> String {
    encode_cursor(&Cursor {
        date_added,
        type_hex: type_hex.to_owned(),
        value_hex: value_hex.to_owned(),
    })
}


fn raw_token(text: &str) -> String {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    URL_SAFE_NO_PAD.encode(text)
}


fn page_with(
    rows: Vec<String>,
    policy: &ServedPolicy,
    limit: usize,
) -> Result<Result<intel_feeds::export_page::Page, ExportError>, Box<dyn std::error::Error>> {
    let rig = rig(LONG_TIMEOUT_MS)?;
    let server = answer(rig.listener.try_clone()?, rows);
    let result = export_page_timed(&rig.reader, "tenant-a", NOW, policy, &request(limit), &|| Duration::ZERO);
    joined(server)?;
    drop(rig.dir);
    Ok(result)
}


#[test]
fn the_rank_is_one_function_and_every_other_label_is_red() -> TestResult {
    assert_eq!(
        RANKED.iter().map(|(_, name)| tlp_rank(name)).collect::<Vec<u8>>(),
        vec![0, 1, TWO_RANK, THREE_RANK]
    );
    ["red", "RED", "Amber", " amber", "amber ", "amber\n", "", "weird", "amber_strict2"]
        .iter()
        .for_each(|label| assert_eq!(tlp_rank(label), RED_RANK, "{label:?}"));
    assert_eq!(RED_RANK, FOUR);
    RANKED.iter().for_each(|(tlp, name)| {
        assert_eq!(tlp_rank_of(*tlp), tlp_rank(name));
        assert_eq!(rank_tlp(tlp_rank(name)), *tlp);
        assert_eq!(serde_json::to_string(tlp).ok(), Some(format!("\"{name}\"")));
    });
    assert_eq!(tlp_rank_of(Tlp::Red), RED_RANK);
    assert_eq!(rank_tlp(RED_RANK), Tlp::Red);
    assert_eq!(rank_tlp(u8::MAX), Tlp::Red);
    assert_eq!(
        rank_expression(),
        "multiIf(s.`tlp` = 'clear', 0, s.`tlp` = 'green', 1, s.`tlp` = 'amber', 2, s.`tlp` = 'amber_strict', 3, 4)"
    );
    Ok(())
}


#[test]
fn hex_is_uppercase_and_even_only() -> TestResult {
    assert_eq!(hex_encode(b"a/\xff"), "612FFF");
    assert_eq!(hex_decode("612FFF"), Some(b"a/\xff".to_vec()));
    assert_eq!(hex_decode(""), Some(Vec::new()));
    ["61 ", "6", "612", "6a", "zz", "61\0\0", "+1", "\u{e9}"]
        .iter()
        .for_each(|text| assert_eq!(hex_decode(text), None, "{text:?}"));
    Ok(())
}


#[test]
fn a_cursor_round_trips_and_every_refusal_is_a_fixed_variant() -> TestResult {
    let type_hex = hex_encode(b"domain");
    let value_hex = hex_encode(b"a\tb.example");
    let cursor = Cursor {
        date_added: DATE_ADDED,
        type_hex: type_hex.clone(),
        value_hex: value_hex.clone(),
    };
    assert_eq!(decode_cursor(&encode_cursor(&cursor))?, cursor);
    assert_eq!(decode_cursor(&token_of(0, &type_hex, ""))?.value_hex, "");
    let refused = |token: String| decode_cursor(&token).err();
    assert!(matches!(refused("A".repeat(OVERSIZE_TOKEN)), Some(CursorError::TooLong)));
    assert!(matches!(refused("a b".to_owned()), Some(CursorError::Charset)));
    assert!(matches!(refused("ab=".to_owned()), Some(CursorError::Charset)));
    assert!(matches!(refused("a+b/".to_owned()), Some(CursorError::Charset)));
    assert!(matches!(refused("A".to_owned()), Some(CursorError::Base64)));
    assert!(matches!(refused("AB".to_owned()), Some(CursorError::Base64)));
    assert!(matches!(refused(String::new()), Some(CursorError::Shape)));
    assert!(matches!(refused(raw_token("1:2")), Some(CursorError::Shape)));
    assert!(matches!(refused(raw_token("1:2:3:4")), Some(CursorError::Shape)));
    assert!(matches!(refused(URL_SAFE_BYTES.to_owned()), Some(CursorError::Shape)));
    assert!(matches!(
        refused(raw_token(&format!(":{type_hex}:{value_hex}"))),
        Some(CursorError::Epoch)
    ));
    assert!(matches!(
        refused(raw_token(&format!("+1:{type_hex}:{value_hex}"))),
        Some(CursorError::Epoch)
    ));
    assert!(matches!(
        refused(raw_token(&format!("00000000001:{type_hex}:{value_hex}"))),
        Some(CursorError::Epoch)
    ));
    assert!(matches!(
        refused(raw_token(&format!("4294967296:{type_hex}:{value_hex}"))),
        Some(CursorError::Epoch)
    ));
    assert!(matches!(refused(raw_token(&format!("1:{type_hex}:61Z"))), Some(CursorError::Hex)));
    assert!(matches!(refused(raw_token(&format!("1:{type_hex}:6"))), Some(CursorError::Hex)));
    assert!(matches!(refused(raw_token(&format!("1:{type_hex}:6a"))), Some(CursorError::Hex)));
    assert!(matches!(refused(raw_token(&format!("1:{type_hex}:\0\0"))), Some(CursorError::Hex)));
    assert!(matches!(refused(raw_token(&format!("1:6:{value_hex}"))), Some(CursorError::Hex)));
    assert!(matches!(
        refused(raw_token(&format!("1:{}:{value_hex}", hex_encode(b"foo")))),
        Some(CursorError::UnknownType)
    ));
    assert!(matches!(
        refused(raw_token(&format!("1:{}:{value_hex}", hex_encode(b"Domain")))),
        Some(CursorError::UnknownType)
    ));
    ALL_TYPES.iter().try_for_each(|known| -> TestResult {
        let label = intel_feeds::export::type_label(*known);
        decode_cursor(&token_of(1, &hex_encode(label.as_bytes()), "00"))?;
        Ok(())
    })?;
    let longest = token_of(u32::MAX, &type_hex, &hex_encode(&vec![b'a'; intel_feeds::limits::MAX_URL_BYTES]));
    assert!(longest.len() <= MAX_EXPORT_NEXT_BYTES);
    decode_cursor(&longest)?;
    Ok(())
}


const URL_SAFE_BYTES: &str = "_-8";


#[test]
fn the_statement_ranks_every_stored_row_before_the_outer_filters_and_binds_every_value() -> TestResult {
    let statement = export_page_statement("ostyr", "iocs", None, false, false)?;
    let (inner, outer) = statement
        .split_once(" GROUP BY s.`ioc_type`, s.`value`) WHERE ")
        .ok_or("no outer WHERE")?;
    let (select, source) = inner.split_once(" FROM `ostyr`").ok_or("no FROM")?;
    assert!(
        select.contains(&format!(
            "max(max({})) OVER (PARTITION BY s.`ioc_type` IN ('ipv4', 'ipv6', 'cidr'), if(",
            rank_expression()
        )),
        "{select}"
    );
    assert!(
        select.contains("replaceRegexpOne(s.`value`, '^([0-9.]+)/32$|^([0-9a-f:]+)/128$', '\\\\1\\\\2')"),
        "{select}"
    );
    assert!(select.contains("hex(s.`ioc_type`) AS `type_hex`") && select.contains("hex(s.`value`) AS `value_hex`"));
    assert!(select.contains("isValidUTF8(s.`value`) AS `utf8`") && select.contains("max(s.`version`) AS `date_added`"));
    assert!(select.contains("countIf(s.`checked` = 1 AND s.`expires_at` > toDateTime({now:UInt32})) AS `live_checked`"));
    assert_eq!(source, ".`iocs_v2` AS s FINAL WHERE s.`tenant` = {tenant:String}");
    let (conditions, tail) = outer.split_once(" ORDER BY ").ok_or("no ORDER BY")?;
    assert!(conditions.starts_with("`tlp_rank` <= {ceiling:UInt8} AND `live_checked` > 0 AND `top_confidence` >= {min_confidence:UInt8} AND "));
    assert!(
        conditions.ends_with("`row_type` IN ('ipv4', 'ipv6', 'cidr', 'domain', 'url', 'md5', 'sha1', 'sha256')"),
        "{conditions}"
    );
    assert!(!conditions.contains("added_after") && !conditions.contains("after_epoch"));
    assert!(
        tail.starts_with("`date_added`, `row_type`, `row_value` LIMIT {limit:UInt64} SETTINGS "),
        "{tail}"
    );
    assert!(tail.ends_with(" FORMAT JSONEachRow"));
    assert!(tail.contains(&format!("max_rows_to_group_by = {}", MAX_READ_ROWS + 1)) && tail.contains("max_rows_to_read = "));
    assert!(tail.contains(&format!("max_result_rows = {}", MAX_EXPORT_LIMIT + 1)));
    [
        "limit = 0",
        "offset = 0",
        "filter = ''",
        "additional_table_filters = {}",
        "sort_overflow_mode = 'throw'",
        "date_time_output_format = 'simple'",
    ]
    .iter()
    .for_each(|pin| assert!(tail.contains(pin), "{pin}"));
    let after = export_page_statement("ostyr", "iocs", None, true, false)?;
    assert!(after.contains(" AND `date_added` > {added_after:UInt32} ORDER BY"));
    assert!(!after.contains("after_epoch"));
    let keyset = export_page_statement("ostyr", "iocs", None, false, true)?;
    assert!(keyset.contains(
        " AND (`date_added`, `row_type`, `row_value`) > ({after_epoch:UInt32}, unhex({after_type:String}), unhex({after_value:String})) ORDER BY"
    ));
    assert!(!keyset.contains("{added_after"));
    let both = export_page_statement("ostyr", "iocs", None, true, true)?;
    assert!(both.contains("{added_after:UInt32}") && both.contains("{after_epoch:UInt32}"));
    Ok(())
}


#[test]
fn the_type_list_is_the_policy_list_or_every_type_and_never_empty() -> TestResult {
    let listed = export_page_statement("ostyr", "iocs", Some(&[IocType::Url, IocType::Md5]), false, false)?;
    assert!(listed.contains("`row_type` IN ('url', 'md5') ORDER BY"), "{listed}");
    let every = export_page_statement("ostyr", "iocs", None, false, false)?;
    assert!(
        every.contains("`row_type` IN ('ipv4', 'ipv6', 'cidr', 'domain', 'url', 'md5', 'sha1', 'sha256') ORDER BY"),
        "{every}"
    );
    assert!(export_page_statement("ostyr", "iocs", Some(&[]), false, false).is_err());
    assert!(export_page_statement("bad name", "iocs", None, false, false).is_err());
    assert!(export_page_statement("ostyr", "9", None, false, false).is_err());
    Ok(())
}


#[test]
fn the_values_travel_as_parameters_and_the_limit_counts_the_probe_row() -> TestResult {
    let policy = ServedPolicy {
        max_tlp: Tlp::Green,
        min_confidence: MIN_CONFIDENCE,
        types: None,
    };
    let plain = export_params("tenant-a", NOW, &policy, &request(TWO));
    assert_eq!(
        plain,
        vec![
            ("param_tenant", "tenant-a".to_owned()),
            ("param_now", NOW.unix_timestamp().to_string()),
            ("param_ceiling", "1".to_owned()),
            ("param_min_confidence", MIN_CONFIDENCE.to_string()),
            ("param_limit", THREE.to_string()),
        ]
    );
    let full = PageRequest {
        limit: MAX_EXPORT_LIMIT + THREE,
        added_after: Some(NOW),
        after: Some(Cursor {
            date_added: DATE_ADDED,
            type_hex: hex_encode(b"url"),
            value_hex: hex_encode(b"x"),
        }),
    };
    let params = export_params("tenant-a", NOW, &policy, &full);
    assert!(params.contains(&("param_limit", (MAX_EXPORT_LIMIT + 1).to_string())));
    assert!(params.contains(&("param_added_after", NOW.unix_timestamp().to_string())));
    assert!(params.contains(&("param_after_epoch", DATE_ADDED.to_string())));
    assert!(params.contains(&("param_after_type", "75726C".to_owned())));
    assert!(params.contains(&("param_after_value", "78".to_owned())));
    assert_eq!(page_limit(&request(0)), 1);
    assert_eq!(page_limit(&request(MAX_EXPORT_LIMIT + 1)), MAX_EXPORT_LIMIT);
    assert_eq!(page_limit(&request(TWO)), TWO);
    let before_epoch = PageRequest {
        added_after: Some(BEFORE_EPOCH),
        ..request(1)
    };
    assert!(export_params("t", NOW, &policy, &before_epoch).contains(&("param_added_after", "0".to_owned())));
    Ok(())
}


#[test]
fn a_page_serves_the_rows_and_names_the_last_row_inside_the_page() -> TestResult {
    let rig = rig(LONG_TIMEOUT_MS)?;
    let rows = vec![domain_row("a.example"), domain_row("b.example"), domain_row("c.example")];
    let server = answer(rig.listener.try_clone()?, rows);
    let policy = ServedPolicy::default();
    let page = export_page_timed(&rig.reader, "tenant-a", NOW, &policy, &request(TWO), &|| Duration::ZERO)?;
    let head = joined(server)?;
    assert_eq!(
        page.items.iter().map(|item| item.ioc.value.as_str()).collect::<Vec<_>>(),
        vec!["a.example", "b.example"]
    );
    assert!(page.more);
    assert_eq!(page.next.as_ref().map(|cursor| cursor.value_hex.clone()), Some(hex_encode(b"b.example")));
    assert_eq!(page.skipped, ExportSkips::default());
    let first = page.items.first().ok_or("no item")?;
    assert_eq!(first.ioc.tlp, Tlp::Amber);
    assert_eq!(first.ioc.confidence, CONFIDENCE);
    assert_eq!(first.date_added, DATE_ADDED);
    assert_eq!(first.ioc.ioc_type, IocType::Domain);
    assert_eq!(first.ioc.expires_at, Some(EXPIRY));
    assert_eq!(first.ioc.last_seen, LAST_SEEN);
    let line = head.lines().next().ok_or("no head")?;
    assert!(
        line.starts_with("POST /?readonly=2&http_write_exception_in_output_format=0&query=SELECT"),
        "{line}"
    );
    assert!(
        line.contains("param_tenant=tenant-a") && line.contains("param_ceiling=2") && line.contains("param_limit=3"),
        "{line}"
    );
    assert!(!line.contains(PASSWORD));
    assert!(head.to_lowercase().contains(&format!("x-clickhouse-key: {}", PASSWORD.to_lowercase())));
    Ok(())
}


#[test]
fn a_short_page_has_no_more_and_an_empty_page_has_no_cursor() -> TestResult {
    let policy = ServedPolicy::default();
    let short = page_with(vec![domain_row("a.example")], &policy, THREE)??;
    assert!(!short.more);
    assert_eq!(short.next.map(|cursor| cursor.date_added), Some(DATE_ADDED));
    let exact = page_with(vec![domain_row("a.example"), domain_row("b.example")], &policy, TWO)??;
    assert!(!exact.more);
    assert_eq!(exact.items.len(), TWO);
    let empty = page_with(Vec::new(), &policy, THREE)??;
    assert!(empty.items.is_empty() && empty.next.is_none() && !empty.more);
    Ok(())
}


#[test]
fn a_skipped_row_still_moves_the_cursor_and_is_counted_by_reason() -> TestResult {
    let policy = ServedPolicy::default();
    let rows = vec![
        row_of("domain", &NOT_UTF8, 0, TWO_RANK, CONFIDENCE, DATE_ADDED),
        domain_row("com"),
        domain_row("A.Example"),
        row_of("url", b"foo://h/a\tb", 1, TWO_RANK, CONFIDENCE, DATE_ADDED),
        domain_row("z.example"),
    ];
    let page = page_with(rows, &policy, FOUR_ROWS)??;
    assert_eq!(
        page.skipped,
        ExportSkips {
            not_utf8: 1,
            too_broad: 1,
            not_canonical: TWO_ROWS
        }
    );
    assert!(page.items.is_empty());
    assert!(page.more);
    assert_eq!(page.next.map(|cursor| cursor.type_hex), Some(hex_encode(b"url")));
    let flagged = row_of("domain", b"ok.example", 0, TWO_RANK, CONFIDENCE, DATE_ADDED);
    let skipped = page_with(vec![flagged], &policy, 1)??;
    assert_eq!(skipped.skipped.not_utf8, 1);
    assert!(skipped.items.is_empty());
    let raw_cursor = page_with(vec![row_of("domain", &NOT_UTF8, 0, TWO_RANK, CONFIDENCE, DATE_ADDED)], &policy, 1)??;
    assert_eq!(raw_cursor.next.map(|cursor| cursor.value_hex), Some(hex_encode(&NOT_UTF8)));
    let bytes_not_utf8_but_flag_set = row_of("domain", &NOT_UTF8, 1, TWO_RANK, CONFIDENCE, DATE_ADDED);
    assert_eq!(page_with(vec![bytes_not_utf8_but_flag_set], &policy, 1)??.skipped.not_utf8, 1);
    Ok(())
}


#[test]
fn a_row_the_policy_would_have_refused_is_the_servers_abnormality() -> TestResult {
    let policy = ServedPolicy {
        max_tlp: Tlp::Amber,
        min_confidence: CONFIDENCE,
        types: Some(vec![IocType::Domain]),
    };
    let refused = [
        row_of("domain", b"a.example", 1, THREE_RANK, CONFIDENCE, DATE_ADDED),
        row_of("domain", b"a.example", 1, RED_RANK, CONFIDENCE, DATE_ADDED),
        row_of("domain", b"a.example", 1, u8::MAX, CONFIDENCE, DATE_ADDED),
        row_of("domain", b"a.example", 1, TWO_RANK, CONFIDENCE - 1, DATE_ADDED),
        row_of("url", b"foo://h/a", 1, TWO_RANK, CONFIDENCE, DATE_ADDED),
        row_of("mystery", b"a.example", 1, TWO_RANK, CONFIDENCE, DATE_ADDED),
        domain_row("a.example").replace(&hex_encode(b"a.example"), "6"),
        domain_row("a.example").replace(&hex_encode(b"a.example"), "6a"),
    ];
    refused.into_iter().try_for_each(|row| -> TestResult {
        let result = page_with(vec![row], &policy, 1)?;
        assert!(matches!(result, Err(ExportError::Read(ReadError::MalformedReply))), "{result:?}");
        Ok(())
    })?;
    let green = row_of("domain", b"a.example", 1, 1, CONFIDENCE, LATER);
    let kept = page_with(vec![green], &policy, 1)??;
    assert_eq!(kept.items.first().map(|item| item.ioc.tlp), Some(Tlp::Green));
    Ok(())
}


#[test]
fn a_line_that_is_not_a_row_never_puts_server_text_in_an_error() -> TestResult {
    let policy = ServedPolicy::default();
    let marker = "M".repeat(HUGE_MARKER);
    let bad_lines = [
        domain_row("a.example").replace("\"utf8\":1", &format!("\"utf8\":\"{marker}\"")),
        domain_row("a.example").replace("2026-11-03 00:00:00", "yesterday"),
        "not json".to_owned(),
        String::new(),
        format!("{{\"type_hex\":\"{marker}\"}}"),
        format!("{{\"type_hex\":\"{}\"}}", "x".repeat(intel_feeds::limits::MAX_LINE_BYTES)),
    ];
    bad_lines.into_iter().try_for_each(|line| -> TestResult {
        let result = page_with(vec![line], &policy, 1)?;
        let error = result.err().ok_or("no error")?;
        assert!(matches!(error, ExportError::Read(ReadError::MalformedReply)), "{error:?}");
        let mut texts = vec![error.to_string(), format!("{error:?}")];
        std::iter::successors(std::error::Error::source(&error), |found| found.source()).for_each(|found| texts.push(format!("{found} {found:?}")));
        assert!(texts.iter().all(|text| !text.contains("MMMM")));
        Ok(())
    })
}


#[test]
fn an_exception_line_in_a_200_is_refused_by_name() -> TestResult {
    let policy = ServedPolicy::default();
    let result = page_with(
        vec![domain_row("a.example"), "{\"exception\":\"Code: 241. SECRET\"}".to_owned()],
        &policy,
        THREE,
    )?;
    let error = result.err().ok_or("no error")?;
    assert!(matches!(error, ExportError::Read(ReadError::ExceptionInBody)), "{error:?}");
    assert!(!format!("{error:?}{error}").contains("SECRET"));
    Ok(())
}


#[test]
fn more_than_the_probe_row_is_too_many_rows() -> TestResult {
    let policy = ServedPolicy::default();
    let rows = vec![domain_row("a.example"), domain_row("b.example"), domain_row("c.example")];
    let result = page_with(rows, &policy, 1)?;
    assert!(matches!(result, Err(ExportError::Read(ReadError::TooManyRows(1)))), "{result:?}");
    Ok(())
}


#[test]
fn a_scan_cap_and_a_result_cap_are_named_errors_and_the_server_text_stays_out() -> TestResult {
    let policy = ServedPolicy::default();
    let codes: [(u32, bool); CODE_KINDS] = [(CODE_SCAN, true), (CODE_RESULT, false), (CODE_SLOW, false), (CODE_ARGUMENTS, false)];
    codes.iter().try_for_each(|(code, scan)| -> TestResult {
        let rig = rig(LONG_TIMEOUT_MS)?;
        let server = answer_code(rig.listener.try_clone()?, *code);
        let result = export_page_timed(&rig.reader, "tenant-a", NOW, &policy, &request(TWO), &|| Duration::ZERO);
        joined(server)?;
        let error = result.err().ok_or("no error")?;
        assert_eq!(matches!(error, ExportError::Read(ReadError::ScanCapHit(_))), *scan, "{code}");
        assert_eq!(
            matches!(error, ExportError::Read(ReadError::TooManyRows(_))),
            *code == CODE_RESULT,
            "{code}"
        );
        assert!(!format!("{error:?}{error}").contains("SECRET"));
        Ok(())
    })
}


#[test]
fn a_server_failure_is_classified() -> TestResult {
    let policy = ServedPolicy::default();
    let rig = rig(LONG_TIMEOUT_MS)?;
    let server = answer_with(
        rig.listener.try_clone()?,
        "HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n\r\n".to_owned(),
        |stream| stream.write_all(b"SECRET"),
    );
    let result = export_page_timed(&rig.reader, "tenant-a", NOW, &policy, &request(1), &|| Duration::ZERO);
    joined(server)?;
    assert!(
        matches!(result, Err(ExportError::Read(ReadError::Refused(InsertClass::Unavailable)))),
        "{result:?}"
    );
    Ok(())
}


#[test]
fn a_reply_over_the_byte_cap_fails_bounded() -> TestResult {
    let policy = ServedPolicy::default();
    let rig = rig(LONG_TIMEOUT_MS)?;
    let server = answer_with(
        rig.listener.try_clone()?,
        "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".to_owned(),
        |stream| {
            let block = vec![b'x'; CHUNK];
            (0..BLOCKS_OVER_CAP).try_for_each(|_| stream.write_all(&block)).or(Ok(()))
        },
    );
    let result = export_page_timed(&rig.reader, "tenant-a", NOW, &policy, &request(1), &|| Duration::ZERO);
    server.join().map_err(|_| "server thread panicked")??;
    assert!(
        matches!(result, Err(ExportError::Read(ReadError::TooManyBytes(MAX_EXPORT_REPLY_BYTES)))),
        "{result:?}"
    );
    Ok(())
}


#[test]
fn a_cut_chunked_reply_is_a_body_error_with_a_kind_only() -> TestResult {
    let policy = ServedPolicy::default();
    let rig = rig(LONG_TIMEOUT_MS)?;
    let server = answer_with(
        rig.listener.try_clone()?,
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_owned(),
        |stream| stream.write_all(b"4\r\nlimi\r\n"),
    );
    let result = export_page_timed(&rig.reader, "tenant-a", NOW, &policy, &request(1), &|| Duration::ZERO);
    joined(server)?;
    let error = result.err().ok_or("no error")?;
    assert!(matches!(error, ExportError::Read(ReadError::Body(_))), "{error:?}");
    Ok(())
}


#[test]
fn a_changed_profile_refuses_before_the_read() -> TestResult {
    let policy = ServedPolicy::default();
    let rig = rig(LONG_TIMEOUT_MS)?;
    let listener = rig.listener.try_clone()?;
    let server = spawn(move || -> io::Result<String> {
        let mut stream = accept_guarded(&listener)?;
        let head = read_head(&mut stream)?;
        stream.write_all(format!("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{}\nmax_block_size\n", PIN_NAMES.join("\n")).as_bytes())?;
        Ok(head)
    });
    let result = export_page_timed(&rig.reader, "tenant-a", NOW, &policy, &request(1), &|| Duration::ZERO);
    joined(server)?;
    assert!(matches!(result, Err(ExportError::Read(ReadError::ReaderProfileChanged(1)))), "{result:?}");
    assert!(untouched(&rig.listener)?);
    Ok(())
}


#[test]
fn a_red_policy_a_bad_tenant_a_bad_reader_and_a_spent_deadline_send_nothing() -> TestResult {
    let rig = rig(LONG_TIMEOUT_MS)?;
    let red = ServedPolicy {
        max_tlp: Tlp::Red,
        ..ServedPolicy::default()
    };
    let result = export_page_timed(&rig.reader, "tenant-a", NOW, &red, &request(1), &|| Duration::ZERO);
    assert!(matches!(result, Err(ExportError::Config(ExportConfigError::RedCeiling))), "{result:?}");
    let policy = ServedPolicy::default();
    let tenant = export_page_timed(&rig.reader, "-x", NOW, &policy, &request(1), &|| Duration::ZERO);
    assert!(matches!(tenant, Err(ExportError::Tenant(_))), "{tenant:?}");
    assert!(tenant.err().is_some_and(|error| std::error::Error::source(&error).is_some()));
    let bad = ExportReader {
        url: "http://example.invalid".to_owned(),
        ..rig.reader.clone()
    };
    assert!(matches!(
        export_page_timed(&bad, "tenant-a", NOW, &policy, &request(1), &|| Duration::ZERO),
        Err(ExportError::Config(ExportConfigError::Url(_)))
    ));
    let spent = export_page_timed(&rig.reader, "tenant-a", NOW, &policy, &request(1), &|| Duration::from_millis(SPENT_MS));
    assert!(
        matches!(spent, Err(ExportError::Read(ReadError::Refused(InsertClass::Timeout)))),
        "{spent:?}"
    );
    let types = ServedPolicy {
        types: Some(Vec::new()),
        ..ServedPolicy::default()
    };
    assert!(matches!(
        export_page_timed(&rig.reader, "tenant-a", NOW, &types, &request(1), &|| Duration::ZERO),
        Err(ExportError::Config(ExportConfigError::EmptyTypes))
    ));
    assert!(untouched(&rig.listener)?);
    Ok(())
}


#[test]
fn a_password_file_that_is_missing_or_not_utf8_is_a_setup_error_before_any_request() -> TestResult {
    let policy = ServedPolicy::default();
    let rig = rig(LONG_TIMEOUT_MS)?;
    let missing = ExportReader {
        password_file: rig.dir.path().join("absent"),
        ..rig.reader.clone()
    };
    let absent = export_page_timed(&missing, "tenant-a", NOW, &policy, &request(1), &|| Duration::ZERO);
    assert!(matches!(absent, Err(ExportError::Read(ReadError::Setup(_)))), "{absent:?}");
    write_secret(rig.dir.path().join("binary"), NOT_UTF8)?;
    let binary = ExportReader {
        password_file: rig.dir.path().join("binary"),
        ..rig.reader.clone()
    };
    let garbled = export_page_timed(&binary, "tenant-a", NOW, &policy, &request(1), &|| Duration::ZERO);
    assert!(matches!(garbled, Err(ExportError::Read(ReadError::Setup(_)))), "{garbled:?}");
    let with_ca = ExportReader {
        ca_file: Some(rig.dir.path().join("no-ca.pem")),
        ..rig.reader.clone()
    };
    let no_ca = export_page_timed(&with_ca, "tenant-a", NOW, &policy, &request(1), &|| Duration::ZERO);
    assert!(matches!(no_ca, Err(ExportError::Read(ReadError::Setup(_)))), "{no_ca:?}");
    assert!(untouched(&rig.listener)?);
    Ok(())
}


#[test]
fn the_wall_clock_wrapper_reads_a_page() -> TestResult {
    let rig = rig(LONG_TIMEOUT_MS)?;
    let server = answer(rig.listener.try_clone()?, vec![domain_row("a.example")]);
    let page = export_page(&rig.reader, "tenant-a", NOW, &ServedPolicy::default(), &request(1))?;
    joined(server)?;
    assert_eq!(page.items.len(), 1);
    Ok(())
}
