#![cfg(unix)]


mod common;


use common::types::TestResult;
use core_pg::scope::tenant_scope;
use serde_json::json;
use siem_ingest::reader_profile::{pins, url_settings, CHECK_MAX_ROWS};
use std::fs::{read_to_string, set_permissions, write, Permissions};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::thread::spawn;
use std::time::Duration;
use tempfile::tempdir;
use traces_ingest::read::{fetch_trace, trace_sql, ReadSettings};
use traces_ingest::read_model::{parse_trace_query, MAX_ROW_BYTES, MAX_SPAN_ATTRIBUTES, MAX_TEXT_CHARS, MAX_TRACE_SPANS};


const BUDGET_KIB: u64 = 65_536;


const U32_MAX: u32 = 4_294_967_295;


const SECRET_MODE: u32 = 0o600;


const TIMEOUT_MS: u64 = 60_000;


const RESET_PEAK: &str = "5";


const NOW: u64 = 1_800_000_000;


const WEEK: u64 = 604_800;


const HEADER_END: &[u8] = b"\r\n\r\n";


const CHUNK: usize = 65_536;


const MAX_READS: usize = 100_000;


const DEADLINE: Duration = Duration::from_secs(60);


fn high_water_kib() -> Result<u64, Box<dyn std::error::Error>> {
    let status = read_to_string("/proc/self/status")?;
    let line = status.lines().find(|line| line.starts_with("VmHWM:")).ok_or("no VmHWM line")?;
    let digits: String = line.chars().filter(char::is_ascii_digit).collect();
    Ok(digits.parse()?)
}


fn reset_high_water() -> TestResult {
    Ok(write("/proc/self/clear_refs", RESET_PEAK)?)
}


fn report(line: &str) -> TestResult {
    Ok(std::io::Write::write_all(&mut std::io::stdout(), format!("{line}\n").as_bytes())?)
}


fn worst_row(index: usize) -> serde_json::Value {
    let text = "\u{1}".repeat(MAX_TEXT_CHARS);
    json!({
        "trace": "0102030405060708090a0b0c0d0e0f10",
        "span": format!("{index:016x}"),
        "parent": "0000000000000000",
        "service": text, "service_cut": 0,
        "span_name": text, "span_name_cut": 0,
        "kind_text": text, "kind_cut": 0,
        "status": text, "status_cut": 0,
        "message": text, "message_cut": 0,
        "start_nanos": "1800000000000000000",
        "duration": "18446744073709551615",
        "events": U32_MAX,
        "links": U32_MAX,
        "attr_keys": vec![text.clone(); MAX_SPAN_ATTRIBUTES],
        "attr_keys_cut": vec![U32_MAX; MAX_SPAN_ATTRIBUTES],
        "attr_values": vec![text; MAX_SPAN_ATTRIBUTES],
        "attr_values_cut": vec![U32_MAX; MAX_SPAN_ATTRIBUTES],
        "attr_total": U32_MAX
    })
}


fn read_request(stream: &mut TcpStream) -> std::io::Result<usize> {
    let mut received = Vec::new();
    let mut chunk = vec![0; CHUNK];
    let mut expected = usize::MAX;
    let mut reads = 0;
    while received.len() < expected && reads < MAX_READS {
        reads += 1;
        let count = stream.read(&mut chunk)?;
        received.extend_from_slice(chunk.get(..count).unwrap_or(&[]));
        let text = String::from_utf8_lossy(&received).to_lowercase();
        expected = text.find("\r\n\r\n").map_or(usize::MAX, |end| {
            let length = text
                .lines()
                .find_map(|line| line.strip_prefix("content-length: "))
                .and_then(|value| value.trim().parse::<usize>().ok())
                .unwrap_or(0);
            end + HEADER_END.len() + length
        });
        if count == 0 {
            expected = 0;
        }
    }
    Ok(received.len())
}


fn answer(stream: &mut TcpStream, body: &[u8]) -> std::io::Result<()> {
    read_request(stream)?;
    stream.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).as_bytes())?;
    stream.write_all(body)
}


#[test]
fn the_worst_reply_stays_within_its_budget() -> TestResult {
    let line = worst_row(0).to_string();
    assert!(line.len() <= MAX_ROW_BYTES, "{} {MAX_ROW_BYTES}", line.len());
    let body: Vec<u8> = (0..=MAX_TRACE_SPANS)
        .flat_map(|index| format!("{}\n", worst_row(index)).into_bytes())
        .collect();
    let names: Vec<&str> = pins(&[], CHECK_MAX_ROWS)
        .iter()
        .chain(url_settings(None).iter())
        .map(|(name, _)| *name)
        .collect();
    let check = names.join("\n").into_bytes();
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let directory = tempdir()?;
    let password_file = directory.path().join("reader.pw");
    write(&password_file, "readerpw")?;
    set_permissions(&password_file, Permissions::from_mode(SECRET_MODE))?;
    let settings = ReadSettings {
        url: format!("http://127.0.0.1:{port}"),
        user: "span_reader".to_owned(),
        password_file,
        ca_file: None,
        timeout_ms: TIMEOUT_MS,
        database: None,
    };
    let query = trace_sql(
        &tenant_scope("a")?,
        &parse_trace_query(Some("trace=0102030405060708090a0b0c0d0e0f10"))?,
        NOW,
        WEEK,
    )?;
    let server = spawn(move || -> std::io::Result<()> {
        let (mut first, _) = listener.accept()?;
        answer(&mut first, &check)?;
        let (mut second, _) = listener.accept()?;
        answer(&mut second, &body)
    });
    reset_high_water()?;
    let before = high_water_kib()?;
    let reply = fetch_trace(&settings, &query, DEADLINE)?;
    let growth = high_water_kib()?.saturating_sub(before);
    server.join().map_err(|_panic| "stand-in panicked")??;
    report(&format!(
        "trace read: growth {growth} KiB, spans {}, truncated {}",
        reply.spans.len(),
        reply.truncated
    ))?;
    assert_eq!(reply.spans.len(), MAX_TRACE_SPANS);
    assert!(reply.truncated);
    assert!(growth < BUDGET_KIB, "{growth} KiB");
    Ok(())
}
