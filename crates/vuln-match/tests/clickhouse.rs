#![cfg(unix)]


#[path = "common/closed.rs"]
mod closed;
#[path = "common/types.rs"]
mod types;


use closed::closed_socket;
use core_clickhouse::error::InsertClass;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::thread::{sleep, spawn, JoinHandle};
use std::time::Duration;
use tempfile::tempdir;
use types::TestResult;
use vuln_match::clickhouse::{failure_of, read_over_http, CODE_BYTES, CODE_PROFILE_CONSTRAINT, CODE_RESULT, CODE_ROWS, CODE_TIME, CODE_TOO_SLOW};
use vuln_match::error::SourceError;
use vuln_match::inventory::MAX_INVENTORY_BYTES;
use vuln_match::source::{Gap, DEFAULT_MAX_AGE_SECONDS};


const NOW: i64 = 1_800_000_000;


const TENANT: &str = "acme";


const REQUESTS: usize = 3;


const THIRD: usize = 2;


const CASES: usize = 5;


const OWNER_ONLY: u32 = 0o600;


const HEADER_END: &str = "\r\n\r\n";


const CHUNK: usize = 4096;


const MAX_READS: usize = 10_000;


const MAX_POLLS: usize = 3_000;


const POLL: Duration = Duration::from_millis(10);


const READ_GUARD: Duration = Duration::from_secs(20);


const ZERO: u8 = 0;


const CLEAN_NAMES: [&str; 19] = [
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


const SUMMARY: &str = r#"{"out_agent":"dev1","out_devices":"1","out_summaries":"1","out_newest_outcome":"ok","out_newest_truncated":"0","out_newest_skipped":"0","out_newest_count":"1","out_newest_complete":"1","out_complete_rows":"1","out_stamp_ms":"1799999000123","out_run_id":"7","out_run_count":"1","out_platform":"debian","out_version":"12"}
"#;


const RUN: &str = r#"{"out_name":"curl","out_architecture":"amd64","out_version":"7.88.1-10","out_source_name":"curl","out_source_version":"7.88.1-10"}
"#;


/// One scripted answer: status line, extra header lines, body, and the length it declares when that differs from the body.
struct Answer {
    status: &'static str,
    extra: &'static str,
    body: String,
    declared: Option<usize>,
}


fn ok(body: &str) -> Answer {
    Answer {
        status: "200 OK",
        extra: "",
        body: body.to_owned(),
        declared: None,
    }
}


fn clean_check() -> Answer {
    ok(&format!("{}\n", CLEAN_NAMES.join("\n")))
}


fn failing(status: &'static str, extra: &'static str) -> Answer {
    Answer {
        status,
        extra,
        body: String::new(),
        declared: None,
    }
}


fn accept_capped(listener: &TcpListener) -> io::Result<TcpStream> {
    (0..MAX_POLLS)
        .find_map(|_attempt| match listener.accept() {
            Ok((stream, _peer)) => Some(Ok(stream)),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                sleep(POLL);
                None
            }
            Err(error) => Some(Err(error)),
        })
        .unwrap_or_else(|| Err(io::Error::new(io::ErrorKind::TimedOut, "no connection arrived")))
}


fn read_request(stream: &mut TcpStream) -> io::Result<String> {
    stream.set_read_timeout(Some(READ_GUARD))?;
    let mut received = Vec::new();
    let mut chunk = [ZERO; CHUNK];
    let mut expected = usize::MAX;
    let mut reads = 0;
    while received.len() < expected && reads < MAX_READS {
        reads += 1;
        let count = stream.read(&mut chunk)?;
        received.extend_from_slice(chunk.get(..count).unwrap_or(&[]));
        let text = String::from_utf8_lossy(&received).to_lowercase();
        expected = text.find(HEADER_END).map_or(usize::MAX, |end| {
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
    Ok(String::from_utf8_lossy(&received).into_owned())
}


/// Answers each scripted reply on its own connection, in order; returns the requests it saw.
fn serve(listener: TcpListener, answers: Vec<Answer>) -> JoinHandle<io::Result<Vec<String>>> {
    spawn(move || {
        listener.set_nonblocking(true)?;
        answers.iter().try_fold(Vec::new(), |mut seen, answer| {
            let mut stream = accept_capped(&listener)?;
            stream.set_nonblocking(false)?;
            seen.push(read_request(&mut stream)?);
            let length = answer.declared.unwrap_or(answer.body.len());
            let head = format!(
                "HTTP/1.1 {}\r\nContent-Length: {length}\r\n{}Connection: close\r\n\r\n",
                answer.status, answer.extra
            );
            stream.write_all(head.as_bytes())?;
            stream.write_all(answer.body.as_bytes())?;
            Ok(seen)
        })
    })
}


struct Reader {
    file: PathBuf,
    port: u16,
    listener: TcpListener,
}


fn reader_in(dir: &Path, ca_line: &str) -> Result<Reader, Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let password = dir.join("reader.pass");
    fs::write(&password, "s3cret-marker")?;
    fs::set_permissions(&password, fs::Permissions::from_mode(OWNER_ONLY))?;
    let file = dir.join("reader.yaml");
    fs::write(
        &file,
        format!(
            "url: http://127.0.0.1:{port}\nuser: reader\npassword_file: {}\n{ca_line}",
            password.display()
        ),
    )?;
    Ok(Reader { file, port, listener })
}


fn read(reader: &Reader) -> Result<vuln_match::source::Scan, SourceError> {
    read_over_http(
        reader.file.clone(),
        TENANT.to_owned(),
        NOW,
        DEFAULT_MAX_AGE_SECONDS,
        tokio::sync::watch::channel(false).1,
    )
}


fn served(reader: Reader, answers: Vec<Answer>) -> io::Result<(Reader, JoinHandle<io::Result<Vec<String>>>)> {
    let clone = reader.listener.try_clone()?;
    Ok((reader, serve(clone, answers)))
}


fn joined(handle: JoinHandle<io::Result<Vec<String>>>) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    Ok(handle.join().map_err(|_panic| "stub thread panicked")??)
}


#[test]
fn a_round_reads_the_summaries_then_each_device_with_the_tenant_as_a_typed_parameter() -> TestResult {
    let dir = tempdir()?;
    let (reader, handle) = served(reader_in(dir.path(), "")?, vec![clean_check(), ok(SUMMARY), ok(RUN)])?;
    let scan = read(&reader)?;
    let seen = joined(handle)?;
    let device = scan.devices.first().ok_or("no device")?;
    assert_eq!(device.agent, "dev1");
    assert_eq!(device.inventory.as_ref().map(Vec::len), Ok(1));
    assert_eq!(seen.len(), REQUESTS);
    let second = seen.get(1).ok_or("no second request")?.to_lowercase();
    assert!(second.contains("param_tenant=acme"), "{second}");
    assert!(second.contains("x-clickhouse-user: reader"), "{second}");
    assert!(second.contains("readonly=2"), "{second}");
    let third = seen.get(THIRD).ok_or("no third request")?;
    assert!(third.contains("param_agent=dev1") && third.contains("param_run_id=7"), "{third}");
    assert_eq!(reader.port, reader.listener.local_addr()?.port());
    Ok(())
}


#[test]
fn a_profile_with_an_extra_changed_setting_is_refused_before_any_query() -> TestResult {
    let dir = tempdir()?;
    let extra = format!("{}\nmax_threads\n", CLEAN_NAMES.join("\n"));
    let (reader, handle) = served(reader_in(dir.path(), "")?, vec![ok(&extra)])?;
    assert_eq!(read(&reader).err(), Some(SourceError::ProfileChanged(1)));
    assert_eq!(joined(handle)?.len(), 1);
    Ok(())
}


#[test]
fn a_summary_scan_limit_a_constraint_a_refusal_and_a_dead_server_are_named() -> TestResult {
    let cases: [(Answer, SourceError); CASES] = [
        (
            failing("500 Internal Server Error", "X-ClickHouse-Exception-Code: 158\r\n"),
            SourceError::SummaryScanLimit,
        ),
        (
            failing("500 Internal Server Error", "X-ClickHouse-Exception-Code: 452\r\n"),
            SourceError::ProfileChanged(1),
        ),
        (failing("401 Unauthorized", ""), SourceError::Refused),
        (failing("503 Service Unavailable", ""), SourceError::Unavailable),
        (failing("504 Gateway Timeout", ""), SourceError::Unavailable),
    ];
    cases.into_iter().try_for_each(|(answer, expected)| -> TestResult {
        let dir = tempdir()?;
        let (reader, handle) = served(reader_in(dir.path(), "")?, vec![clean_check(), answer])?;
        assert_eq!(read(&reader).err(), Some(expected));
        joined(handle)?;
        Ok(())
    })
}


#[test]
fn a_device_read_limit_is_the_devices_gap_and_the_round_goes_on() -> TestResult {
    let dir = tempdir()?;
    let limited = failing("500 Internal Server Error", "X-ClickHouse-Exception-Code: 158\r\n");
    let (reader, handle) = served(reader_in(dir.path(), "")?, vec![clean_check(), ok(SUMMARY), limited])?;
    let scan = read(&reader)?;
    joined(handle)?;
    assert_eq!(scan.devices.first().map(|device| device.inventory.clone()), Some(Err(Gap::ReadLimit)));
    Ok(())
}


#[test]
fn a_dead_port_and_a_cut_reply_are_unavailable() -> TestResult {
    let dir = tempdir()?;
    let (closed, port) = closed_socket()?;
    let reader = reader_in(dir.path(), "")?;
    fs::write(
        &reader.file,
        format!(
            "url: http://127.0.0.1:{port}\nuser: reader\npassword_file: {}\n",
            dir.path().join("reader.pass").display()
        ),
    )?;
    assert_eq!(read(&reader).err(), Some(SourceError::Unavailable));
    drop(closed);
    let cut = Answer {
        status: "200 OK",
        extra: "",
        body: "name".to_owned(),
        declared: Some(CHUNK),
    };
    let fresh = tempdir()?;
    let (cut_reader, handle) = served(reader_in(fresh.path(), "")?, vec![cut])?;
    assert_eq!(read(&cut_reader).err(), Some(SourceError::Unavailable));
    joined(handle)?;
    Ok(())
}


#[test]
fn unusable_reader_settings_are_setup_and_never_name_the_password() -> TestResult {
    let dir = tempdir()?;
    let missing = read_over_http(
        dir.path().join("none.yaml"),
        TENANT.to_owned(),
        NOW,
        DEFAULT_MAX_AGE_SECONDS,
        tokio::sync::watch::channel(false).1,
    );
    assert_eq!(missing.err(), Some(SourceError::Setup));
    let reader = reader_in(dir.path(), "")?;
    fs::remove_file(dir.path().join("reader.pass"))?;
    assert_eq!(read(&reader).err(), Some(SourceError::Setup));
    let other = tempdir()?;
    let with_ca = reader_in(other.path(), &format!("ca_file: {}\n", other.path().join("absent.pem").display()))?;
    let error = read(&with_ca).err().ok_or("no error")?;
    assert_eq!(error, SourceError::Setup);
    assert!(!format!("{error:?} {error}").contains("s3cret-marker"));
    Ok(())
}


fn device_gap_for_run_body(length: u64) -> Result<Gap, Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let size = usize::try_from(length)?;
    let (reader, handle) = served(reader_in(dir.path(), "")?, vec![clean_check(), ok(SUMMARY), ok(&"x".repeat(size))])?;
    let scan = read(&reader)?;
    joined(handle)?;
    let device = scan.devices.first().ok_or("no device")?;
    Ok(device.inventory.clone().err().ok_or("no gap")?)
}


#[test]
fn a_run_reply_of_one_byte_over_the_cap_is_oversize_and_one_at_the_cap_is_read() -> TestResult {
    assert_eq!(device_gap_for_run_body(MAX_INVENTORY_BYTES + 1)?, Gap::Oversize);
    assert_eq!(device_gap_for_run_body(MAX_INVENTORY_BYTES)?, Gap::Malformed);
    Ok(())
}


#[test]
fn every_read_limit_code_is_a_read_limit_and_the_rest_follow_the_class() -> TestResult {
    [CODE_ROWS, CODE_BYTES, CODE_TIME, CODE_TOO_SLOW, CODE_RESULT]
        .iter()
        .for_each(|code| assert_eq!(failure_of(Some(*code), InsertClass::Rejected), SourceError::ReadLimit));
    assert_eq!(
        failure_of(Some(CODE_PROFILE_CONSTRAINT), InsertClass::Rejected),
        SourceError::ProfileChanged(1)
    );
    assert_eq!(failure_of(None, InsertClass::Timeout), SourceError::Unavailable);
    assert_eq!(failure_of(None, InsertClass::Unavailable), SourceError::Unavailable);
    assert_eq!(failure_of(None, InsertClass::Unauthorized), SourceError::Refused);
    Ok(())
}
