use crate::private;
use core_audit::error::AuditError;
use core_audit::log::{append, genesis_log};
use core_audit::model::NewEntry;
use core_config::reload::ReloadEngine;
use private::write_private;
use serde_json::{Map, Value};
use siem_ingest::clickhouse::{clickhouse_sink, is_own_tenant, log_claims, strip_claims};
use siem_ingest::model::{ClaimCounts, Document};
use siem_ingest::settings::{open_settings, IngestSettings};
use std::error::Error;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, LazyLock, Mutex};
use std::thread::{spawn, JoinHandle};
use tempfile::tempdir;
use time::OffsetDateTime;


const SUBJECT: &str = "tenant-a";


const HEADER_END: &str = "\r\n\r\n";


const ZERO: u8 = 0;


const CHUNK: usize = 1024;


const MAX_READS: usize = 1000;


const TIMEOUT_MS: u64 = 50_000;


const WARN_TEXT: &str = "payload claims on authoritative or case-variant columns dropped";


const DEBUG_TEXT: &str = "gateway tenant keys dropped";


const ANY_VALUE: u64 = 7;


const BASE: &str = r#""@timestamp":"2026-01-01T00:00:00Z","ecs":{"version":"8.11"},"event":{"kind":"event"}"#;


#[derive(Clone, Default)]
pub struct Capture(pub Arc<Mutex<Vec<u8>>>);


impl Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().map_err(|_| io::Error::other("poisoned"))?.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


static ANCHOR: LazyLock<tracing::Dispatch> = LazyLock::new(|| tracing::Dispatch::new(tracing_subscriber::fmt().with_writer(io::sink).finish()));


pub fn captured<Output>(work: impl FnOnce() -> Output) -> Result<(Output, String), Box<dyn Error>> {
    LazyLock::force(&ANCHOR);
    let bytes = Capture::default();
    let writer = bytes.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_max_level(tracing::Level::DEBUG)
        .with_writer(move || writer.clone())
        .finish();
    let output = tracing::subscriber::with_default(subscriber, work);
    let text = String::from_utf8(bytes.0.lock().map_err(|_| "poisoned")?.clone())?;
    Ok((output, text))
}


fn read_request(stream: &mut TcpStream) -> io::Result<String> {
    let mut received = Vec::new();
    let mut chunk = [ZERO; CHUNK];
    let mut expected = usize::MAX;
    let mut reads = 0;
    while received.len() < expected && reads < MAX_READS {
        reads += 1;
        let count = stream.read(&mut chunk)?;
        received.extend_from_slice(chunk.get(..count).unwrap_or(&[]));
        let text = String::from_utf8_lossy(&received).into_owned();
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


fn serve(listener: TcpListener) -> JoinHandle<io::Result<String>> {
    spawn(move || {
        let (mut stream, _) = listener.accept()?;
        let request = read_request(&mut stream)?;
        stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")?;
        Ok(request)
    })
}


fn document(text: &str) -> Document {
    Document {
        payload: text.as_bytes().to_vec(),
        timestamp: OffsetDateTime::UNIX_EPOCH,
        identity: None,
        agent_id: None,
    }
}


fn sent_and_logged(extra: &str) -> Result<(Vec<Value>, String), Box<dyn Error>> {
    inserted_and_logged(&[document(&format!("{{{BASE}{extra}}}"))])
}


/// One insert of the production sink: the rows the stand-in received and what was logged.
pub fn inserted_and_logged(documents: &[Document]) -> Result<(Vec<Value>, String), Box<dyn Error>> {
    let (request, logs) = requested_and_logged(documents)?;
    let body = request.split_once(HEADER_END).map(|(_, body)| body).ok_or("no body")?;
    let rows = body.lines().map(serde_json::from_str).collect::<Result<Vec<Value>, _>>()?;
    Ok((rows, logs))
}


/// One insert of the production sink: the whole request the stand-in received and what was logged.
pub fn requested_and_logged(documents: &[Document]) -> Result<(String, String), Box<dyn Error>> {
    let dir = tempdir()?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    write_private(dir.path().join("password"), "s3cret\n")?;
    let yaml = format!(
        "clickhouse_url: \"http://127.0.0.1:{port}\"\nclickhouse_password_file: \"{}\"\ninsert_timeout_ms: {TIMEOUT_MS}\n",
        dir.path().join("password").display()
    );
    fs::write(dir.path().join("ingest.yaml"), yaml)?;
    let log = genesis_log(io::sink());
    let engine: ReloadEngine<IngestSettings> = open_settings(
        dir.path().join("ingest.yaml"),
        Box::new(move |entry: NewEntry| -> Result<_, AuditError> { append(&log, entry) }),
    )?;
    let sink = clickhouse_sink(Arc::new(engine));
    let server = serve(listener);
    let (outcome, logs) = captured(|| sink(SUBJECT, documents))?;
    outcome.map_err(|error| error.to_string())?;
    let request = server.join().map_err(|_| "server thread panicked")??;
    Ok((request, logs))
}


fn only_the_subject_tenant(rows: &[Value]) -> bool {
    rows.iter().all(|row| {
        row.as_object().is_some_and(|map| {
            map.get("tenant") == Some(&Value::String(SUBJECT.to_owned()))
                && map.keys().all(|key| !key.eq_ignore_ascii_case("tenant") || key == "tenant")
                && !map.contains_key("tenant_tier")
                && !map.contains_key("Agent.Id")
        })
    })
}


#[test]
fn the_gateways_own_key_is_dropped_with_one_debug_and_no_warning() -> Result<(), Box<dyn Error>> {
    let (rows, logs) = sent_and_logged(r#","tenant":"tenant-a""#)?;
    assert_eq!(rows.len(), 1);
    assert!(only_the_subject_tenant(&rows), "{rows:?}");
    assert_eq!(logs.matches(WARN_TEXT).count(), 0, "{logs}");
    assert_eq!(logs.matches(DEBUG_TEXT).count(), 1, "{logs}");
    assert!(logs.contains("own_tenant=1"), "{logs}");
    Ok(())
}


#[test]
fn every_forged_claim_warns_once_with_counts_only() -> Result<(), Box<dyn Error>> {
    let forms = [
        r#","Tenant":"evil""#,
        r#","TENANT":"evil""#,
        r#","Tenant":"tenant-a""#,
        r#","TENANT":"tenant-a""#,
        r#","tenant":"evil""#,
        r#","tenant":7"#,
        r#","tenant":null"#,
        r#","tenant":["tenant-a"]"#,
        r#","tenant_tier":"evil""#,
        r#","Agent.Id":"evil""#,
        r#","Host":{"Name":"evil"}"#,
    ];
    forms.iter().try_for_each(|form| -> Result<(), Box<dyn Error>> {
        let (rows, logs) = sent_and_logged(form)?;
        assert!(only_the_subject_tenant(&rows), "{form}: {rows:?}");
        assert_eq!(logs.matches(WARN_TEXT).count(), 1, "{form}: {logs}");
        assert_eq!(logs.matches(DEBUG_TEXT).count(), 0, "{form}: {logs}");
        assert!(!logs.contains("evil"), "{form}: {logs}");
        Ok(())
    })
}


#[test]
fn an_object_under_the_tenant_name_claims_nothing_and_never_reaches_the_column() -> Result<(), Box<dyn Error>> {
    let (rows, logs) = sent_and_logged(r#","tenant":{"x":"evil"}"#)?;
    assert!(only_the_subject_tenant(&rows), "{rows:?}");
    assert_eq!(logs.matches(WARN_TEXT).count(), 0, "{logs}");
    assert_eq!(logs.matches(DEBUG_TEXT).count(), 0, "{logs}");
    Ok(())
}


#[test]
fn a_forged_key_beside_the_gateways_key_warns_and_both_are_removed() -> Result<(), Box<dyn Error>> {
    let (rows, logs) = sent_and_logged(r#","tenant":"tenant-a","Tenant":"evil""#)?;
    assert!(only_the_subject_tenant(&rows), "{rows:?}");
    assert_eq!(logs.matches(WARN_TEXT).count(), 1, "{logs}");
    assert_eq!(logs.matches(DEBUG_TEXT).count(), 0, "{logs}");
    assert!(logs.contains("claims=tenant=1 own_tenant=1 "), "{logs}");
    Ok(())
}


#[test]
fn strip_counts_the_own_key_apart_and_compares_byte_exact_string_values() -> Result<(), Box<dyn Error>> {
    let cases: Vec<(&str, ClaimCounts)> = vec![
        (
            r#"{"tenant":"tenant-a"}"#,
            ClaimCounts {
                own_tenant: 1,
                ..ClaimCounts::default()
            },
        ),
        (
            r#"{"tenant":"tenant-b"}"#,
            ClaimCounts {
                tenant: 1,
                ..ClaimCounts::default()
            },
        ),
        (
            r#"{"Tenant":"tenant-a"}"#,
            ClaimCounts {
                tenant: 1,
                ..ClaimCounts::default()
            },
        ),
        (
            r#"{"tenant":"Tenant-a"}"#,
            ClaimCounts {
                tenant: 1,
                ..ClaimCounts::default()
            },
        ),
        (
            r#"{"tenant":7}"#,
            ClaimCounts {
                tenant: 1,
                ..ClaimCounts::default()
            },
        ),
        (r#"{"host.name":"x"}"#, ClaimCounts::default()),
    ];
    cases.iter().try_for_each(|(text, expected)| -> Result<(), Box<dyn Error>> {
        let mut row: Map<String, Value> = serde_json::from_str(text)?;
        let counts = strip_claims(&mut row, SUBJECT);
        assert_eq!(&counts, expected, "{text}");
        assert_eq!(row.contains_key("host.name"), text.contains("host.name"), "{text}");
        assert!(!row.keys().any(|key| key.eq_ignore_ascii_case("tenant")), "{text}");
        Ok(())
    })?;
    assert!(is_own_tenant("tenant", &Value::String(SUBJECT.to_owned()), SUBJECT));
    assert!(!is_own_tenant("Tenant", &Value::String(SUBJECT.to_owned()), SUBJECT));
    assert!(!is_own_tenant("tenant", &Value::from(ANY_VALUE), SUBJECT));
    Ok(())
}


#[test]
fn log_claims_names_counts_only_and_picks_the_level_by_what_was_forged() -> Result<(), Box<dyn Error>> {
    let own = ClaimCounts {
        own_tenant: 1,
        ..ClaimCounts::default()
    };
    let (_, own_logs) = captured(|| log_claims(own.clone()))?;
    assert!(own_logs.contains(DEBUG_TEXT) && !own_logs.contains(WARN_TEXT), "{own_logs}");
    let tier = ClaimCounts { tenant_tier: 1, ..own };
    let (_, tier_logs) = captured(|| log_claims(tier))?;
    assert!(tier_logs.contains(WARN_TEXT) && !tier_logs.contains(DEBUG_TEXT), "{tier_logs}");
    Ok(())
}
