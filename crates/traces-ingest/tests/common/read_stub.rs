#![cfg(unix)]


use crate::common::types::TestResult;
use crate::stub::read_request;
use serde_json::{json, Value};
use siem_ingest::reader_profile::{pins, url_settings, CHECK_MAX_ROWS};
use std::io::ErrorKind;
use std::io::Write;
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::sync::Arc;
use std::thread::{sleep, spawn, JoinHandle};
use std::time::Duration;


pub const POLL_LIMIT: usize = 20_000;


pub const POLL_STEP: Duration = Duration::from_millis(5);


pub const BASE_START_NANOS: u64 = 1_800_000_000_000_000_000;


pub const HANG_GUARD: Duration = Duration::from_secs(30);


pub const WRITE_FAILED: &str = "write-failed";


pub const TRACE_HEX: &str = "0102030405060708090a0b0c0d0e0f10";


pub struct Scripted {
    pub status: &'static str,
    pub headers: Vec<(&'static str, String)>,
    pub body: Vec<u8>,
    pub hold: Option<Receiver<()>>,
    pub cut_body_at: Option<usize>,
    pub silent: bool,
}


pub fn ok_reply(body: Vec<u8>) -> Scripted {
    Scripted {
        status: "200 OK",
        headers: Vec::new(),
        body,
        hold: None,
        cut_body_at: None,
        silent: false,
    }
}


pub fn failing_reply(code: &str, body: &str) -> Scripted {
    Scripted {
        status: "500 Internal Server Error",
        headers: vec![("X-ClickHouse-Exception-Code", code.to_owned())],
        body: body.as_bytes().to_vec(),
        hold: None,
        cut_body_at: None,
        silent: false,
    }
}


pub fn row_value(index: u64, text: &str) -> Value {
    json!({
        "trace": TRACE_HEX,
        "span": format!("{index:016x}"),
        "parent": "0000000000000000",
        "service": text,
        "service_cut": 0,
        "span_name": text,
        "span_name_cut": 0,
        "kind_text": "SPAN_KIND_SERVER",
        "kind_cut": 0,
        "status": "STATUS_CODE_OK",
        "status_cut": 0,
        "message": text,
        "message_cut": 0,
        "start_nanos": (BASE_START_NANOS + index).to_string(),
        "duration": "5",
        "events": 0,
        "links": 0,
        "attr_keys": [text],
        "attr_keys_cut": [0],
        "attr_values": [text],
        "attr_values_cut": [0],
        "attr_total": 1
    })
}


pub fn with_field(mut value: Value, key: &str, replacement: Value) -> Value {
    if let Some(object) = value.as_object_mut() {
        object.insert(key.to_owned(), replacement);
    }
    value
}


pub fn row_line(index: u64, text: &str) -> String {
    row_value(index, text).to_string()
}


pub fn lines_of(rows: u64, text: &str) -> Vec<u8> {
    (0..rows)
        .map(|index| format!("{}\n", row_line(index, text)))
        .collect::<String>()
        .into_bytes()
}


pub fn changed_reply() -> Scripted {
    let names: Vec<&str> = pins(&[], CHECK_MAX_ROWS)
        .iter()
        .chain(url_settings(None).iter())
        .map(|(name, _)| *name)
        .collect();
    ok_reply(names.join("\n").into_bytes())
}


pub fn handle(mut stream: TcpStream, scripted: Scripted, seen: &mut Vec<String>) -> TestResult {
    seen.push(read_request(&mut stream)?);
    if let Some(release) = &scripted.hold {
        match release.recv_timeout(HANG_GUARD) {
            Ok(()) | Err(RecvTimeoutError::Disconnected | RecvTimeoutError::Timeout) => {}
        }
    }
    let head = scripted
        .headers
        .iter()
        .map(|(name, value)| format!("{name}: {value}\r\n"))
        .collect::<String>();
    let response = format!(
        "HTTP/1.1 {}\r\n{head}Content-Length: {}\r\nConnection: close\r\n\r\n",
        scripted.status,
        scripted.body.len()
    );
    let sent = scripted
        .cut_body_at
        .map_or(scripted.body.as_slice(), |end| scripted.body.get(..end).unwrap_or(&[]));
    let wrote = if scripted.silent {
        Ok(())
    } else {
        stream.write_all(response.as_bytes()).and_then(|()| stream.write_all(sent))
    };
    if wrote.is_err() {
        seen.push(WRITE_FAILED.to_owned());
    }
    Ok(())
}


/// The stand-in's listener polls so a test that needs fewer connections than scripted can stop it.
pub struct Stand {
    pub handle: JoinHandle<Result<Vec<String>, String>>,
    pub stop: Arc<AtomicBool>,
}


pub fn accept_or_stop(listener: &TcpListener, stop: &AtomicBool) -> std::io::Result<Option<TcpStream>> {
    (0..POLL_LIMIT)
        .find_map(|_| match listener.accept() {
            Ok((stream, _)) => Some(Ok(Some(stream))),
            Err(error) if error.kind() == ErrorKind::WouldBlock => {
                if stop.load(Ordering::SeqCst) {
                    Some(Ok(None))
                } else {
                    sleep(POLL_STEP);
                    None
                }
            }
            Err(error) => Some(Err(error)),
        })
        .unwrap_or(Ok(None))
}


pub fn serve_script(listener: TcpListener, script: Vec<Scripted>) -> Result<Stand, std::io::Error> {
    listener.set_nonblocking(true)?;
    let stop = Arc::new(AtomicBool::new(false));
    let seen_stop = Arc::clone(&stop);
    let handle = spawn(move || {
        script.into_iter().try_fold(Vec::new(), |mut seen, scripted| {
            if let Some(stream) = accept_or_stop(&listener, &seen_stop).map_err(|error| error.to_string())? {
                handle(stream, scripted, &mut seen).map_err(|error| error.to_string())?;
            }
            Ok(seen)
        })
    });
    Ok(Stand { handle, stop })
}


pub fn finish(stand: Stand) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    stand.stop.store(true, Ordering::SeqCst);
    Ok(stand.handle.join().map_err(|_panic| "stand-in panicked")??)
}
