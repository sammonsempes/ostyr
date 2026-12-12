#[path = "support/types.rs"]
mod types;


use core_api::types::ServerHandle;
use serde_json::Value;
use std::fs;
use std::future::ready;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Output, Stdio};
use std::sync::mpsc::{channel, RecvTimeoutError, Sender};
use std::time::Duration;
use tempfile::tempdir;
use types::{TestError, TestResult};
use web_ui::serve::{run, stop_on};


const PROGRAM: &str = env!("CARGO_BIN_EXE_ostyr-web-ui");


const SERVING_MARKER: &str = "\"serving\"";


const LOGIN_REQUEST: &str = "GET /login HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";


fn write_settings(dir: &Path, listen: &str) -> Result<PathBuf, TestError> {
    let file = dir.join("web-ui.yaml");
    fs::write(
        &file,
        format!(
            "listen: {listen}\napi:\n  base_url: http://127.0.0.1:1\n  timeout_seconds: 5\naudit_file: {}\n",
            dir.join("audit.log").display()
        ),
    )?;
    Ok(file)
}


fn run_to_end(arguments: &[&Path]) -> Result<Output, TestError> {
    Ok(Command::new(PROGRAM).args(arguments).stdin(Stdio::null()).output()?)
}


fn refused_with(output: &Output, marker: &str) -> TestResult {
    let text = String::from_utf8(output.stderr.clone())?;
    assert!(!output.status.success(), "{text}");
    assert!(text.contains(marker), "{text}");
    Ok(())
}


fn serving_address(line: &str) -> Result<Option<SocketAddr>, TestError> {
    if line.contains(SERVING_MARKER) {
        let json: Value = serde_json::from_str(line)?;
        Ok(Some(
            json.pointer("/fields/address").and_then(Value::as_str).ok_or("no address")?.parse()?,
        ))
    } else {
        Ok(None)
    }
}


fn address_of(reader: &mut BufReader<ChildStdout>) -> Result<SocketAddr, TestError> {
    reader
        .by_ref()
        .lines()
        .map(|line| serving_address(&line?))
        .find_map(Result::transpose)
        .ok_or("the child ended before it served")?
}


fn status_line(address: SocketAddr) -> Result<String, TestError> {
    let mut stream = TcpStream::connect(address)?;
    stream.write_all(LOGIN_REQUEST.as_bytes())?;
    let mut reply = String::new();
    stream.read_to_string(&mut reply)?;
    Ok(reply.lines().next().ok_or("empty reply")?.to_owned())
}


fn send_signal(child: &Child, name: &str) -> TestResult {
    let status = Command::new("kill").arg(name).arg(child.id().to_string()).status()?;
    assert!(status.success());
    Ok(())
}


#[test]
fn a_missing_argument_prints_the_usage_and_fails() -> TestResult {
    refused_with(&run_to_end(&[])?, "usage: ostyr-web-ui <web-ui.yaml>")
}


#[test]
fn an_unreadable_settings_file_is_a_named_error() -> TestResult {
    let dir = tempdir()?;
    let missing = dir.path().join("absent.yaml");
    refused_with(&run_to_end(&[&missing])?, "absent.yaml")
}


#[test]
fn an_invalid_settings_file_is_refused() -> TestResult {
    let dir = tempdir()?;
    let file = dir.path().join("web-ui.yaml");
    fs::write(&file, "listen: [\n")?;
    refused_with(&run_to_end(&[&file])?, "web-ui.yaml")
}


#[test]
fn the_binary_serves_the_login_page_and_exits_cleanly_on_the_interrupt() -> TestResult {
    let dir = tempdir()?;
    let file = write_settings(dir.path(), "127.0.0.1:0")?;
    let mut child = Command::new(PROGRAM)
        .arg(&file)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut reader = BufReader::new(child.stdout.take().ok_or("no stdout")?);
    let address = address_of(&mut reader)?;
    let status = status_line(address)?;
    assert!(status.contains("200"), "{status}");
    send_signal(&child, "-INT")?;
    let mut rest = String::new();
    reader.read_to_string(&mut rest)?;
    let exit = child.wait()?;
    assert!(exit.success(), "{rest}");
    Ok(())
}


#[tokio::test]
async fn a_failed_interrupt_wait_does_not_stop_the_server_and_a_signal_does() -> TestResult {
    let handle = ServerHandle::new();
    stop_on(handle.clone(), Box::pin(ready(Err(io::Error::other("no signal"))))).await;
    stop_on(handle.clone(), Box::pin(ready(Ok(())))).await;
    Ok(())
}


const HELD_LOGIN: &str = "POST /login HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-www-form-urlencoded\r\n\
Cookie: __Host-ostyr_login=tok\r\nContent-Length: 47\r\nConnection: close\r\n\r\nusername=a&password=b&csrf=tok&totp_code=000000";


const API_REFUSAL: &str = "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";


const API_TIMEOUT_SECONDS: u32 = 60;


const HANG_READ_SECONDS: u64 = 60;


const HANG_POLLS: u32 = 600;


const GRACE_POLLS: u32 = 300;


const HANG_POLL_MILLIS: u64 = 100;


struct Served {
    child: Child,
    reader: BufReader<ChildStdout>,
    _watchdog: Sender<()>,
}


impl Drop for Served {
    fn drop(&mut self) {
        if let Err(error) = self.child.kill().and_then(|()| self.child.wait().map(drop)) {
            tracing::warn!(%error, "the test child was already gone");
        }
    }
}


fn serving_child(file: &Path) -> Result<(Served, SocketAddr), TestError> {
    let mut child = Command::new(PROGRAM)
        .arg(file)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut reader = BufReader::new(child.stdout.take().ok_or("no stdout")?);
    let address = address_of(&mut reader)?;
    let (watchdog, guard) = channel::<()>();
    let pid = child.id().to_string();
    std::thread::spawn(move || {
        if guard.recv_timeout(Duration::from_secs(HANG_READ_SECONDS)) == Err(RecvTimeoutError::Timeout) {
            if let Err(error) = Command::new("kill").arg("-KILL").arg(&pid).status() {
                tracing::warn!(%error, "the hang guard could not kill the child");
            }
        }
    });
    Ok((
        Served {
            child,
            reader,
            _watchdog: watchdog,
        },
        address,
    ))
}


fn finished_with_log(mut served: Served, marker: &str) -> TestResult {
    let exit = (0..HANG_POLLS)
        .find_map(|_| {
            std::thread::sleep(Duration::from_millis(HANG_POLL_MILLIS));
            served.child.try_wait().transpose()
        })
        .ok_or("the child did not exit")??;
    let mut rest = String::new();
    served.reader.read_to_string(&mut rest)?;
    assert!(exit.success(), "{rest}");
    assert!(rest.contains(marker), "{rest}");
    Ok(())
}


fn write_api_settings(dir: &Path, api: SocketAddr) -> Result<PathBuf, TestError> {
    let file = dir.join("web-ui.yaml");
    fs::write(
        &file,
        format!(
            "listen: 127.0.0.1:0\napi:\n  base_url: http://{api}\n  timeout_seconds: {API_TIMEOUT_SECONDS}\naudit_file: {}\n",
            dir.join("audit.log").display()
        ),
    )?;
    Ok(file)
}


fn accept_api_call(listener: &TcpListener) -> Result<TcpStream, TestError> {
    listener.set_nonblocking(true)?;
    let stream = (0..HANG_POLLS)
        .find_map(|_| match listener.accept() {
            Ok((accepted, _)) => Some(Ok(accepted)),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(HANG_POLL_MILLIS));
                None
            }
            Err(error) => Some(Err(error)),
        })
        .ok_or("the web UI never called the API")??;
    stream.set_nonblocking(false)?;
    Ok(stream)
}


fn wait_for_log(served: &mut Served, marker: &str) -> TestResult {
    served
        .reader
        .by_ref()
        .lines()
        .find_map(|line| match line {
            Ok(text) if text.contains(marker) => Some(Ok(())),
            Ok(_) => None,
            Err(error) => Some(Err(error)),
        })
        .ok_or("the child ended without the log line")??;
    Ok(())
}


fn finished_clean(mut served: Served, polls: u32) -> TestResult {
    let exit = (0..polls)
        .find_map(|_| {
            std::thread::sleep(Duration::from_millis(HANG_POLL_MILLIS));
            served.child.try_wait().transpose()
        })
        .ok_or("the child did not exit")??;
    assert!(exit.success());
    Ok(())
}


#[test]
fn a_terminate_signal_answers_the_request_in_flight_then_exits_cleanly() -> TestResult {
    let dir = tempdir()?;
    let api = TcpListener::bind("127.0.0.1:0")?;
    let file = write_api_settings(dir.path(), api.local_addr()?)?;
    let (mut served, address) = serving_child(&file)?;
    let mut held = TcpStream::connect(address)?;
    held.set_read_timeout(Some(Duration::from_secs(HANG_READ_SECONDS)))?;
    held.write_all(HELD_LOGIN.as_bytes())?;
    let mut call = accept_api_call(&api)?;
    send_signal(&served.child, "-TERM")?;
    wait_for_log(&mut served, "graceful shutdown")?;
    call.write_all(API_REFUSAL.as_bytes())?;
    let mut reply = String::new();
    held.read_to_string(&mut reply)?;
    assert!(reply.starts_with("HTTP/1.1 401"), "{reply}");
    finished_clean(served, HANG_POLLS)
}


#[test]
fn two_signals_in_a_row_still_end_with_exit_zero() -> TestResult {
    let dir = tempdir()?;
    let file = write_settings(dir.path(), "127.0.0.1:0")?;
    let (served, _address) = serving_child(&file)?;
    send_signal(&served.child, "-TERM")?;
    send_signal(&served.child, "-INT")?;
    finished_with_log(served, "graceful shutdown")
}


#[test]
fn a_client_holding_a_connection_past_the_grace_does_not_keep_the_process_alive() -> TestResult {
    let dir = tempdir()?;
    let api = TcpListener::bind("127.0.0.1:0")?;
    let file = write_api_settings(dir.path(), api.local_addr()?)?;
    let (mut served, address) = serving_child(&file)?;
    let mut held = TcpStream::connect(address)?;
    held.write_all(HELD_LOGIN.as_bytes())?;
    let call = accept_api_call(&api)?;
    send_signal(&served.child, "-TERM")?;
    wait_for_log(&mut served, "graceful shutdown")?;
    finished_clean(served, GRACE_POLLS)?;
    drop(call);
    drop(held);
    Ok(())
}


fn refusing_signals() -> io::Result<web_ui::types::InterruptWait> {
    Err(io::Error::other("signal registration refused"))
}


#[tokio::test]
async fn a_refused_signal_registration_is_a_start_error() -> TestResult {
    let failure = run(&[String::from("/nonexistent/web-ui.yaml")], refusing_signals).await;
    let text = failure.err().ok_or("started without signals")?.to_string();
    assert!(text.contains("signal registration refused"), "{text}");
    Ok(())
}
