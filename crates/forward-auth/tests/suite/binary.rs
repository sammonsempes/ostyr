use crate::fixture::{cookie_for, world, WIKI};
use crate::types::TestResult;
use forward_auth::serve::unix_now;
use forward_auth::session::COOKIE_NAME;
use serde_json::Value;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{channel, RecvTimeoutError, Sender};
use std::thread::{spawn, JoinHandle};
use std::time::Duration;


pub const PROGRAM: &str = env!("CARGO_BIN_EXE_ostyr-forward-auth");


const HANG_GUARD: Duration = Duration::from_secs(600);


pub struct Guarded {
    pub child: Child,
    disarm: Sender<()>,
    _guard: JoinHandle<()>,
}


impl Drop for Guarded {
    fn drop(&mut self) {
        if let Err(error) = self.disarm.send(()) {
            tracing::debug!(%error, "the hang guard had already ended");
        }
        if let Err(error) = self.child.kill() {
            tracing::debug!(%error, "the child had already ended");
        }
        if let Err(error) = self.child.wait() {
            tracing::debug!(%error, "the child could not be reaped");
        }
    }
}


pub fn guarded_start(arguments: &[&str]) -> Result<Guarded, Box<dyn std::error::Error>> {
    let child = Command::new(PROGRAM)
        .args(arguments)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let (disarm, armed) = channel();
    let pid = child.id();
    let guard = spawn(move || {
        if armed.recv_timeout(HANG_GUARD) == Err(RecvTimeoutError::Timeout) {
            match Command::new("kill").arg("-KILL").arg(pid.to_string()).status() {
                Ok(status) => tracing::debug!(%status, "the hang guard killed a stuck command"),
                Err(error) => tracing::debug!(%error, "the hang guard could not kill the command"),
            }
        }
    });
    Ok(Guarded {
        child,
        disarm,
        _guard: guard,
    })
}


#[test]
fn the_binary_refuses_bad_arguments_with_exit_one() -> TestResult {
    let mut running = guarded_start(&[])?;
    let mut text = String::new();
    running.child.stderr.take().ok_or("no stderr")?.read_to_string(&mut text)?;
    assert_eq!(running.child.wait()?.code(), Some(1), "{text}");
    assert!(text.contains("usage: ostyr-forward-auth"), "{text}");
    Ok(())
}


#[test]
fn the_binary_serves_the_verify_route_and_stops_on_sigterm_with_exit_zero() -> TestResult {
    let environment = world()?;
    let arguments: Vec<&str> = environment.arguments.iter().map(String::as_str).collect();
    let mut running = guarded_start(&arguments)?;
    let mut reader = BufReader::new(running.child.stdout.take().ok_or("no stdout")?);
    let address = reader
        .by_ref()
        .lines()
        .map(|line| -> Result<Option<String>, Box<dyn std::error::Error>> {
            let text = line?;
            if text.contains("\"serving\"") {
                let json: Value = serde_json::from_str(&text)?;
                Ok(json.get("address").and_then(Value::as_str).map(str::to_owned))
            } else {
                Ok(None)
            }
        })
        .find_map(Result::transpose)
        .ok_or("the child ended before it served")??;
    let minted = cookie_for(&environment, "alice", &["staff"], WIKI, unix_now())?;
    let request = format!(
        "GET /verify HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nForwarded: for=203.0.113.9\r\nX-Forwarded-Host: {WIKI}\r\nX-Forwarded-Uri: /\r\nX-Forwarded-Method: GET\r\nCookie: {COOKIE_NAME}={minted}\r\n\r\n"
    );
    let mut stream = TcpStream::connect(address)?;
    stream.write_all(request.as_bytes())?;
    let mut reply = String::new();
    stream.read_to_string(&mut reply)?;
    assert!(
        reply.starts_with("HTTP/1.1 200") && reply.to_ascii_lowercase().contains("remote-user: alice"),
        "{reply}"
    );
    let status = Command::new("kill").arg("-TERM").arg(running.child.id().to_string()).status()?;
    assert!(status.success());
    let mut rest = String::new();
    reader.read_to_string(&mut rest)?;
    assert!(running.child.wait()?.success(), "{rest}");
    Ok(())
}
