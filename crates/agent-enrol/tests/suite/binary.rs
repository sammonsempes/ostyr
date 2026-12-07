use crate::serve::{body_of, world};
use crate::support::{CODE, PLAIN_CSR};
use serde_json::Value;
use std::error::Error;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::sync::mpsc::{channel, RecvTimeoutError, Sender};
use std::thread::{spawn, JoinHandle};
use std::time::Duration;
use tokio::runtime::Runtime;


pub const PROGRAM: &str = env!("CARGO_BIN_EXE_ostyr-agent-enrol");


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


pub fn guarded_start(arguments: &[&str]) -> Result<Guarded, Box<dyn Error>> {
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


fn failing(arguments: &[&str], needle: &str) -> Result<(), Box<dyn Error>> {
    let mut running = guarded_start(arguments)?;
    let mut text = String::new();
    running.child.stderr.take().ok_or("no stderr")?.read_to_string(&mut text)?;
    let mut printed = String::new();
    running.child.stdout.take().ok_or("no stdout")?.read_to_string(&mut printed)?;
    assert_eq!(running.child.wait()?.code(), Some(1), "{text}");
    assert!(text.contains(needle), "{text}");
    assert_eq!(printed, "");
    Ok(())
}


#[test]
fn the_binary_refuses_bad_arguments_and_settings_with_exit_one() -> Result<(), Box<dyn Error>> {
    failing(&[], "usage: ostyr-agent-enrol")?;
    failing(&["issue-code", "-x"], "the tenant name is refused")?;
    failing(&["--settings", "/nonexistent/enrol.yaml", "issue-code", "acme"], "settings:")
}


const SERVING_MARKER: &str = "\"serving\"";


fn serving_address(line: &str) -> Result<Option<SocketAddr>, Box<dyn Error>> {
    if line.contains(SERVING_MARKER) {
        let json: Value = serde_json::from_str(line)?;
        Ok(Some(json.get("address").and_then(Value::as_str).ok_or("no address")?.parse()?))
    } else {
        Ok(None)
    }
}


fn address_of(reader: &mut BufReader<ChildStdout>) -> Result<SocketAddr, Box<dyn Error>> {
    reader
        .by_ref()
        .lines()
        .map(|line| serving_address(&line?))
        .find_map(Result::transpose)
        .ok_or("the child ended before it served")?
}


#[test]
fn the_binary_serves_one_enrolment_and_stops_on_sigterm_with_exit_zero() -> Result<(), Box<dyn Error>> {
    let runtime = Runtime::new()?;
    let environment = runtime.block_on(world())?;
    let arguments: Vec<&str> = environment.arguments.iter().map(String::as_str).collect();
    let mut running = guarded_start(&arguments)?;
    let mut reader = BufReader::new(running.child.stdout.take().ok_or("no stdout")?);
    let address = address_of(&mut reader)?;
    let body = body_of("acme", CODE, PLAIN_CSR);
    let request = format!(
        "POST /enrol/device HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let mut stream = TcpStream::connect(address)?;
    stream.write_all(request.as_bytes())?;
    let mut reply = String::new();
    stream.read_to_string(&mut reply)?;
    assert!(reply.starts_with("HTTP/1.1 200") && reply.contains("BEGIN CERTIFICATE"), "{reply}");
    let status = Command::new("kill").arg("-TERM").arg(running.child.id().to_string()).status()?;
    assert!(status.success());
    let mut rest = String::new();
    reader.read_to_string(&mut rest)?;
    assert!(running.child.wait()?.success(), "{rest}");
    Ok(())
}


#[test]
fn the_binary_refuses_a_bad_serve_command_with_exit_one() -> Result<(), Box<dyn Error>> {
    failing(&["serve"], "usage: ostyr-agent-enrol serve")?;
    failing(&["serve", "/nonexistent/module.yaml", "/nonexistent/service.yaml"], "settings:")
}
