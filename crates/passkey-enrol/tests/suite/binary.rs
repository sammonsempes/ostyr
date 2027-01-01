use crate::serve::{env, HANG_GUARD};
use serde_json::Value;
use std::error::Error;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::sync::mpsc::{channel, RecvTimeoutError, Sender};
use std::thread::{spawn, JoinHandle};
use tempfile::tempdir;
use tokio::runtime::Runtime;


const PROGRAM: &str = env!("CARGO_BIN_EXE_ostyr-passkey-enrol");


const SERVING_MARKER: &str = "\"serving\"";


const PAGE_REQUEST: &str = "GET /enrol HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";


struct Guarded {
    child: Child,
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


fn guarded_start(arguments: &[String]) -> Result<Guarded, Box<dyn Error>> {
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
                Ok(status) => tracing::debug!(%status, "the hang guard killed a stuck service"),
                Err(error) => tracing::debug!(%error, "the hang guard could not kill the service"),
            }
        }
    });
    Ok(Guarded {
        child,
        disarm,
        _guard: guard,
    })
}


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
fn the_binary_serves_the_page_and_stops_on_sigterm_with_exit_zero() -> Result<(), Box<dyn Error>> {
    let dir = tempdir()?;
    let runtime = Runtime::new()?;
    let environment = runtime.block_on(env(dir.path()))?;
    let mut running = guarded_start(&environment.arguments)?;
    let mut reader = BufReader::new(running.child.stdout.take().ok_or("no stdout")?);
    let address = address_of(&mut reader)?;
    let mut stream = TcpStream::connect(address)?;
    stream.write_all(PAGE_REQUEST.as_bytes())?;
    let mut reply = String::new();
    stream.read_to_string(&mut reply)?;
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    let status = Command::new("kill").arg("-TERM").arg(running.child.id().to_string()).status()?;
    assert!(status.success());
    let mut rest = String::new();
    reader.read_to_string(&mut rest)?;
    assert!(running.child.wait()?.success(), "{rest}");
    Ok(())
}


fn failing(arguments: &[String], needle: &str) -> Result<(), Box<dyn Error>> {
    let mut running = guarded_start(arguments)?;
    let mut text = String::new();
    running.child.stderr.take().ok_or("no stderr")?.read_to_string(&mut text)?;
    assert_eq!(running.child.wait()?.code(), Some(1), "{text}");
    assert!(text.contains(needle), "{text}");
    Ok(())
}


#[test]
fn the_binary_refuses_bad_arguments_and_settings_with_exit_one() -> Result<(), Box<dyn Error>> {
    failing(&[], "usage: ostyr-passkey-enrol")?;
    let dir = tempdir()?;
    let runtime = Runtime::new()?;
    let environment = runtime.block_on(env(dir.path()))?;
    let arguments = environment.arguments.clone();
    let enrol = dir.path().join("enrol.yaml");
    let shipped = fs::read_to_string(&enrol)?;
    fs::write(&enrol, shipped.replace("280000000000000002", "280000000000000001"))?;
    failing(&arguments, "two tenants share one organisation")
}


fn command_run(arguments: &[String]) -> Result<(Option<i32>, String, String), Box<dyn Error>> {
    let mut running = guarded_start(arguments)?;
    let mut out = String::new();
    let mut err = String::new();
    running.child.stdout.take().ok_or("no stdout")?.read_to_string(&mut out)?;
    running.child.stderr.take().ok_or("no stderr")?.read_to_string(&mut err)?;
    Ok((running.child.wait()?.code(), out, err))
}


#[test]
fn the_binary_runs_a_command_with_stdout_clean_and_one_fixed_stderr_line_on_refusal() -> Result<(), Box<dyn Error>> {
    let (code, out, err) = command_run(&["issue".to_owned()])?;
    assert_eq!((code, out.as_str()), (Some(1), ""));
    assert!(err.starts_with("usage: ostyr-passkey-enrol issue|revoke"), "{err}");
    assert_eq!(err.lines().count(), 1);
    let dir = tempdir()?;
    let runtime = Runtime::new()?;
    let environment = runtime.block_on(env(dir.path()))?;
    let mut arguments = vec!["revoke".to_owned()];
    arguments.extend(environment.arguments.iter().cloned());
    arguments.push("initech".to_owned());
    arguments.push("280000000000000001".to_owned());
    let (unknown_code, unknown_out, unknown_err) = command_run(&arguments)?;
    assert_eq!((unknown_code, unknown_out.as_str()), (Some(1), ""));
    assert!(unknown_err.contains("not in the enrolment settings"), "{unknown_err}");
    Ok(())
}


#[test]
fn the_binary_revokes_through_the_real_store_audit_and_lock_with_nothing_on_stdout() -> Result<(), Box<dyn Error>> {
    let dir = tempdir()?;
    let runtime = Runtime::new()?;
    let mut environment = runtime.block_on(env(dir.path()))?;
    let mut arguments = vec!["revoke".to_owned()];
    arguments.extend(environment.arguments.iter().cloned());
    arguments.push("acme".to_owned());
    arguments.push("280000000000000001".to_owned());
    let (code, out, err) = command_run(&arguments)?;
    assert_eq!((code, out.as_str()), (Some(0), ""), "{err}");
    let log = fs::read_to_string(dir.path().join("audit-cli.log"))?;
    assert!(log.contains("enrol.revoke") && log.contains("passkey-enrol-cli"), "{log}");
    assert!(!dir.path().join("audit.log").exists());
    let seen = std::iter::repeat_with(|| environment.fake.statements.try_recv())
        .take_while(Result::is_ok)
        .count();
    assert!(seen > 0);
    Ok(())
}
