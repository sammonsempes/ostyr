use crate::common::types::{Failure, TestResult};
use connector_manifest::launcher::{launch, launch_with, launcher_exit, LauncherError};
use connector_manifest::relay::{
    bridge, note, parse_mode, relay_exit, serve_one, serve_relay_observed, Mode, MAX_RELAY_ACCEPTS, MAX_RELAY_CONNECTIONS,
};
use rustix::process::{kill_process, Pid, Signal};
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::fd::AsFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;


const RELAY: &str = env!("CARGO_BIN_EXE_ostyr-egress-relay");


const LAUNCHER: &str = env!("CARGO_BIN_EXE_ostyr-seccomp-launch");


const ENOSYS: i32 = 38;


const THROUGH: &[u8] = b"through the relay";


const AGAIN: &[u8] = b"again";


const SEVEN: usize = 7;


const TWO_ACCEPTS: usize = 2;


const HANG_GUARD: Duration = Duration::from_secs(30);


const USAGE_CODE: i32 = 2;


const FAILURE_CODE: i32 = 126;


const RELAY_FAILURE: i32 = 1;


const POLLS: usize = 400;


const POLL_STEP: Duration = Duration::from_millis(25);


const PROBE: &str = r#"
import ctypes, os, threading, subprocess, json
libc = ctypes.CDLL(None, use_errno=True)
def call(number, *arguments):
    result = libc.syscall(number, *arguments)
    return [result, ctypes.get_errno()]
out = {}
out["unshare_user"] = call(272, 0x10000000)
out["unshare_files"] = call(272, 0x400)
out["setns"] = call(308, -1, 0)
out["mount"] = call(165, 0, 0, 0, 0, 0)
out["umount2"] = call(166, 0, 0)
out["pivot_root"] = call(155, 0, 0)
out["ptrace"] = call(101, 16, 1, 0, 0)
out["process_vm_readv"] = call(310, 1, 0, 0, 0, 0, 0)
out["process_vm_writev"] = call(311, 1, 0, 0, 0, 0, 0)
out["move_mount"] = call(429, -1, 0, -1, 0, 0)
out["fsopen"] = call(430, 0, 0)
out["fsconfig"] = call(431, -1, 0, 0, 0, 0)
out["fsmount"] = call(432, -1, 0, 0)
out["fspick"] = call(433, -1, 0, 0)
out["mount_setattr"] = call(442, -1, 0, 0, 0, 0)
out["io_uring_setup"] = call(425, 1, 0)
out["io_uring_enter"] = call(426, -1, 0, 0, 0, 0, 0)
out["io_uring_register"] = call(427, -1, 0, 0, 0)
out["clone3"] = call(435, 0, 0)
out["open_tree"] = call(428, -1, 0, 0)
out["clone_newnet"] = call(56, 0x40000000, 0, 0, 0, 0)
out["clone_newuser"] = call(56, 0x10000000, 0, 0, 0, 0)
out["clone_newtime"] = call(56, 0x80, 0, 0, 0, 0)
seen = []
thread = threading.Thread(target=lambda: seen.append(1))
thread.start()
thread.join()
out["thread"] = seen
out["subprocess"] = subprocess.run(["/bin/true"]).returncode
out["getpid"] = os.getpid() > 0
print(json.dumps(out))
"#;


fn at(value: &serde_json::Value, name: &str) -> serde_json::Value {
    value.get(name).cloned().unwrap_or(serde_json::Value::Null)
}


/// Kills and reaps its child on drop, so a failed assertion never leaves a process behind.
struct Guard(Child);


impl Drop for Guard {
    fn drop(&mut self) {
        if let Err(error) = self.0.kill() {
            tracing::debug!("the child was already gone: {error}");
        }
        if let Err(error) = self.0.wait() {
            tracing::debug!("the child could not be reaped: {error}");
        }
    }
}


struct FailingSink;


impl Write for FailingSink {
    fn write(&mut self, _bytes: &[u8]) -> io::Result<usize> {
        Err(io::Error::from(io::ErrorKind::BrokenPipe))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


fn exit_code(command: &mut Command) -> Result<Option<i32>, Failure> {
    Ok(command.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).status()?.code())
}


#[cfg(target_arch = "x86_64")]
#[test]
fn the_launcher_refuses_namespaces_mounts_and_ptrace_and_keeps_threads_and_children() -> TestResult {
    let output = Command::new(LAUNCHER).args(["--", "/usr/bin/python3", "-I", "-c", PROBE]).output()?;
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let seen: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    let denied = [
        "unshare_user",
        "unshare_files",
        "setns",
        "mount",
        "umount2",
        "pivot_root",
        "ptrace",
        "process_vm_readv",
        "process_vm_writev",
        "move_mount",
        "fsopen",
        "fsconfig",
        "fsmount",
        "fspick",
        "mount_setattr",
        "io_uring_setup",
        "io_uring_enter",
        "io_uring_register",
        "open_tree",
        "clone_newnet",
        "clone_newuser",
        "clone_newtime",
    ];
    denied
        .iter()
        .for_each(|name| assert_eq!(at(&seen, name), serde_json::json!([-1, 1]), "{name} is refused with EPERM"));
    assert_eq!(
        at(&seen, "clone3"),
        serde_json::json!([-1, ENOSYS]),
        "clone3 is unknown, so the C library falls back to clone"
    );
    assert_eq!(at(&seen, "thread"), serde_json::json!([1]));
    assert_eq!(at(&seen, "subprocess"), serde_json::json!(0));
    assert_eq!(at(&seen, "getpid"), serde_json::json!(true));
    Ok(())
}


#[test]
fn the_launcher_without_a_program_or_with_a_missing_one_fails_with_its_own_codes() -> TestResult {
    assert_eq!(exit_code(&mut Command::new(LAUNCHER))?, Some(USAGE_CODE));
    assert_eq!(
        exit_code(Command::new(LAUNCHER).arg("/bin/true"))?,
        Some(USAGE_CODE),
        "the separator is required"
    );
    assert_eq!(exit_code(Command::new(LAUNCHER).args(["--"]))?, Some(USAGE_CODE));
    assert_eq!(
        exit_code(Command::new(LAUNCHER).args(["--", "/nonexistent/program"]))?,
        Some(FAILURE_CODE)
    );
    assert_eq!(exit_code(Command::new(LAUNCHER).args(["--", "/bin/true"]))?, Some(0));
    assert_eq!(exit_code(Command::new(LAUNCHER).args(["--", "/bin/false"]))?, Some(1));
    Ok(())
}


#[test]
fn the_launcher_failure_is_reported_once_and_a_broken_stderr_is_logged() -> TestResult {
    assert!(matches!(launch(&[]), LauncherError::NoProgram));
    let mut report = Vec::new();
    launcher_exit(&[], &mut report);
    assert!(String::from_utf8(report)?.starts_with("ostyr-seccomp-launch: no program"));
    launcher_exit(&[], &mut FailingSink);
    Ok(())
}


/// The relay ends by itself after its accepts, so its coverage data is written; a hang guard bounds the wait.
fn finish(mut relay: Guard) -> TestResult {
    let status = (0..POLLS).find_map(|_| match relay.0.try_wait() {
        Ok(Some(status)) => Some(Ok(status)),
        Ok(None) => {
            std::thread::sleep(POLL_STEP);
            None
        }
        Err(error) => Some(Err(error)),
    });
    assert!(status.ok_or("the relay did not end after its accepts")??.success());
    Ok(())
}


fn connected(listener: &TcpListener) -> Result<(TcpStream, TcpStream), Failure> {
    let near = TcpStream::connect(listener.local_addr()?)?;
    let (far, _peer) = listener.accept()?;
    Ok((near, far))
}


fn marker_socket(directory: &Path, name: &str) -> PathBuf {
    directory.join(format!("{name}-{}.sock", std::process::id()))
}


fn spawn_serving(listener: &TcpListener, socket: &Path, accepts: usize) -> Result<Guard, Failure> {
    let inherited = listener.as_fd().try_clone_to_owned()?;
    let child = Command::new(RELAY)
        .arg("serve")
        .arg(socket)
        .arg(accepts.to_string())
        .stdin(Stdio::from(inherited))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    Ok(Guard(child))
}


fn echo_proxy(socket: &Path, connections: usize) -> std::thread::JoinHandle<()> {
    let listener = UnixListener::bind(socket);
    std::thread::spawn(move || {
        if let Ok(bound) = listener {
            bound.incoming().take(connections).filter_map(Result::ok).for_each(|stream| {
                std::thread::spawn(move || {
                    let mut source = &stream;
                    let mut sink = &stream;
                    if let Err(error) = io::copy(&mut source, &mut sink) {
                        tracing::debug!("a proxy double ended: {:?}", error.kind());
                    }
                });
            });
        }
    })
}


#[test]
fn the_relay_forwards_bytes_both_ways_to_the_proxy_socket_and_half_closes() -> TestResult {
    let directory = tempfile::tempdir_in(crate::proxy_support::SHM)?;
    let socket = marker_socket(directory.path(), "relay");
    let proxy = echo_proxy(&socket, 1);
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let relay = spawn_serving(&listener, &socket, 1)?;
    drop(listener);
    let mut stream = TcpStream::connect(("127.0.0.1", port))?;
    stream.set_read_timeout(Some(HANG_GUARD))?;
    stream.write_all(THROUGH)?;
    let mut echoed = vec![0u8; THROUGH.len()];
    stream.read_exact(&mut echoed)?;
    assert_eq!(echoed, THROUGH);
    stream.shutdown(std::net::Shutdown::Write)?;
    let mut rest = Vec::new();
    stream.read_to_end(&mut rest)?;
    assert!(rest.is_empty());
    assert!(proxy.join().is_ok());
    finish(relay)
}


#[test]
fn a_connection_whose_proxy_socket_is_gone_is_closed_and_the_relay_keeps_serving() -> TestResult {
    let directory = tempfile::tempdir_in(crate::proxy_support::SHM)?;
    let socket = marker_socket(directory.path(), "missing");
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let relay = spawn_serving(&listener, &socket, TWO_ACCEPTS)?;
    drop(listener);
    let mut first = TcpStream::connect(("127.0.0.1", port))?;
    first.set_read_timeout(Some(HANG_GUARD))?;
    let mut bytes = Vec::new();
    first.read_to_end(&mut bytes)?;
    assert!(bytes.is_empty());
    let proxy = echo_proxy(&socket, 1);
    let mut second = TcpStream::connect(("127.0.0.1", port))?;
    second.set_read_timeout(Some(HANG_GUARD))?;
    second.write_all(AGAIN)?;
    let mut echoed = vec![0u8; AGAIN.len()];
    second.read_exact(&mut echoed)?;
    assert_eq!(echoed, AGAIN);
    drop(second);
    assert!(proxy.join().is_ok());
    finish(relay)
}


#[test]
fn the_relay_serves_at_most_its_cap_of_connections_at_once() -> TestResult {
    let directory = tempfile::tempdir_in(crate::proxy_support::SHM)?;
    let socket = marker_socket(directory.path(), "cap");
    let held = UnixListener::bind(&socket)?;
    let acceptor = std::thread::spawn(move || {
        let streams = held
            .incoming()
            .take(MAX_RELAY_CONNECTIONS)
            .filter_map(Result::ok)
            .collect::<Vec<UnixStream>>();
        (held, streams)
    });
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let relay = spawn_serving(&listener, &socket, MAX_RELAY_CONNECTIONS + 1)?;
    drop(listener);
    let open: Vec<TcpStream> = (0..MAX_RELAY_CONNECTIONS)
        .map(|_| TcpStream::connect(("127.0.0.1", port)))
        .collect::<Result<_, _>>()?;
    let (keeper, accepted) = acceptor.join().map_err(|_| "panicked")?;
    assert_eq!(
        accepted.len(),
        MAX_RELAY_CONNECTIONS,
        "every connection up to the cap reached the proxy socket"
    );
    let mut over = TcpStream::connect(("127.0.0.1", port))?;
    over.set_read_timeout(Some(HANG_GUARD))?;
    let mut bytes = Vec::new();
    let closed = over.read_to_end(&mut bytes);
    assert!(closed.is_ok() && bytes.is_empty() || closed.is_err_and(|error| error.kind() == io::ErrorKind::ConnectionReset));
    drop(open);
    drop(accepted);
    drop(keeper);
    finish(relay)
}


#[test]
fn the_relay_binary_reports_usage_and_a_bind_failure_with_exit_codes() -> TestResult {
    assert_eq!(exit_code(&mut Command::new(RELAY))?, Some(USAGE_CODE));
    assert_eq!(exit_code(Command::new(RELAY).args(["start", "127.0.0.1:1"]))?, Some(USAGE_CODE));
    assert_eq!(exit_code(Command::new(RELAY).args(["serve"]))?, Some(USAGE_CODE));
    let taken = TcpListener::bind("127.0.0.1:0")?;
    let address = taken.local_addr()?.to_string();
    assert_eq!(
        exit_code(Command::new(RELAY).args(["start", &address, "/nonexistent/socket"]))?,
        Some(RELAY_FAILURE)
    );
    assert_eq!(
        exit_code(Command::new(RELAY).args(["start", "not an address", "/nonexistent/socket"]))?,
        Some(RELAY_FAILURE)
    );
    Ok(())
}


fn serving_pids(marker: &str) -> Result<Vec<i32>, Failure> {
    let entries: Vec<std::fs::DirEntry> = std::fs::read_dir("/proc")?.collect::<Result<_, _>>()?;
    Ok(entries
        .iter()
        .filter_map(|entry| entry.file_name().to_string_lossy().parse::<i32>().ok())
        .filter(|pid| std::fs::read(format!("/proc/{pid}/cmdline")).is_ok_and(|line| String::from_utf8_lossy(&line).contains(marker)))
        .collect())
}


#[test]
fn a_started_relay_returns_at_once_and_leaves_one_detached_server() -> TestResult {
    let directory = tempfile::tempdir_in(crate::proxy_support::SHM)?;
    let socket = marker_socket(directory.path(), "start");
    let marker = socket.display().to_string();
    let status = Command::new(RELAY)
        .args(["start", "127.0.0.1:0"])
        .arg(&socket)
        .stdin(Stdio::null())
        .status()?;
    assert!(status.success());
    let found = (0..POLLS).find_map(|_| match serving_pids(&marker) {
        Ok(pids) if !pids.is_empty() => Some(pids),
        _ => {
            std::thread::sleep(POLL_STEP);
            None
        }
    });
    let pids = found.ok_or("no detached server appeared")?;
    assert_eq!(pids.len(), 1);
    pids.iter().try_for_each(|pid| -> TestResult {
        let target = Pid::from_raw(*pid).ok_or("pid 0")?;
        Ok(kill_process(target, Signal::KILL)?)
    })?;
    assert_eq!(
        parse_mode(&["start".into(), "127.0.0.1:1".into(), "/x".into()]),
        Some(Mode::Start {
            listen: "127.0.0.1:1".into(),
            socket: "/x".into()
        })
    );
    assert_eq!(
        parse_mode(&["serve".into(), "/x".into()]),
        Some(Mode::Serve {
            socket: "/x".into(),
            accepts: MAX_RELAY_ACCEPTS
        })
    );
    assert_eq!(
        parse_mode(&["serve".into(), "/x".into(), "7".into()]),
        Some(Mode::Serve {
            socket: "/x".into(),
            accepts: SEVEN
        })
    );
    assert_eq!(parse_mode(&["serve".into(), "/x".into(), "many".into()]), None);
    assert_eq!(parse_mode(&["serve".into()]), None);
    relay_exit(&[], &mut FailingSink);
    relay_exit(&[], &mut Vec::new());
    Ok(())
}


#[test]
fn the_relay_functions_bridge_refuse_and_count_in_process() -> TestResult {
    let directory = tempfile::tempdir_in(crate::proxy_support::SHM)?;
    let socket = marker_socket(directory.path(), "inproc");
    let proxy = echo_proxy(&socket, 1);
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let mut client = TcpStream::connect(listener.local_addr()?)?;
    client.set_read_timeout(Some(HANG_GUARD))?;
    let (served, _address) = listener.accept()?;
    let path = socket.clone();
    let bridged = std::thread::spawn(move || bridge(served, &path));
    client.write_all(b"in process")?;
    let mut echoed = vec![0u8; b"in process".len()];
    client.read_exact(&mut echoed)?;
    assert_eq!(echoed, b"in process");
    client.shutdown(std::net::Shutdown::Write)?;
    assert!(bridged.join().map_err(|_| "panicked")?.is_ok());
    assert!(proxy.join().is_ok());
    let (full_client, full_server) = connected(&listener)?;
    let live = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(MAX_RELAY_CONNECTIONS));
    assert!(serve_one(Ok(full_server), &socket, &live).is_none(), "over the cap nothing is started");
    assert_eq!(live.load(std::sync::atomic::Ordering::SeqCst), MAX_RELAY_CONNECTIONS);
    assert!(serve_one(Err(io::Error::from(io::ErrorKind::ConnectionAborted)), &socket, &live).is_none());
    let (refused_client, refused_server) = connected(&listener)?;
    assert!(bridge(refused_server, &directory.path().join("absent.sock")).is_err());
    note(Err(io::Error::from(io::ErrorKind::NotConnected)));
    drop((full_client, refused_client));
    Ok(())
}


fn broken_installer() -> Result<(), LauncherError> {
    Err(LauncherError::NoProgram)
}


#[test]
fn a_refused_filter_installation_is_returned_and_nothing_is_executed() -> TestResult {
    let refused = launch_with(&["--".to_owned(), "/bin/true".to_owned()], broken_installer);
    assert!(matches!(refused, LauncherError::NoProgram));
    let wrong_separator = launch_with(&["x".to_owned(), "/bin/true".to_owned()], broken_installer);
    assert!(matches!(wrong_separator, LauncherError::NoProgram));
    assert_eq!(parse_mode(&["bogus".into(), "a".into(), "b".into()]), None);
    Ok(())
}


const SEQUENTIAL_CONNECTIONS: usize = 2_000;


const RETAINED_BOUND: usize = 2 * MAX_RELAY_CONNECTIONS;


#[test]
fn a_relay_serving_thousands_of_sequential_connections_retains_a_bounded_set_of_bridges() -> TestResult {
    let directory = tempfile::tempdir_in(crate::proxy_support::SHM)?;
    let socket = marker_socket(directory.path(), "bounded");
    let proxy = echo_proxy(&socket, SEQUENTIAL_CONNECTIONS);
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let peak = Arc::new(AtomicUsize::new(0));
    let (observed, path) = (Arc::clone(&peak), socket.clone());
    let relay = std::thread::spawn(move || serve_relay_observed(&listener, &path, SEQUENTIAL_CONNECTIONS, &observed));
    (0..SEQUENTIAL_CONNECTIONS).try_for_each(|_| -> TestResult {
        let mut stream = TcpStream::connect(("127.0.0.1", port))?;
        stream.set_read_timeout(Some(HANG_GUARD))?;
        stream.write_all(AGAIN)?;
        let mut echoed = vec![0u8; AGAIN.len()];
        stream.read_exact(&mut echoed)?;
        assert_eq!(echoed, AGAIN);
        Ok(())
    })?;
    assert!(relay.join().is_ok());
    assert!(proxy.join().is_ok());
    let retained = peak.load(Ordering::SeqCst);
    assert!(retained > 0 && retained <= RETAINED_BOUND, "retained {retained} handles");
    Ok(())
}
