#![cfg(target_os = "linux")]

use connector_manifest::egress::parse_entry;
use connector_manifest::proxy::{default_limits, serve_egress, std_spawn, stop_egress, EgressHost, EgressPolicy};
use std::error::Error;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::Arc;
use std::time::Duration;


const DNS_ANSWER: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(8, 8, 8, 8));


const HANG_GUARD: Duration = Duration::from_secs(30);


const REFUSED_CONNECTIONS: usize = 3;


const OK_HEAD_BYTES: usize = 39;


const POLLS: usize = 400;


const STABLE_READINGS: usize = 4;


const POLL_STEP: Duration = Duration::from_millis(25);


fn counted(path: &str) -> Result<usize, Box<dyn Error>> {
    Ok(std::fs::read_dir(path)?.count())
}


/// The thread count once it stayed the same for several readings (a thread still ending is not part of the baseline).
fn settled_tasks() -> Result<usize, Box<dyn Error>> {
    let mut previous = counted("/proc/self/task")?;
    let mut steady = 0;
    let stable = (0..POLLS).find_map(|_| {
        std::thread::sleep(POLL_STEP);
        match counted("/proc/self/task") {
            Ok(now) if now == previous => {
                steady += 1;
                (steady >= STABLE_READINGS).then_some(now)
            }
            Ok(now) => {
                previous = now;
                steady = 0;
                None
            }
            Err(_) => None,
        }
    });
    Ok(stable.ok_or("the thread count never settled")?)
}


/// One proxy with refused connections, one open tunnel and a stop; the upstream peer is held by the test thread, so no helper thread of the test exists.
fn one_round(directory: &std::path::Path, listener: &TcpListener) -> Result<(), Box<dyn Error>> {
    let target = listener.local_addr()?;
    let path = directory.join("p.sock");
    let policy = EgressPolicy {
        entries: vec![parse_entry("api.example.com").ok_or("entry")?],
        ..EgressPolicy::default()
    };
    let host = EgressHost {
        resolve: Arc::new(|_name: &str| Ok(vec![DNS_ANSWER])),
        connect: Arc::new(move |_address: SocketAddr, _limit: Duration| TcpStream::connect(target)),
        spawn: std_spawn,
    };
    let mut server = serve_egress(UnixListener::bind(&path)?, policy, host, default_limits())?;
    (0..REFUSED_CONNECTIONS).try_for_each(|_| -> Result<(), Box<dyn Error>> {
        let mut refused = UnixStream::connect(&path)?;
        refused.set_read_timeout(Some(HANG_GUARD))?;
        refused.write_all(b"CONNECT other.example.com:443 HTTP/1.1\r\n\r\n")?;
        let mut reply = Vec::new();
        refused.read_to_end(&mut reply)?;
        Ok(())
    })?;
    let mut tunnel = UnixStream::connect(&path)?;
    tunnel.set_read_timeout(Some(HANG_GUARD))?;
    tunnel.write_all(b"CONNECT api.example.com:443 HTTP/1.1\r\n\r\n")?;
    let mut head = [0u8; OK_HEAD_BYTES];
    tunnel.read_exact(&mut head)?;
    let (peer, _address) = listener.accept()?;
    stop_egress(&mut server);
    drop(server);
    drop(peer);
    drop(tunnel);
    std::fs::remove_file(&path)?;
    Ok(())
}


#[test]
fn a_stopped_proxy_leaves_no_thread_and_no_descriptor_behind() -> Result<(), Box<dyn Error>> {
    let directory = tempfile::tempdir()?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    one_round(directory.path(), &listener)?;
    let tasks = settled_tasks()?;
    let descriptors = counted("/proc/self/fd")?;
    one_round(directory.path(), &listener)?;
    one_round(directory.path(), &listener)?;
    let after = settled_tasks()?;
    assert_eq!(after, tasks, "every proxy thread is gone");
    assert_eq!(counted("/proc/self/fd")?, descriptors, "every proxy socket was closed");
    Ok(())
}
