use crate::nats_stub::matches;
use crate::types::TestError;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::spawn;
use std::time::Duration;


const MAX_FRAMES: usize = 100_000;


const WAIT_SECONDS: u64 = 60;


const TERMINATOR: usize = 2;


/// The gateway's receipt for one message of `shell.in`: the kind alone.
pub const RECEIPT: &[u8] = &[3];


const INFO_LINE: &str = "INFO {\"server_id\":\"claim-wire\",\"server_name\":\"claim-wire\",\"version\":\"2.10.0\",\"proto\":1,\"headers\":true,\"max_payload\":1048576}\r\n";


pub struct Subscription {
    pub socket: Arc<Mutex<TcpStream>>,
    pub pattern: String,
    pub sid: String,
}


#[derive(Default)]
pub struct Wire {
    pub connections: usize,
    pub closed: usize,
    pub subscriptions: Vec<Subscription>,
    pub published: Vec<(String, Vec<u8>)>,
    pub sockets: Vec<TcpStream>,
    pub echo: bool,
    pub refusing: bool,
    pub mute: bool,
    pub withheld: Vec<String>,
    pub receipted: Vec<String>,
}


pub struct Hub {
    pub state: Mutex<Wire>,
    pub changed: Condvar,
}


pub struct Server {
    pub port: u16,
    pub hub: Arc<Hub>,
}


pub fn lock(hub: &Hub) -> MutexGuard<'_, Wire> {
    hub.state.lock().unwrap_or_else(PoisonError::into_inner)
}


pub fn subjects(hub: &Hub) -> Vec<String> {
    lock(hub).subscriptions.iter().map(|held| held.pattern.clone()).collect()
}


fn write_line(socket: &Mutex<TcpStream>, bytes: &[u8]) -> io::Result<()> {
    let mut held = socket.lock().unwrap_or_else(PoisonError::into_inner);
    held.write_all(bytes)?;
    held.flush()
}


fn part<'a>(parts: &[&'a str], index: usize) -> io::Result<&'a str> {
    parts.get(index).copied().ok_or_else(|| io::Error::other("short frame"))
}


fn step(reader: &mut BufReader<TcpStream>, socket: &Arc<Mutex<TcpStream>>, hub: &Hub) -> io::Result<()> {
    let mut line = String::new();
    if reader.read_line(&mut line)? == 0 {
        Err(io::ErrorKind::UnexpectedEof.into())
    } else {
        let parts: Vec<&str> = line.trim_end().split(' ').collect();
        match part(&parts, 0)? {
            "PING" => write_line(socket, b"PONG\r\n"),
            "SUB" => {
                lock(hub).subscriptions.push(Subscription {
                    socket: Arc::clone(socket),
                    pattern: part(&parts, 1)?.to_owned(),
                    sid: part(&parts, parts.len() - 1)?.to_owned(),
                });
                hub.changed.notify_all();
                Ok(())
            }
            "PUB" => {
                let size: usize = part(&parts, parts.len() - 1)?.parse().map_err(io::Error::other)?;
                let mut body = vec![0; size + TERMINATOR];
                reader.read_exact(&mut body)?;
                body.truncate(size);
                let subject = part(&parts, 1)?.to_owned();
                let echoing = lock(hub).echo;
                answer_as_the_gateway(hub, &subject);
                lock(hub).published.push((subject.clone(), body.clone()));
                hub.changed.notify_all();
                if echoing {
                    echo_to_subscribers(hub, &subject, &body)
                } else {
                    Ok(())
                }
            }
            _ => Ok(()),
        }
    }
}


/// A real gateway answers each message of `shell.in` with one receipt on `shell.out`, unless the test withholds those of a session. It leaves before the message is recorded, so whoever sees the message injects after it.
fn answer_as_the_gateway(hub: &Hub, subject: &str) {
    let held = lock(hub).withheld.iter().any(|session| subject.ends_with(session.as_str()));
    if let Some(rest) = subject.strip_prefix("shell.in.").filter(|_rest| !held) {
        match echo_to_subscribers(hub, &format!("shell.out.{rest}"), RECEIPT) {
            Ok(()) => lock(hub).receipted.push(subject.to_owned()),
            Err(error) => tracing::debug!(%error, "the platform left before its receipt"),
        }
    }
}


fn echo_to_subscribers(hub: &Hub, subject: &str, body: &[u8]) -> io::Result<()> {
    let targets: Vec<(Arc<Mutex<TcpStream>>, String)> = lock(hub)
        .subscriptions
        .iter()
        .filter(|held| matches(&held.pattern, subject))
        .map(|held| (Arc::clone(&held.socket), held.sid.clone()))
        .collect();
    targets.iter().try_for_each(|(socket, sid)| {
        let mut bytes = format!("MSG {subject} {sid} {}\r\n", body.len()).into_bytes();
        bytes.extend_from_slice(body);
        bytes.extend_from_slice(b"\r\n");
        write_line(socket, &bytes)
    })
}


fn serve(stream: TcpStream, hub: &Hub) -> io::Result<()> {
    let socket = Arc::new(Mutex::new(stream.try_clone()?));
    {
        let mut state = lock(hub);
        state.connections += 1;
        state.sockets.push(stream.try_clone()?);
    }
    hub.changed.notify_all();
    if lock(hub).refusing {
        stream.shutdown(Shutdown::Both)?;
    }
    if !lock(hub).mute {
        write_line(&socket, INFO_LINE.as_bytes())?;
    }
    let mut reader = BufReader::new(stream);
    (0..MAX_FRAMES).try_for_each(|_| step(&mut reader, &socket, hub))
}


pub fn start_wire() -> io::Result<Server> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let hub = Arc::new(Hub {
        state: Mutex::new(Wire::default()),
        changed: Condvar::new(),
    });
    let accepting = Arc::clone(&hub);
    spawn(move || {
        listener.incoming().for_each(|accepted| match accepted {
            Ok(stream) => {
                let connection_hub = Arc::clone(&accepting);
                spawn(move || {
                    if let Err(error) = serve(stream, &connection_hub) {
                        tracing::debug!(%error, "the claim wire connection ended");
                    }
                    lock(&connection_hub).closed += 1;
                    connection_hub.changed.notify_all();
                });
            }
            Err(error) => tracing::debug!(%error, "the claim wire accept failed"),
        });
    });
    Ok(Server { port, hub })
}


pub fn wait_for(server: &Server, condition: impl Fn(&Wire) -> bool) -> Result<(), TestError> {
    wait_within(server, Duration::from_secs(WAIT_SECONDS), condition)
}


pub fn wait_within(server: &Server, limit: Duration, condition: impl Fn(&Wire) -> bool) -> Result<(), TestError> {
    let guard = lock(&server.hub);
    let (_released, outcome) = server
        .hub
        .changed
        .wait_timeout_while(guard, limit, |state| !condition(state))
        .map_err(|_poisoned| "poisoned")?;
    if outcome.timed_out() {
        Err("the claim wire condition was not reached".into())
    } else {
        Ok(())
    }
}


pub fn inject(server: &Server, subject: &str, reply: Option<&str>, payload: &[u8]) -> Result<usize, TestError> {
    let targets: Vec<(Arc<Mutex<TcpStream>>, String)> = lock(&server.hub)
        .subscriptions
        .iter()
        .filter(|held| matches(&held.pattern, subject))
        .map(|held| (Arc::clone(&held.socket), held.sid.clone()))
        .collect();
    targets.iter().try_for_each(|(socket, sid)| {
        let head = format!(
            "MSG {subject} {sid} {}{}\r\n",
            reply.map_or(String::new(), |text| format!("{text} ")),
            payload.len()
        );
        let mut bytes = head.into_bytes();
        bytes.extend_from_slice(payload);
        bytes.extend_from_slice(b"\r\n");
        write_line(socket, &bytes)
    })?;
    Ok(targets.len())
}


pub fn inject_burst(server: &Server, subject: &str, reply: &str, payload: &[u8], count: usize) -> Result<usize, TestError> {
    let targets: Vec<(Arc<Mutex<TcpStream>>, String)> = lock(&server.hub)
        .subscriptions
        .iter()
        .filter(|held| matches(&held.pattern, subject))
        .map(|held| (Arc::clone(&held.socket), held.sid.clone()))
        .collect();
    targets.iter().try_for_each(|(socket, sid)| {
        let one = [
            format!("MSG {subject} {sid} {reply} {}\r\n", payload.len()).into_bytes(),
            payload.to_vec(),
            b"\r\n".to_vec(),
        ]
        .concat();
        write_line(socket, &one.repeat(count))
    })?;
    Ok(targets.len())
}


/// Ends every connection, and leaves every later one without a word: the client waits its whole connect timeout, and reads no command meanwhile.
pub fn mute_connections(server: &Server) {
    lock(&server.hub).mute = true;
    drop_connections(server);
}


/// Ends every connection and every later one before its first line: the client stays disconnected and the port stays held.
pub fn refuse_connections(server: &Server) {
    lock(&server.hub).refusing = true;
    drop_connections(server);
}


pub fn drop_connections(server: &Server) {
    let mut state = lock(&server.hub);
    state.subscriptions.clear();
    state.sockets.drain(..).for_each(|socket| {
        if let Err(error) = socket.shutdown(Shutdown::Both) {
            tracing::debug!(%error, "the claim wire socket was already closed");
        }
    });
}


pub fn inject_raw(server: &Server, subject: &str, build: &dyn Fn(&str) -> Vec<u8>) -> Result<usize, TestError> {
    let targets: Vec<(Arc<Mutex<TcpStream>>, String)> = lock(&server.hub)
        .subscriptions
        .iter()
        .filter(|held| matches(&held.pattern, subject))
        .map(|held| (Arc::clone(&held.socket), held.sid.clone()))
        .collect();
    targets.iter().try_for_each(|(socket, sid)| write_line(socket, &build(sid)))?;
    Ok(targets.len())
}
