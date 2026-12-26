use super::state::{bench, captured, pages, round_of, Bench};
use super::{capturing, real_send, source, transport, TestResult, THREE};
use crate::localhost::{test_pki, TestPki};
use crate::peer_types::{Act, Secure};
use crate::sink::{accept_capped, spawn_sink};
use oncall::dispatch::{load_channels, DispatchCounts};
use oncall::model::Message;
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use std::error::Error;
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::Arc;
use std::thread::{spawn, JoinHandle};
use std::time::Duration;


const LONG_MILLIS: u64 = 10_000;


const SHORT_MILLIS: u64 = 3_000;


const HANG_GUARD: Duration = Duration::from_secs(30);


/// A record of 32 bytes of application data that no key opens.
const BROKEN_RECORD_HEADER: [u8; 5] = [23, 3, 3, 0, 32];


const BROKEN_RECORD_BODY: [u8; 32] = [0; 32];


/// One over the longest label: the lookup fails on this host, without a name server.
const LABEL_NO_RESOLVER_TAKES: usize = 64;


const MARKER: &str = "PEERMARKER";


const MARKER_REPEATS: usize = 100_000;


const SERVER_ERRORS: [u16; 7] = [500, 501, 502, 503, 504, 524, 599];


const REFUSALS: [u16; 6] = [302, 400, 401, 403, 404, 499];


struct Peer {
    port: u16,
    release: Sender<()>,
    done: JoinHandle<io::Result<String>>,
}


fn read_request(stream: &mut Secure) -> io::Result<String> {
    let mut reader = BufReader::new(stream);
    let headers = reader
        .by_ref()
        .lines()
        .take_while(|line| line.as_ref().is_ok_and(|text| !text.is_empty()))
        .collect::<io::Result<Vec<_>>>()?;
    let length = headers
        .iter()
        .find_map(|line| line.to_ascii_lowercase().strip_prefix("content-length: ").map(str::parse::<usize>))
        .ok_or_else(|| io::Error::other("no length"))?
        .map_err(io::Error::other)?;
    let mut body = vec![0; length];
    reader.read_exact(&mut body)?;
    String::from_utf8(body).map_err(io::Error::other)
}


/// Takes one message whole, then does `act`.
fn spawn_peer(config: Arc<ServerConfig>, act: Act) -> Result<Peer, Box<dyn Error>> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let (release, wait) = channel();
    let done = spawn(move || {
        let tcp = accept_capped(&listener)?;
        let mut stream = StreamOwned::new(ServerConnection::new(config).map_err(io::Error::other)?, tcp);
        let body = read_request(&mut stream)?;
        act(&mut stream, &wait)?;
        Ok(body)
    });
    Ok(Peer { port, release, done })
}


fn aim(bench: &mut Bench, kind: &str, port: u16, pki: &TestPki, timeout_millis: u64) -> TestResult {
    let ca = bench.dir.path().join("ca.pem");
    fs::write(&ca, &pki.ca_pem)?;
    super::write_channel(bench.dir.path(), "discord.yaml", "pager", "acme", kind, port)?;
    bench.run.notify.transport = transport(Some(ca.display().to_string()));
    bench.run.notify.transport.timeout_millis = timeout_millis;
    Ok(())
}


async fn round_against(act: Act, timeout_millis: u64) -> Result<(DispatchCounts, String), Box<dyn Error>> {
    let pki = test_pki()?;
    let peer = spawn_peer(pki.server_config.clone(), act)?;
    let mut bench = bench(real_send, pages(1))?;
    aim(&mut bench, "webhook", peer.port, &pki, timeout_millis)?;
    let (counts, text) = captured(round_of(&bench)).await?;
    peer.release.send(()).or(Ok::<(), io::Error>(()))?;
    let body = peer.done.join().map_err(|_panic| "the peer panicked")??;
    assert!(body.contains("disk"), "the control: the message was taken whole");
    assert!(bench.db.borrow().notes.is_empty());
    Ok((counts, text))
}


fn unanswered() -> DispatchCounts {
    DispatchCounts {
        unanswered: 1,
        ..DispatchCounts::default()
    }
}


#[tokio::test]
async fn a_message_taken_then_a_broken_tls_record_may_have_been_delivered() -> TestResult {
    let (counts, text) = round_against(
        |stream, wait| {
            stream.sock.write_all(&[&BROKEN_RECORD_HEADER[..], &BROKEN_RECORD_BODY].concat())?;
            wait.recv_timeout(HANG_GUARD).map_err(io::Error::other)
        },
        LONG_MILLIS,
    )
    .await?;
    assert_eq!(counts, unanswered());
    assert!(text.contains("can come twice") && !text.contains("nothing was sent"), "{text}");
    Ok(())
}


#[tokio::test]
async fn a_message_taken_then_a_close_or_half_an_answer_may_have_been_delivered() -> TestResult {
    assert_eq!(round_against(|_stream, _wait| Ok(()), LONG_MILLIS).await?.0, unanswered());
    let (half, _text) = round_against(
        |stream, _wait| stream.write_all(b"HTTP/1.1 20").and_then(|()| stream.flush()),
        LONG_MILLIS,
    )
    .await?;
    assert_eq!(half, unanswered());
    Ok(())
}


#[tokio::test]
async fn a_message_taken_then_silence_may_have_been_delivered() -> TestResult {
    let (counts, _text) = round_against(|_stream, wait| wait.recv_timeout(HANG_GUARD).map_err(io::Error::other), SHORT_MILLIS).await?;
    assert_eq!(counts, unanswered());
    Ok(())
}


fn shout(stream: &mut Secure, _wait: &Receiver<()>) -> io::Result<()> {
    let body = format!("{MARKER}\u{1b}[31m").repeat(MARKER_REPEATS);
    let head = format!("HTTP/1.1 503 {MARKER}\r\nx-{MARKER}: 1\r\ncontent-length: {}\r\n\r\n", body.len());
    stream.write_all(head.as_bytes())?;
    stream.write_all(body.as_bytes()).or(Ok(()))
}


/// The send runs in a thread of its own, which the capture of a round does not reach.
#[test]
fn nothing_of_a_large_hostile_answer_reaches_the_error_or_the_log_of_the_send() -> TestResult {
    let pki = test_pki()?;
    let peer = spawn_peer(pki.server_config.clone(), shout)?;
    let mut bench = bench(real_send, Vec::new())?;
    aim(&mut bench, "webhook", peer.port, &pki, LONG_MILLIS)?;
    let loaded = load_channels(&bench.run.notify, &source().tenants);
    let channel = &loaded.channels.first().ok_or("no channel")?.channel;
    let message = Message {
        subject: "s".to_owned(),
        body: "disk".to_owned(),
    };
    let (outcome, text) = capturing(|| real_send(&bench.run.notify.transport, channel, &message));
    let error = outcome.err().ok_or("the message was accepted")?;
    peer.done.join().map_err(|_panic| "the peer panicked")??;
    let told = format!("{error} {error:?} {text}").to_ascii_lowercase();
    assert!(
        !told.contains(&MARKER.to_ascii_lowercase()) && !told.contains('\u{1b}') && !told.contains("/hook"),
        "{told}"
    );
    Ok(())
}


#[tokio::test]
async fn nothing_of_a_large_hostile_answer_reaches_the_log_of_the_round() -> TestResult {
    let (counts, text) = round_against(shout, LONG_MILLIS).await?;
    assert_eq!(counts, unanswered());
    assert!(!text.contains(MARKER) && !text.contains('\u{1b}') && !text.contains("/hook"), "{text}");
    Ok(())
}


async fn answers(status: u16, count: usize) -> Result<(Bench, Vec<DispatchCounts>), Box<dyn Error>> {
    let pki = test_pki()?;
    let sink = spawn_sink(pki.server_config.clone(), vec![(status, String::new()); count])?;
    let mut bench = bench(real_send, pages(1))?;
    aim(&mut bench, "webhook", sink.port, &pki, LONG_MILLIS)?;
    let mut rounds = Vec::new();
    for _round in 0..count {
        rounds.push(round_of(&bench).await);
    }
    assert_eq!(sink.seen.join().map_err(|_panic| "the sink panicked")??.len(), count);
    Ok((bench, rounds))
}


#[tokio::test]
async fn a_server_error_writes_no_row_and_a_client_error_is_an_attempt() -> TestResult {
    for status in SERVER_ERRORS {
        let (bench, rounds) = answers(status, 1).await?;
        assert_eq!(rounds, [unanswered()], "{status}");
        assert!(bench.db.borrow().notes.is_empty());
    }
    for status in REFUSALS {
        let (bench, rounds) = answers(status, THREE).await?;
        assert!(rounds.iter().all(|counts| (counts.failed, counts.unanswered) == (1, 0)), "{status}");
        assert_eq!(rounds.iter().map(|counts| counts.gave_up).sum::<usize>(), 1);
        assert_eq!((bench.db.borrow().notes.len(), bench.audited.borrow().len()), (THREE, 1));
    }
    Ok(())
}


#[tokio::test]
async fn a_refused_port_a_refused_certificate_and_a_silent_handshake_sent_nothing() -> TestResult {
    let (pki, other) = (test_pki()?, test_pki()?);
    let unreachable = DispatchCounts {
        unreachable: 1,
        ..DispatchCounts::default()
    };
    let mut closed = bench(real_send, pages(1))?;
    aim(&mut closed, "webhook", 1, &pki, LONG_MILLIS)?;
    let (counts, text) = captured(round_of(&closed)).await?;
    assert_eq!(counts, unreachable);
    assert!(text.contains("not reachable, nothing was sent"), "{text}");
    let sink = spawn_sink(pki.server_config.clone(), vec![(1, String::new())])?;
    let mut stranger = bench(real_send, pages(1))?;
    aim(&mut stranger, "webhook", sink.port, &other, LONG_MILLIS)?;
    let (refused, line) = captured(round_of(&stranger)).await?;
    assert_eq!(refused, unreachable);
    assert!(line.contains("its certificate is refused"), "{line}");
    assert!(sink.seen.join().map_err(|_panic| "the sink panicked")?.is_err());
    let silent = TcpListener::bind("127.0.0.1:0")?;
    let mut frozen = bench(real_send, pages(1))?;
    aim(&mut frozen, "webhook", silent.local_addr()?.port(), &pki, SHORT_MILLIS)?;
    assert_eq!(round_of(&frozen).await, unreachable);
    assert!(closed
        .memory
        .borrow()
        .values()
        .chain(frozen.memory.borrow().values())
        .all(|kept| kept.held.is_empty()));
    Ok(())
}


#[tokio::test]
async fn a_name_that_is_not_found_holds_the_alert_and_loses_nothing() -> TestResult {
    let pki = test_pki()?;
    let mut bench = bench(real_send, pages(1))?;
    aim(&mut bench, "webhook", 1, &pki, LONG_MILLIS)?;
    let file = bench.dir.path().join("discord.yaml");
    let text = fs::read_to_string(&file)?.replace("localhost", &"a".repeat(LABEL_NO_RESOLVER_TAKES));
    fs::write(&file, text)?;
    let counts = round_of(&bench).await;
    assert_eq!(counts, unanswered());
    assert!(bench.db.borrow().notes.is_empty());
    Ok(())
}


#[tokio::test]
async fn a_secret_that_cannot_be_read_is_given_up_and_audited() -> TestResult {
    let pki = test_pki()?;
    let mut bench = bench(real_send, pages(1))?;
    aim(&mut bench, "ntfy", 1, &pki, LONG_MILLIS)?;
    let file = bench.dir.path().join("discord.yaml");
    let text = fs::read_to_string(&file)?;
    fs::write(&file, format!("{text}secret_file: absent\n"))?;
    let mut failed = 0;
    for _round in 0..=THREE {
        failed += round_of(&bench).await.failed;
    }
    assert_eq!((failed, bench.audited.borrow().len()), (THREE, 1));
    Ok(())
}
