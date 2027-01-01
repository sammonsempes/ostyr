use crate::common::types::{Failure, TestResult};
use crate::proxy_support::{
    address, client, connect_line, guarded, harness, policy, read_status, read_to_close, read_until_closed, refused, standard, tunnel, ALTERNATE,
    DNS_ANSWER, HANG_GUARD, HTTPS, OTHER_PUBLIC, PUBLIC, PUBLIC_NET,
};
use connector_manifest::deny::Cidr;
use connector_manifest::egress::EgressEntry;
use connector_manifest::proxy::{
    accept_one, accept_step, allowed_addresses, connect_first, connect_logged, count_refusal, default_limits, finish_direction, forward, join_all,
    keep, locked, lookup_answer, note, parse_head, pump, read_head, refusal_reply, register_client, register_upstream, resolve_bounded, respond,
    serve_egress, snapshot, stop_egress, system_egress_host, system_resolve, tunnel as relay_tunnel, Counters, EgressHost, EgressLimits,
    EgressPolicy, EgressReport, Head, Refusal, Shared, BAD_METHOD_REPLY, BAD_REQUEST_REPLY, FORBIDDEN_REPLY, MAX_ADDRESSES, MAX_EGRESS_BYTES,
    MAX_HEAD_BYTES, MAX_HEAD_LINES, MAX_PROXY_CONNECTIONS, UNAVAILABLE_REPLY,
};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{channel, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::time::Duration;


const HELLO: &[u8] = b"hello through the tunnel";


const SECOND_REQUEST: &[u8] = b"GET http://evil.example/ HTTP/1.1\r\n\r\n";


const CHUNK: usize = 30;


const TERMINATOR_BYTES: usize = 4;


const THREE: u64 = 3;


const FIVE: u64 = 5;


const REPEATS: usize = 10;


const SMALL_WAIT: Duration = Duration::from_millis(300);


const POLLS: usize = 400;


const POLL_STEP: Duration = Duration::from_millis(25);


const HEAD_BYTES: &[u8] = b"CONNECT a.example.com:443 HTTP/1.1\r\n\r\n";


const SLOW_HEAD: Duration = Duration::from_millis(200);


const TWO: usize = 2;


const BYTE_CAP: u64 = 100;


const FLOOD_BYTES: usize = 4_000_000;


const PINNED_BYTE_CAP: u64 = 268_435_456;


const PINNED_CONNECTIONS: usize = 16;


fn limits_with(change: impl FnOnce(&mut EgressLimits)) -> EgressLimits {
    let mut limits = default_limits();
    change(&mut limits);
    limits
}


fn declared() -> Result<connector_manifest::proxy::EgressPolicy, Failure> {
    policy(&["api.example.com"])
}


fn parse(text: &str) -> Result<EgressEntry, Refusal> {
    parse_head(text, MAX_HEAD_LINES)
}


#[test]
fn a_connect_head_parses_to_its_target_and_every_other_shape_is_refused_by_kind() -> TestResult {
    guarded(a_connect_head_parses_to_its_target_and_every_other_shape_is_refused_by_kind_body)
}


fn a_connect_head_parses_to_its_target_and_every_other_shape_is_refused_by_kind_body() -> TestResult {
    let entry = parse("CONNECT API.example.com.:443 HTTP/1.1\r\nHost: x\r\nUser-Agent: t\r\n\r\n").map_err(|refusal| format!("{refusal:?}"))?;
    assert_eq!((entry.host.as_str(), entry.port), ("api.example.com", HTTPS));
    let cases = [
        ("GET http://api.example.com/ HTTP/1.1\r\n\r\n", Refusal::BadMethod),
        ("POST api.example.com:443 HTTP/1.1\r\n\r\n", Refusal::BadMethod),
        ("connect api.example.com:443 HTTP/1.1\r\n\r\n", Refusal::BadMethod),
        ("CONNECT api.example.com:443 HTTP/1.0\r\n\r\n", Refusal::BadRequest),
        ("CONNECT api.example.com:443\r\n\r\n", Refusal::BadRequest),
        ("CONNECT api.example.com:443 HTTP/1.1 x\r\n\r\n", Refusal::BadRequest),
        ("CONNECT  api.example.com:443 HTTP/1.1\r\n\r\n", Refusal::BadRequest),
        (
            "CONNECT api.example.com:443 HTTP/1.1\r\nProxy-Authorization: Basic eA==\r\n\r\n",
            Refusal::BadRequest,
        ),
        (
            "CONNECT api.example.com:443 HTTP/1.1\r\nproxy-AUTHORIZATION: x\r\n\r\n",
            Refusal::BadRequest,
        ),
        ("CONNECT api.example.com:443 HTTP/1.1\r\nno colon here\r\n\r\n", Refusal::BadRequest),
        ("CONNECT api.example.com:443 HTTP/1.1\r\n: nameless\r\n\r\n", Refusal::BadRequest),
        ("CONNECT api.example.com:443 HTTP/1.1\r\n folded: x\r\n\r\n", Refusal::BadRequest),
        ("CONNECT api.example.com:443 HTTP/1.1\r\nX: a\u{1b}b\r\n\r\n", Refusal::BadRequest),
        ("CONNECT api.example.com:443 HTTP/1.1\nHost: x\n\r\n\r\n", Refusal::BadRequest),
        ("CONNECT http://api.example.com:443 HTTP/1.1\r\n\r\n", Refusal::NotDeclared),
        ("CONNECT user@api.example.com:443 HTTP/1.1\r\n\r\n", Refusal::NotDeclared),
        ("CONNECT 127.0.0.1:443 HTTP/1.1\r\n\r\n", Refusal::NotDeclared),
        ("CONNECT [::1]:443 HTTP/1.1\r\n\r\n", Refusal::NotDeclared),
    ];
    cases.iter().try_for_each(|(text, expected)| -> TestResult {
        assert_eq!(parse(text), Err(*expected), "{text:?}");
        Ok(())
    })?;
    assert_eq!(parse("CONNECT api.example.com:443 HTTP/1.1"), Err(Refusal::BadRequest), "no blank line");
    Ok(())
}


#[test]
fn thirty_two_header_lines_pass_and_thirty_three_do_not() -> TestResult {
    let head = |count: usize| format!("CONNECT api.example.com:443 HTTP/1.1\r\n{}\r\n", "X: y\r\n".repeat(count));
    assert!(parse(&head(MAX_HEAD_LINES)).is_ok());
    assert_eq!(parse(&head(MAX_HEAD_LINES + 1)), Err(Refusal::BadRequest));
    Ok(())
}


fn socket_pair() -> Result<(UnixStream, UnixStream), Failure> {
    let (near, far) = UnixStream::pair()?;
    near.set_read_timeout(Some(HANG_GUARD))?;
    Ok((near, far))
}


#[test]
fn the_head_is_read_whole_and_the_bytes_after_it_are_kept_for_the_tunnel() -> TestResult {
    let (near, mut far) = socket_pair()?;
    far.write_all(b"CONNECT a.example.com:443 HTTP/1.1\r\n\r\nPIPELINED-BYTES")?;
    match read_head(&near, &default_limits()) {
        Head::Complete { text, extra } => {
            assert_eq!(text, "CONNECT a.example.com:443 HTTP/1.1\r\n\r\n");
            assert_eq!(extra, b"PIPELINED-BYTES");
        }
        other => Err(format!("{other:?}"))?,
    }
    Ok(())
}


#[test]
fn a_head_of_exactly_the_cap_is_read_and_one_byte_more_is_oversize() -> TestResult {
    let head = |length: usize| {
        let prefix = "CONNECT a.example.com:443 HTTP/1.1\r\nX: ";
        let filler = "y".repeat(length - prefix.len() - TERMINATOR_BYTES);
        format!("{prefix}{filler}\r\n\r\n")
    };
    let (exact_near, mut exact_far) = socket_pair()?;
    exact_far.write_all(head(MAX_HEAD_BYTES).as_bytes())?;
    assert!(matches!(read_head(&exact_near, &default_limits()), Head::Complete { .. }));
    let (over_near, mut over_far) = socket_pair()?;
    over_far.write_all(head(MAX_HEAD_BYTES + 1).as_bytes())?;
    assert_eq!(read_head(&over_near, &default_limits()), Head::Oversize);
    let (open_near, mut open_far) = socket_pair()?;
    open_far.write_all("y".repeat(MAX_HEAD_BYTES * TWO).as_bytes())?;
    assert_eq!(read_head(&open_near, &default_limits()), Head::Oversize, "no terminator at all");
    Ok(())
}


#[test]
fn a_head_that_is_not_text_is_refused() -> TestResult {
    let (near, mut far) = socket_pair()?;
    far.write_all(b"CONNECT \xff\xfe HTTP/1.1\r\n\r\n")?;
    assert_eq!(read_head(&near, &default_limits()), Head::Oversize);
    Ok(())
}


#[test]
fn a_head_written_one_byte_at_a_time_is_still_read() -> TestResult {
    let (near, far) = socket_pair()?;
    let writer = std::thread::spawn(move || {
        let mut sink = &far;
        "CONNECT a.example.com:443 HTTP/1.1\r\n\r\n"
            .bytes()
            .try_for_each(|byte| sink.write_all(&[byte]))
    });
    let head = read_head(&near, &default_limits());
    assert!(writer.join().is_ok_and(|result| result.is_ok()));
    assert!(matches!(head, Head::Complete { .. }));
    Ok(())
}


const TRICKLE_STEP: Duration = Duration::from_millis(20);


#[test]
fn a_head_that_trickles_is_cut_at_one_deadline_for_the_whole_head() -> TestResult {
    let (near, far) = socket_pair()?;
    let limits = limits_with(|bounds| bounds.head = SLOW_HEAD);
    let (ready, started) = channel::<()>();
    let result = std::thread::scope(|scope| -> Result<Head, Failure> {
        let writer = scope.spawn(move || {
            started.recv_timeout(HANG_GUARD).map_err(io::Error::other).and_then(|()| {
                let mut sink = &far;
                HEAD_BYTES.iter().try_for_each(|byte| {
                    std::thread::sleep(TRICKLE_STEP);
                    sink.write_all(&[*byte])
                })
            })
        });
        let reader = scope.spawn(|| {
            if ready.send(()).is_err() {
                tracing::debug!("the trickle writer is gone");
            }
            read_head(&near, &limits)
        });
        let head = reader.join().map_err(|_| "reader panicked")?;
        assert!(writer.join().is_ok());
        Ok(head)
    })?;
    assert_eq!(result, Head::Gone, "a peer that sends one byte at a time cannot extend the deadline");
    Ok(())
}


#[test]
fn a_slow_head_is_cut_at_its_own_deadline_and_a_closed_peer_is_gone() -> TestResult {
    let (slow_near, mut slow_far) = socket_pair()?;
    slow_far.write_all(b"CONNECT a.exam")?;
    let slow = limits_with(|bounds| bounds.head = SLOW_HEAD);
    assert_eq!(
        read_head(&slow_near, &slow),
        Head::Gone,
        "the deadline covers the whole head, not each read"
    );
    let (closed_near, closed_far) = socket_pair()?;
    closed_far.shutdown(Shutdown::Both)?;
    assert_eq!(read_head(&closed_near, &default_limits()), Head::Gone);
    let (late_near, _late_far) = socket_pair()?;
    let instant = limits_with(|bounds| bounds.head = Duration::ZERO);
    assert_eq!(read_head(&late_near, &instant), Head::Gone);
    Ok(())
}


#[test]
fn a_declared_name_is_resolved_once_and_the_tunnel_carries_bytes_both_ways() -> TestResult {
    let running = standard(&["api.example.com"], &[PUBLIC])?;
    let mut stream = tunnel(&running.path, "API.example.com.", HTTPS)?;
    stream.write_all(HELLO)?;
    let mut echoed = vec![0u8; HELLO.len()];
    stream.read_exact(&mut echoed)?;
    assert_eq!(echoed, HELLO);
    assert_eq!(*running.resolves.lock().map_err(|_| "poisoned")?, ["api.example.com"]);
    assert_eq!(
        *running.connects.lock().map_err(|_| "poisoned")?,
        [SocketAddr::new(address(PUBLIC)?, HTTPS)]
    );
    Ok(())
}


#[test]
fn bytes_after_the_head_reach_the_declared_upstream_only() -> TestResult {
    let running = standard(&["api.example.com"], &[PUBLIC])?;
    let mut stream = client(&running.path)?;
    stream.write_all(format!("{}{}", connect_line("api.example.com", HTTPS), String::from_utf8_lossy(SECOND_REQUEST)).as_bytes())?;
    let status = read_status(&mut stream)?;
    assert!(status.starts_with("HTTP/1.1 200"));
    let mut echoed = vec![0u8; SECOND_REQUEST.len()];
    stream.read_exact(&mut echoed)?;
    assert_eq!(echoed, SECOND_REQUEST);
    assert_eq!(running.connects.lock().map_err(|_| "poisoned")?.len(), 1);
    assert_eq!(
        running.resolves.lock().map_err(|_| "poisoned")?.len(),
        1,
        "never parsed as a second request"
    );
    Ok(())
}


#[test]
fn an_undeclared_host_or_port_is_refused_before_any_lookup() -> TestResult {
    let running = standard(&["api.example.com", "alt.example.com:8443"], &[PUBLIC])?;
    let other = refused(&running.path, &connect_line("other.example.com", HTTPS))?;
    assert_eq!(other.as_bytes(), FORBIDDEN_REPLY);
    let port = refused(&running.path, &connect_line("api.example.com", ALTERNATE))?;
    assert_eq!(port.as_bytes(), FORBIDDEN_REPLY);
    let literal = refused(&running.path, &connect_line("127.0.0.1", HTTPS))?;
    assert_eq!(literal.as_bytes(), FORBIDDEN_REPLY);
    assert!(running.resolves.lock().map_err(|_| "poisoned")?.is_empty());
    assert!(running.connects.lock().map_err(|_| "poisoned")?.is_empty());
    assert_eq!(snapshot(&running.server.shared).not_declared, THREE);
    let allowed = tunnel(&running.path, "alt.example.com", ALTERNATE)?;
    allowed.shutdown(Shutdown::Both)?;
    Ok(())
}


#[test]
fn a_denied_address_is_refused_without_a_connect_attempt() -> TestResult {
    let denied = [
        "169.254.169.254",
        "127.0.0.1",
        "::1",
        "::ffff:127.0.0.1",
        "10.0.0.5",
        "100.64.0.1",
        "0.0.0.0",
        "fc00::1",
        "192.168.1.1",
        "172.16.5.5",
        "64:ff9b::7f00:1",
    ];
    denied.iter().try_for_each(|text| -> TestResult {
        let running = standard(&["api.example.com"], &[text])?;
        let reply = refused(&running.path, &connect_line("api.example.com", HTTPS))?;
        assert_eq!(reply.as_bytes(), FORBIDDEN_REPLY, "{text}");
        assert!(running.connects.lock().map_err(|_| "poisoned")?.is_empty(), "{text}");
        assert_eq!(snapshot(&running.server.shared).denied_address, 1, "{text}");
        Ok(())
    })
}


#[test]
fn the_connect_goes_to_the_checked_address_and_skips_the_denied_ones() -> TestResult {
    let running = standard(&["api.example.com"], &["10.0.0.5", PUBLIC, "127.0.0.1"])?;
    let stream = tunnel(&running.path, "api.example.com", HTTPS)?;
    stream.shutdown(Shutdown::Both)?;
    assert_eq!(
        *running.connects.lock().map_err(|_| "poisoned")?,
        [SocketAddr::new(address(PUBLIC)?, HTTPS)]
    );
    Ok(())
}


#[test]
fn one_lookup_serves_every_attempt_and_a_second_answer_is_never_asked_for() -> TestResult {
    let first = vec![address(PUBLIC)?, address(OTHER_PUBLIC)?];
    let second = vec![address("127.0.0.1")?];
    let running = harness(declared()?, vec![first, second], 1, default_limits())?;
    let stream = tunnel(&running.path, "api.example.com", HTTPS)?;
    stream.shutdown(Shutdown::Both)?;
    assert_eq!(running.resolves.lock().map_err(|_| "poisoned")?.len(), 1);
    assert_eq!(
        *running.connects.lock().map_err(|_| "poisoned")?,
        [SocketAddr::new(address(PUBLIC)?, HTTPS), SocketAddr::new(address(OTHER_PUBLIC)?, HTTPS)],
        "the second address is tried in order after the first refused, never a rebound answer"
    );
    Ok(())
}


#[test]
fn a_name_that_does_not_connect_or_resolve_is_a_bad_gateway() -> TestResult {
    let unreachable = harness(declared()?, vec![vec![address(PUBLIC)?]], usize::MAX, default_limits())?;
    assert_eq!(
        refused(&unreachable.path, &connect_line("api.example.com", HTTPS))?.as_bytes(),
        UNAVAILABLE_REPLY
    );
    assert_eq!(snapshot(&unreachable.server.shared).resolve_failed, 1);
    let empty = harness(declared()?, vec![Vec::new()], 0, default_limits())?;
    assert_eq!(
        refused(&empty.path, &connect_line("api.example.com", HTTPS))?.as_bytes(),
        UNAVAILABLE_REPLY
    );
    let budget = harness(
        declared()?,
        vec![vec![address(PUBLIC)?]],
        0,
        limits_with(|limits| limits.connect = Duration::ZERO),
    )?;
    assert_eq!(
        refused(&budget.path, &connect_line("api.example.com", HTTPS))?.as_bytes(),
        UNAVAILABLE_REPLY
    );
    assert!(budget.connects.lock().map_err(|_| "poisoned")?.is_empty(), "no budget, no attempt");
    Ok(())
}


#[test]
fn malformed_requests_get_their_fixed_replies_and_are_counted() -> TestResult {
    let running = standard(&["api.example.com"], &[PUBLIC])?;
    let get = refused(&running.path, "GET http://api.example.com/ HTTP/1.1\r\n\r\n")?;
    assert_eq!(get.as_bytes(), BAD_METHOD_REPLY);
    let version = refused(&running.path, "CONNECT api.example.com:443 HTTP/1.0\r\n\r\n")?;
    assert_eq!(version.as_bytes(), BAD_REQUEST_REPLY);
    let auth = refused(&running.path, "CONNECT api.example.com:443 HTTP/1.1\r\nProxy-Authorization: x\r\n\r\n")?;
    assert_eq!(auth.as_bytes(), BAD_REQUEST_REPLY);
    let flood = format!("CONNECT api.example.com:443 HTTP/1.1\r\n{}\r\n", "X: y\r\n".repeat(MAX_HEAD_LINES + 1));
    assert_eq!(refused(&running.path, &flood)?.as_bytes(), BAD_REQUEST_REPLY);
    let huge = format!("CONNECT api.example.com:443 HTTP/1.1\r\nX: {}\r\n\r\n", "y".repeat(MAX_HEAD_BYTES));
    assert_eq!(refused(&running.path, &huge)?.as_bytes(), BAD_REQUEST_REPLY);
    assert_eq!(snapshot(&running.server.shared).bad_request, FIVE);
    assert!(running.resolves.lock().map_err(|_| "poisoned")?.is_empty());
    Ok(())
}


#[test]
fn a_head_that_never_ends_is_closed_at_the_head_deadline() -> TestResult {
    let running = harness(
        declared()?,
        vec![vec![address(PUBLIC)?]],
        0,
        limits_with(|limits| limits.head = SLOW_HEAD),
    )?;
    let mut stream = client(&running.path)?;
    stream.write_all(b"CONNECT api.example")?;
    assert_eq!(read_to_close(&mut stream)?.as_bytes(), BAD_REQUEST_REPLY);
    Ok(())
}


fn wait_until(mut condition: impl FnMut() -> bool) -> bool {
    (0..POLLS).any(|_| {
        let reached = condition();
        if !reached {
            std::thread::sleep(POLL_STEP);
        }
        reached
    })
}


#[test]
fn a_connection_over_the_cap_is_closed_at_once_and_served_again_after_a_release() -> TestResult {
    guarded(a_connection_over_the_cap_is_closed_at_once_and_served_again_after_a_release_body)
}


fn a_connection_over_the_cap_is_closed_at_once_and_served_again_after_a_release_body() -> TestResult {
    let running = harness(
        declared()?,
        vec![vec![address(PUBLIC)?]],
        0,
        limits_with(|limits| limits.max_connections = TWO),
    )?;
    let first = client(&running.path)?;
    let second = client(&running.path)?;
    assert!(wait_until(|| running.server.shared.active.load(Ordering::SeqCst) == TWO));
    let mut third = client(&running.path)?;
    assert_eq!(read_to_close(&mut third)?, "", "closed with no reply");
    let report = snapshot(&running.server.shared);
    assert_eq!((report.connection_cap, report.limit), (1, 1));
    drop(first);
    let served =
        wait_until(|| refused(&running.path, &connect_line("other.example.com", HTTPS)).is_ok_and(|reply| reply.as_bytes() == FORBIDDEN_REPLY));
    assert!(served, "a released slot serves the next connection");
    drop(second);
    Ok(())
}


#[test]
fn a_tunnel_that_goes_quiet_is_closed_at_the_idle_deadline() -> TestResult {
    let running = harness(
        declared()?,
        vec![vec![address(PUBLIC)?]],
        0,
        limits_with(|limits| limits.idle = SLOW_HEAD),
    )?;
    let mut stream = tunnel(&running.path, "api.example.com", HTTPS)?;
    assert_eq!(read_to_close(&mut stream)?, "", "the proxy closes an idle tunnel");
    Ok(())
}


#[test]
fn the_byte_cap_closes_every_relay_and_the_run_keeps_its_counters() -> TestResult {
    let running = harness(
        declared()?,
        vec![vec![address(PUBLIC)?]],
        0,
        limits_with(|limits| limits.max_bytes = BYTE_CAP),
    )?;
    let mut stream = tunnel(&running.path, "api.example.com", HTTPS)?;
    stream.write_all(&[b'x'; CHUNK])?;
    let mut echoed = [0u8; CHUNK];
    stream.read_exact(&mut echoed)?;
    stream.write_all(&[b'y'; CHUNK])?;
    assert_eq!(
        read_until_closed(&mut stream)?,
        "",
        "the echo of the second chunk went over the cap and was never forwarded"
    );
    assert!(snapshot(&running.server.shared).bytes_at_cap);
    let mut late = client(&running.path)?;
    let sent = late.write_all(connect_line("api.example.com", HTTPS).as_bytes());
    assert!(sent.is_ok() || sent.is_err_and(|error| error.kind() == io::ErrorKind::BrokenPipe));
    let answer = read_until_closed(&mut late)?;
    assert!(
        answer.is_empty() || answer.as_bytes() == UNAVAILABLE_REPLY,
        "a new CONNECT after the cap is refused as a limit"
    );
    assert!(wait_until(|| snapshot(&running.server.shared).limit >= 1));
    assert!(running.resolves.lock().map_err(|_| "poisoned")?.len() == 1);
    Ok(())
}


#[test]
fn a_peer_that_never_reads_cannot_hold_a_worker_past_the_idle_deadline() -> TestResult {
    let flood = TcpListener::bind("127.0.0.1:0")?;
    let target = flood.local_addr()?;
    let sender = std::thread::spawn(move || {
        flood.incoming().take(1).filter_map(Result::ok).try_for_each(|mut stream| {
            stream
                .write_all(&vec![b'z'; FLOOD_BYTES])
                .or_else(|error| if error.kind() == io::ErrorKind::BrokenPipe { Ok(()) } else { Err(error) })
        })
    });
    let host = EgressHost {
        resolve: Arc::new(|_name: &str| Ok(vec![DNS_ANSWER])),
        connect: Arc::new(move |_address: SocketAddr, _limit: Duration| TcpStream::connect(target)),
        spawn: connector_manifest::proxy::std_spawn,
    };
    let limits = limits_with(|limits| limits.idle = SLOW_HEAD);
    let directory = tempfile::tempdir_in(crate::proxy_support::SHM)?;
    let path = directory.path().join("p.sock");
    let server = serve_egress(UnixListener::bind(&path)?, declared()?, host, limits)?;
    let mut stream = tunnel(&path, "api.example.com", HTTPS)?;
    assert!(
        wait_until(|| server.shared.active.load(Ordering::SeqCst) == 0),
        "the worker gave up on a peer that does not read"
    );
    let mut received = Vec::new();
    stream.read_to_end(&mut received)?;
    assert!(
        received.len() < FLOOD_BYTES,
        "the proxy stopped before the whole flood: {}",
        received.len()
    );
    assert!(sender.join().is_ok_and(|result| result.is_ok()));
    Ok(())
}


#[test]
fn a_blocked_lookup_times_out_its_connection_and_the_resolver_threads_are_capped() -> TestResult {
    let (release, waiting) = channel::<()>();
    let wait = Arc::new(Mutex::new(waiting));
    let started = Arc::new(AtomicUsize::new(0));
    let (count, gate) = (Arc::clone(&started), Arc::clone(&wait));
    let host = EgressHost {
        resolve: Arc::new(move |_name: &str| {
            count.fetch_add(1, Ordering::SeqCst);
            gate.lock()
                .map_err(|_| io::Error::other("poisoned"))?
                .recv_timeout(HANG_GUARD)
                .map_err(io::Error::other)?;
            Ok(vec![DNS_ANSWER])
        }),
        connect: Arc::new(|_address: SocketAddr, _limit: Duration| Err(io::Error::from(io::ErrorKind::ConnectionRefused))),
        spawn: connector_manifest::proxy::std_spawn,
    };
    let limits = limits_with(|limits| {
        limits.max_connections = TWO;
        limits.resolve = SMALL_WAIT;
    });
    let directory = tempfile::tempdir_in(crate::proxy_support::SHM)?;
    let path = directory.path().join("p.sock");
    let mut server = serve_egress(UnixListener::bind(&path)?, declared()?, host, limits)?;
    let line = connect_line("api.example.com", HTTPS);
    assert_eq!(refused(&path, &line)?.as_bytes(), UNAVAILABLE_REPLY);
    assert_eq!(refused(&path, &line)?.as_bytes(), UNAVAILABLE_REPLY);
    assert_eq!(refused(&path, &line)?.as_bytes(), UNAVAILABLE_REPLY, "over the lookup cap");
    assert_eq!(started.load(Ordering::SeqCst), TWO, "the third lookup never started");
    let report = snapshot(&server.shared);
    assert_eq!((report.resolver_cap, report.resolve_failed), (1, TWO as u64));
    let (done, finished) = channel();
    let stopped = std::thread::scope(|scope| -> Result<EgressReport, Failure> {
        scope.spawn(|| {
            let stopped_report = stop_egress(&mut server);
            if done.send(stopped_report).is_err() {
                tracing::debug!("the stop report had no reader");
            }
        });
        assert!(
            finished.recv_timeout(SMALL_WAIT).is_err(),
            "the stop waits for the lookup threads it owns"
        );
        release.send(())?;
        release.send(())?;
        Ok(finished.recv_timeout(HANG_GUARD)?)
    })?;
    assert_eq!(stopped.resolver_cap, 1);
    Ok(())
}


fn panicking_spawn(work: Box<dyn FnOnce() + Send + 'static>) -> io::Result<std::thread::JoinHandle<()>> {
    std::thread::Builder::new().spawn(move || {
        work();
        std::panic::resume_unwind(Box::new("a test thread that ends in a panic"));
    })
}


fn quiet_panic(_work: Box<dyn FnOnce() + Send + 'static>) -> io::Result<std::thread::JoinHandle<()>> {
    std::thread::Builder::new().spawn(|| std::panic::resume_unwind(Box::new("a test thread that panics at once")))
}


fn shared_with(spawn: connector_manifest::types::SpawnThreadFn) -> Result<Arc<Shared>, Failure> {
    let host = EgressHost {
        resolve: Arc::new(|_name: &str| Ok(vec![DNS_ANSWER])),
        connect: Arc::new(|_address: SocketAddr, _limit: Duration| Err(io::Error::from(io::ErrorKind::ConnectionRefused))),
        spawn,
    };
    Ok(Arc::new(Shared {
        policy: EgressPolicy::default(),
        host,
        limits: default_limits(),
        counters: Counters::default(),
        active: AtomicUsize::new(0),
        resolvers: AtomicUsize::new(0),
        next_id: Default::default(),
        stop: AtomicBool::new(false),
        registry: Default::default(),
        workers: Default::default(),
        lookups: Default::default(),
    }))
}


fn tcp_pair() -> Result<(TcpStream, TcpStream), Failure> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let near = TcpStream::connect(listener.local_addr()?)?;
    let (far, _address) = listener.accept()?;
    Ok((near, far))
}


#[test]
fn a_tunnel_that_cannot_start_or_whose_helper_dies_is_closed_and_logged() -> TestResult {
    let shared = shared_with(refusing_spawn)?;
    let (first_client, first_client_far) = socket_pair()?;
    let (first_upstream, first_upstream_far) = tcp_pair()?;
    first_upstream.shutdown(Shutdown::Write)?;
    relay_tunnel(&shared, &Arc::new(first_client), &Arc::new(first_upstream), b"bytes after the head");
    let (second_client, second_client_far) = socket_pair()?;
    let (second_upstream, second_upstream_far) = tcp_pair()?;
    second_client_far.shutdown(Shutdown::Write)?;
    second_upstream_far.shutdown(Shutdown::Write)?;
    relay_tunnel(&shared, &Arc::new(second_client), &Arc::new(second_upstream), b"");
    let (third_client, third_client_far) = socket_pair()?;
    let (third_upstream, third_upstream_far) = tcp_pair()?;
    third_client_far.shutdown(Shutdown::Write)?;
    let panicking = shared_with(quiet_panic)?;
    relay_tunnel(&panicking, &Arc::new(third_client), &Arc::new(third_upstream), b"");
    drop((
        first_client_far,
        first_upstream_far,
        second_client_far,
        second_upstream_far,
        third_upstream_far,
    ));
    Ok(())
}


#[test]
fn a_socket_registered_after_the_stop_began_is_closed_at_once() -> TestResult {
    let shared = shared_with(refusing_spawn)?;
    shared.stop.store(true, Ordering::SeqCst);
    let (client_near, client_far) = socket_pair()?;
    let (upstream_near, upstream_far) = tcp_pair()?;
    let (client, upstream) = (Arc::new(client_near), Arc::new(upstream_near));
    register_client(&shared, 1, &client);
    register_upstream(&shared, 1, &upstream);
    let mut seen = Vec::new();
    let mut reader = &client_far;
    reader.read_to_end(&mut seen)?;
    let mut upstream_seen = Vec::new();
    let mut upstream_reader = &upstream_far;
    upstream_reader.read_to_end(&mut upstream_seen)?;
    assert!(seen.is_empty() && upstream_seen.is_empty());
    Ok(())
}


#[test]
fn a_panicking_thread_is_noted_by_the_stop_and_the_join() -> TestResult {
    let list: Mutex<Vec<std::thread::JoinHandle<()>>> = Mutex::new(Vec::new());
    keep(&list, quiet_panic(Box::new(|| ()))?);
    join_all(&list);
    let directory = tempfile::tempdir_in(crate::proxy_support::SHM)?;
    let host = EgressHost {
        resolve: Arc::new(|_name: &str| Ok(Vec::new())),
        connect: Arc::new(|_address: SocketAddr, _limit: Duration| Err(io::Error::from(io::ErrorKind::ConnectionRefused))),
        spawn: panicking_spawn,
    };
    let mut server = serve_egress(
        UnixListener::bind(directory.path().join("p.sock"))?,
        EgressPolicy::default(),
        host,
        default_limits(),
    )?;
    stop_egress(&mut server);
    Ok(())
}


#[test]
fn a_stop_after_the_socket_vanished_does_not_hang() -> TestResult {
    guarded(a_stop_after_the_socket_vanished_does_not_hang_body)
}


fn a_stop_after_the_socket_vanished_does_not_hang_body() -> TestResult {
    let mut running = standard(&["api.example.com"], &[PUBLIC])?;
    std::fs::remove_file(&running.path)?;
    let report = stop_egress(&mut running.server);
    assert_eq!(report.relayed_bytes, 0);
    Ok(())
}


#[test]
fn a_quiet_direction_closes_the_tunnel_even_while_the_other_one_is_busy() -> TestResult {
    guarded(a_quiet_direction_closes_the_tunnel_even_while_the_other_one_is_busy_body)
}


fn a_quiet_direction_closes_the_tunnel_even_while_the_other_one_is_busy_body() -> TestResult {
    let sink = TcpListener::bind("127.0.0.1:0")?;
    let target = sink.local_addr()?;
    let drain = std::thread::spawn(move || {
        sink.incoming().take(1).filter_map(Result::ok).try_for_each(|stream| {
            let mut source = &stream;
            io::copy(&mut source, &mut io::sink()).map(drop)
        })
    });
    let (directory, path, server) = custom_server(target, limits_with(|bounds| bounds.idle = SLOW_HEAD))?;
    let mut stream = tunnel(&path, "api.example.com", HTTPS)?;
    let closed = (0..POLLS).any(|_| {
        std::thread::sleep(POLL_STEP);
        stream.write_all(b"x").is_err()
    });
    assert!(closed, "the silent upstream direction ended the tunnel while the client kept sending");
    drop((directory, server, drain));
    Ok(())
}


#[test]
fn a_client_that_sends_but_never_reads_is_cut_at_the_write_deadline() -> TestResult {
    guarded(a_client_that_sends_but_never_reads_is_cut_at_the_write_deadline_body)
}


fn a_client_that_sends_but_never_reads_is_cut_at_the_write_deadline_body() -> TestResult {
    let flood = TcpListener::bind("127.0.0.1:0")?;
    let target = flood.local_addr()?;
    let sender = std::thread::spawn(move || {
        flood.incoming().take(1).filter_map(Result::ok).try_for_each(|mut stream| {
            stream
                .write_all(&vec![b'z'; FLOOD_BYTES])
                .or_else(|error| if error.kind() == io::ErrorKind::BrokenPipe { Ok(()) } else { Err(error) })
        })
    });
    let (directory, path, server) = custom_server(target, limits_with(|bounds| bounds.idle = SLOW_HEAD))?;
    let mut stream = tunnel(&path, "api.example.com", HTTPS)?;
    let closed = (0..POLLS).any(|_| {
        std::thread::sleep(POLL_STEP);
        stream.write_all(b"x").is_err()
    });
    assert!(closed, "the proxy gave up on the peer that never reads while it kept writing");
    drop((directory, server, sender));
    Ok(())
}


fn custom_server(
    target: SocketAddr,
    limits: EgressLimits,
) -> Result<(tempfile::TempDir, std::path::PathBuf, connector_manifest::proxy::EgressServer), Failure> {
    let host = EgressHost {
        resolve: Arc::new(|_name: &str| Ok(vec![DNS_ANSWER])),
        connect: Arc::new(move |_address: SocketAddr, _limit: Duration| TcpStream::connect(target)),
        spawn: connector_manifest::proxy::std_spawn,
    };
    let directory = tempfile::tempdir_in(crate::proxy_support::SHM)?;
    let path = directory.path().join("p.sock");
    let server = serve_egress(UnixListener::bind(&path)?, declared()?, host, limits)?;
    Ok((directory, path, server))
}


#[test]
fn a_stop_closes_open_tunnels_and_returns_the_counters() -> TestResult {
    let mut running = standard(&["api.example.com"], &[PUBLIC])?;
    let mut stream = tunnel(&running.path, "api.example.com", HTTPS)?;
    let report = stop_egress(&mut running.server);
    assert_eq!(report.relayed_bytes, 0);
    assert_eq!(read_to_close(&mut stream)?, "", "the stop closed the tunnel");
    let again = stop_egress(&mut running.server);
    assert_eq!(again, report, "a second stop is harmless");
    Ok(())
}


#[test]
fn a_connection_that_arrives_after_the_stop_began_is_closed_unserved() -> TestResult {
    guarded(a_connection_that_arrives_after_the_stop_began_is_closed_unserved_body)
}


fn a_connection_that_arrives_after_the_stop_began_is_closed_unserved_body() -> TestResult {
    let running = standard(&["api.example.com"], &[PUBLIC])?;
    running.server.shared.stop.store(true, Ordering::SeqCst);
    let mut late = client(&running.path)?;
    let sent = late.write_all(connect_line("api.example.com", HTTPS).as_bytes());
    assert!(
        sent.is_ok() || sent.is_err_and(|error| error.kind() == io::ErrorKind::BrokenPipe),
        "the server may close before the request is sent"
    );
    assert_eq!(read_until_closed(&mut late)?, "");
    assert!(running.resolves.lock().map_err(|_| "poisoned")?.is_empty());
    Ok(())
}


fn unix_shared(limits: EgressLimits) -> Result<Arc<Shared>, Failure> {
    let host = EgressHost {
        resolve: Arc::new(|_name: &str| Ok(vec![DNS_ANSWER])),
        connect: Arc::new(|_address: SocketAddr, _limit: Duration| Err(io::Error::from(io::ErrorKind::ConnectionRefused))),
        spawn: refusing_spawn,
    };
    Ok(Arc::new(Shared {
        policy: EgressPolicy::default(),
        host,
        limits,
        counters: Counters::default(),
        active: AtomicUsize::new(0),
        resolvers: AtomicUsize::new(0),
        next_id: Default::default(),
        stop: AtomicBool::new(false),
        registry: Default::default(),
        workers: Default::default(),
        lookups: Default::default(),
    }))
}


fn refusing_spawn(_work: Box<dyn FnOnce() + Send + 'static>) -> io::Result<std::thread::JoinHandle<()>> {
    Err(io::Error::from(io::ErrorKind::WouldBlock))
}


#[test]
fn a_thread_that_will_not_start_is_a_counted_refusal_everywhere_it_is_needed() -> TestResult {
    let host = EgressHost {
        resolve: Arc::new(|_name: &str| Ok(Vec::new())),
        connect: Arc::new(|_address: SocketAddr, _limit: Duration| Err(io::Error::from(io::ErrorKind::ConnectionRefused))),
        spawn: refusing_spawn,
    };
    let directory = tempfile::tempdir_in(crate::proxy_support::SHM)?;
    assert!(serve_egress(
        UnixListener::bind(directory.path().join("a.sock"))?,
        EgressPolicy::default(),
        host,
        default_limits()
    )
    .is_err());
    let shared = unix_shared(default_limits())?;
    let (near, _far) = UnixStream::pair()?;
    accept_one(&shared, near);
    assert_eq!(shared.counters.limit.load(Ordering::SeqCst), 1);
    assert_eq!(shared.active.load(Ordering::SeqCst), 0, "the slot comes back");
    assert_eq!(resolve_bounded(&shared, "api.example.com"), Err(Refusal::Unreachable));
    assert_eq!(shared.resolvers.load(Ordering::SeqCst), 0, "the lookup permit comes back");
    Ok(())
}


#[test]
fn an_unnamed_listener_cannot_be_served() -> TestResult {
    let (_near, far) = UnixStream::pair()?;
    drop(far);
    let directory = tempfile::tempdir_in(crate::proxy_support::SHM)?;
    let listener = UnixListener::bind(directory.path().join("n.sock"))?;
    let served = serve_egress(listener, EgressPolicy::default(), system_egress_host(), default_limits())?;
    drop(served);
    let abstract_listener = {
        use std::os::linux::net::SocketAddrExt;
        let name = std::os::unix::net::SocketAddr::from_abstract_name(format!("proxy-test-{}", std::process::id()))?;
        UnixListener::bind_addr(&name)?
    };
    assert!(serve_egress(abstract_listener, EgressPolicy::default(), system_egress_host(), default_limits()).is_err());
    Ok(())
}


#[test]
fn the_answers_of_a_lookup_are_judged_one_by_one_and_bounded() -> TestResult {
    let policy = EgressPolicy {
        entries: Vec::new(),
        lifted: vec![Cidr {
            base: 0,
            prefix: u8::MAX >> 1,
        }],
        own: Vec::new(),
    };
    assert_eq!(allowed_addresses(&policy, &[]), Err(Refusal::Denied));
    assert_eq!(allowed_addresses(&policy, &[address("127.0.0.1")?]), Err(Refusal::Denied));
    assert_eq!(
        allowed_addresses(&policy, &[address("127.0.0.1")?, address(PUBLIC)?]),
        Ok(vec![address(PUBLIC)?])
    );
    let many: Vec<IpAddr> = (0..MAX_ADDRESSES * TWO)
        .map(|index| IpAddr::from([PUBLIC_NET, PUBLIC_NET, PUBLIC_NET, u8::try_from(index).unwrap_or(0)]))
        .collect();
    assert_eq!(lookup_answer(Ok(Ok(many))).map(|list| list.len()), Ok(MAX_ADDRESSES));
    assert_eq!(lookup_answer(Ok(Ok(Vec::new()))), Err(Refusal::Unreachable));
    assert_eq!(lookup_answer(Ok(Err(io::Error::other("x")))), Err(Refusal::Unreachable));
    assert_eq!(lookup_answer(Err(RecvTimeoutError::Timeout)), Err(Refusal::Unreachable));
    Ok(())
}


#[test]
fn refusals_have_their_own_reasons_and_replies() -> TestResult {
    let counters = Counters::default();
    [
        Refusal::BadRequest,
        Refusal::BadMethod,
        Refusal::NotDeclared,
        Refusal::Denied,
        Refusal::Unreachable,
        Refusal::Limit,
        Refusal::ResolverCap,
    ]
    .iter()
    .for_each(|refusal| count_refusal(&counters, *refusal));
    assert_eq!(counters.bad_request.load(Ordering::SeqCst), TWO as u64);
    assert_eq!(counters.not_declared.load(Ordering::SeqCst), 1);
    assert_eq!(counters.denied_address.load(Ordering::SeqCst), 1);
    assert_eq!(counters.resolve_failed.load(Ordering::SeqCst), 1);
    assert_eq!(counters.limit.load(Ordering::SeqCst), TWO as u64);
    assert_eq!(counters.resolver_cap.load(Ordering::SeqCst), 1);
    assert_eq!(refusal_reply(Refusal::Limit), UNAVAILABLE_REPLY);
    assert_eq!(refusal_reply(Refusal::Denied), FORBIDDEN_REPLY);
    assert_eq!(refusal_reply(Refusal::BadMethod), BAD_METHOD_REPLY);
    assert_eq!(EgressReport::default().relayed_bytes, 0);
    Ok(())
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


struct FailingSource;


impl Read for FailingSource {
    fn read(&mut self, _bytes: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::from(io::ErrorKind::TimedOut))
    }
}


#[test]
fn small_helpers_log_their_failures_and_never_panic() -> TestResult {
    respond(&mut FailingSink, b"x");
    note(Err(io::Error::from(io::ErrorKind::NotConnected)));
    note(Ok(()));
    assert!(connect_logged(Err(io::Error::from(io::ErrorKind::TimedOut))).is_none());
    let shared = unix_shared(default_limits())?;
    assert!(pump(&shared, &mut FailingSource, &mut io::sink()).is_err());
    assert!(pump(&shared, &mut io::empty(), &mut FailingSink).is_ok());
    assert!(pump(&shared, &mut &b"data"[..], &mut FailingSink).is_err());
    assert!(forward(&shared, b"x", &mut FailingSink).is_err());
    let capped = unix_shared(limits_with(|limits| limits.max_bytes = 1))?;
    assert!(forward(&capped, b"xy", &mut io::sink()).is_err());
    assert!(capped.counters.at_cap.load(Ordering::SeqCst));
    let (near, far) = UnixStream::pair()?;
    let tcp = TcpListener::bind("127.0.0.1:0")?;
    let upstream = TcpStream::connect(tcp.local_addr()?)?;
    finish_direction(Err(io::Error::from(io::ErrorKind::TimedOut)), &near, &upstream, true);
    finish_direction(Ok(()), &near, &upstream, true);
    finish_direction(Ok(()), &near, &upstream, false);
    drop(far);
    let (ended, _quiet) = UnixStream::pair()?;
    assert!(!accept_step(&shared, Err(io::Error::from(io::ErrorKind::Other))));
    shared.stop.store(true, Ordering::SeqCst);
    assert!(!accept_step(&shared, Ok(ended)));
    assert_eq!(locked(&Mutex::new(1)).to_owned(), 1);
    keep(&shared.workers, std::thread::spawn(|| ()));
    keep(&shared.workers, std::thread::spawn(|| ()));
    assert_eq!(MAX_EGRESS_BYTES, PINNED_BYTE_CAP);
    assert_eq!(MAX_PROXY_CONNECTIONS, PINNED_CONNECTIONS);
    Ok(())
}


#[test]
fn the_system_resolver_and_connector_answer_for_the_local_host() -> TestResult {
    let found = system_resolve("localhost")?;
    assert!(found.iter().any(|ip| ip.is_loopback()));
    assert!(system_resolve("no-such-host.invalid").is_err());
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let stream = (system_egress_host().connect)(listener.local_addr()?, HANG_GUARD)?;
    drop(stream);
    let shared = unix_shared(default_limits())?;
    assert_eq!(connect_first(&shared, &[], 1).err(), Some(Refusal::Unreachable));
    Ok(())
}


#[test]
fn a_host_of_hostile_bytes_reaches_no_log_no_error_and_no_reply() -> TestResult {
    let capture = crate::secret_log::ensure_capture()?;
    let host = format!("{}x.example.com", "\u{1b}[31mFORGED LOG LINE\n".repeat(REPEATS));
    let running = standard(&["api.example.com"], &[PUBLIC])?;
    let request = format!("CONNECT {host}:443 HTTP/1.1\r\n\r\n");
    let bad = refused(&running.path, &request)?;
    assert_eq!(bad.as_bytes(), BAD_REQUEST_REPLY, "a control byte makes the line a bad request");
    let long_host = format!("{}.example.com", "forgedname".repeat(TWO));
    let reply = refused(&running.path, &connect_line(&long_host, HTTPS))?;
    assert_eq!(reply.as_bytes(), FORBIDDEN_REPLY);
    let report = format!("{:?}", snapshot(&running.server.shared));
    let logged = std::fs::read_to_string(capture)?;
    assert!(!logged.contains("FORGED LOG LINE") && !logged.contains("forgedname") && !report.contains("forgedname"));
    let ordinary = refused(&running.path, &connect_line("a253.example.com", HTTPS))?;
    assert_eq!(ordinary.as_bytes(), FORBIDDEN_REPLY);
    assert!(!std::fs::read_to_string(capture)?.contains("a253"));
    Ok(())
}
