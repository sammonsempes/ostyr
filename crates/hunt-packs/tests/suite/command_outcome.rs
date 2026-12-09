use crate::common::types::TestResult;
use crate::sample::params::{param, sent_params};
use crate::stub::{accept_guarded, read_request, reply, serve_check};
use core_pg::scope::{tenant_scope, TenantScope};
use hunt_packs::command_outcome::{
    bounded, check_key, fetch_command_outcome, millis_of, outcome_statement, parse_outcome_body, read_command_outcome, read_outcome_body, window_of,
    OutcomeKey, OutcomePair, OutcomeReadError, CLOCK_SKEW_SECONDS, MAX_AGENT_BYTES, MAX_KIND_BYTES, MAX_OUTCOME_BODY_BYTES, MAX_OUTCOME_ROWS,
    OUTCOME_SETTLE_SECONDS, REASON_CUT,
};
use hunt_packs::events::{limits, EventsError, FetchSettings, LimitKind, EVENTS_DATABASE, MIN_TIMEOUT_MS};
use metric_alerts::fetch::agent_for;
use siem_ingest::reader_profile::pin_clause;
use socket2::{Domain, Socket, Type};
use std::io::{self, Read};
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::thread::{spawn, JoinHandle};
use std::time::Duration;


const TENANT: &str = "acme";


const AGENT: &str = "pc-01";


const KIND: &str = "ping";


const SEQUENCE: u64 = 7;


const ISSUED_AT: u64 = 10_000;


const EXPIRES_AT: u64 = 10_300;


const FROM_MS: &str = "9400000";


const TO_MS: &str = "11200000";


const LONG: Duration = Duration::from_secs(60);


const SHORT: Duration = Duration::from_millis(300);


const GUARD: Duration = Duration::from_secs(10);


const OK: &str = "200 OK";


const FAILED: &str = "500 Internal Server Error";


const MARKER: &str = "SERVER-MARKER-5d2e";


const TWO: u64 = 2;


const INVALID_UTF8: [u8; 2] = [0xff, 0xfe];


const COUNT_FIVE: usize = 5;


const COUNT_THREE: usize = 3;


const OVER_CUT: usize = 66;


const SKEW_MILLIS: u64 = 1_000;


#[cfg(unix)]
const OWNER_ONLY: u32 = 0o600;


const CODE_HEADERS: [(&str, LimitKind); 4] = [
    ("X-ClickHouse-Exception-Code: 160\r\n", LimitKind::Time),
    ("X-ClickHouse-Exception-Code: 158\r\n", LimitKind::Rows),
    ("X-ClickHouse-Exception-Code: 307\r\n", LimitKind::Bytes),
    ("X-ClickHouse-Exception-Code: 159\r\n", LimitKind::Time),
];


const STATEMENT: &str = "SELECT DISTINCT
toValidUTF8(substring(`event.outcome`, 1, 65)) AS out_outcome,
toValidUTF8(substring(`agent.command.reason`, 1, 65)) AS out_reason
FROM events
WHERE tenant = {tenant:String}
AND `agent.id` = {agent:String}
AND `event.dataset` = 'ostyr.agent.command'
AND `agent.command.kind` = {kind:String}
AND `agent.command.sequence` = {sequence:UInt64}
AND `agent.command.issued_at` = {issued_at:UInt64}
AND `@timestamp` >= fromUnixTimestamp64Milli({from_ms:Int64}, 'UTC')
AND `@timestamp` <= fromUnixTimestamp64Milli({to_ms:Int64}, 'UTC')
ORDER BY out_outcome, out_reason
LIMIT 2";


const HUGE_AGENT_BYTES: usize = 70_000;


fn settings(port: u16) -> FetchSettings {
    FetchSettings {
        url: format!("http://127.0.0.1:{port}"),
        user: "ostyr".to_string(),
        password_file: "unused".into(),
        ca_file: None,
        timeout_ms: MIN_TIMEOUT_MS,
        database: Some(EVENTS_DATABASE.to_string()),
    }
}


fn key() -> OutcomeKey {
    OutcomeKey {
        kind: KIND.to_owned(),
        agent: AGENT.to_owned(),
        sequence: SEQUENCE,
        issued_at: ISSUED_AT,
        expires_at: EXPIRES_AT,
    }
}


fn scope() -> Result<TenantScope, Box<dyn std::error::Error>> {
    Ok(tenant_scope(TENANT)?)
}


fn bound() -> Result<(TcpListener, u16), io::Error> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let port = listener.local_addr()?.port();
    Ok((listener, port))
}


fn read_at(port: u16, asked: &OutcomeKey, budget: Duration) -> Result<Vec<OutcomePair>, Box<dyn std::error::Error>> {
    let agent = agent_for(&settings(port))?;
    Ok(read_command_outcome(&agent, &settings(port), "pw", &scope()?, asked, &|| budget).map(|rows| rows.pairs)?)
}


fn attempt_at(port: u16, asked: &OutcomeKey, budget: Duration) -> Result<Result<Vec<OutcomePair>, OutcomeReadError>, Box<dyn std::error::Error>> {
    let agent = agent_for(&settings(port))?;
    Ok(read_command_outcome(&agent, &settings(port), "pw", &scope()?, asked, &|| budget).map(|rows| rows.pairs))
}


fn finished(handle: JoinHandle<io::Result<String>>) -> Result<String, Box<dyn std::error::Error>> {
    Ok(handle.join().map_err(|_panic| "the stand-in panicked")??)
}


fn read_served(
    status: &'static str,
    extra: &'static str,
    body: Vec<u8>,
) -> Result<Result<Vec<OutcomePair>, OutcomeReadError>, Box<dyn std::error::Error>> {
    let (listener, port) = bound()?;
    let handle = reply(listener, status, extra, body);
    let outcome = attempt_at(port, &key(), LONG)?;
    finished(handle)?;
    Ok(outcome)
}


fn untouched(listener: &TcpListener) -> Result<bool, io::Error> {
    listener.set_nonblocking(true)?;
    Ok(matches!(listener.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock))
}


fn line(outcome: &str, reason: &str) -> String {
    format!("{{\"out_outcome\":\"{outcome}\",\"out_reason\":\"{reason}\"}}\n")
}


fn pair(outcome: &str, reason: &str) -> OutcomePair {
    OutcomePair {
        outcome: outcome.to_owned(),
        reason: reason.to_owned(),
    }
}


#[test]
fn the_statement_is_pinned_whole_with_the_reader_pins() -> TestResult {
    let pins = pin_clause(&limits(), MAX_OUTCOME_ROWS);
    assert_eq!(outcome_statement(), format!("{STATEMENT}{pins} FORMAT JSONEachRow"));
    assert_eq!(MAX_OUTCOME_ROWS, TWO);
    assert!(pins.contains("max_result_rows = 2"));
    Ok(())
}


#[test]
fn a_read_sends_every_parameter_and_the_whole_statement() -> TestResult {
    let (listener, port) = bound()?;
    let handle = reply(listener, OK, "", line("success", "ok").into_bytes());
    let rows = read_at(port, &key(), LONG)?;
    assert_eq!(rows, vec![pair("success", "ok")]);
    let request = finished(handle)?;
    let expected = [
        ("tenant", TENANT),
        ("agent", AGENT),
        ("kind", KIND),
        ("sequence", "7"),
        ("issued_at", "10000"),
        ("from_ms", FROM_MS),
        ("to_ms", TO_MS),
    ];
    for (name, value) in expected {
        assert_eq!(param(&request, &format!("param_{name}"))?, value, "{name}");
    }
    let names: Vec<String> = sent_params(&request)?.into_iter().map(|(name, _)| name).collect();
    for (name, _) in expected {
        assert_eq!(names.iter().filter(|sent| **sent == format!("param_{name}")).count(), 1, "{name}");
    }
    assert!(request.ends_with(&outcome_statement()));
    Ok(())
}


#[test]
fn the_window_is_the_skew_around_the_command() -> TestResult {
    assert_eq!(window_of(&key())?, (FROM_MS.to_owned(), TO_MS.to_owned()));
    let early = OutcomeKey { issued_at: 1, ..key() };
    assert_eq!(window_of(&early)?.0, "0");
    assert_eq!(CLOCK_SKEW_SECONDS * SKEW_MILLIS, (ISSUED_AT * SKEW_MILLIS) - FROM_MS.parse::<u64>()?);
    assert_eq!(
        (EXPIRES_AT + CLOCK_SKEW_SECONDS + OUTCOME_SETTLE_SECONDS) * SKEW_MILLIS,
        TO_MS.parse::<u64>()?
    );
    let huge = OutcomeKey {
        expires_at: u64::MAX,
        ..key()
    };
    assert_eq!(window_of(&huge), Err(OutcomeReadError::Window));
    let wide = OutcomeKey {
        expires_at: u64::MAX / SKEW_MILLIS,
        ..key()
    };
    assert_eq!(window_of(&wide), Err(OutcomeReadError::Window));
    assert_eq!(millis_of(u64::MAX), Err(OutcomeReadError::Window));
    assert_eq!(millis_of(1)?, "1000");
    Ok(())
}


#[test]
fn an_over_length_agent_or_kind_is_refused_before_any_io() -> TestResult {
    let (listener, port) = bound()?;
    assert_eq!(
        check_key(&OutcomeKey {
            agent: "a".repeat(MAX_AGENT_BYTES),
            ..key()
        }),
        Ok(())
    );
    assert_eq!(
        check_key(&OutcomeKey {
            kind: "k".repeat(MAX_KIND_BYTES),
            ..key()
        }),
        Ok(())
    );
    assert_eq!(
        check_key(&OutcomeKey {
            kind: "collect_status".to_owned(),
            ..key()
        }),
        Ok(())
    );
    for bad in [
        OutcomeKey {
            agent: "a".repeat(MAX_AGENT_BYTES + 1),
            ..key()
        },
        OutcomeKey {
            agent: "a".repeat(HUGE_AGENT_BYTES),
            ..key()
        },
        OutcomeKey {
            kind: "k".repeat(MAX_KIND_BYTES + 1),
            ..key()
        },
    ] {
        assert_eq!(attempt_at(port, &bad, LONG)?, Err(OutcomeReadError::BadKey));
    }
    assert!(untouched(&listener)?);
    Ok(())
}


#[test]
fn a_key_that_could_match_unrelated_rows_is_refused_before_any_io() -> TestResult {
    let (listener, port) = bound()?;
    for bad in [
        OutcomeKey {
            agent: String::new(),
            ..key()
        },
        OutcomeKey {
            kind: String::new(),
            ..key()
        },
    ] {
        assert_eq!(attempt_at(port, &bad, LONG)?, Err(OutcomeReadError::BadKey));
    }
    let overflow = OutcomeKey {
        expires_at: u64::MAX,
        ..key()
    };
    assert_eq!(attempt_at(port, &overflow, LONG)?, Err(OutcomeReadError::Window));
    assert!(untouched(&listener)?);
    Ok(())
}


#[test]
fn rows_are_returned_as_stored_at_most_two() -> TestResult {
    assert_eq!(read_served(OK, "", Vec::new())?, Ok(Vec::new()));
    let both = format!("{}{}", line("failure", "bad_thing"), line("success", "ok"));
    assert_eq!(
        read_served(OK, "", both.into_bytes())?,
        Ok(vec![pair("failure", "bad_thing"), pair("success", "ok")])
    );
    let third = format!("{}{}{}", line("a", "b"), line("c", "d"), line("e", "f"));
    assert_eq!(read_served(OK, "", third.into_bytes())?, Err(OutcomeReadError::MalformedReply));
    Ok(())
}


#[test]
fn every_wrong_shape_is_a_fixed_malformed_reply() -> TestResult {
    let long = "a".repeat(OVER_CUT);
    let reason_fits = "a".repeat(REASON_CUT);
    let exact = line("success", &reason_fits);
    assert_eq!(parse_outcome_body(exact.as_bytes())?.pairs, vec![pair("success", &reason_fits)]);
    for body in [
        format!("{{\"out_outcome\":\"x\",\"out_reason\":\"{MARKER}\",\"extra\":1}}\n"),
        "{\"out_outcome\":\"x\"}\n".to_owned(),
        format!("{{\"out_outcome\":1,\"out_reason\":\"{MARKER}\"}}\n"),
        format!("{MARKER}\n"),
        format!("{{\"exception\":\"{MARKER}\"}}\n"),
        line("success", &long),
        line(&long, "ok"),
        line("success", "ok").trim_end().to_owned(),
        "\n".to_owned(),
    ] {
        let error = parse_outcome_body(body.as_bytes()).err().ok_or("accepted")?;
        assert_eq!(error, OutcomeReadError::MalformedReply, "{body}");
        assert!(!format!("{error} {error:?}").contains(MARKER));
    }
    assert_eq!(parse_outcome_body(&INVALID_UTF8), Err(OutcomeReadError::MalformedReply));
    assert_eq!(bounded("abc".to_owned(), COUNT_THREE)?, "abc");
    assert_eq!(bounded("abcd".to_owned(), COUNT_THREE), Err(OutcomeReadError::MalformedReply));
    Ok(())
}


#[test]
fn a_body_over_the_byte_cap_is_named() -> TestResult {
    let over = vec![b'x'; usize::try_from(MAX_OUTCOME_BODY_BYTES)? + 1];
    assert_eq!(read_outcome_body(&mut over.as_slice()), Err(OutcomeReadError::BodyOverCap));
    let at = vec![b'x'; usize::try_from(MAX_OUTCOME_BODY_BYTES)?];
    assert_eq!(read_outcome_body(&mut at.as_slice())?.len(), at.len());
    assert_eq!(read_served(OK, "", over)?, Err(OutcomeReadError::BodyOverCap));
    struct Broken;
    impl Read for Broken {
        fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::other(MARKER))
        }
    }
    let error = read_outcome_body(&mut Broken).err().ok_or("accepted")?;
    assert_eq!(error, OutcomeReadError::Unavailable);
    assert!(!format!("{error:?}").contains(MARKER));
    Ok(())
}


#[test]
fn a_store_error_is_never_empty_rows() -> TestResult {
    for (header, kind) in CODE_HEADERS {
        assert_eq!(
            read_served(FAILED, header, MARKER.as_bytes().to_vec())?,
            Err(OutcomeReadError::ReadLimit(kind)),
            "{header}"
        );
    }
    assert_eq!(
        read_served(FAILED, "X-ClickHouse-Exception-Code: 62\r\n", Vec::new())?,
        Err(OutcomeReadError::Unavailable)
    );
    assert_eq!(read_served(FAILED, "", Vec::new())?, Err(OutcomeReadError::Unavailable));
    assert_eq!(read_served("401 Unauthorized", "", Vec::new())?, Err(OutcomeReadError::Refused));
    Ok(())
}


#[test]
fn the_events_errors_map_without_loss() -> TestResult {
    let table = [
        (EventsError::ReadLimit(LimitKind::Bytes), OutcomeReadError::ReadLimit(LimitKind::Bytes)),
        (EventsError::Malformed, OutcomeReadError::MalformedReply),
        (EventsError::ProfileChanged(COUNT_THREE), OutcomeReadError::ProfileChanged(COUNT_THREE)),
        (EventsError::Unavailable, OutcomeReadError::Unavailable),
        (EventsError::Setup, OutcomeReadError::Setup),
        (EventsError::BadRequest, OutcomeReadError::Refused),
        (EventsError::Tenant, OutcomeReadError::Refused),
        (EventsError::Clock, OutcomeReadError::Refused),
        (EventsError::Refused, OutcomeReadError::Refused),
        (EventsError::Join, OutcomeReadError::Refused),
    ];
    for (from, expected) in table {
        assert_eq!(OutcomeReadError::from(from), expected);
    }
    for error in [
        OutcomeReadError::BadKey,
        OutcomeReadError::Window,
        OutcomeReadError::BodyOverCap,
        OutcomeReadError::ProfileChanged(COUNT_FIVE),
        OutcomeReadError::Refused,
        OutcomeReadError::Setup,
    ] {
        assert!(!error.to_string().is_empty());
        assert!(std::error::Error::source(&error).is_none());
    }
    Ok(())
}


#[test]
fn a_refused_connection_a_held_peer_and_a_spent_budget_never_give_rows() -> TestResult {
    let socket = Socket::new(Domain::IPV4, Type::STREAM, None)?;
    socket.bind(&SocketAddr::from((Ipv4Addr::LOCALHOST, 0)).into())?;
    let port = socket.local_addr()?.as_socket().ok_or("no address")?.port();
    assert_eq!(attempt_at(port, &key(), LONG)?, Err(OutcomeReadError::Unavailable));
    let (listener, live) = bound()?;
    assert_eq!(attempt_at(live, &key(), Duration::ZERO)?, Err(OutcomeReadError::Unavailable));
    assert!(untouched(&listener)?);
    let (held, held_port) = bound()?;
    let handle = spawn(move || {
        serve_check(&held)?;
        let mut stream = accept_guarded(&held)?;
        read_request(&mut stream)?;
        stream.set_read_timeout(Some(GUARD))?;
        let mut sink = [0; 1];
        stream.read(&mut sink).map(|_count| String::new())
    });
    assert_eq!(attempt_at(held_port, &key(), SHORT)?, Err(OutcomeReadError::Unavailable));
    finished(handle)?;
    Ok(())
}


#[test]
fn a_refused_settings_check_is_a_profile_change_before_the_read() -> TestResult {
    let (listener, port) = bound()?;
    let handle = spawn(move || {
        let stream = accept_guarded(&listener)?;
        crate::stub::serve(stream, FAILED, "X-ClickHouse-Exception-Code: 164\r\n", MARKER.as_bytes())
    });
    let outcome = attempt_at(port, &key(), LONG)?;
    finished(handle)?;
    assert_eq!(outcome, Err(OutcomeReadError::ProfileChanged(1)));
    Ok(())
}


#[test]
fn the_snapshot_entry_checks_the_settings_then_reads() -> TestResult {
    let dir = tempfile::tempdir()?;
    let password_file = dir.path().join("password");
    std::fs::write(&password_file, "pw")?;
    set_private(&password_file)?;
    let (listener, port) = bound()?;
    let good = FetchSettings {
        password_file: password_file.clone(),
        ..settings(port)
    };
    let short = FetchSettings {
        timeout_ms: MIN_TIMEOUT_MS - 1,
        ..good.clone()
    };
    let missing_password = FetchSettings {
        password_file: dir.path().join("absent"),
        ..good.clone()
    };
    let missing_ca = FetchSettings {
        ca_file: Some(dir.path().join("absent.pem")),
        ..good.clone()
    };
    for broken in [short, missing_password, missing_ca] {
        assert_eq!(fetch_command_outcome(&broken, &scope()?, &key()), Err(OutcomeReadError::Setup));
    }
    assert!(untouched(&listener)?);
    listener.set_nonblocking(false)?;
    let handle = reply(listener, OK, "", line("failure", "refused").into_bytes());
    let rows = fetch_command_outcome(&good, &scope()?, &key())?;
    finished(handle)?;
    assert_eq!(rows.pairs, vec![pair("failure", "refused")]);
    Ok(())
}


#[cfg(unix)]
fn set_private(path: &std::path::Path) -> Result<(), io::Error> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(OWNER_ONLY))
}


#[cfg(not(unix))]
fn set_private(_path: &std::path::Path) -> Result<(), io::Error> {
    Ok(())
}
