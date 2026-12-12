use crate::agent::{answer, standard_agent, AGENT_UPTIME};
use crate::common::types::TestResult;
use network_devices::model::{AuthProtocol, PlanEntry, PrivProtocol, SnmpVersion};
use network_devices::snmp_client::{
    count, poll_entry, protocols_of, receive_from, timeout_as_none, total, DiscardKind, Discards, PollSettings, SnmpReading, ATTEMPTS, DEADLINE,
    MAX_DISCARDS, REQUEST_TIMEOUT, SNMP_PORT,
};
use network_devices::snmp_credentials::{parse_credentials, Credentials};
use network_devices::snmp_error::SnmpError;
use network_devices::snmp_random::{random_id, random_id_with, random_seed, random_seed_with, MAX_ID};
use network_devices::snmp_text::{cut, describe, MAX_STRING_BYTES, REPLACEMENT};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::thread::{spawn, JoinHandle};
use std::time::Duration;


const CREDENTIALS: &str = "username: lab\nauth_password: labauthpass1\npriv_password: labprivpass1\n";


const SERVED_REQUESTS: usize = 3;


const AGENT_WAIT: Duration = Duration::from_secs(20);


const BUFFER_BYTES: usize = 2048;


const SMALL_BUFFER_BYTES: usize = 16;


const FILL_BYTE: u8 = 0xff;


const PEER: [u8; 4] = [192, 0, 2, 1];


const RECEIVED_BYTES: usize = 5;


const RECEIVED_LENGTH: usize = 3;


const SEED_BYTES: [u8; 8] = [FILL_BYTE; 8];


const DEFAULT_ATTEMPTS: usize = 2;


const DEFAULT_DISCARDS: usize = 64;


const DEFAULT_ATTEMPT_SECONDS: u64 = 5;


const DEFAULT_DEADLINE_SECONDS: u64 = 12;


const WIRE_PORT: u16 = 161;


const CUT_ONE: &str = "[cut, 1 bytes]";


const CUT_TWO: &str = "[cut, 2 bytes]";


const SALT_LENGTH: usize = 8;


const SHORT_WAIT: Duration = Duration::from_millis(20);


fn full_fill(buffer: &mut [u8]) -> Result<(), getrandom::Error> {
    buffer.fill(FILL_BYTE);
    Ok(())
}


fn failing_fill(_buffer: &mut [u8]) -> Result<(), getrandom::Error> {
    Err(getrandom::Error::UNSUPPORTED)
}


fn credentials() -> Result<Credentials, Box<dyn std::error::Error>> {
    Ok(parse_credentials(CREDENTIALS)?)
}


fn entry(address: Option<IpAddr>, version: SnmpVersion, protocols: Option<(AuthProtocol, PrivProtocol)>) -> PlanEntry {
    PlanEntry {
        tenant: "acme".to_owned(),
        name: "core-sw1".to_owned(),
        addresses: address.into_iter().collect(),
        version,
        auth_protocol: protocols.map(|pair| pair.0),
        priv_protocol: protocols.map(|pair| pair.1),
        credentials: "acme/core-sw1.snmp".to_owned(),
    }
}


fn serve_one_poll(socket: UdpSocket, spoof: bool) -> JoinHandle<()> {
    spawn(move || {
        let agent = standard_agent();
        let noise = UdpSocket::bind(SocketAddr::new(
            socket.local_addr().map_or(IpAddr::V4(Ipv4Addr::LOCALHOST), |own| own.ip()),
            0,
        ));
        if let Err(error) = socket.set_read_timeout(Some(AGENT_WAIT)) {
            tracing::warn!(%error, "agent stand-in cannot set its read timeout");
        }
        (0..SERVED_REQUESTS).for_each(|index| {
            let mut buffer = [0u8; BUFFER_BYTES];
            if let Ok((length, from)) = socket.recv_from(&mut buffer) {
                if let (true, Ok(noise_socket)) = (spoof && index == 0, &noise) {
                    if let Err(error) = noise_socket.send_to(b"not snmp", from) {
                        tracing::warn!(%error, "agent stand-in cannot send noise");
                    }
                }
                let replies = buffer.get(..length).map_or_else(Vec::new, |request| {
                    answer(&agent, request).unwrap_or_else(|error| {
                        tracing::warn!(%error, "agent stand-in cannot answer");
                        Vec::new()
                    })
                });
                replies.iter().for_each(|reply| {
                    if let Err(error) = socket.send_to(reply, from) {
                        tracing::warn!(%error, "agent stand-in cannot reply");
                    }
                });
            }
        });
    })
}


fn expected() -> SnmpReading {
    SnmpReading {
        uptime_ticks: AGENT_UPTIME,
        name: "nw1a-lab".to_owned(),
        description: "Linux nw1a-lab".to_owned(),
    }
}


fn poll_over(bind: IpAddr, spoof: bool) -> TestResult {
    let socket = UdpSocket::bind(SocketAddr::new(bind, 0))?;
    let port = socket.local_addr()?.port();
    let handle = serve_one_poll(socket, spoof);
    let settings = PollSettings {
        port,
        ..PollSettings::default()
    };
    let reading = poll_entry(
        &entry(Some(bind), SnmpVersion::V3, Some((AuthProtocol::Sha256, PrivProtocol::Aes128))),
        &credentials()?,
        &settings,
    )?;
    assert_eq!(reading, expected());
    assert!(handle.join().is_ok());
    Ok(())
}


#[test]
fn a_real_udp_exchange_over_ipv4_reads_and_survives_noise() -> TestResult {
    poll_over(IpAddr::V4(Ipv4Addr::LOCALHOST), true)
}


#[test]
fn a_real_udp_exchange_over_ipv6_reads() -> TestResult {
    poll_over(IpAddr::V6(Ipv6Addr::LOCALHOST), false)
}


#[test]
fn only_v3_with_both_protocols_and_an_address_is_polled() -> TestResult {
    let address = Some(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let pair = Some((AuthProtocol::Sha256, PrivProtocol::Aes128));
    let settings = PollSettings::default();
    let secrets = credentials()?;
    assert!(matches!(
        poll_entry(&entry(address, SnmpVersion::V2c, pair), &secrets, &settings),
        Err(SnmpError::InsecureVersion)
    ));
    assert!(matches!(
        poll_entry(&entry(address, SnmpVersion::V1, pair), &secrets, &settings),
        Err(SnmpError::InsecureVersion)
    ));
    assert!(matches!(
        poll_entry(&entry(address, SnmpVersion::V3, None), &secrets, &settings),
        Err(SnmpError::Settings)
    ));
    assert!(matches!(
        poll_entry(&entry(None, SnmpVersion::V3, pair), &secrets, &settings),
        Err(SnmpError::Settings)
    ));
    assert!(protocols_of(&entry(address, SnmpVersion::V3, pair)).is_ok());
    Ok(())
}


#[test]
fn the_defaults_are_the_documented_bounds() -> TestResult {
    let defaults = PollSettings::default();
    assert_eq!(
        (
            defaults.port,
            defaults.request_timeout,
            defaults.attempts,
            defaults.deadline,
            defaults.max_discards
        ),
        (SNMP_PORT, REQUEST_TIMEOUT, ATTEMPTS, DEADLINE, MAX_DISCARDS)
    );
    assert_eq!((SNMP_PORT, ATTEMPTS, MAX_DISCARDS), (WIRE_PORT, DEFAULT_ATTEMPTS, DEFAULT_DISCARDS));
    assert_eq!(
        (REQUEST_TIMEOUT, DEADLINE),
        (
            Duration::from_secs(DEFAULT_ATTEMPT_SECONDS),
            Duration::from_secs(DEFAULT_DEADLINE_SECONDS)
        )
    );
    Ok(())
}


#[test]
fn each_discard_kind_has_its_own_counter() -> TestResult {
    let table = [
        (
            DiscardKind::SpoofedReply,
            Discards {
                spoofed_reply: 1,
                ..Discards::default()
            },
        ),
        (
            DiscardKind::Oversized,
            Discards {
                oversized: 1,
                ..Discards::default()
            },
        ),
        (
            DiscardKind::Malformed,
            Discards {
                malformed: 1,
                ..Discards::default()
            },
        ),
        (
            DiscardKind::Authentication,
            Discards {
                authentication: 1,
                ..Discards::default()
            },
        ),
        (
            DiscardKind::Engine,
            Discards {
                engine: 1,
                ..Discards::default()
            },
        ),
        (
            DiscardKind::MsgId,
            Discards {
                msg_id: 1,
                ..Discards::default()
            },
        ),
        (
            DiscardKind::RequestId,
            Discards {
                request_id: 1,
                ..Discards::default()
            },
        ),
        (
            DiscardKind::Window,
            Discards {
                window: 1,
                ..Discards::default()
            },
        ),
        (
            DiscardKind::Unencrypted,
            Discards {
                unencrypted: 1,
                ..Discards::default()
            },
        ),
    ];
    table.iter().for_each(|(kind, expected_counters)| {
        let mut counters = Discards::default();
        count(&mut counters, *kind);
        assert_eq!((&counters, total(&counters)), (expected_counters, 1));
    });
    Ok(())
}


#[test]
fn a_read_timeout_is_none_and_other_failures_are_kept() -> TestResult {
    let from = SocketAddr::from((PEER, SNMP_PORT));
    assert_eq!(timeout_as_none(Ok((RECEIVED_LENGTH, from)))?, Some((RECEIVED_LENGTH, from)));
    assert_eq!(timeout_as_none(Err(io::Error::from(io::ErrorKind::WouldBlock)))?, None);
    assert_eq!(timeout_as_none(Err(io::Error::from(io::ErrorKind::TimedOut)))?, None);
    assert_eq!(
        timeout_as_none(Err(io::Error::from(io::ErrorKind::ConnectionReset)))
            .err()
            .map(|error| error.kind()),
        Some(io::ErrorKind::ConnectionReset)
    );
    let socket = UdpSocket::bind("127.0.0.1:0")?;
    let mut buffer = [0u8; SMALL_BUFFER_BYTES];
    assert_eq!(receive_from(&socket, &mut buffer, SHORT_WAIT)?, None);
    let sender = UdpSocket::bind("127.0.0.1:0")?;
    sender.send_to(b"hello", socket.local_addr()?)?;
    let received = receive_from(&socket, &mut buffer, AGENT_WAIT)?;
    assert_eq!(received, Some((RECEIVED_BYTES, sender.local_addr()?)));
    Ok(())
}


#[test]
fn strings_are_cleaned_and_cut_on_a_character_boundary() -> TestResult {
    assert_eq!(describe(b"line one\r\nline two"), format!("line one{REPLACEMENT}{REPLACEMENT}line two"));
    assert_eq!(describe(&[b'a', FILL_BYTE, b'b']), "a\u{FFFD}b");
    assert_eq!(describe("tab\u{200b}bed".as_bytes()), format!("tab{REPLACEMENT}bed"));
    let exact = "x".repeat(MAX_STRING_BYTES);
    assert_eq!(cut(exact.clone()), exact);
    assert_eq!(cut(format!("{exact}y")), format!("{exact}{CUT_ONE}"));
    let short = "x".repeat(MAX_STRING_BYTES - 1);
    assert_eq!(cut(format!("{short}\u{e9}")), format!("{short}{CUT_TWO}"));
    Ok(())
}


#[test]
fn identifiers_and_seeds_fail_loudly() -> TestResult {
    assert!(random_id().is_ok());
    assert_eq!(random_id_with(full_fill)?, MAX_ID);
    assert!(matches!(random_id_with(failing_fill), Err(SnmpError::Entropy)));
    assert!(matches!(random_seed_with(failing_fill), Err(SnmpError::Entropy)));
    assert_eq!(random_seed_with(full_fill)?, SEED_BYTES);
    assert_eq!(random_seed()?.len(), SALT_LENGTH);
    Ok(())
}
