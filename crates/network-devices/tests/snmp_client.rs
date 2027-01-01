#[path = "common/agent/mod.rs"]
mod agent;
mod common;
#[path = "common/poll.rs"]
mod poll;


use agent::types::Responder;
use agent::{
    agent_with, answer, flags0_message, flags0_report, other_port, report_pdu, response, response_pdu, run_scripted, sealed, standard_agent,
    standard_varbinds, target, window_report, Agent, Run, Setup, AGENT_TIME, AGENT_UPTIME, DESCRIPTION, ENGINE_ID, FIXED_ID, NAME,
    NOT_IN_TIME_WINDOWS, PRIVATE_PASSWORD, UNKNOWN_ENGINE_IDS, UPTIME, WRONG_DIGESTS,
};
use common::types::TestResult;
use network_devices::model::{AuthProtocol, PrivProtocol};
use network_devices::snmp_ber::sequence;
use network_devices::snmp_client::{Discards, PollSettings, SnmpReading, DEADLINE, MAX_DISCARDS, MAX_STEPS, REQUEST_TIMEOUT};
use network_devices::snmp_codec::{usm_of, PduKind, ReportClass, VarBind, VarValue, MAX_DATAGRAM_BYTES};
use network_devices::snmp_credentials::{parse_credentials, Credentials};
use network_devices::snmp_error::{AuthFailure, SnmpError};
use network_devices::snmp_usm::{derive_keys, SALT_BYTES};
use snmp_parser::parse_snmp_v3;
use std::net::SocketAddr;
use std::time::Duration;


const PROTOCOLS: (AuthProtocol, PrivProtocol) = (AuthProtocol::Sha256, PrivProtocol::Aes128);


const CREDENTIALS: &str = "username: lab\nauth_password: labauthpass1\npriv_password: labprivpass1\n";


const SHORT_DEADLINE_SECONDS: u64 = 7;


const FLOOD: usize = 70;


const NESTED: usize = 250;


const TRUNCATED: usize = 20;


const HUGE: usize = 65_000;


const CONTACT: [u64; 9] = [1, 3, 6, 1, 2, 1, 1, 6, 0];


const USM_DECRYPTION_ERRORS: u64 = 6;


const USM_UNKNOWN_USER_NAMES: u64 = 3;


const SENDS_WITH_RETRY: usize = 3;


const SENDS_PLAIN: usize = 2;


const TWICE: usize = 2;


const THRICE: usize = 3;


const RETRY_INDEX: usize = 2;


const INSIDE_WINDOW_TIME: u32 = 5;


const SQUEEZED_SECOND: Duration = Duration::from_secs(2);


const SLOW_DELIVERY: Duration = Duration::from_secs(2);


const TIGHT_DEADLINE: Duration = Duration::from_secs(4);


const JUNK_BYTES: usize = 10;


const JUNK: [u8; 3] = [1, 2, 3];


const LONG_TEXT: usize = 300;


const INVALID_BYTE: u8 = 0xff;


const CUT_MARKER_BYTES: usize = 48;


const REBOOTED: u32 = 2;


const FAR_TIME: u32 = 1_000;


const LOCKED_BOOTS: u32 = 0x8000_0000;


const ERROR_STATUS: u32 = 2;


const OTHER_ENGINE: [u8; 12] = [9; 12];


const BAD_TAG: [u8; 4] = [0x30, 0x03, 0x02, 0x01];


const HUGE_LENGTH: [u8; 9] = [0x30, 0x84, 0x80, 0, 0, 0, 0x02, 0x01, 0x03];


const JUNK_FILL: u8 = 0x55;


const OLD_SHIFT: u32 = 7;


const WRONG_ID_DISCARDS: usize = 4;


fn credentials() -> Result<Credentials, Box<dyn std::error::Error>> {
    Ok(parse_credentials(CREDENTIALS)?)
}


fn to_wire(datagrams: Result<Vec<Vec<u8>>, Box<dyn std::error::Error>>, from: SocketAddr) -> Vec<(Vec<u8>, SocketAddr)> {
    datagrams.map_or_else(|_| Vec::new(), |list| list.into_iter().map(|datagram| (datagram, from)).collect())
}


fn one(datagram: Result<Vec<u8>, Box<dyn std::error::Error>>) -> Vec<(Vec<u8>, SocketAddr)> {
    to_wire(datagram.map(|bytes| vec![bytes]), target())
}


fn serve(agent: &Agent, request: &[u8]) -> Vec<(Vec<u8>, SocketAddr)> {
    to_wire(answer(agent, request), target())
}


fn run_with(settings: &PollSettings, setup: &Setup, respond: &Responder) -> Result<Run, Box<dyn std::error::Error>> {
    Ok(run_scripted(&credentials()?, PROTOCOLS, settings, setup, respond))
}


fn run_standard(agent: &Agent) -> Result<Run, Box<dyn std::error::Error>> {
    run_with(&PollSettings::default(), &Setup::default(), &|_, request| serve(agent, request))
}


fn expected() -> SnmpReading {
    SnmpReading {
        uptime_ticks: AGENT_UPTIME,
        name: "nw1a-lab".to_owned(),
        description: "Linux nw1a-lab".to_owned(),
    }
}


fn nothing_ignored(discards: &Discards) -> bool {
    network_devices::snmp_client::total(discards) == 0
}


#[test]
fn a_good_reading_follows_a_discovery_and_a_time_window_report() -> TestResult {
    let run = run_standard(&standard_agent())?;
    assert_eq!(run.result?, expected());
    assert!(nothing_ignored(&run.discarded));
    assert_eq!(run.trace.sent.len(), SENDS_WITH_RETRY);
    assert_ne!(run.trace.sent.get(1), run.trace.sent.get(RETRY_INDEX));
    Ok(())
}


fn salt_of(datagram: Option<&Vec<u8>>) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let bytes = datagram.ok_or("no datagram")?;
    let (_, message) = parse_snmp_v3(bytes).map_err(|_| "unparsable request")?;
    Ok(usm_of(&message.security_params)?.msg_privacy_parameters.to_vec())
}


#[test]
fn two_seals_of_one_call_never_share_a_salt() -> TestResult {
    let run = run_standard(&standard_agent())?;
    let first = salt_of(run.trace.sent.get(1))?;
    let second = salt_of(run.trace.sent.get(RETRY_INDEX))?;
    assert_eq!(first.len(), SALT_BYTES);
    assert_ne!(first, second);
    Ok(())
}


#[test]
fn an_agent_inside_the_window_answers_the_first_get() -> TestResult {
    let mut fresh = standard_agent();
    fresh.boots = 0;
    fresh.time = INSIDE_WINDOW_TIME;
    let run = run_standard(&fresh)?;
    assert_eq!(run.result?, expected());
    assert_eq!(run.trace.sent.len(), SENDS_PLAIN);
    Ok(())
}


#[test]
fn every_declared_protocol_pair_reads() -> TestResult {
    let auths = [AuthProtocol::Sha256, AuthProtocol::Sha384, AuthProtocol::Sha512];
    let privs = [PrivProtocol::Aes128, PrivProtocol::Aes192, PrivProtocol::Aes256];
    auths.iter().try_for_each(|auth| {
        privs.iter().try_for_each(|privacy| -> TestResult {
            let pair = agent_with(*auth, *privacy, "labauthpass1", PRIVATE_PASSWORD);
            let run = run_scripted(
                &credentials()?,
                (*auth, *privacy),
                &PollSettings::default(),
                &Setup::default(),
                &|_, request| serve(&pair, request),
            );
            assert_eq!(run.result?, expected());
            Ok(())
        })
    })
}


#[test]
fn a_wrong_authentication_password_is_named_from_the_unauthenticated_report() -> TestResult {
    let wrong = agent_with(AuthProtocol::Sha256, PrivProtocol::Aes128, "another-auth-pass", PRIVATE_PASSWORD);
    let run = run_with(&PollSettings::default(), &Setup::default(), &|index, request| {
        if index == 0 {
            serve(&wrong, request)
        } else {
            one(flags0_report(&ENGINE_ID, FIXED_ID, WRONG_DIGESTS))
        }
    })?;
    assert!(matches!(run.result, Err(SnmpError::Auth(AuthFailure::WrongDigest))));
    Ok(())
}


#[test]
fn a_wrong_privacy_password_gets_no_answer_and_two_attempts() -> TestResult {
    let wrong = agent_with(AuthProtocol::Sha256, PrivProtocol::Aes128, "labauthpass1", "another-priv-pass");
    let run = run_standard(&wrong)?;
    assert!(matches!(run.result, Err(SnmpError::Auth(AuthFailure::NoAnswer))));
    assert_eq!(run.trace.sent.len(), SENDS_WITH_RETRY);
    Ok(())
}


#[test]
fn a_silent_device_times_out_after_two_attempts_inside_the_deadline() -> TestResult {
    let silent = run_with(&PollSettings::default(), &Setup::default(), &|_, _| Vec::new())?;
    assert!(matches!(silent.result, Err(SnmpError::Timeout)));
    assert_eq!(silent.trace.sent.len(), SENDS_PLAIN);
    assert_eq!(silent.trace.waits, vec![REQUEST_TIMEOUT, REQUEST_TIMEOUT]);
    assert!(silent.trace.clock <= DEADLINE);
    let tight = PollSettings {
        deadline: Duration::from_secs(SHORT_DEADLINE_SECONDS),
        ..PollSettings::default()
    };
    let squeezed = run_with(&tight, &Setup::default(), &|_, _| Vec::new())?;
    assert_eq!(squeezed.trace.waits, vec![REQUEST_TIMEOUT, SQUEEZED_SECOND]);
    assert!(squeezed.trace.clock <= tight.deadline);
    Ok(())
}


#[test]
fn a_clock_that_never_moves_stops_at_the_step_cap() -> TestResult {
    let frozen = Setup {
        advance: false,
        ..Setup::default()
    };
    let run = run_with(&PollSettings::default(), &frozen, &|_, _| Vec::new())?;
    assert!(matches!(run.result, Err(SnmpError::Timeout)));
    assert_eq!(run.trace.sent.len(), 1);
    assert_eq!(run.trace.waits.len(), MAX_STEPS - 1);
    Ok(())
}


#[test]
fn a_retry_after_the_deadline_is_refused_before_sending() -> TestResult {
    let slow = Setup {
        deliver_advance: SLOW_DELIVERY,
        ..Setup::default()
    };
    let tight = PollSettings {
        deadline: TIGHT_DEADLINE,
        ..PollSettings::default()
    };
    let standard = standard_agent();
    let run = run_with(&tight, &slow, &|_, request| serve(&standard, request))?;
    assert!(matches!(run.result, Err(SnmpError::Auth(AuthFailure::NoAnswer))));
    assert_eq!(run.trace.sent.len(), SENDS_PLAIN);
    Ok(())
}


#[test]
fn an_hmac_valid_reply_that_does_not_decrypt_is_named() -> TestResult {
    let standard = standard_agent();
    let wrong_keys = derive_keys(
        AuthProtocol::Sha256,
        PrivProtocol::Aes128,
        b"labauthpass1",
        b"another-priv-pass",
        &ENGINE_ID,
    );
    let run = run_with(&PollSettings::default(), &Setup::default(), &|index, request| {
        if index == 0 {
            serve(&standard, request)
        } else {
            one(sealed(&wrong_keys, FIXED_ID, 1, AGENT_TIME, true, &response_pdu(&standard, FIXED_ID)))
        }
    })?;
    assert!(matches!(run.result, Err(SnmpError::Auth(AuthFailure::Decryption))));
    Ok(())
}


#[test]
fn a_reply_from_another_port_is_counted_and_ignored() -> TestResult {
    let standard = standard_agent();
    let run = run_with(&PollSettings::default(), &Setup::default(), &|_, request| {
        let genuine = serve(&standard, request);
        genuine
            .iter()
            .flat_map(|(datagram, _)| [(datagram.clone(), other_port()), (datagram.clone(), target())])
            .collect()
    })?;
    assert_eq!(run.result?, expected());
    assert_eq!(run.discarded.spoofed_reply, THRICE);
    Ok(())
}


#[test]
fn oversized_and_unparsable_datagrams_are_counted_under_their_own_counter() -> TestResult {
    let standard = standard_agent();
    let run = run_with(&PollSettings::default(), &Setup::default(), &|index, request| {
        let mut replies = if index == 0 {
            vec![(vec![1u8; MAX_DATAGRAM_BYTES + 1], target()), (vec![1u8; MAX_DATAGRAM_BYTES], target())]
        } else {
            Vec::new()
        };
        replies.extend(serve(&standard, request));
        replies
    })?;
    assert_eq!(run.result?, expected());
    assert_eq!((run.discarded.oversized, run.discarded.malformed), (1, 1));
    let long = Setup {
        oversize_length: Some(HUGE),
        ..Setup::default()
    };
    let cut = run_with(&PollSettings::default(), &long, &|index, _| {
        if index == 0 {
            vec![(vec![1u8; JUNK_BYTES], target())]
        } else {
            Vec::new()
        }
    })?;
    assert_eq!(cut.discarded.malformed, 1);
    Ok(())
}


#[test]
fn a_reply_with_four_varbinds_is_never_accepted() -> TestResult {
    let mut greedy = standard_agent();
    let mut varbinds = standard_varbinds(&greedy);
    varbinds.push(VarBind {
        oid: CONTACT.to_vec(),
        value: VarValue::OctetString(Vec::new()),
    });
    greedy.varbinds = Some(varbinds);
    let run = run_standard(&greedy)?;
    assert!(matches!(run.result, Err(SnmpError::Auth(AuthFailure::NoAnswer))));
    assert_eq!(run.discarded.malformed, TWICE);
    Ok(())
}


#[test]
fn strings_lose_control_characters_and_are_cut() -> TestResult {
    let mut hostile = standard_agent();
    hostile.name = b"a\x00b\x1b[31m".to_vec();
    hostile.description = [b"x".repeat(LONG_TEXT), vec![INVALID_BYTE]].concat();
    let reading = run_standard(&hostile)?.result?;
    assert_eq!(reading.name, "a\u{FFFD}b\u{FFFD}[31m");
    assert!(reading.description.ends_with(&format!("[cut, {CUT_MARKER_BYTES} bytes]")));
    Ok(())
}


#[test]
fn a_second_time_window_report_ends_the_call() -> TestResult {
    let standard = standard_agent();
    let run = run_with(&PollSettings::default(), &Setup::default(), &|index, request| {
        if index == 0 {
            serve(&standard, request)
        } else {
            one(window_report(&standard, FIXED_ID))
        }
    })?;
    assert!(matches!(run.result, Err(SnmpError::Report(ReportClass::NotInTimeWindow))));
    assert_eq!(run.trace.sent.len(), SENDS_WITH_RETRY);
    Ok(())
}


#[test]
fn replayed_and_out_of_window_replies_are_ignored() -> TestResult {
    let standard = standard_agent();
    let rebooted = derive_keys(AuthProtocol::Sha256, PrivProtocol::Aes128, b"labauthpass1", b"labprivpass1", &ENGINE_ID);
    let run = run_with(&PollSettings::default(), &Setup::default(), &|index, request| match index {
        0 => serve(&standard, request),
        1 => one(window_report(&standard, FIXED_ID)),
        _ => {
            let pdu = response_pdu(&standard, FIXED_ID);
            let mut replies = one(sealed(&rebooted, FIXED_ID, REBOOTED, AGENT_TIME, true, &pdu));
            replies.extend(one(sealed(&rebooted, FIXED_ID, 1, FAR_TIME, true, &pdu)));
            replies.extend(serve(&standard, request));
            replies
        }
    })?;
    assert_eq!(run.result?, expected());
    assert_eq!(run.discarded.window, TWICE);
    Ok(())
}


#[test]
fn engine_boots_beyond_the_rfc_maximum_are_refused() -> TestResult {
    let mut locked = standard_agent();
    locked.boots = LOCKED_BOOTS;
    let run = run_standard(&locked)?;
    assert!(matches!(run.result, Err(SnmpError::Auth(AuthFailure::NoAnswer))));
    assert!(run.discarded.window >= 1);
    Ok(())
}


#[test]
fn a_flood_of_junk_ends_with_a_counted_refusal() -> TestResult {
    let run = run_with(&PollSettings::default(), &Setup::default(), &|_, _| {
        vec![(JUNK.to_vec(), target()); FLOOD]
    })?;
    assert!(matches!(run.result, Err(SnmpError::Flooded)));
    assert_eq!(run.discarded.malformed, MAX_DISCARDS + 1);
    Ok(())
}


#[test]
fn randomness_failures_end_the_call() -> TestResult {
    let no_id = Setup {
        new_id: agent::failing_id,
        ..Setup::default()
    };
    let first = run_with(&PollSettings::default(), &no_id, &|_, _| Vec::new())?;
    assert!(matches!(first.result, Err(SnmpError::Entropy)));
    let no_salt = Setup {
        new_salt: agent::failing_salt,
        ..Setup::default()
    };
    let standard = standard_agent();
    let second = run_with(&PollSettings::default(), &no_salt, &|_, request| serve(&standard, request))?;
    assert!(matches!(second.result, Err(SnmpError::Entropy)));
    Ok(())
}


#[test]
fn socket_failures_keep_their_cause() -> TestResult {
    let broken_send = Setup {
        fail_send: true,
        ..Setup::default()
    };
    let sending = run_with(&PollSettings::default(), &broken_send, &|_, _| Vec::new())?;
    assert!(matches!(sending.result, Err(SnmpError::Socket(_))));
    let broken_receive = Setup {
        fail_receive: true,
        ..Setup::default()
    };
    let receiving = run_with(&PollSettings::default(), &broken_receive, &|_, _| Vec::new())?;
    assert!(matches!(receiving.result, Err(SnmpError::Socket(_))));
    Ok(())
}


#[test]
fn wrong_message_and_request_ids_are_counted() -> TestResult {
    let mut shifted = standard_agent();
    shifted.id_shift = 1;
    let discovery = run_standard(&shifted)?;
    assert!(matches!(discovery.result, Err(SnmpError::Timeout)));
    assert_eq!(discovery.discarded.msg_id, TWICE);
    let standard = standard_agent();
    let late = run_with(&PollSettings::default(), &Setup::default(), &|index, request| {
        if index == 0 {
            serve(&standard, request)
        } else {
            let mut replies = one(flags0_report(&ENGINE_ID, FIXED_ID + 1, WRONG_DIGESTS));
            replies.extend(serve(&shifted, request));
            replies
        }
    })?;
    assert!(matches!(late.result, Err(SnmpError::Auth(AuthFailure::NoAnswer))));
    assert_eq!(late.discarded.msg_id, WRONG_ID_DISCARDS);
    let mut moved = standard_agent();
    moved.request_shift = 1;
    let request = run_standard(&moved)?;
    assert!(matches!(request.result, Err(SnmpError::Auth(AuthFailure::NoAnswer))));
    assert_eq!(request.discarded.request_id, TWICE);
    Ok(())
}


#[test]
fn an_unencrypted_response_is_never_a_reading() -> TestResult {
    let mut clear = standard_agent();
    clear.encrypt_responses = false;
    let run = run_standard(&clear)?;
    assert!(matches!(run.result, Err(SnmpError::Auth(AuthFailure::NoAnswer))));
    assert_eq!(run.discarded.unencrypted, TWICE);
    Ok(())
}


#[test]
fn a_malformed_answer_names_the_missing_field() -> TestResult {
    let cases: Vec<(Vec<VarBind>, u32, &str)> = vec![
        (standard_varbinds(&standard_agent()).into_iter().take(1).collect(), 0, "name"),
        (
            vec![VarBind {
                oid: UPTIME.to_vec(),
                value: VarValue::OctetString(Vec::new()),
            }],
            0,
            "uptime",
        ),
        (
            vec![
                VarBind {
                    oid: UPTIME.to_vec(),
                    value: VarValue::TimeTicks(1),
                },
                VarBind {
                    oid: NAME.to_vec(),
                    value: VarValue::OctetString(Vec::new()),
                },
                VarBind {
                    oid: DESCRIPTION.to_vec(),
                    value: VarValue::Integer(1),
                },
            ],
            0,
            "description",
        ),
        (standard_varbinds(&standard_agent()), ERROR_STATUS, "error_status"),
    ];
    cases.into_iter().try_for_each(|(varbinds, status, field)| -> TestResult {
        let mut odd = standard_agent();
        odd.varbinds = Some(varbinds);
        odd.error_status = status;
        let run = run_standard(&odd)?;
        assert!(matches!(run.result, Err(SnmpError::Shape(name)) if name == field));
        Ok(())
    })
}


#[test]
fn other_reports_are_named_by_class() -> TestResult {
    let standard = standard_agent();
    let authenticated = run_with(&PollSettings::default(), &Setup::default(), &|index, request| {
        if index == 0 {
            serve(&standard, request)
        } else {
            one(sealed(
                &standard.keys,
                FIXED_ID,
                1,
                AGENT_TIME,
                false,
                &report_pdu(USM_DECRYPTION_ERRORS, PduKind::Report),
            ))
        }
    })?;
    assert!(matches!(authenticated.result, Err(SnmpError::Report(ReportClass::DecryptionError))));
    let unauthenticated = run_with(&PollSettings::default(), &Setup::default(), &|index, request| {
        if index == 0 {
            serve(&standard, request)
        } else {
            one(flags0_report(&ENGINE_ID, FIXED_ID, USM_UNKNOWN_USER_NAMES))
        }
    })?;
    assert!(matches!(unauthenticated.result, Err(SnmpError::Report(ReportClass::UnknownUserName))));
    Ok(())
}


#[test]
fn odd_but_parsable_replies_are_counted_not_trusted() -> TestResult {
    let standard = standard_agent();
    let echo = report_pdu(NOT_IN_TIME_WINDOWS, PduKind::Get);
    let bad_engine = derive_keys(
        AuthProtocol::Sha256,
        PrivProtocol::Aes128,
        b"labauthpass1",
        b"labprivpass1",
        &OTHER_ENGINE,
    );
    let mut tampered_source = window_report(&standard, FIXED_ID)?;
    let last = tampered_source.len() - 1;
    if let Some(byte) = tampered_source.get_mut(last) {
        *byte ^= 1;
    }
    let run = run_with(&PollSettings::default(), &Setup::default(), &|index, request| {
        let mut replies = if index == 1 {
            let mut list = one(sealed(&standard.keys, FIXED_ID, 1, AGENT_TIME, false, &echo));
            list.extend(one(sealed(&bad_engine, FIXED_ID, 1, AGENT_TIME, false, &echo)));
            list.extend(one(flags0_message(&ENGINE_ID, FIXED_ID, &response_pdu(&standard, FIXED_ID))));
            list.push((BAD_TAG.to_vec(), target()));
            list.extend(one(Ok(tampered_source.clone())));
            list
        } else {
            Vec::new()
        };
        replies.extend(serve(&standard, request));
        replies
    })?;
    assert_eq!(run.result?, expected());
    assert_eq!(run.discarded.malformed, THRICE);
    assert_eq!(run.discarded.engine, 1);
    assert_eq!(run.discarded.authentication, 1);
    Ok(())
}


#[test]
fn discovery_refuses_odd_reports() -> TestResult {
    let standard = standard_agent();
    let run = run_with(&PollSettings::default(), &Setup::default(), &|index, request| {
        let mut replies = if index == 0 {
            let mut list = one(flags0_report(&[], FIXED_ID, UNKNOWN_ENGINE_IDS));
            list.extend(one(flags0_message(&ENGINE_ID, FIXED_ID, &response_pdu(&standard, FIXED_ID))));
            list
        } else {
            Vec::new()
        };
        replies.extend(serve(&standard, request));
        replies
    })?;
    assert_eq!(run.result?, expected());
    assert_eq!((run.discarded.engine, run.discarded.malformed), (1, 1));
    Ok(())
}


#[test]
fn hostile_replies_to_the_discovery_are_counted_once_each() -> TestResult {
    let standard = standard_agent();
    let nested = (0..NESTED).try_fold(Vec::new(), |inner, _| sequence(&[inner]))?;
    let truncated: Vec<u8> = flags0_report(&ENGINE_ID, FIXED_ID, UNKNOWN_ENGINE_IDS)?
        .into_iter()
        .take(TRUNCATED)
        .collect();
    let hostile: Vec<Vec<u8>> = vec![HUGE_LENGTH.to_vec(), nested, truncated, vec![JUNK_FILL; HUGE]];
    hostile.iter().try_for_each(|bad| -> TestResult {
        let run = run_with(&PollSettings::default(), &Setup::default(), &|index, request| {
            let mut replies = if index == 0 { vec![(bad.clone(), target())] } else { Vec::new() };
            replies.extend(serve(&standard, request));
            replies
        })?;
        assert_eq!(run.result?, expected());
        assert_eq!(network_devices::snmp_client::total(&run.discarded), 1);
        Ok(())
    })
}


#[test]
fn a_reply_to_another_request_is_never_a_reading() -> TestResult {
    let standard = standard_agent();
    let old = response(&standard, FIXED_ID + OLD_SHIFT, FIXED_ID)?;
    let run = run_with(&PollSettings::default(), &Setup::default(), &|index, request| {
        let mut replies = if index == RETRY_INDEX {
            vec![(old.clone(), target())]
        } else {
            Vec::new()
        };
        replies.extend(serve(&standard, request));
        replies
    })?;
    assert_eq!(run.result?, expected());
    assert_eq!(run.discarded.msg_id, 1);
    Ok(())
}
