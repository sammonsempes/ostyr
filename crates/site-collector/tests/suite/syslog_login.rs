use crate::types::TestResult;
use core_export::collector_line::{check_collector_line, CollectorKind};
use core_export::ecs::{to_json, EcsEvent};
use ecs_normalise::sshd::{FAILURE, KEY_ACTION, OTHER_ACTION, PASSWORD_ACTION, SUCCESS};
use site_collector::forward::{build_event, event_line, folded_line};
use site_collector::forward_model::MAX_FORWARD_MESSAGE_BYTES;
use site_collector::listen_model::ListenerKind;
use site_collector::model::SyslogRecord;
use site_collector::spool_model::{Priority, Record};
use site_collector::syslog_frame::encode_syslog_frame;
use std::net::{IpAddr, Ipv4Addr};
use time::OffsetDateTime;


const NOW_SECONDS: i64 = 1_800_000_000;


const RECEIVED_MS: u64 = 1_799_999_999_000;


const PEER: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));


const PRIORITY: u8 = 38;


const SEQUENCE: u64 = 7;


const PORT: u16 = 40_022;


const FAR_PORT: u16 = 58_716;


const DATAGRAMS: usize = 4;


const RAW_PORT: u16 = 45_328;


const BUSYBOX_PORT: u16 = 53_696;


const SOURCE: &str = "192.0.2.7";


const REFUSAL: &str = "Failed password for root from 192.0.2.7 port 40022 ssh2";


const SUCCESSFUL: &str = "Accepted password for root from 192.0.2.7 port 40022 ssh2";


const FORGED_NAME: &str = "Failed password for invalid user x from 192.0.2.1 port 1 ssh2 from 192.0.2.7 port 58716 ssh2";


/// The line of this event before logins were read, with `APP` and `MESSAGE` in place of the two texts.
const PLAIN_LINE: &str = r#"{"@timestamp":"2027-01-15T08:00:00Z","ecs":{"version":"8.11"},"event":{"kind":"event","dataset":"syslog.auth","module":"syslog","severity":6},"message":"MESSAGE","host":{"name":"nas","ip":["192.0.2.10"]},"labels":{"collector_epoch":"ab","collector_sequence":"7","syslog_app":"APP","syslog_facility":"auth","syslog_host_claimed":"true","syslog_severity":"6"}}"#;


fn now() -> Result<OffsetDateTime, time::error::ComponentRange> {
    OffsetDateTime::from_unix_timestamp(NOW_SECONDS)
}


fn record(app: Option<&str>, message: &str) -> SyslogRecord {
    SyslogRecord {
        priority: PRIORITY,
        timestamp: Some(NOW_SECONDS),
        host: Some("nas".to_owned()),
        app: app.map(str::to_owned),
        message: message.to_owned(),
        structured_data: Vec::new(),
    }
}


/// The event of production, already accepted by the contract of the agent.
fn event_of(app: &str, message: &str) -> Result<EcsEvent, Box<dyn std::error::Error>> {
    let event = build_event(SEQUENCE, "ab", &record(Some(app), message), (Some(PEER), None), now()?);
    check_collector_line(CollectorKind::Syslog, to_json(&event)?.as_bytes())?;
    Ok(event)
}


fn assert_login(event: &EcsEvent, expected: (&str, &str, Option<&str>, Option<u16>, Option<&str>)) {
    let (action, outcome, address, port, user) = expected;
    assert_eq!(event.event.category, ["authentication"]);
    assert_eq!(event.event.types, ["info"]);
    assert_eq!(event.event.action.as_deref(), Some(action));
    assert_eq!(event.event.outcome.as_deref(), Some(outcome));
    assert_eq!(event.source.is_some(), address.is_some());
    assert_eq!(event.source.as_ref().and_then(|source| source.ip.as_deref()), address);
    assert_eq!(event.source.as_ref().and_then(|source| source.port), port);
    assert_eq!(event.user.is_some(), user.is_some());
    assert_eq!(event.user.as_ref().and_then(|found| found.name.as_deref()), user);
}


fn assert_plain(event: &EcsEvent) {
    assert!(event.event.category.is_empty(), "{:?}", event.message);
    assert!(event.event.types.is_empty());
    assert_eq!(event.event.action, None);
    assert_eq!(event.event.outcome, None);
    assert_eq!(event.source, None);
    assert_eq!(event.user, None);
}


fn datagram_event(datagram: &[u8]) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    let frame = Record {
        sequence: SEQUENCE,
        priority: Priority::Low,
        payload: encode_syslog_frame(PEER, Some(RECEIVED_MS), datagram),
    };
    let produced = event_line(&frame, ListenerKind::Syslog, "ab", now()?)?;
    let again = event_line(&frame, ListenerKind::Syslog, "ab", now()?)?;
    assert_eq!(produced, again);
    let line = produced.lines.first().ok_or("no line")?;
    check_collector_line(CollectorKind::Syslog, line.as_bytes())?;
    Ok(serde_json::from_str(line)?)
}


#[test]
fn a_refusal_and_a_success_of_sshd_become_logins() -> TestResult {
    ["sshd", "sshd-session"].iter().try_for_each(|app| -> TestResult {
        let refused = event_of(app, REFUSAL)?;
        assert_login(&refused, (PASSWORD_ACTION, FAILURE, Some(SOURCE), Some(PORT), None));
        assert_eq!(refused.message.as_deref(), Some(REFUSAL));
        assert_eq!(refused.event.dataset.as_deref(), Some("syslog.auth"));
        assert_login(
            &event_of(app, SUCCESSFUL)?,
            (PASSWORD_ACTION, SUCCESS, Some(SOURCE), Some(PORT), Some("root")),
        );
        Ok(())
    })
}


#[test]
fn the_action_follows_the_method() -> TestResult {
    let key = "Accepted publickey for root from 192.0.2.7 port 40022 ssh2: ED25519 SHA256:abc";
    assert_login(&event_of("sshd", key)?, (KEY_ACTION, SUCCESS, Some(SOURCE), Some(PORT), Some("root")));
    let none = "Failed none for root from 192.0.2.7 port 40022 ssh2";
    assert_login(&event_of("sshd", none)?, (OTHER_ACTION, FAILURE, Some(SOURCE), Some(PORT), None));
    let pam = "error: PAM: Authentication failure for root from 192.0.2.7";
    assert_login(&event_of("sshd", pam)?, (PASSWORD_ACTION, FAILURE, Some(SOURCE), None, None));
    Ok(())
}


#[test]
fn another_app_gives_the_event_of_before() -> TestResult {
    ["Sshd", "sshd2", "sshd[12]", "su", "sshd ", ""]
        .iter()
        .try_for_each(|app| -> TestResult {
            let line = to_json(&event_of(app, REFUSAL)?)?;
            assert_eq!(line, PLAIN_LINE.replace("APP", app).replace("MESSAGE", REFUSAL));
            Ok(())
        })?;
    let without = build_event(SEQUENCE, "ab", &record(None, REFUSAL), (Some(PEER), None), now()?);
    assert_eq!(
        to_json(&without)?,
        PLAIN_LINE.replace(r#""syslog_app":"APP","#, "").replace("MESSAGE", REFUSAL)
    );
    Ok(())
}


#[test]
fn the_app_is_judged_as_parsed_not_as_labelled() -> TestResult {
    let event = event_of("ss\u{200b}hd", REFUSAL)?;
    assert_eq!(event.labels.get("syslog_app").map(String::as_str), Some("sshd"));
    assert_plain(&event);
    Ok(())
}


#[test]
fn a_line_of_sshd_that_is_no_login_is_unchanged() -> TestResult {
    [
        "Connection closed by authenticating user root 192.0.2.7 port 40022 [preauth]",
        "Server listening on 0.0.0.0 port 22.",
        "Accepted password for root",
        "message repeated 2 times: [ Connection closed by 192.0.2.7 port 40022]",
    ]
    .iter()
    .try_for_each(|message| -> TestResult {
        let line = to_json(&event_of("sshd", message)?)?;
        assert_eq!(line, PLAIN_LINE.replace("APP", "sshd").replace("MESSAGE", message));
        Ok(())
    })
}


#[test]
fn a_folded_line_is_one_login() -> TestResult {
    ["2", "0", "9999"].iter().try_for_each(|count| -> TestResult {
        ["", " "].iter().try_for_each(|space| -> TestResult {
            let refused = event_of("sshd", &format!("message repeated {count} times: [{space}{REFUSAL}]"))?;
            assert_login(&refused, (PASSWORD_ACTION, FAILURE, Some(SOURCE), Some(PORT), None));
            let success = event_of("sshd", &format!("message repeated {count} times: [{space}{SUCCESSFUL}]"))?;
            assert_login(&success, (PASSWORD_ACTION, SUCCESS, Some(SOURCE), Some(PORT), Some("root")));
            Ok(())
        })
    })
}


#[test]
fn any_other_wrapping_is_no_login() -> TestResult {
    [
        format!("message repeated  times: [ {REFUSAL}]"),
        format!("message repeated 12345 times: [ {REFUSAL}]"),
        format!("message repeated +2 times: [ {REFUSAL}]"),
        format!("message repeated two times: [ {REFUSAL}]"),
        format!("message repeated \u{0662} times: [ {REFUSAL}]"),
        format!("message repeated 2 times: [ {REFUSAL}"),
        format!("message repeated 2 times: [ {REFUSAL}] more"),
        format!("message repeated 2 times: [  {REFUSAL}]"),
        format!("message repeated 2 times:  {REFUSAL}]"),
        format!("Message repeated 2 times: [ {REFUSAL}]"),
        format!("x message repeated 2 times: [ {REFUSAL}]"),
        format!("message repeated 2 times: [ message repeated 2 times: [ {REFUSAL}]]"),
    ]
    .iter()
    .try_for_each(|message| -> TestResult {
        assert_plain(&event_of("sshd", message)?);
        Ok(())
    })
}


#[test]
fn the_folded_reader_opens_one_wrapping() -> TestResult {
    assert_eq!(folded_line("message repeated 3 times: [ a]"), Some("a"));
    assert_eq!(folded_line("message repeated 3 times: [a]"), Some("a"));
    assert_eq!(
        folded_line("message repeated 3 times: [ message repeated 2 times: [ a]]"),
        Some("message repeated 2 times: [ a]")
    );
    assert_eq!(folded_line(REFUSAL), None);
    Ok(())
}


#[test]
fn a_name_that_forges_a_source_does_not_change_it() -> TestResult {
    let expected = (PASSWORD_ACTION, FAILURE, Some(SOURCE), Some(FAR_PORT), None);
    assert_login(&event_of("sshd", FORGED_NAME)?, expected);
    assert_login(&event_of("sshd", &format!("message repeated 2 times: [ {FORGED_NAME}]"))?, expected);
    Ok(())
}


#[test]
fn a_refusal_cut_by_the_collector_has_no_source() -> TestResult {
    let filler = MAX_FORWARD_MESSAGE_BYTES - REFUSAL.len();
    let whole = REFUSAL.replace("root", &format!("root{}", "a".repeat(filler)));
    assert_eq!(whole.len(), MAX_FORWARD_MESSAGE_BYTES);
    assert_login(&event_of("sshd", &whole)?, (PASSWORD_ACTION, FAILURE, Some(SOURCE), Some(PORT), None));
    let one_more = whole.replace("root", "roota");
    let cut = event_of("sshd", &one_more)?;
    assert!(cut.message.as_deref().is_some_and(|text| text.ends_with("[+1 bytes cut]")));
    assert_login(&cut, (PASSWORD_ACTION, FAILURE, None, None, None));
    let in_address = whole.replace("root", &format!("root{}", "a".repeat(" port 40022 ssh2".len() + 1)));
    let cut_address = event_of("sshd", &in_address)?;
    assert!(cut_address.message.as_deref().is_some_and(|text| text.contains("from 192.0.2.[+")));
    assert_login(&cut_address, (PASSWORD_ACTION, FAILURE, None, None, None));
    let folded = format!("message repeated 2 times: [ {one_more}]");
    assert_login(&event_of("sshd", &folded)?, (PASSWORD_ACTION, FAILURE, None, None, None));
    Ok(())
}


#[test]
fn a_cut_success_is_read_when_its_words_are_whole() -> TestResult {
    let tail = "k".repeat(MAX_FORWARD_MESSAGE_BYTES);
    let expected = (KEY_ACTION, SUCCESS, Some(SOURCE), Some(PORT), Some("root"));
    let long = format!("Accepted publickey for root from 192.0.2.7 port 40022 ssh2: ED25519-CERT {tail}");
    assert_login(&event_of("sshd", &long)?, expected);
    assert_login(&event_of("sshd", &format!("message repeated 2 times: [ {long}]"))?, expected);
    assert_plain(&event_of(
        "sshd",
        &format!("Accepted publickey for {tail} from 192.0.2.7 port 40022 ssh2: ED25519"),
    )?);
    Ok(())
}


#[test]
fn the_message_judged_is_the_message_stored() -> TestResult {
    let expected = (PASSWORD_ACTION, FAILURE, Some(SOURCE), Some(PORT), None);
    let marked = event_of("sshd", &format!("\u{feff}{REFUSAL}"))?;
    assert_eq!(marked.message.as_deref(), Some(REFUSAL));
    assert_login(&marked, expected);
    assert_login(&event_of("sshd", &format!("{REFUSAL}\n"))?, expected);
    Ok(())
}


#[test]
fn two_logins_in_one_datagram_are_never_two_events() -> TestResult {
    let refused_twice = "Failed password for root from 192.0.2.1 port 1 ssh2\nFailed password for root from 192.0.2.7 port 40022 ssh2";
    assert_login(
        &event_of("sshd", refused_twice)?,
        (PASSWORD_ACTION, FAILURE, Some(SOURCE), Some(PORT), None),
    );
    assert_plain(&event_of("sshd", &format!("{SUCCESSFUL}\n{REFUSAL}"))?);
    Ok(())
}


#[test]
fn a_hostile_name_of_a_success_is_cleaned() -> TestResult {
    let event = event_of(
        "sshd",
        "Accepted password for ro\n\u{1b}[31m\u{202e}ot\u{a0} from 192.0.2.7 port 40022 ssh2",
    )?;
    assert_login(&event, (PASSWORD_ACTION, SUCCESS, Some(SOURCE), Some(PORT), Some("ro[31mot\u{fffd}")));
    Ok(())
}


#[test]
fn a_login_without_a_peer_has_no_host_address() -> TestResult {
    let event = build_event(SEQUENCE, "ab", &record(Some("sshd"), REFUSAL), (None, None), now()?);
    assert_login(&event, (PASSWORD_ACTION, FAILURE, Some(SOURCE), Some(PORT), None));
    assert!(event.host.as_ref().is_some_and(|host| host.ip.is_empty()));
    assert!(!to_json(&event)?.contains(r#""ip":[]"#));
    Ok(())
}


#[test]
fn the_datagrams_of_rsyslog_and_busybox_are_read() -> TestResult {
    let sent: [(&[u8], &str, u16, Option<&str>); DATAGRAMS] = [
        (
            b"<38>Dec 25 02:11:39 client sshd[1348]: Failed password for victim from 127.0.0.1 port 45328 ssh2",
            FAILURE,
            RAW_PORT,
            Some("client"),
        ),
        (
            b"<38>Dec 25 02:11:46 client sshd[1348]: message repeated 2 times: [ Failed password for victim from 127.0.0.1 port 45328 ssh2]",
            FAILURE,
            RAW_PORT,
            Some("client"),
        ),
        (
            b"<38>Dec 25 02:12:09 sshd[1650]: Failed password for victim from 127.0.0.1 port 53696 ssh2",
            FAILURE,
            BUSYBOX_PORT,
            None,
        ),
        (
            b"<38>Dec 25 02:11:49 client sshd[1362]: Accepted password for victim from 127.0.0.1 port 45328 ssh2",
            SUCCESS,
            RAW_PORT,
            Some("client"),
        ),
    ];
    sent.iter().try_for_each(|(datagram, outcome, port, name)| -> TestResult {
        let event = datagram_event(datagram)?;
        let text = |pointer: &str| event.pointer(pointer).and_then(serde_json::Value::as_str);
        assert_eq!(text("/event/outcome"), Some(*outcome));
        assert_eq!(text("/event/action"), Some(PASSWORD_ACTION));
        assert_eq!(text("/source/ip"), Some("127.0.0.1"));
        assert_eq!(event.pointer("/source/port").and_then(serde_json::Value::as_u64), Some(u64::from(*port)));
        assert_eq!(text("/host/name"), *name);
        assert_eq!(text("/host/ip/0"), Some("192.0.2.10"));
        assert_eq!(text("/user/name"), (*outcome == SUCCESS).then_some("victim"));
        Ok(())
    })
}
