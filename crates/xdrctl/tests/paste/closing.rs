use super::sinks::SINK_WORDS;
use super::{cell, inert, run, static_text, url, SOURCES};
use crate::support::{invoke, offline_args, TestError, TestResult};
use crate::{alerts_stub, store_alerts_session, RISK_SHOW_BODY, STATUS_OK};
use std::cell::RefCell;
use tempfile::tempdir;
use xdrctl::assets::id_segment;
use xdrctl::paste::{inert_text, paste_decode};


const SESSION_COMMANDS: [&[&str]; 9] = [
    &["whoami"],
    &["logout"],
    &["alerts", "list"],
    &["alerts", "show", "0123456789abcdef"],
    &["cases", "list"],
    &["assets", "list"],
    &["risk", "list"],
    &["vulns", "list"],
    &["certs", "list"],
];


const OTHER_SERVERS: [&str; 9] = [
    "https://evil.test",
    "https://EXAMPLE.test",
    "https://example.test:443",
    "https://u@example.test",
    "https://example.test\\@evil.test",
    "https://[0:0::1]",
    "https://example.test.evil.test",
    "http://example.test",
    "example.test",
];


const SAME_SERVERS: [&str; 3] = ["https://example.test", "https://example.test/", "https://example.test//"];


const ASCII_MAX: u8 = 0x7F;


const DNS_COLUMN: usize = 3;


const ISSUER_COLUMN: usize = 2;


const BARE_HELPER_COUNT: usize = 2;


const INERT_ALPHABET: &str = "._:/@+,-%";


const FINGERPRINT: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";


#[test]
fn a_session_command_for_another_server_is_refused_before_any_request() -> TestResult {
    SESSION_COMMANDS.iter().try_for_each(|command| -> TestResult {
        OTHER_SERVERS.iter().try_for_each(|server| -> TestResult {
            let dir = tempdir()?;
            store_alerts_session(dir.path())?;
            let seen = RefCell::new(Vec::new());
            let mut words = vec!["--server", server];
            words.extend(command.iter());
            let outcome = invoke(&offline_args(dir.path(), &words), "", &alerts_stub(&seen, STATUS_OK, "{}"))?;
            assert!(seen.borrow().is_empty(), "{command:?} {server} {:?}", seen.borrow());
            assert!(outcome.out.is_empty() && !outcome.err.is_empty(), "{command:?} {server}");
            Ok(())
        })
    })
}


#[test]
fn the_refusal_for_another_server_is_the_fixed_text_and_logout_keeps_the_session() -> TestResult {
    let dir = tempdir()?;
    store_alerts_session(dir.path())?;
    let seen = RefCell::new(Vec::new());
    let outcome = invoke(
        &offline_args(dir.path(), &["--server", "https://evil.test", "logout"]),
        "",
        &alerts_stub(&seen, STATUS_OK, "{}"),
    )?;
    assert!(
        outcome.err.contains("the session belongs to another server: log in to this one first"),
        "{}",
        outcome.err
    );
    assert!(seen.borrow().is_empty());
    assert!(dir.path().join("session.json").exists());
    Ok(())
}


#[test]
fn the_stored_server_spelled_the_same_is_accepted_and_carries_the_token() -> TestResult {
    SAME_SERVERS.iter().try_for_each(|server| -> TestResult {
        let dir = tempdir()?;
        store_alerts_session(dir.path())?;
        let seen = RefCell::new(Vec::new());
        let body = "{\"username\":\"u\",\"roles\":[],\"mfa_enrolled\":false}";
        let outcome = invoke(
            &offline_args(dir.path(), &["--server", server, "whoami"]),
            "",
            &alerts_stub(&seen, STATUS_OK, body),
        )?;
        assert_eq!(seen.borrow().clone(), vec![url("/auth/me")], "{server} {}", outcome.err);
        Ok(())
    })
}


#[test]
fn login_and_sessionless_commands_keep_server() -> TestResult {
    let dir = tempdir()?;
    let seen = RefCell::new(Vec::new());
    let outcome = invoke(
        &offline_args(dir.path(), &["--server", "https://other.test", "login", "--username", "u"]),
        "pw\n",
        &alerts_stub(&seen, STATUS_OK, "{\"token\":\"t\",\"token_type\":\"Bearer\"}"),
    )?;
    assert_eq!(
        seen.borrow().clone(),
        vec!["https://other.test/auth/login None".to_owned()],
        "{}",
        outcome.err
    );
    Ok(())
}


fn one_shell_word(printed: &str) -> bool {
    printed
        .chars()
        .all(|found| found.is_ascii_alphanumeric() || INERT_ALPHABET.contains(found))
        && !printed.starts_with(['-', '=', '~'])
        && !printed.contains([
            '$', '`', '\\', '"', '\'', ' ', '=', '~', '!', '*', '?', '[', '{', '#', '(', ';', '&', '|', '<', '>',
        ])
}


#[test]
fn inert_text_is_one_shell_word_for_every_byte_and_round_trips() -> TestResult {
    let alphabet: Vec<char> = (0..=ASCII_MAX).map(char::from).chain(['\u{e9}', '\u{202e}', '\u{3164}']).collect();
    let values: Vec<String> = alphabet
        .iter()
        .flat_map(|first| {
            std::iter::once(first.to_string())
                .chain(alphabet.iter().map(move |second| format!("{first}{second}")))
                .chain(std::iter::once(format!("web01{first}--server{first}x")))
        })
        .collect();
    values.iter().try_for_each(|value| -> TestResult {
        let printed = inert_text(value);
        assert!(one_shell_word(&printed), "{value:?} {printed}");
        assert_eq!(paste_decode(&printed, "x")?, *value, "{value:?}");
        assert_eq!(!printed.contains('%'), printed == *value, "{value:?} {printed}");
        Ok(())
    })?;
    assert_eq!(inert_text("web01 --server=https://attacker"), "web01%20--server%3Dhttps%3A%2F%2Fattacker");
    assert_eq!(inert_text("=ls"), "%3Dls");
    assert_eq!(inert_text("a b"), "a%20b");
    assert_eq!(inert_text("web01.corp:1/a@b+c,d-e"), "web01.corp:1/a@b+c,d-e");
    Ok(())
}


fn cert_body(subject: &str, dns: &str) -> &'static str {
    static_text(format!(
        "{{\"fingerprint\":\"{FINGERPRINT}\",\"subject\":\"{subject}\",\"issuer\":\"{subject}\",\"dns_names\":[\"{dns}\"],\"not_before\":\"a\",\
         \"not_after\":\"b\",\"key_type\":\"rsa\",\"key_bits\":2048,\"self_signed\":false,\"first_seen\":\"a\",\"last_seen\":\"b\",\
         \"expiry\":\"ok\",\"sightings\":[],\"sightings_skipped\":0,\"sightings_truncated\":false}}"
    ))
}


fn cert_list(subject: &str, dns: &str) -> Result<&'static str, TestError> {
    let body = cert_body(subject, dns);
    let item = body.split(",\"sightings\"").next().ok_or("no item")?;
    Ok(static_text(format!("{{\"items\":[{item}}}],\"next_cursor\":null,\"skipped\":0}}")))
}


#[test]
fn certificate_dns_names_print_inert_and_pass_to_risk_show() -> TestResult {
    ["web01.corp$(id)", "x';id;'", "~root", "a%41", "web01.corp"]
        .iter()
        .try_for_each(|name| -> TestResult {
            let (listed, _) = run(&["certs", "list"], cert_list("s", name)?)?;
            let (shown, _) = run(&["certs", "show", FINGERPRINT], cert_body("s", name))?;
            let from_list = cell(&listed.out, 1, DNS_COLUMN)?;
            let from_show = shown
                .out
                .lines()
                .find_map(|line| line.strip_prefix("dns names: "))
                .ok_or("no dns line")?
                .to_owned();
            [from_list, from_show].iter().try_for_each(|printed| -> TestResult {
                assert!(inert(printed), "{name} {printed}");
                let (_, urls) = run(&["risk", "show", "host", printed], RISK_SHOW_BODY)?;
                assert_eq!(urls, vec![url(&format!("/risk/entities/host/{}", id_segment(name)))], "{name}");
                Ok(())
            })
        })
}


#[test]
fn certificate_dns_names_that_are_not_risk_ids_print_the_marker() -> TestResult {
    let (shown, _) = run(&["certs", "show", FINGERPRINT], cert_body("s", "a\\u001bb"))?;
    assert!(shown.out.contains("dns names: %%unusable-name\n"), "{}", shown.out);
    Ok(())
}


#[test]
fn certificate_subject_and_issuer_print_as_one_inert_word() -> TestResult {
    let subject = "CN=web01.corp$(id),O=x y";
    let (listed, _) = run(&["certs", "list"], cert_list(subject, "h")?)?;
    let (shown, _) = run(&["certs", "show", FINGERPRINT], cert_body(subject, "h"))?;
    let printed = inert_text(subject);
    assert!(one_shell_word(&printed), "{printed}");
    assert_eq!(cell(&listed.out, 1, 1)?, printed);
    assert_eq!(cell(&listed.out, 1, ISSUER_COLUMN)?, printed);
    assert!(shown.out.contains(&format!("subject: {printed}\n")), "{}", shown.out);
    assert!(shown.out.contains(&format!("issuer: {printed}\n")), "{}", shown.out);
    Ok(())
}


#[test]
fn an_attribute_name_prints_inert() -> TestResult {
    let body = static_text(format!(
        "{{\"id\":\"a1\",\"kind\":\"host\",\"lifecycle\":\"active\",\"version\":1,{},\"keys\":[],\"attributes\":[{{\"name\":\"a b=$(id)\",\
         \"value\":\"v\",\"source\":\"s\"}}],\"truncated\":false}}",
        crate::ASSET_COUNTS
    ));
    let (shown, _) = run(&["assets", "show", "a1"], body)?;
    assert!(shown.out.contains("attribute: a%20b%3D%24%28id%29 = v (source s)"), "{}", shown.out);
    Ok(())
}


const BARE_LOCAL_HELPERS: [(&str, usize, &[&str]); BARE_HELPER_COUNT] = [
    ("optional_time", 4, &["acknowledged_at", "resolved_at"]),
    ("key_text", 2, &["key_type", "key_bits"]),
];


#[test]
fn a_helper_fed_through_a_bare_local_is_checked_through_its_callers() -> TestResult {
    BARE_LOCAL_HELPERS.iter().try_for_each(|(helper, calls, fields)| -> TestResult {
        let found: usize = SOURCES
            .iter()
            .flat_map(|(_, source)| source.lines())
            .map(str::trim_start)
            .filter(|line| !line.starts_with("pub fn ") && !line.starts_with("use ") && line.contains(&format!("{helper}(")))
            .count();
        assert_eq!(found, *calls, "{helper}");
        let sink_fed: Vec<&&str> = fields
            .iter()
            .filter(|field| field.split('_').any(|token| SINK_WORDS.contains(&token)))
            .collect();
        assert!(sink_fed.is_empty(), "{helper} {sink_fed:?}");
        Ok(())
    })
}
