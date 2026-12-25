#[path = "common/pki.rs"]
mod pki;
#[path = "common/private.rs"]
mod private;
#[path = "common/sink.rs"]
mod sink;
#[path = "common/types.rs"]
mod types;


use oncall::channel::{check_discord_target, parse_channel, redacted_target, validate_channel};
use oncall::error::TransportError;
use oncall::event_time::notice_time;
use oncall::limits::{DISCORD_BODY_LEN, DISCORD_ID_LEN, DISCORD_SUBJECT_LEN, DISCORD_TOKEN_LEN, MAX_SECRET_BYTES};
use oncall::model::{AlertNotice, Channel, ChannelKind, Message};
use oncall::render::render;
use oncall::settings::TransportSettings;
use oncall::transport::{discord_post_url, discord_secret_parts, payload, send_discord, send_https, send_one, JSON_TYPE};
use pki::{release_silent, spawn_silent, test_pki, TestPki};
use private::write_private;
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use serde_json::{json, Value};
use sink::{accept_capped, spawn_sink, Seen};
use std::collections::BTreeMap;
use std::error::Error;
use std::fs;
use std::io::{self, Read, Write};
use std::net::TcpListener;
use std::sync::mpsc::channel as signal;
use std::sync::Arc;
use std::thread::{spawn, JoinHandle};
use tempfile::{tempdir, TempDir};
use types::TestResult;
use url::Url;


const TENANT: &str = "acme";


const HOST: &str = "localhost";


const PRODUCTION_HOST: &str = "discord.com";


const TARGET: &str = "https://discord.com/api/webhooks";


const SECRET_FILE: &str = "hook";


const GOOD_SECRET: &str = "123456789012345678/AbC-_9";


const TOKEN_MARKER: &str = "TOKENMARKERzz9876";


const TIMEOUT_MILLIS: u64 = 5000;


const SHORT_TIMEOUT_MILLIS: u64 = 150;


const STATUS_NO_CONTENT: u16 = 204;


const STATUS_BAD_REQUEST: u16 = 400;


const STATUS_RATE_LIMITED: u16 = 429;


const STATUS_REDIRECT: u16 = 302;


const UTF16_LIMIT: usize = 2000;


const LABEL_VALUE_LEN: usize = 200;


const BIG_CHUNK: usize = 1_048_576;


const BIG_CHUNKS: usize = 100;


const REQUEST_BUFFER: usize = 65_536;


const CHAIN_DEPTH: usize = 8;


const TEST_ALTERNATE_PORT: u16 = 8443;


const UNUSED_PORT: u16 = 1;


struct BigServer {
    port: u16,
    handle: JoinHandle<io::Result<()>>,
}


/// 2026-12-24 10:02 UTC.
const EVENT_MICROS: i64 = 1_798_106_520_000_000;


const SUPPRESS_EMBEDS: u64 = 4;


const UTF16_FACTOR: usize = 2;


struct Fixture {
    _directory: TempDir,
    settings: TransportSettings,
}


fn fixture(ca_pem: Option<&str>, secret: impl AsRef<[u8]>) -> Result<Fixture, Box<dyn Error>> {
    let directory = tempdir()?;
    let secrets = directory.path().join("secrets");
    fs::create_dir(&secrets)?;
    write_private(&secrets.join(SECRET_FILE), secret)?;
    let ca_file = match ca_pem {
        Some(pem) => {
            let path = directory.path().join("ca.pem");
            fs::write(&path, pem)?;
            Some(path.display().to_string())
        }
        None => None,
    };
    let settings = TransportSettings {
        timeout_millis: TIMEOUT_MILLIS,
        ca_file,
        secret_dirs: BTreeMap::from([(TENANT.to_string(), secrets.display().to_string())]),
        smtp: None,
    };
    Ok(Fixture {
        _directory: directory,
        settings,
    })
}


fn channel(target: &str, secret_file: Option<&str>) -> Channel {
    Channel {
        name: "pager".to_string(),
        tenant: TENANT.to_string(),
        kind: ChannelKind::Discord,
        target: target.to_string(),
        secret_file: secret_file.map(str::to_string),
    }
}


fn local_channel(port: u16) -> Channel {
    channel(&format!("https://{HOST}:{port}/api/webhooks"), Some(SECRET_FILE))
}


fn message() -> Message {
    Message {
        subject: "[acme] disk".to_string(),
        body: "label host: web-1".to_string(),
    }
}


fn notice(name: &str, value: &str) -> AlertNotice {
    AlertNotice {
        tenant: TENANT.to_string(),
        name: name.to_string(),
        stored_title: true,
        host: Some(value.to_string()),
        user: Some(value.to_string()),
        meaning: Some(value.to_string()),
        action: Some(value.to_string()),
        ..AlertNotice::default()
    }
}


fn stub(status: u16, secret: &str) -> Result<(TestPki, sink::Sink, Fixture), Box<dyn Error>> {
    let pki = test_pki()?;
    let sink = spawn_sink(pki.server_config.clone(), vec![(status, String::new())])?;
    let fixture = fixture(Some(&pki.ca_pem), secret)?;
    Ok((pki, sink, fixture))
}


fn send_local(fixture: &Fixture, port: u16, message: &Message) -> Result<(), TransportError> {
    send_discord(&fixture.settings, &local_channel(port), message, HOST, Some(port))
}


fn one_seen(sink: sink::Sink) -> Result<Seen, Box<dyn Error>> {
    let seen = sink.seen.join().map_err(|_panic| "sink panicked")??;
    seen.into_iter().next().ok_or_else(|| "nothing received".into())
}


fn units(content: &str) -> usize {
    content.encode_utf16().count()
}


fn content_of(body: &str) -> Result<String, Box<dyn Error>> {
    let parsed: Value = serde_json::from_str(body)?;
    Ok(parsed.get("content").and_then(Value::as_str).ok_or("no content")?.to_string())
}


#[test]
fn the_payload_is_the_content_with_no_mention_parsed_and_embeds_suppressed() -> TestResult {
    let prepared = payload(ChannelKind::Discord, &message())?;
    assert_eq!(prepared.content_type, JSON_TYPE);
    assert!(prepared.headers.is_empty());
    let parsed: Value = serde_json::from_str(&prepared.body)?;
    assert_eq!(
        parsed,
        json!({ "content": "[acme] disk\nlabel host: web-1", "allowed_mentions": { "parse": [] }, "flags": SUPPRESS_EMBEDS })
    );
    assert!(prepared.body.contains("\"flags\":4") && prepared.body.contains("\"allowed_mentions\":{\"parse\":[]}"));
    Ok(())
}


#[test]
fn the_largest_rendered_message_stays_under_two_thousand_utf16_units() -> TestResult {
    let special = "*".repeat(LABEL_VALUE_LEN);
    let astral = "\u{1F600}".repeat(LABEL_VALUE_LEN);
    [special, astral].iter().try_for_each(|text| -> TestResult {
        let mut full = notice(text, text);
        full.time = Some(notice_time("9999-12-31T23:59:59Z", EVENT_MICROS, EVENT_MICROS));
        let rendered = render(&full, &channel(TARGET, Some(SECRET_FILE)))?;
        let content = content_of(&payload(ChannelKind::Discord, &rendered)?.body)?;
        let time = "\nTime: 9999-12-31 23:59 UTC (seen at 2026-12-24 10:02 UTC) <t:253402300799:f>\n\
                    Back to normal at 2026-12-24 10:02 UTC <t:1798106520:f>\n";
        assert_eq!(content.matches(time).count(), 1);
        let count = units(&content);
        assert!(count <= UTF16_LIMIT);
        assert!(count > UTF16_LIMIT - DISCORD_BODY_LEN);
        assert!(count <= UTF16_FACTOR * (DISCORD_SUBJECT_LEN + 1 + DISCORD_BODY_LEN));
        Ok(())
    })
}


#[test]
fn a_masked_link_and_a_mention_reach_the_receiver_escaped_and_with_no_mention_parsed() -> TestResult {
    let rendered = render(
        &notice("[x](https://evil.test) @everyone <@&123>", "v"),
        &channel(TARGET, Some(SECRET_FILE)),
    )?;
    let (_pki, sink, fixture) = stub(STATUS_NO_CONTENT, GOOD_SECRET)?;
    send_local(&fixture, sink.port, &rendered)?;
    let seen = one_seen(sink)?;
    let content = content_of(&seen.body)?;
    assert!(content.starts_with("Alert: \\[x\\]\\(https\\://evil\\.test\\)"));
    assert!(!content.contains("[x](") && !content.contains("<@&123>"));
    assert!(content.contains("@everyone") && content.contains("\\<@\\&123\\>"));
    let parsed: Value = serde_json::from_str(&seen.body)?;
    assert_eq!(parsed.get("allowed_mentions"), Some(&json!({ "parse": [] })));
    assert!(seen.body.contains("\"flags\":4"));
    Ok(())
}


#[test]
fn a_stub_sees_the_post_on_the_token_path_with_no_authorization_header() -> TestResult {
    let (_pki, sink, fixture) = stub(STATUS_NO_CONTENT, &format!("{GOOD_SECRET}\n"))?;
    send_local(&fixture, sink.port, &message())?;
    let seen = one_seen(sink)?;
    assert_eq!(seen.request_line, format!("POST /api/webhooks/{GOOD_SECRET} HTTP/1.1"));
    assert_eq!(seen.content_type, JSON_TYPE);
    assert_eq!(seen.authorization, "");
    assert_eq!(content_of(&seen.body)?, "[acme] disk\nlabel host: web-1");
    Ok(())
}


#[test]
fn a_400_is_a_status_failure_and_a_429_is_rate_limited() -> TestResult {
    let (_pki, sink, fixture) = stub(STATUS_BAD_REQUEST, GOOD_SECRET)?;
    let refused = send_local(&fixture, sink.port, &message());
    assert!(matches!(refused, Err(TransportError::Status)));
    one_seen(sink)?;
    let (_other, limited_sink, limited_fixture) = stub(STATUS_RATE_LIMITED, GOOD_SECRET)?;
    let limited = send_local(&limited_fixture, limited_sink.port, &message());
    assert!(matches!(limited, Err(TransportError::RateLimited)));
    one_seen(limited_sink)?;
    Ok(())
}


#[test]
fn an_error_never_holds_the_token_in_display_debug_or_source() -> TestResult {
    let secret = format!("1/{TOKEN_MARKER}");
    let (_pki, sink, fixture) = stub(STATUS_BAD_REQUEST, &secret)?;
    let failure = send_local(&fixture, sink.port, &message()).err().ok_or("expected a failure")?;
    one_seen(sink)?;
    let bad_secret = discord_post_url(&Url::parse(TARGET)?, &format!("1/{TOKEN_MARKER}?x"))
        .err()
        .ok_or("expected a failure")?;
    let wrong_host = send_discord(&fixture.settings, &local_channel(UNUSED_PORT), &message(), PRODUCTION_HOST, None)
        .err()
        .ok_or("expected a failure")?;
    [failure, TransportError::RateLimited, bad_secret, wrong_host].iter().for_each(|error| {
        let source: Option<&dyn Error> = Some(error);
        let chain = std::iter::successors(source, |inner| (*inner).source())
            .take(CHAIN_DEPTH)
            .map(|inner| format!("{inner} {inner:?}"))
            .collect::<String>();
        assert!(!chain.contains(TOKEN_MARKER) && !chain.contains("api/webhooks"));
    });
    Ok(())
}


#[test]
fn a_redirect_is_not_followed() -> TestResult {
    let pki = test_pki()?;
    let other = TcpListener::bind("127.0.0.1:0")?;
    other.set_nonblocking(true)?;
    let location = format!("https://{HOST}:{}/x", other.local_addr()?.port());
    let sink = spawn_sink(pki.server_config.clone(), vec![(STATUS_REDIRECT, location)])?;
    let fixture = fixture(Some(&pki.ca_pem), GOOD_SECRET)?;
    assert!(send_local(&fixture, sink.port, &message()).is_err());
    one_seen(sink)?;
    assert_eq!(other.accept().map(|_| ()).map_err(|error| error.kind()), Err(io::ErrorKind::WouldBlock));
    Ok(())
}


#[test]
fn a_silent_server_ends_on_the_global_deadline() -> TestResult {
    let (release, wait) = signal();
    let silent = spawn_silent(wait)?;
    let port = silent.port;
    let mut fixture = fixture(None, GOOD_SECRET)?;
    fixture.settings.timeout_millis = SHORT_TIMEOUT_MILLIS;
    assert!(matches!(send_local(&fixture, port, &message()), Err(TransportError::Request(_))));
    release_silent(silent, &release)?;
    Ok(())
}


fn serve_big(config: Arc<ServerConfig>) -> Result<BigServer, Box<dyn Error>> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let handle = spawn(move || {
        let tcp = accept_capped(&listener)?;
        let mut stream = StreamOwned::new(ServerConnection::new(config).map_err(io::Error::other)?, tcp);
        let mut request = vec![u8::MIN; REQUEST_BUFFER];
        let received = stream.read(&mut request)?;
        (received > 0).then_some(()).ok_or_else(|| io::Error::other("empty request"))?;
        let head = format!("HTTP/1.1 200 X\r\ncontent-length: {}\r\n\r\n", BIG_CHUNK * BIG_CHUNKS);
        stream.write_all(head.as_bytes())?;
        let chunk = vec![b'a'; BIG_CHUNK];
        let sent = (0..BIG_CHUNKS).try_for_each(|_| stream.write_all(&chunk));
        sent.or(Ok(()))
    });
    Ok(BigServer { port, handle })
}


#[test]
fn a_huge_response_body_is_never_read() -> TestResult {
    let pki = test_pki()?;
    let server = serve_big(pki.server_config.clone())?;
    let fixture = fixture(Some(&pki.ca_pem), GOOD_SECRET)?;
    send_local(&fixture, server.port, &message())?;
    server.handle.join().map_err(|_panic| "server panicked")??;
    Ok(())
}


fn assert_refused_before_any_socket(secret: &[u8]) -> TestResult {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    listener.set_nonblocking(true)?;
    let port = listener.local_addr()?.port();
    let fixture = fixture(None, secret)?;
    let outcome = send_local(&fixture, port, &message());
    assert!(matches!(
        outcome,
        Err(TransportError::SecretFormat | TransportError::SecretTooLarge { .. })
    ));
    assert_eq!(
        listener.accept().map(|_| ()).map_err(|error| error.kind()),
        Err(io::ErrorKind::WouldBlock)
    );
    Ok(())
}


#[test]
fn a_malformed_secret_is_refused_before_a_socket_is_opened() -> TestResult {
    let long_token = format!("1/{}", "a".repeat(DISCORD_TOKEN_LEN + 1));
    let long_id = format!("{}/a", "1".repeat(DISCORD_ID_LEN + 1));
    let big = vec![b'a'; MAX_SECRET_BYTES as usize + 1];
    let refused: Vec<&[u8]> = vec![
        b"1/../x",
        b"1/a?b",
        b"1/a#b",
        b"a/b",
        b"1/a/b",
        b"1/",
        b"/a",
        b"1/a/../../x",
        b"1/a?wait=true&thread_id=9",
        b"1/a b",
        b"1/a\x00b",
        b"1/a\r\nb",
        b"1/\xd0\xb0",
        b"abc",
        long_token.as_bytes(),
        long_id.as_bytes(),
        &big,
    ];
    refused.iter().try_for_each(|secret| assert_refused_before_any_socket(secret))?;
    let empty = fixture(None, "")?;
    assert!(matches!(send_local(&empty, UNUSED_PORT, &message()), Err(TransportError::SecretFormat)));
    Ok(())
}


#[test]
fn the_secret_format_is_an_ascii_allowlist() -> TestResult {
    assert_eq!(discord_secret_parts("1/abc"), Some(("1", "abc")));
    assert_eq!(discord_secret_parts(GOOD_SECRET), Some(("123456789012345678", "AbC-_9")));
    let longest = format!("{}/{}", "1".repeat(DISCORD_ID_LEN), "a".repeat(DISCORD_TOKEN_LEN));
    assert!(discord_secret_parts(&longest).is_some());
    ["1/../x", "1/a?b", "1/a#b", "a/b", "1/a/b", "1/", "/a", "", "x"]
        .iter()
        .for_each(|secret| assert_eq!(discord_secret_parts(secret), None));
    Ok(())
}


#[test]
fn the_post_url_is_the_base_plus_two_segments_and_nothing_else() -> TestResult {
    let base = Url::parse(TARGET)?;
    assert_eq!(discord_post_url(&base, GOOD_SECRET)?.as_str(), format!("{TARGET}/{GOOD_SECRET}"));
    assert!(matches!(discord_post_url(&base, "1/a?b"), Err(TransportError::SecretFormat)));
    assert!(matches!(
        discord_post_url(&Url::parse("mailto:a@b.c")?, "1/a"),
        Err(TransportError::Target)
    ));
    Ok(())
}


#[test]
fn a_channel_without_a_secret_file_cannot_send() -> TestResult {
    let fixture = fixture(None, GOOD_SECRET)?;
    let outcome = send_discord(&fixture.settings, &channel(TARGET, None), &message(), PRODUCTION_HOST, None);
    assert!(matches!(outcome, Err(TransportError::SecretFormat)));
    Ok(())
}


#[test]
fn the_production_entry_points_refuse_a_foreign_host() -> TestResult {
    let (_pki, sink, fixture) = stub(STATUS_NO_CONTENT, GOOD_SECRET)?;
    let local = local_channel(sink.port);
    assert!(matches!(send_one(&fixture.settings, &local, &message()), Err(TransportError::Target)));
    assert!(matches!(send_https(&fixture.settings, &local, &message()), Err(TransportError::Target)));
    send_local(&fixture, sink.port, &message())?;
    one_seen(sink)?;
    Ok(())
}


#[test]
fn a_forbidden_character_and_a_cleartext_target_are_refused() -> TestResult {
    let fixture = fixture(None, GOOD_SECRET)?;
    let forbidden = Message {
        subject: "a\u{2028}b".to_string(),
        body: String::new(),
    };
    let sent = send_https(&fixture.settings, &channel(TARGET, Some(SECRET_FILE)), &forbidden);
    assert!(matches!(sent, Err(TransportError::ForbiddenChar)));
    let cleartext = channel("http://discord.com/api/webhooks", Some(SECRET_FILE));
    assert!(matches!(
        send_https(&fixture.settings, &cleartext, &message()),
        Err(TransportError::Target)
    ));
    Ok(())
}


#[test]
fn the_target_table() -> TestResult {
    let accepted = [TARGET, "https://discord.com:443/api/webhooks", "https://DISCORD.com/api/webhooks"];
    accepted.iter().try_for_each(|target| -> TestResult {
        assert!(validate_channel(&channel(target, Some(SECRET_FILE))).is_ok(), "{target}");
        Ok(())
    })?;
    let refused = [
        "http://discord.com/api/webhooks",
        "https://discord.com/api/webhooks/",
        "https://discord.com/api/webhooks?x=1",
        "https://discord.com/api/webhooks#x",
        "https://discord.com/api/webhooks/1/abc",
        "https://discord.com:444/api/webhooks",
        "https://user@discord.com/api/webhooks",
        "https://:pw@discord.com/api/webhooks",
        "https://discordapp.com/api/webhooks",
        "https://discord.com.evil.test/api/webhooks",
        "https://evil.test/api/webhooks",
        "https://discord.com@evil.test/api/webhooks",
        "https://discord.com./api/webhooks",
        "https://d\u{456}scord.com/api/webhooks",
        "https://discord.com/api/other",
        "not a url",
    ];
    refused.iter().try_for_each(|target| -> TestResult {
        assert!(validate_channel(&channel(target, Some(SECRET_FILE))).is_err(), "{target}");
        Ok(())
    })?;
    assert!(validate_channel(&channel(TARGET, None)).is_err());
    let url = Url::parse(&format!("https://localhost:{TEST_ALTERNATE_PORT}/api/webhooks"))?;
    assert!(check_discord_target(&url, HOST, Some(TEST_ALTERNATE_PORT)));
    assert!(!check_discord_target(&url, HOST, None) && !check_discord_target(&url, PRODUCTION_HOST, Some(TEST_ALTERNATE_PORT)));
    Ok(())
}


#[test]
fn a_channel_file_with_an_inline_token_is_a_parse_error_and_the_target_is_redacted() -> TestResult {
    let good = format!("name: pager\ntenant: acme\nkind: discord\ntarget: {TARGET}\nsecret_file: {SECRET_FILE}\n");
    let parsed = parse_channel(&good, "c.yaml")?;
    assert_eq!(parsed.kind, ChannelKind::Discord);
    assert_eq!(redacted_target(&parsed), "https://discord.com");
    assert!(parse_channel(&format!("{good}token: abc\n"), "c.yaml").is_err());
    assert!(parse_channel(&format!("name: pager\ntenant: acme\nkind: discord\ntarget: {TARGET}\n"), "c.yaml").is_err());
    Ok(())
}
