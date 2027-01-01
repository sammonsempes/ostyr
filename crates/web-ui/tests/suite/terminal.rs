use crate::flows::{capture_logs, logged_text, LogBuffer};
use crate::harness::{csrf_in, fire, get_with, harness, post_form, sign_in};
use crate::stub::Mode;
use crate::types::TestResult;
use axum::http::StatusCode;
use core_audit::error::AuditError;
use core_auth::random::os_random;
use secrecy::{ExposeSecret, SecretString};
use std::fs;
use std::io;
use std::net::{AddrParseError, IpAddr};
use std::sync::atomic::Ordering;
use tempfile::tempdir;
use web_ui::error::{HandleRefusal, RelayRefusal};
use web_ui::server::reload_context;
use web_ui::session::{create_session, session_key};
use web_ui::terminal::{admit_relay, check_origin, fill, load_origin, next_origin, reserve, take, HandleGuard, Opening, RelayPermit};
use web_ui::types::{SharedHandles, SharedRelays};


const LEAK: &str = "leak-7f3a";


const HANDLE_DIGITS: usize = 32;


const DIGEST_DIGITS: usize = 64;


const FILE_BYTES: usize = 1_024;


const STORE_PLACES: usize = 64;


const RELAY_PLACES: usize = 64;


const SOURCE_PLACES: usize = 8;


const SESSION_PLACES: usize = 2;


const RESERVED_AT: u64 = 100;


const FILLED_AT: u64 = 105;


const ALIVE_AT: u64 = 124;


const DEAD_AT: u64 = 125;


const LONG_DEAD_AT: u64 = 126;


const GOOD_ORIGINS: [&str; 6] = [
    "https://ostyr.example",
    "https://ostyr.example:8443",
    "https://ostyr.example:65535",
    "https://[::1]:9443",
    "https://192.0.2.7",
    "https://good.example.",
];


const REFUSED_ORIGINS: [&str; 29] = [
    "",
    "null",
    "ostyr.example",
    "http://ostyr.example",
    "http://ostyr.example:8443",
    "wss://ostyr.example",
    "HTTPS://ostyr.example",
    "https://Ostyr.example",
    "https://ostyr.example/",
    "https://ostyr.example/path",
    "https://ostyr.example?query",
    "https://ostyr.example#fragment",
    "https://user@ostyr.example",
    "https://user:word@ostyr.example",
    "https://good.example@evil.example",
    "https://ostyr.example:443",
    "https://ostyr.example:",
    "https://ostyr.example:0",
    "https://ostyr.example:00",
    "https://ostyr.example:08443",
    "https://ostyr.example:65536",
    "https://ostyr.example:-1",
    "https://",
    "https://:8443",
    "https://ostyr .example",
    " https://ostyr.example",
    "https://ostyr.example\n",
    "https://\u{43e}styr.example",
    "https://127.1",
];


#[test]
fn an_origin_is_the_text_a_browser_sends_and_nothing_that_is_repaired() -> TestResult {
    GOOD_ORIGINS.iter().for_each(|good| assert_eq!(check_origin(good), Ok(()), "{good:?}"));
    REFUSED_ORIGINS.iter().for_each(|bad| assert!(check_origin(bad).is_err(), "{bad:?}"));
    Ok(())
}


#[test]
fn the_file_of_the_origin_holds_one_key_and_its_errors_hold_no_text_of_it() -> TestResult {
    let dir = tempdir()?;
    let file = dir.path().join("origin.yaml");
    let good = "public_origin: https://ostyr.example:8443\n";
    fs::write(&file, good)?;
    let loaded = load_origin(&file)?;
    assert_eq!(loaded.origin.as_deref(), Some("https://ostyr.example:8443"));
    assert_eq!(loaded.sha256.len(), DIGEST_DIGITS);
    for text in [
        String::new(),
        LEAK.to_owned(),
        format!("public_origin: http://{LEAK}\n"),
        format!("public_origin: https://{LEAK}/\n"),
        format!("public_origin: [{LEAK}]\n"),
        format!("{good}{LEAK}: 1\n"),
        format!("{good}{good}"),
        format!("public_origin: &{LEAK} https://ostyr.example\n"),
        "public_origin: \"https://ostyr\\u002eexample\"\n".to_owned(),
        "public_origin: >-\n  https://ostyr.example\n".to_owned(),
        "public_origin: https://\u{43e}styr.example\n".to_owned(),
    ] {
        fs::write(&file, &text)?;
        let refusal = load_origin(&file).err().ok_or(format!("accepted: {text:?}"))?;
        assert!(refusal.to_string().contains("origin.yaml"), "{refusal}");
        assert!(!format!("{refusal} {refusal:?}").contains(LEAK), "{refusal:?}");
    }
    fs::write(&file, "public_origin: https://ostyr.example\n#\u{e9}\n")?;
    let named = load_origin(&file).err().ok_or("accepted")?;
    assert!(named.to_string().contains("line 2 "), "{named}");
    Ok(())
}


#[test]
fn the_file_of_the_origin_is_read_up_to_its_bound() -> TestResult {
    let dir = tempdir()?;
    let file = dir.path().join("origin.yaml");
    let line = "public_origin: https://ostyr.example\n#";
    let room = FILE_BYTES - line.len();
    fs::write(&file, format!("{line}{}", "x".repeat(room)))?;
    assert!(load_origin(&file)?.origin.is_some());
    fs::write(&file, format!("{line}{}", "x".repeat(room + 1)))?;
    assert!(load_origin(&file).is_err());
    assert!(load_origin(dir.path()).is_err());
    assert!(load_origin(&dir.path().join("absent.yaml")).is_err());
    Ok(())
}


#[cfg(unix)]
#[test]
fn a_file_of_the_origin_that_is_no_plain_file_never_blocks_nor_fills_the_memory() -> TestResult {
    const HUGE: u64 = 1_073_741_824;
    let dir = tempdir()?;
    let pipe = dir.path().join("pipe");
    assert!(std::process::Command::new("mkfifo").arg(&pipe).status()?.success());
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&pipe, &link)?;
    let huge = dir.path().join("huge");
    fs::File::create(&huge)?.set_len(HUGE)?;
    for path in [pipe, link, huge] {
        assert!(load_origin(&path).is_err(), "{}", path.display());
    }
    Ok(())
}


#[test]
fn a_refused_origin_is_an_error_at_the_start_and_a_warning_after() -> TestResult {
    let dir = tempdir()?;
    let file = dir.path().join("origin.yaml");
    fs::write(&file, "public_origin: https://ostyr.example\n")?;
    let good = load_origin(&file)?;
    fs::write(&file, format!("public_origin: http://{LEAK}\n"))?;
    let context = reload_context(&file);
    let refusing = |_entry| Err(AuditError::Io(io::Error::other("full")));
    for (before, wanted, level) in [(None, None, "ERROR"), (Some(&good), Some("https://ostyr.example"), "WARN")] {
        let buffer = LogBuffer::default();
        let logs = capture_logs(&buffer);
        let next = next_origin(Some(&file), before, &refusing, &context);
        drop(logs);
        assert_eq!(next.origin.as_deref(), wanted);
        let text = logged_text(&buffer);
        let first = text.lines().next().ok_or("no line")?;
        assert!(first.contains(level) && first.contains("origin.yaml"), "{text}");
        assert!(text.contains("could not be audited") && !text.contains(LEAK), "{text}");
    }
    assert_eq!(next_origin(None, Some(&good), &refusing, &context).origin, None);
    Ok(())
}


fn opened(guard: HandleGuard, name: &str, now: u64) -> Result<String, HandleRefusal> {
    fill(guard, SecretString::from(format!("ticket-{name}")), format!("session-{name}"), now)
}


fn ticket_of(opening: Option<Opening>) -> Option<String> {
    opening.map(|taken| format!("{} {}", taken.ticket.expose_secret(), taken.session_id))
}


fn places(store: &SharedHandles) -> Result<usize, crate::types::TestError> {
    Ok(store.lock().map_err(|_| "poisoned")?.len())
}


#[test]
fn a_handle_lives_from_its_reservation_and_not_from_its_ticket() -> TestResult {
    let store = SharedHandles::default();
    for (now, wanted) in [(ALIVE_AT, Some("ticket-a session-a")), (DEAD_AT, None), (LONG_DEAD_AT, None)] {
        let handle = opened(reserve(&store, os_random, "alice", RESERVED_AT)?, "a", FILLED_AT)?;
        assert_eq!(handle.len(), HANDLE_DIGITS);
        assert!(handle.chars().all(|digit| digit.is_ascii_digit() || ('a'..='f').contains(&digit)));
        assert_eq!(ticket_of(take(&store, &handle, "alice", now)).as_deref(), wanted, "{now}");
        assert_eq!(places(&store)?, 0);
    }
    let slow = reserve(&store, os_random, "alice", RESERVED_AT)?;
    assert!(matches!(opened(slow, "late", DEAD_AT), Err(HandleRefusal::Gone)));
    assert_eq!(places(&store)?, 0);
    assert!(opened(reserve(&store, os_random, "alice", RESERVED_AT)?, "just", ALIVE_AT).is_ok());
    Ok(())
}


#[test]
fn a_handle_is_spent_once_and_by_its_own_session_only() -> TestResult {
    let store = SharedHandles::default();
    let handle = opened(reserve(&store, os_random, "alice", 0)?, "a", 0)?;
    let other = opened(reserve(&store, os_random, "mallory", 0)?, "m", 0)?;
    assert_ne!(handle, other);
    assert!(take(&store, &handle, "mallory", 1).is_none());
    assert!(take(&store, "", "alice", 1).is_none());
    assert_eq!(ticket_of(take(&store, &handle, "alice", 1)).as_deref(), Some("ticket-a session-a"));
    assert!(take(&store, &handle, "alice", 1).is_none());
    assert_eq!(ticket_of(take(&store, &other, "mallory", 1)).as_deref(), Some("ticket-m session-m"));
    Ok(())
}


#[test]
fn a_reservation_without_its_ticket_opens_nothing_and_stays() -> TestResult {
    let store = SharedHandles::default();
    let guard = reserve(&store, os_random, "alice", 0)?;
    let handle = guard.handle.clone();
    assert!(take(&store, &handle, "alice", 1).is_none());
    assert_eq!(opened(guard, "a", 1)?, handle);
    assert!(take(&store, &handle, "alice", 1).is_some());
    Ok(())
}


#[test]
fn a_session_holds_two_places_and_a_dropped_reservation_gives_its_own_back() -> TestResult {
    let store = SharedHandles::default();
    let buffer = LogBuffer::default();
    let _logs = capture_logs(&buffer);
    let first = reserve(&store, os_random, "alice", 0)?;
    let kept = opened(reserve(&store, os_random, "alice", 0)?, "kept", 0)?;
    assert!(matches!(reserve(&store, os_random, "alice", 0), Err(HandleRefusal::PerSession)));
    let text = logged_text(&buffer);
    assert!(text.contains("handles_session") && !text.contains("alice"), "{text}");
    assert!(reserve(&store, os_random, "bob", 0).is_ok());
    drop(first);
    let again = opened(reserve(&store, os_random, "alice", 0)?, "again", 0)?;
    assert!(reserve(&store, os_random, "alice", 0).is_err());
    assert!(take(&store, &kept, "alice", 0).is_some());
    assert!(take(&store, &again, "alice", 0).is_some());
    Ok(())
}


#[test]
fn the_store_holds_sixty_four_places_and_the_dead_ones_free_theirs() -> TestResult {
    let store = SharedHandles::default();
    let buffer = LogBuffer::default();
    let _logs = capture_logs(&buffer);
    let mut held = Vec::new();
    for place in 0..STORE_PLACES {
        held.push(reserve(&store, os_random, &format!("session-{}", place / SESSION_PLACES), RESERVED_AT)?);
    }
    assert!(matches!(reserve(&store, os_random, "third", ALIVE_AT), Err(HandleRefusal::Full)));
    assert!(logged_text(&buffer).contains("handles_full"));
    let swept = held.pop().ok_or("no guard")?;
    let fresh = reserve(&store, os_random, "third", DEAD_AT)?;
    assert_eq!(places(&store)?, 1);
    assert!(matches!(opened(swept, "swept", ALIVE_AT), Err(HandleRefusal::Gone)));
    drop(held);
    assert!(opened(fresh, "third", DEAD_AT).is_ok());
    Ok(())
}


fn no_random(_buffer: &mut [u8]) -> Result<(), getrandom::Error> {
    Err(getrandom::Error::UNSUPPORTED)
}


#[test]
fn without_randomness_nothing_is_reserved() -> TestResult {
    let store = SharedHandles::default();
    assert!(matches!(reserve(&store, no_random, "alice", 0), Err(HandleRefusal::Random(_))));
    assert_eq!(places(&store)?, 0);
    Ok(())
}


#[test]
fn a_ticket_is_in_no_debug_log_or_error() -> TestResult {
    let store = SharedHandles::default();
    let buffer = LogBuffer::default();
    let _logs = capture_logs(&buffer);
    let secret = || SecretString::from(LEAK.to_owned());
    let handle = fill(reserve(&store, os_random, LEAK, 0)?, secret(), "shell".to_owned(), 0)?;
    let taken = take(&store, &handle, LEAK, 0).ok_or("not taken")?;
    assert!(!format!("{taken:?}").contains(LEAK));
    let late = fill(reserve(&store, os_random, LEAK, 0)?, secret(), LEAK.to_owned(), DEAD_AT);
    let refusal = late.err().ok_or("filled late")?;
    assert!(!format!("{refusal} {refusal:?}").contains(LEAK));
    let _full = [reserve(&store, os_random, LEAK, 0)?, reserve(&store, os_random, LEAK, 0)?];
    assert!(reserve(&store, os_random, LEAK, 0).is_err());
    let logs = logged_text(&buffer);
    assert!(logs.contains("handles_session"), "{logs}");
    assert!(!logs.contains(LEAK) && !logs.contains(&handle), "{logs}");
    Ok(())
}


#[tokio::test]
async fn the_end_of_a_session_drops_its_handles_and_no_other() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    let own = session_key(&session);
    let store = &rig.state.handles;
    let mine = opened(reserve(store, os_random, &own, 0)?, "mine", 0)?;
    let pending = reserve(store, os_random, &own, 0)?;
    let foreign = opened(reserve(store, os_random, "other", 0)?, "other", 0)?;
    let page = fire(&rig, get_with("/alerts", &session)).await?;
    let csrf = csrf_in(&page.body).ok_or("no csrf")?;
    let cookies = vec![format!("__Host-ostyr_session={session}")];
    let out = fire(&rig, post_form("/logout", cookies, &format!("csrf={csrf}"))).await?;
    assert_eq!(out.status, StatusCode::SEE_OTHER);
    assert!(take(store, &mine, &own, 0).is_none());
    assert!(matches!(opened(pending, "pending", 0), Err(HandleRefusal::Gone)));
    assert!(take(store, &foreign, "other", 0).is_some());
    Ok(())
}


#[tokio::test]
async fn an_evicted_session_loses_its_handles_and_the_newer_one_keeps_them() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    rig.state.user_sessions_max.store(SESSION_PLACES, Ordering::SeqCst);
    rig.state.sessions_max.store(STORE_PLACES, Ordering::SeqCst);
    let open_at = |now| {
        rig.clock.store(now, Ordering::SeqCst);
        create_session(&rig.state, "alice", SecretString::from("token".to_owned())).map(|made| session_key(&made.id))
    };
    let oldest = open_at(0)?;
    let newer = open_at(1)?;
    let store = &rig.state.handles;
    let lost = opened(reserve(store, os_random, &oldest, 1)?, "lost", 1)?;
    let kept = opened(reserve(store, os_random, &newer, 1)?, "kept", 1)?;
    open_at(1 + 1)?;
    assert!(take(store, &lost, &oldest, 1).is_none());
    assert!(take(store, &kept, &newer, 1).is_some());
    Ok(())
}


fn address(text: &str) -> Result<IpAddr, AddrParseError> {
    text.parse()
}


#[test]
fn a_session_runs_two_relays_and_a_source_eight() -> TestResult {
    let relays = SharedRelays::default();
    let one = address("192.0.2.1")?;
    let first = admit_relay(&relays, one, "alice")?;
    let _second = admit_relay(&relays, address("192.0.2.2")?, "alice")?;
    let third = admit_relay(&relays, address("192.0.2.3")?, "alice");
    assert_eq!(third.err(), Some(RelayRefusal::PerSession));
    drop(first);
    let mut held = Vec::new();
    for place in 0..SOURCE_PLACES {
        held.push(admit_relay(&relays, one, &format!("session-{place}"))?);
    }
    assert_eq!(admit_relay(&relays, one, "late").err(), Some(RelayRefusal::PerSource));
    let mapped = admit_relay(&relays, address("::ffff:192.0.2.1")?, "late");
    assert_eq!(mapped.err(), Some(RelayRefusal::PerSource));
    held.pop();
    assert!(admit_relay(&relays, one, "alice").is_ok());
    Ok(())
}


#[test]
fn two_addresses_of_one_network_are_one_source() -> TestResult {
    let relays = SharedRelays::default();
    let mut held: Vec<RelayPermit> = Vec::new();
    for place in 0..SOURCE_PLACES {
        let source = address(&format!("2001:db8::{place}"))?;
        held.push(admit_relay(&relays, source, &format!("session-{place}"))?);
    }
    let ninth = admit_relay(&relays, address("2001:db8::ffff")?, "late");
    assert_eq!(ninth.err(), Some(RelayRefusal::PerSource));
    assert!(admit_relay(&relays, address("2001:db8:0:1::1")?, "late").is_ok());
    Ok(())
}


#[test]
fn sixty_four_relays_run_and_a_dropped_permit_frees_the_three_caps() -> TestResult {
    let relays = SharedRelays::default();
    let buffer = LogBuffer::default();
    let _logs = capture_logs(&buffer);
    let mut held = Vec::new();
    for place in 0..RELAY_PLACES {
        let source = address(&format!("192.0.2.{}", place / SOURCE_PLACES))?;
        held.push(admit_relay(&relays, source, &format!("session-{}", place / SESSION_PLACES))?);
    }
    let free = address("198.51.100.1")?;
    for _ in 0..SOURCE_PLACES {
        assert_eq!(admit_relay(&relays, free, "late").err(), Some(RelayRefusal::Full));
    }
    assert_eq!(admit_relay(&relays, free, "session-0").err(), Some(RelayRefusal::PerSession));
    let logs = logged_text(&buffer);
    let told = [
        "relays_full, 1 ",
        "relays_full, 2 ",
        "relays_full, 4 ",
        "relays_full, 8 ",
        "relays_session, 1 ",
    ];
    assert!(told.iter().all(|line| logs.contains(line)), "{logs}");
    assert_eq!(logs.lines().count(), told.len(), "{logs}");
    assert!(!logs.contains("late") && !logs.contains("198.51"), "{logs}");
    held.pop();
    let back = admit_relay(&relays, address("192.0.2.7")?, "session-31")?;
    assert!(admit_relay(&relays, free, "late").is_err());
    drop(back);
    drop(held);
    assert!(relays.lock().map_err(|_| "poisoned")?.seats.is_empty());
    Ok(())
}
