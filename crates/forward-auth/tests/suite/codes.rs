use crate::common::{base, names, rights};
use crate::types::TestResult;
use forward_auth::codes::{
    clear_start_cookie_text, digest_text, exchange_url, host_groups, is_live, lock_codes, mint_code, new_start_value, refusal_word,
    start_cookie_text, take_code, CodeRefusal, NewCode, START_COOKIE, WORD_CODES_FULL, WORD_CODES_SOURCE_FULL, WORD_RANDOM, WORD_SESSION_ENDED,
};
use forward_auth::limits::{CODES_MAX, CODES_PER_SOURCE_MAX, CODE_ENCODED, CODE_SECONDS};
use forward_auth::types::{CodeEntry, Codes};
use std::collections::BTreeMap;
use std::sync::Mutex;


pub const NOW: u64 = 1_800_000_000;


pub const FILL: u8 = 7;


pub const SOURCE: &str = "203.0.113.9";


pub const OTHER_SOURCE: &str = "203.0.113.77";


pub const ABC_DIGEST: &str = "ungWv48Bz-pBQUDeXa4iI7ADYaOWF3qctBD_YfIAFa0";


pub fn table() -> Codes {
    Mutex::new(BTreeMap::new())
}


pub fn filled(source: &str, expires: u64) -> CodeEntry {
    CodeEntry {
        host: "wiki.example.org".to_owned(),
        subject: "alice".to_owned(),
        groups: names(&["staff"]),
        binding: "b".to_owned(),
        target: "/".to_owned(),
        source: source.to_owned(),
        expires,
        session_end: u64::MAX,
    }
}


pub fn fixed(bytes: &mut [u8]) -> Result<(), getrandom::Error> {
    bytes.fill(FILL);
    Ok(())
}


pub fn failing(_bytes: &mut [u8]) -> Result<(), getrandom::Error> {
    Err(getrandom::Error::UNSUPPORTED)
}


pub fn mint_for(codes: &Codes, source: &str, now: u64) -> Result<String, CodeRefusal> {
    let groups = names(&["staff"]);
    mint_code(
        codes,
        core_auth::random::os_random,
        now,
        &NewCode {
            host: "wiki.example.org",
            subject: "alice",
            groups: &groups,
            binding: "binding",
            target: "/a?b=c",
            source,
            session_end: u64::MAX,
        },
    )
}


#[test]
fn the_digest_is_the_43_character_base64url_sha256() -> TestResult {
    assert_eq!(digest_text("abc"), ABC_DIGEST);
    assert_eq!(digest_text("abc").len(), CODE_ENCODED);
    Ok(())
}


#[test]
fn the_cookie_texts_are_host_only_lax_and_the_clear_one_ends_at_once() -> TestResult {
    assert_eq!(START_COOKIE, "__Host-ostyr-sso-start");
    assert_eq!(
        start_cookie_text("v"),
        "__Host-ostyr-sso-start=v; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=600"
    );
    assert_eq!(
        clear_start_cookie_text(),
        "__Host-ostyr-sso-start=; Max-Age=0; Path=/; Secure; HttpOnly; SameSite=Lax"
    );
    assert!(!start_cookie_text("v").contains("Domain") && !clear_start_cookie_text().contains("Domain"));
    Ok(())
}


#[test]
fn a_start_value_is_43_random_characters_and_a_failing_source_gives_none() -> TestResult {
    let first = new_start_value(core_auth::random::os_random).ok_or("no value")?;
    let second = new_start_value(core_auth::random::os_random).ok_or("no value")?;
    assert_eq!(first.len(), CODE_ENCODED);
    assert_ne!(first, second);
    assert_eq!(new_start_value(failing), None);
    Ok(())
}


#[test]
fn the_exchange_address_is_the_host_the_constant_path_and_the_code() -> TestResult {
    assert_eq!(
        exchange_url("wiki.example.org", "abc"),
        "https://wiki.example.org/.ostyr/sso/exchange?code=abc"
    );
    Ok(())
}


#[test]
fn the_groups_are_those_a_rule_of_the_host_lists_in_cookie_order() -> TestResult {
    let rule_set = rights(&base())?;
    assert_eq!(
        host_groups(&rule_set, "wiki.example.org", &names(&["dev", "admins", "x", "staff"])),
        names(&["admins", "staff"])
    );
    assert_eq!(
        host_groups(&rule_set, "api.example.org", &names(&["dev", "admins", "ops"])),
        names(&["dev", "ops"])
    );
    assert!(host_groups(&rule_set, "other.example.org", &names(&["staff"])).is_empty());
    assert!(host_groups(&rule_set, "wiki.example.org", &[]).is_empty());
    Ok(())
}


#[test]
fn a_code_is_43_characters_stored_as_a_digest_and_redeemed_once() -> TestResult {
    let codes = table();
    let code = mint_for(&codes, SOURCE, NOW)?;
    assert_eq!(code.len(), CODE_ENCODED);
    assert!(lock_codes(&codes).keys().all(|key| key == &digest_text(&code) && !key.contains(&code)));
    let entry = take_code(&codes, &code, NOW + 1).ok_or("not redeemed")?;
    assert_eq!(
        (entry.host.as_str(), entry.subject.as_str(), entry.target.as_str(), entry.source.as_str()),
        ("wiki.example.org", "alice", "/a?b=c", SOURCE)
    );
    assert_eq!(entry.groups, names(&["staff"]));
    assert_eq!(entry.binding, "binding");
    assert_eq!(entry.expires, NOW + CODE_SECONDS);
    assert_eq!(take_code(&codes, &code, NOW + 1), None);
    assert!(lock_codes(&codes).is_empty());
    Ok(())
}


#[test]
fn a_code_lives_below_sixty_seconds_and_is_burned_when_late() -> TestResult {
    let codes = table();
    let on_time = mint_for(&codes, SOURCE, NOW)?;
    assert!(take_code(&codes, &on_time, NOW + CODE_SECONDS - 1).is_some());
    let late = mint_for(&codes, SOURCE, NOW)?;
    assert_eq!(take_code(&codes, &late, NOW + CODE_SECONDS), None);
    assert!(lock_codes(&codes).is_empty());
    assert!(is_live(&filled(SOURCE, NOW + 1), NOW));
    assert!(!is_live(&filled(SOURCE, NOW), NOW));
    assert_eq!(take_code(&codes, "unknown", NOW), None);
    Ok(())
}


#[test]
fn the_per_source_cap_refuses_the_next_code_and_spares_another_source() -> TestResult {
    let codes = table();
    for _ in 0..CODES_PER_SOURCE_MAX {
        mint_for(&codes, SOURCE, NOW)?;
    }
    assert_eq!(mint_for(&codes, SOURCE, NOW), Err(CodeRefusal::SourceFull));
    assert_eq!(lock_codes(&codes).len(), CODES_PER_SOURCE_MAX);
    assert!(mint_for(&codes, OTHER_SOURCE, NOW).is_ok());
    Ok(())
}


#[test]
fn the_global_cap_refuses_at_the_limit_and_one_under_it_mints() -> TestResult {
    let codes = table();
    for index in 0..CODES_MAX - 1 {
        lock_codes(&codes).insert(format!("k{index}"), filled(&format!("s{index}"), NOW + CODE_SECONDS));
    }
    assert!(mint_for(&codes, SOURCE, NOW).is_ok());
    assert_eq!(lock_codes(&codes).len(), CODES_MAX);
    assert_eq!(mint_for(&codes, OTHER_SOURCE, NOW), Err(CodeRefusal::TableFull));
    assert_eq!(lock_codes(&codes).len(), CODES_MAX);
    Ok(())
}


#[test]
fn a_full_table_never_evicts_a_live_code() -> TestResult {
    let codes = table();
    let live = mint_for(&codes, SOURCE, NOW)?;
    for index in 0..CODES_MAX - 1 {
        lock_codes(&codes).insert(format!("k{index}"), filled(&format!("s{index}"), NOW + CODE_SECONDS));
    }
    assert_eq!(mint_for(&codes, OTHER_SOURCE, NOW), Err(CodeRefusal::TableFull));
    assert!(take_code(&codes, &live, NOW + 1).is_some());
    Ok(())
}


#[test]
fn expired_entries_are_pruned_at_every_insert() -> TestResult {
    let codes = table();
    for index in 0..CODES_MAX {
        lock_codes(&codes).insert(format!("k{index}"), filled(SOURCE, NOW));
    }
    assert!(mint_for(&codes, SOURCE, NOW).is_ok());
    assert_eq!(lock_codes(&codes).len(), 1);
    Ok(())
}


#[test]
fn a_failing_random_source_mints_nothing() -> TestResult {
    let codes = table();
    let groups = names(&["staff"]);
    let new = NewCode {
        host: "wiki.example.org",
        subject: "alice",
        groups: &groups,
        binding: "b",
        target: "/",
        source: SOURCE,
        session_end: u64::MAX,
    };
    assert_eq!(mint_code(&codes, failing, NOW, &new), Err(CodeRefusal::Random));
    assert!(lock_codes(&codes).is_empty());
    assert!(mint_code(&codes, fixed, NOW, &new).is_ok());
    Ok(())
}


#[test]
fn every_refusal_has_its_fixed_word() -> TestResult {
    assert_eq!(refusal_word(CodeRefusal::TableFull), WORD_CODES_FULL);
    assert_eq!(refusal_word(CodeRefusal::SourceFull), WORD_CODES_SOURCE_FULL);
    assert_eq!(refusal_word(CodeRefusal::Random), WORD_RANDOM);
    assert_eq!((WORD_CODES_FULL, WORD_CODES_SOURCE_FULL), ("codes_full", "codes_source_full"));
    assert_eq!(refusal_word(CodeRefusal::SessionEnded), WORD_SESSION_ENDED);
    assert_eq!(WORD_SESSION_ENDED, "session_ended");
    Ok(())
}
