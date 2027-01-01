use crate::types::TestResult;
use chacha20poly1305::aead::{Aead, Payload as AeadPayload};
use chacha20poly1305::Nonce;
use core_auth::error::AuthError;
use core_auth::random::os_random;
use core_auth::secretbox::{cipher_for, NONCE_BYTES};
use data_encoding::BASE64URL_NOPAD;
use forward_auth::key::{check_key, session_keys, session_settings, valid_key_id};
use forward_auth::limits::{DEFAULT_SESSION_SECONDS, MAX_COOKIE_BYTES, MAX_HEADER_BYTES};
use forward_auth::session::{
    check_groups, check_payload, check_times, clear_cookie_text, cookie_from_header, mint_cookie, open_payload, seal_payload, set_cookie_text,
    split_cookie, valid_subject, verify_cookie, COOKIE_NAME,
};
use forward_auth::session_error::{session_word, SessionError};
use forward_auth::types::{Claims, MintRequest, Minted, Payload, SessionKey, SessionKeys, SessionSettings};
use secrecy::SecretSlice;
use std::error::Error;
use std::io;


const PAIR: usize = 2;


const PAIR_U64: u64 = 2;


const NONCE_FILL: u8 = 3;


const SECOND_SEPARATOR: usize = 2;


const TOO_MANY: usize = 33;


const OVER_SUBJECT: usize = 65;


const GROUP_COUNT: usize = 32;


const GROUP_FILL: usize = 62;


const SUBJECT_MAX: usize = 64;


const SHORT_KEY: usize = 5;


const ODD_SHORT_KEY: usize = 31;


const LONG_KEY: usize = 33;


const BODY_FILL: usize = 40;


const KEY_ID_MAX: usize = 16;


const MAX_SECONDS: u64 = 86_400;


const NOW: u64 = 1_800_000_000;


const HOST: &str = "wiki.example.org";


const LIFETIME: u64 = 100;


const MARKER: &str = "zq7markerzq7markerzq7markerzq7ma";


const KEY_A: [u8; 32] = [7; 32];


const KEY_B: [u8; 32] = [9; 32];


const SKEW: u64 = 60;


const LONG_HOST: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";


const ONE_MEGABYTE: usize = 1_048_576;


fn key(id: &str, bytes: &[u8]) -> SessionKey {
    SessionKey {
        id: id.to_owned(),
        key: SecretSlice::from(bytes.to_vec()),
        identity: String::new(),
    }
}


fn keys_a() -> Result<SessionKeys, SessionError> {
    session_keys(key("cur", &KEY_A), None)
}


fn settings(seconds: u64) -> SessionSettings {
    SessionSettings { session_seconds: seconds }
}


fn groups(count: usize) -> Vec<String> {
    (0..count).map(|index| format!("group{index}")).collect()
}


fn mint_at(keys: &SessionKeys, now: u64, subject: &str, member_of: &[String], host: &str) -> Result<String, SessionError> {
    let request = MintRequest {
        subject,
        groups: member_of,
        host,
        sign_in_end: None,
    };
    mint_cookie(keys, &settings(LIFETIME), &request, &move || now, os_random).map(|minted| minted.value)
}


fn cookie(keys: &SessionKeys) -> Result<String, SessionError> {
    mint_at(keys, NOW, "user-1", &groups(PAIR), HOST)
}


fn verify_at(keys: &SessionKeys, text: &str, now: u64, lifetime: u64) -> Result<Claims, SessionError> {
    verify_cookie(keys, &settings(lifetime), HOST, text, &move || now)
}


fn failing_random(_: &mut [u8]) -> Result<(), getrandom::Error> {
    Err(getrandom::Error::UNSUPPORTED)
}


fn seal_raw(key: &SessionKey, host: &str, plaintext: &[u8]) -> Result<String, Box<dyn Error>> {
    let cipher = cipher_for(&key.key)?;
    let nonce = [NONCE_FILL; NONCE_BYTES];
    let aad = format!("ostyr-forward-auth-session-v1|{}|{host}", key.id);
    let sealed = cipher
        .encrypt(
            &Nonce::from(nonce),
            AeadPayload {
                msg: plaintext,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| io::Error::other("seal"))?;
    Ok(format!(
        "v1.{}.{}",
        key.id,
        BASE64URL_NOPAD.encode(&[nonce.as_slice(), sealed.as_slice()].concat())
    ))
}


fn payload(subject: &str, member_of: &[String], host: &str) -> Payload {
    Payload {
        sub: subject.to_owned(),
        groups: member_of.to_vec(),
        iat: NOW,
        exp: NOW + LIFETIME,
        host: host.to_owned(),
    }
}


#[test]
fn a_cookie_round_trips_and_new_cookies_use_current() -> TestResult {
    let keys = keys_a()?;
    let text = cookie(&keys)?;
    assert!(text.starts_with("v1.cur."));
    let claims = verify_at(&keys, &text, NOW, LIFETIME)?;
    assert_eq!(
        claims,
        Claims {
            subject: "user-1".to_owned(),
            groups: groups(PAIR),
            issued_at: NOW,
            expires_at: NOW + LIFETIME,
            key_id: "cur".to_owned(),
        }
    );
    assert_ne!(text, cookie(&keys)?);
    let upper = verify_cookie(&keys, &settings(LIFETIME), "Wiki.Example.ORG", &text, &|| NOW)?;
    assert_eq!(upper.subject, "user-1");
    Ok(())
}


#[test]
fn the_expiry_second_is_pinned_on_each_side_by_each_check() -> TestResult {
    let keys = keys_a()?;
    let text = cookie(&keys)?;
    let wide = LIFETIME * PAIR_U64;
    assert!(verify_at(&keys, &text, NOW + LIFETIME - 1, wide).is_ok());
    assert_eq!(verify_at(&keys, &text, NOW + LIFETIME, wide), Err(SessionError::Expired));
    assert_eq!(verify_at(&keys, &text, NOW + LIFETIME + 1, wide), Err(SessionError::Expired));
    let narrow = LIFETIME / PAIR_U64;
    assert!(verify_at(&keys, &text, NOW + narrow - 1, narrow).is_ok());
    assert_eq!(verify_at(&keys, &text, NOW + narrow, narrow), Err(SessionError::Expired));
    Ok(())
}


#[test]
fn an_issue_time_in_the_future_is_refused_beyond_the_skew() -> TestResult {
    let keys = keys_a()?;
    let text = cookie(&keys)?;
    assert!(verify_at(&keys, &text, NOW - SKEW, LIFETIME).is_ok());
    assert_eq!(verify_at(&keys, &text, NOW - SKEW - 1, LIFETIME), Err(SessionError::NotYetValid));
    assert_eq!(check_times(&payload("u", &[], HOST), &settings(LIFETIME), NOW), Ok(()));
    Ok(())
}


#[test]
fn another_key_host_or_version_is_refused_with_a_fixed_word() -> TestResult {
    let keys = keys_a()?;
    let text = cookie(&keys)?;
    let other_key = session_keys(key("cur", &KEY_B), None)?;
    assert_eq!(verify_at(&other_key, &text, NOW, LIFETIME), Err(SessionError::BadSignature));
    let other_label = session_keys(key("new", &KEY_A), None)?;
    assert_eq!(verify_at(&other_label, &text, NOW, LIFETIME), Err(SessionError::UnknownKey));
    let elsewhere = verify_cookie(&keys, &settings(LIFETIME), "other.example.org", &text, &|| NOW);
    assert_eq!(elsewhere, Err(SessionError::BadSignature));
    let bad_host = verify_cookie(&keys, &settings(LIFETIME), "wiki.example.org:8080", &text, &|| NOW);
    assert_eq!(bad_host, Err(SessionError::BadHost));
    assert_eq!(
        verify_at(&keys, &text.replacen("v1", "v2", 1), NOW, LIFETIME),
        Err(SessionError::BadFormat)
    );
    assert_eq!(verify_at(&keys, "v1.cur", NOW, LIFETIME), Err(SessionError::BadFormat));
    assert_eq!(verify_at(&keys, "v1.CUR.AAAA", NOW, LIFETIME), Err(SessionError::BadFormat));
    assert_eq!(verify_at(&keys, "v1.cur.AAAA", NOW, LIFETIME), Err(SessionError::BadSignature));
    assert_eq!(verify_at(&keys, "v1.cur.!!!!", NOW, LIFETIME), Err(SessionError::BadSignature));
    Ok(())
}


#[test]
fn a_changed_byte_at_every_position_is_refused_by_region() -> TestResult {
    let keys = keys_a()?;
    let text = cookie(&keys)?;
    let body_start = "v1.cur.".len();
    (0..text.len()).try_for_each(|index| -> TestResult {
        let mut bytes = text.clone().into_bytes();
        let slot = bytes.get_mut(index).ok_or_else(|| io::Error::other("index"))?;
        *slot = if *slot == b'0' { b'1' } else { b'0' };
        let result = verify_at(&keys, &String::from_utf8(bytes)?, NOW, LIFETIME);
        let expected = if index <= SECOND_SEPARATOR || index == body_start - 1 {
            SessionError::BadFormat
        } else if index < body_start {
            SessionError::UnknownKey
        } else {
            SessionError::BadSignature
        };
        assert_eq!(result, Err(expected), "index {index}");
        Ok(())
    })
}


#[test]
fn a_long_cookie_is_refused_unread_and_the_cap_is_exact() -> TestResult {
    let keys = keys_a()?;
    let huge = format!("v1.cur.{}", "A".repeat(ONE_MEGABYTE));
    assert_eq!(verify_at(&keys, &huge, NOW, LIFETIME), Err(SessionError::TooLong));
    let at_cap = format!("v1.cur.{}", "A".repeat(MAX_COOKIE_BYTES - "v1.cur.".len()));
    assert_eq!(verify_at(&keys, &at_cap, NOW, LIFETIME), Err(SessionError::BadSignature));
    assert_eq!(verify_at(&keys, &format!("{at_cap}A"), NOW, LIFETIME), Err(SessionError::TooLong));
    assert_eq!(split_cookie(&huge).err(), Some(SessionError::TooLong));
    Ok(())
}


#[test]
fn a_rotation_keeps_old_sessions_and_never_mints_under_previous() -> TestResult {
    let old = keys_a()?;
    let text = cookie(&old)?;
    let rotated = session_keys(key("next", &KEY_B), Some(key("cur", &KEY_A)))?;
    let claims = verify_at(&rotated, &text, NOW, LIFETIME)?;
    assert_eq!(claims.key_id, "cur");
    let fresh = cookie(&rotated)?;
    assert!(fresh.starts_with("v1.next."));
    assert_eq!(verify_at(&rotated, &fresh, NOW, LIFETIME)?.key_id, "next");
    let only_next = session_keys(key("next", &KEY_B), None)?;
    assert_eq!(verify_at(&only_next, &text, NOW, LIFETIME), Err(SessionError::UnknownKey));
    assert!(verify_at(&only_next, &fresh, NOW, LIFETIME).is_ok());
    Ok(())
}


#[test]
fn mint_refuses_bad_input_and_the_largest_cookie_fits() -> TestResult {
    let keys = keys_a()?;
    assert_eq!(mint_at(&keys, NOW, "u", &groups(TOO_MANY), HOST), Err(SessionError::TooManyGroups));
    let bad = vec!["-lead".to_owned()];
    assert_eq!(mint_at(&keys, NOW, "u", &bad, HOST), Err(SessionError::BadGroup));
    assert_eq!(mint_at(&keys, NOW, "", &[], HOST), Err(SessionError::BadSubject));
    assert_eq!(mint_at(&keys, NOW, "has space", &[], HOST), Err(SessionError::BadSubject));
    assert_eq!(mint_at(&keys, NOW, "caf\u{e9}", &[], HOST), Err(SessionError::BadSubject));
    assert_eq!(mint_at(&keys, NOW, &"a".repeat(OVER_SUBJECT), &[], HOST), Err(SessionError::BadSubject));
    assert_eq!(mint_at(&keys, NOW, "u", &[], "bad host"), Err(SessionError::BadHost));
    let full: Vec<String> = (0..GROUP_COUNT).map(|index| format!("{index:02}{}", "g".repeat(GROUP_FILL))).collect();
    let text = mint_at(&keys, NOW, &"a".repeat(SUBJECT_MAX), &full, LONG_HOST)?;
    assert!(text.len() <= MAX_COOKIE_BYTES, "{}", text.len());
    let claims = verify_cookie(&keys, &settings(LIFETIME), LONG_HOST, &text, &|| NOW)?;
    assert_eq!(claims.groups, full);
    Ok(())
}


#[test]
fn crypto_and_random_failures_are_fixed_words() -> TestResult {
    let keys = keys_a()?;
    let request = MintRequest {
        subject: "u",
        groups: &[],
        host: HOST,
        sign_in_end: None,
    };
    assert_eq!(
        mint_cookie(&keys, &settings(LIFETIME), &request, &|| NOW, failing_random),
        Err(SessionError::Random)
    );
    let short = SessionKeys {
        current: key("cur", &[1; SHORT_KEY]),
        previous: None,
    };
    assert_eq!(
        mint_cookie(&short, &settings(LIFETIME), &request, &|| NOW, os_random),
        Err(SessionError::Crypto)
    );
    assert_eq!(
        verify_at(&short, &format!("v1.cur.{}", "A".repeat(BODY_FILL)), NOW, LIFETIME),
        Err(SessionError::Crypto)
    );
    assert_eq!(SessionError::from(AuthError::Encrypt), SessionError::Crypto);
    assert_eq!(SessionError::from(chacha20poly1305::aead::Error), SessionError::Crypto);
    assert_eq!(
        SessionError::from(serde_json::from_str::<u8>("x").err().ok_or("parsed")?),
        SessionError::BadClaims
    );
    Ok(())
}


#[test]
fn a_sealed_payload_is_parsed_strictly_after_decryption() -> TestResult {
    let keys = keys_a()?;
    let sealed = |text: &str| seal_raw(&keys.current, HOST, text.as_bytes());
    let good = r#"{"sub":"u","groups":[],"iat":1800000000,"exp":1800000100,"host":"wiki.example.org"}"#;
    assert!(verify_at(&keys, &sealed(good)?, NOW, LIFETIME).is_ok());
    let extra = good.replace('}', r#","extra":1}"#);
    assert_eq!(verify_at(&keys, &sealed(&extra)?, NOW, LIFETIME), Err(SessionError::BadClaims));
    assert_eq!(verify_at(&keys, &sealed("not json")?, NOW, LIFETIME), Err(SessionError::BadClaims));
    let duplicated = good.replace(r#""sub":"u","#, r#""sub":"u","sub":"v","#);
    assert_eq!(verify_at(&keys, &sealed(&duplicated)?, NOW, LIFETIME), Err(SessionError::BadClaims));
    let signed = |item: &Payload| seal_payload(&keys.current, item, os_random);
    assert_eq!(
        verify_at(&keys, &signed(&payload("bad subject", &[], HOST))?, NOW, LIFETIME),
        Err(SessionError::BadSubject)
    );
    assert_eq!(
        verify_at(&keys, &signed(&payload("u", &groups(TOO_MANY), HOST))?, NOW, LIFETIME),
        Err(SessionError::TooManyGroups)
    );
    let elsewhere = payload("u", &[], "other.example.org");
    assert_eq!(check_payload(&elsewhere, HOST), Err(SessionError::BadHost));
    assert_eq!(open_payload(&keys.current, HOST, "AA").err(), Some(SessionError::BadSignature));
    Ok(())
}


#[test]
fn grammars_and_settings_have_exact_edges() -> TestResult {
    assert!(valid_key_id("a-9") && valid_key_id(&"a".repeat(KEY_ID_MAX)));
    assert!(!valid_key_id("") && !valid_key_id(&"a".repeat(KEY_ID_MAX + 1)) && !valid_key_id("A") && !valid_key_id("a_b") && !valid_key_id("a.b"));
    assert!(valid_subject(&"a".repeat(SUBJECT_MAX)) && valid_subject("!~"));
    assert!(!valid_subject("a b") && !valid_subject("\u{7f}"));
    assert_eq!(check_groups(&groups(GROUP_COUNT)), Ok(()));
    assert_eq!(session_settings(0), Err(SessionError::BadSettings));
    assert_eq!(session_settings(1)?.session_seconds, 1);
    assert_eq!(session_settings(MAX_SECONDS)?.session_seconds, MAX_SECONDS);
    assert_eq!(session_settings(MAX_SECONDS + 1), Err(SessionError::BadSettings));
    assert_eq!(SessionSettings::default().session_seconds, DEFAULT_SESSION_SECONDS);
    Ok(())
}


#[test]
fn keys_refuse_bad_labels_lengths_and_reuse() -> TestResult {
    assert_eq!(session_keys(key("Bad", &KEY_A), None).err(), Some(SessionError::BadKeyId));
    assert_eq!(session_keys(key("cur", &[1; ODD_SHORT_KEY]), None).err(), Some(SessionError::InvalidKey));
    assert_eq!(
        session_keys(key("cur", &KEY_A), Some(key("", &KEY_B))).err(),
        Some(SessionError::BadKeyId)
    );
    assert_eq!(
        session_keys(key("cur", &KEY_A), Some(key("old", &[1; LONG_KEY]))).err(),
        Some(SessionError::InvalidKey)
    );
    assert_eq!(
        session_keys(key("cur", &KEY_A), Some(key("cur", &KEY_B))).err(),
        Some(SessionError::DuplicateKeyId)
    );
    assert_eq!(
        session_keys(key("cur", &KEY_A), Some(key("old", &KEY_A))).err(),
        Some(SessionError::DuplicateKey)
    );
    assert_eq!(check_key(&key("cur", &KEY_A)), Ok(()));
    assert!(session_keys(key("cur", &KEY_A), Some(key("old", &KEY_B))).is_ok());
    Ok(())
}


#[test]
fn the_cookie_header_yields_exactly_one_value() -> TestResult {
    let name = COOKIE_NAME;
    assert_eq!(cookie_from_header(&format!("a=b; {name}=v1.k.x ;c=d"))?, "v1.k.x");
    assert_eq!(cookie_from_header(&format!("{name}=only"))?, "only");
    assert_eq!(cookie_from_header(&format!("{name}=a; {name}=b")), Err(SessionError::DuplicateCookie));
    assert_eq!(
        cookie_from_header("a=b; x__Host-ostyr-sso=v; __host-ostyr-sso=v"),
        Err(SessionError::MissingCookie)
    );
    assert_eq!(cookie_from_header(""), Err(SessionError::MissingCookie));
    assert_eq!(cookie_from_header(&format!("{name}=; z=1"))?, "");
    assert_eq!(
        cookie_from_header(&format!("{name}={}", "a".repeat(MAX_HEADER_BYTES))),
        Err(SessionError::TooLong)
    );
    Ok(())
}


#[test]
fn the_set_cookie_is_host_only_and_secure() -> TestResult {
    let text = set_cookie_text(&Minted {
        value: "v1.k.x".to_owned(),
        ends_at: NOW,
        max_age: LIFETIME,
    });
    assert_eq!(text, "__Host-ostyr-sso=v1.k.x; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=100");
    assert!(!text.contains("Domain"));
    assert!(clear_cookie_text().ends_with("Max-Age=0"));
    assert!(clear_cookie_text().starts_with("__Host-ostyr-sso=;"));
    Ok(())
}


#[test]
fn no_error_or_key_text_shows_a_marker() -> TestResult {
    let keys = session_keys(key("cur", MARKER.as_bytes()), None)?;
    assert!(!format!("{keys:?}").contains("zq7marker"));
    let hostile = format!("v1.cur.zq7marker{MARKER}");
    let error = verify_at(&keys, &hostile, NOW, LIFETIME).err().ok_or("accepted")?;
    let shown = format!("{error} {error:?}");
    assert!(!shown.contains("zq7marker"), "{shown}");
    assert!(error.source().is_none());
    let long = verify_at(&keys, &format!("{hostile}{}", "A".repeat(MAX_COOKIE_BYTES)), NOW, LIFETIME)
        .err()
        .ok_or("accepted")?;
    assert_eq!(session_word(&long), "too_long");
    let unknown = verify_at(&keys, "v1.zq7marker.AAAA", NOW, LIFETIME).err().ok_or("accepted")?;
    assert_eq!(format!("{unknown} {unknown:?}"), "unknown_key UnknownKey");
    Ok(())
}


#[test]
fn every_refusal_has_its_own_fixed_word() -> TestResult {
    let all = [
        SessionError::Expired,
        SessionError::NotYetValid,
        SessionError::BadSignature,
        SessionError::BadFormat,
        SessionError::BadClaims,
        SessionError::BadHost,
        SessionError::TooLong,
        SessionError::UnknownKey,
        SessionError::TooManyGroups,
        SessionError::BadGroup,
        SessionError::BadSubject,
        SessionError::BadKeyId,
        SessionError::DuplicateKeyId,
        SessionError::DuplicateKey,
        SessionError::InvalidKey,
        SessionError::BadSettings,
        SessionError::MissingCookie,
        SessionError::DuplicateCookie,
        SessionError::Random,
        SessionError::Crypto,
    ];
    let words: std::collections::BTreeSet<&str> = all.iter().map(session_word).collect();
    assert_eq!(words.len(), all.len());
    assert_eq!(SessionError::from(AuthError::Random(getrandom::Error::UNSUPPORTED)), SessionError::Random);
    Ok(())
}


#[test]
fn the_key_label_is_bound_in_the_aad() -> TestResult {
    let keys = SessionKeys {
        current: key("cur", &KEY_A),
        previous: Some(key("old", &KEY_A)),
    };
    let minted = cookie(&keys)?;
    assert!(verify_at(&keys, &minted, NOW, LIFETIME).is_ok());
    let relabelled = minted.replacen("v1.cur.", "v1.old.", 1);
    assert_ne!(relabelled, minted);
    assert_eq!(verify_at(&keys, &relabelled, NOW, LIFETIME), Err(SessionError::BadSignature));
    Ok(())
}
