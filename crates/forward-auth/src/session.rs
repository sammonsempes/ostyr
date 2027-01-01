//! Minting and verifying the host-only session cookie: `v1.<key_id>.<base64url(nonce||ciphertext)>`.

use crate::key::valid_key_id;
use crate::limits::{FIRST_GRAPHIC, LAST_GRAPHIC, MAX_CLOCK_SKEW_SECONDS, MAX_COOKIE_BYTES, MAX_HEADER_BYTES, MAX_SESSION_GROUPS, MAX_SUBJECT_BYTES};
use crate::rights::valid_group;
use crate::session_error::SessionError;
use crate::types::{Claims, CookieParts, MintRequest, Minted, Payload, SessionKey, SessionKeys, SessionSettings, WallFn};
use chacha20poly1305::aead::{Aead, Payload as AeadPayload};
use chacha20poly1305::Nonce;
use core_auth::random::random_array;
use core_auth::secretbox::{cipher_for, NONCE_BYTES};
use core_auth::types::RandomFn;
use data_encoding::BASE64URL_NOPAD;
use waf::validate::check_host;


pub const COOKIE_NAME: &str = "__Host-ostyr-sso";


pub const COOKIE_PARTS: usize = 3;


pub const VERSION: &str = "v1";


pub const AAD_PREFIX: &str = "ostyr-forward-auth-session-v1";


pub fn valid_subject(subject: &str) -> bool {
    !subject.is_empty() && subject.len() <= MAX_SUBJECT_BYTES && subject.bytes().all(|byte| (FIRST_GRAPHIC..=LAST_GRAPHIC).contains(&byte))
}


/// At most 32 groups, each in the rights grammar: never truncated.
pub fn check_groups(groups: &[String]) -> Result<(), SessionError> {
    if groups.len() > MAX_SESSION_GROUPS {
        Err(SessionError::TooManyGroups)
    } else if groups.iter().all(|group| valid_group(group)) {
        Ok(())
    } else {
        Err(SessionError::BadGroup)
    }
}


pub fn normal_host(host: &str) -> Result<String, SessionError> {
    check_host(host).map_err(|_| SessionError::BadHost)
}


pub fn aad_for(key_id: &str, host: &str) -> String {
    format!("{AAD_PREFIX}|{key_id}|{host}")
}


/// Seals one payload under a key, the host and the label in the AAD.
pub fn seal_payload(key: &SessionKey, payload: &Payload, random: RandomFn) -> Result<String, SessionError> {
    let cipher = cipher_for(&key.key)?;
    let nonce_bytes = random_array::<NONCE_BYTES>(random)?;
    let plaintext = serde_json::to_vec(payload)?;
    let aad = aad_for(&key.id, &payload.host);
    let ciphertext = cipher.encrypt(
        &Nonce::from(nonce_bytes),
        AeadPayload {
            msg: &plaintext,
            aad: aad.as_bytes(),
        },
    )?;
    let body = BASE64URL_NOPAD.encode(&[nonce_bytes.as_slice(), ciphertext.as_slice()].concat());
    Ok(format!("{VERSION}.{}.{body}", key.id))
}


/// A new cookie always uses `current`; it ends at the earlier of the sign-in's end and now plus the setting, from the injected clock.
pub fn mint_cookie(
    keys: &SessionKeys,
    settings: &SessionSettings,
    request: &MintRequest<'_>,
    clock: &WallFn,
    random: RandomFn,
) -> Result<Minted, SessionError> {
    let host = normal_host(request.host)?;
    check_groups(request.groups)?;
    if !valid_subject(request.subject) {
        Err(SessionError::BadSubject)?;
    }
    let issued_at = clock();
    let longest = issued_at.saturating_add(settings.session_seconds);
    let ends_at = request.sign_in_end.map_or(longest, |end| end.min(longest));
    let payload = Payload {
        sub: request.subject.to_owned(),
        groups: request.groups.to_vec(),
        iat: issued_at,
        exp: ends_at,
        host,
    };
    Ok(Minted {
        value: seal_payload(&keys.current, &payload, random)?,
        ends_at,
        max_age: ends_at.saturating_sub(issued_at),
    })
}


/// The length is checked before anything is decoded.
pub fn split_cookie(text: &str) -> Result<CookieParts<'_>, SessionError> {
    if text.len() > MAX_COOKIE_BYTES {
        Err(SessionError::TooLong)
    } else {
        let mut parts = text.splitn(COOKIE_PARTS, '.');
        match (parts.next(), parts.next(), parts.next()) {
            (Some(VERSION), Some(key_id), Some(body)) if valid_key_id(key_id) => Ok(CookieParts { key_id, body }),
            _ => Err(SessionError::BadFormat),
        }
    }
}


pub fn find_key<'a>(keys: &'a SessionKeys, key_id: &str) -> Result<&'a SessionKey, SessionError> {
    std::iter::once(&keys.current)
        .chain(keys.previous.as_ref())
        .find(|key| key.id == key_id)
        .ok_or(SessionError::UnknownKey)
}


/// Decodes, decrypts under the host's AAD, then parses strictly: any failure before the parse is `bad_signature`.
pub fn open_payload(key: &SessionKey, host: &str, body: &str) -> Result<Payload, SessionError> {
    let raw = BASE64URL_NOPAD.decode(body.as_bytes()).map_err(|_| SessionError::BadSignature)?;
    let (nonce_bytes, ciphertext) = raw.split_at_checked(NONCE_BYTES).ok_or(SessionError::BadSignature)?;
    let aad = aad_for(&key.id, host);
    let plaintext = cipher_for(&key.key)?
        .decrypt(
            Nonce::from_slice(nonce_bytes),
            AeadPayload {
                msg: ciphertext,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| SessionError::BadSignature)?;
    Ok(serde_json::from_slice(&plaintext)?)
}


pub fn check_payload(payload: &Payload, host: &str) -> Result<(), SessionError> {
    if payload.host != host {
        Err(SessionError::BadHost)
    } else if !valid_subject(&payload.sub) {
        Err(SessionError::BadSubject)
    } else {
        check_groups(&payload.groups)
    }
}


/// The second a session ends under the current setting: its own end, or its making plus `session_seconds` if that is earlier.
pub fn session_end(payload: &Payload, settings: &SessionSettings) -> u64 {
    payload.exp.min(payload.iat.saturating_add(settings.session_seconds))
}


/// Valid while `iat <= now + skew`, `now < exp` and `now < iat + session_seconds` (the current setting).
pub fn check_times(payload: &Payload, settings: &SessionSettings, now: u64) -> Result<(), SessionError> {
    if payload.iat > now.saturating_add(MAX_CLOCK_SKEW_SECONDS) {
        Err(SessionError::NotYetValid)
    } else if now >= session_end(payload, settings) {
        Err(SessionError::Expired)
    } else {
        Ok(())
    }
}


pub fn verify_cookie(keys: &SessionKeys, settings: &SessionSettings, host: &str, text: &str, clock: &WallFn) -> Result<Claims, SessionError> {
    let parts = split_cookie(text)?;
    let host_name = normal_host(host)?;
    let key = find_key(keys, parts.key_id)?;
    let payload = open_payload(key, &host_name, parts.body)?;
    check_payload(&payload, &host_name)?;
    check_times(&payload, settings, clock())?;
    Ok(Claims {
        expires_at: session_end(&payload, settings),
        subject: payload.sub,
        groups: payload.groups,
        issued_at: payload.iat,
        key_id: key.id.clone(),
    })
}


/// The one `__Host-ostyr-sso` value over every `Cookie` field of a request (HTTP/2 splits them); a name with a space before `=` counts too, two are refused.
pub fn cookie_from_fields<'a>(fields: &[&'a str]) -> Result<&'a str, SessionError> {
    if fields.iter().map(|field| field.len()).sum::<usize>() > MAX_HEADER_BYTES {
        Err(SessionError::TooLong)
    } else {
        let mut found = fields
            .iter()
            .flat_map(|field| field.split(';'))
            .filter_map(|pair| pair.trim().split_once('='))
            .filter(|(name, _)| name.trim_end() == COOKIE_NAME)
            .map(|(_, value)| value);
        match (found.next(), found.next()) {
            (Some(value), None) => Ok(value),
            (Some(_), Some(_)) => Err(SessionError::DuplicateCookie),
            (None, _) => Err(SessionError::MissingCookie),
        }
    }
}


/// `cookie_from_fields` over one `Cookie` header.
pub fn cookie_from_header(header: &str) -> Result<&str, SessionError> {
    cookie_from_fields(&[header])
}


/// No `Domain`, `Path=/`, `Secure`, `HttpOnly`, `SameSite=Lax`; `Max-Age` is what is left of the session.
pub fn set_cookie_text(minted: &Minted) -> String {
    format!(
        "{COOKIE_NAME}={}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age={}",
        minted.value, minted.max_age
    )
}


pub fn clear_cookie_text() -> String {
    format!("{COOKIE_NAME}=; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0")
}
