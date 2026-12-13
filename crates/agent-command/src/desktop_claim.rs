use crate::action::valid_desktop_session_id;
use crate::error::{ClaimError, ReplyError, SealError};
use crate::model::{Action, TrustedKeys, CLOCK_SKEW_SECONDS, DESKTOP_SESSION_ID_HEX, EXCLUSIVE_ACTIONS};
use crate::types::{ClaimSecret, FillFn, SignerFn};
use crate::verify::{check_class, check_detached, check_key, check_scope};
use core_audit::tenant::is_customer_tenant;
use hpke::aead::ChaCha20Poly1305;
use hpke::kdf::HkdfSha256;
use hpke::kem::X25519HkdfSha256;
use hpke::rand_core::SeedableRng;
use hpke::{single_shot_open, single_shot_seal_with_rng, Deserializable, Kem, OpModeR, OpModeS, Serializable};
use rand_chacha::ChaCha20Rng;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;


pub const CLAIM_TAG: &[u8] = b"ostyr-desktop-claim-v1";


pub const REPLY_TAG: &[u8] = b"ostyr-desktop-reply-v1";


pub const GRANT_LABEL: &[u8] = b"ostyr-desktop-grant-v1";


pub const TAG_BYTES: usize = CLAIM_TAG.len();


pub const LENGTH_PREFIX_BYTES: usize = 2;


pub const CLAIM_KEY_BYTES: usize = 32;


pub const MAX_CLAIM_IDENTITY_BYTES: usize = 64;


pub const CONSENT_BYTES: usize = 1;


pub const ISSUED_AT_BYTES: usize = 8;


pub const MAX_CLAIM_CERT_BYTES: usize = 4_096;


pub const MAX_CLAIM_SIGNATURE_BYTES: usize = 72;


pub const CONSENT_GRANTED: u8 = 1;


pub const CONSENT_NOT_REQUIRED: u8 = 2;


pub const MAX_GRANT_TOKEN_BYTES: usize = 512;


pub const GRANT_PASSWORD_BYTES: usize = 32;


pub const ENCAPPED_KEY_BYTES: usize = 32;


pub const AEAD_TAG_BYTES: usize = 16;


pub const SEED_BYTES: usize = 32;


pub const BITS_PER_BYTE: u32 = 8;


pub const DIGEST_BYTES: usize = 32;


pub const REPLY_SIGNATURE_BYTES: usize = 64;


pub const MAX_REPLY_KEY_ID_BYTES: usize = 128;


pub const fn field_bytes(content: usize) -> usize {
    LENGTH_PREFIX_BYTES + content
}


pub const MAX_CLAIM_SIGNED_BYTES: usize = TAG_BYTES
    + field_bytes(CLAIM_KEY_BYTES)
    + field_bytes(MAX_CLAIM_IDENTITY_BYTES)
    + field_bytes(MAX_CLAIM_IDENTITY_BYTES)
    + field_bytes(DESKTOP_SESSION_ID_HEX)
    + field_bytes(CONSENT_BYTES)
    + field_bytes(ISSUED_AT_BYTES)
    + field_bytes(MAX_CLAIM_CERT_BYTES);


pub const MAX_DESKTOP_CLAIM_BYTES: usize = MAX_CLAIM_SIGNED_BYTES + field_bytes(MAX_CLAIM_SIGNATURE_BYTES);


pub const MIN_SEALED_BYTES: usize = ENCAPPED_KEY_BYTES + AEAD_TAG_BYTES + field_bytes(1) + field_bytes(GRANT_PASSWORD_BYTES);


pub const MAX_SEALED_BYTES: usize = ENCAPPED_KEY_BYTES + AEAD_TAG_BYTES + field_bytes(MAX_GRANT_TOKEN_BYTES) + field_bytes(GRANT_PASSWORD_BYTES);


pub const MAX_DESKTOP_REPLY_BYTES: usize = TAG_BYTES
    + field_bytes(MAX_REPLY_KEY_ID_BYTES)
    + DIGEST_BYTES
    + field_bytes(DESKTOP_SESSION_ID_HEX)
    + ISSUED_AT_BYTES
    + field_bytes(MAX_SEALED_BYTES)
    + REPLY_SIGNATURE_BYTES;


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Consent {
    Granted,
    NotRequired,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimFields {
    pub claim_key: Vec<u8>,
    pub tenant: String,
    pub agent: String,
    pub session_id: String,
    pub consent: Consent,
    pub issued_at: u64,
    pub certificate: Vec<u8>,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedClaim {
    pub fields: ClaimFields,
    pub signed: Vec<u8>,
    pub signature: Vec<u8>,
}


#[doc = "The secrets of one grant, wiped on drop; no `Debug`, `Display` or `Clone`.\n\n```compile_fail\nfn show(grant: &agent_command::desktop_claim::Grant) -> String {\n    format!(\"{grant:?}\")\n}\n```\n\n```compile_fail\nfn copy(grant: &agent_command::desktop_claim::Grant) -> agent_command::desktop_claim::Grant {\n    grant.clone()\n}\n```\n"]
pub struct Grant {
    pub device_token: Zeroizing<String>,
    pub password: Zeroizing<String>,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplyFields {
    pub key_id: String,
    pub claim_digest: Vec<u8>,
    pub session_id: String,
    pub issued_at: u64,
    pub sealed: Vec<u8>,
}


/// What the agent knows before it trusts a reply: its accepted order and its own claim.
#[derive(Debug, Clone, Copy)]
pub struct ReplyExpectation<'claim> {
    pub key_id: &'claim str,
    pub session_id: &'claim str,
    pub claim: &'claim ParsedClaim,
}


/// The borrowed, length-checked fields of one received claim.
#[derive(Debug, Clone, Copy)]
pub struct ClaimSlices<'input> {
    pub key: &'input [u8],
    pub tenant: &'input [u8],
    pub agent: &'input [u8],
    pub session: &'input [u8],
    pub consent: &'input [u8],
    pub issued_at: &'input [u8],
    pub certificate: &'input [u8],
    pub signed: &'input [u8],
    pub signature: &'input [u8],
}


/// 1 to 64 bytes of `[A-Za-z0-9_-]`, the first alphanumeric.
pub fn valid_claim_agent(agent: &str) -> bool {
    let mut characters = agent.chars();
    agent.len() <= MAX_CLAIM_IDENTITY_BYTES
        && characters.next().is_some_and(|first| first.is_ascii_alphanumeric())
        && characters.all(|next| next.is_ascii_alphanumeric() || matches!(next, '_' | '-'))
}


/// A customer tenant of the core-audit grammar, without `.` (the gateway refuses it in a subject token).
pub fn valid_claim_tenant(tenant: &str) -> bool {
    is_customer_tenant(tenant) && !tenant.contains('.')
}


/// A base64url token without padding, 1 to `MAX_GRANT_TOKEN_BYTES` bytes.
pub fn valid_grant_token(token: &str) -> bool {
    (1..=MAX_GRANT_TOKEN_BYTES).contains(&token.len()) && token.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}


/// Exactly `GRANT_PASSWORD_BYTES` lowercase hexadecimal characters.
pub fn valid_grant_password(password: &str) -> bool {
    password.len() == GRANT_PASSWORD_BYTES && password.bytes().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}


/// Writes `u16` big-endian length then the bytes; the length is checked against its bounds first.
pub fn push_field(output: &mut Vec<u8>, bytes: &[u8], min: usize, max: usize) -> Result<(), ClaimError> {
    if (min..=max).contains(&bytes.len()) {
        output.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
        output.extend_from_slice(bytes);
        Ok(())
    } else {
        Err(ClaimError::FieldLength)
    }
}


/// Takes `count` bytes off the front of the cursor.
pub fn take_bytes<'input>(cursor: &mut &'input [u8], count: usize) -> Result<&'input [u8], ClaimError> {
    let (taken, rest) = cursor.split_at_checked(count).ok_or(ClaimError::FieldLength)?;
    *cursor = rest;
    Ok(taken)
}


/// Reads one length-prefixed field whose length is checked against its bounds and the bytes left before it is sliced.
pub fn take_field<'input>(cursor: &mut &'input [u8], min: usize, max: usize) -> Result<&'input [u8], ClaimError> {
    let prefix = take_bytes(cursor, LENGTH_PREFIX_BYTES)?;
    let length = prefix.iter().fold(0, |value, byte| (value << BITS_PER_BYTE) | usize::from(*byte));
    if (min..=max).contains(&length) {
        take_bytes(cursor, length)
    } else {
        Err(ClaimError::FieldLength)
    }
}


pub fn consent_byte(consent: Consent) -> u8 {
    match consent {
        Consent::Granted => CONSENT_GRANTED,
        Consent::NotRequired => CONSENT_NOT_REQUIRED,
    }
}


pub fn consent_of(bytes: &[u8]) -> Result<Consent, ClaimError> {
    match bytes {
        [CONSENT_GRANTED] => Ok(Consent::Granted),
        [CONSENT_NOT_REQUIRED] => Ok(Consent::NotRequired),
        _ => Err(ClaimError::Consent),
    }
}


/// Reads at most eight big-endian bytes; the caller has checked the length.
pub fn be_u64(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0, |value, byte| (value << BITS_PER_BYTE) | u64::from(*byte))
}


/// Writes a fixed-size field without a length prefix.
pub fn push_fixed(output: &mut Vec<u8>, bytes: &[u8], length: usize) -> Result<(), ClaimError> {
    if bytes.len() == length {
        output.extend_from_slice(bytes);
        Ok(())
    } else {
        Err(ClaimError::FieldLength)
    }
}


/// Checks the identity grammars of a claim.
pub fn check_identities(tenant: &str, agent: &str, session_id: &str) -> Result<(), ClaimError> {
    if !valid_claim_tenant(tenant) {
        Err(ClaimError::Tenant)
    } else if !valid_claim_agent(agent) {
        Err(ClaimError::Agent)
    } else if !valid_desktop_session_id(session_id) {
        Err(ClaimError::SessionId)
    } else {
        Ok(())
    }
}


/// The signed bytes of a claim: the tag, then every field length-prefixed in a fixed order.
pub fn claim_bytes(fields: &ClaimFields) -> Result<Vec<u8>, ClaimError> {
    check_identities(&fields.tenant, &fields.agent, &fields.session_id)?;
    let mut output = Vec::with_capacity(MAX_CLAIM_SIGNED_BYTES);
    output.extend_from_slice(CLAIM_TAG);
    push_field(&mut output, &fields.claim_key, CLAIM_KEY_BYTES, CLAIM_KEY_BYTES)?;
    push_field(&mut output, fields.tenant.as_bytes(), 1, MAX_CLAIM_IDENTITY_BYTES)?;
    push_field(&mut output, fields.agent.as_bytes(), 1, MAX_CLAIM_IDENTITY_BYTES)?;
    push_field(&mut output, fields.session_id.as_bytes(), DESKTOP_SESSION_ID_HEX, DESKTOP_SESSION_ID_HEX)?;
    push_field(&mut output, &[consent_byte(fields.consent)], CONSENT_BYTES, CONSENT_BYTES)?;
    push_field(&mut output, &fields.issued_at.to_be_bytes(), ISSUED_AT_BYTES, ISSUED_AT_BYTES)?;
    push_field(&mut output, &fields.certificate, 1, MAX_CLAIM_CERT_BYTES)?;
    Ok(output)
}


/// The frame on the wire: the claim bytes, then the signature length-prefixed.
pub fn encode_claim(fields: &ClaimFields, signature: &[u8]) -> Result<Vec<u8>, ClaimError> {
    let mut output = claim_bytes(fields)?;
    push_field(&mut output, signature, 1, MAX_CLAIM_SIGNATURE_BYTES)?;
    Ok(output)
}


pub fn text_of(bytes: &[u8]) -> Result<String, ClaimError> {
    std::str::from_utf8(bytes).map(str::to_owned).map_err(|_| ClaimError::Text)
}


/// The size, every length and the bytes left are checked before anything is copied; the signed slice is the received one.
pub fn parse_claim(input: &[u8]) -> Result<ParsedClaim, ClaimError> {
    if input.len() > MAX_DESKTOP_CLAIM_BYTES {
        Err(ClaimError::TooLarge)
    } else {
        let mut cursor = input.strip_prefix(CLAIM_TAG).ok_or(ClaimError::Tag)?;
        let key = take_field(&mut cursor, CLAIM_KEY_BYTES, CLAIM_KEY_BYTES)?;
        let tenant = take_field(&mut cursor, 1, MAX_CLAIM_IDENTITY_BYTES)?;
        let agent = take_field(&mut cursor, 1, MAX_CLAIM_IDENTITY_BYTES)?;
        let session = take_field(&mut cursor, DESKTOP_SESSION_ID_HEX, DESKTOP_SESSION_ID_HEX)?;
        let consent = take_field(&mut cursor, CONSENT_BYTES, CONSENT_BYTES)?;
        let issued_at = take_field(&mut cursor, ISSUED_AT_BYTES, ISSUED_AT_BYTES)?;
        let certificate = take_field(&mut cursor, 1, MAX_CLAIM_CERT_BYTES)?;
        let (signed, _) = input.split_at(input.len() - cursor.len());
        let signature = take_field(&mut cursor, 1, MAX_CLAIM_SIGNATURE_BYTES)?;
        if cursor.is_empty() {
            parsed_claim(&ClaimSlices {
                key,
                tenant,
                agent,
                session,
                consent,
                issued_at,
                certificate,
                signed,
                signature,
            })
        } else {
            Err(ClaimError::TrailingBytes)
        }
    }
}


/// Converts the checked slices of one claim.
pub fn parsed_claim(slices: &ClaimSlices) -> Result<ParsedClaim, ClaimError> {
    let tenant = text_of(slices.tenant)?;
    let agent = text_of(slices.agent)?;
    let session_id = text_of(slices.session)?;
    check_identities(&tenant, &agent, &session_id)?;
    let consent = consent_of(slices.consent)?;
    Ok(ParsedClaim {
        fields: ClaimFields {
            claim_key: slices.key.to_vec(),
            tenant,
            agent,
            session_id,
            consent,
            issued_at: be_u64(slices.issued_at),
            certificate: slices.certificate.to_vec(),
        },
        signed: slices.signed.to_vec(),
        signature: slices.signature.to_vec(),
    })
}


/// The agent's one-shot claim keypair, derived from 32 injected bytes that are wiped at once.
pub fn new_claim_keypair(fill: FillFn) -> Result<(ClaimSecret, Vec<u8>), SealError> {
    let mut input = Zeroizing::new([u8::MIN; SEED_BYTES]);
    fill(input.as_mut_slice()).map_err(|_| SealError::Random)?;
    let (secret, public) = X25519HkdfSha256::derive_keypair(input.as_slice());
    Ok((secret, public.to_bytes().to_vec()))
}


/// `info` is the label then tenant, agent and session id length-prefixed; `aad` is the SHA-256 of the signed claim bytes.
pub fn grant_context(claim: &ParsedClaim) -> Result<(Vec<u8>, [u8; DIGEST_BYTES]), ClaimError> {
    let mut info = Vec::with_capacity(GRANT_LABEL.len() + MAX_CLAIM_IDENTITY_BYTES);
    info.extend_from_slice(GRANT_LABEL);
    push_field(&mut info, claim.fields.tenant.as_bytes(), 1, MAX_CLAIM_IDENTITY_BYTES)?;
    push_field(&mut info, claim.fields.agent.as_bytes(), 1, MAX_CLAIM_IDENTITY_BYTES)?;
    push_field(
        &mut info,
        claim.fields.session_id.as_bytes(),
        DESKTOP_SESSION_ID_HEX,
        DESKTOP_SESSION_ID_HEX,
    )?;
    Ok((info, Sha256::digest(&claim.signed).into()))
}


/// Seals the grant to the claim key; the encapsulated key rides in front of the ciphertext.
pub fn seal_grant(claim: &ParsedClaim, grant: &Grant, random: FillFn) -> Result<Vec<u8>, SealError> {
    if !(valid_grant_token(&grant.device_token) && valid_grant_password(&grant.password)) {
        Err(SealError::Grant)
    } else {
        let (info, aad) = grant_context(claim)?;
        let mut plaintext = Zeroizing::new(Vec::with_capacity(MAX_SEALED_BYTES));
        push_field(&mut plaintext, grant.device_token.as_bytes(), 1, MAX_GRANT_TOKEN_BYTES)?;
        push_field(&mut plaintext, grant.password.as_bytes(), GRANT_PASSWORD_BYTES, GRANT_PASSWORD_BYTES)?;
        let mut seed = Zeroizing::new([u8::MIN; SEED_BYTES]);
        random(seed.as_mut_slice()).map_err(|_| SealError::Random)?;
        let mut rng = ChaCha20Rng::from_seed(*seed);
        let recipient = <X25519HkdfSha256 as Kem>::PublicKey::from_bytes(&claim.fields.claim_key).map_err(|_| SealError::Seal)?;
        let (encapped, ciphertext) = single_shot_seal_with_rng::<ChaCha20Poly1305, HkdfSha256, X25519HkdfSha256>(
            &OpModeS::Base,
            &recipient,
            &info,
            &plaintext,
            &aad,
            &mut rng,
        )
        .map_err(|_| SealError::Seal)?;
        let mut sealed = encapped.to_bytes().to_vec();
        sealed.extend_from_slice(&ciphertext);
        Ok(sealed)
    }
}


/// Opens a reply with the agent's own copy of the claim: any difference in key, tenant, agent, session or claim bytes fails as `Open`.
pub fn open_grant(claim_secret: &ClaimSecret, claim: &ParsedClaim, sealed: &[u8]) -> Result<Grant, SealError> {
    if (MIN_SEALED_BYTES..=MAX_SEALED_BYTES).contains(&sealed.len()) {
        let (info, aad) = grant_context(claim).map_err(|_| SealError::Open)?;
        let (encapped_bytes, ciphertext) = sealed.split_at(ENCAPPED_KEY_BYTES);
        let encapped = <X25519HkdfSha256 as Kem>::EncappedKey::from_bytes(encapped_bytes).map_err(|_| SealError::Open)?;
        let plaintext = Zeroizing::new(
            single_shot_open::<ChaCha20Poly1305, HkdfSha256, X25519HkdfSha256>(&OpModeR::Base, claim_secret, &encapped, &info, ciphertext, &aad)
                .map_err(|_| SealError::Open)?,
        );
        grant_of(&plaintext).map_err(|_| SealError::Open)
    } else {
        Err(SealError::Open)
    }
}


/// Parses the plaintext of a grant and re-checks both grammars.
pub fn grant_of(plaintext: &[u8]) -> Result<Grant, ClaimError> {
    let mut cursor = plaintext;
    let token = Zeroizing::new(text_of(take_field(&mut cursor, 1, MAX_GRANT_TOKEN_BYTES)?)?);
    let password = Zeroizing::new(text_of(take_field(&mut cursor, GRANT_PASSWORD_BYTES, GRANT_PASSWORD_BYTES)?)?);
    if cursor.is_empty() && valid_grant_token(&token) && valid_grant_password(&password) {
        Ok(Grant {
            device_token: token,
            password,
        })
    } else {
        Err(ClaimError::Text)
    }
}


/// The signed bytes of a reply: the tag, then key id, claim digest, session id, `issued_at` and the sealed grant.
pub fn reply_bytes(fields: &ReplyFields) -> Result<Vec<u8>, ClaimError> {
    let mut output = Vec::with_capacity(MAX_DESKTOP_REPLY_BYTES);
    output.extend_from_slice(REPLY_TAG);
    push_field(&mut output, fields.key_id.as_bytes(), 1, MAX_REPLY_KEY_ID_BYTES)?;
    push_fixed(&mut output, &fields.claim_digest, DIGEST_BYTES)?;
    push_field(&mut output, fields.session_id.as_bytes(), DESKTOP_SESSION_ID_HEX, DESKTOP_SESSION_ID_HEX)?;
    output.extend_from_slice(&fields.issued_at.to_be_bytes());
    push_field(&mut output, &fields.sealed, MIN_SEALED_BYTES, MAX_SEALED_BYTES)?;
    Ok(output)
}


/// The reply frame: the reply bytes then a raw Ed25519 signature over exactly those bytes, never over the command context.
pub fn sign_reply(fields: &ReplyFields, signer: &SignerFn) -> Result<Vec<u8>, ReplyError> {
    let mut frame = reply_bytes(fields)?;
    let signature = signer(&frame).map_err(|_| ReplyError::Signer)?;
    if signature.len() == REPLY_SIGNATURE_BYTES {
        frame.extend_from_slice(&signature);
        Ok(frame)
    } else {
        Err(ReplyError::SignatureLength)
    }
}


/// Checks a reply without touching any command sequence and returns the sealed grant; size, then key, then signature, then decode.
pub fn check_reply(keys: &TrustedKeys, frame: &[u8], expected: &ReplyExpectation, now: u64) -> Result<Vec<u8>, ReplyError> {
    if frame.len() > MAX_DESKTOP_REPLY_BYTES {
        Err(ReplyError::TooLarge)
    } else {
        let (message, signature) = frame.split_at(frame.len().saturating_sub(REPLY_SIGNATURE_BYTES));
        let mut cursor = message.strip_prefix(REPLY_TAG).ok_or(ReplyError::Tag)?;
        let key_id = take_field(&mut cursor, 1, MAX_REPLY_KEY_ID_BYTES)?;
        if key_id != expected.key_id.as_bytes() {
            Err(ReplyError::KeyId)
        } else {
            let key = keys.keys.get(expected.key_id).ok_or(ReplyError::UnknownKey)?;
            let action = Action::OpenDesktop {
                session_id: expected.session_id.to_owned(),
                requester: String::new(),
                max_seconds: 1,
            };
            check_key(key, now)?;
            check_class(key.class, &action)?;
            check_scope(key, &action, EXCLUSIVE_ACTIONS)?;
            check_detached(key, message, signature)?;
            reply_fields_checked(cursor, expected, now)
        }
    }
}


/// The part of a verified reply after its key id: digest, session, `issued_at` window, then the sealed grant.
pub fn reply_fields_checked(mut cursor: &[u8], expected: &ReplyExpectation, now: u64) -> Result<Vec<u8>, ReplyError> {
    let digest = take_bytes(&mut cursor, DIGEST_BYTES)?;
    let session = take_field(&mut cursor, DESKTOP_SESSION_ID_HEX, DESKTOP_SESSION_ID_HEX)?;
    let issued_at = be_u64(take_bytes(&mut cursor, ISSUED_AT_BYTES)?);
    let sealed = take_field(&mut cursor, MIN_SEALED_BYTES, MAX_SEALED_BYTES)?;
    let lowest = expected.claim.fields.issued_at.saturating_sub(CLOCK_SKEW_SECONDS);
    let highest = now.saturating_add(CLOCK_SKEW_SECONDS);
    if !cursor.is_empty() {
        Err(ClaimError::TrailingBytes.into())
    } else if digest != Sha256::digest(&expected.claim.signed).as_slice() {
        Err(ReplyError::Mismatch)
    } else if session != expected.session_id.as_bytes() {
        Err(ReplyError::Session)
    } else if !(lowest..=highest).contains(&issued_at) {
        Err(ReplyError::IssuedAt)
    } else {
        Ok(sealed.to_vec())
    }
}
