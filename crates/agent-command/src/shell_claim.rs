use crate::action::valid_session_id;
use crate::desktop_claim::{
    be_u64, field_bytes, push_field, push_fixed, take_bytes, take_field, text_of, valid_claim_agent, valid_claim_tenant, AEAD_TAG_BYTES,
    CLAIM_KEY_BYTES, DIGEST_BYTES, ENCAPPED_KEY_BYTES, ISSUED_AT_BYTES, MAX_CLAIM_CERT_BYTES, MAX_CLAIM_IDENTITY_BYTES, MAX_CLAIM_SIGNATURE_BYTES,
    MAX_REPLY_KEY_ID_BYTES, REPLY_SIGNATURE_BYTES, SEED_BYTES,
};
use crate::error::{ClaimError, ReplyError, SealError};
use crate::model::{Action, TrustedKeys, CLOCK_SKEW_SECONDS, EXCLUSIVE_ACTIONS, MAX_SESSION_ID_BYTES};
use crate::types::{ClaimSecret, FillFn, SignerFn};
use crate::verify::{check_class, check_detached, check_key, check_scope};
use hpke::aead::ChaCha20Poly1305;
use hpke::kdf::HkdfSha256;
use hpke::kem::X25519HkdfSha256;
use hpke::rand_core::SeedableRng;
use hpke::{single_shot_open, single_shot_seal_with_rng, Deserializable, Kem, OpModeR, OpModeS, Serializable};
use rand_chacha::ChaCha20Rng;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;


pub const SHELL_CLAIM_TAG: &[u8] = b"ostyr-shell-claim-v1";


pub const SHELL_REPLY_TAG: &[u8] = b"ostyr-shell-reply-v1";


pub const SHELL_SECRET_LABEL: &[u8] = b"ostyr-shell-secret-v1";


pub const SHELL_KEY_LABEL: &[u8] = b"ostyr-shell-key-v1";


const ISSUED_AT_PREFIX: [u8; 2] = [0, ISSUED_AT_BYTES as u8];


pub const SHELL_SECRET_BYTES: usize = 32;


pub const SHELL_SEALED_BYTES: usize = ENCAPPED_KEY_BYTES + SHELL_SECRET_BYTES + AEAD_TAG_BYTES;


pub const MAX_SHELL_CLAIM_SIGNED_BYTES: usize = SHELL_CLAIM_TAG.len()
    + field_bytes(CLAIM_KEY_BYTES)
    + field_bytes(MAX_CLAIM_IDENTITY_BYTES)
    + field_bytes(MAX_CLAIM_IDENTITY_BYTES)
    + field_bytes(MAX_SESSION_ID_BYTES)
    + field_bytes(ISSUED_AT_BYTES)
    + field_bytes(MAX_CLAIM_CERT_BYTES);


pub const MAX_SHELL_CLAIM_BYTES: usize = MAX_SHELL_CLAIM_SIGNED_BYTES + field_bytes(MAX_CLAIM_SIGNATURE_BYTES);


pub const MAX_SHELL_REPLY_BYTES: usize = SHELL_REPLY_TAG.len()
    + field_bytes(MAX_REPLY_KEY_ID_BYTES)
    + DIGEST_BYTES
    + field_bytes(MAX_SESSION_ID_BYTES)
    + ISSUED_AT_BYTES
    + field_bytes(SHELL_SEALED_BYTES)
    + REPLY_SIGNATURE_BYTES;


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShellClaimFields {
    pub claim_key: Vec<u8>,
    pub tenant: String,
    pub agent: String,
    pub session_id: String,
    pub issued_at: u64,
    pub certificate: Vec<u8>,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedShellClaim {
    pub fields: ShellClaimFields,
    pub signed: Vec<u8>,
    pub signature: Vec<u8>,
}


#[doc = "The 32-byte session secret, wiped on drop; no `Debug`, `Display` or `Clone`, and no way to read the bytes outside this module.\n\n```compile_fail\nfn show(secret: &agent_command::shell_claim::ShellSecret) -> String {\n    format!(\"{secret:?}\")\n}\n```\n\n```compile_fail\nfn copy(secret: &agent_command::shell_claim::ShellSecret) -> agent_command::shell_claim::ShellSecret {\n    secret.clone()\n}\n```\n\n```compile_fail\nfn read(secret: &agent_command::shell_claim::ShellSecret) -> u8 {\n    secret.0[0]\n}\n```\n"]
pub struct ShellSecret(Zeroizing<[u8; SHELL_SECRET_BYTES]>);


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShellReplyFields {
    pub key_id: String,
    pub claim_digest: Vec<u8>,
    pub session_id: String,
    pub issued_at: u64,
    pub sealed: Vec<u8>,
}


/// What the agent knows before it trusts a reply: its accepted order and its own claim.
#[derive(Debug, Clone, Copy)]
pub struct ShellReplyExpectation<'claim> {
    pub key_id: &'claim str,
    pub session_id: &'claim str,
    pub claim: &'claim ParsedShellClaim,
}


/// Checks the identity grammars of a shell claim; the session id is the `OpenShell` one.
pub fn check_shell_identities(tenant: &str, agent: &str, session_id: &str) -> Result<(), ClaimError> {
    if !valid_claim_tenant(tenant) {
        Err(ClaimError::Tenant)
    } else if !valid_claim_agent(agent) {
        Err(ClaimError::Agent)
    } else if !valid_session_id(session_id) {
        Err(ClaimError::SessionId)
    } else {
        Ok(())
    }
}


/// The signed bytes of a claim: the tag, then every field length-prefixed in a fixed order.
pub fn shell_claim_bytes(fields: &ShellClaimFields) -> Result<Vec<u8>, ClaimError> {
    let mut output = Vec::with_capacity(MAX_SHELL_CLAIM_SIGNED_BYTES);
    output.extend_from_slice(SHELL_CLAIM_TAG);
    push_field(&mut output, &fields.claim_key, CLAIM_KEY_BYTES, CLAIM_KEY_BYTES)?;
    push_field(&mut output, fields.tenant.as_bytes(), 1, MAX_CLAIM_IDENTITY_BYTES)?;
    push_field(&mut output, fields.agent.as_bytes(), 1, MAX_CLAIM_IDENTITY_BYTES)?;
    push_field(&mut output, fields.session_id.as_bytes(), 1, MAX_SESSION_ID_BYTES)?;
    output.extend_from_slice(&ISSUED_AT_PREFIX);
    output.extend_from_slice(&fields.issued_at.to_be_bytes());
    push_field(&mut output, &fields.certificate, 1, MAX_CLAIM_CERT_BYTES)?;
    check_shell_identities(&fields.tenant, &fields.agent, &fields.session_id)?;
    Ok(output)
}


/// The frame on the wire: the claim bytes, then the signature length-prefixed.
pub fn encode_shell_claim(fields: &ShellClaimFields, signature: &[u8]) -> Result<Vec<u8>, ClaimError> {
    let mut output = shell_claim_bytes(fields)?;
    push_field(&mut output, signature, 1, MAX_CLAIM_SIGNATURE_BYTES)?;
    Ok(output)
}


/// The size, every length and the bytes left are checked before anything is copied; the signed slice is the received one.
pub fn parse_shell_claim(input: &[u8]) -> Result<ParsedShellClaim, ClaimError> {
    if input.len() > MAX_SHELL_CLAIM_BYTES {
        Err(ClaimError::TooLarge)
    } else {
        let mut cursor = input.strip_prefix(SHELL_CLAIM_TAG).ok_or(ClaimError::Tag)?;
        let key = take_field(&mut cursor, CLAIM_KEY_BYTES, CLAIM_KEY_BYTES)?;
        let tenant = take_field(&mut cursor, 1, MAX_CLAIM_IDENTITY_BYTES)?;
        let agent = take_field(&mut cursor, 1, MAX_CLAIM_IDENTITY_BYTES)?;
        let session = take_field(&mut cursor, 1, MAX_SESSION_ID_BYTES)?;
        let issued_at = take_field(&mut cursor, ISSUED_AT_BYTES, ISSUED_AT_BYTES)?;
        let certificate = take_field(&mut cursor, 1, MAX_CLAIM_CERT_BYTES)?;
        let (signed, _) = input.split_at(input.len() - cursor.len());
        let signature = take_field(&mut cursor, 1, MAX_CLAIM_SIGNATURE_BYTES)?;
        if cursor.is_empty() {
            let tenant_text = text_of(tenant)?;
            let agent_text = text_of(agent)?;
            let session_text = text_of(session)?;
            check_shell_identities(&tenant_text, &agent_text, &session_text)?;
            Ok(ParsedShellClaim {
                fields: ShellClaimFields {
                    claim_key: key.to_vec(),
                    tenant: tenant_text,
                    agent: agent_text,
                    session_id: session_text,
                    issued_at: be_u64(issued_at),
                    certificate: certificate.to_vec(),
                },
                signed: signed.to_vec(),
                signature: signature.to_vec(),
            })
        } else {
            Err(ClaimError::TrailingBytes)
        }
    }
}


/// The platform's session secret: 32 bytes from the injected source, wiped when the draw buffer is dropped.
pub fn new_shell_secret(fill: FillFn) -> Result<ShellSecret, SealError> {
    let mut bytes = Zeroizing::new([u8::MIN; SHELL_SECRET_BYTES]);
    fill(bytes.as_mut_slice()).map_err(|_| SealError::Random)?;
    Ok(ShellSecret(bytes))
}


/// A 32-byte key bound to this secret and to `context`; the only place that reads the secret bytes besides the seal.
pub fn derive_shell_key(secret: &ShellSecret, context: &[u8]) -> Zeroizing<[u8; SHELL_SECRET_BYTES]> {
    let mut hasher = Sha256::new();
    hasher.update(SHELL_KEY_LABEL);
    hasher.update(secret.0.as_slice());
    hasher.update(context);
    Zeroizing::new(hasher.finalize().into())
}


/// `info` is the label then tenant, agent and session id length-prefixed; `aad` is the SHA-256 of the signed claim bytes.
pub fn shell_context(claim: &ParsedShellClaim) -> Result<(Vec<u8>, [u8; DIGEST_BYTES]), ClaimError> {
    let mut info = Vec::with_capacity(SHELL_SECRET_LABEL.len() + MAX_CLAIM_IDENTITY_BYTES);
    info.extend_from_slice(SHELL_SECRET_LABEL);
    push_field(&mut info, claim.fields.tenant.as_bytes(), 1, MAX_CLAIM_IDENTITY_BYTES)?;
    push_field(&mut info, claim.fields.agent.as_bytes(), 1, MAX_CLAIM_IDENTITY_BYTES)?;
    push_field(&mut info, claim.fields.session_id.as_bytes(), 1, MAX_SESSION_ID_BYTES)?;
    Ok((info, Sha256::digest(&claim.signed).into()))
}


/// Seals the secret to the claim key; the encapsulated key rides in front of the ciphertext.
pub fn seal_secret(claim: &ParsedShellClaim, secret: &ShellSecret, random: FillFn) -> Result<Vec<u8>, SealError> {
    let (info, aad) = shell_context(claim)?;
    let mut seed = Zeroizing::new([u8::MIN; SEED_BYTES]);
    random(seed.as_mut_slice()).map_err(|_| SealError::Random)?;
    let mut rng = ChaCha20Rng::from_seed(*seed);
    let recipient = <X25519HkdfSha256 as Kem>::PublicKey::from_bytes(&claim.fields.claim_key).map_err(|_| SealError::Seal)?;
    let (encapped, ciphertext) = single_shot_seal_with_rng::<ChaCha20Poly1305, HkdfSha256, X25519HkdfSha256>(
        &OpModeS::Base,
        &recipient,
        &info,
        secret.0.as_slice(),
        &aad,
        &mut rng,
    )
    .map_err(|_| SealError::Seal)?;
    let mut sealed = encapped.to_bytes().to_vec();
    sealed.extend_from_slice(&ciphertext);
    Ok(sealed)
}


/// Opens a reply with the agent's own copy of the claim: any difference fails as `Open`; exactly 80 sealed and 32 plain bytes.
pub fn open_secret(claim_secret: &ClaimSecret, claim: &ParsedShellClaim, sealed: &[u8]) -> Result<ShellSecret, SealError> {
    if sealed.len() == SHELL_SEALED_BYTES {
        let (info, aad) = shell_context(claim).map_err(|_| SealError::Open)?;
        let (encapped_bytes, ciphertext) = sealed.split_at(ENCAPPED_KEY_BYTES);
        let plaintext = <X25519HkdfSha256 as Kem>::EncappedKey::from_bytes(encapped_bytes)
            .ok()
            .and_then(|encapped| {
                single_shot_open::<ChaCha20Poly1305, HkdfSha256, X25519HkdfSha256>(&OpModeR::Base, claim_secret, &encapped, &info, ciphertext, &aad)
                    .ok()
            })
            .map(Zeroizing::new)
            .ok_or(SealError::Open)?;
        let mut bytes = Zeroizing::new([u8::MIN; SHELL_SECRET_BYTES]);
        bytes.iter_mut().zip(plaintext.iter()).for_each(|(target, source)| *target = *source);
        Ok(ShellSecret(bytes))
    } else {
        Err(SealError::Open)
    }
}


/// The signed bytes of a reply: the tag, then key id, claim digest, session id, `issued_at` and the sealed secret.
pub fn shell_reply_bytes(fields: &ShellReplyFields) -> Result<Vec<u8>, ClaimError> {
    let mut output = Vec::with_capacity(MAX_SHELL_REPLY_BYTES);
    output.extend_from_slice(SHELL_REPLY_TAG);
    push_field(&mut output, fields.key_id.as_bytes(), 1, MAX_REPLY_KEY_ID_BYTES)?;
    push_fixed(&mut output, &fields.claim_digest, DIGEST_BYTES)?;
    push_field(&mut output, fields.session_id.as_bytes(), 1, MAX_SESSION_ID_BYTES)?;
    output.extend_from_slice(&fields.issued_at.to_be_bytes());
    push_field(&mut output, &fields.sealed, SHELL_SEALED_BYTES, SHELL_SEALED_BYTES)?;
    Ok(output)
}


/// The reply frame: the reply bytes then a raw Ed25519 signature over exactly those bytes, never over the command context.
pub fn sign_shell_reply(fields: &ShellReplyFields, signer: &SignerFn) -> Result<Vec<u8>, ReplyError> {
    let mut frame = shell_reply_bytes(fields)?;
    let signature = signer(&frame).map_err(|_| ReplyError::Signer)?;
    if signature.len() == REPLY_SIGNATURE_BYTES {
        frame.extend_from_slice(&signature);
        Ok(frame)
    } else {
        Err(ReplyError::SignatureLength)
    }
}


/// Checks a reply without touching any command sequence and returns the sealed secret; size, key, scope `open_shell`, signature, decode.
pub fn check_shell_reply(keys: &TrustedKeys, frame: &[u8], expected: &ShellReplyExpectation, now: u64) -> Result<Vec<u8>, ReplyError> {
    if frame.len() > MAX_SHELL_REPLY_BYTES {
        Err(ReplyError::TooLarge)
    } else {
        let (message, signature) = frame.split_at(frame.len().saturating_sub(REPLY_SIGNATURE_BYTES));
        let mut cursor = message.strip_prefix(SHELL_REPLY_TAG).ok_or(ReplyError::Tag)?;
        let key_id = take_field(&mut cursor, 1, MAX_REPLY_KEY_ID_BYTES)?;
        if key_id != expected.key_id.as_bytes() {
            Err(ReplyError::KeyId)
        } else {
            let key = keys.keys.get(expected.key_id).ok_or(ReplyError::UnknownKey)?;
            let action = Action::OpenShell {
                session_id: expected.session_id.to_owned(),
                asset: String::new(),
                ticket: String::new(),
                requester: String::new(),
                approvers: Vec::new(),
                max_seconds: 1,
                idle_seconds: 1,
            };
            check_key(key, now)?;
            check_class(key.class, &action)?;
            check_scope(key, &action, EXCLUSIVE_ACTIONS)?;
            check_detached(key, message, signature)?;
            shell_reply_checked(cursor, expected, now)
        }
    }
}


/// The part of a verified reply after its key id: digest, session, `issued_at` window, then the sealed secret.
pub fn shell_reply_checked(mut cursor: &[u8], expected: &ShellReplyExpectation, now: u64) -> Result<Vec<u8>, ReplyError> {
    let digest = take_bytes(&mut cursor, DIGEST_BYTES)?;
    let session = take_field(&mut cursor, 1, MAX_SESSION_ID_BYTES)?;
    let issued_at = be_u64(take_bytes(&mut cursor, ISSUED_AT_BYTES)?);
    let sealed = take_field(&mut cursor, SHELL_SEALED_BYTES, SHELL_SEALED_BYTES)?;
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
