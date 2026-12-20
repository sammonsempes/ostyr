use crate::common::types::TestResult;
use crate::common::{signing_key, NOW, SENSITIVE_SEED};
use agent_command::desktop_claim::{
    check_reply, encode_claim, new_claim_keypair, parse_claim, sign_reply, ClaimFields, Consent, ReplyExpectation, ReplyFields, MAX_CLAIM_CERT_BYTES,
    MAX_CLAIM_SIGNATURE_BYTES,
};
use agent_command::error::{ClaimError, CommandError, FrameError, ReplyError, SealError};
use agent_command::model::{KeyClass, TrustedKey, TrustedKeys, CLOCK_SKEW_SECONDS};
use agent_command::shell_claim::{
    check_shell_reply, encode_shell_claim, new_shell_secret, open_secret, parse_shell_claim, seal_secret, shell_claim_bytes, shell_context,
    shell_reply_bytes, sign_shell_reply, ParsedShellClaim, ShellClaimFields, ShellReplyExpectation, ShellReplyFields, MAX_SHELL_CLAIM_BYTES,
    MAX_SHELL_REPLY_BYTES, SHELL_CLAIM_TAG, SHELL_REPLY_TAG, SHELL_SEALED_BYTES, SHELL_SECRET_BYTES,
};
use agent_command::shell_frame::{open, open_channel, seal, Message, Outgoing, Role};
use agent_command::sign::memory_signer;
use agent_command::types::{ClaimSecret, SignerFn};
use hpke::aead::ChaCha20Poly1305;
use hpke::kdf::HkdfSha256;
use hpke::kem::X25519HkdfSha256;
use hpke::rand_core::SeedableRng;
use hpke::{single_shot_seal_with_rng, Deserializable, Kem, OpModeS, Serializable};
use rand_chacha::ChaCha20Rng;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};


const SESSION: &str = "Sess.ion_1-abc";


const OTHER_SESSION: &str = "Sess.ion_2-abc";


const TENANT: &str = "acme";


const AGENT: &str = "agent-1";


const KEY_ID: &str = "shell-1";


const FILL_A: u8 = 0x42;


const FILL_B: u8 = 0x43;


const FILL_C: u8 = 0x44;


const CERT: [u8; 3] = [1, 2, 3];


const NON_UTF8: u8 = 0xff;


const SESSION_MAX: usize = 128;


const NAME_OVER: usize = 65;


const SHORT_KEY: usize = 31;


const EXPECTED_SEALED: usize = 80;


const TENANT_LENGTH: usize = 4;


const AGENT_LENGTH: usize = 7;


const SESSION_LENGTH: usize = 14;


const SHORT_SIGNATURE: usize = 3;


const OTHER_CERT_BYTE: u8 = 9;


const SHORT_CERT: usize = 2;


const PREFIX: usize = 2;


const LABEL: &[u8] = b"ostyr-shell-secret-v1";


fn fill_a(buffer: &mut [u8]) -> Result<(), getrandom::Error> {
    buffer.fill(FILL_A);
    Ok(())
}


fn fill_b(buffer: &mut [u8]) -> Result<(), getrandom::Error> {
    buffer.fill(FILL_B);
    Ok(())
}


fn fill_c(buffer: &mut [u8]) -> Result<(), getrandom::Error> {
    buffer.fill(FILL_C);
    Ok(())
}


fn fill_fail(_buffer: &mut [u8]) -> Result<(), getrandom::Error> {
    Err(getrandom::Error::UNSUPPORTED)
}


fn fields_for(key: Vec<u8>) -> ShellClaimFields {
    ShellClaimFields {
        claim_key: key,
        tenant: TENANT.to_owned(),
        agent: AGENT.to_owned(),
        session_id: SESSION.to_owned(),
        issued_at: NOW,
        certificate: CERT.to_vec(),
    }
}


fn signature() -> Vec<u8> {
    vec![FILL_A; MAX_CLAIM_SIGNATURE_BYTES]
}


fn parsed(fields: &ShellClaimFields) -> Result<ParsedShellClaim, Box<dyn std::error::Error>> {
    Ok(parse_shell_claim(&encode_shell_claim(fields, &signature())?)?)
}


fn pair() -> Result<(ClaimSecret, ParsedShellClaim), Box<dyn std::error::Error>> {
    let (secret, public) = new_claim_keypair(fill_a)?;
    Ok((secret, parsed(&fields_for(public))?))
}


fn flipped(bytes: &[u8], index: usize) -> Vec<u8> {
    bytes
        .iter()
        .enumerate()
        .map(|(position, byte)| if position == index { byte ^ 1 } else { *byte })
        .collect()
}


fn trusted(class: KeyClass, scope: Option<&[&str]>, not_after: u64) -> TrustedKey {
    TrustedKey {
        class,
        public_key: signing_key(SENSITIVE_SEED).verifying_key(),
        not_before: 0,
        not_after,
        revoked: false,
        actions: scope.map(|names| names.iter().map(|name| (*name).to_owned()).collect::<BTreeSet<String>>()),
    }
}


fn keys_with(key: TrustedKey) -> TrustedKeys {
    TrustedKeys {
        keys: BTreeMap::from([(KEY_ID.to_owned(), key)]),
    }
}


fn good_keys() -> TrustedKeys {
    keys_with(trusted(KeyClass::Sensitive, Some(&["open_shell"]), u64::MAX))
}


fn signer() -> Box<SignerFn> {
    memory_signer(signing_key(SENSITIVE_SEED))
}


fn reply_fields(claim: &ParsedShellClaim, sealed: Vec<u8>) -> ShellReplyFields {
    ShellReplyFields {
        key_id: KEY_ID.to_owned(),
        claim_digest: Sha256::digest(&claim.signed).to_vec(),
        session_id: SESSION.to_owned(),
        issued_at: NOW,
        sealed,
    }
}


fn expectation(claim: &ParsedShellClaim) -> ShellReplyExpectation<'_> {
    ShellReplyExpectation {
        key_id: KEY_ID,
        session_id: SESSION,
        claim,
    }
}


fn sealed_for(claim: &ParsedShellClaim) -> Result<Vec<u8>, SealError> {
    seal_secret(claim, &new_shell_secret(fill_b)?, fill_c)
}


fn refused(keys: &TrustedKeys, frame: &[u8], claim: &ParsedShellClaim, now: u64) -> Option<ReplyError> {
    check_shell_reply(keys, frame, &expectation(claim), now).err()
}


fn good_frame(claim: &ParsedShellClaim) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    Ok(sign_shell_reply(&reply_fields(claim, sealed_for(claim)?), &signer())?)
}


const RNG_SEED_BYTES: usize = 32;


const PLAIN_FILL: u8 = 7;


#[test]
fn round_trip_claim_reply_secret() -> TestResult {
    let (claim_secret, claim) = pair()?;
    let frame = good_frame(&claim)?;
    let sealed = check_shell_reply(&good_keys(), &frame, &expectation(&claim), NOW)?;
    assert_eq!(sealed.len(), SHELL_SEALED_BYTES);
    let opened = open_secret(&claim_secret, &claim, &sealed)?;
    let original = new_shell_secret(fill_b)?;
    let mut agent = open_channel(opened, Role::Agent, TENANT, AGENT, SESSION)?;
    let mut same = open_channel(original, Role::Platform, TENANT, AGENT, SESSION)?;
    let mut other = open_channel(new_shell_secret(fill_c)?, Role::Platform, TENANT, AGENT, SESSION)?;
    let tick = seal(&mut agent.send, &Outgoing::Tick)?;
    assert!(open(&mut same.receive, &tick)? == Message::Tick);
    assert_eq!(open(&mut other.receive, &tick).err(), Some(FrameError::Open));
    assert!(frame.len() <= MAX_SHELL_REPLY_BYTES);
    Ok(())
}


#[test]
fn the_sealed_length_is_constant() -> TestResult {
    let (_, claim) = pair()?;
    let first = seal_secret(&claim, &new_shell_secret(fill_a)?, fill_b)?;
    let second = seal_secret(&claim, &new_shell_secret(fill_c)?, fill_a)?;
    assert_eq!((first.len(), second.len()), (SHELL_SEALED_BYTES, SHELL_SEALED_BYTES));
    assert_eq!(SHELL_SEALED_BYTES, EXPECTED_SEALED);
    Ok(())
}


#[test]
fn a_byte_flipped_at_every_offset_of_the_claim_is_refused_or_changes_the_claim() -> TestResult {
    let (_, claim) = pair()?;
    let wire = encode_shell_claim(&claim.fields, &signature())?;
    let tampered = (0..wire.len())
        .filter_map(|index| parse_shell_claim(&flipped(&wire, index)).ok())
        .collect::<Vec<_>>();
    assert!(tampered.iter().all(|other| other != &claim));
    let signed_length = shell_claim_bytes(&claim.fields)?.len();
    assert!((0..signed_length).all(|index| {
        parse_shell_claim(&flipped(&wire, index))
            .map(|other| other.signed != claim.signed)
            .unwrap_or(true)
    }));
    Ok(())
}


#[test]
fn a_byte_flipped_at_every_offset_of_the_reply_is_refused() -> TestResult {
    let (_, claim) = pair()?;
    let frame = good_frame(&claim)?;
    assert!((0..frame.len()).all(|index| refused(&good_keys(), &flipped(&frame, index), &claim, NOW).is_some()));
    Ok(())
}


#[test]
fn a_byte_flipped_in_the_sealed_secret_never_opens() -> TestResult {
    let (claim_secret, claim) = pair()?;
    let sealed = sealed_for(&claim)?;
    assert!((0..sealed.len()).all(|index| matches!(open_secret(&claim_secret, &claim, &flipped(&sealed, index)), Err(SealError::Open))));
    Ok(())
}


#[test]
fn claim_lengths_and_sizes_are_capped() -> TestResult {
    let (_, claim) = pair()?;
    let wire = encode_shell_claim(&claim.fields, &signature())?;
    assert!(matches!(
        parse_shell_claim(&vec![0; MAX_SHELL_CLAIM_BYTES + 1]),
        Err(ClaimError::TooLarge)
    ));
    assert!(matches!(parse_shell_claim(&[]), Err(ClaimError::Tag)));
    let prefixes = (SHELL_CLAIM_TAG.len()..wire.len()).map(|end| wire.get(..end).map(parse_shell_claim));
    assert!(prefixes.flatten().all(|result| result.is_err()));
    let mut trailing = wire.clone();
    trailing.push(0);
    assert!(matches!(parse_shell_claim(&trailing), Err(ClaimError::TrailingBytes)));
    let big_cert = ShellClaimFields {
        certificate: vec![1; MAX_CLAIM_CERT_BYTES + 1],
        ..claim.fields.clone()
    };
    assert!(matches!(shell_claim_bytes(&big_cert), Err(ClaimError::FieldLength)));
    let empty_cert = ShellClaimFields {
        certificate: Vec::new(),
        ..claim.fields.clone()
    };
    assert!(matches!(shell_claim_bytes(&empty_cert), Err(ClaimError::FieldLength)));
    let short_key = ShellClaimFields {
        claim_key: vec![1; SHORT_KEY],
        ..claim.fields.clone()
    };
    assert!(matches!(shell_claim_bytes(&short_key), Err(ClaimError::FieldLength)));
    assert!(matches!(encode_shell_claim(&claim.fields, &[]), Err(ClaimError::FieldLength)));
    let full = ShellClaimFields {
        session_id: "a".repeat(SESSION_MAX),
        certificate: vec![1; MAX_CLAIM_CERT_BYTES],
        ..claim.fields.clone()
    };
    assert!(parse_shell_claim(&encode_shell_claim(&full, &signature())?).is_ok());
    assert!(encode_shell_claim(&full, &signature())?.len() <= MAX_SHELL_CLAIM_BYTES);
    Ok(())
}


#[test]
fn identities_follow_their_grammars() -> TestResult {
    let (_, claim) = pair()?;
    let bad_tenant = ShellClaimFields {
        tenant: "a.b".to_owned(),
        ..claim.fields.clone()
    };
    assert!(matches!(shell_claim_bytes(&bad_tenant), Err(ClaimError::Tenant)));
    let bad_agent = ShellClaimFields {
        agent: "-a".to_owned(),
        ..claim.fields.clone()
    };
    assert!(matches!(shell_claim_bytes(&bad_agent), Err(ClaimError::Agent)));
    let long_agent = ShellClaimFields {
        agent: "a".repeat(NAME_OVER),
        ..claim.fields.clone()
    };
    assert!(matches!(shell_claim_bytes(&long_agent), Err(ClaimError::FieldLength)));
    let bad_session = ShellClaimFields {
        session_id: "a/b".to_owned(),
        ..claim.fields.clone()
    };
    assert!(matches!(shell_claim_bytes(&bad_session), Err(ClaimError::SessionId)));
    let wire = encode_shell_claim(&claim.fields, &signature())?;
    let swap = |from: &[u8], to: &[u8]| -> Result<Vec<u8>, &'static str> {
        let at = wire.windows(from.len()).position(|window| window == from).ok_or("absent")?;
        let head = wire.get(..at).ok_or("head")?;
        let tail = wire.get(at + from.len()..).ok_or("tail")?;
        Ok([head, to, tail].concat())
    };
    assert!(matches!(
        parse_shell_claim(&swap(TENANT.as_bytes(), &[NON_UTF8; TENANT_LENGTH])?),
        Err(ClaimError::Text)
    ));
    assert!(matches!(
        parse_shell_claim(&swap(AGENT.as_bytes(), &[NON_UTF8; AGENT_LENGTH])?),
        Err(ClaimError::Text)
    ));
    assert!(matches!(
        parse_shell_claim(&swap(SESSION.as_bytes(), &[NON_UTF8; SESSION_LENGTH])?),
        Err(ClaimError::Text)
    ));
    assert!(matches!(parse_shell_claim(&swap(TENANT.as_bytes(), b"a.cm")?), Err(ClaimError::Tenant)));
    assert!(matches!(parse_shell_claim(&swap(AGENT.as_bytes(), b"-gent-1")?), Err(ClaimError::Agent)));
    assert!(matches!(
        parse_shell_claim(&swap(SESSION.as_bytes(), b"Sess/ion_1-abc")?),
        Err(ClaimError::SessionId)
    ));
    Ok(())
}


fn desktop_fields(key: Vec<u8>) -> ClaimFields {
    ClaimFields {
        claim_key: key,
        tenant: TENANT.to_owned(),
        agent: AGENT.to_owned(),
        session_id: "0123456789abcdef0123456789abcdef".to_owned(),
        consent: Consent::Granted,
        issued_at: NOW,
        certificate: CERT.to_vec(),
    }
}


#[test]
fn a_desktop_claim_is_never_a_shell_claim_and_the_reverse() -> TestResult {
    let (_, public) = new_claim_keypair(fill_a)?;
    let desktop = encode_claim(&desktop_fields(public), &signature())?;
    assert!(matches!(parse_shell_claim(&desktop), Err(ClaimError::Tag)));
    let (_, claim) = pair()?;
    assert!(matches!(
        parse_claim(&encode_shell_claim(&claim.fields, &signature())?),
        Err(ClaimError::Tag)
    ));
    Ok(())
}


#[test]
fn desktop_and_shell_replies_and_scopes_are_apart() -> TestResult {
    let (_, claim) = pair()?;
    let desktop_keys = keys_with(trusted(KeyClass::Sensitive, Some(&["open_desktop"]), u64::MAX));
    let frame = good_frame(&claim)?;
    assert!(matches!(
        refused(&desktop_keys, &frame, &claim, NOW),
        Some(ReplyError::Key(CommandError::ActionOutOfScope(_)))
    ));
    let desktop_claim = parse_claim(&encode_claim(&desktop_fields(claim.fields.claim_key.clone()), &signature())?)?;
    let desktop_frame = sign_reply(
        &ReplyFields {
            key_id: KEY_ID.to_owned(),
            claim_digest: Sha256::digest(&desktop_claim.signed).to_vec(),
            session_id: "0123456789abcdef0123456789abcdef".to_owned(),
            issued_at: NOW,
            sealed: agent_command::desktop_claim::seal_grant(
                &desktop_claim,
                &agent_command::desktop_claim::Grant {
                    device_token: zeroize::Zeroizing::new("tok".to_owned()),
                    password: zeroize::Zeroizing::new("00112233445566778899aabbccddeeff".to_owned()),
                },
                fill_b,
            )?,
        },
        &signer(),
    )?;
    assert!(matches!(refused(&good_keys(), &desktop_frame, &claim, NOW), Some(ReplyError::Tag)));
    assert!(matches!(
        check_reply(
            &good_keys(),
            &frame,
            &ReplyExpectation {
                key_id: KEY_ID,
                session_id: SESSION,
                claim: &desktop_claim
            },
            NOW
        ),
        Err(ReplyError::Tag)
    ));
    let desktop_scoped = keys_with(trusted(KeyClass::Sensitive, Some(&["open_desktop"]), u64::MAX));
    assert!(matches!(
        check_reply(
            &good_keys(),
            &desktop_frame,
            &ReplyExpectation {
                key_id: KEY_ID,
                session_id: "0123456789abcdef0123456789abcdef",
                claim: &desktop_claim
            },
            NOW
        ),
        Err(ReplyError::Key(CommandError::ActionOutOfScope(_)))
    ));
    assert!(check_reply(
        &desktop_scoped,
        &desktop_frame,
        &ReplyExpectation {
            key_id: KEY_ID,
            session_id: "0123456789abcdef0123456789abcdef",
            claim: &desktop_claim
        },
        NOW
    )
    .is_ok());
    Ok(())
}


#[test]
fn key_class_and_window_are_enforced() -> TestResult {
    let (_, claim) = pair()?;
    let frame = good_frame(&claim)?;
    let routine = keys_with(trusted(KeyClass::Routine, None, u64::MAX));
    assert!(matches!(
        refused(&routine, &frame, &claim, NOW),
        Some(ReplyError::Key(CommandError::SensitiveActionNeedsSensitiveKey))
    ));
    let unscoped = keys_with(trusted(KeyClass::Sensitive, None, u64::MAX));
    assert!(matches!(
        refused(&unscoped, &frame, &claim, NOW),
        Some(ReplyError::Key(CommandError::ActionOutOfScope(_)))
    ));
    let expired = keys_with(trusted(KeyClass::Sensitive, Some(&["open_shell"]), NOW - 1));
    assert!(matches!(
        refused(&expired, &frame, &claim, NOW),
        Some(ReplyError::Key(CommandError::KeyOutsideValidity))
    ));
    let other_signer = memory_signer(signing_key(SENSITIVE_SEED + 1));
    let forged = sign_shell_reply(&reply_fields(&claim, sealed_for(&claim)?), &other_signer)?;
    assert!(matches!(
        refused(&good_keys(), &forged, &claim, NOW),
        Some(ReplyError::Key(CommandError::BadSignature))
    ));
    assert!(matches!(
        refused(&TrustedKeys { keys: BTreeMap::new() }, &frame, &claim, NOW),
        Some(ReplyError::UnknownKey)
    ));
    assert!(matches!(
        check_shell_reply(
            &good_keys(),
            &frame,
            &ShellReplyExpectation {
                key_id: "shell-2",
                session_id: SESSION,
                claim: &claim
            },
            NOW
        ),
        Err(ReplyError::KeyId)
    ));
    Ok(())
}


#[test]
fn a_reply_is_refused_for_every_wrong_binding() -> TestResult {
    let (_, claim) = pair()?;
    let sealed = sealed_for(&claim)?;
    let good = reply_fields(&claim, sealed);
    let keys = good_keys();
    let other_claim = parsed(&ShellClaimFields {
        issued_at: NOW + 1,
        ..claim.fields.clone()
    })?;
    let frame = sign_shell_reply(&good, &signer())?;
    assert!(matches!(refused(&keys, &frame, &other_claim, NOW), Some(ReplyError::Mismatch)));
    let other_session = sign_shell_reply(
        &ShellReplyFields {
            session_id: OTHER_SESSION.to_owned(),
            ..good.clone()
        },
        &signer(),
    )?;
    assert!(matches!(refused(&keys, &other_session, &claim, NOW), Some(ReplyError::Session)));
    let other_tenant = parsed(&ShellClaimFields {
        tenant: "other".to_owned(),
        ..claim.fields.clone()
    })?;
    assert!(matches!(refused(&keys, &frame, &other_tenant, NOW), Some(ReplyError::Mismatch)));
    let other_agent = parsed(&ShellClaimFields {
        agent: "agent-2".to_owned(),
        ..claim.fields.clone()
    })?;
    assert!(matches!(refused(&keys, &frame, &other_agent, NOW), Some(ReplyError::Mismatch)));
    let late = sign_shell_reply(
        &ShellReplyFields {
            issued_at: NOW + CLOCK_SKEW_SECONDS + 1,
            ..good.clone()
        },
        &signer(),
    )?;
    assert!(matches!(refused(&keys, &late, &claim, NOW), Some(ReplyError::IssuedAt)));
    let early = sign_shell_reply(
        &ShellReplyFields {
            issued_at: NOW - CLOCK_SKEW_SECONDS - 1,
            ..good.clone()
        },
        &signer(),
    )?;
    assert!(matches!(refused(&keys, &early, &claim, NOW), Some(ReplyError::IssuedAt)));
    let far = sign_shell_reply(
        &ShellReplyFields {
            issued_at: u64::MAX,
            ..good.clone()
        },
        &signer(),
    )?;
    assert!(matches!(refused(&keys, &far, &claim, NOW), Some(ReplyError::IssuedAt)));
    let edge = sign_shell_reply(
        &ShellReplyFields {
            issued_at: NOW + CLOCK_SKEW_SECONDS,
            ..good
        },
        &signer(),
    )?;
    assert!(refused(&keys, &edge, &claim, NOW).is_none());
    Ok(())
}


#[test]
fn reply_framing_errors_are_named() -> TestResult {
    let (_, claim) = pair()?;
    let good = reply_fields(&claim, sealed_for(&claim)?);
    assert!(matches!(
        refused(&good_keys(), &vec![0; MAX_SHELL_REPLY_BYTES + 1], &claim, NOW),
        Some(ReplyError::TooLarge)
    ));
    assert!(matches!(refused(&good_keys(), &[], &claim, NOW), Some(ReplyError::Tag)));
    assert!(matches!(
        sign_shell_reply(
            &ShellReplyFields {
                claim_digest: vec![1],
                ..good.clone()
            },
            &signer()
        ),
        Err(ReplyError::Field(ClaimError::FieldLength))
    ));
    assert!(matches!(
        sign_shell_reply(
            &ShellReplyFields {
                sealed: vec![1; SHELL_SEALED_BYTES - 1],
                ..good.clone()
            },
            &signer()
        ),
        Err(ReplyError::Field(ClaimError::FieldLength))
    ));
    assert!(shell_reply_bytes(&ShellReplyFields {
        key_id: String::new(),
        ..good.clone()
    })
    .is_err());
    let failing: Box<SignerFn> = Box::new(|_| Err("no".into()));
    assert!(matches!(sign_shell_reply(&good, &failing), Err(ReplyError::Signer)));
    let short: Box<SignerFn> = Box::new(|_| Ok(vec![1; SHORT_SIGNATURE]));
    assert!(matches!(sign_shell_reply(&good, &short), Err(ReplyError::SignatureLength)));
    let mut trailing = shell_reply_bytes(&good)?;
    trailing.push(0);
    let signature_bytes = signer()(&trailing).map_err(|_| "signer")?;
    trailing.extend_from_slice(&signature_bytes);
    assert!(matches!(
        refused(&good_keys(), &trailing, &claim, NOW),
        Some(ReplyError::Field(ClaimError::TrailingBytes))
    ));
    Ok(())
}


#[test]
fn seal_and_open_failures_are_one_error() -> TestResult {
    let (claim_secret, claim) = pair()?;
    let secret = new_shell_secret(fill_b)?;
    assert!(matches!(new_shell_secret(fill_fail), Err(SealError::Random)));
    assert!(matches!(seal_secret(&claim, &secret, fill_fail), Err(SealError::Random)));
    let mut short = claim.clone();
    short.fields.claim_key = vec![1; SHORT_KEY];
    assert!(matches!(seal_secret(&short, &secret, fill_a), Err(SealError::Seal)));
    let mut long_agent = claim.clone();
    long_agent.fields.agent = "a".repeat(MAX_CLAIM_CERT_BYTES);
    assert!(matches!(
        seal_secret(&long_agent, &secret, fill_a),
        Err(SealError::Claim(ClaimError::FieldLength))
    ));
    let sealed = seal_secret(&claim, &secret, fill_a)?;
    assert!(matches!(open_secret(&claim_secret, &long_agent, &sealed), Err(SealError::Open)));
    assert!(matches!(open_secret(&claim_secret, &claim, &[]), Err(SealError::Open)));
    assert!(matches!(
        open_secret(&claim_secret, &claim, &[sealed.clone(), vec![0]].concat()),
        Err(SealError::Open)
    ));
    assert!(matches!(
        open_secret(&claim_secret, &claim, sealed.split_last().map(|(_, rest)| rest).ok_or("empty")?),
        Err(SealError::Open)
    ));
    let (other_secret, _) = new_claim_keypair(fill_c)?;
    assert!(matches!(open_secret(&other_secret, &claim, &sealed), Err(SealError::Open)));
    Ok(())
}


#[test]
fn the_aad_binds_the_whole_signed_claim_and_the_info_the_identity() -> TestResult {
    let (claim_secret, claim) = pair()?;
    let sealed = sealed_for(&claim)?;
    let later = parsed(&ShellClaimFields {
        issued_at: NOW + 1,
        ..claim.fields.clone()
    })?;
    assert!(matches!(open_secret(&claim_secret, &later, &sealed), Err(SealError::Open)));
    let other_cert = parsed(&ShellClaimFields {
        certificate: vec![OTHER_CERT_BYTE; SHORT_CERT],
        ..claim.fields.clone()
    })?;
    assert!(matches!(open_secret(&claim_secret, &other_cert, &sealed), Err(SealError::Open)));
    let mut other_session = claim.clone();
    other_session.fields.session_id = OTHER_SESSION.to_owned();
    assert!(matches!(open_secret(&claim_secret, &other_session, &sealed), Err(SealError::Open)));
    let mut other_tenant = claim.clone();
    other_tenant.fields.tenant = "other".to_owned();
    assert!(matches!(open_secret(&claim_secret, &other_tenant, &sealed), Err(SealError::Open)));
    let mut other_agent = claim.clone();
    other_agent.fields.agent = "other-agent".to_owned();
    assert!(matches!(open_secret(&claim_secret, &other_agent, &sealed), Err(SealError::Open)));
    let (info, aad) = shell_context(&claim)?;
    assert!(info.starts_with(LABEL));
    assert_eq!(aad.as_slice(), Sha256::digest(&claim.signed).as_slice());
    assert_ne!(SHELL_SECRET_BYTES, 0);
    Ok(())
}


#[test]
fn every_field_of_a_claim_or_reply_is_length_checked_on_encode() -> TestResult {
    let (_, claim) = pair()?;
    let fields = claim.fields.clone();
    let empty_tenant = ShellClaimFields {
        tenant: String::new(),
        ..fields.clone()
    };
    let empty_agent = ShellClaimFields {
        agent: String::new(),
        ..fields.clone()
    };
    let empty_session = ShellClaimFields {
        session_id: String::new(),
        ..fields.clone()
    };
    let long_tenant = ShellClaimFields {
        tenant: "a".repeat(NAME_OVER),
        ..fields.clone()
    };
    let long_agent = ShellClaimFields {
        agent: "a".repeat(NAME_OVER),
        ..fields.clone()
    };
    let long_session = ShellClaimFields {
        session_id: "a".repeat(SESSION_MAX + 1),
        ..fields.clone()
    };
    assert!([empty_tenant, empty_agent, empty_session, long_tenant, long_agent, long_session]
        .iter()
        .all(|bad| matches!(encode_shell_claim(bad, &signature()), Err(ClaimError::FieldLength))));
    let bad_grammar = ShellClaimFields {
        tenant: "a.b".to_owned(),
        ..fields
    };
    assert!(matches!(encode_shell_claim(&bad_grammar, &signature()), Err(ClaimError::Tenant)));
    let good = reply_fields(&claim, sealed_for(&claim)?);
    assert!(shell_reply_bytes(&ShellReplyFields {
        session_id: String::new(),
        ..good.clone()
    })
    .is_err());
    assert!(shell_reply_bytes(&ShellReplyFields {
        session_id: "a".repeat(SESSION_MAX + 1),
        ..good
    })
    .is_err());
    Ok(())
}


#[test]
fn context_and_seal_refuse_what_cannot_be_framed_or_sealed() -> TestResult {
    let (_, claim) = pair()?;
    let secret = new_shell_secret(fill_b)?;
    let mut long_tenant = claim.clone();
    long_tenant.fields.tenant = "a".repeat(NAME_OVER);
    let mut long_session = claim.clone();
    long_session.fields.session_id = "a".repeat(SESSION_MAX + 1);
    assert!(matches!(
        seal_secret(&long_tenant, &secret, fill_a),
        Err(SealError::Claim(ClaimError::FieldLength))
    ));
    assert!(matches!(
        seal_secret(&long_session, &secret, fill_a),
        Err(SealError::Claim(ClaimError::FieldLength))
    ));
    let mut zero_key = claim;
    zero_key.fields.claim_key = vec![0; SHELL_SECRET_BYTES];
    assert!(matches!(seal_secret(&zero_key, &secret, fill_a), Err(SealError::Seal)));
    Ok(())
}


#[test]
fn a_signed_reply_cut_anywhere_after_its_key_id_is_refused() -> TestResult {
    let (_, claim) = pair()?;
    let message = shell_reply_bytes(&reply_fields(&claim, sealed_for(&claim)?))?;
    let start = SHELL_REPLY_TAG.len() + PREFIX + KEY_ID.len();
    let refusals = (start..message.len()).filter_map(|end| {
        let cut = message.get(..end)?;
        let signature_bytes = signer()(cut).ok()?;
        Some(refused(&good_keys(), &[cut, &signature_bytes].concat(), &claim, NOW))
    });
    assert_eq!(refusals.clone().count(), message.len() - start);
    assert!(refusals
        .into_iter()
        .all(|reason| matches!(reason, Some(ReplyError::Field(ClaimError::FieldLength)))));
    Ok(())
}


#[test]
fn a_sealed_secret_of_another_length_never_opens() -> TestResult {
    let (claim_secret, claim) = pair()?;
    let (info, aad) = shell_context(&claim)?;
    let recipient = <X25519HkdfSha256 as Kem>::PublicKey::from_bytes(&claim.fields.claim_key)?;
    let mut rng = ChaCha20Rng::from_seed([1; RNG_SEED_BYTES]);
    let (encapped, ciphertext) = single_shot_seal_with_rng::<ChaCha20Poly1305, HkdfSha256, X25519HkdfSha256>(
        &OpModeS::Base,
        &recipient,
        &info,
        &[PLAIN_FILL; SHELL_SECRET_BYTES + 1],
        &aad,
        &mut rng,
    )?;
    let sealed = [encapped.to_bytes().to_vec(), ciphertext].concat();
    assert_eq!(sealed.len(), SHELL_SEALED_BYTES + 1);
    assert!(matches!(open_secret(&claim_secret, &claim, &sealed), Err(SealError::Open)));
    Ok(())
}
