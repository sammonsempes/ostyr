use crate::common::types::TestResult;
use crate::common::{setup, signing_key, NOW, SEED_LENGTH, SENSITIVE_SEED};
use agent_command::codec::signing_message;
use agent_command::desktop_claim::{
    check_reply, claim_bytes, encode_claim, field_bytes, grant_of, new_claim_keypair, open_grant, parse_claim, reply_bytes, seal_grant, sign_reply,
    valid_claim_agent, valid_claim_tenant, valid_grant_password, valid_grant_token, ClaimFields, Consent, Grant, ParsedClaim, ReplyExpectation,
    ReplyFields, CLAIM_TAG, GRANT_LABEL, MAX_CLAIM_CERT_BYTES, MAX_CLAIM_SIGNATURE_BYTES, MAX_DESKTOP_CLAIM_BYTES, MAX_DESKTOP_REPLY_BYTES,
    MAX_GRANT_TOKEN_BYTES, MAX_SEALED_BYTES, MIN_SEALED_BYTES, REPLY_SIGNATURE_BYTES, REPLY_TAG, TAG_BYTES,
};
use agent_command::error::{ClaimError, CommandError, ReplyError, SealError};
use agent_command::model::{Action, KeyClass, TrustedKey, TrustedKeys, CLOCK_SKEW_SECONDS};
use agent_command::sign::{memory_signer, sign_command};
use agent_command::types::{ClaimSecret, SignerFn};
use agent_command::verify::verify_command;
use data_encoding::HEXLOWER;
use ed25519_dalek::Signer;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use zeroize::Zeroizing;


const SESSION: &str = "0123456789abcdef0123456789abcdef";


const OTHER_SESSION: &str = "fedcba9876543210fedcba9876543210";


const TENANT: &str = "acme";


const AGENT: &str = "agent-1";


const PASSWORD: &str = "00112233445566778899aabbccddeeff";


const TOKEN: &str = "tok_en-1";


const MARKER: &str = "zq9marker";


const KEY_ID: &str = "desktop-1";


const OTHER_KEY_ID: &str = "desktop-2";


const FILL_A: u8 = 0x42;


const FILL_B: u8 = 0x43;


const ISSUED: u64 = NOW;


const WRONG_KEY_SEED: u8 = 11;


const OTHER_SEED: u8 = 12;


const PINNED_CLAIM_HEX: &str = "6f737479722d6465736b746f702d636c61696d2d76310020ae3bf1cd87c2d2ed25af4a1a239eed04a990f00e7403e4c8065927de010fd17a000461636d6500076167656e742d31002030313233343536373839616263646566303132333435363738396162636465660001010008000000006553f1000003010203";


const PINNED_PUBLIC_HEX: &str = "ae3bf1cd87c2d2ed25af4a1a239eed04a990f00e7403e4c8065927de010fd17a";


const PINNED_SEALED_HEX: &str = "eaf6cffe906f1aee3599ede74b2ce2e169138d58323298aef230fbbfffa30449ec6e09eade5a2136d9d8e24594fa266f5fe80a1f9b722eae55bba7b2d7598f3be53f13ae0df78350cabdf7d0a862cf1c2b71242e06dc8c1757e7b144";


const CERT: [u8; 3] = [1, 2, 3];


const ENCODED_CLAIM_MAXIMUM: usize = 22 + 34 + 66 + 66 + 34 + 3 + 10 + 4_098 + 74;


const ENCODED_REPLY_MAXIMUM: usize = 22 + 130 + 32 + 34 + 8 + 2 + 32 + 16 + 514 + 34 + 64;


const LABEL_LENGTH: usize = 22;


const TOKEN_LIMIT: usize = 512;


const KEY: usize = 32;


const PREFIX: usize = 2;


const NAME_MAX: usize = 64;


const NAME_OVER: usize = 65;


const SIGNATURE_MAX: usize = 72;


const NON_UTF8: u8 = 0xff;


const PAST_END: u8 = 4;


const ISSUED_BYTES: usize = 8;


const UNKNOWN_CONSENT: u8 = 3;


const NOT_REQUIRED_BYTE: u8 = 2;


const KEY_ID_MAX: usize = 128;


const SHORT_KEY: u8 = 31;


const SHORT_ISSUED: u8 = 7;


fn fill_a(buffer: &mut [u8]) -> Result<(), getrandom::Error> {
    buffer.fill(FILL_A);
    Ok(())
}


fn fill_b(buffer: &mut [u8]) -> Result<(), getrandom::Error> {
    buffer.fill(FILL_B);
    Ok(())
}


fn fill_fail(_buffer: &mut [u8]) -> Result<(), getrandom::Error> {
    Err(getrandom::Error::UNSUPPORTED)
}


fn fields_for(key: Vec<u8>) -> ClaimFields {
    ClaimFields {
        claim_key: key,
        tenant: TENANT.to_owned(),
        agent: AGENT.to_owned(),
        session_id: SESSION.to_owned(),
        consent: Consent::Granted,
        issued_at: ISSUED,
        certificate: CERT.to_vec(),
    }
}


fn signature() -> Vec<u8> {
    vec![FILL_A; MAX_CLAIM_SIGNATURE_BYTES]
}


fn parsed(fields: &ClaimFields) -> Result<ParsedClaim, Box<dyn std::error::Error>> {
    Ok(parse_claim(&encode_claim(fields, &signature())?)?)
}


fn pair(fill: fn(&mut [u8]) -> Result<(), getrandom::Error>) -> Result<(ClaimSecret, ParsedClaim), Box<dyn std::error::Error>> {
    let (secret, public) = new_claim_keypair(fill)?;
    Ok((secret, parsed(&fields_for(public.clone()))?))
}


fn grant(token: &str) -> Grant {
    Grant {
        device_token: Zeroizing::new(token.to_owned()),
        password: Zeroizing::new(PASSWORD.to_owned()),
    }
}


fn set_byte(bytes: &[u8], at: usize, value: u8) -> Vec<u8> {
    bytes
        .iter()
        .enumerate()
        .map(|(index, byte)| if index == at { value } else { *byte })
        .collect()
}


fn drop_last(bytes: &[u8]) -> Result<&[u8], &'static str> {
    bytes.split_last().map(|(_, rest)| rest).ok_or("empty")
}


fn flipped(bytes: &[u8], index: usize) -> Vec<u8> {
    bytes
        .iter()
        .enumerate()
        .map(|(position, byte)| if position == index { byte ^ 1 } else { *byte })
        .collect()
}


fn opened_text(result: Result<Grant, SealError>) -> Result<(String, String), SealError> {
    result.map(|opened| (opened.device_token.to_string(), opened.password.to_string()))
}


fn trusted(class: KeyClass, scope: Option<&[&str]>, seed: u8, not_after: u64) -> TrustedKey {
    TrustedKey {
        class,
        public_key: signing_key(seed).verifying_key(),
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
    keys_with(trusted(KeyClass::Sensitive, Some(&["open_desktop"]), SENSITIVE_SEED, u64::MAX))
}


fn signer() -> Box<SignerFn> {
    memory_signer(signing_key(SENSITIVE_SEED))
}


fn reply_fields(claim: &ParsedClaim, sealed: Vec<u8>) -> ReplyFields {
    ReplyFields {
        key_id: KEY_ID.to_owned(),
        claim_digest: Sha256::digest(&claim.signed).to_vec(),
        session_id: SESSION.to_owned(),
        issued_at: ISSUED,
        sealed,
    }
}


fn expectation(claim: &ParsedClaim) -> ReplyExpectation<'_> {
    ReplyExpectation {
        key_id: KEY_ID,
        session_id: SESSION,
        claim,
    }
}


fn sealed_for(claim: &ParsedClaim) -> Result<Vec<u8>, SealError> {
    seal_grant(claim, &grant(TOKEN), fill_b)
}


#[test]
fn round_trip_opens_what_was_sealed() -> TestResult {
    let (secret, claim) = pair(fill_a)?;
    let sealed = sealed_for(&claim)?;
    assert_eq!(
        opened_text(open_grant(&secret, &claim, &sealed))?,
        (TOKEN.to_owned(), PASSWORD.to_owned())
    );
    Ok(())
}


#[test]
fn claim_bytes_golden_vector() -> TestResult {
    let (_, public) = new_claim_keypair(fill_a)?;
    assert_eq!(HEXLOWER.encode(&public), PINNED_PUBLIC_HEX);
    let bytes = claim_bytes(&fields_for(public.clone()))?;
    assert_eq!(HEXLOWER.encode(&bytes), PINNED_CLAIM_HEX);
    assert!(bytes.starts_with(CLAIM_TAG));
    assert_eq!(TAG_BYTES, LABEL_LENGTH);
    assert_eq!(GRANT_LABEL.len(), LABEL_LENGTH);
    assert_eq!(REPLY_TAG.len(), LABEL_LENGTH);
    Ok(())
}


#[test]
fn sealed_golden_vector_with_fixed_randomness() -> TestResult {
    let (_, claim) = pair(fill_a)?;
    assert_eq!(HEXLOWER.encode(&sealed_for(&claim)?), PINNED_SEALED_HEX);
    Ok(())
}


#[test]
fn another_seed_gives_another_sealed_reply() -> TestResult {
    let (_, claim) = pair(fill_a)?;
    assert_ne!(sealed_for(&claim)?, seal_grant(&claim, &grant(TOKEN), fill_a)?);
    Ok(())
}


#[test]
fn every_wrong_context_fails_open_with_the_same_error() -> TestResult {
    let (secret, claim) = pair(fill_a)?;
    let sealed = sealed_for(&claim)?;
    let (wrong_secret, _) = pair(fill_b)?;
    let mut tenant = claim.clone();
    tenant.fields.tenant = "other".to_owned();
    let mut agent = claim.clone();
    agent.fields.agent = "agent-2".to_owned();
    let mut session = claim.clone();
    session.fields.session_id = OTHER_SESSION.to_owned();
    let mut altered = claim.clone();
    altered.signed = flipped(&claim.signed, TAG_BYTES);
    let mut bad_field = claim.clone();
    bad_field.fields.tenant = "x".repeat(MAX_CLAIM_CERT_BYTES);
    let refused = [
        open_grant(&wrong_secret, &claim, &sealed),
        open_grant(&secret, &tenant, &sealed),
        open_grant(&secret, &agent, &sealed),
        open_grant(&secret, &session, &sealed),
        open_grant(&secret, &altered, &sealed),
        open_grant(&secret, &bad_field, &sealed),
        open_grant(&secret, &claim, drop_last(&sealed)?),
        open_grant(&secret, &claim, &[sealed.clone(), vec![0]].concat()),
        open_grant(&secret, &claim, &[]),
        open_grant(&secret, &claim, &vec![0; MAX_SEALED_BYTES + 1]),
        open_grant(&secret, &claim, &[0; MIN_SEALED_BYTES]),
    ];
    assert!(refused.into_iter().all(|result| matches!(result, Err(SealError::Open))));
    Ok(())
}


#[test]
fn every_flipped_bit_fails_open() -> TestResult {
    let (secret, claim) = pair(fill_a)?;
    let sealed = sealed_for(&claim)?;
    assert!((0..sealed.len()).all(|index| matches!(open_grant(&secret, &claim, &flipped(&sealed, index)), Err(SealError::Open))));
    Ok(())
}


#[test]
fn a_low_order_claim_key_cannot_be_sealed_to() -> TestResult {
    let claim = parsed(&fields_for(vec![0; KEY]))?;
    assert_eq!(sealed_for(&claim), Err(SealError::Seal));
    Ok(())
}


#[test]
fn a_sealed_grant_with_a_bad_plaintext_grammar_is_refused_at_open() -> TestResult {
    let (secret, claim) = pair(fill_a)?;
    let bad_password = Grant {
        device_token: Zeroizing::new(TOKEN.to_owned()),
        password: Zeroizing::new("ABCDEF".to_owned()),
    };
    assert_eq!(seal_grant(&claim, &bad_password, fill_b), Err(SealError::Grant));
    assert_eq!(sealed_for_token(&claim, "tok en"), Err(SealError::Grant));
    assert_eq!(sealed_for_token(&claim, ""), Err(SealError::Grant));
    assert_eq!(sealed_for_token(&claim, &"a".repeat(TOKEN_LIMIT + 1)), Err(SealError::Grant));
    assert_eq!(seal_grant(&claim, &grant(TOKEN), fill_fail), Err(SealError::Random));
    assert!(matches!(open_grant(&secret, &claim, &[]), Err(SealError::Open)));
    Ok(())
}


fn sealed_for_token(claim: &ParsedClaim, token: &str) -> Result<Vec<u8>, SealError> {
    seal_grant(claim, &grant(token), fill_b)
}


#[test]
fn seal_refuses_a_claim_whose_identity_cannot_be_framed() -> TestResult {
    let (_, mut claim) = pair(fill_a)?;
    claim.fields.agent = "a".repeat(MAX_CLAIM_CERT_BYTES);
    assert!(matches!(sealed_for(&claim), Err(SealError::Claim(ClaimError::FieldLength))));
    Ok(())
}


#[test]
fn keypair_derivation_reports_a_failed_random_source() -> TestResult {
    assert!(matches!(new_claim_keypair(fill_fail), Err(SealError::Random)));
    Ok(())
}


#[test]
fn the_claim_decodes_to_its_fields_and_its_received_signed_slice() -> TestResult {
    let (_, public) = new_claim_keypair(fill_a)?;
    let fields = fields_for(public.clone());
    let frame = encode_claim(&fields, &signature())?;
    let claim = parse_claim(&frame)?;
    assert_eq!(claim.fields, fields);
    assert_eq!(claim.signed, claim_bytes(&fields)?);
    assert_eq!(claim.signature, signature());
    assert_eq!(
        frame,
        [claim.signed.clone(), vec![0, MAX_CLAIM_SIGNATURE_BYTES as u8], claim.signature.clone()].concat()
    );
    let not_required = ClaimFields {
        consent: Consent::NotRequired,
        ..fields
    };
    assert_eq!(parsed(&not_required)?.fields.consent, Consent::NotRequired);
    Ok(())
}


#[test]
fn reordered_fields_change_the_bytes() -> TestResult {
    let (_, public) = new_claim_keypair(fill_a)?;
    let fields = fields_for(public.clone());
    let swapped = ClaimFields {
        tenant: AGENT.to_owned(),
        agent: TENANT.to_owned(),
        ..fields.clone()
    };
    assert_ne!(claim_bytes(&fields)?, claim_bytes(&swapped)?);
    let shifted = ClaimFields {
        tenant: "ac".to_owned(),
        agent: "me".to_owned(),
        ..fields.clone()
    };
    let joined = ClaimFields {
        tenant: "acme".to_owned(),
        agent: "x".to_owned(),
        ..fields
    };
    assert_ne!(claim_bytes(&shifted)?, claim_bytes(&joined)?);
    Ok(())
}


#[test]
fn the_largest_claim_encodes_to_the_pinned_maximum() -> TestResult {
    let fields = ClaimFields {
        claim_key: vec![FILL_A; KEY],
        tenant: "t".repeat(NAME_MAX),
        agent: "a".repeat(NAME_MAX),
        session_id: SESSION.to_owned(),
        consent: Consent::NotRequired,
        issued_at: u64::MAX,
        certificate: vec![FILL_B; MAX_CLAIM_CERT_BYTES],
    };
    let frame = encode_claim(&fields, &signature())?;
    assert_eq!(frame.len(), MAX_DESKTOP_CLAIM_BYTES);
    assert_eq!(MAX_DESKTOP_CLAIM_BYTES, ENCODED_CLAIM_MAXIMUM);
    assert_eq!(parse_claim(&frame)?.fields, fields);
    assert_eq!(
        encode_claim(
            &ClaimFields {
                certificate: vec![0; MAX_CLAIM_CERT_BYTES + 1],
                ..fields.clone()
            },
            &signature()
        ),
        Err(ClaimError::FieldLength)
    );
    assert_eq!(encode_claim(&fields, &[]), Err(ClaimError::FieldLength));
    assert_eq!(encode_claim(&fields, &[0; MAX_CLAIM_SIGNATURE_BYTES + 1]), Err(ClaimError::FieldLength));
    assert_eq!(MAX_CLAIM_SIGNATURE_BYTES, SIGNATURE_MAX);
    Ok(())
}


#[test]
fn parse_refuses_malformed_frames() -> TestResult {
    let (_, public) = new_claim_keypair(fill_a)?;
    let frame = encode_claim(&fields_for(public.clone()), &signature())?;
    let oversized = vec![0; MAX_DESKTOP_CLAIM_BYTES + 1];
    assert_eq!(parse_claim(&oversized), Err(ClaimError::TooLarge));
    assert_eq!(parse_claim(&[frame.clone(), vec![0]].concat()), Err(ClaimError::TrailingBytes));
    assert_eq!(parse_claim(&flipped(&frame, 0)), Err(ClaimError::Tag));
    assert_eq!(parse_claim(drop_last(&frame)?), Err(ClaimError::FieldLength));
    assert_eq!(parse_claim(&[]), Err(ClaimError::Tag));
    assert_eq!(parse_claim(CLAIM_TAG), Err(ClaimError::FieldLength));
    let huge_certificate = {
        let mut bytes = claim_bytes(&fields_for(public.clone()))?;
        let at = bytes.len() - CERT.len() - PREFIX;
        bytes.splice(at..at + PREFIX, [NON_UTF8, NON_UTF8]);
        bytes
    };
    assert_eq!(parse_claim(&huge_certificate), Err(ClaimError::FieldLength));
    let past_the_end = {
        let mut bytes = claim_bytes(&fields_for(public.clone()))?;
        let at = bytes.len() - CERT.len() - PREFIX;
        bytes.splice(at..at + PREFIX, [0, PAST_END]);
        bytes
    };
    assert_eq!(parse_claim(&past_the_end), Err(ClaimError::FieldLength));
    let no_signature = claim_bytes(&fields_for(public.clone()))?;
    assert_eq!(parse_claim(&no_signature), Err(ClaimError::FieldLength));
    let empty_signature = [no_signature, vec![0, 0]].concat();
    assert_eq!(parse_claim(&empty_signature), Err(ClaimError::FieldLength));
    Ok(())
}


#[test]
fn a_certificate_over_the_cap_is_refused_before_it_is_read() -> TestResult {
    let (_, public) = new_claim_keypair(fill_a)?;
    let mut bytes = claim_bytes(&fields_for(public.clone()))?;
    let at = bytes.len() - CERT.len() - PREFIX;
    let over = u16::try_from(MAX_CLAIM_CERT_BYTES + 1)?.to_be_bytes();
    bytes.splice(at..at + PREFIX, over);
    bytes.extend(vec![0; MAX_CLAIM_CERT_BYTES]);
    assert!(bytes.len() <= MAX_DESKTOP_CLAIM_BYTES);
    assert_eq!(parse_claim(&bytes), Err(ClaimError::FieldLength));
    Ok(())
}


#[test]
fn identity_grammars_are_refused_on_encode_and_on_parse() -> TestResult {
    let (_, public) = new_claim_keypair(fill_a)?;
    let base = fields_for(public.clone());
    let long_tenant = "t".repeat(NAME_OVER);
    let tenants = ["-x", "a.b", "all", "", "-", long_tenant.as_str(), "\u{212a}"];
    assert!(tenants.iter().all(|tenant| claim_bytes(&ClaimFields {
        tenant: (*tenant).to_owned(),
        ..base.clone()
    }) == Err(ClaimError::Tenant)));
    let agents = ["", "-x", "_a", &"a".repeat(NAME_OVER), "a.b", "\u{212a}", "a b"];
    assert!(agents.iter().all(|agent| claim_bytes(&ClaimFields {
        agent: (*agent).to_owned(),
        ..base.clone()
    }) == Err(ClaimError::Agent)));
    let sessions = [
        "0123456789ABCDEF0123456789ABCDEF",
        "0123456789abcdef0123456789abcde\0",
        "0123456789abcdef0123456789abcde",
        "0123456789abcdef0123456789abcdef0",
    ];
    assert!(sessions.iter().all(|session| claim_bytes(&ClaimFields {
        session_id: (*session).to_owned(),
        ..base.clone()
    }) == Err(ClaimError::SessionId)));
    assert!(
        valid_claim_tenant("acme_1-x")
            && valid_claim_agent("A_b-9")
            && valid_claim_agent(&"a".repeat(NAME_MAX))
            && valid_claim_tenant(&"t".repeat(NAME_MAX))
    );
    assert!(!valid_claim_tenant("platform") && !valid_claim_tenant("PLATFORM"));
    let good = claim_bytes(&base)?;
    let tenant_at = TAG_BYTES + PREFIX + KEY + PREFIX;
    let with_byte = |at: usize, byte: u8| [set_byte(&good, at, byte), vec![0, 1, 0]].concat();
    assert_eq!(parse_claim(&with_byte(tenant_at, b'-')), Err(ClaimError::Tenant));
    assert_eq!(parse_claim(&with_byte(tenant_at, b'.')), Err(ClaimError::Tenant));
    assert_eq!(parse_claim(&with_byte(tenant_at, NON_UTF8)), Err(ClaimError::Text));
    assert_eq!(
        parse_claim(&with_byte(tenant_at + TENANT.len() + PREFIX + 1, b'.')),
        Err(ClaimError::Agent)
    );
    let session_at = tenant_at + TENANT.len() + PREFIX + AGENT.len() + PREFIX;
    assert_eq!(parse_claim(&with_byte(session_at, b'G')), Err(ClaimError::SessionId));
    assert_eq!(
        parse_claim(&with_byte(session_at + KEY + PREFIX + 1 + PREFIX + ISSUED_BYTES + PREFIX - 1, 0)),
        Err(ClaimError::FieldLength)
    );
    Ok(())
}


#[test]
fn an_unknown_consent_byte_is_refused() -> TestResult {
    let (_, public) = new_claim_keypair(fill_a)?;
    let good = claim_bytes(&fields_for(public.clone()))?;
    let consent_at = TAG_BYTES + PREFIX + KEY + PREFIX + TENANT.len() + PREFIX + AGENT.len() + PREFIX + KEY + PREFIX;
    let with_consent = |byte: u8| [set_byte(&good, consent_at, byte), vec![0, 1, 0]].concat();
    assert_eq!(parse_claim(&with_consent(0)), Err(ClaimError::Consent));
    assert_eq!(parse_claim(&with_consent(UNKNOWN_CONSENT)), Err(ClaimError::Consent));
    assert_eq!(parse_claim(&with_consent(1)).map(|claim| claim.fields.consent), Ok(Consent::Granted));
    assert_eq!(
        parse_claim(&with_consent(NOT_REQUIRED_BYTE)).map(|claim| claim.fields.consent),
        Ok(Consent::NotRequired)
    );
    Ok(())
}


#[test]
fn a_fixed_size_field_of_another_length_is_refused() -> TestResult {
    let (_, public) = new_claim_keypair(fill_a)?;
    let good = claim_bytes(&fields_for(public.clone()))?;
    let key_prefix_at = TAG_BYTES + 1;
    let short_key = set_byte(&good, key_prefix_at, SHORT_KEY);
    assert_eq!(parse_claim(&short_key), Err(ClaimError::FieldLength));
    let issued_prefix_at = TAG_BYTES + PREFIX + KEY + PREFIX + TENANT.len() + PREFIX + AGENT.len() + PREFIX + KEY + PREFIX + 1 + 1;
    let short_issued = set_byte(&good, issued_prefix_at, SHORT_ISSUED);
    assert_eq!(parse_claim(&short_issued), Err(ClaimError::FieldLength));
    Ok(())
}


#[test]
fn grant_grammars_are_pinned() -> TestResult {
    assert_eq!(MAX_GRANT_TOKEN_BYTES, TOKEN_LIMIT);
    assert!(valid_grant_token("aZ09-_") && valid_grant_token(&"a".repeat(TOKEN_LIMIT)));
    assert!(!valid_grant_token("") && !valid_grant_token(&"a".repeat(TOKEN_LIMIT + 1)) && !valid_grant_token("a=") && !valid_grant_token("a b"));
    assert!(valid_grant_password(PASSWORD));
    assert!(!valid_grant_password(&PASSWORD.to_uppercase()) && !valid_grant_password("0011") && !valid_grant_password(&format!("{PASSWORD}0")));
    Ok(())
}


#[test]
fn the_largest_grant_seals_to_the_pinned_maximum() -> TestResult {
    let (secret, claim) = pair(fill_a)?;
    let sealed = sealed_for_token(&claim, &"a".repeat(TOKEN_LIMIT))?;
    assert_eq!(sealed.len(), MAX_SEALED_BYTES);
    assert_eq!(opened_text(open_grant(&secret, &claim, &sealed))?.0.len(), TOKEN_LIMIT);
    let small = sealed_for_token(&claim, "a")?;
    assert_eq!(small.len(), MIN_SEALED_BYTES);
    let fields = ReplyFields {
        key_id: "k".repeat(KEY_ID_MAX),
        ..reply_fields(&claim, sealed)
    };
    let frame = sign_reply(&fields, &signer())?;
    assert_eq!(frame.len(), MAX_DESKTOP_REPLY_BYTES);
    assert_eq!(MAX_DESKTOP_REPLY_BYTES, ENCODED_REPLY_MAXIMUM);
    Ok(())
}


#[test]
fn a_good_reply_is_accepted_and_its_grant_opens() -> TestResult {
    let (secret, claim) = pair(fill_a)?;
    let sealed = sealed_for(&claim)?;
    let frame = sign_reply(&reply_fields(&claim, sealed.clone()), &signer())?;
    let checked = check_reply(&good_keys(), &frame, &expectation(&claim), NOW)?;
    assert_eq!(checked, sealed);
    assert_eq!(opened_text(open_grant(&secret, &claim, &checked))?.0, TOKEN);
    Ok(())
}


fn refused(keys: &TrustedKeys, frame: &[u8], claim: &ParsedClaim, now: u64) -> Option<ReplyError> {
    check_reply(keys, frame, &expectation(claim), now).err()
}


#[test]
fn a_reply_is_refused_for_every_wrong_binding() -> TestResult {
    let (_, claim) = pair(fill_a)?;
    let sealed = sealed_for(&claim)?;
    let good = reply_fields(&claim, sealed);
    let frame = sign_reply(&good, &signer())?;
    let keys = good_keys();
    let other_claim = parsed(&ClaimFields {
        issued_at: ISSUED + 1,
        ..claim.fields.clone()
    })?;
    assert!(matches!(refused(&keys, &frame, &other_claim, NOW), Some(ReplyError::Mismatch)));
    let digest = sign_reply(
        &ReplyFields {
            claim_digest: vec![0; KEY],
            ..good.clone()
        },
        &signer(),
    )?;
    assert!(matches!(refused(&keys, &digest, &claim, NOW), Some(ReplyError::Mismatch)));
    let session = sign_reply(
        &ReplyFields {
            session_id: OTHER_SESSION.to_owned(),
            ..good.clone()
        },
        &signer(),
    )?;
    assert!(matches!(refused(&keys, &session, &claim, NOW), Some(ReplyError::Session)));
    let early = sign_reply(
        &ReplyFields {
            issued_at: ISSUED - CLOCK_SKEW_SECONDS - 1,
            ..good.clone()
        },
        &signer(),
    )?;
    assert!(matches!(refused(&keys, &early, &claim, NOW), Some(ReplyError::IssuedAt)));
    let late = sign_reply(
        &ReplyFields {
            issued_at: NOW + CLOCK_SKEW_SECONDS + 1,
            ..good.clone()
        },
        &signer(),
    )?;
    assert!(matches!(refused(&keys, &late, &claim, NOW), Some(ReplyError::IssuedAt)));
    let edge = sign_reply(
        &ReplyFields {
            issued_at: ISSUED - CLOCK_SKEW_SECONDS,
            ..good.clone()
        },
        &signer(),
    )?;
    assert!(refused(&keys, &edge, &claim, NOW).is_none());
    let order_key = ReplyExpectation {
        key_id: OTHER_KEY_ID,
        session_id: SESSION,
        claim: &claim,
    };
    assert!(matches!(check_reply(&keys, &frame, &order_key, NOW), Err(ReplyError::KeyId)));
    let order_session = ReplyExpectation {
        key_id: KEY_ID,
        session_id: OTHER_SESSION,
        claim: &claim,
    };
    assert!(matches!(check_reply(&keys, &frame, &order_session, NOW), Err(ReplyError::Session)));
    Ok(())
}


#[test]
fn a_weak_key_reply_is_refused_even_past_the_parse() -> TestResult {
    let (_, claim) = pair(fill_a)?;
    let frame = sign_reply(&reply_fields(&claim, sealed_for(&claim)?), &signer())?;
    let forged: Vec<u8> = frame
        .iter()
        .take(frame.len() - REPLY_SIGNATURE_BYTES)
        .copied()
        .chain(std::iter::once(1))
        .chain(std::iter::repeat_n(0, REPLY_SIGNATURE_BYTES - 1))
        .collect();
    let identity = <[u8; SEED_LENGTH]>::try_from(
        std::iter::once(1)
            .chain(std::iter::repeat_n(0, SEED_LENGTH - 1))
            .collect::<Vec<u8>>()
            .as_slice(),
    )?;
    let weak = TrustedKey {
        public_key: ed25519_dalek::VerifyingKey::from_bytes(&identity)?,
        ..trusted(KeyClass::Sensitive, Some(&["open_desktop"]), SENSITIVE_SEED, u64::MAX)
    };
    assert!(matches!(
        refused(&keys_with(weak), &forged, &claim, NOW),
        Some(ReplyError::Key(CommandError::BadSignature))
    ));
    Ok(())
}


#[test]
fn a_reply_from_a_key_that_may_not_open_a_desktop_is_refused() -> TestResult {
    let (_, claim) = pair(fill_a)?;
    let frame = sign_reply(&reply_fields(&claim, sealed_for(&claim)?), &signer())?;
    let routine = keys_with(trusted(KeyClass::Routine, None, SENSITIVE_SEED, u64::MAX));
    assert!(matches!(
        refused(&routine, &frame, &claim, NOW),
        Some(ReplyError::Key(CommandError::SensitiveActionNeedsSensitiveKey))
    ));
    let unscoped = keys_with(trusted(KeyClass::Sensitive, None, SENSITIVE_SEED, u64::MAX));
    assert!(matches!(
        refused(&unscoped, &frame, &claim, NOW),
        Some(ReplyError::Key(CommandError::ActionOutOfScope(_)))
    ));
    let shared = keys_with(trusted(KeyClass::Sensitive, Some(&["open_desktop", "ping"]), SENSITIVE_SEED, u64::MAX));
    assert!(matches!(
        refused(&shared, &frame, &claim, NOW),
        Some(ReplyError::Key(CommandError::ActionOutOfScope(_)))
    ));
    let other_scope = keys_with(trusted(KeyClass::Sensitive, Some(&["open_shell"]), SENSITIVE_SEED, u64::MAX));
    assert!(matches!(
        refused(&other_scope, &frame, &claim, NOW),
        Some(ReplyError::Key(CommandError::ActionOutOfScope(_)))
    ));
    let other_key = keys_with(trusted(KeyClass::Sensitive, Some(&["open_desktop"]), OTHER_SEED, u64::MAX));
    assert!(matches!(
        refused(&other_key, &frame, &claim, NOW),
        Some(ReplyError::Key(CommandError::BadSignature))
    ));
    let expired = keys_with(trusted(KeyClass::Sensitive, Some(&["open_desktop"]), SENSITIVE_SEED, NOW - 1));
    assert!(matches!(
        refused(&expired, &frame, &claim, NOW),
        Some(ReplyError::Key(CommandError::KeyOutsideValidity))
    ));
    let mut revoked = trusted(KeyClass::Sensitive, Some(&["open_desktop"]), SENSITIVE_SEED, u64::MAX);
    revoked.revoked = true;
    assert!(matches!(
        refused(&keys_with(revoked), &frame, &claim, NOW),
        Some(ReplyError::Key(CommandError::KeyRevoked))
    ));
    let unknown = TrustedKeys { keys: BTreeMap::new() };
    assert!(matches!(refused(&unknown, &frame, &claim, NOW), Some(ReplyError::UnknownKey)));
    Ok(())
}


#[test]
fn a_reply_under_the_command_context_or_another_key_is_refused() -> TestResult {
    let (_, claim) = pair(fill_a)?;
    let fields = reply_fields(&claim, sealed_for(&claim)?);
    let message = reply_bytes(&fields)?;
    let under_context = signing_key(SENSITIVE_SEED).sign(&signing_message(&message)).to_bytes();
    let frame = [message.clone(), under_context.to_vec()].concat();
    assert!(matches!(
        refused(&good_keys(), &frame, &claim, NOW),
        Some(ReplyError::Key(CommandError::BadSignature))
    ));
    let by_wrong_key = sign_reply(&fields, &memory_signer(signing_key(WRONG_KEY_SEED)))?;
    assert!(matches!(
        refused(&good_keys(), &by_wrong_key, &claim, NOW),
        Some(ReplyError::Key(CommandError::BadSignature))
    ));
    Ok(())
}


#[test]
fn a_reply_frame_is_not_a_command_envelope() -> TestResult {
    let (_, claim) = pair(fill_a)?;
    let frame = sign_reply(&reply_fields(&claim, sealed_for(&claim)?), &signer())?;
    let ready = setup()?;
    assert!(verify_command(&ready.verifier, &frame, NOW).is_err());
    Ok(())
}


#[test]
fn a_command_signature_is_not_a_reply() -> TestResult {
    let (_, claim) = pair(fill_a)?;
    let message = reply_bytes(&reply_fields(&claim, sealed_for(&claim)?))?;
    let command = crate::common::command(1, Action::Ping);
    let envelope = sign_command(&command, KEY_ID, &signer())?;
    let signature = envelope.split_at_checked(envelope.len() - REPLY_SIGNATURE_BYTES).ok_or("short")?.1;
    let frame = [message, signature.to_vec()].concat();
    assert!(refused(&good_keys(), &frame, &claim, NOW).is_some());
    Ok(())
}


#[test]
fn malformed_reply_frames_are_refused() -> TestResult {
    let (_, claim) = pair(fill_a)?;
    let fields = reply_fields(&claim, sealed_for(&claim)?);
    let frame = sign_reply(&fields, &signer())?;
    let keys = good_keys();
    assert!(matches!(
        refused(&keys, &vec![0; MAX_DESKTOP_REPLY_BYTES + 1], &claim, NOW),
        Some(ReplyError::TooLarge)
    ));
    assert!(matches!(refused(&keys, &flipped(&frame, 0), &claim, NOW), Some(ReplyError::Tag)));
    assert!(matches!(refused(&keys, &[], &claim, NOW), Some(ReplyError::Tag)));
    assert!(matches!(refused(&keys, REPLY_TAG, &claim, NOW), Some(ReplyError::Tag)));
    assert!(refused(&keys, drop_last(&frame)?, &claim, NOW).is_some());
    assert!((0..frame.len()).all(|index| refused(&keys, &flipped(&frame, index), &claim, NOW).is_some()));
    let message = reply_bytes(&fields)?;
    let trailing = [message.clone(), vec![0]].concat();
    let signed_trailing = [trailing.clone(), signer()(&trailing).map_err(|_| "signer")?].concat();
    assert!(matches!(
        refused(&keys, &signed_trailing, &claim, NOW),
        Some(ReplyError::Field(ClaimError::TrailingBytes))
    ));
    let short = drop_last(&message)?.to_vec();
    let signed_short = [short.clone(), signer()(&short).map_err(|_| "signer")?].concat();
    assert!(matches!(
        refused(&keys, &signed_short, &claim, NOW),
        Some(ReplyError::Field(ClaimError::FieldLength))
    ));
    Ok(())
}


#[test]
fn reply_signing_refuses_bad_inputs() -> TestResult {
    let (_, claim) = pair(fill_a)?;
    let fields = reply_fields(&claim, sealed_for(&claim)?);
    let failing: Box<SignerFn> = Box::new(|_| Err("no key".into()));
    assert!(matches!(sign_reply(&fields, &failing), Err(ReplyError::Signer)));
    let short: Box<SignerFn> = Box::new(|_| Ok(vec![0; REPLY_SIGNATURE_BYTES - 1]));
    assert!(matches!(sign_reply(&fields, &short), Err(ReplyError::SignatureLength)));
    let no_key_id = ReplyFields {
        key_id: String::new(),
        ..fields.clone()
    };
    assert!(matches!(
        sign_reply(&no_key_id, &signer()),
        Err(ReplyError::Field(ClaimError::FieldLength))
    ));
    let tiny = ReplyFields {
        sealed: vec![0; MIN_SEALED_BYTES - 1],
        ..fields
    };
    assert!(matches!(sign_reply(&tiny, &signer()), Err(ReplyError::Field(ClaimError::FieldLength))));
    Ok(())
}


#[test]
fn no_error_or_debug_text_holds_a_secret() -> TestResult {
    let (secret, claim) = pair(fill_a)?;
    let marked = format!("{MARKER}-token");
    let sealed = seal_grant(&claim, &grant(&marked), fill_b)?;
    let mut wrong = claim.clone();
    wrong.fields.tenant = "other".to_owned();
    let open_error = open_grant(&secret, &wrong, &sealed).err().ok_or("opened")?;
    let bad_claim = parse_claim(&[claim.signed.clone(), MARKER.as_bytes().to_vec()].concat())
        .err()
        .ok_or("parsed")?;
    let marked_tenant = encode_claim(
        &ClaimFields {
            tenant: format!("{MARKER}.x"),
            ..claim.fields.clone()
        },
        &signature(),
    )
    .err()
    .ok_or("encoded")?;
    let seal_error = seal_grant(
        &claim,
        &Grant {
            device_token: Zeroizing::new(format!("{marked} ")),
            password: Zeroizing::new(PASSWORD.to_owned()),
        },
        fill_b,
    )
    .err()
    .ok_or("sealed")?;
    let reply_error = refused(&good_keys(), MARKER.as_bytes(), &claim, NOW).ok_or("accepted")?;
    let texts = [
        format!("{open_error} {open_error:?}"),
        format!("{bad_claim} {bad_claim:?}"),
        format!("{marked_tenant} {marked_tenant:?}"),
        format!("{seal_error} {seal_error:?}"),
        format!("{reply_error} {reply_error:?}"),
        format!("{claim:?}"),
    ];
    assert!(texts.iter().all(|text| !text.contains(MARKER) && !text.contains(PASSWORD)));
    Ok(())
}


fn plaintext(token: &[u8], password: &[u8]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    Ok([
        vec![0, u8::try_from(token.len())?],
        token.to_vec(),
        vec![0, u8::try_from(password.len())?],
        password.to_vec(),
    ]
    .concat())
}


#[test]
fn the_plaintext_of_a_grant_is_checked_again_after_opening() -> TestResult {
    let good = grant_of(&plaintext(TOKEN.as_bytes(), PASSWORD.as_bytes())?).map_err(|_| "good")?;
    assert_eq!(good.device_token.as_str(), TOKEN);
    let bad_token = grant_of(&plaintext(b"a b", PASSWORD.as_bytes())?);
    let bad_password = grant_of(&plaintext(TOKEN.as_bytes(), PASSWORD.to_uppercase().as_bytes())?);
    let trailing = grant_of(&[plaintext(TOKEN.as_bytes(), PASSWORD.as_bytes())?, vec![0]].concat());
    let not_utf8 = grant_of(&plaintext(&[NON_UTF8], PASSWORD.as_bytes())?);
    assert!([bad_token, bad_password, trailing, not_utf8].iter().all(Result::is_err));
    Ok(())
}


#[test]
fn field_framing_arithmetic_is_pinned() -> TestResult {
    assert_eq!(field_bytes(1), PREFIX + 1);
    Ok(())
}


#[test]
fn a_reply_with_a_short_claim_hash_cannot_be_framed() -> TestResult {
    let (_, claim) = pair(fill_a)?;
    let fields = ReplyFields {
        claim_digest: vec![0; KEY - 1],
        ..reply_fields(&claim, sealed_for(&claim)?)
    };
    assert!(matches!(sign_reply(&fields, &signer()), Err(ReplyError::Field(ClaimError::FieldLength))));
    Ok(())
}
