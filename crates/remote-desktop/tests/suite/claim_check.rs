use crate::claim_support::{
    agent_uri, build_claim, built_with_signature, claim_for, issue_leaf, make_authority, new_env, spec_for, Env, Leaf, AGENT, OTHER_AGENT,
    SERIAL_BYTES, SESSION_ONE, TENANT,
};
use crate::common::types::TestResult;
use crate::common::NOW;
use agent_channel::model::{Revocations, DESKTOP_REPLY_SECONDS};
use agent_command::desktop_claim::{Consent, MAX_DESKTOP_CLAIM_BYTES};
use remote_desktop::claim_check::{check_claim, leaf_chains, parse_subject, signature_holds, trust_anchors, within_window};
use remote_desktop::claim_model::{Refusal, Subject, Verification};
use remote_desktop::model::CLOCK_SKEW_SECONDS;
use rustls_pki_types::CertificateDer;


const SERIAL: u64 = 0x1234_5678;


const GARBAGE: u8 = 7;


const GARBAGE_LENGTH: usize = 64;


const OVERSIZE: usize = MAX_DESKTOP_CLAIM_BYTES + 1;


const PAST_EDGE: u64 = 10;


const PAST_OVER: u64 = 11;


const FUTURE_OVER: u64 = 6;


const FUTURE_FAR: u64 = 11;


fn verification(env: &Env) -> Result<Verification, Box<dyn std::error::Error>> {
    let authority = vec![CertificateDer::from(env.authority.der.clone())];
    Ok(Verification {
        anchors: trust_anchors(&authority)?,
        revocations: env.revocations.subscribe(),
    })
}


fn subject() -> Result<Subject, Box<dyn std::error::Error>> {
    Ok(parse_subject(&format!("desktop.claim.{TENANT}.{AGENT}"))?)
}


fn refusal_of(env: &Env, payload: &[u8]) -> Result<Refusal, Box<dyn std::error::Error>> {
    check_claim(&verification(env)?, &subject()?, payload, NOW)
        .err()
        .ok_or_else(|| "the claim was accepted".into())
}


fn leaf_for(env: &Env, tenant: &str, agent: &str) -> Result<Leaf, Box<dyn std::error::Error>> {
    issue_leaf(&env.authority, &spec_for(tenant, agent))
}


#[test]
fn the_subject_is_four_tokens_with_a_core_tenant_and_a_claim_agent() -> TestResult {
    assert!(parse_subject("desktop.claim.acme.pc-1").is_ok());
    [
        "desktop.claim.acme",
        "desktop.claim.acme.pc-1.x",
        "shell.claim.acme.pc-1",
        "desktop.other.acme.pc-1",
        "desktop.claim.-x.pc-1",
    ]
    .iter()
    .for_each(|text| assert!(matches!(parse_subject(text), Err(Refusal::Subject)), "{text}"));
    assert!(matches!(parse_subject("desktop.claim.acme.-pc"), Err(Refusal::Subject)));
    assert!(matches!(parse_subject("desktop.claim.acme."), Err(Refusal::Subject)));
    Ok(())
}


#[test]
fn a_valid_claim_passes_every_check() -> TestResult {
    let env = new_env()?;
    let leaf = leaf_for(&env, TENANT, AGENT)?;
    let built = build_claim(&claim_for(&leaf, SESSION_ONE))?;
    let checked = check_claim(&verification(&env)?, &subject()?, &built.payload, NOW)?;
    assert_eq!(checked.claim.fields.session_id, SESSION_ONE);
    Ok(())
}


#[test]
fn an_oversized_claim_is_refused_before_any_decode() -> TestResult {
    let env = new_env()?;
    let payload = vec![GARBAGE; OVERSIZE];
    assert!(matches!(refusal_of(&env, &payload)?, Refusal::Size));
    Ok(())
}


#[test]
fn bad_grammar_is_refused() -> TestResult {
    let env = new_env()?;
    assert!(matches!(refusal_of(&env, &[GARBAGE; GARBAGE_LENGTH])?, Refusal::Grammar(_)));
    Ok(())
}


#[test]
fn a_leaf_of_another_authority_is_refused() -> TestResult {
    let env = new_env()?;
    let other = make_authority()?;
    let leaf = issue_leaf(&other, &spec_for(TENANT, AGENT))?;
    let built = build_claim(&claim_for(&leaf, SESSION_ONE))?;
    assert!(matches!(refusal_of(&env, &built.payload)?, Refusal::Chain));
    Ok(())
}


#[test]
fn an_expired_leaf_is_refused() -> TestResult {
    let env = new_env()?;
    let mut spec = spec_for(TENANT, AGENT);
    spec.expired = true;
    let leaf = issue_leaf(&env.authority, &spec)?;
    let built = build_claim(&claim_for(&leaf, SESSION_ONE))?;
    assert!(matches!(refusal_of(&env, &built.payload)?, Refusal::Chain));
    Ok(())
}


#[test]
fn a_leaf_without_the_client_auth_usage_is_refused() -> TestResult {
    let env = new_env()?;
    let mut spec = spec_for(TENANT, AGENT);
    spec.client_auth = false;
    let leaf = issue_leaf(&env.authority, &spec)?;
    let built = build_claim(&claim_for(&leaf, SESSION_ONE))?;
    assert!(matches!(refusal_of(&env, &built.payload)?, Refusal::Chain));
    Ok(())
}


#[test]
fn a_revoked_serial_is_refused_and_a_reload_is_seen() -> TestResult {
    let env = new_env()?;
    let mut spec = spec_for(TENANT, AGENT);
    spec.serial = Some(SERIAL);
    let leaf = issue_leaf(&env.authority, &spec)?;
    let built = build_claim(&claim_for(&leaf, SESSION_ONE))?;
    let checked = verification(&env)?;
    assert!(check_claim(&checked, &subject()?, &built.payload, NOW).is_ok());
    let canonical = format!("{SERIAL:x}");
    let revoked = Revocations {
        serials: std::iter::once(canonical).collect(),
    };
    env.revocations.send_replace(revoked);
    assert!(matches!(check_claim(&checked, &subject()?, &built.payload, NOW), Err(Refusal::Revoked)));
    assert_eq!(SERIAL_BYTES, SERIAL.to_be_bytes().len());
    Ok(())
}


#[test]
fn a_leaf_with_no_identity_name_is_refused() -> TestResult {
    let env = new_env()?;
    let mut spec = spec_for(TENANT, AGENT);
    spec.uris = Vec::new();
    let leaf = issue_leaf(&env.authority, &spec)?;
    let built = build_claim(&claim_for(&leaf, SESSION_ONE))?;
    assert!(matches!(refusal_of(&env, &built.payload)?, Refusal::Identity));
    Ok(())
}


#[test]
fn the_certificate_must_name_the_subject_tenant_and_agent() -> TestResult {
    let env = new_env()?;
    let other_agent = leaf_for(&env, TENANT, OTHER_AGENT)?;
    let mut agent_claim = claim_for(&other_agent, SESSION_ONE);
    agent_claim.agent = AGENT.to_owned();
    assert!(matches!(refusal_of(&env, &build_claim(&agent_claim)?.payload)?, Refusal::Identity));
    let other_tenant = leaf_for(&env, "globex", AGENT)?;
    let mut tenant_claim = claim_for(&other_tenant, SESSION_ONE);
    tenant_claim.tenant = TENANT.to_owned();
    assert!(matches!(refusal_of(&env, &build_claim(&tenant_claim)?.payload)?, Refusal::Identity));
    Ok(())
}


#[test]
fn the_signed_fields_must_name_the_subject_too() -> TestResult {
    let env = new_env()?;
    let leaf = leaf_for(&env, TENANT, AGENT)?;
    let mut tenant_claim = claim_for(&leaf, SESSION_ONE);
    tenant_claim.tenant = "globex".to_owned();
    assert!(matches!(refusal_of(&env, &build_claim(&tenant_claim)?.payload)?, Refusal::Identity));
    let mut agent_claim = claim_for(&leaf, SESSION_ONE);
    agent_claim.agent = OTHER_AGENT.to_owned();
    assert!(matches!(refusal_of(&env, &build_claim(&agent_claim)?.payload)?, Refusal::Identity));
    assert_eq!(agent_uri(TENANT, AGENT), "urn:ostyr:agent:acme:pc-1");
    Ok(())
}


#[test]
fn a_wrong_signature_or_a_changed_field_is_refused() -> TestResult {
    let env = new_env()?;
    let leaf = leaf_for(&env, TENANT, AGENT)?;
    let second_key = leaf_for(&env, TENANT, AGENT)?;
    let spec = claim_for(&leaf, SESSION_ONE);
    let foreign = claim_for(&second_key, SESSION_ONE);
    assert!(matches!(refusal_of(&env, &built_with_signature(&spec, &foreign)?)?, Refusal::Signature));
    let mut changed = claim_for(&leaf, SESSION_ONE);
    changed.consent = Consent::NotRequired;
    assert!(matches!(refusal_of(&env, &built_with_signature(&changed, &spec)?)?, Refusal::Signature));
    Ok(())
}


#[test]
fn only_the_p256_scheme_is_accepted_for_the_claim_signature() -> TestResult {
    let env = new_env()?;
    let mut spec = spec_for(TENANT, AGENT);
    spec.ed25519 = true;
    let leaf = issue_leaf(&env.authority, &spec)?;
    let built = build_claim(&claim_for(&leaf, SESSION_ONE))?;
    assert!(matches!(refusal_of(&env, &built.payload)?, Refusal::Signature));
    Ok(())
}


#[test]
fn the_issued_at_window_is_the_reply_window_back_and_the_skew_forward() -> TestResult {
    assert_eq!(DESKTOP_REPLY_SECONDS, PAST_EDGE);
    assert!(within_window(NOW - PAST_EDGE, NOW));
    assert!(within_window(NOW + CLOCK_SKEW_SECONDS, NOW));
    assert!(!within_window(NOW - PAST_OVER, NOW));
    assert!(!within_window(NOW + FUTURE_OVER, NOW));
    let env = new_env()?;
    let leaf = leaf_for(&env, TENANT, AGENT)?;
    let mut past = claim_for(&leaf, SESSION_ONE);
    past.issued_at = NOW - PAST_OVER;
    assert!(matches!(refusal_of(&env, &build_claim(&past)?.payload)?, Refusal::Window));
    let mut future = claim_for(&leaf, SESSION_ONE);
    future.issued_at = NOW + FUTURE_FAR;
    assert!(matches!(refusal_of(&env, &build_claim(&future)?.payload)?, Refusal::Window));
    Ok(())
}


#[test]
fn garbage_certificates_fail_inside_the_helpers() -> TestResult {
    let env = new_env()?;
    let leaf = leaf_for(&env, TENANT, AGENT)?;
    let built = build_claim(&claim_for(&leaf, SESSION_ONE))?;
    let garbage = CertificateDer::from(vec![GARBAGE; GARBAGE_LENGTH]);
    assert!(leaf_chains(&verification(&env)?, &garbage, NOW).is_err());
    assert!(signature_holds(&garbage, &built.parsed).is_err());
    assert!(trust_anchors(&[garbage]).is_err());
    Ok(())
}
