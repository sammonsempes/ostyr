use crate::support::{
    agent_uri, build_claim, claim_for, issue_leaf, make_authority, new_env, signed_by_other, spec_for, Env, Leaf, AGENT, NOW, OTHER_AGENT,
    OTHER_TENANT, SERIAL_BYTES, SESSION, TENANT,
};
use crate::types::TestResult;
use agent_channel::model::Revocations;
use agent_command::shell_claim::MAX_SHELL_CLAIM_BYTES;
use remote_shell::claim_check::{
    check_claim, leaf_chains, parse_subject, signature_holds, trust_anchors, within_window, CLAIM_SKEW_SECONDS, CLAIM_WINDOW_SECONDS,
};
use remote_shell::claim_model::{Refusal, Subject, Verification};
use rustls_pki_types::CertificateDer;


const SERIAL: u64 = 0x1234_5678;


const HEX_PER_BYTE: usize = 2;


const GARBAGE: u8 = 7;


const GARBAGE_LENGTH: usize = 64;


const OVERSIZE: usize = MAX_SHELL_CLAIM_BYTES + 1;


fn verification(env: &Env) -> Result<Verification, Box<dyn std::error::Error>> {
    let authority = vec![CertificateDer::from(env.authority.der.clone())];
    Ok(Verification {
        anchors: trust_anchors(&authority)?,
        revocations: env.revocations.subscribe(),
    })
}


fn subject() -> Result<Subject, Box<dyn std::error::Error>> {
    Ok(parse_subject(&format!("shell.claim.{TENANT}.{AGENT}"))?)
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
    assert!(parse_subject("shell.claim.acme.pc-1").is_ok());
    [
        "shell.claim.acme",
        "shell.claim.acme.pc-1.x",
        "desktop.claim.acme.pc-1",
        "shell.other.acme.pc-1",
        "shell.claim.-x.pc-1",
        "shell.claim.acme.-pc",
        "shell.claim.acme.",
    ]
    .iter()
    .for_each(|text| assert!(matches!(parse_subject(text), Err(Refusal::Subject)), "{text}"));
    Ok(())
}


#[test]
fn a_valid_claim_passes_every_check() -> TestResult {
    let env = new_env()?;
    let leaf = leaf_for(&env, TENANT, AGENT)?;
    let built = build_claim(&claim_for(&leaf, SESSION))?;
    let checked = check_claim(&verification(&env)?, &subject()?, &built.payload, NOW)?;
    assert_eq!(checked.claim.fields.session_id, SESSION);
    Ok(())
}


#[test]
fn an_oversized_claim_is_refused_before_any_decode() -> TestResult {
    let env = new_env()?;
    assert!(matches!(refusal_of(&env, &vec![GARBAGE; OVERSIZE])?, Refusal::Size));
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
    let leaf = issue_leaf(&make_authority()?, &spec_for(TENANT, AGENT))?;
    let built = build_claim(&claim_for(&leaf, SESSION))?;
    assert!(matches!(refusal_of(&env, &built.payload)?, Refusal::Chain));
    Ok(())
}


#[test]
fn a_leaf_without_client_auth_or_expired_is_refused() -> TestResult {
    let env = new_env()?;
    let mut no_usage = spec_for(TENANT, AGENT);
    no_usage.client_auth = false;
    let mut expired = spec_for(TENANT, AGENT);
    expired.expired = true;
    [no_usage, expired].iter().try_for_each(|spec| -> TestResult {
        let leaf = issue_leaf(&env.authority, spec)?;
        let built = build_claim(&claim_for(&leaf, SESSION))?;
        assert!(matches!(refusal_of(&env, &built.payload)?, Refusal::Chain));
        Ok(())
    })
}


#[test]
fn a_revoked_serial_is_refused() -> TestResult {
    let env = new_env()?;
    let mut spec = spec_for(TENANT, AGENT);
    spec.serial = Some(SERIAL);
    let leaf = issue_leaf(&env.authority, &spec)?;
    let built = build_claim(&claim_for(&leaf, SESSION))?;
    check_claim(&verification(&env)?, &subject()?, &built.payload, NOW)?;
    let serial: String = SERIAL.to_be_bytes().iter().map(|byte| format!("{byte:02x}")).collect();
    assert_eq!(serial.len(), SERIAL_BYTES * HEX_PER_BYTE);
    env.revocations.send_replace(Revocations {
        serials: [serial.trim_start_matches('0').to_owned()].into_iter().collect(),
    });
    let revoked = refusal_of(&env, &built.payload)?;
    assert!(matches!(revoked, Refusal::Revoked), "{revoked:?}");
    Ok(())
}


#[test]
fn another_agent_or_tenant_identity_is_refused() -> TestResult {
    let env = new_env()?;
    let other_agent = leaf_for(&env, TENANT, OTHER_AGENT)?;
    let other_tenant = leaf_for(&env, OTHER_TENANT, AGENT)?;
    let no_name = issue_leaf(
        &env.authority,
        &crate::support::LeafSpec {
            uris: Vec::new(),
            ..spec_for(TENANT, AGENT)
        },
    )?;
    [&other_agent, &other_tenant, &no_name].iter().try_for_each(|leaf| -> TestResult {
        let built = build_claim(&claim_for(leaf, SESSION))?;
        assert!(matches!(refusal_of(&env, &built.payload)?, Refusal::Identity));
        Ok(())
    })?;
    let own = leaf_for(&env, TENANT, AGENT)?;
    let mut wrong_agent_field = claim_for(&own, SESSION);
    wrong_agent_field.agent = OTHER_AGENT.to_owned();
    let mut wrong_tenant_field = claim_for(&own, SESSION);
    wrong_tenant_field.tenant = OTHER_TENANT.to_owned();
    [wrong_agent_field, wrong_tenant_field].iter().try_for_each(|spec| -> TestResult {
        let built = build_claim(spec)?;
        assert!(matches!(refusal_of(&env, &built.payload)?, Refusal::Identity));
        Ok(())
    })
}


#[test]
fn a_signature_by_another_key_or_scheme_is_refused() -> TestResult {
    let env = new_env()?;
    let own = leaf_for(&env, TENANT, AGENT)?;
    let other = leaf_for(&env, TENANT, AGENT)?;
    let forged = signed_by_other(&claim_for(&own, SESSION), &other)?;
    assert!(matches!(refusal_of(&env, &forged)?, Refusal::Signature));
    let mut spec = spec_for(TENANT, AGENT);
    spec.ed25519 = true;
    let edwards = issue_leaf(&env.authority, &spec)?;
    let built = build_claim(&claim_for(&edwards, SESSION))?;
    assert!(matches!(refusal_of(&env, &built.payload)?, Refusal::Signature));
    let leaf = CertificateDer::from(own.der.clone());
    assert!(signature_holds(&leaf, &build_claim(&claim_for(&own, SESSION))?.parsed).is_ok());
    Ok(())
}


#[test]
fn the_window_edges_are_exact() -> TestResult {
    assert!(within_window(NOW - CLAIM_WINDOW_SECONDS, NOW));
    assert!(!within_window(NOW - CLAIM_WINDOW_SECONDS - 1, NOW));
    assert!(within_window(NOW + CLAIM_SKEW_SECONDS, NOW));
    assert!(!within_window(NOW + CLAIM_SKEW_SECONDS + 1, NOW));
    Ok(())
}


#[test]
fn a_stale_or_future_claim_is_refused() -> TestResult {
    let env = new_env()?;
    let leaf = leaf_for(&env, TENANT, AGENT)?;
    [NOW - CLAIM_WINDOW_SECONDS - 1, NOW + CLAIM_SKEW_SECONDS + 1]
        .iter()
        .try_for_each(|issued_at| -> TestResult {
            let mut spec = claim_for(&leaf, SESSION);
            spec.issued_at = *issued_at;
            let built = build_claim(&spec)?;
            assert!(matches!(refusal_of(&env, &built.payload)?, Refusal::Window));
            Ok(())
        })
}


#[test]
fn chain_checks_hold_on_garbage_certificates() -> TestResult {
    let env = new_env()?;
    let garbage = CertificateDer::from(vec![GARBAGE; GARBAGE_LENGTH]);
    assert!(leaf_chains(&verification(&env)?, &garbage, NOW).is_err());
    assert!(trust_anchors(&[garbage]).is_err());
    assert!(agent_uri(TENANT, AGENT).starts_with("urn:ostyr:agent:"));
    Ok(())
}
