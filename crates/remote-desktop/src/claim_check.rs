use crate::claim_model::{Checked, Refusal, Subject, Verification, SUBJECT_FIRST, SUBJECT_SECOND, SUBJECT_SEPARATOR};
use crate::model::CLOCK_SKEW_SECONDS;
use agent_channel::identity::{identity_from_certificate, serial_from_certificate};
use agent_channel::model::DESKTOP_REPLY_SECONDS;
use agent_channel::revocation::is_revoked;
use agent_command::desktop_claim::{parse_claim, valid_claim_agent, ParsedClaim, MAX_DESKTOP_CLAIM_BYTES};
use core_pg::scope::{tenant_of, tenant_scope};
use rustls_pki_types::{CertificateDer, TrustAnchor, UnixTime};
use std::time::Duration;
use webpki::ring::ECDSA_P256_SHA256;
use webpki::{anchor_from_trusted_cert, EndEntityCert, KeyUsage, ALL_VERIFICATION_ALGS};


/// The one signature scheme of a claim: the agent keys are P-256, and a claim signature is the DER form the TLS key signer writes.
pub const CLAIM_SIGNATURE_SCHEME: &str = "ECDSA_NISTP256_SHA256";


/// The client authentication extended key usage, 1.3.6.1.5.5.7.3.2: the leaf must carry it, an absent usage is refused.
pub const CLIENT_AUTH_OID: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02];


/// `desktop.claim.<tenant>.<agent>`: exactly four tokens, the tenant in the core grammar and the agent in the claim grammar.
pub fn parse_subject(subject: &str) -> Result<Subject, Refusal> {
    let tokens: Vec<&str> = subject.split(SUBJECT_SEPARATOR).collect();
    match tokens.as_slice() {
        [SUBJECT_FIRST, SUBJECT_SECOND, tenant, agent] if valid_claim_agent(agent) => {
            let scope = tenant_scope(tenant).map_err(|_refused| Refusal::Subject)?;
            Ok(Subject {
                scope,
                agent: (*agent).to_owned(),
            })
        }
        _ => Err(Refusal::Subject),
    }
}


/// The authority certificate as a trust anchor, built once; a certificate webpki cannot use is refused at start.
pub fn trust_anchors(authority: &[CertificateDer<'static>]) -> Result<Vec<TrustAnchor<'static>>, webpki::Error> {
    authority
        .iter()
        .map(|certificate| anchor_from_trusted_cert(certificate).map(|anchor| anchor.to_owned()))
        .collect()
}


/// The leaf chains to the authority at `now` with the client-auth usage; the chain algorithms are the ones the TLS verifier accepts.
pub fn leaf_chains(verification: &Verification, leaf: &CertificateDer<'_>, now: u64) -> Result<(), webpki::Error> {
    let certificate = EndEntityCert::try_from(leaf)?;
    certificate
        .verify_for_usage(
            ALL_VERIFICATION_ALGS,
            &verification.anchors,
            &[],
            UnixTime::since_unix_epoch(Duration::from_secs(now)),
            KeyUsage::required(CLIENT_AUTH_OID),
            None,
            None,
        )
        .map(|_path| ())
}


/// The claim signature over the signed slice with the leaf's key, ECDSA P-256 only.
pub fn signature_holds(leaf: &CertificateDer<'_>, claim: &ParsedClaim) -> Result<(), webpki::Error> {
    EndEntityCert::try_from(leaf)?.verify_signature(ECDSA_P256_SHA256, &claim.signed, &claim.signature)
}


/// The claim is no older than the reply window and no more than the skew in the future.
pub fn within_window(issued_at: u64, now: u64) -> bool {
    issued_at >= now.saturating_sub(DESKTOP_REPLY_SECONDS) && issued_at <= now.saturating_add(CLOCK_SKEW_SECONDS)
}


/// Serial first, then the subject's identity: a certificate whose serial or names cannot be read is refused as a wrong identity.
pub fn leaf_facts(leaf: &CertificateDer<'_>) -> Result<(String, agent_channel::model::Identity), agent_channel::error::IdentityError> {
    Ok((serial_from_certificate(leaf)?, identity_from_certificate(leaf)?))
}


/// The ordered checks that need no database: size, grammar, chain, revocation, identity, signature, window; the first failure is the refusal.
pub fn check_claim(verification: &Verification, subject: &Subject, payload: &[u8], now: u64) -> Result<Checked, Refusal> {
    if payload.len() > MAX_DESKTOP_CLAIM_BYTES {
        Err(Refusal::Size)?;
    }
    let claim = parse_claim(payload)?;
    let leaf = CertificateDer::from(claim.fields.certificate.as_slice());
    leaf_chains(verification, &leaf, now).map_err(|_refused| Refusal::Chain)?;
    let (serial, identity) = leaf_facts(&leaf).map_err(|_refused| Refusal::Identity)?;
    if is_revoked(&verification.revocations.borrow(), &serial) {
        Err(Refusal::Revoked)?;
    }
    let tenant = tenant_of(&subject.scope);
    let named =
        identity.tenant == tenant && identity.agent_id == subject.agent && claim.fields.tenant == tenant && claim.fields.agent == subject.agent;
    if !named {
        Err(Refusal::Identity)?;
    }
    signature_holds(&leaf, &claim).map_err(|_refused| Refusal::Signature)?;
    if !within_window(claim.fields.issued_at, now) {
        Err(Refusal::Window)?;
    }
    Ok(Checked {
        subject: subject.clone(),
        claim,
    })
}
