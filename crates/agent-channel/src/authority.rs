//! The agent authorities of the server: which are in force at the start, and which one signed each agent seen since.
use crate::error::ChannelError;
use crate::model::{AgentAuthorities, AgentAuthority, Identity, SeenAgents, Sighting};
use crate::tls::{store_of, verifier_of};
use data_encoding::HEXLOWER;
use ring::digest::{digest, SHA256};
use rustls_pki_types::{CertificateDer, UnixTime};
use std::path::Path;
use std::sync::{Mutex, PoisonError};
use time::OffsetDateTime;
use x509_parser::parse_x509_certificate;


/// SHA-256 of the certificate as sent, 64 lowercase hexadecimal digits: what `issue-agent.sh` writes in its ledger.
pub fn fingerprint_of(certificate: &CertificateDer<'_>) -> String {
    HEXLOWER.encode(digest(&SHA256, certificate.as_ref()).as_ref())
}


pub fn end_of(path: &Path, certificate: &CertificateDer<'_>) -> Result<OffsetDateTime, ChannelError> {
    let (_, parsed) = parse_x509_certificate(certificate.as_ref()).map_err(|source| ChannelError::UnreadableAgentCa {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(parsed.validity().not_after.to_datetime())
}


/// An ended authority is left out beside one in force, and kept when all have ended: rustls never looks at the end of an anchor.
pub fn authorities_in_force(
    path: &Path,
    certificates: Vec<CertificateDer<'static>>,
    now: OffsetDateTime,
) -> Result<Vec<CertificateDer<'static>>, ChannelError> {
    let ends = certificates
        .iter()
        .map(|certificate| end_of(path, certificate))
        .collect::<Result<Vec<_>, _>>()?;
    let all_ended = ends.iter().all(|end| *end < now);
    Ok(certificates
        .into_iter()
        .zip(ends)
        .filter(|(certificate, end)| keep_authority(certificate, *end, now, all_ended))
        .map(|(certificate, _)| certificate)
        .collect())
}


pub fn keep_authority(certificate: &CertificateDer<'_>, end: OffsetDateTime, now: OffsetDateTime, all_ended: bool) -> bool {
    let ended = end < now;
    let kept = !ended || all_ended;
    if ended {
        let authority = fingerprint_of(certificate);
        tracing::warn!(%authority, %end, kept, "agent authority ended");
    }
    kept
}


/// Each authority with a verifier of its own; at most `limit` agents are told.
pub fn authorities_of(certificates: &[CertificateDer<'static>], limit: usize) -> Result<AgentAuthorities, ChannelError> {
    let authorities = certificates
        .iter()
        .map(|certificate| {
            Ok(AgentAuthority {
                fingerprint: fingerprint_of(certificate),
                verifier: verifier_of(store_of(vec![certificate.clone()])?)?,
            })
        })
        .collect::<Result<Vec<_>, ChannelError>>()?;
    Ok(AgentAuthorities {
        authorities,
        seen: Mutex::new(SeenAgents::default()),
        limit,
    })
}


pub fn tell_authorities(agents: &AgentAuthorities) {
    let authorities = agents.authorities.len();
    agents.authorities.iter().for_each(|loaded| {
        let authority = loaded.fingerprint.as_str();
        tracing::info!(%authority, authorities, "agent authority loaded");
    });
}


/// The authority whose own verifier accepts the chain, never the issuer name: both authorities of a renewal have the same one.
pub fn authority_of<'a>(agents: &'a AgentAuthorities, chain: Option<&[CertificateDer<'_>]>) -> Option<&'a str> {
    let (leaf, rest) = chain.and_then(<[CertificateDer<'_>]>::split_first)?;
    let now = UnixTime::now();
    agents
        .authorities
        .iter()
        .find(|authority| authority.verifier.verify_client_cert(leaf, rest, now).is_ok())
        .map(|authority| authority.fingerprint.as_str())
}


/// Keeps the pair when it is new and the list has room; no code holding the lock can panic.
pub fn sighting_of(agents: &AgentAuthorities, authority: &str, identity: &Identity) -> Sighting {
    let mut seen = agents.seen.lock().unwrap_or_else(PoisonError::into_inner);
    let pair = (authority.to_owned(), identity.clone());
    if seen.told.contains(&pair) {
        Sighting::Known
    } else if seen.told.len() < agents.limit {
        seen.told.insert(pair);
        Sighting::New
    } else if seen.full {
        Sighting::Untold
    } else {
        seen.full = true;
        Sighting::Full
    }
}


/// Tells an admitted agent once under the authority that signed it; a device certificate is of no agent authority and gives no line.
pub fn note_agent(agents: &AgentAuthorities, chain: Option<&[CertificateDer<'_>]>, identity: &Identity) {
    if let Some(authority) = authority_of(agents, chain) {
        let tenant = identity.tenant.as_str();
        let agent_id = identity.agent_id.as_str();
        match sighting_of(agents, authority, identity) {
            Sighting::New => tracing::info!(%authority, %tenant, %agent_id, "agent seen"),
            Sighting::Full => tracing::warn!("agent seen: list full"),
            Sighting::Known | Sighting::Untold => (),
        }
    }
}
