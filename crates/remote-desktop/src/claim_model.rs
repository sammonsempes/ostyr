use crate::types::{FillFn, KeyWindow, NowFn, PairTable, PeerFn, RefusalCounts, RespondFn, SignerFn, StoreFn};
use agent_command::desktop_claim::{Grant, ParsedClaim};
use agent_command::error::{ClaimError, ReplyError, SealError};
use agent_command::types::SignerFn as ReplySignerFn;
use core_config::types::SharedAuditFn;
use core_pg::scope::TenantScope;
use rustls_pki_types::TrustAnchor;
use thiserror::Error;
use tokio::sync::{watch, Semaphore};


pub const MODULE: &str = "remote_desktop.claim";


/// The audit action of a reply that went out.
pub const CLAIM_ACTION: &str = "remote_desktop.claim";


/// The audit action of a claim that got no reply.
pub const CLAIM_REFUSED_ACTION: &str = "remote_desktop.claim_refused";


/// The NATS subject: `desktop.claim.<tenant>.<agent>`.
pub const SUBJECT_FIRST: &str = "desktop";


pub const SUBJECT_SECOND: &str = "claim";


pub const SUBJECT_SEPARATOR: char = '.';


/// Claims worked on at once; the next one is counted and dropped with no reply and no database call.
pub const MAX_CLAIMS_IN_FLIGHT: usize = 8;


/// The most pairs the store holds; each tenant is also held to the register's live cap.
pub const MAX_STORED_PAIRS: usize = 256;


/// The register statement is cut here, under the 5 s the gateway chain leaves.
pub const CLAIM_STATEMENT_SECONDS: u64 = 4;


/// The whole claim is cut here, under the agent's reply window.
pub const CLAIM_DEADLINE_SECONDS: u64 = 8;


/// Who may claim: the one agent authority and the revocation list in force.
pub struct Verification {
    pub anchors: Vec<TrustAnchor<'static>>,
    pub revocations: watch::Receiver<agent_channel::model::Revocations>,
}


/// The device peer a claim's asset resolves to, with the agent the map assigns it to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimPeer {
    pub agent_id: String,
    pub peer: String,
}


/// Everything a responder holds; one value is shared by every claim.
pub struct ClaimContext {
    pub verification: Verification,
    pub store: Box<StoreFn>,
    pub peers: Box<PeerFn>,
    pub audit: Box<SharedAuditFn>,
    pub credentials: std::sync::Arc<Credentials>,
    pub reply_signer: Box<ReplySignerFn>,
    pub reply_key_id: String,
    pub relay_signer: Box<SignerFn>,
    pub relay_key_id: String,
    pub relay_window: KeyWindow,
    pub fill: FillFn,
    pub now: NowFn,
    pub permits: Semaphore,
    pub counts: RefusalCounts,
}


/// The injected parts of a responder; `claim_context` adds the in-flight permits and the refusal counts.
pub struct ClaimParts {
    pub verification: Verification,
    pub store: Box<StoreFn>,
    pub peers: Box<PeerFn>,
    pub audit: Box<SharedAuditFn>,
    pub credentials: std::sync::Arc<Credentials>,
    pub reply_signer: Box<ReplySignerFn>,
    pub reply_key_id: String,
    pub relay_signer: Box<SignerFn>,
    pub relay_key_id: String,
    pub relay_window: KeyWindow,
    pub fill: FillFn,
    pub now: NowFn,
}


/// The pairs waiting for the credentials route, wiped on read and at their deadline.
pub struct Credentials {
    pub pairs: PairTable,
}


#[doc = "The secrets of one session and when they are wiped; no `Debug`, `Display` or `Clone`.\n\n```compile_fail\nfn show(pair: &remote_desktop::claim_model::Pair) -> String {\n    format!(\"{pair:?}\")\n}\n```\n"]
pub struct Pair {
    pub grant: Grant,
    pub wipe_at: u64,
}


/// The tenant and agent of the NATS subject.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Subject {
    pub scope: TenantScope,
    pub agent: String,
}


/// A claim that passed every check that needs no database.
#[derive(Debug)]
pub struct Checked {
    pub subject: Subject,
    pub claim: ParsedClaim,
}


/// The values of one compare-and-set.
#[derive(Debug, Clone)]
pub struct ClaimRequest<'values> {
    pub session_id: &'values str,
    pub consent: crate::register_model::ConsentWord,
    pub now: u64,
    pub agent: &'values str,
}


/// What the register compare-and-set returns for the claimed row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claimed {
    pub asset: String,
    pub live_until: u64,
}


/// One request of the subscription and the way to answer it.
pub struct Incoming {
    pub subject: String,
    pub payload: Vec<u8>,
    pub respond: RespondFn,
}


/// Fixed texts only: nothing here holds a claim byte, a certificate or a secret.
#[derive(Debug, Error)]
pub enum Refusal {
    #[error("the claim is over the size limit")]
    Size,
    #[error("the claim is malformed")]
    Grammar(#[from] ClaimError),
    #[error("the certificate does not chain to the agent authority")]
    Chain,
    #[error("the certificate is revoked")]
    Revoked,
    #[error("the certificate identity is not the subject's")]
    Identity,
    #[error("the claim signature is not valid")]
    Signature,
    #[error("the claim is outside its time window")]
    Window,
    #[error("no requested session of this agent")]
    NotClaimable,
    #[error("the consent word does not satisfy the session")]
    Consent,
    #[error("the register refused the statement")]
    Register(#[from] crate::register_model::RegisterError),
    #[error("the register statement failed")]
    Store(#[from] remote_shell::error::StoreError),
    #[error("the claim or its register statement timed out")]
    Timeout(#[from] tokio::time::error::Elapsed),
    #[error("no device peer for the asset and agent")]
    Peer,
    #[error("the session id is not hexadecimal")]
    SessionId(#[from] std::num::ParseIntError),
    #[error("cannot issue the device token")]
    Issue(#[from] crate::error::PairError),
    #[error("cannot seal the grant")]
    Seal(#[from] SealError),
    #[error("cannot sign the reply")]
    Reply(#[from] ReplyError),
    #[error("the credential store is full")]
    Full,
    #[error("the claim record cannot be written")]
    Audit,
    #[error("the subject is not a claim subject")]
    Subject,
    #[error("too many claims in flight")]
    Cap,
}
