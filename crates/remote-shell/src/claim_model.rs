use crate::types::{NowFn, RefusalCounts, RespondFn, SecretKey, SharedStore};
use agent_command::error::{ClaimError, ReplyError, SealError};
use agent_command::shell_claim::{ParsedShellClaim, ShellSecret};
use agent_command::types::{FillFn, SignerFn};
use core_config::types::SharedAuditFn;
use core_pg::scope::TenantScope;
use rustls_pki_types::TrustAnchor;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use thiserror::Error;
use tokio::sync::{watch, Semaphore};


pub const MODULE: &str = "remote_shell.claim";


/// The audit action of every claim, answered or refused.
pub const CLAIM_ACTION: &str = "shell.claim";


/// The NATS subject: `shell.claim.<tenant>.<agent>`.
pub const SUBJECT_FIRST: &str = "shell";


pub const SUBJECT_SECOND: &str = "claim";


pub const SUBJECT_SEPARATOR: char = '.';


/// Claims worked on at once, as the desktop responder; the next one is counted and dropped with no reply and no database call.
pub const MAX_CLAIMS_IN_FLIGHT: usize = 8;


/// The register statement is cut here, under the 5 s the gateway chain leaves.
pub const CLAIM_STATEMENT_SECONDS: u64 = 4;


/// The whole claim is cut here, under the agent's reply window.
pub const CLAIM_DEADLINE_SECONDS: u64 = 8;


/// Secrets held for the bridge, claims in progress included, over every tenant.
pub const MAX_PENDING_SECRETS: usize = 64;


/// Secrets held for one tenant, inside the global cap.
pub const MAX_PENDING_PER_TENANT: usize = 8;


/// The bridge must take a secret within this time of the claim; a later take ends the session.
pub const SECRET_TTL_SECONDS: u64 = 60;


pub const AUDIT_ISSUED: &str = "issued";


pub const NO_SESSION: &str = "none";


pub const COUNT_CLAIMS: &str = "shell_claims";


pub const COUNT_REFUSED: &str = "shell_claims_refused";


/// Who may claim: the one agent authority and the revocation list in force.
pub struct Verification {
    pub anchors: Vec<TrustAnchor<'static>>,
    pub revocations: watch::Receiver<agent_channel::model::Revocations>,
}


#[doc = "The secrets waiting for the bridge: reserved slots and ready secrets; no `Debug`, `Display` or `Clone`.\n\n```compile_fail\nfn show(store: &remote_shell::claim_model::SecretStore) -> String {\n    format!(\"{store:?}\")\n}\n```\n"]
#[derive(Default)]
pub struct SecretStore {
    pub tables: Mutex<SecretTables>,
}


/// The slots reserved by claims in progress and the secrets ready to be taken, each with its expiry.
#[derive(Default)]
pub struct SecretTables {
    pub reserved: HashMap<SecretKey, u64>,
    pub ready: HashMap<SecretKey, ReadySecret>,
}


/// A drawn secret and the second after which the bridge can no longer take it.
pub struct ReadySecret {
    pub secret: ShellSecret,
    pub expires_at: u64,
}


/// The injected parts of a responder; `claim_context` adds the in-flight permits and the refusal counts.
pub struct ClaimParts {
    pub verification: Verification,
    pub store: SharedStore,
    pub audit: Box<SharedAuditFn>,
    pub secrets: Arc<SecretStore>,
    pub reply_signer: Box<SignerFn>,
    pub reply_key_id: String,
    pub fill: FillFn,
    pub now: NowFn,
}


/// Everything a responder holds; one value is shared by every claim.
pub struct ClaimContext {
    pub verification: Verification,
    pub store: SharedStore,
    pub audit: Box<SharedAuditFn>,
    pub secrets: Arc<SecretStore>,
    pub reply_signer: Box<SignerFn>,
    pub reply_key_id: String,
    pub fill: FillFn,
    pub now: NowFn,
    pub permits: Semaphore,
    pub counts: RefusalCounts,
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
    pub claim: ParsedShellClaim,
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
    #[error("no open unclaimed session of this agent")]
    NotOpen,
    #[error("the session is already claimed")]
    AlreadyClaimed,
    #[error("the register statement failed")]
    Store(#[from] crate::error::StoreError),
    #[error("the claim or its register statement timed out")]
    Timeout(#[from] tokio::time::error::Elapsed),
    #[error("the order's key is not the reply key")]
    KeyMismatch,
    #[error("cannot draw or seal the secret")]
    Seal(#[from] SealError),
    #[error("cannot sign the reply")]
    Reply(#[from] ReplyError),
    #[error("the secret store is full")]
    Full,
    #[error("the claim record cannot be written")]
    Audit,
    #[error("the subject is not a claim subject")]
    Subject,
    #[error("too many claims in flight")]
    Cap,
}


/// Why the bridge got no secret: either way the session ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum TakeError {
    #[error("no secret is held for this session")]
    Missing,
    #[error("the secret was not taken in time")]
    Expired,
}
