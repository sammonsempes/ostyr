use crate::claim_check::{check_claim, parse_subject};
use crate::claim_model::{
    Checked, ClaimContext, ClaimParts, Incoming, Refusal, Subject, AUDIT_ISSUED, CLAIM_ACTION, CLAIM_DEADLINE_SECONDS, CLAIM_STATEMENT_SECONDS,
    COUNT_CLAIMS, COUNT_REFUSED, MAX_CLAIMS_IN_FLIGHT, MODULE, NO_SESSION,
};
use crate::error::StoreError;
use crate::secret_store::{keep_secret, release_secret, reserve_secret};
use crate::store::{text_of, to_i64};
use crate::store_model::{Param, Statement};
use crate::types::Row;
use agent_command::shell_claim::{new_shell_secret, seal_secret, shell_context, sign_shell_reply, ShellReplyFields};
use core_audit::model::{Actor, ActorKind, NewEntry, Outcome};
use core_pg::scope::tenant_of;
use futures_util::stream::{Stream, StreamExt};
use std::collections::BTreeMap;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;
use time::OffsetDateTime;
use tokio::sync::Semaphore;
use tokio::time::timeout;
use tracing::warn;


pub const COL_KEY_ID: usize = 0;


/// One statement is one transaction. `$2` session, `$3` agent, `$4` now. One row only when the session is open, not claimed, signed for this agent and its order not expired.
pub const CLAIM_SQL: &str = "UPDATE remote_shell_sessions s SET claimed_at = $4::bigint FROM remote_shell_signed g \
    WHERE s.tenant = $1 AND s.session_id = $2 AND g.tenant = s.tenant AND g.session_id = s.session_id AND g.agent_id = $3 \
    AND s.closed_at IS NULL AND s.claimed_at IS NULL AND s.opened_at <= $4::bigint AND g.expires_at > $4::bigint RETURNING g.key_id";


pub fn claim_context(parts: ClaimParts) -> ClaimContext {
    ClaimContext {
        verification: parts.verification,
        store: parts.store,
        audit: parts.audit,
        secrets: parts.secrets,
        reply_signer: parts.reply_signer,
        reply_key_id: parts.reply_key_id,
        fill: parts.fill,
        now: parts.now,
        permits: Semaphore::new(MAX_CLAIMS_IN_FLIGHT),
        counts: Mutex::new(BTreeMap::new()),
    }
}


/// The counter of a refusal; a cause the platform cannot tell apart from another shares its counter.
pub fn refusal_word(refusal: &Refusal) -> &'static str {
    match refusal {
        Refusal::Size => "shell_claims_size",
        Refusal::Grammar(_) => "shell_claims_grammar",
        Refusal::Chain => "shell_claims_bad_chain",
        Refusal::Revoked => "shell_claims_revoked",
        Refusal::Identity => "shell_claims_identity",
        Refusal::Signature => "shell_claims_signature",
        Refusal::Window => "shell_claims_window",
        Refusal::NotOpen => "shell_claims_not_open",
        Refusal::AlreadyClaimed => "shell_claims_already_claimed",
        Refusal::Store(_) => "shell_claims_store",
        Refusal::Timeout(_) => "shell_claims_timeout",
        Refusal::KeyMismatch => "shell_claims_key_mismatch",
        Refusal::Seal(_) => "shell_claims_seal",
        Refusal::Reply(_) => "shell_claims_reply",
        Refusal::Full => "shell_claims_full",
        Refusal::Audit => "shell_claims_audit",
        Refusal::Subject => "shell_claims_subject",
        Refusal::Cap => "shell_claims_cap",
    }
}


pub fn count(ctx: &ClaimContext, word: &'static str) {
    *ctx.counts.lock().unwrap_or_else(PoisonError::into_inner).entry(word).or_insert(0) += 1;
}


pub fn counted(ctx: &ClaimContext, word: &'static str) -> u64 {
    ctx.counts.lock().unwrap_or_else(PoisonError::into_inner).get(word).copied().unwrap_or(0)
}


pub fn count_refusal(ctx: &ClaimContext, refusal: &Refusal) {
    count(ctx, COUNT_REFUSED);
    count(ctx, refusal_word(refusal));
}


/// The audit entry of one claim; `shell_id` is there when the claim parsed, and no claim byte, certificate or secret ever is.
pub fn claim_entry(subject: &Subject, session: Option<&str>, outcome: Outcome, reason: &str) -> NewEntry {
    let mut parameters = BTreeMap::from([("agent".to_owned(), subject.agent.clone()), ("reason".to_owned(), reason.to_owned())]);
    if let Some(session_id) = session {
        parameters.insert("shell_id".to_owned(), session_id.to_owned());
    }
    NewEntry {
        timestamp: OffsetDateTime::now_utc(),
        actor: Actor {
            kind: ActorKind::System,
            id: MODULE.to_owned(),
        },
        tenant: tenant_of(&subject.scope).to_owned(),
        module: MODULE.to_owned(),
        action: CLAIM_ACTION.to_owned(),
        target: session.unwrap_or(NO_SESSION).to_owned(),
        outcome,
        request_id: CLAIM_ACTION.to_owned(),
        justification: None,
        parameters,
    }
}


/// A refusal is counted and audited with fixed text; a failed write is logged and changes nothing.
pub fn record_refusal(ctx: &ClaimContext, subject: &Subject, payload: &[u8], refusal: &Refusal) {
    count_refusal(ctx, refusal);
    let session = agent_command::shell_claim::parse_shell_claim(payload)
        .ok()
        .map(|claim| claim.fields.session_id);
    let entry = claim_entry(subject, session.as_deref(), Outcome::Denied, refusal_word(refusal));
    if let Err(error) = (ctx.audit)(entry) {
        let reason = error.to_string();
        warn!(reason = reason.as_str(), "shell claim refusal audit failed");
    }
}


/// The key id of the order that signed the row, read from the one row the statement touched.
pub fn key_id_of(rows: &[Row]) -> Result<String, Refusal> {
    let row = rows.first().ok_or(Refusal::NotOpen)?;
    let cell = row.get(COL_KEY_ID).cloned().ok_or(StoreError::BadRow { column: "key_id" })?;
    Ok(text_of(cell, "key_id")?)
}


/// The compare-and-set: it sets `claimed_at` on the one open, unclaimed row of this tenant, session and agent, once; no row back is one fixed refusal.
pub async fn claim_row(ctx: &ClaimContext, checked: &Checked, now: u64) -> Result<String, Refusal> {
    let params = vec![
        Param::Text(checked.claim.fields.session_id.clone()),
        Param::Text(checked.subject.agent.clone()),
        Param::Int(to_i64("now", now)?),
    ];
    let statement = Statement { sql: CLAIM_SQL, params };
    let rows = timeout(
        Duration::from_secs(CLAIM_STATEMENT_SECONDS),
        (ctx.store)(checked.subject.scope.clone(), statement),
    )
    .await??;
    key_id_of(&rows)
}


/// The sealed, signed reply of a committed claim; the audit record is written before the secret is kept.
pub fn issue_reply(ctx: &ClaimContext, checked: &Checked, key_id: &str, now: u64) -> Result<Vec<u8>, Refusal> {
    if key_id != ctx.reply_key_id {
        Err(Refusal::KeyMismatch)?;
    }
    let tenant = tenant_of(&checked.subject.scope);
    let session_id = checked.claim.fields.session_id.as_str();
    let secret = new_shell_secret(ctx.fill)?;
    let sealed = seal_secret(&checked.claim, &secret, ctx.fill)?;
    let fields = ShellReplyFields {
        key_id: key_id.to_owned(),
        claim_digest: shell_context(&checked.claim)?.1.to_vec(),
        session_id: session_id.to_owned(),
        issued_at: now,
        sealed,
    };
    let reply = sign_shell_reply(&fields, &*ctx.reply_signer)?;
    let written = (ctx.audit)(claim_entry(&checked.subject, Some(session_id), Outcome::Success, AUDIT_ISSUED));
    written.map_err(|_refused| Refusal::Audit)?;
    keep_secret(&ctx.secrets, tenant, session_id, secret, now);
    Ok(reply)
}


/// The slot is reserved, the register commits the claim, then the reply is made; a failure after the reservation gives the slot back.
pub async fn run_claim(ctx: &ClaimContext, subject: &Subject, payload: &[u8], now: u64) -> Result<Vec<u8>, Refusal> {
    let checked = check_claim(&ctx.verification, subject, payload, now)?;
    let tenant = tenant_of(&checked.subject.scope);
    let session_id = checked.claim.fields.session_id.as_str();
    reserve_secret(&ctx.secrets, tenant, session_id, now)?;
    let made = match claim_row(ctx, &checked, now).await {
        Ok(key_id) => issue_reply(ctx, &checked, &key_id, now),
        Err(refusal) => Err(refusal),
    };
    if made.is_err() {
        release_secret(&ctx.secrets, tenant, session_id);
    }
    made
}


/// The whole claim cut at its deadline.
pub async fn bounded_claim(ctx: &ClaimContext, subject: &Subject, payload: &[u8], now: u64) -> Result<Vec<u8>, Refusal> {
    timeout(Duration::from_secs(CLAIM_DEADLINE_SECONDS), run_claim(ctx, subject, payload, now)).await?
}


/// The reply bytes of one request, or nothing; every refusal is counted and audited here.
pub async fn serve_claim(ctx: &ClaimContext, subject_text: &str, payload: &[u8]) -> Option<Vec<u8>> {
    let now = (ctx.now)();
    match parse_subject(subject_text) {
        Ok(subject) => match bounded_claim(ctx, &subject, payload, now).await {
            Ok(reply) => {
                count(ctx, COUNT_CLAIMS);
                Some(reply)
            }
            Err(refusal) => {
                record_refusal(ctx, &subject, payload, &refusal);
                None
            }
        },
        Err(refusal) => {
            count_refusal(ctx, &refusal);
            None
        }
    }
}


/// One request: taken only when a permit is free (no wait, no database call otherwise), answered at most once.
pub async fn answer_claim(ctx: &ClaimContext, incoming: Incoming) {
    match ctx.permits.try_acquire() {
        Ok(_permit) => {
            if let Some(reply) = serve_claim(ctx, &incoming.subject, &incoming.payload).await {
                if let Err(error) = (incoming.respond)(reply).await {
                    let reason = error.to_string();
                    warn!(reason = reason.as_str(), "shell claim reply was not published");
                }
            }
        }
        Err(_busy) => count_refusal(ctx, &Refusal::Cap),
    }
}


/// The subscription loop: every request is answered concurrently, the loop ends when the stream does.
pub async fn claim_loop<Requests>(ctx: &ClaimContext, requests: Requests)
where
    Requests: Stream<Item = Incoming>,
{
    requests.for_each_concurrent(None, |incoming| answer_claim(ctx, incoming)).await;
}
