use crate::claim_check::{check_claim, parse_subject};
use crate::claim_model::{
    Checked, ClaimContext, ClaimParts, ClaimRequest, Claimed, Incoming, Pair, Refusal, Subject, CLAIM_ACTION, CLAIM_DEADLINE_SECONDS,
    CLAIM_REFUSED_ACTION, CLAIM_STATEMENT_SECONDS, MAX_CLAIMS_IN_FLIGHT, MODULE,
};
use crate::credentials::{prune, put, wipe_at};
use crate::device::issue_device_token;
use crate::gate_model::MAX_SESSION_SECONDS;
use crate::model::{DeviceTarget, SESSION_SKEW_SECONDS};
use crate::register::{consent_word, int_col, state_of, text_col, LIVE_SKEW_SECONDS};
use crate::register_model::{ConsentWord, RegisterError, StoredState};
use crate::types::SessionId;
use agent_command::action::valid_desktop_session_id;
use agent_command::desktop_claim::{grant_context, parse_claim, seal_grant, sign_reply, Consent, Grant, ReplyFields};
use agent_command::error::ClaimError;
use core_audit::model::{Actor, ActorKind, NewEntry, Outcome};
use core_pg::scope::{tenant_of, TenantScope};
use futures_util::stream::{Stream, StreamExt};
use remote_shell::error::StoreError;
use remote_shell::store::run;
use remote_shell::store_model::{Param, Statement};
use remote_shell::types::Row;
use std::collections::BTreeMap;
use std::future::Future;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;
use time::OffsetDateTime;
use tokio::sync::Semaphore;
use tokio::time::timeout;
use tracing::warn;
use zeroize::Zeroizing;


pub const HEX_RADIX: u32 = 16;


pub const NO_SESSION: &str = "none";


pub const ISSUED_REASON: &str = "issued";


pub const COL_STATE: usize = 0;


pub const COL_ASSET: usize = 1;


pub const COL_LIVE_UNTIL: usize = 2;


/// One statement is one transaction: the compare-and-set to `issued` or `refused`; `$2` session, `$3` consent, `$4` now, `$5` skew, `$6` agent.
pub const CLAIM_SQL: &str = "UPDATE remote_desktop_sessions SET \
    state = CASE WHEN consent_rule = 'not_required' OR $3::text = 'accepted' THEN 'issued' ELSE 'refused' END, \
    consent = $3::text, \
    refusal_reason = CASE WHEN consent_rule = 'not_required' OR $3::text = 'accepted' THEN NULL ELSE 'consent_missing' END, \
    issued_at = CASE WHEN consent_rule = 'not_required' OR $3::text = 'accepted' THEN $4::bigint END, \
    live_until = CASE WHEN consent_rule = 'not_required' OR $3::text = 'accepted' THEN $4::bigint + max_seconds + $5::bigint ELSE live_until END \
    WHERE tenant = $1 AND session_id = $2 AND agent_id = $6 AND state = 'requested' AND live_until > $4::bigint \
    RETURNING state, asset, live_until";


pub fn claim_context(parts: ClaimParts) -> ClaimContext {
    ClaimContext {
        verification: parts.verification,
        store: parts.store,
        peers: parts.peers,
        audit: parts.audit,
        credentials: parts.credentials,
        reply_signer: parts.reply_signer,
        reply_key_id: parts.reply_key_id,
        relay_signer: parts.relay_signer,
        relay_key_id: parts.relay_key_id,
        relay_window: parts.relay_window,
        fill: parts.fill,
        now: parts.now,
        permits: Semaphore::new(MAX_CLAIMS_IN_FLIGHT),
        counts: Mutex::new(BTreeMap::new()),
    }
}


pub fn refusal_word(refusal: &Refusal) -> &'static str {
    match refusal {
        Refusal::Size => "size",
        Refusal::Grammar(_) => "grammar",
        Refusal::Chain => "chain",
        Refusal::Revoked => "revoked",
        Refusal::Identity => "identity",
        Refusal::Signature => "signature",
        Refusal::Window => "window",
        Refusal::NotClaimable => "not_claimable",
        Refusal::Consent => "consent",
        Refusal::Register(_) => "register",
        Refusal::Store(_) => "store",
        Refusal::Timeout(_) => "timeout",
        Refusal::Peer => "peer",
        Refusal::SessionId(_) => "session_id",
        Refusal::Issue(_) => "issue",
        Refusal::Seal(_) => "seal",
        Refusal::Reply(_) => "reply",
        Refusal::Full => "full",
        Refusal::Audit => "audit",
        Refusal::Subject => "subject",
        Refusal::Cap => "cap",
    }
}


pub fn count_refusal(ctx: &ClaimContext, word: &'static str) {
    *ctx.counts.lock().unwrap_or_else(PoisonError::into_inner).entry(word).or_insert(0) += 1;
}


pub fn refusal_count(ctx: &ClaimContext, word: &'static str) -> u64 {
    ctx.counts.lock().unwrap_or_else(PoisonError::into_inner).get(word).copied().unwrap_or(0)
}


/// The only consent words a claim can carry map to `accepted` and `missing`: the register's rule decides what that is worth.
pub fn claim_consent(consent: Consent) -> ConsentWord {
    match consent {
        Consent::Granted => ConsentWord::Accepted,
        Consent::NotRequired => ConsentWord::Missing,
    }
}


/// The 16 bytes of a lowercase 32 character hex session id; any other text is refused before it is decoded.
pub fn session_bytes(session_id: &str) -> Result<SessionId, Refusal> {
    if valid_desktop_session_id(session_id) {
        Ok(u128::from_str_radix(session_id, HEX_RADIX)?.to_be_bytes())
    } else {
        Err(Refusal::Grammar(ClaimError::SessionId))
    }
}


/// The audit entry of one claim; the session id is there when the claim parsed, and no claim byte, certificate or secret ever is.
pub fn claim_entry(subject: &Subject, session: Option<&str>, action: &str, outcome: Outcome, reason: &str) -> NewEntry {
    let mut parameters = BTreeMap::from([("agent".to_owned(), subject.agent.clone()), ("reason".to_owned(), reason.to_owned())]);
    if let Some(session_id) = session {
        parameters.insert("session_id".to_owned(), session_id.to_owned());
    }
    NewEntry {
        timestamp: OffsetDateTime::now_utc(),
        actor: Actor {
            kind: ActorKind::System,
            id: MODULE.to_owned(),
        },
        tenant: tenant_of(&subject.scope).to_owned(),
        module: MODULE.to_owned(),
        action: action.to_owned(),
        target: session.unwrap_or(NO_SESSION).to_owned(),
        outcome,
        request_id: action.to_owned(),
        justification: None,
        parameters,
    }
}


/// A refusal is counted and audited with fixed text; a failed write is logged and changes nothing.
pub fn record_refusal(ctx: &ClaimContext, subject: &Subject, payload: &[u8], refusal: &Refusal) {
    let word = refusal_word(refusal);
    count_refusal(ctx, word);
    let session = parse_claim(payload).ok().map(|claim| claim.fields.session_id);
    let entry = claim_entry(subject, session.as_deref(), CLAIM_REFUSED_ACTION, Outcome::Denied, word);
    if let Err(error) = (ctx.audit)(entry) {
        let reason = error.to_string();
        warn!(reason = reason.as_str(), "claim refusal audit failed");
    }
}


/// The committed session end: after `now` and at most the longest session plus the register skew past it, else the session is lost.
pub fn session_end_of(live_until: i64, now: u64) -> Result<u64, Refusal> {
    let bad = || RegisterError::BadRow { column: "live_until" };
    let ended = u64::try_from(live_until).map_err(|_negative| bad())?;
    let latest = now.saturating_add(MAX_SESSION_SECONDS).saturating_add(SESSION_SKEW_SECONDS);
    if ended > now && ended <= latest {
        Ok(ended)
    } else {
        Err(Refusal::Register(bad()))
    }
}


/// The compare-and-set statement and the reading of its answer; no row back means no requested row of this tenant and agent.
pub async fn claim_statement<Executor, Pending>(exec: &mut Executor, scope: &TenantScope, request: &ClaimRequest<'_>) -> Result<Claimed, Refusal>
where
    Executor: FnMut(&TenantScope, Statement) -> Pending,
    Pending: Future<Output = Result<Vec<Row>, StoreError>>,
{
    let params = vec![
        Param::Text(request.session_id.to_owned()),
        Param::Text(consent_word(request.consent).to_owned()),
        Param::Int(i64::try_from(request.now).unwrap_or(i64::MAX)),
        Param::Int(LIVE_SKEW_SECONDS),
        Param::Text(request.agent.to_owned()),
    ];
    let rows = run(exec, scope, CLAIM_SQL, params).await?;
    let row = rows.first().ok_or(Refusal::NotClaimable)?;
    match state_of(&text_col(row, COL_STATE, "state")?)? {
        StoredState::Issued => Ok(Claimed {
            asset: text_col(row, COL_ASSET, "asset")?,
            live_until: session_end_of(int_col(row, COL_LIVE_UNTIL, "live_until")?, request.now)?,
        }),
        StoredState::Refused => Err(Refusal::Consent),
        StoredState::Requested | StoredState::Closed => Err(Refusal::NotClaimable),
    }
}


/// The compare-and-set cut at the statement timeout.
pub async fn claim_row(ctx: &ClaimContext, checked: &Checked, now: u64) -> Result<Claimed, Refusal> {
    let request = ClaimRequest {
        session_id: &checked.claim.fields.session_id,
        consent: claim_consent(checked.claim.fields.consent),
        now,
        agent: &checked.subject.agent,
    };
    let mut exec = |scope: &TenantScope, statement: Statement| (ctx.store)(scope.clone(), statement);
    timeout(
        Duration::from_secs(CLAIM_STATEMENT_SECONDS),
        claim_statement(&mut exec, &checked.subject.scope, &request),
    )
    .await?
}


/// The pair of a committed row: the device token, the sealed grant, the signed reply; the audit record is written before the pair is kept.
pub fn issue_reply(ctx: &ClaimContext, checked: &Checked, claimed: &Claimed, now: u64) -> Result<Vec<u8>, Refusal> {
    let tenant = tenant_of(&checked.subject.scope);
    let session_id = checked.claim.fields.session_id.as_str();
    let peer = (ctx.peers)(tenant, &claimed.asset)
        .filter(|found| found.agent_id == checked.subject.agent)
        .ok_or(Refusal::Peer)?;
    let target = DeviceTarget {
        scope: tenant,
        session_id: session_bytes(session_id)?,
        peer: &peer.peer,
        session_until: claimed.live_until,
    };
    let issued = issue_device_token(&*ctx.relay_signer, &ctx.relay_key_id, ctx.relay_window, ctx.fill, now, &target)?;
    let grant = Grant {
        device_token: Zeroizing::new(issued.device_token),
        password: Zeroizing::new(String::from_utf8_lossy(&issued.password).into_owned()),
    };
    let sealed = seal_grant(&checked.claim, &grant, ctx.fill)?;
    let fields = ReplyFields {
        key_id: ctx.reply_key_id.clone(),
        claim_digest: grant_context(&checked.claim)?.1.to_vec(),
        session_id: session_id.to_owned(),
        issued_at: now,
        sealed,
    };
    let reply = sign_reply(&fields, &*ctx.reply_signer)?;
    let written = (ctx.audit)(claim_entry(
        &checked.subject,
        Some(session_id),
        CLAIM_ACTION,
        Outcome::Success,
        ISSUED_REASON,
    ));
    written.map_err(|_refused| Refusal::Audit)?;
    let pair = Pair {
        grant,
        wipe_at: wipe_at(issued.expires_at),
    };
    put(&ctx.credentials, tenant, session_id, pair, now)?;
    Ok(reply)
}


/// The checks, the register commit, then the reply: nothing is issued before the commit and nothing is published here.
pub async fn run_claim(ctx: &ClaimContext, subject: &Subject, payload: &[u8], now: u64) -> Result<Vec<u8>, Refusal> {
    let checked = check_claim(&ctx.verification, subject, payload, now)?;
    let claimed = claim_row(ctx, &checked, now).await?;
    issue_reply(ctx, &checked, &claimed, now)
}


/// The whole claim cut at its deadline.
pub async fn bounded_claim(ctx: &ClaimContext, subject: &Subject, payload: &[u8], now: u64) -> Result<Vec<u8>, Refusal> {
    timeout(Duration::from_secs(CLAIM_DEADLINE_SECONDS), run_claim(ctx, subject, payload, now)).await?
}


/// The reply bytes of one request, or nothing; every refusal is counted and audited here.
pub async fn serve_claim(ctx: &ClaimContext, subject_text: &str, payload: &[u8]) -> Option<Vec<u8>> {
    let now = (ctx.now)();
    prune(&ctx.credentials, now);
    match parse_subject(subject_text) {
        Ok(subject) => match bounded_claim(ctx, &subject, payload, now).await {
            Ok(reply) => Some(reply),
            Err(refusal) => {
                record_refusal(ctx, &subject, payload, &refusal);
                None
            }
        },
        Err(refusal) => {
            count_refusal(ctx, refusal_word(&refusal));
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
                    warn!(reason = reason.as_str(), "claim reply was not published");
                }
            }
        }
        Err(_busy) => count_refusal(ctx, refusal_word(&Refusal::Cap)),
    }
}


/// The subscription loop: every request is answered concurrently, the loop ends when the stream does.
pub async fn claim_loop<Requests>(ctx: &ClaimContext, requests: Requests)
where
    Requests: Stream<Item = Incoming>,
{
    requests.for_each_concurrent(None, |incoming| answer_claim(ctx, incoming)).await;
}
