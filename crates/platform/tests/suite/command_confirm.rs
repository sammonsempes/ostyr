use crate::commands::{audit_text, GateRows, Site};
use crate::fixture::{APPROVER, COMMANDER};
use crate::types::{TestError, TestResult};
use agent_command::model::Action;
use command_issue::issue::{action_of, IssueAction};
use core_api::mfa_step_up::{lock_tables, store_proof, StepUpProof};
use core_api::types::SharedState;
use core_config::reload::{reload, ReloadOutcome};
use pg_fake::fake::int8_cell;
use platform::command_requests::command_digest;
use serde_json::Value;
use std::fs;
use std::sync::{LazyLock, MutexGuard, PoisonError};
use time::OffsetDateTime;


pub const REQUEST_ID: &str = "0123456789abcdef0123456789abcdef";


pub const POLICY_TEXT: &str = "settings:\n  poll_seconds: 90\n";


pub const AGE_SECONDS: i64 = 30;


pub const PROOF_AGE_SECONDS: i64 = 5;


const SHA_BYTES: usize = 32;


const SIGNATURE_BYTE: u8 = 0xcd;


const SIGNATURE_BYTES: usize = 64;


const UPDATE_SIZE: u64 = 1_000;


const POLICY_VERSION: u64 = 3;


static FROZEN: LazyLock<OffsetDateTime> = LazyLock::new(OffsetDateTime::now_utc);


/// One request row as the register would return it.
pub struct Cells {
    pub id: String,
    pub requester: &'static str,
    pub asset: &'static str,
    pub action: &'static str,
    pub digest: String,
    pub state: &'static str,
    pub created_at: i64,
}


/// A clock that never moves, read once near the start of the run.
pub fn frozen_clock() -> OffsetDateTime {
    *FROZEN
}


pub fn text(value: &str) -> Option<Vec<u8>> {
    Some(value.as_bytes().to_vec())
}


pub fn state_of(site: &Site) -> Result<&SharedState, TestError> {
    Ok(site.listener.state.get().ok_or("no state")?)
}


/// The time of the site's own clock, so a frozen site gets rows and proofs of its frozen time.
pub fn site_now(site: &Site) -> Result<i64, TestError> {
    Ok((state_of(site)?.clock)().unix_timestamp())
}


pub fn update_action() -> IssueAction {
    IssueAction::Update {
        version: "1.2.3".to_owned(),
        sha256: "ab".repeat(SHA_BYTES),
        size: UPDATE_SIZE,
        release_signature: [SIGNATURE_BYTE; SIGNATURE_BYTES],
    }
}


pub fn policy_action(policy: &str) -> IssueAction {
    IssueAction::ChangePolicy {
        version: POLICY_VERSION,
        policy: policy.to_owned(),
    }
}


pub fn digest_for(agent: &str, action: &IssueAction) -> Result<String, TestError> {
    Ok(command_digest(postcard::to_stdvec::<Action>, "acme", agent, &action_of(action))?)
}


pub fn digest_of(action: &IssueAction) -> Result<String, TestError> {
    digest_for("agent1", action)
}


pub fn cells_of(spec: &Cells) -> Vec<Option<Vec<u8>>> {
    vec![
        text(&spec.id),
        text("command"),
        text(spec.requester),
        text(spec.asset),
        text("CHG-1"),
        int8_cell(spec.created_at),
        text(spec.state),
        text(spec.action),
        text(&spec.digest),
        text("update version=1.2.3"),
    ]
}


pub fn pending_at(digest: String, now: i64) -> Cells {
    Cells {
        id: REQUEST_ID.to_owned(),
        requester: COMMANDER,
        asset: "agent1",
        action: "update",
        digest,
        state: "pending",
        created_at: now - AGE_SECONDS,
    }
}


pub fn pending(digest: String) -> Cells {
    pending_at(digest, OffsetDateTime::now_utc().unix_timestamp())
}


pub fn gate_rows(site: &Site) -> MutexGuard<'_, GateRows> {
    site.script.rows.lock().unwrap_or_else(PoisonError::into_inner)
}


pub fn approval_row(approver: &str, kind: &str, at: i64) -> Vec<Option<Vec<u8>>> {
    vec![text(approver), int8_cell(at), text(kind)]
}


/// Writes the agent map of the gate and reloads it, as an operator's edit does.
pub fn mapped(site: &Site, text: &str) -> Result<ReloadOutcome, TestError> {
    let approval = site.runtime.approval.as_ref().ok_or("no approval runtime")?;
    fs::write(&approval.agent_file, text)?;
    Ok(reload(&approval.agents))
}


pub fn map_text(asset: &str, class: Option<&str>) -> String {
    let line = class.map_or_else(String::new, |word| format!("    criticality: {word}\n"));
    format!("tenant: acme\nagents:\n  - agent_id: agent1\n    asset: {asset}\n{line}")
}


/// Gives the asset of `agent1` this class in the live map.
pub fn classed(site: &Site, class: &str) -> TestResult {
    let outcome = mapped(site, &map_text("web01", Some(class)))?;
    assert!(matches!(outcome, ReloadOutcome::Applied { .. }), "{class}: {outcome:?}");
    Ok(())
}


/// Plants `proof` under the key the gate reads for this user and request, whatever the proof itself says.
pub fn plant(site: &Site, (user, id): (&str, &str), proof: StepUpProof) -> TestResult {
    let state = state_of(site)?;
    let now = site_now(site)?;
    store_proof(&mut lock_tables(state), ("acme".to_owned(), user.to_owned(), id.to_owned()), proof, now)?;
    Ok(())
}


pub fn proof_for(user: &str, id: &str, verified_at: i64) -> StepUpProof {
    StepUpProof {
        request_id: id.to_owned(),
        tenant: "acme".to_owned(),
        subject: user.to_owned(),
        verified_at,
    }
}


pub fn prove(site: &Site, user: &str, id: &str) -> TestResult {
    let verified_at = site_now(site)? - PROOF_AGE_SECONDS;
    plant(site, (user, id), proof_for(user, id, verified_at))
}


pub fn proof_held(site: &Site, user: &str, id: &str) -> Result<bool, TestError> {
    let key = ("acme".to_owned(), user.to_owned(), id.to_owned());
    Ok(lock_tables(state_of(site)?).proofs.contains_key(&key))
}


/// The register holds this request, unapproved, and lets it be used once more.
pub fn requested(site: &Site, spec: &Cells) {
    let mut rows = gate_rows(site);
    rows.request = vec![cells_of(spec)];
    rows.approvals = Vec::new();
    rows.consumed = vec![cells_of(spec)];
}


/// A pending request with its requester's fresh passkey, and nobody's approval.
pub fn confirmed(site: &Site, spec: &Cells) -> TestResult {
    requested(site, spec);
    prove(site, spec.requester, &spec.id)
}


/// The same, approved by a second administrator.
pub fn approved(site: &Site, spec: &Cells) -> TestResult {
    confirmed(site, spec)?;
    let at = site_now(site)?;
    gate_rows(site).approvals = vec![approval_row(APPROVER, "command", at)];
    Ok(())
}


pub fn confirm_update(site: &Site, user: &'static str, agent: &'static str) -> TestResult {
    let spec = Cells {
        requester: user,
        asset: agent,
        ..pending(digest_for(agent, &update_action())?)
    };
    confirmed(site, &spec)
}


pub fn confirm_policy(site: &Site, user: &'static str, policy: &str) -> TestResult {
    let spec = Cells {
        requester: user,
        action: "change_policy",
        ..pending(digest_of(&policy_action(policy))?)
    };
    confirmed(site, &spec)
}


pub fn with_request(mut body: Value, id: &str) -> Value {
    if let Some(map) = body.as_object_mut() {
        map.insert("request_id".to_owned(), Value::String(id.to_owned()));
    }
    body
}


/// The outcome and the parameters of the last `command.issue` record.
pub fn last_issue(site: &Site) -> Result<(String, Value), TestError> {
    let audit = audit_text(site)?;
    let record: Value = serde_json::from_str(
        audit
            .lines()
            .rfind(|line| line.contains("\"command.issue\""))
            .ok_or("no command.issue record")?,
    )?;
    let outcome = record.get("outcome").and_then(Value::as_str).ok_or("no outcome")?.to_owned();
    Ok((outcome, record.get("parameters").ok_or("no parameters")?.clone()))
}


pub fn last_reason(site: &Site) -> Result<String, TestError> {
    let (outcome, parameters) = last_issue(site)?;
    assert_eq!(outcome, "denied", "{parameters}");
    Ok(parameters.get("reason").and_then(Value::as_str).ok_or("no reason")?.to_owned())
}
