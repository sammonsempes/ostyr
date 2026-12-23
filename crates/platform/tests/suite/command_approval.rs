use crate::commands::{audit_text, code_of, published, site_with_runtime, GateRows, Site};
use crate::commands_sensitive::{admin_post, policies, policy_body, sensitive_lines, site_of, update_body, FULL};
use crate::commands_site::{capture, logged};
use crate::fixture::{APPROVER, COMMANDER, READER};
use crate::types::{TestError, TestResult};
use agent_command::model::{Action, PackageManager};
use cmdb::model::Criticality;
use command_issue::issue::{action_of, IssueAction};
use command_issue::limits::Limits;
use core_api::model::ApiIdentity;
use core_api::types::SharedListener;
use core_auth::random::os_random;
use core_auth::store::update_store_file;
use core_config::reload::{reload, ReloadOutcome};
use core_config::types::SettingsMap;
use pg_fake::fake::int8_cell;
use platform::command_approval::{
    approval_files_of, approval_reason, asset_of, criticality_of_text, criticality_token, declared_level, gate_scope, load_approval_policy,
    open_approval, open_refusal_reason, policy_config_error, policy_state, request_fault, request_id_of, requires_approval, SETTING_AGENT_MAP_FILE,
    SETTING_APPROVAL_POLICY_FILE,
};
use platform::command_requests::command_digest;
use platform::commands::{append_record, Caller, AUDIT_DECLARED_KEYS};
use remote_shell::command_request_model::{CommandBinding, CommandRow};
use remote_shell::error::{ApprovalError, PolicyError, StoreError};
use remote_shell::open::OpenRefusal;
use remote_shell::request_model::{RequestKind, RequestRow, RequestState};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::sync::{MutexGuard, PoisonError};
use time::OffsetDateTime;


const UPDATE: &str = "/commands/update";


const POLICY: &str = "/commands/change_policy";


const REQUEST_ID: &str = "0123456789abcdef0123456789abcdef";


const POOL: usize = 4;


const STATUS_CREATED: u16 = 201;


const STATUS_FORBIDDEN: u16 = 403;


const STATUS_BAD_REQUEST: u16 = 400;


const STATUS_UNAVAILABLE: u16 = 503;


const STATUS_INTERNAL: u16 = 500;


const SHA_BYTES: usize = 32;


const SIGNATURE_BYTE: u8 = 0xcd;


const SIGNATURE_BYTES: usize = 64;


const UPDATE_SIZE: u64 = 1_000;


const POLICY_VERSION: u64 = 3;


const POLICY_TEXT: &str = "settings:\n  poll_seconds: 90\n";


const AGE_SECONDS: i64 = 30;


const SEVENTEEN: usize = 17;


const DIGEST_CHARS: usize = 64;


const LIFETIME: i64 = 900;


const SKEW: i64 = 5;


const REVOKED_AHEAD: i64 = 3_600;


const NANOS_PER_SECOND: i64 = 1_000_000_000;


const OLD_SECONDS: i64 = 1_000;


const FAILING_CRITICALITY: &str = "cmdb_attributes";


const FAILING_READ: &str = "request_id = $2 AND kind = 'command'";


const FAILING_EVIDENCE: &str = "remote_shell_approvals a";


const FAILING_CONSUME: &str = "SET state = 'used'";


struct Cells {
    requester: &'static str,
    asset: &'static str,
    action: &'static str,
    digest: String,
    state: &'static str,
    created_at: i64,
}


fn text(value: &str) -> Option<Vec<u8>> {
    Some(value.as_bytes().to_vec())
}


fn now() -> i64 {
    OffsetDateTime::now_utc().unix_timestamp()
}


fn update_action() -> IssueAction {
    IssueAction::Update {
        version: "1.2.3".to_owned(),
        sha256: "ab".repeat(SHA_BYTES),
        size: UPDATE_SIZE,
        release_signature: [SIGNATURE_BYTE; SIGNATURE_BYTES],
    }
}


fn policy_action() -> IssueAction {
    IssueAction::ChangePolicy {
        version: POLICY_VERSION,
        policy: POLICY_TEXT.to_owned(),
    }
}


fn digest_of(action: &IssueAction) -> Result<String, TestError> {
    Ok(command_digest(postcard::to_stdvec::<Action>, "acme", "agent1", &action_of(action))?)
}


fn cells_of(spec: &Cells) -> Vec<Option<Vec<u8>>> {
    vec![
        text(REQUEST_ID),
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


fn pending(digest: String) -> Cells {
    Cells {
        requester: COMMANDER,
        asset: "agent1",
        action: "update",
        digest,
        state: "pending",
        created_at: now() - AGE_SECONDS,
    }
}


fn rows_of(site: &Site) -> MutexGuard<'_, GateRows> {
    site.script.rows.lock().unwrap_or_else(PoisonError::into_inner)
}


fn approval_row(approver: &str, kind: &str) -> Vec<Option<Vec<u8>>> {
    vec![text(approver), int8_cell(now()), text(kind)]
}


fn critical(site: &Site) {
    rows_of(site).criticality = vec![["critical".to_owned(), "declared".to_owned()]];
}


fn approved_request(site: &Site, spec: &Cells) {
    let mut rows = rows_of(site);
    rows.request = vec![cells_of(spec)];
    rows.approvals = vec![approval_row(APPROVER, "command")];
    rows.consumed = vec![cells_of(spec)];
}


fn with_request(mut body: Value, id: &str) -> Value {
    if let Some(map) = body.as_object_mut() {
        map.insert("request_id".to_owned(), Value::String(id.to_owned()));
    }
    body
}


fn failing(site: &Site, needle: &'static str) {
    *site.script.failing.lock().unwrap_or_else(PoisonError::into_inner) = Some(needle);
}


fn nothing_issued(site: &Site) {
    assert!(published(site).is_empty());
    assert_eq!(site.script.counter.load(std::sync::atomic::Ordering::SeqCst), 0);
}


async fn update_with(site: &Site, id: Option<&str>) -> Result<(u16, String), TestError> {
    let body = id.map_or_else(|| update_body("agent1"), |given| with_request(update_body("agent1"), given));
    let (status, json) = admin_post(site, UPDATE, &body).await?;
    Ok((status, code_of(&json).to_owned()))
}


#[test]
fn only_update_change_policy_and_deploy_package_can_need_an_approval() -> TestResult {
    let desktop = IssueAction::OpenDesktop {
        session_id: "s".to_owned(),
        requester: "r".to_owned(),
        max_seconds: 1,
    };
    let shell = IssueAction::OpenShell {
        session_id: "s".to_owned(),
        asset: "a".to_owned(),
        ticket: "t".to_owned(),
        requester: "r".to_owned(),
        approvers: Vec::new(),
        max_seconds: 1,
        idle_seconds: 1,
    };
    assert!(!requires_approval(&shell));
    let deploy = IssueAction::DeployPackage {
        manager: PackageManager::Apt,
        package: "nginx".to_owned(),
        version: "1.0".to_owned(),
        service: None,
        settle_seconds: 0,
    };
    assert!(requires_approval(&deploy));
    assert_eq!(
        [
            requires_approval(&IssueAction::Ping),
            requires_approval(&IssueAction::CollectStatus),
            requires_approval(&desktop),
            requires_approval(&update_action()),
            requires_approval(&policy_action()),
        ],
        [false, false, false, true, true]
    );
    Ok(())
}


#[test]
fn the_criticality_tokens_round_trip_and_anything_else_is_none() -> TestResult {
    [Criticality::Low, Criticality::Medium, Criticality::High, Criticality::Critical]
        .into_iter()
        .for_each(|level| assert_eq!(criticality_of_text(criticality_token(level)), Some(level)));
    assert_eq!(criticality_of_text("Low"), None);
    assert_eq!(criticality_of_text(""), None);
    assert_eq!(declared_level(Some(("low".to_owned(), "declared".to_owned()))), Some(Criticality::Low));
    assert_eq!(declared_level(Some(("low".to_owned(), "api".to_owned()))), None);
    assert_eq!(declared_level(Some(("lowish".to_owned(), "declared".to_owned()))), None);
    assert_eq!(declared_level(None), None);
    Ok(())
}


fn map_of(tenant: &str, pairs: &[(&str, &str)]) -> remote_shell::agent_map::AgentMap {
    remote_shell::agent_map::AgentMap {
        tenant: tenant.to_owned(),
        agents: pairs
            .iter()
            .map(|(asset, agent)| ((*asset).to_owned(), (*agent).to_owned()))
            .collect::<BTreeMap<_, _>>(),
        criticality: BTreeMap::new(),
    }
}


#[test]
fn the_asset_of_an_agent_is_the_one_operator_entry_of_this_tenant() -> TestResult {
    let map = map_of("acme", &[("web01", "agent1"), ("web02", "agent2")]);
    assert_eq!(asset_of(&map, "acme", "agent1").as_deref(), Some("web01"));
    assert_eq!(asset_of(&map, "acme", "agent3"), None);
    assert_eq!(asset_of(&map, "other", "agent1"), None);
    assert_eq!(asset_of(&map, "acme", "AGENT1"), None);
    let twice = map_of("acme", &[("web01", "agent1"), ("web09", "agent1")]);
    assert_eq!(asset_of(&twice, "acme", "agent1"), None);
    Ok(())
}


#[test]
fn a_policy_state_names_the_threshold_and_the_errors_keep_their_cause() -> TestResult {
    let state = policy_state(&remote_shell::policy::ValidatedPolicy::default());
    assert_eq!(state.get("approval.dual_approval_from").map(String::as_str), Some("critical"));
    let invalid = policy_config_error(PolicyError::Invalid {
        file: "p.yaml".to_owned(),
        field: "dual_approval_from",
    });
    assert!(invalid.to_string().contains("p.yaml") && invalid.to_string().contains("dual_approval_from"));
    let config = policy_config_error(PolicyError::Config(core_config::error::ConfigError::WatchedFile {
        file: "q.yaml".to_owned(),
        reason: "x".to_owned(),
    }));
    assert!(config.to_string().contains("q.yaml"));
    let dir = tempfile::tempdir()?;
    let file = dir.path().join("policy.yaml");
    fs::write(&file, "dual_approval_from: high\n")?;
    assert_eq!(
        remote_shell::policy::policy_of(&load_approval_policy(&file)?).dual_approval_from,
        Criticality::High
    );
    fs::write(&file, "dual_approval_from: high\nidle_timeout_seconds: 0\n")?;
    assert!(load_approval_policy(&file).is_err());
    fs::write(&file, "extra: 1\n")?;
    assert!(load_approval_policy(&file).is_err());
    assert!(load_approval_policy(&dir.path().join("missing.yaml")).is_err());
    Ok(())
}


#[test]
fn the_two_files_are_both_set_or_both_absent() -> TestResult {
    let settings = |policy: bool, agents: bool| -> SettingsMap {
        [
            policy.then(|| (SETTING_APPROVAL_POLICY_FILE.to_owned(), "/p".to_owned())),
            agents.then(|| (SETTING_AGENT_MAP_FILE.to_owned(), "/a".to_owned())),
        ]
        .into_iter()
        .flatten()
        .collect()
    };
    assert!(matches!(approval_files_of(&settings(true, true)), Ok(Some(_))));
    assert!(matches!(approval_files_of(&settings(false, false)), Ok(None)));
    let missing_agents = approval_files_of(&settings(true, false)).err().map(|error| error.to_string());
    assert!(missing_agents.is_some_and(|text| text.contains(SETTING_AGENT_MAP_FILE)));
    let missing_policy = approval_files_of(&settings(false, true)).err().map(|error| error.to_string());
    assert!(missing_policy.is_some_and(|text| text.contains(SETTING_APPROVAL_POLICY_FILE)));
    Ok(())
}


#[test]
fn a_bad_first_file_or_a_single_file_refuses_the_start() -> TestResult {
    let dir = tempfile::tempdir()?;
    let listener: SharedListener = core_api::server::new_listener();
    let policy = dir.path().join("policy.yaml");
    let agents = dir.path().join("agents.yaml");
    fs::write(&policy, "dual_approval_from: critical\n")?;
    fs::write(&agents, "tenant: acme\nagents:\n  - agent_id: agent1\n    asset: web01\n")?;
    let settings = |policy_file: &Path, agent_file: &Path| -> SettingsMap {
        [
            (SETTING_APPROVAL_POLICY_FILE.to_owned(), policy_file.display().to_string()),
            (SETTING_AGENT_MAP_FILE.to_owned(), agent_file.display().to_string()),
        ]
        .into_iter()
        .collect()
    };
    assert!(open_approval(&settings(&policy, &agents), "acme", "platform", &listener)?.is_some());
    assert!(open_approval(&SettingsMap::new(), "acme", "platform", &listener)?.is_none());
    assert!(open_approval(&settings(&dir.path().join("none"), &agents), "acme", "platform", &listener).is_err());
    assert!(open_approval(&settings(&policy, &dir.path().join("none")), "acme", "platform", &listener).is_err());
    fs::write(&agents, "tenant: other\nagents: []\n")?;
    assert!(open_approval(&settings(&policy, &agents), "acme", "platform", &listener).is_err());
    let single: SettingsMap = [(SETTING_AGENT_MAP_FILE.to_owned(), agents.display().to_string())].into_iter().collect();
    assert!(open_approval(&single, "acme", "platform", &listener).is_err());
    Ok(())
}


#[test]
fn the_request_id_has_a_grammar() -> TestResult {
    assert_eq!(request_id_of(None).ok(), Some(None));
    assert_eq!(request_id_of(Some(REQUEST_ID)).ok(), Some(Some(REQUEST_ID)));
    for bad in [
        "",
        "ABCDEF0123456789abcdef0123456789",
        "0123456789abcdef0123456789abcde",
        "0123456789abcdef0123456789abcdef0",
        "g123456789abcdef0123456789abcdef",
    ] {
        assert_eq!(
            request_id_of(Some(bad)).err().map(|refusal| refusal.code),
            Some("invalid_request_id"),
            "{bad}"
        );
    }
    Ok(())
}


#[test]
fn every_refusal_cause_has_its_own_fixed_reason() -> TestResult {
    assert_eq!(open_refusal_reason(&OpenRefusal::TooManyApprovals), "too_many_approvals");
    assert_eq!(open_refusal_reason(&OpenRefusal::ApprovalRequired), "approval_invalid");
    assert_eq!(open_refusal_reason(&OpenRefusal::Role), "approval_invalid");
    assert_eq!(approval_reason(&ApprovalError::TooMany).ok(), Some("too_many_approvals"));
    assert_eq!(approval_reason(&ApprovalError::KindMismatch).ok(), Some("approval_invalid"));
    assert_eq!(approval_reason(&ApprovalError::NotAvailable).ok(), Some("approval_invalid"));
    assert_eq!(
        approval_reason(&ApprovalError::Store(StoreError::BadRow { column: "x" }))
            .err()
            .map(|refusal| refusal.code),
        Some("command_unavailable")
    );
    Ok(())
}


fn command_row(spec: &Cells) -> CommandRow {
    CommandRow {
        request: RequestRow {
            request_id: REQUEST_ID.to_owned(),
            kind: RequestKind::Command,
            requester: spec.requester.to_owned(),
            asset: spec.asset.to_owned(),
            ticket: "CHG-1".to_owned(),
            created_at: spec.created_at,
            state: if spec.state == "used" {
                RequestState::Used
            } else {
                RequestState::Pending
            },
        },
        action: spec.action.to_owned(),
        digest: spec.digest.clone(),
        summary: "s".to_owned(),
    }
}


#[test]
fn a_request_must_be_live_pending_and_bound_to_this_requester_agent_action_and_digest() -> TestResult {
    let digest = "d".repeat(DIGEST_CHARS);
    let binding = CommandBinding {
        asset: "agent1",
        action: "update",
        digest: &digest,
    };
    let at = now();
    let fault = |spec: &Cells| request_fault(&command_row(spec), COMMANDER, "agent1", &binding, at);
    assert_eq!(fault(&pending(digest.clone())), None);
    assert_eq!(
        fault(&Cells {
            state: "used",
            ..pending(digest.clone())
        }),
        Some("request_used")
    );
    assert_eq!(
        fault(&Cells {
            requester: "other",
            ..pending(digest.clone())
        }),
        Some("request_mismatch")
    );
    assert_eq!(
        fault(&Cells {
            asset: "agent2",
            ..pending(digest.clone())
        }),
        Some("request_mismatch")
    );
    assert_eq!(
        fault(&Cells {
            action: "change_policy",
            ..pending(digest.clone())
        }),
        Some("request_mismatch")
    );
    assert_eq!(fault(&pending("e".repeat(DIGEST_CHARS))), Some("request_mismatch"));
    assert_eq!(
        fault(&Cells {
            created_at: at - LIFETIME,
            ..pending(digest.clone())
        }),
        Some("no_request")
    );
    assert_eq!(
        fault(&Cells {
            created_at: at - LIFETIME + 1,
            ..pending(digest.clone())
        }),
        None
    );
    assert_eq!(
        fault(&Cells {
            created_at: at + SKEW,
            ..pending(digest.clone())
        }),
        None
    );
    assert_eq!(
        fault(&Cells {
            created_at: at + SKEW + 1,
            ..pending(digest.clone())
        }),
        Some("no_request")
    );
    Ok(())
}


#[test]
fn the_new_audit_keys_are_declared() -> TestResult {
    assert!(["approval_request", "approved_by", "criticality"]
        .iter()
        .all(|key| AUDIT_DECLARED_KEYS.contains(key)));
    Ok(())
}


#[tokio::test]
async fn a_low_asset_is_issued_without_a_request_and_audited_with_its_criticality() -> TestResult {
    let site = site_of(FULL).await?;
    let (status, code) = update_with(&site, None).await?;
    assert_eq!((status, code.as_str()), (STATUS_CREATED, ""));
    assert_eq!(rows_of(&site).seen, ["criticality"]);
    let audit = audit_text(&site)?;
    assert!(audit.contains("\"criticality\"") && audit.contains("\"low\""), "{audit}");
    assert!(!audit.contains("approval_request") && !audit.contains("approved_by"));
    Ok(())
}


#[tokio::test]
async fn a_request_given_for_a_low_asset_is_not_consumed() -> TestResult {
    let site = site_of(FULL).await?;
    let (status, _) = update_with(&site, Some(REQUEST_ID)).await?;
    assert_eq!(status, STATUS_CREATED);
    assert_eq!(rows_of(&site).seen, ["criticality"]);
    Ok(())
}


#[tokio::test]
async fn a_critical_asset_without_a_request_is_403_audited_and_burns_no_sequence() -> TestResult {
    let site = site_of(FULL).await?;
    critical(&site);
    let (status, code) = update_with(&site, None).await?;
    assert_eq!((status, code.as_str()), (STATUS_FORBIDDEN, "approval_required"));
    nothing_issued(&site);
    assert_eq!(rows_of(&site).seen, ["criticality"]);
    let audit = audit_text(&site)?;
    assert!(audit.contains("\"denied\"") && audit.contains("no_request"), "{audit}");
    Ok(())
}


#[tokio::test]
async fn an_unknown_agent_an_api_source_and_an_unparsable_value_are_all_critical() -> TestResult {
    for rows in [
        vec![["low".to_owned(), "api".to_owned()]],
        vec![["low".to_owned(), "observed".to_owned()]],
        vec![["lowish".to_owned(), "declared".to_owned()]],
        Vec::new(),
    ] {
        let site = site_of(FULL).await?;
        rows_of(&site).criticality = rows;
        let (status, code) = update_with(&site, None).await?;
        assert_eq!((status, code.as_str()), (STATUS_FORBIDDEN, "approval_required"));
        nothing_issued(&site);
    }
    let unknown = site_of(FULL).await?;
    let (status, json) = admin_post(&unknown, UPDATE, &update_body("agent9")).await?;
    assert_eq!((status, code_of(&json)), (STATUS_FORBIDDEN, "approval_required"));
    assert_eq!(rows_of(&unknown).seen, Vec::<&str>::new());
    nothing_issued(&unknown);
    Ok(())
}


#[tokio::test]
async fn a_failed_criticality_read_is_503_and_never_low() -> TestResult {
    let site = site_of(FULL).await?;
    failing(&site, FAILING_CRITICALITY);
    let (status, code) = update_with(&site, None).await?;
    assert_eq!((status, code.as_str()), (STATUS_UNAVAILABLE, "command_unavailable"));
    nothing_issued(&site);
    assert!(audit_text(&site)?.contains("command_unavailable"));
    Ok(())
}


#[tokio::test]
async fn a_second_criticality_row_is_a_malformed_read_and_503() -> TestResult {
    let site = site_of(FULL).await?;
    rows_of(&site).criticality = vec![["low".to_owned(), "declared".to_owned()], ["low".to_owned(), "declared".to_owned()]];
    let (status, _) = update_with(&site, None).await?;
    assert_eq!(status, STATUS_UNAVAILABLE);
    nothing_issued(&site);
    Ok(())
}


#[tokio::test]
async fn an_approved_request_is_consumed_once_and_the_order_is_issued_with_its_audit() -> TestResult {
    let site = site_of(FULL).await?;
    critical(&site);
    approved_request(&site, &pending(digest_of(&update_action())?));
    let (status, code) = update_with(&site, Some(REQUEST_ID)).await?;
    assert_eq!((status, code.as_str()), (STATUS_CREATED, ""));
    assert_eq!(rows_of(&site).seen, ["criticality", "read", "evidence", "consume"]);
    assert_eq!(published(&site).len(), 1);
    let audit = audit_text(&site)?;
    for needle in ["approval_request", REQUEST_ID, "approved_by", APPROVER, "\"criticality\"", "\"critical\""] {
        assert!(audit.contains(needle), "{needle} {audit}");
    }
    Ok(())
}


#[tokio::test]
async fn an_approved_policy_change_is_bound_to_the_policy_text_read() -> TestResult {
    let site = site_of(FULL).await?;
    fs::write(policies(&site).join("web.yaml"), POLICY_TEXT)?;
    critical(&site);
    let spec = Cells {
        action: "change_policy",
        ..pending(digest_of(&policy_action())?)
    };
    approved_request(&site, &spec);
    let body = with_request(policy_body("agent1", "web"), REQUEST_ID);
    let (status, json) = admin_post(&site, POLICY, &body).await?;
    assert_eq!((status, code_of(&json)), (STATUS_CREATED, ""));
    assert_eq!(rows_of(&site).seen, ["criticality", "read", "evidence", "consume"]);
    fs::write(policies(&site).join("web.yaml"), "settings:\n  poll_seconds: 91\n")?;
    approved_request(&site, &spec);
    let (edited, edited_json) = admin_post(&site, POLICY, &body).await?;
    assert_eq!((edited, code_of(&edited_json)), (STATUS_FORBIDDEN, "approval_required"));
    assert_eq!(published(&site).len(), 1);
    assert!(audit_text(&site)?.contains("request_mismatch"));
    Ok(())
}


#[tokio::test]
async fn a_request_for_another_version_is_a_mismatch_and_is_not_consumed() -> TestResult {
    let site = site_of(FULL).await?;
    critical(&site);
    let other = IssueAction::Update {
        version: "9.9.9".to_owned(),
        sha256: "ab".repeat(SHA_BYTES),
        size: UPDATE_SIZE,
        release_signature: [SIGNATURE_BYTE; SIGNATURE_BYTES],
    };
    approved_request(&site, &pending(digest_of(&other)?));
    let (status, code) = update_with(&site, Some(REQUEST_ID)).await?;
    assert_eq!((status, code.as_str()), (STATUS_FORBIDDEN, "approval_required"));
    assert_eq!(rows_of(&site).seen, ["criticality", "read"]);
    nothing_issued(&site);
    assert!(audit_text(&site)?.contains("request_mismatch"));
    Ok(())
}


#[tokio::test]
async fn party_b_cannot_issue_the_request_of_party_a() -> TestResult {
    let site = site_of(FULL).await?;
    critical(&site);
    approved_request(
        &site,
        &Cells {
            requester: "someone-else",
            ..pending(digest_of(&update_action())?)
        },
    );
    let (status, code) = update_with(&site, Some(REQUEST_ID)).await?;
    assert_eq!((status, code.as_str()), (STATUS_FORBIDDEN, "approval_required"));
    assert_eq!(rows_of(&site).seen, ["criticality", "read"]);
    assert!(audit_text(&site)?.contains("request_mismatch"));
    nothing_issued(&site);
    Ok(())
}


#[tokio::test]
async fn an_unknown_used_or_expired_request_is_403_with_its_own_reason() -> TestResult {
    for (rows, reason) in [(None, "no_request"), (Some("used"), "request_used"), (Some("old"), "no_request")] {
        let site = site_of(FULL).await?;
        critical(&site);
        let digest = digest_of(&update_action())?;
        let spec = match rows {
            None => None,
            Some("used") => Some(Cells {
                state: "used",
                ..pending(digest)
            }),
            Some(_) => Some(Cells {
                created_at: now() - OLD_SECONDS,
                ..pending(digest)
            }),
        };
        rows_of(&site).request = spec.iter().map(cells_of).collect();
        let (status, code) = update_with(&site, Some(REQUEST_ID)).await?;
        assert_eq!((status, code.as_str()), (STATUS_FORBIDDEN, "approval_required"));
        assert!(audit_text(&site)?.contains(reason), "{reason}");
        nothing_issued(&site);
    }
    Ok(())
}


#[tokio::test]
async fn no_approval_a_self_approval_or_an_approver_without_the_role_is_refused_before_the_consume() -> TestResult {
    for (approver, kind) in [
        (None, "command"),
        (Some(COMMANDER), "command"),
        (Some(READER), "command"),
        (Some(APPROVER), "shell"),
    ] {
        let site = site_of(FULL).await?;
        critical(&site);
        approved_request(&site, &pending(digest_of(&update_action())?));
        rows_of(&site).approvals = approver.iter().map(|who| approval_row(who, kind)).collect();
        let (status, code) = update_with(&site, Some(REQUEST_ID)).await?;
        assert_eq!((status, code.as_str()), (STATUS_FORBIDDEN, "approval_required"), "{approver:?}");
        assert!(!rows_of(&site).seen.contains(&"consume"), "{approver:?}");
        assert!(audit_text(&site)?.contains("approval_invalid"));
        nothing_issued(&site);
    }
    Ok(())
}


#[tokio::test]
async fn a_seventeenth_approval_is_refused_with_its_own_reason() -> TestResult {
    let site = site_of(FULL).await?;
    critical(&site);
    approved_request(&site, &pending(digest_of(&update_action())?));
    rows_of(&site).approvals = (0..SEVENTEEN).map(|_| approval_row(APPROVER, "command")).collect();
    let (status, _) = update_with(&site, Some(REQUEST_ID)).await?;
    assert_eq!(status, STATUS_FORBIDDEN);
    assert!(audit_text(&site)?.contains("too_many_approvals"));
    assert!(!rows_of(&site).seen.contains(&"consume"));
    Ok(())
}


#[tokio::test]
async fn a_lost_consume_is_request_used_and_a_failed_one_is_503_and_nothing_is_published() -> TestResult {
    let site = site_of(FULL).await?;
    critical(&site);
    approved_request(&site, &pending(digest_of(&update_action())?));
    rows_of(&site).consumed = Vec::new();
    let (status, code) = update_with(&site, Some(REQUEST_ID)).await?;
    assert_eq!((status, code.as_str()), (STATUS_FORBIDDEN, "approval_required"));
    assert!(audit_text(&site)?.contains("request_used"));
    nothing_issued(&site);
    let broken = site_of(FULL).await?;
    critical(&broken);
    approved_request(&broken, &pending(digest_of(&update_action())?));
    failing(&broken, FAILING_CONSUME);
    let (failed, failed_code) = update_with(&broken, Some(REQUEST_ID)).await?;
    assert_eq!((failed, failed_code.as_str()), (STATUS_UNAVAILABLE, "command_unavailable"));
    nothing_issued(&broken);
    Ok(())
}


#[tokio::test]
async fn a_failed_request_or_evidence_read_is_503() -> TestResult {
    for needle in [FAILING_READ, FAILING_EVIDENCE] {
        let site = site_of(FULL).await?;
        critical(&site);
        approved_request(&site, &pending(digest_of(&update_action())?));
        failing(&site, needle);
        let (status, code) = update_with(&site, Some(REQUEST_ID)).await?;
        assert_eq!((status, code.as_str()), (STATUS_UNAVAILABLE, "command_unavailable"), "{needle}");
        assert!(!rows_of(&site).seen.contains(&"consume"));
        nothing_issued(&site);
    }
    Ok(())
}


#[tokio::test]
async fn a_malformed_request_id_is_a_400_before_any_read() -> TestResult {
    let site = site_of(FULL).await?;
    critical(&site);
    let (status, code) = update_with(&site, Some("not-an-id")).await?;
    assert_eq!((status, code.as_str()), (STATUS_BAD_REQUEST, "invalid_request_id"));
    fs::write(policies(&site).join("web.yaml"), POLICY_TEXT)?;
    let (policy_status, json) = admin_post(&site, POLICY, &with_request(policy_body("agent1", "web"), "X")).await?;
    assert_eq!((policy_status, code_of(&json)), (STATUS_BAD_REQUEST, "invalid_request_id"));
    assert!(rows_of(&site).seen.is_empty());
    nothing_issued(&site);
    Ok(())
}


#[tokio::test]
async fn a_dotted_agent_is_refused_before_the_gate_reads_anything() -> TestResult {
    let site = site_of(FULL).await?;
    let (status, json) = admin_post(&site, UPDATE, &update_body("x.orders")).await?;
    assert_eq!((status, code_of(&json)), (STATUS_BAD_REQUEST, "invalid_agent"));
    assert!(rows_of(&site).seen.is_empty());
    Ok(())
}


#[tokio::test]
async fn a_digest_that_cannot_be_encoded_is_a_fixed_500() -> TestResult {
    fn failing_encode(_action: &Action) -> Result<Vec<u8>, postcard::Error> {
        Err(postcard::Error::SerializeBufferFull)
    }
    let site = site_with_runtime(Limits::default(), POOL, append_record, &|dir| sensitive_lines(dir, FULL), &|runtime| {
        platform::commands::CommandsRuntime {
            encode: failing_encode,
            ..runtime
        }
    })
    .await?;
    critical(&site);
    let (status, code) = update_with(&site, Some(REQUEST_ID)).await?;
    assert_eq!((status, code.as_str()), (STATUS_INTERNAL, "internal"));
    nothing_issued(&site);
    Ok(())
}


#[tokio::test]
async fn without_the_two_files_a_gated_action_is_503_not_configured_and_ping_is_unchanged() -> TestResult {
    let site = site_with_runtime(Limits::default(), POOL, append_record, &|dir| sensitive_lines(dir, FULL), &|runtime| {
        platform::commands::CommandsRuntime { approval: None, ..runtime }
    })
    .await?;
    let (status, code) = update_with(&site, None).await?;
    assert_eq!((status, code.as_str()), (STATUS_UNAVAILABLE, "not_configured"));
    nothing_issued(&site);
    assert!(audit_text(&site)?.contains("not_configured"));
    Ok(())
}


#[tokio::test]
async fn the_threshold_is_the_live_policy_file_and_the_map_is_a_live_file() -> TestResult {
    let site = site_of(FULL).await?;
    rows_of(&site).criticality = vec![["high".to_owned(), "declared".to_owned()]];
    assert_eq!(update_with(&site, None).await?.0, STATUS_CREATED);
    let approval = site.runtime.approval.as_ref().ok_or("no approval runtime")?;
    fs::write(&approval.policy_file, "dual_approval_from: high\n")?;
    assert!(matches!(reload(&approval.policy), ReloadOutcome::Applied { .. }));
    let (status, code) = update_with(&site, None).await?;
    assert_eq!((status, code.as_str()), (STATUS_FORBIDDEN, "approval_required"));
    fs::write(&approval.policy_file, "dual_approval_from: bogus\n")?;
    assert!(!matches!(reload(&approval.policy), ReloadOutcome::Applied { .. }));
    assert_eq!(update_with(&site, None).await?.1, "approval_required");
    fs::write(&approval.agent_file, "tenant: acme\nagents:\n  - agent_id: agent1\n    asset: web09\n")?;
    assert!(matches!(reload(&approval.agents), ReloadOutcome::Applied { .. }));
    assert_eq!(asset_of(&remote_shell_map(&site)?, "acme", "agent1").as_deref(), Some("web09"));
    Ok(())
}


#[tokio::test]
async fn a_class_in_the_agent_map_never_changes_the_commands_gate() -> TestResult {
    let site = site_of(FULL).await?;
    rows_of(&site).criticality = vec![["low".to_owned(), "declared".to_owned()]];
    let approval = site.runtime.approval.as_ref().ok_or("no approval runtime")?;
    let (agent_file, agents) = (&approval.agent_file, &approval.agents);
    fs::write(
        agent_file,
        "tenant: acme\nagents:\n  - agent_id: agent1\n    asset: web01\n    criticality: critical\n",
    )?;
    assert!(matches!(reload(agents), ReloadOutcome::Applied { .. }));
    assert_eq!(update_with(&site, None).await?.0, STATUS_CREATED);
    rows_of(&site).criticality = vec![["critical".to_owned(), "declared".to_owned()]];
    fs::write(
        agent_file,
        "tenant: acme\nagents:\n  - agent_id: agent1\n    asset: web01\n    criticality: low\n",
    )?;
    assert!(matches!(reload(agents), ReloadOutcome::Applied { .. }));
    assert_eq!(update_with(&site, None).await?.1, "approval_required");
    Ok(())
}


fn remote_shell_map(site: &Site) -> Result<remote_shell::agent_map::AgentMap, TestError> {
    let approval = site.runtime.approval.as_ref().ok_or("no approval runtime")?;
    Ok((*core_config::reload::current_config(&approval.agents)).clone())
}


fn caller_of(site: &Site, tenant: &str) -> Result<Caller, TestError> {
    Ok(Caller {
        app: site.listener.state.get().ok_or("no state")?.clone(),
        identity: Arc::new(ApiIdentity {
            module: "platform".to_owned(),
            tenant: tenant.to_owned(),
            generation: 0,
        }),
        request_id: "r".to_owned(),
        user: COMMANDER.to_owned(),
        append: append_record,
        note: Vec::new(),
    })
}


#[tokio::test]
async fn a_tenant_the_register_refuses_is_a_fixed_internal_refusal_audited_denied() -> TestResult {
    let site = site_of(FULL).await?;
    assert!(gate_scope(&caller_of(&site, "acme")?, &update_action(), "agent1").is_ok());
    let refused = gate_scope(&caller_of(&site, "-x")?, &update_action(), "agent1");
    assert_eq!(refused.err().map(|refusal| refusal.code), Some("internal"));
    assert!(audit_text(&site)?.contains("\"denied\""));
    Ok(())
}


#[tokio::test]
async fn an_approver_without_an_account_or_revoked_after_the_approval_counts_for_nothing() -> TestResult {
    let ghost = site_of(FULL).await?;
    critical(&ghost);
    approved_request(&ghost, &pending(digest_of(&update_action())?));
    rows_of(&ghost).approvals = vec![approval_row("ghost", "command")];
    assert_eq!(update_with(&ghost, Some(REQUEST_ID)).await?.0, STATUS_FORBIDDEN);
    assert!(audit_text(&ghost)?.contains("approval_invalid"));
    let revoked = site_of(FULL).await?;
    critical(&revoked);
    approved_request(&revoked, &pending(digest_of(&update_action())?));
    update_store_file(&revoked.dir.path().join("accounts.json"), os_random, |accounts, _| {
        accounts.entry(APPROVER.to_owned()).and_modify(|account| {
            account.sessions_valid_after = Some((now() + REVOKED_AHEAD) * NANOS_PER_SECOND);
        });
        Ok(())
    })?
    .saved?;
    assert_eq!(update_with(&revoked, Some(REQUEST_ID)).await?.0, STATUS_FORBIDDEN);
    assert!(audit_text(&revoked)?.contains("approval_invalid"));
    assert!(!rows_of(&revoked).seen.contains(&"consume"));
    nothing_issued(&revoked);
    Ok(())
}


fn failing_append(_app: &core_api::types::SharedState, _entry: core_audit::model::NewEntry) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    Err("audit disk full".into())
}


#[tokio::test]
async fn a_denial_whose_audit_append_fails_is_still_403_and_logged() -> TestResult {
    let (_guard, buffer) = capture();
    let site = site_with_runtime(Limits::default(), POOL, failing_append, &|dir| sensitive_lines(dir, FULL), &|runtime| {
        runtime
    })
    .await?;
    critical(&site);
    let (status, code) = update_with(&site, None).await?;
    assert_eq!((status, code.as_str()), (STATUS_FORBIDDEN, "approval_required"));
    assert!(logged(&buffer).contains("command approval denial audit failed"));
    nothing_issued(&site);
    Ok(())
}


#[tokio::test]
async fn the_store_failures_of_the_gate_are_logged_with_their_category() -> TestResult {
    let (_guard, buffer) = capture();
    let site = site_of(FULL).await?;
    failing(&site, FAILING_CRITICALITY);
    assert_eq!(update_with(&site, None).await?.0, STATUS_UNAVAILABLE);
    assert!(logged(&buffer).contains("command criticality read failed"));
    let broken = site_of(FULL).await?;
    critical(&broken);
    approved_request(&broken, &pending(digest_of(&update_action())?));
    failing(&broken, FAILING_READ);
    assert_eq!(update_with(&broken, Some(REQUEST_ID)).await?.0, STATUS_UNAVAILABLE);
    assert!(logged(&buffer).contains("command approval store refused"));
    Ok(())
}
