use crate::command_confirm::{
    approval_row, approved, cells_of, classed, confirmed, digest_for, digest_of, frozen_clock, gate_rows, last_issue, last_reason, pending,
    pending_at, plant, policy_action, proof_for, proof_held, prove, requested, site_now, state_of, update_action, with_request, Cells, POLICY_TEXT,
    REQUEST_ID,
};
use crate::commands::{audit_text, body_of, code_of, post, published, site_with_clock, site_with_runtime, Site};
use crate::commands_sensitive::{admin_post, policies, policy_body, sensitive_lines, session_for, site_of, update_body, FULL};
use crate::commands_site::{capture, logged};
use crate::fixture::{ANALYST, APPROVER, COMMANDER, READER, UPDATER};
use crate::types::{TestError, TestResult};
use agent_command::model::{Action, PackageManager};
use alerts::backend::lease;
use cmdb::model::Criticality;
use command_issue::issue::IssueAction;
use command_issue::limits::Limits;
use command_issue::sequence::ALLOCATE_SQL;
use core_api::mfa_step_up::{lock_tables, StepUpProof};
use core_api::model::ApiIdentity;
use core_api::types::SharedListener;
use core_auth::random::os_random;
use core_auth::store::update_store_file;
use core_config::reload::{reload, ReloadOutcome};
use core_config::types::SettingsMap;
use platform::command_approval::{
    approval_files_of, approval_reason, asset_of, criticality_of_text, criticality_token, declared_level, gate, gate_scope, load_approval_policy,
    open_approval, open_refusal_reason, policy_config_error, policy_state, request_fault, request_id_of, requires_approval, GateInput,
    SETTING_AGENT_MAP_FILE, SETTING_APPROVAL_POLICY_FILE,
};
use platform::commands::{append_record, run_issue, Caller, CommandsState, IssueBody, AUDIT_DECLARED_KEYS};
use remote_shell::command_request_model::{CommandBinding, CommandRow};
use remote_shell::error::{ApprovalError, PolicyError, StoreError};
use remote_shell::open::OpenRefusal;
use remote_shell::request_model::{RequestKind, RequestRow, RequestState};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::sync::PoisonError;
use time::OffsetDateTime;
use tokio::sync::Semaphore;


const UPDATE: &str = "/commands/update";


const POLICY: &str = "/commands/change_policy";


const POOL: usize = 4;


const STATUS_CREATED: u16 = 201;


const STATUS_FORBIDDEN: u16 = 403;


const STATUS_BAD_REQUEST: u16 = 400;


const STATUS_UNAVAILABLE: u16 = 503;


const STATUS_INTERNAL: u16 = 500;


const SHORTER_AGE_SECONDS: i64 = 60;


const SHA_BYTES: usize = 32;


const SIGNATURE_BYTE: u8 = 0xcd;


const SIGNATURE_BYTES: usize = 64;


const UPDATE_SIZE: u64 = 1_000;


const SEVENTEEN: usize = 17;


const NINE_ORDERS: usize = 9;


const OLD_REQUEST: i64 = 200;


const PASSKEY_SECONDS: i64 = 120;


const OTHER_ID: &str = "fedcba9876543210fedcba9876543210";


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


fn now() -> i64 {
    OffsetDateTime::now_utc().unix_timestamp()
}


fn critical(site: &Site) {
    classed(site, "critical");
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
fn only_update_change_policy_and_deploy_package_need_a_confirmed_request() -> TestResult {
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
            requires_approval(&policy_action(POLICY_TEXT)),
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
async fn an_order_without_a_request_is_403_on_every_class() -> TestResult {
    for class in ["low", "medium", "high", "critical"] {
        let site = site_of(FULL).await?;
        classed(&site, class);
        prove(&site, COMMANDER, REQUEST_ID)?;
        let (status, code) = update_with(&site, None).await?;
        assert_eq!((status, code.as_str()), (STATUS_FORBIDDEN, "approval_required"), "{class}");
        assert_eq!(last_reason(&site)?, "no_request", "{class}");
        assert_eq!(gate_rows(&site).seen, ["criticality"], "{class}");
        nothing_issued(&site);
    }
    Ok(())
}


#[tokio::test]
async fn a_confirmed_request_is_consumed_and_issued_below_the_threshold_without_an_approver() -> TestResult {
    for class in ["low", "medium", "high"] {
        let site = site_of(FULL).await?;
        classed(&site, class);
        confirmed(&site, &pending(digest_of(&update_action())?))?;
        let (status, code) = update_with(&site, Some(REQUEST_ID)).await?;
        assert_eq!((status, code.as_str()), (STATUS_CREATED, ""), "{class}");
        assert_eq!(gate_rows(&site).seen, ["criticality", "read", "evidence", "consume"], "{class}");
        assert_eq!(published(&site).len(), 1);
        assert!(!proof_held(&site, COMMANDER, REQUEST_ID)?, "{class}");
        let (outcome, parameters) = last_issue(&site)?;
        assert_eq!(outcome, "success");
        assert_eq!(parameters.get("criticality").and_then(Value::as_str), Some(class));
        assert_eq!(parameters.get("approval_request").and_then(Value::as_str), Some(REQUEST_ID));
        assert!(parameters.get("approved_by").is_none(), "{parameters}");
    }
    Ok(())
}


#[tokio::test]
async fn a_request_without_its_passkey_is_403_consumes_nothing_and_works_once_confirmed() -> TestResult {
    for class in ["low", "high"] {
        let site = site_of(FULL).await?;
        classed(&site, class);
        requested(&site, &pending(digest_of(&update_action())?));
        let (status, json) = admin_post(&site, UPDATE, &with_request(update_body("agent1"), REQUEST_ID)).await?;
        assert_eq!((status, code_of(&json)), (STATUS_FORBIDDEN, "step_up_required"), "{class}");
        assert_eq!(
            json.pointer("/error/message").and_then(Value::as_str),
            Some("confirm this order with your passkey, then send it again")
        );
        assert_eq!(last_reason(&site)?, "mfa_missing");
        assert_eq!(gate_rows(&site).seen, ["criticality", "read", "evidence"]);
        nothing_issued(&site);
        prove(&site, COMMANDER, REQUEST_ID)?;
        assert_eq!(update_with(&site, Some(REQUEST_ID)).await?.0, STATUS_CREATED, "{class}");
    }
    Ok(())
}


async fn frozen_site() -> Result<Site, TestError> {
    site_with_clock(&|dir| sensitive_lines(dir, FULL), frozen_clock).await
}


#[tokio::test]
async fn each_cause_of_an_unusable_passkey_is_the_same_403_with_its_own_reason() -> TestResult {
    let at = frozen_clock().unix_timestamp();
    let created = at - OLD_REQUEST;
    let good = |verified_at: i64| proof_for(COMMANDER, REQUEST_ID, verified_at);
    let cases = [
        (
            StepUpProof {
                request_id: OTHER_ID.to_owned(),
                ..good(at)
            },
            "mfa_other_request",
        ),
        (
            StepUpProof {
                tenant: "other".to_owned(),
                ..good(at)
            },
            "mfa_other_tenant",
        ),
        (
            StepUpProof {
                subject: UPDATER.to_owned(),
                ..good(at)
            },
            "mfa_other_subject",
        ),
        (good(created - 1), "mfa_not_fresh"),
        (good(at + SKEW + 1), "mfa_not_fresh"),
        (good(at - PASSKEY_SECONDS - 1), "mfa_expired"),
    ];
    let mut bodies = BTreeSet::new();
    for (proof, reason) in cases {
        let site = frozen_site().await?;
        requested(
            &site,
            &Cells {
                created_at: created,
                ..pending(digest_of(&update_action())?)
            },
        );
        plant(&site, (COMMANDER, REQUEST_ID), proof)?;
        let (status, json) = admin_post(&site, UPDATE, &with_request(update_body("agent1"), REQUEST_ID)).await?;
        assert_eq!((status, code_of(&json)), (STATUS_FORBIDDEN, "step_up_required"), "{reason}");
        bodies.insert(json.to_string());
        assert_eq!(last_reason(&site)?, reason);
        assert!(!gate_rows(&site).seen.contains(&"consume"), "{reason}");
        assert!(proof_held(&site, COMMANDER, REQUEST_ID)?, "{reason}");
        nothing_issued(&site);
    }
    assert_eq!(bodies.len(), 1, "{bodies:?}");
    Ok(())
}


#[tokio::test]
async fn a_passkey_of_exactly_the_maximum_age_or_of_the_second_of_the_request_is_accepted() -> TestResult {
    let at = frozen_clock().unix_timestamp();
    for (created_at, verified_at) in [(at - OLD_REQUEST, at - PASSKEY_SECONDS), (at - 1, at - 1)] {
        let site = frozen_site().await?;
        let spec = Cells {
            created_at,
            ..pending(digest_of(&update_action())?)
        };
        requested(&site, &spec);
        plant(&site, (COMMANDER, REQUEST_ID), proof_for(COMMANDER, REQUEST_ID, verified_at))?;
        assert_eq!(update_with(&site, Some(REQUEST_ID)).await?, (STATUS_CREATED, String::new()));
    }
    Ok(())
}


#[tokio::test]
async fn a_passkey_given_for_another_request_does_not_confirm_this_one() -> TestResult {
    let site = site_of(FULL).await?;
    requested(&site, &pending(digest_of(&update_action())?));
    prove(&site, COMMANDER, OTHER_ID)?;
    prove(&site, UPDATER, REQUEST_ID)?;
    assert_eq!(update_with(&site, Some(REQUEST_ID)).await?.1, "step_up_required");
    assert_eq!(last_reason(&site)?, "mfa_missing");
    nothing_issued(&site);
    Ok(())
}


#[tokio::test]
async fn neither_a_passkey_nor_an_approval_stands_for_the_other_on_a_critical_asset() -> TestResult {
    let site = site_of(FULL).await?;
    critical(&site);
    let spec = pending(digest_of(&update_action())?);
    confirmed(&site, &spec)?;
    assert_eq!(update_with(&site, Some(REQUEST_ID)).await?.1, "approval_required");
    assert_eq!(last_reason(&site)?, "approval_invalid");
    let unconfirmed = site_of(FULL).await?;
    critical(&unconfirmed);
    requested(&unconfirmed, &spec);
    gate_rows(&unconfirmed).approvals = vec![approval_row(APPROVER, "command", now())];
    assert_eq!(update_with(&unconfirmed, Some(REQUEST_ID)).await?.1, "step_up_required");
    assert_eq!(last_reason(&unconfirmed)?, "mfa_missing");
    for refused in [&site, &unconfirmed] {
        assert!(!gate_rows(refused).seen.contains(&"consume"));
        nothing_issued(refused);
    }
    Ok(())
}


#[tokio::test]
async fn a_class_changed_after_the_request_is_the_one_that_decides() -> TestResult {
    let raised = site_of(FULL).await?;
    confirmed(&raised, &pending(digest_of(&update_action())?))?;
    critical(&raised);
    assert_eq!(update_with(&raised, Some(REQUEST_ID)).await?.1, "approval_required");
    assert_eq!(last_reason(&raised)?, "approval_invalid");
    nothing_issued(&raised);
    let lowered = site_of(FULL).await?;
    critical(&lowered);
    requested(&lowered, &pending(digest_of(&update_action())?));
    classed(&lowered, "low");
    assert_eq!(update_with(&lowered, Some(REQUEST_ID)).await?.1, "step_up_required");
    prove(&lowered, COMMANDER, REQUEST_ID)?;
    assert_eq!(update_with(&lowered, Some(REQUEST_ID)).await?.0, STATUS_CREATED);
    assert_eq!(gate_rows(&lowered).seen.last(), Some(&"consume"));
    Ok(())
}


#[tokio::test]
async fn nine_confirmed_orders_in_a_row_all_leave() -> TestResult {
    let site = frozen_site().await?;
    for order in 0..NINE_ORDERS {
        let spec = Cells {
            id: format!("{order:032x}"),
            ..pending_at(digest_of(&update_action())?, site_now(&site)?)
        };
        confirmed(&site, &spec)?;
        assert_eq!(update_with(&site, Some(&spec.id)).await?, (STATUS_CREATED, String::new()), "{order}");
        assert!(!proof_held(&site, COMMANDER, &spec.id)?);
    }
    assert_eq!(published(&site).len(), NINE_ORDERS);
    Ok(())
}


#[tokio::test]
async fn the_loser_of_a_race_reads_a_used_request_never_a_missing_passkey() -> TestResult {
    let site = site_of(FULL).await?;
    confirmed(&site, &pending(digest_of(&update_action())?))?;
    let state = state_of(&site)?.clone();
    {
        let mut rows = gate_rows(&site);
        rows.consumed = Vec::new();
        rows.on_read = Some(Arc::new(move || lock_tables(&state).proofs.clear()));
    }
    assert_eq!(update_with(&site, Some(REQUEST_ID)).await?.1, "approval_required");
    assert!(!proof_held(&site, COMMANDER, REQUEST_ID)?);
    assert_eq!(last_reason(&site)?, "request_used");
    nothing_issued(&site);
    Ok(())
}


#[tokio::test]
async fn an_order_that_fails_after_the_consume_leaves_the_request_used_and_the_passkey_gone() -> TestResult {
    let site = site_of(FULL).await?;
    confirmed(&site, &pending(digest_of(&update_action())?))?;
    failing(&site, ALLOCATE_SQL);
    assert_eq!(update_with(&site, Some(REQUEST_ID)).await?.0, STATUS_UNAVAILABLE);
    assert_eq!(gate_rows(&site).seen.last(), Some(&"consume"));
    assert!(!proof_held(&site, COMMANDER, REQUEST_ID)?);
    assert!(published(&site).is_empty());
    Ok(())
}


#[tokio::test]
async fn ping_and_collect_status_ask_for_no_request_and_no_passkey() -> TestResult {
    let site = site_of(FULL).await?;
    let token = session_for(&site, ANALYST)?;
    for path in ["/commands/ping", "/commands/collect_status"] {
        assert_eq!(post(&site, Some(&token), path, body_of("agent1")).await?.0, STATUS_CREATED, "{path}");
    }
    assert!(gate_rows(&site).seen.is_empty());
    Ok(())
}


#[tokio::test]
async fn a_package_that_reached_the_gate_would_still_need_a_request() -> TestResult {
    let site = site_of(FULL).await?;
    let deploy = IssueAction::DeployPackage {
        manager: PackageManager::Apt,
        package: "nginx".to_owned(),
        version: "1.0".to_owned(),
        service: None,
        settle_seconds: 0,
    };
    let commands = CommandsState {
        runtime: site.runtime.clone(),
        engine: Arc::clone(&site.engine),
        permits: Arc::new(Semaphore::new(1)),
    };
    let caller = caller_of(&site, "acme")?;
    let held = lease(&commands.engine, &commands.permits).await?;
    let input = GateInput {
        agent: "agent1",
        request_id: None,
    };
    let refused = gate((&caller, &commands, &held), (&deploy, &input)).await.err();
    assert_eq!(refused.map(|refusal| refusal.code), Some("approval_required"));
    assert_eq!(last_reason(&site)?, "no_request");
    drop(held);
    let body = IssueBody {
        agent_id: "agent1".to_owned(),
    };
    let stopped = run_issue(&caller, &commands, &deploy, &body, None).await.err();
    assert_eq!(
        stopped.map(|refusal| (refusal.status.as_u16(), refusal.code)),
        Some((STATUS_FORBIDDEN, "deployment_route_only"))
    );
    nothing_issued(&site);
    Ok(())
}


#[tokio::test]
async fn the_action_comes_from_the_row_of_the_request_whatever_route_confirmed_it() -> TestResult {
    let site = site_of(FULL).await?;
    fs::write(policies(&site).join("web.yaml"), POLICY_TEXT)?;
    confirmed(&site, &pending(digest_of(&policy_action(POLICY_TEXT))?))?;
    let body = with_request(policy_body("agent1", "web"), REQUEST_ID);
    let (status, json) = admin_post(&site, POLICY, &body).await?;
    assert_eq!((status, code_of(&json)), (STATUS_FORBIDDEN, "approval_required"));
    assert_eq!(last_reason(&site)?, "request_mismatch");
    nothing_issued(&site);
    confirmed(&site, &pending(digest_of(&update_action())?))?;
    assert_eq!(update_with(&site, Some(REQUEST_ID)).await?.0, STATUS_CREATED);
    Ok(())
}


#[tokio::test]
async fn a_confirmation_for_one_agent_is_not_one_for_another() -> TestResult {
    let site = site_of(FULL).await?;
    approved(&site, &pending(digest_of(&update_action())?))?;
    let (status, json) = admin_post(&site, UPDATE, &with_request(update_body("agent2"), REQUEST_ID)).await?;
    assert_eq!((status, code_of(&json)), (STATUS_FORBIDDEN, "approval_required"));
    assert_eq!(last_reason(&site)?, "request_mismatch");
    assert!(proof_held(&site, COMMANDER, REQUEST_ID)?);
    nothing_issued(&site);
    Ok(())
}


#[tokio::test]
async fn a_shorter_passkey_age_applies_to_the_next_order() -> TestResult {
    let site = frozen_site().await?;
    let at = frozen_clock().unix_timestamp();
    let spec = Cells {
        created_at: at - OLD_REQUEST,
        ..pending(digest_of(&update_action())?)
    };
    let half_old = || proof_for(COMMANDER, REQUEST_ID, at - SHORTER_AGE_SECONDS - 1);
    requested(&site, &spec);
    plant(&site, (COMMANDER, REQUEST_ID), half_old())?;
    assert_eq!(update_with(&site, Some(REQUEST_ID)).await?.0, STATUS_CREATED);
    let approval = site.runtime.approval.as_ref().ok_or("no approval runtime")?;
    fs::write(
        &approval.policy_file,
        format!("dual_approval_from: high\nmfa_max_age_seconds: {SHORTER_AGE_SECONDS}\n"),
    )?;
    assert!(matches!(reload(&approval.policy), ReloadOutcome::Applied { .. }));
    requested(&site, &spec);
    plant(&site, (COMMANDER, REQUEST_ID), half_old())?;
    assert_eq!(update_with(&site, Some(REQUEST_ID)).await?.1, "step_up_required");
    assert_eq!(last_reason(&site)?, "mfa_expired");
    Ok(())
}


#[tokio::test]
async fn a_critical_asset_without_a_request_is_403_audited_and_burns_no_sequence() -> TestResult {
    let site = site_of(FULL).await?;
    critical(&site);
    prove(&site, COMMANDER, REQUEST_ID)?;
    let (status, code) = update_with(&site, None).await?;
    assert_eq!((status, code.as_str()), (STATUS_FORBIDDEN, "approval_required"));
    nothing_issued(&site);
    assert_eq!(gate_rows(&site).seen, ["criticality"]);
    assert_eq!(last_reason(&site)?, "no_request");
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
        gate_rows(&site).criticality = rows;
        confirmed(&site, &pending(digest_of(&update_action())?))?;
        let (status, code) = update_with(&site, Some(REQUEST_ID)).await?;
        assert_eq!((status, code.as_str()), (STATUS_FORBIDDEN, "approval_required"));
        assert_eq!(last_reason(&site)?, "approval_invalid");
        nothing_issued(&site);
    }
    let unknown = site_of(FULL).await?;
    let spec = Cells {
        asset: "agent9",
        ..pending(digest_for("agent9", &update_action())?)
    };
    confirmed(&unknown, &spec)?;
    let (status, json) = admin_post(&unknown, UPDATE, &with_request(update_body("agent9"), REQUEST_ID)).await?;
    assert_eq!((status, code_of(&json)), (STATUS_FORBIDDEN, "approval_required"));
    assert_eq!(gate_rows(&unknown).seen, ["read", "evidence"]);
    assert_eq!(last_reason(&unknown)?, "approval_invalid");
    nothing_issued(&unknown);
    Ok(())
}


#[tokio::test]
async fn a_failed_criticality_read_is_503_and_never_low() -> TestResult {
    let site = site_of(FULL).await?;
    confirmed(&site, &pending(digest_of(&update_action())?))?;
    failing(&site, FAILING_CRITICALITY);
    let (status, code) = update_with(&site, Some(REQUEST_ID)).await?;
    assert_eq!((status, code.as_str()), (STATUS_UNAVAILABLE, "command_unavailable"));
    nothing_issued(&site);
    assert_eq!(last_reason(&site)?, "command_unavailable");
    assert!(proof_held(&site, COMMANDER, REQUEST_ID)?);
    Ok(())
}


#[tokio::test]
async fn a_second_criticality_row_is_a_malformed_read_and_503() -> TestResult {
    let site = site_of(FULL).await?;
    gate_rows(&site).criticality = vec![["low".to_owned(), "declared".to_owned()], ["low".to_owned(), "declared".to_owned()]];
    confirmed(&site, &pending(digest_of(&update_action())?))?;
    let (status, _) = update_with(&site, Some(REQUEST_ID)).await?;
    assert_eq!(status, STATUS_UNAVAILABLE);
    assert_eq!(gate_rows(&site).seen, ["criticality"]);
    nothing_issued(&site);
    Ok(())
}


#[tokio::test]
async fn an_approved_request_is_consumed_once_and_the_order_is_issued_with_its_audit() -> TestResult {
    let site = site_of(FULL).await?;
    critical(&site);
    approved(&site, &pending(digest_of(&update_action())?))?;
    let (status, code) = update_with(&site, Some(REQUEST_ID)).await?;
    assert_eq!((status, code.as_str()), (STATUS_CREATED, ""));
    assert_eq!(gate_rows(&site).seen, ["criticality", "read", "evidence", "consume"]);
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
        ..pending(digest_of(&policy_action(POLICY_TEXT))?)
    };
    approved(&site, &spec)?;
    let body = with_request(policy_body("agent1", "web"), REQUEST_ID);
    let (status, json) = admin_post(&site, POLICY, &body).await?;
    assert_eq!((status, code_of(&json)), (STATUS_CREATED, ""));
    assert_eq!(gate_rows(&site).seen, ["criticality", "read", "evidence", "consume"]);
    fs::write(policies(&site).join("web.yaml"), "settings:\n  poll_seconds: 91\n")?;
    approved(&site, &spec)?;
    let (edited, edited_json) = admin_post(&site, POLICY, &body).await?;
    assert_eq!((edited, code_of(&edited_json)), (STATUS_FORBIDDEN, "approval_required"));
    assert_eq!(published(&site).len(), 1);
    assert_eq!(last_reason(&site)?, "request_mismatch");
    assert!(proof_held(&site, COMMANDER, REQUEST_ID)?);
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
    approved(&site, &pending(digest_of(&other)?))?;
    let (status, code) = update_with(&site, Some(REQUEST_ID)).await?;
    assert_eq!((status, code.as_str()), (STATUS_FORBIDDEN, "approval_required"));
    assert_eq!(gate_rows(&site).seen, ["criticality", "read"]);
    nothing_issued(&site);
    assert_eq!(last_reason(&site)?, "request_mismatch");
    assert!(proof_held(&site, COMMANDER, REQUEST_ID)?);
    Ok(())
}


#[tokio::test]
async fn party_b_cannot_issue_the_request_of_party_a() -> TestResult {
    let site = site_of(FULL).await?;
    critical(&site);
    approved(
        &site,
        &Cells {
            requester: "someone-else",
            ..pending(digest_of(&update_action())?)
        },
    )?;
    prove(&site, COMMANDER, REQUEST_ID)?;
    let (status, code) = update_with(&site, Some(REQUEST_ID)).await?;
    assert_eq!((status, code.as_str()), (STATUS_FORBIDDEN, "approval_required"));
    assert_eq!(gate_rows(&site).seen, ["criticality", "read"]);
    assert_eq!(last_reason(&site)?, "request_mismatch");
    assert!(proof_held(&site, COMMANDER, REQUEST_ID)?);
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
        prove(&site, COMMANDER, REQUEST_ID)?;
        gate_rows(&site).request = spec.iter().map(cells_of).collect();
        let (status, code) = update_with(&site, Some(REQUEST_ID)).await?;
        assert_eq!((status, code.as_str()), (STATUS_FORBIDDEN, "approval_required"));
        assert_eq!(last_reason(&site)?, reason);
        assert!(proof_held(&site, COMMANDER, REQUEST_ID)?, "{reason}");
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
        approved(&site, &pending(digest_of(&update_action())?))?;
        gate_rows(&site).approvals = approver.iter().map(|who| approval_row(who, kind, now())).collect();
        let (status, code) = update_with(&site, Some(REQUEST_ID)).await?;
        assert_eq!((status, code.as_str()), (STATUS_FORBIDDEN, "approval_required"), "{approver:?}");
        assert!(!gate_rows(&site).seen.contains(&"consume"), "{approver:?}");
        assert_eq!(last_reason(&site)?, "approval_invalid");
        assert!(proof_held(&site, COMMANDER, REQUEST_ID)?);
        nothing_issued(&site);
    }
    Ok(())
}


#[tokio::test]
async fn a_seventeenth_approval_is_refused_with_its_own_reason() -> TestResult {
    let site = site_of(FULL).await?;
    critical(&site);
    approved(&site, &pending(digest_of(&update_action())?))?;
    gate_rows(&site).approvals = (0..SEVENTEEN).map(|_| approval_row(APPROVER, "command", now())).collect();
    let (status, code) = update_with(&site, Some(REQUEST_ID)).await?;
    assert_eq!((status, code.as_str()), (STATUS_FORBIDDEN, "approval_required"));
    assert_eq!(last_reason(&site)?, "too_many_approvals");
    assert!(proof_held(&site, COMMANDER, REQUEST_ID)?);
    assert!(!gate_rows(&site).seen.contains(&"consume"));
    Ok(())
}


#[tokio::test]
async fn a_lost_consume_is_request_used_and_a_failed_one_is_503_and_nothing_is_published() -> TestResult {
    let site = site_of(FULL).await?;
    critical(&site);
    approved(&site, &pending(digest_of(&update_action())?))?;
    gate_rows(&site).consumed = Vec::new();
    let (status, code) = update_with(&site, Some(REQUEST_ID)).await?;
    assert_eq!((status, code.as_str()), (STATUS_FORBIDDEN, "approval_required"));
    assert_eq!(last_reason(&site)?, "request_used");
    assert!(proof_held(&site, COMMANDER, REQUEST_ID)?);
    nothing_issued(&site);
    let broken = site_of(FULL).await?;
    critical(&broken);
    approved(&broken, &pending(digest_of(&update_action())?))?;
    failing(&broken, FAILING_CONSUME);
    let (failed, failed_code) = update_with(&broken, Some(REQUEST_ID)).await?;
    assert_eq!((failed, failed_code.as_str()), (STATUS_UNAVAILABLE, "command_unavailable"));
    assert!(proof_held(&broken, COMMANDER, REQUEST_ID)?);
    nothing_issued(&broken);
    Ok(())
}


#[tokio::test]
async fn a_failed_request_or_evidence_read_is_503() -> TestResult {
    for needle in [FAILING_READ, FAILING_EVIDENCE] {
        let site = site_of(FULL).await?;
        critical(&site);
        approved(&site, &pending(digest_of(&update_action())?))?;
        failing(&site, needle);
        let (status, code) = update_with(&site, Some(REQUEST_ID)).await?;
        assert_eq!((status, code.as_str()), (STATUS_UNAVAILABLE, "command_unavailable"), "{needle}");
        assert!(!gate_rows(&site).seen.contains(&"consume"));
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
    assert!(gate_rows(&site).seen.is_empty());
    nothing_issued(&site);
    Ok(())
}


#[tokio::test]
async fn a_dotted_agent_is_refused_before_the_gate_reads_anything() -> TestResult {
    let site = site_of(FULL).await?;
    let (status, json) = admin_post(&site, UPDATE, &update_body("x.orders")).await?;
    assert_eq!((status, code_of(&json)), (STATUS_BAD_REQUEST, "invalid_agent"));
    assert!(gate_rows(&site).seen.is_empty());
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
    classed(&site, "high");
    let spec = pending(digest_of(&update_action())?);
    confirmed(&site, &spec)?;
    assert_eq!(update_with(&site, Some(REQUEST_ID)).await?.0, STATUS_CREATED);
    let approval = site.runtime.approval.as_ref().ok_or("no approval runtime")?;
    fs::write(&approval.policy_file, "dual_approval_from: high\n")?;
    assert!(matches!(reload(&approval.policy), ReloadOutcome::Applied { .. }));
    confirmed(&site, &spec)?;
    let (status, code) = update_with(&site, Some(REQUEST_ID)).await?;
    assert_eq!((status, code.as_str()), (STATUS_FORBIDDEN, "approval_required"));
    assert_eq!(last_reason(&site)?, "approval_invalid");
    fs::write(&approval.policy_file, "dual_approval_from: bogus\n")?;
    assert!(!matches!(reload(&approval.policy), ReloadOutcome::Applied { .. }));
    assert_eq!(update_with(&site, Some(REQUEST_ID)).await?.1, "approval_required");
    classed(&site, "medium");
    assert_eq!(update_with(&site, Some(REQUEST_ID)).await?.0, STATUS_CREATED);
    fs::write(&approval.agent_file, "tenant: acme\nagents:\n  - agent_id: agent1\n    asset: web09\n")?;
    assert!(matches!(reload(&approval.agents), ReloadOutcome::Applied { .. }));
    assert_eq!(asset_of(&remote_shell_map(&site)?, "acme", "agent1").as_deref(), Some("web09"));
    Ok(())
}


#[tokio::test]
async fn a_class_in_the_agent_map_never_changes_the_commands_gate() -> TestResult {
    let site = site_of(FULL).await?;
    gate_rows(&site).criticality = vec![["low".to_owned(), "declared".to_owned()]];
    let approval = site.runtime.approval.as_ref().ok_or("no approval runtime")?;
    let (agent_file, agents) = (&approval.agent_file, &approval.agents);
    fs::write(
        agent_file,
        "tenant: acme\nagents:\n  - agent_id: agent1\n    asset: web01\n    criticality: critical\n",
    )?;
    assert!(matches!(reload(agents), ReloadOutcome::Applied { .. }));
    let spec = pending(digest_of(&update_action())?);
    confirmed(&site, &spec)?;
    assert_eq!(update_with(&site, Some(REQUEST_ID)).await?.0, STATUS_CREATED);
    critical(&site);
    confirmed(&site, &spec)?;
    fs::write(
        agent_file,
        "tenant: acme\nagents:\n  - agent_id: agent1\n    asset: web01\n    criticality: low\n",
    )?;
    assert!(matches!(reload(agents), ReloadOutcome::Applied { .. }));
    assert_eq!(update_with(&site, Some(REQUEST_ID)).await?.1, "approval_required");
    assert_eq!(last_reason(&site)?, "approval_invalid");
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
    approved(&ghost, &pending(digest_of(&update_action())?))?;
    gate_rows(&ghost).approvals = vec![approval_row("ghost", "command", now())];
    assert_eq!(update_with(&ghost, Some(REQUEST_ID)).await?.0, STATUS_FORBIDDEN);
    assert_eq!(last_reason(&ghost)?, "approval_invalid");
    assert!(proof_held(&ghost, COMMANDER, REQUEST_ID)?);
    let revoked = site_of(FULL).await?;
    critical(&revoked);
    approved(&revoked, &pending(digest_of(&update_action())?))?;
    update_store_file(&revoked.dir.path().join("accounts.json"), os_random, |accounts, _| {
        accounts.entry(APPROVER.to_owned()).and_modify(|account| {
            account.sessions_valid_after = Some((now() + REVOKED_AHEAD) * NANOS_PER_SECOND);
        });
        Ok(())
    })?
    .saved?;
    assert_eq!(update_with(&revoked, Some(REQUEST_ID)).await?.0, STATUS_FORBIDDEN);
    assert_eq!(last_reason(&revoked)?, "approval_invalid");
    assert!(proof_held(&revoked, COMMANDER, REQUEST_ID)?);
    assert!(!gate_rows(&revoked).seen.contains(&"consume"));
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
    approved(&broken, &pending(digest_of(&update_action())?))?;
    failing(&broken, FAILING_READ);
    assert_eq!(update_with(&broken, Some(REQUEST_ID)).await?.0, STATUS_UNAVAILABLE);
    assert!(logged(&buffer).contains("command approval store refused"));
    Ok(())
}
