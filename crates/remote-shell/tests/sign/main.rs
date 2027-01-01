#[path = "../common/types.rs"]
mod common_types;
mod fake;


use agent_channel::model::Identity;
use agent_command::model::Action;
use cmdb::model::Criticality;
use common_types::TestResult;
use core_auth::types::{RoleCatalog, RoleSet};
use core_pg::scope::{tenant_scope, TenantScope};
use fake::{handle, Db, Edit, Signed, Stored, StoredRequest};
use remote_shell::agent_map::AgentMap;
use remote_shell::error::{IssueFailure, RequestError, SignError, StoreError};
use remote_shell::open::{Approval, Evidence, MfaProof, OpenRefusal, PERMISSION_REMOTE_SHELL_APPROVE, PERMISSION_REMOTE_SHELL_OPEN};
use remote_shell::policy::ValidatedPolicy;
use remote_shell::request::READ_SQL;
use remote_shell::request_model::{RequestKind, RequestRow, RequestState};
use remote_shell::sign::{
    check_request, sign_open_shell, CLAIM_SQL, MAX_PENDING_SHELLS_PER_TENANT, MAX_SIGN_DELAY_SECONDS, SEQUENCE_SQL, SIGN_LIFETIME_SECONDS,
    SIGN_STATE_SQL,
};
use remote_shell::sign_model::{OrderRequest, Ordered, SignInputs, SignedShell, Signing};
use remote_shell::store::{MIGRATIONS, MIGRATION_NAMESPACE};
use remote_shell::store_model::{SessionRow, Statement};
use remote_shell::types::{IssueFuture, Seconds};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::error::Error;
use std::future::ready;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};


const NOW: Seconds = 1_800_000_000;


const OPENED_AGO: Seconds = 30;


const REQUEST_BEFORE_OPEN: Seconds = 20;


const MFA_AGO: Seconds = 10;


const CLOCK_MARGIN: i64 = 10;


const STATE_SCOPED_TWICE: usize = 2;


const TENANT_CAP: usize = 16;


const MAX_SECONDS_DEFAULT: u32 = 14_400;


const IDLE_SECONDS_DEFAULT: u32 = 900;


const FIRST_SEQUENCE: u64 = 1;


const FIXED_SEQUENCE: u64 = 77;


const FIXED_SEQUENCE_STORED: i64 = 77;


const STATE_COLUMNS: usize = 7;


const UNREADABLE_COLUMNS: [usize; 6] = [0, 1, 2, 3, 4, 6];


const REQUIRED_COLUMNS: [usize; 5] = [1, 2, 3, 4, 6];


const MARKER: &str = "MARKERVALUE";


const SESSION: &str = "5e55105e55105e55105e55105e55105e";


const ACME: &str = "acme";


const GLOBEX: &str = "globex";


#[derive(Clone, Copy)]
enum IssuePlan {
    Counter,
    Fixed(u64),
    Fail(IssueFailure),
}


struct Setup {
    db: RefCell<Db>,
    agents: AgentMap,
    scope: TenantScope,
    policy: ValidatedPolicy,
    catalog: RoleCatalog,
    roles: RoleSet,
    evidence: Evidence,
    criticality: Option<Criticality>,
    plan: IssuePlan,
    counter: AtomicU64,
    orders: Arc<Mutex<Vec<OrderRequest>>>,
}


fn catalog() -> RoleCatalog {
    [("operator", PERMISSION_REMOTE_SHELL_OPEN), ("approver", PERMISSION_REMOTE_SHELL_APPROVE)]
        .into_iter()
        .map(|(role, permission)| (role.to_owned(), [permission.to_owned()].into_iter().collect()))
        .collect()
}


fn roles(names: &[&str]) -> RoleSet {
    names.iter().map(|name| (*name).to_owned()).collect()
}


fn evidence_at(now: Seconds) -> Evidence {
    Evidence {
        mfa: Some(MfaProof {
            request_id: SESSION.to_owned(),
            tenant: ACME.to_owned(),
            subject: "alice".to_owned(),
            verified_at: now - MFA_AGO,
        }),
        approvals: Vec::new(),
        approver_roles: BTreeMap::new(),
    }
}


fn row_at(now: Seconds) -> SessionRow {
    SessionRow {
        session_id: SESSION.to_owned(),
        requester: "alice".to_owned(),
        asset: "host-7".to_owned(),
        ticket: "INC-1".to_owned(),
        opened_at: now - OPENED_AGO,
        closed_at: None,
        close_reason: None,
        recording_frames: None,
        recording_hash: None,
        recording_bytes: None,
        recording_partial_hash: None,
        recording_partial_bytes: None,
        recording_deleted_at: None,
    }
}


fn agent_map(tenant: &str, agent: &str) -> AgentMap {
    AgentMap {
        tenant: tenant.to_owned(),
        agents: BTreeMap::from([("host-7".to_owned(), agent.to_owned())]),
        criticality: BTreeMap::new(),
    }
}


fn setup() -> Result<Setup, Box<dyn Error>> {
    let setup = Setup {
        db: RefCell::new(Db::default()),
        agents: agent_map(ACME, "agent-a"),
        scope: tenant_scope(ACME)?,
        policy: ValidatedPolicy::default(),
        catalog: catalog(),
        roles: roles(&["operator"]),
        evidence: evidence_at(NOW),
        criticality: Some(Criticality::Low),
        plan: IssuePlan::Counter,
        counter: AtomicU64::new(0),
        orders: Arc::new(Mutex::new(Vec::new())),
    };
    seed(&setup, &row_at(NOW));
    Ok(setup)
}


fn request_of(row: &SessionRow) -> RequestRow {
    RequestRow {
        request_id: row.session_id.clone(),
        kind: RequestKind::Shell,
        requester: row.requester.clone(),
        asset: row.asset.clone(),
        ticket: row.ticket.clone(),
        created_at: row.opened_at - REQUEST_BEFORE_OPEN,
        state: RequestState::Used,
    }
}


fn seed(setup: &Setup, row: &SessionRow) {
    setup.db.borrow_mut().sessions.push(Stored {
        tenant: ACME.to_owned(),
        row: row.clone(),
    });
    setup.db.borrow_mut().requests.push(StoredRequest {
        tenant: ACME.to_owned(),
        row: request_of(row),
    });
}


fn issued(orders: &Mutex<Vec<OrderRequest>>, (plan, counter): (IssuePlan, &AtomicU64), order: OrderRequest) -> IssueFuture {
    if let Ok(mut held) = orders.lock() {
        held.push(order);
    }
    let outcome = match plan {
        IssuePlan::Fixed(value) => Ok(Ordered { sequence: value }),
        IssuePlan::Fail(failure) => Err(failure),
        IssuePlan::Counter => Ok(Ordered {
            sequence: counter.fetch_add(1, Ordering::SeqCst) + 1,
        }),
    };
    Box::pin(ready(outcome))
}


async fn attempt(setup: &Setup, row: &SessionRow, now: Seconds) -> Result<SignedShell, SignError> {
    let mut exec = |scope: &TenantScope, statement: Statement| handle(&setup.db, scope, statement);
    let inputs = SignInputs {
        policy: &setup.policy,
        catalog: &setup.catalog,
        requester_roles: &setup.roles,
        criticality: setup.criticality,
        evidence: &setup.evidence,
    };
    let (orders, plan, counter) = (&setup.orders, setup.plan, &setup.counter);
    let issue = |order: OrderRequest| issued(orders, (plan, counter), order);
    let signing = Signing {
        key_id: "shell-key",
        issue: &issue,
    };
    sign_open_shell(&mut exec, &setup.scope, row, &inputs, &setup.agents, &signing, now).await
}


fn orders(setup: &Setup) -> Vec<OrderRequest> {
    setup
        .orders
        .lock()
        .map(|held| held.clone())
        .unwrap_or_else(|poisoned| poisoned.into_inner().clone())
}


fn nothing_happened(setup: &Setup) -> bool {
    setup.db.borrow().statements.iter().all(|sql| *sql == READ_SQL) && setup.db.borrow().signed.is_empty() && orders(setup).is_empty()
}


fn identity(agent: &str) -> Identity {
    Identity {
        tenant: ACME.to_owned(),
        agent_id: agent.to_owned(),
    }
}


fn open_shell_of(order: &OrderRequest) -> Option<(&String, &Vec<String>, u32, u32)> {
    match &order.action {
        Action::OpenShell {
            session_id,
            approvers,
            max_seconds,
            idle_seconds,
            ..
        } => Some((session_id, approvers, *max_seconds, *idle_seconds)),
        _other => None,
    }
}


#[tokio::test]
async fn a_signed_shell_matches_the_row_the_record_and_the_order_asked_of_the_issuer() -> TestResult {
    let setup = setup()?;
    let signed = attempt(&setup, &row_at(NOW), NOW).await?;
    assert_eq!(signed.identity, identity("agent-a"));
    assert_eq!(signed.sequence, FIRST_SEQUENCE);
    assert_eq!(signed.expires_at, NOW + SIGN_LIFETIME_SECONDS);
    assert_eq!((signed.max_seconds, signed.idle_seconds), (MAX_SECONDS_DEFAULT, IDLE_SECONDS_DEFAULT));
    let asked = orders(&setup);
    assert_eq!(asked.len(), 1);
    let order = asked.first().ok_or("no order")?;
    assert_eq!(
        (order.tenant.as_str(), order.agent_id.as_str(), order.issued_at),
        (ACME, "agent-a", NOW.unsigned_abs())
    );
    assert_eq!(
        order.action,
        Action::OpenShell {
            session_id: SESSION.to_owned(),
            asset: "host-7".to_owned(),
            ticket: "INC-1".to_owned(),
            requester: "alice".to_owned(),
            approvers: Vec::new(),
            max_seconds: MAX_SECONDS_DEFAULT,
            idle_seconds: IDLE_SECONDS_DEFAULT,
        }
    );
    let db = setup.db.borrow();
    let recorded: Vec<&Signed> = db.signed.iter().collect();
    assert_eq!(recorded.len(), 1);
    assert!(recorded.iter().all(|entry| entry.agent_id == "agent-a"
        && entry.key_id == "shell-key"
        && entry.approvers.is_empty()
        && entry.max_seconds == i64::from(MAX_SECONDS_DEFAULT)
        && entry.idle_seconds == i64::from(IDLE_SECONDS_DEFAULT)
        && entry.issued_at == NOW
        && entry.expires_at == NOW + SIGN_LIFETIME_SECONDS
        && entry.sequence == Some(1)));
    assert_eq!(db.statements, vec![READ_SQL, CLAIM_SQL, SEQUENCE_SQL]);
    Ok(())
}


#[tokio::test]
async fn the_approver_comes_from_the_recomputed_decision() -> TestResult {
    let mut setup = setup()?;
    setup.criticality = Some(Criticality::Critical);
    setup.evidence.approvals = vec![Approval {
        request_id: SESSION.to_owned(),
        tenant: ACME.to_owned(),
        approver: "bob".to_owned(),
        approved_at: NOW - MFA_AGO,
    }];
    setup.evidence.approver_roles = BTreeMap::from([("bob".to_owned(), roles(&["approver"]))]);
    let signed = attempt(&setup, &row_at(NOW), NOW).await?;
    assert_eq!(signed.sequence, FIRST_SEQUENCE);
    let asked = orders(&setup);
    assert!(asked
        .iter()
        .all(|order| open_shell_of(order).is_some_and(|(_, approvers, _, _)| *approvers == vec!["bob".to_owned()])));
    assert!(setup.db.borrow().signed.iter().all(|entry| entry.approvers == "bob"));
    Ok(())
}


#[tokio::test]
async fn an_order_is_issued_only_from_an_allowed_row() -> TestResult {
    let mut setup = setup()?;
    setup.evidence.mfa = None;
    assert!(matches!(
        attempt(&setup, &row_at(NOW), NOW).await,
        Err(SignError::Refused(OpenRefusal::MfaMissing))
    ));
    setup.criticality = Some(Criticality::Critical);
    setup.evidence = evidence_at(NOW);
    assert!(matches!(
        attempt(&setup, &row_at(NOW), NOW).await,
        Err(SignError::Refused(OpenRefusal::ApprovalRequired))
    ));
    setup.criticality = None;
    assert!(matches!(
        attempt(&setup, &row_at(NOW), NOW).await,
        Err(SignError::Refused(OpenRefusal::ApprovalRequired))
    ));
    setup.roles = roles(&[]);
    assert!(matches!(
        attempt(&setup, &row_at(NOW), NOW).await,
        Err(SignError::Refused(OpenRefusal::Role))
    ));
    assert!(nothing_happened(&setup));
    Ok(())
}


#[tokio::test]
async fn a_decision_is_recomputed_for_this_row_never_for_another() -> TestResult {
    let mut setup = setup()?;
    setup.evidence.mfa = Some(MfaProof {
        request_id: "other-session".to_owned(),
        tenant: ACME.to_owned(),
        subject: "alice".to_owned(),
        verified_at: NOW - MFA_AGO,
    });
    assert!(matches!(
        attempt(&setup, &row_at(NOW), NOW).await,
        Err(SignError::Refused(OpenRefusal::MfaOtherRequest))
    ));
    setup.evidence = evidence_at(NOW);
    setup.evidence.mfa = setup.evidence.mfa.map(|proof| MfaProof {
        subject: "mallory".to_owned(),
        ..proof
    });
    assert!(matches!(
        attempt(&setup, &row_at(NOW), NOW).await,
        Err(SignError::Refused(OpenRefusal::MfaOtherSubject))
    ));
    assert!(nothing_happened(&setup));
    Ok(())
}


#[tokio::test]
async fn a_closed_row_and_a_row_closed_after_the_read_are_refused() -> TestResult {
    let setup = setup()?;
    let closed = SessionRow {
        closed_at: Some(NOW),
        ..row_at(NOW)
    };
    assert!(matches!(attempt(&setup, &closed, NOW).await, Err(SignError::Closed)));
    assert!(nothing_happened(&setup));
    setup
        .db
        .borrow_mut()
        .sessions
        .iter_mut()
        .for_each(|stored| stored.row.closed_at = Some(NOW));
    assert!(matches!(attempt(&setup, &row_at(NOW), NOW).await, Err(SignError::Closed)));
    assert!(setup.db.borrow().signed.is_empty());
    assert!(orders(&setup).is_empty());
    assert_eq!(setup.db.borrow().statements, vec![READ_SQL, CLAIM_SQL, SIGN_STATE_SQL]);
    Ok(())
}


#[tokio::test]
async fn the_delay_bound_is_exact_and_a_future_row_is_stale() -> TestResult {
    let setup = setup()?;
    let delay = i64::try_from(MAX_SIGN_DELAY_SECONDS)?;
    let late = SessionRow {
        opened_at: NOW - delay - 1,
        ..row_at(NOW)
    };
    assert!(matches!(attempt(&setup, &late, NOW).await, Err(SignError::Stale)));
    let future = SessionRow {
        opened_at: NOW + delay,
        ..row_at(NOW)
    };
    assert!(matches!(attempt(&setup, &future, NOW).await, Err(SignError::Stale)));
    assert!(nothing_happened(&setup));
    let exact = SessionRow {
        opened_at: NOW - delay,
        ..row_at(NOW)
    };
    setup.db.borrow_mut().sessions.clear();
    seed(&setup, &exact);
    assert!(attempt(&setup, &exact, NOW).await.is_ok());
    Ok(())
}


#[tokio::test]
async fn a_row_outside_its_grammar_is_refused_before_any_statement() -> TestResult {
    let setup = setup()?;
    let broken = [
        (
            "session_id",
            SessionRow {
                session_id: "-x".to_owned(),
                ..row_at(NOW)
            },
        ),
        (
            "asset",
            SessionRow {
                asset: String::new(),
                ..row_at(NOW)
            },
        ),
        (
            "ticket",
            SessionRow {
                ticket: "a b".to_owned(),
                ..row_at(NOW)
            },
        ),
        (
            "requester",
            SessionRow {
                requester: "a b".to_owned(),
                ..row_at(NOW)
            },
        ),
        (
            "requester",
            SessionRow {
                requester: "-alice".to_owned(),
                ..row_at(NOW)
            },
        ),
    ];
    for (field, row) in &broken {
        let refused = matches!(attempt(&setup, row, NOW).await, Err(SignError::Invalid { field: named }) if named == *field);
        assert!(refused, "{field} was not refused by name");
    }
    assert!(nothing_happened(&setup));
    Ok(())
}


#[tokio::test]
async fn a_session_id_the_agent_refuses_is_refused_before_the_record() -> TestResult {
    let mut setup = setup()?;
    let slashed = SessionRow {
        session_id: "sess/1".to_owned(),
        ..row_at(NOW)
    };
    setup.evidence.mfa = setup.evidence.mfa.map(|proof| MfaProof {
        request_id: "sess/1".to_owned(),
        ..proof
    });
    seed(&setup, &slashed);
    assert!(matches!(
        attempt(&setup, &slashed, NOW).await,
        Err(SignError::Request(RequestError::Invalid { field: "request_id" }))
    ));
    assert!(setup.db.borrow().statements.is_empty());
    Ok(())
}


#[tokio::test]
async fn an_approver_with_a_leading_dash_touches_neither_record_nor_issuer() -> TestResult {
    let mut setup = setup()?;
    setup.criticality = Some(Criticality::Critical);
    setup.evidence.approvals = vec![Approval {
        request_id: SESSION.to_owned(),
        tenant: ACME.to_owned(),
        approver: "-bob".to_owned(),
        approved_at: NOW - MFA_AGO,
    }];
    setup.evidence.approver_roles = BTreeMap::from([("-bob".to_owned(), roles(&["approver"]))]);
    assert!(matches!(attempt(&setup, &row_at(NOW), NOW).await, Err(SignError::Action(_))));
    assert!(nothing_happened(&setup));
    Ok(())
}


#[tokio::test]
async fn an_unknown_asset_and_another_tenants_map_are_refused() -> TestResult {
    let mut setup = setup()?;
    setup.agents.agents.clear();
    assert!(matches!(attempt(&setup, &row_at(NOW), NOW).await, Err(SignError::UnknownAsset)));
    setup.agents = agent_map(GLOBEX, "agent-g");
    assert!(matches!(attempt(&setup, &row_at(NOW), NOW).await, Err(SignError::UnknownAsset)));
    assert!(nothing_happened(&setup));
    Ok(())
}


#[tokio::test]
async fn a_clock_before_the_epoch_or_at_the_end_of_time_is_refused() -> TestResult {
    let mut setup = setup()?;
    assert!(matches!(attempt(&setup, &row_at(NOW), -1).await, Err(SignError::Clock)));
    let late = i64::MAX - CLOCK_MARGIN;
    setup.evidence = evidence_at(late);
    assert!(matches!(attempt(&setup, &row_at(late), late).await, Err(SignError::Clock)));
    assert!(nothing_happened(&setup));
    Ok(())
}


#[tokio::test]
async fn two_calls_for_one_session_give_one_order() -> TestResult {
    let setup = setup()?;
    let first = attempt(&setup, &row_at(NOW), NOW).await;
    let second = attempt(&setup, &row_at(NOW), NOW).await;
    assert!(first.is_ok());
    assert!(matches!(second, Err(SignError::AlreadySigned)));
    assert_eq!(setup.db.borrow().signed.len(), 1);
    assert_eq!(orders(&setup).len(), 1);
    Ok(())
}


#[tokio::test]
async fn the_same_session_for_another_agent_is_refused_at_the_record_and_never_reaches_the_issuer() -> TestResult {
    let mut setup = setup()?;
    attempt(&setup, &row_at(NOW), NOW).await?;
    setup.agents = agent_map(ACME, "agent-b");
    assert!(matches!(attempt(&setup, &row_at(NOW), NOW).await, Err(SignError::AlreadySigned)));
    let asked = orders(&setup);
    assert_eq!(asked.len(), 1);
    assert!(asked.iter().all(|order| order.agent_id == "agent-a"));
    Ok(())
}


#[tokio::test]
async fn an_unknown_session_or_another_open_time_is_a_row_mismatch() -> TestResult {
    let setup = setup()?;
    let unknown = row_at(NOW);
    setup.db.borrow_mut().sessions.clear();
    assert!(matches!(attempt(&setup, &unknown, NOW).await, Err(SignError::RowMismatch)));
    seed(&setup, &row_at(NOW));
    let other_time = SessionRow {
        opened_at: NOW - OPENED_AGO - 1,
        ..row_at(NOW)
    };
    assert!(matches!(attempt(&setup, &other_time, NOW).await, Err(SignError::RowMismatch)));
    assert!(setup.db.borrow().signed.is_empty());
    assert!(orders(&setup).is_empty());
    Ok(())
}


fn unexpired_rows(setup: &Setup, count: usize, expires_at: Seconds) {
    (0..count).for_each(|index| {
        setup.db.borrow_mut().signed.push(Signed {
            tenant: ACME.to_owned(),
            session_id: format!("old-{index}"),
            agent_id: format!("agent-{index}"),
            approvers: String::new(),
            max_seconds: 1,
            idle_seconds: 1,
            issued_at: NOW,
            expires_at,
            key_id: "shell-key".to_owned(),
            sequence: Some(1),
        })
    });
}


#[tokio::test]
async fn the_per_tenant_cap_counts_only_unexpired_rows() -> TestResult {
    let setup = setup()?;
    assert_eq!(usize::try_from(MAX_PENDING_SHELLS_PER_TENANT)?, TENANT_CAP);
    unexpired_rows(&setup, TENANT_CAP, NOW + 1);
    assert!(matches!(attempt(&setup, &row_at(NOW), NOW).await, Err(SignError::TenantFull)));
    assert!(orders(&setup).is_empty());
    setup.db.borrow_mut().signed.clear();
    unexpired_rows(&setup, TENANT_CAP - 1, NOW + 1);
    unexpired_rows(&setup, 1, NOW - 1);
    assert!(attempt(&setup, &row_at(NOW), NOW).await.is_ok());
    Ok(())
}


#[tokio::test]
async fn a_claim_refused_for_no_visible_reason_is_unclaimed() -> TestResult {
    let setup = setup()?;
    setup.db.borrow_mut().refuse_claim = true;
    assert!(matches!(attempt(&setup, &row_at(NOW), NOW).await, Err(SignError::Unclaimed)));
    assert!(orders(&setup).is_empty());
    Ok(())
}


#[tokio::test]
async fn the_sequence_is_the_issuers_never_a_private_counter() -> TestResult {
    let mut setup = setup()?;
    setup.plan = IssuePlan::Fixed(FIXED_SEQUENCE);
    let signed = attempt(&setup, &row_at(NOW), NOW).await?;
    assert_eq!(signed.sequence, FIXED_SEQUENCE);
    assert!(setup.db.borrow().signed.iter().all(|entry| entry.sequence == Some(FIXED_SEQUENCE_STORED)));
    Ok(())
}


#[tokio::test]
async fn an_issuer_failure_returns_no_order_and_burns_the_session() -> TestResult {
    for failure in [
        IssueFailure::NoKey,
        IssueFailure::SequenceGap,
        IssueFailure::Unconfirmed,
        IssueFailure::Failed,
    ] {
        let mut setup = self::setup()?;
        setup.plan = IssuePlan::Fail(failure);
        let refused = attempt(&setup, &row_at(NOW), NOW).await;
        assert!(matches!(refused, Err(SignError::Issue(found)) if found == failure));
        assert_eq!(setup.db.borrow().signed.len(), 1);
        assert!(setup.db.borrow().signed.iter().all(|entry| entry.sequence.is_none()));
        assert!(matches!(attempt(&setup, &row_at(NOW), NOW).await, Err(SignError::AlreadySigned)));
    }
    Ok(())
}


#[tokio::test]
async fn a_sequence_beyond_the_register_is_refused_after_the_order() -> TestResult {
    let mut huge = setup()?;
    huge.plan = IssuePlan::Fixed(u64::MAX);
    assert!(matches!(attempt(&huge, &row_at(NOW), NOW).await, Err(SignError::SequenceRange)));
    assert_eq!(orders(&huge).len(), 1);
    assert_eq!(huge.db.borrow().signed.len(), 1);
    Ok(())
}


#[tokio::test]
async fn a_store_failure_is_returned_at_each_statement() -> TestResult {
    let claim = setup()?;
    claim.db.borrow_mut().fail_on = Some(CLAIM_SQL);
    assert!(matches!(attempt(&claim, &row_at(NOW), NOW).await, Err(SignError::Store(_))));
    assert!(orders(&claim).is_empty());
    let state = setup()?;
    state.db.borrow_mut().refuse_claim = true;
    state.db.borrow_mut().fail_on = Some(SIGN_STATE_SQL);
    assert!(matches!(attempt(&state, &row_at(NOW), NOW).await, Err(SignError::Store(_))));
    let sequence = setup()?;
    sequence.db.borrow_mut().fail_on = Some(SEQUENCE_SQL);
    assert!(matches!(attempt(&sequence, &row_at(NOW), NOW).await, Err(SignError::SequenceStore(_))));
    let empty = setup()?;
    empty.db.borrow_mut().empty_sequence = true;
    assert!(matches!(attempt(&empty, &row_at(NOW), NOW).await, Err(SignError::SequenceRecord)));
    Ok(())
}


async fn refused_read(edit: Edit) -> Result<bool, Box<dyn Error>> {
    let setup = setup()?;
    setup.db.borrow_mut().refuse_claim = true;
    setup.db.borrow_mut().edit_state = Some(edit);
    Ok(matches!(
        attempt(&setup, &row_at(NOW), NOW).await,
        Err(SignError::Store(StoreError::BadRow { .. }))
    ))
}


#[tokio::test]
async fn a_malformed_state_read_is_a_store_error_never_a_guess() -> TestResult {
    for column in UNREADABLE_COLUMNS {
        assert!(refused_read(Edit::Unreadable(column)).await?, "unreadable column {column} was accepted");
    }
    for column in REQUIRED_COLUMNS {
        assert!(refused_read(Edit::Null(column)).await?, "null column {column} was accepted");
    }
    for length in 0..STATE_COLUMNS {
        assert!(refused_read(Edit::Truncate(length)).await?, "a row cut to {length} columns was accepted");
    }
    Ok(())
}


#[tokio::test]
async fn no_refusal_carries_a_row_value() -> TestResult {
    let setup = setup()?;
    let marked = [
        SessionRow {
            session_id: format!("s-{MARKER}"),
            ..row_at(NOW)
        },
        SessionRow {
            asset: format!("a-{MARKER}"),
            ..row_at(NOW)
        },
        SessionRow {
            ticket: format!("t {MARKER}"),
            ..row_at(NOW)
        },
        SessionRow {
            requester: format!("-r-{MARKER}"),
            ..row_at(NOW)
        },
        SessionRow {
            requester: format!("r-{MARKER}"),
            asset: format!("a-{MARKER}"),
            ..row_at(NOW)
        },
        SessionRow {
            session_id: format!("{MARKER}/x"),
            ..row_at(NOW)
        },
    ];
    for row in &marked {
        let error = attempt(&setup, row, NOW).await.err().ok_or("the marked row was signed")?;
        let chain: Vec<&dyn Error> = std::iter::successors(Some(&error as &dyn Error), |inner| (*inner).source()).collect();
        let text: String = chain.iter().map(|inner| format!("{inner} {inner:?}")).collect();
        assert!(!text.contains(MARKER), "a value leaked: {text}");
    }
    Ok(())
}


#[tokio::test]
async fn the_statements_are_scoped_by_tenant_and_the_migration_is_registered() -> TestResult {
    assert!(SIGN_STATE_SQL.matches("tenant = $1").count() >= STATE_SCOPED_TWICE);
    assert!(SEQUENCE_SQL.contains("tenant = $1"));
    assert!(CLAIM_SQL.contains("$14") && CLAIM_SQL.contains("$1,"));
    assert_eq!(MIGRATION_NAMESPACE, "remote_shell");
    assert!(MIGRATIONS
        .iter()
        .any(|migration| migration.version == "rshell_0005" && migration.sql.contains("remote_shell_sign_claim")));
    Ok(())
}


#[tokio::test]
async fn a_register_row_that_differs_in_any_field_is_a_row_mismatch() -> TestResult {
    let differing = [
        SessionRow {
            requester: "carol".to_owned(),
            ..row_at(NOW)
        },
        SessionRow {
            asset: "host-8".to_owned(),
            ..row_at(NOW)
        },
        SessionRow {
            ticket: "INC-2".to_owned(),
            ..row_at(NOW)
        },
    ];
    for stored in &differing {
        let setup = setup()?;
        setup.db.borrow_mut().sessions.clear();
        seed(&setup, stored);
        assert!(matches!(attempt(&setup, &row_at(NOW), NOW).await, Err(SignError::RowMismatch)));
        assert!(setup.db.borrow().signed.is_empty());
        assert!(orders(&setup).is_empty());
    }
    Ok(())
}


fn change_request(setup: &Setup, change: impl Fn(&mut RequestRow)) {
    setup.db.borrow_mut().requests.iter_mut().for_each(|stored| change(&mut stored.row));
}


#[tokio::test]
async fn a_session_without_its_access_request_signs_nothing() -> TestResult {
    let setup = setup()?;
    setup.db.borrow_mut().requests.clear();
    assert!(matches!(attempt(&setup, &row_at(NOW), NOW).await, Err(SignError::RequestMismatch)));
    assert!(nothing_happened(&setup));
    assert_eq!(setup.db.borrow().statements, vec![READ_SQL]);
    Ok(())
}


#[tokio::test]
async fn an_access_request_of_another_tenant_is_not_the_sessions() -> TestResult {
    let setup = setup()?;
    setup
        .db
        .borrow_mut()
        .requests
        .iter_mut()
        .for_each(|stored| stored.tenant = GLOBEX.to_owned());
    assert!(matches!(attempt(&setup, &row_at(NOW), NOW).await, Err(SignError::RequestMismatch)));
    assert!(nothing_happened(&setup));
    Ok(())
}


#[tokio::test]
async fn an_access_request_that_differs_in_kind_state_or_a_field_signs_nothing() -> TestResult {
    for name in ["desktop", "command", "pending", "requester", "asset", "ticket"] {
        let setup = setup()?;
        change_request(&setup, |row| match name {
            "desktop" => row.kind = RequestKind::Desktop,
            "command" => row.kind = RequestKind::Command,
            "pending" => row.state = RequestState::Pending,
            "requester" => row.requester = "mallory".to_owned(),
            "asset" => row.asset = "host-8".to_owned(),
            _ => row.ticket = "INC-2".to_owned(),
        });
        let refused = attempt(&setup, &row_at(NOW), NOW).await;
        assert!(matches!(refused, Err(SignError::RequestMismatch)), "{name}");
        assert!(nothing_happened(&setup), "{name}");
    }
    Ok(())
}


#[tokio::test]
async fn the_decision_checks_the_proof_and_the_approvals_against_the_request_time() -> TestResult {
    let mut setup = setup()?;
    change_request(&setup, |row| row.created_at = NOW - MFA_AGO + 1);
    assert!(matches!(
        attempt(&setup, &row_at(NOW), NOW).await,
        Err(SignError::Refused(OpenRefusal::MfaNotFresh))
    ));
    change_request(&setup, |row| row.created_at = NOW - MFA_AGO);
    setup.criticality = Some(Criticality::Critical);
    let approval = |approved_at: Seconds| Approval {
        request_id: SESSION.to_owned(),
        tenant: ACME.to_owned(),
        approver: "bob".to_owned(),
        approved_at,
    };
    setup.evidence.approver_roles = BTreeMap::from([("bob".to_owned(), roles(&["approver"]))]);
    setup.evidence.approvals = vec![approval(NOW - MFA_AGO - 1)];
    assert!(matches!(
        attempt(&setup, &row_at(NOW), NOW).await,
        Err(SignError::Refused(OpenRefusal::ApprovalRequired))
    ));
    setup.evidence.approvals = vec![approval(NOW - MFA_AGO)];
    let signed = attempt(&setup, &row_at(NOW), NOW).await?;
    assert_eq!(signed.sequence, FIRST_SEQUENCE);
    assert!(orders(&setup)
        .iter()
        .all(|order| open_shell_of(order).is_some_and(|(_, approvers, _, _)| *approvers == vec!["bob".to_owned()])));
    Ok(())
}


#[tokio::test]
async fn a_pure_refusal_reads_nothing_and_a_failing_read_is_named() -> TestResult {
    let setup = setup()?;
    let closed = SessionRow {
        closed_at: Some(NOW),
        ..row_at(NOW)
    };
    assert!(matches!(attempt(&setup, &closed, NOW).await, Err(SignError::Closed)));
    assert!(matches!(attempt(&setup, &row_at(NOW), -1).await, Err(SignError::Clock)));
    assert!(setup.db.borrow().statements.is_empty());
    setup.db.borrow_mut().fail_on = Some(READ_SQL);
    assert!(matches!(
        attempt(&setup, &row_at(NOW), NOW).await,
        Err(SignError::Request(RequestError::Store(_)))
    ));
    setup.db.borrow_mut().fail_on = None;
    setup.db.borrow_mut().request_edit = Some(Edit::Unreadable(0));
    assert!(matches!(
        attempt(&setup, &row_at(NOW), NOW).await,
        Err(SignError::Request(RequestError::Store(_)))
    ));
    assert!(setup.db.borrow().signed.is_empty());
    Ok(())
}


#[test]
fn a_request_with_another_id_is_not_the_sessions() -> TestResult {
    let row = row_at(NOW);
    let request = request_of(&row);
    assert!(check_request(&request, &row).is_ok());
    let other = RequestRow {
        request_id: "f".repeat(request.request_id.len()),
        ..request
    };
    assert!(matches!(check_request(&other, &row), Err(SignError::RequestMismatch)));
    Ok(())
}
