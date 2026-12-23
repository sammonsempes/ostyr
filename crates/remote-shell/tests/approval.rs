mod common;


use cmdb::model::Criticality;
use common::types::TestResult;
use core_auth::types::{RoleCatalog, RoleSet};
use core_pg::migrate::check_embedded;
use core_pg::scope::{tenant_of, tenant_scope, TenantScope};
use remote_shell::approval::{
    access_kind_of, check_approvable, check_approver, decode_approval, evidence_of, purge_approvals, record_approval, request_kind_of, roles_at,
    state_refusal, LIST_LIMIT, LIST_SQL, MAX_APPROVALS_STORED, PURGE_BATCH, PURGE_HORIZON_SECONDS, PURGE_SIGN_DELAY_SECONDS, PURGE_SQL, RECORD_SQL,
    STATE_SQL, STORED_CAP_PARAM,
};
use remote_shell::approval_model::ApproverStanding;
use remote_shell::error::{ApprovalError, StoreError};
use remote_shell::open::{
    decide_open, Access, AccessKind, MfaProof, OpenDecision, OpenRefusal, OpenRequest, MAX_APPROVALS, MAX_CLOCK_SKEW_SECONDS,
    PERMISSION_REMOTE_DESKTOP_APPROVE, PERMISSION_REMOTE_SHELL_APPROVE, PERMISSION_REMOTE_SHELL_OPEN,
};
use remote_shell::policy::{ValidatedPolicy, DEFAULT_APPROVAL_MAX_AGE_SECONDS};
use remote_shell::request::{kind_token, DAY_SECONDS, REQUEST_ID_CHARS, REQUEST_LIFETIME_SECONDS};
use remote_shell::request_model::{RequestKind, RequestRow, RequestState};
use remote_shell::sign::MAX_SIGN_DELAY_SECONDS;
use remote_shell::store::{MIGRATIONS, MIGRATION_NAMESPACE};
use remote_shell::store_model::{Cell, Param, Statement};
use remote_shell::types::{Row, Seconds};
use std::cell::RefCell;
use std::future::{ready, Ready};
use std::sync::atomic::{AtomicUsize, Ordering};


const NOW: Seconds = 1_800_000_000;


const ACME: &str = "acme";


const GLOBEX: &str = "globex";


const ALICE: &str = "auth0|alice";


const BOB: &str = "bob";


const CAROL: &str = "carol";


const DAVE: &str = "dave";


const HOST: &str = "host-1";


const TICKET: &str = "INC-1";


const ID_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";


const ID_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";


const ID_C: &str = "cccccccccccccccccccccccccccccccc";


const MARKER: &str = "MARKERVALUE";


const HUGE: usize = 10_000;


const SEVENTH_MIGRATION: usize = 6;


const FUNCTIONS: usize = 2;


const AGE: Seconds = 30;


const EXTRA_ROWS: usize = 20;


const APPROVER_COUNT: usize = 17;


const STATE_COLUMNS: usize = 6;


const LIST_COLUMNS: usize = 3;


const TWO: usize = 2;


const TWO_SECONDS: Seconds = 2;


const THREE: usize = 3;


const THREE_SECONDS: Seconds = 3;


const DEFAULT_IDLE_SECONDS: u64 = 900;


const DEFAULT_MAX_SECONDS: u64 = 14_400;


const OLD_ROWS: usize = 3;


const OLD_COUNT: u64 = 3;


const IDX2: usize = 2;


const IDX3: usize = 3;


const IDX4: usize = 4;


const IDX5: usize = 5;


const IDX6: usize = 6;


pub struct StoredApproval {
    pub tenant: String,
    pub request_id: String,
    pub approver: String,
    pub approved_at: Seconds,
    pub request_created_at: Seconds,
}


#[derive(Default)]
pub struct Db {
    pub requests: Vec<(String, RequestRow)>,
    pub approvals: Vec<StoredApproval>,
    pub statements: Vec<&'static str>,
    pub fail_on: Option<&'static str>,
    pub refuse_record: bool,
    pub state_edit: Option<(usize, Cell)>,
    pub list_edit: Option<(usize, Cell)>,
    pub empty_purge: bool,
    pub purge_cell: Option<Cell>,
}


fn injected() -> StoreError {
    StoreError::BadRow { column: "injected" }
}


fn text_param(params: &[Param], index: usize) -> Result<String, StoreError> {
    match params.get(index) {
        Some(Param::Text(value)) => Ok(value.clone()),
        _ => Err(injected()),
    }
}


fn int_param(params: &[Param], index: usize) -> Result<i64, StoreError> {
    match params.get(index) {
        Some(Param::Int(value)) => Ok(*value),
        _ => Err(injected()),
    }
}


fn count_of(found: usize) -> i64 {
    i64::try_from(found).unwrap_or(i64::MAX)
}


fn edited(mut cells: Row, edit: Option<&(usize, Cell)>) -> Row {
    if let Some((index, cell)) = edit {
        if let Some(slot) = cells.get_mut(*index) {
            *slot = cell.clone();
        }
    }
    cells
}


fn record_rows(db: &mut Db, tenant: &str, params: &[Param]) -> Result<Vec<Row>, StoreError> {
    let request_id = text_param(params, 0)?;
    let kind = text_param(params, 1)?;
    let approver = text_param(params, IDX2)?;
    let now = int_param(params, IDX3)?;
    let lifetime = int_param(params, IDX4)?;
    let skew = int_param(params, IDX5)?;
    let cap = int_param(params, IDX6)?;
    let total = db
        .approvals
        .iter()
        .filter(|stored| stored.tenant == tenant && stored.request_id == request_id)
        .count();
    let duplicate = db
        .approvals
        .iter()
        .any(|stored| stored.tenant == tenant && stored.request_id == request_id && stored.approver == approver);
    let request = db.requests.iter().find(|(owner, row)| {
        owner == tenant
            && row.request_id == request_id
            && row.state == RequestState::Pending
            && kind_token(row.kind) == kind
            && row.created_at > now - lifetime
            && row.created_at <= now + skew
            && row.requester != approver
    });
    let created = if db.refuse_record || count_of(total) >= cap || duplicate {
        None
    } else {
        request.map(|(_, row)| row.created_at)
    };
    Ok(created.map_or(Vec::new(), |request_created_at| {
        db.approvals.push(StoredApproval {
            tenant: tenant.to_owned(),
            request_id: request_id.clone(),
            approver,
            approved_at: now,
            request_created_at,
        });
        vec![vec![Cell::Text(request_id)]]
    }))
}


fn state_rows(db: &Db, tenant: &str, params: &[Param]) -> Result<Vec<Row>, StoreError> {
    let request_id = text_param(params, 0)?;
    let approver = text_param(params, 1)?;
    let total = db
        .approvals
        .iter()
        .filter(|stored| stored.tenant == tenant && stored.request_id == request_id)
        .count();
    let mine = db
        .approvals
        .iter()
        .filter(|stored| stored.tenant == tenant && stored.request_id == request_id && stored.approver == approver)
        .count();
    Ok(db
        .requests
        .iter()
        .filter(|(owner, row)| owner == tenant && row.request_id == request_id)
        .map(|(_, row)| {
            let state = if row.state == RequestState::Pending { "pending" } else { "used" };
            let cells = vec![
                Cell::Text(kind_token(row.kind).to_owned()),
                Cell::Text(state.to_owned()),
                Cell::Text(row.requester.clone()),
                Cell::Int(row.created_at),
                Cell::Int(count_of(total)),
                Cell::Int(count_of(mine)),
            ];
            edited(cells, db.state_edit.as_ref())
        })
        .collect())
}


fn list_rows(db: &Db, tenant: &str, params: &[Param]) -> Result<Vec<Row>, StoreError> {
    let request_id = text_param(params, 0)?;
    let limit = usize::try_from(int_param(params, 1)?).map_err(|_negative| injected())?;
    let mut found: Vec<&StoredApproval> = db
        .approvals
        .iter()
        .filter(|stored| stored.tenant == tenant && stored.request_id == request_id)
        .collect();
    found.sort_by(|left, right| (left.approved_at, &left.approver).cmp(&(right.approved_at, &right.approver)));
    Ok(found
        .into_iter()
        .take(limit)
        .filter_map(|stored| {
            db.requests
                .iter()
                .find(|(owner, row)| owner == tenant && row.request_id == request_id)
                .map(|(_, row)| {
                    let cells = vec![
                        Cell::Text(stored.approver.clone()),
                        Cell::Int(stored.approved_at),
                        Cell::Text(kind_token(row.kind).to_owned()),
                    ];
                    edited(cells, db.list_edit.as_ref())
                })
        })
        .collect())
}


fn purge_rows(db: &mut Db, tenant: &str, params: &[Param]) -> Result<Vec<Row>, StoreError> {
    let before = int_param(params, 0)?;
    let batch = usize::try_from(int_param(params, 1)?).map_err(|_negative| injected())?;
    let doomed: Vec<usize> = db
        .approvals
        .iter()
        .enumerate()
        .filter(|(_, stored)| stored.tenant == tenant && stored.request_created_at < before)
        .map(|(index, _)| index)
        .take(batch)
        .collect();
    let removed = doomed.len();
    let mut position = 0;
    db.approvals.retain(|_| {
        position += 1;
        !doomed.contains(&(position - 1))
    });
    let reported = db.purge_cell.clone().unwrap_or(Cell::Int(count_of(removed)));
    Ok(if db.empty_purge { Vec::new() } else { vec![vec![reported]] })
}


fn handle(db: &RefCell<Db>, scope: &TenantScope, statement: Statement) -> Ready<Result<Vec<Row>, StoreError>> {
    let mut state = db.borrow_mut();
    state.statements.push(statement.sql);
    let tenant = tenant_of(scope);
    let outcome = if state.fail_on == Some(statement.sql) {
        Err(injected())
    } else if statement.sql == RECORD_SQL {
        record_rows(&mut state, tenant, &statement.params)
    } else if statement.sql == STATE_SQL {
        state_rows(&state, tenant, &statement.params)
    } else if statement.sql == LIST_SQL {
        list_rows(&state, tenant, &statement.params)
    } else if statement.sql == PURGE_SQL {
        purge_rows(&mut state, tenant, &statement.params)
    } else {
        Err(injected())
    };
    ready(outcome)
}


fn request_row(id: &str, kind: RequestKind, requester: &str, state: RequestState, created_at: Seconds) -> RequestRow {
    RequestRow {
        request_id: id.to_owned(),
        kind,
        requester: requester.to_owned(),
        asset: HOST.to_owned(),
        ticket: TICKET.to_owned(),
        created_at,
        state,
    }
}


fn seeded(tenant: &str, id: &str, kind: RequestKind, state: RequestState, created_at: Seconds) -> RefCell<Db> {
    RefCell::new(Db {
        requests: vec![(tenant.to_owned(), request_row(id, kind, ALICE, state, created_at))],
        ..Db::default()
    })
}


fn pending_shell() -> RefCell<Db> {
    seeded(ACME, ID_A, RequestKind::Shell, RequestState::Pending, NOW - AGE)
}


fn stored(tenant: &str, id: &str, approver: &str, approved_at: Seconds, created_at: Seconds) -> StoredApproval {
    StoredApproval {
        tenant: tenant.to_owned(),
        request_id: id.to_owned(),
        approver: approver.to_owned(),
        approved_at,
        request_created_at: created_at,
    }
}


async fn record_in(db: &RefCell<Db>, tenant: &str, id: &str, kind: AccessKind, approver: &str, now: Seconds) -> Result<(), ApprovalError> {
    let scope = tenant_scope(tenant).map_err(StoreError::from)?;
    let mut exec = |bound: &TenantScope, statement: Statement| handle(db, bound, statement);
    let approval = record_approval(&mut exec, &scope, id, kind, approver, now).await?;
    assert_eq!(
        (
            approval.request_id.as_str(),
            approval.tenant.as_str(),
            approval.approver.as_str(),
            approval.approved_at
        ),
        (id, tenant, approver, now)
    );
    Ok(())
}


fn every_text(error: &ApprovalError) -> String {
    let chain = std::iter::successors(Some(error as &dyn std::error::Error), |cause| cause.source());
    chain.map(|cause| format!("{cause} {cause:?}")).collect::<Vec<String>>().join(" ")
}


fn approver_standing(_tenant: &str, _approver: &str) -> ApproverStanding {
    ApproverStanding {
        roles: vec!["approver".to_owned()],
        sessions_valid_after: None,
    }
}


fn nobody_standing(_tenant: &str, _approver: &str) -> ApproverStanding {
    ApproverStanding {
        roles: Vec::new(),
        sessions_valid_after: None,
    }
}


fn ghost_standing(_tenant: &str, _approver: &str) -> ApproverStanding {
    ApproverStanding {
        roles: vec!["approver".to_owned(), "ghost".to_owned()],
        sessions_valid_after: None,
    }
}


fn revoked_standing(_tenant: &str, _approver: &str) -> ApproverStanding {
    ApproverStanding {
        roles: vec!["approver".to_owned()],
        sessions_valid_after: Some(NOW),
    }
}


async fn evidence_in(
    db: &RefCell<Db>,
    tenant: &str,
    id: &str,
    kind: AccessKind,
    roles_of: &remote_shell::types::RolesFn<'_>,
) -> Result<remote_shell::open::Evidence, ApprovalError> {
    let scope = tenant_scope(tenant).map_err(StoreError::from)?;
    let mut exec = |bound: &TenantScope, statement: Statement| handle(db, bound, statement);
    evidence_of(&mut exec, &scope, id, kind, None, roles_of, NOW).await
}


fn catalog() -> RoleCatalog {
    [
        ("operator", PERMISSION_REMOTE_SHELL_OPEN),
        ("approver", PERMISSION_REMOTE_SHELL_APPROVE),
        ("desk_approver", PERMISSION_REMOTE_DESKTOP_APPROVE),
    ]
    .into_iter()
    .map(|(role, permission)| (role.to_owned(), [permission.to_owned()].into_iter().collect()))
    .collect()
}


fn open_request(id: &str, created_at: Seconds) -> OpenRequest {
    OpenRequest {
        request_id: id.to_owned(),
        tenant: ACME.to_owned(),
        requester: ALICE.to_owned(),
        asset: HOST.to_owned(),
        ticket: TICKET.to_owned(),
        created_at,
    }
}


fn proof(id: &str, created_at: Seconds) -> MfaProof {
    MfaProof {
        request_id: id.to_owned(),
        tenant: ACME.to_owned(),
        subject: ALICE.to_owned(),
        verified_at: created_at + 1,
    }
}


fn decision_of(evidence: &remote_shell::open::Evidence, id: &str, created_at: Seconds, now: Seconds) -> OpenDecision {
    let catalog = catalog();
    let access = Access {
        catalog: &catalog,
        kind: AccessKind::Shell,
    };
    let requester_roles: RoleSet = ["operator".to_owned()].into_iter().collect();
    decide_open(
        &ValidatedPolicy::default(),
        &access,
        &open_request(id, created_at),
        &requester_roles,
        Some(Criticality::Critical),
        evidence,
        now,
    )
}


#[tokio::test]
async fn an_approval_is_recorded_from_the_request_row_with_the_injected_time() -> TestResult {
    let db = pending_shell();
    record_in(&db, ACME, ID_A, AccessKind::Shell, BOB, NOW).await?;
    let state = db.borrow();
    let row = state.approvals.first().ok_or("no approval")?;
    assert_eq!(state.approvals.len(), 1);
    assert_eq!(
        (
            row.tenant.as_str(),
            row.request_id.as_str(),
            row.approver.as_str(),
            row.approved_at,
            row.request_created_at
        ),
        (ACME, ID_A, BOB, NOW, NOW - AGE)
    );
    assert_eq!(state.statements, vec![RECORD_SQL]);
    Ok(())
}


#[tokio::test]
async fn the_requester_cannot_approve_their_own_request_by_bytes() -> TestResult {
    let db = pending_shell();
    let refused = record_in(&db, ACME, ID_A, AccessKind::Shell, ALICE, NOW).await;
    assert!(matches!(refused, Err(ApprovalError::SelfApproval)));
    assert!(db.borrow().approvals.is_empty());
    assert_eq!(db.borrow().statements, vec![RECORD_SQL, STATE_SQL]);
    let upper = ALICE.to_uppercase();
    record_in(&db, ACME, ID_A, AccessKind::Shell, &upper, NOW).await?;
    for lookalike in [
        "auth0|alice\u{3164}",
        "auth0|alice\u{115f}",
        "auth0|alice\u{435}",
        "auth0|alice\n",
        " auth0|alice",
    ] {
        let lookalike_refused = record_in(&db, ACME, ID_A, AccessKind::Shell, lookalike, NOW).await;
        assert!(
            matches!(lookalike_refused, Err(ApprovalError::Invalid { field: "approver" })),
            "{lookalike:?}"
        );
    }
    assert_eq!(db.borrow().approvals.len(), 1);
    Ok(())
}


#[tokio::test]
async fn a_second_approval_by_one_approver_is_a_duplicate_and_not_a_second_person() -> TestResult {
    let db = pending_shell();
    record_in(&db, ACME, ID_A, AccessKind::Shell, BOB, NOW).await?;
    let refused = record_in(&db, ACME, ID_A, AccessKind::Shell, BOB, NOW + 1).await;
    assert!(matches!(refused, Err(ApprovalError::Duplicate)));
    assert_eq!(db.borrow().approvals.len(), 1);
    Ok(())
}


#[tokio::test]
async fn the_seventeenth_approval_is_refused_by_name_and_the_cap_is_the_open_cap() -> TestResult {
    assert_eq!(MAX_APPROVALS_STORED, MAX_APPROVALS);
    assert_eq!(usize::try_from(STORED_CAP_PARAM)?, MAX_APPROVALS);
    assert_eq!(usize::try_from(LIST_LIMIT)?, MAX_APPROVALS + 1);
    let db = pending_shell();
    for index in 0..MAX_APPROVALS {
        record_in(&db, ACME, ID_A, AccessKind::Shell, &format!("approver-{index}"), NOW).await?;
    }
    let refused = record_in(&db, ACME, ID_A, AccessKind::Shell, "approver-last", NOW).await;
    assert!(matches!(refused, Err(ApprovalError::TooMany)));
    assert_eq!(db.borrow().approvals.len(), MAX_APPROVALS);
    let repeat = record_in(&db, ACME, ID_A, AccessKind::Shell, "approver-0", NOW).await;
    assert!(matches!(repeat, Err(ApprovalError::Duplicate)));
    assert_eq!(APPROVER_COUNT, MAX_APPROVALS + 1);
    Ok(())
}


#[tokio::test]
async fn every_unavailable_request_is_one_shape() -> TestResult {
    let fresh = NOW - AGE;
    let cases = [
        (
            "unknown id",
            seeded(ACME, ID_B, RequestKind::Shell, RequestState::Pending, fresh),
            ACME,
            ID_A,
            AccessKind::Shell,
            NOW,
        ),
        ("another tenant", pending_shell(), GLOBEX, ID_A, AccessKind::Shell, NOW),
        ("another kind", pending_shell(), ACME, ID_A, AccessKind::Desktop, NOW),
        (
            "request of kind command",
            seeded(ACME, ID_A, RequestKind::Command, RequestState::Pending, fresh),
            ACME,
            ID_A,
            AccessKind::Shell,
            NOW,
        ),
        (
            "used",
            seeded(ACME, ID_A, RequestKind::Shell, RequestState::Used, fresh),
            ACME,
            ID_A,
            AccessKind::Shell,
            NOW,
        ),
        ("expired", pending_shell(), ACME, ID_A, AccessKind::Shell, NOW + REQUEST_LIFETIME_SECONDS),
        (
            "from the future",
            pending_shell(),
            ACME,
            ID_A,
            AccessKind::Shell,
            NOW - AGE - MAX_CLOCK_SKEW_SECONDS - 1,
        ),
    ];
    for (name, db, tenant, id, kind, now) in cases {
        let refused = record_in(&db, tenant, id, kind, BOB, now).await;
        let error = refused.err().ok_or("recorded")?;
        assert!(matches!(error, ApprovalError::NotAvailable), "{name}: {error}");
        assert!(db.borrow().approvals.is_empty(), "{name}");
    }
    Ok(())
}


#[tokio::test]
async fn the_lifetime_and_skew_edges_are_exact() -> TestResult {
    let db = pending_shell();
    record_in(&db, ACME, ID_A, AccessKind::Shell, BOB, NOW - AGE + REQUEST_LIFETIME_SECONDS - 1).await?;
    let late = record_in(&db, ACME, ID_A, AccessKind::Shell, CAROL, NOW - AGE + REQUEST_LIFETIME_SECONDS).await;
    assert!(matches!(late, Err(ApprovalError::NotAvailable)));
    record_in(&db, ACME, ID_A, AccessKind::Shell, CAROL, NOW - AGE - MAX_CLOCK_SKEW_SECONDS).await?;
    Ok(())
}


#[tokio::test]
async fn a_refused_record_that_looks_available_stays_not_available() -> TestResult {
    let db = pending_shell();
    db.borrow_mut().refuse_record = true;
    let refused = record_in(&db, ACME, ID_A, AccessKind::Shell, BOB, NOW).await;
    assert!(matches!(refused, Err(ApprovalError::NotAvailable)));
    Ok(())
}


#[tokio::test]
async fn hostile_input_is_refused_before_any_statement() -> TestResult {
    let db = pending_shell();
    let long = "a".repeat(HUGE);
    for approver in ["", "-x", "a\0b", "a b", "é", long.as_str()] {
        let refused = record_in(&db, ACME, ID_A, AccessKind::Shell, approver, NOW).await;
        assert!(matches!(refused, Err(ApprovalError::Invalid { field: "approver" })), "{approver:?}");
    }
    for id in ["", "AAAA", long.as_str(), "g".repeat(REQUEST_ID_CHARS).as_str()] {
        let refused = record_in(&db, ACME, id, AccessKind::Shell, BOB, NOW).await;
        assert!(matches!(refused, Err(ApprovalError::Invalid { field: "request_id" })), "{id:?}");
    }
    let max_refused = record_in(&db, ACME, ID_A, AccessKind::Shell, BOB, i64::MAX).await;
    assert!(matches!(max_refused, Err(ApprovalError::Invalid { field: "now" })));
    let min_refused = record_in(&db, ACME, ID_A, AccessKind::Shell, BOB, i64::MIN).await;
    assert!(matches!(min_refused, Err(ApprovalError::Invalid { field: "now" })));
    assert!(db.borrow().statements.is_empty());
    Ok(())
}


#[tokio::test]
async fn a_failing_store_is_a_store_error_for_each_statement() -> TestResult {
    let db = pending_shell();
    db.borrow_mut().fail_on = Some(RECORD_SQL);
    assert!(matches!(
        record_in(&db, ACME, ID_A, AccessKind::Shell, BOB, NOW).await,
        Err(ApprovalError::Store(_))
    ));
    db.borrow_mut().fail_on = Some(STATE_SQL);
    assert!(matches!(
        record_in(&db, ACME, ID_A, AccessKind::Shell, ALICE, NOW).await,
        Err(ApprovalError::Store(_))
    ));
    db.borrow_mut().fail_on = Some(LIST_SQL);
    assert!(matches!(
        evidence_in(&db, ACME, ID_A, AccessKind::Shell, &approver_standing).await,
        Err(ApprovalError::Store(_))
    ));
    db.borrow_mut().fail_on = Some(PURGE_SQL);
    let scope = tenant_scope(ACME)?;
    let mut exec = |bound: &TenantScope, statement: Statement| handle(&db, bound, statement);
    assert!(matches!(purge_approvals(&mut exec, &scope, NOW).await, Err(ApprovalError::Store(_))));
    Ok(())
}


#[tokio::test]
async fn an_unreadable_state_row_is_a_bad_row_for_every_column() -> TestResult {
    for column in 0..STATE_COLUMNS {
        for edit in [Cell::Unreadable, Cell::Null] {
            let db = pending_shell();
            db.borrow_mut().state_edit = Some((column, edit));
            let refused = record_in(&db, ACME, ID_A, AccessKind::Shell, ALICE, NOW).await;
            assert!(matches!(refused, Err(ApprovalError::Store(StoreError::BadRow { .. }))), "{column}");
        }
    }
    let short: Row = Vec::new();
    assert!(state_refusal(&short, AccessKind::Shell, BOB, NOW).is_err());
    Ok(())
}


#[tokio::test]
async fn evidence_lists_each_approver_with_the_roles_read_now() -> TestResult {
    let db = pending_shell();
    record_in(&db, ACME, ID_A, AccessKind::Shell, BOB, NOW - TWO_SECONDS).await?;
    record_in(&db, ACME, ID_A, AccessKind::Shell, CAROL, NOW - 1).await?;
    let calls = AtomicUsize::new(0);
    let counting = |tenant: &str, approver: &str| {
        calls.fetch_add(1, Ordering::SeqCst);
        assert_eq!(tenant, ACME);
        assert!(approver == BOB || approver == CAROL);
        approver_standing(tenant, approver)
    };
    let evidence = evidence_in(&db, ACME, ID_A, AccessKind::Shell, &counting).await?;
    assert_eq!(calls.load(Ordering::SeqCst), TWO);
    let approvers: Vec<&str> = evidence.approvals.iter().map(|approval| approval.approver.as_str()).collect();
    assert_eq!(approvers, vec![BOB, CAROL]);
    assert!(evidence
        .approvals
        .iter()
        .all(|approval| approval.request_id == ID_A && approval.tenant == ACME));
    assert_eq!(evidence.approver_roles.len(), TWO);
    assert!(evidence.mfa.is_none());
    assert_eq!(db.borrow().statements.last(), Some(&LIST_SQL));
    Ok(())
}


fn mixed_standing(_tenant: &str, approver: &str) -> ApproverStanding {
    match approver {
        BOB => approver_standing(ACME, approver),
        CAROL => nobody_standing(ACME, approver),
        _ => revoked_standing(ACME, approver),
    }
}


#[tokio::test]
async fn each_approver_gets_their_own_standing_in_the_evidence_and_the_decision() -> TestResult {
    let db = pending_shell();
    record_in(&db, ACME, ID_A, AccessKind::Shell, CAROL, NOW - THREE_SECONDS).await?;
    record_in(&db, ACME, ID_A, AccessKind::Shell, DAVE, NOW - TWO_SECONDS).await?;
    record_in(&db, ACME, ID_A, AccessKind::Shell, BOB, NOW - 1).await?;
    let calls = AtomicUsize::new(0);
    let counting = |tenant: &str, approver: &str| {
        calls.fetch_add(1, Ordering::SeqCst);
        mixed_standing(tenant, approver)
    };
    let created = NOW - AGE;
    let mut evidence = evidence_in(&db, ACME, ID_A, AccessKind::Shell, &counting).await?;
    assert_eq!(calls.load(Ordering::SeqCst), THREE);
    assert_eq!(evidence.approver_roles.len(), THREE);
    assert_eq!(evidence.approver_roles.get(BOB).ok_or("no bob")?.len(), 1);
    assert!(evidence.approver_roles.get(CAROL).ok_or("no carol")?.is_empty());
    assert!(evidence.approver_roles.get(DAVE).ok_or("no dave")?.is_empty());
    evidence.mfa = Some(proof(ID_A, created));
    assert_eq!(
        decision_of(&evidence, ID_A, created, NOW),
        OpenDecision::Allowed {
            idle_timeout: DEFAULT_IDLE_SECONDS,
            max_duration: DEFAULT_MAX_SECONDS,
            approved_by: vec![BOB.to_owned()],
        }
    );
    Ok(())
}


#[tokio::test]
async fn the_proof_is_passed_through_and_no_approval_is_no_evidence() -> TestResult {
    let db = pending_shell();
    let scope = tenant_scope(ACME)?;
    let mut exec = |bound: &TenantScope, statement: Statement| handle(&db, bound, statement);
    let evidence = evidence_of(
        &mut exec,
        &scope,
        ID_A,
        AccessKind::Shell,
        Some(proof(ID_A, NOW)),
        &approver_standing,
        NOW,
    )
    .await?;
    assert_eq!(evidence.mfa, Some(proof(ID_A, NOW)));
    assert!(evidence.approvals.is_empty() && evidence.approver_roles.is_empty());
    Ok(())
}


#[tokio::test]
async fn an_approval_of_request_x_is_not_found_under_request_y_or_another_tenant() -> TestResult {
    let db = pending_shell();
    db.borrow_mut().requests.push((
        ACME.to_owned(),
        request_row(ID_B, RequestKind::Shell, ALICE, RequestState::Pending, NOW - AGE),
    ));
    db.borrow_mut().requests.push((
        GLOBEX.to_owned(),
        request_row(ID_A, RequestKind::Shell, ALICE, RequestState::Pending, NOW - AGE),
    ));
    record_in(&db, ACME, ID_A, AccessKind::Shell, BOB, NOW).await?;
    assert!(evidence_in(&db, ACME, ID_B, AccessKind::Shell, &approver_standing)
        .await?
        .approvals
        .is_empty());
    assert!(evidence_in(&db, GLOBEX, ID_A, AccessKind::Shell, &approver_standing)
        .await?
        .approvals
        .is_empty());
    assert_eq!(
        evidence_in(&db, ACME, ID_A, AccessKind::Shell, &approver_standing).await?.approvals.len(),
        1
    );
    Ok(())
}


#[tokio::test]
async fn evidence_refuses_a_request_of_another_kind_and_the_command_kind() -> TestResult {
    let desktop = seeded(ACME, ID_A, RequestKind::Desktop, RequestState::Pending, NOW - AGE);
    record_in(&desktop, ACME, ID_A, AccessKind::Desktop, BOB, NOW).await?;
    assert!(matches!(
        evidence_in(&desktop, ACME, ID_A, AccessKind::Shell, &approver_standing).await,
        Err(ApprovalError::KindMismatch)
    ));
    assert_eq!(
        evidence_in(&desktop, ACME, ID_A, AccessKind::Desktop, &approver_standing)
            .await?
            .approvals
            .len(),
        1
    );
    let command = seeded(ACME, ID_A, RequestKind::Command, RequestState::Pending, NOW - AGE);
    command.borrow_mut().approvals.push(stored(ACME, ID_A, BOB, NOW, NOW - AGE));
    for kind in [AccessKind::Shell, AccessKind::Desktop] {
        assert!(matches!(
            evidence_in(&command, ACME, ID_A, kind, &approver_standing).await,
            Err(ApprovalError::KindMismatch)
        ));
    }
    assert_eq!(access_kind_of(RequestKind::Command), Some(AccessKind::Command));
    assert_eq!(request_kind_of(AccessKind::Command), RequestKind::Command);
    assert_eq!(request_kind_of(AccessKind::Shell), RequestKind::Shell);
    assert_eq!(request_kind_of(AccessKind::Desktop), RequestKind::Desktop);
    assert_eq!(access_kind_of(RequestKind::Shell), Some(AccessKind::Shell));
    assert_eq!(access_kind_of(RequestKind::Desktop), Some(AccessKind::Desktop));
    assert_eq!(access_kind_of(RequestKind::Deployment), Some(AccessKind::Deployment));
    assert_eq!(request_kind_of(AccessKind::Deployment), RequestKind::Deployment);
    Ok(())
}


#[tokio::test]
async fn a_deployment_request_is_never_approvable_by_anyone() -> TestResult {
    let own_kind = seeded(ACME, ID_A, RequestKind::Deployment, RequestState::Pending, NOW - AGE);
    assert!(matches!(
        record_in(&own_kind, ACME, ID_A, AccessKind::Deployment, BOB, NOW).await,
        Err(ApprovalError::NotAvailable)
    ));
    assert!(own_kind.borrow().statements.is_empty());
    for kind in [AccessKind::Shell, AccessKind::Desktop, AccessKind::Command] {
        let db = seeded(ACME, ID_A, RequestKind::Deployment, RequestState::Pending, NOW - AGE);
        assert!(matches!(
            record_in(&db, ACME, ID_A, kind, BOB, NOW).await,
            Err(ApprovalError::NotAvailable)
        ));
        assert!(db.borrow().approvals.is_empty());
        assert!(check_approvable(kind).is_ok());
    }
    Ok(())
}


#[tokio::test]
async fn more_than_the_cap_stored_is_refused_and_only_one_extra_row_is_read() -> TestResult {
    let db = pending_shell();
    for index in 0..(MAX_APPROVALS + EXTRA_ROWS) {
        db.borrow_mut()
            .approvals
            .push(stored(ACME, ID_A, &format!("approver-{index}"), NOW - 1, NOW - AGE));
    }
    let refused = evidence_in(&db, ACME, ID_A, AccessKind::Shell, &approver_standing).await;
    assert!(matches!(refused, Err(ApprovalError::TooMany)));
    let exact = pending_shell();
    for index in 0..MAX_APPROVALS {
        exact
            .borrow_mut()
            .approvals
            .push(stored(ACME, ID_A, &format!("approver-{index}"), NOW - 1, NOW - AGE));
    }
    assert_eq!(
        evidence_in(&exact, ACME, ID_A, AccessKind::Shell, &approver_standing)
            .await?
            .approvals
            .len(),
        MAX_APPROVALS
    );
    Ok(())
}


#[tokio::test]
async fn hostile_evidence_input_is_refused_before_any_statement() -> TestResult {
    let db = pending_shell();
    assert!(matches!(
        evidence_in(&db, ACME, "bad", AccessKind::Shell, &approver_standing).await,
        Err(ApprovalError::Invalid { field: "request_id" })
    ));
    let scope = tenant_scope(ACME)?;
    let mut exec = |bound: &TenantScope, statement: Statement| handle(&db, bound, statement);
    assert!(matches!(
        evidence_of(&mut exec, &scope, ID_A, AccessKind::Shell, None, &approver_standing, i64::MAX).await,
        Err(ApprovalError::Invalid { field: "now" })
    ));
    assert!(matches!(
        purge_approvals(&mut exec, &scope, i64::MAX).await,
        Err(ApprovalError::Invalid { field: "now" })
    ));
    assert!(db.borrow().statements.is_empty());
    Ok(())
}


#[tokio::test]
async fn an_unreadable_list_row_is_refused_by_column_and_a_hostile_stored_value_by_name() -> TestResult {
    for column in 0..LIST_COLUMNS {
        for edit in [Cell::Unreadable, Cell::Null] {
            let db = pending_shell();
            db.borrow_mut().approvals.push(stored(ACME, ID_A, BOB, NOW, NOW - AGE));
            db.borrow_mut().list_edit = Some((column, edit));
            let refused = evidence_in(&db, ACME, ID_A, AccessKind::Shell, &approver_standing).await;
            assert!(matches!(refused, Err(ApprovalError::Store(StoreError::BadRow { .. }))), "{column}");
        }
    }
    let hostile = [(0, "-x"), (0, "a b"), (0, "alice\u{3164}"), (IDX2, "root")];
    for (column, text) in hostile {
        let db = pending_shell();
        db.borrow_mut().approvals.push(stored(ACME, ID_A, BOB, NOW, NOW - AGE));
        db.borrow_mut().list_edit = Some((column, Cell::Text(text.to_owned())));
        let refused = evidence_in(&db, ACME, ID_A, AccessKind::Shell, &approver_standing).await;
        assert!(matches!(refused, Err(ApprovalError::Store(StoreError::StoredValue { .. }))), "{text:?}");
    }
    let short: Row = Vec::new();
    assert!(decode_approval(&short).is_err());
    Ok(())
}


#[tokio::test]
async fn an_approver_who_lost_the_permission_after_approving_is_refused_at_the_open() -> TestResult {
    let db = pending_shell();
    record_in(&db, ACME, ID_A, AccessKind::Shell, BOB, NOW - 1).await?;
    let created = NOW - AGE;
    let with_role = evidence_in(&db, ACME, ID_A, AccessKind::Shell, &approver_standing).await?;
    let mut allowed = with_role.clone();
    allowed.mfa = Some(proof(ID_A, created));
    assert_eq!(
        decision_of(&allowed, ID_A, created, NOW),
        OpenDecision::Allowed {
            idle_timeout: DEFAULT_IDLE_SECONDS,
            max_duration: DEFAULT_MAX_SECONDS,
            approved_by: vec![BOB.to_owned()],
        }
    );
    let without = evidence_in(&db, ACME, ID_A, AccessKind::Shell, &nobody_standing).await?;
    let mut refused = without;
    refused.mfa = Some(proof(ID_A, created));
    assert_eq!(
        decision_of(&refused, ID_A, created, NOW),
        OpenDecision::Refused(OpenRefusal::ApprovalRequired)
    );
    Ok(())
}


#[tokio::test]
async fn an_approver_holding_a_role_the_catalog_lacks_is_refused_at_the_open() -> TestResult {
    let db = pending_shell();
    record_in(&db, ACME, ID_A, AccessKind::Shell, BOB, NOW - 1).await?;
    let created = NOW - AGE;
    let mut evidence = evidence_in(&db, ACME, ID_A, AccessKind::Shell, &ghost_standing).await?;
    evidence.mfa = Some(proof(ID_A, created));
    assert_eq!(
        decision_of(&evidence, ID_A, created, NOW),
        OpenDecision::Refused(OpenRefusal::ApprovalRequired)
    );
    Ok(())
}


#[tokio::test]
async fn an_approval_at_or_before_the_revocation_marker_counts_for_no_role() -> TestResult {
    let db = pending_shell();
    record_in(&db, ACME, ID_A, AccessKind::Shell, BOB, NOW).await?;
    let created = NOW - AGE;
    let mut evidence = evidence_in(&db, ACME, ID_A, AccessKind::Shell, &revoked_standing).await?;
    evidence.mfa = Some(proof(ID_A, created));
    assert!(evidence.approver_roles.get(BOB).ok_or("no entry")?.is_empty());
    assert_eq!(
        decision_of(&evidence, ID_A, created, NOW),
        OpenDecision::Refused(OpenRefusal::ApprovalRequired)
    );
    let standing = |after: Option<Seconds>| ApproverStanding {
        roles: vec!["approver".to_owned()],
        sessions_valid_after: after,
    };
    assert!(roles_at(standing(Some(NOW)), NOW).is_empty());
    assert!(roles_at(standing(Some(NOW + 1)), NOW).is_empty());
    assert_eq!(roles_at(standing(Some(NOW - 1)), NOW).len(), 1);
    assert_eq!(roles_at(standing(None), NOW).len(), 1);
    Ok(())
}


#[tokio::test]
async fn an_approval_made_before_the_open_passes_the_decision_with_the_request_time() -> TestResult {
    let db = pending_shell();
    record_in(&db, ACME, ID_A, AccessKind::Shell, BOB, NOW - 1).await?;
    let created = NOW - AGE;
    let mut evidence = evidence_in(&db, ACME, ID_A, AccessKind::Shell, &approver_standing).await?;
    evidence.mfa = Some(proof(ID_A, created));
    assert!(matches!(decision_of(&evidence, ID_A, created, NOW), OpenDecision::Allowed { .. }));
    let other = decision_of(&evidence, ID_B, created, NOW);
    assert_eq!(other, OpenDecision::Refused(OpenRefusal::MfaOtherRequest));
    let mut moved = evidence.clone();
    moved.mfa = Some(proof(ID_B, created));
    assert_eq!(
        decision_of(&moved, ID_B, created, NOW),
        OpenDecision::Refused(OpenRefusal::ApprovalRequired)
    );
    assert_eq!(DEFAULT_APPROVAL_MAX_AGE_SECONDS, u64::try_from(REQUEST_LIFETIME_SECONDS)?);
    Ok(())
}


#[tokio::test]
async fn purge_deletes_one_tenant_batch_of_old_approvals_only() -> TestResult {
    let db = pending_shell();
    let old = NOW - PURGE_HORIZON_SECONDS - 1;
    let edge = NOW - PURGE_HORIZON_SECONDS;
    for index in 0..OLD_ROWS {
        db.borrow_mut().approvals.push(stored(ACME, ID_A, &format!("old-{index}"), old, old));
    }
    db.borrow_mut().approvals.push(stored(ACME, ID_B, "edge", edge, edge));
    db.borrow_mut().approvals.push(stored(ACME, ID_C, "live", NOW, NOW - AGE));
    db.borrow_mut().approvals.push(stored(GLOBEX, ID_A, "foreign", old, old));
    let scope = tenant_scope(ACME)?;
    let mut exec = |bound: &TenantScope, statement: Statement| handle(&db, bound, statement);
    assert_eq!(purge_approvals(&mut exec, &scope, NOW).await?, OLD_COUNT);
    assert_eq!(purge_approvals(&mut exec, &scope, NOW).await?, 0);
    let left: Vec<String> = db.borrow().approvals.iter().map(|row| row.approver.clone()).collect();
    assert_eq!(left, vec!["edge".to_owned(), "live".to_owned(), "foreign".to_owned()]);
    assert_eq!(db.borrow().requests.len(), 1);
    Ok(())
}


#[tokio::test]
async fn purge_takes_at_most_one_batch() -> TestResult {
    let db = pending_shell();
    let old = NOW - PURGE_HORIZON_SECONDS - 1;
    let batch = usize::try_from(PURGE_BATCH)?;
    for index in 0..(batch + 1) {
        db.borrow_mut().approvals.push(stored(ACME, ID_A, &format!("old-{index}"), old, old));
    }
    let scope = tenant_scope(ACME)?;
    let mut exec = |bound: &TenantScope, statement: Statement| handle(&db, bound, statement);
    assert_eq!(purge_approvals(&mut exec, &scope, NOW).await?, u64::try_from(PURGE_BATCH)?);
    assert_eq!(db.borrow().approvals.len(), 1);
    Ok(())
}


#[tokio::test]
async fn purge_refuses_a_count_it_cannot_read() -> TestResult {
    let scope = tenant_scope(ACME)?;
    let db = pending_shell();
    db.borrow_mut().empty_purge = true;
    {
        let mut exec = |bound: &TenantScope, statement: Statement| handle(&db, bound, statement);
        assert!(matches!(
            purge_approvals(&mut exec, &scope, NOW).await,
            Err(ApprovalError::Store(StoreError::BadRow { .. }))
        ));
    }
    db.borrow_mut().empty_purge = false;
    for cell in [Cell::Unreadable, Cell::Null, Cell::Text("x".to_owned())] {
        db.borrow_mut().purge_cell = Some(cell);
        let mut exec = |bound: &TenantScope, statement: Statement| handle(&db, bound, statement);
        assert!(matches!(
            purge_approvals(&mut exec, &scope, NOW).await,
            Err(ApprovalError::Store(StoreError::BadRow { .. }))
        ));
    }
    Ok(())
}


#[test]
fn the_purge_horizon_covers_lifetime_signing_delay_and_skew() -> TestResult {
    assert_eq!(PURGE_SIGN_DELAY_SECONDS, i64::try_from(MAX_SIGN_DELAY_SECONDS)?);
    assert_eq!(
        PURGE_HORIZON_SECONDS,
        REQUEST_LIFETIME_SECONDS + i64::try_from(MAX_SIGN_DELAY_SECONDS)? + MAX_CLOCK_SKEW_SECONDS
    );
    const { assert!(PURGE_HORIZON_SECONDS < DAY_SECONDS) };
    Ok(())
}


#[test]
fn the_approver_grammar_refuses_a_leading_dash_and_lookalikes() -> TestResult {
    assert!(check_approver("auth0|bob").is_ok());
    assert!(check_approver("-bob").is_err());
    assert!(check_approver("bob\u{3164}").is_err());
    Ok(())
}


#[test]
fn no_refusal_carries_a_value() -> TestResult {
    let errors = [
        ApprovalError::Invalid { field: "approver" },
        ApprovalError::NotAvailable,
        ApprovalError::SelfApproval,
        ApprovalError::Duplicate,
        ApprovalError::TooMany,
        ApprovalError::KindMismatch,
        ApprovalError::Store(StoreError::BadRow { column: "approver" }),
    ];
    for error in errors {
        assert!(!every_text(&error).contains(MARKER), "{error}");
    }
    Ok(())
}


#[test]
fn the_migration_is_embedded_and_pins_the_guards() -> TestResult {
    check_embedded(&MIGRATIONS)?;
    assert_eq!(MIGRATION_NAMESPACE, "remote_shell");
    let migration = MIGRATIONS.get(SEVENTH_MIGRATION).ok_or("no seventh migration")?;
    assert_eq!(migration.version, "rshell_0007");
    let sql = migration.sql;
    assert!(sql.contains("PRIMARY KEY (tenant, request_id, approver)"));
    assert!(sql.contains("FOREIGN KEY (tenant, request_id) REFERENCES remote_shell_requests (tenant, request_id)"));
    assert!(sql.contains("remote_shell_approvals (tenant, request_created_at)"));
    assert!(sql.contains("BEFORE UPDATE ON remote_shell_approvals"));
    assert!(sql.contains("BEFORE TRUNCATE ON remote_shell_approvals"));
    assert!(!sql.contains("BEFORE DELETE"));
    assert_eq!(sql.matches("SET search_path = pg_catalog, public, pg_temp").count(), FUNCTIONS);
    assert!(sql.contains("hashtextextended('remote_shell_approval/' || p_tenant, 0::bigint)"));
    let lock = sql.find("pg_advisory_xact_lock").ok_or("no lock")?;
    let count = sql.find("count(*)").ok_or("no count")?;
    let insert = sql.find("INSERT INTO remote_shell_approvals").ok_or("no insert")?;
    assert!(lock < count && count < insert);
    for predicate in [
        "FROM remote_shell_requests r WHERE r.tenant = p_tenant AND r.request_id = p_request;",
        "v_state = 'pending'",
        "v_kind = p_kind",
        "v_created > p_now - p_lifetime",
        "v_created <= p_now + p_skew",
        "v_requester <> p_approver",
        "VALUES (p_tenant, p_request, p_approver, p_now, v_created)",
        "ON CONFLICT (tenant, request_id, approver) DO NOTHING",
        "a.tenant = p_tenant AND a.request_id = p_request",
        ">= p_cap",
    ] {
        assert!(sql.contains(predicate), "{predicate}");
    }
    assert!(!sql.contains("now()"));
    assert!(!sql.contains("INSERT INTO remote_shell_approvals (tenant, request_id, approver, approved_at, request_created_at)\n        SELECT"));
    Ok(())
}


#[test]
fn every_statement_is_scoped_by_tenant_and_nothing_reads_the_clock() -> TestResult {
    for sql in [STATE_SQL, LIST_SQL] {
        assert!(sql.contains("tenant = $1 AND"));
        assert!(!sql.to_lowercase().contains("now()"));
    }
    assert_eq!(STATE_SQL.matches("a.tenant = $1 AND a.request_id = $2").count(), TWO);
    assert!(STATE_SQL.contains("r.tenant = $1 AND r.request_id = $2"));
    assert!(LIST_SQL.contains("r.tenant = a.tenant AND r.request_id = a.request_id"));
    assert!(LIST_SQL.contains("a.tenant = $1 AND a.request_id = $2"));
    assert!(LIST_SQL.contains("LIMIT $3"));
    assert_eq!(PURGE_SQL.matches("tenant = $1").count(), TWO);
    assert!(PURGE_SQL.contains("request_created_at < $2"));
    assert!(PURGE_SQL.contains("LIMIT $3"));
    assert!(!PURGE_SQL.contains("remote_shell_requests"));
    assert!(RECORD_SQL.contains("remote_shell_approval_record($1, $2, $3, $4, $5, $6, $7, $8)"));
    Ok(())
}
