mod common;


use agent_command::sign::os_random;
use common::types::TestResult;
use core_pg::migrate::check_embedded;
use core_pg::scope::{tenant_of, tenant_scope, TenantScope};
use remote_shell::deployment_request::{
    check_new_deployment, consume_deployment_request, create_deployment_request, decode_deployment, read_deployment_request, CONSUME_DEPLOYMENT_SQL,
    CREATE_DEPLOYMENT_SQL, DEPLOYMENT_TICKET, READ_DEPLOYMENT_SQL,
};
use remote_shell::deployment_request_model::{DeploymentBinding, DeploymentRow, NewDeploymentRequest};
use remote_shell::error::{RequestError, StoreError};
use remote_shell::open::MAX_CLOCK_SKEW_SECONDS;
use remote_shell::request::{
    consume_request, kind_token, DAY_SECONDS, MAX_PENDING_PER_REQUESTER, MAX_PENDING_PER_TENANT, MAX_REQUESTS_PER_DAY, REQUEST_ID_CHARS,
    REQUEST_LIFETIME_SECONDS,
};
use remote_shell::request_model::{RequestKind, RequestRow, RequestState};
use remote_shell::store::{MIGRATIONS, MIGRATION_NAMESPACE};
use remote_shell::store_model::{Cell, Param, Statement};
use remote_shell::types::{Row, Seconds};
use std::cell::RefCell;
use std::future::{ready, Ready};


const NOW: Seconds = 1_800_000_000;


const ACME: &str = "acme";


const GLOBEX: &str = "globex";


const ALICE: &str = "oidc:7";


const NAME: &str = "firefox-esr";


const OTHER_NAME: &str = "firefox";


const DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";


const OTHER_DIGEST: &str = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";


const MARKER: &str = "MARKERVALUE";


const MIGRATION_VERSION: &str = "rshell_0015";


const FUNCTIONS: usize = 4;


const CREATE_FUNCTIONS: usize = 3;


const COUNTS_PER_FUNCTION: usize = 2;


const RACERS: usize = 50;


const HUGE: usize = 10_000;


const CASES: usize = 7;


const BAD_ROWS: usize = 8;


const NAME_MAX: usize = 128;


const EXPECTED_PER_REQUESTER: i64 = 8;


const EXPECTED_PER_TENANT: i64 = 256;


const EXPECTED_PER_DAY: i64 = 2_048;


const EXPECTED_LIFETIME: i64 = 900;


const IDX2: usize = 2;


const IDX3: usize = 3;


const IDX4: usize = 4;


const IDX5: usize = 5;


const IDX6: usize = 6;


const IDX7: usize = 7;


const IDX8: usize = 8;


const IDX9: usize = 9;


const IDX10: usize = 10;


pub struct Stored {
    pub tenant: String,
    pub row: RequestRow,
    pub digest: Option<String>,
}


#[derive(Default)]
pub struct Db {
    pub rows: Vec<Stored>,
    pub statements: Vec<&'static str>,
    pub status: Option<&'static str>,
    pub empty_create: bool,
    pub edit: Option<(usize, Cell)>,
    pub fail_on: Option<&'static str>,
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


fn count_since(db: &Db, tenant: &str, requester: Option<&str>, pending_only: bool, since: i64) -> i64 {
    let found = db.rows.iter().filter(|stored| {
        stored.tenant == tenant
            && (!pending_only || stored.row.state == RequestState::Pending)
            && stored.row.created_at > since
            && requester.is_none_or(|name| stored.row.requester == name)
    });
    i64::try_from(found.count()).unwrap_or(i64::MAX)
}


fn create_rows(db: &mut Db, tenant: &str, params: &[Param]) -> Result<Vec<Row>, StoreError> {
    let request_id = text_param(params, 0)?;
    let requester = text_param(params, 1)?;
    let now = int_param(params, IDX5)?;
    let lifetime = int_param(params, IDX6)?;
    let per_requester = int_param(params, IDX7)?;
    let per_tenant = int_param(params, IDX8)?;
    let per_day = int_param(params, IDX9)?;
    let day = int_param(params, IDX10)?;
    let status = if db.empty_create {
        None
    } else if let Some(forced) = db.status {
        Some(forced)
    } else if count_since(db, tenant, Some(&requester), true, now - lifetime) >= per_requester {
        Some("requester_full")
    } else if count_since(db, tenant, None, true, now - lifetime) >= per_tenant {
        Some("tenant_full")
    } else if count_since(db, tenant, None, false, now - day) >= per_day {
        Some("day_full")
    } else {
        db.rows.push(Stored {
            tenant: tenant.to_owned(),
            row: RequestRow {
                request_id,
                kind: RequestKind::Deployment,
                requester,
                asset: text_param(params, IDX2)?,
                ticket: text_param(params, IDX3)?,
                created_at: now,
                state: RequestState::Pending,
            },
            digest: Some(text_param(params, IDX4)?),
        });
        Some("created")
    };
    Ok(status.map_or(Vec::new(), |text| vec![vec![Cell::Text(text.to_owned())]]))
}


fn row_cells(stored: &Stored, edit: Option<&(usize, Cell)>) -> Row {
    let row = &stored.row;
    let mut cells = vec![
        Cell::Text(row.request_id.clone()),
        Cell::Text(kind_token(row.kind).to_owned()),
        Cell::Text(row.requester.clone()),
        Cell::Text(row.asset.clone()),
        Cell::Text(row.ticket.clone()),
        Cell::Int(row.created_at),
        Cell::Text(if row.state == RequestState::Pending { "pending" } else { "used" }.to_owned()),
        stored.digest.clone().map_or(Cell::Null, Cell::Text),
    ];
    if let Some((index, cell)) = edit {
        if let Some(slot) = cells.get_mut(*index) {
            *slot = cell.clone();
        }
    }
    cells
}


fn consume_rows(db: &mut Db, tenant: &str, params: &[Param]) -> Result<Vec<Row>, StoreError> {
    let request_id = text_param(params, 0)?;
    let requester = text_param(params, 1)?;
    let name = text_param(params, IDX2)?;
    let digest = text_param(params, IDX3)?;
    let now = int_param(params, IDX4)?;
    let lifetime = int_param(params, IDX5)?;
    let skew = int_param(params, IDX6)?;
    let edit = db.edit.clone();
    let found = db.rows.iter_mut().find(|stored| {
        stored.tenant == tenant
            && stored.row.request_id == request_id
            && stored.row.state == RequestState::Pending
            && stored.row.requester == requester
            && stored.row.kind == RequestKind::Deployment
            && stored.row.asset == name
            && stored.digest.as_ref() == Some(&digest)
            && stored.row.created_at > now - lifetime
            && stored.row.created_at <= now + skew
    });
    Ok(found.map_or(Vec::new(), |stored| {
        stored.row.state = RequestState::Used;
        vec![row_cells(stored, edit.as_ref())]
    }))
}


fn read_rows(db: &Db, tenant: &str, params: &[Param]) -> Result<Vec<Row>, StoreError> {
    let request_id = text_param(params, 0)?;
    Ok(db
        .rows
        .iter()
        .filter(|stored| stored.tenant == tenant && stored.row.request_id == request_id && stored.row.kind == RequestKind::Deployment)
        .map(|stored| row_cells(stored, db.edit.as_ref()))
        .collect())
}


fn handle(db: &RefCell<Db>, scope: &TenantScope, statement: Statement) -> Ready<Result<Vec<Row>, StoreError>> {
    let mut state = db.borrow_mut();
    state.statements.push(statement.sql);
    let tenant = tenant_of(scope);
    let outcome = if state.fail_on == Some(statement.sql) {
        Err(injected())
    } else if statement.sql == CREATE_DEPLOYMENT_SQL {
        create_rows(&mut state, tenant, &statement.params)
    } else if statement.sql == CONSUME_DEPLOYMENT_SQL {
        consume_rows(&mut state, tenant, &statement.params)
    } else if statement.sql == READ_DEPLOYMENT_SQL {
        read_rows(&state, tenant, &statement.params)
    } else {
        Err(injected())
    };
    ready(outcome)
}


fn new_deployment() -> NewDeploymentRequest<'static> {
    NewDeploymentRequest {
        requester: ALICE,
        deployment: NAME,
        digest: DIGEST,
    }
}


fn binding() -> DeploymentBinding<'static> {
    DeploymentBinding {
        deployment: NAME,
        digest: DIGEST,
    }
}


async fn create_in(db: &RefCell<Db>, tenant: &str, new: &NewDeploymentRequest<'_>, now: Seconds) -> Result<String, RequestError> {
    let scope = tenant_scope(tenant).map_err(StoreError::from)?;
    let mut exec = |bound: &TenantScope, statement: Statement| handle(db, bound, statement);
    let created = create_deployment_request(&mut exec, &scope, new, now, os_random).await?;
    assert_eq!(created.created_at, now);
    Ok(created.request_id)
}


async fn consume_in(
    db: &RefCell<Db>,
    tenant: &str,
    id: &str,
    requester: &str,
    bound: &DeploymentBinding<'_>,
    now: Seconds,
) -> Result<DeploymentRow, RequestError> {
    let scope = tenant_scope(tenant).map_err(StoreError::from)?;
    let mut exec = |scoped: &TenantScope, statement: Statement| handle(db, scoped, statement);
    consume_deployment_request(&mut exec, &scope, id, requester, bound, now).await
}


async fn read_in(db: &RefCell<Db>, tenant: &str, id: &str) -> Result<Option<DeploymentRow>, RequestError> {
    let scope = tenant_scope(tenant).map_err(StoreError::from)?;
    let mut exec = |scoped: &TenantScope, statement: Statement| handle(db, scoped, statement);
    read_deployment_request(&mut exec, &scope, id).await
}


fn every_text(error: &RequestError) -> String {
    let chain = std::iter::successors(Some(error as &dyn std::error::Error), |cause| cause.source());
    chain.map(|cause| format!("{cause} {cause:?}")).collect::<Vec<String>>().join(" ")
}


fn failing_fill(_buffer: &mut [u8]) -> Result<(), getrandom::Error> {
    Err(getrandom::Error::UNSUPPORTED)
}


fn seed_kind(db: &RefCell<Db>, kind: RequestKind, digest: Option<&str>) -> String {
    let id = "b".repeat(REQUEST_ID_CHARS);
    db.borrow_mut().rows.push(Stored {
        tenant: ACME.to_owned(),
        row: RequestRow {
            request_id: id.clone(),
            kind,
            requester: ALICE.to_owned(),
            asset: NAME.to_owned(),
            ticket: DEPLOYMENT_TICKET.to_owned(),
            created_at: NOW,
            state: RequestState::Pending,
        },
        digest: digest.map(str::to_owned),
    });
    id
}


#[tokio::test]
async fn a_deployment_request_is_created_pending_with_its_digest_and_read_back() -> TestResult {
    let db = RefCell::new(Db::default());
    let id = create_in(&db, ACME, &new_deployment(), NOW).await?;
    assert_eq!(id.len(), REQUEST_ID_CHARS);
    let found = read_in(&db, ACME, &id).await?.ok_or("no row")?;
    assert_eq!(found.request.kind, RequestKind::Deployment);
    assert_eq!(found.request.state, RequestState::Pending);
    assert_eq!(
        (found.request.request_id.as_str(), found.request.requester.as_str()),
        (id.as_str(), ALICE)
    );
    assert_eq!((found.request.asset.as_str(), found.request.ticket.as_str()), (NAME, "deployment"));
    assert_eq!((found.digest.as_str(), found.request.created_at), (DIGEST, NOW));
    assert_eq!(DEPLOYMENT_TICKET, "deployment");
    Ok(())
}


#[tokio::test]
async fn the_request_is_consumed_once_and_a_second_use_fails() -> TestResult {
    let db = RefCell::new(Db::default());
    let id = create_in(&db, ACME, &new_deployment(), NOW).await?;
    let used = consume_in(&db, ACME, &id, ALICE, &binding(), NOW + 1).await?;
    assert_eq!(used.request.state, RequestState::Used);
    assert_eq!((used.request.asset.as_str(), used.digest.as_str()), (NAME, DIGEST));
    assert!(matches!(
        consume_in(&db, ACME, &id, ALICE, &binding(), NOW + 1).await,
        Err(RequestError::NotAvailable)
    ));
    Ok(())
}


#[tokio::test]
async fn every_mismatch_is_one_not_available_and_leaves_the_request_pending() -> TestResult {
    let db = RefCell::new(Db::default());
    let id = create_in(&db, ACME, &new_deployment(), NOW).await?;
    let unknown = "0".repeat(REQUEST_ID_CHARS);
    let other_name = DeploymentBinding {
        deployment: OTHER_NAME,
        ..binding()
    };
    let other_digest = DeploymentBinding {
        digest: OTHER_DIGEST,
        ..binding()
    };
    let cases: [(&str, &str, &str, &str, DeploymentBinding<'_>, Seconds); CASES] = [
        ("another requester", ACME, &id, "oidc:8", binding(), NOW),
        ("another deployment", ACME, &id, ALICE, other_name, NOW),
        ("another digest", ACME, &id, ALICE, other_digest, NOW),
        ("another tenant", GLOBEX, &id, ALICE, binding(), NOW),
        ("expired", ACME, &id, ALICE, binding(), NOW + REQUEST_LIFETIME_SECONDS),
        ("from the future", ACME, &id, ALICE, binding(), NOW - MAX_CLOCK_SKEW_SECONDS - 1),
        ("unknown id", ACME, &unknown, ALICE, binding(), NOW),
    ];
    for (name, tenant, target, requester, bound, now) in cases {
        let refused = consume_in(&db, tenant, target, requester, &bound, now).await;
        assert!(matches!(refused, Err(RequestError::NotAvailable)), "{name}");
    }
    assert_eq!(read_in(&db, ACME, &id).await?.ok_or("gone")?.request.state, RequestState::Pending);
    let last_second = consume_in(&db, ACME, &id, ALICE, &binding(), NOW + REQUEST_LIFETIME_SECONDS - 1).await?;
    assert_eq!(last_second.request.state, RequestState::Used);
    Ok(())
}


#[tokio::test]
async fn one_of_many_consumes_wins() -> TestResult {
    let db = RefCell::new(Db::default());
    let id = create_in(&db, ACME, &new_deployment(), NOW).await?;
    let mut winners = 0;
    for _racer in 0..RACERS {
        winners += usize::from(consume_in(&db, ACME, &id, ALICE, &binding(), NOW).await.is_ok());
    }
    assert_eq!(winners, 1);
    Ok(())
}


#[tokio::test]
async fn a_row_of_another_kind_is_never_read_nor_consumed_here() -> TestResult {
    for kind in [RequestKind::Shell, RequestKind::Desktop, RequestKind::Command] {
        let db = RefCell::new(Db::default());
        let id = seed_kind(&db, kind, Some(DIGEST));
        assert!(read_in(&db, ACME, &id).await?.is_none());
        assert!(matches!(
            consume_in(&db, ACME, &id, ALICE, &binding(), NOW).await,
            Err(RequestError::NotAvailable)
        ));
        assert_eq!(db.borrow().rows.first().map(|stored| stored.row.state), Some(RequestState::Pending));
    }
    Ok(())
}


#[tokio::test]
async fn the_generic_consume_refuses_a_deployment_request_before_any_statement() -> TestResult {
    let db = RefCell::new(Db::default());
    let id = create_in(&db, ACME, &new_deployment(), NOW).await?;
    let before = db.borrow().statements.len();
    let scope = tenant_scope(ACME)?;
    let mut exec = |bound: &TenantScope, statement: Statement| handle(&db, bound, statement);
    let refused = consume_request(&mut exec, &scope, &id, ALICE, RequestKind::Deployment, NOW).await;
    assert!(matches!(refused, Err(RequestError::Invalid { field: "kind" })));
    assert_eq!(db.borrow().statements.len(), before);
    assert_eq!(read_in(&db, ACME, &id).await?.ok_or("gone")?.request.state, RequestState::Pending);
    Ok(())
}


#[tokio::test]
async fn read_is_scoped_by_tenant_and_returns_used_rows() -> TestResult {
    let db = RefCell::new(Db::default());
    let id = create_in(&db, ACME, &new_deployment(), NOW).await?;
    assert!(read_in(&db, GLOBEX, &id).await?.is_none());
    assert!(read_in(&db, ACME, &"0".repeat(REQUEST_ID_CHARS)).await?.is_none());
    consume_in(&db, ACME, &id, ALICE, &binding(), NOW).await?;
    assert_eq!(read_in(&db, ACME, &id).await?.ok_or("gone")?.request.state, RequestState::Used);
    let before = db.borrow().statements.len();
    assert!(matches!(
        read_in(&db, ACME, "NOT-AN-ID").await,
        Err(RequestError::Invalid { field: "request_id" })
    ));
    assert_eq!(db.borrow().statements.len(), before);
    Ok(())
}


#[tokio::test]
async fn hostile_fields_are_refused_before_any_statement() -> TestResult {
    let db = RefCell::new(Db::default());
    let some_id = "a".repeat(REQUEST_ID_CHARS);
    let long = "a".repeat(HUGE);
    let too_long = "a".repeat(NAME_MAX + 1);
    for text in [
        "",
        "-x",
        "../x",
        ".x",
        "a b",
        "a\0b",
        "a\nb",
        "\u{e9}",
        "a'b",
        too_long.as_str(),
        long.as_str(),
    ] {
        let new = NewDeploymentRequest {
            deployment: text,
            ..new_deployment()
        };
        assert!(matches!(
            create_in(&db, ACME, &new, NOW).await,
            Err(RequestError::Invalid { field: "asset" })
        ));
        let bound = DeploymentBinding {
            deployment: text,
            ..binding()
        };
        assert!(matches!(
            consume_in(&db, ACME, &some_id, ALICE, &bound, NOW).await,
            Err(RequestError::Invalid { field: "asset" })
        ));
    }
    let digests = [
        String::new(),
        DIGEST.to_uppercase(),
        DIGEST.chars().skip(1).collect(),
        format!("{DIGEST}0"),
        DIGEST.replacen('0', "g", 1),
        DIGEST.replacen('0', "\n", 1),
    ];
    for text in &digests {
        let new = NewDeploymentRequest {
            digest: text,
            ..new_deployment()
        };
        assert!(matches!(
            create_in(&db, ACME, &new, NOW).await,
            Err(RequestError::Invalid { field: "digest" })
        ));
        let bound = DeploymentBinding { digest: text, ..binding() };
        assert!(matches!(
            consume_in(&db, ACME, &some_id, ALICE, &bound, NOW).await,
            Err(RequestError::Invalid { field: "digest" })
        ));
    }
    for text in ["", "-alice", "a b"] {
        let new = NewDeploymentRequest {
            requester: text,
            ..new_deployment()
        };
        assert!(matches!(
            create_in(&db, ACME, &new, NOW).await,
            Err(RequestError::Invalid { field: "requester" })
        ));
        assert!(matches!(
            consume_in(&db, ACME, &some_id, text, &binding(), NOW).await,
            Err(RequestError::Invalid { field: "requester" })
        ));
    }
    assert!(matches!(
        consume_in(&db, ACME, "NOT-AN-ID", ALICE, &binding(), NOW).await,
        Err(RequestError::Invalid { field: "request_id" })
    ));
    for now in [i64::MAX, i64::MIN] {
        assert!(matches!(
            create_in(&db, ACME, &new_deployment(), now).await,
            Err(RequestError::Invalid { field: "now" })
        ));
        assert!(matches!(
            consume_in(&db, ACME, &some_id, ALICE, &binding(), now).await,
            Err(RequestError::Invalid { field: "now" })
        ));
    }
    assert!(db.borrow().statements.is_empty());
    Ok(())
}


#[test]
fn a_name_is_what_the_registers_asset_grammar_admits() -> TestResult {
    let longest = "a".repeat(NAME_MAX);
    for name in [NAME, "A", "7zip", "a.b_c", longest.as_str()] {
        let new = NewDeploymentRequest {
            deployment: name,
            ..new_deployment()
        };
        assert!(check_new_deployment(&new).is_ok(), "{name}");
    }
    Ok(())
}


#[tokio::test]
async fn the_three_caps_are_the_register_caps_and_refuse_by_name() -> TestResult {
    assert_eq!(
        (
            MAX_PENDING_PER_REQUESTER,
            MAX_PENDING_PER_TENANT,
            MAX_REQUESTS_PER_DAY,
            REQUEST_LIFETIME_SECONDS
        ),
        (EXPECTED_PER_REQUESTER, EXPECTED_PER_TENANT, EXPECTED_PER_DAY, EXPECTED_LIFETIME)
    );
    let mine = RefCell::new(Db::default());
    for _slot in 0..MAX_PENDING_PER_REQUESTER {
        create_in(&mine, ACME, &new_deployment(), NOW).await?;
    }
    assert!(matches!(
        create_in(&mine, ACME, &new_deployment(), NOW).await,
        Err(RequestError::RequesterFull)
    ));
    assert!(create_in(&mine, GLOBEX, &new_deployment(), NOW).await.is_ok());
    assert!(create_in(&mine, ACME, &new_deployment(), NOW + REQUEST_LIFETIME_SECONDS).await.is_ok());
    let tenant_full = RefCell::new(Db::default());
    for number in 0..MAX_PENDING_PER_TENANT {
        let requester = format!("oidc:{number}");
        let new = NewDeploymentRequest {
            requester: &requester,
            ..new_deployment()
        };
        create_in(&tenant_full, ACME, &new, NOW).await?;
    }
    let late = NewDeploymentRequest {
        requester: "oidc:late",
        ..new_deployment()
    };
    assert!(matches!(create_in(&tenant_full, ACME, &late, NOW).await, Err(RequestError::TenantFull)));
    let day_full = RefCell::new(Db::default());
    for number in 0..MAX_REQUESTS_PER_DAY {
        let at = NOW - (MAX_REQUESTS_PER_DAY - number) * REQUEST_LIFETIME_SECONDS / MAX_PENDING_PER_REQUESTER / MAX_PENDING_PER_REQUESTER;
        let requester = format!("oidc:{number}");
        let new = NewDeploymentRequest {
            requester: &requester,
            ..new_deployment()
        };
        create_in(&day_full, ACME, &new, at).await?;
    }
    assert!(matches!(create_in(&day_full, ACME, &late, NOW).await, Err(RequestError::DayFull)));
    assert!(create_in(&day_full, ACME, &late, NOW + DAY_SECONDS).await.is_ok());
    Ok(())
}


#[tokio::test]
async fn a_failing_store_or_a_bad_status_is_a_store_error() -> TestResult {
    let failing = RefCell::new(Db {
        fail_on: Some(CREATE_DEPLOYMENT_SQL),
        ..Db::default()
    });
    assert!(matches!(
        create_in(&failing, ACME, &new_deployment(), NOW).await,
        Err(RequestError::Store(_))
    ));
    let empty = RefCell::new(Db {
        empty_create: true,
        ..Db::default()
    });
    assert!(matches!(
        create_in(&empty, ACME, &new_deployment(), NOW).await,
        Err(RequestError::Store(StoreError::BadRow { column: "out_status" }))
    ));
    let weird = RefCell::new(Db {
        status: Some("weird"),
        ..Db::default()
    });
    assert!(matches!(
        create_in(&weird, ACME, &new_deployment(), NOW).await,
        Err(RequestError::Store(StoreError::BadRow { column: "out_status" }))
    ));
    let duplicate = RefCell::new(Db {
        status: Some("duplicate"),
        ..Db::default()
    });
    assert!(matches!(
        create_in(&duplicate, ACME, &new_deployment(), NOW).await,
        Err(RequestError::Duplicate)
    ));
    let db = RefCell::new(Db::default());
    let id = create_in(&db, ACME, &new_deployment(), NOW).await?;
    for sql in [CONSUME_DEPLOYMENT_SQL, READ_DEPLOYMENT_SQL] {
        db.borrow_mut().fail_on = Some(sql);
        let consumed = consume_in(&db, ACME, &id, ALICE, &binding(), NOW).await;
        let read = read_in(&db, ACME, &id).await;
        assert_eq!(matches!(consumed, Err(RequestError::Store(_))), sql == CONSUME_DEPLOYMENT_SQL);
        assert_eq!(matches!(read, Err(RequestError::Store(_))), sql == READ_DEPLOYMENT_SQL);
    }
    Ok(())
}


#[tokio::test]
async fn a_failing_random_source_stores_nothing() -> TestResult {
    let db = RefCell::new(Db::default());
    let scope = tenant_scope(ACME)?;
    let mut exec = |bound: &TenantScope, statement: Statement| handle(&db, bound, statement);
    let refused = create_deployment_request(&mut exec, &scope, &new_deployment(), NOW, failing_fill).await;
    assert!(matches!(refused, Err(RequestError::Nonce(_))));
    assert!(db.borrow().statements.is_empty());
    Ok(())
}


#[tokio::test]
async fn a_stored_row_outside_its_grammar_is_a_bad_row_and_leaks_no_text() -> TestResult {
    let bad: [(usize, Cell, bool); BAD_ROWS] = [
        (IDX7, Cell::Text(MARKER.to_owned()), true),
        (IDX7, Cell::Text(DIGEST.to_uppercase()), true),
        (IDX7, Cell::Null, true),
        (IDX7, Cell::Unreadable, true),
        (IDX7, Cell::Int(1), true),
        (1, Cell::Text("command".to_owned()), true),
        (IDX3, Cell::Text(format!("{MARKER} x")), false),
        (IDX2, Cell::Text(format!("-{MARKER}")), false),
    ];
    for (column, cell, on_the_digest) in bad {
        let db = RefCell::new(Db::default());
        let created = create_in(&db, ACME, &new_deployment(), NOW).await?;
        db.borrow_mut().edit = Some((column, cell));
        let error = read_in(&db, ACME, &created).await.err().ok_or("served a bad row")?;
        assert!(!every_text(&error).contains(MARKER), "{}", every_text(&error));
        let named = matches!(error, RequestError::Store(StoreError::BadRow { column: "deployment_digest" }));
        assert_eq!(named, on_the_digest, "{column}");
        assert!(consume_in(&db, ACME, &created, ALICE, &binding(), NOW).await.is_err());
    }
    Ok(())
}


#[test]
fn a_row_without_the_digest_column_is_refused() -> TestResult {
    let row = vec![
        Cell::Text("a".repeat(REQUEST_ID_CHARS)),
        Cell::Text("deployment".to_owned()),
        Cell::Text(ALICE.to_owned()),
        Cell::Text(NAME.to_owned()),
        Cell::Text(DEPLOYMENT_TICKET.to_owned()),
        Cell::Int(NOW),
        Cell::Text("pending".to_owned()),
    ];
    assert!(matches!(
        decode_deployment(&row),
        Err(RequestError::Store(StoreError::BadRow { column: "deployment_digest" }))
    ));
    assert!(decode_deployment(&Vec::new()).is_err());
    let whole: Row = row.into_iter().chain([Cell::Text(DIGEST.to_owned())]).collect();
    assert_eq!(decode_deployment(&whole)?.digest, DIGEST);
    Ok(())
}


fn migration_sql() -> Result<&'static str, String> {
    MIGRATIONS
        .iter()
        .find(|migration| migration.version == MIGRATION_VERSION)
        .map(|migration| migration.sql)
        .ok_or_else(|| "no deployment migration".to_owned())
}


#[test]
fn the_migration_pins_the_column_the_checks_and_the_trigger() -> TestResult {
    check_embedded(&MIGRATIONS)?;
    assert_eq!(MIGRATION_NAMESPACE, "remote_shell");
    let sql = migration_sql()?;
    assert!(sql.contains("ADD COLUMN deployment_digest text;"));
    assert!(sql.contains("DROP CONSTRAINT remote_shell_requests_kind_check;"));
    assert!(sql.contains("ADD CONSTRAINT remote_shell_requests_kind_check CHECK (kind IN ('shell', 'desktop', 'command', 'deployment'));"));
    assert!(sql.contains("CASE WHEN kind = 'deployment' THEN"));
    assert!(sql.contains("deployment_digest IS NOT NULL AND deployment_digest ~ '^[0-9a-f]{64}$'"));
    assert!(sql.contains("deployment_digest IS NULL\n"));
    assert!(!sql.contains("DROP CONSTRAINT remote_shell_requests_command"));
    assert!(sql.contains("CREATE OR REPLACE FUNCTION remote_shell_requests_use_once()"));
    assert!(!sql.contains("CREATE TRIGGER"));
    assert!(sql
        .contains("CREATE INDEX remote_shell_requests_deployment ON remote_shell_requests ((tenant || ''), request_id) WHERE kind = 'deployment';"));
    for column in [
        "tenant",
        "request_id",
        "kind",
        "requester",
        "asset",
        "ticket",
        "created_at",
        "command_action",
        "command_digest",
        "command_summary",
        "deployment_digest",
    ] {
        assert!(sql.contains(&format!("NEW.{column} IS DISTINCT FROM OLD.{column}")), "{column}");
    }
    assert!(sql.contains("OLD.state <> 'pending'") && sql.contains("NEW.state <> 'used'"));
    assert_eq!(sql.matches("SET search_path = pg_catalog, public, pg_temp").count(), FUNCTIONS);
    assert!(!sql.contains("now()"));
    Ok(())
}


#[test]
fn each_create_function_counts_the_four_kinds_twice_under_the_one_lock() -> TestResult {
    let sql = migration_sql()?;
    for name in [
        "remote_shell_request_create",
        "remote_shell_command_request_create",
        "remote_shell_deployment_request_create",
    ] {
        let start = sql.find(&format!("FUNCTION {name}(")).ok_or("no function")?;
        let rest = sql.get(start..).ok_or("cut")?;
        let end = rest.find("\n$$;").ok_or("no end")?;
        let body = rest.get(..end).ok_or("cut")?;
        for kind in [RequestKind::Shell, RequestKind::Desktop, RequestKind::Command, RequestKind::Deployment] {
            let token = kind_token(kind);
            let live = format!("AND r.kind = '{token}' AND r.state = 'pending' AND r.created_at > p_now - p_lifetime");
            assert_eq!(body.matches(&live).count(), COUNTS_PER_FUNCTION, "{name} {token}");
            let mine = format!("r.tenant = p_tenant AND r.requester = p_requester AND r.kind = '{token}'");
            assert_eq!(body.matches(&mine).count(), 1, "{name} {token}");
        }
        let lock = body
            .find("pg_advisory_xact_lock(hashtextextended('remote_shell_request/' || p_tenant, 0::bigint))")
            .ok_or("no lock")?;
        let count = body.find("count(*)").ok_or("no count")?;
        let requester_cap = body.find(") live) >= p_per_requester THEN").ok_or("no requester cap")?;
        let tenant_cap = body.find(") live) >= p_per_tenant THEN").ok_or("no tenant cap")?;
        let day_cap = body
            .find("WHERE r.tenant = p_tenant AND r.created_at > p_now - p_day) >= p_per_day THEN")
            .ok_or("no day cap")?;
        let insert = body.find("INSERT INTO remote_shell_requests").ok_or("no insert")?;
        assert!([lock, count, requester_cap, tenant_cap, day_cap, insert].is_sorted(), "{name}");
    }
    assert_eq!(sql.matches("INSERT INTO remote_shell_requests").count(), CREATE_FUNCTIONS);
    assert!(sql.contains("VALUES (p_tenant, p_id, 'deployment', p_requester, p_asset, p_ticket, p_now, p_digest)"));
    Ok(())
}


#[test]
fn the_statements_carry_the_tenant_and_every_predicate() -> TestResult {
    assert_eq!(
        CONSUME_DEPLOYMENT_SQL,
        "UPDATE remote_shell_requests SET state = 'used' WHERE tenant = $1 AND request_id = $2 AND state = 'pending' \
        AND requester = $3 AND kind = 'deployment' AND asset = $4 AND deployment_digest = $5 \
        AND created_at > $6::bigint - $7::bigint AND created_at <= $6::bigint + $8::bigint \
        RETURNING request_id, kind, requester, asset, ticket, created_at, state, deployment_digest"
    );
    assert_eq!(
        READ_DEPLOYMENT_SQL,
        "SELECT request_id, kind, requester, asset, ticket, created_at, state, deployment_digest \
        FROM remote_shell_requests WHERE (tenant || '') = $1 AND request_id = $2 AND kind = 'deployment'"
    );
    assert_eq!(
        CREATE_DEPLOYMENT_SQL,
        "SELECT out_status FROM remote_shell_deployment_request_create($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)"
    );
    Ok(())
}
