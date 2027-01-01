mod common;


use agent_command::sign::os_random;
use common::types::TestResult;
use core_pg::migrate::check_embedded;
use core_pg::scope::{tenant_of, tenant_scope, TenantScope};
use remote_shell::error::{RequestError, StoreError};
use remote_shell::open::MAX_CLOCK_SKEW_SECONDS;
use remote_shell::policy::DEFAULT_APPROVAL_MAX_AGE_SECONDS;
use remote_shell::request::{
    check_now, consume_request, create_request, decode_request, invalid_of, kind_of, kind_token, new_request_id, pending_page, read_request,
    state_of, valid_request_id, CONSUME_SQL, CREATE_SQL, DAY_SECONDS, MAX_PENDING_PER_REQUESTER, MAX_PENDING_PER_TENANT, MAX_REQUESTS_PER_DAY,
    PENDING_FETCH_LIMIT, PENDING_LIST_LIMIT, PENDING_SQL, READ_SQL, REQUEST_ID_BYTES, REQUEST_ID_CHARS, REQUEST_LIFETIME_SECONDS,
};
use remote_shell::request_model::{NewRequest, RequestKind, RequestRow, RequestState};
use remote_shell::store::{MIGRATIONS, MIGRATION_NAMESPACE};
use remote_shell::store_model::{Cell, Param, Statement};
use remote_shell::types::{Row, Seconds};
use std::cell::RefCell;
use std::cmp::Ordering;
use std::future::{ready, Ready};


const NOW: Seconds = 1_800_000_000;


const ACME: &str = "acme";


const GLOBEX: &str = "globex";


const ALICE: &str = "auth0|alice";


const BOB: &str = "bob";


const HOST: &str = "host-1";


const TICKET: &str = "INC-1";


const MARKER: &str = "MARKERVALUE";


const HUGE: usize = 10_000;


const RACERS: usize = 50;


const SIXTH_MIGRATION: usize = 5;


const BAD_ROWS: usize = 11;


const FUNCTIONS: usize = 3;


const FILL_BYTE: u8 = 0xab;


const SECONDS_PER_DAY: i64 = 86_400;


const CREATED_ROWS: usize = 2;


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


fn count_pending(db: &Db, tenant: &str, requester: Option<&str>, since: i64) -> i64 {
    let found = db.rows.iter().filter(|stored| {
        stored.tenant == tenant
            && stored.row.state == RequestState::Pending
            && stored.row.created_at > since
            && requester.is_none_or(|name| stored.row.requester == name)
    });
    i64::try_from(found.count()).unwrap_or(i64::MAX)
}


fn create_rows(db: &mut Db, tenant: &str, params: &[Param]) -> Result<Vec<Row>, StoreError> {
    let request_id = text_param(params, 0)?;
    let kind = kind_of(&text_param(params, 1)?).ok_or_else(injected)?;
    let requester = text_param(params, IDX2)?;
    let asset = text_param(params, IDX3)?;
    let ticket = text_param(params, IDX4)?;
    let now = int_param(params, IDX5)?;
    let lifetime = int_param(params, IDX6)?;
    let per_requester = int_param(params, IDX7)?;
    let per_tenant = int_param(params, IDX8)?;
    let per_day = int_param(params, IDX9)?;
    let day = int_param(params, IDX10)?;
    let recent = i64::try_from(
        db.rows
            .iter()
            .filter(|stored| stored.tenant == tenant && stored.row.created_at > now - day)
            .count(),
    )
    .unwrap_or(0);
    let status = if db.empty_create {
        None
    } else if let Some(forced) = db.status {
        Some(forced)
    } else if count_pending(db, tenant, Some(&requester), now - lifetime) >= per_requester {
        Some("requester_full")
    } else if count_pending(db, tenant, None, now - lifetime) >= per_tenant {
        Some("tenant_full")
    } else if recent >= per_day {
        Some("day_full")
    } else if db
        .rows
        .iter()
        .any(|stored| stored.tenant == tenant && stored.row.request_id == request_id)
    {
        Some("duplicate")
    } else {
        db.rows.push(Stored {
            tenant: tenant.to_owned(),
            row: RequestRow {
                request_id,
                kind,
                requester,
                asset,
                ticket,
                created_at: now,
                state: RequestState::Pending,
            },
        });
        Some("created")
    };
    Ok(status.map_or(Vec::new(), |text| vec![vec![Cell::Text(text.to_owned())]]))
}


fn row_cells(row: &RequestRow, edit: Option<&(usize, Cell)>) -> Row {
    let mut cells = vec![
        Cell::Text(row.request_id.clone()),
        Cell::Text(kind_token(row.kind).to_owned()),
        Cell::Text(row.requester.clone()),
        Cell::Text(row.asset.clone()),
        Cell::Text(row.ticket.clone()),
        Cell::Int(row.created_at),
        Cell::Text(if row.state == RequestState::Pending { "pending" } else { "used" }.to_owned()),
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
    let kind = kind_of(&text_param(params, IDX2)?).ok_or_else(injected)?;
    let now = int_param(params, IDX3)?;
    let lifetime = int_param(params, IDX4)?;
    let skew = int_param(params, IDX5)?;
    let edit = db.edit.clone();
    let found = db.rows.iter_mut().find(|stored| {
        stored.tenant == tenant
            && stored.row.request_id == request_id
            && stored.row.state == RequestState::Pending
            && stored.row.requester == requester
            && stored.row.kind == kind
            && stored.row.created_at > now - lifetime
            && stored.row.created_at <= now + skew
    });
    Ok(found.map_or(Vec::new(), |stored| {
        stored.row.state = RequestState::Used;
        vec![row_cells(&stored.row, edit.as_ref())]
    }))
}


fn read_rows(db: &Db, tenant: &str, params: &[Param]) -> Result<Vec<Row>, StoreError> {
    let request_id = text_param(params, 0)?;
    Ok(db
        .rows
        .iter()
        .filter(|stored| stored.tenant == tenant && stored.row.request_id == request_id)
        .map(|stored| row_cells(&stored.row, db.edit.as_ref()))
        .collect())
}


fn pending_rows(db: &Db, tenant: &str, params: &[Param]) -> Result<Vec<Row>, StoreError> {
    let kind = kind_of(&text_param(params, 0)?).ok_or_else(injected)?;
    let now = int_param(params, 1)?;
    let lifetime = int_param(params, IDX2)?;
    let skew = int_param(params, IDX3)?;
    let caller = text_param(params, IDX4)?;
    let limit = usize::try_from(int_param(params, IDX5)?).map_err(|_refused| injected())?;
    let mut found: Vec<&RequestRow> = db
        .rows
        .iter()
        .filter(|stored| stored.tenant == tenant)
        .map(|stored| &stored.row)
        .filter(|row| {
            row.state == RequestState::Pending
                && row.kind == kind
                && row.created_at > now - lifetime
                && row.created_at <= now + skew
                && row.requester != caller
        })
        .collect();
    found.sort_by(|left, right| right.created_at.cmp(&left.created_at).then(right.request_id.cmp(&left.request_id)));
    Ok(found.into_iter().take(limit).map(|row| row_cells(row, db.edit.as_ref())).collect())
}


fn handle(db: &RefCell<Db>, scope: &TenantScope, statement: Statement) -> Ready<Result<Vec<Row>, StoreError>> {
    let mut state = db.borrow_mut();
    state.statements.push(statement.sql);
    let tenant = tenant_of(scope);
    let outcome = if state.fail_on == Some(statement.sql) {
        Err(injected())
    } else if statement.sql == CREATE_SQL {
        create_rows(&mut state, tenant, &statement.params)
    } else if statement.sql == CONSUME_SQL {
        consume_rows(&mut state, tenant, &statement.params)
    } else if statement.sql == READ_SQL {
        read_rows(&state, tenant, &statement.params)
    } else if statement.sql == PENDING_SQL {
        pending_rows(&state, tenant, &statement.params)
    } else {
        Err(injected())
    };
    ready(outcome)
}


fn new_request(kind: RequestKind) -> NewRequest<'static> {
    NewRequest {
        requester: ALICE,
        kind,
        asset: HOST,
        ticket: TICKET,
    }
}


async fn create_in(db: &RefCell<Db>, tenant: &str, new: &NewRequest<'_>, now: Seconds) -> Result<String, RequestError> {
    let scope = tenant_scope(tenant).map_err(StoreError::from)?;
    let mut exec = |bound: &TenantScope, statement: Statement| handle(db, bound, statement);
    let created = create_request(&mut exec, &scope, new, now, os_random).await?;
    assert_eq!(created.created_at, now);
    Ok(created.request_id)
}


async fn consume_in(db: &RefCell<Db>, tenant: &str, id: &str, requester: &str, kind: RequestKind, now: Seconds) -> Result<RequestRow, RequestError> {
    let scope = tenant_scope(tenant).map_err(StoreError::from)?;
    let mut exec = |bound: &TenantScope, statement: Statement| handle(db, bound, statement);
    consume_request(&mut exec, &scope, id, requester, kind, now).await
}


async fn read_in(db: &RefCell<Db>, tenant: &str, id: &str) -> Result<Option<RequestRow>, RequestError> {
    let scope = tenant_scope(tenant).map_err(StoreError::from)?;
    let mut exec = |bound: &TenantScope, statement: Statement| handle(db, bound, statement);
    read_request(&mut exec, &scope, id).await
}


fn failing_fill(_buffer: &mut [u8]) -> Result<(), getrandom::Error> {
    Err(getrandom::Error::UNSUPPORTED)
}


fn fixed_fill(buffer: &mut [u8]) -> Result<(), getrandom::Error> {
    buffer.fill(FILL_BYTE);
    Ok(())
}


fn every_text(error: &RequestError) -> String {
    let chain = std::iter::successors(Some(error as &dyn std::error::Error), |cause| cause.source());
    chain.map(|cause| format!("{cause} {cause:?}")).collect::<Vec<String>>().join(" ")
}


#[tokio::test]
async fn a_request_is_created_pending_with_a_random_id_and_the_injected_time() -> TestResult {
    let db = RefCell::new(Db::default());
    let first = create_in(&db, ACME, &new_request(RequestKind::Shell), NOW).await?;
    let second = create_in(&db, ACME, &new_request(RequestKind::Shell), NOW).await?;
    assert!(valid_request_id(&first));
    assert_ne!(first, second);
    let stored = read_in(&db, ACME, &first).await?.ok_or("no row")?;
    assert_eq!(stored.state, RequestState::Pending);
    assert_eq!(
        (stored.requester.as_str(), stored.asset.as_str(), stored.ticket.as_str()),
        (ALICE, HOST, TICKET)
    );
    assert_eq!((stored.created_at, stored.kind), (NOW, RequestKind::Shell));
    Ok(())
}


#[test]
fn the_id_is_32_lowercase_hex_of_the_filled_bytes_and_a_failing_source_is_named() -> TestResult {
    assert_eq!(new_request_id(fixed_fill)?, "ab".repeat(REQUEST_ID_BYTES));
    let error = new_request_id(failing_fill).err().ok_or("drew")?;
    assert!(matches!(error, RequestError::Nonce(_)));
    assert!(std::error::Error::source(&error).is_some());
    assert!(valid_request_id(&new_request_id(os_random)?));
    assert!(!valid_request_id(&"AB".repeat(REQUEST_ID_BYTES)));
    assert!(!valid_request_id(&"g".repeat(REQUEST_ID_CHARS)));
    assert!(!valid_request_id(&"a".repeat(REQUEST_ID_CHARS + 1)));
    Ok(())
}


#[tokio::test]
async fn a_failing_random_source_stores_nothing() -> TestResult {
    let db = RefCell::new(Db::default());
    let scope = tenant_scope(ACME)?;
    let mut exec = |bound: &TenantScope, statement: Statement| handle(&db, bound, statement);
    let refused = create_request(&mut exec, &scope, &new_request(RequestKind::Shell), NOW, failing_fill).await;
    assert!(matches!(refused, Err(RequestError::Nonce(_))));
    assert!(db.borrow().statements.is_empty());
    Ok(())
}


#[tokio::test]
async fn every_kind_round_trips_and_the_tokens_are_the_sql_ones() -> TestResult {
    let db = RefCell::new(Db::default());
    for kind in [RequestKind::Shell, RequestKind::Desktop] {
        let id = create_in(&db, ACME, &new_request(kind), NOW).await?;
        assert_eq!(read_in(&db, ACME, &id).await?.ok_or("no row")?.kind, kind);
        assert_eq!(kind_of(kind_token(kind)), Some(kind));
    }
    let before = db.borrow().statements.len();
    for kind in [RequestKind::Command, RequestKind::Deployment] {
        assert_eq!(kind_of(kind_token(kind)), Some(kind));
        assert!(matches!(
            create_in(&db, ACME, &new_request(kind), NOW).await,
            Err(RequestError::Invalid { field: "kind" })
        ));
        assert!(matches!(
            consume_in(&db, ACME, &"0".repeat(REQUEST_ID_CHARS), ALICE, kind, NOW).await,
            Err(RequestError::Invalid { field: "kind" })
        ));
        assert!(matches!(
            pending_in(&db, ACME, kind, ALICE, NOW).await,
            Err(RequestError::Invalid { field: "kind" })
        ));
    }
    assert_eq!(db.borrow().statements.len(), before);
    assert_eq!(db.borrow().rows.len(), CREATED_ROWS);
    assert_eq!(kind_of("other"), None);
    assert_eq!(state_of("pending"), Some(RequestState::Pending));
    assert_eq!(state_of("used"), Some(RequestState::Used));
    assert_eq!(state_of("expired"), None);
    let sql = MIGRATIONS.get(SIXTH_MIGRATION).ok_or("no sixth migration")?.sql;
    assert!(sql.contains("kind IN ('shell', 'desktop', 'command')"));
    assert!(sql.contains("state IN ('pending', 'used')"));
    Ok(())
}


#[tokio::test]
async fn hostile_fields_are_refused_before_any_statement() -> TestResult {
    let db = RefCell::new(Db::default());
    let long = "a".repeat(HUGE);
    let hostile = ["", "a\0b", "a\nb", "-x", ".x", "a b", long.as_str(), "é", "a'b"];
    for text in hostile {
        let asset = NewRequest {
            asset: text,
            ..new_request(RequestKind::Shell)
        };
        let ticket = NewRequest {
            ticket: text,
            ..new_request(RequestKind::Shell)
        };
        assert!(matches!(
            create_in(&db, ACME, &asset, NOW).await,
            Err(RequestError::Invalid { field: "asset" })
        ));
        assert!(matches!(
            create_in(&db, ACME, &ticket, NOW).await,
            Err(RequestError::Invalid { field: "ticket" })
        ));
    }
    for text in ["", "-alice", "a\0b", "a\nb", "a b", long.as_str()] {
        let requester = NewRequest {
            requester: text,
            ..new_request(RequestKind::Shell)
        };
        assert!(matches!(
            create_in(&db, ACME, &requester, NOW).await,
            Err(RequestError::Invalid { field: "requester" })
        ));
    }
    assert!(db.borrow().statements.is_empty());
    Ok(())
}


#[tokio::test]
async fn a_clock_that_overflows_the_store_arithmetic_is_refused() -> TestResult {
    let db = RefCell::new(Db::default());
    for now in [i64::MAX, i64::MIN, i64::MAX - MAX_CLOCK_SKEW_SECONDS + 1, i64::MIN + DAY_SECONDS - 1] {
        assert!(matches!(
            create_in(&db, ACME, &new_request(RequestKind::Shell), now).await,
            Err(RequestError::Invalid { field: "now" })
        ));
        assert!(matches!(
            consume_in(&db, ACME, &"a".repeat(REQUEST_ID_CHARS), ALICE, RequestKind::Shell, now).await,
            Err(RequestError::Invalid { field: "now" })
        ));
        assert!(check_now(now).is_err());
    }
    assert!(check_now(NOW).is_ok());
    assert!(db.borrow().statements.is_empty());
    Ok(())
}


#[tokio::test]
async fn a_request_is_consumed_once_by_its_requester_and_kind() -> TestResult {
    let db = RefCell::new(Db::default());
    let id = create_in(&db, ACME, &new_request(RequestKind::Shell), NOW).await?;
    let used = consume_in(&db, ACME, &id, ALICE, RequestKind::Shell, NOW + 1).await?;
    assert_eq!(
        (used.state, used.asset.as_str(), used.ticket.as_str()),
        (RequestState::Used, HOST, TICKET)
    );
    assert!(matches!(
        consume_in(&db, ACME, &id, ALICE, RequestKind::Shell, NOW + 1).await,
        Err(RequestError::NotAvailable)
    ));
    assert_eq!(read_in(&db, ACME, &id).await?.ok_or("gone")?.state, RequestState::Used);
    Ok(())
}


#[tokio::test]
async fn another_requester_another_kind_or_another_tenant_gets_the_same_refusal() -> TestResult {
    let db = RefCell::new(Db::default());
    let id = create_in(&db, ACME, &new_request(RequestKind::Shell), NOW).await?;
    let other_requester = consume_in(&db, ACME, &id, BOB, RequestKind::Shell, NOW).await.err().ok_or("took")?;
    let other_kind = consume_in(&db, ACME, &id, ALICE, RequestKind::Desktop, NOW).await.err().ok_or("took")?;
    let other_tenant = consume_in(&db, GLOBEX, &id, ALICE, RequestKind::Shell, NOW).await.err().ok_or("took")?;
    let unknown = consume_in(&db, ACME, &"0".repeat(REQUEST_ID_CHARS), ALICE, RequestKind::Shell, NOW)
        .await
        .err()
        .ok_or("took")?;
    let texts = [
        every_text(&other_requester),
        every_text(&other_kind),
        every_text(&other_tenant),
        every_text(&unknown),
    ];
    assert!(texts.iter().all(|text| Some(text) == texts.first()));
    assert!(matches!(other_requester, RequestError::NotAvailable));
    assert_eq!(read_in(&db, ACME, &id).await?.ok_or("gone")?.state, RequestState::Pending);
    assert!(consume_in(&db, ACME, &id, ALICE, RequestKind::Shell, NOW).await.is_ok());
    Ok(())
}


#[tokio::test]
async fn an_expired_or_future_request_is_not_available() -> TestResult {
    let db = RefCell::new(Db::default());
    let id = create_in(&db, ACME, &new_request(RequestKind::Shell), NOW).await?;
    let expired = NOW + REQUEST_LIFETIME_SECONDS;
    assert!(matches!(
        consume_in(&db, ACME, &id, ALICE, RequestKind::Shell, expired).await,
        Err(RequestError::NotAvailable)
    ));
    assert!(matches!(
        consume_in(&db, ACME, &id, ALICE, RequestKind::Shell, NOW - MAX_CLOCK_SKEW_SECONDS - 1).await,
        Err(RequestError::NotAvailable)
    ));
    assert!(consume_in(&db, ACME, &id, ALICE, RequestKind::Shell, expired - 1).await.is_ok());
    let early = create_in(&db, ACME, &new_request(RequestKind::Shell), NOW).await?;
    assert!(consume_in(&db, ACME, &early, ALICE, RequestKind::Shell, NOW - MAX_CLOCK_SKEW_SECONDS)
        .await
        .is_ok());
    Ok(())
}


#[tokio::test]
async fn racing_consumes_have_one_winner() -> TestResult {
    let db = RefCell::new(Db::default());
    let id = create_in(&db, ACME, &new_request(RequestKind::Shell), NOW).await?;
    let mut won = 0;
    for _racer in 0..RACERS {
        won += usize::from(consume_in(&db, ACME, &id, ALICE, RequestKind::Shell, NOW).await.is_ok());
    }
    assert_eq!(won, 1);
    Ok(())
}


#[tokio::test]
async fn the_requester_cap_counts_only_live_pending_rows() -> TestResult {
    let db = RefCell::new(Db::default());
    let cap = usize::try_from(MAX_PENDING_PER_REQUESTER)?;
    let mut ids = Vec::new();
    for _slot in 0..cap {
        ids.push(create_in(&db, ACME, &new_request(RequestKind::Shell), NOW).await?);
    }
    assert!(matches!(
        create_in(&db, ACME, &new_request(RequestKind::Shell), NOW).await,
        Err(RequestError::RequesterFull)
    ));
    let other = NewRequest {
        requester: BOB,
        ..new_request(RequestKind::Shell)
    };
    assert!(create_in(&db, ACME, &other, NOW).await.is_ok());
    assert!(create_in(&db, GLOBEX, &new_request(RequestKind::Shell), NOW).await.is_ok());
    let first = ids.first().ok_or("no id")?;
    consume_in(&db, ACME, first, ALICE, RequestKind::Shell, NOW).await?;
    assert!(create_in(&db, ACME, &new_request(RequestKind::Shell), NOW).await.is_ok());
    assert!(matches!(
        create_in(&db, ACME, &new_request(RequestKind::Shell), NOW).await,
        Err(RequestError::RequesterFull)
    ));
    let later = NOW + REQUEST_LIFETIME_SECONDS;
    assert!(create_in(&db, ACME, &new_request(RequestKind::Shell), later).await.is_ok());
    Ok(())
}


#[tokio::test]
async fn the_tenant_cap_refuses_without_evicting_another_requesters_row() -> TestResult {
    let db = RefCell::new(Db::default());
    let cap = usize::try_from(MAX_PENDING_PER_TENANT)?;
    let per = usize::try_from(MAX_PENDING_PER_REQUESTER)?;
    let mut ids = Vec::new();
    for slot in 0..cap {
        let name = format!("user-{}", slot / per);
        let new = NewRequest {
            requester: &name,
            ..new_request(RequestKind::Shell)
        };
        ids.push(create_in(&db, ACME, &new, NOW).await?);
    }
    assert!(matches!(
        create_in(&db, ACME, &new_request(RequestKind::Shell), NOW).await,
        Err(RequestError::TenantFull)
    ));
    assert!(create_in(&db, GLOBEX, &new_request(RequestKind::Shell), NOW).await.is_ok());
    let kept = db
        .borrow()
        .rows
        .iter()
        .filter(|stored| stored.tenant == ACME && stored.row.state == RequestState::Pending)
        .count();
    assert_eq!(kept, cap);
    Ok(())
}


#[tokio::test]
async fn the_daily_cap_counts_used_rows_too_and_refuses_by_name() -> TestResult {
    let db = RefCell::new(Db::default());
    let cap = usize::try_from(MAX_REQUESTS_PER_DAY)?;
    for slot in 0..cap {
        let name = format!("user-{slot}");
        let new = NewRequest {
            requester: &name,
            ..new_request(RequestKind::Shell)
        };
        let created = create_in(&db, ACME, &new, NOW).await?;
        consume_in(&db, ACME, &created, &name, RequestKind::Shell, NOW).await?;
    }
    assert!(matches!(
        create_in(&db, ACME, &new_request(RequestKind::Shell), NOW).await,
        Err(RequestError::DayFull)
    ));
    assert!(create_in(&db, GLOBEX, &new_request(RequestKind::Shell), NOW).await.is_ok());
    assert!(create_in(&db, ACME, &new_request(RequestKind::Shell), NOW + DAY_SECONDS).await.is_ok());
    Ok(())
}


#[tokio::test]
async fn read_returns_used_rows_and_nothing_for_another_tenant() -> TestResult {
    let db = RefCell::new(Db::default());
    let id = create_in(&db, ACME, &new_request(RequestKind::Desktop), NOW).await?;
    assert!(read_in(&db, GLOBEX, &id).await?.is_none());
    assert!(read_in(&db, ACME, &"0".repeat(REQUEST_ID_CHARS)).await?.is_none());
    consume_in(&db, ACME, &id, ALICE, RequestKind::Desktop, NOW).await?;
    assert_eq!(read_in(&db, ACME, &id).await?.ok_or("gone")?.state, RequestState::Used);
    assert!(matches!(
        read_in(&db, ACME, "not-an-id").await,
        Err(RequestError::Invalid { field: "request_id" })
    ));
    assert!(matches!(
        consume_in(&db, ACME, "NOT-AN-ID", ALICE, RequestKind::Shell, NOW).await,
        Err(RequestError::Invalid { field: "request_id" })
    ));
    assert!(matches!(
        consume_in(&db, ACME, &id, "-x", RequestKind::Shell, NOW).await,
        Err(RequestError::Invalid { field: "requester" })
    ));
    Ok(())
}


#[tokio::test]
async fn a_failing_store_is_a_store_error_and_a_bad_status_is_a_bad_row() -> TestResult {
    let db_failing = RefCell::new(Db {
        fail_on: Some(CREATE_SQL),
        ..Db::default()
    });
    assert!(matches!(
        create_in(&db_failing, ACME, &new_request(RequestKind::Shell), NOW).await,
        Err(RequestError::Store(_))
    ));
    let db_empty = RefCell::new(Db {
        empty_create: true,
        ..Db::default()
    });
    assert!(matches!(
        create_in(&db_empty, ACME, &new_request(RequestKind::Shell), NOW).await,
        Err(RequestError::Store(StoreError::BadRow { column: "out_status" }))
    ));
    let db_weird = RefCell::new(Db {
        status: Some("weird"),
        ..Db::default()
    });
    assert!(matches!(
        create_in(&db_weird, ACME, &new_request(RequestKind::Shell), NOW).await,
        Err(RequestError::Store(StoreError::BadRow { column: "out_status" }))
    ));
    let db_duplicate = RefCell::new(Db {
        status: Some("duplicate"),
        ..Db::default()
    });
    assert!(matches!(
        create_in(&db_duplicate, ACME, &new_request(RequestKind::Shell), NOW).await,
        Err(RequestError::Duplicate)
    ));
    Ok(())
}


#[tokio::test]
async fn a_duplicate_id_is_refused_by_the_register() -> TestResult {
    let db = RefCell::new(Db::default());
    let scope = tenant_scope(ACME)?;
    let mut exec = |bound: &TenantScope, statement: Statement| handle(&db, bound, statement);
    create_request(&mut exec, &scope, &new_request(RequestKind::Shell), NOW, fixed_fill).await?;
    let again = create_request(&mut exec, &scope, &new_request(RequestKind::Shell), NOW, fixed_fill).await;
    assert!(matches!(again, Err(RequestError::Duplicate)));
    Ok(())
}


#[tokio::test]
async fn a_stored_row_outside_its_grammar_is_refused_and_leaks_no_text() -> TestResult {
    let bad: [(usize, Cell); BAD_ROWS] = [
        (0, Cell::Text(MARKER.to_owned())),
        (1, Cell::Text(MARKER.to_owned())),
        (IDX2, Cell::Text(format!("-{MARKER}"))),
        (IDX3, Cell::Text(format!("{MARKER} x"))),
        (IDX4, Cell::Text(format!("\n{MARKER}"))),
        (IDX5, Cell::Text(MARKER.to_owned())),
        (IDX6, Cell::Text(MARKER.to_owned())),
        (IDX6, Cell::Text("expired".to_owned())),
        (IDX3, Cell::Null),
        (IDX2, Cell::Unreadable),
        (IDX5, Cell::Null),
    ];
    for (column, cell) in bad {
        let db = RefCell::new(Db::default());
        let created = create_in(&db, ACME, &new_request(RequestKind::Shell), NOW).await?;
        db.borrow_mut().edit = Some((column, cell));
        let read = read_in(&db, ACME, &created).await;
        let error = read.err().ok_or("served a bad row")?;
        assert!(!every_text(&error).contains(MARKER), "{}", every_text(&error));
        let consumed = consume_in(&db, ACME, &created, ALICE, RequestKind::Shell, NOW).await;
        assert!(consumed.is_err());
    }
    Ok(())
}


#[test]
fn a_short_stored_row_is_refused() -> TestResult {
    let short: Row = vec![Cell::Text("x".to_owned())];
    assert!(matches!(decode_request(&short), Err(RequestError::Store(StoreError::BadRow { .. }))));
    Ok(())
}


#[test]
fn every_error_is_a_fixed_text() -> TestResult {
    let errors = [
        RequestError::Invalid { field: "asset" },
        RequestError::RequesterFull,
        RequestError::TenantFull,
        RequestError::DayFull,
        RequestError::Duplicate,
        RequestError::NotAvailable,
        RequestError::Nonce(getrandom::Error::UNSUPPORTED),
        RequestError::Store(injected()),
    ];
    for error in errors {
        assert!(!every_text(&error).contains(MARKER));
        assert!(!format!("{error}").is_empty());
    }
    Ok(())
}


#[test]
fn the_lifetime_equals_the_default_approval_age_and_the_caps_are_ordered() -> TestResult {
    assert_eq!(u64::try_from(REQUEST_LIFETIME_SECONDS)?, DEFAULT_APPROVAL_MAX_AGE_SECONDS);
    assert_eq!(MAX_PENDING_PER_REQUESTER.cmp(&MAX_PENDING_PER_TENANT), Ordering::Less);
    assert_eq!(MAX_PENDING_PER_TENANT.cmp(&MAX_REQUESTS_PER_DAY), Ordering::Less);
    assert_eq!(DAY_SECONDS, SECONDS_PER_DAY);
    Ok(())
}


#[test]
fn the_migration_is_embedded_and_pins_the_guards() -> TestResult {
    check_embedded(&MIGRATIONS)?;
    assert_eq!(MIGRATION_NAMESPACE, "remote_shell");
    let migration = MIGRATIONS.get(SIXTH_MIGRATION).ok_or("no sixth migration")?;
    assert_eq!(migration.version, "rshell_0006");
    let sql = migration.sql;
    assert!(sql.contains("PRIMARY KEY (tenant, request_id)"));
    assert!(sql.contains("request_id ~ '^[0-9a-f]{32}$'"));
    assert!(sql.contains("(tenant, requester, created_at) WHERE state = 'pending'"));
    assert!(sql.contains("BEFORE UPDATE ON remote_shell_requests"));
    assert!(sql.contains("BEFORE DELETE ON remote_shell_requests"));
    assert!(sql.contains("BEFORE TRUNCATE ON remote_shell_requests"));
    assert_eq!(sql.matches("SET search_path = pg_catalog, public, pg_temp").count(), FUNCTIONS);
    assert!(sql.contains("hashtextextended('remote_shell_request/' || p_tenant, 0::bigint)"));
    let lock = sql.find("pg_advisory_xact_lock").ok_or("no lock")?;
    let first_count = sql.find("count(*)").ok_or("no count")?;
    let insert = sql.find("INSERT INTO remote_shell_requests").ok_or("no insert")?;
    assert!(lock < first_count && first_count < insert);
    assert!(!sql.contains("now()"));
    Ok(())
}


#[test]
fn the_statements_carry_the_tenant_and_every_predicate_and_nothing_else_edits_a_row() -> TestResult {
    for sql in [CONSUME_SQL, READ_SQL] {
        assert!(sql.contains("WHERE tenant = $1 AND request_id = $2"));
        assert!(!sql.to_lowercase().contains("now()"));
    }
    for predicate in [
        "state = 'pending'",
        "requester = $3",
        "kind = $4",
        "created_at > $5::bigint - $6::bigint",
        "created_at <= $5::bigint + $7::bigint",
    ] {
        assert!(CONSUME_SQL.contains(predicate), "{predicate}");
    }
    assert!(CONSUME_SQL.starts_with("UPDATE remote_shell_requests SET state = 'used'"));
    assert!(CREATE_SQL.starts_with("SELECT out_status FROM remote_shell_request_create($1,"));
    Ok(())
}


#[test]
fn only_a_grammar_refusal_is_lifted_to_the_top_level() -> TestResult {
    assert!(matches!(
        invalid_of(StoreError::Invalid { field: "asset" }),
        RequestError::Invalid { field: "asset" }
    ));
    assert!(matches!(
        invalid_of(injected()),
        RequestError::Store(StoreError::BadRow { column: "injected" })
    ));
    Ok(())
}


const CAROL: &str = "carol";


const LIVE_OLDER: usize = 2;


const LIVE_NEWER: usize = 3;


const OWN_ROW: usize = 4;


const DESKTOP_ROW: usize = 5;


const EXPIRED_ROW: usize = 6;


const FUTURE_ROW: usize = 7;


const FOREIGN_ROW: usize = 8;


fn pending_row(index: usize, requester: &str, kind: RequestKind, created_at: Seconds) -> Stored {
    Stored {
        tenant: ACME.to_owned(),
        row: RequestRow {
            request_id: format!("{index:032x}"),
            kind,
            requester: requester.to_owned(),
            asset: HOST.to_owned(),
            ticket: TICKET.to_owned(),
            created_at,
            state: RequestState::Pending,
        },
    }
}


async fn pending_in(
    db: &RefCell<Db>,
    tenant: &str,
    kind: RequestKind,
    caller: &str,
    now: Seconds,
) -> Result<remote_shell::request_model::PendingPage, RequestError> {
    let scope = tenant_scope(tenant).map_err(StoreError::from)?;
    let mut exec = |bound: &TenantScope, statement: Statement| handle(db, bound, statement);
    pending_page(&mut exec, &scope, kind, caller, now).await
}


#[tokio::test]
async fn the_pending_page_holds_the_tenants_live_rows_of_the_kind_that_the_caller_did_not_make() -> TestResult {
    let db = RefCell::new(Db::default());
    let mut used = pending_row(1, BOB, RequestKind::Shell, NOW);
    used.row.state = RequestState::Used;
    db.borrow_mut().rows.extend([
        pending_row(LIVE_OLDER, BOB, RequestKind::Shell, NOW - 1),
        pending_row(LIVE_NEWER, CAROL, RequestKind::Shell, NOW),
        pending_row(OWN_ROW, ALICE, RequestKind::Shell, NOW),
        pending_row(DESKTOP_ROW, BOB, RequestKind::Desktop, NOW),
        pending_row(EXPIRED_ROW, BOB, RequestKind::Shell, NOW - REQUEST_LIFETIME_SECONDS),
        pending_row(FUTURE_ROW, BOB, RequestKind::Shell, NOW + MAX_CLOCK_SKEW_SECONDS + 1),
        used,
    ]);
    db.borrow_mut().rows.push(Stored {
        tenant: GLOBEX.to_owned(),
        ..pending_row(FOREIGN_ROW, BOB, RequestKind::Shell, NOW)
    });
    let page = pending_in(&db, ACME, RequestKind::Shell, ALICE, NOW).await?;
    let ids: Vec<&str> = page.rows.iter().map(|row| row.request_id.as_str()).collect();
    assert_eq!(ids, [format!("{LIVE_NEWER:032x}"), format!("{LIVE_OLDER:032x}")]);
    assert_eq!((page.skipped, page.truncated), (0, false));
    let desktop = pending_in(&db, ACME, RequestKind::Desktop, ALICE, NOW).await?;
    assert_eq!(desktop.rows.len(), 1);
    assert!(PENDING_SQL.contains("tenant = $1") && PENDING_SQL.contains("state = 'pending'") && PENDING_SQL.contains("requester <> $6"));
    assert!(!PENDING_SQL.to_lowercase().contains("now()"));
    Ok(())
}


#[tokio::test]
async fn the_pending_page_is_cut_at_the_limit_with_a_flag_and_skips_a_hostile_row_alone() -> TestResult {
    let db = RefCell::new(Db::default());
    (0..=PENDING_LIST_LIMIT).for_each(|index| db.borrow_mut().rows.push(pending_row(index + 1, BOB, RequestKind::Shell, NOW - 1)));
    let cut = pending_in(&db, ACME, RequestKind::Shell, ALICE, NOW).await?;
    assert_eq!((cut.rows.len(), cut.truncated), (PENDING_LIST_LIMIT, true));
    db.borrow_mut().rows.pop();
    let exact = pending_in(&db, ACME, RequestKind::Shell, ALICE, NOW).await?;
    assert_eq!((exact.rows.len(), exact.truncated), (PENDING_LIST_LIMIT, false));
    assert_eq!(PENDING_FETCH_LIMIT, i64::try_from(PENDING_LIST_LIMIT)? + 1);
    db.borrow_mut().edit = Some((IDX2, Cell::Text(format!("bad {MARKER}"))));
    let hostile = pending_in(&db, ACME, RequestKind::Shell, ALICE, NOW).await?;
    assert_eq!((hostile.rows.len(), hostile.skipped), (0, PENDING_LIST_LIMIT));
    Ok(())
}


#[tokio::test]
async fn the_pending_page_refuses_a_bad_caller_or_clock_and_a_failing_store_without_a_statement() -> TestResult {
    let db = RefCell::new(Db::default());
    assert!(matches!(
        pending_in(&db, ACME, RequestKind::Shell, "-x", NOW).await,
        Err(RequestError::Invalid { field: "requester" })
    ));
    assert!(matches!(
        pending_in(&db, ACME, RequestKind::Shell, ALICE, i64::MAX).await,
        Err(RequestError::Invalid { field: "now" })
    ));
    assert!(db.borrow().statements.is_empty());
    db.borrow_mut().fail_on = Some(PENDING_SQL);
    assert!(matches!(
        pending_in(&db, ACME, RequestKind::Shell, ALICE, NOW).await,
        Err(RequestError::Store(_))
    ));
    Ok(())
}
