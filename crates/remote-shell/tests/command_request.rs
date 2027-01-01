mod common;


use agent_command::sign::os_random;
use common::types::TestResult;
use core_pg::migrate::check_embedded;
use core_pg::scope::{tenant_of, tenant_scope, TenantScope};
use remote_shell::command_request::{
    check_new_command, consume_command_request, create_command_request, decode_command, read_command_request, valid_action_token, valid_digest,
    valid_summary, CONSUME_COMMAND_SQL, CREATE_COMMAND_SQL, READ_COMMAND_SQL,
};
use remote_shell::command_request_model::{CommandBinding, CommandRow, NewCommandRequest};
use remote_shell::error::{RequestError, StoreError};
use remote_shell::open::MAX_CLOCK_SKEW_SECONDS;
use remote_shell::request::{
    consume_request, kind_of, kind_token, CONSUME_SQL, MAX_PENDING_PER_REQUESTER, MAX_PENDING_PER_TENANT, MAX_REQUESTS_PER_DAY, REQUEST_ID_CHARS,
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


const ALICE: &str = "auth0|alice";


const AGENT: &str = "agent-1";


const OTHER_AGENT: &str = "agent-2";


const TICKET: &str = "CHG-1";


const ACTION: &str = "update";


const OTHER_ACTION: &str = "change_policy";


const DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";


const OTHER_DIGEST: &str = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";


const SUMMARY: &str = "update version=2.4.1 sha256=0123456789ab size=1048576";


const MARKER: &str = "MARKERVALUE";


const EIGHTH_MIGRATION: usize = 7;


const FUNCTIONS: usize = 2;


const RACERS: usize = 50;


const HUGE: usize = 10_000;


const CASES: usize = 8;


const BAD_ROWS: usize = 11;


const ACTION_MAX: usize = 32;


const SUMMARY_MAX: usize = 255;


const IDX2: usize = 2;


const IDX3: usize = 3;


const IDX4: usize = 4;


const IDX5: usize = 5;


const IDX6: usize = 6;


const IDX7: usize = 7;


const IDX8: usize = 8;


const IDX9: usize = 9;


const IDX10: usize = 10;


const IDX11: usize = 11;


const IDX12: usize = 12;


pub struct Stored {
    pub tenant: String,
    pub row: RequestRow,
    pub binding: Option<(String, String, String)>,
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


fn pending_count(db: &Db, tenant: &str, requester: Option<&str>, since: i64) -> i64 {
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
    let requester = text_param(params, 1)?;
    let now = int_param(params, IDX7)?;
    let lifetime = int_param(params, IDX8)?;
    let per_requester = int_param(params, IDX9)?;
    let per_tenant = int_param(params, IDX10)?;
    let per_day = int_param(params, IDX11)?;
    let day = int_param(params, IDX12)?;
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
    } else if pending_count(db, tenant, Some(&requester), now - lifetime) >= per_requester {
        Some("requester_full")
    } else if pending_count(db, tenant, None, now - lifetime) >= per_tenant {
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
                kind: RequestKind::Command,
                requester,
                asset: text_param(params, IDX2)?,
                ticket: text_param(params, IDX3)?,
                created_at: now,
                state: RequestState::Pending,
            },
            binding: Some((text_param(params, IDX4)?, text_param(params, IDX5)?, text_param(params, IDX6)?)),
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
    ];
    if let Some(binding) = stored.binding.clone() {
        cells.extend([Cell::Text(binding.0), Cell::Text(binding.1), Cell::Text(binding.2)]);
    }
    if let Some((index, cell)) = edit {
        if let Some(slot) = cells.get_mut(*index) {
            *slot = cell.clone();
        }
    }
    cells
}


fn consume_command_rows(db: &mut Db, tenant: &str, params: &[Param]) -> Result<Vec<Row>, StoreError> {
    let request_id = text_param(params, 0)?;
    let requester = text_param(params, 1)?;
    let asset = text_param(params, IDX2)?;
    let action = text_param(params, IDX3)?;
    let digest = text_param(params, IDX4)?;
    let now = int_param(params, IDX5)?;
    let lifetime = int_param(params, IDX6)?;
    let skew = int_param(params, IDX7)?;
    let edit = db.edit.clone();
    let found = db.rows.iter_mut().find(|stored| {
        stored.tenant == tenant
            && stored.row.request_id == request_id
            && stored.row.state == RequestState::Pending
            && stored.row.requester == requester
            && stored.row.kind == RequestKind::Command
            && stored.row.asset == asset
            && stored.binding.as_ref().is_some_and(|bound| bound.0 == action && bound.1 == digest)
            && stored.row.created_at > now - lifetime
            && stored.row.created_at <= now + skew
    });
    Ok(found.map_or(Vec::new(), |stored| {
        stored.row.state = RequestState::Used;
        vec![row_cells(stored, edit.as_ref())]
    }))
}


fn consume_shell_rows(db: &mut Db, tenant: &str, params: &[Param]) -> Result<Vec<Row>, StoreError> {
    let request_id = text_param(params, 0)?;
    let requester = text_param(params, 1)?;
    let kind = kind_of(&text_param(params, IDX2)?).ok_or_else(injected)?;
    let found = db.rows.iter_mut().find(|stored| {
        stored.tenant == tenant
            && stored.row.request_id == request_id
            && stored.row.state == RequestState::Pending
            && stored.row.requester == requester
            && stored.row.kind == kind
    });
    Ok(found.map_or(Vec::new(), |stored| {
        stored.row.state = RequestState::Used;
        vec![row_cells(stored, None)]
    }))
}


fn read_rows(db: &Db, tenant: &str, params: &[Param]) -> Result<Vec<Row>, StoreError> {
    let request_id = text_param(params, 0)?;
    Ok(db
        .rows
        .iter()
        .filter(|stored| stored.tenant == tenant && stored.row.request_id == request_id && stored.row.kind == RequestKind::Command)
        .map(|stored| row_cells(stored, db.edit.as_ref()))
        .collect())
}


fn handle(db: &RefCell<Db>, scope: &TenantScope, statement: Statement) -> Ready<Result<Vec<Row>, StoreError>> {
    let mut state = db.borrow_mut();
    state.statements.push(statement.sql);
    let tenant = tenant_of(scope);
    let outcome = if state.fail_on == Some(statement.sql) {
        Err(injected())
    } else if statement.sql == CREATE_COMMAND_SQL {
        create_rows(&mut state, tenant, &statement.params)
    } else if statement.sql == CONSUME_COMMAND_SQL {
        consume_command_rows(&mut state, tenant, &statement.params)
    } else if statement.sql == CONSUME_SQL {
        consume_shell_rows(&mut state, tenant, &statement.params)
    } else if statement.sql == READ_COMMAND_SQL {
        read_rows(&state, tenant, &statement.params)
    } else {
        Err(injected())
    };
    ready(outcome)
}


fn new_command() -> NewCommandRequest<'static> {
    NewCommandRequest {
        requester: ALICE,
        asset: AGENT,
        ticket: TICKET,
        action: ACTION,
        digest: DIGEST,
        summary: SUMMARY,
    }
}


fn binding() -> CommandBinding<'static> {
    CommandBinding {
        asset: AGENT,
        action: ACTION,
        digest: DIGEST,
    }
}


async fn create_in(db: &RefCell<Db>, tenant: &str, new: &NewCommandRequest<'_>, now: Seconds) -> Result<String, RequestError> {
    let scope = tenant_scope(tenant).map_err(StoreError::from)?;
    let mut exec = |bound: &TenantScope, statement: Statement| handle(db, bound, statement);
    create_command_request(&mut exec, &scope, new, now, os_random).await
}


async fn consume_in(
    db: &RefCell<Db>,
    tenant: &str,
    id: &str,
    requester: &str,
    bound: &CommandBinding<'_>,
    now: Seconds,
) -> Result<CommandRow, RequestError> {
    let scope = tenant_scope(tenant).map_err(StoreError::from)?;
    let mut exec = |scoped: &TenantScope, statement: Statement| handle(db, scoped, statement);
    consume_command_request(&mut exec, &scope, id, requester, bound, now).await
}


async fn read_in(db: &RefCell<Db>, tenant: &str, id: &str) -> Result<Option<CommandRow>, RequestError> {
    let scope = tenant_scope(tenant).map_err(StoreError::from)?;
    let mut exec = |scoped: &TenantScope, statement: Statement| handle(db, scoped, statement);
    read_command_request(&mut exec, &scope, id).await
}


fn every_text(error: &RequestError) -> String {
    let chain = std::iter::successors(Some(error as &dyn std::error::Error), |cause| cause.source());
    chain.map(|cause| format!("{cause} {cause:?}")).collect::<Vec<String>>().join(" ")
}


#[tokio::test]
async fn a_command_request_is_created_pending_with_its_binding_and_read_back() -> TestResult {
    let db = RefCell::new(Db::default());
    let id = create_in(&db, ACME, &new_command(), NOW).await?;
    let found = read_in(&db, ACME, &id).await?.ok_or("no row")?;
    assert_eq!(found.request.kind, RequestKind::Command);
    assert_eq!(found.request.state, RequestState::Pending);
    assert_eq!(
        (
            found.request.requester.as_str(),
            found.request.asset.as_str(),
            found.request.ticket.as_str()
        ),
        (ALICE, AGENT, TICKET)
    );
    assert_eq!(
        (found.action.as_str(), found.digest.as_str(), found.summary.as_str()),
        (ACTION, DIGEST, SUMMARY)
    );
    assert_eq!(found.request.created_at, NOW);
    Ok(())
}


#[tokio::test]
async fn the_approved_request_is_consumed_once_and_only_by_an_exact_binding() -> TestResult {
    let db = RefCell::new(Db::default());
    let id = create_in(&db, ACME, &new_command(), NOW).await?;
    let used = consume_in(&db, ACME, &id, ALICE, &binding(), NOW + 1).await?;
    assert_eq!(used.request.state, RequestState::Used);
    assert_eq!((used.action.as_str(), used.digest.as_str()), (ACTION, DIGEST));
    assert!(matches!(
        consume_in(&db, ACME, &id, ALICE, &binding(), NOW + 1).await,
        Err(RequestError::NotAvailable)
    ));
    Ok(())
}


#[tokio::test]
async fn every_mismatch_is_one_not_available_and_leaves_the_request_pending() -> TestResult {
    let db = RefCell::new(Db::default());
    let id = create_in(&db, ACME, &new_command(), NOW).await?;
    let other_asset = CommandBinding {
        asset: OTHER_AGENT,
        ..binding()
    };
    let other_action = CommandBinding {
        action: OTHER_ACTION,
        ..binding()
    };
    let other_digest = CommandBinding {
        digest: OTHER_DIGEST,
        ..binding()
    };
    let cases: [(&str, &str, &str, CommandBinding<'_>, Seconds); CASES] = [
        ("another requester", ACME, "mallory", binding(), NOW),
        ("another agent", ACME, ALICE, other_asset, NOW),
        ("another action", ACME, ALICE, other_action, NOW),
        ("another version or policy text", ACME, ALICE, other_digest, NOW),
        ("another tenant", GLOBEX, ALICE, binding(), NOW),
        ("expired", ACME, ALICE, binding(), NOW + REQUEST_LIFETIME_SECONDS),
        ("from the future", ACME, ALICE, binding(), NOW - MAX_CLOCK_SKEW_SECONDS - 1),
        ("unknown id", ACME, ALICE, binding(), NOW),
    ];
    for (name, tenant, requester, bound, now) in cases {
        let target = if name == "unknown id" {
            "0".repeat(REQUEST_ID_CHARS)
        } else {
            id.clone()
        };
        let refused = consume_in(&db, tenant, &target, requester, &bound, now).await;
        assert!(matches!(refused, Err(RequestError::NotAvailable)), "{name}");
    }
    assert_eq!(read_in(&db, ACME, &id).await?.ok_or("gone")?.request.state, RequestState::Pending);
    Ok(())
}


#[tokio::test]
async fn one_of_many_consumes_wins() -> TestResult {
    let db = RefCell::new(Db::default());
    let id = create_in(&db, ACME, &new_command(), NOW).await?;
    let mut winners = 0;
    for _racer in 0..RACERS {
        winners += usize::from(consume_in(&db, ACME, &id, ALICE, &binding(), NOW).await.is_ok());
    }
    assert_eq!(winners, 1);
    Ok(())
}


#[tokio::test]
async fn a_command_request_is_not_consumed_as_a_shell_or_a_desktop_request() -> TestResult {
    let db = RefCell::new(Db::default());
    let id = create_in(&db, ACME, &new_command(), NOW).await?;
    let scope = tenant_scope(ACME)?;
    let mut exec = |bound: &TenantScope, statement: Statement| handle(&db, bound, statement);
    for kind in [RequestKind::Shell, RequestKind::Desktop] {
        let refused = consume_request(&mut exec, &scope, &id, ALICE, kind, NOW).await;
        assert!(matches!(refused, Err(RequestError::NotAvailable)));
    }
    assert_eq!(read_in(&db, ACME, &id).await?.ok_or("gone")?.request.state, RequestState::Pending);
    Ok(())
}


#[tokio::test]
async fn read_is_scoped_by_tenant_and_returns_used_rows() -> TestResult {
    let db = RefCell::new(Db::default());
    let id = create_in(&db, ACME, &new_command(), NOW).await?;
    assert!(read_in(&db, GLOBEX, &id).await?.is_none());
    assert!(read_in(&db, ACME, &"0".repeat(REQUEST_ID_CHARS)).await?.is_none());
    consume_in(&db, ACME, &id, ALICE, &binding(), NOW).await?;
    assert_eq!(read_in(&db, ACME, &id).await?.ok_or("gone")?.request.state, RequestState::Used);
    assert!(matches!(
        read_in(&db, ACME, "NOT-AN-ID").await,
        Err(RequestError::Invalid { field: "request_id" })
    ));
    Ok(())
}


#[tokio::test]
async fn hostile_fields_are_refused_before_any_statement() -> TestResult {
    let db = RefCell::new(Db::default());
    let long = "a".repeat(HUGE);
    let hostile = ["", "a\0b", "a\nb", "-x", "a b", long.as_str(), "é", "a'b", "UPDATE", "1update", "up-date"];
    for text in hostile {
        let action = NewCommandRequest {
            action: text,
            ..new_command()
        };
        assert!(matches!(
            create_in(&db, ACME, &action, NOW).await,
            Err(RequestError::Invalid { field: "action" })
        ));
        let bound = CommandBinding { action: text, ..binding() };
        assert!(matches!(
            consume_in(&db, ACME, &"a".repeat(REQUEST_ID_CHARS), ALICE, &bound, NOW).await,
            Err(RequestError::Invalid { field: "action" })
        ));
    }
    let digests = [
        "",
        "abc",
        &DIGEST.to_uppercase(),
        &DIGEST[1..],
        &format!("{DIGEST}0"),
        &format!("g{}", &DIGEST[1..]),
    ];
    for text in digests {
        let digest = NewCommandRequest {
            digest: text,
            ..new_command()
        };
        assert!(matches!(
            create_in(&db, ACME, &digest, NOW).await,
            Err(RequestError::Invalid { field: "digest" })
        ));
        let bound = CommandBinding { digest: text, ..binding() };
        assert!(matches!(
            consume_in(&db, ACME, &"a".repeat(REQUEST_ID_CHARS), ALICE, &bound, NOW).await,
            Err(RequestError::Invalid { field: "digest" })
        ));
    }
    for text in ["", "a\nb", "a\tb", "é", "a\u{7f}b", long.as_str()] {
        let summary = NewCommandRequest {
            summary: text,
            ..new_command()
        };
        assert!(matches!(
            create_in(&db, ACME, &summary, NOW).await,
            Err(RequestError::Invalid { field: "summary" })
        ));
    }
    for text in ["", "-x", ".x", "a b", long.as_str()] {
        let asset = NewCommandRequest {
            asset: text,
            ..new_command()
        };
        assert!(matches!(
            create_in(&db, ACME, &asset, NOW).await,
            Err(RequestError::Invalid { field: "asset" })
        ));
        let bound = CommandBinding { asset: text, ..binding() };
        assert!(matches!(
            consume_in(&db, ACME, &"a".repeat(REQUEST_ID_CHARS), ALICE, &bound, NOW).await,
            Err(RequestError::Invalid { field: "asset" })
        ));
        let ticket = NewCommandRequest {
            ticket: text,
            ..new_command()
        };
        assert!(matches!(
            create_in(&db, ACME, &ticket, NOW).await,
            Err(RequestError::Invalid { field: "ticket" })
        ));
    }
    for text in ["", "-alice", "a b"] {
        let requester = NewCommandRequest {
            requester: text,
            ..new_command()
        };
        assert!(matches!(
            create_in(&db, ACME, &requester, NOW).await,
            Err(RequestError::Invalid { field: "requester" })
        ));
        assert!(matches!(
            consume_in(&db, ACME, &"a".repeat(REQUEST_ID_CHARS), text, &binding(), NOW).await,
            Err(RequestError::Invalid { field: "requester" })
        ));
    }
    assert!(matches!(
        consume_in(&db, ACME, "NOT-AN-ID", ALICE, &binding(), NOW).await,
        Err(RequestError::Invalid { field: "request_id" })
    ));
    for now in [i64::MAX, i64::MIN] {
        assert!(matches!(
            create_in(&db, ACME, &new_command(), now).await,
            Err(RequestError::Invalid { field: "now" })
        ));
        assert!(matches!(
            consume_in(&db, ACME, &"a".repeat(REQUEST_ID_CHARS), ALICE, &binding(), now).await,
            Err(RequestError::Invalid { field: "now" })
        ));
    }
    assert!(db.borrow().statements.is_empty());
    Ok(())
}


#[test]
fn the_grammars_admit_exactly_the_closed_forms() -> TestResult {
    assert!(
        valid_action_token("update")
            && valid_action_token("update2")
            && valid_action_token("change_policy")
            && valid_action_token(&"a".repeat(ACTION_MAX))
    );
    assert!(!valid_action_token(&"a".repeat(ACTION_MAX + 1)) && !valid_action_token("") && !valid_action_token("_a"));
    assert!(valid_digest(DIGEST) && !valid_digest(&DIGEST.to_uppercase()));
    assert!(valid_summary(SUMMARY) && valid_summary(&"a".repeat(SUMMARY_MAX)) && !valid_summary(&"a".repeat(SUMMARY_MAX + 1)));
    assert!(check_new_command(&new_command()).is_ok());
    Ok(())
}


#[tokio::test]
async fn the_caps_are_the_register_caps_and_refuse_by_name() -> TestResult {
    let db = RefCell::new(Db::default());
    for _slot in 0..MAX_PENDING_PER_REQUESTER {
        create_in(&db, ACME, &new_command(), NOW).await?;
    }
    assert!(matches!(
        create_in(&db, ACME, &new_command(), NOW).await,
        Err(RequestError::RequesterFull)
    ));
    assert!(create_in(&db, GLOBEX, &new_command(), NOW).await.is_ok());
    assert!(create_in(&db, ACME, &new_command(), NOW + REQUEST_LIFETIME_SECONDS).await.is_ok());
    assert_eq!(MAX_PENDING_PER_REQUESTER.cmp(&MAX_PENDING_PER_TENANT), std::cmp::Ordering::Less);
    assert_eq!(MAX_PENDING_PER_TENANT.cmp(&MAX_REQUESTS_PER_DAY), std::cmp::Ordering::Less);
    for (status, name) in [("tenant_full", "tenant"), ("day_full", "day"), ("duplicate", "duplicate")] {
        let forced = RefCell::new(Db {
            status: Some(status),
            ..Db::default()
        });
        let refused = create_in(&forced, ACME, &new_command(), NOW).await;
        assert!(
            matches!(refused, Err(RequestError::TenantFull | RequestError::DayFull | RequestError::Duplicate)),
            "{name}"
        );
    }
    Ok(())
}


#[tokio::test]
async fn a_failing_store_or_a_bad_status_is_a_store_error() -> TestResult {
    let failing = RefCell::new(Db {
        fail_on: Some(CREATE_COMMAND_SQL),
        ..Db::default()
    });
    assert!(matches!(
        create_in(&failing, ACME, &new_command(), NOW).await,
        Err(RequestError::Store(_))
    ));
    let empty = RefCell::new(Db {
        empty_create: true,
        ..Db::default()
    });
    assert!(matches!(
        create_in(&empty, ACME, &new_command(), NOW).await,
        Err(RequestError::Store(StoreError::BadRow { column: "out_status" }))
    ));
    let weird = RefCell::new(Db {
        status: Some("weird"),
        ..Db::default()
    });
    assert!(matches!(
        create_in(&weird, ACME, &new_command(), NOW).await,
        Err(RequestError::Store(StoreError::BadRow { column: "out_status" }))
    ));
    let db = RefCell::new(Db::default());
    let id = create_in(&db, ACME, &new_command(), NOW).await?;
    db.borrow_mut().fail_on = Some(CONSUME_COMMAND_SQL);
    assert!(matches!(
        consume_in(&db, ACME, &id, ALICE, &binding(), NOW).await,
        Err(RequestError::Store(_))
    ));
    Ok(())
}


#[tokio::test]
async fn a_stored_row_outside_its_grammar_is_refused_and_leaks_no_text() -> TestResult {
    let bad: [(usize, Cell); BAD_ROWS] = [
        (1, Cell::Text("shell".to_owned())),
        (IDX7, Cell::Text(MARKER.to_owned())),
        (IDX7, Cell::Text(format!("{MARKER}-"))),
        (IDX8, Cell::Text(MARKER.to_owned())),
        (IDX9, Cell::Text(format!("{MARKER}\n"))),
        (IDX9, Cell::Text(String::new())),
        (IDX7, Cell::Null),
        (IDX8, Cell::Unreadable),
        (IDX9, Cell::Int(1)),
        (IDX3, Cell::Text(format!("{MARKER} x"))),
        (IDX2, Cell::Text(format!("-{MARKER}"))),
    ];
    for (column, cell) in bad {
        let db = RefCell::new(Db::default());
        let created = create_in(&db, ACME, &new_command(), NOW).await?;
        db.borrow_mut().edit = Some((column, cell));
        let error = read_in(&db, ACME, &created).await.err().ok_or("served a bad row")?;
        assert!(!every_text(&error).contains(MARKER), "{}", every_text(&error));
        let consumed = consume_in(&db, ACME, &created, ALICE, &binding(), NOW).await;
        assert!(consumed.is_err());
    }
    Ok(())
}


#[test]
fn a_short_stored_row_is_refused() -> TestResult {
    let short: Row = vec![Cell::Text("x".to_owned())];
    assert!(matches!(decode_command(&short), Err(RequestError::Store(StoreError::BadRow { .. }))));
    let seven: Row = vec![Cell::Text("x".to_owned()); IDX7];
    assert!(decode_command(&seven).is_err());
    Ok(())
}


#[test]
fn the_migration_pins_the_columns_the_check_the_trigger_and_the_lock_order() -> TestResult {
    check_embedded(&MIGRATIONS)?;
    assert_eq!(MIGRATION_NAMESPACE, "remote_shell");
    let migration = MIGRATIONS.get(EIGHTH_MIGRATION).ok_or("no eighth migration")?;
    assert_eq!(migration.version, "rshell_0008");
    let sql = migration.sql;
    for column in ["command_action", "command_digest", "command_summary"] {
        assert!(sql.contains(&format!("ADD COLUMN {column} text")), "{column}");
        assert!(sql.contains(&format!("NEW.{column} IS DISTINCT FROM OLD.{column}")), "{column}");
        assert!(sql.contains(&format!("{column} IS NOT NULL")), "{column}");
        assert!(sql.contains(&format!("{column} IS NULL")), "{column}");
    }
    assert!(sql.contains("CASE WHEN kind = 'command' THEN"));
    assert!(sql.contains("command_action ~ '^[a-z][a-z0-9_]{0,31}$'"));
    assert!(sql.contains("command_digest ~ '^[0-9a-f]{64}$'"));
    assert!(sql.contains("command_summary ~ '^[ -~]{1,255}$'"));
    assert!(sql.contains("CREATE OR REPLACE FUNCTION remote_shell_requests_use_once()"));
    assert!(!sql.contains("CREATE TRIGGER"));
    assert_eq!(sql.matches("SET search_path = pg_catalog, public, pg_temp").count(), FUNCTIONS);
    assert!(sql.contains("hashtextextended('remote_shell_request/' || p_tenant, 0::bigint)"));
    let lock = sql.find("pg_advisory_xact_lock").ok_or("no lock")?;
    let first_count = sql.find("count(*)").ok_or("no count")?;
    let insert = sql.find("INSERT INTO remote_shell_requests").ok_or("no insert")?;
    assert!(lock < first_count && first_count < insert);
    assert!(sql.contains("VALUES (p_tenant, p_id, 'command',"));
    assert!(!sql.contains("now()"));
    Ok(())
}


#[test]
fn the_statements_carry_the_tenant_and_every_predicate() -> TestResult {
    for sql in [CONSUME_COMMAND_SQL, READ_COMMAND_SQL] {
        assert!(sql.contains("WHERE tenant = $1 AND request_id = $2"));
        assert!(!sql.to_lowercase().contains("now()"));
    }
    for predicate in [
        "state = 'pending'",
        "requester = $3",
        "kind = 'command'",
        "asset = $4",
        "command_action = $5",
        "command_digest = $6",
        "created_at > $7::bigint - $8::bigint",
        "created_at <= $7::bigint + $9::bigint",
    ] {
        assert!(CONSUME_COMMAND_SQL.contains(predicate), "{predicate}");
    }
    assert!(CONSUME_COMMAND_SQL.starts_with("UPDATE remote_shell_requests SET state = 'used'"));
    assert!(READ_COMMAND_SQL.contains("kind = 'command'"));
    assert!(CREATE_COMMAND_SQL.starts_with("SELECT out_status FROM remote_shell_command_request_create($1,"));
    Ok(())
}


#[test]
fn every_error_is_a_fixed_text() -> TestResult {
    for error in [
        RequestError::Invalid { field: "digest" },
        RequestError::NotAvailable,
        RequestError::Store(injected()),
    ] {
        assert!(!every_text(&error).contains(MARKER));
    }
    Ok(())
}
