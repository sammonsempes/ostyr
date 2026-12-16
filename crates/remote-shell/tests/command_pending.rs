mod common;


use common::types::TestResult;
use core_pg::scope::{tenant_of, tenant_scope, TenantScope};
use remote_shell::command_request::{command_page_of, command_pending_page, PENDING_COMMAND_SQL};
use remote_shell::error::{RequestError, StoreError};
use remote_shell::open::MAX_CLOCK_SKEW_SECONDS;
use remote_shell::request::{PENDING_FETCH_LIMIT, PENDING_LIST_LIMIT, REQUEST_LIFETIME_SECONDS};
use remote_shell::store_model::{Cell, Param, Statement};
use remote_shell::types::{Row, Seconds};
use std::cell::RefCell;
use std::future::{ready, Ready};


const NOW: Seconds = 1_800_000_000;


const DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";


const IDX_ACTION: usize = 7;


const IDX_DIGEST: usize = 8;


const IDX_SUMMARY: usize = 9;


const IDX_KIND: usize = 1;


const LAST_NUMBER: usize = 99;


const SERVED: usize = 2;


const REFUSED: usize = 7;


fn row(number: usize) -> Row {
    vec![
        Cell::Text(format!("{number:032x}")),
        Cell::Text("command".to_owned()),
        Cell::Text("alice".to_owned()),
        Cell::Text("agent-1".to_owned()),
        Cell::Text("CHG-1".to_owned()),
        Cell::Int(NOW),
        Cell::Text("pending".to_owned()),
        Cell::Text("update".to_owned()),
        Cell::Text(DIGEST.to_owned()),
        Cell::Text("update version=2".to_owned()),
    ]
}


fn with(number: usize, index: usize, cell: Cell) -> Row {
    row(number)
        .into_iter()
        .enumerate()
        .map(|(position, kept)| if position == index { cell.clone() } else { kept })
        .collect()
}


async fn page_of(
    rows: Vec<Row>,
    caller: &str,
    now: Seconds,
) -> Result<
    (
        Result<remote_shell::command_request_model::CommandPendingPage, RequestError>,
        Vec<(String, Statement)>,
    ),
    Box<dyn std::error::Error>,
> {
    let seen: RefCell<Vec<(String, Statement)>> = RefCell::new(Vec::new());
    let mut exec = |scope: &TenantScope, statement: Statement| -> Ready<Result<Vec<Row>, StoreError>> {
        seen.borrow_mut().push((tenant_of(scope).to_owned(), statement));
        ready(Ok(rows.clone()))
    };
    let result = command_pending_page(&mut exec, &tenant_scope("acme")?, caller, now).await;
    Ok((result, seen.into_inner()))
}


#[tokio::test]
async fn the_statement_is_fixed_to_command_scoped_to_the_tenant_and_bounded() -> TestResult {
    let (result, seen) = page_of(vec![row(1)], "bob", NOW).await?;
    let page = result?;
    assert_eq!((page.rows.len(), page.skipped, page.truncated), (1, 0, false));
    assert_eq!(seen.len(), 1);
    let (tenant, statement) = seen.first().ok_or("no statement")?;
    assert_eq!((tenant.as_str(), statement.sql), ("acme", PENDING_COMMAND_SQL));
    assert_eq!(
        statement.params,
        vec![
            Param::Int(NOW),
            Param::Int(REQUEST_LIFETIME_SECONDS),
            Param::Int(MAX_CLOCK_SKEW_SECONDS),
            Param::Text("bob".to_owned()),
            Param::Int(PENDING_FETCH_LIMIT)
        ]
    );
    for part in [
        "tenant = $1",
        "state = 'pending'",
        "kind = 'command'",
        "requester <> $5",
        "LIMIT $6",
        "ORDER BY created_at DESC, request_id DESC",
        "created_at > $2::bigint - $3::bigint",
        "created_at <= $2::bigint + $4::bigint",
        "command_summary",
    ] {
        assert!(PENDING_COMMAND_SQL.contains(part), "{part}");
    }
    Ok(())
}


#[tokio::test]
async fn a_refused_caller_or_clock_asks_the_store_nothing() -> TestResult {
    for (caller, now) in [("-bob", NOW), ("", NOW), ("bob", i64::MAX), ("bob", i64::MIN)] {
        let (result, seen) = page_of(vec![row(1)], caller, now).await?;
        assert!(matches!(result, Err(RequestError::Invalid { .. })), "{caller} {now}");
        assert!(seen.is_empty());
    }
    Ok(())
}


#[test]
fn the_page_holds_fifty_and_the_fifty_first_only_sets_truncated() -> TestResult {
    let rows: Vec<Row> = (1..=PENDING_LIST_LIMIT + 1).map(row).collect();
    let page = command_page_of(&rows);
    assert_eq!((page.rows.len(), page.skipped, page.truncated), (PENDING_LIST_LIMIT, 0, true));
    let mut hostile = rows.clone();
    hostile.push(with(LAST_NUMBER, IDX_SUMMARY, Cell::Text("\u{1b}".to_owned())));
    assert_eq!(command_page_of(&hostile).skipped, 0);
    assert_eq!(PENDING_FETCH_LIMIT, i64::try_from(PENDING_LIST_LIMIT)? + 1);
    Ok(())
}


#[test]
fn a_row_the_grammars_refuse_is_counted_and_never_served() -> TestResult {
    let rows = vec![
        row(1),
        with(LAST_NUMBER, IDX_SUMMARY, Cell::Text("a\u{7f}b".to_owned())),
        with(LAST_NUMBER, IDX_SUMMARY, Cell::Text("a\tb".to_owned())),
        with(LAST_NUMBER, IDX_SUMMARY, Cell::Null),
        with(LAST_NUMBER, IDX_DIGEST, Cell::Text("ABC".to_owned())),
        with(LAST_NUMBER, IDX_ACTION, Cell::Text("Update".to_owned())),
        with(LAST_NUMBER, IDX_ACTION, Cell::Unreadable),
        with(LAST_NUMBER, IDX_KIND, Cell::Text("shell".to_owned())),
        row(LAST_NUMBER),
    ];
    let page = command_page_of(&rows);
    assert_eq!((page.rows.len(), page.skipped, page.truncated), (SERVED, REFUSED, false));
    assert!(page.rows.iter().all(|found| found.summary == "update version=2"));
    Ok(())
}


#[tokio::test]
async fn a_store_failure_is_the_stores_error() -> TestResult {
    let mut exec = |_scope: &TenantScope, _statement: Statement| -> Ready<Result<Vec<Row>, StoreError>> {
        ready(Err(StoreError::BadRow { column: "injected" }))
    };
    let result = command_pending_page(&mut exec, &tenant_scope("acme")?, "bob", NOW).await;
    assert!(matches!(result, Err(RequestError::Store(StoreError::BadRow { column: "injected" }))));
    Ok(())
}
