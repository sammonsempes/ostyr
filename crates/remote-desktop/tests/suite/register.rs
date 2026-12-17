use crate::common::types::{Boxed, Outcome};
use crate::register_fake::{execute, fake, row_of, Fake};
use core_pg::scope::{tenant_scope, TenantScope};
use futures_util::future::{join, join_all};
use remote_desktop::register::{
    check_open_row, consent_of, consent_word, cursor_text, get_session, list_own_page, list_page, live_until_of, mark_closed, mark_issued,
    mark_refused, open_session, own_statement, parse_cursor, raw_cursor, reason_of, reason_word, rule_of, rule_word, state_of, status_outcome,
    view_state, view_word, COL_AGENT, COL_ASSET, COL_CLOSED_AT, COL_CONSENT, COL_ISSUED_AT, COL_LIVE_UNTIL, COL_MAX_SECONDS, COL_OPENED_AT,
    COL_REFUSAL, COL_RULE, COL_STATE, CONSENT_SECONDS, LIST_OWN_AFTER_SQL, LIST_OWN_SQL, LIVE_SKEW_SECONDS, MAX_CURSOR_BYTES,
    MAX_LIVE_DESKTOPS_PER_ACCOUNT, MAX_LIVE_DESKTOPS_PER_AGENT, MAX_LIVE_DESKTOPS_PER_TENANT, MAX_PAGE, MAX_REQUEST_WINDOW_SECONDS,
    MAX_SESSION_SECONDS, MIGRATIONS, MIGRATION_NAMESPACE,
};
use remote_desktop::register_model::{
    ConsentRule, ConsentWord, Cursor, ListFilter, OpenRow, RefusalReason, RegisterError, SessionRecord, StoredState, ViewState,
};
use remote_shell::error::StoreError;
use remote_shell::store_model::{Cell, Statement};
use remote_shell::types::Row;
use std::error::Error;
use std::future::{ready, Ready};
use std::pin::pin;
use std::sync::atomic::Ordering;
use std::sync::Arc;


const DOCUMENTED_ACCOUNT_CAP: i64 = 2;


const DOCUMENTED_TENANT_CAP: i64 = 16;


const DOCUMENTED_WINDOW: i64 = 600;


const DOCUMENTED_SCREEN_SECONDS: u32 = 28_800;


const SECOND: u32 = 2;


const MIGRATION_COUNT: usize = 2;


const THIRD: u32 = 3;


const FOURTH: u32 = 4;


const LETTERED: u32 = 10;


const TWO_SECONDS: i64 = 2;


const THREE_SECONDS: i64 = 3;


const TENANT_CAP_COUNT: u32 = 16;


const TENANT_CAP_USIZE: usize = 16;


const ACCOUNT_CAP_COUNT: usize = 2;


const ACCOUNT_REFUSED_COUNT: usize = 6;


const TENANT_REFUSED_COUNT: usize = 4;


const OPENED: i64 = 1_800_000_000;


const ORDER_LIFETIME: i64 = 60;


const MAX: u32 = 3_600;


const PARALLEL_ACCOUNT: u32 = 8;


const PARALLEL_TENANT: u32 = 20;


const PAGE_ROWS: u32 = 5;


const PAGE_LIMIT: u32 = 2;


const SEPARATE_FIELDS: usize = 13;


const COL_WORDS: [usize; 5] = [COL_STATE, COL_RULE, COL_CONSENT, COL_REFUSAL, COL_MAX_SECONDS];


const CASE_COUNT: usize = 20;


const TENANT_A: &str = "acme";


const TENANT_B: &str = "other";


const ALICE: &str = "alice";


const HOST: &str = "host-1";


const LATER: i64 = 1_000;


const EXPECTED_LIVE: i64 = ORDER_LIFETIME + LIVE_SKEW_SECONDS + CONSENT_SECONDS;


const DISTANT: i64 = 5_000;


const TOO_LONG: usize = 200;


pub fn sid(number: u32) -> String {
    format!("{number:032x}")
}


pub fn exec_of(store: &Arc<Fake>) -> impl FnMut(&TenantScope, Statement) -> Boxed {
    let shared = Arc::clone(store);
    move |scope: &TenantScope, statement: Statement| -> Boxed { Box::pin(execute(Arc::clone(&shared), scope.clone(), statement)) }
}


pub fn canned(rows: Vec<Row>) -> impl FnMut(&TenantScope, Statement) -> Ready<Result<Vec<Row>, StoreError>> {
    move |_scope: &TenantScope, _statement: Statement| ready(Ok(rows.clone()))
}


pub fn failing() -> impl FnMut(&TenantScope, Statement) -> Ready<Result<Vec<Row>, StoreError>> {
    |_scope: &TenantScope, _statement: Statement| ready(Err(StoreError::BadCursor))
}


pub fn row_for(number: u32, requester: &str, agent: &str, opened: i64) -> OpenRow {
    OpenRow {
        session_id: sid(number),
        requester: requester.to_owned(),
        asset: HOST.to_owned(),
        agent_id: agent.to_owned(),
        max_seconds: MAX,
        consent_rule: ConsentRule::Required,
        opened_at: opened,
        order_expires_at: (opened + ORDER_LIFETIME).unsigned_abs(),
    }
}


pub fn first_row(number: u32) -> OpenRow {
    row_for(number, ALICE, &format!("agent{number}"), OPENED)
}


pub fn column_of(error: &RegisterError) -> Option<&'static str> {
    match error {
        RegisterError::BadRow { column } | RegisterError::Store(StoreError::BadRow { column }) => Some(column),
        _ => None,
    }
}


pub async fn open_one(store: &Arc<Fake>, tenant: &str, row: &OpenRow, now: i64) -> Result<Outcome, Box<dyn Error>> {
    let scope = tenant_scope(tenant)?;
    let mut exec = exec_of(store);
    Ok(open_session(&mut exec, &scope, row, now).await)
}


pub async fn stored(store: &Arc<Fake>, tenant: &str, number: u32) -> Result<Result<SessionRecord, RegisterError>, Box<dyn Error>> {
    let scope = tenant_scope(tenant)?;
    let mut exec = exec_of(store);
    Ok(get_session(&mut exec, &scope, &sid(number)).await)
}


pub fn statements(store: &Fake) -> usize {
    store.statements.load(Ordering::SeqCst)
}


fn is_refusal(outcome: &Outcome, wanted: fn(&RegisterError) -> bool) -> bool {
    outcome.as_ref().err().is_some_and(wanted)
}


#[test]
fn the_namespace_and_the_migration_are_declared() -> Result<(), Box<dyn Error>> {
    assert_eq!(MIGRATION_NAMESPACE, "remote_desktop");
    assert_eq!(MIGRATIONS.len(), MIGRATION_COUNT);
    assert!(MIGRATIONS.iter().take(1).all(|migration| migration.sql.contains("remote_desktop_open")));
    let index = MIGRATIONS.get(1).ok_or("no second migration")?;
    assert_eq!(index.version, "rdesk_0002");
    assert!(index.sql.contains(
        "CREATE INDEX remote_desktop_sessions_requester_list ON remote_desktop_sessions (tenant, requester, opened_at DESC, session_id DESC);"
    ));
    Ok(())
}


#[test]
fn the_caps_are_the_documented_numbers() -> Result<(), Box<dyn Error>> {
    assert_eq!(MAX_LIVE_DESKTOPS_PER_ACCOUNT, DOCUMENTED_ACCOUNT_CAP);
    assert_eq!(MAX_LIVE_DESKTOPS_PER_TENANT, DOCUMENTED_TENANT_CAP);
    assert_eq!(MAX_LIVE_DESKTOPS_PER_AGENT, 1);
    assert!(MIGRATIONS.iter().take(1).all(|migration| migration.sql.contains("BETWEEN 0 AND 600")));
    assert_eq!(MAX_REQUEST_WINDOW_SECONDS, DOCUMENTED_WINDOW);
    assert_eq!(MAX_SESSION_SECONDS, DOCUMENTED_SCREEN_SECONDS);
    assert!(MIGRATIONS.iter().take(1).all(|migration| migration.sql.contains("BETWEEN 1 AND 28800")));
    Ok(())
}


#[tokio::test]
async fn an_opened_session_is_requested_with_its_window_and_rule() -> Result<(), Box<dyn Error>> {
    let store = fake();
    assert!(open_one(&store, TENANT_A, &first_row(1), OPENED).await?.is_ok());
    let record = stored(&store, TENANT_A, 1).await??;
    assert_eq!(record.state, StoredState::Requested);
    assert_eq!(record.consent_rule, ConsentRule::Required);
    assert_eq!(record.live_until, OPENED + EXPECTED_LIVE);
    assert_eq!(record.opened_at, OPENED);
    assert_eq!(record.consent, None);
    assert_eq!(record.issued_at, None);
    Ok(())
}


#[tokio::test]
async fn a_field_outside_its_grammar_is_refused_before_any_statement() -> Result<(), Box<dyn Error>> {
    let store = fake();
    let far = OpenRow {
        order_expires_at: u64::try_from(OPENED + MAX_REQUEST_WINDOW_SECONDS)?,
        ..first_row(1)
    };
    assert!(is_refusal(&open_one(&store, TENANT_A, &far, OPENED).await?, |error| matches!(
        error,
        RegisterError::Invalid { field: "order_expires_at" }
    )));
    let bad_rows = vec![
        OpenRow {
            session_id: "ABC".to_owned(),
            ..first_row(1)
        },
        OpenRow {
            requester: "-alice".to_owned(),
            ..first_row(1)
        },
        OpenRow {
            requester: "al ice".to_owned(),
            ..first_row(1)
        },
        OpenRow {
            asset: "-host".to_owned(),
            ..first_row(1)
        },
        OpenRow {
            agent_id: "a.b".to_owned(),
            ..first_row(1)
        },
        OpenRow {
            agent_id: String::new(),
            ..first_row(1)
        },
        OpenRow {
            max_seconds: 0,
            ..first_row(1)
        },
        OpenRow {
            max_seconds: MAX_SESSION_SECONDS + 1,
            ..first_row(1)
        },
        OpenRow {
            opened_at: -1,
            ..first_row(1)
        },
    ];
    let outcomes = join_all(bad_rows.iter().map(|row| open_one(&store, TENANT_A, row, OPENED))).await;
    for outcome in outcomes {
        assert!(is_refusal(&outcome?, |error| matches!(error, RegisterError::Invalid { .. })));
    }
    assert!(is_refusal(&open_one(&store, TENANT_A, &first_row(1), -1).await?, |error| matches!(
        error,
        RegisterError::Invalid { field: "now" }
    )));
    assert_eq!(statements(&store), 0);
    Ok(())
}


#[test]
fn the_claim_window_is_bounded_and_checked_arithmetic() -> Result<(), Box<dyn Error>> {
    let row = first_row(1);
    assert_eq!(live_until_of(&row)?, OPENED + EXPECTED_LIVE);
    check_open_row(&row, OPENED)?;
    let far = OpenRow {
        order_expires_at: u64::try_from(OPENED + MAX_REQUEST_WINDOW_SECONDS)?,
        ..first_row(1)
    };
    assert!(matches!(live_until_of(&far), Err(RegisterError::Invalid { field: "order_expires_at" })));
    let past = OpenRow {
        order_expires_at: u64::try_from(OPENED - EXPECTED_LIVE - 1)?,
        ..first_row(1)
    };
    assert!(matches!(live_until_of(&past), Err(RegisterError::Invalid { field: "order_expires_at" })));
    let huge = OpenRow {
        order_expires_at: u64::MAX,
        ..first_row(1)
    };
    assert!(matches!(
        live_until_of(&huge),
        Err(RegisterError::OutOfRange { field: "order_expires_at" })
    ));
    let edge = OpenRow {
        order_expires_at: u64::try_from(i64::MAX)?,
        ..first_row(1)
    };
    assert!(matches!(
        live_until_of(&edge),
        Err(RegisterError::OutOfRange { field: "order_expires_at" })
    ));
    let negative_window = OpenRow {
        opened_at: i64::MIN,
        ..first_row(1)
    };
    assert!(matches!(
        live_until_of(&negative_window),
        Err(RegisterError::Invalid { field: "order_expires_at" })
    ));
    Ok(())
}


#[tokio::test]
async fn an_account_holds_at_most_two_live_desktops() -> Result<(), Box<dyn Error>> {
    let store = fake();
    assert!(open_one(&store, TENANT_A, &first_row(1), OPENED).await?.is_ok());
    assert!(open_one(&store, TENANT_A, &first_row(SECOND), OPENED).await?.is_ok());
    let third = open_one(&store, TENANT_A, &first_row(THIRD), OPENED).await?;
    assert!(is_refusal(&third, |error| matches!(error, RegisterError::AccountCap)));
    let other = row_for(FOURTH, "bob", "agent4", OPENED);
    assert!(open_one(&store, TENANT_A, &other, OPENED).await?.is_ok());
    Ok(())
}


#[tokio::test]
async fn a_device_holds_one_live_desktop() -> Result<(), Box<dyn Error>> {
    let store = fake();
    assert!(open_one(&store, TENANT_A, &row_for(1, ALICE, "agent1", OPENED), OPENED).await?.is_ok());
    let busy = open_one(&store, TENANT_A, &row_for(SECOND, "bob", "agent1", OPENED), OPENED).await?;
    assert!(is_refusal(&busy, |error| matches!(error, RegisterError::DeviceBusy)));
    assert!(open_one(&store, TENANT_B, &row_for(SECOND, "bob", "agent1", OPENED), OPENED)
        .await?
        .is_ok());
    Ok(())
}


#[tokio::test]
async fn a_tenant_holds_sixteen_with_sixteen_accounts() -> Result<(), Box<dyn Error>> {
    let store = fake();
    for number in 0..TENANT_CAP_COUNT {
        let row = row_for(number, &format!("user{number}"), &format!("agent{number}"), OPENED);
        assert!(open_one(&store, TENANT_A, &row, OPENED).await?.is_ok());
    }
    let seventeenth = row_for(PARALLEL_TENANT, "user17", "agent17", OPENED);
    assert!(is_refusal(&open_one(&store, TENANT_A, &seventeenth, OPENED).await?, |error| matches!(
        error,
        RegisterError::TenantCap
    )));
    assert!(open_one(&store, TENANT_B, &seventeenth, OPENED).await?.is_ok());
    Ok(())
}


#[tokio::test]
async fn eight_parallel_opens_of_one_account_keep_exactly_two() -> Result<(), Box<dyn Error>> {
    let store = fake();
    let outcomes = join_all((0..PARALLEL_ACCOUNT).map(|number| {
        let shared = Arc::clone(&store);
        async move { open_one(&shared, TENANT_A, &first_row(number), OPENED).await }
    }))
    .await;
    let results = outcomes.into_iter().collect::<Result<Vec<_>, _>>()?;
    assert_eq!(results.iter().filter(|outcome| outcome.is_ok()).count(), ACCOUNT_CAP_COUNT);
    assert_eq!(
        results
            .iter()
            .filter(|outcome| is_refusal(outcome, |error| matches!(error, RegisterError::AccountCap)))
            .count(),
        ACCOUNT_REFUSED_COUNT
    );
    Ok(())
}


#[tokio::test]
async fn twenty_parallel_opens_of_one_tenant_keep_exactly_sixteen() -> Result<(), Box<dyn Error>> {
    let store = fake();
    let outcomes = join_all((0..PARALLEL_TENANT).map(|number| {
        let shared = Arc::clone(&store);
        async move {
            let row = row_for(number, &format!("user{number}"), &format!("agent{number}"), OPENED);
            open_one(&shared, TENANT_A, &row, OPENED).await
        }
    }))
    .await;
    let results = outcomes.into_iter().collect::<Result<Vec<_>, _>>()?;
    assert_eq!(results.iter().filter(|outcome| outcome.is_ok()).count(), TENANT_CAP_USIZE);
    assert_eq!(
        results
            .iter()
            .filter(|outcome| is_refusal(outcome, |error| matches!(error, RegisterError::TenantCap)))
            .count(),
        TENANT_REFUSED_COUNT
    );
    Ok(())
}


#[tokio::test]
async fn a_second_open_waits_in_the_guarded_section_and_meets_the_cap_after_the_release() -> Result<(), Box<dyn Error>> {
    let store = fake();
    assert!(open_one(&store, TENANT_A, &first_row(1), OPENED).await?.is_ok());
    store.hold.store(true, Ordering::SeqCst);
    let second_row = first_row(SECOND);
    let third_row = first_row(THIRD);
    let mut held = pin!(open_one(&store, TENANT_A, &second_row, OPENED));
    assert!(futures_util::poll!(held.as_mut()).is_pending());
    let mut waiting = pin!(open_one(&store, TENANT_A, &third_row, OPENED));
    assert!(futures_util::poll!(waiting.as_mut()).is_pending());
    assert!(futures_util::poll!(waiting.as_mut()).is_pending());
    store.release.notify_one();
    let (first, second) = join(held, waiting).await;
    assert!(first?.is_ok());
    assert!(is_refusal(&second?, |error| matches!(error, RegisterError::AccountCap)));
    Ok(())
}


#[tokio::test]
async fn a_slot_frees_only_after_the_deadline_and_the_skew() -> Result<(), Box<dyn Error>> {
    let store = fake();
    assert!(open_one(&store, TENANT_A, &row_for(1, ALICE, "agent1", OPENED), OPENED).await?.is_ok());
    let last_counted = OPENED + EXPECTED_LIVE + LIVE_SKEW_SECONDS - 1;
    let early = row_for(SECOND, "bob", "agent1", last_counted);
    assert!(is_refusal(&open_one(&store, TENANT_A, &early, last_counted).await?, |error| matches!(
        error,
        RegisterError::DeviceBusy
    )));
    let first_free = last_counted + 1;
    let late = row_for(THIRD, "bob", "agent1", first_free);
    assert!(open_one(&store, TENANT_A, &late, first_free).await?.is_ok());
    Ok(())
}


#[tokio::test]
async fn closed_and_refused_rows_never_count() -> Result<(), Box<dyn Error>> {
    let store = fake();
    let scope = tenant_scope(TENANT_A)?;
    let mut exec = exec_of(&store);
    assert!(open_one(&store, TENANT_A, &first_row(1), OPENED).await?.is_ok());
    assert!(open_one(&store, TENANT_A, &first_row(SECOND), OPENED).await?.is_ok());
    mark_refused(&mut exec, &scope, &sid(1), RefusalReason::Rejected, None).await?;
    mark_issued(&mut exec, &scope, &sid(SECOND), ConsentWord::Accepted, OPENED).await?;
    assert!(open_one(&store, TENANT_A, &first_row(THIRD), OPENED).await?.is_ok());
    mark_closed(&mut exec, &scope, &sid(SECOND), OPENED + 1).await?;
    assert!(open_one(&store, TENANT_A, &first_row(FOURTH), OPENED).await?.is_ok());
    Ok(())
}


#[tokio::test]
async fn a_repeated_session_id_is_a_named_duplicate() -> Result<(), Box<dyn Error>> {
    let store = fake();
    assert!(open_one(&store, TENANT_A, &first_row(1), OPENED).await?.is_ok());
    let again = row_for(1, "bob", "agent9", OPENED);
    assert!(is_refusal(&open_one(&store, TENANT_A, &again, OPENED).await?, |error| matches!(
        error,
        RegisterError::Duplicate
    )));
    Ok(())
}


#[test]
fn the_status_row_is_read_strictly() -> Result<(), Box<dyn Error>> {
    assert!(status_outcome(&[]).is_err_and(|error| column_of(&error) == Some("out_status")));
    assert!(status_outcome(&[vec![]]).is_err_and(|error| column_of(&error) == Some("out_status")));
    assert!(status_outcome(&[vec![Cell::Null]]).is_err_and(|error| column_of(&error) == Some("out_status")));
    assert!(status_outcome(&[vec![Cell::Text("Maybe".to_owned())]]).is_err_and(|error| column_of(&error) == Some("out_status")));
    assert!(status_outcome(&[vec![Cell::Int(1)]]).is_err_and(|error| column_of(&error) == Some("out_status")));
    assert!(status_outcome(&[vec![Cell::Text("Opened".to_owned())]]).is_ok());
    Ok(())
}


#[tokio::test]
async fn issuing_needs_consent_unless_the_rule_says_not_required() -> Result<(), Box<dyn Error>> {
    let store = fake();
    let scope = tenant_scope(TENANT_A)?;
    let mut exec = exec_of(&store);
    assert!(open_one(&store, TENANT_A, &first_row(1), OPENED).await?.is_ok());
    let refused = mark_issued(&mut exec, &scope, &sid(1), ConsentWord::Refused, OPENED).await;
    assert!(matches!(refused, Err(RegisterError::StateChanged)));
    let missing = mark_issued(&mut exec, &scope, &sid(1), ConsentWord::Missing, OPENED).await;
    assert!(matches!(missing, Err(RegisterError::StateChanged)));
    assert_eq!(stored(&store, TENANT_A, 1).await??.state, StoredState::Requested);
    mark_issued(&mut exec, &scope, &sid(1), ConsentWord::Accepted, OPENED + 1).await?;
    let record = stored(&store, TENANT_A, 1).await??;
    assert_eq!(record.state, StoredState::Issued);
    assert_eq!(record.consent, Some(ConsentWord::Accepted));
    assert_eq!(record.issued_at, Some(OPENED + 1));
    assert_eq!(record.live_until, OPENED + 1 + i64::from(MAX) + LIVE_SKEW_SECONDS);
    let free = OpenRow {
        consent_rule: ConsentRule::NotRequired,
        ..first_row(SECOND)
    };
    assert!(open_one(&store, TENANT_A, &free, OPENED).await?.is_ok());
    mark_issued(&mut exec, &scope, &sid(SECOND), ConsentWord::Missing, OPENED).await?;
    assert_eq!(stored(&store, TENANT_A, SECOND).await??.consent, Some(ConsentWord::Missing));
    Ok(())
}


#[tokio::test]
async fn issuing_after_the_claim_deadline_is_refused() -> Result<(), Box<dyn Error>> {
    let store = fake();
    let scope = tenant_scope(TENANT_A)?;
    let mut exec = exec_of(&store);
    assert!(open_one(&store, TENANT_A, &first_row(1), OPENED).await?.is_ok());
    let deadline = OPENED + EXPECTED_LIVE;
    let late = mark_issued(&mut exec, &scope, &sid(1), ConsentWord::Accepted, deadline).await;
    assert!(matches!(late, Err(RegisterError::StateChanged)));
    mark_issued(&mut exec, &scope, &sid(1), ConsentWord::Accepted, deadline - 1).await?;
    let again = mark_issued(&mut exec, &scope, &sid(1), ConsentWord::Accepted, deadline - 1).await;
    assert!(matches!(again, Err(RegisterError::StateChanged)));
    Ok(())
}


#[tokio::test]
async fn a_skipped_or_reversed_edge_is_a_named_state_change() -> Result<(), Box<dyn Error>> {
    let store = fake();
    let scope = tenant_scope(TENANT_A)?;
    let mut exec = exec_of(&store);
    assert!(open_one(&store, TENANT_A, &first_row(1), OPENED).await?.is_ok());
    let skipped = mark_closed(&mut exec, &scope, &sid(1), OPENED).await;
    assert!(matches!(skipped, Err(RegisterError::StateChanged)));
    mark_issued(&mut exec, &scope, &sid(1), ConsentWord::Accepted, OPENED).await?;
    let refused_late = mark_refused(&mut exec, &scope, &sid(1), RefusalReason::Rejected, None).await;
    assert!(matches!(refused_late, Err(RegisterError::StateChanged)));
    mark_closed(&mut exec, &scope, &sid(1), OPENED + 1).await?;
    let record = stored(&store, TENANT_A, 1).await??;
    assert_eq!(record.state, StoredState::Closed);
    assert_eq!(record.closed_at, Some(OPENED + 1));
    let twice = mark_closed(&mut exec, &scope, &sid(1), OPENED + TWO_SECONDS).await;
    assert!(matches!(twice, Err(RegisterError::StateChanged)));
    let reissued = mark_issued(&mut exec, &scope, &sid(1), ConsentWord::Accepted, OPENED).await;
    assert!(matches!(reissued, Err(RegisterError::StateChanged)));
    Ok(())
}


#[tokio::test]
async fn a_refusal_records_its_word_and_the_consent_word() -> Result<(), Box<dyn Error>> {
    let store = fake();
    let scope = tenant_scope(TENANT_A)?;
    let mut exec = exec_of(&store);
    assert!(open_one(&store, TENANT_A, &first_row(1), OPENED).await?.is_ok());
    assert!(open_one(&store, TENANT_A, &first_row(SECOND), OPENED).await?.is_ok());
    mark_refused(&mut exec, &scope, &sid(1), RefusalReason::ConsentRefused, Some(ConsentWord::Refused)).await?;
    mark_refused(&mut exec, &scope, &sid(SECOND), RefusalReason::ConsentMissing, None).await?;
    let first = stored(&store, TENANT_A, 1).await??;
    assert_eq!(
        (first.state, first.refusal, first.consent),
        (StoredState::Refused, Some(RefusalReason::ConsentRefused), Some(ConsentWord::Refused))
    );
    let second = stored(&store, TENANT_A, SECOND).await??;
    assert_eq!((second.refusal, second.consent), (Some(RefusalReason::ConsentMissing), None));
    let issued_after = mark_issued(&mut exec, &scope, &sid(1), ConsentWord::Accepted, OPENED).await;
    assert!(matches!(issued_after, Err(RegisterError::StateChanged)));
    Ok(())
}


#[tokio::test]
async fn another_tenants_session_and_an_unknown_one_are_the_same_not_found() -> Result<(), Box<dyn Error>> {
    let store = fake();
    let scope_b = tenant_scope(TENANT_B)?;
    let mut exec = exec_of(&store);
    assert!(open_one(&store, TENANT_A, &first_row(1), OPENED).await?.is_ok());
    assert!(matches!(stored(&store, TENANT_B, 1).await?, Err(RegisterError::NotFound)));
    assert!(matches!(stored(&store, TENANT_B, SECOND).await?, Err(RegisterError::NotFound)));
    for number in [1, SECOND] {
        let issued = mark_issued(&mut exec, &scope_b, &sid(number), ConsentWord::Accepted, OPENED).await;
        assert!(matches!(issued, Err(RegisterError::NotFound)));
        let refused = mark_refused(&mut exec, &scope_b, &sid(number), RefusalReason::Rejected, None).await;
        assert!(matches!(refused, Err(RegisterError::NotFound)));
        let closed = mark_closed(&mut exec, &scope_b, &sid(number), OPENED).await;
        assert!(matches!(closed, Err(RegisterError::NotFound)));
    }
    assert_eq!(stored(&store, TENANT_A, 1).await??.state, StoredState::Requested);
    Ok(())
}


#[tokio::test]
async fn a_bad_id_or_time_is_refused_before_any_statement() -> Result<(), Box<dyn Error>> {
    let store = fake();
    let scope = tenant_scope(TENANT_A)?;
    let mut exec = exec_of(&store);
    assert!(matches!(
        get_session(&mut exec, &scope, "../x").await,
        Err(RegisterError::Invalid { field: "session_id" })
    ));
    assert!(mark_issued(&mut exec, &scope, "x", ConsentWord::Accepted, OPENED).await.is_err());
    assert!(mark_issued(&mut exec, &scope, &sid(1), ConsentWord::Accepted, -1).await.is_err());
    assert!(mark_refused(&mut exec, &scope, "x", RefusalReason::Rejected, None).await.is_err());
    assert!(mark_closed(&mut exec, &scope, &sid(1), -1).await.is_err());
    assert!(mark_closed(&mut exec, &scope, "x", OPENED).await.is_err());
    assert_eq!(statements(&store), 0);
    Ok(())
}


#[tokio::test]
async fn a_failing_store_is_an_error_everywhere() -> Result<(), Box<dyn Error>> {
    let scope = tenant_scope(TENANT_A)?;
    let mut exec = failing();
    assert!(matches!(
        open_session(&mut exec, &scope, &first_row(1), OPENED).await,
        Err(RegisterError::Store(_))
    ));
    assert!(matches!(
        mark_issued(&mut exec, &scope, &sid(1), ConsentWord::Accepted, OPENED).await,
        Err(RegisterError::Store(_))
    ));
    assert!(matches!(get_session(&mut exec, &scope, &sid(1)).await, Err(RegisterError::Store(_))));
    assert!(matches!(
        list_page(&mut exec, &scope, &ListFilter::default(), None, 1).await,
        Err(RegisterError::Store(_))
    ));
    Ok(())
}


#[tokio::test]
async fn a_refused_compare_and_set_whose_read_fails_is_that_failure() -> Result<(), Box<dyn Error>> {
    let scope = tenant_scope(TENANT_A)?;
    let mut calls = u32::MIN;
    let mut exec = |_scope: &TenantScope, _statement: Statement| {
        calls += 1;
        ready(if calls == 1 { Ok(Vec::new()) } else { Err(StoreError::BadCursor) })
    };
    let outcome = mark_closed(&mut exec, &scope, &sid(1), OPENED).await;
    assert!(matches!(outcome, Err(RegisterError::Store(_))));
    Ok(())
}


#[test]
fn every_word_round_trips_and_a_stranger_is_refused() -> Result<(), Box<dyn Error>> {
    for rule in [ConsentRule::Required, ConsentRule::NotRequired] {
        assert_eq!(rule_of(rule_word(rule)).ok(), Some(rule));
    }
    for word in [ConsentWord::Accepted, ConsentWord::Refused, ConsentWord::Missing] {
        assert_eq!(consent_of(consent_word(word)).ok(), Some(word));
    }
    for reason in [RefusalReason::ConsentRefused, RefusalReason::ConsentMissing, RefusalReason::Rejected] {
        assert_eq!(reason_of(reason_word(reason)).ok(), Some(reason));
    }
    for (text, state) in [
        ("requested", StoredState::Requested),
        ("issued", StoredState::Issued),
        ("closed", StoredState::Closed),
        ("refused", StoredState::Refused),
    ] {
        assert_eq!(state_of(text).ok(), Some(state));
    }
    assert!(rule_of("maybe").is_err());
    assert!(consent_of("maybe").is_err());
    assert!(reason_of("maybe").is_err());
    assert!(state_of("consented").is_err());
    Ok(())
}


pub fn record(state: StoredState, live_until: i64) -> SessionRecord {
    SessionRecord {
        session_id: sid(1),
        requester: ALICE.to_owned(),
        asset: HOST.to_owned(),
        agent_id: "agent1".to_owned(),
        state,
        consent_rule: ConsentRule::Required,
        consent: None,
        refusal: None,
        max_seconds: 1,
        opened_at: OPENED,
        live_until,
        issued_at: None,
        closed_at: None,
    }
}


#[test]
fn a_row_past_its_slot_reads_as_expired_and_terminal_rows_never_do() -> Result<(), Box<dyn Error>> {
    let live = OPENED + LATER;
    let past = live + LIVE_SKEW_SECONDS;
    assert_eq!(view_state(&record(StoredState::Requested, live), past - 1), ViewState::Requested);
    assert_eq!(view_state(&record(StoredState::Requested, live), past), ViewState::Expired);
    assert_eq!(view_state(&record(StoredState::Issued, live), past - 1), ViewState::Issued);
    assert_eq!(view_state(&record(StoredState::Issued, live), past), ViewState::Expired);
    assert_eq!(view_state(&record(StoredState::Closed, live), past + DISTANT), ViewState::Closed);
    assert_eq!(view_state(&record(StoredState::Refused, live), past + DISTANT), ViewState::Refused);
    assert_eq!(view_state(&record(StoredState::Issued, i64::MAX), i64::MAX), ViewState::Expired);
    Ok(())
}


pub fn with_cell(row: &Row, index: usize, value: Cell) -> Result<Row, Box<dyn Error>> {
    let mut changed = row.clone();
    *changed.get_mut(index).ok_or("no such cell")? = value;
    Ok(changed)
}


pub fn text_cell(value: &str) -> Cell {
    Cell::Text(value.to_owned())
}


#[tokio::test]
async fn a_stored_row_outside_its_grammar_is_a_named_bad_row() -> Result<(), Box<dyn Error>> {
    let scope = tenant_scope(TENANT_A)?;
    let good = row_of(&record(StoredState::Requested, OPENED + LATER));
    assert_eq!(good.len(), SEPARATE_FIELDS);
    let cases: [(usize, Cell, &str); CASE_COUNT] = [
        (0, text_cell("XYZ"), "session_id"),
        (1, text_cell("-x"), "requester"),
        (COL_ASSET, text_cell("-x"), "asset"),
        (COL_AGENT, text_cell("a.b"), "agent_id"),
        (COL_STATE, text_cell("consented"), "state"),
        (COL_RULE, text_cell("never"), "consent_rule"),
        (COL_CONSENT, text_cell("maybe"), "consent"),
        (COL_REFUSAL, text_cell("maybe"), "refusal_reason"),
        (0, Cell::Null, "session_id"),
        (1, Cell::Int(1), "requester"),
        (COL_CONSENT, Cell::Int(1), "consent"),
        (COL_REFUSAL, Cell::Unreadable, "refusal_reason"),
        (COL_MAX_SECONDS, text_cell("1"), "max_seconds"),
        (COL_OPENED_AT, Cell::Null, "opened_at"),
        (COL_LIVE_UNTIL, Cell::Unreadable, "live_until"),
        (COL_ISSUED_AT, text_cell("1"), "issued_at"),
        (COL_CLOSED_AT, text_cell("1"), "closed_at"),
        (COL_STATE, Cell::Null, "state"),
        (COL_ASSET, Cell::Null, "asset"),
        (COL_AGENT, Cell::Int(1), "agent_id"),
    ];
    for (index, value, column) in cases {
        let mut exec = canned(vec![with_cell(&good, index, value)?]);
        let outcome = get_session(&mut exec, &scope, &sid(1)).await;
        assert_eq!(outcome.err().as_ref().and_then(column_of), Some(column));
    }
    for index in COL_WORDS {
        let short: Row = good.iter().take(index).cloned().collect();
        let mut exec = canned(vec![short]);
        assert!(get_session(&mut exec, &scope, &sid(1)).await.is_err());
    }
    let mut exec = canned(vec![good.clone()]);
    assert!(get_session(&mut exec, &scope, &sid(1)).await.is_ok());
    Ok(())
}


pub async fn seed(store: &Arc<Fake>, tenant: &str, count: u32) -> Result<(), Box<dyn Error>> {
    for number in 0..count {
        let opened = OPENED + i64::from(number);
        let row = row_for(number, &format!("user{number}"), &format!("agent{number}"), opened);
        open_one(store, tenant, &row, opened).await??;
    }
    Ok(())
}


#[tokio::test]
async fn a_page_walks_newest_first_with_a_cursor_and_stops() -> Result<(), Box<dyn Error>> {
    let store = fake();
    seed(&store, TENANT_A, PAGE_ROWS).await?;
    seed(&store, TENANT_B, 1).await?;
    let scope = tenant_scope(TENANT_A)?;
    let mut exec = exec_of(&store);
    let first = list_page(&mut exec, &scope, &ListFilter::default(), None, PAGE_LIMIT).await?;
    assert_eq!(
        first.rows.iter().map(|row| row.session_id.clone()).collect::<Vec<_>>(),
        vec![sid(FOURTH), sid(THIRD)]
    );
    assert_eq!(first.skipped, 0);
    let cursor = first.next_cursor.ok_or("no cursor")?;
    assert_eq!(
        cursor,
        cursor_text(&Cursor {
            opened_at: OPENED + THREE_SECONDS,
            session_id: sid(THIRD)
        })
    );
    let second = list_page(&mut exec, &scope, &ListFilter::default(), Some(&cursor), PAGE_LIMIT).await?;
    assert_eq!(
        second.rows.iter().map(|row| row.session_id.clone()).collect::<Vec<_>>(),
        vec![sid(SECOND), sid(1)]
    );
    let last_cursor = second.next_cursor.ok_or("no cursor")?;
    let last = list_page(&mut exec, &scope, &ListFilter::default(), Some(&last_cursor), PAGE_LIMIT).await?;
    assert_eq!(last.rows.len(), 1);
    assert_eq!(last.next_cursor, None);
    let exact = list_page(&mut exec, &scope, &ListFilter::default(), None, PAGE_ROWS).await?;
    assert_eq!((exact.rows.len(), exact.next_cursor), (usize::try_from(PAGE_ROWS)?, None));
    Ok(())
}


#[tokio::test]
async fn a_page_filters_by_asset_and_requester_and_checks_the_filters() -> Result<(), Box<dyn Error>> {
    let store = fake();
    seed(&store, TENANT_A, PAGE_ROWS).await?;
    let scope = tenant_scope(TENANT_A)?;
    let mut exec = exec_of(&store);
    let by_requester = ListFilter {
        requester: Some("user2".to_owned()),
        asset: Some(HOST.to_owned()),
    };
    let page = list_page(&mut exec, &scope, &by_requester, None, PAGE_LIMIT).await?;
    assert_eq!(page.rows.len(), 1);
    let none = ListFilter {
        asset: Some("other-host".to_owned()),
        requester: None,
    };
    assert!(list_page(&mut exec, &scope, &none, None, PAGE_LIMIT).await?.rows.is_empty());
    let bad_asset = ListFilter {
        asset: Some("-x".to_owned()),
        requester: None,
    };
    assert!(matches!(
        list_page(&mut exec, &scope, &bad_asset, None, 1).await,
        Err(RegisterError::Invalid { field: "asset" })
    ));
    let bad_requester = ListFilter {
        asset: None,
        requester: Some("a b".to_owned()),
    };
    assert!(matches!(
        list_page(&mut exec, &scope, &bad_requester, None, 1).await,
        Err(RegisterError::Invalid { field: "requester" })
    ));
    Ok(())
}


#[tokio::test]
async fn the_limit_is_one_to_the_page_maximum() -> Result<(), Box<dyn Error>> {
    let store = fake();
    let scope = tenant_scope(TENANT_A)?;
    let mut exec = exec_of(&store);
    for limit in [0, MAX_PAGE + 1] {
        let outcome = list_page(&mut exec, &scope, &ListFilter::default(), None, limit).await;
        assert!(matches!(outcome, Err(RegisterError::LimitOutOfRange { max: MAX_PAGE, .. })));
    }
    assert!(list_page(&mut exec, &scope, &ListFilter::default(), None, MAX_PAGE).await.is_ok());
    assert_eq!(statements(&store), 1);
    Ok(())
}


#[test]
fn a_cursor_is_canonical_shell_inert_text() -> Result<(), Box<dyn Error>> {
    let good = cursor_text(&Cursor {
        opened_at: OPENED,
        session_id: sid(1),
    });
    assert_eq!(
        parse_cursor(&good)?,
        Cursor {
            opened_at: OPENED,
            session_id: sid(1)
        }
    );
    assert!(good
        .chars()
        .all(|character| character.is_ascii_digit() || character == '.' || ('a'..='f').contains(&character)));
    let too_long = format!("{}{}", good, "0".repeat(TOO_LONG));
    let cases = [
        format!("{OPENED};id.{}", sid(1)),
        format!("{OPENED}.{};id", sid(1)),
        format!("{OPENED}.$(id)"),
        format!("{OPENED}.{}", sid(LETTERED).to_uppercase()),
        format!("0{OPENED}.{}", sid(1)),
        format!("+{OPENED}.{}", sid(1)),
        format!("-1.{}", sid(1)),
        format!("{OPENED} .{}", sid(1)),
        format!("{OPENED}{}", sid(1)),
        format!("{OPENED}."),
        ".".to_owned(),
        String::new(),
        too_long,
    ];
    for case in cases {
        assert!(matches!(parse_cursor(&case), Err(RegisterError::BadCursor)), "{case}");
    }
    let at_limit = format!("{OPENED}.{}", sid(1));
    assert!(at_limit.len() <= MAX_CURSOR_BYTES);
    Ok(())
}


#[tokio::test]
async fn a_hostile_row_is_skipped_and_counted_and_a_hostile_cursor_key_stops_the_walk() -> Result<(), Box<dyn Error>> {
    let scope = tenant_scope(TENANT_A)?;
    let good = row_of(&record(StoredState::Requested, OPENED + LATER));
    let hostile = with_cell(&good, 1, text_cell("-x"))?;
    let mut exec = canned(vec![good.clone(), hostile.clone()]);
    let page = list_page(&mut exec, &scope, &ListFilter::default(), None, PAGE_LIMIT).await?;
    assert_eq!((page.rows.len(), page.skipped, page.next_cursor), (1, 1, None));
    let mut more = canned(vec![good.clone(), hostile.clone(), good.clone()]);
    let walked = list_page(&mut more, &scope, &ListFilter::default(), None, PAGE_LIMIT).await?;
    assert_eq!(walked.skipped, 1);
    assert_eq!(walked.next_cursor, Some(format!("{OPENED}.{}", sid(1))));
    let bad_key = with_cell(&good, 0, text_cell("zz"))?;
    let mut stop = canned(vec![good.clone(), bad_key, good.clone()]);
    let outcome = list_page(&mut stop, &scope, &ListFilter::default(), None, PAGE_LIMIT).await;
    assert_eq!(outcome.err().as_ref().and_then(column_of), Some("session_id"));
    let no_session = with_cell(&good, 0, Cell::Null)?;
    let mut keyless = canned(vec![good.clone(), no_session, good.clone()]);
    let nameless = list_page(&mut keyless, &scope, &ListFilter::default(), None, PAGE_LIMIT).await;
    assert_eq!(nameless.err().as_ref().and_then(column_of), Some("session_id"));
    let mut missing_key = canned(vec![good.clone(), with_cell(&good, COL_OPENED_AT, Cell::Null)?, good.clone()]);
    let unreadable = list_page(&mut missing_key, &scope, &ListFilter::default(), None, PAGE_LIMIT).await;
    assert_eq!(unreadable.err().as_ref().and_then(column_of), Some("opened_at"));
    Ok(())
}


#[tokio::test]
async fn a_cursor_in_the_request_is_checked_before_any_statement() -> Result<(), Box<dyn Error>> {
    let store = fake();
    let scope = tenant_scope(TENANT_A)?;
    let mut exec = exec_of(&store);
    let outcome = list_page(&mut exec, &scope, &ListFilter::default(), Some("1;id.x"), 1).await;
    assert!(matches!(outcome, Err(RegisterError::BadCursor)));
    assert_eq!(statements(&store), 0);
    Ok(())
}


#[test]
fn a_refusal_text_names_no_value() -> Result<(), Box<dyn Error>> {
    let errors = [
        RegisterError::TenantCap,
        RegisterError::AccountCap,
        RegisterError::DeviceBusy,
        RegisterError::Duplicate,
        RegisterError::NotFound,
        RegisterError::StateChanged,
        RegisterError::BadCursor,
    ];
    assert!(errors.iter().all(|error| !error.to_string().contains(&sid(1))));
    Ok(())
}


pub async fn seed_users(store: &Arc<Fake>, tenant: &str) -> Result<(), Box<dyn Error>> {
    for number in 1..=PAGE_ROWS {
        let requester = if number % SECOND == 0 { "alice" } else { "bob" };
        let opened = OPENED + i64::from(number);
        open_one(store, tenant, &row_for(number, requester, &format!("agent{number}"), opened), opened).await??;
        mark_closed_row(store, tenant, number).await?;
    }
    Ok(())
}


pub async fn mark_closed_row(store: &Arc<Fake>, tenant: &str, number: u32) -> Result<(), Box<dyn Error>> {
    let scope = tenant_scope(tenant)?;
    let mut exec = exec_of(store);
    mark_refused(&mut exec, &scope, &sid(number), RefusalReason::Rejected, None).await?;
    Ok(())
}


#[tokio::test]
async fn an_own_page_holds_only_the_requesters_rows_newest_first_and_pages() -> Result<(), Box<dyn Error>> {
    let store = fake();
    seed_users(&store, TENANT_A).await?;
    seed_users(&store, TENANT_B).await?;
    let scope = tenant_scope(TENANT_A)?;
    let mut exec = exec_of(&store);
    let first = list_own_page(&mut exec, &scope, "bob", None, None, SECOND).await?;
    assert_eq!(
        first.rows.iter().map(|row| row.session_id.clone()).collect::<Vec<_>>(),
        vec![sid(PAGE_ROWS), sid(THIRD)]
    );
    assert!(first.rows.iter().all(|row| row.requester == "bob"));
    let cursor = first.next_cursor.ok_or("no cursor")?;
    let second = list_own_page(&mut exec, &scope, "bob", None, Some(&cursor), SECOND).await?;
    assert_eq!(second.rows.iter().map(|row| row.session_id.clone()).collect::<Vec<_>>(), vec![sid(1)]);
    assert_eq!(second.next_cursor, None);
    let alice_cursor = format!("{}.{}", OPENED + i64::from(PAGE_ROWS), sid(PAGE_ROWS));
    let from_bob_key = list_own_page(&mut exec, &scope, "alice", None, Some(&alice_cursor), SECOND).await?;
    assert!(from_bob_key.rows.iter().all(|row| row.requester == "alice"));
    assert_eq!(from_bob_key.rows.len(), SECOND as usize);
    let filtered = list_own_page(&mut exec, &scope, "alice", Some("other-host"), None, SECOND).await?;
    assert!(filtered.rows.is_empty());
    let by_asset = list_own_page(&mut exec, &scope, "alice", Some(HOST), None, SECOND).await?;
    assert_eq!(by_asset.rows.len(), SECOND as usize);
    Ok(())
}


#[tokio::test]
async fn an_own_page_refuses_an_empty_or_bad_requester_a_bad_asset_cursor_or_limit_before_any_statement() -> Result<(), Box<dyn Error>> {
    let store = fake();
    let scope = tenant_scope(TENANT_A)?;
    let mut exec = exec_of(&store);
    for requester in ["", "-x", "a b", "a;id"] {
        let outcome = list_own_page(&mut exec, &scope, requester, None, None, 1).await;
        assert!(matches!(outcome, Err(RegisterError::Invalid { field: "requester" })), "{requester}");
    }
    let bad_asset = list_own_page(&mut exec, &scope, "bob", Some("-x"), None, 1).await;
    assert!(matches!(bad_asset, Err(RegisterError::Invalid { field: "asset" })));
    let bad_cursor = list_own_page(&mut exec, &scope, "bob", None, Some("1;id.x"), 1).await;
    assert!(matches!(bad_cursor, Err(RegisterError::BadCursor)));
    for limit in [0, MAX_PAGE + 1] {
        let outcome = list_own_page(&mut exec, &scope, "bob", None, None, limit).await;
        assert!(matches!(outcome, Err(RegisterError::LimitOutOfRange { max: MAX_PAGE, .. })));
    }
    assert_eq!(statements(&store), 0);
    assert!(list_own_page(&mut exec, &scope, "bob", None, None, MAX_PAGE).await.is_ok());
    Ok(())
}


#[test]
fn the_own_statements_name_the_requester_equality_and_the_cursor_bound() -> Result<(), Box<dyn Error>> {
    for sql in [LIST_OWN_SQL, LIST_OWN_AFTER_SQL] {
        assert!(sql.contains("tenant = $1 AND requester = $3"));
        assert!(!sql.contains("$3 = ''"));
        assert!(sql.contains("ORDER BY opened_at DESC, session_id DESC LIMIT $4"));
    }
    assert!(LIST_OWN_AFTER_SQL.contains("(opened_at, session_id) < ($5, $6)"));
    let (plain, plain_params) = own_statement("bob", None, None, 1)?;
    assert_eq!((plain, plain_params.len()), (LIST_OWN_SQL, THREE as usize));
    let after = Cursor {
        opened_at: OPENED,
        session_id: sid(1),
    };
    let (paged, paged_params) = own_statement("bob", Some(HOST), Some(&after), 1)?;
    assert_eq!((paged, paged_params.len()), (LIST_OWN_AFTER_SQL, FIVE as usize));
    Ok(())
}


const THREE: u32 = 3;


const FIVE: u32 = 5;


#[tokio::test]
async fn a_row_with_a_negative_opened_at_is_a_bad_row_at_the_cursor_and_never_a_key() -> Result<(), Box<dyn Error>> {
    let good = row_of(&record(StoredState::Requested, OPENED + LATER));
    let negative = with_cell(&good, COL_OPENED_AT, Cell::Int(-1))?;
    assert_eq!(raw_cursor(&negative).err().as_ref().and_then(column_of), Some("opened_at"));
    assert_eq!(raw_cursor(&good)?, format!("{OPENED}.{}", sid(1)));
    let scope = tenant_scope(TENANT_A)?;
    let mut exec = canned(vec![good.clone(), negative, good.clone()]);
    let outcome = list_own_page(&mut exec, &scope, ALICE, None, None, PAGE_LIMIT).await;
    assert_eq!(outcome.err().as_ref().and_then(column_of), Some("opened_at"));
    Ok(())
}


#[test]
fn the_view_words_are_fixed_and_include_expired() -> Result<(), Box<dyn Error>> {
    let words: Vec<&str> = [
        ViewState::Requested,
        ViewState::Issued,
        ViewState::Closed,
        ViewState::Refused,
        ViewState::Expired,
    ]
    .into_iter()
    .map(view_word)
    .collect();
    assert_eq!(words, vec!["requested", "issued", "closed", "refused", "expired"]);
    Ok(())
}
