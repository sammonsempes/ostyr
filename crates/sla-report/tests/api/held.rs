use crate::fixture::{body_of, fixture_over, report, seed_row, Fixture, READER, TENANT};
use crate::http::{get, login};
use crate::memory::{lock, malformed, memory_rows, Db};
use crate::types::{Calls, TestError, TestResult};
use axum::http::StatusCode;
use axum::response::Response;
use core_api::model::{ApiError, ApiIdentity};
use sla_report::api::{csv_flow, csv_response, LIST_PATH, MAX_CSV_BYTES};
use sla_report::api_model::{SlaState, StoredBody};
use sla_report::types::{RowsFn, RowsFuture};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{Notify, Semaphore};
use tokio::time::timeout;


const HANG_GUARD: Duration = Duration::from_secs(20);


const ONE_PERMIT: usize = 1;


const HELD_ROUTES: [&str; 3] = [
    LIST_PATH,
    "/sla/reports/weekly_20261001T000000Z",
    "/sla/reports/weekly_20261001T000000Z/csv",
];


const RELEASED_READS: usize = 2;


const REFUSED_WHILE_HELD: u64 = 3;


pub fn gated_rows(inner: RowsFn, entered: Arc<Notify>, release: Arc<Semaphore>) -> RowsFn {
    Arc::new(move |scope, sql, params| -> RowsFuture {
        let next = inner(scope, sql, params);
        let signal = Arc::clone(&entered);
        let gate = Arc::clone(&release);
        Box::pin(async move {
            signal.notify_one();
            gate.acquire().await.map_err(|_closed| malformed())?.forget();
            next.await
        })
    })
}


fn held_fixture(entered: &Arc<Notify>, release: &Arc<Semaphore>) -> Result<Fixture, TestError> {
    let db: Arc<Db> = Arc::default();
    let calls: Calls = Arc::default();
    let rows = gated_rows(memory_rows(&db, &calls), Arc::clone(entered), Arc::clone(release));
    let fx = fixture_over(db, calls, rows, ONE_PERMIT)?;
    seed_row(&fx.db, TENANT, "weekly", 1, body_of(&report(TENANT, &["web"]))?);
    Ok(fx)
}


async fn status_of(fx: &Fixture, path: &str, token: &str) -> Result<StatusCode, TestError> {
    Ok(get(&fx.router, path, Some(token)).await?.status())
}


async fn refuse_while_held(fx: &Fixture, token: &str, entered: &Notify, release: &Semaphore) -> Result<(), TestError> {
    timeout(HANG_GUARD, entered.notified()).await?;
    assert_eq!(lock(&fx.calls).len(), 1);
    for other in HELD_ROUTES {
        assert_eq!(
            timeout(HANG_GUARD, status_of(fx, other, token)).await??,
            StatusCode::TOO_MANY_REQUESTS,
            "{other}"
        );
    }
    assert_eq!(fx.state.refused.load(std::sync::atomic::Ordering::SeqCst), REFUSED_WHILE_HELD);
    assert_eq!(fx.state.permits.available_permits(), 0);
    release.add_permits(RELEASED_READS);
    Ok(())
}


#[tokio::test]
async fn a_read_holds_its_permit_inside_the_store_on_every_route() -> TestResult {
    for held in HELD_ROUTES {
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Semaphore::new(0));
        let fx = held_fixture(&entered, &release)?;
        let token = login(&fx.router, READER).await?;
        let holder = timeout(HANG_GUARD, status_of(&fx, held, &token));
        let (first, refused) = tokio::join!(holder, refuse_while_held(&fx, &token, &entered, &release));
        refused?;
        assert_eq!(first??, StatusCode::OK, "{held}");
        assert_eq!(fx.state.permits.available_permits(), ONE_PERMIT, "{held}");
        assert_eq!(timeout(HANG_GUARD, status_of(&fx, held, &token)).await??, StatusCode::OK, "{held}");
        assert_eq!(fx.state.permits.available_permits(), ONE_PERMIT, "{held}");
    }
    Ok(())
}


pub fn assert_held(state: &SlaState, stored: &StoredBody, limit: usize) -> Result<Response, ApiError> {
    if state.permits.available_permits() == 0 {
        csv_response(stored, limit)
    } else {
        Err(ApiError::Internal)
    }
}


#[tokio::test]
async fn the_csv_route_holds_its_permit_through_the_rendering() -> TestResult {
    let db: Arc<Db> = Arc::default();
    let calls: Calls = Arc::default();
    let rows = memory_rows(&db, &calls);
    let fx = fixture_over(db, calls, rows, ONE_PERMIT)?;
    seed_row(&fx.db, TENANT, "weekly", 1, body_of(&report(TENANT, &["web"]))?);
    let identity = ApiIdentity {
        module: "sla".to_owned(),
        tenant: TENANT.to_owned(),
        generation: 0,
    };
    let answer = csv_flow(
        &identity,
        &fx.state,
        Ok(Some("weekly_20261001T000000Z".to_owned())),
        MAX_CSV_BYTES,
        assert_held,
    )
    .await
    .map_err(|error| format!("{error:?}"))?;
    assert_eq!(answer.status(), StatusCode::OK);
    assert_eq!(fx.state.permits.available_permits(), ONE_PERMIT);
    Ok(())
}
