//! The intel trigger's bookkeeping (T958C): new indicators by set difference in PostgreSQL, committed in one locked transaction. No retro run here.


use crate::finding_alerts::day_of;
use crate::publish::{BUDGET_KEEP_DAYS, IDLE_SQL};
use crate::store::{Param, StateError};
use crate::types::{ControlFn, ExecFn};
use core_pg::error::PgError;
use core_pg::scope::{tenant_scope, TenantScope};
use core_pg::transaction::{BEGIN_SQL, COMMIT_SQL, ROLLBACK_SQL};
use intel_feeds::limits::MAX_READ_ROWS;
use std::collections::BTreeSet;
use thiserror::Error;
use tracing::warn;


/// Stored rows per tenant at commit: the live set can never be larger (`MAX_READ_ROWS`).
pub const MAX_HUNTED_PER_TENANT: usize = MAX_READ_ROWS;


/// The count of `UNHUNTED_SQL` stops here: the cap of the stored rows, as a bigint parameter.
pub const UNHUNTED_COUNT_CAP: i64 = MAX_HUNTED_PER_TENANT as i64;


/// New alerts per tenant and UTC day: the worst case is this many per tenant per day (rows older than `BUDGET_KEEP_DAYS` are pruned).
pub const MAX_INTEL_HUNT_ALERTS_PER_DAY: usize = 1_000;


/// The daily cap as a bigint parameter.
pub const DAILY_CAP: i64 = MAX_INTEL_HUNT_ALERTS_PER_DAY as i64;


/// Takes the tenant's lock for the transaction; the later statements read their snapshot after the wait.
pub const LOCK_SQL: &str =
    "SELECT 1::bigint FROM (SELECT pg_advisory_xact_lock(hashtextextended('hunt_intel_hunted/' || $1::text, 0::bigint))) AS locked";


/// Params: `$2` types, `$3` values (the whole live set). One row: the rows removed because they are no longer live.
pub const DELETE_SQL: &str = "WITH gone AS (DELETE FROM hunt_intel_hunted h WHERE h.tenant = $1 AND NOT EXISTS \
    (SELECT 1 FROM unnest($2::text[], $3::text[]) AS l(ioc_type, value) WHERE l.ioc_type = h.ioc_type AND l.value = h.value) RETURNING 1) \
    SELECT count(*)::bigint FROM gone";


/// Params: `$2` types, `$3` values, `$4` unix second. One row: the live values never seen before, stored pending.
pub const INSERT_SQL: &str = "WITH added AS (INSERT INTO hunt_intel_hunted (tenant, ioc_type, value, first_live_at) \
    SELECT $1::text, l.ioc_type, l.value, $4::bigint FROM unnest($2::text[], $3::text[]) AS l(ioc_type, value) \
    ON CONFLICT (tenant, ioc_type, value) DO NOTHING RETURNING 1) SELECT count(*)::bigint FROM added";


/// Params: `$2` types, `$3` values, `$4` limit. The 1-based positions of the live values never hunted, in array order; a scalar subquery on the whole key, never a join.
pub const NEW_SQL: &str = "SELECT l.n::bigint FROM unnest($2::text[], $3::text[]) WITH ORDINALITY AS l(ioc_type, value, n) WHERE \
    (SELECT h.hunted_at FROM hunt_intel_hunted h WHERE h.tenant = $1 AND h.ioc_type = l.ioc_type AND h.value = l.value) IS NULL \
    ORDER BY l.n LIMIT $4::bigint";


/// Params: `$2` types, `$3` values, `$4` cap. One row: how many live values were never hunted, counted up to the cap.
pub const UNHUNTED_SQL: &str = "SELECT count(*)::bigint FROM (SELECT 1 FROM unnest($2::text[], $3::text[]) AS l(ioc_type, value) WHERE \
    (SELECT h.hunted_at FROM hunt_intel_hunted h WHERE h.tenant = $1 AND h.ioc_type = l.ioc_type AND h.value = l.value) IS NULL \
    LIMIT $4::bigint) capped";


/// The tenant's stored rows, counted under the lock.
pub const COUNT_SQL: &str = "SELECT count(*)::bigint FROM hunt_intel_hunted WHERE tenant = $1";


/// Params: `$2` UTC day, `$3` alerts to reserve, `$4` the daily cap. One row: the day's total; no row when the reservation would pass the cap (store-enforced).
pub const BUDGET_RESERVE_SQL: &str =
    "INSERT INTO hunt_intel_alert_budget (tenant, day, used) SELECT $1::text, $2::bigint, $3::bigint WHERE $3::bigint <= $4::bigint \
    ON CONFLICT (tenant, day) DO UPDATE SET used = hunt_intel_alert_budget.used + EXCLUDED.used \
    WHERE hunt_intel_alert_budget.used + EXCLUDED.used <= $4::bigint RETURNING used";


/// Params: `$2` UTC day. Zero rows or the alerts already reserved that day, read under the tenant's lock.
pub const BUDGET_USED_SQL: &str = "SELECT used FROM hunt_intel_alert_budget WHERE tenant = $1 AND day = $2";


/// Params: `$2` oldest day kept. One row: the rows removed.
pub const BUDGET_PRUNE_SQL: &str =
    "WITH gone AS (DELETE FROM hunt_intel_alert_budget WHERE tenant = $1 AND day < $2 RETURNING 1) SELECT count(*)::bigint FROM gone";


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettleStage {
    Begin,
    Lock,
    Delete,
    Insert,
    Select,
    Count,
    Cap,
    Budget,
    Commit,
}


/// `reason` is the fixed text of the failing error; `broken` says the connection state is unknown and must be replaced.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("intel round failed at {stage:?}: {reason}")]
pub struct SettleError {
    pub stage: SettleStage,
    pub reason: String,
    pub broken: bool,
}


/// One tenant's round: the live set (sorted), the unix second, the most values to hunt now and the alerts it asks to reserve (the grant is at most what is left today).
#[derive(Debug, Clone, Copy)]
pub struct Round<'round> {
    pub tenant: &'round str,
    pub live: &'round BTreeSet<(&'static str, String)>,
    pub now: i64,
    pub max_new: usize,
    pub reserve: usize,
}


/// What the committed transaction left: the values to hunt, the alerts granted (reserved in the store; at most this many may be inserted), the rest still waiting, rows removed and stored, the budget left today.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settled {
    pub reserved: usize,
    pub new: Vec<(String, String)>,
    pub pending: usize,
    pub deleted: usize,
    pub inserted: usize,
    pub stored: usize,
    pub budget_left: usize,
}


pub fn failure(stage: SettleStage, reason: &impl ToString) -> SettleError {
    SettleError {
        stage,
        reason: reason.to_string(),
        broken: false,
    }
}


/// The one integer of a one-row reply.
pub fn single(rows: &[i64]) -> Result<i64, StateError> {
    match rows {
        [only] => Ok(*only),
        _ => Err(StateError::BadReply),
    }
}


/// A reply holding one count, or a failure at the stage.
pub fn counted(result: Result<Vec<i64>, PgError>, stage: SettleStage) -> Result<usize, SettleError> {
    let rows = result.map_err(|error| failure(stage, &error))?;
    let value = single(&rows).map_err(|error| failure(stage, &error))?;
    usize::try_from(value).map_err(|error| failure(stage, &error))
}


/// The two array parameters of a live set: types, then values, in the set's order.
pub fn arrays(live: &BTreeSet<(&'static str, String)>) -> Vec<Param> {
    let types = live.iter().map(|(ioc_type, _)| (*ioc_type).to_owned()).collect();
    let values = live.iter().map(|(_, value)| value.clone()).collect();
    vec![Param::TextArray(types), Param::TextArray(values)]
}


/// The values at the 1-based positions the statement returned; a position outside the set is a bad reply.
pub fn values_at(live: &BTreeSet<(&'static str, String)>, positions: &[i64]) -> Result<Vec<(String, String)>, StateError> {
    let ordered: Vec<&(&'static str, String)> = live.iter().collect();
    positions
        .iter()
        .map(|position| {
            usize::try_from(*position)
                .ok()
                .and_then(|one_based| one_based.checked_sub(1))
                .and_then(|index| ordered.get(index))
                .map(|(ioc_type, value)| ((*ioc_type).to_owned(), value.clone()))
                .ok_or(StateError::BadReply)
        })
        .collect()
}


fn with_last(mut params: Vec<Param>, last: Param) -> Vec<Param> {
    params.push(last);
    params
}


/// The alerts already reserved today, read under the tenant's lock (its own statement, so the snapshot follows the lock wait).
pub async fn budget_used(run: &mut ExecFn<'_>, scope: &TenantScope, day: i64) -> Result<usize, SettleError> {
    let rows = run(scope, BUDGET_USED_SQL, vec![Param::Int(day)])
        .await
        .map_err(|error| failure(SettleStage::Budget, &error))?;
    match rows.as_slice() {
        [] => Ok(0),
        [count] => usize::try_from(*count).map_err(|error| failure(SettleStage::Budget, &error)),
        _ => Err(failure(SettleStage::Budget, &StateError::BadReply)),
    }
}


/// Everything between BEGIN and COMMIT, under the tenant's lock.
pub async fn transact(run: &mut ExecFn<'_>, control: &mut ControlFn<'_>, scope: &TenantScope, round: &Round<'_>) -> Result<Settled, SettleError> {
    control(IDLE_SQL).await.map_err(|error| failure(SettleStage::Begin, &error))?;
    let locked = run(scope, LOCK_SQL, Vec::new())
        .await
        .map_err(|error| failure(SettleStage::Lock, &error))?;
    (locked.len() == 1)
        .then_some(())
        .ok_or_else(|| failure(SettleStage::Lock, &StateError::BadReply))?;
    let day = day_of(round.now);
    let used = budget_used(run, scope, day).await?;
    let grant = round.reserve.min(MAX_INTEL_HUNT_ALERTS_PER_DAY.saturating_sub(used));
    let live = arrays(round.live);
    let deleted = counted(run(scope, DELETE_SQL, live.clone()).await, SettleStage::Delete)?;
    let inserted = counted(
        run(scope, INSERT_SQL, with_last(live.clone(), Param::Int(round.now))).await,
        SettleStage::Insert,
    )?;
    let limit = i64::try_from(round.max_new).map_err(|error| failure(SettleStage::Select, &error))?;
    let positions = run(scope, NEW_SQL, with_last(live.clone(), Param::Int(limit)))
        .await
        .map_err(|error| failure(SettleStage::Select, &error))?;
    let new = values_at(round.live, &positions).map_err(|error| failure(SettleStage::Select, &error))?;
    let unhunted = counted(
        run(scope, UNHUNTED_SQL, with_last(live, Param::Int(UNHUNTED_COUNT_CAP))).await,
        SettleStage::Select,
    )?;
    let stored = counted(run(scope, COUNT_SQL, Vec::new()).await, SettleStage::Count)?;
    (stored <= MAX_HUNTED_PER_TENANT)
        .then_some(())
        .ok_or_else(|| failure(SettleStage::Cap, &format!("more than {MAX_HUNTED_PER_TENANT} stored values")))?;
    let reserve = i64::try_from(grant).ok().ok_or(failure(SettleStage::Budget, &"count out of range"))?;
    let reservation = run(
        scope,
        BUDGET_RESERVE_SQL,
        vec![Param::Int(day), Param::Int(reserve), Param::Int(DAILY_CAP)],
    )
    .await
    .map_err(|error| failure(SettleStage::Budget, &error))?;
    let total = (!reservation.is_empty())
        .then_some(reservation)
        .ok_or_else(|| {
            failure(
                SettleStage::Budget,
                &format!("a reservation of {reserve} passes the daily cap of {MAX_INTEL_HUNT_ALERTS_PER_DAY}"),
            )
        })
        .and_then(|rows| single(&rows).map_err(|error| failure(SettleStage::Budget, &error)))
        .and_then(|value| usize::try_from(value).map_err(|error| failure(SettleStage::Budget, &error)))?;
    counted(
        run(scope, BUDGET_PRUNE_SQL, vec![Param::Int(day.saturating_sub(BUDGET_KEEP_DAYS))]).await,
        SettleStage::Budget,
    )?;
    let budget_left = MAX_INTEL_HUNT_ALERTS_PER_DAY.saturating_sub(total);
    Ok(Settled {
        reserved: grant,
        pending: unhunted.saturating_sub(new.len()),
        new,
        deleted,
        inserted,
        stored,
        budget_left,
    })
}


/// One tenant's round in one transaction: a failure before COMMIT is rolled back; a failed rollback or a COMMIT with an unknown outcome marks the connection `broken`.
pub async fn settle_round(run: &mut ExecFn<'_>, control: &mut ControlFn<'_>, round: &Round<'_>) -> Result<Settled, SettleError> {
    let scope = tenant_scope(round.tenant).map_err(|error| failure(SettleStage::Begin, &error))?;
    (round.live.len() <= MAX_HUNTED_PER_TENANT)
        .then_some(())
        .ok_or_else(|| failure(SettleStage::Cap, &format!("more than {MAX_HUNTED_PER_TENANT} live values")))?;
    control(BEGIN_SQL).await.map_err(|error| failure(SettleStage::Begin, &error))?;
    match transact(run, control, &scope, round).await {
        Ok(settled) => {
            control(COMMIT_SQL).await.map_err(|error| SettleError {
                stage: SettleStage::Commit,
                reason: error.to_string(),
                broken: matches!(error, PgError::ClientDeadline { .. }),
            })?;
            let tenant = round.tenant;
            if settled.budget_left == 0 {
                warn!("intel trigger {tenant}: intel_alert_budget spent for today");
            }
            Ok(settled)
        }
        Err(error) => {
            let rolled = control(ROLLBACK_SQL).await;
            if let Err(cause) = &rolled {
                let text = cause.to_string();
                warn!("intel trigger rollback failed: {text}");
            }
            Err(SettleError {
                broken: rolled.is_err(),
                ..error
            })
        }
    }
}
