use crate::backend::execute;
use crate::finding_alerts::{
    build_alerts, case_of, day_of, grant_for, overflow_key, Publication, Target, CASE_ACTOR, CASE_TITLE_PREFIX, MAX_FINDING_ENTITIES,
    MAX_HUNT_CASES_PER_DAY, MICROS_PER_SECOND, OVERFLOW_TITLE,
};
use crate::reconnect::{live_client, locked, Link};
use crate::store::{is_permanent, record_done, record_finding, refusal_reason, Param, StateError, STATEMENT_DEADLINE};
use crate::types::{CaseFn, CaseFuture, ControlFn, ControlFuture, ExecFn, ExecFuture, InsertFn, InsertFuture, StoppedFn};
use alerts::error::StoreError;
use alerts::model::Alert;
use alerts::pg::pg_executor;
use alerts::store::{insert_alerts, MIGRATIONS as ALERTS_MIGRATIONS, MIGRATION_NAMESPACE as ALERTS_NAMESPACE};
use cases::error::CaseStoreError;
use cases::model::Case;
use cases::store::{open_or_attach, KeyedCase, MIGRATIONS as CASES_MIGRATIONS, MIGRATION_NAMESPACE as CASES_NAMESPACE};
use core_pg::error::PgError;
use core_pg::migrate::{plan_migrations, read_applied};
use core_pg::scope::{tenant_scope, TenantScope};
use core_pg::settings::PgSettings;
use core_pg::transaction::{control as pg_control, BEGIN_SQL, COMMIT_SQL, ROLLBACK_SQL};
use std::sync::Mutex;
use thiserror::Error;
use tokio::time::Instant;
use tokio_postgres::Client;
use tracing::warn;


/// `STATEMENT_DEADLINE` in milliseconds (a test ties the two): a transaction left open by a vanished client is ended by the server.
pub const IDLE_SQL: &str = "SET LOCAL idle_in_transaction_session_timeout = 10000";


/// Params: `$2` finding id. Takes the finding's budget lock for the transaction; the read is a second statement so its snapshot is taken after the wait.
pub const LOCK_SQL: &str =
    "SELECT 1::bigint FROM (SELECT pg_advisory_xact_lock(hashtextextended('hunt_alert_budget/' || $1::text || '/' || $2::text, 0::bigint))) AS locked";


/// Params: `$2` finding id, `$3` UTC day number. Zero rows or the alerts already written that day.
pub const USED_SQL: &str = "SELECT used FROM hunt_alert_budget WHERE tenant = $1 AND finding_id = $2 AND day = $3";


/// Params: `$2` finding id, `$3` day, `$4` new alerts. One row: the day's total.
pub const ADD_SQL: &str = "INSERT INTO hunt_alert_budget (tenant, finding_id, day, used) VALUES ($1, $2, $3, $4) \
    ON CONFLICT (tenant, finding_id, day) DO UPDATE SET used = hunt_alert_budget.used + EXCLUDED.used RETURNING used";


/// Params: `$2` oldest day kept. One row: the rows removed.
pub const PRUNE_SQL: &str =
    "WITH gone AS (DELETE FROM hunt_alert_budget WHERE tenant = $1 AND day < $2 RETURNING 1) SELECT count(*)::bigint FROM gone";


/// Takes the tenant's case budget lock for the transaction (after the finding's lock: one order everywhere).
pub const CASE_LOCK_SQL: &str =
    "SELECT 1::bigint FROM (SELECT pg_advisory_xact_lock(hashtextextended('hunt_case_budget/' || $1::text, 0::bigint))) AS locked";


/// Params: `$2` UTC day number. Zero rows or the keyed cases opened that day.
pub const CASE_USED_SQL: &str = "SELECT opened FROM hunt_case_budget WHERE tenant = $1 AND day = $2";


/// Params: `$2` day, `$3` cases opened by this window. One row: the day's total.
pub const CASE_ADD_SQL: &str = "INSERT INTO hunt_case_budget (tenant, day, opened) VALUES ($1, $2, $3) \
    ON CONFLICT (tenant, day) DO UPDATE SET opened = hunt_case_budget.opened + EXCLUDED.opened RETURNING opened";


/// Params: `$2` oldest day kept. One row: the rows removed.
pub const CASE_PRUNE_SQL: &str =
    "WITH gone AS (DELETE FROM hunt_case_budget WHERE tenant = $1 AND day < $2 RETURNING 1) SELECT count(*)::bigint FROM gone";


/// Budget rows older than this many days are removed: the table holds at most tenants x finding ids x (this + 1) rows.
pub const BUDGET_KEEP_DAYS: i64 = 8;


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    Begin,
    Finding,
    Alerts,
    Cases,
    Done,
    Commit,
    Stopped,
}


/// `reason` is the fixed text of the failing error; `broken` says the connection state is unknown and must be replaced.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("publish failed at {stage:?}: {reason}")]
pub struct PublishError {
    pub stage: Stage,
    pub reason: String,
    pub broken: bool,
}


/// What the committed transaction wrote: the stored run end, the finding refusal if any, new alerts, refused alerts and entities left out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Published {
    pub stored: i64,
    pub refusal: Option<&'static str>,
    pub inserted: usize,
    pub alerts_refused: usize,
    pub omitted: usize,
    pub cases: CaseCounts,
}


/// What the case step did for one window: cases opened (overflow ones included), those of them opened past the daily budget, alerts left unattached on a full case, on a case closed twice during the attach, and on a refusal.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CaseCounts {
    pub opened: usize,
    pub overflow: usize,
    pub full: usize,
    pub closed_race: usize,
    pub refused: usize,
}


pub fn add_counts(left: CaseCounts, right: CaseCounts) -> CaseCounts {
    CaseCounts {
        opened: left.opened + right.opened,
        overflow: left.overflow + right.overflow,
        full: left.full + right.full,
        closed_race: left.closed_race + right.closed_race,
        refused: left.refused + right.refused,
    }
}


/// A new alert and the case key it belongs to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fresh {
    pub alert_id: String,
    pub key: String,
}


#[derive(Debug, Error)]
pub enum CheckError {
    #[error("the cases migrations could not be read")]
    ReadCases(#[source] PgError),
    #[error("the cases store has {pending} migration(s) to apply: run the cases service first")]
    PendingCases { pending: usize },
    #[error("the alerts migrations could not be read")]
    Read(#[source] PgError),
    #[error("the alerts store has {pending} migration(s) to apply: run the alerts service first")]
    Pending { pending: usize },
}


pub fn failure(stage: Stage, reason: &impl ToString) -> PublishError {
    PublishError {
        stage,
        reason: reason.to_string(),
        broken: false,
    }
}


/// Stops the transaction at a statement boundary once the service is told to stop.
pub fn running(stopped: &StoppedFn<'_>) -> Result<(), PublishError> {
    (!stopped()).then_some(()).ok_or(PublishError {
        stage: Stage::Stopped,
        reason: "stopped".to_owned(),
        broken: false,
    })
}


/// The day's budget under the finding's lock: the grant of entity alerts for this window.
pub async fn grant_of(run: &mut ExecFn<'_>, scope: &TenantScope, finding_id: &str, day: i64) -> Result<usize, StateError> {
    let locked_rows = run(scope, LOCK_SQL, vec![Param::Text(finding_id.to_owned())]).await?;
    (locked_rows.len() == 1).then_some(()).ok_or(StateError::BadReply)?;
    let rows = run(scope, USED_SQL, vec![Param::Text(finding_id.to_owned()), Param::Int(day)]).await?;
    let used = match rows.as_slice() {
        [] => Ok(0),
        [count] => u64::try_from(*count).map_err(|_| StateError::BadReply),
        _ => Err(StateError::BadReply),
    }?;
    Ok(grant_for(used))
}


/// Adds the new alerts to the day's total and prunes the old days of the tenant.
pub async fn spend(run: &mut ExecFn<'_>, scope: &TenantScope, finding_id: &str, day: i64, inserted: usize) -> Result<(), StateError> {
    let added = i64::try_from(inserted).map_err(|_| StateError::BadReply)?;
    let total = run(
        scope,
        ADD_SQL,
        vec![Param::Text(finding_id.to_owned()), Param::Int(day), Param::Int(added)],
    )
    .await?;
    (total.len() == 1).then_some(()).ok_or(StateError::BadReply)?;
    run(scope, PRUNE_SQL, vec![Param::Int(day.saturating_sub(BUDGET_KEEP_DAYS))]).await?;
    Ok(())
}


/// What the alert step wrote: new alerts, refused alerts, entities left out, and a refusal text when the insert was refused for good.
pub struct Written {
    pub cases: CaseCounts,
    pub inserted: usize,
    pub refused: usize,
    pub omitted: usize,
    pub refusal: Option<&'static str>,
}


/// How one alert met its case.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Attached {
    Opened,
    Joined,
    Full,
    Raced,
    Refused,
}


/// A database failure fails the window; a full case, a case closed twice and any other refusal leave only this alert unattached.
pub fn attached_of(result: Result<bool, CaseStoreError>) -> Result<Attached, PublishError> {
    match result {
        Ok(true) => Ok(Attached::Opened),
        Ok(false) => Ok(Attached::Joined),
        Err(CaseStoreError::Full { .. }) => Ok(Attached::Full),
        Err(CaseStoreError::ClosedRace) => Ok(Attached::Raced),
        Err(error @ (CaseStoreError::Pg(_) | CaseStoreError::Lease(_))) => Err(failure(Stage::Cases, &error)),
        Err(_other) => Ok(Attached::Refused),
    }
}


pub fn tally(counts: CaseCounts, attached: Attached, routed: bool) -> CaseCounts {
    let opened = matches!(attached, Attached::Opened);
    CaseCounts {
        opened: counts.opened + usize::from(opened),
        overflow: counts.overflow + usize::from(opened && routed),
        full: counts.full + usize::from(attached == Attached::Full),
        closed_race: counts.closed_race + usize::from(attached == Attached::Raced),
        refused: counts.refused + usize::from(attached == Attached::Refused),
    }
}


/// The tenant's case budget under its lock: the keyed cases already opened that UTC day.
pub async fn cases_used(run: &mut ExecFn<'_>, scope: &TenantScope, day: i64) -> Result<u64, StateError> {
    let locked_rows = run(scope, CASE_LOCK_SQL, Vec::new()).await?;
    (locked_rows.len() == 1).then_some(()).ok_or(StateError::BadReply)?;
    let rows = run(scope, CASE_USED_SQL, vec![Param::Int(day)]).await?;
    match rows.as_slice() {
        [] => Ok(0),
        [count] => u64::try_from(*count).map_err(|_| StateError::BadReply),
        _ => Err(StateError::BadReply),
    }
}


/// Adds the cases this window opened to the day's total and prunes the old days of the tenant.
pub async fn cases_spend(run: &mut ExecFn<'_>, scope: &TenantScope, day: i64, opened: usize) -> Result<(), StateError> {
    let added = i64::try_from(opened).unwrap_or(i64::MAX);
    let total = run(scope, CASE_ADD_SQL, vec![Param::Int(day), Param::Int(added)]).await?;
    (total.len() == 1).then_some(()).ok_or(StateError::BadReply)?;
    run(scope, CASE_PRUNE_SQL, vec![Param::Int(day.saturating_sub(BUDGET_KEEP_DAYS))]).await?;
    Ok(())
}


/// One `warn!` per window with the counts of the alerts left out of their case (never a case id or entity text).
pub fn warn_unattached(finding_id: &str, counts: CaseCounts) {
    let (full, raced, refused, over) = (counts.full, counts.closed_race, counts.refused, counts.overflow);
    let lost = full + raced + refused + over;
    if lost > 0 {
        warn!("hunt cases: finding {finding_id}: {full} on a full case, {raced} on a closed race, {refused} refused, {over} past the daily budget");
    }
}


/// The cases of the alerts this window wrote: the tenant's case lock, then one `open_or_attach` per new alert in key order (no lock-order deadlock between two ticks), the keyed budget spent at commit.
pub async fn write_cases(
    run: &mut ExecFn<'_>,
    cases: &mut CaseFn<'_>,
    stopped: &StoppedFn<'_>,
    scope: &TenantScope,
    publication: &Publication,
    mut fresh: Vec<Fresh>,
) -> Result<CaseCounts, PublishError> {
    if fresh.is_empty() {
        Ok(CaseCounts::default())
    } else {
        running(stopped)?;
        let day = day_of(publication.window.end);
        let used = cases_used(run, scope, day).await.map_err(|error| failure(Stage::Cases, &error))?;
        let now = i64::try_from(publication.now_micros / MICROS_PER_SECOND).unwrap_or(i64::MAX);
        fresh.sort_by(|left, right| (&left.key, &left.alert_id).cmp(&(&right.key, &right.alert_id)));
        let mut counts = CaseCounts::default();
        for entry in &fresh {
            running(stopped)?;
            let routed = used + counts.opened as u64 >= MAX_HUNT_CASES_PER_DAY;
            let (key, title) = if routed {
                (overflow_key(day), OVERFLOW_TITLE.to_owned())
            } else {
                (entry.key.clone(), format!("{CASE_TITLE_PREFIX}{}", publication.pack_id))
            };
            let case = case_of(&publication.tenant, title, &key, &entry.alert_id, now);
            let attached = attached_of(cases(scope, case, key, entry.alert_id.clone()).await)?;
            counts = tally(counts, attached, routed);
        }
        warn_unattached(&publication.finding_id, counts);
        cases_spend(run, scope, day, counts.opened)
            .await
            .map_err(|error| failure(Stage::Cases, &error))?;
        Ok(counts)
    }
}


/// The alerts of one finding: grant under the budget lock, build, one insert per alert (so the new ones are known), the spend, then the cases of the new ones. A database failure fails the window; any other store refusal skips that alert.
pub async fn write_alerts(
    run: &mut ExecFn<'_>,
    insert: &mut InsertFn<'_>,
    cases: &mut CaseFn<'_>,
    stopped: &StoppedFn<'_>,
    scope: &TenantScope,
    publication: &Publication,
) -> Result<Written, PublishError> {
    let budgeted = matches!(publication.target, Target::Entities(_)) && !publication.names.is_empty();
    let day = day_of(publication.window.end);
    running(stopped)?;
    let grant = if budgeted {
        grant_of(run, scope, &publication.finding_id, day)
            .await
            .map_err(|error| failure(Stage::Alerts, &error))?
    } else {
        MAX_FINDING_ENTITIES
    };
    let built = build_alerts(scope, publication, grant);
    let mut inserted = 0;
    let mut refusal = None;
    let mut fresh = Vec::new();
    for (alert, key) in built.alerts.into_iter().zip(built.keys) {
        running(stopped)?;
        let alert_id = alert.id.clone();
        match insert(scope, vec![alert]).await {
            Ok(count) => {
                inserted += count;
                if count > 0 {
                    fresh.push(Fresh { alert_id, key });
                }
            }
            Err(StoreError::Pg(error)) => Err(failure(Stage::Alerts, &error))?,
            Err(error) => {
                let reason = error.to_string();
                warn!("hunt alerts refused for good, the finding is kept: {reason}");
                refusal = Some("alerts refused");
            }
        }
    }
    if budgeted {
        spend(run, scope, &publication.finding_id, day, inserted)
            .await
            .map_err(|error| failure(Stage::Alerts, &error))?;
    }
    let counts = write_cases(run, cases, stopped, scope, publication, fresh).await?;
    Ok(Written {
        cases: counts,
        inserted,
        refused: built.refused,
        omitted: built.omitted,
        refusal,
    })
}


/// Everything between BEGIN and COMMIT: finding, alerts and their cases (a permanently refused finding writes none), run state.
pub async fn transact(
    run: &mut ExecFn<'_>,
    insert: &mut InsertFn<'_>,
    cases: &mut CaseFn<'_>,
    control: &mut ControlFn<'_>,
    stopped: &StoppedFn<'_>,
    publication: &Publication,
) -> Result<Published, PublishError> {
    let scope = tenant_scope(&publication.tenant).map_err(|error| failure(Stage::Begin, &error))?;
    control(BEGIN_SQL).await.map_err(|error| failure(Stage::Begin, &error))?;
    control(IDLE_SQL).await.map_err(|error| failure(Stage::Begin, &error))?;
    running(stopped)?;
    let mut statement = |bound: &TenantScope, sql: &'static str, params: Vec<Param>| run(bound, sql, params);
    let finding = record_finding(
        &mut statement,
        &publication.tenant,
        &publication.finding_id,
        &publication.window,
        publication.matches,
        publication.baseline,
    )
    .await;
    let refusal = match finding {
        Ok(_) => Ok(None),
        Err(error) if is_permanent(&error) => Ok(Some(refusal_reason(&error))),
        Err(error) => Err(failure(Stage::Finding, &error)),
    }?;
    let written = if refusal.is_none() {
        write_alerts(run, insert, cases, stopped, &scope, publication).await?
    } else {
        Written {
            cases: CaseCounts::default(),
            inserted: 0,
            refused: 0,
            omitted: 0,
            refusal: None,
        }
    };
    running(stopped)?;
    let mut recording = |bound: &TenantScope, sql: &'static str, params: Vec<Param>| run(bound, sql, params);
    let stored = record_done(&mut recording, &publication.tenant, &publication.pack_id, publication.window.end)
        .await
        .map_err(|error| failure(Stage::Done, &error))?;
    Ok(Published {
        stored,
        refusal: refusal.or(written.refusal),
        inserted: written.inserted,
        alerts_refused: written.refused,
        omitted: written.omitted,
        cases: written.cases,
    })
}


/// One finding in one transaction: `transact`, then COMMIT; any failure before it is rolled back and the window runs again. A rollback that fails or a COMMIT with an unknown outcome marks the connection `broken`.
pub async fn publish_window(
    run: &mut ExecFn<'_>,
    insert: &mut InsertFn<'_>,
    cases: &mut CaseFn<'_>,
    control: &mut ControlFn<'_>,
    stopped: &StoppedFn<'_>,
    publication: &Publication,
) -> Result<Published, PublishError> {
    match transact(run, insert, cases, control, stopped, publication).await {
        Ok(published) => {
            control(COMMIT_SQL).await.map_err(|error| PublishError {
                stage: Stage::Commit,
                reason: error.to_string(),
                broken: matches!(error, PgError::ClientDeadline { .. }),
            })?;
            Ok(published)
        }
        Err(error) => {
            let rolled = control(ROLLBACK_SQL).await;
            if let Err(cause) = &rolled {
                let text = cause.to_string();
                warn!("hunt publish rollback failed: {text}");
            }
            Err(PublishError {
                broken: rolled.is_err(),
                ..error
            })
        }
    }
}


/// The production publish: one live connection for the whole transaction; a connection marked broken is dropped so the next statement reconnects.
pub async fn publish_pg(link: &Mutex<Link>, pg: &PgSettings, stopped: &StoppedFn<'_>, publication: Publication) -> Result<Published, PublishError> {
    let client = live_client(link, pg, Instant::now())
        .await
        .map_err(|error| failure(Stage::Begin, &error))?;
    let outcome = publish_on(&client, stopped, &publication).await;
    if outcome.as_ref().is_err_and(|error| error.broken) {
        locked(link).client = None;
    }
    outcome
}


/// `publish_window` over the three closures of one `Client`.
pub async fn publish_on(client: &Client, stopped: &StoppedFn<'_>, publication: &Publication) -> Result<Published, PublishError> {
    let executor = pg_executor(client, STATEMENT_DEADLINE);
    let mut run =
        |scope: &TenantScope, sql: &'static str, params: Vec<Param>| -> ExecFuture<'_> { Box::pin(execute(client, scope.clone(), sql, params)) };
    let mut insert = |scope: &TenantScope, found: Vec<Alert>| -> InsertFuture<'_> {
        let bound = scope.clone();
        let store = &executor;
        Box::pin(async move { insert_alerts(store, &bound, &found).await })
    };
    let mut cases = |scope: &TenantScope, case: Case, key: String, alert_id: String| -> CaseFuture<'_> {
        let bound = scope.clone();
        let store = &executor;
        Box::pin(async move {
            let keyed = KeyedCase {
                case: &case,
                key: &key,
                alert_id: &alert_id,
                actor: CASE_ACTOR,
            };
            open_or_attach(store, &bound, &keyed).await
        })
    };
    let mut control = |sql: &'static str| -> ControlFuture<'_> { Box::pin(pg_control(client, sql, STATEMENT_DEADLINE)) };
    publish_window(&mut run, &mut insert, &mut cases, &mut control, stopped, publication).await
}


/// The start check: the `alerts` namespace is at this build's expected version. This service never migrates it.
pub async fn check_alerts_current(client: &Client) -> Result<(), CheckError> {
    let applied = read_applied(client, ALERTS_NAMESPACE, STATEMENT_DEADLINE)
        .await
        .map_err(CheckError::Read)?;
    let pending = plan_migrations(&applied, &ALERTS_MIGRATIONS).map_err(CheckError::Read)?;
    (pending.is_empty()).then_some(()).ok_or(CheckError::Pending { pending: pending.len() })?;
    let applied_cases = read_applied(client, CASES_NAMESPACE, STATEMENT_DEADLINE)
        .await
        .map_err(CheckError::ReadCases)?;
    let pending_cases = plan_migrations(&applied_cases, &CASES_MIGRATIONS).map_err(CheckError::ReadCases)?;
    (pending_cases.is_empty()).then_some(()).ok_or(CheckError::PendingCases {
        pending: pending_cases.len(),
    })
}
