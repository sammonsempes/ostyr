use crate::backend::execute;
use crate::finding_alerts::{build_alerts, day_of, grant_for, Publication, Target, MAX_FINDING_ENTITIES};
use crate::reconnect::{live_client, locked, Link};
use crate::store::{is_permanent, record_done, record_finding, refusal_reason, Param, StateError, STATEMENT_DEADLINE};
use crate::types::{ControlFn, ControlFuture, ExecFn, ExecFuture, InsertFn, InsertFuture, StoppedFn};
use alerts::error::StoreError;
use alerts::model::Alert;
use alerts::pg::pg_executor;
use alerts::store::{insert_alerts, MIGRATIONS as ALERTS_MIGRATIONS, MIGRATION_NAMESPACE as ALERTS_NAMESPACE};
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


/// Budget rows older than this many days are removed: the table holds at most tenants x finding ids x (this + 1) rows.
pub const BUDGET_KEEP_DAYS: i64 = 8;


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    Begin,
    Finding,
    Alerts,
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
}


#[derive(Debug, Error)]
pub enum CheckError {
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
    pub inserted: usize,
    pub refused: usize,
    pub omitted: usize,
    pub refusal: Option<&'static str>,
}


/// The alerts of one finding: grant under the budget lock, build, one insert, then the spend. A database failure fails the window; any other store refusal skips the alerts.
pub async fn write_alerts(
    run: &mut ExecFn<'_>,
    insert: &mut InsertFn<'_>,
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
    running(stopped)?;
    let (inserted, refusal) = match insert(scope, built.alerts).await {
        Ok(count) => (count, None),
        Err(StoreError::Pg(error)) => Err(failure(Stage::Alerts, &error))?,
        Err(error) => {
            let reason = error.to_string();
            warn!("hunt alerts refused for good, the finding is kept: {reason}");
            (0, Some("alerts refused"))
        }
    };
    if budgeted {
        spend(run, scope, &publication.finding_id, day, inserted)
            .await
            .map_err(|error| failure(Stage::Alerts, &error))?;
    }
    Ok(Written {
        inserted,
        refused: built.refused,
        omitted: built.omitted,
        refusal,
    })
}


/// Everything between BEGIN and COMMIT: finding, alerts (a permanently refused finding writes none), run state.
pub async fn transact(
    run: &mut ExecFn<'_>,
    insert: &mut InsertFn<'_>,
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
        write_alerts(run, insert, stopped, &scope, publication).await?
    } else {
        Written {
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
    })
}


/// One finding in one transaction: `transact`, then COMMIT; any failure before it is rolled back and the window runs again. A rollback that fails or a COMMIT with an unknown outcome marks the connection `broken`.
pub async fn publish_window(
    run: &mut ExecFn<'_>,
    insert: &mut InsertFn<'_>,
    control: &mut ControlFn<'_>,
    stopped: &StoppedFn<'_>,
    publication: &Publication,
) -> Result<Published, PublishError> {
    match transact(run, insert, control, stopped, publication).await {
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
    let mut control = |sql: &'static str| -> ControlFuture<'_> { Box::pin(pg_control(client, sql, STATEMENT_DEADLINE)) };
    publish_window(&mut run, &mut insert, &mut control, stopped, publication).await
}


/// The start check: the `alerts` namespace is at this build's expected version. This service never migrates it.
pub async fn check_alerts_current(client: &Client) -> Result<(), CheckError> {
    let applied = read_applied(client, ALERTS_NAMESPACE, STATEMENT_DEADLINE)
        .await
        .map_err(CheckError::Read)?;
    let pending = plan_migrations(&applied, &ALERTS_MIGRATIONS).map_err(CheckError::Read)?;
    (pending.is_empty()).then_some(()).ok_or(CheckError::Pending { pending: pending.len() })
}
