//! The run register of the deployments module: one row per device of one deployment at one entry digest, every statement inside one tenant.
#![cfg(unix)]


use crate::deployments_outcome::OUTCOME_CONFLICT;
use core_pg::migrate::Migration;
use core_pg::scope::TenantScope;
use patch_rollout::deploy::{failure_reason, INTERRUPTED, PROTECTED_PACKAGE_LOST, ROLLBACK_FAILED};
use patch_rollout::limits::MAX_DEPLOYMENT_DEVICES;
use patch_rollout::types::{DeviceStatus, FailureReason};
use remote_shell::error::StoreError;
use remote_shell::store::{cell, int_of, required, text_of};
use remote_shell::store_model::{Param, Statement};
use remote_shell::types::{Row, SharedStore};
use time::OffsetDateTime;


pub const MIGRATION_NAMESPACE: &str = "deployments";


pub const MIGRATIONS: [Migration; 2] = [
    Migration {
        version: "deployments_0001",
        sql: include_str!("../migrations/deployments_0001.sql"),
    },
    Migration {
        version: "deployments_0002",
        sql: include_str!("../migrations/deployments_0002.sql"),
    },
];


/// The word of a row left `issuing` past the grace: nobody knows whether its order left.
pub const INTERRUPTED_ISSUE: &str = "interrupted_issue";


/// The stored words that stop a deployment at once, whatever its failure limit: exactly those `reason_of` does not read as a common failure.
pub const STOP_WORDS: [&str; 5] = [ROLLBACK_FAILED, INTERRUPTED, PROTECTED_PACKAGE_LOST, INTERRUPTED_ISSUE, OUTCOME_CONFLICT];


/// The rows one deployment may show: the device bound of the file; one more row is read to see an excess.
pub const MAX_RUN_ROWS: usize = MAX_DEPLOYMENT_DEVICES;


/// Params `$2` deployment, `$3` digest, `$4` device, `$5` now, `$6` row cap, `$7` unconfirmed cap, `$8` failures allowed, `$9` stop words joined by commas; one short transaction under the tenant's lock.
pub const START_SQL: &str = "SELECT out_status FROM deployment_run_start($1, $2, $3, $4, $5, $6, $7, $8, $9)";


/// Params `$2` deployment, `$3` digest, on the primary key prefix.
pub const RUN_SQL: &str = "SELECT device, state, reason, sequence, started_at, issued_at, finished_at FROM deployment_runs \
    WHERE tenant = $1 AND deployment = $2 AND digest = $3 ORDER BY device LIMIT 1025";


/// Params `$2` deployment, `$3` digest, on the primary key prefix.
pub const COUNTS_SQL: &str = "SELECT state, reason, count(*) FROM deployment_runs \
    WHERE tenant = $1 AND deployment = $2 AND digest = $3 GROUP BY state, reason ORDER BY state, reason";


/// Params `$2` deployment, `$3` digest, `$4` device, `$5` sequence, `$6` issue time, `$7` expiry.
pub const ISSUED_SQL: &str = "UPDATE deployment_runs SET state = 'issued', sequence = $5, issued_at = $6, expires_at = $7 \
    WHERE tenant = $1 AND deployment = $2 AND digest = $3 AND device = $4 AND state = 'issuing' RETURNING device";


/// Params `$2` deployment, `$3` digest, `$4` device, `$5` reason: the order never left.
pub const FAILED_SQL: &str = "UPDATE deployment_runs SET state = 'failed', reason = $5 \
    WHERE tenant = $1 AND deployment = $2 AND digest = $3 AND device = $4 AND state = 'issuing' RETURNING device";


/// As `FAILED_SQL` with `$6` sequence, `$7` issue time, `$8` expiry: the order may have left.
pub const UNCONFIRMED_SQL: &str = "UPDATE deployment_runs SET state = 'failed', reason = $5, sequence = $6, issued_at = $7, expires_at = $8 \
    WHERE tenant = $1 AND deployment = $2 AND digest = $3 AND device = $4 AND state = 'issuing' RETURNING device";


/// Params `$2` deployment, `$3` digest, `$4` the latest start time still too old.
pub const INTERRUPT_SQL: &str = "UPDATE deployment_runs SET state = 'failed', reason = 'interrupted_issue' \
    WHERE tenant = $1 AND deployment = $2 AND digest = $3 AND state = 'issuing' AND started_at < $4 RETURNING device";


/// Params `$2` deployment, `$3` digest, on the primary key prefix: the orders whose outcome is not known, and the failures that still count on their device.
pub const OPEN_SQL: &str = "SELECT deployment, digest, device, state, sequence, issued_at, expires_at, started_at FROM deployment_runs \
    WHERE tenant = $1 AND deployment = $2 AND digest = $3 AND finished_at IS NULL \
    AND (state = 'issued' OR (state = 'failed' AND reason IN ('publish_unconfirmed', 'interrupted_issue'))) ORDER BY device LIMIT 1024";


/// Params `$2` deployment, `$3` digest, on the primary key prefix: the orders closed by silence, for a stop word that arrives late.
pub const LATE_SQL: &str = "SELECT deployment, digest, device, state, sequence, issued_at, expires_at, started_at FROM deployment_runs \
    WHERE tenant = $1 AND deployment = $2 AND digest = $3 AND state = 'failed' AND reason IN ('no_outcome', 'publish_unconfirmed') \
    AND finished_at IS NOT NULL ORDER BY device LIMIT 1024";


/// Params `$2` deployment, `$3` digest of the run left out, `$4` devices joined by commas, `$5` seconds after the start when an order can still leave, `$6` the latest end still too old: what other runs left on the same devices, on `deployment_runs_unconfirmed`.
pub const OLDER_SQL: &str = "SELECT deployment, digest, device, state, sequence, issued_at, expires_at, started_at FROM deployment_runs \
    WHERE (tenant || '') = $1 AND finished_at IS NULL AND (device IN (SELECT unnest(string_to_array($4, ',')))) IS TRUE AND (deployment, digest) <> ($2, $3) \
    AND (state IN ('issuing', 'issued') OR (state = 'failed' AND reason IN ('publish_unconfirmed', 'interrupted_issue'))) \
    AND coalesce(expires_at, started_at + $5) < $6 ORDER BY coalesce(expires_at, started_at + $5), device, deployment, digest LIMIT 32";


/// Params `$2` deployment, `$3` digest, `$4` device, `$5` sequence, `$6` now: only the order that was read.
pub const SUCCEEDED_SQL: &str = "UPDATE deployment_runs SET state = 'succeeded', reason = NULL, finished_at = $6 \
    WHERE tenant = $1 AND deployment = $2 AND digest = $3 AND device = $4 AND sequence = $5 \
    AND (state = 'issued' OR (state = 'failed' AND reason = 'publish_unconfirmed' AND finished_at IS NULL)) RETURNING device";


/// As `SUCCEEDED_SQL` with `$7` reason.
pub const OUTCOME_FAILED_SQL: &str = "UPDATE deployment_runs SET state = 'failed', reason = $7, finished_at = $6 \
    WHERE tenant = $1 AND deployment = $2 AND digest = $3 AND device = $4 AND sequence = $5 \
    AND (state = 'issued' OR (state = 'failed' AND reason = 'publish_unconfirmed' AND finished_at IS NULL)) RETURNING device";


/// As `OUTCOME_FAILED_SQL`, for a stop word on an order closed by silence.
pub const LATE_FAILED_SQL: &str = "UPDATE deployment_runs SET reason = $7, finished_at = $6 \
    WHERE tenant = $1 AND deployment = $2 AND digest = $3 AND device = $4 AND sequence = $5 \
    AND state = 'failed' AND reason IN ('no_outcome', 'publish_unconfirmed') AND finished_at IS NOT NULL RETURNING device";


/// Params `$2` deployment, `$3` digest, `$4` device, `$5` now: a row that stays failed, or was left `issuing`, no longer counts on its device.
pub const CLOSED_SQL: &str = "UPDATE deployment_runs SET state = 'failed', reason = coalesce(reason, 'interrupted_issue'), finished_at = $5 \
    WHERE tenant = $1 AND deployment = $2 AND digest = $3 AND device = $4 AND finished_at IS NULL \
    AND (state = 'issuing' OR (state = 'failed' AND reason IN ('publish_unconfirmed', 'interrupted_issue'))) RETURNING device";


/// One run: a deployment at one entry digest, never the file digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunKey {
    pub scope: TenantScope,
    pub deployment: String,
    pub digest: String,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunState {
    Issuing { started_at: i64 },
    Issued { sequence: u64, issued_at: OffsetDateTime },
    Succeeded { at: OffsetDateTime },
    Failed { reason: String },
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunRow {
    pub device: String,
    pub state: RunState,
}


/// The rows of one state, and of one reason when it is `failed`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateCount {
    pub state: String,
    pub reason: Option<String>,
    pub count: u64,
}


/// What the store function said of one device; only `Started` may be issued.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Start {
    Started,
    Taken,
    /// A failure already stored stops this run
    Halted,
    RowsFull,
    DeviceFull,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StartCaps {
    pub rows: i64,
    pub device: i64,
}


/// The numbers of a signed order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OrderNumbers {
    pub sequence: u64,
    pub issued_at: u64,
    pub expires_at: u64,
}


/// One order that may have run and has no recorded end. Without numbers nobody knows whether it left: it can only age.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenRun {
    pub key: RunKey,
    pub device: String,
    /// False for a row that already reads `failed`
    pub issued: bool,
    pub order: Option<OrderNumbers>,
    pub started_at: i64,
}


pub async fn ask(store: &SharedStore, key: &RunKey, sql: &'static str, more: Vec<Param>) -> Result<Vec<Row>, StoreError> {
    let params = [Param::Text(key.deployment.clone()), Param::Text(key.digest.clone())]
        .into_iter()
        .chain(more)
        .collect();
    store(key.scope.clone(), Statement { sql, params }).await
}


pub fn required_text(row: &Row, index: usize, column: &'static str) -> Result<String, StoreError> {
    text_of(required(cell(row, index, column)?, column)?, column)
}


pub fn required_int(row: &Row, index: usize, column: &'static str) -> Result<i64, StoreError> {
    int_of(required(cell(row, index, column)?, column)?, column)
}


pub fn required_time(row: &Row, index: usize, column: &'static str) -> Result<OffsetDateTime, StoreError> {
    OffsetDateTime::from_unix_timestamp(required_int(row, index, column)?).map_err(|_range| StoreError::StoredValue { field: column })
}


pub fn required_count(row: &Row, index: usize, column: &'static str) -> Result<u64, StoreError> {
    u64::try_from(required_int(row, index, column)?).map_err(|_range| StoreError::StoredValue { field: column })
}


/// A closed word: lowercase letters, digits and `_`, as the CHECK of the table; anything else is never served.
pub fn valid_reason(text: &str) -> bool {
    text.starts_with(|first: char| first.is_ascii_lowercase())
        && text
            .chars()
            .all(|character| character.is_ascii_lowercase() || character.is_ascii_digit() || character == '_')
}


pub fn required_reason(row: &Row, index: usize) -> Result<String, StoreError> {
    let reason = required_text(row, index, "reason")?;
    valid_reason(&reason).then_some(reason).ok_or(StoreError::StoredValue { field: "reason" })
}


/// Column order of `RUN_SQL`.
pub fn decode_run(row: &Row) -> Result<RunRow, StoreError> {
    const STATE: usize = 1;
    const REASON: usize = 2;
    const SEQUENCE: usize = 3;
    const STARTED_AT: usize = 4;
    const ISSUED_AT: usize = 5;
    const FINISHED_AT: usize = 6;
    let state = match required_text(row, STATE, "state")?.as_str() {
        "issuing" => RunState::Issuing {
            started_at: required_int(row, STARTED_AT, "started_at")?,
        },
        "issued" => RunState::Issued {
            sequence: required_count(row, SEQUENCE, "sequence")?,
            issued_at: required_time(row, ISSUED_AT, "issued_at")?,
        },
        "succeeded" => RunState::Succeeded {
            at: required_time(row, FINISHED_AT, "finished_at")?,
        },
        "failed" => RunState::Failed {
            reason: required_reason(row, REASON)?,
        },
        _ => Err(StoreError::StoredValue { field: "state" })?,
    };
    Ok(RunRow {
        device: required_text(row, 0, "device")?,
        state,
    })
}


/// The rows of one run, or `None` when it holds more than `MAX_RUN_ROWS`.
pub async fn read_run(store: &SharedStore, key: &RunKey) -> Result<Option<Vec<RunRow>>, StoreError> {
    let rows = ask(store, key, RUN_SQL, Vec::new()).await?;
    if rows.len() > MAX_RUN_ROWS {
        Ok(None)
    } else {
        rows.iter().map(decode_run).collect::<Result<Vec<_>, _>>().map(Some)
    }
}


/// Column order of `COUNTS_SQL`.
pub fn decode_count(row: &Row) -> Result<StateCount, StoreError> {
    const REASON: usize = 1;
    const COUNT: usize = 2;
    let reason = cell(row, REASON, "reason")?.map(|_held| required_reason(row, REASON)).transpose()?;
    Ok(StateCount {
        state: required_text(row, 0, "state")?,
        reason,
        count: required_count(row, COUNT, "count")?,
    })
}


pub async fn read_counts(store: &SharedStore, key: &RunKey) -> Result<Vec<StateCount>, StoreError> {
    ask(store, key, COUNTS_SQL, Vec::new()).await?.iter().map(decode_count).collect()
}


/// Judges the stored failures, counts the caps and inserts the row `issuing` in one committed transaction: of two calls at once, one is `Started`.
pub async fn start_run(
    store: &SharedStore,
    key: &RunKey,
    device: &str,
    now: i64,
    caps: StartCaps,
    allowed_failures: usize,
) -> Result<Start, StoreError> {
    let params = vec![
        Param::Text(device.to_owned()),
        Param::Int(now),
        Param::Int(caps.rows),
        Param::Int(caps.device),
        Param::Int(i64::try_from(allowed_failures).unwrap_or(i64::MAX)),
        Param::Text(STOP_WORDS.join(",")),
    ];
    let rows = ask(store, key, START_SQL, params).await?;
    let first = rows.first().ok_or(StoreError::BadRow { column: "out_status" })?;
    match required_text(first, 0, "out_status")?.as_str() {
        "started" => Ok(Start::Started),
        "taken" => Ok(Start::Taken),
        "halted" => Ok(Start::Halted),
        "rows_full" => Ok(Start::RowsFull),
        "device_full" => Ok(Start::DeviceFull),
        _ => Err(StoreError::StoredValue { field: "out_status" }),
    }
}


pub fn stored_number(value: u64, field: &'static str) -> Result<Param, StoreError> {
    i64::try_from(value).map(Param::Int).map_err(|_range| StoreError::OutOfRange { field })
}


pub fn order_params(numbers: &OrderNumbers) -> Result<Vec<Param>, StoreError> {
    Ok(vec![
        stored_number(numbers.sequence, "sequence")?,
        stored_number(numbers.issued_at, "issued_at")?,
        stored_number(numbers.expires_at, "expires_at")?,
    ])
}


/// True when the row was still `issuing`; false when another call moved it.
pub async fn mark_issued(store: &SharedStore, key: &RunKey, device: &str, numbers: &OrderNumbers) -> Result<bool, StoreError> {
    let params = [Param::Text(device.to_owned())].into_iter().chain(order_params(numbers)?).collect();
    Ok(!ask(store, key, ISSUED_SQL, params).await?.is_empty())
}


/// With numbers, the order may have left; without, it never did. True when the row was still `issuing`.
pub async fn mark_failed(store: &SharedStore, key: &RunKey, device: &str, reason: &str, sent: Option<&OrderNumbers>) -> Result<bool, StoreError> {
    let head = [Param::Text(device.to_owned()), Param::Text(reason.to_owned())];
    let (sql, params) = match sent {
        Some(numbers) => (UNCONFIRMED_SQL, head.into_iter().chain(order_params(numbers)?).collect()),
        None => (FAILED_SQL, head.into_iter().collect()),
    };
    Ok(!ask(store, key, sql, params).await?.is_empty())
}


/// Every row still `issuing` that started before `before` fails as `interrupted_issue`; the devices moved by this call.
pub async fn interrupt_stale(store: &SharedStore, key: &RunKey, before: i64) -> Result<Vec<String>, StoreError> {
    ask(store, key, INTERRUPT_SQL, vec![Param::Int(before)])
        .await?
        .iter()
        .map(|row| required_text(row, 0, "device"))
        .collect()
}


/// Column order of `OPEN_SQL` and `OLDER_SQL`.
pub fn decode_open(scope: &TenantScope, row: &Row) -> Result<OpenRun, StoreError> {
    const DIGEST: usize = 1;
    const DEVICE: usize = 2;
    const STATE: usize = 3;
    const SEQUENCE: usize = 4;
    const ISSUED_AT: usize = 5;
    const EXPIRES_AT: usize = 6;
    const STARTED_AT: usize = 7;
    let order = cell(row, SEQUENCE, "sequence")?
        .map(|_held| {
            Ok::<_, StoreError>(OrderNumbers {
                sequence: required_count(row, SEQUENCE, "sequence")?,
                issued_at: required_count(row, ISSUED_AT, "issued_at")?,
                expires_at: required_count(row, EXPIRES_AT, "expires_at")?,
            })
        })
        .transpose()?;
    Ok(OpenRun {
        key: RunKey {
            scope: scope.clone(),
            deployment: required_text(row, 0, "deployment")?,
            digest: required_text(row, DIGEST, "digest")?,
        },
        device: required_text(row, DEVICE, "device")?,
        issued: required_text(row, STATE, "state")? == "issued",
        order,
        started_at: required_int(row, STARTED_AT, "started_at")?,
    })
}


pub async fn read_open(store: &SharedStore, key: &RunKey) -> Result<Vec<OpenRun>, StoreError> {
    ask(store, key, OPEN_SQL, Vec::new())
        .await?
        .iter()
        .map(|row| decode_open(&key.scope, row))
        .collect()
}


pub async fn read_late(store: &SharedStore, key: &RunKey) -> Result<Vec<OpenRun>, StoreError> {
    ask(store, key, LATE_SQL, Vec::new())
        .await?
        .iter()
        .map(|row| decode_open(&key.scope, row))
        .collect()
}


/// What the other runs of these devices left behind, once their last moment (`leave_seconds` after the start when it is not known) is before `before`.
pub async fn read_older(store: &SharedStore, key: &RunKey, devices: &str, leave_seconds: i64, before: i64) -> Result<Vec<OpenRun>, StoreError> {
    let params = vec![Param::Text(devices.to_owned()), Param::Int(leave_seconds), Param::Int(before)];
    ask(store, key, OLDER_SQL, params)
        .await?
        .iter()
        .map(|row| decode_open(&key.scope, row))
        .collect()
}


/// The end of one order as its outcome was read, `None` for a success; false when another call moved the row first.
pub async fn mark_outcome(
    store: &SharedStore,
    key: &RunKey,
    device: &str,
    sequence: u64,
    now: i64,
    failure: Option<&'static str>,
) -> Result<bool, StoreError> {
    let head = [Param::Text(device.to_owned()), stored_number(sequence, "sequence")?, Param::Int(now)];
    let sql = failure.map_or(SUCCEEDED_SQL, |_reason| OUTCOME_FAILED_SQL);
    let params = head.into_iter().chain(failure.map(|reason| Param::Text(reason.to_owned()))).collect();
    Ok(!ask(store, key, sql, params).await?.is_empty())
}


/// A stop word on an order closed by silence; false when another call wrote one first.
pub async fn mark_late(store: &SharedStore, key: &RunKey, device: &str, sequence: u64, now: i64, word: &'static str) -> Result<bool, StoreError> {
    let params = vec![
        Param::Text(device.to_owned()),
        stored_number(sequence, "sequence")?,
        Param::Int(now),
        Param::Text(word.to_owned()),
    ];
    Ok(!ask(store, key, LATE_FAILED_SQL, params).await?.is_empty())
}


pub async fn mark_closed(store: &SharedStore, key: &RunKey, device: &str, now: i64) -> Result<bool, StoreError> {
    let params = vec![Param::Text(device.to_owned()), Param::Int(now)];
    Ok(!ask(store, key, CLOSED_SQL, params).await?.is_empty())
}


/// The reason the wave decision reads: an interrupted issue and two different outcomes stop at once, like an interrupted install.
pub fn reason_of(word: &str) -> FailureReason {
    match word {
        INTERRUPTED_ISSUE | OUTCOME_CONFLICT => FailureReason::Interrupted,
        other => failure_reason(other),
    }
}


/// A row still `issuing` holds its wave like an order without an answer: the number is not known yet.
pub fn status_of(state: &RunState) -> DeviceStatus {
    match state {
        RunState::Issuing { .. } => DeviceStatus::Issued {
            sequence: 0,
            issued_at: OffsetDateTime::UNIX_EPOCH,
        },
        RunState::Issued { sequence, issued_at } => DeviceStatus::Issued {
            sequence: *sequence,
            issued_at: *issued_at,
        },
        RunState::Succeeded { at } => DeviceStatus::Succeeded { at: *at },
        RunState::Failed { reason } => DeviceStatus::Failed { reason: reason_of(reason) },
    }
}
