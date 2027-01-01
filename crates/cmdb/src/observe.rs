use crate::error::StoreError;
use crate::model::{Event, Limits, Observation, Stored};
use crate::reconcile::find_asset;
use crate::store::{reconcile_split, ASSETS_TABLE};
use crate::stored::ObservedAsset;
use crate::types::{AttemptBound, Executor, TruthMap};
use core_api::state::DETACHED_DRAIN_SECONDS;
use core_pg::query::{CLIENT_DEADLINE_MARGIN, QUERY_WINDOWS};
use core_pg::scope::TenantScope;
use std::time::Duration;
use tokio::time::Instant;


/// The source of every observation written through the API: fixed, never a body field, so a caller cannot imitate a connector.
pub const API_SOURCE: &str = "api";


/// The name `api` is the route's: an import mapping or a direct writer using it is refused, so a machine source never looks like a human write.
pub fn is_api_source(source: &str) -> bool {
    source.trim().eq_ignore_ascii_case(API_SOURCE)
}


const CONNECT_SECONDS: u64 = 5;


const READ_SECONDS: u64 = 40;


const APPLY_SECONDS: u64 = 10;


/// The lease connect is cut here whatever `connect_timeout_secs` says.
pub const API_CONNECT_DEADLINE: Duration = Duration::from_secs(CONNECT_SECONDS);


/// The whole load and reconcile phase of one attempt.
pub const API_READ_DEADLINE: Duration = Duration::from_secs(READ_SECONDS);


/// The apply statement's own deadline, taken with the lease's when that is smaller.
pub const API_APPLY_DEADLINE: Duration = Duration::from_secs(APPLY_SECONDS);


/// The apply's client cut: core-pg waits `QUERY_WINDOWS` deadlines plus its margin.
pub fn apply_cut(apply_deadline: Duration) -> Duration {
    apply_deadline * QUERY_WINDOWS + CLIENT_DEADLINE_MARGIN
}


/// One attempt at its worst: the read phase deadline plus the apply cut.
pub fn attempt_bound() -> Duration {
    API_READ_DEADLINE + apply_cut(API_APPLY_DEADLINE)
}


/// The asset the observation matched or created, found in the stored inventory.
pub fn observed_of(stored: &Stored, observation: &Observation) -> Result<ObservedAsset, StoreError> {
    let asset = find_asset(&stored.outcome.inventory, observation).ok_or(StoreError::BadRow { table: ASSETS_TABLE })?;
    Ok(ObservedAsset {
        asset: asset.id.clone(),
        created: stored.outcome.events.iter().any(|event| matches!(event, Event::Created { .. })),
        conflicts_written: stored.outcome.conflicts.len(),
        conflicts_refused: stored.refused_conflicts.len(),
        conflicts_duplicate: stored.duplicate_conflicts.len(),
    })
}


/// A retry starts only when `elapsed + one attempt` is within the detached drain counted from the request start.
pub fn may_retry(started: Instant) -> bool {
    started.elapsed() + attempt_bound() <= Duration::from_secs(DETACHED_DRAIN_SECONDS)
}


/// The same `reconcile_stored` as every connector, with the API's bounds and an empty source-of-truth map (every cross-source difference is undecided).
pub async fn observe_stored(
    read_exec: Executor<'_, '_>,
    apply_exec: Executor<'_, '_>,
    scope: &TenantScope,
    observation: &Observation,
    started: Instant,
) -> Result<ObservedAsset, StoreError> {
    let bound = AttemptBound {
        read_deadline: Some(API_READ_DEADLINE),
        may_retry: &|| may_retry(started),
    };
    let stored = reconcile_split(read_exec, apply_exec, scope, observation, &TruthMap::new(), &Limits::default(), bound).await?;
    observed_of(&stored, observation)
}
