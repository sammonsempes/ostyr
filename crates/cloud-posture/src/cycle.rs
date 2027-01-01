use crate::error::StoreError;
use crate::model::{Cluster, Declarations, Findings};
use crate::settings::MODULE;
use crate::store::{replace_run_limited, MAX_RUN_DOC_BYTES};
use crate::types::{ElapsedFn, Executor, MicrosFn, ScanFn, SnapshotFn, StopFn};
use core_audit::model::{Actor, ActorKind, NewEntry, Outcome};
use core_audit::tenant::AUDIT_TENANT;
use core_config::reload::{bounded_parameter, fresh_request_id, RELOAD_DECLARED_KEYS};
use core_config::types::SharedAuditFn;
use core_pg::scope::TenantScope;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;
use time::OffsetDateTime;
use tracing::warn;


pub const CYCLE_ACTION: &str = "posture.scan";


pub const CYCLE_DECLARED_KEYS: [&str; 7] = ["result", "account", "run_id", "stored", "store_refused", "duplicate", "reason"];


pub const MAX_LISTED_ACCOUNTS: usize = 1_024;


pub const MAX_STALE_NAMED: usize = 64;


/// `$1` tenant, `$2` the row limit: the stored run rows of the tenant, at most one per account.
pub const STORED_SQL: &str = "SELECT account, coalesce(finished_micros::text, '') FROM cloud_posture_runs WHERE tenant = $1 ORDER BY account \
                              LIMIT $2::text::bigint";


/// `$1` tenant, `$2` a JSON array of the declared accounts (at most the declared count): their stored run rows, never cut by the listing limit.
pub const SEED_SQL: &str = "SELECT account, coalesce(finished_micros::text, '') FROM cloud_posture_runs WHERE tenant = $1 AND account IN \
                            (SELECT jsonb_array_elements_text($2::text::jsonb)) ORDER BY account";


/// What survives from one cycle to the next: where the next cycle starts and the last finish time given to each declared account.
#[derive(Debug, Default)]
pub struct CycleState {
    pub start: usize,
    pub last_finish: BTreeMap<String, u64>,
}


/// Everything a cycle uses, injected: the scan, the snapshot, the store, the audit and both clocks.
pub struct CycleInput<'a, 'b> {
    pub scope: &'a TenantScope,
    pub exec: Executor<'a, 'b>,
    pub scan: &'a ScanFn<'a>,
    pub snapshot: &'a SnapshotFn<'a>,
    pub audit: &'a SharedAuditFn,
    pub now_micros: &'a MicrosFn<'a>,
    pub elapsed: &'a ElapsedFn<'a>,
    pub stopped: &'a StopFn<'a>,
    pub budget: Duration,
    pub deadline: Duration,
}


/// What one cycle did; `not_run` and `stale` hold the names that were left out or no longer declared.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct CycleReport {
    pub stored: usize,
    pub failed: usize,
    pub discarded: usize,
    pub not_run: Vec<String>,
    pub stale: Vec<String>,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClusterResult {
    Stored,
    Failed,
    Discarded,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredRun {
    pub account: String,
    pub finished_micros: Option<u64>,
}


/// The keys the audit log of the service declares: the reload engine's and the cycle's.
pub fn declared_keys() -> Vec<&'static str> {
    RELOAD_DECLARED_KEYS.iter().chain(CYCLE_DECLARED_KEYS.iter()).copied().collect()
}


pub fn cycle_entry(target: &str, outcome: Outcome, parameters: &[(&str, String)]) -> NewEntry {
    NewEntry {
        timestamp: OffsetDateTime::now_utc(),
        actor: Actor {
            kind: ActorKind::System,
            id: MODULE.to_owned(),
        },
        tenant: AUDIT_TENANT.to_owned(),
        module: MODULE.to_owned(),
        action: CYCLE_ACTION.to_owned(),
        target: target.to_owned(),
        outcome,
        request_id: fresh_request_id(),
        justification: None,
        parameters: parameters
            .iter()
            .map(|(key, value)| ((*key).to_owned(), bounded_parameter(key, value)))
            .collect(),
    }
}


/// A record the log refuses is logged, never dropped silently.
pub fn record(input: &CycleInput<'_, '_>, target: &str, outcome: Outcome, parameters: &[(&str, String)]) {
    if let Err(error) = (input.audit)(cycle_entry(target, outcome, parameters)) {
        warn!(?error, "the posture audit record was not written");
    }
}


/// `max(now, previous + 1)`: strictly above the last finish time given to the account.
pub fn next_finish(previous: Option<u64>, now: u64) -> u64 {
    previous.map_or(now, |last| now.max(last.saturating_add(1)))
}


/// True when the same name, context and kubeconfig file are declared in `declarations`.
pub fn still_declared(declarations: &Declarations, cluster: &Cluster) -> bool {
    declarations
        .clusters
        .iter()
        .any(|declared| declared.name == cluster.name && declared.context == cluster.context && declared.kubeconfig_file == cluster.kubeconfig_file)
}


/// True when a scan started now, running to its deadline, still ends inside the budget.
pub fn fits_budget(elapsed: Duration, deadline: Duration, budget: Duration) -> bool {
    elapsed.saturating_add(deadline) <= budget
}


/// The index the rotation starts at; no clusters starts at 0.
pub fn rotation_offset(start: usize, count: usize) -> usize {
    start.checked_rem(count).unwrap_or(0)
}


pub fn report_failure(input: &CycleInput<'_, '_>, cluster: &Cluster, outcome: Outcome, result: &str, reason: &str) {
    let name = cluster.name.as_str();
    warn!(name, result, reason, "posture cluster not stored");
    record(
        input,
        name,
        outcome,
        &[
            ("result", result.to_owned()),
            ("account", cluster.context.clone()),
            ("reason", reason.to_owned()),
        ],
    );
}


/// Stores one scan after re-checking under the snapshot in force now that the cluster is still declared.
pub async fn store_findings(input: &CycleInput<'_, '_>, state: &mut CycleState, cluster: &Cluster, findings: Findings) -> ClusterResult {
    if findings.account != cluster.context {
        report_failure(
            input,
            cluster,
            Outcome::Failure,
            "failed",
            "the scan holds another account than the declared one",
        );
        ClusterResult::Failed
    } else if !still_declared(&(input.snapshot)(), cluster) {
        report_failure(
            input,
            cluster,
            Outcome::Denied,
            "discarded",
            "the cluster is no longer declared as scanned",
        );
        ClusterResult::Discarded
    } else {
        let finish = next_finish(state.last_finish.get(&cluster.context).copied(), (input.now_micros)());
        state.last_finish.insert(cluster.context.clone(), finish);
        let run_id = format!("run-{finish}");
        match replace_run_limited(input.exec, input.scope, &findings, &run_id, finish, MAX_RUN_DOC_BYTES).await {
            Ok(outcome) => {
                record(
                    input,
                    &cluster.name,
                    Outcome::Success,
                    &[
                        ("result", "stored".to_owned()),
                        ("account", cluster.context.clone()),
                        ("run_id", run_id),
                        ("stored", outcome.stored.to_string()),
                        ("store_refused", outcome.store_refused.to_string()),
                        ("duplicate", outcome.duplicate.to_string()),
                    ],
                );
                ClusterResult::Stored
            }
            Err(error) => {
                report_failure(input, cluster, Outcome::Failure, "failed", &error.to_string());
                ClusterResult::Failed
            }
        }
    }
}


pub async fn run_cluster(input: &CycleInput<'_, '_>, state: &mut CycleState, cluster: &Cluster) -> ClusterResult {
    match (input.scan)(cluster) {
        Ok(findings) => store_findings(input, state, cluster, findings).await,
        Err(error) => {
            report_failure(input, cluster, Outcome::Failure, "failed", &error.to_string());
            ClusterResult::Failed
        }
    }
}


pub fn stored_run_of(row: &[String]) -> Option<StoredRun> {
    match row {
        [account, finished] => {
            let finished_micros = finished.parse().ok();
            if finished_micros.is_none() && !finished.is_empty() {
                warn!("a stored finish time is unreadable and counts as none");
            }
            Some(StoredRun {
                account: account.clone(),
                finished_micros,
            })
        }
        _other => None,
    }
}


/// The tenant's stored run rows, at most `MAX_LISTED_ACCOUNTS`; a longer listing or a row of another shape is logged.
pub async fn list_stored(input: &CycleInput<'_, '_>) -> Result<Vec<StoredRun>, StoreError> {
    let limit = (MAX_LISTED_ACCOUNTS + 1).to_string();
    let rows = (input.exec)(input.scope.clone(), STORED_SQL, vec![limit]).await?;
    let kept = rows.iter().take(MAX_LISTED_ACCOUNTS).collect::<Vec<_>>();
    let runs = kept.iter().filter_map(|row| stored_run_of(row)).collect::<Vec<_>>();
    let listed = rows.len();
    let malformed = kept.len() - runs.len();
    if listed > MAX_LISTED_ACCOUNTS {
        warn!(listed, "the stored run listing is cut, accounts beyond it are not checked for staleness");
    }
    if malformed > 0 {
        warn!(malformed, "stored run rows of an unknown shape were skipped");
    }
    Ok(runs)
}


/// The stored run rows of the declared accounts only, so a declared account behind many stale ones is still seeded.
pub async fn list_declared(input: &CycleInput<'_, '_>, declared: &BTreeSet<&str>) -> Result<Vec<StoredRun>, StoreError> {
    let accounts = Value::Array(declared.iter().map(|account| Value::String((*account).to_owned())).collect()).to_string();
    let rows = (input.exec)(input.scope.clone(), SEED_SQL, vec![accounts]).await?;
    Ok(rows.iter().filter_map(|row| stored_run_of(row)).collect())
}


/// Each declared account takes the later of its in-process and stored finish time; undeclared accounts leave the state.
pub fn seed_finish_times(state: &mut CycleState, runs: &[StoredRun], declared: &BTreeSet<&str>) {
    state.last_finish.retain(|account, _| declared.contains(account.as_str()));
    runs.iter()
        .filter(|run| declared.contains(run.account.as_str()))
        .filter_map(|run| run.finished_micros.map(|finished| (run.account.clone(), finished)))
        .for_each(|(account, finished)| {
            let slot = state.last_finish.entry(account).or_insert(finished);
            *slot = (*slot).max(finished);
        });
}


/// Every stored account that is no longer declared; never deleted here.
pub fn stale_accounts(runs: &[StoredRun], declared: &BTreeSet<&str>) -> Vec<String> {
    runs.iter()
        .filter(|run| !declared.contains(run.account.as_str()))
        .map(|run| run.account.clone())
        .collect()
}


/// One `warn!` and one audit line per stale account, at most `MAX_STALE_NAMED`; the rest is counted.
pub fn name_stale(input: &CycleInput<'_, '_>, stale: &[String]) {
    stale.iter().take(MAX_STALE_NAMED).for_each(|account| {
        warn!(account = account.as_str(), "a stored account is no longer declared and is kept");
        record(
            input,
            account,
            Outcome::Success,
            &[("result", "stale".to_owned()), ("account", account.clone())],
        );
    });
    let omitted = stale.len().saturating_sub(MAX_STALE_NAMED);
    if omitted > 0 {
        warn!(omitted, "more stored accounts are no longer declared than are named");
    }
}


pub fn name_not_run(input: &CycleInput<'_, '_>, cluster: &Cluster) {
    report_failure(
        input,
        cluster,
        Outcome::Failure,
        "not_run",
        "the cycle budget was spent before this cluster",
    );
}


/// Seeds the finish times from the declared accounts' stored rows; a failed read is named and the cycle goes on.
pub async fn seed_declared(input: &CycleInput<'_, '_>, state: &mut CycleState, declared: &BTreeSet<&str>) {
    match list_declared(input, declared).await {
        Ok(runs) => seed_finish_times(state, &runs, declared),
        Err(error) => {
            let reason = error.to_string();
            warn!(reason, "the stored finish times could not be read");
            record(
                input,
                MODULE,
                Outcome::Failure,
                &[("result", "seed_failed".to_owned()), ("reason", reason)],
            );
        }
    }
}


/// The stale accounts of the tenant; a failed listing is named and the cycle goes on.
pub async fn check_stored(input: &CycleInput<'_, '_>, state: &mut CycleState, declared: &BTreeSet<&str>) -> Vec<String> {
    seed_declared(input, state, declared).await;
    match list_stored(input).await {
        Ok(runs) => {
            let stale = stale_accounts(&runs, declared);
            name_stale(input, &stale);
            stale
        }
        Err(error) => {
            let reason = error.to_string();
            warn!(reason, "the stored runs could not be listed");
            record(
                input,
                MODULE,
                Outcome::Failure,
                &[("result", "list_failed".to_owned()), ("reason", reason)],
            );
            Vec::new()
        }
    }
}


/// One cycle over the clusters declared now, from the rotating start, each started only while its deadline fits the budget and no stop was requested.
pub async fn run_cycle(input: &CycleInput<'_, '_>, state: &mut CycleState) -> CycleReport {
    let declarations = (input.snapshot)();
    let declared = declarations
        .clusters
        .iter()
        .map(|cluster| cluster.context.as_str())
        .collect::<BTreeSet<_>>();
    let stale = check_stored(input, state, &declared).await;
    let count = declarations.clusters.len();
    let offset = rotation_offset(state.start, count);
    let mut report = CycleReport {
        stale,
        ..CycleReport::default()
    };
    let mut attempted = 0;
    for cluster in declarations
        .clusters
        .iter()
        .cycle()
        .skip(offset)
        .take(count)
        .take_while(|_| !(input.stopped)())
    {
        if fits_budget((input.elapsed)(), input.deadline, input.budget) {
            attempted += 1;
            match run_cluster(input, state, cluster).await {
                ClusterResult::Stored => report.stored += 1,
                ClusterResult::Failed => report.failed += 1,
                ClusterResult::Discarded => report.discarded += 1,
            }
        } else {
            name_not_run(input, cluster);
            report.not_run.push(cluster.name.clone());
        }
    }
    state.start = rotation_offset(offset + attempted, count);
    report
}
