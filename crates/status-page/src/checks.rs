//! Component states from the `ostyr.synthetic.check.up` samples of the metrics store: the plan, the query, the reader thread and the derivation.


use crate::derive::{derive_states, MAX_CHECK_RESULTS};
use crate::error::StateFault;
use crate::model::{CheckResult, PageConfig, ServiceState, StateFetcher, StatePair, DEFAULT_LIMITS};
use crate::types::StateConnectFn;
use core_pg::scope::{tenant_of, TenantScope};
use metric_alerts::fetch::{agent_for, load_fetch_settings, read_key, request_points, SeriesData};
use metric_alerts::query::{label_clauses, time_column, MetricQuery};
use metric_alerts::token::is_token;
use siem_schema::identifier::quote_identifier;
use siem_schema::metrics::{table_name, MetricsTable};
use siem_schema::schema::TENANT_COLUMN;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::oneshot;


pub const METRIC_NAME: &str = "ostyr.synthetic.check.up";


pub const LABEL_CHECK: &str = "check";


pub const LABEL_LOCATION: &str = "location";


pub const UP_VALUE: f64 = 1.0;


pub const MAX_LOCATIONS: usize = 16;


pub const MAX_LOCATION_BYTES: usize = 64;


pub const MAX_STATE_QUERIES: usize = 64;


pub const MAX_STATE_WINDOW_SECONDS: u32 = 86_400;


pub const MAX_RECOVER_AFTER: u32 = 100;


pub const MAX_STATE_QUERY_MS: u64 = 5_000;


pub const MAX_STATE_ROUND_MS: u64 = 30_000;


pub const READER_STACK_BYTES: usize = 2_097_152;


pub const DIGEST_MARK: char = '#';


pub const DIGEST_HEX_CHARS: usize = 64;


pub const MILLIS_PER_SECOND: u64 = 1000;


/// A check id as synthetic-checks stores it in the `check` label: a token, or `#` and the full lowercase SHA-256.
pub fn is_stored_check(text: &str) -> bool {
    is_token(text)
        || text.strip_prefix(DIGEST_MARK).is_some_and(|hex| {
            hex.len() == DIGEST_HEX_CHARS
                && hex
                    .chars()
                    .all(|character| character.is_ascii_digit() || ('a'..='f').contains(&character))
        })
}


/// ASCII letters, digits, `.`, `_` and `-`, never a leading `-`, at most `MAX_LOCATION_BYTES`: a stricter subset of the runner location grammar.
pub fn is_location(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= MAX_LOCATION_BYTES
        && !text.starts_with('-')
        && text
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || matches!(character, '.' | '_' | '-'))
}


/// One pair per (check named by a rule, declared location): the widest window and the most samples any rule on that check needs.
pub fn state_plan(config: &PageConfig) -> Vec<StatePair> {
    let needs: BTreeMap<&str, (u32, u32)> = config
        .components
        .iter()
        .filter_map(|component| component.rule.as_ref())
        .flat_map(|rule| {
            rule.checks
                .iter()
                .map(|check| (check.as_str(), (rule.window_seconds, rule.recover_after)))
        })
        .fold(BTreeMap::new(), |mut grouped, (check, (window, recover))| {
            let entry = grouped.entry(check).or_insert((0, 0));
            *entry = (entry.0.max(window), entry.1.max(recover));
            grouped
        });
    needs
        .iter()
        .flat_map(|(check, (window, recover))| {
            config.locations.iter().map(move |location| StatePair {
                check: (*check).to_owned(),
                location: location.clone(),
                window: u64::from(*window),
                limit: u64::from(*recover),
            })
        })
        .collect()
}


/// Raw table, one second buckets, `if(countIf(NOT isFinite(value)) > 0, nan, min(value))` so a failed or non-finite sample wins its second; tenant, metric, both labels, bounds and the limit are parameters only.
pub fn state_query(scope: &TenantScope, pair: &StatePair, now: u64) -> Result<MetricQuery, StateFault> {
    let table = MetricsTable::Raw;
    let labels = [
        (LABEL_CHECK.to_owned(), pair.check.clone()),
        (LABEL_LOCATION.to_owned(), pair.location.clone()),
    ];
    let (clauses, label_params) = label_clauses(&labels).map_err(|_refused| StateFault::Query)?;
    let name = quote_identifier(table_name(table)).map_err(|_refused| StateFault::Query)?;
    let time = quote_identifier(time_column(table)).map_err(|_refused| StateFault::Query)?;
    let tenant_column = quote_identifier(TENANT_COLUMN).map_err(|_refused| StateFault::Query)?;
    let sql = format!(
        "SELECT toUnixTimestamp({time}) AS `ts`, if(countIf(NOT isFinite(`value`)) > 0, nan, min(`value`)) AS `value`\nFROM {name}\nWHERE {tenant_column} = {{tenant:String}}\n    AND `metric` = {{metric:String}}\n    AND {time} > toDateTime64({{from:UInt64}}, 3, 'UTC')\n    AND {time} < toDateTime64({{to:UInt64}}, 3, 'UTC')\n{}GROUP BY `ts`\nORDER BY `ts` DESC\nLIMIT {{limit:UInt64}}\n",
        clauses.concat()
    );
    let base = vec![
        ("tenant".to_owned(), tenant_of(scope).to_owned()),
        ("metric".to_owned(), METRIC_NAME.to_owned()),
        ("from".to_owned(), now.saturating_sub(pair.window).to_string()),
        ("to".to_owned(), now.saturating_add(1).to_string()),
        ("limit".to_owned(), pair.limit.to_string()),
    ];
    Ok(MetricQuery {
        sql,
        params: [base, label_params].concat(),
        table,
    })
}


/// A finite point equal to `UP_VALUE` passes; every other value and every non-finite bucket is a failed sample; a time outside `i64` refuses the read.
pub fn results_of(tenant: &str, pair: &StatePair, data: &SeriesData) -> Result<Vec<CheckResult>, StateFault> {
    let result_at = |ts: u64, passed: bool| {
        i64::try_from(ts)
            .map(|at| CheckResult {
                tenant: tenant.to_owned(),
                check: pair.check.clone(),
                location: pair.location.clone(),
                at,
                passed,
            })
            .map_err(|_range| StateFault::Timestamp)
    };
    data.points
        .iter()
        .map(|(ts, value)| result_at(*ts, *value == UP_VALUE))
        .chain(data.non_finite.iter().map(|bucket| result_at(bucket.ts, false)))
        .collect()
}


/// The queries of one round, run in order: the stop flag and the round budget are checked before each one, and the samples read are capped.
pub fn collect(
    connect: &StateConnectFn,
    scope: &TenantScope,
    plan: &[StatePair],
    now: u64,
    stop: &AtomicBool,
) -> Result<Vec<CheckResult>, StateFault> {
    let fetcher = connect()?;
    let budget = Duration::from_millis(MAX_STATE_ROUND_MS);
    plan.iter().try_fold(Vec::new(), |mut results, pair| {
        if stop.load(Ordering::SeqCst) {
            Err(StateFault::Stopped)
        } else if (fetcher.elapsed)() >= budget {
            Err(StateFault::Budget)
        } else {
            let query = state_query(scope, pair, now)?;
            let data = (fetcher.fetch)(&query, Duration::from_millis(MAX_STATE_QUERY_MS))?;
            results.extend(results_of(tenant_of(scope), pair, &data)?);
            if results.len() >= MAX_CHECK_RESULTS {
                Err(StateFault::Capacity)
            } else {
                Ok(results)
            }
        }
    })
}


/// Sets the stop flag when the round future is dropped (an abort, the service stopping), so the reader thread sends no further query.
pub struct StopOnDrop(pub Arc<AtomicBool>);


impl Drop for StopOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}


/// A dedicated thread, never `spawn_blocking`, so a hung query never holds the process exit.
pub fn spawn_reader(stack_bytes: usize, work: Box<dyn FnOnce() + Send>) -> Result<(), StateFault> {
    std::thread::Builder::new()
        .name("status-checks".to_owned())
        .stack_size(stack_bytes)
        .spawn(work)
        .map(|_handle| ())
        .map_err(|_refused| StateFault::Thread)
}


/// Hands the round's outcome to the awaiting round; a round already dropped is logged at debug.
pub fn deliver(sender: oneshot::Sender<Result<Vec<CheckResult>, StateFault>>, outcome: Result<Vec<CheckResult>, StateFault>) {
    if sender.send(outcome).is_err() {
        tracing::debug!("the round was dropped before its reader finished");
    }
}


/// The samples of one round through `connect`, read off the runtime on their own thread.
pub async fn read_results(
    connect: &StateConnectFn,
    scope: &TenantScope,
    plan: Vec<StatePair>,
    now: u64,
    stack_bytes: usize,
) -> Result<Vec<CheckResult>, StateFault> {
    let stop = Arc::new(AtomicBool::new(false));
    let _stop_on_drop = StopOnDrop(Arc::clone(&stop));
    let (sender, receiver) = oneshot::channel();
    let (reader_connect, reader_scope) = (Arc::clone(connect), scope.clone());
    spawn_reader(
        stack_bytes,
        Box::new(move || deliver(sender, collect(&reader_connect, &reader_scope, &plan, now, &stop))),
    )?;
    delivered(receiver).await
}


/// What the reader thread sent; a thread that ended without sending (its sender dropped) is a `Thread` fault.
pub async fn delivered(receiver: oneshot::Receiver<Result<Vec<CheckResult>, StateFault>>) -> Result<Vec<CheckResult>, StateFault> {
    receiver.await.map_err(|_dropped| StateFault::Thread)?
}


/// Component states for one round: the samples read, then `derive_states` with no override store and the round's own clock.
pub async fn read_states(config: &PageConfig, scope: &TenantScope, connect: &StateConnectFn, now: i64) -> Result<Vec<ServiceState>, StateFault> {
    let seconds = u64::try_from(now).map_err(|_range| StateFault::Timestamp)?;
    let results = read_results(connect, scope, state_plan(config), seconds, READER_STACK_BYTES).await?;
    derive_states(config, &results, &[], now, &DEFAULT_LIMITS).map_err(|_refused| StateFault::Derive)
}


pub const FAULTS: [StateFault; 9] = [
    StateFault::Settings,
    StateFault::Query,
    StateFault::Fetch,
    StateFault::Timestamp,
    StateFault::Capacity,
    StateFault::Budget,
    StateFault::Stopped,
    StateFault::Thread,
    StateFault::Derive,
];


/// The number a fault is remembered by between rounds (its place in `FAULTS` plus one); 0 is a good round.
pub fn fault_code(fault: Option<StateFault>) -> u8 {
    fault
        .and_then(|seen| FAULTS.iter().position(|known| *known == seen))
        .map_or(0, |index| u8::try_from(index + 1).unwrap_or(u8::MAX))
}


/// The fault when it differs from the previous round's (so it is logged once per change); remembers the round's either way.
pub fn fault_news(seen: &AtomicU8, fault: Option<StateFault>) -> Option<StateFault> {
    let code = fault_code(fault);
    let changed = seen.swap(code, Ordering::SeqCst) != code;
    fault.filter(|_fault| changed)
}


/// The fetch settings file is read afresh at every round; the CA, the password and the agent with it.
pub fn connect_fetcher(path: &Path) -> Result<StateFetcher, StateFault> {
    let settings = load_fetch_settings(path).map_err(|_refused| StateFault::Settings)?;
    let agent = agent_for(&settings).map_err(|_refused| StateFault::Settings)?;
    let password = read_key(&settings).map_err(|_refused| StateFault::Settings)?;
    let cap = Duration::from_millis(settings.timeout_ms);
    let started = Instant::now();
    Ok(StateFetcher {
        fetch: Box::new(move |query, limit| {
            request_points(&agent, &settings, &password, query, limit.min(cap)).map_err(|_refused| StateFault::Fetch)
        }),
        elapsed: Box::new(move || started.elapsed()),
    })
}


pub fn connect_checks(path: PathBuf) -> StateConnectFn {
    Arc::new(move || connect_fetcher(&path))
}
