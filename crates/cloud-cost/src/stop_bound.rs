use crate::alerting::insert_count;
use crate::budget::{MAX_BUDGETS, MAX_THRESHOLDS};
use crate::listing::MAX_LIST_PAGES_PER_ROUND;
use crate::month::MAX_MONTHS_PER_ROUND;
use alerts::store::MIGRATIONS;
use core_pg::migrate::{migration_deadline, MIGRATION_CLIENT_MARGIN};
use core_pg::query::{CLIENT_DEADLINE_MARGIN, QUERY_WINDOWS};
use std::time::Duration;


pub const MS_PER_SECOND: u64 = 1000;


/// PostgreSQL connections opened at start: the ledger executor and the alert store.
pub const CONNECTIONS_AT_START: u64 = 2;


/// Statements of one source before its first object: read the cursor, write the cursor, sync the seen table.
pub const PREAMBLE_STATEMENTS: u64 = 3;


/// Ledger statements of one object: state, latest lookup, then the ledger row, and a refusal row when that write failed.
pub const OBJECT_STATEMENTS: u64 = 4;


/// Reads of one month: total, account and service, tag; each under one `timeout_ms` deadline.
pub const READS_PER_MONTH: u64 = 3;


/// Reads of the migration runner outside the pending migrations: isolation, record shape, applied records, search paths.
pub const MIGRATE_READS: u64 = 4;


pub const MAX_DAYS_IN_MONTH: usize = 31;


/// The most alerts one round can build: every budget, each threshold and each day of the month, for every month of the round.
pub const MAX_ALERTS_PER_ROUND: usize = MAX_MONTHS_PER_ROUND * MAX_BUDGETS * (MAX_THRESHOLDS + MAX_DAYS_IN_MONTH);


/// The settings that decide how long a stop can wait; `months` and `alerts` are the round's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StopBoundInputs {
    pub connect_secs: u64,
    pub statement_secs: u64,
    pub source_timeout_ms: u64,
    pub load_timeout_ms: u64,
    pub months: usize,
    pub alerts: usize,
}


/// Worst waits in whole seconds: the start, the fetch (one source preamble or one object), the evaluation, and the total a stop can wait.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StopBound {
    pub start_secs: u64,
    pub fetch_secs: u64,
    pub evaluation_secs: u64,
    pub total_secs: u64,
}


pub fn secs_to_ms(secs: u64) -> u64 {
    secs.saturating_mul(MS_PER_SECOND)
}


pub fn duration_ms(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}


pub fn times(count: u64, each_ms: u64) -> u64 {
    count.saturating_mul(each_ms)
}


/// One `run_query` of core-pg: `QUERY_WINDOWS` statement windows plus the client margin.
pub fn query_ms(statement_secs: u64) -> u64 {
    times(u64::from(QUERY_WINDOWS), secs_to_ms(statement_secs)).saturating_add(duration_ms(CLIENT_DEADLINE_MARGIN))
}


/// One `execute_script` of core-pg: the deadline plus the client margin.
pub fn script_ms(deadline_ms: u64) -> u64 {
    deadline_ms.saturating_add(duration_ms(CLIENT_DEADLINE_MARGIN))
}


/// Start: both connections, `LEDGER_DDL` as a script, then the alert migrations as core-pg runs them (the bootstrap script under the migration deadline, `MIGRATE_READS` queries, each pending migration under the deadline plus its margin).
pub fn start_ms(inputs: &StopBoundInputs) -> u64 {
    let limit = duration_ms(migration_deadline(Duration::from_secs(inputs.statement_secs)));
    let one_migration = limit.saturating_add(duration_ms(MIGRATION_CLIENT_MARGIN));
    let migrate = script_ms(limit)
        .saturating_add(times(MIGRATE_READS, query_ms(inputs.statement_secs)))
        .saturating_add(times(MIGRATIONS.len() as u64, one_migration));
    times(CONNECTIONS_AT_START, secs_to_ms(inputs.connect_secs))
        .saturating_add(script_ms(secs_to_ms(inputs.statement_secs)))
        .saturating_add(migrate)
}


/// Fetch: the larger of one source's preamble (its queries and every listing page under the source timeout) and one object (its queries, the download and one load under the load deadline).
pub fn fetch_ms(inputs: &StopBoundInputs) -> u64 {
    let query = query_ms(inputs.statement_secs);
    let preamble = times(PREAMBLE_STATEMENTS, query).saturating_add(times(MAX_LIST_PAGES_PER_ROUND as u64, inputs.source_timeout_ms));
    let object = times(OBJECT_STATEMENTS, query)
        .saturating_add(inputs.source_timeout_ms)
        .saturating_add(inputs.load_timeout_ms);
    preamble.max(object)
}


/// Evaluation: three reads per month, each under the load deadline, then `ceil(alerts / MAX_ALERTS_PER_INSERT)` inserts, each one `run_query`.
pub fn evaluation_ms(inputs: &StopBoundInputs) -> u64 {
    let reads = times((inputs.months as u64).saturating_mul(READS_PER_MONTH), inputs.load_timeout_ms);
    reads.saturating_add(times(insert_count(inputs.alerts) as u64, query_ms(inputs.statement_secs)))
}


pub fn ceil_secs(ms: u64) -> u64 {
    ms.div_ceil(MS_PER_SECOND)
}


/// The longest a stop waits: the start when the stop comes before the first round, else the fetch unit in flight plus the whole evaluation (a stop never cuts a load or a read).
pub fn stop_bound(inputs: &StopBoundInputs) -> StopBound {
    let (start, fetch, evaluation) = (start_ms(inputs), fetch_ms(inputs), evaluation_ms(inputs));
    StopBound {
        start_secs: ceil_secs(start),
        fetch_secs: ceil_secs(fetch),
        evaluation_secs: ceil_secs(evaluation),
        total_secs: ceil_secs(start.max(fetch.saturating_add(evaluation))),
    }
}
