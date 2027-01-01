use crate::common::types::TestResult;
use alerts::store::{MAX_ALERTS_PER_INSERT, MIGRATIONS};
use core_pg::migrate::{migration_deadline, MIGRATION_CLIENT_MARGIN, MIGRATION_DEADLINE};
use core_pg::query::{CLIENT_DEADLINE_MARGIN, QUERY_WINDOWS};
use core_pg::settings::{DEFAULT_CONNECT_TIMEOUT_SECS, DEFAULT_STATEMENT_TIMEOUT_SECS, MAX_DEADLINE_SECS};
use metric_alerts::fetch::{DEFAULT_TIMEOUT_MS, MAX_TIMEOUT_MS};
use metric_alerts::round::{MAX_ROUND_FIRINGS, MAX_ROUND_STATES};
use std::fs;
use std::time::Duration;


const START_READS: u64 = 4;


/// The two reads of open alerts and the close in flight when the stop is asked.
const CLOSING: u64 = 3;


const MILLIS: u64 = 1_000;


fn notes() -> Result<String, std::io::Error> {
    fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/DEPLOY.md"))
}


fn statement_cut(statement_secs: u64) -> u64 {
    u64::from(QUERY_WINDOWS) * statement_secs + CLIENT_DEADLINE_MARGIN.as_secs()
}


fn stop_bound(connect_secs: u64, statement_secs: u64, timeout_ms: u64) -> u64 {
    let recoveries = MAX_ROUND_STATES as u64;
    let stores = MAX_ROUND_FIRINGS.div_ceil(MAX_ALERTS_PER_INSERT) as u64 + CLOSING;
    connect_secs + recoveries * statement_cut(statement_secs) + timeout_ms / MILLIS + stores * statement_cut(statement_secs)
}


fn start_bound(connect_secs: u64, statement_secs: u64) -> u64 {
    let migrations = MIGRATIONS.len() as u64;
    let deadline = migration_deadline(Duration::from_secs(statement_secs)).as_secs();
    let bootstrap_cut = deadline + CLIENT_DEADLINE_MARGIN.as_secs();
    let migration_cut = deadline + MIGRATION_CLIENT_MARGIN.as_secs();
    connect_secs + (migrations + START_READS) * statement_cut(statement_secs) + bootstrap_cut + migrations * (migrations + 1) * migration_cut
}


#[test]
fn the_documented_stop_bound_is_built_from_the_code_constants() -> TestResult {
    let text = notes()?;
    let margin = CLIENT_DEADLINE_MARGIN.as_secs();
    let stores = MAX_ROUND_FIRINGS.div_ceil(MAX_ALERTS_PER_INSERT) as u64 + CLOSING;
    let formula = format!(
        "stop >= connect_timeout_secs + {MAX_ROUND_STATES} x ({QUERY_WINDOWS} x statement_timeout_secs + {margin}) + timeout_ms / 1000 + {stores} x ({QUERY_WINDOWS} x statement_timeout_secs + {margin})"
    );
    let defaults = stop_bound(DEFAULT_CONNECT_TIMEOUT_SECS, DEFAULT_STATEMENT_TIMEOUT_SECS, DEFAULT_TIMEOUT_MS);
    let ceilings = stop_bound(MAX_DEADLINE_SECS, MAX_DEADLINE_SECS, MAX_TIMEOUT_MS);
    let default_line = format!("At the defaults the stop bound is {defaults} s.");
    let ceiling_line = format!("At the ceilings the stop bound is {ceilings} s.");
    [formula, default_line, ceiling_line]
        .iter()
        .for_each(|line| assert!(text.contains(line), "DEPLOY.md lacks: {line}"));
    Ok(())
}


#[test]
fn the_documented_start_bound_is_built_from_the_code_constants() -> TestResult {
    let text = notes()?;
    let margin = CLIENT_DEADLINE_MARGIN.as_secs();
    let script_margin = MIGRATION_CLIENT_MARGIN.as_secs();
    let migration_secs = MIGRATION_DEADLINE.as_secs();
    let formula = format!(
        "start >= connect_timeout_secs + (migrations + {START_READS}) x ({QUERY_WINDOWS} x statement_timeout_secs + {margin}) + (max(statement_timeout_secs, MIGRATION_DEADLINE {migration_secs}) + {margin}) + migrations x (migrations + 1) x (max(statement_timeout_secs, MIGRATION_DEADLINE {migration_secs}) + {script_margin})"
    );
    let migrations_line = format!("migrations = {} (the embedded alerts migrations)", MIGRATIONS.len());
    let defaults = start_bound(DEFAULT_CONNECT_TIMEOUT_SECS, DEFAULT_STATEMENT_TIMEOUT_SECS);
    let ceilings = start_bound(MAX_DEADLINE_SECS, MAX_DEADLINE_SECS);
    let default_line = format!("At the defaults the start bound is {defaults} s.");
    let ceiling_line = format!("At the ceilings the start bound is {ceilings} s.");
    [formula, migrations_line, default_line, ceiling_line]
        .iter()
        .for_each(|line| assert!(text.contains(line), "DEPLOY.md lacks: {line}"));
    Ok(())
}
