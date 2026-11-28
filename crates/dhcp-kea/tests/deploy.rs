#[path = "common/types.rs"]
mod types;


use alerts::store::MAX_ALERTS_PER_INSERT;
use core_pg::query::{CLIENT_DEADLINE_MARGIN, QUERY_WINDOWS};
use core_pg::settings::DEFAULT_CONNECT_TIMEOUT_SECS;
use dhcp_kea::alerting::{MAX_LOOKUP_CHUNKS, MAX_UNKNOWN_PER_RUN};
use dhcp_kea::follow::MAX_LINES_PER_POLL;
use dhcp_kea::history::MAX_HISTORY_BATCH;
use dhcp_kea::serve::{MAX_DEADLINE_SECONDS, MAX_ROUNDS, MIN_INTERVAL_SECONDS};
use std::fs;
use types::TestResult;


const SECONDS_PER_YEAR: u64 = 31_536_000;


const EXAMPLE_DEADLINE_SECONDS: u64 = 30;


const PRESSURE_ALERTS: u64 = 1;


const CURSOR_READS: u64 = 1;


const LOSS_INSERTS: u64 = 1;


const CURSOR_WRITES: u64 = 1;


fn deploy() -> Result<String, std::io::Error> {
    fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/DEPLOY.md"))
}


fn round_statements() -> u64 {
    let history = MAX_LINES_PER_POLL.div_ceil(MAX_HISTORY_BATCH) as u64;
    let inserts = MAX_UNKNOWN_PER_RUN.div_ceil(MAX_ALERTS_PER_INSERT) as u64;
    history + PRESSURE_ALERTS + CURSOR_READS + MAX_LOOKUP_CHUNKS as u64 + inserts + LOSS_INSERTS + CURSOR_WRITES
}


fn round_bound(connect_secs: u64, deadline_secs: u64) -> u64 {
    let cut = u64::from(QUERY_WINDOWS) * deadline_secs + CLIENT_DEADLINE_MARGIN.as_secs();
    connect_secs + round_statements() * cut
}


#[test]
fn the_deploy_doc_states_the_formula_the_statement_count_and_both_worked_bounds() -> TestResult {
    let text = deploy()?;
    assert!(text.contains("TimeoutStopSec >= connect_timeout_secs + statements x (2 x statement_deadline_seconds + 5)"));
    assert!(text.contains(&format!("statements = {}:", round_statements())), "{}", round_statements());
    let example = round_bound(DEFAULT_CONNECT_TIMEOUT_SECS, EXAMPLE_DEADLINE_SECONDS);
    let ceiling = round_bound(DEFAULT_CONNECT_TIMEOUT_SECS, MAX_DEADLINE_SECONDS);
    assert!(text.contains(&format!("the bound is {example} s")), "{example}");
    assert!(text.contains(&format!("it is {ceiling} s")), "{ceiling}");
    assert!(text.contains(&format!(
        "(a poll reads at most {MAX_LINES_PER_POLL} lines, stored in groups of {MAX_HISTORY_BATCH})"
    )));
    assert!(text.contains(&format!("at most {MAX_UNKNOWN_PER_RUN}, in batches of {MAX_ALERTS_PER_INSERT}")));
    assert!(text.contains(&format!("{MAX_LOOKUP_CHUNKS} already-alerted lookups")));
    assert!(text.contains(&format!("the setting is 1 to {MAX_DEADLINE_SECONDS}")));
    Ok(())
}


#[test]
fn the_deploy_doc_names_the_stop_behaviour_the_unit_advice_and_the_round_cap() -> TestResult {
    let text = deploy()?;
    for needle in [
        "never cuts a round",
        "second interrupt ignored",
        "round_cap_reached",
        "exit code 3",
        "SIGKILL",
        "exits 0 without a round",
    ] {
        assert!(text.contains(needle), "{needle}");
    }
    assert!(text.contains(&format!("after {MAX_ROUNDS} rounds")), "{MAX_ROUNDS}");
    let years = MAX_ROUNDS as u64 * MIN_INTERVAL_SECONDS / SECONDS_PER_YEAR;
    assert!(text.contains(&format!("more than {years} years")), "{years}");
    Ok(())
}
