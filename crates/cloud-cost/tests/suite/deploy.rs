use crate::types::TestResult;
use alerts::store::MIGRATIONS;
use cloud_cost::fetch_model::DEFAULT_FETCH_TIMEOUT_MS;
use cloud_cost::fetch_settings::MAX_FETCH_TIMEOUT_MS;
use cloud_cost::month::MAX_MONTHS_PER_ROUND;
use cloud_cost::service::ServiceSettings;
use cloud_cost::settings::{DEFAULT_TIMEOUT_MS, MAX_TIMEOUT_MS};
use cloud_cost::stop_bound::{stop_bound, StopBoundInputs, MAX_ALERTS_PER_ROUND};
use core_config::parse::parse_document;
use core_pg::settings::{DEFAULT_CONNECT_TIMEOUT_SECS, DEFAULT_STATEMENT_TIMEOUT_SECS, MAX_DEADLINE_SECS};


const DEPLOY: &str = include_str!("../../DEPLOY.md");


const REMOTE_SCRIPT: &str = include_str!("../live-service.remote.sh");


const GROUP: usize = 3;


const GUIDE_INTERVAL: u64 = 3600;


const ONE_MONTH: usize = 1;


const GRANT: &str = "GRANT SELECT, INSERT, ALTER DELETE, CREATE DATABASE, CREATE TABLE ON";


fn grouped(number: u64) -> String {
    let text = number.to_string();
    let length = text.len();
    text.chars()
        .enumerate()
        .map(|(index, symbol)| {
            if index > 0 && (length - index).is_multiple_of(GROUP) {
                format!(" {symbol}")
            } else {
                symbol.to_string()
            }
        })
        .collect()
}


fn defaults(months: usize, alerts: usize) -> StopBoundInputs {
    StopBoundInputs {
        connect_secs: DEFAULT_CONNECT_TIMEOUT_SECS,
        statement_secs: DEFAULT_STATEMENT_TIMEOUT_SECS,
        source_timeout_ms: DEFAULT_FETCH_TIMEOUT_MS,
        load_timeout_ms: DEFAULT_TIMEOUT_MS,
        months,
        alerts,
    }
}


fn ceilings() -> StopBoundInputs {
    StopBoundInputs {
        connect_secs: MAX_DEADLINE_SECS,
        statement_secs: MAX_DEADLINE_SECS,
        source_timeout_ms: MAX_FETCH_TIMEOUT_MS,
        load_timeout_ms: MAX_TIMEOUT_MS,
        months: MAX_MONTHS_PER_ROUND,
        alerts: MAX_ALERTS_PER_ROUND,
    }
}


#[test]
fn the_stop_bound_in_the_guide_is_the_one_the_constants_give() -> TestResult {
    let worst = stop_bound(&defaults(MAX_MONTHS_PER_ROUND, MAX_ALERTS_PER_ROUND));
    let typical = stop_bound(&defaults(ONE_MONTH, 0));
    let top = stop_bound(&ceilings());
    let expected = [
        format!(
            "the start bound is {} seconds, the fetch unit {}, the evaluation {} and the stop bound {} seconds",
            grouped(worst.start_secs),
            grouped(worst.fetch_secs),
            grouped(worst.evaluation_secs),
            grouped(worst.total_secs)
        ),
        format!(
            "an evaluation of {} seconds and a stop bound equal to the start bound, {} seconds",
            grouped(typical.evaluation_secs),
            grouped(typical.total_secs)
        ),
        format!("the stop bound is {} seconds", grouped(top.total_secs)),
    ];
    expected.iter().try_for_each(|sentence| {
        DEPLOY
            .contains(sentence.as_str())
            .then_some(())
            .ok_or(format!("the guide lacks: {sentence}"))
    })?;
    assert_eq!(typical.start_secs, typical.total_secs);
    assert!(DEPLOY.contains("TimeoutStopSec=infinity") && DEPLOY.contains("Restart=on-failure"));
    Ok(())
}


#[test]
fn the_guide_formula_names_every_term_of_the_bound() -> TestResult {
    let start = format!(
        "start bound = 2 x connect_timeout_secs + script(statement) + script(migration deadline) + 4 x query + {} x (migration deadline + 5)",
        MIGRATIONS.len()
    );
    [
        start.as_str(),
        "fetch unit = max(3 x query + 10 x source timeout, 4 x query + source timeout + load timeout)",
        "evaluation = 3 x months x load timeout + ceil(alerts / 500) x query",
        "stop bound = max(start bound, fetch unit + evaluation)",
    ]
    .iter()
    .try_for_each(|line| DEPLOY.contains(*line).then_some(()).ok_or(format!("missing {line}")))?;
    Ok(())
}


#[test]
fn the_guide_settings_example_parses_and_the_grant_is_the_one_the_live_proof_ran_under() -> TestResult {
    let block = DEPLOY
        .split("```yaml\n")
        .nth(1)
        .and_then(|rest| rest.split("```").next())
        .ok_or("no yaml block")?;
    let settings: ServiceSettings = parse_document(block, "DEPLOY.md")?;
    assert_eq!(settings.tenant, "acme");
    assert_eq!(settings.interval_seconds, GUIDE_INTERVAL);
    let guide_grant = DEPLOY.lines().find(|line| line.starts_with(GRANT)).ok_or("no grant in the guide")?;
    let guide_tail = guide_grant.split(" ON ").nth(1).ok_or("no target")?;
    assert_eq!(guide_tail, "<database>.* TO <user>");
    assert!(REMOTE_SCRIPT.contains(&format!("'{GRANT} t989b.* TO cost_writer'")));
    Ok(())
}
