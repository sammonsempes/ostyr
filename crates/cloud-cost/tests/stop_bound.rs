#[path = "common/types.rs"]
mod types;


use alerts::store::MIGRATIONS;
use cloud_cost::budget::{MAX_BUDGETS, MAX_THRESHOLDS};
use cloud_cost::fetch_model::DEFAULT_FETCH_TIMEOUT_MS;
use cloud_cost::fetch_settings::MAX_FETCH_TIMEOUT_MS;
use cloud_cost::listing::MAX_LIST_PAGES_PER_ROUND;
use cloud_cost::month::MAX_MONTHS_PER_ROUND;
use cloud_cost::settings::{DEFAULT_TIMEOUT_MS, MAX_TIMEOUT_MS};
use cloud_cost::stop_bound::{
    ceil_secs, duration_ms, evaluation_ms, fetch_ms, query_ms, script_ms, secs_to_ms, start_ms, stop_bound, times, StopBound, StopBoundInputs,
    MAX_ALERTS_PER_ROUND, MAX_DAYS_IN_MONTH,
};
use core_pg::migrate::{migration_deadline, MIGRATION_CLIENT_MARGIN};
use core_pg::query::{CLIENT_DEADLINE_MARGIN, QUERY_WINDOWS};
use core_pg::settings::{DEFAULT_CONNECT_TIMEOUT_SECS, DEFAULT_STATEMENT_TIMEOUT_SECS, MAX_DEADLINE_SECS};
use std::time::Duration;
use types::TestResult;


const MIGRATION_COUNT: usize = 7;


const OBJECT_STATEMENTS: u64 = 4;


const TWO: u64 = 2;


const ONE_MONTH: usize = 1;


const SMALL_MS: u64 = 1000;


const HALF_SECOND_MS: u64 = 500;


const ONE_MS_OVER: u64 = 1001;


const PREAMBLE_STATEMENTS: u32 = 3;


const MIGRATE_READS: u32 = 4;


const CONNECTIONS: u32 = 2;


const READS_PER_MONTH: u32 = 3;


const MAX_ALERTS_PER_INSERT_TEST: usize = 500;


fn query_window(statement_secs: u64) -> Duration {
    Duration::from_secs(statement_secs) * QUERY_WINDOWS + CLIENT_DEADLINE_MARGIN
}


fn expected_start(inputs: &StopBoundInputs) -> Duration {
    let statement = Duration::from_secs(inputs.statement_secs);
    let limit = migration_deadline(statement);
    let pending = MIGRATIONS.len() as u32;
    Duration::from_secs(inputs.connect_secs) * CONNECTIONS
        + (statement + CLIENT_DEADLINE_MARGIN)
        + (limit + CLIENT_DEADLINE_MARGIN)
        + query_window(inputs.statement_secs) * MIGRATE_READS
        + (limit + MIGRATION_CLIENT_MARGIN) * pending
}


fn expected_fetch(inputs: &StopBoundInputs) -> Duration {
    let query = query_window(inputs.statement_secs);
    let source = Duration::from_millis(inputs.source_timeout_ms);
    let preamble = query * PREAMBLE_STATEMENTS + source * MAX_LIST_PAGES_PER_ROUND as u32;
    let object = query * OBJECT_STATEMENTS as u32 + source + Duration::from_millis(inputs.load_timeout_ms);
    preamble.max(object)
}


fn expected_evaluation(inputs: &StopBoundInputs) -> Duration {
    let reads = Duration::from_millis(inputs.load_timeout_ms) * (inputs.months as u32) * READS_PER_MONTH;
    reads + query_window(inputs.statement_secs) * inputs.alerts.div_ceil(MAX_ALERTS_PER_INSERT_TEST) as u32
}


fn whole_secs(duration: Duration) -> u64 {
    duration.as_secs() + u64::from(duration.subsec_nanos() > 0)
}


fn expected(inputs: &StopBoundInputs) -> StopBound {
    let (start, fetch, evaluation) = (expected_start(inputs), expected_fetch(inputs), expected_evaluation(inputs));
    StopBound {
        start_secs: whole_secs(start),
        fetch_secs: whole_secs(fetch),
        evaluation_secs: whole_secs(evaluation),
        total_secs: whole_secs(start.max(fetch + evaluation)),
    }
}


fn defaults() -> StopBoundInputs {
    StopBoundInputs {
        connect_secs: DEFAULT_CONNECT_TIMEOUT_SECS,
        statement_secs: DEFAULT_STATEMENT_TIMEOUT_SECS,
        source_timeout_ms: DEFAULT_FETCH_TIMEOUT_MS,
        load_timeout_ms: DEFAULT_TIMEOUT_MS,
        months: ONE_MONTH,
        alerts: 0,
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
fn the_formula_is_pinned_at_the_defaults() -> TestResult {
    assert_eq!(MIGRATIONS.len(), MIGRATION_COUNT);
    assert_eq!(stop_bound(&defaults()), expected(&defaults()));
    Ok(())
}


#[test]
fn the_formula_is_pinned_at_the_ceilings_where_the_fetch_and_the_evaluation_dominate() -> TestResult {
    assert_eq!(
        MAX_ALERTS_PER_ROUND,
        MAX_MONTHS_PER_ROUND * MAX_BUDGETS * (MAX_THRESHOLDS + MAX_DAYS_IN_MONTH)
    );
    assert_eq!(stop_bound(&ceilings()), expected(&ceilings()));
    Ok(())
}


#[test]
fn the_object_unit_wins_over_the_preamble_when_pages_are_fast() -> TestResult {
    let small = StopBoundInputs {
        source_timeout_ms: SMALL_MS,
        load_timeout_ms: SMALL_MS,
        months: 0,
        ..defaults()
    };
    assert_eq!(stop_bound(&small).fetch_secs, whole_secs(expected_fetch(&small)));
    let slow_load = StopBoundInputs {
        load_timeout_ms: MAX_TIMEOUT_MS,
        ..small
    };
    assert_eq!(
        fetch_ms(&slow_load),
        times(OBJECT_STATEMENTS, query_ms(DEFAULT_STATEMENT_TIMEOUT_SECS)) + SMALL_MS + MAX_TIMEOUT_MS
    );
    Ok(())
}


#[test]
fn every_input_lengthens_the_bound() -> TestResult {
    let base = defaults();
    let [statement, connect, source, load, months, alerts] = [
        StopBoundInputs {
            statement_secs: base.statement_secs + 1,
            ..base
        },
        StopBoundInputs {
            connect_secs: base.connect_secs + 1,
            ..base
        },
        StopBoundInputs {
            source_timeout_ms: base.source_timeout_ms + SMALL_MS,
            ..base
        },
        StopBoundInputs {
            load_timeout_ms: base.load_timeout_ms + SMALL_MS,
            ..base
        },
        StopBoundInputs {
            months: base.months + 1,
            ..base
        },
        StopBoundInputs {
            alerts: base.alerts + 1,
            ..base
        },
    ];
    let total = |inputs: &StopBoundInputs| start_ms(inputs).max(fetch_ms(inputs) + evaluation_ms(inputs));
    let evaluation_only = |inputs: &StopBoundInputs| evaluation_ms(inputs);
    assert!(start_ms(&statement) > start_ms(&base) && start_ms(&connect) > start_ms(&base));
    assert!(fetch_ms(&source) > fetch_ms(&base) && fetch_ms(&statement) > fetch_ms(&base));
    assert!(evaluation_only(&load) > evaluation_only(&base) && evaluation_only(&months) > evaluation_only(&base));
    assert!(evaluation_only(&alerts) > evaluation_only(&base));
    assert!(total(&statement) > total(&base));
    Ok(())
}


#[test]
fn the_arithmetic_saturates_and_rounds_up() -> TestResult {
    assert_eq!(secs_to_ms(u64::MAX), u64::MAX);
    assert_eq!(times(u64::MAX, TWO), u64::MAX);
    assert_eq!(duration_ms(Duration::MAX), u64::MAX);
    assert_eq!(duration_ms(Duration::from_secs(1)), SMALL_MS);
    assert_eq!((ceil_secs(0), ceil_secs(1), ceil_secs(SMALL_MS), ceil_secs(ONE_MS_OVER)), (0, 1, 1, TWO));
    assert_eq!(ceil_secs(HALF_SECOND_MS), 1);
    let huge = StopBoundInputs {
        connect_secs: u64::MAX,
        statement_secs: u64::MAX,
        source_timeout_ms: u64::MAX,
        load_timeout_ms: u64::MAX,
        months: usize::MAX,
        alerts: usize::MAX,
    };
    assert_eq!(stop_bound(&huge).total_secs, u64::MAX.div_ceil(SMALL_MS));
    Ok(())
}


#[test]
fn a_query_and_a_script_are_counted_as_core_pg_cuts_them() -> TestResult {
    let statement = DEFAULT_STATEMENT_TIMEOUT_SECS;
    assert_eq!(query_ms(statement), duration_ms(query_window(statement)));
    assert_eq!(
        script_ms(secs_to_ms(statement)),
        duration_ms(Duration::from_secs(statement) + CLIENT_DEADLINE_MARGIN)
    );
    assert!(query_ms(statement) > script_ms(secs_to_ms(statement)));
    Ok(())
}
