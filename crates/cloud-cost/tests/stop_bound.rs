#[path = "common/types.rs"]
mod types;


use alerts::store::MIGRATIONS;
use cloud_cost::budget::{MAX_BUDGETS, MAX_THRESHOLDS};
use cloud_cost::fetch_model::DEFAULT_FETCH_TIMEOUT_MS;
use cloud_cost::fetch_settings::MAX_FETCH_TIMEOUT_MS;
use cloud_cost::month::MAX_MONTHS_PER_ROUND;
use cloud_cost::settings::{DEFAULT_TIMEOUT_MS, MAX_TIMEOUT_MS};
use cloud_cost::stop_bound::{
    ceil_secs, duration_ms, evaluation_ms, fetch_ms, secs_to_ms, start_ms, stop_bound, times, StopBound, StopBoundInputs, MAX_ALERTS_PER_ROUND,
    MAX_DAYS_IN_MONTH,
};
use core_pg::settings::{DEFAULT_CONNECT_TIMEOUT_SECS, DEFAULT_STATEMENT_TIMEOUT_SECS, MAX_DEADLINE_SECS};
use std::time::Duration;
use types::TestResult;


const MIGRATION_COUNT: usize = 6;


const OBJECT_STATEMENTS: u64 = 4;


const TWO: u64 = 2;


const ONE_MONTH: usize = 1;


const DEFAULTS_START_SECS: u64 = 25_540;


const DEFAULTS_FETCH_SECS: u64 = 690;


const DEFAULTS_EVALUATION_SECS: u64 = 90;


const CEILING_START_SECS: u64 = 68_430;


const CEILING_FETCH_SECS: u64 = 16_800;


const CEILING_EVALUATION_SECS: u64 = 1_771_200;


const CEILING_TOTAL_SECS: u64 = 1_788_000;


const CEILING_ALERTS: usize = 239_616;


const SMALL_FETCH_SECS: u64 = 122;


const SMALL_MS: u64 = 1000;


const HALF_SECOND_MS: u64 = 500;


const ONE_MS_OVER: u64 = 1001;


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
    assert_eq!(
        stop_bound(&defaults()),
        StopBound {
            start_secs: DEFAULTS_START_SECS,
            fetch_secs: DEFAULTS_FETCH_SECS,
            evaluation_secs: DEFAULTS_EVALUATION_SECS,
            total_secs: DEFAULTS_START_SECS,
        }
    );
    Ok(())
}


#[test]
fn the_formula_is_pinned_at_the_ceilings_where_the_fetch_and_the_evaluation_dominate() -> TestResult {
    assert_eq!(MAX_ALERTS_PER_ROUND, CEILING_ALERTS);
    assert_eq!(
        MAX_ALERTS_PER_ROUND,
        MAX_MONTHS_PER_ROUND * MAX_BUDGETS * (MAX_THRESHOLDS + MAX_DAYS_IN_MONTH)
    );
    assert_eq!(
        stop_bound(&ceilings()),
        StopBound {
            start_secs: CEILING_START_SECS,
            fetch_secs: CEILING_FETCH_SECS,
            evaluation_secs: CEILING_EVALUATION_SECS,
            total_secs: CEILING_TOTAL_SECS,
        }
    );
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
    assert_eq!(stop_bound(&small).fetch_secs, SMALL_FETCH_SECS);
    let slow_load = StopBoundInputs {
        load_timeout_ms: MAX_TIMEOUT_MS,
        ..small
    };
    assert_eq!(
        fetch_ms(&slow_load),
        times(OBJECT_STATEMENTS, secs_to_ms(DEFAULT_STATEMENT_TIMEOUT_SECS)) + SMALL_MS + MAX_TIMEOUT_MS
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
