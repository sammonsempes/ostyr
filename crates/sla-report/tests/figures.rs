mod common;


use common::types::TestResult;
use core_pg::scope::tenant_scope;
use metric_alerts::fetch::{FetchError, NonFiniteBucket, NonFiniteKind, SeriesData};
use metric_alerts::query::MetricQuery;
use metric_alerts::types::FetchResult;
use siem_schema::metrics::MetricsTable;
use sla_report::error::{FigureError, SlaError};
use sla_report::figures::{
    age_seconds, buckets_of, clamp_to_period, effective_gap, figure_query, figure_table, first_second_read, non_finite_note, period_figure,
    results_of, source_note, LABEL_CHECK, METRIC_NAME, UP_VALUE,
};
use sla_report::model::Period;


const START: i64 = 1_792_368_000;


const HOUR: i64 = 3600;


const DAY: i64 = 86_400;


const GAP: i64 = 120;


const SECOND_SAMPLE: i64 = 1000;


const OBJECTIVE: u32 = 999_000;


const HALF_PPM: u32 = 500_000;


const UNKNOWN_SECONDS: i64 = 3358;


const COVERED_SECONDS: i64 = 121;


const SIXTY_DAYS: i64 = 60;


const TOO_MANY: u64 = 100_001;


const HALF: f64 = 0.5;


const TWO: f64 = 2.0;


const DOWN_VALUE: f64 = 0.0;


const MINUTE: i64 = 60;


const T1: u64 = 1;


const T2: u64 = 2;


const T3: u64 = 3;


const T4: u64 = 4;


const T5: u64 = 5;


const DAYS_OLD_NONE: i64 = 2000;


const DAYS_OLD_DAY: i64 = 400;


const DAYS_OLD_MINUTE: i64 = 10;


const SECOND_BEFORE: i64 = 2;


const HOUR_RETENTION_DAYS: i64 = 180;


const DAY_RETENTION_DAYS: i64 = 1825;


fn period() -> Period {
    Period {
        tenant: "acme".to_owned(),
        start: START,
        end: START + HOUR,
    }
}


#[test]
fn names_match_the_synthetic_checks_samples() -> TestResult {
    assert_eq!(METRIC_NAME, synthetic_checks::samples::METRIC_NAME);
    assert_eq!(LABEL_CHECK, synthetic_checks::samples::LABEL_CHECK);
    Ok(())
}


#[test]
fn age_counts_from_the_period_start_and_never_goes_negative() -> TestResult {
    assert_eq!(age_seconds(START + DAY, &period()), DAY.unsigned_abs());
    assert_eq!(age_seconds(START - DAY, &period()), 0);
    Ok(())
}


#[test]
fn the_table_is_the_finest_that_holds_the_period_start() -> TestResult {
    assert_eq!(figure_table(START + DAY, &period())?, MetricsTable::Raw);
    assert_eq!(figure_table(START + DAYS_OLD_MINUTE * DAY, &period())?, MetricsTable::Minute);
    assert_eq!(figure_table(START + SIXTY_DAYS * DAY, &period())?, MetricsTable::Hour);
    assert_eq!(figure_table(START + DAYS_OLD_DAY * DAY, &period())?, MetricsTable::Day);
    assert!(matches!(figure_table(START + DAYS_OLD_NONE * DAY, &period()), Err(FigureError::Table(_))));
    Ok(())
}


#[test]
fn the_table_must_hold_the_first_bucket_read_not_only_the_period_start() -> TestResult {
    let hour_retention = HOUR_RETENTION_DAYS * DAY;
    let day_retention = DAY_RETENTION_DAYS * DAY;
    assert_eq!(figure_table(START + hour_retention - (HOUR - 1), &period())?, MetricsTable::Hour);
    assert_eq!(
        figure_table(START + hour_retention - (HOUR - SECOND_BEFORE), &period())?,
        MetricsTable::Day
    );
    assert_eq!(figure_table(START + hour_retention - MINUTE, &period())?, MetricsTable::Day);
    assert_eq!(figure_table(START + day_retention - (DAY - 1), &period())?, MetricsTable::Day);
    assert!(matches!(
        figure_table(START + day_retention - (DAY - SECOND_BEFORE), &period()),
        Err(FigureError::Table(_))
    ));
    assert!(matches!(
        figure_table(START + day_retention - MINUTE, &period()),
        Err(FigureError::Table(_))
    ));
    Ok(())
}


#[test]
fn the_query_reads_the_raw_table_and_binds_every_value() -> TestResult {
    let scope = tenant_scope("acme")?;
    let query = figure_query(&scope, " Web\t1", &period(), START + DAY)?;
    assert_eq!(query.table, MetricsTable::Raw);
    assert!(query.sql.contains("FROM `metric_samples`"));
    assert!(query.sql.contains("min(`value`)"));
    assert!(query.sql.contains("`metric` = {metric:String}"));
    assert!(query.sql.contains("`labels`[{label_name:String}] = {label_value:String}"));
    assert!(query.sql.contains("`tenant` = {tenant:String}"));
    assert!(query.sql.contains("`@timestamp` < toDateTime64({to:UInt64}, 3, 'UTC')"));
    assert!(!query.sql.contains("Web"));
    assert!(!query.sql.contains("lower"));
    assert!(!query.sql.contains("trim"));
    let expected = [
        ("tenant", "acme".to_owned()),
        ("metric", METRIC_NAME.to_owned()),
        ("label_name", LABEL_CHECK.to_owned()),
        ("label_value", " Web\t1".to_owned()),
        ("from", START.to_string()),
        ("to", (START + HOUR).to_string()),
    ];
    let expected_params: Vec<(String, String)> = expected.iter().map(|(name, value)| ((*name).to_owned(), value.clone())).collect();
    assert_eq!(query.params, expected_params);
    Ok(())
}


#[test]
fn a_rollup_query_takes_the_minimum_of_the_bucket() -> TestResult {
    let scope = tenant_scope("acme")?;
    let minute = figure_query(&scope, "web", &period(), START + DAYS_OLD_MINUTE * DAY)?;
    assert!(minute.sql.contains("FROM `metric_rollup_1m`"));
    assert!(minute.sql.contains("min(`value_min`)"));
    assert!(minute.sql.contains("`bucket` >="));
    let hour = figure_query(&scope, "web", &period(), START + SIXTY_DAYS * DAY)?;
    assert!(hour.sql.contains("FROM `metric_rollup_1h`"));
    Ok(())
}


#[test]
fn a_period_before_the_epoch_gives_unsigned_bounds_from_zero() -> TestResult {
    let scope = tenant_scope("acme")?;
    let before = Period {
        tenant: "acme".to_owned(),
        start: -HOUR,
        end: -1,
    };
    let query = figure_query(&scope, "web", &before, 0)?;
    assert!(query.params.contains(&("from".to_owned(), "0".to_owned())));
    assert!(query.params.contains(&("to".to_owned(), "0".to_owned())));
    Ok(())
}


#[test]
fn an_unretained_period_is_a_table_error() -> TestResult {
    let scope = tenant_scope("acme")?;
    let result = figure_query(&scope, "web", &period(), START + DAYS_OLD_NONE * DAY);
    assert!(matches!(result, Err(FigureError::Table(_))));
    Ok(())
}


#[test]
fn only_exactly_one_is_up() -> TestResult {
    let points = [(T1, UP_VALUE), (T2, DOWN_VALUE), (T3, HALF), (T4, f64::NAN), (T5, TWO)];
    let results = results_of("acme", &points)?;
    let verdicts: Vec<bool> = results.iter().map(|result| result.ok).collect();
    assert_eq!(verdicts, [true, false, false, false, false]);
    assert!(results.iter().all(|result| result.tenant == "acme"));
    assert_eq!(
        results.iter().map(|result| result.at).collect::<Vec<i64>>(),
        [T1.cast_signed(), T2.cast_signed(), T3.cast_signed(), T4.cast_signed(), T5.cast_signed()]
    );
    Ok(())
}


#[test]
fn a_sample_time_beyond_i64_is_refused() -> TestResult {
    let result = results_of("acme", &[(u64::MAX, UP_VALUE)]);
    assert!(matches!(result, Err(FigureError::Timestamp(_))));
    Ok(())
}


#[test]
fn the_gap_grows_by_the_table_resolution() -> TestResult {
    assert_eq!(effective_gap(GAP, MetricsTable::Raw), GAP + 1);
    assert_eq!(effective_gap(GAP, MetricsTable::Minute), GAP + MINUTE);
    assert_eq!(effective_gap(GAP, MetricsTable::Hour), GAP + HOUR);
    assert_eq!(effective_gap(i64::MAX, MetricsTable::Day), i64::MAX);
    Ok(())
}


#[test]
fn a_figure_counts_up_down_and_unknown_time() -> TestResult {
    let scope = tenant_scope("acme")?;
    let fetch = |_query: &MetricQuery| -> FetchResult {
        Ok(vec![(START.unsigned_abs(), UP_VALUE), ((START + SECOND_SAMPLE).unsigned_abs(), DOWN_VALUE)].into())
    };
    let figure = period_figure(&fetch, &scope, "web", &period(), OBJECTIVE, GAP, START + DAY)?;
    assert_eq!(figure.up_seconds, COVERED_SECONDS);
    assert_eq!(figure.down_seconds, COVERED_SECONDS);
    assert_eq!(figure.unknown_seconds, UNKNOWN_SECONDS);
    assert_eq!(figure.availability_ppm, Some(HALF_PPM));
    Ok(())
}


fn method_with(data: SeriesData) -> Result<(String, i64, i64), Box<dyn std::error::Error>> {
    let scope = tenant_scope("acme")?;
    let fetch = move |_query: &MetricQuery| -> FetchResult { Ok(data.clone()) };
    let figure = period_figure(&fetch, &scope, "web", &period(), OBJECTIVE, GAP, START + DAY)?;
    Ok((figure.method, figure.up_seconds, figure.down_seconds))
}


fn nan_at(at: i64) -> NonFiniteBucket {
    NonFiniteBucket {
        ts: at.unsigned_abs(),
        kind: NonFiniteKind::Undefined,
    }
}


#[test]
fn a_non_finite_bucket_counts_as_down() -> TestResult {
    let up = vec![(START.unsigned_abs(), UP_VALUE)];
    let (_, plain_up, plain_down) = method_with(SeriesData {
        points: up.clone(),
        non_finite: Vec::new(),
    })?;
    let (_, replaced_up, replaced_down) = method_with(SeriesData {
        points: Vec::new(),
        non_finite: vec![nan_at(START)],
    })?;
    assert_eq!((plain_up, plain_down), (COVERED_SECONDS, 0));
    assert_eq!(
        (replaced_up, replaced_down),
        (0, COVERED_SECONDS),
        "a non-finite bucket is down, never up and never left out"
    );
    let (_, shared_up, shared_down) = method_with(SeriesData {
        points: up,
        non_finite: vec![nan_at(START)],
    })?;
    assert_eq!(
        (shared_up, shared_down),
        (0, COVERED_SECONDS),
        "a NaN bucket wins the second it shares with an up sample"
    );
    let down = vec![(START.unsigned_abs(), DOWN_VALUE)];
    let (_, over_up, over_down) = method_with(SeriesData {
        points: down,
        non_finite: vec![nan_at(START)],
    })?;
    assert_eq!((over_up, over_down), (0, COVERED_SECONDS));
    let ordered = buckets_of(&SeriesData {
        points: vec![(START.unsigned_abs(), UP_VALUE)],
        non_finite: vec![nan_at(START)],
    });
    assert!(ordered.first().is_some_and(|(_, value)| value.is_nan()));
    Ok(())
}


#[test]
fn the_method_names_non_finite_buckets() -> TestResult {
    let (method, _, _) = method_with(SeriesData {
        points: Vec::new(),
        non_finite: vec![nan_at(START), nan_at(START + SECOND_SAMPLE)],
    })?;
    assert!(method.contains("2 bucket(s) without a finite value counted as down"), "{method}");
    let (clean, _, _) = method_with(SeriesData {
        points: vec![(START.unsigned_abs(), UP_VALUE)],
        non_finite: Vec::new(),
    })?;
    assert!(!clean.contains("without a finite value"), "{clean}");
    assert_eq!(non_finite_note(&SeriesData::default()), "");
    Ok(())
}


#[test]
fn a_failed_fetch_is_a_fetch_error() -> TestResult {
    let scope = tenant_scope("acme")?;
    let fetch = |_query: &MetricQuery| -> FetchResult { Err(FetchError::Stopped) };
    let result = period_figure(&fetch, &scope, "web", &period(), OBJECTIVE, GAP, START + DAY);
    assert!(matches!(result, Err(FigureError::Fetch(FetchError::Stopped))));
    Ok(())
}


#[test]
fn an_unretained_period_sends_no_query() -> TestResult {
    let scope = tenant_scope("acme")?;
    let fetch = |_query: &MetricQuery| -> FetchResult { Err(FetchError::TooLarge) };
    let result = period_figure(&fetch, &scope, "web", &period(), OBJECTIVE, GAP, START + DAYS_OLD_NONE * DAY);
    assert!(matches!(result, Err(FigureError::Table(_))));
    Ok(())
}


#[test]
fn a_sample_time_beyond_i64_fails_the_figure() -> TestResult {
    let scope = tenant_scope("acme")?;
    let fetch = |_query: &MetricQuery| -> FetchResult { Ok(vec![(u64::MAX, UP_VALUE)].into()) };
    let result = period_figure(&fetch, &scope, "web", &period(), OBJECTIVE, GAP, START + DAY);
    assert!(matches!(result, Err(FigureError::Timestamp(_))));
    Ok(())
}


#[test]
fn a_period_of_another_tenant_is_refused() -> TestResult {
    let scope = tenant_scope("acme")?;
    let other = Period {
        tenant: "other".to_owned(),
        ..period()
    };
    let fetch = |_query: &MetricQuery| -> FetchResult { Ok(vec![(START.unsigned_abs(), UP_VALUE)].into()) };
    let result = period_figure(&fetch, &scope, "web", &other, OBJECTIVE, GAP, START + DAY);
    assert!(matches!(result, Err(FigureError::Sla(SlaError::TenantMismatch { .. }))));
    Ok(())
}


#[test]
fn more_points_than_the_fetch_cap_are_refused() -> TestResult {
    let scope = tenant_scope("acme")?;
    let fetch = |_query: &MetricQuery| -> FetchResult { Ok((0..TOO_MANY).map(|at| (at, UP_VALUE)).collect::<Vec<_>>().into()) };
    let result = period_figure(&fetch, &scope, "web", &period(), OBJECTIVE, GAP, START + DAY);
    assert!(matches!(result, Err(FigureError::Sla(SlaError::TooManyResults { .. }))));
    Ok(())
}


const OFFSETS_MINUTES: [i64; 5] = [330, 345, 570, -210, 0];


const FIRST_OFFSET_MINUTES: i64 = 330;


const DAY_OFFSET: i64 = 19_800;


const MONTH_DAYS: i64 = 30;


const OUTAGE_QUARTER: i64 = 300;


fn shifted(offset_seconds: i64, length: i64) -> Period {
    Period {
        tenant: "acme".to_owned(),
        start: START + offset_seconds,
        end: START + offset_seconds + length,
    }
}


fn serve_buckets(period: &Period, width: i64, down_at: i64) -> impl Fn(&MetricQuery) -> FetchResult + '_ {
    let first = period.start - period.start.rem_euclid(width);
    move |query: &MetricQuery| -> FetchResult {
        let from = query
            .params
            .iter()
            .find(|(name, _)| name == "from")
            .and_then(|(_, value)| value.parse::<i64>().ok());
        let buckets = (0..=((period.end - first) / width))
            .map(|index| first + index * width)
            .filter(|at| from.is_some_and(|read| *at >= read) && *at < period.end)
            .map(|at| {
                let down = (at..at + width).contains(&down_at);
                (at.unsigned_abs(), if down { DOWN_VALUE } else { UP_VALUE })
            })
            .collect::<Vec<_>>();
        Ok(buckets.into())
    }
}


#[test]
fn the_first_bucket_that_overlaps_the_period_is_read() -> TestResult {
    let period = shifted(FIRST_OFFSET_MINUTES * MINUTE, DAY);
    assert_eq!(first_second_read(&period, MetricsTable::Hour), (period.start - HOUR + 1).unsigned_abs());
    assert_eq!(first_second_read(&period, MetricsTable::Raw), period.start.unsigned_abs());
    assert_eq!(first_second_read(&period, MetricsTable::Day), (period.start - DAY + 1).unsigned_abs());
    Ok(())
}


#[test]
fn a_bucket_before_the_period_starts_counts_from_the_start() -> TestResult {
    let period = shifted(DAY_OFFSET, DAY);
    let points = [
        ((period.start - HOUR).unsigned_abs(), DOWN_VALUE),
        ((period.start + HOUR).unsigned_abs(), UP_VALUE),
    ];
    let clamped = clamp_to_period(&points, &period);
    assert_eq!(
        clamped,
        [
            (period.start.unsigned_abs(), DOWN_VALUE),
            ((period.start + HOUR).unsigned_abs(), UP_VALUE)
        ]
    );
    Ok(())
}


#[test]
fn the_figure_states_the_table_and_the_bucket() -> TestResult {
    let note = source_note(MetricsTable::Hour);
    assert!(note.contains("metric_rollup_1h"));
    assert!(note.contains("3600 s"));
    assert!(note.contains("whole overlap"));
    Ok(())
}


#[test]
fn an_outage_in_the_first_or_last_partial_bucket_is_down_on_every_table() -> TestResult {
    let scope = tenant_scope("acme")?;
    let cases = [
        (MetricsTable::Hour, HOUR, SIXTY_DAYS * DAY),
        (MetricsTable::Day, DAY, DAYS_OLD_DAY * DAY),
        (MetricsTable::Minute, MINUTE, DAYS_OLD_MINUTE * DAY),
    ];
    for (table, width, age) in cases {
        for offset in OFFSETS_MINUTES {
            let period = shifted(offset * MINUTE, MONTH_DAYS * DAY);
            let now = period.start + age;
            assert_eq!(figure_table(now, &period)?, table);
            for down_at in [period.start + MINUTE, period.end - MINUTE] {
                let fetch = serve_buckets(&period, width, down_at);
                let figure = period_figure(&fetch, &scope, "web", &period, OBJECTIVE, GAP, now)?;
                assert!(figure.down_seconds > 0, "table {table:?} offset {offset} outage at {down_at}");
                assert!(figure.method.contains(&format!("{width} s")));
            }
        }
    }
    Ok(())
}


#[test]
fn a_short_outage_at_the_start_is_reported_on_the_hour_table() -> TestResult {
    let scope = tenant_scope("acme")?;
    let period = shifted(FIRST_OFFSET_MINUTES * MINUTE, MONTH_DAYS * DAY);
    let fetch = serve_buckets(&period, HOUR, period.start + OUTAGE_QUARTER);
    let figure = period_figure(&fetch, &scope, "web", &period, OBJECTIVE, GAP, period.start + SIXTY_DAYS * DAY)?;
    assert_eq!(figure.down_seconds, HOUR - FIRST_OFFSET_MINUTES * MINUTE % HOUR);
    Ok(())
}
