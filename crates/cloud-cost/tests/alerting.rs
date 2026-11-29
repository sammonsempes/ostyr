#[path = "common/types.rs"]
mod types;


use alerts::error::StoreError;
use alerts::id::alert_id;
use alerts::model::Severity;
use alerts::store::{check_alert, MAX_ALERTS_PER_INSERT, MAX_CREATED_MICROS, MAX_TITLE_CHARS};
use alerts::types::RowFuture;
use cloud_cost::alerting::{
    alert_batches, budget_alerts, event_ids_of, insert_count, month_text, name_digest, severity_of_percent, store_budget_alerts, title_name,
    to_alert, StoredAlerts, CUT_MARK, NAME_DIGEST_CHARS, RULE_ABNORMAL_DAY, RULE_THRESHOLD, TITLE_NAME_CHARS,
};
use cloud_cost::model::{AlertKind, CostAlert, MonthKey};
use core_pg::error::PgError;
use core_pg::scope::{tenant_scope, TenantScope};
use rust_decimal::Decimal;
use std::error::Error;
use std::sync::Mutex;
use time::{Date, Month};
use types::TestResult;


const TENANT: &str = "acme";


const YEAR: i32 = 2026;


const NOW: u64 = 1_700_000_000_000_000;


const DAY_OF_MONTH: u8 = 5;


const PERCENT_HALF: u32 = 50;


const PERCENT_FULL: u32 = 100;


const SPENT: i64 = 60;


const OTHER_SPENT: i64 = 61;


const LIMIT: i64 = 50;


const LONG_NAME_CHARS: usize = 200;


const EXTRA_ALERTS: usize = 1;


const THREE_BATCHES: usize = 3;


const TWO: usize = 2;


fn scope(tenant: &str) -> Result<TenantScope, Box<dyn Error>> {
    Ok(tenant_scope(tenant)?)
}


fn march() -> MonthKey {
    MonthKey {
        year: YEAR,
        month: Month::March,
    }
}


fn threshold(tenant: &str, name: &str, percent: u32, spent: i64) -> Result<CostAlert, Box<dyn Error>> {
    Ok(CostAlert {
        tenant: scope(tenant)?,
        budget: name.to_owned(),
        kind: AlertKind::Threshold {
            percent,
            spent: Decimal::from(spent),
            limit: Decimal::from(LIMIT),
        },
    })
}


fn abnormal(name: &str) -> Result<CostAlert, Box<dyn Error>> {
    Ok(CostAlert {
        tenant: scope(TENANT)?,
        budget: name.to_owned(),
        kind: AlertKind::AbnormalDay {
            day: Date::from_calendar_date(YEAR, Month::March, DAY_OF_MONTH)?,
            cost: Decimal::from(SPENT),
            median: Decimal::from(LIMIT),
        },
    })
}


#[test]
fn a_threshold_alert_is_identified_by_budget_month_and_percent_only() -> TestResult {
    let found = threshold(TENANT, "cloud", PERCENT_HALF, SPENT)?;
    let alert = to_alert(&found, &march(), NOW);
    let digest = name_digest("cloud");
    assert_eq!(digest.len(), NAME_DIGEST_CHARS);
    assert!(digest.chars().all(|character| character.is_ascii_hexdigit()));
    assert_eq!(
        alert.event_ids,
        vec![format!("budget:{digest}"), "month:2026-03".to_owned(), "percent:50".to_owned()]
    );
    assert_eq!(alert.rule_id, RULE_THRESHOLD);
    assert_eq!(alert.id, alert_id(TENANT, RULE_THRESHOLD, &alert.event_ids));
    assert_eq!(alert.severity, Severity::Medium);
    assert_eq!((alert.created_micros, alert.event_time.as_str()), (NOW, "1700000000000000"));
    check_alert(&scope(TENANT)?, &alert)?;
    let respent = to_alert(&threshold(TENANT, "cloud", PERCENT_HALF, OTHER_SPENT)?, &march(), NOW + 1);
    assert_eq!(respent.id, alert.id);
    assert!(alert.summary.text.contains("\"spent\":\"60\""));
    let renamed = to_alert(&threshold(TENANT, "cloud2", PERCENT_HALF, SPENT)?, &march(), NOW);
    let full = to_alert(&threshold(TENANT, "cloud", PERCENT_FULL, SPENT)?, &march(), NOW);
    let april = to_alert(
        &found,
        &MonthKey {
            year: YEAR,
            month: Month::April,
        },
        NOW,
    );
    assert!([&renamed, &full, &april].iter().all(|other| other.id != alert.id));
    assert_eq!(full.severity, Severity::High);
    assert_eq!(
        (severity_of_percent(PERCENT_FULL - 1), severity_of_percent(PERCENT_FULL)),
        (Severity::Medium, Severity::High)
    );
    assert_eq!(month_text(&march()), "2026-03");
    Ok(())
}


#[test]
fn an_abnormal_day_alert_is_identified_by_budget_and_day_only() -> TestResult {
    let found = abnormal("cloud")?;
    let alert = to_alert(&found, &march(), NOW);
    assert_eq!(
        alert.event_ids,
        vec![format!("budget:{}", name_digest("cloud")), "day:2026-03-05".to_owned()]
    );
    assert_eq!(alert.rule_id, RULE_ABNORMAL_DAY);
    assert_eq!(alert.severity, Severity::Medium);
    assert!(alert.rule_title.contains("2026-03-05"));
    assert!(alert.summary.text.contains("\"median\":\"50\""));
    check_alert(&scope(TENANT)?, &alert)?;
    let elsewhere = to_alert(&found, &MonthKey { year: 1, month: Month::May }, NOW);
    assert_eq!(elsewhere.id, alert.id);
    assert_eq!(event_ids_of(&found, &march()), alert.event_ids);
    Ok(())
}


#[test]
fn a_budget_name_in_a_title_is_escaped_and_cut_visibly() -> TestResult {
    let hostile = "evil\u{1b}[31m\u{202e}\nname\u{3164}";
    let alert = to_alert(&threshold(TENANT, hostile, PERCENT_HALF, SPENT)?, &march(), NOW);
    assert!(alert.rule_title.chars().all(|character| character.is_ascii_graphic() || character == ' '));
    assert!(alert.rule_title.contains("\\u{1b}") && alert.rule_title.contains("\\u{202e}") && alert.rule_title.contains("\\u{a}"));
    check_alert(&scope(TENANT)?, &alert)?;
    let long = "n".repeat(LONG_NAME_CHARS);
    let shown = title_name(&long);
    assert_eq!(shown.chars().count(), TITLE_NAME_CHARS + CUT_MARK.len());
    assert!(shown.ends_with(CUT_MARK));
    assert_eq!(title_name("short"), "short");
    let titled = to_alert(&threshold(TENANT, &long, PERCENT_HALF, SPENT)?, &march(), NOW);
    assert!(titled.rule_title.chars().count() <= MAX_TITLE_CHARS);
    assert_ne!(name_digest(&long), name_digest(&"n".repeat(LONG_NAME_CHARS + 1)));
    let wide = "\u{202e}".repeat(TITLE_NAME_CHARS);
    assert!(title_name(&wide).chars().count() > TITLE_NAME_CHARS);
    assert!(
        to_alert(&threshold(TENANT, &wide, PERCENT_HALF, SPENT)?, &march(), NOW)
            .rule_title
            .chars()
            .count()
            <= MAX_TITLE_CHARS
    );
    Ok(())
}


#[test]
fn each_alert_is_checked_and_a_refused_one_is_dropped_alone_and_counted() -> TestResult {
    let own = threshold(TENANT, "cloud", PERCENT_HALF, SPENT)?;
    let foreign = threshold("globex", "cloud", PERCENT_HALF, SPENT)?;
    let kept = budget_alerts(&scope(TENANT)?, &[foreign, own.clone(), own.clone(), abnormal("cloud")?], &march(), NOW);
    assert_eq!((kept.alerts.len(), kept.refused), (TWO, 1));
    assert!(kept
        .alerts
        .windows(TWO)
        .all(|pair| pair.first().map(|first| &first.id) < pair.get(1).map(|second| &second.id)));
    assert!(kept.alerts.iter().all(|alert| alert.tenant == TENANT));
    let late = budget_alerts(&scope(TENANT)?, &[own], &march(), MAX_CREATED_MICROS + 1);
    assert_eq!((late.alerts.len(), late.refused), (0, 1));
    assert_eq!(budget_alerts(&scope(TENANT)?, &[], &march(), NOW).refused, 0);
    Ok(())
}


#[test]
fn alerts_are_batched_by_the_store_limit() -> TestResult {
    let many: Vec<_> = (0..MAX_ALERTS_PER_INSERT + EXTRA_ALERTS)
        .map(|index| Ok(to_alert(&threshold(TENANT, &format!("b{index}"), PERCENT_HALF, SPENT)?, &march(), NOW)))
        .collect::<Result<_, Box<dyn Error>>>()?;
    let sizes: Vec<usize> = alert_batches(&many).iter().map(|batch| batch.len()).collect();
    assert_eq!(sizes, vec![MAX_ALERTS_PER_INSERT, EXTRA_ALERTS]);
    assert!(alert_batches(&[]).is_empty());
    let counts = [0, 1, MAX_ALERTS_PER_INSERT, MAX_ALERTS_PER_INSERT + 1].map(insert_count);
    assert_eq!(counts, [0, 1, 1, TWO]);
    Ok(())
}


struct Recorder {
    sizes: Mutex<Vec<usize>>,
    fail_at: Option<usize>,
}


fn answer(recorder: &Recorder, documents: &str) -> Result<Vec<Vec<String>>, PgError> {
    let size = serde_json::from_str::<Vec<serde_json::Value>>(documents).map_or(0, |parsed| parsed.len());
    let mut sizes = recorder.sizes.lock().map_err(|_poisoned| PgError::InvalidTenant)?;
    sizes.push(size);
    if recorder.fail_at == Some(sizes.len()) {
        Err(PgError::ClientDeadline { seconds: 1 })
    } else {
        Ok(vec![vec![size.to_string()]])
    }
}


fn run_store(recorder: &Recorder, count: usize) -> Result<StoredAlerts, Box<dyn Error>> {
    let many: Vec<_> = (0..count)
        .map(|index| Ok(to_alert(&threshold(TENANT, &format!("b{index}"), PERCENT_HALF, SPENT)?, &march(), NOW)))
        .collect::<Result<_, Box<dyn Error>>>()?;
    let exec = |_scope: TenantScope, _sql: &'static str, params: Vec<String>| -> RowFuture<'_> {
        let reply = answer(recorder, params.first().map_or("", String::as_str));
        Box::pin(async move { reply })
    };
    let runtime = tokio::runtime::Builder::new_current_thread().build()?;
    Ok(runtime.block_on(store_budget_alerts(&exec, &scope(TENANT)?, &many)))
}


#[test]
fn the_store_gets_each_batch_in_order_and_stops_at_the_first_failure() -> TestResult {
    let ok = Recorder {
        sizes: Mutex::new(Vec::new()),
        fail_at: None,
    };
    let done = run_store(&ok, MAX_ALERTS_PER_INSERT * TWO + EXTRA_ALERTS)?;
    assert_eq!(
        (done.inserted, done.batches, done.failure.is_none()),
        (MAX_ALERTS_PER_INSERT * TWO + EXTRA_ALERTS, THREE_BATCHES, true)
    );
    assert_eq!(
        ok.sizes.lock().map_err(|_poisoned| "poisoned")?.clone(),
        vec![MAX_ALERTS_PER_INSERT, MAX_ALERTS_PER_INSERT, EXTRA_ALERTS]
    );
    let failing = Recorder {
        sizes: Mutex::new(Vec::new()),
        fail_at: Some(TWO),
    };
    let outcome = run_store(&failing, MAX_ALERTS_PER_INSERT * TWO + EXTRA_ALERTS)?;
    assert!(matches!(outcome.failure, Some(StoreError::Pg(PgError::ClientDeadline { .. }))));
    assert_eq!((outcome.inserted, outcome.batches), (MAX_ALERTS_PER_INSERT, 1));
    assert_eq!(failing.sizes.lock().map_err(|_poisoned| "poisoned")?.len(), TWO);
    let none = Recorder {
        sizes: Mutex::new(Vec::new()),
        fail_at: None,
    };
    let nothing = run_store(&none, 0)?;
    assert_eq!((nothing.inserted, nothing.batches, nothing.failure.is_none()), (0, 0, true));
    assert!(none.sizes.lock().map_err(|_poisoned| "poisoned")?.is_empty());
    Ok(())
}


#[test]
fn two_distinct_budget_names_never_share_an_alert_id() -> TestResult {
    let first = to_alert(&threshold(TENANT, "cloud", PERCENT_HALF, SPENT)?, &march(), NOW);
    let second = to_alert(&threshold(TENANT, "cloud2", PERCENT_HALF, SPENT)?, &march(), NOW);
    let third = to_alert(&abnormal("cloud")?, &march(), NOW);
    let fourth = to_alert(&abnormal("cloud2")?, &march(), NOW);
    let ids = [first.id, second.id, third.id, fourth.id];
    assert!(ids
        .iter()
        .enumerate()
        .all(|(index, id)| ids.iter().skip(index + 1).all(|other| other != id)));
    Ok(())
}
