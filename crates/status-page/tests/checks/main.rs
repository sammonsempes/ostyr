#![cfg(unix)]


mod stub;
#[path = "../common/types.rs"]
mod types;


use metric_alerts::fetch::{NonFiniteBucket, NonFiniteKind, SeriesData};
use metric_alerts::query::MetricQuery;
use status_page::checks::{
    collect, connect_checks, connect_fetcher, deliver, delivered, fault_code, fault_news, is_location, is_stored_check, read_results, read_states,
    results_of, spawn_reader, state_plan, state_query, StopOnDrop, LABEL_CHECK, LABEL_LOCATION, MAX_LOCATIONS, MAX_RECOVER_AFTER, MAX_STATE_QUERIES,
    MAX_STATE_ROUND_MS, MAX_STATE_WINDOW_SECONDS, METRIC_NAME, READER_STACK_BYTES, UP_VALUE,
};
use status_page::config::validate_config;
use status_page::error::{StateFault, StatusPageError};
use status_page::model::{ComponentConfig, ComponentState, PageConfig, RuleConfig, StateFetcher, StatePair, DEFAULT_LIMITS};
use status_page::types::StateConnectFn;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tempfile::tempdir;
use tokio::sync::oneshot;
use types::TestResult;


const TENANT: &str = "acme";


const OTHER_TENANT: &str = "globex";


const NOW: u64 = 1_792_976_400;


const WINDOW: u32 = 300;


const DOWN_AFTER: u32 = 2;


const FAILED: f64 = 0.0;


const RECOVER: u32 = 2;


const HUGE_STACK: usize = 1 << 46;


const MANY_POINTS: u64 = 60_000;


const HEX_LEN: usize = 64;


const HEX_DIGITS: usize = 16;


const LOCATION_MAX: usize = 64;


const SAMPLE_GAP: u64 = 10;


const PAGE_LOCATIONS: usize = 2;


const AT_2: u64 = NOW - 2;


const AT_3: u64 = NOW - 3;


const AT_4: u64 = NOW - 4;


const AT_5: u64 = NOW - 5;


const AT_6: u64 = NOW - 6;


const GAP_2: u64 = 20;


const GAP_3: u64 = 30;


const VALUE_TWO: f64 = 2.0;


const VALUE_HALF: f64 = 0.5;


const VALUE_NEGATIVE: f64 = -1.0;


const WIDE_WINDOW: u32 = 600;


const MORE_RECOVER: u32 = 3;


const CHECKS_ON_PAGE: usize = 2;


const FETCH_WAIT: Duration = Duration::from_secs(4);


const MANY_POINTS_USIZE: usize = 60_000;


#[derive(Clone)]
struct Sample {
    tenant: &'static str,
    check: &'static str,
    location: &'static str,
    at: u64,
    value: f64,
}


fn rule(checks: &[&str], window: u32, recover: u32) -> RuleConfig {
    RuleConfig {
        checks: checks.iter().map(|check| (*check).to_owned()).collect(),
        degraded_after: 1,
        down_after: DOWN_AFTER,
        recover_after: recover,
        window_seconds: window,
        unknown_state: None,
    }
}


fn component(name: &str, service: &str, rule: Option<RuleConfig>) -> ComponentConfig {
    ComponentConfig {
        name: name.to_owned(),
        service: service.to_owned(),
        objective_ppm: None,
        rule,
    }
}


fn config() -> PageConfig {
    PageConfig {
        id: "main".to_owned(),
        tenant: TENANT.to_owned(),
        title: "Acme status".to_owned(),
        checks: vec!["web".to_owned(), "api".to_owned()],
        locations: vec!["eu".to_owned(), "us".to_owned()],
        components: vec![
            component("Website", "svc-web", Some(rule(&["web"], WINDOW, RECOVER))),
            component("Interface", "svc-api", Some(rule(&["api"], WINDOW, 1))),
            component("Static", "svc-static", None),
        ],
    }
}


fn param(query: &MetricQuery, name: &str) -> Option<String> {
    query.params.iter().find(|(key, _)| key == name).map(|(_, value)| value.clone())
}


fn points_of(samples: &[Sample], query: &MetricQuery) -> SeriesData {
    let wanted = (param(query, "tenant"), param(query, "label_value_0"), param(query, "label_value_1"));
    let from = param(query, "from").and_then(|text| text.parse::<u64>().ok()).unwrap_or(u64::MAX);
    let to = param(query, "to").and_then(|text| text.parse::<u64>().ok()).unwrap_or(0);
    let limit = param(query, "limit").and_then(|text| text.parse::<usize>().ok()).unwrap_or(usize::MAX);
    let mut matching: Vec<&Sample> = samples
        .iter()
        .filter(|sample| {
            Some(sample.tenant.to_owned()) == wanted.0
                && Some(sample.check.to_owned()) == wanted.1
                && Some(sample.location.to_owned()) == wanted.2
                && sample.at > from
                && sample.at < to
        })
        .collect();
    matching.sort_by_key(|sample| std::cmp::Reverse(sample.at));
    SeriesData {
        points: matching.iter().take(limit).map(|sample| (sample.at, sample.value)).collect(),
        non_finite: Vec::new(),
    }
}


fn connect_over(rows: Vec<Sample>, log: Arc<Mutex<Vec<MetricQuery>>>) -> StateConnectFn {
    let shared = Arc::new(rows);
    Arc::new(move || {
        let (samples, seen) = (Arc::clone(&shared), Arc::clone(&log));
        Ok(StateFetcher {
            fetch: Box::new(move |query, _limit| {
                seen.lock().map_err(|_poisoned| StateFault::Fetch)?.push(query.clone());
                Ok(points_of(&samples, query))
            }),
            elapsed: Box::new(|| Duration::ZERO),
        })
    })
}


fn fresh_connect(samples: Vec<Sample>) -> StateConnectFn {
    connect_over(samples, Arc::default())
}


fn sample(check: &'static str, location: &'static str, age: u64, value: f64) -> Sample {
    Sample {
        tenant: TENANT,
        check,
        location,
        at: NOW - age,
        value,
    }
}


fn healthy() -> Vec<Sample> {
    ["web", "api"]
        .iter()
        .flat_map(|check| ["eu", "us"].iter().map(move |location| sample(check, location, SAMPLE_GAP, UP_VALUE)))
        .collect()
}


fn pair(check: &str, location: &str) -> StatePair {
    StatePair {
        check: check.to_owned(),
        location: location.to_owned(),
        window: u64::from(WINDOW),
        limit: u64::from(RECOVER),
    }
}


fn states_of(states: &[status_page::model::ServiceState]) -> Vec<(String, ComponentState)> {
    states.iter().map(|state| (state.service.clone(), state.state)).collect()
}


#[test]
fn the_grammars_accept_stored_labels_and_ascii_locations_only() -> TestResult {
    let digest = format!("#{}", "a".repeat(HEX_LEN));
    assert!(is_stored_check("web") && is_stored_check("web-1.eu") && is_stored_check(&digest));
    assert!(is_stored_check(&format!("#{}", "0123456789abcdef".repeat(HEX_LEN / HEX_DIGITS))));
    assert!(!is_stored_check("Website status") && !is_stored_check("#abc") && !is_stored_check(&digest.to_uppercase()));
    assert!(!is_stored_check(&format!("#{}", "g".repeat(HEX_LEN))) && !is_stored_check(""));
    assert!(is_location("eu-west.1_a") && is_location(&"a".repeat(LOCATION_MAX)));
    assert!(!is_location("") && !is_location("-eu") && !is_location("e u") && !is_location("e'u") && !is_location("\u{e9}u"));
    assert!(!is_location(&"a".repeat(LOCATION_MAX + 1)));
    Ok(())
}


#[test]
fn the_plan_takes_the_widest_window_and_most_samples_per_check() -> TestResult {
    let mut wide = config();
    wide.components
        .push(component("Wide", "svc-wide", Some(rule(&["web"], WIDE_WINDOW, MORE_RECOVER))));
    let plan = state_plan(&wide);
    assert_eq!(plan.len(), PAGE_LOCATIONS * CHECKS_ON_PAGE);
    let web = plan.iter().find(|pair| pair.check == "web" && pair.location == "eu").ok_or("pair")?;
    assert_eq!((web.window, web.limit), (u64::from(WIDE_WINDOW), u64::from(MORE_RECOVER)));
    let api = plan.iter().find(|pair| pair.check == "api" && pair.location == "us").ok_or("pair")?;
    assert_eq!((api.window, api.limit), (u64::from(WINDOW), 1));
    let mut unused = config();
    unused.checks.push("unused".to_owned());
    assert_eq!(state_plan(&unused).len(), plan.len());
    Ok(())
}


#[test]
fn the_query_binds_everything_as_parameters_on_the_raw_table_with_a_limit() -> TestResult {
    let hostile = StatePair {
        check: "x' OR 1=1 -- \\".to_owned(),
        location: "`;DROP TABLE t;--".to_owned(),
        window: u64::from(WINDOW),
        limit: u64::from(RECOVER),
    };
    let scope = core_pg::scope::tenant_scope(TENANT)?;
    let query = state_query(&scope, &hostile, NOW)?;
    assert!(!query.sql.contains("OR 1=1") && !query.sql.contains("DROP") && !query.sql.contains(TENANT) && !query.sql.contains(METRIC_NAME));
    assert!(query.sql.contains("= {tenant:String}"));
    assert!(query.sql.contains("if(countIf(NOT isFinite(`value`)) > 0, nan, min(`value`))") && query.sql.contains("FROM `metric_samples`"));
    assert!(query.sql.contains("ORDER BY `ts` DESC\nLIMIT {limit:UInt64}"));
    assert!(query.sql.contains("> toDateTime64({from:UInt64}") && query.sql.contains("< toDateTime64({to:UInt64}"));
    assert_eq!(param(&query, "tenant").as_deref(), Some(TENANT));
    assert_eq!(param(&query, "metric").as_deref(), Some(METRIC_NAME));
    assert_eq!(param(&query, "label_name_0").as_deref(), Some(LABEL_CHECK));
    assert_eq!(param(&query, "label_name_1").as_deref(), Some(LABEL_LOCATION));
    assert_eq!(param(&query, "label_value_0").as_deref(), Some(hostile.check.as_str()));
    assert_eq!(param(&query, "label_value_1").as_deref(), Some(hostile.location.as_str()));
    assert_eq!(param(&query, "from"), Some((NOW - u64::from(WINDOW)).to_string()));
    assert_eq!(param(&query, "to"), Some((NOW + 1).to_string()));
    assert_eq!(param(&query, "limit"), Some(RECOVER.to_string()));
    Ok(())
}


#[test]
fn only_exactly_up_passes_and_a_bad_time_refuses_the_read() -> TestResult {
    let data = SeriesData {
        points: vec![
            (NOW, UP_VALUE),
            (NOW - 1, FAILED),
            (AT_2, VALUE_TWO),
            (AT_3, VALUE_HALF),
            (AT_4, VALUE_NEGATIVE),
        ],
        non_finite: vec![
            NonFiniteBucket {
                ts: AT_5,
                kind: NonFiniteKind::Undefined,
            },
            NonFiniteBucket {
                ts: AT_6,
                kind: NonFiniteKind::PositiveOverflow,
            },
        ],
    };
    let results = results_of(TENANT, &pair("web", "eu"), &data)?;
    let passed: Vec<bool> = results.iter().map(|result| result.passed).collect();
    assert_eq!(passed, [true, false, false, false, false, false, false]);
    assert!(results
        .iter()
        .all(|result| result.tenant == TENANT && result.check == "web" && result.location == "eu"));
    let bad_point = SeriesData {
        points: vec![(u64::MAX, UP_VALUE)],
        non_finite: Vec::new(),
    };
    assert_eq!(results_of(TENANT, &pair("web", "eu"), &bad_point), Err(StateFault::Timestamp));
    let bad_bucket = SeriesData {
        points: Vec::new(),
        non_finite: vec![NonFiniteBucket {
            ts: u64::MAX,
            kind: NonFiniteKind::Undefined,
        }],
    };
    assert_eq!(results_of(TENANT, &pair("web", "eu"), &bad_bucket), Err(StateFault::Timestamp));
    Ok(())
}


#[test]
fn collect_stops_on_the_flag_the_budget_the_cap_and_any_fetch_fault() -> TestResult {
    let scope = core_pg::scope::tenant_scope(TENANT)?;
    let plan = state_plan(&config());
    let stopped = AtomicBool::new(true);
    assert_eq!(collect(&fresh_connect(healthy()), &scope, &plan, NOW, &stopped), Err(StateFault::Stopped));
    let running = AtomicBool::new(false);
    let good = collect(&fresh_connect(healthy()), &scope, &plan, NOW, &running)?;
    assert_eq!(good.len(), plan.len());
    let spent: StateConnectFn = Arc::new(|| {
        Ok(StateFetcher {
            fetch: Box::new(|_query, _limit| Ok(SeriesData::default())),
            elapsed: Box::new(|| Duration::from_millis(MAX_STATE_ROUND_MS)),
        })
    });
    assert_eq!(collect(&spent, &scope, &plan, NOW, &running), Err(StateFault::Budget));
    let failing: StateConnectFn = Arc::new(|| {
        Ok(StateFetcher {
            fetch: Box::new(|_query, _limit| Err(StateFault::Fetch)),
            elapsed: Box::new(|| Duration::ZERO),
        })
    });
    assert_eq!(collect(&failing, &scope, &plan, NOW, &running), Err(StateFault::Fetch));
    let broken: StateConnectFn = Arc::new(|| Err(StateFault::Settings));
    assert_eq!(collect(&broken, &scope, &plan, NOW, &running), Err(StateFault::Settings));
    let flood: StateConnectFn = Arc::new(|| {
        Ok(StateFetcher {
            fetch: Box::new(|_query, _limit| {
                Ok(SeriesData {
                    points: (0..MANY_POINTS).map(|offset| (NOW - offset, UP_VALUE)).collect(),
                    non_finite: Vec::new(),
                })
            }),
            elapsed: Box::new(|| Duration::ZERO),
        })
    });
    assert_eq!(collect(&flood, &scope, &plan, NOW, &running), Err(StateFault::Capacity));
    let one_pair = [pair("web", "eu")];
    assert_eq!(collect(&flood, &scope, &one_pair, NOW, &running)?.len(), MANY_POINTS_USIZE);
    Ok(())
}


#[test]
fn a_dropped_round_sets_the_stop_flag() -> TestResult {
    let flag = Arc::new(AtomicBool::new(false));
    let guard = StopOnDrop(Arc::clone(&flag));
    assert!(!flag.load(Ordering::SeqCst));
    drop(guard);
    assert!(flag.load(Ordering::SeqCst));
    Ok(())
}


#[test]
fn a_thread_that_cannot_start_is_a_fault_and_a_dropped_round_is_not() -> TestResult {
    assert_eq!(spawn_reader(HUGE_STACK, Box::new(|| {})), Err(StateFault::Thread));
    let (sender, receiver) = oneshot::channel();
    drop(receiver);
    deliver(sender, Ok(Vec::new()));
    Ok(())
}


#[tokio::test]
async fn a_reader_that_never_sends_is_a_thread_fault() -> TestResult {
    let (sender, receiver) = oneshot::channel::<Result<Vec<status_page::model::CheckResult>, StateFault>>();
    drop(sender);
    assert_eq!(delivered(receiver).await, Err(StateFault::Thread));
    let (kept, waiting) = oneshot::channel();
    deliver(kept, Err(StateFault::Budget));
    assert_eq!(delivered(waiting).await, Err(StateFault::Budget));
    Ok(())
}


#[tokio::test]
async fn read_results_runs_off_the_runtime_and_a_failed_spawn_is_a_fault() -> TestResult {
    let scope = core_pg::scope::tenant_scope(TENANT)?;
    let plan = state_plan(&config());
    let connect = fresh_connect(healthy());
    let results = read_results(&connect, &scope, plan.clone(), NOW, READER_STACK_BYTES).await?;
    assert_eq!(results.len(), plan.len());
    assert_eq!(read_results(&connect, &scope, plan, NOW, HUGE_STACK).await, Err(StateFault::Thread));
    Ok(())
}


#[tokio::test]
async fn states_follow_the_thresholds_and_other_tenants_never_count() -> TestResult {
    let scope = core_pg::scope::tenant_scope(TENANT)?;
    let now = i64::try_from(NOW)?;
    let seen = Arc::new(Mutex::new(Vec::new()));
    let operational = read_states(&config(), &scope, &connect_over(healthy(), Arc::clone(&seen)), now).await?;
    assert_eq!(
        states_of(&operational),
        [
            ("svc-web".to_owned(), ComponentState::Operational),
            ("svc-api".to_owned(), ComponentState::Operational)
        ]
    );
    let queries = seen.lock().map_err(|_poisoned| "lock")?.clone();
    assert_eq!(queries.len(), PAGE_LOCATIONS * CHECKS_ON_PAGE);
    assert!(queries.iter().all(|query| param(query, "tenant").as_deref() == Some(TENANT)));
    let mut one_down = healthy();
    one_down.push(sample("web", "eu", 1, FAILED));
    let degraded = read_states(&config(), &scope, &fresh_connect(one_down.clone()), now).await?;
    assert_eq!(degraded.first().map(|state| state.state), Some(ComponentState::Degraded));
    one_down.push(sample("web", "us", 1, FAILED));
    let major = read_states(&config(), &scope, &fresh_connect(one_down), now).await?;
    assert_eq!(major.first().map(|state| state.state), Some(ComponentState::MajorOutage));
    let mut foreign = healthy();
    foreign.extend([
        Sample {
            tenant: OTHER_TENANT,
            check: "web",
            location: "eu",
            at: NOW - 1,
            value: FAILED,
        },
        Sample {
            tenant: OTHER_TENANT,
            check: "web",
            location: "us",
            at: NOW - 1,
            value: FAILED,
        },
    ]);
    let unchanged = read_states(&config(), &scope, &fresh_connect(foreign), now).await?;
    assert_eq!(unchanged, operational);
    Ok(())
}


#[tokio::test]
async fn recovery_needs_the_newest_samples_the_rules_ask_for_and_a_non_finite_bucket_fails() -> TestResult {
    let scope = core_pg::scope::tenant_scope(TENANT)?;
    let now = i64::try_from(NOW)?;
    let mut flapping = healthy();
    flapping.push(sample("web", "eu", GAP_2, FAILED));
    flapping.push(sample("web", "us", GAP_2, FAILED));
    let held = read_states(&config(), &scope, &fresh_connect(flapping.clone()), now).await?;
    assert_eq!(held.first().map(|state| state.state), Some(ComponentState::MajorOutage));
    let mut old = healthy();
    old.push(sample("web", "eu", GAP_3, FAILED));
    old.push(sample("web", "eu", GAP_2, UP_VALUE));
    let recovered = read_states(&config(), &scope, &fresh_connect(old), now).await?;
    assert_eq!(recovered.first().map(|state| state.state), Some(ComponentState::Operational));
    let non_finite: StateConnectFn = Arc::new(|| {
        Ok(StateFetcher {
            fetch: Box::new(|_query, _limit| {
                Ok(SeriesData {
                    points: Vec::new(),
                    non_finite: vec![NonFiniteBucket {
                        ts: NOW - 1,
                        kind: NonFiniteKind::Undefined,
                    }],
                })
            }),
            elapsed: Box::new(|| Duration::ZERO),
        })
    });
    let bad = read_states(&config(), &scope, &non_finite, now).await?;
    assert_eq!(bad.first().map(|state| state.state), Some(ComponentState::MajorOutage));
    let too_old = read_states(&config(), &scope, &fresh_connect(Vec::new()), now).await?;
    assert_eq!(too_old.first().map(|state| state.state), Some(ComponentState::Unknown));
    Ok(())
}


#[tokio::test]
async fn a_clock_before_the_epoch_and_a_failing_reader_give_a_fault() -> TestResult {
    let scope = core_pg::scope::tenant_scope(TENANT)?;
    assert_eq!(
        read_states(&config(), &scope, &fresh_connect(healthy()), -1).await,
        Err(StateFault::Timestamp)
    );
    let broken: StateConnectFn = Arc::new(|| Err(StateFault::Settings));
    assert_eq!(
        read_states(&config(), &scope, &broken, i64::try_from(NOW)?).await,
        Err(StateFault::Settings)
    );
    let mut other = config();
    other.tenant = OTHER_TENANT.to_owned();
    let mismatch = read_states(&other, &scope, &fresh_connect(healthy()), i64::try_from(NOW)?).await;
    assert_eq!(mismatch, Err(StateFault::Derive));
    Ok(())
}


#[test]
fn a_fault_is_reported_once_per_change() -> TestResult {
    let seen = AtomicU8::new(0);
    assert_eq!(fault_news(&seen, None), None);
    assert_eq!(fault_news(&seen, Some(StateFault::Fetch)), Some(StateFault::Fetch));
    assert_eq!(fault_news(&seen, Some(StateFault::Fetch)), None);
    assert_eq!(fault_news(&seen, Some(StateFault::Budget)), Some(StateFault::Budget));
    assert_eq!(fault_news(&seen, None), None);
    assert_eq!(fault_news(&seen, Some(StateFault::Budget)), Some(StateFault::Budget));
    Ok(())
}


#[test]
fn every_fault_has_its_own_code_and_a_fixed_text() -> TestResult {
    let all = [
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
    let mut codes: Vec<u8> = all.iter().map(|fault| fault_code(Some(*fault))).collect();
    codes.sort_unstable();
    codes.dedup();
    assert_eq!(codes.len(), all.len());
    assert_eq!(fault_code(None), 0);
    assert!(!codes.contains(&0));
    assert!(all.iter().all(|fault| !fault.to_string().is_empty()));
    Ok(())
}


fn refused(change: impl Fn(&mut PageConfig)) -> Option<StatusPageError> {
    let mut page = config();
    change(&mut page);
    validate_config(&page, &DEFAULT_LIMITS).err()
}


#[test]
fn the_page_config_refuses_what_would_make_a_round_unbounded_or_wrong() -> TestResult {
    assert!(validate_config(&config(), &DEFAULT_LIMITS).is_ok());
    assert!(matches!(
        refused(|page| page.locations = (0..=MAX_LOCATIONS).map(|index| format!("l{index}")).collect()),
        Some(StatusPageError::TooMany { what: "locations", .. })
    ));
    assert!(matches!(
        refused(|page| page.locations = vec!["eu".to_owned(), "eu".to_owned()]),
        Some(StatusPageError::InvalidChecks {
            field: "locations",
            reason: "duplicate"
        })
    ));
    assert!(matches!(
        refused(|page| page.locations = vec!["-eu".to_owned()]),
        Some(StatusPageError::InvalidChecks { field: "locations", .. })
    ));
    assert!(matches!(
        refused(|page| page.locations = Vec::new()),
        Some(StatusPageError::InvalidChecks { field: "locations", .. })
    ));
    assert!(matches!(
        refused(|page| {
            page.checks.push("Display Name".to_owned());
        }),
        Some(StatusPageError::InvalidChecks { field: "checks", .. })
    ));
    assert!(matches!(
        refused(|page| {
            page.checks.push("web".to_owned());
        }),
        Some(StatusPageError::InvalidChecks {
            field: "checks",
            reason: "duplicate"
        })
    ));
    assert!(matches!(
        refused(|page| {
            if let Some(Some(window)) = page.components.first_mut().map(|first| first.rule.as_mut()) {
                window.window_seconds = MAX_STATE_WINDOW_SECONDS + 1;
            }
        }),
        Some(StatusPageError::InvalidRule {
            reason: "window_seconds too large",
            ..
        })
    ));
    assert!(matches!(
        refused(|page| {
            if let Some(Some(rule)) = page.components.first_mut().map(|first| first.rule.as_mut()) {
                rule.recover_after = MAX_RECOVER_AFTER + 1;
            }
        }),
        Some(StatusPageError::InvalidRule {
            reason: "recover_after too large",
            ..
        })
    ));
    assert!(refused(|page| {
        if let Some(Some(rule)) = page.components.first_mut().map(|first| first.rule.as_mut()) {
            rule.window_seconds = MAX_STATE_WINDOW_SECONDS;
            rule.recover_after = MAX_RECOVER_AFTER;
        }
    })
    .is_none());
    Ok(())
}


#[test]
fn the_state_query_cap_is_checked_at_load() -> TestResult {
    let page_with = |checks: usize, locations: usize| {
        let names: Vec<String> = (0..checks).map(|index| format!("c{index}")).collect();
        let mut page = config();
        page.checks = names.clone();
        page.locations = (0..locations).map(|index| format!("l{index}")).collect();
        page.components = vec![component(
            "W",
            "svc-w",
            Some(rule(&names.iter().map(String::as_str).collect::<Vec<_>>(), WINDOW, RECOVER)),
        )];
        page
    };
    assert!(validate_config(&page_with(MAX_STATE_QUERIES / MAX_LOCATIONS, MAX_LOCATIONS), &DEFAULT_LIMITS).is_ok());
    let over = validate_config(&page_with(MAX_STATE_QUERIES / MAX_LOCATIONS + 1, MAX_LOCATIONS), &DEFAULT_LIMITS);
    assert!(matches!(over, Err(StatusPageError::TooMany { what: "state queries", .. })));
    Ok(())
}


#[test]
fn the_fetch_settings_are_read_afresh_and_every_failure_is_a_settings_fault() -> TestResult {
    let dir = tempdir()?;
    assert!(matches!(connect_fetcher(&dir.path().join("missing.yaml")), Err(StateFault::Settings)));
    let site = stub::start_clickhouse(|_| String::new())?;
    let file = stub::write_fetch_file(dir.path(), site.port)?;
    let text = std::fs::read_to_string(&file)?;
    std::fs::write(&file, format!("{text}ca_file: {}\n", dir.path().join("missing-ca.pem").display()))?;
    assert!(matches!(connect_fetcher(&file), Err(StateFault::Settings)));
    std::fs::write(&file, text.replace("ch.pass", "missing.pass"))?;
    assert!(matches!(connect_fetcher(&file), Err(StateFault::Settings)));
    std::fs::write(&file, text)?;
    assert!(connect_fetcher(&file).is_ok());
    let connect = connect_checks(file);
    assert!(connect().is_ok());
    Ok(())
}


#[test]
fn the_real_fetcher_sends_the_query_and_reads_the_reply_and_a_dead_server_is_a_fetch_fault() -> TestResult {
    let dir = tempdir()?;
    let rows = format!("{}\t1\n{}\t0\n{}\tnan\n", NOW - 1, AT_2, AT_3);
    let site = stub::start_clickhouse(move |_request| rows.clone())?;
    let file = stub::write_fetch_file(dir.path(), site.port)?;
    let fetcher = connect_fetcher(&file)?;
    let scope = core_pg::scope::tenant_scope(TENANT)?;
    let query = state_query(&scope, &pair("web", "eu"), NOW)?;
    let data = (fetcher.fetch)(&query, FETCH_WAIT)?;
    assert_eq!(data.points, [(NOW - 1, UP_VALUE), (AT_2, FAILED)]);
    assert_eq!(data.non_finite.len(), 1);
    assert!((fetcher.elapsed)() < Duration::from_millis(MAX_STATE_ROUND_MS));
    let sent = site.requests.lock().map_err(|_poisoned| "lock")?.join("\n");
    assert!(sent.contains("param_tenant=acme") && sent.contains("param_limit=2") && sent.contains("LIMIT"));
    let dead = stub::write_fetch_file(dir.path(), 1)?;
    let lost = connect_fetcher(&dead)?;
    assert_eq!((lost.fetch)(&query, FETCH_WAIT).err(), Some(StateFault::Fetch));
    Ok(())
}
