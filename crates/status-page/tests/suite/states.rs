use crate::harness::{state_with, TENANT};
use crate::types::{Clock, TestResult};
use core_pg::scope::tenant_scope;
use metric_alerts::fetch::SeriesData;
use status_page::error::{StateFault, StoreError};
use status_page::model::{ComponentConfig, IncidentInput, PageConfig, PageSettings, PageState, RuleConfig, StateFetcher};
use status_page::publish::{first_publish_with, publisher_with, round_states, run_rounds_owned, run_rounds_with, tick, tick_with};
use status_page::store_model::PublishedRead;
use status_page::types::{IncidentReadFn, StateConnectFn};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;


const NOW_SECONDS: u64 = 1_792_976_400;


const MILLIS: u64 = 1000;


const WINDOW: u32 = 300;


const TITLE: &str = "Checkout is down";


const THREE_ROUNDS: u64 = 3;


const DOWN: u32 = 2;


const UP: f64 = 1.0;


const DOWN_VALUE: f64 = 0.0;


const EXTRA_CONNECTS: usize = 2;


#[derive(Clone)]
struct Switches {
    up: Arc<AtomicBool>,
    store_down: Arc<AtomicBool>,
    checks_down: Arc<AtomicBool>,
    connects: Arc<AtomicUsize>,
}


fn switches() -> Switches {
    Switches {
        up: Arc::new(AtomicBool::new(true)),
        store_down: Arc::new(AtomicBool::new(false)),
        checks_down: Arc::new(AtomicBool::new(false)),
        connects: Arc::new(AtomicUsize::new(0)),
    }
}


fn config() -> PageConfig {
    PageConfig {
        id: "main".to_owned(),
        tenant: TENANT.to_owned(),
        title: "Acme status".to_owned(),
        checks: vec!["web".to_owned()],
        locations: vec!["eu".to_owned()],
        components: vec![ComponentConfig {
            name: "Website".to_owned(),
            service: "svc-web".to_owned(),
            objective_ppm: None,
            rule: Some(RuleConfig {
                checks: vec!["web".to_owned()],
                degraded_after: 1,
                down_after: DOWN,
                recover_after: 1,
                window_seconds: WINDOW,
                unknown_state: None,
            }),
        }],
    }
}


fn incident() -> IncidentInput {
    IncidentInput {
        tenant: TENANT.to_owned(),
        service: "svc-web".to_owned(),
        published: true,
        public_title: TITLE.to_owned(),
        started_at: 0,
        resolved_at: None,
        updates: Vec::new(),
        omitted_updates: 0,
        internal_note: String::new(),
        assignee: String::new(),
        asset_ids: Vec::new(),
        addresses: Vec::new(),
    }
}


fn reader(switches: &Switches) -> IncidentReadFn {
    let down = Arc::clone(&switches.store_down);
    Box::new(move |_scope, _services| {
        let failed = down.load(Ordering::SeqCst);
        Box::pin(async move {
            if failed {
                Err(StoreError::BadRow { column: "down" })
            } else {
                Ok(PublishedRead {
                    incidents: vec![incident()],
                    total: 1,
                    ongoing: 1,
                })
            }
        })
    })
}


fn checks(switches: &Switches) -> StateConnectFn {
    let (up, down, connects) = (
        Arc::clone(&switches.up),
        Arc::clone(&switches.checks_down),
        Arc::clone(&switches.connects),
    );
    Arc::new(move || {
        connects.fetch_add(1, Ordering::SeqCst);
        if down.load(Ordering::SeqCst) {
            Err(StateFault::Settings)
        } else {
            let value = if up.load(Ordering::SeqCst) { UP } else { DOWN_VALUE };
            Ok(StateFetcher {
                fetch: Box::new(move |_query, _limit| {
                    Ok(SeriesData {
                        points: vec![(NOW_SECONDS - 1, value)],
                        non_finite: Vec::new(),
                    })
                }),
                elapsed: Box::new(|| Duration::ZERO),
            })
        }
    })
}


fn at_now() -> (Arc<PageState>, Clock) {
    let (state, clock) = state_with(PageSettings::default());
    clock.store(NOW_SECONDS * MILLIS, Ordering::SeqCst);
    (state, clock)
}


fn served(state: &PageState) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    let snapshot = state.snapshot.load_full().ok_or("no snapshot")?;
    Ok(serde_json::from_str(&snapshot.json)?)
}


fn website_state(state: &PageState) -> Result<String, Box<dyn std::error::Error>> {
    let page = served(state)?;
    let found = page
        .get("components")
        .and_then(|components| components.as_array())
        .and_then(|components| components.first())
        .and_then(|component| component.get("state"))
        .and_then(|value| value.as_str())
        .ok_or("no state")?
        .to_owned();
    Ok(found)
}


fn generated_at(state: &PageState) -> Result<i64, Box<dyn std::error::Error>> {
    Ok(served(state)?
        .get("generated_at")
        .and_then(serde_json::Value::as_i64)
        .ok_or("no generated_at")?)
}


fn incident_titles(state: &PageState) -> Result<String, Box<dyn std::error::Error>> {
    Ok(serde_json::to_string(served(state)?.get("incidents").ok_or("no incidents")?)?)
}


#[tokio::test]
async fn a_round_shows_the_derived_states_at_the_injected_clock() -> TestResult {
    let (state, clock) = at_now();
    let (switches, scope) = (switches(), tenant_scope(TENANT)?);
    let (read, connect) = (reader(&switches), checks(&switches));
    first_publish_with(&config(), &state, &read, &scope, Some(&connect)).await?;
    assert_eq!(website_state(&state)?, "operational");
    assert_eq!(generated_at(&state)?, i64::try_from(NOW_SECONDS)?);
    switches.up.store(false, Ordering::SeqCst);
    tick_with(&config(), &state, &read, &scope, Some(&connect)).await;
    assert_eq!(website_state(&state)?, "degraded");
    clock.store((NOW_SECONDS + 1) * MILLIS, Ordering::SeqCst);
    tick_with(&config(), &state, &read, &scope, Some(&connect)).await;
    assert_eq!(generated_at(&state)?, i64::try_from(NOW_SECONDS + 1)?);
    Ok(())
}


#[tokio::test]
async fn a_failed_check_read_after_a_good_round_makes_every_component_unknown() -> TestResult {
    let (state, _clock) = at_now();
    let (switches, scope) = (switches(), tenant_scope(TENANT)?);
    let (read, connect) = (reader(&switches), checks(&switches));
    first_publish_with(&config(), &state, &read, &scope, Some(&connect)).await?;
    assert_eq!(website_state(&state)?, "operational");
    switches.checks_down.store(true, Ordering::SeqCst);
    tick_with(&config(), &state, &read, &scope, Some(&connect)).await;
    assert_eq!(website_state(&state)?, "unknown");
    tick_with(&config(), &state, &read, &scope, Some(&connect)).await;
    assert_eq!(website_state(&state)?, "unknown");
    switches.checks_down.store(false, Ordering::SeqCst);
    tick_with(&config(), &state, &read, &scope, Some(&connect)).await;
    assert_eq!(website_state(&state)?, "operational");
    Ok(())
}


#[tokio::test]
async fn a_failed_incident_read_republishes_this_rounds_states_with_the_last_good_read() -> TestResult {
    let (state, _clock) = at_now();
    let (switches, scope) = (switches(), tenant_scope(TENANT)?);
    let (read, connect) = (reader(&switches), checks(&switches));
    first_publish_with(&config(), &state, &read, &scope, Some(&connect)).await?;
    assert!(incident_titles(&state)?.contains(TITLE));
    switches.store_down.store(true, Ordering::SeqCst);
    switches.up.store(false, Ordering::SeqCst);
    tick_with(&config(), &state, &read, &scope, Some(&connect)).await;
    assert_eq!(website_state(&state)?, "degraded");
    assert!(incident_titles(&state)?.contains(TITLE));
    assert!(served(&state)?.get("unread").is_none());
    Ok(())
}


#[tokio::test]
async fn before_any_good_read_a_failed_one_publishes_the_unread_page_with_the_states() -> TestResult {
    let (state, _clock) = at_now();
    let (switches, scope) = (switches(), tenant_scope(TENANT)?);
    switches.store_down.store(true, Ordering::SeqCst);
    let (read, connect) = (reader(&switches), checks(&switches));
    first_publish_with(&config(), &state, &read, &scope, Some(&connect)).await?;
    assert_eq!(website_state(&state)?, "operational");
    assert!(!incident_titles(&state)?.contains(TITLE));
    switches.up.store(false, Ordering::SeqCst);
    tick_with(&config(), &state, &read, &scope, Some(&connect)).await;
    assert_eq!(website_state(&state)?, "degraded");
    assert!(state.held_read.load_full().is_none());
    Ok(())
}


#[tokio::test]
async fn without_a_feed_every_component_stays_unknown_and_no_connection_is_made() -> TestResult {
    let (state, _clock) = at_now();
    let (switches, scope) = (switches(), tenant_scope(TENANT)?);
    let read = reader(&switches);
    first_publish_with(&config(), &state, &read, &scope, None).await?;
    tick(&config(), &state, &read, &scope).await;
    assert_eq!(website_state(&state)?, "unknown");
    assert_eq!(switches.connects.load(Ordering::SeqCst), 0);
    assert!(round_states(&config(), &state, &scope, None, 0).await.is_empty());
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn the_rounds_read_the_checks_at_every_tick() -> TestResult {
    let (state, _clock) = at_now();
    let (switches, scope) = (switches(), tenant_scope(TENANT)?);
    let (read, connect) = (reader(&switches), checks(&switches));
    publisher_with(&config(), &state, &read, &scope, (Some(&connect), THREE_ROUNDS)).await;
    assert_eq!(switches.connects.load(Ordering::SeqCst), usize::try_from(THREE_ROUNDS)?);
    run_rounds_with(&config(), &state, &read, &scope, (&Some(Arc::clone(&connect)), 1)).await;
    assert_eq!(switches.connects.load(Ordering::SeqCst), usize::try_from(THREE_ROUNDS)? + EXTRA_CONNECTS);
    let owned = (Arc::new(config()), Arc::clone(&state), reader(&switches), tenant_scope(TENANT)?);
    run_rounds_owned(owned.0, owned.1, owned.2, owned.3, (Some(connect), 1)).await;
    assert_eq!(
        switches.connects.load(Ordering::SeqCst),
        usize::try_from(THREE_ROUNDS)? + EXTRA_CONNECTS + EXTRA_CONNECTS
    );
    Ok(())
}
