use crate::harness::{state_with, TENANT};
use crate::types::TestResult;
use core_pg::error::PgError;
use core_pg::query::{CLIENT_DEADLINE_MARGIN, QUERY_WINDOWS};
use core_pg::scope::{tenant_of, tenant_scope, TenantScope};
use core_pg::settings::MAX_DEADLINE_SECS;
use status_page::app::{run_app_with, AppFile};
use status_page::error::{StatusPageError, StoreError};
use status_page::limiter::new_state;
use status_page::model::{ComponentConfig, IncidentInput, IncidentUpdateInput, PageConfig, PageSettings, Snapshot};
use status_page::publish::{
    declared_services, error_class, fetch, first_publish, fit_page, fit_reason, is_clean, omission_changed, omission_reason, publish_page,
    publish_read, publisher, read_within, refusal_changed, refuse_unsafe_text, render_class, run_rounds, settings_cut, tick, MAX_RENDERS_PER_TICK,
    READER_QUERIES, READ_DEADLINE,
};
use status_page::settings::{shared_settings, validate_settings};
use status_page::store_model::PublishedRead;
use status_page::types::IncidentReadFn;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::time::{sleep, Instant};


const DEFAULT_CONNECT_SECS: u64 = 5;


const DEFAULT_STATEMENT_SECS: u64 = 30;


const EXPECTED_DEFAULT_CUT_SECS: u64 = 205;


const OTHER_TENANT: &str = "globex";


const SERVICE: &str = "svc-web";


const SECRET_NOTE: &str = "SECRET-INTERNAL-NOTE 10.0.0.5";


const OTHER_TITLE: &str = "GLOBEX-ONLY-TITLE";


const INTERVAL: u64 = 60;


const FAST_INTERVAL: u64 = 5;


const TOO_FAST_INTERVAL: u64 = 4;


const TOO_SLOW_INTERVAL: u64 = 3601;


const TWO_READS: usize = 2;


const SLOW_READ_SECONDS: u64 = 20;


const SKIPPED_BY_SLOW_READ: u64 = 4;


const PAGE: &str = "id: main
tenant: acme
title: Acme status
components:
  - name: Website
    service: svc-web
";


const BAD_TENANT_PAGE: &str = "id: main
tenant: bad tenant
title: Acme status
components:
  - name: Website
    service: svc-web
";


#[derive(Default)]
struct Fake {
    incidents: Vec<IncidentInput>,
    fail: bool,
    leak: bool,
    never: bool,
    delay_seconds: u64,
    hidden: usize,
    hidden_ongoing: usize,
    seen: Vec<String>,
    services_seen: Vec<Vec<String>>,
}


fn lock_error<Guard>(_poisoned: PoisonError<Guard>) -> StoreError {
    StoreError::BadRow { column: "lock" }
}


fn incident(tenant: &str, title: &str) -> IncidentInput {
    IncidentInput {
        tenant: tenant.to_owned(),
        service: SERVICE.to_owned(),
        published: true,
        public_title: title.to_owned(),
        started_at: 0,
        resolved_at: None,
        updates: Vec::new(),
        omitted_updates: 0,
        internal_note: SECRET_NOTE.to_owned(),
        assignee: "alice".to_owned(),
        asset_ids: vec!["asset-1".to_owned()],
        addresses: vec!["10.0.0.5".to_owned()],
    }
}


fn config() -> PageConfig {
    PageConfig {
        id: "main".to_owned(),
        tenant: TENANT.to_owned(),
        title: "Acme status".to_owned(),
        checks: Vec::new(),
        locations: Vec::new(),
        components: vec![ComponentConfig {
            name: "Website".to_owned(),
            service: SERVICE.to_owned(),
            objective_ppm: None,
            rule: None,
        }],
    }
}


fn answer(shared: &Arc<Mutex<Fake>>, scope: &TenantScope, services: Vec<String>) -> Result<(Vec<IncidentInput>, Fake), StoreError> {
    let mut fake = shared.lock().map_err(lock_error)?;
    fake.seen.push(tenant_of(scope).to_owned());
    fake.services_seen.push(services.clone());
    let rows = fake
        .incidents
        .iter()
        .filter(|row| fake.leak || row.tenant == tenant_of(scope))
        .filter(|row| services.contains(&row.service))
        .cloned()
        .collect();
    Ok((
        rows,
        Fake {
            fail: fake.fail,
            never: fake.never,
            delay_seconds: fake.delay_seconds,
            hidden: fake.hidden,
            hidden_ongoing: fake.hidden_ongoing,
            ..Fake::default()
        },
    ))
}


fn reader(shared: &Arc<Mutex<Fake>>) -> IncidentReadFn {
    let outer = Arc::clone(shared);
    Box::new(move |scope, services| {
        let inner = Arc::clone(&outer);
        Box::pin(async move {
            let (rows, flags) = answer(&inner, &scope, services)?;
            sleep(Duration::from_secs(flags.delay_seconds)).await;
            if flags.never {
                std::future::pending::<()>().await;
            }
            if flags.fail {
                Err(StoreError::BadRow { column: "down" })
            } else {
                let ongoing = rows.iter().filter(|row| row.resolved_at.is_none()).count();
                Ok(PublishedRead {
                    total: rows.len() + flags.hidden,
                    ongoing: ongoing + flags.hidden_ongoing,
                    incidents: rows,
                })
            }
        })
    })
}


fn shared_with(incidents: Vec<IncidentInput>) -> Arc<Mutex<Fake>> {
    Arc::new(Mutex::new(Fake {
        incidents,
        ..Fake::default()
    }))
}


fn change(shared: &Arc<Mutex<Fake>>, edit: impl FnOnce(&mut Fake)) -> TestResult {
    let mut fake = shared.lock().map_err(|_poisoned| "lock")?;
    edit(&mut fake);
    Ok(())
}


fn listen() -> tracing::subscriber::DefaultGuard {
    tracing::subscriber::set_default(tracing_subscriber::fmt().with_writer(std::io::sink).finish())
}


fn served(state: &status_page::model::PageState) -> Result<Arc<Snapshot>, &'static str> {
    state.snapshot.load_full().ok_or("nothing served")
}


fn interval_settings(seconds: u64) -> PageSettings {
    PageSettings {
        publish_interval_seconds: seconds,
        ..PageSettings::default()
    }
}


#[tokio::test(start_paused = true)]
async fn two_ticks_publish_two_snapshots_and_the_etag_follows_the_content() -> TestResult {
    let (state, _clock) = state_with(PageSettings::default());
    let shared = shared_with(vec![incident(TENANT, "Website down")]);
    let read = reader(&shared);
    let scope = tenant_scope(TENANT)?;
    first_publish(&config(), &state, &read, &scope).await?;
    let first = served(&state)?;
    assert!(first.json.contains("Website down"));
    publisher(&config(), &state, &read, &scope, 1).await;
    assert_eq!(served(&state)?.etag, first.etag);
    change(&shared, |fake| fake.incidents.push(incident(TENANT, "Mail slow")))?;
    publisher(&config(), &state, &read, &scope, 1).await;
    let third = served(&state)?;
    assert_ne!(third.etag, first.etag);
    assert!(third.json.contains("Mail slow") && third.html.contains("Mail slow"));
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_failing_read_keeps_the_old_snapshot_and_the_next_tick_recovers() -> TestResult {
    let _listener = listen();
    let (state, _clock) = state_with(PageSettings::default());
    let shared = shared_with(vec![incident(TENANT, "Website down")]);
    let read = reader(&shared);
    let scope = tenant_scope(TENANT)?;
    first_publish(&config(), &state, &read, &scope).await?;
    let before = served(&state)?;
    change(&shared, |fake| {
        fake.fail = true;
        fake.incidents.clear();
    })?;
    publisher(&config(), &state, &read, &scope, 1).await;
    assert_eq!(*served(&state)?, *before);
    change(&shared, |fake| {
        fake.fail = false;
        fake.incidents.push(incident(TENANT, "Back again"));
    })?;
    publisher(&config(), &state, &read, &scope, 1).await;
    assert!(served(&state)?.json.contains("Back again"));
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_failed_first_read_serves_a_page_without_incidents_and_unknown_components() -> TestResult {
    let _listener = listen();
    let (state, _clock) = state_with(PageSettings::default());
    let shared = shared_with(vec![incident(TENANT, "Website down")]);
    change(&shared, |fake| fake.fail = true)?;
    first_publish(&config(), &state, &reader(&shared), &tenant_scope(TENANT)?).await?;
    let page = served(&state)?;
    assert!(!page.json.contains("Website down"));
    assert!(page.json.contains("unknown") && !page.json.contains("operational"));
    assert!(page.html.contains("Website"));
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn another_tenants_incidents_never_appear_and_every_read_is_scoped() -> TestResult {
    let (state, _clock) = state_with(PageSettings::default());
    let shared = shared_with(vec![incident(OTHER_TENANT, OTHER_TITLE), incident(TENANT, "Mine")]);
    let read = reader(&shared);
    let scope = tenant_scope(TENANT)?;
    first_publish(&config(), &state, &read, &scope).await?;
    publisher(&config(), &state, &read, &scope, 1).await;
    let page = served(&state)?;
    assert!(page.json.contains("Mine"));
    assert!(!page.json.contains(OTHER_TITLE) && !page.html.contains(OTHER_TITLE));
    let seen = shared.lock().map_err(|_poisoned| "lock")?.seen.clone();
    assert_eq!(seen.len(), TWO_READS);
    assert!(seen.iter().all(|tenant| tenant == TENANT));
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_reader_that_leaks_another_tenant_cannot_change_the_page() -> TestResult {
    let (state, _clock) = state_with(PageSettings::default());
    let shared = shared_with(vec![incident(TENANT, "Mine")]);
    let read = reader(&shared);
    let scope = tenant_scope(TENANT)?;
    first_publish(&config(), &state, &read, &scope).await?;
    let before = served(&state)?;
    change(&shared, |fake| {
        fake.leak = true;
        fake.incidents.push(incident(OTHER_TENANT, OTHER_TITLE));
    })?;
    tick(&config(), &state, &read, &scope).await;
    assert_eq!(*served(&state)?, *before);
    assert!(!before.json.contains(OTHER_TITLE));
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn internal_notes_never_reach_the_outputs_and_titles_are_escaped() -> TestResult {
    let (state, _clock) = state_with(PageSettings::default());
    let shared = shared_with(vec![incident(TENANT, "<script>alert(1)</script>")]);
    first_publish(&config(), &state, &reader(&shared), &tenant_scope(TENANT)?).await?;
    let page = served(&state)?;
    [&page.json, &page.html].iter().for_each(|text| {
        assert!(!text.contains("SECRET") && !text.contains("10.0.0.5") && !text.contains("alice") && !text.contains("asset-1"));
    });
    assert!(!page.html.contains("<script>"));
    assert!(page.html.contains("&lt;script&gt;"));
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_reload_of_the_interval_applies_at_the_next_tick() -> TestResult {
    let (state, _clock) = state_with(interval_settings(INTERVAL));
    let shared = shared_with(Vec::new());
    let read = reader(&shared);
    let scope = tenant_scope(TENANT)?;
    let started = Instant::now();
    publisher(&config(), &state, &read, &scope, 1).await;
    assert_eq!(started.elapsed(), Duration::from_secs(INTERVAL));
    state.settings.store(Arc::new(interval_settings(FAST_INTERVAL)));
    let restarted = Instant::now();
    publisher(&config(), &state, &read, &scope, 1).await;
    assert_eq!(restarted.elapsed(), Duration::from_secs(FAST_INTERVAL));
    assert_eq!(state.publish_skipped.load(Ordering::SeqCst), 0);
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn ticks_covered_by_a_slow_read_are_counted_and_the_read_never_overlaps() -> TestResult {
    let (state, _clock) = state_with(interval_settings(FAST_INTERVAL));
    let shared = shared_with(vec![incident(TENANT, "Slow")]);
    change(&shared, |fake| fake.delay_seconds = SLOW_READ_SECONDS)?;
    let started = Instant::now();
    publisher(&config(), &state, &reader(&shared), &tenant_scope(TENANT)?, 1).await;
    assert_eq!(started.elapsed(), Duration::from_secs(FAST_INTERVAL + SLOW_READ_SECONDS));
    assert_eq!(state.publish_skipped.load(Ordering::SeqCst), SKIPPED_BY_SLOW_READ);
    assert_eq!(shared.lock().map_err(|_poisoned| "lock")?.seen.len(), 1);
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_read_that_never_answers_hits_the_deadline_and_keeps_the_page() -> TestResult {
    let _listener = listen();
    let (state, _clock) = state_with(PageSettings::default());
    let shared = shared_with(vec![incident(TENANT, "Kept")]);
    let read = reader(&shared);
    let scope = tenant_scope(TENANT)?;
    first_publish(&config(), &state, &read, &scope).await?;
    let before = served(&state)?;
    change(&shared, |fake| fake.never = true)?;
    let started = Instant::now();
    tick(&config(), &state, &read, &scope).await;
    assert_eq!(started.elapsed(), READ_DEADLINE);
    assert_eq!(*served(&state)?, *before);
    let refused = fetch(&read, &scope, vec![SERVICE.to_owned()], Duration::from_secs(1)).await;
    assert!(matches!(refused, Err(StoreError::ReadTimeout)));
    Ok(())
}


#[test]
fn error_classes_are_fixed_labels() -> TestResult {
    let config_error = core_config::load::load_file::<PageSettings>(Path::new("/nonexistent/settings.yaml"))
        .err()
        .ok_or("loaded")?;
    assert_eq!(error_class(&StoreError::ReadTimeout), "timeout");
    assert_eq!(error_class(&StoreError::Pg(PgError::InvalidTenant)), "database");
    assert_eq!(error_class(&StoreError::Config(config_error)), "config");
    assert_eq!(error_class(&StoreError::Conflict), "rows");
    Ok(())
}


#[test]
fn the_publish_interval_is_bounded() -> TestResult {
    assert!(validate_settings(&interval_settings(FAST_INTERVAL)).is_ok());
    assert!(validate_settings(&interval_settings(TOO_SLOW_INTERVAL - 1)).is_ok());
    assert!(validate_settings(&interval_settings(TOO_FAST_INTERVAL)).is_err());
    assert!(validate_settings(&interval_settings(TOO_SLOW_INTERVAL)).is_err());
    assert_eq!(PageSettings::default().publish_interval_seconds, INTERVAL);
    Ok(())
}


const BIG_MESSAGE_BYTES: usize = 2000;


const BIG_UPDATES: i64 = 100;


const BIG_RESOLVED: i64 = 10;


const MANY_UNRESOLVED: i64 = 20;


const FEW_UNRESOLVED: i64 = 3;


fn big_incident(title: &str, started_at: i64, resolved: bool) -> IncidentInput {
    let mut base = incident(TENANT, title);
    base.started_at = started_at;
    base.resolved_at = resolved.then_some(started_at + 1);
    base.updates = (0..BIG_UPDATES)
        .map(|at| IncidentUpdateInput {
            at,
            message: "m".repeat(BIG_MESSAGE_BYTES),
            internal_note: SECRET_NOTE.to_owned(),
        })
        .collect();
    base
}


fn resolved_set() -> Vec<IncidentInput> {
    (0..BIG_RESOLVED)
        .map(|number| big_incident(&format!("resolved-{number:02}"), number, true))
        .collect()
}


#[tokio::test(start_paused = true)]
async fn an_oversized_read_is_fitted_unresolved_first_with_a_visible_count_on_a_running_server_and_a_fresh_start() -> TestResult {
    let _listener = listen();
    let (state, _clock) = state_with(PageSettings::default());
    let mut rows = resolved_set();
    rows.push(big_incident("unresolved-old", -1, false));
    let shared = shared_with(rows);
    let read = reader(&shared);
    let scope = tenant_scope(TENANT)?;
    first_publish(&config(), &state, &read, &scope).await?;
    let fresh = served(&state)?;
    assert!(fresh.json.contains("unresolved-old") && fresh.json.contains("resolved-09"));
    assert!(!fresh.json.contains("resolved-00"));
    assert!(fresh.json.contains("\"omitted_incidents\":") && fresh.html.contains("older incidents not shown"));
    change(&shared, |fake| {
        fake.incidents.push(big_incident("unresolved-new", BIG_RESOLVED + 1, false))
    })?;
    publisher(&config(), &state, &read, &scope, 1).await;
    let running = served(&state)?;
    assert_ne!(running.etag, fresh.etag);
    assert!(running.json.contains("unresolved-new") && running.json.contains("unresolved-old"));
    assert!(running.html.contains("older incidents not shown"));
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn unresolved_incidents_are_never_dropped_before_resolved_ones() -> TestResult {
    let (state, _clock) = state_with(PageSettings::default());
    let mut rows = resolved_set();
    rows.extend((0..FEW_UNRESOLVED).map(|number| big_incident(&format!("open-{number:02}"), -number - 1, false)));
    let shared = shared_with(rows);
    first_publish(&config(), &state, &reader(&shared), &tenant_scope(TENANT)?).await?;
    let page = served(&state)?;
    assert!((0..FEW_UNRESOLVED).all(|number| page.json.contains(&format!("open-{number:02}"))));
    assert!(!page.json.contains("resolved-00") && page.json.contains("resolved-09"));
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn when_nothing_fits_the_empty_page_states_the_count() -> TestResult {
    let _listener = listen();
    let (state, _clock) = state_with(PageSettings::default());
    let rows = (0..MANY_UNRESOLVED)
        .map(|number| big_incident(&format!("open-{number:02}"), number, false))
        .collect();
    let shared = shared_with(rows);
    first_publish(&config(), &state, &reader(&shared), &tenant_scope(TENANT)?).await?;
    let page = served(&state)?;
    assert!(!page.json.contains("open-") && page.json.contains("\"omitted_incidents\":20"));
    Ok(())
}


const HIDDEN_RESOLVED: usize = 250;


const OMITTED: usize = 5;


const RENDERS: u32 = 8;


const HIDDEN_ONGOING: usize = 7;


#[tokio::test(start_paused = true)]
async fn rows_beyond_the_read_limit_are_counted_in_the_omitted_totals() -> TestResult {
    let _listener = listen();
    let (state, _clock) = state_with(PageSettings::default());
    let shared = shared_with(vec![incident(TENANT, "Website down"), big_incident("resolved-old", 1, true)]);
    change(&shared, |fake| fake.hidden = HIDDEN_RESOLVED)?;
    first_publish(&config(), &state, &reader(&shared), &tenant_scope(TENANT)?).await?;
    let page = served(&state)?;
    assert!(page.json.contains("Website down") && page.json.contains("\"omitted_incidents\":250"));
    assert!(!page.json.contains("omitted_ongoing") && page.html.contains("250 older incidents not shown."));
    change(&shared, |fake| fake.hidden_ongoing = HIDDEN_ONGOING)?;
    tick(&config(), &state, &reader(&shared), &tenant_scope(TENANT)?).await;
    let ongoing = served(&state)?;
    assert!(ongoing.json.contains("\"omitted_ongoing\":7"));
    assert!(ongoing.html.contains("250 incidents not shown, 7 of them ongoing."));
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn the_fit_counts_ongoing_incidents_it_had_to_drop() -> TestResult {
    let _listener = listen();
    let (state, _clock) = state_with(PageSettings::default());
    let rows: Vec<IncidentInput> = (0..MANY_UNRESOLVED)
        .map(|number| big_incident(&format!("open-{number:02}"), number, false))
        .collect();
    let shared = shared_with(rows);
    change(&shared, |fake| {
        fake.hidden = HIDDEN_ONGOING;
        fake.hidden_ongoing = HIDDEN_ONGOING;
    })?;
    first_publish(&config(), &state, &reader(&shared), &tenant_scope(TENANT)?).await?;
    let page = served(&state)?;
    assert!(page.html.contains("27 incidents not shown, 27 of them ongoing."));
    assert!(page.json.contains("\"omitted_incidents\":27") && page.json.contains("\"omitted_ongoing\":27"));
    Ok(())
}


#[test]
fn the_oversize_is_reported_once_per_change_and_the_renders_per_tick_are_bounded() -> TestResult {
    let (state, _clock) = state_with(PageSettings::default());
    let none = (0, 0);
    let some = (OMITTED, 1);
    let more_ongoing = (OMITTED, 1 + 1);
    let more = (OMITTED + 1, 1 + 1);
    assert!(!omission_changed(&state, none, false));
    assert!(omission_changed(&state, some, false));
    assert!(!omission_changed(&state, some, false));
    assert!(omission_changed(&state, some, true));
    assert!(!omission_changed(&state, some, true));
    assert!(omission_changed(&state, some, false));
    assert!(omission_changed(&state, more_ongoing, false));
    assert!(omission_changed(&state, more, false));
    assert!(!omission_changed(&state, none, false));
    assert!(omission_changed(&state, more_ongoing, false));
    assert_eq!(MAX_RENDERS_PER_TICK, RENDERS);
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_render_error_never_stops_the_first_publish_and_keeps_the_page_afterwards() -> TestResult {
    let _listener = listen();
    let (state, _clock) = state_with(PageSettings::default());
    let shared = shared_with(vec![incident(TENANT, &"t".repeat(BIG_MESSAGE_BYTES + BIG_MESSAGE_BYTES))]);
    let read = reader(&shared);
    let scope = tenant_scope(TENANT)?;
    first_publish(&config(), &state, &read, &scope).await?;
    let page = served(&state)?;
    assert!(!page.json.contains("tttt") && page.json.contains("unknown"));
    change(&shared, |fake| {
        fake.incidents.clear();
        fake.incidents.push(incident(TENANT, "Good"));
    })?;
    tick(&config(), &state, &read, &scope).await;
    let good = served(&state)?;
    assert!(good.json.contains("Good"));
    change(&shared, |fake| {
        fake.incidents.clear();
        fake.incidents.push(incident(TENANT, &"t".repeat(BIG_MESSAGE_BYTES + BIG_MESSAGE_BYTES)));
    })?;
    tick(&config(), &state, &read, &scope).await;
    assert_eq!(*served(&state)?, *good);
    assert_eq!(render_class(&StatusPageError::TenantMismatch), "tenant");
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_page_config_that_cannot_render_still_fails_the_first_publish() -> TestResult {
    let (state, _clock) = state_with(PageSettings::default());
    let shared = shared_with(Vec::new());
    let mut broken = config();
    broken.title = "t".repeat(BIG_MESSAGE_BYTES + BIG_MESSAGE_BYTES);
    let refused = first_publish(&broken, &state, &reader(&shared), &tenant_scope(TENANT)?).await;
    assert!(refused.is_err());
    assert!(state.snapshot.load_full().is_none());
    Ok(())
}


fn files(dir: &Path, page: &str, with_pg: bool) -> Result<AppFile, std::io::Error> {
    fs::write(dir.join("page.yaml"), page)?;
    fs::write(dir.join("settings.yaml"), "burst: 30\n")?;
    Ok(AppFile {
        page_file: dir.join("page.yaml"),
        settings_file: dir.join("settings.yaml"),
        audit_file: dir.join("audit.log"),
        pg_file: with_pg.then(|| dir.join("pg.yaml")),
        checks_fetch: None,
        listen_address: None,
        heartbeat_file: None,
        server_file: None,
    })
}


#[tokio::test]
async fn the_server_serves_the_store_page_once_the_first_read_lands_and_stops_the_publisher() -> TestResult {
    let dir = tempdir()?;
    let file = files(dir.path(), PAGE, true)?;
    let shared = shared_with(vec![incident(TENANT, "From the store"), incident(OTHER_TENANT, OTHER_TITLE)]);
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let (stop, stopped) = oneshot::channel::<()>();
    let running = tokio::spawn(run_app_with(
        file,
        listener,
        Box::pin(async {
            stopped.await.inspect_err(|error| tracing::warn!(%error, "stop signal dropped")).ok();
        }),
        (Some(reader(&shared)), None),
    ));
    let text = page_with(address, "From the store").await?;
    assert!(text.contains("From the store") && !text.contains(OTHER_TITLE) && !text.contains("Sample incident"));
    assert!(text.contains("unknown") && !text.contains("operational"));
    stop.send(()).map_err(|()| "server gone")?;
    running.await??;
    Ok(())
}


#[cfg(unix)]
const PRIVATE_DIRECTORY: u32 = 0o700;


#[cfg(unix)]
const PRIVATE_FILE: u32 = 0o600;


#[cfg(unix)]
const BEAT_WAIT_SECONDS: u64 = 600;


#[cfg(unix)]
#[tokio::test(start_paused = true)]
async fn the_server_hands_the_checked_heartbeat_path_to_the_publisher() -> TestResult {
    let root = tempdir()?;
    let (conf, secrets, run) = (root.path().join("conf"), root.path().join("secrets"), root.path().join("run"));
    [&conf, &secrets, &run].into_iter().try_for_each(fs::create_dir)?;
    fs::set_permissions(&run, fs::Permissions::from_mode(PRIVATE_DIRECTORY))?;
    fs::write(secrets.join("pg.pass"), b"p\n")?;
    fs::set_permissions(secrets.join("pg.pass"), fs::Permissions::from_mode(PRIVATE_FILE))?;
    fs::write(
        conf.join("pg.yaml"),
        format!(
            "host: 127.0.0.1\nport: 5432\ndatabase: ostyr\nuser: ostyr\npassword_file: {}\nca_file: {}\n",
            secrets.join("pg.pass").display(),
            secrets.join("pg-ca.pem").display()
        ),
    )?;
    fs::write(secrets.join("pg-ca.pem"), b"ca\n")?;
    fs::write(conf.join("server.yaml"), "x: 1\n")?;
    let beat = run.join("beat");
    let file = AppFile {
        heartbeat_file: Some(beat.clone()),
        server_file: Some(conf.join("server.yaml")),
        ..files(&conf, PAGE, true)?
    };
    let shared = shared_with(vec![incident(TENANT, "From the store")]);
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let (stop, stopped) = oneshot::channel::<()>();
    let running = tokio::spawn(run_app_with(
        file,
        listener,
        Box::pin(async {
            stopped.await.inspect_err(|error| tracing::warn!(%error, "stop signal dropped")).ok();
        }),
        (Some(reader(&shared)), None),
    ));
    sleep(Duration::from_secs(BEAT_WAIT_SECONDS)).await;
    let appeared = fs::symlink_metadata(&beat).is_ok();
    stop.send(()).map_err(|()| "server gone")?;
    running.await??;
    assert!(appeared, "no heartbeat file after a healthy round");
    Ok(())
}


async fn fetch_page(address: std::net::SocketAddr) -> Result<String, Box<dyn std::error::Error>> {
    let mut stream = TcpStream::connect(address).await?;
    stream
        .write_all(b"GET /status.json HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        .await?;
    let mut bytes = Vec::new();
    stream.read_to_end(&mut bytes).await?;
    Ok(String::from_utf8(bytes)?)
}


const PAGE_POLLS: usize = 200;


const PAGE_POLL_PAUSE: Duration = Duration::from_millis(25);


async fn page_with(address: std::net::SocketAddr, marker: &str) -> Result<String, Box<dyn std::error::Error>> {
    let mut text = fetch_page(address).await?;
    let mut polls = 0;
    while !text.contains(marker) && polls < PAGE_POLLS {
        sleep(PAGE_POLL_PAUSE).await;
        text = fetch_page(address).await?;
        polls += 1;
    }
    assert!(text.starts_with("HTTP/1.1 200"), "{text}");
    Ok(text)
}


struct CancelFlag(Arc<AtomicBool>);


impl Drop for CancelFlag {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}


#[tokio::test(start_paused = true)]
async fn the_page_answers_while_the_first_read_hangs_and_the_stop_cancels_the_read() -> TestResult {
    let dir = tempdir()?;
    let file = files(dir.path(), PAGE, true)?;
    let cancelled = Arc::new(AtomicBool::new(false));
    let probe = Arc::clone(&cancelled);
    let hung: IncidentReadFn = Box::new(move |_scope, _services| {
        let flag = CancelFlag(Arc::clone(&probe));
        Box::pin(async move {
            let _held = flag;
            std::future::pending::<()>().await;
            Ok(PublishedRead::default())
        })
    });
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let (stop, stopped) = oneshot::channel::<()>();
    let running = tokio::spawn(run_app_with(
        file,
        listener,
        Box::pin(async {
            stopped.await.inspect_err(|error| tracing::warn!(%error, "stop signal dropped")).ok();
        }),
        (Some(hung), None),
    ));
    let text = fetch_page(address).await?;
    assert!(text.starts_with("HTTP/1.1 200"), "{text}");
    assert!(
        text.contains("Acme status") && text.contains("unknown") && !text.contains("Sample incident"),
        "{text}"
    );
    assert!(!cancelled.load(Ordering::SeqCst));
    stop.send(()).map_err(|()| "server gone")?;
    running.await??;
    tokio::task::yield_now().await;
    assert!(cancelled.load(Ordering::SeqCst));
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_failing_first_publish_is_logged_and_the_rounds_still_run() -> TestResult {
    let _listener = listen();
    let foreign = new_state(OTHER_TENANT.to_owned(), shared_settings(PageSettings::default()), Box::new(|| 0));
    let shared = shared_with(vec![incident(TENANT, "Website down")]);
    run_rounds(&config(), &foreign, &reader(&shared), &tenant_scope(TENANT)?, 1).await;
    assert!(foreign.snapshot.load_full().is_none());
    assert_eq!(shared.lock().map_err(|_poisoned| "lock")?.seen.len(), TWO_READS);
    Ok(())
}


const RESOLVED_AT: i64 = 2;


const READ_TOTAL: usize = 10;


const READ_ONGOING: usize = 5;


const REFUSED_INCIDENTS: usize = 3;


const REFUSED_UPDATES: usize = 2;


const CONTROL_TITLE: &str = "Bad \u{1b}[31mtitle";


const BIDI_TITLE: &str = "Payments \u{202e}evol";


const BLANK_TITLE: &str = "Filler \u{3164} title";


fn update_with(message: &str) -> IncidentUpdateInput {
    IncidentUpdateInput {
        at: 1,
        message: message.to_owned(),
        internal_note: String::new(),
    }
}


#[test]
fn stored_text_with_a_control_bidi_or_blank_character_is_left_out_and_counted() -> TestResult {
    let mut resolved = incident(TENANT, BLANK_TITLE);
    resolved.resolved_at = Some(RESOLVED_AT);
    let mut kept = incident(TENANT, "Good title");
    kept.updates = vec![
        update_with("line one\nline two"),
        update_with("evil \u{202e}text"),
        update_with("blank \u{3164}"),
        update_with("fine"),
    ];
    let read = PublishedRead {
        incidents: vec![incident(TENANT, CONTROL_TITLE), incident(TENANT, BIDI_TITLE), resolved, kept],
        total: READ_TOTAL,
        ongoing: READ_ONGOING,
    };
    let (safe, incidents_refused, updates_refused) = refuse_unsafe_text(&read);
    assert_eq!((incidents_refused, updates_refused), (REFUSED_INCIDENTS, REFUSED_UPDATES));
    assert_eq!((safe.total, safe.ongoing), (READ_TOTAL, READ_ONGOING));
    assert_eq!(safe.incidents.iter().map(|row| row.omitted_updates).sum::<usize>(), REFUSED_UPDATES);
    let titles: Vec<&str> = safe.incidents.iter().map(|row| row.public_title.as_str()).collect();
    assert_eq!(titles, ["Good title"]);
    let messages: Vec<&str> = safe
        .incidents
        .iter()
        .flat_map(|row| row.updates.iter().map(|update| update.message.as_str()))
        .collect();
    assert_eq!(messages, ["line one\nline two", "fine"]);
    let floor = PublishedRead {
        incidents: vec![incident(TENANT, CONTROL_TITLE)],
        total: 0,
        ongoing: 0,
    };
    let (floored, _incidents, _updates) = refuse_unsafe_text(&floor);
    assert_eq!((floored.total, floored.ongoing), (0, 0));
    assert!(floored.incidents.is_empty());
    assert!(is_clean("plain", false) && !is_clean("a\nb", false) && is_clean("a\nb", true));
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn the_published_page_never_holds_refused_stored_text() -> TestResult {
    let _listener = listen();
    let (state, _clock) = state_with(PageSettings::default());
    let mut with_update = incident(TENANT, "Good title");
    with_update.updates = vec![update_with("evil \u{202e}text"), update_with("fine update")];
    let shared = shared_with(vec![
        incident(TENANT, CONTROL_TITLE),
        incident(TENANT, BIDI_TITLE),
        incident(TENANT, BLANK_TITLE),
        with_update,
    ]);
    first_publish(&config(), &state, &reader(&shared), &tenant_scope(TENANT)?).await?;
    let page = served(&state)?;
    let all = format!("{}{}", page.json, page.html);
    assert!(all.contains("Good title") && all.contains("fine update"));
    assert!(
        !all.contains('\u{1b}') && !all.contains("\\u001b") && !all.contains('\u{202e}') && !all.contains("\\u202e") && !all.contains('\u{3164}')
    );
    assert!(!all.contains("Payments") && !all.contains("Filler") && !all.contains("Bad "));
    assert!(page.json.contains("\"omitted_incidents\":3") && page.json.contains("\"omitted_ongoing\":3"));
    assert!(page.html.contains("3 incidents not shown, 3 of them ongoing.") && page.json.contains("\"omitted_updates\":1"));
    Ok(())
}


const TWO: usize = 2;


const MARK_RUN: usize = 12;


const WRITE_REFUSED_INCIDENTS: usize = 5;


const WRITE_REFUSED_UPDATES: usize = 3;


#[test]
fn stored_text_the_write_path_refuses_is_left_out_too() -> TestResult {
    let marks = format!("x{}", "\u{0301}".repeat(MARK_RUN));
    let only_marks = "\u{0301}".repeat(MARK_RUN);
    let mut kept = incident(TENANT, "Good title");
    kept.updates = vec![update_with("\u{3000}"), update_with(&marks), update_with("   "), update_with("fine")];
    let read = PublishedRead {
        incidents: vec![
            incident(TENANT, "\u{3000}\u{3000}"),
            incident(TENANT, &marks),
            incident(TENANT, &only_marks),
            incident(TENANT, "   "),
            incident(TENANT, ""),
            kept,
        ],
        total: READ_TOTAL,
        ongoing: READ_ONGOING,
    };
    let (safe, incidents_refused, updates_refused) = refuse_unsafe_text(&read);
    assert_eq!((incidents_refused, updates_refused), (WRITE_REFUSED_INCIDENTS, WRITE_REFUSED_UPDATES));
    let titles: Vec<&str> = safe.incidents.iter().map(|row| row.public_title.as_str()).collect();
    assert_eq!(titles, ["Good title"]);
    assert!(is_clean("Cafe\u{0301}", false) && !is_clean(&marks, false) && !is_clean("\u{3000}", true) && !is_clean("", true));
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_foreign_tenant_row_fails_the_render_even_when_its_text_is_refused() -> TestResult {
    let _listener = listen();
    let (state, _clock) = state_with(PageSettings::default());
    let read = PublishedRead {
        incidents: vec![incident("globex", CONTROL_TITLE)],
        total: 1,
        ongoing: 1,
    };
    let refused = publish_page(&config(), &state, &read);
    assert!(matches!(refused, Err(StatusPageError::TenantMismatch)));
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn the_page_is_marked_unread_until_a_read_succeeds() -> TestResult {
    let _listener = listen();
    let (state, _clock) = state_with(PageSettings::default());
    let shared = shared_with(vec![incident(TENANT, "Website down")]);
    change(&shared, |fake| fake.fail = true)?;
    let read = reader(&shared);
    let scope = tenant_scope(TENANT)?;
    first_publish(&config(), &state, &read, &scope).await?;
    let unread = served(&state)?;
    assert!(unread.json.contains("\"unread\":true") && unread.html.contains("have not been read yet"));
    change(&shared, |fake| fake.fail = false)?;
    tick(&config(), &state, &read, &scope).await;
    let read_page = served(&state)?;
    assert!(!read_page.json.contains("unread") && !read_page.html.contains("not been read") && read_page.json.contains("Website down"));
    Ok(())
}


#[tokio::test]
async fn pg_file_and_the_reader_must_come_together_and_the_tenant_must_be_valid() -> TestResult {
    let dir = tempdir()?;
    let shared = shared_with(Vec::new());
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let without_reader = run_app_with(files(dir.path(), PAGE, true)?, listener, Box::pin(std::future::ready(())), (None, None)).await;
    assert!(matches!(without_reader, Err(StatusPageError::ReaderMismatch)));
    let other = TcpListener::bind("127.0.0.1:0").await?;
    let without_file = run_app_with(
        files(dir.path(), PAGE, false)?,
        other,
        Box::pin(std::future::ready(())),
        (Some(reader(&shared)), None),
    )
    .await;
    assert!(matches!(without_file, Err(StatusPageError::ReaderMismatch)));
    let third = TcpListener::bind("127.0.0.1:0").await?;
    let bad = run_app_with(
        files(dir.path(), BAD_TENANT_PAGE, true)?,
        third,
        Box::pin(std::future::ready(())),
        (Some(reader(&shared)), None),
    )
    .await;
    assert!(matches!(bad, Err(StatusPageError::Pg(_))));
    assert!(shared.lock().map_err(|_poisoned| "lock")?.seen.is_empty());
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn only_the_declared_services_are_asked_for_and_the_others_are_never_counted() -> TestResult {
    let _listener = listen();
    let (state, _clock) = state_with(PageSettings::default());
    let mut other = incident(TENANT, "Undeclared outage");
    other.service = "svc-unlisted".to_owned();
    let shared = shared_with(vec![incident(TENANT, "Website down"), other]);
    first_publish(&config(), &state, &reader(&shared), &tenant_scope(TENANT)?).await?;
    let page = served(&state)?;
    assert!(page.json.contains("Website down") && !page.json.contains("Undeclared outage") && !page.json.contains("svc-unlisted"));
    assert!(!page.json.contains("omitted") && !page.html.contains("not shown") && !page.html.contains("does not list"));
    assert_eq!(shared.lock().map_err(|_poisoned| "lock")?.services_seen, vec![vec![SERVICE.to_owned()]]);
    Ok(())
}


#[test]
fn the_omission_reason_names_the_size_fit_or_the_read_limit() -> TestResult {
    assert_eq!(omission_reason(true), "size");
    assert_eq!(omission_reason(false), "read_limit");
    let read_limit = PublishedRead {
        incidents: vec![incident(TENANT, "One")],
        total: HIDDEN_RESOLVED,
        ongoing: 1,
    };
    let (_first, omitted) = fit_page(&config(), &read_limit, false, 0)?;
    assert_eq!((omitted.all, omitted.reason), (HIDDEN_RESOLVED - 1, "read_limit"));
    let sized = PublishedRead {
        incidents: resolved_set(),
        total: resolved_set().len(),
        ongoing: 0,
    };
    let (_second, cut) = fit_page(&config(), &sized, false, 0)?;
    assert!(cut.all > 0 && cut.reason == "size");
    assert_eq!(declared_services(&config()), vec![SERVICE.to_owned()]);
    Ok(())
}


#[test]
fn refused_stored_text_has_its_own_omission_reason() -> TestResult {
    assert_eq!(fit_reason(false, 1, false), "refused_text");
    assert_eq!(fit_reason(false, 0, false), "read_limit");
    assert_eq!(fit_reason(false, 1, true), "read_limit");
    assert_eq!(fit_reason(true, 1, false), "size");
    let read = PublishedRead {
        incidents: vec![incident(TENANT, CONTROL_TITLE), incident(TENANT, "Good title")],
        total: TWO,
        ongoing: TWO,
    };
    let (safe, refused, _first_updates) = refuse_unsafe_text(&read);
    let (_first, omitted) = fit_page(&config(), &safe, false, refused)?;
    assert_eq!((omitted.all, omitted.reason), (1, "refused_text"));
    let beyond = PublishedRead {
        total: HIDDEN_RESOLVED,
        ..read
    };
    let (safe_beyond, refused_beyond, _second_updates) = refuse_unsafe_text(&beyond);
    let (_second, beyond_omitted) = fit_page(&config(), &safe_beyond, false, refused_beyond)?;
    assert_eq!(beyond_omitted.reason, "read_limit");
    Ok(())
}


#[test]
fn the_refusal_log_fires_once_per_change_of_the_counts() -> TestResult {
    let (state, _clock) = state_with(PageSettings::default());
    assert!(!refusal_changed(&state, (0, 0)));
    assert!(refusal_changed(&state, (1, 0)));
    assert!(!refusal_changed(&state, (1, 0)));
    assert!(refusal_changed(&state, (1, TWO)));
    assert!(!refusal_changed(&state, (1, TWO)));
    assert!(!refusal_changed(&state, (0, 0)));
    assert!(refusal_changed(&state, (1, TWO)));
    let read = PublishedRead {
        incidents: vec![incident(TENANT, CONTROL_TITLE), incident(TENANT, "Good title")],
        total: TWO,
        ongoing: TWO,
    };
    publish_read(&config(), &state, &read, false)?;
    assert!(!refusal_changed(&state, (1, 0)));
    Ok(())
}


#[test]
fn the_read_deadline_outlasts_the_reader_own_cut() -> TestResult {
    let one_query = Duration::from_secs(MAX_DEADLINE_SECS) * QUERY_WINDOWS + CLIENT_DEADLINE_MARGIN;
    let worst = Duration::from_secs(MAX_DEADLINE_SECS) + one_query * u32::try_from(READER_QUERIES)?;
    assert!(READ_DEADLINE >= worst);
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_hung_reader_is_cut_at_the_settings_cut_not_the_ceiling() -> TestResult {
    let cut = settings_cut(DEFAULT_CONNECT_SECS, DEFAULT_STATEMENT_SECS);
    assert_eq!(cut, Duration::from_secs(EXPECTED_DEFAULT_CUT_SECS));
    assert!(cut < READ_DEADLINE);
    let started = Instant::now();
    let hung = read_within(cut, std::future::pending()).await;
    assert!(matches!(hung, Err(StoreError::ReadTimeout)));
    assert_eq!(started.elapsed(), cut);
    let answered = read_within(cut, async { Ok(PublishedRead::default()) }).await;
    assert!(answered.is_ok());
    Ok(())
}


#[test]
fn the_settings_cut_never_exceeds_the_ceiling() -> TestResult {
    assert_eq!(settings_cut(u64::MAX, u64::MAX), READ_DEADLINE);
    assert_eq!(settings_cut(MAX_DEADLINE_SECS, MAX_DEADLINE_SECS), READ_DEADLINE);
    Ok(())
}
