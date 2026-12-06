#![cfg(unix)]


#[path = "common/site.rs"]
mod site;
#[path = "common/types.rs"]
mod types;


use core_pg::error::PgError;
use core_pg::scope::{tenant_scope, TenantScope};
use grc::model::{IndicatorValue, Producer};
use grc::produce::{merge_produced, micros_of, produce_indicators, produce_round, producer_indicator, producer_name, Produced, PRODUCERS};
use grc::round::{gather_indicators, run_round_with, Gathered};
use grc::service::{load_declarations, Declarations};
use grc::store::{GET_SQL, LIST_FRAMEWORK_SQL, STORE_SQL};
use grc::types::RowFuture;
use site::{write_site, Site};
use std::fs;
use std::future::ready;
use std::io::Write;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use tempfile::tempdir;
use time::{Duration, OffsetDateTime};
use tracing::Dispatch;
use types::TestResult;
use vuln_match::indicator::{INDICATOR_SQL, KEV_INDICATOR};


const NOW_SECONDS: i64 = 1_795_687_200;


const NOW: OffsetDateTime = OffsetDateTime::UNIX_EPOCH.saturating_add(Duration::seconds(NOW_SECONDS));


const MICROS: i64 = 1_000_000;


const AGE_SECONDS: i64 = 3_600;


const SKEW_SECONDS: i64 = 301;


const PG_PORT: u16 = 5432;


const MARKER: &str = "XXMARKERXX";


const COMPUTED_FIGURE: f64 = 3.5;


const FORGED_FIGURE: f64 = 0.0;


const OTHER_FIGURE: f64 = 1.0;


const MERGED_FIGURE: f64 = 9.0;


const REJECTED: usize = 2;


const CONTROL: &str = "art21-2-e";


const BODY_PARAMETER: usize = 4;


const BEFORE_EPOCH_SECONDS: i64 = -1;


static ANCHOR: LazyLock<Dispatch> = LazyLock::new(|| Dispatch::new(tracing_subscriber::fmt().with_writer(std::io::sink).finish()));


struct Sink(Arc<Mutex<Vec<u8>>>);


impl Write for Sink {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}


fn capture() -> (tracing::subscriber::DefaultGuard, Arc<Mutex<Vec<u8>>>) {
    LazyLock::force(&ANCHOR);
    let buffer = Arc::new(Mutex::new(Vec::new()));
    let writer = Arc::clone(&buffer);
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || Sink(Arc::clone(&writer)))
        .with_ansi(false)
        .finish();
    (tracing::subscriber::set_default(subscriber), buffer)
}


fn logged(buffer: &Arc<Mutex<Vec<u8>>>) -> Result<String, Box<dyn std::error::Error>> {
    let bytes = buffer.lock().map_err(|_poisoned| "poisoned")?.clone();
    Ok(String::from_utf8(bytes)?)
}


#[derive(Clone, Copy)]
enum Mode {
    Row,
    NoKev,
    Skewed,
    Short,
    Fails,
}


fn kev_row(mode: Mode) -> Vec<String> {
    let observed = if matches!(mode, Mode::NoKev) {
        String::new()
    } else {
        ((NOW_SECONDS - AGE_SECONDS) * MICROS).to_string()
    };
    let database = if matches!(mode, Mode::Skewed) {
        NOW_SECONDS + SKEW_SECONDS
    } else {
        NOW_SECONDS
    };
    ["3.5", "2", "1", "0", "0", "0", "4", &observed, &database.to_string()]
        .map(str::to_owned)
        .to_vec()
}


fn answer(mode: Mode, calls: &AtomicUsize, sql: &'static str) -> Result<Vec<Vec<String>>, PgError> {
    if sql == INDICATOR_SQL {
        calls.fetch_add(1, Ordering::SeqCst);
        match mode {
            Mode::Fails => Err(PgError::Server {
                code: MARKER.to_owned(),
                class: "query_canceled",
            }),
            Mode::Short => Ok(vec![vec!["1".to_owned()]]),
            other => Ok(vec![kev_row(other)]),
        }
    } else if sql == STORE_SQL {
        Ok(vec![vec!["stored".to_owned(), "7".to_owned()]])
    } else if sql == LIST_FRAMEWORK_SQL || sql == GET_SQL {
        Ok(Vec::new())
    } else {
        Err(PgError::InvalidTenant)
    }
}


async fn produce_with(mode: Mode, tenant: &str, producers: &[Producer], now: OffsetDateTime) -> (Produced, usize) {
    let calls = AtomicUsize::new(0);
    let exec = |_scope: TenantScope, sql: &'static str, _params: Vec<String>| -> RowFuture<'_> { Box::pin(ready(answer(mode, &calls, sql))) };
    let produced = produce_round(&exec, tenant, producers, now).await;
    (produced, calls.load(Ordering::SeqCst))
}


fn value(tenant: &str, name: &str, figure: f64) -> IndicatorValue {
    IndicatorValue {
        tenant: tenant.to_owned(),
        name: name.to_owned(),
        value: figure,
        observed_at: NOW - Duration::seconds(AGE_SECONDS),
        source: "test".to_owned(),
    }
}


fn gathered_of(values: Vec<IndicatorValue>) -> Gathered {
    Gathered {
        values,
        ..Gathered::default()
    }
}


#[tokio::test]
async fn a_computed_row_becomes_one_value_of_the_scope_tenant() -> TestResult {
    let (produced, calls) = produce_with(Mode::Row, "acme", &[Producer::VulnKev], NOW).await;
    assert_eq!((produced.failed, produced.none, calls), (0, 0, 1));
    let only = produced.values.first().ok_or("no value")?;
    assert_eq!(
        (only.tenant.as_str(), only.name.as_str(), only.value),
        ("acme", KEV_INDICATOR, COMPUTED_FIGURE)
    );
    assert_eq!(only.observed_at, NOW - Duration::seconds(AGE_SECONDS));
    assert!(only.source.starts_with("vuln:computed="), "{}", only.source);
    Ok(())
}


#[tokio::test]
async fn no_producer_runs_no_statement() -> TestResult {
    let (produced, calls) = produce_with(Mode::Row, "acme", &[], NOW).await;
    assert_eq!((produced, calls), (Produced::default(), 0));
    Ok(())
}


#[tokio::test]
async fn an_empty_answer_is_counted_none_with_the_counts_line() -> TestResult {
    let (_guard, buffer) = capture();
    let (produced, _calls) = produce_with(Mode::NoKev, "acme", &[Producer::VulnKev], NOW).await;
    assert_eq!((produced.values.len(), produced.failed, produced.none), (0, 0, 1));
    assert!(logged(&buffer)?.contains("no vulnerability indicator emitted"), "{}", logged(&buffer)?);
    Ok(())
}


#[tokio::test]
async fn a_store_error_never_reaches_the_log_beyond_its_category() -> TestResult {
    let (_guard, buffer) = capture();
    let (produced, _calls) = produce_with(Mode::Fails, "acme", &[Producer::VulnKev], NOW).await;
    assert_eq!((produced.values.len(), produced.failed, produced.none), (0, 1, 0));
    let log = logged(&buffer)?;
    assert!(log.contains("server query_canceled"), "{log}");
    assert!(!log.contains(MARKER), "{log}");
    Ok(())
}


#[tokio::test]
async fn a_skewed_database_clock_and_a_bad_row_are_counted_failures() -> TestResult {
    let skewed = produce_with(Mode::Skewed, "acme", &[Producer::VulnKev], NOW).await.0;
    assert_eq!((skewed.values.len(), skewed.failed), (0, 1));
    let short = produce_with(Mode::Short, "acme", &[Producer::VulnKev], NOW).await.0;
    assert_eq!((short.values.len(), short.failed), (0, 1));
    Ok(())
}


#[tokio::test]
async fn a_clock_before_1970_is_a_counted_failure_without_a_statement() -> TestResult {
    let before = OffsetDateTime::UNIX_EPOCH + Duration::seconds(BEFORE_EPOCH_SECONDS);
    assert_eq!(micros_of(before), None);
    assert_eq!(micros_of(NOW), Some(u64::try_from(NOW_SECONDS * MICROS)?));
    let (produced, calls) = produce_with(Mode::Row, "acme", &[Producer::VulnKev], before).await;
    assert_eq!((produced.values.len(), produced.failed, calls), (0, 1, 0));
    Ok(())
}


#[tokio::test]
async fn an_invalid_tenant_fails_every_producer_without_a_statement() -> TestResult {
    let (produced, calls) = produce_with(Mode::Row, "-x", &[Producer::VulnKev], NOW).await;
    assert_eq!((produced.values.len(), produced.failed, calls), (0, 1, 0));
    Ok(())
}


#[tokio::test]
async fn the_scope_given_is_the_scope_the_statement_runs_for() -> TestResult {
    let seen = Mutex::new(Vec::new());
    let exec = |scope: TenantScope, sql: &'static str, _params: Vec<String>| -> RowFuture<'_> {
        seen.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(core_pg::scope::tenant_of(&scope).to_owned());
        Box::pin(ready(answer(Mode::Row, &AtomicUsize::new(0), sql)))
    };
    let scope = tenant_scope("acme")?;
    let produced = produce_indicators(&exec, &scope, &PRODUCERS, NOW).await;
    assert_eq!(produced.values.len(), 1);
    assert_eq!(*seen.lock().map_err(|_poisoned| "poisoned")?, vec!["acme".to_owned()]);
    Ok(())
}


#[test]
fn the_producer_names_are_fixed() -> TestResult {
    assert_eq!(producer_name(Producer::VulnKev), "vuln_kev");
    assert_eq!(producer_indicator(Producer::VulnKev), KEV_INDICATOR);
    assert_eq!(PRODUCERS, [Producer::VulnKev]);
    Ok(())
}


#[test]
fn a_file_value_with_a_reserved_name_is_dropped_whatever_the_producer_gave() -> TestResult {
    let forged = value("acme", KEV_INDICATOR, FORGED_FIGURE);
    let other = value("acme", "assets.owned_ratio", OTHER_FIGURE);
    let files = || gathered_of(vec![forged.clone(), other.clone()]);
    let nothing = merge_produced(
        files(),
        &[Producer::VulnKev],
        Produced {
            none: 1,
            ..Produced::default()
        },
        "acme",
    );
    assert_eq!(
        (nothing.values.clone(), nothing.reserved, nothing.produce_none),
        (vec![other.clone()], 1, 1)
    );
    let failing = merge_produced(
        files(),
        &[Producer::VulnKev],
        Produced {
            failed: 1,
            ..Produced::default()
        },
        "acme",
    );
    assert_eq!(
        (failing.values.clone(), failing.reserved, failing.produce_failed),
        (vec![other.clone()], 1, 1)
    );
    let computed = value("acme", KEV_INDICATOR, MERGED_FIGURE);
    let given = merge_produced(
        files(),
        &[Producer::VulnKev],
        Produced {
            values: vec![computed.clone()],
            ..Produced::default()
        },
        "acme",
    );
    assert_eq!(
        (given.values, given.reserved, given.produce_failed),
        (vec![other.clone(), computed], 1, 0)
    );
    let disabled = merge_produced(files(), &[], Produced::default(), "acme");
    assert_eq!((disabled.values, disabled.reserved), (vec![forged, other], 0));
    Ok(())
}


#[test]
fn a_produced_value_of_another_tenant_or_name_is_a_counted_failure() -> TestResult {
    let foreign = value("globex", KEV_INDICATOR, OTHER_FIGURE);
    let renamed = value("acme", "assets.owned_ratio", OTHER_FIGURE);
    let merged = merge_produced(
        gathered_of(Vec::new()),
        &[Producer::VulnKev],
        Produced {
            values: vec![foreign, renamed],
            ..Produced::default()
        },
        "acme",
    );
    assert_eq!((merged.values.len(), merged.produce_failed), (0, REJECTED));
    Ok(())
}


#[test]
fn the_reservation_is_one_warning_naming_the_indicator_only() -> TestResult {
    let (_guard, buffer) = capture();
    merge_produced(
        gathered_of(vec![value("acme", KEV_INDICATOR, FORGED_FIGURE)]),
        &[Producer::VulnKev],
        Produced::default(),
        "acme",
    );
    let log = logged(&buffer)?;
    assert_eq!(log.matches("a file gave an indicator the service computes").count(), 1, "{log}");
    assert!(log.contains(KEV_INDICATOR), "{log}");
    Ok(())
}


fn declarations_of(site: &Site) -> Result<Declarations, Box<dyn std::error::Error>> {
    Ok(load_declarations(&site.settings_file)?)
}


async fn status_of_control(declarations: &Declarations, gathered: &Gathered) -> Result<String, Box<dyn std::error::Error>> {
    let stored = Mutex::new(String::new());
    let exec = |_scope: TenantScope, sql: &'static str, params: Vec<String>| -> RowFuture<'_> {
        if let (true, Some(body)) = (sql == STORE_SQL, params.get(BODY_PARAMETER)) {
            *stored.lock().unwrap_or_else(PoisonError::into_inner) = body.clone();
        }
        Box::pin(ready(answer(Mode::Row, &AtomicUsize::new(0), sql)))
    };
    run_round_with(&exec, declarations, gathered, NOW).await;
    let body = stored.lock().map_err(|_poisoned| "poisoned")?.clone();
    let report: serde_json::Value = serde_json::from_str(&body)?;
    let controls = report.get("controls").and_then(|list| list.as_array()).ok_or("no controls")?;
    let row = controls
        .iter()
        .find(|row| row.get("id").and_then(|id| id.as_str()) == Some(CONTROL))
        .ok_or("no control")?;
    Ok(row.get("status").and_then(|status| status.as_str()).ok_or("no status")?.to_owned())
}


#[tokio::test]
async fn a_forged_file_value_never_makes_the_control_compliant() -> TestResult {
    let dir = tempdir()?;
    let site = write_site(dir.path(), PG_PORT, "", "[builtin:nis2]")?;
    fs::write(
        site.indicators.join("forged.json"),
        format!(r#"[{{"tenant":"acme","name":"{KEV_INDICATOR}","value":0,"observed_at":"2026-11-26T09:00:00Z","source":"forged"}}]"#),
    )?;
    assert!(site.dir.exists());
    let loaded = declarations_of(&site)?;
    let files = gather_indicators(&site.indicators, "acme");
    assert_eq!(status_of_control(&loaded, &files).await?, "compliant");
    let producers = [Producer::VulnKev];
    let failing = produce_with(Mode::Fails, "acme", &producers, NOW).await.0;
    let merged = merge_produced(gather_indicators(&site.indicators, "acme"), &producers, failing, "acme");
    assert_eq!(merged.reserved, 1);
    assert_eq!(status_of_control(&loaded, &merged).await?, "not assessable");
    let empty = produce_with(Mode::NoKev, "acme", &producers, NOW).await.0;
    let merged_none = merge_produced(gather_indicators(&site.indicators, "acme"), &producers, empty, "acme");
    assert_eq!(status_of_control(&loaded, &merged_none).await?, "not assessable");
    let computed = produce_with(Mode::Row, "acme", &producers, NOW).await.0;
    let merged_value = merge_produced(gather_indicators(&site.indicators, "acme"), &producers, computed, "acme");
    assert_eq!(status_of_control(&loaded, &merged_value).await?, "compliant");
    Ok(())
}
