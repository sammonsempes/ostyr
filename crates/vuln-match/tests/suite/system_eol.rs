#![cfg(unix)]
use crate::fake_store::{self, FakeStore};
use crate::inventory_source::{captured, capturing, round_log, text_of};
use crate::pg::{fake_with, scanning};
use crate::site::{write_site, TENANT};
use crate::types::TestResult;
use alerts::types::RowFuture;
use core_pg::error::PgError;
use core_pg::scope::{tenant_of, tenant_scope, TenantScope};
use serde_json::Value;
use std::error::Error;
use std::fs;
use std::future::ready;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use tempfile::{tempdir, TempDir};
use time::macros::date;
use time::Date;
use tokio::sync::watch::channel;
use vuln_match::alerting::{SYSTEM_EOL_RULE_ID, SYSTEM_EOL_TITLE};
use vuln_match::clickhouse::read_over_http;
use vuln_match::eol::{day_number, day_of};
use vuln_match::error::SourceError;
use vuln_match::limits::MICROS_PER_DAY;
use vuln_match::model::{HostSystem, Package};
use vuln_match::serve::{serve_rounds, Environment, Stop};
use vuln_match::service::{
    load_settings, open_service_settings_from, refresh, scan_round, settings_state, tell_eol, EolTold, Inputs, InventorySource, Loaded, RoundReport,
    ServiceSettings,
};
use vuln_match::source::{DeviceScan, Scan};
use vuln_match::systems::SYSTEMS_SQL;
use vuln_match::types::StopProbe;


const DEBIAN_END: Date = date!(2026 - 08 - 31);


const NEXT_END: Date = date!(2028 - 06 - 30);


const EPOCH: Date = date!(1970 - 01 - 01);


const CHECKED: Date = date!(2026 - 01 - 01);


const YEAR: i64 = 365;


const NOTICE: i64 = 60;


const URGENT: i64 = 30;


const TEN_ROUNDS: i64 = 10;


const TWO: usize = 2;


const THREE: usize = 3;


const DAY_CASES: usize = 8;


const OLD_DAYS: i64 = 400;


const LONG_TEXT: usize = 1_000;


const TABLE: &str = "checked: 2026-01-01
entries:
  - product: debian
    cycle: \"11\"
    end_date: 2026-08-31
    source: https://www.debian.org/releases/
  - product: debian
    cycle: \"12\"
    end_date: 2028-06-30
    source: https://www.debian.org/releases/
";


/// Keeps each alert document once by id, as the store does, and refuses every write while `fail` is set.
#[derive(Default)]
struct AlertStore {
    kept: Mutex<Vec<(String, Value)>>,
    fail: AtomicBool,
    systems: Mutex<Vec<String>>,
}


fn insert(store: &AlertStore, scope: &TenantScope, sql: &str, params: &[String]) -> Result<Vec<Vec<String>>, PgError> {
    if sql == SYSTEMS_SQL {
        let mut systems = store.systems.lock().map_err(|_poisoned| PgError::InvalidTenant)?;
        systems.extend(params.first().cloned());
        Ok(vec![vec!["0".to_owned()]])
    } else if store.fail.load(Ordering::SeqCst) {
        Err(PgError::InvalidTenant)
    } else {
        let docs: Vec<Value> = params
            .first()
            .and_then(|text| serde_json::from_str(text).ok())
            .ok_or(PgError::InvalidTenant)?;
        let mut kept = store.kept.lock().map_err(|_poisoned| PgError::InvalidTenant)?;
        let before = kept.len();
        docs.into_iter().for_each(|doc| {
            if kept.iter().all(|(_tenant, held)| held.get("id") != doc.get("id")) {
                kept.push((tenant_of(scope).to_owned(), doc));
            }
        });
        Ok(vec![vec![(kept.len() - before).to_string()]])
    }
}


/// The devices of the file at the reader's path, one `agent|platform|version` a line.
fn devices_of(file: PathBuf, _tenant: String, _now: i64, _max_age: i64, _stop: StopProbe) -> Result<Scan, SourceError> {
    let text = fs::read_to_string(file).map_err(|_error| SourceError::Setup)?;
    let devices = text
        .lines()
        .map(|line| {
            let mut fields = line.split('|').map(str::to_owned);
            Some(DeviceScan {
                agent: fields.next()?,
                newest_gap: None,
                system: Some(HostSystem {
                    platform: fields.next()?,
                    version: fields.next()?,
                    stamp_ms: 0,
                }),
                inventory: Ok(vec![Package {
                    ecosystem: "Debian:12".to_owned(),
                    name: "curl".to_owned(),
                    version: "7.88.1-10".to_owned(),
                }]),
            })
        })
        .collect::<Option<Vec<DeviceScan>>>()
        .ok_or(SourceError::Setup)?;
    Ok(Scan {
        devices,
        left_out: 0,
        first_left_out: None,
        anonymous: 0,
    })
}


struct Rig {
    dir: TempDir,
    settings: ServiceSettings,
}


/// A site with a table and devices, and its three feeds unless `feeds` is false.
fn rig(table: &str, devices: &str, feeds: bool) -> Result<Rig, Box<dyn Error>> {
    let dir = tempdir()?;
    let site = write_site(dir.path(), 1, "ca")?;
    let settings = ServiceSettings {
        inventory_source: Some(InventorySource::ClickHouse(dir.path().join("devices"))),
        eol_file: Some(dir.path().join("eol.yaml")),
        ..load_settings(&site.settings)?
    };
    if !feeds {
        [&site.archive, &site.kev, &site.epss].into_iter().try_for_each(fs::remove_file)?;
    }
    let made = Rig { dir, settings };
    put(&made, "eol.yaml", table)?;
    put(&made, "devices", devices)?;
    Ok(made)
}


fn put(rig: &Rig, name: &str, text: &str) -> TestResult {
    Ok(fs::write(rig.dir.path().join(name), text)?)
}


/// One round as the service runs it: the refresh, then the round with what it kept.
async fn round(store: &AlertStore, rig: &Rig, loaded: Loaded, now: u64) -> Result<(RoundReport, Loaded), Box<dyn Error>> {
    let (fresh, _degraded) = refresh(loaded, &rig.settings);
    let inputs = Inputs {
        settings: &rig.settings,
        read_source: devices_of,
        pulse: &|| (),
    };
    let (_sender, stop) = channel(false);
    let exec = |scope: TenantScope, sql: &'static str, params: Vec<String>| -> RowFuture<'_> { Box::pin(ready(insert(store, &scope, sql, &params))) };
    Ok(scan_round(&exec, &exec, &tenant_scope(TENANT)?, &inputs, fresh, now, &stop).await)
}


fn micros_before(end: Date, days: i64) -> Result<u64, Box<dyn Error>> {
    Ok(u64::try_from(day_number(end) - day_number(EPOCH) - days)? * MICROS_PER_DAY)
}


fn field(store: &AlertStore, name: &str) -> Result<Vec<String>, Box<dyn Error>> {
    let kept = store.kept.lock().map_err(|_poisoned| "poisoned")?;
    Ok(kept
        .iter()
        .map(|(_tenant, doc)| doc.get(name).and_then(Value::as_str).map_or_else(String::new, str::to_owned))
        .collect())
}


#[tokio::test]
async fn an_alert_is_medium_from_sixty_days_and_high_from_thirty_days_on() -> TestResult {
    let rig = rig(TABLE, "pc-1|debian|11\n", false)?;
    let cases: [(i64, &[&str]); DAY_CASES] = [
        (NOTICE + YEAR, &[]),
        (NOTICE + 1, &[]),
        (NOTICE, &["medium"]),
        (URGENT + 1, &["medium"]),
        (URGENT, &["high"]),
        (0, &["high"]),
        (-1, &["high"]),
        (-YEAR, &["high"]),
    ];
    for (days, severities) in cases {
        for within_day in [0, MICROS_PER_DAY - 1] {
            let store = AlertStore::default();
            let now = micros_before(DEBIAN_END, days)? + within_day;
            let (report, _kept) = round(&store, &rig, Loaded::default(), now).await?;
            assert_eq!(field(&store, "severity")?, severities, "{days} days before");
            assert_eq!((report.systems.alerts, report.systems.unknown), (severities.len(), 0));
        }
    }
    Ok(())
}


#[tokio::test]
async fn a_machine_gets_one_alert_for_each_stage_over_every_day() -> TestResult {
    let rig = rig(TABLE, "pc-1|debian|11\n", false)?;
    let store = AlertStore::default();
    let mut loaded = Loaded::default();
    for days in (-TEN_ROUNDS..=NOTICE + 1).rev() {
        loaded = round(&store, &rig, loaded, micros_before(DEBIAN_END, days)?).await?.1;
    }
    assert_eq!(field(&store, "severity")?, ["medium", "high"]);
    assert_eq!(field(&store, "rule_id")?, [SYSTEM_EOL_RULE_ID, SYSTEM_EOL_RULE_ID]);
    assert_eq!(field(&store, "rule_title")?, [SYSTEM_EOL_TITLE, SYSTEM_EOL_TITLE]);
    assert_eq!(field(&store, "host_name")?, ["pc-1", "pc-1"]);
    let kept = store.kept.lock().map_err(|_poisoned| "poisoned")?;
    assert!(kept.iter().all(|(tenant, _doc)| tenant == TENANT));
    let shown = kept.first().ok_or("no alert")?.1.to_string();
    ["debian", "11", "2026-08-31"]
        .iter()
        .for_each(|part| assert!(shown.contains(part), "{shown}"));
    Ok(())
}


#[tokio::test]
async fn ten_rounds_and_a_restart_store_one_alert_and_an_upgrade_its_own() -> TestResult {
    let rig = rig(TABLE, "pc-1|debian|11\npc-2|debian|12\n", false)?;
    let store = AlertStore::default();
    let late = micros_before(DEBIAN_END, -YEAR)?;
    for days in 0..TEN_ROUNDS {
        round(&store, &rig, Loaded::default(), late + u64::try_from(days)? * MICROS_PER_DAY).await?;
    }
    assert_eq!(field(&store, "host_name")?, ["pc-1"]);
    put(&rig, "devices", "pc-1|debian|12\n")?;
    round(&store, &rig, Loaded::default(), late).await?;
    assert_eq!(field(&store, "host_name")?.len(), 1);
    round(&store, &rig, Loaded::default(), micros_before(NEXT_END, 0)?).await?;
    assert_eq!(field(&store, "host_name")?, ["pc-1", "pc-1"]);
    Ok(())
}


#[tokio::test]
async fn an_alert_needs_no_feed() -> TestResult {
    let rig = rig(TABLE, "pc-1|debian|11\n", false)?;
    let store = AlertStore::default();
    let (report, loaded) = round(&store, &rig, Loaded::default(), micros_before(DEBIAN_END, 0)?).await?;
    assert!(loaded.sets.is_empty() && loaded.kev.is_none() && report.skipped);
    assert_eq!((report.systems.alerts, field(&store, "host_name")?.len()), (1, 1));
    assert!(!report.systems.rows_failed && report.systems.evicted == 0);
    let sent = store.systems.lock().map_err(|_poisoned| "poisoned")?.concat();
    assert_eq!(
        sent,
        "[{\"asset\":\"pc-1\",\"end_date\":\"2026-08-31\",\"platform\":\"debian\",\"seen_micros\":0,\"version\":\"11\"}]"
    );
    Ok(())
}


#[tokio::test]
async fn a_version_matches_its_cycle_whole_or_before_a_point() -> TestResult {
    let devices = "a|debian|11\nb|debian|11.9\nc|debian|110\nd|debian|1\ne|Debian|11\nf|debian|11-1\ng|ubuntu|11\n";
    let rig = rig(TABLE, devices, false)?;
    let store = AlertStore::default();
    let (report, _loaded) = round(&store, &rig, Loaded::default(), micros_before(DEBIAN_END, 0)?).await?;
    assert_eq!(field(&store, "host_name")?, ["a", "b"]);
    assert_eq!(
        (report.systems.unknown, report.systems.first_unknown.as_deref()),
        (devices.lines().count() - TWO, Some("c"))
    );
    Ok(())
}


#[tokio::test]
async fn a_system_the_table_does_not_know_is_counted_and_only_its_machine_is_named() -> TestResult {
    let long = "9".repeat(LONG_TEXT);
    let devices =
        format!("m-0|debian|12\nm-1|fedora|43\nm-2||\nm-3|debian|11.\u{1b}[31mzq\nm-4|debian|11.{long}\nm-5|deb\u{1b}ian|11\nm&6|debian|11\n");
    let rig = rig(TABLE, &devices, false)?;
    let store = AlertStore::default();
    let (report, _loaded) = round(&store, &rig, Loaded::default(), micros_before(DEBIAN_END, 0)?).await?;
    assert!(field(&store, "host_name")?.is_empty());
    let line = round_log(&report)?;
    assert!(
        line.contains("systems_unknown=6 first=\"m-1\" system_alerts=0 system_alerts_failed=false"),
        "{line}"
    );
    ["fedora", "zq", "999", "\u{1b}"]
        .iter()
        .for_each(|text| assert!(!line.contains(text), "{line}"));
    Ok(())
}


#[tokio::test]
async fn a_refused_table_leaves_the_last_good_one_in_use() -> TestResult {
    let rig = rig(TABLE, "pc-1|debian|11\n", false)?;
    let store = AlertStore::default();
    let (_early, loaded) = round(&store, &rig, Loaded::default(), micros_before(DEBIAN_END, YEAR)?).await?;
    put(&rig, "eol.yaml", "checked: soon\n")?;
    let held = loaded.clone();
    let warned = captured(&|| drop(refresh(held.clone(), &rig.settings)))?;
    assert_eq!(warned.matches("feed=\"eol\"").count(), 1, "{warned}");
    let (report, _loaded) = round(&store, &rig, loaded, micros_before(DEBIAN_END, 0)?).await?;
    assert_eq!((report.systems.alerts, report.systems.unknown), (1, 0));
    Ok(())
}


#[tokio::test]
async fn a_table_refused_at_the_start_stops_neither_the_scan_nor_reads_as_supported() -> TestResult {
    let rig = rig("checked: soon\n", "pc-1|debian|11\n", true)?;
    let store = FakeStore::default();
    let exec = fake_store::executor(&store);
    let (loaded, degraded) = refresh(Loaded::default(), &rig.settings);
    assert_eq!((degraded, loaded.eol.is_none()), (1, true));
    let inputs = Inputs {
        settings: &rig.settings,
        read_source: devices_of,
        pulse: &|| (),
    };
    let (_sender, stop) = channel(false);
    let now = micros_before(DEBIAN_END, 0)?;
    let (report, _kept) = scan_round(&exec, &exec, &tenant_scope(TENANT)?, &inputs, loaded, now, &stop).await;
    assert_eq!(
        (report.scanned, report.alerts, report.systems.alerts, report.systems.unknown),
        (1, 1, 0, 1)
    );
    Ok(())
}


#[tokio::test]
async fn an_alert_the_store_refused_is_stored_at_the_next_round() -> TestResult {
    let rig = rig(TABLE, "pc-1|debian|11\n", false)?;
    let store = AlertStore::default();
    store.fail.store(true, Ordering::SeqCst);
    let now = micros_before(DEBIAN_END, 0)?;
    let (report, loaded) = round(&store, &rig, Loaded::default(), now).await?;
    assert!(report.systems.alerts_failed && report.systems.alerts == 0);
    let failed = RoundReport {
        systems: report.systems,
        ..RoundReport::default()
    };
    let line = round_log(&failed)?;
    assert!(line.contains("round incomplete") && line.contains("system_alerts_failed=true"), "{line}");
    store.fail.store(false, Ordering::SeqCst);
    let (again, _loaded) = round(&store, &rig, loaded, now).await?;
    assert_eq!((again.systems.alerts, again.systems.alerts_failed), (1, false));
    assert_eq!(field(&store, "host_name")?, ["pc-1"]);
    Ok(())
}


#[tokio::test]
async fn without_the_setting_nothing_is_judged_and_the_table_is_dropped() -> TestResult {
    let mut rig = rig(TABLE, "pc-1|debian|11\n", false)?;
    let store = AlertStore::default();
    let (_report, loaded) = round(&store, &rig, Loaded::default(), micros_before(DEBIAN_END, YEAR)?).await?;
    assert!(loaded.eol.is_some());
    rig.settings.eol_file = None;
    let (report, after) = round(&store, &rig, loaded, micros_before(DEBIAN_END, 0)?).await?;
    assert_eq!((report.systems.unknown, report.systems.alerts, after.eol), (0, 0, None));
    assert!(field(&store, "host_name")?.is_empty());
    let sent = store.systems.lock().map_err(|_poisoned| "poisoned")?.clone();
    assert_eq!(sent.len(), TWO);
    assert!(sent.first().is_some_and(|text| text.contains("\"end_date\":\"2026-08-31\"")), "{sent:?}");
    assert!(sent.last().is_some_and(|text| text.contains("\"end_date\":null")), "{sent:?}");
    Ok(())
}


#[test]
fn the_setting_is_an_absolute_path_and_part_of_the_state() -> TestResult {
    let dir = tempdir()?;
    let site = write_site(dir.path(), 1, "ca")?;
    let base = fs::read_to_string(&site.settings)?;
    let without = load_settings(&site.settings)?;
    assert_eq!(without.eol_file, None);
    fs::write(&site.settings, format!("{base}eol_file: /etc/ostyr/eol.yaml\n"))?;
    let with = load_settings(&site.settings)?;
    assert_eq!(with.eol_file, Some(PathBuf::from("/etc/ostyr/eol.yaml")));
    assert_ne!(settings_state(&without), settings_state(&with));
    fs::write(&site.settings, format!("{base}eol_file: eol.yaml\n"))?;
    assert!(load_settings(&site.settings)
        .err()
        .is_some_and(|error| error.to_string().contains("eol_file")));
    Ok(())
}


#[test]
fn an_old_table_is_told_once_for_each_table() -> TestResult {
    let rig = rig(TABLE, "", false)?;
    let table = refresh(Loaded::default(), &rig.settings).0.eol;
    let old = "the table of end dates was checked long ago";
    let at = |days: i64| micros_before(CHECKED, -days);
    let (just, over) = (at(OLD_DAYS)?, at(OLD_DAYS + 1)?);
    let tell = |told: EolTold, now: u64| {
        captured(&|| {
            tell_eol(told, &rig.settings, table.as_ref(), now);
        })
    };
    assert!(!tell(EolTold::default(), just)?.contains(old));
    let warned = tell(EolTold::default(), over)?;
    assert!(warned.contains(old) && warned.contains("age_days=401"), "{warned}");
    let told = tell_eol(EolTold::default(), &rig.settings, table.as_ref(), over);
    assert_eq!((told.checked, told.no_system), (Some(CHECKED), false));
    assert!(!tell(told, over)?.contains(old));
    assert_eq!(tell_eol(told, &rig.settings, None, over).checked, None);
    assert_eq!(day_of(over), day_number(CHECKED) + OLD_DAYS + 1);
    Ok(())
}


#[test]
fn an_inventory_of_files_is_told_once_to_name_no_system() -> TestResult {
    let mut rig = rig(TABLE, "", false)?;
    let blind = "end of life not judged: this inventory names no system";
    let tell = |settings: &ServiceSettings, told: EolTold| {
        captured(&|| {
            tell_eol(told, settings, None, 1);
        })
    };
    assert!(!tell(&rig.settings, EolTold::default())?.contains(blind));
    rig.settings.inventory_source = None;
    assert!(tell(&rig.settings, EolTold::default())?.contains(blind));
    let told = tell_eol(EolTold::default(), &rig.settings, None, 1);
    assert!(told.no_system && !tell(&rig.settings, told)?.contains(blind));
    rig.settings.eol_file = None;
    assert!(!tell(&rig.settings, EolTold::default())?.contains(blind));
    Ok(())
}


#[tokio::test]
async fn an_inventory_of_files_raises_no_end_of_life_alert() -> TestResult {
    let mut rig = rig(TABLE, "", false)?;
    rig.settings.inventory_source = None;
    let store = AlertStore::default();
    let (report, _loaded) = round(&store, &rig, Loaded::default(), micros_before(DEBIAN_END, 0)?).await?;
    assert_eq!((report.systems.unknown, report.systems.alerts), (0, 0));
    assert!(store.systems.lock().map_err(|_poisoned| "poisoned")?.is_empty());
    Ok(())
}


#[tokio::test]
async fn a_lying_machine_gets_at_most_two_alerts_for_each_entry() -> TestResult {
    let rig = rig(TABLE, "", false)?;
    let store = AlertStore::default();
    for claim in ["11", "12", "11.1", "11.2", "12.7", "13"] {
        put(&rig, "devices", &format!("pc-1|debian|{claim}\n"))?;
        for (end, days) in [(DEBIAN_END, NOTICE), (NEXT_END, NOTICE), (NEXT_END, 0)] {
            round(&store, &rig, Loaded::default(), micros_before(end, days)?).await?;
        }
    }
    let mut severities = field(&store, "severity")?;
    severities.sort();
    assert_eq!(severities, ["high", "high", "medium", "medium"]);
    assert!(severities.len() > THREE);
    Ok(())
}


#[tokio::test]
async fn the_rounds_of_the_service_tell_an_old_table_and_a_blind_inventory_once() -> TestResult {
    let rig = rig(TABLE, "", true)?;
    let (fake, ca_pem) = fake_with(scanning()).await?;
    let site = write_site(rig.dir.path(), fake.port, &ca_pem)?;
    let base = fs::read_to_string(&site.settings)?;
    fs::write(&site.settings, format!("{base}eol_file: {}\n", rig.dir.path().join("eol.yaml").display()))?;
    let settings = load_settings(&site.settings)?;
    let engine = open_service_settings_from(
        &site.settings,
        settings,
        Box::new(|_entry| Err(core_audit::error::AuditError::LogPoisoned)),
    )?;
    let pg = core_pg::settings::load_settings(&site.pg)?;
    let now = micros_before(CHECKED, -OLD_DAYS - 1)?;
    let heartbeat = Mutex::default();
    let environment = Environment {
        now: &|| now,
        wait: &|_duration| Box::pin(ready(())),
        read_source: read_over_http,
        heartbeat: &heartbeat,
    };
    let (_sender, mut stop) = channel(false);
    let (capture, dispatch) = capturing();
    let guard = tracing::dispatcher::set_default(&dispatch);
    let ended = serve_rounds(&engine, &pg, &tenant_scope(TENANT)?, TWO as u64, &environment, &mut stop).await;
    drop(guard);
    assert_eq!(ended, Stop::Capped);
    let log = text_of(&capture)?;
    assert_eq!(log.matches("round done").count(), TWO, "{log}");
    assert_eq!(log.matches("checked long ago").count(), 1, "{log}");
    assert_eq!(log.matches("this inventory names no system").count(), 1, "{log}");
    Ok(())
}
