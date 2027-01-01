#![cfg(unix)]
use crate::fake_store::{self, FakeStore};
use crate::inventory_source::{captured, round_log};
use crate::types::TestResult;
use core_pg::migrate::check_embedded;
use core_pg::scope::tenant_scope;
use serde_json::{json, Value};
use std::error::Error;
use std::sync::atomic::{AtomicBool, Ordering};
use time::macros::date;
use time::Date;
use vuln_match::error::StoreError;
use vuln_match::limits::{MAX_LISTED_MACHINES, MAX_SCANNED_ASSETS, MAX_SYSTEM_NAME_BYTES};
use vuln_match::model::{EolEntry, EolTable, HostSystem, StoredSystem};
use vuln_match::service::{keep_systems, Inventory, RoundReport, SystemsReport};
use vuln_match::source::{DeviceScan, Gap, Scan, CLOCK_SKEW_SECONDS};
use vuln_match::store::MIGRATIONS;
use vuln_match::systems::{
    asset_system, is_system_name, machine_of, seen_micros, store_systems, system_row, system_rows, tenant_machines, ASSET_SYSTEM_SQL, MACHINES_SQL,
    MACHINE_COLUMNS, SYSTEMS_SQL,
};


const NINTH_INDEX: usize = 8;


const TENTH_INDEX: usize = 9;


const FOUR: usize = 4;


const LOOK: u64 = 7;


const NOW: u64 = 1_800_000_000_000_000;


const NOW_MS: i64 = 1_800_000_000_000;


const EARLIER_MS: i64 = 1_799_999_000_000;


const EARLIER: u64 = 1_799_999_000_000_000;


const MILLIS: i64 = 1_000;


const DEBIAN_END: Date = date!(2028 - 06 - 30);


const POINT_END: Date = date!(2027 - 01 - 02);


const TWO: usize = 2;


const THREE: usize = 3;


const EVICTED: u64 = 7;


fn entry(cycle: &str, end_date: Date) -> EolEntry {
    EolEntry {
        product: "debian".to_owned(),
        cycle: cycle.to_owned(),
        end_date,
        source: "https://www.debian.org/releases/".to_owned(),
    }
}


fn system(platform: &str, version: &str, stamp_ms: i64) -> HostSystem {
    HostSystem {
        platform: platform.to_owned(),
        version: version.to_owned(),
        stamp_ms,
    }
}


fn device(agent: &str, held: Option<HostSystem>) -> DeviceScan {
    DeviceScan {
        agent: agent.to_owned(),
        system: held,
        newest_gap: None,
        inventory: Err(Gap::UnsupportedPlatform),
    }
}


fn devices(devices: Vec<DeviceScan>) -> Inventory {
    Inventory::Devices(Scan {
        devices,
        left_out: 0,
        first_left_out: None,
        anonymous: 0,
    })
}


fn table() -> EolTable {
    EolTable {
        checked: DEBIAN_END,
        entries: vec![entry("12", DEBIAN_END)],
    }
}


#[test]
fn a_platform_or_version_is_1_to_32_letters_digits_or_marks_and_starts_with_no_mark() -> TestResult {
    let longest = "9".repeat(MAX_SYSTEM_NAME_BYTES);
    for good in ["a", "Z", "0", "12", "24.04", "opensuse-leap", "A_b.c-9", &longest] {
        assert!(is_system_name(good), "{good}");
    }
    let over = format!("{longest}9");
    let refused = [
        "",
        "-a",
        ".1",
        "_x",
        "a b",
        "<script>",
        "../",
        "a/b",
        "12\u{202e}",
        "\u{202e}12",
        "é",
        "1\n",
        "a\u{0}",
        "1:2",
        "٣",
        &over,
    ];
    for bad in refused {
        assert!(!is_system_name(bad), "{bad:?}");
    }
    Ok(())
}


#[test]
fn a_stamp_ahead_of_the_round_counts_as_the_round() -> TestResult {
    let ahead = NOW_MS + CLOCK_SKEW_SECONDS * MILLIS;
    let cases = [
        (EARLIER_MS, EARLIER),
        (NOW_MS, NOW),
        (NOW_MS + 1, NOW),
        (ahead, NOW),
        (i64::MAX, NOW),
        (0, 0),
        (-1, 0),
        (i64::MIN, 0),
    ];
    for (stamp, seen) in cases {
        assert_eq!(seen_micros(stamp, NOW), seen, "{stamp}");
    }
    Ok(())
}


#[test]
fn a_row_carries_the_earliest_end_of_its_entries_or_none() -> TestResult {
    let entries = [entry("12", DEBIAN_END), entry("12.5", POINT_END)];
    let end_of = |platform: &str, version: &str| {
        system_row("pc", &system(platform, version, EARLIER_MS), &entries, NOW)
            .get("end_date")
            .cloned()
    };
    assert_eq!(end_of("debian", "12"), Some(json!("2028-06-30")));
    assert_eq!(end_of("debian", "12.5"), Some(json!("2027-01-02")));
    assert_eq!(end_of("debian", "13"), Some(Value::Null));
    assert_eq!(end_of("Fedora", "41"), Some(Value::Null));
    assert_eq!(
        system_row("pc", &system("debian", "12", EARLIER_MS), &entries, NOW),
        json!({"asset": "pc", "platform": "debian", "version": "12", "end_date": "2028-06-30", "seen_micros": EARLIER})
    );
    Ok(())
}


#[test]
fn a_text_outside_the_grammar_asks_for_the_row_to_leave_and_is_counted() -> TestResult {
    let long = "1".repeat(MAX_SYSTEM_NAME_BYTES + 1);
    let read = system_rows(
        &[
            device("good", Some(system("debian", "12", EARLIER_MS))),
            device("markup", Some(system("<script>", "12", EARLIER_MS))),
            device("long", Some(system("debian", &long, EARLIER_MS))),
            device("empty", Some(system("", "", EARLIER_MS))),
            device("stale", None),
        ],
        &[],
        NOW,
    );
    assert_eq!(read.unreadable, THREE);
    let rows: Vec<String> = read.rows.iter().map(Value::to_string).collect();
    assert_eq!(rows.len(), THREE + 1);
    for (index, name) in [(1, "markup"), (TWO, "long"), (THREE, "empty")] {
        assert_eq!(read.rows.get(index), Some(&json!({"asset": name, "seen_micros": EARLIER})));
    }
    assert!(!rows.concat().contains("script") && !rows.concat().contains(&long));
    Ok(())
}


#[tokio::test]
async fn a_round_is_one_statement_for_its_tenant_under_the_cap() -> TestResult {
    let store = FakeStore {
        systems_evicted: EVICTED,
        ..FakeStore::default()
    };
    let scope = tenant_scope("acme")?;
    let exec = fake_store::executor(&store);
    let rows = vec![json!({"asset": "a", "seen_micros": 1}), json!({"asset": "b", "seen_micros": 1})];
    assert_eq!(store_systems(&exec, &scope, rows.clone()).await?, EVICTED);
    let calls = store.systems.lock().map_err(|_poisoned| "poisoned")?.clone();
    assert_eq!(
        calls,
        [("acme".to_owned(), vec![Value::Array(rows).to_string(), MAX_SCANNED_ASSETS.to_string()])]
    );
    Ok(())
}


/// Answers the read of one system with a fixed reply and refuses any other statement.
async fn read_back(asset: &str, reply: Vec<Vec<String>>) -> Result<Option<StoredSystem>, StoreError> {
    let exec = |_scope, sql: &'static str, params: Vec<String>| -> alerts::types::RowFuture<'_> {
        let answer = if sql == ASSET_SYSTEM_SQL && params == ["pc"] {
            Ok(reply.clone())
        } else {
            Err(core_pg::error::PgError::InvalidTenant)
        };
        Box::pin(std::future::ready(answer))
    };
    asset_system(&exec, &tenant_scope("acme").map_err(StoreError::Pg)?, asset).await
}


fn cells(texts: &[&str]) -> Vec<Vec<String>> {
    vec![texts.iter().map(|text| (*text).to_owned()).collect()]
}


#[tokio::test]
async fn a_held_system_reads_back_and_an_empty_platform_is_none() -> TestResult {
    let known = read_back("pc", cells(&["debian", "12", "2028-06-30"])).await?.ok_or("no system")?;
    assert_eq!(
        (known.platform.as_str(), known.version.as_str(), known.end_date.as_deref()),
        ("debian", "12", Some("2028-06-30"))
    );
    let unknown = read_back("pc", cells(&["fedora", "41", ""])).await?.ok_or("no system")?;
    assert_eq!(unknown.end_date, None);
    assert_eq!(read_back("pc", cells(&["", "", ""])).await?, None);
    assert!(matches!(read_back("-pc", cells(&["debian", "12", ""])).await, Err(StoreError::BadAsset)));
    for odd in [Vec::new(), cells(&["debian", "12"])] {
        assert!(matches!(read_back("pc", odd).await, Err(StoreError::BadAnswer)));
    }
    Ok(())
}


#[tokio::test]
async fn an_answer_without_a_count_is_refused() -> TestResult {
    for reply in [Vec::new(), vec![Vec::new()], cells(&["-1"]), cells(&[""])] {
        let exec =
            |_scope, _sql: &'static str, _params: Vec<String>| -> alerts::types::RowFuture<'_> { Box::pin(std::future::ready(Ok(reply.clone()))) };
        assert!(matches!(
            store_systems(&exec, &tenant_scope("acme")?, Vec::new()).await,
            Err(StoreError::BadAnswer)
        ));
    }
    Ok(())
}


async fn kept(store: &FakeStore, inventory: &Inventory, judged: SystemsReport) -> Result<SystemsReport, Box<dyn Error>> {
    let exec = fake_store::executor(store);
    Ok(keep_systems(&exec, &tenant_scope("acme")?, Some(&table()), inventory, NOW, judged).await)
}


#[tokio::test]
async fn a_round_reports_what_it_could_not_keep_beside_what_it_judged() -> TestResult {
    let judged = SystemsReport {
        unknown: TWO,
        alerts: 1,
        ..SystemsReport::default()
    };
    let store = FakeStore {
        systems_evicted: EVICTED,
        ..FakeStore::default()
    };
    let read = devices(vec![
        device("a", Some(system("debian", "12", EARLIER_MS))),
        device("b", Some(system("de bian", "12", EARLIER_MS))),
    ]);
    let report = kept(&store, &read, judged.clone()).await?;
    assert_eq!((report.unknown, report.alerts, report.unreadable), (TWO, 1, 1));
    assert_eq!((report.evicted, report.rows_failed), (EVICTED, false));
    let sent = store
        .systems
        .lock()
        .map_err(|_poisoned| "poisoned")?
        .iter()
        .flat_map(|(_tenant, params)| params.clone())
        .collect::<String>();
    assert!(sent.contains("\"end_date\":\"2028-06-30\""), "{sent}");
    let failing = FakeStore {
        fail_systems: AtomicBool::new(true),
        ..FakeStore::default()
    };
    let failed = kept(&failing, &read, judged.clone()).await?;
    assert!(failed.rows_failed && failed.unreadable == 1 && failed.evicted == 0);
    failing.fail_systems.store(false, Ordering::SeqCst);
    assert!(!kept(&failing, &read, judged.clone()).await?.rows_failed);
    Ok(())
}


#[test]
fn a_lost_row_or_a_failed_write_makes_the_round_incomplete_and_an_unreadable_text_does_not() -> TestResult {
    let line_of = |systems: SystemsReport| {
        round_log(&RoundReport {
            systems,
            ..RoundReport::default()
        })
    };
    let unreadable = line_of(SystemsReport {
        unreadable: TWO,
        ..SystemsReport::default()
    })?;
    assert!(unreadable.contains("round complete") && unreadable.contains("systems_unreadable=2 systems_evicted=0 systems_failed=false"));
    let evicted = line_of(SystemsReport {
        evicted: 1,
        ..SystemsReport::default()
    })?;
    assert!(evicted.contains("round incomplete") && evicted.contains("systems_evicted=1"), "{evicted}");
    let failed = line_of(SystemsReport {
        rows_failed: true,
        ..SystemsReport::default()
    })?;
    assert!(failed.contains("round incomplete") && failed.contains("systems_failed=true"), "{failed}");
    assert!(captured(&|| ())?.is_empty());
    Ok(())
}


#[test]
fn the_ninth_migration_keeps_the_tenant_the_order_and_the_cap() -> TestResult {
    check_embedded(&MIGRATIONS)?;
    let sql = MIGRATIONS.get(NINTH_INDEX).ok_or("no ninth migration")?.sql;
    let flat = sql.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(flat.starts_with("CREATE TABLE vuln_asset_systems ( tenant text NOT NULL, asset text NOT NULL CHECK"));
    assert!(flat.contains("PRIMARY KEY (tenant, asset) );"));
    assert!(flat.contains("pg_advisory_xact_lock(hashtextextended('vuln_systems_store/' || tenant_name, 0))"));
    assert!(flat.contains(
        "WHERE s.tenant = tenant_name AND s.asset = i.asset LIMIT 1 ) held WHERE i.platform IS NULL AND held.seen_micros <= i.seen_micros"
    ));
    assert!(flat.contains("WHERE vuln_asset_systems.seen_micros <= EXCLUDED.seen_micros AND"));
    assert!(flat.contains("SELECT count(*) - max_systems INTO systems_over FROM vuln_asset_systems WHERE tenant = tenant_name;"));
    assert!(flat.contains("WHERE tenant = tenant_name ORDER BY seen_micros, asset LIMIT systems_over"));
    assert!(flat.contains("FROM vuln_asset_systems s WHERE s.tenant = tenant_name AND s.asset = asset_name"));
    let pins = "SET search_path = pg_catalog, public, pg_temp SET enable_seqscan = off SET enable_bitmapscan = off SET jit = off AS $$";
    assert_eq!(flat.matches(pins).count(), TWO);
    assert!(SYSTEMS_SQL.contains("vuln_systems_store($1, ") && ASSET_SYSTEM_SQL.contains("vuln_asset_system($1, $2)"));
    Ok(())
}


#[test]
fn a_machine_reads_from_its_five_texts_and_an_odd_row_is_refused() -> TestResult {
    let read = |texts: [&str; MACHINE_COLUMNS]| machine_of(&texts.map(str::to_owned));
    let both = read(["pc", "debian", "12", "2028-06-30", "7"])?;
    assert_eq!((both.asset.as_str(), both.scanned_micros), ("pc", Some(LOOK)));
    assert_eq!(both.system.and_then(|system| system.end_date).as_deref(), Some("2028-06-30"));
    let dated = read(["pc", "", "", "", "0"])?;
    assert_eq!((dated.system, dated.scanned_micros), (None, Some(0)));
    assert_eq!(read(["pc", "fedora", "41", "", ""])?.scanned_micros, None);
    for name in ["", "-pc", "a b", "é", "a\u{0}"] {
        assert!(matches!(read([name, "debian", "12", "", "7"]), Err(StoreError::StoredValue)), "{name}");
    }
    for date in ["-1", "x", "18446744073709551616"] {
        assert!(matches!(read(["pc", "debian", "12", "", date]), Err(StoreError::BadAnswer)), "{date}");
    }
    assert!(matches!(machine_of(&["pc".to_owned()]), Err(StoreError::BadAnswer)));
    Ok(())
}


#[tokio::test]
async fn the_list_asks_for_one_machine_more_than_it_serves() -> TestResult {
    let asked = std::sync::Mutex::new(Vec::new());
    let exec = |_scope, sql: &'static str, params: Vec<String>| -> alerts::types::RowFuture<'_> {
        asked.lock().unwrap_or_else(std::sync::PoisonError::into_inner).push((sql, params));
        Box::pin(std::future::ready(Ok(cells(&["-bad", "", "", "", "7"]))))
    };
    let read = tenant_machines(&exec, &tenant_scope("acme")?).await?;
    assert_eq!((read.machines.len(), read.skipped, read.truncated), (0, 1, false));
    let calls = asked.lock().map_err(|_poisoned| "poisoned")?.clone();
    assert_eq!(calls, [(MACHINES_SQL, vec![(MAX_LISTED_MACHINES + 1).to_string()])]);
    Ok(())
}


#[test]
fn the_tenth_migration_reads_both_tables_of_one_tenant_through_their_keys() -> TestResult {
    let sql = MIGRATIONS.get(TENTH_INDEX).ok_or("no tenth migration")?.sql;
    let flat = sql.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(flat.contains("(SELECT s.asset FROM vuln_asset_systems s WHERE s.tenant = tenant_name ORDER BY s.asset LIMIT max_rows) UNION (SELECT c.asset FROM vuln_asset_scans c WHERE c.tenant = tenant_name ORDER BY c.asset LIMIT max_rows)"));
    assert!(flat.contains("FROM vuln_asset_systems s WHERE s.tenant = tenant_name AND s.asset = k.asset LIMIT 1"));
    assert!(flat.contains("FROM vuln_asset_scans c WHERE c.tenant = tenant_name AND c.asset = k.asset LIMIT 1"));
    assert_eq!((flat.matches("tenant = tenant_name").count(), flat.matches("COLLATE").count()), (FOUR, 0));
    assert!(flat.contains("SET search_path = pg_catalog, public, pg_temp SET enable_seqscan = off SET enable_bitmapscan = off SET jit = off AS $$"));
    assert!(MACHINES_SQL.contains("vuln_machines($1, $2::text::bigint)"));
    Ok(())
}
