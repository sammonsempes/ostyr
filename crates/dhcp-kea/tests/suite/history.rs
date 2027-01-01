use crate::history_types::{Row, RowKey, Taken};
use crate::types::TestResult;
use alerts::error::StoreError;
use alerts::store::INSERT_SQL;
use alerts::types::{Executor, RowFuture};
use core_pg::error::PgError;
use core_pg::migrate::{check_embedded, check_namespace, digest_of};
use core_pg::scope::{tenant_of, tenant_scope, TenantScope};
use dhcp_kea::cursor::{MIGRATIONS, MIGRATION_NAMESPACE};
use dhcp_kea::error::{history_outcome, pg_outcome, store_outcome, HistoryError, MAY_BE_STORED, NOT_STORED};
use dhcp_kea::header::parse_header;
use dhcp_kea::history::{
    check_settings, lease_at, lease_doc, leases_of_mac, store_history, valid_source, HistoryCounts, HistorySettings, AT_SQL, LOCAL_SOURCE, MAC_SQL,
    MAX_ACTION_CHARS, MAX_EXPIRE_PER_SOURCE, MAX_HISTORY_BATCH, MAX_HISTORY_ROWS_PER_TENANT, MAX_LEASE_SECONDS, MAX_LOOKUP_ROWS,
    MAX_MERGED_LEASE_SECONDS, MAX_RETENTION_DAYS, MAX_ROWS_PER_SOURCE, MAX_SOURCES_PER_TENANT, MAX_SOURCE_CHARS, PRESSURE_RULE_ID, STORE_SQL,
};
use dhcp_kea::row::{convert_row, Converted};
use serde_json::Value;
use std::future::ready;
use std::io::{Read, Seek, SeekFrom};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, LazyLock, Mutex};


const HEADER: &str = "address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,fqdn_rev,hostname,state,user_context";


const NOW: i64 = 1_700_000_000;


const DAY: i64 = 86_400;


const SMALL_CAP: u64 = 100;


const MANY: usize = 150;


const MANY_SECONDS: i64 = 150;


const GUEST_SUBNET: i64 = 2;


const PAIR: usize = 2;


const COUNT_COLUMNS: usize = 12;


const CAP_PARAM: usize = 2;


const FLOOD_ROWS: u64 = 10;


const TENANT_CAP_PARAM: usize = 3;


const SOURCES_PARAM: usize = 4;


const LEASE_PARAM: usize = 5;


const DAYS_PARAM: usize = 6;


const NOW_PARAM: usize = 7;


const EXTRA_ROWS: usize = 5;


const CAP_MULTIPLE: u64 = 20;


const OVER_CAP_BATCH: usize = 10;


const REFUSED_OF_BATCH: u64 = 9;


const CONCURRENT_BATCH: usize = 80;


const CONCURRENT_TOTAL: u64 = 160;


const TINY_CAP: u64 = 5;


const MIXED_NEW: usize = 2;


const MIXED_NEW_COUNT: u64 = 2;


const MIXED_NEW_OFFSET: i64 = 2;


const PAIR_DAYS: i64 = 2;


const OLD_PRESSURE_DAYS: i64 = 8;


const SHORT_RETENTION: u32 = 10;


const OLD_START_DAYS: i64 = 30;


const OLD_END_DAYS: i64 = 20;


const TWO_DAYS: i64 = 172_800;


const REFUSED_LEASES: u64 = 9;


const LOOKUP_WIDTH: usize = 7;


const MODEL_EXPIRE_CAP: usize = 3;


const OTHER_SOURCE: &str = "site-1";


const YEAR_10000: i64 = 253_402_300_800;


const MAC_A: &str = "AA-BB-CC-DD-EE-01";


const MAC_B: &str = "AA-BB-CC-DD-EE-02";


static ANCHOR: LazyLock<tracing::Dispatch> = LazyLock::new(|| tracing::Dispatch::new(tracing_subscriber::fmt().with_writer(std::io::sink).finish()));


#[derive(Default)]
pub struct Store {
    pub rows: Mutex<Vec<Row>>,
    pub fail: bool,
    pub alerts: Mutex<Vec<Value>>,
    pub alert_fail: bool,
    pub alert_error: Option<fn() -> PgError>,
    pub shape: Option<Vec<Vec<String>>>,
}


fn text(doc: &Value, name: &str) -> Result<String, Box<dyn std::error::Error>> {
    Ok(doc.get(name).and_then(Value::as_str).unwrap_or("").to_string())
}


fn number(doc: &Value, name: &str) -> Result<i64, Box<dyn std::error::Error>> {
    doc.get(name).and_then(Value::as_i64).ok_or_else(|| "missing number".into())
}


/// The eviction order of a stored row: end, start, digest of its first lease.
fn row_key(doc: &Value) -> RowKey {
    let digest = digest_of(doc.get("identity").and_then(Value::as_str).unwrap_or(""));
    (number(doc, "ends").unwrap_or(0), number(doc, "starts").unwrap_or(0), digest)
}


fn set_field(doc: &mut Value, name: &str, value: Value) {
    if let Some(map) = doc.as_object_mut() {
        map.insert(name.to_owned(), value);
    }
}


fn assigned(doc: &Value) -> bool {
    doc.get("action") == Some(&Value::from("lease-assigned"))
}


/// An assigned row of the lease's address that starts at or before it.
fn precedes(row: &Value, lease: &Value) -> bool {
    assigned(row) && row.get("address") == lease.get("address") && number(row, "starts").ok() <= number(lease, "starts").ok()
}


/// Whether the lease continues the newest row before it: the rule of migration 009.
fn continues(row: &Value, lease: &Value) -> bool {
    let same = |name: &str| row.get(name) == lease.get(name);
    let span = number(lease, "ends").unwrap_or(0) - number(lease, "starts").unwrap_or(0);
    let nameless = lease.get("hostname") == Some(&Value::Null) && lease.get("hostname_refused") == Some(&Value::Bool(false));
    assigned(lease)
        && lease.get("mac").is_some_and(Value::is_string)
        && span <= MAX_MERGED_LEASE_SECONDS
        && row.get("mergeable") == Some(&Value::Bool(true))
        && same("mac")
        && same("subnet_id")
        && number(row, "ends").ok() >= number(lease, "starts").ok()
        && (nameless || (same("hostname") && same("hostname_refused")))
}


fn model_store(store: &Store, tenant: &str, params: &[String]) -> Result<Vec<Vec<String>>, Box<dyn std::error::Error>> {
    let source = params.first().ok_or("params")?.clone();
    let docs: Vec<Value> = serde_json::from_str(params.get(1).ok_or("params")?)?;
    let cap: usize = params.get(CAP_PARAM).ok_or("params")?.parse()?;
    let tenant_cap: usize = params.get(TENANT_CAP_PARAM).ok_or("params")?.parse()?;
    let max_sources: usize = params.get(SOURCES_PARAM).ok_or("params")?.parse()?;
    let max_lease: i64 = params.get(LEASE_PARAM).ok_or("params")?.parse()?;
    let days: i64 = params.get(DAYS_PARAM).ok_or("params")?.parse()?;
    let now: i64 = params.get(NOW_PARAM).ok_or("params")?.parse()?;
    let cutoff = now - days * DAY;
    let horizon = now + max_lease;
    let mut rows = store.rows.lock().map_err(|_poisoned| "poisoned")?;
    let mut sources: Vec<String> = rows
        .iter()
        .filter(|(row_tenant, _doc)| row_tenant == tenant)
        .filter_map(|(_tenant, doc)| text(doc, "source").ok())
        .collect();
    sources.sort();
    sources.dedup();
    let mut expired = 0;
    let mut capped = 0;
    for known_source in &sources {
        let mut due: Vec<((i64, i64), usize)> = rows
            .iter()
            .enumerate()
            .filter(|(_index, (row_tenant, doc))| {
                row_tenant == tenant
                    && text(doc, "source").is_ok_and(|found| found == *known_source)
                    && number(doc, "ends").is_ok_and(|ends| ends < cutoff)
            })
            .map(|(index, (_tenant, doc))| ((number(doc, "ends").unwrap_or(0), number(doc, "starts").unwrap_or(0)), index))
            .collect();
        due.sort();
        let edge = due.get(MODEL_EXPIRE_CAP - 1).map(|(key, _index)| *key);
        let doomed: Vec<usize> = due
            .iter()
            .filter(|(key, _index)| edge.is_none_or(|edge_key| *key <= edge_key))
            .map(|(_key, index)| *index)
            .collect();
        let mut position = 0;
        rows.retain(|_row| {
            position += 1;
            !doomed.contains(&(position - 1))
        });
        expired += doomed.len();
        capped += usize::from(edge.is_some());
    }
    let mut known: Vec<String> = rows
        .iter()
        .filter(|(row_tenant, _doc)| row_tenant == tenant)
        .filter_map(|(_tenant, doc)| text(doc, "source").ok())
        .collect();
    known.sort();
    known.dedup();
    let counts = |values: [usize; COUNT_COLUMNS]| -> Vec<Vec<String>> { vec![values.iter().map(ToString::to_string).collect()] };
    let refused_whole = !known.contains(&source) && known.len() >= max_sources;
    let batch: Vec<Value> = if refused_whole { Vec::new() } else { docs.clone() };
    let mut seen: Vec<String> = Vec::new();
    let mut ordered: Vec<(RowKey, Value)> = Vec::new();
    for doc in &batch {
        let identity = text(doc, "identity")?;
        if !seen.contains(&identity) {
            seen.push(identity);
            let key = row_key(doc);
            ordered.push(((key.1, key.0, key.2), doc.clone()));
        }
    }
    ordered.sort_by(|left, right| left.0.cmp(&right.0));
    let mine = |row_tenant: &String, doc: &Value| row_tenant == tenant && text(doc, "source").is_ok_and(|found| found == source);
    let source_held = rows.iter().filter(|(row_tenant, doc)| mine(row_tenant, doc)).count();
    let tenant_held = rows.iter().filter(|(row_tenant, _doc)| row_tenant == tenant).count();
    let mut stale = 0;
    let mut late = 0;
    let mut stored: Vec<Taken> = Vec::new();
    for (_key, doc) in ordered {
        let identity = text(&doc, "identity")?;
        let raw_ends = number(&doc, "ends")?;
        let ends = raw_ends.min(horizon);
        let known_lease = rows
            .iter()
            .any(|(row_tenant, row)| mine(row_tenant, row) && text(row, "identity").is_ok_and(|found| found == identity));
        if number(&doc, "starts")? > horizon {
            late += 1;
        } else if ends < cutoff {
            stale += 1;
        } else if !known_lease {
            let place = rows
                .iter()
                .enumerate()
                .filter(|(_index, (row_tenant, row))| mine(row_tenant, row) && precedes(row, &doc))
                .max_by_key(|(_index, (_tenant, row))| (number(row, "starts").unwrap_or(0), row_key(row).2))
                .map(|(index, _row)| index);
            let continued = place.and_then(|index| rows.get_mut(index)).filter(|(_tenant, row)| continues(row, &doc));
            if let Some((_tenant, row)) = continued {
                if ends > number(row, "ends")? {
                    set_field(row, "ends", Value::from(ends));
                    stored.push((text(row, "identity")?, false, raw_ends > horizon));
                }
            } else {
                let mut row = doc.clone();
                set_field(
                    &mut row,
                    "mergeable",
                    Value::from(raw_ends - number(&doc, "starts")? <= MAX_MERGED_LEASE_SECONDS),
                );
                set_field(&mut row, "ends", Value::from(ends));
                set_field(&mut row, "source", Value::from(source.clone()));
                rows.push((tenant.to_string(), row));
                stored.push((identity, true, raw_ends > horizon));
            }
        }
    }
    let opened: Vec<String> = stored
        .iter()
        .filter(|(_row, new, _clamped)| *new)
        .map(|(row, _new, _clamped)| row.clone())
        .collect();
    let excess = (source_held + opened.len()).saturating_sub(cap);
    let mut ranked: Vec<RowKey> = rows
        .iter()
        .filter(|(row_tenant, doc)| mine(row_tenant, doc))
        .map(|(_tenant, doc)| row_key(doc))
        .collect();
    ranked.sort();
    let dropped: Vec<RowKey> = ranked.into_iter().take(excess).collect();
    let new_digests: Vec<String> = opened.iter().map(|identity| digest_of(identity)).collect();
    let evicted: Vec<&RowKey> = dropped.iter().filter(|(_ends, _starts, digest)| !new_digests.contains(digest)).collect();
    let young_after = now - days * DAY / PAIR_DAYS;
    let pressure = evicted.iter().filter(|(ends, _starts, _digest)| *ends >= young_after).count();
    let mut newest_left: Vec<RowKey> = rows
        .iter()
        .filter(|(row_tenant, doc)| mine(row_tenant, doc))
        .map(|(_tenant, doc)| row_key(doc))
        .filter(|key| new_digests.contains(&key.2) && !dropped.contains(key))
        .collect();
    newest_left.sort();
    let over = (tenant_held + opened.len() - dropped.len()).saturating_sub(tenant_cap);
    let gone: Vec<RowKey> = dropped.iter().cloned().chain(newest_left.into_iter().take(over)).collect();
    rows.retain(|(row_tenant, doc)| !(mine(row_tenant, doc) && gone.contains(&row_key(doc))));
    let gone_digests: Vec<&String> = gone.iter().map(|(_ends, _starts, digest)| digest).collect();
    let (refused, kept): (Vec<&Taken>, Vec<&Taken>) = stored.iter().partition(|(row, _new, _clamped)| gone_digests.contains(&&digest_of(row)));
    let inserted = kept.iter().filter(|(_row, new, _clamped)| *new).count();
    Ok(counts([
        expired,
        inserted,
        batch.len() - stale - late - stored.len(),
        refused.len(),
        stale,
        evicted.len(),
        pressure,
        kept.iter().filter(|(_row, _new, clamped)| *clamped).count(),
        if refused_whole { docs.len() } else { 0 },
        late,
        capped,
        kept.len() - inserted,
    ]))
}


fn nullable(doc: &Value, name: &str, sql: &str) -> Result<String, Box<dyn std::error::Error>> {
    let guarded = sql.contains(&format!("coalesce({name}, '')"));
    match doc.get(name).and_then(Value::as_str) {
        Some(found) => Ok(found.to_string()),
        None if guarded => Ok(String::new()),
        None => Err("NULL column read as text".into()),
    }
}


fn lookup_row(doc: &Value, sql: &str) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    Ok(vec![
        text(doc, "address")?,
        nullable(doc, "mac", sql)?,
        nullable(doc, "hostname", sql)?,
        doc.get("hostname_refused")
            .and_then(Value::as_bool)
            .ok_or("hostname_refused")?
            .to_string(),
        number(doc, "starts")?.to_string(),
        number(doc, "ends")?.to_string(),
        text(doc, "action")?,
        number(doc, "subnet_id")?.to_string(),
        text(doc, "source")?,
    ])
}


fn model_lookup(store: &Store, tenant: &str, sql: &str, params: &[String]) -> Result<Vec<Vec<String>>, Box<dyn std::error::Error>> {
    let rows = store.rows.lock().map_err(|_poisoned| "poisoned")?;
    let mut mine: Vec<&Value> = rows
        .iter()
        .filter(|(row_tenant, _doc)| row_tenant == tenant)
        .map(|(_tenant, doc)| doc)
        .collect();
    mine.sort_by_key(|doc| std::cmp::Reverse(number(doc, "starts").unwrap_or(0)));
    let param = |index: usize| params.get(index).cloned().ok_or("params");
    let selected: Vec<&Value> = if sql == AT_SQL {
        let at: i64 = param(1)?.parse()?;
        mine.into_iter()
            .filter(|doc| text(doc, "address").is_ok_and(|found| param(0).is_ok_and(|expected| found == expected)))
            .filter(|doc| number(doc, "starts").is_ok_and(|starts| starts <= at))
            .collect()
    } else {
        let to: i64 = param(1)?.parse()?;
        mine.into_iter()
            .filter(|doc| text(doc, "mac").is_ok_and(|found| param(0).is_ok_and(|expected| found == expected)))
            .filter(|doc| number(doc, "starts").is_ok_and(|starts| starts < to))
            .collect()
    };
    let limit: usize = params.last().ok_or("params")?.parse()?;
    selected.into_iter().take(limit).map(|doc| lookup_row(doc, sql)).collect()
}


fn insert_alert(store: &Store, params: &[String]) -> Result<Vec<Vec<String>>, PgError> {
    let mut alerts = store.alerts.lock().map_err(|_poisoned| PgError::InvalidTenant)?;
    let documents: Vec<Value> = serde_json::from_str(params.first().ok_or(PgError::InvalidTenant)?).map_err(|_bad| PgError::InvalidTenant)?;
    let document = documents.into_iter().next().ok_or(PgError::InvalidTenant)?;
    let known = alerts.iter().any(|stored| stored.get("id") == document.get("id"));
    let fresh = !store.alert_fail && !known;
    let answer = if store.alert_fail {
        Err(store.alert_error.map_or(PgError::InvalidTenant, |make| make()))
    } else {
        Ok(vec![vec![usize::from(fresh).to_string()]])
    };
    alerts.extend(fresh.then_some(document));
    answer
}


pub fn executor<'a>(store: &'a Store) -> impl Fn(TenantScope, &'static str, Vec<String>) -> RowFuture<'a> + 'a {
    move |scope, sql, params| -> RowFuture<'a> {
        let tenant = tenant_of(&scope).to_string();
        let answer = if store.fail {
            Err(PgError::InvalidTenant)
        } else if let Some(shape) = &store.shape {
            Ok(shape.clone())
        } else if sql == INSERT_SQL {
            insert_alert(store, &params)
        } else if sql == STORE_SQL {
            model_store(store, &tenant, &params).map_err(|_bad| PgError::InvalidTenant)
        } else {
            model_lookup(store, &tenant, sql, &params).map_err(|_bad| PgError::InvalidTenant)
        };
        Box::pin(ready(answer))
    }
}


fn lease(address: &str, mac: &str, cltt: i64, expire: i64, host: &str) -> Result<Converted, Box<dyn std::error::Error>> {
    lease_in_subnet(address, mac, cltt, expire, host, 1)
}


fn lease_in_subnet(address: &str, mac: &str, cltt: i64, expire: i64, host: &str, subnet: i64) -> Result<Converted, Box<dyn std::error::Error>> {
    let columns = parse_header(HEADER)?;
    let row = format!("{address},{mac},,{},{expire},{subnet},0,0,{host},0,", expire - cltt);
    Ok(convert_row(&columns, &row)?)
}


fn settings(max_rows: u64) -> HistorySettings {
    HistorySettings {
        max_rows,
        ..HistorySettings::default()
    }
}


/// A name of its own for each start: a changed name opens a row, so these leases stay one row each.
fn own_name(starts: i64) -> String {
    format!("pc{starts}")
}


fn distinct(count: usize, base: i64) -> Result<Vec<Converted>, Box<dyn std::error::Error>> {
    (0..count)
        .map(|index| {
            let starts = base + i64::try_from(index)?;
            lease("10.0.0.5", "aa:bb:cc:dd:ee:01", starts, base + DAY + DAY, &own_name(starts))
        })
        .collect()
}


fn capture_dispatch() -> Result<(Arc<std::fs::File>, tracing::Dispatch), Box<dyn std::error::Error>> {
    let capture = Arc::new(tempfile::tempfile()?);
    let writer = Arc::clone(&capture);
    let dispatch = tracing::Dispatch::new(
        tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || Arc::clone(&writer))
            .finish(),
    );
    Ok((capture, dispatch))
}


fn captured_text(capture: &Arc<std::fs::File>) -> Result<String, Box<dyn std::error::Error>> {
    let mut found = String::new();
    let mut file: &std::fs::File = capture;
    file.seek(SeekFrom::Start(0))?;
    file.read_to_string(&mut found)?;
    Ok(found)
}


fn row_count(store: &Store) -> Result<usize, Box<dyn std::error::Error>> {
    Ok(store.rows.lock().map_err(|_poisoned| "poisoned")?.len())
}


#[tokio::test]
async fn two_tenants_with_one_address_and_mac_see_only_their_own_rows() -> TestResult {
    let store = Store::default();
    let exec: Executor = &executor(&store);
    let acme = tenant_scope("acme")?;
    let other = tenant_scope("other")?;
    let first = lease("10.0.0.5", "aa:bb:cc:dd:ee:01", NOW, NOW + DAY, "alpha.lan")?;
    let second = lease("10.0.0.5", "aa:bb:cc:dd:ee:01", NOW, NOW + DAY, "beta.lan")?;
    store_history(exec, &acme, LOCAL_SOURCE, &settings(SMALL_CAP), NOW, &[first]).await?;
    store_history(exec, &other, LOCAL_SOURCE, &settings(SMALL_CAP), NOW, &[second]).await?;
    let acme_at = lease_at(exec, &acme, "10.0.0.5", NOW + 1).await?;
    let other_at = lease_at(exec, &other, "10.0.0.5", NOW + 1).await?;
    let acme_mac = leases_of_mac(exec, &acme, "aa:bb:cc:dd:ee:01", NOW, NOW + DAY).await?;
    let other_mac = leases_of_mac(exec, &other, MAC_A, NOW, NOW + DAY).await?;
    let nobody = lease_at(exec, &tenant_scope("third")?, "10.0.0.5", NOW + 1).await?;
    assert_eq!(acme_at.intervals.len(), 1);
    assert_eq!(acme_at.intervals.first().and_then(|found| found.hostname.as_deref()), Some("alpha.lan"));
    assert_eq!(other_at.intervals.first().and_then(|found| found.hostname.as_deref()), Some("beta.lan"));
    assert_eq!(acme_at.intervals.first().and_then(|found| found.mac.as_deref()), Some(MAC_A));
    assert_eq!((acme_mac.intervals.len(), other_mac.intervals.len()), (1, 1));
    assert!(nobody.intervals.is_empty() && !nobody.truncated);
    assert!(lease_at(exec, &acme, "10.0.0.5", NOW + DAY).await?.intervals.is_empty());
    Ok(())
}


#[tokio::test]
async fn a_replayed_batch_is_all_duplicate_and_adds_no_row() -> TestResult {
    let store = Store::default();
    let exec: Executor = &executor(&store);
    let scope = tenant_scope("acme")?;
    let batch = distinct(MAX_HISTORY_BATCH + EXTRA_ROWS, NOW)?;
    let first = store_history(exec, &scope, LOCAL_SOURCE, &settings(SMALL_CAP * CAP_MULTIPLE), NOW, &batch).await?;
    let again = store_history(exec, &scope, LOCAL_SOURCE, &settings(SMALL_CAP * CAP_MULTIPLE), NOW, &batch).await?;
    assert_eq!(first.inserted, u64::try_from(batch.len())?);
    assert_eq!(
        again,
        HistoryCounts {
            duplicate: u64::try_from(batch.len())?,
            ..HistoryCounts::default()
        }
    );
    assert_eq!(row_count(&store)?, batch.len());
    Ok(())
}


#[tokio::test]
async fn a_full_tenant_evicts_its_oldest_rows_and_keeps_the_newest() -> TestResult {
    std::sync::LazyLock::force(&ANCHOR);
    let store = Store::default();
    let exec: Executor = &executor(&store);
    let scope = tenant_scope("acme")?;
    store_history(
        exec,
        &scope,
        LOCAL_SOURCE,
        &settings(SMALL_CAP),
        NOW,
        &distinct(usize::try_from(SMALL_CAP - 1)?, NOW)?,
    )
    .await?;
    let (capture, dispatch) = capture_dispatch()?;
    let guard = tracing::dispatcher::set_default(&dispatch);
    let counts = store_history(
        exec,
        &scope,
        LOCAL_SOURCE,
        &settings(SMALL_CAP),
        NOW,
        &distinct(OVER_CAP_BATCH, NOW + DAY)?,
    )
    .await?;
    let quiet = store_history(exec, &scope, LOCAL_SOURCE, &settings(SMALL_CAP), NOW, &[]).await?;
    drop(guard);
    let logged = captured_text(&capture)?;
    let newest = leases_of_mac(exec, &scope, MAC_A, NOW, NOW + DAY * PAIR_DAYS).await?;
    let newest_start = newest.intervals.first().map(|interval| interval.starts);
    assert_eq!(
        (counts.inserted, counts.refused_full, counts.evicted),
        (REFUSED_OF_BATCH + 1, 0, REFUSED_OF_BATCH)
    );
    assert_eq!(counts.pressure, REFUSED_OF_BATCH);
    assert_eq!(quiet, HistoryCounts::default());
    assert_eq!(logged.matches("oldest rows evicted").count(), 1, "{logged}");
    let evicted_line = logged.lines().find(|line| line.contains("oldest rows evicted")).ok_or("evicted line")?;
    assert!(evicted_line.contains("source=\".local\""), "{evicted_line}");
    assert_eq!(newest_start, Some(NOW + DAY + i64::try_from(OVER_CAP_BATCH)? - 1));
    assert_eq!(row_count(&store)?, usize::try_from(SMALL_CAP)?);
    Ok(())
}


#[tokio::test]
async fn an_old_batch_in_a_full_tenant_is_refused_and_evicts_nothing() -> TestResult {
    std::sync::LazyLock::force(&ANCHOR);
    let store = Store::default();
    let exec: Executor = &executor(&store);
    let scope = tenant_scope("acme")?;
    let recent = i64::try_from(SMALL_CAP)?;
    store_history(
        exec,
        &scope,
        LOCAL_SOURCE,
        &settings(SMALL_CAP),
        NOW,
        &distinct(usize::try_from(SMALL_CAP)?, NOW + DAY)?,
    )
    .await?;
    let old = store_history(exec, &scope, LOCAL_SOURCE, &settings(SMALL_CAP), NOW, &distinct(OVER_CAP_BATCH, NOW)?).await?;
    let replay = store_history(exec, &scope, LOCAL_SOURCE, &settings(SMALL_CAP), NOW, &distinct(OVER_CAP_BATCH, NOW)?).await?;
    let mixed = store_history(
        exec,
        &scope,
        LOCAL_SOURCE,
        &settings(SMALL_CAP),
        NOW,
        &[distinct(OVER_CAP_BATCH, NOW)?, distinct(MIXED_NEW, NOW + DAY + recent)?].concat(),
    )
    .await?;
    let oldest = leases_of_mac(exec, &scope, MAC_A, NOW, NOW + DAY * PAIR_DAYS).await?;
    let oldest_start = oldest.intervals.last().map(|interval| interval.starts);
    assert_eq!(
        (old.inserted, old.refused_full, old.evicted, old.pressure),
        (0, u64::try_from(OVER_CAP_BATCH)?, 0, 0)
    );
    assert_eq!(
        (replay.inserted, replay.refused_full, replay.evicted),
        (0, u64::try_from(OVER_CAP_BATCH)?, 0)
    );
    assert_eq!(
        (mixed.inserted, mixed.refused_full, mixed.evicted),
        (MIXED_NEW_COUNT, u64::try_from(OVER_CAP_BATCH)?, MIXED_NEW_COUNT)
    );
    assert_eq!(oldest_start, Some(NOW + DAY + MIXED_NEW_OFFSET));
    assert_eq!(row_count(&store)?, usize::try_from(SMALL_CAP)?);
    Ok(())
}


#[tokio::test]
async fn a_batch_over_the_whole_cap_keeps_its_newest_rows_and_says_so() -> TestResult {
    std::sync::LazyLock::force(&ANCHOR);
    let store = Store::default();
    let exec: Executor = &executor(&store);
    let scope = tenant_scope("acme")?;
    let (capture, dispatch) = capture_dispatch()?;
    let guard = tracing::dispatcher::set_default(&dispatch);
    let counts = store_history(exec, &scope, LOCAL_SOURCE, &settings(TINY_CAP), NOW, &distinct(OVER_CAP_BATCH, NOW)?).await?;
    drop(guard);
    let logged = captured_text(&capture)?;
    assert_eq!((counts.inserted, counts.refused_full, counts.evicted), (TINY_CAP, TINY_CAP, 0));
    assert_eq!(logged.matches("cap reached").count(), 1, "{logged}");
    assert_eq!(row_count(&store)?, usize::try_from(TINY_CAP)?);
    Ok(())
}


#[tokio::test]
async fn old_evictions_raise_no_alert_and_recent_ones_raise_one_per_day() -> TestResult {
    let store = Store::default();
    let exec: Executor = &executor(&store);
    let scope = tenant_scope("acme")?;
    let cap_rows = usize::try_from(SMALL_CAP)?;
    let fill = |base: i64| distinct(cap_rows, base);
    let short = HistorySettings {
        retention_days: SHORT_RETENTION,
        max_rows: SMALL_CAP,
        ..HistorySettings::default()
    };
    store_history(exec, &scope, LOCAL_SOURCE, &short, NOW, &fill(NOW - DAY * OLD_PRESSURE_DAYS)?).await?;
    let quiet = store_history(exec, &scope, LOCAL_SOURCE, &short, NOW, &fill(NOW)?).await?;
    let loud = store_history(exec, &scope, LOCAL_SOURCE, &short, NOW, &fill(NOW + DAY)?).await?;
    let same_day = store_history(exec, &scope, LOCAL_SOURCE, &short, NOW, &fill(NOW + DAY * PAIR_DAYS)?).await?;
    let alerts = store.alerts.lock().map_err(|_poisoned| "poisoned")?.clone();
    assert_eq!((quiet.evicted, quiet.pressure), (SMALL_CAP, 0));
    assert_eq!((loud.evicted, loud.pressure), (SMALL_CAP, SMALL_CAP));
    assert_eq!(same_day.pressure, SMALL_CAP);
    assert_eq!(alerts.len(), 1);
    let rule = alerts.first().and_then(|alert| alert.get("rule_id")).and_then(Value::as_str);
    assert_eq!(rule, Some(PRESSURE_RULE_ID));
    Ok(())
}


#[tokio::test]
async fn a_failed_pressure_alert_is_logged_and_the_counts_still_return() -> TestResult {
    std::sync::LazyLock::force(&ANCHOR);
    let store = Store {
        alert_fail: true,
        ..Store::default()
    };
    let exec: Executor = &executor(&store);
    let scope = tenant_scope("acme")?;
    store_history(
        exec,
        &scope,
        LOCAL_SOURCE,
        &settings(SMALL_CAP),
        NOW,
        &distinct(usize::try_from(SMALL_CAP)?, NOW)?,
    )
    .await?;
    let (capture, dispatch) = capture_dispatch()?;
    let guard = tracing::dispatcher::set_default(&dispatch);
    let counts = store_history(exec, &scope, LOCAL_SOURCE, &settings(SMALL_CAP), NOW, &distinct(1, NOW + DAY)?).await?;
    drop(guard);
    let logged = captured_text(&capture)?;
    assert_eq!((counts.inserted, counts.pressure), (1, 1));
    assert_eq!(logged.matches("pressure alert not stored").count(), 1, "{logged}");
    Ok(())
}


#[test]
fn concurrent_batches_never_exceed_the_cap() -> TestResult {
    let store = Store::default();
    let barrier = Barrier::new(PAIR);
    let scope = tenant_scope("acme")?;
    let first = distinct(CONCURRENT_BATCH, NOW)?;
    let second = distinct(CONCURRENT_BATCH, NOW + DAY)?;
    let totals: Vec<HistoryCounts> = std::thread::scope(|threads| {
        let handles: Vec<_> = [&first, &second]
            .into_iter()
            .map(|batch| {
                threads.spawn(|| -> Result<HistoryCounts, String> {
                    let runtime = tokio::runtime::Builder::new_current_thread().build().map_err(|error| error.to_string())?;
                    let exec: Executor = &executor(&store);
                    barrier.wait();
                    runtime
                        .block_on(store_history(exec, &scope, LOCAL_SOURCE, &settings(SMALL_CAP), NOW, batch))
                        .map_err(|error| error.to_string())
                })
            })
            .collect();
        handles.into_iter().filter_map(|handle| handle.join().ok().and_then(Result::ok)).collect()
    });
    assert_eq!(totals.len(), PAIR);
    let inserted = totals.iter().map(|counts| counts.inserted).sum::<u64>();
    let refused_full = totals.iter().map(|counts| counts.refused_full).sum::<u64>();
    let evicted = totals.iter().map(|counts| counts.evicted).sum::<u64>();
    assert_eq!(inserted + refused_full, CONCURRENT_TOTAL);
    assert_eq!(inserted - evicted, SMALL_CAP);
    assert_eq!(row_count(&store)?, usize::try_from(SMALL_CAP)?);
    Ok(())
}


#[tokio::test]
async fn retention_deletes_old_rows_and_refuses_stale_ones() -> TestResult {
    let store = Store::default();
    let exec: Executor = &executor(&store);
    let scope = tenant_scope("acme")?;
    let kept = HistorySettings {
        retention_days: SHORT_RETENTION,
        ..HistorySettings::default()
    };
    let old = lease(
        "10.0.0.5",
        "aa:bb:cc:dd:ee:01",
        NOW - OLD_START_DAYS * DAY,
        NOW - OLD_END_DAYS * DAY,
        "pc",
    )?;
    store_history(exec, &scope, LOCAL_SOURCE, &settings(SMALL_CAP), NOW, std::slice::from_ref(&old)).await?;
    let counts = store_history(
        exec,
        &scope,
        LOCAL_SOURCE,
        &kept,
        NOW,
        &[old, lease("10.0.0.6", "aa:bb:cc:dd:ee:02", NOW, NOW + DAY, "pc")?],
    )
    .await?;
    assert_eq!((counts.expired, counts.stale, counts.inserted), (1, 1, 1));
    assert_eq!(row_count(&store)?, 1);
    Ok(())
}


#[tokio::test]
async fn a_lookup_returns_at_most_the_bound_and_says_it_truncated() -> TestResult {
    let store = Store::default();
    let exec: Executor = &executor(&store);
    let scope = tenant_scope("acme")?;
    store_history(exec, &scope, LOCAL_SOURCE, &HistorySettings::default(), NOW, &distinct(MANY, NOW - DAY)?).await?;
    let found = lease_at(exec, &scope, "10.0.0.5", NOW).await?;
    let by_mac = leases_of_mac(exec, &scope, MAC_A, NOW - DAY, NOW + DAY).await?;
    let newest = found.intervals.first().map(|interval| interval.starts);
    assert_eq!((found.intervals.len(), found.truncated), (MAX_LOOKUP_ROWS, true));
    assert_eq!((by_mac.intervals.len(), by_mac.truncated), (MAX_LOOKUP_ROWS, true));
    assert_eq!(newest, Some(NOW - DAY + i64::try_from(MANY)? - 1));
    Ok(())
}


#[test]
fn a_bad_hostname_is_stored_as_null_and_unstorable_leases_are_refused() -> TestResult {
    let mut hostile = lease("10.0.0.5", "aa:bb:cc:dd:ee:01", NOW, NOW + DAY, "pc")?;
    hostile.event.host = Some(core_export::ecs::HostFields {
        hostname: Some("x'); DROP TABLE a;--\n".to_string()),
        ..core_export::ecs::HostFields::default()
    });
    let doc = lease_doc(&hostile).ok_or("doc")?;
    let mut late = lease("10.0.0.5", "aa:bb:cc:dd:ee:01", NOW, NOW + DAY, "pc")?;
    late.key.1 = YEAR_10000;
    let mut backwards = lease("10.0.0.5", "aa:bb:cc:dd:ee:01", NOW, NOW + DAY, "pc")?;
    backwards.key.0 = NOW + TWO_DAYS;
    let mut negative = lease("10.0.0.5", "aa:bb:cc:dd:ee:01", NOW, NOW + DAY, "pc")?;
    negative.key.0 = -1;
    let mut no_address = lease("10.0.0.5", "aa:bb:cc:dd:ee:01", NOW, NOW + DAY, "pc")?;
    no_address.event.source = None;
    let mut bad_address = lease("10.0.0.5", "aa:bb:cc:dd:ee:01", NOW, NOW + DAY, "pc")?;
    bad_address.event.source = bad_address.event.source.map(|source| core_export::ecs::EndpointFields {
        ip: Some("not an ip".to_string()),
        ..source
    });
    let mut bad_action = lease("10.0.0.5", "aa:bb:cc:dd:ee:01", NOW, NOW + DAY, "pc")?;
    bad_action.event.event.action = Some("lease'; --".to_string());
    let mut long_action = lease("10.0.0.5", "aa:bb:cc:dd:ee:01", NOW, NOW + DAY, "pc")?;
    long_action.event.event.action = Some("a".repeat(MAX_ACTION_CHARS + 1));
    let mut no_action = lease("10.0.0.5", "aa:bb:cc:dd:ee:01", NOW, NOW + DAY, "pc")?;
    no_action.event.event.action = None;
    let mut no_subnet = lease("10.0.0.5", "aa:bb:cc:dd:ee:01", NOW, NOW + DAY, "pc")?;
    no_subnet.event.labels.clear();
    assert_eq!(doc.get("hostname"), Some(&Value::Null));
    assert_eq!(doc.get("mac").and_then(Value::as_str), Some(MAC_A));
    let refused = [
        late,
        backwards,
        negative,
        no_address,
        bad_address,
        bad_action,
        long_action,
        no_action,
        no_subnet,
    ];
    assert!(refused.iter().all(|found| lease_doc(found).is_none()));
    let store = Store::default();
    let exec: Executor = &executor(&store);
    let runtime = tokio::runtime::Builder::new_current_thread().build()?;
    let counts = runtime.block_on(store_history(
        exec,
        &tenant_scope("acme")?,
        LOCAL_SOURCE,
        &HistorySettings::default(),
        NOW,
        &refused,
    ))?;
    assert_eq!((counts.refused, counts.inserted), (REFUSED_LEASES, 0));
    Ok(())
}


#[tokio::test]
async fn bad_inputs_and_bad_answers_are_typed_errors() -> TestResult {
    let scope = tenant_scope("acme")?;
    let store = Store::default();
    let exec: Executor = &executor(&store);
    let batch = distinct(1, NOW)?;
    let failing = Store {
        fail: true,
        ..Store::default()
    };
    let failing_exec: Executor = &executor(&failing);
    let empty = Store {
        shape: Some(Vec::new()),
        ..Store::default()
    };
    let empty_exec: Executor = &executor(&empty);
    let short = Store {
        shape: Some(vec![vec!["1".to_string()]]),
        ..Store::default()
    };
    let short_exec: Executor = &executor(&short);
    let garbled = Store {
        shape: Some(vec![vec!["x".to_string(); LOOKUP_WIDTH]]),
        ..Store::default()
    };
    let garbled_exec: Executor = &executor(&garbled);
    let wide = Store {
        shape: Some(vec![vec!["1".to_string(); PAIR]]),
        ..Store::default()
    };
    let wide_exec: Executor = &executor(&wide);
    let zero_days = HistorySettings {
        retention_days: 0,
        ..HistorySettings::default()
    };
    let long_days = HistorySettings {
        retention_days: MAX_RETENTION_DAYS + 1,
        ..HistorySettings::default()
    };
    let zero_rows = settings(0);
    assert!(matches!(
        store_history(exec, &scope, LOCAL_SOURCE, &zero_days, NOW, &batch).await,
        Err(HistoryError::Settings)
    ));
    assert!(matches!(
        store_history(exec, &scope, LOCAL_SOURCE, &long_days, NOW, &batch).await,
        Err(HistoryError::Settings)
    ));
    assert!(matches!(check_settings(&zero_rows), Err(HistoryError::Settings)));
    assert!(matches!(
        store_history(failing_exec, &scope, LOCAL_SOURCE, &HistorySettings::default(), NOW, &batch).await,
        Err(HistoryError::Pg(_))
    ));
    assert!(matches!(
        store_history(empty_exec, &scope, LOCAL_SOURCE, &HistorySettings::default(), NOW, &batch).await,
        Err(HistoryError::Answer)
    ));
    assert!(matches!(
        store_history(short_exec, &scope, LOCAL_SOURCE, &HistorySettings::default(), NOW, &batch).await,
        Err(HistoryError::Answer)
    ));
    let garbled_found = lease_at(garbled_exec, &scope, "10.0.0.5", NOW).await?;
    let wide_found = lease_at(wide_exec, &scope, "10.0.0.5", NOW).await?;
    assert_eq!((garbled_found.intervals.len(), garbled_found.skipped), (0, 1));
    assert_eq!((wide_found.intervals.len(), wide_found.skipped), (0, 1));
    assert!(matches!(lease_at(exec, &scope, "10.0.0.5 or 1=1", NOW).await, Err(HistoryError::Address)));
    assert!(matches!(
        lease_at(exec, &scope, "10.0.0.5", YEAR_10000).await,
        Err(HistoryError::TimeRange)
    ));
    assert!(matches!(lease_at(exec, &scope, "10.0.0.5", -1).await, Err(HistoryError::TimeRange)));
    assert!(matches!(leases_of_mac(exec, &scope, "zz", NOW, NOW).await, Err(HistoryError::Mac)));
    assert!(matches!(
        leases_of_mac(exec, &scope, MAC_B, NOW, YEAR_10000).await,
        Err(HistoryError::TimeRange)
    ));
    assert!(matches!(
        leases_of_mac(exec, &scope, MAC_B, YEAR_10000, NOW).await,
        Err(HistoryError::TimeRange)
    ));
    assert!(tenant_scope("-x").is_err());
    Ok(())
}


#[test]
fn the_statements_bind_the_tenant_and_the_migrations_are_valid() -> TestResult {
    let migration = MIGRATIONS.get(1).ok_or("second migration")?.sql;
    let eviction = MIGRATIONS.get(PAIR).ok_or("third migration")?.sql;
    let lock_64 = MIGRATIONS.get(PAIR + 1).ok_or("fourth migration")?;
    assert_eq!(MIGRATIONS.len(), PAIR * PAIR * PAIR + 1);
    assert_eq!(lock_64.version, "004_dhcp_history_lock_64");
    assert!(lock_64
        .sql
        .contains("pg_advisory_xact_lock(hashtextextended('dhcp_history_store/' || tenant_name, 0))"));
    assert!(!lock_64.sql.contains("hashtext(") && lock_64.sql.contains("SET search_path = pg_catalog, public"));
    assert!(eviction.contains("pg_advisory_xact_lock(1145586512, hashtext(tenant_name))") && eviction.contains("UNION ALL"));
    assert!(eviction.contains("ORDER BY ends, starts, lease_key LIMIT (SELECT n_drop FROM need)") && eviction.contains("dhcp_history_rows"));
    assert!(AT_SQL.contains("tenant = $1") && MAC_SQL.contains("tenant = $1") && STORE_SQL.contains("dhcp_history_store($1,"));
    assert!(migration.contains("pg_advisory_xact_lock(1145586512, hashtext(tenant_name))"));
    assert!(migration.contains("ON CONFLICT (tenant, lease_key) DO NOTHING") && migration.contains("h.tenant = tenant_name"));
    assert!(migration.contains("DELETE FROM dhcp_lease_history WHERE tenant = tenant_name"));
    assert!(migration.contains("PRIMARY KEY (tenant, lease_key)") && migration.contains("(tenant, address, starts DESC)"));
    check_namespace(MIGRATION_NAMESPACE)?;
    check_embedded(&MIGRATIONS)?;
    Ok(())
}


fn answer_row(starts: &str, ends: &str, subnet: &str) -> Vec<String> {
    ["a", "", "", "false", starts, ends, "act", subnet, ".local"]
        .iter()
        .map(ToString::to_string)
        .collect()
}


#[tokio::test]
async fn each_numeric_column_of_a_lookup_row_is_checked_and_empty_columns_are_none() -> TestResult {
    let scope = tenant_scope("acme")?;
    let bad_ends = Store {
        shape: Some(vec![answer_row("1", "x", "1")]),
        ..Store::default()
    };
    let bad_subnet = Store {
        shape: Some(vec![answer_row("1", "2", "x")]),
        ..Store::default()
    };
    let good = Store {
        shape: Some(vec![answer_row("1", &(NOW + DAY).to_string(), "3")]),
        ..Store::default()
    };
    let ends_exec: Executor = &executor(&bad_ends);
    let subnet_exec: Executor = &executor(&bad_subnet);
    let good_exec: Executor = &executor(&good);
    let found = lease_at(good_exec, &scope, "10.0.0.5", NOW).await?;
    let ends_found = lease_at(ends_exec, &scope, "10.0.0.5", NOW).await?;
    let subnet_found = lease_at(subnet_exec, &scope, "10.0.0.5", NOW).await?;
    assert_eq!((ends_found.intervals.len(), ends_found.skipped), (0, 1));
    assert_eq!((subnet_found.intervals.len(), subnet_found.skipped), (0, 1));
    assert_eq!(found.skipped, 0);
    assert_eq!(
        found.intervals.first().map(|interval| (interval.mac.clone(), interval.hostname.clone())),
        Some((None, None))
    );
    Ok(())
}


#[tokio::test]
async fn nullable_columns_are_read_and_leases_without_mac_or_hostname_stay_visible() -> TestResult {
    let store = Store::default();
    let exec: Executor = &executor(&store);
    let scope = tenant_scope("acme")?;
    let bare = [
        lease("10.0.0.7", MAC_A, NOW, NOW + DAY, "")?,
        lease("10.0.0.7", MAC_B, NOW - DAY, NOW + DAY, "evil host")?,
    ];
    store_history(exec, &scope, LOCAL_SOURCE, &HistorySettings::default(), NOW, &bare).await?;
    let found = lease_at(exec, &scope, "10.0.0.7", NOW + 1).await?;
    assert!(AT_SQL.contains("coalesce(mac, '')") && AT_SQL.contains("coalesce(hostname, '')"));
    assert!(MAC_SQL.contains("coalesce(mac, '')") && MAC_SQL.contains("coalesce(hostname, '')"));
    assert_eq!((found.intervals.len(), found.skipped), (PAIR, 0));
    assert!(found.intervals.iter().all(|interval| interval.hostname.is_none()));
    Ok(())
}


fn counting<'a, 'b>(
    inner: &'b (dyn Fn(TenantScope, &'static str, Vec<String>) -> RowFuture<'a> + Sync),
    served: &'b Arc<Mutex<Vec<usize>>>,
) -> impl Fn(TenantScope, &'static str, Vec<String>) -> RowFuture<'a> + Sync + 'b {
    move |scope, sql, params| -> RowFuture<'a> {
        let pending = inner(scope, sql, params);
        let tally = Arc::clone(served);
        Box::pin(async move {
            let rows = pending.await?;
            tally.lock().map_err(|_poisoned| PgError::InvalidTenant)?.push(rows.len());
            Ok(rows)
        })
    }
}


fn short_leases(count: usize, base: i64) -> Result<Vec<Converted>, Box<dyn std::error::Error>> {
    (0..count)
        .map(|index| {
            let starts = base + i64::try_from(index)?;
            lease("10.0.0.5", "aa:bb:cc:dd:ee:01", starts, starts + 1, &own_name(starts))
        })
        .collect()
}


fn open_leases(count: usize, base: i64) -> Result<Vec<Converted>, Box<dyn std::error::Error>> {
    (0..count)
        .map(|index| {
            let starts = base + i64::try_from(index)?;
            lease("10.0.0.5", "aa:bb:cc:dd:ee:01", starts, NOW + DAY + DAY, &own_name(starts))
        })
        .collect()
}


#[tokio::test]
async fn a_full_candidate_list_that_all_ended_before_the_time_is_truncated() -> TestResult {
    let store = Store::default();
    let exec: Executor = &executor(&store);
    let scope = tenant_scope("acme")?;
    store_history(exec, &scope, LOCAL_SOURCE, &HistorySettings::default(), NOW, &short_leases(MANY, NOW)?).await?;
    let found = lease_at(exec, &scope, "10.0.0.5", NOW + MANY_SECONDS).await?;
    let by_mac = leases_of_mac(exec, &scope, MAC_A, NOW + MANY_SECONDS, NOW + DAY).await?;
    assert_eq!((found.intervals.len(), found.truncated), (0, true));
    assert_eq!((by_mac.intervals.len(), by_mac.truncated), (0, true));
    Ok(())
}


#[tokio::test]
async fn a_full_candidate_list_whose_oldest_still_covers_the_time_is_truncated() -> TestResult {
    let store = Store::default();
    let exec: Executor = &executor(&store);
    let scope = tenant_scope("acme")?;
    store_history(exec, &scope, LOCAL_SOURCE, &HistorySettings::default(), NOW, &open_leases(MANY, NOW)?).await?;
    let found = lease_at(exec, &scope, "10.0.0.5", NOW + MANY_SECONDS).await?;
    let by_mac = leases_of_mac(exec, &scope, MAC_A, NOW - 1, NOW + DAY).await?;
    assert_eq!((found.intervals.len(), found.truncated), (MAX_LOOKUP_ROWS, true));
    assert_eq!((by_mac.intervals.len(), by_mac.truncated), (MAX_LOOKUP_ROWS, true));
    Ok(())
}


#[tokio::test]
async fn a_lookup_in_a_gap_reads_at_most_one_more_candidate_than_the_bound_and_is_truncated() -> TestResult {
    let store = Store::default();
    let served = Arc::new(Mutex::new(Vec::new()));
    let plain = executor(&store);
    let inner: Executor = &plain;
    let counted = counting(inner, &served);
    let exec: Executor = &counted;
    let scope = tenant_scope("acme")?;
    store_history(inner, &scope, LOCAL_SOURCE, &HistorySettings::default(), NOW, &short_leases(MANY, NOW)?).await?;
    let gap_at = lease_at(exec, &scope, "10.0.0.5", NOW + DAY).await?;
    let gap_mac = leases_of_mac(exec, &scope, MAC_A, NOW + DAY, NOW + DAY * PAIR_DAYS).await?;
    let rows_read = served.lock().map_err(|_poisoned| "poisoned")?.clone();
    assert_eq!(rows_read, vec![MAX_LOOKUP_ROWS + 1, MAX_LOOKUP_ROWS + 1]);
    assert_eq!((gap_at.intervals.len(), gap_at.truncated), (0, true));
    assert_eq!((gap_mac.intervals.len(), gap_mac.truncated), (0, true));
    assert!(!AT_SQL.contains("ends >") && !MAC_SQL.contains("ends >"));
    Ok(())
}


fn flood_in_subnet(count: usize, base: i64, subnet: i64, address: &str) -> Result<Vec<Converted>, Box<dyn std::error::Error>> {
    (0..count)
        .map(|index| {
            let starts = base + i64::try_from(index)?;
            lease_in_subnet(address, "aa:bb:cc:dd:ee:01", starts, starts + 1, &own_name(starts), subnet)
        })
        .collect()
}


#[tokio::test]
async fn one_subnet_with_many_renewals_is_truncated_with_the_covering_one_listed() -> TestResult {
    let store = Store::default();
    let exec: Executor = &executor(&store);
    let scope = tenant_scope("acme")?;
    store_history(exec, &scope, LOCAL_SOURCE, &HistorySettings::default(), NOW, &short_leases(MANY, NOW)?).await?;
    let newest = NOW + MANY_SECONDS - 1;
    let found = lease_at(exec, &scope, "10.0.0.5", newest).await?;
    let by_mac = leases_of_mac(exec, &scope, MAC_A, newest, NOW + DAY).await?;
    assert_eq!((found.intervals.len(), found.truncated), (1, true));
    assert_eq!((by_mac.intervals.len(), by_mac.truncated), (1, true));
    Ok(())
}


#[tokio::test]
async fn another_subnets_flood_at_the_address_cannot_hide_a_lease_silently() -> TestResult {
    let store = Store::default();
    let exec: Executor = &executor(&store);
    let scope = tenant_scope("acme")?;
    let victim = lease_in_subnet("10.0.0.5", "aa:bb:cc:dd:ee:01", NOW - DAY, NOW + DAY, "victim", 1)?;
    let flood = flood_in_subnet(MAX_LOOKUP_ROWS + PAIR * PAIR, NOW - MANY_SECONDS, GUEST_SUBNET, "10.0.0.5")?;
    store_history(
        exec,
        &scope,
        LOCAL_SOURCE,
        &HistorySettings::default(),
        NOW,
        &[vec![victim], flood].concat(),
    )
    .await?;
    let found = lease_at(exec, &scope, "10.0.0.5", NOW).await?;
    assert_eq!((found.intervals.len(), found.truncated), (0, true));
    Ok(())
}


#[tokio::test]
async fn a_spoofed_mac_flood_on_another_subnet_cannot_hide_the_real_lease_silently() -> TestResult {
    let store = Store::default();
    let exec: Executor = &executor(&store);
    let scope = tenant_scope("acme")?;
    let victim = lease_in_subnet("10.0.0.5", "aa:bb:cc:dd:ee:01", NOW - DAY, NOW + DAY, "victim", 1)?;
    let flood = flood_in_subnet(MAX_LOOKUP_ROWS + PAIR * PAIR, NOW - MANY_SECONDS, GUEST_SUBNET, "10.0.1.9")?;
    store_history(
        exec,
        &scope,
        LOCAL_SOURCE,
        &HistorySettings::default(),
        NOW,
        &[vec![victim], flood].concat(),
    )
    .await?;
    let found = leases_of_mac(exec, &scope, MAC_A, NOW - 1, NOW + DAY).await?;
    assert_eq!((found.intervals.len(), found.truncated), (0, true));
    Ok(())
}


#[tokio::test]
async fn a_match_with_other_subnet_candidates_behind_it_is_truncated() -> TestResult {
    let store = Store::default();
    let exec: Executor = &executor(&store);
    let scope = tenant_scope("acme")?;
    let covering = lease_in_subnet("10.0.0.5", "aa:bb:cc:dd:ee:01", NOW - 1, NOW + DAY, "covering", 1)?;
    let flood = flood_in_subnet(MAX_LOOKUP_ROWS + PAIR * PAIR, NOW - MANY_SECONDS, GUEST_SUBNET, "10.0.0.5")?;
    store_history(
        exec,
        &scope,
        LOCAL_SOURCE,
        &HistorySettings::default(),
        NOW,
        &[vec![covering], flood].concat(),
    )
    .await?;
    let found = lease_at(exec, &scope, "10.0.0.5", NOW).await?;
    assert_eq!((found.intervals.len(), found.truncated), (1, true));
    Ok(())
}


#[tokio::test]
async fn short_leases_of_the_same_subnet_with_another_client_id_or_server_never_make_a_complete_answer() -> TestResult {
    let scope = tenant_scope("acme")?;
    let covering = answer_row("1", &(NOW + DAY).to_string(), "1");
    let ended = answer_row("1", "5", "1");
    let rows = [vec![covering], vec![ended; MAX_LOOKUP_ROWS]].concat();
    let store = Store {
        shape: Some(rows),
        ..Store::default()
    };
    let found = lease_at(&executor(&store), &scope, "10.0.0.5", NOW).await?;
    let by_mac = leases_of_mac(&executor(&store), &scope, MAC_A, NOW, NOW + DAY).await?;
    assert_eq!((found.intervals.len(), found.truncated), (1, true));
    assert_eq!((by_mac.intervals.len(), by_mac.truncated), (1, true));
    Ok(())
}


#[tokio::test]
async fn an_answer_within_the_candidate_cap_is_complete() -> TestResult {
    let scope = tenant_scope("acme")?;
    let store = Store {
        shape: Some(vec![answer_row("1", &(NOW + DAY).to_string(), "1"); MAX_LOOKUP_ROWS]),
        ..Store::default()
    };
    let found = lease_at(&executor(&store), &scope, "10.0.0.5", NOW).await?;
    assert_eq!((found.intervals.len(), found.truncated), (MAX_LOOKUP_ROWS, false));
    Ok(())
}


#[tokio::test]
async fn an_old_long_lease_behind_many_newer_open_candidates_is_reported_truncated_never_complete() -> TestResult {
    let store = Store::default();
    let exec: Executor = &executor(&store);
    let scope = tenant_scope("acme")?;
    let long = lease("10.0.0.5", "aa:bb:cc:dd:ee:01", NOW - DAY, NOW + DAY, "victim")?;
    let batch = [vec![long], open_leases(MAX_LOOKUP_ROWS + 1, NOW)?].concat();
    store_history(exec, &scope, LOCAL_SOURCE, &HistorySettings::default(), NOW, &batch).await?;
    let found = lease_at(exec, &scope, "10.0.0.5", NOW + DAY - 1).await?;
    let by_mac = leases_of_mac(exec, &scope, MAC_A, NOW - 1, NOW + DAY).await?;
    assert!(found.truncated && by_mac.truncated);
    assert!(found.intervals.iter().all(|interval| interval.action != "victim"));
    Ok(())
}


#[tokio::test]
async fn a_time_the_range_cannot_hold_skips_the_row() -> TestResult {
    let scope = tenant_scope("acme")?;
    let sentinel = Store {
        shape: Some(vec![
            answer_row("", "2", "3"),
            answer_row("1", "", "3"),
            answer_row("1", "253402300801", "3"),
            answer_row("-1", "2", "3"),
        ]),
        ..Store::default()
    };
    let exec: Executor = &executor(&sentinel);
    let found = lease_at(exec, &scope, "10.0.0.5", NOW).await?;
    assert_eq!((found.intervals.len(), found.skipped), (0, SENTINEL_ROWS));
    Ok(())
}


const SENTINEL_ROWS: usize = 4;


const LONG_HOSTNAME: usize = 300;


const BATCH_SIZE: u64 = 5;


const REFUSED_COUNT: u64 = 3;


#[tokio::test]
async fn a_refused_hostname_is_marked_counted_and_never_stored_as_text() -> TestResult {
    let store = Store::default();
    let exec: Executor = &executor(&store);
    let scope = tenant_scope("acme")?;
    let batch = [
        lease("10.0.0.1", MAC_A, NOW, NOW + DAY, "Johns iPhone")?,
        lease("10.0.0.2", MAC_A, NOW, NOW + DAY, "bad\u{1b}[31mname")?,
        lease("10.0.0.3", MAC_A, NOW, NOW + DAY, &"a".repeat(LONG_HOSTNAME))?,
        lease("10.0.0.4", MAC_A, NOW, NOW + DAY, "pc1.example")?,
        lease("10.0.0.5", MAC_A, NOW, NOW + DAY, "")?,
    ];
    let flags: Vec<Option<bool>> = batch
        .iter()
        .map(|found| lease_doc(found).and_then(|doc| doc.get("hostname_refused").and_then(Value::as_bool)))
        .collect();
    assert_eq!(flags, vec![Some(true), Some(true), Some(true), Some(false), Some(false)]);
    let counts = store_history(exec, &scope, LOCAL_SOURCE, &HistorySettings::default(), NOW, &batch).await?;
    assert_eq!((counts.inserted, counts.hostname_refused), (BATCH_SIZE, REFUSED_COUNT));
    let refused = lease_at(exec, &scope, "10.0.0.1", NOW + 1).await?;
    let valid = lease_at(exec, &scope, "10.0.0.4", NOW + 1).await?;
    let none = lease_at(exec, &scope, "10.0.0.5", NOW + 1).await?;
    let view = |found: &dhcp_kea::history::LookupResult| {
        found
            .intervals
            .first()
            .map(|interval| (interval.hostname.clone(), interval.hostname_refused))
    };
    assert_eq!(view(&refused), Some((None, true)));
    assert_eq!(view(&valid), Some((Some("pc1.example".to_string()), false)));
    assert_eq!(view(&none), Some((None, false)));
    let stored = store.rows.lock().map_err(|_poisoned| "poisoned")?;
    assert!(stored.iter().all(|(_tenant, doc)| !doc.to_string().contains("iPhone")));
    Ok(())
}


const DEADLINE_SECONDS: u64 = 5;


const COMMITTED_ROWS: usize = MAX_HISTORY_BATCH;


const FAILED_ROWS: usize = MAX_HISTORY_BATCH;


const UNSENT_ROWS: usize = 3;


fn client_deadline() -> PgError {
    PgError::ClientDeadline { seconds: DEADLINE_SECONDS }
}


fn statement_timeout() -> PgError {
    PgError::StatementTimeout { seconds: DEADLINE_SECONDS }
}


#[tokio::test]
async fn a_pressure_alert_the_client_gave_up_on_is_worded_may_be_stored() -> TestResult {
    std::sync::LazyLock::force(&ANCHOR);
    let store = Store {
        alert_fail: true,
        alert_error: Some(client_deadline),
        ..Store::default()
    };
    let exec: Executor = &executor(&store);
    let scope = tenant_scope("acme")?;
    store_history(
        exec,
        &scope,
        LOCAL_SOURCE,
        &settings(SMALL_CAP),
        NOW,
        &distinct(usize::try_from(SMALL_CAP)?, NOW)?,
    )
    .await?;
    let (capture, dispatch) = capture_dispatch()?;
    let guard = tracing::dispatcher::set_default(&dispatch);
    store_history(exec, &scope, LOCAL_SOURCE, &settings(SMALL_CAP), NOW, &distinct(1, NOW + DAY)?).await?;
    drop(guard);
    let logged = captured_text(&capture)?;
    assert_eq!(logged.matches("pressure alert may be stored").count(), 1, "{logged}");
    assert!(!logged.contains("pressure alert not stored"), "{logged}");
    Ok(())
}


async fn partial_run(failure: fn() -> PgError) -> Result<(String, Result<HistoryCounts, HistoryError>), Box<dyn std::error::Error>> {
    std::sync::LazyLock::force(&ANCHOR);
    let calls = AtomicUsize::new(0);
    let exec = |_scope: TenantScope, _sql: &'static str, _params: Vec<String>| -> RowFuture<'_> {
        let answer = if calls.fetch_add(1, Ordering::SeqCst) == 0 {
            Ok(vec![["0", "997", "0", "0", "0", "0", "0", "0", "0", "0", "0", "3"]
                .iter()
                .map(|cell| (*cell).to_owned())
                .collect()])
        } else {
            Err(failure())
        };
        Box::pin(ready(answer))
    };
    let scope = tenant_scope("acme")?;
    let batch = distinct(COMMITTED_ROWS + FAILED_ROWS + UNSENT_ROWS, NOW)?;
    let (capture, dispatch) = capture_dispatch()?;
    let guard = tracing::dispatcher::set_default(&dispatch);
    let outcome = store_history(&exec, &scope, LOCAL_SOURCE, &settings(SMALL_CAP), NOW, &batch).await;
    drop(guard);
    Ok((captured_text(&capture)?, outcome))
}


#[tokio::test]
async fn a_failed_group_after_a_committed_one_logs_the_committed_counts_and_the_unknown_rest() -> TestResult {
    let (logged, outcome) = partial_run(statement_timeout).await?;
    assert!(outcome.is_err());
    assert!(logged.contains("inserted=997 extended=3 ") && logged.contains("unknown=1003"), "{logged}");
    assert!(logged.contains("the rest of the batch: not stored"), "{logged}");
    Ok(())
}


#[tokio::test]
async fn a_failed_group_the_client_gave_up_on_is_worded_may_be_stored() -> TestResult {
    let (logged, outcome) = partial_run(client_deadline).await?;
    assert!(matches!(outcome, Err(HistoryError::Pg(PgError::ClientDeadline { .. }))));
    assert!(logged.contains("the rest of the batch: may be stored"), "{logged}");
    assert!(logged.contains("inserted=997 extended=3 ") && logged.contains("unknown=1003"), "{logged}");
    Ok(())
}


#[tokio::test]
async fn a_first_group_failure_with_a_non_database_error_is_not_stored() -> TestResult {
    std::sync::LazyLock::force(&ANCHOR);
    let store = Store {
        shape: Some(vec![vec!["1".to_owned()]]),
        ..Store::default()
    };
    let exec: Executor = &executor(&store);
    let scope = tenant_scope("acme")?;
    let (capture, dispatch) = capture_dispatch()?;
    let guard = tracing::dispatcher::set_default(&dispatch);
    let outcome = store_history(exec, &scope, LOCAL_SOURCE, &settings(SMALL_CAP), NOW, &distinct(1, NOW)?).await;
    drop(guard);
    let logged = captured_text(&capture)?;
    assert!(matches!(outcome, Err(HistoryError::Answer)));
    assert!(
        logged.contains("the rest of the batch: not stored") && logged.contains("unknown=1"),
        "{logged}"
    );
    Ok(())
}


#[test]
fn the_outcome_word_is_may_be_stored_only_for_a_client_deadline() -> TestResult {
    assert_eq!(pg_outcome(&client_deadline()), MAY_BE_STORED);
    assert_eq!(pg_outcome(&statement_timeout()), NOT_STORED);
    assert_eq!(history_outcome(&HistoryError::Pg(client_deadline())), MAY_BE_STORED);
    assert_eq!(history_outcome(&HistoryError::Pg(statement_timeout())), NOT_STORED);
    assert_eq!(history_outcome(&HistoryError::Settings), NOT_STORED);
    assert_eq!(store_outcome(&StoreError::Pg(client_deadline())), MAY_BE_STORED);
    assert_eq!(store_outcome(&StoreError::Pg(statement_timeout())), NOT_STORED);
    assert_eq!(store_outcome(&StoreError::TenantMismatch), NOT_STORED);
    Ok(())
}


#[tokio::test]
async fn two_sources_of_one_tenant_keep_their_own_caps_and_rows() -> TestResult {
    let store = Store::default();
    let exec: Executor = &executor(&store);
    let scope = tenant_scope("acme")?;
    let cap = usize::try_from(SMALL_CAP)?;
    let first = store_history(exec, &scope, OTHER_SOURCE, &settings(SMALL_CAP), NOW, &distinct(cap, NOW)?).await?;
    let second = store_history(exec, &scope, LOCAL_SOURCE, &settings(SMALL_CAP), NOW, &distinct(cap, NOW)?).await?;
    let flood = store_history(
        exec,
        &scope,
        LOCAL_SOURCE,
        &settings(SMALL_CAP),
        NOW,
        &distinct(OVER_CAP_BATCH, NOW + DAY)?,
    )
    .await?;
    let sources = |name: &str| -> Result<usize, Box<dyn std::error::Error>> {
        Ok(store
            .rows
            .lock()
            .map_err(|_poisoned| "poisoned")?
            .iter()
            .filter(|(_tenant, doc)| doc.get("source").and_then(Value::as_str) == Some(name))
            .count())
    };
    let seen = leases_of_mac(exec, &scope, MAC_A, NOW, NOW + DAY * PAIR_DAYS).await?;
    let from_other = seen.intervals.iter().filter(|interval| interval.source == OTHER_SOURCE).count();
    assert_eq!(
        (first.inserted, second.inserted, flood.inserted, flood.evicted),
        (SMALL_CAP, SMALL_CAP, FLOOD_ROWS, FLOOD_ROWS)
    );
    assert_eq!((sources(OTHER_SOURCE)?, sources(LOCAL_SOURCE)?), (cap, cap));
    assert_eq!((seen.truncated, from_other > 0), (true, true));
    Ok(())
}


#[tokio::test]
async fn a_forged_copy_under_another_source_is_its_own_row_and_leaves_the_first_alone() -> TestResult {
    let store = Store::default();
    let exec: Executor = &executor(&store);
    let scope = tenant_scope("acme")?;
    let genuine = lease("10.0.0.5", "aa:bb:cc:dd:ee:01", NOW, NOW + DAY, "pc")?;
    let forged = lease("10.0.0.5", "aa:bb:cc:dd:ee:02", NOW, NOW + DAY, "pc")?;
    store_history(exec, &scope, LOCAL_SOURCE, &settings(SMALL_CAP), NOW, std::slice::from_ref(&genuine)).await?;
    let other = store_history(exec, &scope, OTHER_SOURCE, &settings(SMALL_CAP), NOW, &[forged]).await?;
    let copy = store_history(exec, &scope, OTHER_SOURCE, &settings(SMALL_CAP), NOW, std::slice::from_ref(&genuine)).await?;
    let replay = store_history(exec, &scope, LOCAL_SOURCE, &settings(SMALL_CAP), NOW, &[genuine]).await?;
    let at = lease_at(exec, &scope, "10.0.0.5", NOW + 1).await?;
    let mut pairs: Vec<(String, Option<String>)> = at.intervals.iter().map(|found| (found.source.clone(), found.mac.clone())).collect();
    pairs.sort();
    assert_eq!((other.inserted, copy.inserted, replay.duplicate), (1, 1, 1));
    assert_eq!(pairs.first(), Some(&(LOCAL_SOURCE.to_owned(), Some(MAC_A.to_owned()))));
    assert_eq!(pairs.len(), PAIR + 1);
    Ok(())
}


#[tokio::test]
async fn a_new_source_past_the_source_cap_is_refused_whole_with_one_warning_naming_it() -> TestResult {
    std::sync::LazyLock::force(&ANCHOR);
    let store = Store::default();
    let exec: Executor = &executor(&store);
    let scope = tenant_scope("acme")?;
    let two = HistorySettings {
        max_sources: u64::try_from(PAIR)?,
        ..settings(SMALL_CAP)
    };
    store_history(exec, &scope, LOCAL_SOURCE, &two, NOW, &distinct(1, NOW)?).await?;
    store_history(exec, &scope, OTHER_SOURCE, &two, NOW, &distinct(1, NOW)?).await?;
    let (capture, dispatch) = capture_dispatch()?;
    let guard = tracing::dispatcher::set_default(&dispatch);
    let third = store_history(exec, &scope, "site-3", &two, NOW, &distinct(OVER_CAP_BATCH, NOW)?).await?;
    let known = store_history(exec, &scope, OTHER_SOURCE, &two, NOW, &distinct(1, NOW + DAY)?).await?;
    drop(guard);
    let logged = captured_text(&capture)?;
    assert_eq!((third.refused_source, third.inserted), (u64::try_from(OVER_CAP_BATCH)?, 0));
    assert_eq!((known.refused_source, known.inserted), (0, 1));
    assert_eq!(logged.matches("too many sources").count(), 1, "{logged}");
    assert!(logged.contains("site-3"), "{logged}");
    assert_eq!(row_count(&store)?, PAIR + 1);
    Ok(())
}


#[tokio::test]
async fn a_far_end_is_clamped_and_counted_and_a_far_start_is_refused() -> TestResult {
    std::sync::LazyLock::force(&ANCHOR);
    let store = Store::default();
    let exec: Executor = &executor(&store);
    let scope = tenant_scope("acme")?;
    let mut forever = lease("10.0.0.5", "aa:bb:cc:dd:ee:01", NOW, NOW + DAY, "pc")?;
    forever.key.1 = YEAR_10000 - 1;
    let mut far_start = lease("10.0.0.6", "aa:bb:cc:dd:ee:01", NOW, NOW + DAY, "pc")?;
    far_start.key.0 = YEAR_10000 - PAIR_DAYS * DAY;
    far_start.key.1 = YEAR_10000 - 1;
    let (capture, dispatch) = capture_dispatch()?;
    let guard = tracing::dispatcher::set_default(&dispatch);
    let counts = store_history(exec, &scope, LOCAL_SOURCE, &settings(SMALL_CAP), NOW, &[forever, far_start]).await?;
    drop(guard);
    let logged = captured_text(&capture)?;
    let stored_end = store
        .rows
        .lock()
        .map_err(|_poisoned| "poisoned")?
        .first()
        .and_then(|(_tenant, doc)| doc.get("ends").and_then(Value::as_i64));
    assert_eq!((counts.inserted, counts.clamped_end, counts.refused), (1, 1, 1));
    assert_eq!(stored_end, Some(NOW + MAX_LEASE_SECONDS));
    assert_eq!(logged.matches("ends clamped").count(), 1, "{logged}");
    Ok(())
}


#[test]
fn the_source_grammar_is_local_or_a_gateway_agent_id() -> TestResult {
    let accepted = [".local", "site-1", "A_b-9", "_x", "9"];
    let refused = ["", ".", "a.b", "-x", ".localx", "a|b", "*", ">", "a b", "a\nb", "site\n", "\u{ff21}"];
    assert!(accepted.iter().all(|text| valid_source(text)));
    assert!(valid_source(&"x".repeat(MAX_SOURCE_CHARS)));
    assert!(!valid_source(&"x".repeat(MAX_SOURCE_CHARS + 1)));
    assert!(refused.iter().all(|text| !valid_source(text)));
    Ok(())
}


#[tokio::test]
async fn a_source_outside_the_grammar_never_reaches_the_store() -> TestResult {
    let store = Store::default();
    let exec: Executor = &executor(&store);
    let scope = tenant_scope("acme")?;
    let refused = store_history(exec, &scope, "a.b", &settings(SMALL_CAP), NOW, &distinct(1, NOW)?).await;
    assert!(matches!(refused, Err(HistoryError::Source)));
    assert_eq!(row_count(&store)?, 0);
    Ok(())
}


#[test]
fn the_settings_keep_honest_sources_under_the_tenant_total() -> TestResult {
    let defaults = HistorySettings::default();
    let base = HistorySettings {
        max_rows: 1,
        max_tenant_rows: 1,
        max_sources: 1,
        ..defaults
    };
    assert!(check_settings(&defaults).is_ok() && check_settings(&base).is_ok());
    assert!(defaults.max_rows * defaults.max_sources <= defaults.max_tenant_rows);
    let too_many = HistorySettings {
        max_tenant_rows: defaults.max_tenant_rows - 1,
        ..defaults
    };
    let no_sources = HistorySettings { max_sources: 0, ..base };
    let many_sources = HistorySettings {
        max_sources: MAX_SOURCES_PER_TENANT + 1,
        ..base
    };
    let big_source = HistorySettings {
        max_rows: MAX_ROWS_PER_SOURCE + 1,
        ..defaults
    };
    let no_tenant = HistorySettings { max_tenant_rows: 0, ..base };
    let big_tenant = HistorySettings {
        max_tenant_rows: MAX_HISTORY_ROWS_PER_TENANT + 1,
        ..defaults
    };
    assert!([too_many, no_sources, many_sources, big_source, no_tenant, big_tenant]
        .iter()
        .all(|settings| matches!(check_settings(settings), Err(HistoryError::Settings))));
    Ok(())
}


#[test]
fn the_seventh_migration_carries_the_same_lease_bound_as_the_code() -> TestResult {
    let seventh = MIGRATIONS.get(PAIR + PAIR + PAIR).ok_or("seventh migration")?;
    assert_eq!(seventh.version, "007_dhcp_history_per_source");
    assert!(seventh.sql.contains(&format!("interval '{MAX_LEASE_SECONDS} seconds'")));
    assert!(seventh.sql.contains("PRIMARY KEY (tenant, source, lease_key)"));
    assert!(seventh.sql.contains(&format!("r.place > {MAX_ROWS_PER_SOURCE}")));
    assert!(seventh.sql.contains(&format!("trimmed to {MAX_ROWS_PER_SOURCE} per tenant")));
    assert!(seventh.sql.contains("INSERT INTO dhcp_history_migration_007"));
    assert!(seventh
        .sql
        .contains("FOR known_source IN SELECT c.source FROM dhcp_history_source_rows c"));
    assert!(seventh.sql.contains("tenant = tenant_name AND source = known_source AND ends < cutoff"));
    assert!(seventh
        .sql
        .contains("DROP FUNCTION dhcp_history_store(text, jsonb, bigint, bigint, bigint)"));
    assert!(seventh.sql.contains("SET search_path = pg_catalog, public, pg_temp"));
    assert!(seventh.sql.contains("hashtextextended('dhcp_history_store/' || tenant_name, 0)"));
    assert_eq!(MAX_SOURCES_PER_TENANT * MAX_ROWS_PER_SOURCE, MAX_HISTORY_ROWS_PER_TENANT);
    Ok(())
}


#[tokio::test]
async fn the_pressure_alert_of_each_source_has_its_own_id_and_names_the_source() -> TestResult {
    let store = Store::default();
    let exec: Executor = &executor(&store);
    let scope = tenant_scope("acme")?;
    let cap_rows = usize::try_from(SMALL_CAP)?;
    for source in [LOCAL_SOURCE, OTHER_SOURCE] {
        store_history(exec, &scope, source, &settings(SMALL_CAP), NOW, &distinct(cap_rows, NOW)?).await?;
        store_history(exec, &scope, source, &settings(SMALL_CAP), NOW, &distinct(cap_rows, NOW + DAY)?).await?;
    }
    let alerts = store.alerts.lock().map_err(|_poisoned| "poisoned")?.clone();
    let ids: std::collections::BTreeSet<&str> = alerts.iter().filter_map(|alert| alert.get("id").and_then(Value::as_str)).collect();
    let summaries = alerts.iter().map(ToString::to_string).collect::<Vec<String>>().join("|");
    assert_eq!((alerts.len(), ids.len()), (PAIR, PAIR));
    assert!(summaries.contains(OTHER_SOURCE) && summaries.contains(LOCAL_SOURCE), "{summaries}");
    Ok(())
}


const EXPIRED_PER_SOURCE: usize = 7;


const EXPIRED_AGE_DAYS: i64 = 1000;


fn expired_row(source: &str, index: usize) -> Result<(String, Value), Box<dyn std::error::Error>> {
    let starts = NOW - EXPIRED_AGE_DAYS * DAY + i64::try_from(index)?;
    let doc = serde_json::json!({
        "identity": format!("{source}-{index}"), "source": source, "address": "10.0.0.5", "mac": MAC_A, "hostname": null, "hostname_refused": false,
        "starts": starts, "ends": starts + DAY, "action": "lease-assigned", "subnet_id": 1,
    });
    Ok(("acme".to_owned(), doc))
}


#[tokio::test]
async fn the_expiry_deletes_at_most_the_cap_per_source_and_counts_the_capped_sources() -> TestResult {
    std::sync::LazyLock::force(&ANCHOR);
    let store = Store::default();
    let exec: Executor = &executor(&store);
    let scope = tenant_scope("acme")?;
    let sources = ["site-a", "site-b", "site-c"];
    {
        let mut rows = store.rows.lock().map_err(|_poisoned| "poisoned")?;
        for source in sources {
            for index in 0..EXPIRED_PER_SOURCE {
                rows.push(expired_row(source, index)?);
            }
        }
    }
    let (capture, dispatch) = capture_dispatch()?;
    let guard = tracing::dispatcher::set_default(&dispatch);
    let first = store_history(exec, &scope, "site-a", &settings(SMALL_CAP), NOW, &[]).await?;
    let after_first = row_count(&store)?;
    let first_log = captured_text(&capture)?;
    let second = store_history(exec, &scope, "site-a", &settings(SMALL_CAP), NOW, &[]).await?;
    let after_second = row_count(&store)?;
    let second_log = captured_text(&capture)?;
    let third = store_history(exec, &scope, "site-a", &settings(SMALL_CAP), NOW, &[]).await?;
    drop(guard);
    let third_log = captured_text(&capture)?;
    let sources_count = sources.len();
    assert_eq!(
        (first.expired, first.expire_capped),
        (u64::try_from(sources_count * MODEL_EXPIRE_CAP)?, u64::try_from(sources_count)?)
    );
    assert_eq!(after_first, sources_count * (EXPIRED_PER_SOURCE - MODEL_EXPIRE_CAP));
    assert_eq!(
        (second.expired, second.expire_capped),
        (u64::try_from(sources_count * MODEL_EXPIRE_CAP)?, u64::try_from(sources_count)?)
    );
    assert_eq!(after_second, sources_count);
    assert_eq!((third.expired, third.expire_capped), (u64::try_from(sources_count)?, 0));
    assert_eq!(row_count(&store)?, 0);
    assert_eq!(first_log.matches("expiry cap reached, the rest next call").count(), 1, "{first_log}");
    assert!(first_log.contains("expire_capped=3"), "{first_log}");
    assert_eq!(second_log.matches("expiry cap reached").count(), PAIR, "{second_log}");
    assert_eq!(third_log.matches("expiry cap reached").count(), PAIR, "{third_log}");
    Ok(())
}


#[test]
fn the_eighth_migration_pins_the_expiry_cap_and_the_capped_count() -> TestResult {
    let eighth = MIGRATIONS.get(PAIR + PAIR + PAIR + 1).ok_or("eighth migration")?;
    assert_eq!(eighth.version, "008_dhcp_history_expiry_cap");
    assert!(eighth.sql.contains(&format!("max_expire constant bigint := {MAX_EXPIRE_PER_SOURCE};")));
    assert!(eighth.sql.contains("ORDER BY ends, starts, lease_key OFFSET max_expire - 1 LIMIT 1) e;"));
    assert!(eighth.sql.contains("(ends, starts, lease_key) <= (edge_ends, edge_starts, edge_key);"));
    assert!(eighth.sql.contains("IF FOUND THEN\n            capped_source := true;"));
    assert!(eighth.sql.contains("IF capped_source THEN"));
    assert!(!eighth.sql.contains("ANY(ARRAY("));
    assert!(eighth.sql.contains("OUT n_expire_capped bigint"));
    assert!(eighth.sql.contains("SET search_path = pg_catalog, public, pg_temp"));
    assert!(eighth.sql.contains("hashtextextended('dhcp_history_store/' || tenant_name, 0)"));
    assert!(!eighth.sql.contains("ctid"));
    assert!(STORE_SQL.contains("n_expire_capped::text"));
    assert!(usize::try_from(MAX_EXPIRE_PER_SOURCE)? > MAX_HISTORY_BATCH);
    Ok(())
}
