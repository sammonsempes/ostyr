//! The system each machine runs and the end of its updates, per tenant: written by each round, no feed needed (R01AY5C).

use crate::eol::entries_of;
use crate::error::StoreError;
use crate::limits::{MAX_LISTED_MACHINES, MAX_SCANNED_ASSETS, MAX_SYSTEM_NAME_BYTES, MICROS_PER_MILLI};
use crate::model::{EolEntry, HostSystem, StoredMachine, StoredSystem, TenantMachines};
use crate::source::DeviceScan;
use crate::store::{date_of, is_field};
use alerts::types::Executor;
use core_pg::scope::TenantScope;
use serde_json::{json, Value};


pub const SYSTEM_COLUMNS: usize = 3;


pub const MACHINE_COLUMNS: usize = 5;


pub const SYSTEM_PUNCTUATION: &str = "._-";


/// `$1` tenant, `$2` the round's machines as JSON, `$3` cap of rows; a machine without a platform loses its row. Answers how many rows the cap evicted.
pub const SYSTEMS_SQL: &str = "SELECT n_evicted::text FROM vuln_systems_store($1, $2::text::jsonb, $3::text::bigint)";


/// `$1` tenant, `$2` asset: its platform, version and end date, each empty when none is held.
pub const ASSET_SYSTEM_SQL: &str =
    "SELECT coalesce(platform, ''), coalesce(version, ''), coalesce(to_char(end_date, 'YYYY-MM-DD'), '') FROM vuln_asset_system($1, $2)";


/// `$1` tenant, `$2` limit: its machines with a system or a look date, in the order of the keys, each text empty when none is held.
pub const MACHINES_SQL: &str = "SELECT asset, coalesce(platform, ''), coalesce(version, ''), coalesce(to_char(end_date, 'YYYY-MM-DD'), ''), \
                                coalesce(scanned_micros::text, '') FROM vuln_machines($1, $2::text::bigint)";


/// The rows one round has for the store, and how many machines sent a system it cannot hold.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SystemRows {
    pub rows: Vec<Value>,
    pub unreadable: usize,
}


/// 1 to `MAX_SYSTEM_NAME_BYTES` of ASCII letters, digits and `._-`, a letter or a digit first: the grammar of a stored platform or version.
pub fn is_system_name(text: &str) -> bool {
    let mut characters = text.chars();
    text.len() <= MAX_SYSTEM_NAME_BYTES
        && characters.next().is_some_and(|first| first.is_ascii_alphanumeric())
        && characters.all(|next| next.is_ascii_alphanumeric() || SYSTEM_PUNCTUATION.contains(next))
}


/// The time a system was seen: the stamp of its run, never after the round, since a stamp may be ahead of us.
pub fn seen_micros(stamp_ms: i64, now_micros: u64) -> u64 {
    stamp_ms.max(0).unsigned_abs().saturating_mul(MICROS_PER_MILLI).min(now_micros)
}


/// The row of one machine: the earliest end date its entries give, or no platform at all when its text is outside the grammar.
pub fn system_row(asset: &str, system: &HostSystem, entries: &[EolEntry], now_micros: u64) -> Value {
    let seen = seen_micros(system.stamp_ms, now_micros);
    if is_system_name(&system.platform) && is_system_name(&system.version) {
        let end_date = entries_of(system, entries).iter().map(|entry| entry.end_date).min();
        json!({
            "asset": asset,
            "platform": system.platform,
            "version": system.version,
            "end_date": end_date.map(|date| date.to_string()),
            "seen_micros": seen,
        })
    } else {
        json!({"asset": asset, "seen_micros": seen})
    }
}


/// One row for each machine with a complete run; a row without a platform takes the machine's old row away and is counted.
pub fn system_rows(devices: &[DeviceScan], entries: &[EolEntry], now_micros: u64) -> SystemRows {
    let rows: Vec<Value> = devices
        .iter()
        .filter_map(|device| device.system.as_ref().map(|system| (device.agent.as_str(), system)))
        .map(|(asset, system)| system_row(asset, system, entries, now_micros))
        .collect();
    let unreadable = rows.iter().filter(|row| row.get("platform").is_none()).count();
    SystemRows { rows, unreadable }
}


/// Stores a round's machines in one statement, at most `MAX_SCANNED_ASSETS` rows a tenant; answers how many of the oldest rows left.
pub async fn store_systems(exec: Executor<'_, '_>, scope: &TenantScope, rows: Vec<Value>) -> Result<u64, StoreError> {
    let params = vec![Value::Array(rows).to_string(), MAX_SCANNED_ASSETS.to_string()];
    let answer = exec(scope.clone(), SYSTEMS_SQL, params).await?;
    answer
        .first()
        .and_then(|row| row.first())
        .and_then(|text| text.parse().ok())
        .ok_or(StoreError::BadAnswer)
}


/// The system of three stored texts, `None` when the platform is empty: no row is held.
pub fn stored_system(platform: &str, version: &str, end_date: &str) -> Option<StoredSystem> {
    (!platform.is_empty()).then(|| StoredSystem {
        platform: platform.to_owned(),
        version: version.to_owned(),
        end_date: (!end_date.is_empty()).then(|| end_date.to_owned()),
    })
}


/// The system held for one asset, `None` when its row is absent.
pub async fn asset_system(exec: Executor<'_, '_>, scope: &TenantScope, asset: &str) -> Result<Option<StoredSystem>, StoreError> {
    if is_field(asset) {
        let rows = exec(scope.clone(), ASSET_SYSTEM_SQL, vec![asset.to_owned()]).await?;
        let row = rows.first().ok_or(StoreError::BadAnswer)?;
        let [platform, version, end_date] = <&[String; SYSTEM_COLUMNS]>::try_from(row.as_slice()).map_err(|_bad| StoreError::BadAnswer)?;
        Ok(stored_system(platform, version, end_date))
    } else {
        Err(StoreError::BadAsset)
    }
}


/// One row of `MACHINES_SQL`; a name outside the grammar or a date that is no number is refused.
pub fn machine_of(row: &[String]) -> Result<StoredMachine, StoreError> {
    let [asset, platform, version, end_date, scanned] = <&[String; MACHINE_COLUMNS]>::try_from(row).map_err(|_bad| StoreError::BadAnswer)?;
    if is_field(asset) {
        Ok(StoredMachine {
            asset: asset.clone(),
            system: stored_system(platform, version, end_date),
            scanned_micros: date_of(scanned)?,
        })
    } else {
        Err(StoreError::StoredValue)
    }
}


/// The first `MAX_LISTED_MACHINES` machines of the tenant with a system or a look date; a row `machine_of` refuses is skipped and counted.
pub async fn tenant_machines(exec: Executor<'_, '_>, scope: &TenantScope) -> Result<TenantMachines, StoreError> {
    let rows = exec(scope.clone(), MACHINES_SQL, vec![(MAX_LISTED_MACHINES + 1).to_string()]).await?;
    let listed = rows.iter().take(MAX_LISTED_MACHINES);
    let machines: Vec<StoredMachine> = listed.filter_map(|row| machine_of(row).ok()).collect();
    let skipped = rows.len().min(MAX_LISTED_MACHINES) - machines.len();
    if skipped > 0 {
        tracing::warn!(skipped, "stored machines that cannot be served were skipped");
    }
    Ok(TenantMachines {
        machines,
        skipped,
        truncated: rows.len() > MAX_LISTED_MACHINES,
    })
}
