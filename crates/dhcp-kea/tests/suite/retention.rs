use crate::history::{executor, Store};
use crate::types::TestResult;
use alerts::types::{Executor, RowFuture};
use core_pg::scope::{tenant_scope, TenantScope};
use dhcp_kea::follow::Limits;
use dhcp_kea::header::parse_header;
use dhcp_kea::history::{retained, store_history, HistorySettings, LOCAL_SOURCE, STORE_SQL};
use dhcp_kea::row::convert_row;
use dhcp_kea::serve::{run_round, Follower, KnownDevices};
use std::future::ready;


const HEADER: &str = "address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,fqdn_rev,hostname,state,user_context";


const NOW: i64 = 1_700_000_000;


const DAY: i64 = 86_400;


const LIFETIME: i64 = 600;


const DAYS: u32 = 30;


const OUTSIDE_DAYS: i64 = 31;


const INSIDE_DAYS: i64 = 29;


const SEEDED_PREFIX: &str = "10.5.0.";


fn row(address: &str, expire: i64) -> String {
    format!("{address},aa:bb:cc:dd:ee:01,,{LIFETIME},{expire},1,0,0,pc,0,")
}


/// One row per age under `source`, ending `age` seconds before `now`, stored with the default retention.
pub async fn seed(exec: Executor<'_, '_>, scope: &TenantScope, source: &str, now: i64, ages: &[i64]) -> TestResult {
    let columns = parse_header(HEADER)?;
    let leases = ages
        .iter()
        .enumerate()
        .map(|(index, age)| convert_row(&columns, &row(&format!("{SEEDED_PREFIX}{index}"), now - age)))
        .collect::<Result<Vec<_>, _>>()?;
    store_history(exec, scope, source, &HistorySettings::default(), now, &leases).await?;
    Ok(())
}


/// Whether the model still holds each seeded row.
pub fn seeded(store: &Store, ages: &[i64], now: i64) -> Result<Vec<bool>, Box<dyn std::error::Error>> {
    let rows = store.rows.lock().map_err(|_poisoned| "poisoned")?;
    Ok(ages
        .iter()
        .map(|age| {
            rows.iter()
                .any(|(_tenant, doc)| doc.get("ends").and_then(serde_json::Value::as_i64) == Some(now - age))
        })
        .collect())
}


#[tokio::test]
async fn a_round_of_the_lease_file_expires_the_row_past_its_retention() -> TestResult {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("leases.csv");
    std::fs::write(&path, format!("{HEADER}\n{}\n", row("10.0.0.9", NOW + DAY)))?;
    let scope = tenant_scope("acme")?;
    let store = Store::default();
    let inner = executor(&store);
    let exec = |found: TenantScope, sql: &'static str, params: Vec<String>| -> RowFuture<'_> {
        if sql == STORE_SQL {
            inner(found, sql, params)
        } else {
            Box::pin(ready(Ok(vec![vec!["0".to_owned()]])))
        }
    };
    let ages = [OUTSIDE_DAYS * DAY, INSIDE_DAYS * DAY];
    seed(&exec, &scope, LOCAL_SOURCE, NOW, &ages).await?;
    assert_eq!(seeded(&store, &ages, NOW)?, vec![true, true]);
    let mut follower = Follower {
        history: retained(DAYS),
        ..Follower::default()
    };
    run_round(&exec, &scope, &KnownDevices::default(), &mut follower, (&path, &Limits::default(), NOW)).await?;
    assert_eq!(seeded(&store, &ages, NOW)?, vec![false, true]);
    Ok(())
}
