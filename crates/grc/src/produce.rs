//! Indicators the service computes in process from the tenant store, merged with the files of the indicator directory.

use crate::model::{IndicatorValue, Producer};
use crate::round::Gathered;
use crate::types::Executor;
use core_pg::scope::{tenant_scope, TenantScope};
use time::OffsetDateTime;
use tracing::warn;
use vuln_match::indicator::{failure_text, kev_indicator, warning_line, KEV_INDICATOR};
use vuln_match::model::IndicatorRow;


pub const PRODUCERS: [Producer; 1] = [Producer::VulnKev];


const NANOS_PER_MICRO: i128 = 1_000;


/// What the producers gave: the values, the producers that failed and the ones with nothing to emit.
#[derive(Debug, Default, PartialEq)]
pub struct Produced {
    pub values: Vec<IndicatorValue>,
    pub failed: usize,
    pub none: usize,
}


pub fn producer_name(producer: Producer) -> &'static str {
    match producer {
        Producer::VulnKev => "vuln_kev",
    }
}


/// The one indicator name a producer may emit, and the name a file value may not carry while it is enabled.
pub fn producer_indicator(producer: Producer) -> &'static str {
    match producer {
        Producer::VulnKev => KEV_INDICATOR,
    }
}


pub fn micros_of(now: OffsetDateTime) -> Option<u64> {
    u64::try_from(now.unix_timestamp_nanos() / NANOS_PER_MICRO).ok()
}


pub fn value_of_row(row: IndicatorRow) -> IndicatorValue {
    IndicatorValue {
        tenant: row.tenant,
        name: row.name,
        value: row.value,
        observed_at: row.observed_at,
        source: row.source,
    }
}


/// One producer: a failure or an empty answer gives no value and one warning with fixed text, never the store's message.
pub async fn produce_kev(exec: Executor<'_, '_>, scope: &TenantScope, now: OffsetDateTime, produced: &mut Produced) {
    let outcome = match micros_of(now) {
        Some(micros) => kev_indicator(exec, scope, micros).await.map_err(|error| failure_text(&error)),
        None => Err("the clock is before 1970".to_owned()),
    };
    match outcome {
        Err(failure) => {
            warn!(failure, "vulnerability indicator not produced");
            produced.failed += 1;
        }
        Ok(computed) => match computed.row {
            Some(row) => produced.values.push(value_of_row(row)),
            None => {
                let line = warning_line(&computed.counts);
                warn!(line, "vulnerability indicator has nothing to emit");
                produced.none += 1;
            }
        },
    }
}


/// Every enabled producer is run once, one statement each, on the round's executor.
pub async fn produce_indicators(exec: Executor<'_, '_>, scope: &TenantScope, producers: &[Producer], now: OffsetDateTime) -> Produced {
    let mut produced = Produced::default();
    for producer in producers {
        match producer {
            Producer::VulnKev => produce_kev(exec, scope, now, &mut produced).await,
        }
    }
    produced
}


/// The scope comes from the settings tenant only; a tenant that is not valid fails every producer without a statement.
pub async fn produce_round(exec: Executor<'_, '_>, tenant: &str, producers: &[Producer], now: OffsetDateTime) -> Produced {
    match tenant_scope(tenant) {
        Ok(scope) => produce_indicators(exec, &scope, producers, now).await,
        Err(_refused) => {
            warn!("the tenant is not a valid scope, no indicator produced");
            Produced {
                failed: producers.len(),
                ..Produced::default()
            }
        }
    }
}


/// File values named like an enabled producer's indicator are dropped whatever the producer gave; a produced value of another tenant or name fails.
pub fn merge_produced(gathered: Gathered, producers: &[Producer], produced: Produced, tenant: &str) -> Gathered {
    let reserved: Vec<&str> = producers.iter().map(|producer| producer_indicator(*producer)).collect();
    let (forged, kept): (Vec<IndicatorValue>, Vec<IndicatorValue>) =
        gathered.values.into_iter().partition(|value| reserved.contains(&value.name.as_str()));
    reserved
        .iter()
        .filter(|name| forged.iter().any(|value| value.name == **name))
        .for_each(|name| {
            warn!(indicator = %name, "a file gave an indicator the service computes, its value is dropped");
        });
    let total = produced.values.len();
    let accepted: Vec<IndicatorValue> = produced
        .values
        .into_iter()
        .filter(|value| value.tenant == tenant && reserved.contains(&value.name.as_str()))
        .collect();
    let rejected = total - accepted.len();
    Gathered {
        values: kept.into_iter().chain(accepted).collect(),
        reserved: forged.len(),
        produce_failed: produced.failed + rejected,
        produce_none: produced.none,
        ..gathered
    }
}
