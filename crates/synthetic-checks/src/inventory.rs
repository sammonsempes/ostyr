//! The leaf certificate of each successful TLS probe, stored as a `probe` sighting in the certificate inventory (T1018).

use crate::model::{Check, CheckKind};
use crate::probe::{ProbeOutcome, MAX_CERT_BYTES};
use crate::types::{InventoryStore, Leaves, Remembered};
use alerts::error::StoreError;
use alerts::types::Executor;
use cert_inventory::error::InventoryStoreError;
use cert_inventory::model::{CertRecord, Source, SourceKind, StoreCounts, StoreLimits};
use cert_inventory::parse::record_from_der;
use cert_inventory::serve::encoded;
use cert_inventory::store::{store_records, MAX_SOURCE_BYTES};
use core_pg::error::PgError;
use core_pg::scope::TenantScope;
use std::collections::BTreeMap;
use std::sync::PoisonError;
use tracing::{info, warn};


pub const REFERENCE_PREFIX: &str = "probe";


pub const SHOWN_REFERENCE_CHARS: usize = 64;


pub const CATEGORY_UNKNOWN: &str = "unknown";


pub const CATEGORY_FAILED: &str = "failed";


/// Why a leaf never reaches the store; fixed words only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    Unparsable,
    ReferenceTooLong,
}


/// One leaf ready for the store: the check it came from, its source and its record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pending {
    pub check: String,
    pub source: Source,
    pub record: CertRecord,
}


/// What one round did with its leaves, by fixed counter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct InventoryTotals {
    pub inserted: usize,
    pub seen_again: usize,
    pub refused_full: usize,
    pub refused_source: usize,
    pub refused_record: usize,
    pub unparsable: usize,
    pub reference_too_long: usize,
    pub store_failed: usize,
    pub stopped: usize,
    pub unchanged: usize,
}


/// Buffers the leaf (index 0) of a successful TLS probe, one entry per check name, never above `MAX_CERT_BYTES`.
pub fn note_leaf(leaves: &Leaves, check: &Check, outcome: &ProbeOutcome) {
    let leaf = outcome
        .certificate_chain
        .first()
        .filter(|der| check.kind == CheckKind::Tls && outcome.succeeded && outcome.certificate_verified == Some(true) && der.len() <= MAX_CERT_BYTES);
    if let Some(der) = leaf {
        leaves
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(check.name.clone(), der.clone());
    }
}


/// A reference part percent-encoded outside the source allowlist, `/` and `%` included, so one (location, check) is one reference.
pub fn part_of(text: &str) -> String {
    encoded(text).replace('/', "%2F")
}


/// `probe/<location>/<check>`, each part encoded by `part_of`.
pub fn reference_of(location: &str, check: &str) -> String {
    format!("{REFERENCE_PREFIX}/{}/{}", part_of(location), part_of(check))
}


/// The record and source of one leaf, or the fixed reason it is refused.
pub fn pending_of(check: &str, der: &[u8], location: &str) -> Result<Pending, Refusal> {
    let record = record_from_der(der).map_err(|_cause| Refusal::Unparsable)?;
    let reference = reference_of(location, check);
    if reference.len() > MAX_SOURCE_BYTES {
        Err(Refusal::ReferenceTooLong)
    } else {
        Ok(Pending {
            check: check.to_owned(),
            source: Source {
                kind: SourceKind::Probe,
                reference,
            },
            record,
        })
    }
}


/// The leaves of a round as pending stores, skipping a certificate unchanged since it was last stored; refusals and skips are counted.
pub fn round_records(leaves: &BTreeMap<String, Vec<u8>>, location: &str, remembered: &Remembered) -> (Vec<Pending>, InventoryTotals) {
    leaves
        .iter()
        .fold((Vec::new(), InventoryTotals::default()), |(mut pending, mut totals), (check, der)| {
            match pending_of(check, der, location) {
                Err(Refusal::Unparsable) => totals.unparsable += 1,
                Err(Refusal::ReferenceTooLong) => {
                    totals.reference_too_long += 1;
                    let shown: String = reference_of(location, check).chars().take(SHOWN_REFERENCE_CHARS).collect();
                    warn!(shown, "inventory reference too long, leaf not stored");
                }
                Ok(item) if remembered.get(check) == Some(&item.record.fingerprint_sha256) => totals.unchanged += 1,
                Ok(item) => pending.push(item),
            }
            (pending, totals)
        })
}


/// One `store_records` per pending leaf under the runner's scope, the stop flag read before each; the first failure or a stop ends the stores.
pub async fn store_pending(
    exec: Executor<'_, '_>,
    scope: &TenantScope,
    pending: &[Pending],
    now: i64,
    limits: &StoreLimits,
    stopped: &dyn Fn() -> bool,
) -> Result<Vec<StoreCounts>, InventoryStoreError> {
    let mut counts = Vec::with_capacity(pending.len());
    for item in pending.iter().take_while(|_item| !stopped()) {
        counts.push(store_records(exec, scope, &item.source, std::slice::from_ref(&item.record), now, limits).await?);
    }
    Ok(counts)
}


/// A fixed word for a store failure: only an unknown outcome admits the rows may be stored.
pub fn inventory_category(failure: &InventoryStoreError) -> &'static str {
    match failure {
        InventoryStoreError::Pg(PgError::ClientDeadline { .. }) | InventoryStoreError::Lease(StoreError::Pg(PgError::ClientDeadline { .. })) => {
            CATEGORY_UNKNOWN
        }
        _ => CATEGORY_FAILED,
    }
}


/// Adds what the store answered for each pending leaf to the totals.
pub fn add_counts(totals: &mut InventoryTotals, counts: &[StoreCounts]) {
    counts.iter().for_each(|answer| {
        totals.inserted += answer.inserted;
        totals.seen_again += answer.seen_again;
        totals.refused_full += answer.refused_full;
        totals.refused_source += answer.refused_source;
        totals.refused_record += answer.refused_record;
    });
}


/// Remembers the fingerprint of every leaf the store did not refuse for room; a refused one is tried again next round.
pub fn remember_stored(remembered: &mut Remembered, pending: &[Pending], counts: &[StoreCounts]) {
    pending
        .iter()
        .zip(counts)
        .filter(|(_item, answer)| answer.refused_full == 0)
        .for_each(|(item, _answer)| {
            remembered.insert(item.check.clone(), item.record.fingerprint_sha256.clone());
        });
}


/// Stores the round's pending leaves through the injected store and updates the memory; answers the round's totals.
pub fn store_round(
    pending: &[Pending],
    mut totals: InventoryTotals,
    remembered: &mut Remembered,
    store: &InventoryStore<'_>,
    now: i64,
) -> InventoryTotals {
    if !pending.is_empty() {
        match store(pending, now) {
            Ok(counts) => {
                add_counts(&mut totals, &counts);
                totals.stopped += pending.len().saturating_sub(counts.len());
                remember_stored(remembered, pending, &counts);
            }
            Err(failure) => {
                let category = inventory_category(&failure);
                warn!(category, "inventory store failed, retried next round");
                totals.store_failed += 1;
            }
        }
    }
    totals
}


/// One line per round that did something other than skip an unchanged certificate; answers whether it logged.
pub fn log_inventory(totals: &InventoryTotals) -> bool {
    let counts = format!("{totals:?}");
    let noteworthy = totals.inserted
        + totals.seen_again
        + totals.refused_full
        + totals.refused_source
        + totals.refused_record
        + totals.unparsable
        + totals.reference_too_long
        + totals.store_failed
        + totals.stopped;
    if noteworthy > 0 {
        info!(counts, "inventory");
    }
    noteworthy > 0
}
