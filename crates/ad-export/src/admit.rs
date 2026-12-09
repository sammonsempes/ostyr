//! The global bounds of one export, checked by the child (early stop) and again by the parent (authoritative) through the same function.

use crate::outcome::{Bound, SearchOutcome};
use ad_posture::limits::Limits;
use ad_posture::snapshot::values_of;
use serde_json::value::RawValue;


/// Entries, serialised bytes (one comma each) and list values admitted so far.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Totals {
    pub entries: u64,
    pub bytes: u64,
    pub values: u64,
}


/// The `ad-posture` limits lowered, never raised, by a tenant's own.
pub fn lowered(base: &Limits, tenant: &Limits) -> Limits {
    Limits {
        max_bytes: base.max_bytes.min(tenant.max_bytes),
        max_entries: base.max_entries.min(tenant.max_entries),
        max_values: base.max_values.min(tenant.max_values),
        max_total_values: base.max_total_values.min(tenant.max_total_values),
        max_text_bytes: base.max_text_bytes.min(tenant.max_text_bytes),
    }
}


/// The count a breach of `bound` reports: the cap plus one, a lower bound of what the directory holds.
pub fn observed_of(bound: Bound, limits: &Limits) -> u64 {
    match bound {
        Bound::Entries => limits.max_entries as u64 + 1,
        Bound::Bytes => limits.max_bytes + 1,
        Bound::Values => limits.max_total_values as u64 + 1,
        Bound::References => MAX_REFERENCES as u64 + 1,
    }
}


pub const MAX_REFERENCES: usize = 1_000;


pub fn over_cap(bound: Bound, limits: &Limits) -> SearchOutcome {
    SearchOutcome::OverCap {
        bound,
        observed: observed_of(bound, limits),
    }
}


/// Admits one serialised entry: the first bound it breaks, else the totals grow. `values` follow `ad-posture`'s own count (`values_of`).
pub fn admit(entry: &[u8], totals: &mut Totals, limits: &Limits) -> Result<(), Bound> {
    let raw = serde_json::from_slice::<&RawValue>(entry).or(Err(Bound::Bytes))?;
    let entries = totals.entries + 1;
    let bytes = totals.bytes + entry.len() as u64 + 1;
    let values = totals.values + values_of(raw, limits) as u64;
    (entries <= limits.max_entries as u64).then_some(()).ok_or(Bound::Entries)?;
    (bytes <= limits.max_bytes).then_some(()).ok_or(Bound::Bytes)?;
    (values <= limits.max_total_values as u64).then_some(()).ok_or(Bound::Values)?;
    *totals = Totals { entries, bytes, values };
    Ok(())
}


/// An `OverCap` with its count filled from the limits; any other outcome unchanged.
pub fn with_observed(outcome: SearchOutcome, limits: &Limits) -> SearchOutcome {
    match outcome {
        SearchOutcome::OverCap { bound, .. } => over_cap(bound, limits),
        other => other,
    }
}
