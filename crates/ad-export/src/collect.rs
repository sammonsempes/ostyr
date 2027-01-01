//! The parent's search: one isolated child per tenant and round, its framed reply re-checked and returned as the whole entry list or one named failure.

use crate::directory::{bind_request, child_outcome, Deadlines, PARENT_GRACE_SECONDS};
use crate::frames::{parse_frames, Parsed, END_FRAME_BYTES, FRAME_OVERHEAD};
use crate::isolate::{run_frame_bytes, Isolation, Limits as ChildLimits};
use crate::outcome::{ConnectOutcome, SearchOutcome};
use crate::request::{encode_search_frame, wire_limits, Caps, SearchRequest};
use crate::search::{default_caps, page_deadline};
use crate::settings::TenantEntry;
use ad_posture::limits::Limits;
use secrecy::{ExposeSecret, SecretString};
use std::time::Duration;


/// What the round logs: integers only.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SearchCounts {
    pub entries: u64,
    pub references: u64,
    pub pages: u64,
    pub null_values: u64,
    pub extra_values: u64,
    pub option_attributes: u64,
    pub duplicate_attributes: u64,
    pub dropped_attributes: u64,
}


/// The complete entry list, each entry already serialised JSON, and the counts.
#[derive(Debug, PartialEq, Eq)]
pub struct Collected {
    pub entries: Vec<Vec<u8>>,
    pub counts: SearchCounts,
}


/// The most bytes a reply can hold within the limits: entries, one prefix and kind each, and the end frame.
pub fn reply_cap(limits: &Limits) -> usize {
    usize::try_from(limits.max_bytes)
        .unwrap_or(usize::MAX)
        .saturating_add(FRAME_OVERHEAD.saturating_mul(limits.max_entries.saturating_add(1)))
        .saturating_add(END_FRAME_BYTES)
}


/// Zero entries is `empty`, no `domainDNS` object is `no_domain_object`; otherwise the entries and counts.
pub fn collected(parsed: Parsed) -> Result<Collected, SearchOutcome> {
    (!parsed.entries.is_empty()).then_some(()).ok_or(SearchOutcome::Empty)?;
    parsed.tally.domain_object.then_some(()).ok_or(SearchOutcome::NoDomainObject)?;
    let counts = SearchCounts {
        entries: parsed.entries.len() as u64,
        references: parsed.tally.references,
        pages: parsed.tally.pages,
        null_values: parsed.tally.counts.null_values as u64,
        extra_values: parsed.tally.counts.extra_values as u64,
        option_attributes: parsed.tally.counts.option_attributes as u64,
        duplicate_attributes: parsed.tally.counts.duplicate_attributes as u64,
        dropped_attributes: parsed.tally.counts.dropped_attributes as u64,
    };
    Ok(Collected {
        entries: parsed.entries,
        counts,
    })
}


/// The search with the caps and the per-message wait injected (production: `search_domain`).
pub fn search_domain_with(
    isolation: &Isolation,
    entry: &TenantEntry,
    password: &SecretString,
    settings: (&Deadlines, &Limits, Caps, Duration),
) -> Result<Collected, SearchOutcome> {
    let (deadlines, limits, caps, page) = settings;
    let bind = bind_request(entry, password, deadlines).map_err(SearchOutcome::Connect)?;
    let request = SearchRequest {
        bind,
        base_dn: entry.base_dn.clone(),
        page_deadline: page,
        limits: wire_limits(limits),
        caps,
    };
    let frame =
        encode_search_frame(&request, password.expose_secret(), serde_json::to_vec).or(Err(SearchOutcome::Connect(ConnectOutcome::ChildFailed)))?;
    let run = ChildLimits {
        deadline: deadlines.total + Duration::from_secs(PARENT_GRACE_SECONDS),
        reply_bytes: reply_cap(limits),
    };
    let bytes = run_frame_bytes(isolation, &run, &frame).map_err(|error| SearchOutcome::Connect(child_outcome(error)))?;
    collected(parse_frames(&bytes, limits)?)
}


/// Searches one tenant's domain in an isolated child: the whole entry list, or one named failure; nothing is partial.
pub fn search_domain(
    isolation: &Isolation,
    entry: &TenantEntry,
    password: &SecretString,
    deadlines: &Deadlines,
    limits: &Limits,
) -> Result<Collected, SearchOutcome> {
    search_domain_with(isolation, entry, password, (deadlines, limits, default_caps(), page_deadline()))
}
