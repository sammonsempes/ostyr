//! One service round: every feed is read or polled, a failed feed is named and never stops the others, then one load.

use crate::budget::Stored;
use crate::config::{FeedConfig, FeedFormat, FeedsFile};
use crate::limits::{MAX_LOGGED_FEED_NAMES, ROUND_HELD_BYTES};
use crate::load::{summarise, LoadSummary};
use crate::model::{Collector, FeedSummary, Merged};
use crate::restrict::restriction_pass;
use crate::run::{ingest, merge_collected, raise_held};
use crate::sample::bounded_text;
use crate::taxii::PollOutcome;
use crate::types::{ClockFn, CursorKey, Cursors, LoadFn, OpenFn, PollFn, StoredFn};
use std::collections::{BTreeMap, BTreeSet};
use time::OffsetDateTime;
use tracing::{info, warn};


/// The fixed class of a round whose stored rows could not be read: no cause text, which may hold server text.
pub const STORED_UNREADABLE: &str = "stored_count_unreadable";


pub const NO_CLICKHOUSE: &str = "the feeds file has no clickhouse section";


/// The injected edges of a round: clock, file reader, TAXII poll and ClickHouse load.
pub struct RoundHooks<'a> {
    pub clock: &'a ClockFn<'a>,
    pub open: &'a OpenFn<'a>,
    pub poll: &'a PollFn<'a>,
    pub load: &'a LoadFn<'a>,
    pub stored: &'a StoredFn<'a>,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoundReport {
    pub feeds: usize,
    pub failed_feeds: Vec<String>,
    pub iocs: usize,
    pub warned: usize,
    pub load: Option<LoadSummary>,
    pub load_error: Option<String>,
}


/// A failed poll is reported in the feed's summary; the cursor advances only through `advanced`, applied after a stored load.
pub fn poll_into(
    feed: &FeedConfig,
    now: OffsetDateTime,
    hooks: &RoundHooks,
    cursors: &Cursors,
    merged: &mut Merged,
    advanced: &mut Cursors,
    stored: &Stored,
) -> FeedSummary {
    let key = cursor_key(feed);
    let cursor = key.as_ref().and_then(|identity| cursors.get(identity)).copied();
    log_new_identity(feed, cursor, cursors);
    match (hooks.poll)(feed, cursor, now) {
        Ok(outcome) => {
            log_early_stop(feed, &outcome);
            let next = outcome.next_added_after;
            let summary = merge_collected(
                Collector {
                    iocs: outcome.iocs,
                    summary: outcome.summary,
                    held_bytes: 0,
                },
                now,
                merged,
                stored,
            );
            if summary.failed.is_none() {
                key.iter().zip(next.iter()).for_each(|(identity, moved)| {
                    advanced.insert(identity.clone(), *moved);
                });
            }
            summary
        }
        Err(failure) => FeedSummary {
            feed: feed.name.clone(),
            failed: Some(failure.to_string()),
            ..FeedSummary::default()
        },
    }
}


/// The whole parsed configuration of a TAXII feed (rendered once), so any reload change to it, the TLP or the TTL included, polls from scratch.
pub fn cursor_key(feed: &FeedConfig) -> Option<CursorKey> {
    feed.taxii.as_ref().map(|_| (feed.name.clone(), format!("{feed:?}")))
}


/// A feed name known under another identity is polled in full, and the log says so.
pub fn log_new_identity(feed: &FeedConfig, cursor: Option<OffsetDateTime>, cursors: &Cursors) {
    let renamed = cursor.is_none() && cursors.keys().any(|(name, ..)| *name == feed.name);
    let name = feed.name.as_str();
    if renamed {
        warn!(name, "intel taxii feed settings changed, polled from scratch");
    }
}


/// A poll cut by `max_pages`, the IOC cap or a refused `next` is named, never silent.
pub fn log_early_stop(feed: &FeedConfig, outcome: &PollOutcome) {
    let (name, pages, more_left, next_refused) = (feed.name.as_str(), outcome.pages, outcome.more_left, outcome.next_refused);
    if more_left || next_refused {
        warn!(name, pages, more_left, next_refused, "intel taxii poll stopped early");
    }
}


/// `reason=count` for each skip reason, fixed keys only: a sample holds feed text and never gets here.
pub fn skips_by_reason(skipped: &BTreeMap<&'static str, u64>) -> String {
    skipped
        .iter()
        .map(|(reason, count)| format!("{reason}={count}"))
        .collect::<Vec<_>>()
        .join(",")
}


pub fn log_feed(summary: &FeedSummary) {
    let skipped: u64 = summary.skipped.values().sum();
    let (feed, parsed, expired, duplicates) = (summary.feed.as_str(), summary.parsed, summary.expired, summary.duplicates);
    match summary.failed.as_deref() {
        Some(reason) => warn!(feed, reason, "intel feed failed"),
        None => info!(feed, parsed, skipped, expired, duplicates, "intel feed read"),
    }
    if let Some(warning) = summary.warning {
        let (unsupported, skips) = (summary.unsupported, skips_by_reason(&summary.skipped));
        warn!(feed, warning, parsed, expired, unsupported, skips, "intel feed warning");
    }
}


/// One line per round: counts, the first failed feed names and the load result; `warn` when anything failed.
pub fn log_round(report: &RoundReport) {
    let (feeds, iocs) = (report.feeds, report.iocs);
    let failed = report.failed_feeds.len();
    let names = report
        .failed_feeds
        .iter()
        .take(MAX_LOGGED_FEED_NAMES)
        .cloned()
        .collect::<Vec<_>>()
        .join(",");
    let load_error = report.load_error.as_deref().unwrap_or("none");
    let (rows, stored, refused, not_canonical) = report.load.as_ref().map_or((0, 0, 0, 0), |load| {
        (
            load.clickhouse_rows_sent,
            load.clickhouse_batches_stored,
            load.clickhouse_batches_failed,
            load.clickhouse_rows_not_canonical,
        )
    });
    let warned = report.warned;
    let counts = format!("feeds={feeds} iocs={iocs} rows={rows} stored={stored} refused={refused} not_canonical={not_canonical}");
    if failed == 0 && report.load_error.is_none() {
        info!(feeds, iocs, rows, stored, warned, "intel round done");
    } else {
        warn!(failed, warned, names, load_error, counts, "intel round failed");
    }
}


pub const STORED_PREFIX: &str = "stored_ioc_";


pub const NO_STORED: Stored = Stored {
    keys: BTreeSet::new(),
    live: 0,
    bytes: 0,
    exceeded: false,
    top: Vec::new(),
    feeds: BTreeMap::new(),
};


/// The feeds left out for the stored bound and the feeds holding the most live rows (any feed of the tenant, the settings' or not), each name bounded.
pub fn log_stored_cap(summaries: &[FeedSummary], stored: &Stored) {
    let left_out = summaries
        .iter()
        .filter(|summary| summary.failed.as_deref().is_some_and(|reason| reason.starts_with(STORED_PREFIX)))
        .take(MAX_LOGGED_FEED_NAMES)
        .map(|summary| bounded_text(&summary.feed))
        .collect::<Vec<_>>();
    let holding = stored
        .top
        .iter()
        .take(MAX_LOGGED_FEED_NAMES)
        .map(|(feed, live)| format!("{}={live}", bounded_text(feed)))
        .collect::<Vec<_>>();
    let (live, bytes, exceeded) = (stored.live, stored.bytes, stored.exceeded);
    if !left_out.is_empty() {
        let names = left_out.join(",");
        let largest = holding.join(",");
        warn!(live, bytes, exceeded, names, largest, "intel feeds left out: stored bound");
    }
}


pub const ROUND_BYTES_PREFIX: &str = "round_ioc_bytes";


/// The feeds left out for the round's held bytes: the bytes kept, the cap and the first feed names, each bounded; numbers and names only.
pub fn log_round_bytes(summaries: &[FeedSummary], held_bytes: u64) {
    let names = summaries
        .iter()
        .filter(|summary| summary.failed.as_deref().is_some_and(|reason| reason.starts_with(ROUND_BYTES_PREFIX)))
        .take(MAX_LOGGED_FEED_NAMES)
        .map(|summary| bounded_text(&summary.feed))
        .collect::<Vec<_>>();
    let cap = ROUND_HELD_BYTES;
    if !names.is_empty() {
        let feeds = names.join(",");
        warn!(held_bytes, cap, feeds, "intel feeds left out: round bytes");
    }
}


/// A round whose stored rows cannot be read touches nothing: no feed is read or polled, nothing is loaded, every cursor stays.
pub fn unreadable_round(config: &FeedsFile) -> RoundReport {
    let report = RoundReport {
        feeds: config.feeds.len(),
        failed_feeds: Vec::new(),
        iocs: 0,
        warned: 0,
        load: None,
        load_error: Some(STORED_UNREADABLE.to_owned()),
    };
    log_round(&report);
    report
}


/// The stored budget first (under the caller's gate), then the round; without a `clickhouse` section the budget is empty and the load is the named failure.
pub fn run_round(config: &FeedsFile, cursors: &mut Cursors, hooks: &RoundHooks) -> RoundReport {
    let now = (hooks.clock)();
    let stored = config
        .clickhouse
        .as_ref()
        .map(|clickhouse| (hooks.stored)(clickhouse, &config.feeds, now))
        .transpose();
    match stored {
        Ok(budget) => run_with(config, cursors, hooks, now, budget.as_ref().unwrap_or(&NO_STORED)),
        Err(_) => unreadable_round(config),
    }
}


/// Every file feed is read once for its restrictions while the round holds nothing, then every feed runs whatever the others did, then one load of the merged IOCs; the TAXII cursors move only when the load stored every batch.
pub fn run_with(config: &FeedsFile, cursors: &mut Cursors, hooks: &RoundHooks, now: OffsetDateTime, stored: &Stored) -> RoundReport {
    let mut merged = Merged::default();
    let mut advanced = Cursors::new();
    let restrictions = restriction_pass(&config.feeds, now, hooks.open, &merged.state);
    let summaries: Vec<FeedSummary> = config
        .feeds
        .iter()
        .zip(restrictions)
        .map(|(feed, first)| {
            if feed.format == FeedFormat::Taxii21 {
                poll_into(feed, now, hooks, cursors, &mut merged, &mut advanced, stored)
            } else {
                ingest(feed, first, now, hooks.open, &mut merged, stored)
            }
        })
        .collect();
    summaries.iter().for_each(log_feed);
    log_stored_cap(&summaries, stored);
    log_round_bytes(&summaries, merged.held_bytes);
    let ioc_count = merged.index.len();
    raise_held(&mut merged.records, merged.held, &merged.state);
    let load = config
        .clickhouse
        .as_ref()
        .map(|clickhouse| summarise(&(hooks.load)(clickhouse, &merged.records, &config.feeds, now)));
    let load_error = load
        .as_ref()
        .map_or_else(|| Some(NO_CLICKHOUSE.to_owned()), |summary| summary.error.clone());
    if load_error.is_none() {
        cursors.extend(advanced);
        let current: Vec<CursorKey> = config.feeds.iter().filter_map(cursor_key).collect();
        cursors.retain(|identity, _| current.contains(identity));
    }
    let report = RoundReport {
        feeds: summaries.len(),
        failed_feeds: summaries
            .iter()
            .filter(|summary| summary.failed.is_some())
            .map(|summary| summary.feed.clone())
            .collect(),
        iocs: ioc_count,
        warned: summaries.iter().filter(|summary| summary.warning.is_some()).count(),
        load,
        load_error,
    };
    log_round(&report);
    report
}
