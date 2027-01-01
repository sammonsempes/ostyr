//! The restriction pass: what each file feed restricts, read before the round keeps any IOC.

use crate::config::{FeedConfig, FeedFormat};
use crate::dedup::is_expired;
use crate::error::{reason_key, EntryError, FeedError};
use crate::formats::parse_feed_into;
use crate::limits::MAX_FEED_FILE_BYTES;
use crate::model::{Collector, Digesting, Ioc, Restrictions, Sink, Tlp};
use crate::run::held_digest;
use crate::types::OpenFn;
use std::hash::RandomState;
use time::OffsetDateTime;


/// Counts every IOC yielded against `cap`, expired and `Clear` ones included, then keeps only the digests of those that restrict.
pub fn record_digests(
    collector: &mut Collector,
    cap: usize,
    digesting: &mut Digesting,
    outcome: Result<Vec<Ioc>, EntryError>,
) -> Result<(), FeedError> {
    let summary = &mut collector.summary;
    match outcome {
        Ok(iocs) => {
            let yielded = summary.parsed.saturating_add(iocs.len() as u64);
            if yielded > cap as u64 {
                Err(FeedError::TooManyIocs(cap))
            } else {
                summary.parsed = yielded;
                let (state, now) = (digesting.state, digesting.now);
                let restricting = iocs
                    .iter()
                    .filter(|ioc| ioc.tlp != Tlp::Clear && !is_expired(ioc, now))
                    .map(|ioc| held_digest(state, ioc.ioc_type, &ioc.value, ioc.tlp));
                digesting.digests.extend(restricting);
                Ok(())
            }
        }
        Err(error) => {
            *summary.skipped.entry(reason_key(&error)).or_insert(0) += 1;
            Ok(())
        }
    }
}


/// One file feed read for its restrictions only: the file cap and the row cap apply, no byte budget, since no IOC is held; the digests gathered before a failure are kept.
pub fn read_restrictions(feed: &FeedConfig, now: OffsetDateTime, open: &OpenFn, state: &RandomState) -> Restrictions {
    let mut digests = Vec::new();
    let mut sink = Sink::Digest(Digesting {
        digests: &mut digests,
        state,
        now,
    });
    let failed = open(&feed.path, MAX_FEED_FILE_BYTES)
        .map_err(FeedError::Io)
        .and_then(|mut reader| parse_feed_into(feed, &mut reader, now, &mut sink))
        .err()
        .map(|failure| failure.to_string());
    Restrictions { digests, failed }
}


/// The restrictions of each feed in settings order; a TAXII feed is polled once, so it has none here.
pub fn restriction_pass(feeds: &[FeedConfig], now: OffsetDateTime, open: &OpenFn, state: &RandomState) -> Vec<Restrictions> {
    feeds
        .iter()
        .map(|feed| {
            if feed.format == FeedFormat::Taxii21 {
                Restrictions::default()
            } else {
                read_restrictions(feed, now, open, state)
            }
        })
        .collect()
}
