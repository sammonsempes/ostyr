use crate::budget::{FeedRoom, Stored};
use crate::config::{FeedConfig, FeedsFile};
use crate::dedup::{insert_ioc, is_expired};
use crate::error::FeedError;
use crate::export::{export_bundle, type_label};
use crate::formats::{parse_feed_within, EMPTY_DOCUMENT};
use crate::limits::{
    COPIES_PER_KEPT_IOC, FEED_HELD_BYTES, MAX_FEED_FILE_BYTES, MAX_READ_ROWS, MAX_ROUND_IOCS, MAX_STORED_IOCS, READ_BYTES_BOUND, ROUND_HELD_BYTES,
    TLP_RANK_BITS, TLP_RANK_MASK,
};
use crate::model::{held_bytes, Collector, FeedSummary, Ioc, IocType, Merged, Restrictions, Tlp};
use crate::store::{replacement_bytes, row_bytes};
use crate::types::{ExportRun, IocIndex, IocKey, OpenFn};
use sha2::{Digest, Sha256};
use std::collections::hash_map::RandomState;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, Metadata, OpenOptions};
use std::hash::BuildHasher;
use std::io::{self, BufRead, Cursor, ErrorKind, Read, Write};
use std::path::Path;
use time::OffsetDateTime;
use tracing::error;


pub const NOT_REGULAR: &str = "the feed file is not a regular file";


pub const TOO_LARGE: &str = "the feed file is larger than the byte cap";


pub const SYMLINK: &str = "the feed file is a symlink";


pub const ROOM_EXCEEDED: &str = "the feed file does not fit the bytes the round has left";


pub const IPV4_HOST_SUFFIX: &str = "/32";


pub const IPV6_HOST_SUFFIX: &str = "/128";


pub const PROC_SELF_FD: &str = "/proc/self/fd";


/// A feed file opened without blocking, judged on the handle: a regular file, read through that handle only; more than the byte cap read is `TOO_LARGE`, more than `room` is `QuotaExceeded`.
pub fn open_file(path: &Path, room: u64) -> io::Result<Box<dyn BufRead>> {
    open_file_with(path, room, File::metadata)
}


/// `inspect` is injected so that a failing inspection can be tested; the size is judged on the handle that is read.
pub fn open_file_with(path: &Path, room: u64, inspect: fn(&File) -> io::Result<Metadata>) -> io::Result<Box<dyn BufRead>> {
    let handle = open_handle(path, inspect)?;
    let metadata = inspect(&handle)?;
    if metadata.len() > MAX_FEED_FILE_BYTES {
        Err(io::Error::new(ErrorKind::InvalidInput, TOO_LARGE))
    } else if metadata.len() > room {
        Err(io::Error::new(ErrorKind::QuotaExceeded, ROOM_EXCEEDED))
    } else {
        read_within_cap(handle, room)
    }
}


/// Reads one byte past the cap so a file grown after the check is refused, never cut inside its last line.
pub fn read_within_cap(handle: File, room: u64) -> io::Result<Box<dyn BufRead>> {
    let mut bytes = Vec::new();
    handle.take(room.min(MAX_FEED_FILE_BYTES).saturating_add(1)).read_to_end(&mut bytes)?;
    let read = bytes.len() as u64;
    if read > MAX_FEED_FILE_BYTES {
        Err(io::Error::new(ErrorKind::InvalidInput, TOO_LARGE))
    } else if read > room {
        Err(io::Error::new(ErrorKind::QuotaExceeded, ROOM_EXCEEDED))
    } else {
        Ok(Box::new(Cursor::new(bytes)))
    }
}


/// The path is opened `O_PATH | O_NOFOLLOW` through rustix (Rust's musl build drops `O_PATH` from `custom_flags`: `O_ACCMODE` includes it there), its type judged on that handle, then reopened through `/proc/self/fd`.
#[cfg(unix)]
pub fn open_handle(path: &Path, inspect: fn(&File) -> io::Result<Metadata>) -> io::Result<File> {
    let flags = rustix::fs::OFlags::PATH | rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::CLOEXEC;
    let anchor = File::from(rustix::fs::open(path, flags, rustix::fs::Mode::empty()).map_err(io::Error::from)?);
    let kind = inspect(&anchor)?.file_type();
    if kind.is_symlink() {
        Err(io::Error::new(ErrorKind::InvalidInput, SYMLINK))
    } else if !kind.is_file() {
        Err(io::Error::new(ErrorKind::InvalidInput, NOT_REGULAR))
    } else {
        let mut options = OpenOptions::new();
        options.read(true);
        std::os::unix::fs::OpenOptionsExt::custom_flags(&mut options, libc::O_NONBLOCK | libc::O_NOCTTY);
        options.open(Path::new(PROC_SELF_FD).join(std::os::fd::AsRawFd::as_raw_fd(&anchor).to_string()))
    }
}


#[cfg(not(unix))]
pub fn open_handle(path: &Path, inspect: fn(&File) -> io::Result<Metadata>) -> io::Result<File> {
    let handle = OpenOptions::new().read(true).open(path)?;
    if inspect(&handle)?.is_file() {
        Ok(handle)
    } else {
        Err(io::Error::new(ErrorKind::InvalidInput, NOT_REGULAR))
    }
}


/// The keys `iocs` would add to `index`: not expired, not yet there, counted once.
pub fn fresh_keys(iocs: &[Ioc], now: OffsetDateTime, index: &IocIndex) -> BTreeSet<IocKey> {
    iocs.iter()
        .filter(|ioc| !is_expired(ioc, now))
        .map(|ioc| (ioc.ioc_type, ioc.value.clone()))
        .filter(|key| !index.contains_key(key))
        .collect()
}


/// A feed that would take the round over `MAX_ROUND_IOCS` merged IOCs is left out whole and named; the index never exceeds the total.
pub fn left_out(feed: &str, reason: &str) -> FeedSummary {
    FeedSummary {
        feed: feed.to_owned(),
        failed: Some(reason.to_owned()),
        ..FeedSummary::default()
    }
}


pub fn is_read_type(ioc_type: IocType) -> bool {
    matches!(ioc_type, IocType::Domain | IocType::Ipv4 | IocType::Ipv6 | IocType::Cidr)
}


/// The read-type keys the RPZ read would return: stored, in the round so far, and in `fresh`; each counted once.
pub fn read_union(stored: &Stored, index: &IocIndex, fresh: &BTreeSet<IocKey>) -> usize {
    let new_keys = index
        .keys()
        .chain(fresh.iter())
        .filter(|(ioc_type, _)| is_read_type(*ioc_type))
        .filter(|key| !stored.keys.contains(*key))
        .count();
    stored.keys.len().saturating_add(new_keys)
}


/// The bytes one IOC adds to the RPZ read reply: nothing for a url or a hash, the feed and version only when its key is already stored, else the whole row; the read row carries the feed of any of its sources, so the widest counts.
pub fn ioc_bytes(stored: &Stored, ioc: &Ioc) -> u64 {
    let (feed, version) = ioc
        .sources
        .iter()
        .max_by_key(|source| replacement_bytes(&source.feed, &source.version))
        .map_or(("", ""), |source| (source.feed.as_str(), source.version.as_str()));
    if !is_read_type(ioc.ioc_type) {
        0
    } else if stored.keys.contains(&(ioc.ioc_type, ioc.value.clone())) {
        replacement_bytes(feed, version)
    } else {
        row_bytes(&ioc.value, feed, version)
    }
}


/// The bytes the feed's fresh read-type keys would add to the read reply, each key once.
pub fn fresh_bytes(stored: &Stored, iocs: &[Ioc], now: OffsetDateTime, index: &IocIndex) -> u64 {
    iocs.iter()
        .filter(|ioc| !is_expired(ioc, now))
        .filter(|ioc| !index.contains_key(&(ioc.ioc_type, ioc.value.clone())))
        .map(|ioc| ((ioc.ioc_type, ioc.value.clone()), ioc_bytes(stored, ioc)))
        .collect::<BTreeMap<IocKey, u64>>()
        .values()
        .sum()
}


/// The bytes the read reply would hold with the stored rows, the round so far and `added`: an upper bound of the real reply.
pub fn union_bytes(stored: &Stored, index: &IocIndex, added: u64) -> u64 {
    index
        .values()
        .map(|ioc| ioc_bytes(stored, ioc))
        .fold(stored.bytes.saturating_add(added), u64::saturating_add)
}


/// The text of a feed left out for the round's held bytes.
pub fn round_bytes_text() -> String {
    format!("round_ioc_bytes: the round would hold more than {ROUND_HELD_BYTES} bytes of IOCs, feed left out")
}


/// The bytes a kept IOC holds in the round: the record and the index copy, and the index key.
pub fn merge_charge(iocs: &[Ioc], now: OffsetDateTime) -> u64 {
    iocs.iter()
        .filter(|ioc| !is_expired(ioc, now))
        .map(|ioc| held_bytes(ioc).saturating_mul(COPIES_PER_KEPT_IOC).saturating_add(ioc.value.len() as u64))
        .fold(0, u64::saturating_add)
}


/// SHA-256 of the type, one space and the value, in lowercase hexadecimal: what `store::digest_statement` makes the server compute.
pub fn row_digest(ioc_type: IocType, value: &str) -> String {
    format!("{:x}", Sha256::digest(format!("{} {value}", type_label(ioc_type))))
}


/// Why a feed may not load under its own share: it already holds more, it sends more rows (repeated values included), or its stored and new values together pass it; numbers only.
pub fn share_refusal(room: &FeedRoom, iocs: &[Ioc], now: OffsetDateTime) -> Option<String> {
    let cap = room.cap;
    let sent: Vec<String> = iocs
        .iter()
        .filter(|ioc| !is_expired(ioc, now))
        .map(|ioc| row_digest(ioc.ioc_type, &ioc.value))
        .collect();
    let rows = sent.len();
    let fresh: BTreeSet<String> = sent.into_iter().filter(|digest| !room.digests.contains(digest)).collect();
    let held = room.digests.len().saturating_add(fresh.len());
    if room.exceeded {
        Some(format!(
            "stored_ioc_feed_cap: the feed already holds more than its max_live_rows of {cap} live rows, feed left out"
        ))
    } else if rows > cap || held > cap {
        Some(format!(
            "stored_ioc_feed_cap: the feed would hold {held} live rows and sends {rows}, its max_live_rows is {cap}, feed left out"
        ))
    } else {
        None
    }
}


/// Why a feed that would add `fresh` keys (`rows` feed records in all with the round's, `added` read bytes, `bytes` held bytes in all with the round's) to the round may not be merged: the table already over its cap, its own `share`, the round total, the held bytes, the stored bounds; stored rows are per feed and value, so the records are counted, not the merged keys.
pub fn refusal(
    stored: &Stored,
    index: &IocIndex,
    fresh: &BTreeSet<IocKey>,
    added: u64,
    rows: usize,
    bytes: u64,
    share: Option<String>,
) -> Option<String> {
    let round = index.len().saturating_add(fresh.len());
    let live = stored.live;
    if stored.exceeded {
        Some(format!(
            "stored_ioc_cap_exceeded: the tenant already holds more than {MAX_READ_ROWS} live read rows ({live} live in all), feed left out"
        ))
    } else if share.is_some() {
        share
    } else if round > MAX_ROUND_IOCS {
        Some(format!(
            "round_ioc_cap: the round would hold more than {MAX_ROUND_IOCS} IOCs, feed left out"
        ))
    } else if bytes > ROUND_HELD_BYTES {
        Some(round_bytes_text())
    } else if read_union(stored, index, fresh) > MAX_READ_ROWS || live.saturating_add(rows) > MAX_STORED_IOCS {
        Some(format!(
            "stored_ioc_cap: {live} live rows stored, the feed would take the tenant past the stored bound, feed left out"
        ))
    } else if union_bytes(stored, index, added) > READ_BYTES_BOUND {
        Some(format!(
            "stored_ioc_bytes: {live} live rows ({} bytes) would take the RPZ read past {READ_BYTES_BOUND} bytes, feed left out",
            stored.bytes
        ))
    } else {
        None
    }
}


/// Drops expired IOCs and counts them, merges the rest into `index` and counts the duplicates, and keeps each one's own record in `records` for the writer (one row per feed and value); a feed over its share, the round, the byte or the stored bound is left out whole, its values kept as keyed digests with their TLP.
pub fn merge_collected(collector: Collector, now: OffsetDateTime, merged: &mut Merged, stored: &Stored) -> FeedSummary {
    let Collector { iocs, mut summary, .. } = collector;
    let rows = merged
        .records
        .len()
        .saturating_add(iocs.iter().filter(|ioc| !is_expired(ioc, now)).count());
    let charge = merge_charge(&iocs, now);
    let index = &merged.index;
    let reason = refusal(
        stored,
        index,
        &fresh_keys(&iocs, now, index),
        fresh_bytes(stored, &iocs, now, index),
        rows,
        merged.held_bytes.saturating_add(charge),
        stored.feeds.get(&summary.feed).and_then(|room| share_refusal(room, &iocs, now)),
    );
    if let Some(text) = reason {
        let state = &merged.state;
        let digests = iocs
            .iter()
            .filter(|ioc| !is_expired(ioc, now))
            .map(|ioc| held_digest(state, ioc.ioc_type, &ioc.value, ioc.tlp));
        merged.held.extend(digests);
        left_out(&summary.feed, &text)
    } else {
        merged.held_bytes = merged.held_bytes.saturating_add(charge);
        iocs.into_iter().for_each(|ioc| {
            if is_expired(&ioc, now) {
                summary.expired += 1;
            } else {
                merged.records.push(ioc.clone());
                if insert_ioc(&mut merged.index, ioc) {
                    summary.duplicates += 1;
                }
            }
        });
        summary
    }
}


/// A host CIDR (`/32` of an IPv4 address, `/128` of an IPv6 one) is its address, as the export's `HOST_KEY` has it; any other value is itself.
pub fn host_key(ioc_type: IocType, value: &str) -> (IocType, &str) {
    let host = value
        .strip_suffix(IPV4_HOST_SUFFIX)
        .filter(|address| !address.contains(':'))
        .map(|address| (IocType::Ipv4, address))
        .or_else(|| value.strip_suffix(IPV6_HOST_SUFFIX).map(|address| (IocType::Ipv6, address)));
    host.filter(|_| ioc_type == IocType::Cidr).unwrap_or((ioc_type, value))
}


/// The per-round keyed digest of a value (a host CIDR and its address share one) with the TLP rank in its low bits; a collision can only raise a TLP, and the key changes each round.
pub fn held_digest(state: &RandomState, ioc_type: IocType, value: &str, tlp: Tlp) -> u64 {
    (state.hash_one(host_key(ioc_type, value)) & !TLP_RANK_MASK) | tlp_rank(tlp)
}


pub fn tlp_rank(tlp: Tlp) -> u64 {
    TLP_BY_RANK.iter().position(|candidate| *candidate == tlp).map_or(0, |rank| rank as u64)
}


pub const TLP_BY_RANK: [Tlp; 5] = [Tlp::Clear, Tlp::Green, Tlp::Amber, Tlp::AmberStrict, Tlp::Red];


/// Sorted in place, one digest per value holding its highest TLP rank.
pub fn settle_held(held: &mut Vec<u64>) {
    held.sort_unstable();
    held.dedup_by(|next, kept| {
        let same = *next >> TLP_RANK_BITS == *kept >> TLP_RANK_BITS;
        if same {
            *kept = *next;
        }
        same
    });
}


/// Raises each record to the highest TLP a left-out feed held for its value; `held` is settled first and freed at the end.
pub fn raise_held(records: &mut [Ioc], mut held: Vec<u64>, state: &RandomState) {
    settle_held(&mut held);
    records.iter_mut().for_each(|ioc| {
        let wanted = held_digest(state, ioc.ioc_type, &ioc.value, Tlp::Clear);
        let at = held.partition_point(|digest| *digest < wanted);
        let restricting = held
            .get(at)
            .filter(|digest| **digest >> TLP_RANK_BITS == wanted >> TLP_RANK_BITS)
            .and_then(|digest| TLP_BY_RANK.get((*digest & TLP_RANK_MASK) as usize));
        if let Some(held_tlp) = restricting {
            ioc.tlp = ioc.tlp.max(*held_tlp);
        }
    });
}


/// A feed that cannot be read is reported in its summary and does not stop the others; one that failed its restriction pass is not read again, and what that pass gathered still restricts.
pub fn ingest(feed: &FeedConfig, first: Restrictions, now: OffsetDateTime, open: &OpenFn, merged: &mut Merged, stored: &Stored) -> FeedSummary {
    if let Some(reason) = first.failed {
        merged.held.extend(first.digests);
        skipped_feed(feed, &reason)
    } else {
        ingest_within(feed, first.digests, now, open, merged, stored, (ROUND_HELD_BYTES, FEED_HELD_BYTES))
    }
}


/// A file feed read without error that gave no live IOC says so, whatever its format: never a silent empty round.
pub fn flag_empty(mut summary: FeedSummary) -> FeedSummary {
    if summary.failed.is_none() && summary.parsed == summary.expired {
        summary.warning = Some(EMPTY_DOCUMENT);
    }
    summary
}


/// `ingest` under the byte caps `(round, feed)`: the file may take the room the round has left, the collector what the file leaves; a feed that fails before `merge_collected` leaves its restriction pass's `digests` in `Merged.held`.
pub fn ingest_within(
    feed: &FeedConfig,
    digests: Vec<u64>,
    now: OffsetDateTime,
    open: &OpenFn,
    merged: &mut Merged,
    stored: &Stored,
    caps: (u64, u64),
) -> FeedSummary {
    let (round_cap, feed_cap) = caps;
    let room = round_cap.saturating_sub(merged.held_bytes);
    let shared = merged.held_bytes > 0;
    match open(&feed.path, room).map_err(FeedError::Io).and_then(|mut reader| {
        let file_bytes = reader.fill_buf()?.len() as u64;
        parse_feed_within(feed, &mut reader, now, room.saturating_sub(file_bytes).min(feed_cap))
    }) {
        Ok(collector) => flag_empty(merge_collected(collector, now, merged, stored)),
        Err(failure) => {
            merged.held.extend(digests);
            if over_room(&failure, shared, feed_cap) {
                left_out_for_bytes(feed)
            } else {
                skipped_feed(feed, &failure.to_string())
            }
        }
    }
}


/// The failure is the round's room, not the feed's own cap: a file over the room, or a collector stopped below the feed cap in a round that already holds IOCs.
pub fn over_room(failure: &FeedError, shared: bool, feed_cap: u64) -> bool {
    match failure {
        FeedError::Io(error) => error.kind() == ErrorKind::QuotaExceeded,
        FeedError::TooManyHeldBytes(cap) => shared && *cap < feed_cap,
        _ => false,
    }
}


/// The feed cannot be used: named, logged, none of it kept.
pub fn skipped_feed(feed: &FeedConfig, reason: &str) -> FeedSummary {
    error!(feed = feed.name, failure = reason, "feed skipped");
    left_out(&feed.name, reason)
}


/// The feed does not fit what the round has left: named, logged, none of it kept.
pub fn left_out_for_bytes(feed: &FeedConfig) -> FeedSummary {
    let reason = round_bytes_text();
    error!(feed = feed.name, reason, "feed left out");
    left_out(&feed.name, &reason)
}


/// One JSON object per line, in (type, value) order.
pub fn write_iocs(index: &IocIndex, out: &mut dyn Write) -> io::Result<()> {
    index.values().try_for_each(|ioc| {
        serde_json::to_writer(&mut *out, ioc)?;
        writeln!(out)
    })
}


/// Parses every feed and deduplicates across feeds; no restriction pass, so what a left-out feed restricts is ignored here.
pub fn collect_feeds(config: &FeedsFile, now: OffsetDateTime, open: &OpenFn) -> (IocIndex, Vec<FeedSummary>) {
    let mut merged = Merged::default();
    let stored = Stored::default();
    let summaries = config
        .feeds
        .iter()
        .map(|feed| ingest(feed, Restrictions::default(), now, open, &mut merged, &stored))
        .collect();
    (merged.index, summaries)
}


/// Parses every feed, deduplicates across feeds, then streams the normalised IOCs to `out`.
pub fn run_feeds(config: &FeedsFile, now: OffsetDateTime, open: &OpenFn, out: &mut dyn Write) -> io::Result<Vec<FeedSummary>> {
    let (index, summaries) = collect_feeds(config, now, open);
    write_iocs(&index, out)?;
    Ok(summaries)
}


/// The normalised IOCs as a STIX 2.1 bundle under the configured export policy.
pub fn export_feeds(config: &FeedsFile, now: OffsetDateTime, open: &OpenFn, out: &mut dyn Write) -> io::Result<ExportRun> {
    let (index, summaries) = collect_feeds(config, now, open);
    let exported = export_bundle(&index, &config.export, out)?;
    Ok((summaries, exported))
}
