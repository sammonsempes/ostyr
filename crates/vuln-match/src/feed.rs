//! OSV archive loader: checksum, sequential bounded zip reading, per-source licences.

use crate::error::FeedError;
use crate::fleet::restrict_to_fleet;
use crate::limits::{
    CENTRAL_SIGNATURE, DESCRIPTOR_FLAG, DESCRIPTOR_LENGTHS, DESCRIPTOR_SIGNATURE, ENCRYPTED_FLAG, EOCD_SIGNATURE, LOCAL_COMPRESSED_AT,
    LOCAL_EXTRA_AT, LOCAL_FIXED_BYTES, LOCAL_FLAGS_AT, LOCAL_METHOD_AT, LOCAL_NAME_AT, LOCAL_SIGNATURE, LOCAL_UNCOMPRESSED_AT, MAGIC_BYTES,
    MAX_ARCHIVE_BYTES, MAX_ARCHIVE_ENTRIES, MAX_COMPRESSION_RATIO, MAX_ENTRY_BYTES, MAX_INFLATED_BYTES, MAX_LOGGED_NAME_CHARS,
    MAX_REPORTED_BAD_ENTRIES, MAX_RETAINED_ITEMS, MAX_TOTAL_BYTES, METHOD_DEFLATED, METHOD_STORED, RATIO_FLOOR_BYTES, ZIP64_EOCD_SIGNATURE,
};
use crate::model::{Event, FeedLimits, FeedReport, FeedSettings, FleetNames, Hashed, LoadedRecord, LocalHeader, OsvRecord, Range, ScanState};
use crate::osv::parse_record;
use crate::types::{EntryContent, FeedStream, StopProbe};
use flate2::bufread::DeflateDecoder;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs::File;
use std::io::{BufReader, ErrorKind, Read};
use std::path::Path;
use tracing::warn;


pub fn default_limits() -> FeedLimits {
    FeedLimits {
        max_archive_bytes: MAX_ARCHIVE_BYTES,
        max_entries: MAX_ARCHIVE_ENTRIES,
        max_entry_bytes: MAX_ENTRY_BYTES,
        max_total_bytes: MAX_TOTAL_BYTES,
        max_inflated_bytes: MAX_INFLATED_BYTES,
        max_ratio: MAX_COMPRESSION_RATIO,
        ratio_floor_bytes: RATIO_FLOOR_BYTES,
        max_retained_items: MAX_RETAINED_ITEMS,
    }
}


/// A probe that is never set: its sender is gone and the value stays false.
pub fn idle_probe() -> StopProbe {
    tokio::sync::watch::channel(false).1
}


pub fn load_feed(path: &Path, settings: &FeedSettings, limits: &FeedLimits, names: &FleetNames) -> Result<FeedReport, FeedError> {
    load_feed_reader(File::open(path)?, settings, limits, names)
}


pub fn load_feed_reader<Source: Read>(
    mut reader: Source,
    settings: &FeedSettings,
    limits: &FeedLimits,
    names: &FleetNames,
) -> Result<FeedReport, FeedError> {
    load_feed_stream(&mut reader, settings, limits, &idle_probe(), names)
}


impl<Source: Read> Read for Hashed<Source> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let count = self.inner.read(buffer)?;
        self.hasher.update(buffer.split_at(count).0);
        self.count += count as u64;
        Ok(count)
    }
}


/// Streams the archive, drains it to EOF through the hasher, and publishes nothing before the whole-file digest matches.
pub fn load_feed_stream(
    reader: &mut dyn Read,
    settings: &FeedSettings,
    limits: &FeedLimits,
    stop: &StopProbe,
    names: &FleetNames,
) -> Result<FeedReport, FeedError> {
    (!settings.allowed_licences.is_empty())
        .then_some(())
        .ok_or(FeedError::NoAllowedLicences)?;
    let capped = reader.take(limits.max_archive_bytes.saturating_add(1));
    let mut input: FeedStream = BufReader::new(Hashed {
        inner: capped,
        hasher: Sha256::new(),
        count: 0,
    });
    let walked = (0..=limits.max_entries).try_fold(ScanState::default(), |state, _| {
        scan_step(&mut input, settings, limits, stop, names, state)
    });
    let drained = match &walked {
        Err(FeedError::Stopped) => Ok(0),
        _ => std::io::copy(&mut input, &mut std::io::sink()),
    };
    let finished = input.into_inner();
    let actual = format!("{:x}", finished.hasher.finalize());
    let expected = settings.sha256.trim();
    if let Err(FeedError::Stopped) = &walked {
        Err(FeedError::Stopped)
    } else if finished.count > limits.max_archive_bytes {
        Err(FeedError::ArchiveTooLarge {
            max: limits.max_archive_bytes,
        })
    } else if let Err(error) = drained {
        Err(FeedError::Io(error))
    } else if !actual.eq_ignore_ascii_case(expected) {
        Err(FeedError::ChecksumMismatch {
            expected: settings.sha256.clone(),
            actual,
        })
    } else {
        walked.map(|state| conclude(state, settings, names))
    }
}


/// Runs only after the digest matched: the bad entries named and the unmatched ecosystems.
fn conclude(state: ScanState, settings: &FeedSettings, names: &FleetNames) -> FeedReport {
    state
        .report
        .bad_entry_names
        .iter()
        .for_each(|name| warn!(entry = ?name, "skipped an unparsable feed entry"));
    let unmatched_ecosystems = settings
        .ecosystems
        .iter()
        .filter(|name| !state.matched.contains(*name))
        .cloned()
        .collect();
    FeedReport {
        unmatched_ecosystems,
        fleet_names: names.pairs,
        ..state.report
    }
}


/// Reads exactly `length` bytes, never allocating more than the stream delivers.
pub fn take_bytes(input: &mut dyn Read, length: usize) -> Result<Vec<u8>, FeedError> {
    let mut bytes = Vec::new();
    input.take(length as u64).read_to_end(&mut bytes)?;
    (bytes.len() == length).then_some(bytes).ok_or(FeedError::Truncated)
}


/// Reads and drops exactly `length` bytes.
pub fn skip_bytes(input: &mut dyn Read, length: u64) -> Result<(), FeedError> {
    let skipped = std::io::copy(&mut input.take(length), &mut std::io::sink())?;
    (skipped == length).then_some(()).ok_or(FeedError::Truncated)
}


fn field<const WIDTH: usize>(bytes: &[u8], at: usize) -> Result<[u8; WIDTH], FeedError> {
    bytes
        .get(at..)
        .and_then(|rest| rest.first_chunk::<WIDTH>().copied())
        .ok_or(FeedError::Truncated)
}


/// Fields of a local header; nothing is read from the central directory.
pub fn parse_local(fixed: &[u8]) -> Result<LocalHeader, FeedError> {
    Ok(LocalHeader {
        flags: u16::from_le_bytes(field(fixed, LOCAL_FLAGS_AT)?),
        method: u16::from_le_bytes(field(fixed, LOCAL_METHOD_AT)?),
        compressed: u32::from_le_bytes(field(fixed, LOCAL_COMPRESSED_AT)?) as usize,
        uncompressed: u32::from_le_bytes(field(fixed, LOCAL_UNCOMPRESSED_AT)?) as usize,
        name_len: u16::from_le_bytes(field(fixed, LOCAL_NAME_AT)?) as usize,
        extra_len: u16::from_le_bytes(field(fixed, LOCAL_EXTRA_AT)?) as usize,
    })
}


fn read_magic(input: &mut dyn Read) -> Result<[u8; MAGIC_BYTES], FeedError> {
    field::<MAGIC_BYTES>(&take_bytes(input, MAGIC_BYTES)?, 0)
}


fn scan_step(
    input: &mut FeedStream,
    settings: &FeedSettings,
    limits: &FeedLimits,
    stop: &StopProbe,
    names: &FleetNames,
    mut state: ScanState,
) -> Result<ScanState, FeedError> {
    if state.done {
        Ok(state)
    } else {
        (!*stop.borrow()).then_some(()).ok_or(FeedError::Stopped)?;
        let magic = match state.pending.take() {
            Some(known) => known,
            None => read_magic(input)?,
        };
        if magic == LOCAL_SIGNATURE {
            scan_entry(input, settings, limits, names, state)
        } else if [CENTRAL_SIGNATURE, EOCD_SIGNATURE, ZIP64_EOCD_SIGNATURE].contains(&magic) {
            state.done = true;
            Ok(state)
        } else {
            Err(FeedError::BadHeader)
        }
    }
}


/// Every element a record keeps in memory: aliases, affected entries, ranges, versions and events.
pub fn retained_items(record: &OsvRecord) -> u64 {
    let affected: usize = record
        .affected
        .iter()
        .map(|entry| 1 + entry.versions.len() + entry.ranges.iter().map(|range| 1 + range.events.len()).sum::<usize>())
        .sum();
    (record.aliases.len() + record.upstream.len() + affected) as u64
}


/// The string bytes a kept record holds on the heap: id, aliases, upstream, package names, versions, range kinds and event values.
pub fn retained_bytes(record: &OsvRecord) -> u64 {
    let events = |range: &Range| range.kind.len() + range.events.iter().map(event_bytes).sum::<usize>();
    let affected: usize = record
        .affected
        .iter()
        .map(|entry| {
            entry.package.ecosystem.len()
                + entry.package.name.len()
                + entry.versions.iter().map(String::len).sum::<usize>()
                + entry.ranges.iter().map(events).sum::<usize>()
        })
        .sum();
    (record.id.len() + record.aliases.iter().map(String::len).sum::<usize>() + record.upstream.iter().map(String::len).sum::<usize>() + affected)
        as u64
}


/// Length of the string an event carries, whatever its kind.
pub fn event_bytes(event: &Event) -> usize {
    match event {
        Event::Introduced(text) | Event::Fixed(text) | Event::LastAffected(text) | Event::Limit(text) => text.len(),
    }
}


/// True when the setting names the entry's ecosystem; an entry without a release (`Debian`) serves every release of its family.
pub fn ecosystem_selected(ecosystems: &[String], entry_ecosystem: &str) -> bool {
    ecosystems
        .iter()
        .any(|selected| selected == entry_ecosystem || selected.split(':').next() == Some(entry_ecosystem))
}


/// The record with only the affected entries of the selected ecosystems; `None` when none is left. An empty selection keeps everything.
pub fn restrict_to_ecosystems(record: OsvRecord, ecosystems: &[String]) -> Option<OsvRecord> {
    if ecosystems.is_empty() {
        Some(record)
    } else {
        let affected: Vec<_> = record
            .affected
            .into_iter()
            .filter(|entry| ecosystem_selected(ecosystems, &entry.package.ecosystem))
            .collect();
        (!affected.is_empty()).then_some(OsvRecord { affected, ..record })
    }
}


/// Adds the selected names that equal an entry's ecosystem exactly, so a name matching no entry can be reported.
pub fn note_matched(matched: &mut BTreeSet<String>, ecosystems: &[String], record: &OsvRecord) {
    let found: BTreeSet<&String> = record
        .affected
        .iter()
        .map(|entry| &entry.package.ecosystem)
        .filter(|ecosystem| ecosystems.contains(ecosystem))
        .collect();
    matched.extend(found.into_iter().cloned());
}


/// The record with every vector cut to its length: the feed is held for the whole run and growth slack was measured at up to twice the items.
pub fn shrink_record(mut record: OsvRecord) -> OsvRecord {
    record.aliases.shrink_to_fit();
    record.upstream.shrink_to_fit();
    record.affected.iter_mut().for_each(|entry| {
        entry.versions.shrink_to_fit();
        entry.ranges.iter_mut().for_each(|range| range.events.shrink_to_fit());
        entry.ranges.shrink_to_fit();
    });
    record.affected.shrink_to_fit();
    record
}


pub fn is_safe_name(raw: &[u8]) -> bool {
    let name = String::from_utf8_lossy(raw);
    let drive = raw.get(1) == Some(&b':');
    !name.chars().any(char::is_control) && !drive && !name.starts_with(['/', '\\']) && !name.split(['/', '\\']).any(|part| part == "..")
}


/// Licence of the longest configured id prefix matching the record id, if any.
pub fn licence_of(settings: &FeedSettings, record_id: &str) -> Option<String> {
    settings
        .prefix_licences
        .iter()
        .filter(|(prefix, _)| record_id.starts_with(prefix.as_str()))
        .max_by_key(|(prefix, _)| prefix.len())
        .map(|(_, licence)| licence.clone())
}


/// Bytes the stream has delivered to its reader so far, the buffered ones excluded.
pub fn position(input: &FeedStream) -> u64 {
    input.get_ref().count - input.buffer().len() as u64
}


/// An inflate that ran into the end of its source is a cut archive when the source really ended; otherwise the stream itself is bad.
fn inflate_error(error: std::io::Error, source_ended: bool) -> FeedError {
    if source_ended && error.kind() == ErrorKind::UnexpectedEof {
        FeedError::Truncated
    } else {
        FeedError::Io(error)
    }
}


/// Inflates from the front of the source, at most `cap` bytes.
fn inflate(source: &mut dyn std::io::BufRead, cap: u64) -> std::io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    DeflateDecoder::new(source).take(cap).read_to_end(&mut bytes)?;
    Ok(bytes)
}


/// Skips the data descriptor after a deflate stream and returns the known record that follows it, which the stream cannot give back.
fn skip_descriptor(input: &mut FeedStream) -> Result<[u8; MAGIC_BYTES], FeedError> {
    let lead = if read_magic(input)? == DESCRIPTOR_SIGNATURE { MAGIC_BYTES } else { 0 };
    let (_, found) = DESCRIPTOR_LENGTHS.iter().map(|width| width + lead).try_fold(
        (MAGIC_BYTES, None),
        |(read, found): (usize, Option<[u8; MAGIC_BYTES]>), length| -> Result<_, FeedError> {
            if found.is_some() {
                Ok((read, found))
            } else {
                skip_bytes(input, (length - read) as u64)?;
                let next = read_magic(input)?;
                let known = [LOCAL_SIGNATURE, CENTRAL_SIGNATURE, EOCD_SIGNATURE, ZIP64_EOCD_SIGNATURE].contains(&next);
                Ok((length + MAGIC_BYTES, known.then_some(next)))
            }
        },
    )?;
    found.ok_or(FeedError::BadDescriptor)
}


/// A descriptor the archive ends inside is a bad descriptor; a failing source stays an I/O error.
fn skip_descriptor_or_bad(input: &mut FeedStream) -> Result<[u8; MAGIC_BYTES], FeedError> {
    skip_descriptor(input).map_err(|error| match error {
        FeedError::Truncated => FeedError::BadDescriptor,
        other => other,
    })
}


/// Content of one entry and the compressed bytes it really occupied; the sizes of the local header are never trusted.
fn read_content(input: &mut FeedStream, header: &LocalHeader, name: &str, limits: &FeedLimits) -> Result<EntryContent, FeedError> {
    let unsupported = || FeedError::UnsupportedMethod { name: name.to_string() };
    (header.flags & ENCRYPTED_FLAG == 0).then_some(()).ok_or_else(unsupported)?;
    let cap = limits.max_entry_bytes.saturating_add(1);
    let descriptor = header.flags & DESCRIPTOR_FLAG != 0;
    let (bytes, consumed) = match (header.method, descriptor) {
        (METHOD_STORED, false) => {
            let mut section = input.by_ref().take(header.compressed as u64);
            let mut data = Vec::new();
            section.by_ref().take(cap).read_to_end(&mut data)?;
            let left = section.limit();
            skip_bytes(input, left)?;
            (data, header.compressed as u64)
        }
        (METHOD_DEFLATED, false) => {
            let mut section = input.by_ref().take(header.compressed as u64);
            let inflated = inflate(&mut section, cap);
            let left = section.limit();
            let data = inflated.map_err(|error| inflate_error(error, left > 0))?;
            skip_bytes(input, left)?;
            (data, header.compressed as u64 - left)
        }
        (METHOD_DEFLATED, true) => {
            let before = position(input);
            let data = inflate(input, cap).map_err(|error| inflate_error(error, true))?;
            (data, position(input) - before)
        }
        _ => Err(unsupported())?,
    };
    (bytes.len() as u64 <= limits.max_entry_bytes)
        .then_some(())
        .ok_or(FeedError::EntryTooLarge {
            name: name.to_string(),
            max: limits.max_entry_bytes,
        })?;
    let next = if descriptor { Some(skip_descriptor_or_bad(input)?) } else { None };
    Ok((bytes, consumed, next))
}


fn scan_entry(
    input: &mut FeedStream,
    settings: &FeedSettings,
    limits: &FeedLimits,
    names: &FleetNames,
    mut state: ScanState,
) -> Result<ScanState, FeedError> {
    (state.entries < limits.max_entries).then_some(()).ok_or(FeedError::TooManyEntries {
        count: state.entries as u64 + 1,
        max: limits.max_entries,
    })?;
    let header = parse_local(&take_bytes(input, LOCAL_FIXED_BYTES)?)?;
    let raw_name = take_bytes(input, header.name_len)?;
    skip_bytes(input, header.extra_len as u64)?;
    let name: String = String::from_utf8_lossy(&raw_name).chars().take(MAX_LOGGED_NAME_CHARS).collect();
    is_safe_name(&raw_name)
        .then_some(())
        .ok_or(FeedError::UnsafeName { name: name.clone() })?;
    state.entries += 1;
    if raw_name.ends_with(b"/") {
        (header.compressed == 0 && header.uncompressed == 0)
            .then_some(())
            .ok_or(FeedError::DirectoryEntryWithData { name })?;
        Ok(state)
    } else {
        let (bytes, consumed, next) = read_content(input, &header, &name, limits)?;
        state.pending = next;
        let size = bytes.len() as u64;
        let over_ratio = size > limits.ratio_floor_bytes && size > limits.max_ratio.saturating_mul(consumed.max(1));
        (!over_ratio).then_some(()).ok_or(FeedError::RatioExceeded {
            name: name.clone(),
            max: limits.max_ratio,
        })?;
        state.inflated = state.inflated.saturating_add(size);
        (state.inflated <= limits.max_inflated_bytes)
            .then_some(())
            .ok_or(FeedError::InflatedTooLarge {
                max: limits.max_inflated_bytes,
            })?;
        let parsed = String::from_utf8(bytes).ok().and_then(|text| parse_record(&text).ok());
        parsed
            .iter()
            .for_each(|record| note_matched(&mut state.matched, &settings.ecosystems, record));
        match parsed {
            Some(record) => match restrict_to_ecosystems(record, &settings.ecosystems) {
                Some(selected) => match restrict_to_fleet(selected, names) {
                    Some(run) => keep_licensed(settings, limits, &mut state, run)?,
                    None => state.report.dropped_by_fleet += 1,
                },
                None => state.report.dropped_by_ecosystem += 1,
            },
            None => {
                state.report.bad_entries += 1;
                if state.report.bad_entry_names.len() < MAX_REPORTED_BAD_ENTRIES {
                    state.report.bad_entry_names.push(name);
                }
            }
        }
        Ok(state)
    }
}


/// Charges the bytes and items the kept record holds (never the entry's inflated size) after the ecosystem selection, then keeps the record when its licence is allowed.
fn keep_licensed(settings: &FeedSettings, limits: &FeedLimits, state: &mut ScanState, record: OsvRecord) -> Result<(), FeedError> {
    let report = &mut state.report;
    match licence_of(settings, &record.id).filter(|licence| settings.allowed_licences.contains(licence)) {
        Some(licence) => {
            state.total = state.total.saturating_add(retained_bytes(&record));
            (state.total <= limits.max_total_bytes)
                .then_some(())
                .ok_or(FeedError::TotalTooLarge { max: limits.max_total_bytes })?;
            report.retained_items = report.retained_items.saturating_add(retained_items(&record));
            (report.retained_items <= limits.max_retained_items)
                .then_some(())
                .ok_or(FeedError::TooManyRetained {
                    max: limits.max_retained_items,
                })?;
            report.records.push(LoadedRecord {
                record: shrink_record(record),
                licence,
            });
        }
        None => report.dropped_by_licence += 1,
    }
    Ok(())
}
