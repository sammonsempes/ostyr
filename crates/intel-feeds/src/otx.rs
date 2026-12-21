//! AlienVault OTX `pulses/subscribed` pages: one page object, or a JSON array of pages, read into IOCs.

use crate::config::FeedConfig;
use crate::entry::build_ioc;
use crate::error::{EntryError, FeedError};
use crate::formats::{feed_ioc_cap, flag_empty, list_error, new_collector, opening, read_document, record_bounded, root_value};
use crate::limits::{MAX_OBJECT_BYTES, MAX_OTX_INDICATORS, MAX_OTX_PAGES, MAX_OTX_PULSES, NANOSECOND_DIGITS, OTX_FRACTION_DIGITS};
use crate::model::{Collector, Ioc, RawEntry, Tlp};
use crate::scan::raw_elements;
use crate::timestamp::parse_timestamp;
use crate::types::{Skips, Stamp};
use serde::Deserialize;
use serde_json::value::RawValue;
use std::io::BufRead;
use std::iter::repeat;
use time::format_description::well_known::Rfc3339;
use time::format_description::BorrowedFormatItem;
use time::macros::format_description;
use time::{Duration, OffsetDateTime, PrimitiveDateTime, UtcOffset};


pub const ZONELESS: &[BorrowedFormatItem<'static>] = format_description!("[year]-[month]-[day]T[hour]:[minute]:[second]");


pub const DECIMAL: u32 = 10;


pub const BAD_PAGE: &str = "bad_page";


pub const BAD_PULSE: &str = "bad_pulse";


/// A refused indicator: `Skip` is an expected, counted outcome (no sample), `Entry` is a refusal with a reason and a sample.
#[derive(Debug)]
pub enum Refusal {
    Skip(&'static str),
    Entry(EntryError),
}


impl From<EntryError> for Refusal {
    fn from(error: EntryError) -> Self {
        Refusal::Entry(error)
    }
}


#[derive(Deserialize)]
pub struct Page<'a> {
    #[serde(default, borrow)]
    pub results: Option<&'a RawValue>,
}


/// The pulse fields read; everything else is skipped unmaterialised. `tlp` and `TLP` are separate so that both present is detected.
#[derive(Deserialize)]
pub struct PulseParts<'a> {
    #[serde(default, borrow)]
    pub tlp: Option<&'a RawValue>,
    #[serde(default, borrow, rename = "TLP")]
    pub tlp_upper: Option<&'a RawValue>,
    #[serde(default, borrow)]
    pub modified: Option<&'a RawValue>,
    #[serde(default, borrow)]
    pub more_indicators: Option<&'a RawValue>,
    #[serde(default, borrow)]
    pub indicators: Option<&'a RawValue>,
}


#[derive(Deserialize)]
pub struct IndicatorParts<'a> {
    #[serde(default, borrow)]
    pub indicator: Option<&'a RawValue>,
    #[serde(default, borrow, rename = "type")]
    pub kind: Option<&'a RawValue>,
    #[serde(default, borrow)]
    pub created: Option<&'a RawValue>,
    #[serde(default, borrow)]
    pub expiration: Option<&'a RawValue>,
    #[serde(default, borrow)]
    pub is_active: Option<&'a RawValue>,
}


/// What an imported pulse gives its indicators.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PulseContext {
    pub level: Tlp,
    pub modified: Option<String>,
}


pub struct PulseRead<'a> {
    pub context: PulseContext,
    pub list: Option<&'a RawValue>,
    pub truncated: bool,
}


pub struct Batch<'a> {
    pub context: PulseContext,
    pub indicators: Vec<&'a RawValue>,
}


/// Everything counted before any indicator is read: pulses and indicators against their caps, the pulses left out by reason.
#[derive(Default)]
pub struct Gathered<'a> {
    pub pulses: usize,
    pub indicators: usize,
    pub skips: Skips,
    pub batches: Vec<Batch<'a>>,
}


pub fn count(skips: &mut Skips, reason: &'static str) {
    *skips.entry(reason).or_insert(0) += 1;
}


pub fn bumped<'a>(mut gathered: Gathered<'a>, reason: &'static str) -> Gathered<'a> {
    count(&mut gathered.skips, reason);
    gathered
}


/// One string of at most `MAX_OBJECT_BYTES` of JSON text.
pub fn text_of(raw: &RawValue) -> Result<String, EntryError> {
    if raw.get().len() > MAX_OBJECT_BYTES {
        Err(EntryError::ObjectTooLarge)
    } else {
        serde_json::from_str(raw.get()).map_err(|_not_text| EntryError::BadValue)
    }
}


/// The instant in UTC and its RFC 3339 text; refused when the UTC year leaves 0 to 9999.
pub fn stamped(moment: OffsetDateTime) -> Result<Stamp, EntryError> {
    moment
        .checked_to_offset(UtcOffset::UTC)
        .and_then(|utc| utc.format(&Rfc3339).ok().map(|text| (utc, text)))
        .ok_or(EntryError::OtxTimestamp)
}


/// 1 to `OTX_FRACTION_DIGITS` decimal digits as nanoseconds.
pub fn fraction_nanoseconds(digits: &str) -> Result<u32, EntryError> {
    if (1..=OTX_FRACTION_DIGITS).contains(&digits.len()) {
        digits
            .chars()
            .chain(repeat('0'))
            .take(NANOSECOND_DIGITS)
            .try_fold(0, |total: u32, digit| digit.to_digit(DECIMAL).map(|number| total * DECIMAL + number))
            .ok_or(EntryError::OtxTimestamp)
    } else {
        Err(EntryError::OtxTimestamp)
    }
}


/// `YYYY-MM-DDTHH:MM:SS` and an optional fraction of 1 to `OTX_FRACTION_DIGITS` digits, no zone: UTC.
pub fn zoneless_time(text: &str) -> Result<Stamp, EntryError> {
    let (head, fraction) = text.split_once('.').map_or((text, None), |(whole, digits)| (whole, Some(digits)));
    let nanoseconds = fraction.map_or(Ok(0), fraction_nanoseconds)?;
    PrimitiveDateTime::parse(head, ZONELESS)
        .map_err(|_not_a_time| EntryError::OtxTimestamp)?
        .assume_utc()
        .checked_add(Duration::nanoseconds(i64::from(nanoseconds)))
        .ok_or(EntryError::OtxTimestamp)
        .and_then(stamped)
}


/// A zone (`Z` or an offset) goes through the shared RFC 3339 path; spaces and every other form are refused.
pub fn zoned_time(text: &str) -> Result<Stamp, EntryError> {
    if text.chars().any(char::is_whitespace) {
        Err(EntryError::OtxTimestamp)
    } else {
        parse_timestamp(text).map_err(|_refused| EntryError::OtxTimestamp).and_then(stamped)
    }
}


pub fn otx_time(text: &str) -> Result<Stamp, EntryError> {
    zoneless_time(text).or_else(|_zoneless_failure| zoned_time(text))
}


/// A pulse's TLP; only `white`, `clear` and `green` import, the reason of every other outcome is a fixed counter name.
pub fn level_name(raw: &RawValue) -> Result<Tlp, &'static str> {
    let name = text_of(raw).map(|text| text.to_ascii_lowercase());
    match name.as_deref() {
        Ok("white" | "clear") => Ok(Tlp::Clear),
        Ok("green") => Ok(Tlp::Green),
        Ok("amber") => Err("pulse_tlp_amber"),
        Ok("red") => Err("pulse_tlp_red"),
        _ => Err("pulse_tlp_unknown"),
    }
}


pub fn level_of(parts: &PulseParts) -> Result<Tlp, &'static str> {
    match (parts.tlp, parts.tlp_upper) {
        (Some(_), Some(_)) => Err("pulse_tlp_conflict"),
        (None, None) => Err("pulse_tlp_missing"),
        (Some(raw), None) | (None, Some(raw)) => level_name(raw),
    }
}


/// The pulse's own fields; `Err` is the counter of a pulse that is left out (the page goes on).
pub fn read_pulse(pulse: &RawValue) -> Result<PulseRead<'_>, &'static str> {
    let object = opening(pulse, '{').ok_or(BAD_PULSE)?;
    let parts: PulseParts = serde_json::from_str(object.get()).map_err(|_not_a_pulse| BAD_PULSE)?;
    let level = level_of(&parts)?;
    let modified = parts
        .modified
        .map(|raw| text_of(raw).and_then(|text| otx_time(&text)).map(|(_utc, rfc3339)| rfc3339))
        .transpose()
        .map_err(|_bad_time| "pulse_bad_modified")?;
    let list = parts.indicators.map(|raw| opening(raw, '[').ok_or(BAD_PULSE)).transpose()?;
    Ok(PulseRead {
        context: PulseContext { level, modified },
        list,
        truncated: parts.more_indicators.is_some_and(|raw| raw.get() != "false"),
    })
}


/// The indicators join the count under the room left; over it the whole feed fails and nothing is kept.
pub fn add_pulse<'a>(gathered: Gathered<'a>, pulse: &'a RawValue) -> Result<Gathered<'a>, FeedError> {
    match read_pulse(pulse) {
        Err(reason) => Ok(bumped(gathered, reason)),
        Ok(read) => {
            let room = MAX_OTX_INDICATORS.saturating_sub(gathered.indicators);
            let indicators = read.list.map_or(Ok(Vec::new()), |list| {
                raw_elements(list, room).map_err(|error| list_error(error, FeedError::TooManyObjects))
            })?;
            let with_truncation = if read.truncated { bumped(gathered, "pulse_truncated") } else { gathered };
            let total = with_truncation.indicators + indicators.len();
            let mut batches = with_truncation.batches;
            batches.push(Batch {
                context: read.context,
                indicators,
            });
            Ok(Gathered {
                indicators: total,
                batches,
                ..with_truncation
            })
        }
    }
}


/// The `results` list of one page; `None` for anything that is not a page object with a list.
pub fn page_results(page: &RawValue) -> Option<&RawValue> {
    opening(page, '{')
        .and_then(|object| serde_json::from_str::<Page>(object.get()).ok())
        .and_then(|parsed| parsed.results)
        .and_then(|list| opening(list, '['))
}


pub fn add_page<'a>(gathered: Gathered<'a>, page: &'a RawValue) -> Result<Gathered<'a>, FeedError> {
    match page_results(page) {
        None => Ok(bumped(gathered, BAD_PAGE)),
        Some(results) => {
            let room = MAX_OTX_PULSES.saturating_sub(gathered.pulses);
            let pulses = raw_elements(results, room).map_err(|error| list_error(error, FeedError::TooManyObjects))?;
            let counted = Gathered {
                pulses: gathered.pulses + pulses.len(),
                ..gathered
            };
            pulses.into_iter().try_fold(counted, add_pulse)
        }
    }
}


/// The document is one page, or an array of at most `MAX_OTX_PAGES` pages.
pub fn pages_of(root: &RawValue) -> Result<Vec<&RawValue>, FeedError> {
    if root.get().starts_with('[') {
        raw_elements(root, MAX_OTX_PAGES).map_err(|error| list_error(error, FeedError::TooManyObjects))
    } else {
        Ok(vec![root])
    }
}


/// The IOC type name `build_ioc` understands, or the counter of an unsupported type (the type text is never echoed).
pub fn type_name_of(kind: &str) -> Result<&'static str, &'static str> {
    match kind {
        "IPv4" => Ok("ipv4"),
        "IPv6" => Ok("ipv6"),
        "CIDR" => Ok("cidr"),
        "domain" | "hostname" => Ok("domain"),
        "URL" => Ok("url"),
        "FileHash-MD5" => Ok("md5"),
        "FileHash-SHA1" => Ok("sha1"),
        "FileHash-SHA256" => Ok("sha256"),
        "CVE" => Err("unsupported_cve"),
        "YARA" => Err("unsupported_yara"),
        "FilePath" => Err("unsupported_filepath"),
        "email" => Err("unsupported_email"),
        _ => Err("unsupported_other"),
    }
}


/// The integers 0 and 1 and the booleans only; an absent flag fails closed.
pub fn is_active(raw: Option<&RawValue>) -> Result<bool, EntryError> {
    match raw.map(RawValue::get) {
        Some("1" | "true") => Ok(true),
        Some("0" | "false") => Ok(false),
        _ => Err(EntryError::BadValue),
    }
}


pub fn present(raw: Option<&RawValue>, name: &'static str) -> Result<String, EntryError> {
    text_of(raw.ok_or(EntryError::MissingField(name))?)
}


pub fn optional_time(raw: Option<&RawValue>) -> Result<Option<Stamp>, EntryError> {
    raw.map(|text| text_of(text).and_then(|value| otx_time(&value))).transpose()
}


/// One indicator to its IOC; the pulse's level raises the feed's TLP, never lowers it.
pub fn indicator_iocs(feed: &FeedConfig, now: OffsetDateTime, context: &PulseContext, indicator: &RawValue) -> Result<Vec<Ioc>, Refusal> {
    if indicator.get().len() > MAX_OBJECT_BYTES {
        Err(Refusal::Entry(EntryError::ObjectTooLarge))
    } else {
        let object = opening(indicator, '{').ok_or(EntryError::NotAnObject)?;
        let parts: IndicatorParts = serde_json::from_str(object.get()).map_err(|_not_an_indicator| EntryError::NotAnObject)?;
        let kind = present(parts.kind, "type")?;
        let type_name = type_name_of(&kind).map_err(Refusal::Skip)?;
        if !is_active(parts.is_active)? {
            Err(Refusal::Skip("inactive"))
        } else if optional_time(parts.expiration)?.is_some_and(|(expiry, _text)| expiry <= now) {
            Err(Refusal::Skip("expired"))
        } else {
            let value = present(parts.indicator, "indicator")?;
            let created = optional_time(parts.created)?.map(|(_utc, text)| text);
            let raw = RawEntry {
                value,
                type_name: Some(type_name.to_owned()),
                first_seen: created,
                last_seen: context.modified.clone(),
                ..RawEntry::default()
            };
            let ioc = build_ioc(feed, &raw, now)?;
            Ok(vec![Ioc {
                tlp: ioc.tlp.max(context.level),
                ..ioc
            }])
        }
    }
}


/// Every counted indicator in order, numbered from 1; a skip is counted apart and the other refusals are reported with a sample.
pub fn collect(feed: &FeedConfig, now: OffsetDateTime, byte_cap: u64, gathered: Gathered) -> Result<Collector, FeedError> {
    let mut start = new_collector(feed);
    start.summary.skipped = gathered.skips;
    gathered
        .batches
        .iter()
        .flat_map(|batch| batch.indicators.iter().map(move |indicator| (&batch.context, *indicator)))
        .zip(1..)
        .try_fold(start, |mut collector, ((context, indicator), number)| {
            match indicator_iocs(feed, now, context, indicator) {
                Err(Refusal::Skip(reason)) => {
                    count(&mut collector.summary.skipped, reason);
                    Ok(())
                }
                Err(Refusal::Entry(error)) => record_bounded(&mut collector, feed_ioc_cap(feed.format), byte_cap, number, Err(error)),
                Ok(iocs) => record_bounded(&mut collector, feed_ioc_cap(feed.format), byte_cap, number, Ok(iocs)),
            }
            .map(|()| collector)
        })
}


/// OTX subscribed pulses: counted first (pages, pulses, indicators), then read; a pulse or an indicator is refused alone.
pub fn parse_otx(feed: &FeedConfig, reader: &mut dyn BufRead, now: OffsetDateTime, byte_cap: u64) -> Result<Collector, FeedError> {
    let bytes = read_document(reader)?;
    let pages = pages_of(root_value(&bytes)?)?;
    let gathered = pages.into_iter().try_fold(Gathered::default(), add_page)?;
    collect(feed, now, byte_cap, gathered).map(flag_empty)
}
