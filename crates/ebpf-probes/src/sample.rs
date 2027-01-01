//! The perf-sample record of the CPU sampling probe, its checked decoder and the bounded per-interval aggregation.

use crate::record::{escape_comm, DecodeError, COMM_BYTES, WORD_BYTES};
use std::collections::BTreeMap;
use std::io::Read;


pub const SAMPLE_RECORD_KIND: u32 = 5;


pub const SAMPLE_HEADER_WORDS: usize = 8;


pub const SAMPLE_IP_BYTES: usize = 8;


pub const SAMPLE_IP_COUNT: usize = 2;


pub const SAMPLE_RECORD_BYTES: usize = SAMPLE_HEADER_WORDS * WORD_BYTES + COMM_BYTES + SAMPLE_IP_COUNT * SAMPLE_IP_BYTES;


pub const SAMPLE_KERNEL_ONLY: u32 = 1;


pub const SAMPLE_NO_USER_IP: u32 = 2;


pub const MAX_SAMPLE_KEYS: usize = 4096;


pub const MAX_KEYS_PER_TGID: usize = 64;


/// Where the sample hit, as the status bits say it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SampleStatus {
    User,
    KernelOnly,
    NoUserIp,
}


#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SampleRecord {
    pub tgid: u32,
    pub tid: u32,
    pub cpu: u32,
    pub monotonic_ns: u64,
    pub status: SampleStatus,
    pub comm: String,
    pub user_ip: u64,
    pub kernel_ip: u64,
}


/// What a sample is counted under; `Overflow` collects the sites of a tgid beyond its own cap.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Site {
    User(u64),
    Kernel,
    NoUserIp,
    Overflow,
}


#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct SampleKey {
    pub tgid: u32,
    pub site: Site,
}


#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SampleLimits {
    pub max_keys: usize,
    pub max_keys_per_tgid: usize,
}


impl Default for SampleLimits {
    fn default() -> Self {
        SampleLimits {
            max_keys: MAX_SAMPLE_KEYS,
            max_keys_per_tgid: MAX_KEYS_PER_TGID,
        }
    }
}


/// One interval of samples; a nonzero `dropped_samples` or a true `cap_reached` must be reported by the caller.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Aggregate {
    pub counts: BTreeMap<SampleKey, u64>,
    pub cap_reached: bool,
    pub dropped_samples: u64,
}


/// Decodes one sample record: exactly 64 bytes (at most that is read, whatever the slice length), kind 5, a zero reserved word, a status that is none or exactly one known bit; the instruction pointers are decoded as written and not judged.
pub fn decode_sample(bytes: &[u8]) -> Result<SampleRecord, DecodeError> {
    let wrong_size = DecodeError::SampleWrongSize { got: bytes.len() };
    let mut rest = bytes;
    let mut words = [[0u8; WORD_BYTES]; SAMPLE_HEADER_WORDS];
    let mut comm = [0u8; COMM_BYTES];
    let mut user_ip = [0u8; SAMPLE_IP_BYTES];
    let mut kernel_ip = [0u8; SAMPLE_IP_BYTES];
    words
        .iter_mut()
        .try_for_each(|word| rest.read_exact(word))
        .and_then(|()| rest.read_exact(&mut comm))
        .and_then(|()| rest.read_exact(&mut user_ip))
        .and_then(|()| rest.read_exact(&mut kernel_ip))
        .map_err(|_| wrong_size)?;
    rest.is_empty().then_some(()).ok_or(wrong_size)?;
    let [kind, tgid, tid, cpu, ns_low, ns_high, status_word, reserved] = words.map(u32::from_le_bytes);
    (kind == SAMPLE_RECORD_KIND)
        .then_some(())
        .ok_or(DecodeError::SampleWrongKind { got: kind })?;
    (reserved == 0).then_some(()).ok_or(DecodeError::SampleReservedSet { got: reserved })?;
    let status = match status_word {
        0 => Ok(SampleStatus::User),
        SAMPLE_KERNEL_ONLY => Ok(SampleStatus::KernelOnly),
        SAMPLE_NO_USER_IP => Ok(SampleStatus::NoUserIp),
        other => Err(DecodeError::SampleUnknownStatus { got: other }),
    }?;
    Ok(SampleRecord {
        tgid,
        tid,
        cpu,
        monotonic_ns: u64::from(ns_low) | (u64::from(ns_high) << u32::BITS),
        status,
        comm: escape_comm(&comm),
        user_ip: u64::from_le_bytes(user_ip),
        kernel_ip: u64::from_le_bytes(kernel_ip),
    })
}


/// The kernel time of a sample record, for the drain decoder; samples must not share the per-second limiter.
pub fn sample_time(record: &SampleRecord) -> u64 {
    record.monotonic_ns
}


/// Counts the samples under `(tgid, site)`: a key already counted always increments; a new key of a tgid already at its own cap goes to that tgid's `Overflow`; a key that would pass the global cap is dropped and reported. The kernel ip is never counted.
pub fn aggregate_samples(aggregate: &mut Aggregate, samples: &[SampleRecord], limits: &SampleLimits) {
    samples.iter().for_each(|record| aggregate_one(aggregate, record, limits));
}


fn aggregate_one(aggregate: &mut Aggregate, record: &SampleRecord, limits: &SampleLimits) {
    let site = match record.status {
        SampleStatus::User => Site::User(record.user_ip),
        SampleStatus::KernelOnly => Site::Kernel,
        SampleStatus::NoUserIp => Site::NoUserIp,
    };
    let own_key = SampleKey { tgid: record.tgid, site };
    let tgid_full = tgid_sites(aggregate, record.tgid) >= limits.max_keys_per_tgid;
    let key = if tgid_full && !aggregate.counts.contains_key(&own_key) {
        SampleKey {
            tgid: record.tgid,
            site: Site::Overflow,
        }
    } else {
        own_key
    };
    let has_room = aggregate.counts.contains_key(&key) || aggregate.counts.len() < limits.max_keys;
    if has_room {
        let count = aggregate.counts.entry(key).or_insert(0);
        *count = count.saturating_add(1);
    } else {
        aggregate.cap_reached = true;
        aggregate.dropped_samples = aggregate.dropped_samples.saturating_add(1);
    }
}


fn tgid_sites(aggregate: &Aggregate, tgid: u32) -> usize {
    let first = SampleKey { tgid, site: Site::User(0) };
    let last = SampleKey { tgid, site: Site::Overflow };
    aggregate.counts.range(first..=last).filter(|(key, _)| key.site != Site::Overflow).count()
}
