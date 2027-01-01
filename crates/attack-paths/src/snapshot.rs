//! The snapshot of one tenant, read once through a stamped handle and judged on the bytes actually parsed: seal, count and capture time.


use crate::error::TenantError;
use crate::input::{is_unchanged, open_stamped, run_mid_read};
use crate::types::MidRead;
use ad_posture::error::SnapshotError;
use ad_posture::limits::Limits;
use ad_posture::model::{Captured, Snapshot};
use ad_posture::snapshot::{bound_hit, keep_raw, malformed, parse_entries, seal_digest, split_seal};
use serde::Deserialize;
use serde_json::value::RawValue;
use std::io::Read;
use std::path::Path;
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime, UtcOffset};


pub const DEFAULT_MAX_SNAPSHOT_AGE_SECONDS: u32 = 172_800;


pub const MIN_SNAPSHOT_AGE_SECONDS: u32 = 3_600;


pub const MAX_SNAPSHOT_AGE_SECONDS: u32 = 2_592_000;


/// A capture time later than the platform clock by more than this is refused (the same skew as the AD inactive-accounts indicator).
pub const SNAPSHOT_CLOCK_SKEW_SECONDS: i64 = 300;


pub const MAX_CAPTURED_YEAR: i32 = 9999;


/// What one tenant requires of its snapshot, and the platform clock of this round.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnapshotPolicy {
    pub require_seal: bool,
    pub max_age_seconds: u32,
    pub now: OffsetDateTime,
}


/// The snapshot as read, and which checks a tenant that does not require the seal went without.
#[derive(Debug, Clone)]
pub struct SnapshotRead {
    pub snapshot: Snapshot,
    pub seal_absent: bool,
    pub captured_absent: bool,
}


#[derive(Deserialize)]
pub struct SealProbe<'a> {
    #[serde(default, borrow, deserialize_with = "keep_raw")]
    pub seal: Option<&'a RawValue>,
}


/// The two top-level tokens the checks read besides the entries; every other key is skipped without being built.
#[derive(Deserialize, Default)]
pub struct CountProbe<'a> {
    #[serde(default, borrow, deserialize_with = "keep_raw")]
    pub count: Option<&'a RawValue>,
    #[serde(default, borrow, deserialize_with = "keep_raw")]
    pub captured: Option<&'a RawValue>,
}


/// The snapshot through a handle opened without following a symlink, read once into one buffer; it is refused when the handle changed while it was read.
pub fn read_snapshot_stable(path: &Path, mid_read: MidRead, policy: &SnapshotPolicy) -> Result<SnapshotRead, TenantError> {
    let limits = Limits::default();
    let name = path.display().to_string();
    let (handle, before) = open_stamped(path, &name)?;
    let mut buffer = Vec::new();
    let read = (&handle).take(limits.max_bytes.saturating_add(1)).read_to_end(&mut buffer);
    run_mid_read(mid_read, path, &name)?;
    is_unchanged(&handle, &before, &name)?.then_some(()).ok_or(TenantError::SnapshotChanged)?;
    read.map_err(SnapshotError::Read)?;
    check_bytes(&buffer, &limits, policy)
}


/// The bytes bound, then the seal, the parse, the count and the age, all over the same buffer.
pub fn check_bytes(buffer: &[u8], limits: &Limits, policy: &SnapshotPolicy) -> Result<SnapshotRead, TenantError> {
    if buffer.len() as u64 > limits.max_bytes {
        Ok(SnapshotRead {
            snapshot: bound_hit("bytes", buffer.len() as u64, limits.max_bytes),
            seal_absent: false,
            captured_absent: false,
        })
    } else {
        check_sealed(buffer, limits, policy)
    }
}


pub fn check_sealed(buffer: &[u8], limits: &Limits, policy: &SnapshotPolicy) -> Result<SnapshotRead, TenantError> {
    let sealed = verify_seal(buffer, policy.require_seal)?;
    let text = std::str::from_utf8(buffer).map_err(SnapshotError::NotUtf8)?;
    refuse_seal_key(text, sealed)?;
    let Captured { snapshot, captured } = parse_entries(buffer, limits)?;
    let probe = probe_of(text)?;
    check_count(&probe, &snapshot, sealed)?;
    let captured_absent = check_captured(&probe, captured.as_deref(), policy)?;
    Ok(SnapshotRead {
        snapshot,
        seal_absent: !sealed,
        captured_absent,
    })
}


/// True when the 82 byte seal suffix is present and the digest of the body matches; a document without it is refused when the seal is required.
pub fn verify_seal(buffer: &[u8], require_seal: bool) -> Result<bool, TenantError> {
    match split_seal(buffer) {
        Some((body, digits)) => (seal_digest(body).as_bytes() == digits)
            .then_some(true)
            .ok_or(TenantError::InputSealMismatch),
        None if require_seal => Err(TenantError::InputUnsealed),
        None => Ok(false),
    }
}


pub fn is_object(text: &str) -> bool {
    text.trim_start().starts_with('{')
}


/// An unsealed document that still holds a top-level `seal` key was sealed by a writer that did not end it right: refused.
pub fn refuse_seal_key(text: &str, sealed: bool) -> Result<(), TenantError> {
    if sealed || !is_object(text) {
        Ok(())
    } else {
        let probe: SealProbe = serde_json::from_str(text).map_err(|source| malformed(&source))?;
        probe.seal.is_none().then_some(()).ok_or(TenantError::InputUnsealed)
    }
}


pub fn probe_of(text: &str) -> Result<CountProbe<'_>, TenantError> {
    if is_object(text) {
        serde_json::from_str(text).map_err(|_refused| TenantError::InputCountMismatch)
    } else {
        Ok(CountProbe::default())
    }
}


/// `count` is required when sealed and optional otherwise; it is a JSON unsigned integer equal to the entries read, unless a bound was hit.
pub fn check_count(probe: &CountProbe<'_>, snapshot: &Snapshot, sealed: bool) -> Result<(), TenantError> {
    match probe.count {
        None if sealed => Err(TenantError::InputCountMismatch),
        None => Ok(()),
        Some(token) => {
            let declared: u64 = serde_json::from_str(token.get()).map_err(|_refused| TenantError::InputCountMismatch)?;
            let found = (snapshot.entries.len() + snapshot.unreadable.len()) as u64;
            if snapshot.bounds.is_empty() && declared != found {
                Err(TenantError::InputCountMismatch)
            } else {
                Ok(())
            }
        }
    }
}


/// True when the capture time is absent and the tenant does not require the seal; any other absent or unreadable one is refused.
pub fn check_captured(probe: &CountProbe<'_>, captured: Option<&str>, policy: &SnapshotPolicy) -> Result<bool, TenantError> {
    match (captured, probe.captured.is_some()) {
        (Some(text), _) => check_age(text, policy).map(|()| false),
        (None, false) if !policy.require_seal => Ok(true),
        (None, _) => Err(TenantError::InputBadCaptured),
    }
}


/// RFC 3339 in UTC years 0 to 9999; older than the age bound is stale (equal is accepted), later than the platform clock plus the skew is from the future.
pub fn check_age(text: &str, policy: &SnapshotPolicy) -> Result<(), TenantError> {
    let parsed = OffsetDateTime::parse(text, &Rfc3339).map_err(|_refused| TenantError::InputBadCaptured)?;
    let utc = parsed.checked_to_offset(UtcOffset::UTC).ok_or(TenantError::InputBadCaptured)?;
    (0..=MAX_CAPTURED_YEAR)
        .contains(&utc.year())
        .then_some(())
        .ok_or(TenantError::InputBadCaptured)?;
    if policy.now - utc > Duration::seconds(i64::from(policy.max_age_seconds)) {
        Err(TenantError::InputStale)
    } else if utc - policy.now > Duration::seconds(SNAPSHOT_CLOCK_SKEW_SECONDS) {
        Err(TenantError::InputFromFuture)
    } else {
        Ok(())
    }
}
