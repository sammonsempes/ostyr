#![cfg(unix)]


#[path = "support/types.rs"]
mod types;


use ad_posture::limits::Limits as SnapshotLimits;
use ad_posture::snapshot::{seal_digest, sealed_snapshot};
use attack_paths::ad::node_id;
use attack_paths::error::TenantError;
use attack_paths::model::Limits;
use attack_paths::serve::{compute, compute_with, failure_class};
use attack_paths::settings::TenantEntry;
use attack_paths::snapshot::{check_bytes, read_snapshot_stable, SnapshotPolicy, SnapshotRead, SNAPSHOT_CLOCK_SKEW_SECONDS};
use attack_paths::tags::sealed_text;
use std::fs;
use std::io;
use std::path::Path;
use tempfile::tempdir;
use time::{Duration, OffsetDateTime};
use types::TestResult;


const NOW_UNIX: i64 = 1_800_000_000;


const MAX_AGE: u32 = 3_600;


const ENTRIES: usize = 40;


const SPLICE_STEP: usize = 7;


const HALF: usize = 2;


const ENTRY_PROBE: &[u8] = b"u17";


const SEAL_DIGITS: usize = 64;


const MARKER: &str = "LEAKED-MARKER-9f3a";


const PAIR: usize = 2;


const TIGHT_ENTRIES: usize = 5;


const TIGHT_BYTES: u64 = 100;


const INVALID_UTF8: &[u8] = b"\xff\xfe";


const LIMITS: Limits = Limits {
    max_depth: 8,
    max_paths: 100,
};


fn now() -> Result<OffsetDateTime, Box<dyn std::error::Error>> {
    Ok(OffsetDateTime::from_unix_timestamp(NOW_UNIX)?)
}


fn policy(require_seal: bool) -> Result<SnapshotPolicy, Box<dyn std::error::Error>> {
    Ok(SnapshotPolicy {
        require_seal,
        max_age_seconds: MAX_AGE,
        now: now()?,
    })
}


fn stamp(offset_seconds: i64) -> Result<String, Box<dyn std::error::Error>> {
    let moment = now()? + Duration::seconds(offset_seconds);
    let (year, month, day) = (moment.year(), u8::from(moment.month()), moment.day());
    let (hour, minute, second) = (moment.hour(), moment.minute(), moment.second());
    Ok(format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z"))
}


fn entries_text(count: usize) -> String {
    let items: Vec<String> = (0..count)
        .map(|index| format!("{{\"distinguishedName\":\"CN=u{index},DC=lab\",\"objectClass\":[\"user\"]}}"))
        .collect();
    format!("[{}]", items.join(","))
}


fn body_with(captured: &str, count: &str, entries: usize) -> String {
    format!("{{\"captured\":\"{captured}\",\"count\":{count},\"entries\":{}", entries_text(entries))
}


fn sealed(captured: &str, count: &str, entries: usize) -> Vec<u8> {
    sealed_snapshot(body_with(captured, count, entries).as_bytes())
}


fn good() -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    Ok(sealed(&stamp(0)?, &ENTRIES.to_string(), ENTRIES))
}


fn check(bytes: &[u8], require_seal: bool) -> Result<SnapshotRead, TenantError> {
    check_bytes(
        bytes,
        &SnapshotLimits::default(),
        &policy(require_seal).map_err(|_refused| TenantError::InputStale)?,
    )
}


fn refused(bytes: &[u8], require_seal: bool) -> Result<TenantError, Box<dyn std::error::Error>> {
    check(bytes, require_seal).err().ok_or_else(|| "the snapshot was accepted".into())
}


#[test]
fn a_valid_sealed_snapshot_is_accepted_whatever_the_setting() -> TestResult {
    [true, false].iter().try_for_each(|require| -> TestResult {
        let read = check(&good()?, *require)?;
        assert_eq!(read.snapshot.entries.len(), ENTRIES);
        assert!(!read.seal_absent && !read.captured_absent);
        Ok(())
    })
}


#[test]
fn a_document_cut_at_any_byte_offset_is_never_accepted() -> TestResult {
    let whole = good()?;
    (0..whole.len()).try_for_each(|length| -> TestResult {
        let cut = whole.get(..length).ok_or("cut")?;
        [true, false].iter().try_for_each(|require| -> TestResult {
            assert!(check(cut, *require).is_err(), "length {length} require {require}");
            Ok(())
        })
    })
}


#[test]
fn one_flipped_byte_inside_an_entry_is_a_seal_mismatch_even_when_the_seal_is_optional() -> TestResult {
    let mut flipped = good()?;
    let position = flipped
        .windows(ENTRY_PROBE.len())
        .position(|window| window == ENTRY_PROBE)
        .ok_or("no entry")?;
    *flipped.get_mut(position + 1).ok_or("byte")? = b'v';
    [true, false].iter().try_for_each(|require| -> TestResult {
        assert!(matches!(refused(&flipped, *require)?, TenantError::InputSealMismatch));
        Ok(())
    })
}


#[test]
fn a_spliced_old_head_and_new_tail_never_verifies() -> TestResult {
    let old = sealed(&stamp(-1)?, &ENTRIES.to_string(), ENTRIES);
    let new_entries = ENTRIES - 1;
    let new = sealed(&stamp(0)?, &new_entries.to_string(), new_entries);
    (1..old.len().min(new.len())).step_by(SPLICE_STEP).try_for_each(|join| -> TestResult {
        let spliced: Vec<u8> = [old.get(..join).ok_or("head")?, new.get(join..).ok_or("tail")?].concat();
        if spliced != new && spliced != old {
            assert!(check(&spliced, true).is_err(), "join {join}");
        }
        Ok(())
    })
}


#[test]
fn the_seal_of_another_file_copied_in_is_a_mismatch() -> TestResult {
    let other = good()?;
    let (_body, digits) = ad_posture::snapshot::split_seal(&other).ok_or("no seal")?;
    let body = body_with(&stamp(0)?, "39", ENTRIES - 1);
    let forged = [body.as_bytes(), b",\"seal\":\"sha256:", digits, b"\"}"].concat();
    assert!(matches!(refused(&forged, true)?, TenantError::InputSealMismatch));
    Ok(())
}


#[test]
fn a_seal_that_is_not_the_exact_last_82_bytes_is_unsealed() -> TestResult {
    let mut trailing = good()?;
    trailing.push(b'\n');
    assert!(matches!(refused(&trailing, true)?, TenantError::InputUnsealed));
    assert!(matches!(refused(&trailing, false)?, TenantError::InputUnsealed));
    let digest = seal_digest(b"x").to_ascii_uppercase();
    let upper = format!("{},\"seal\":\"sha256:{digest}\"}}", body_with(&stamp(0)?, "40", ENTRIES));
    assert!(matches!(refused(upper.as_bytes(), true)?, TenantError::InputUnsealed));
    assert!(matches!(refused(upper.as_bytes(), false)?, TenantError::InputUnsealed));
    let digits = "a".repeat(SEAL_DIGITS);
    let middle = format!(
        "{{\"captured\":\"{}\",\"count\":{ENTRIES},\"seal\":\"sha256:{digits}\",\"entries\":{}}}",
        stamp(0)?,
        entries_text(ENTRIES)
    );
    assert!(matches!(refused(middle.as_bytes(), true)?, TenantError::InputUnsealed));
    assert!(matches!(refused(middle.as_bytes(), false)?, TenantError::InputUnsealed));
    let twice = format!("{{\"seal\":\"x\",\"seal\":\"y\",\"entries\":{}}}", entries_text(1));
    assert!(matches!(refused(twice.as_bytes(), true)?, TenantError::InputUnsealed));
    assert!(refused(twice.as_bytes(), false).is_ok());
    Ok(())
}


#[test]
fn a_bare_array_needs_require_seal_false_and_is_then_logged_as_unsealed() -> TestResult {
    let bare = entries_text(ENTRIES);
    assert!(matches!(refused(bare.as_bytes(), true)?, TenantError::InputUnsealed));
    let read = check(bare.as_bytes(), false)?;
    assert!(read.seal_absent && read.captured_absent);
    assert_eq!(read.snapshot.entries.len(), ENTRIES);
    Ok(())
}


#[test]
fn an_unsealed_object_with_a_good_count_and_capture_is_accepted_when_the_seal_is_optional() -> TestResult {
    let text = format!("{}}}", body_with(&stamp(0)?, "40", ENTRIES));
    let read = check(text.as_bytes(), false)?;
    assert!(read.seal_absent && !read.captured_absent);
    let no_count = format!("{{\"captured\":\"{}\",\"entries\":{}}}", stamp(0)?, entries_text(PAIR));
    assert!(check(no_count.as_bytes(), false).is_ok());
    let wrong_count = format!("{}}}", body_with(&stamp(0)?, "41", ENTRIES));
    assert!(matches!(refused(wrong_count.as_bytes(), false)?, TenantError::InputCountMismatch));
    Ok(())
}


#[test]
fn the_count_must_be_a_matching_unsigned_integer() -> TestResult {
    let captured = stamp(0)?;
    let short = sealed(&captured, "39", ENTRIES);
    let long = sealed(&captured, "41", ENTRIES);
    [short, long].iter().try_for_each(|bytes| -> TestResult {
        assert!(matches!(refused(bytes, true)?, TenantError::InputCountMismatch));
        Ok(())
    })?;
    ["1e2", "-0", "40.0", "\"40\"", "null", "-40", "4e1"]
        .iter()
        .try_for_each(|count| -> TestResult {
            assert!(
                matches!(refused(&sealed(&captured, count, ENTRIES), true)?, TenantError::InputCountMismatch),
                "{count}"
            );
            Ok(())
        })?;
    let missing = sealed_snapshot(format!("{{\"captured\":\"{captured}\",\"entries\":{}", entries_text(ENTRIES)).as_bytes());
    assert!(matches!(refused(&missing, true)?, TenantError::InputCountMismatch));
    let doubled = sealed_snapshot(
        format!(
            "{{\"captured\":\"{captured}\",\"count\":40,\"count\":40,\"entries\":{}",
            entries_text(ENTRIES)
        )
        .as_bytes(),
    );
    assert!(matches!(refused(&doubled, true)?, TenantError::InputCountMismatch));
    Ok(())
}


#[test]
fn an_unreadable_entry_counts_and_a_bound_hit_skips_the_comparison_but_not_the_presence() -> TestResult {
    let captured = stamp(0)?;
    let with_bad = format!("{{\"captured\":\"{captured}\",\"count\":2,\"entries\":[{{\"distinguishedName\":\"CN=a\"}},7]");
    let read = check(&sealed_snapshot(with_bad.as_bytes()), true)?;
    assert_eq!((read.snapshot.entries.len(), read.snapshot.unreadable.len()), (1, 1));
    let tight = SnapshotLimits {
        max_entries: TIGHT_ENTRIES,
        ..SnapshotLimits::default()
    };
    let over = sealed(&captured, "40", ENTRIES);
    let hit = check_bytes(&over, &tight, &policy(true)?)?;
    assert_eq!(hit.snapshot.bounds.len(), 1);
    let absent = sealed_snapshot(format!("{{\"captured\":\"{captured}\",\"entries\":{}", entries_text(ENTRIES)).as_bytes());
    assert!(matches!(
        check_bytes(&absent, &tight, &policy(true)?).err().ok_or("accepted")?,
        TenantError::InputCountMismatch
    ));
    Ok(())
}


#[test]
fn the_size_cap_is_applied_before_any_digest() -> TestResult {
    let tight = SnapshotLimits {
        max_bytes: TIGHT_BYTES,
        ..SnapshotLimits::default()
    };
    let big = "x".repeat(TIGHT_BYTES as usize + 1);
    let read = check_bytes(big.as_bytes(), &tight, &policy(true)?)?;
    assert_eq!(read.snapshot.bounds.first().map(|hit| hit.bound), Some("bytes"));
    Ok(())
}


#[test]
fn a_sealed_body_that_is_not_utf8_is_a_snapshot_error() -> TestResult {
    let bytes = sealed_snapshot(INVALID_UTF8);
    assert!(matches!(refused(&bytes, true)?, TenantError::Snapshot(_)));
    Ok(())
}


#[test]
fn an_unsealed_truncated_object_is_malformed_when_the_seal_is_optional() -> TestResult {
    assert!(matches!(refused(b"{\"entries\":[", false)?, TenantError::Snapshot(_)));
    Ok(())
}


#[test]
fn the_capture_time_is_bounded_by_the_age_and_the_skew() -> TestResult {
    let age = i64::from(MAX_AGE);
    let skew = SNAPSHOT_CLOCK_SKEW_SECONDS;
    let make = |offset: i64| -> Result<Vec<u8>, Box<dyn std::error::Error>> { Ok(sealed(&stamp(offset)?, "2", PAIR)) };
    assert!(check(&make(-age)?, true).is_ok());
    assert!(matches!(refused(&make(-age - 1)?, true)?, TenantError::InputStale));
    assert!(check(&make(skew)?, true).is_ok());
    assert!(matches!(refused(&make(skew + 1)?, true)?, TenantError::InputFromFuture));
    let old_offset = sealed("2027-01-15T08:00:00+04:00", "2", PAIR);
    assert!(matches!(refused(&old_offset, true)?, TenantError::InputStale));
    let future_offset = sealed("2027-01-15T12:00:00+02:00", "2", PAIR);
    assert!(matches!(refused(&future_offset, true)?, TenantError::InputFromFuture));
    Ok(())
}


#[test]
fn a_missing_or_unusable_capture_time_is_named() -> TestResult {
    let unsealed_without = format!("{{\"count\":2,\"entries\":{}}}", entries_text(PAIR));
    assert!(matches!(refused(unsealed_without.as_bytes(), true)?, TenantError::InputUnsealed));
    let read = check(unsealed_without.as_bytes(), false)?;
    assert!(read.captured_absent);
    let without = sealed_snapshot(format!("{{\"count\":2,\"entries\":{}", entries_text(PAIR)).as_bytes());
    assert!(matches!(refused(&without, true)?, TenantError::InputBadCaptured));
    assert!(check(&without, false)?.captured_absent);
    [
        "yesterday",
        "2027-01-15",
        "9999-12-31T23:00:00-02:00",
        "0000-01-01T00:00:00+01:00",
        "\\u001b[31m",
    ]
    .iter()
    .try_for_each(|text| -> TestResult {
        assert!(
            matches!(refused(&sealed(text, "2", PAIR), true)?, TenantError::InputBadCaptured),
            "{text}"
        );
        assert!(
            matches!(refused(&sealed(text, "2", PAIR), false)?, TenantError::InputBadCaptured),
            "{text}"
        );
        Ok(())
    })?;
    let numeric = sealed_snapshot(format!("{{\"captured\":7,\"count\":2,\"entries\":{}", entries_text(PAIR)).as_bytes());
    assert!(matches!(refused(&numeric, true)?, TenantError::InputBadCaptured));
    assert!(matches!(refused(&numeric, false)?, TenantError::InputBadCaptured));
    Ok(())
}


#[test]
fn no_refusal_carries_file_bytes() -> TestResult {
    let hostile = [
        sealed(MARKER, "2", PAIR),
        sealed_snapshot(format!("{{\"captured\":\"{MARKER}\",\"count\":\"{MARKER}\",\"entries\":[]").as_bytes()),
        format!("{{\"{MARKER}\":1,\"seal\":1,\"entries\":[]}}").into_bytes(),
    ];
    hostile.iter().try_for_each(|bytes| -> TestResult {
        let error = refused(bytes, true)?;
        let shown = format!("{error} {error:?}");
        assert!(!shown.contains(MARKER), "{shown}");
        let relaxed = refused(bytes, false)?;
        let shown_relaxed = format!("{relaxed} {relaxed:?}");
        assert!(!shown_relaxed.contains(MARKER), "{shown_relaxed}");
        Ok(())
    })
}


#[test]
fn each_refusal_has_its_own_log_class() -> TestResult {
    let classes: Vec<&str> = [
        TenantError::InputUnsealed,
        TenantError::InputSealMismatch,
        TenantError::InputCountMismatch,
        TenantError::InputBadCaptured,
        TenantError::InputStale,
        TenantError::InputFromFuture,
    ]
    .iter()
    .map(failure_class)
    .collect();
    assert_eq!(
        classes,
        [
            "input_unsealed",
            "input_seal_mismatch",
            "input_count_mismatch",
            "input_bad_captured",
            "input_stale",
            "input_from_future"
        ]
    );
    Ok(())
}


fn entry_in(dir: &Path, name: &str, require_seal: bool) -> TenantEntry {
    TenantEntry {
        tenant: name.to_owned(),
        snapshot_file: dir.join(format!("{name}.json")),
        tags_file: dir.join(format!("{name}.tags.yaml")),
        require_seal,
        max_snapshot_age_seconds: MAX_AGE,
    }
}


fn tags_for(entry: &TenantEntry) -> Result<(), io::Error> {
    fs::write(
        &entry.tags_file,
        sealed_text(&format!("critical:\n  - \"{}\"\n", node_id("CN=u1,DC=lab"))),
    )
}


#[test]
fn a_torn_tenant_fails_alone_and_the_other_is_computed_from_its_file() -> TestResult {
    let dir = tempdir()?;
    let torn = entry_in(dir.path(), "torn", true);
    let fine = entry_in(dir.path(), "fine", true);
    let whole = good()?;
    fs::write(&torn.snapshot_file, whole.get(..whole.len() / HALF).ok_or("cut")?)?;
    fs::write(&fine.snapshot_file, &whole)?;
    tags_for(&torn)?;
    tags_for(&fine)?;
    let at = now()?;
    let failure = compute(&torn, LIMITS, at).err().ok_or("torn accepted")?;
    assert!(matches!(failure, TenantError::InputUnsealed));
    assert_eq!(compute(&fine, LIMITS, at)?.gaps.nodes, ENTRIES);
    let flipped = entry_in(dir.path(), "flipped", true);
    let mut bytes = whole.clone();
    *bytes.get_mut(ENTRIES).ok_or("byte")? = b'#';
    fs::write(&flipped.snapshot_file, bytes)?;
    tags_for(&flipped)?;
    assert!(compute(&flipped, LIMITS, at).is_err());
    let stale = entry_in(dir.path(), "stale", true);
    fs::write(&stale.snapshot_file, &whole)?;
    tags_for(&stale)?;
    let later = at + Duration::seconds(i64::from(MAX_AGE) + 1);
    assert!(matches!(
        compute(&stale, LIMITS, later).err().ok_or("stale accepted")?,
        TenantError::InputStale
    ));
    Ok(())
}


fn rewrite_in_place(path: &Path) -> io::Result<()> {
    let text = fs::read(path)?;
    fs::write(path, [text.as_slice(), b" "].concat())
}


#[test]
fn the_stamp_check_still_refuses_a_file_written_during_the_read() -> TestResult {
    let dir = tempdir()?;
    let entry = entry_in(dir.path(), "acme", true);
    fs::write(&entry.snapshot_file, good()?)?;
    tags_for(&entry)?;
    let failure = compute_with(&entry, LIMITS, rewrite_in_place, now()?).err().ok_or("accepted")?;
    assert!(matches!(failure, TenantError::SnapshotChanged));
    let direct = read_snapshot_stable(&entry.snapshot_file, rewrite_in_place, &policy(true)?);
    assert!(direct.is_err());
    Ok(())
}


#[test]
fn a_symlink_and_a_missing_file_are_refused_by_the_existing_open() -> TestResult {
    let dir = tempdir()?;
    let entry = entry_in(dir.path(), "acme", true);
    assert!(matches!(
        read_snapshot_stable(&entry.snapshot_file, attack_paths::input::untouched, &policy(true)?)
            .err()
            .ok_or("accepted")?,
        TenantError::File(_)
    ));
    let real = dir.path().join("real.json");
    fs::write(&real, good()?)?;
    std::os::unix::fs::symlink(&real, &entry.snapshot_file)?;
    assert!(read_snapshot_stable(&entry.snapshot_file, attack_paths::input::untouched, &policy(true)?).is_err());
    Ok(())
}
