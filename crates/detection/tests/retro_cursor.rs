#![cfg(unix)]

#[path = "retro_cursor/types.rs"]
mod types;


use detection::error::CursorError;
use detection::retro_cursor::{
    check_entry_count, find_entry, parse_cursors, prune_cursors, prune_tenants, upsert_entry, write_cursors, CursorEntry, RetroCursors,
    CURSOR_VERSION, MAX_CURSOR_BYTES,
};
use std::io::{self, Read, Write};
use types::TestResult;


const TWO: usize = 2;


const BEYOND_U32: i64 = 4_294_967_296;


const NEXT: i64 = 1_793_664_000;


const STEP: i64 = 600;


fn entry(tenant: &str, fingerprint: &str, next: i64) -> CursorEntry {
    CursorEntry {
        tenant: tenant.to_owned(),
        fingerprint: fingerprint.to_owned(),
        next,
        step: STEP,
    }
}


fn sample() -> RetroCursors {
    RetroCursors {
        entries: vec![entry("t-one", "aa", NEXT), entry("t-two", "bb", NEXT + 1)],
    }
}


struct FailingWrite {
    fail_flush: bool,
}


impl Write for FailingWrite {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        if self.fail_flush {
            Ok(buffer.len())
        } else {
            Err(io::Error::other("write"))
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Err(io::Error::other("flush"))
    }
}


struct FailingRead;


impl Read for FailingRead {
    fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::other("read"))
    }
}


#[test]
fn an_entry_is_found_by_tenant_and_fingerprint_and_replaced_in_place() -> TestResult {
    let cursors = sample();
    assert_eq!(find_entry(&cursors, "t-one", "aa").map(|found| found.next), Some(NEXT));
    assert!(find_entry(&cursors, "t-one", "bb").is_none());
    assert!(find_entry(&cursors, "t-two", "aa").is_none());
    let moved = upsert_entry(&cursors, entry("t-one", "aa", NEXT + STEP));
    assert_eq!(moved.entries.len(), cursors.entries.len());
    assert_eq!(find_entry(&moved, "t-one", "aa").map(|found| found.next), Some(NEXT + STEP));
    let added = upsert_entry(&cursors, entry("t-a", "zz", NEXT));
    assert_eq!(added.entries.first().map(|found| found.tenant.as_str()), Some("t-a"));
    Ok(())
}


#[test]
fn pruning_keeps_only_the_live_tenant_and_rule_pairs() -> TestResult {
    let live = vec![("t-one".to_owned(), "aa".to_owned()), ("t-two".to_owned(), "zz".to_owned())];
    let pruned = prune_cursors(&sample(), &live);
    assert_eq!(pruned.entries, vec![entry("t-one", "aa", NEXT)]);
    Ok(())
}


#[test]
fn pruning_by_tenant_drops_the_tenants_no_longer_configured() -> TestResult {
    let pruned = prune_tenants(&sample(), &["t-two".to_owned()]);
    assert_eq!(pruned.entries, vec![entry("t-two", "bb", NEXT + 1)]);
    assert!(prune_tenants(&sample(), &[]).entries.is_empty());
    Ok(())
}


#[test]
fn the_entry_count_is_bounded() -> TestResult {
    assert!(check_entry_count(&sample(), TWO).is_ok());
    assert!(matches!(check_entry_count(&sample(), 1), Err(CursorError::TooManyEntries(1))));
    Ok(())
}


#[test]
fn a_document_that_cannot_be_trusted_is_an_error_never_an_empty_state() -> TestResult {
    assert!(matches!(parse_cursors(&mut "{".as_bytes()), Err(CursorError::Corrupt)));
    assert!(matches!(
        parse_cursors(&mut r#"{"version":1,"cursors":{"entries":[],"extra":1}}"#.as_bytes()),
        Err(CursorError::Corrupt)
    ));
    let other = format!(r#"{{"version":{},"cursors":{{"entries":[]}}}}"#, CURSOR_VERSION + 1);
    assert!(matches!(parse_cursors(&mut other.as_bytes()), Err(CursorError::Version(found)) if found == CURSOR_VERSION + 1));
    let oversized = io::repeat(b' ').take(MAX_CURSOR_BYTES + 1);
    assert!(matches!(parse_cursors(&mut { oversized }), Err(CursorError::TooLarge(MAX_CURSOR_BYTES))));
    assert!(matches!(parse_cursors(&mut FailingRead), Err(CursorError::Read(_))));
    Ok(())
}


#[test]
fn an_entry_outside_u32_loads_and_is_repaired_by_the_step_not_refused_with_the_file() -> TestResult {
    let text = r#"{"version":1,"cursors":{"entries":[{"tenant":"t","fingerprint":"f","next":-1,"step":60},{"tenant":"u","fingerprint":"f","next":4294967296,"step":60}]}}"#;
    let cursors = parse_cursors(&mut text.as_bytes())?;
    assert_eq!(cursors.entries.iter().map(|found| found.next).collect::<Vec<_>>(), vec![-1, BEYOND_U32]);
    Ok(())
}


#[test]
fn a_failing_writer_is_a_write_error_at_the_write_or_the_flush() -> TestResult {
    assert!(matches!(
        write_cursors(&mut FailingWrite { fail_flush: false }, &sample()),
        Err(CursorError::Write(_))
    ));
    assert!(matches!(
        write_cursors(&mut FailingWrite { fail_flush: true }, &sample()),
        Err(CursorError::Write(_))
    ));
    Ok(())
}
