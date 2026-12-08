#![cfg(target_os = "linux")]
#[path = "common/types.rs"]
mod types;


use ad_export::sid::{sid_text, AUTHORITY_BYTES, MAX_SUB_AUTHORITIES, SID_REVISION};
use types::TestResult;


const AUTHORITY_NT: u8 = 5;


const BUILTIN: u32 = 32;


const ADMINS: u32 = 544;


const WIDE_AUTHORITY_BYTE: u8 = 0xFF;


const WIDE_AUTHORITY: &str = "281474976710655";


const SUB_AUTHORITY_MAX: &str = "4294967295";


const OVER_COUNT: usize = 16;


const DOMAIN_PREFIX: u32 = 21;


const RID_ADMINISTRATOR: u32 = 500;


const LITTLE_ENDIAN_PROBE: u32 = 256;


const SECOND: u8 = 2;


const ONE: u32 = 1;


const THIRD: u8 = 3;


const FOURTH: u8 = 4;


const FIFTEEN: u8 = 15;


const SIXTEEN: u8 = 16;


const STRAY_REVISION: u8 = 7;


fn sid_bytes(revision: u8, count: u8, authority: [u8; AUTHORITY_BYTES], subs: &[u32]) -> Vec<u8> {
    let mut bytes = vec![revision, count];
    bytes.extend_from_slice(&authority);
    subs.iter().for_each(|sub| bytes.extend_from_slice(&sub.to_le_bytes()));
    bytes
}


fn nt_authority() -> [u8; AUTHORITY_BYTES] {
    [0, 0, 0, 0, 0, AUTHORITY_NT]
}


#[test]
fn builtin_administrators_decodes() -> TestResult {
    let bytes = sid_bytes(SID_REVISION, SECOND, nt_authority(), &[BUILTIN, ADMINS]);
    assert_eq!(sid_text(&bytes).as_deref(), Some("S-1-5-32-544"));
    Ok(())
}


#[test]
fn a_domain_sid_with_a_rid_decodes() -> TestResult {
    let bytes = sid_bytes(
        SID_REVISION,
        FOURTH,
        nt_authority(),
        &[DOMAIN_PREFIX, 1, SECOND.into(), RID_ADMINISTRATOR],
    );
    assert_eq!(sid_text(&bytes).as_deref(), Some("S-1-5-21-1-2-500"));
    Ok(())
}


#[test]
fn the_widest_authority_and_sub_authority_are_written_in_decimal() -> TestResult {
    let bytes = sid_bytes(SID_REVISION, 1, [WIDE_AUTHORITY_BYTE; AUTHORITY_BYTES], &[u32::MAX]);
    assert_eq!(sid_text(&bytes), Some(format!("S-1-{WIDE_AUTHORITY}-{SUB_AUTHORITY_MAX}")));
    Ok(())
}


#[test]
fn the_authority_is_big_endian_and_the_sub_authority_little_endian() -> TestResult {
    let bytes = sid_bytes(SID_REVISION, 1, [1, 0, 0, 0, 0, 0], &[1]);
    assert_eq!(sid_text(&bytes).as_deref(), Some("S-1-1099511627776-1"));
    let low = sid_bytes(SID_REVISION, 1, nt_authority(), &[LITTLE_ENDIAN_PROBE]);
    assert_eq!(sid_text(&low).as_deref(), Some("S-1-5-256"));
    Ok(())
}


#[test]
fn the_largest_count_is_accepted_and_one_more_is_not() -> TestResult {
    let fifteen = vec![ONE; MAX_SUB_AUTHORITIES];
    let accepted = sid_bytes(SID_REVISION, FIFTEEN, nt_authority(), &fifteen);
    assert!(sid_text(&accepted).is_some());
    let sixteen = vec![ONE; OVER_COUNT];
    let refused = sid_bytes(SID_REVISION, SIXTEEN, nt_authority(), &sixteen);
    assert_eq!(sid_text(&refused), None);
    Ok(())
}


#[test]
fn count_zero_is_refused() -> TestResult {
    assert_eq!(sid_text(&sid_bytes(SID_REVISION, 0, nt_authority(), &[])), None);
    assert_eq!(sid_text(&sid_bytes(SID_REVISION, 0, nt_authority(), &[1])), None);
    Ok(())
}


#[test]
fn a_length_one_short_or_one_long_is_refused() -> TestResult {
    let exact = sid_bytes(SID_REVISION, SECOND, nt_authority(), &[BUILTIN, ADMINS]);
    let short = exact.get(..exact.len() - 1).ok_or("short")?;
    assert_eq!(sid_text(short), None);
    let mut long = exact.clone();
    long.push(0);
    assert_eq!(sid_text(&long), None);
    let count_too_big = sid_bytes(SID_REVISION, THIRD, nt_authority(), &[BUILTIN, ADMINS]);
    assert_eq!(sid_text(&count_too_big), None);
    Ok(())
}


#[test]
fn another_revision_is_refused() -> TestResult {
    assert_eq!(sid_text(&sid_bytes(SECOND, 1, nt_authority(), &[1])), None);
    assert_eq!(sid_text(&sid_bytes(0, 1, nt_authority(), &[1])), None);
    assert_eq!(sid_text(&sid_bytes(STRAY_REVISION, 1, nt_authority(), &[1])), None);
    Ok(())
}


#[test]
fn the_text_form_and_short_inputs_are_refused() -> TestResult {
    assert_eq!(sid_text(b"S-1-5-32-544"), None);
    assert_eq!(sid_text(b""), None);
    assert_eq!(sid_text(&[SID_REVISION]), None);
    assert_eq!(sid_text(&[SID_REVISION, 1, 0, 0, 0, 0, 0]), None);
    Ok(())
}
