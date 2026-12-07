use ad_posture::limits::Limits;
use ad_posture::snapshot::{read_captured, seal_digest, sealed_snapshot, split_seal, SEAL_DIGEST_BYTES, SEAL_PREFIX, SEAL_SUFFIX_BYTES};
use std::error::Error;


const BODY: &str = "{\"captured\":\"2026-12-07T10:00:00Z\",\"count\":1,\"entries\":[{\"distinguishedName\":\"CN=a,DC=lab\"}]";


const SUFFIX_BYTES: usize = 82;


const CLOSE_BYTES: usize = 2;


#[test]
fn the_suffix_is_82_bytes() -> Result<(), Box<dyn Error>> {
    assert_eq!(SEAL_SUFFIX_BYTES, SUFFIX_BYTES);
    assert_eq!(SEAL_PREFIX.len() + SEAL_DIGEST_BYTES + CLOSE_BYTES, SUFFIX_BYTES);
    Ok(())
}


#[test]
fn a_sealed_document_splits_into_its_body_and_digest() -> Result<(), Box<dyn Error>> {
    let sealed = sealed_snapshot(BODY.as_bytes());
    assert_eq!(sealed.len(), BODY.len() + SUFFIX_BYTES);
    let (body, digits) = split_seal(&sealed).ok_or("no seal")?;
    assert_eq!(body, BODY.as_bytes());
    assert_eq!(digits, seal_digest(body).as_bytes());
    Ok(())
}


#[test]
fn a_sealed_document_reads_unchanged_through_read_captured() -> Result<(), Box<dyn Error>> {
    let sealed = sealed_snapshot(BODY.as_bytes());
    let read = read_captured(sealed.as_slice(), &Limits::default())?;
    assert_eq!(read.captured.as_deref(), Some("2026-12-07T10:00:00Z"));
    assert_eq!(read.snapshot.entries.len(), 1);
    assert!(read.snapshot.unreadable.is_empty() && read.snapshot.bounds.is_empty());
    Ok(())
}


#[test]
fn anything_but_the_exact_suffix_is_no_seal() -> Result<(), Box<dyn Error>> {
    let sealed = sealed_snapshot(BODY.as_bytes());
    assert!(split_seal(b"").is_none());
    assert!(split_seal(sealed.get(..SUFFIX_BYTES - 1).ok_or("cut")?).is_none());
    let mut trailing = sealed.clone();
    trailing.push(b'\n');
    assert!(split_seal(&trailing).is_none());
    let upper: Vec<u8> = sealed.iter().map(u8::to_ascii_uppercase).collect();
    assert!(split_seal(&upper).is_none());
    let text = String::from_utf8(sealed.clone())?;
    let wrong_prefix = text.replacen("sha256", "sha255", 1);
    assert!(split_seal(wrong_prefix.as_bytes()).is_none());
    let wrong_close = format!("{}]}}", text.get(..text.len() - CLOSE_BYTES).ok_or("cut")?);
    assert!(split_seal(wrong_close.as_bytes()).is_none());
    let mut bad_digit = sealed.clone();
    let last_digit = bad_digit.len() - CLOSE_BYTES - 1;
    *bad_digit.get_mut(last_digit).ok_or("digit")? = b'g';
    assert!(split_seal(&bad_digit).is_none());
    Ok(())
}
