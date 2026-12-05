use crate::support::{ENROL_PAT, ENROL_USER};
use passkey_enrol::error::RecordedError;
use passkey_enrol::limits::RECORDED_FILE_MAX;
use passkey_enrol::recorded::{is_plain_ascii, read_recorded, value_of, PAT_KEY, USER_KEY};
use passkey_enrol::selfcheck::Recorded;
use std::error::Error;
use std::fs;
use tempfile::tempdir;


const LONG_ID: usize = 40;


const NOT_UTF8: &[u8] = &[0xff, 0xfe];


fn read(text: &[u8]) -> Result<Result<Recorded, RecordedError>, Box<dyn Error>> {
    let dir = tempdir()?;
    let path = dir.path().join("zitadel-login.yaml");
    fs::write(&path, text)?;
    Ok(read_recorded(&path))
}


fn wanted() -> Recorded {
    Recorded {
        user_id: ENROL_USER.to_owned(),
        pat_id: ENROL_PAT.to_owned(),
    }
}


#[test]
fn the_two_ids_are_read_from_the_flat_file_and_every_other_line_is_ignored() -> Result<(), Box<dyn Error>> {
    let text = format!(
        "base_url: https://zitadel:8080\nenrol_user: enrol-client\nenrol_user_id: {ENROL_USER}\nroles:\n  - analyst\nenrol_pat_id: {ENROL_PAT}\nxenrol_user_id: 1\n"
    );
    assert_eq!(read(text.as_bytes())?.ok(), Some(wanted()));
    Ok(())
}


#[test]
fn a_missing_or_repeated_key_is_refused() -> Result<(), Box<dyn Error>> {
    let only_user = format!("enrol_user_id: {ENROL_USER}\n");
    assert!(matches!(read(only_user.as_bytes())?, Err(RecordedError::Keys)));
    let only_pat = format!("enrol_pat_id: {ENROL_PAT}\n");
    assert!(matches!(read(only_pat.as_bytes())?, Err(RecordedError::Keys)));
    let twice = format!("enrol_user_id: {ENROL_USER}\nenrol_user_id: {ENROL_USER}\nenrol_pat_id: {ENROL_PAT}\n");
    assert!(matches!(read(twice.as_bytes())?, Err(RecordedError::Keys)));
    let pat_twice = format!("enrol_user_id: {ENROL_USER}\nenrol_pat_id: {ENROL_PAT}\nenrol_pat_id: 5\n");
    assert!(matches!(read(pat_twice.as_bytes())?, Err(RecordedError::Keys)));
    let no_space = format!("enrol_user_id:{ENROL_USER}\nenrol_pat_id: {ENROL_PAT}\n");
    assert!(matches!(read(no_space.as_bytes())?, Err(RecordedError::Keys)));
    assert!(matches!(read(b"")?, Err(RecordedError::Keys)));
    Ok(())
}


#[test]
fn an_id_that_is_not_digits_is_refused() -> Result<(), Box<dyn Error>> {
    let long = "1".repeat(LONG_ID);
    for bad in ["12x", "", " 12", "12 ", "-1", "1.5", long.as_str()] {
        let user_bad = format!("enrol_user_id: {bad}\nenrol_pat_id: {ENROL_PAT}\n");
        assert!(matches!(read(user_bad.as_bytes())?, Err(RecordedError::NotDigits)), "{bad:?}");
        let pat_bad = format!("enrol_user_id: {ENROL_USER}\nenrol_pat_id: {bad}\n");
        assert!(matches!(read(pat_bad.as_bytes())?, Err(RecordedError::NotDigits)), "{bad:?}");
    }
    Ok(())
}


#[test]
fn only_printable_ascii_and_line_feeds_are_read() -> Result<(), Box<dyn Error>> {
    let good = format!("enrol_user_id: {ENROL_USER}\nenrol_pat_id: {ENROL_PAT}\n");
    for hidden in ["\u{e9}", "\t", "\r", "\u{0}", "\u{1b}"] {
        let text = format!("{good}note: {hidden}\n");
        assert!(matches!(read(text.as_bytes())?, Err(RecordedError::NotAscii)), "{hidden:?}");
    }
    let mut not_utf8 = good.into_bytes();
    not_utf8.extend_from_slice(NOT_UTF8);
    assert!(matches!(read(&not_utf8)?, Err(RecordedError::NotAscii)));
    assert!(is_plain_ascii(b"a b\nc"));
    assert!(!is_plain_ascii(b"a\tb"));
    Ok(())
}


#[test]
fn a_file_over_the_cap_or_not_a_regular_file_is_refused_with_the_cause_kept() -> Result<(), Box<dyn Error>> {
    let padding = "a: b\n".repeat(usize::try_from(RECORDED_FILE_MAX)? / "a: b\n".len() + 1);
    let text = format!("enrol_user_id: {ENROL_USER}\nenrol_pat_id: {ENROL_PAT}\n{padding}");
    let refused = read(text.as_bytes())?;
    assert!(matches!(refused, Err(RecordedError::Read(_))));
    let dir = tempdir()?;
    assert!(matches!(read_recorded(dir.path()), Err(RecordedError::Read(_))));
    assert!(matches!(read_recorded(&dir.path().join("none")), Err(RecordedError::Read(_))));
    Ok(())
}


#[test]
fn the_value_of_a_key_is_the_one_line_with_exactly_that_name() -> Result<(), Box<dyn Error>> {
    assert!(matches!(value_of("a: 1\n", "b"), Err(RecordedError::Keys)));
    assert_eq!(value_of("a: 1\nb: 22\n", "b").ok(), Some("22"));
    assert_eq!(value_of("ab: 1\nb: 3\n", "b").ok(), Some("3"));
    assert_eq!(USER_KEY, "enrol_user_id");
    assert_eq!(PAT_KEY, "enrol_pat_id");
    Ok(())
}
