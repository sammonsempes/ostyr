use mdm_android::fields::{
    category_of, digest_prefix, display_problem, display_text, encryption_of, is_encrypted, name_problem, patch_date, release_problem,
    segment_is_valid, text_of, EncryptionStatus, ENCRYPTION_ACTIVE_DEFAULT_KEY,
};
use serde_json::error::Category;
use serde_json::value::RawValue;
use std::error::Error;


const UNKNOWN: u8 = 9;


const TWICE_UNKNOWN: usize = 18;


const OVER_DISPLAY: usize = 129;


const OVER_RELEASE: usize = 33;


#[test]
fn each_error_category_has_a_fixed_name() -> Result<(), Box<dyn Error>> {
    let names = [Category::Io, Category::Syntax, Category::Data, Category::Eof].map(category_of);
    assert_eq!(names, ["io", "syntax", "data", "eof"]);
    Ok(())
}


#[test]
fn the_digest_prefix_is_the_start_of_the_sha256() -> Result<(), Box<dyn Error>> {
    assert_eq!(digest_prefix("abc"), "ba7816bf");
    Ok(())
}


#[test]
fn text_of_reads_only_strings_within_the_cap() -> Result<(), Box<dyn Error>> {
    let word = RawValue::from_string("\"abc\"".to_string())?;
    let number = RawValue::from_string("5".to_string())?;
    let long = RawValue::from_string(format!("\"{}\"", "a".repeat(TWICE_UNKNOWN)))?;
    assert_eq!(text_of(Some(&word), TWICE_UNKNOWN), Ok("abc".to_string()));
    assert_eq!(text_of(Some(&number), TWICE_UNKNOWN), Err("wrong type"));
    assert_eq!(text_of(Some(&long), 1), Err("too long"));
    assert_eq!(text_of(None, 1), Err("missing"));
    assert_eq!(display_text(None), Err("missing"));
    Ok(())
}


#[test]
fn display_problem_names_each_refusal() -> Result<(), Box<dyn Error>> {
    assert_eq!(display_problem("Pixel"), None);
    assert_eq!(display_problem("\u{4e2d}\u{6587}"), None);
    assert_eq!(display_problem(""), Some("empty"));
    assert_eq!(display_problem("\u{1160}a"), Some("invisible character"));
    assert_eq!(display_problem("a\u{3000}b"), Some("wide space"));
    assert_eq!(
        display_problem("a\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}"),
        Some("stacked marks")
    );
    assert_eq!(display_problem("..."), Some("unreadable"));
    assert_eq!(display_problem(&"a".repeat(OVER_DISPLAY)), Some("too long"));
    Ok(())
}


#[test]
fn name_and_segment_rules() -> Result<(), Box<dyn Error>> {
    assert!(segment_is_valid("a1_") && segment_is_valid("android"));
    assert!(!segment_is_valid("") && !segment_is_valid("_a") && !segment_is_valid("a-b"));
    assert_eq!(name_problem("android"), None);
    assert_eq!(name_problem("a.b.c"), None);
    assert_eq!(name_problem("a..b"), Some("bad segment"));
    Ok(())
}


#[test]
fn release_rule() -> Result<(), Box<dyn Error>> {
    assert_eq!(release_problem("17"), None);
    assert_eq!(release_problem(""), Some("empty"));
    assert_eq!(release_problem("a\u{e9}"), Some("bad character"));
    assert_eq!(release_problem(&"1".repeat(OVER_RELEASE)), Some("too long"));
    Ok(())
}


#[test]
fn patch_date_edges() -> Result<(), Box<dyn Error>> {
    let raw = |text: &str| RawValue::from_string(format!("\"{text}\""));
    assert!(patch_date(Some(&raw("2026-11-05")?)).is_ok());
    assert_eq!(patch_date(Some(&raw("2026-13-05")?)), Err("bad date"));
    assert_eq!(patch_date(Some(&raw("1999-12-31")?)), Err("out of range"));
    assert_eq!(patch_date(Some(&raw("")?)), Err("empty"));
    assert_eq!(patch_date(None), Err("missing"));
    Ok(())
}


#[test]
fn encryption_mapping_and_flag() -> Result<(), Box<dyn Error>> {
    assert_eq!(encryption_of(UNKNOWN), EncryptionStatus::Unknown(UNKNOWN));
    assert_eq!(encryption_of(ENCRYPTION_ACTIVE_DEFAULT_KEY), EncryptionStatus::ActiveDefaultKey);
    let flags = [
        EncryptionStatus::Unsupported,
        EncryptionStatus::Inactive,
        EncryptionStatus::Activating,
        EncryptionStatus::Active,
        EncryptionStatus::ActiveDefaultKey,
        EncryptionStatus::ActivePerUser,
        EncryptionStatus::Unknown(UNKNOWN),
    ]
    .map(is_encrypted);
    assert_eq!(flags, [false, false, false, true, true, true, false]);
    Ok(())
}
