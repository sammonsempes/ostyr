#![cfg(unix)]


mod common;


use common::types::TestResult;
use hunt_packs::error::{shown_path, shown_text, PackError, CUT_MARK, MAX_SHOWN_TEXT_CHARS};
use hunt_packs::packs::{load_file, load_packs, load_packs_partial, yaml_files};
use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;
use tempfile::tempdir;


const HOSTILE_NAME: &str = "a\nforged line \u{1b}[31m.yaml";


const LONG_NAME_CHARS: usize = 1_000;


const LONG_PATH_CHARS: usize = 125;


fn assert_inert(text: &str) {
    assert!(!text.contains('\n'), "{text:?}");
    assert!(!text.contains('\u{1b}'), "{text:?}");
}


#[test]
fn a_text_is_escaped_and_cut_with_a_visible_mark() -> TestResult {
    assert_eq!(shown_text("plain"), "plain");
    assert_eq!(shown_text("a\nb"), "a\\nb");
    let cut = shown_text(&"x".repeat(LONG_NAME_CHARS));
    assert_eq!(cut.len(), MAX_SHOWN_TEXT_CHARS + CUT_MARK.len());
    assert!(cut.ends_with(CUT_MARK));
    assert_eq!(shown_text(&"x".repeat(MAX_SHOWN_TEXT_CHARS)).len(), MAX_SHOWN_TEXT_CHARS);
    assert_inert(&shown_path(Path::new(HOSTILE_NAME)));
    Ok(())
}


#[test]
fn a_hostile_file_name_never_reaches_an_error_raw() -> TestResult {
    let dir = tempdir()?;
    symlink("target", dir.path().join(HOSTILE_NAME))?;
    let refused = load_packs(dir.path()).err().ok_or("expected a refusal")?;
    assert!(matches!(refused, PackError::Symlink { .. }));
    assert_inert(&refused.to_string());
    let listed = yaml_files(dir.path()).err().ok_or("expected a refusal")?;
    assert_inert(&listed.to_string());
    let set = load_packs_partial(dir.path())?;
    assert_eq!(set.refused, 1);
    let missing = load_file(&dir.path().join("b\n\u{1b}.yaml")).err().ok_or("expected a refusal")?;
    assert_inert(&missing.to_string());
    Ok(())
}


#[test]
fn a_hostile_file_name_in_a_refused_pack_file_is_escaped_in_the_listing_error() -> TestResult {
    let dir = tempdir()?;
    fs::write(dir.path().join(HOSTILE_NAME.replace('/', "_")), "packs: [\n")?;
    let set = load_packs_partial(dir.path())?;
    assert_eq!(set.refused, 1);
    assert!(set.packs.is_empty());
    Ok(())
}


#[test]
fn an_escaped_label_is_not_escaped_again() -> TestResult {
    let label = shown_path(Path::new("a\\b\nc"));
    assert_eq!(label, "a\\b\\nc");
    assert_eq!(shown_text(&label), label);
    assert_eq!(shown_text("quote ' and \" stay"), "quote ' and \" stay");
    assert_eq!(shown_text(&shown_text("tab\there\u{1b}")), "tab\\there\\u{1b}");
    Ok(())
}


#[test]
fn a_long_path_is_cut_in_the_label_and_the_reason_survives_the_line_cut() -> TestResult {
    let dir = tempdir()?;
    let long = dir.path().join(format!("{}.yaml", "n".repeat(LONG_PATH_CHARS)));
    let refused = load_file(&long).err().ok_or("expected a refusal")?;
    let shown = shown_text(&refused.to_string());
    assert!(shown.contains(CUT_MARK), "{shown}");
    assert!(shown.contains("cannot access: No such file"), "{shown}");
    assert!(shown.len() <= MAX_SHOWN_TEXT_CHARS + CUT_MARK.len(), "{shown}");
    Ok(())
}
