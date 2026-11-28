#[path = "common/types.rs"]
mod types;


use k8s_rbac::bounded::{count_of, malformed, shown, strings_of};
use k8s_rbac::error::RbacError;
use k8s_rbac::limits::{namespace_list_cap, MAX_ENTRIES, MAX_SHOWN, NAMESPACE_BYTES_EACH};
use serde_json::error::Category;
use serde_json::value::RawValue;
use types::TestResult;


const LIST_MAX: usize = 3;


const CAP_ITEMS: usize = 5;


fn raw(text: &str) -> Result<Box<RawValue>, serde_json::Error> {
    RawValue::from_string(text.to_owned())
}


#[test]
fn shown_keeps_printable_ascii_and_cuts_with_a_marker() -> TestResult {
    assert_eq!(shown("abc"), "abc");
    assert_eq!(shown("a b\u{1b}\u{202e}"), "a?b??");
    let exact = "x".repeat(MAX_SHOWN);
    assert_eq!(shown(&exact), exact);
    assert_eq!(shown(&format!("{exact}y")), format!("{exact}..."));
    Ok(())
}


#[test]
fn count_of_counts_without_building_and_refuses_above_the_maximum() -> TestResult {
    assert_eq!(count_of(None, "x", LIST_MAX)?, 0);
    assert_eq!(count_of(Some(&raw("[1,\"a\",{}]")?), "x", LIST_MAX)?, LIST_MAX);
    assert_eq!(
        count_of(Some(&raw("[1,2,3,4]")?), "things", LIST_MAX),
        Err(RbacError::TooMany {
            what: "things",
            max: LIST_MAX
        })
    );
    assert_eq!(
        count_of(Some(&raw("{}")?), "x", LIST_MAX),
        Err(RbacError::Malformed { category: Category::Data })
    );
    Ok(())
}


#[test]
fn strings_of_reads_strings_under_the_entry_cap() -> TestResult {
    assert!(strings_of(None, "verbs")?.is_empty());
    assert_eq!(strings_of(Some(&raw("[\"a\",\"b\"]")?), "verbs")?, vec!["a".to_owned(), "b".to_owned()]);
    assert_eq!(
        strings_of(Some(&raw("[1]")?), "verbs"),
        Err(RbacError::Malformed { category: Category::Data })
    );
    let many = format!("[{}]", vec!["\"a\""; MAX_ENTRIES + 1].join(","));
    assert_eq!(
        strings_of(Some(&raw(&many)?), "verbs"),
        Err(RbacError::TooMany {
            what: "verbs",
            max: MAX_ENTRIES
        })
    );
    Ok(())
}


#[test]
fn malformed_keeps_only_the_category() -> TestResult {
    let error = serde_json::from_str::<u8>("\"secret-marker").err().ok_or("no error")?;
    let mapped = malformed(error);
    assert_eq!(mapped, RbacError::Malformed { category: Category::Eof });
    assert!(!format!("{mapped} {mapped:?}").contains("secret-marker"));
    Ok(())
}


#[test]
fn the_namespace_cap_is_the_per_item_bytes_times_the_count_and_saturates() -> TestResult {
    assert_eq!(namespace_list_cap(CAP_ITEMS), NAMESPACE_BYTES_EACH * CAP_ITEMS as u64);
    assert_eq!(namespace_list_cap(usize::MAX), u64::MAX);
    Ok(())
}
