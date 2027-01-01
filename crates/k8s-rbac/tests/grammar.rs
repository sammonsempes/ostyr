#[path = "common/types.rs"]
mod types;


use k8s_rbac::grammar::{alphanumeric_edges, valid_dns_label, valid_subdomain, LABEL_NAME_MAX, LABEL_PREFIX_MAX};
use types::TestResult;


const DOTS_AND_LABELS: usize = 3;


#[test]
fn a_label_is_lowercase_ascii_without_dots_and_at_most_63_characters() -> TestResult {
    assert!(valid_dns_label("default"));
    assert!(valid_dns_label("a-1"));
    assert!(valid_dns_label(&"a".repeat(LABEL_NAME_MAX)));
    assert!(!valid_dns_label(&"a".repeat(LABEL_NAME_MAX + 1)));
    assert!(!valid_dns_label("a.b"));
    assert!(!valid_dns_label("Upper"));
    assert!(!valid_dns_label("-x"));
    assert!(!valid_dns_label("x-"));
    assert!(!valid_dns_label(""));
    assert!(!valid_dns_label("a\u{3164}"));
    Ok(())
}


#[test]
fn a_subdomain_is_dot_separated_parts_within_253_characters() -> TestResult {
    assert!(valid_subdomain("a.b-c.d"));
    assert!(!valid_subdomain("a..b"));
    assert!(!valid_subdomain("a.-b"));
    assert!(!valid_subdomain("a.B"));
    let label = "a".repeat(LABEL_NAME_MAX);
    let at_cap = format!(
        "{label}.{label}.{label}.{}",
        "a".repeat(LABEL_PREFIX_MAX - DOTS_AND_LABELS * LABEL_NAME_MAX - DOTS_AND_LABELS)
    );
    assert_eq!(at_cap.len(), LABEL_PREFIX_MAX);
    assert!(valid_subdomain(&at_cap));
    assert!(!valid_subdomain(&format!("{at_cap}a")));
    Ok(())
}


#[test]
fn edges_need_an_alphanumeric_first_and_last_character() -> TestResult {
    assert!(alphanumeric_edges("a-b"));
    assert!(!alphanumeric_edges(""));
    assert!(!alphanumeric_edges("-a"));
    assert!(!alphanumeric_edges("a-"));
    Ok(())
}
