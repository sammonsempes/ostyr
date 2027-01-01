use crate::common::base;
use crate::types::TestResult;
use forward_auth::count::{bound_of, count_bounds};
use forward_auth::limits::MAX_HOSTS;


#[test]
fn only_the_three_list_keys_have_a_bound() -> TestResult {
    assert_eq!(bound_of("hosts"), Some((MAX_HOSTS, "too_many_hosts")));
    assert_eq!(bound_of("paths").map(|(_, reason)| reason), Some("too_many_paths"));
    assert_eq!(bound_of("groups").map(|(_, reason)| reason), Some("too_many_groups"));
    assert!(bound_of("name").is_none());
    assert!(count_bounds(&base(), "label").is_ok());
    Ok(())
}


#[test]
fn a_complex_key_in_an_entry_is_counted_without_a_bound() -> TestResult {
    let text = "services:\n  - name: a\n    ? - x\n    : y\n";
    assert!(count_bounds(text, "label").is_ok());
    Ok(())
}
