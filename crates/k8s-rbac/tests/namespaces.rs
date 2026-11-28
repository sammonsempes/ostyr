#[path = "common/types.rs"]
mod types;


use k8s_rbac::error::RbacError;
use k8s_rbac::limits::{namespace_list_cap, NAMESPACE_BYTES_EACH};
use k8s_rbac::namespaces::judge_namespace_list;
use serde_json::error::Category;
use types::TestResult;


const MAX: usize = 2;


#[test]
fn names_come_back_in_order() -> TestResult {
    let body = br#"{"items":[{"metadata":{"name":"a"}},{"metadata":{"name":"b"}}],"metadata":{"resourceVersion":"1"}}"#;
    assert_eq!(judge_namespace_list(body, MAX)?, vec!["a".to_owned(), "b".to_owned()]);
    let empty_token = br#"{"items":[{"metadata":{"name":"a"}}],"metadata":{"continue":""}}"#;
    assert_eq!(judge_namespace_list(empty_token, MAX)?, vec!["a".to_owned()]);
    Ok(())
}


#[test]
fn a_continue_token_is_too_many() -> TestResult {
    let body = br#"{"items":[{"metadata":{"name":"a"}}],"metadata":{"continue":"abc"}}"#;
    assert_eq!(
        judge_namespace_list(body, MAX),
        Err(RbacError::TooMany {
            what: "namespaces",
            max: MAX
        })
    );
    Ok(())
}


#[test]
fn more_items_than_the_maximum_are_too_many_before_any_is_built() -> TestResult {
    let body = br#"{"items":[{"x":1},{"x":2},{"x":3}]}"#;
    assert_eq!(
        judge_namespace_list(body, MAX),
        Err(RbacError::TooMany {
            what: "namespaces",
            max: MAX
        })
    );
    Ok(())
}


#[test]
fn an_invalid_name_is_malformed() -> TestResult {
    let body = br#"{"items":[{"metadata":{"name":"Bad.Name"}}]}"#;
    assert_eq!(judge_namespace_list(body, MAX), Err(RbacError::Malformed { category: Category::Data }));
    Ok(())
}


#[test]
fn an_empty_list_is_no_namespace() -> TestResult {
    assert_eq!(judge_namespace_list(br#"{"items":[]}"#, MAX), Err(RbacError::NoNamespace));
    Ok(())
}


#[test]
fn an_unreadable_list_or_item_is_malformed() -> TestResult {
    assert_eq!(judge_namespace_list(b"[", MAX), Err(RbacError::Malformed { category: Category::Eof }));
    assert_eq!(
        judge_namespace_list(br#"{"items":{}}"#, MAX),
        Err(RbacError::Malformed { category: Category::Data })
    );
    assert_eq!(
        judge_namespace_list(br#"{"items":[{"metadata":{}}]}"#, MAX),
        Err(RbacError::Malformed { category: Category::Data })
    );
    Ok(())
}


#[test]
fn a_body_over_the_list_cap_is_refused_before_parsing() -> TestResult {
    let cap = namespace_list_cap(MAX);
    assert_eq!(cap, NAMESPACE_BYTES_EACH * MAX as u64);
    let body = format!(r#"{{"items":[]}}{}"#, " ".repeat(cap as usize));
    assert_eq!(judge_namespace_list(body.as_bytes(), MAX), Err(RbacError::TooLarge { max: cap }));
    Ok(())
}
