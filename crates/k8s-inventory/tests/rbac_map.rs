#[path = "common/types.rs"]
mod types;


use k8s_inventory::access::{fetch_error_of, read_permissions, review_body};
use k8s_inventory::error::FetchError;
use k8s_rbac::error::RbacError;
use k8s_rbac::review::access_review_body;
use serde_json::error::Category;
use types::TestResult;


const MAX: usize = 7;


const BYTES: u64 = 9;


#[test]
fn every_judge_error_maps_to_the_connector_variant_with_the_same_text() -> TestResult {
    assert!(matches!(
        fetch_error_of(RbacError::Malformed { category: Category::Syntax }),
        FetchError::ReviewMalformed { category: Category::Syntax }
    ));
    assert!(matches!(
        fetch_error_of(RbacError::TooLarge { max: BYTES }),
        FetchError::TooLarge { max: BYTES }
    ));
    assert!(matches!(
        fetch_error_of(RbacError::TooMany { what: "rules", max: MAX }),
        FetchError::TooMany { what: "rules", max: MAX }
    ));
    let writable = fetch_error_of(RbacError::Writable {
        verb: "patch".to_owned(),
        group: "apps".to_owned(),
        resource: "pods".to_owned(),
    });
    assert_eq!(
        writable.to_string(),
        "the credential may patch pods (group \"apps\"): it is not read-only, nothing was listed"
    );
    let unverifiable = fetch_error_of(RbacError::Unverifiable {
        namespace: "ns".to_owned(),
        reason: "why",
    });
    assert_eq!(unverifiable.to_string(), "the rights of namespace ns cannot be verified: why");
    assert!(matches!(
        fetch_error_of(RbacError::NoNamespace),
        FetchError::MissingRead { resource: "namespaces" }
    ));
    assert!(matches!(
        fetch_error_of(RbacError::BadNamespace),
        FetchError::ReviewMalformed { category: Category::Data }
    ));
    Ok(())
}


#[test]
fn the_connector_review_body_is_the_shared_builder() -> TestResult {
    read_permissions().iter().for_each(|permission| {
        assert_eq!(
            review_body(permission),
            access_review_body(permission.verb, permission.group, permission.resource)
        );
    });
    Ok(())
}
