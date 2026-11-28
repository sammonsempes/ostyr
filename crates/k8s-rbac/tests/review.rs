#[path = "common/types.rs"]
mod types;


use k8s_rbac::error::RbacError;
use k8s_rbac::limits::REVIEW_MAX_BYTES;
use k8s_rbac::probe::{judge_probe_answer, probe_body, PROBES};
use k8s_rbac::review::{access_review_body, allowed_of, rules_body};
use serde_json::error::Category;
use serde_json::{json, Value};
use types::TestResult;


#[test]
fn the_access_review_body_has_no_namespace() -> TestResult {
    let body = serde_json::from_str::<Value>(&access_review_body("list", "", "pods"))?;
    assert_eq!(
        body,
        json!({"apiVersion": "authorization.k8s.io/v1", "kind": "SelfSubjectAccessReview",
               "spec": {"resourceAttributes": {"verb": "list", "group": "", "resource": "pods"}}})
    );
    Ok(())
}


#[test]
fn the_rules_body_names_the_namespace() -> TestResult {
    let body = serde_json::from_str::<Value>(&rules_body("kube-system"))?;
    assert_eq!(
        body,
        json!({"apiVersion": "authorization.k8s.io/v1", "kind": "SelfSubjectRulesReview", "spec": {"namespace": "kube-system"}})
    );
    Ok(())
}


#[test]
fn allowed_is_required_and_read_from_the_status() -> TestResult {
    assert!(allowed_of(br#"{"status":{"allowed":true}}"#)?);
    assert!(!allowed_of(br#"{"status":{"allowed":false}}"#)?);
    assert_eq!(allowed_of(br#"{"status":{}}"#), Err(RbacError::Malformed { category: Category::Data }));
    assert_eq!(allowed_of(b"{"), Err(RbacError::Malformed { category: Category::Eof }));
    Ok(())
}


#[test]
fn a_review_body_over_the_cap_is_refused_before_parsing() -> TestResult {
    let pad = " ".repeat(REVIEW_MAX_BYTES as usize);
    let body = format!(r#"{{"status":{{"allowed":false}}}}{pad}"#);
    assert_eq!(allowed_of(body.as_bytes()), Err(RbacError::TooLarge { max: REVIEW_MAX_BYTES }));
    Ok(())
}


#[test]
fn the_probes_include_the_all_wildcard_and_have_no_namespace() -> TestResult {
    assert!(PROBES
        .iter()
        .any(|probe| probe.verb == "*" && probe.group == "*" && probe.resource == "*"));
    assert!(PROBES
        .iter()
        .any(|probe| probe.verb == "create" && probe.resource == "clusterrolebindings"));
    assert!(PROBES.iter().any(|probe| probe.verb == "impersonate" && probe.resource == "users"));
    PROBES.iter().try_for_each(|probe| -> TestResult {
        let body = serde_json::from_str::<Value>(&probe_body(probe))?;
        assert!(body.pointer("/spec/namespace").is_none());
        assert_eq!(body.pointer("/spec/resourceAttributes/verb").and_then(Value::as_str), Some(probe.verb));
        assert_eq!(body.pointer("/spec/resourceAttributes/group").and_then(Value::as_str), Some(probe.group));
        assert_eq!(
            body.pointer("/spec/resourceAttributes/resource").and_then(Value::as_str),
            Some(probe.resource)
        );
        Ok(())
    })?;
    Ok(())
}


#[test]
fn an_allowed_probe_is_a_writable_credential_naming_the_probe() -> TestResult {
    PROBES.iter().try_for_each(|probe| -> TestResult {
        assert_eq!(
            judge_probe_answer(probe, br#"{"status":{"allowed":true}}"#),
            Err(RbacError::Writable {
                verb: probe.verb.to_owned(),
                group: probe.group.to_owned(),
                resource: probe.resource.to_owned()
            })
        );
        assert_eq!(judge_probe_answer(probe, br#"{"status":{"allowed":false}}"#), Ok(()));
        assert_eq!(judge_probe_answer(probe, b"{}"), Err(RbacError::Malformed { category: Category::Data }));
        Ok(())
    })?;
    Ok(())
}
