#[path = "common/types.rs"]
mod types;


use k8s_rbac::error::RbacError;
use k8s_rbac::grammar::LABEL_NAME_MAX;
use k8s_rbac::limits::{MAX_ENTRIES, MAX_RULES, MAX_SHOWN, REVIEW_MAX_BYTES};
use k8s_rbac::rules::{covers_logs, grants_more_than_reading, is_self_review, judge_rules_status};
use serde_json::error::Category;
use types::TestResult;


const NAMESPACE: &str = "default";


fn rule(verbs: &str, groups: &str, resources: &str) -> String {
    format!(r#"{{"verbs":{verbs},"apiGroups":{groups},"resources":{resources}}}"#)
}


fn url_rule(verbs: &str, urls: &str) -> String {
    format!(r#"{{"verbs":{verbs},"nonResourceURLs":{urls}}}"#)
}


fn answer(resource_rules: &[String], non_resource_rules: &[String], extra: &str) -> String {
    format!(
        r#"{{"status":{{"resourceRules":[{}],"nonResourceRules":[{}]{extra}}}}}"#,
        resource_rules.join(","),
        non_resource_rules.join(",")
    )
}


fn judge_resource(resource_rule: &str) -> Result<(), RbacError> {
    judge_rules_status(NAMESPACE, answer(&[resource_rule.to_owned()], &[], "").as_bytes())
}


fn judge_url(url_rule_text: &str) -> Result<(), RbacError> {
    judge_rules_status(NAMESPACE, answer(&[], &[url_rule_text.to_owned()], "").as_bytes())
}


fn writable(verb: &str, group: &str, resource: &str) -> Result<(), RbacError> {
    Err(RbacError::Writable {
        verb: verb.to_owned(),
        group: group.to_owned(),
        resource: resource.to_owned(),
    })
}


#[test]
fn a_view_like_answer_passes() -> TestResult {
    let rules = [
        rule(r#"["get","list","watch"]"#, r#"[""]"#, r#"["pods","pods/log","nodes/stats"]"#),
        rule(
            r#"["create"]"#,
            r#"["authorization.k8s.io"]"#,
            r#"["selfsubjectaccessreviews","selfsubjectrulesreviews"]"#,
        ),
        rule(r#"["create"]"#, r#"["authentication.k8s.io"]"#, r#"["selfsubjectreviews"]"#),
    ];
    let urls = [url_rule(r#"["get"]"#, r#"["/healthz","/api/*","/version"]"#)];
    assert_eq!(judge_rules_status(NAMESPACE, answer(&rules, &urls, "").as_bytes()), Ok(()));
    assert_eq!(judge_rules_status(NAMESPACE, br#"{"status":{}}"#), Ok(()));
    Ok(())
}


#[test]
fn every_verb_outside_the_allowlist_is_writable() -> TestResult {
    [
        "patch",
        "create",
        "delete",
        "update",
        "deletecollection",
        "impersonate",
        "bind",
        "*",
        "GET",
    ]
    .iter()
    .try_for_each(|verb| -> TestResult {
        assert_eq!(
            judge_resource(&rule(&format!("[\"get\",\"{verb}\"]"), r#"["apps"]"#, r#"["deployments"]"#)),
            writable(verb, "apps", "deployments")
        );
        Ok(())
    })?;
    Ok(())
}


#[test]
fn the_self_review_exemption_is_create_on_exactly_the_review_resources() -> TestResult {
    assert_eq!(
        judge_resource(&rule(
            r#"["create"]"#,
            r#"["authorization.k8s.io"]"#,
            r#"["selfsubjectaccessreviews","pods"]"#
        )),
        writable("create", "authorization.k8s.io", "selfsubjectaccessreviews")
    );
    assert_eq!(
        judge_resource(&rule(
            r#"["create"]"#,
            r#"["authorization.k8s.io","apps"]"#,
            r#"["selfsubjectaccessreviews"]"#
        )),
        writable("create", "authorization.k8s.io", "selfsubjectaccessreviews")
    );
    assert_eq!(
        judge_resource(&rule(r#"["patch"]"#, r#"["authorization.k8s.io"]"#, r#"["selfsubjectaccessreviews"]"#)),
        writable("patch", "authorization.k8s.io", "selfsubjectaccessreviews")
    );
    assert_eq!(
        judge_resource(&rule(r#"["create"]"#, r#"["authentication.k8s.io"]"#, r#"["selfsubjectaccessreviews"]"#)),
        writable("create", "authentication.k8s.io", "selfsubjectaccessreviews")
    );
    assert_eq!(
        judge_resource(&rule(r#"["create"]"#, "[]", r#"["selfsubjectaccessreviews"]"#)),
        writable("create", "", "selfsubjectaccessreviews")
    );
    assert_eq!(
        judge_resource(&rule(r#"["create"]"#, r#"["authorization.k8s.io"]"#, "[]")),
        writable("create", "authorization.k8s.io", "")
    );
    let owned = |texts: &[&str]| texts.iter().map(|text| (*text).to_owned()).collect::<Vec<String>>();
    assert!(is_self_review(
        "create",
        &owned(&["authorization.k8s.io"]),
        &owned(&["selfsubjectrulesreviews"])
    ));
    assert!(!is_self_review("create", &owned(&["authorization.k8s.io"]), &owned(&["*"])));
    Ok(())
}


#[test]
fn read_verbs_on_credential_resources_are_writable() -> TestResult {
    let read = r#"["get","list","watch"]"#;
    assert_eq!(judge_resource(&rule(read, r#"[""]"#, r#"["secrets"]"#)), writable("get", "", "secrets"));
    assert_eq!(judge_resource(&rule(read, r#"["apps"]"#, r#"["secrets"]"#)), Ok(()));
    assert_eq!(
        judge_resource(&rule(read, r#"[""]"#, r#"["serviceaccounts/token"]"#)),
        writable("get", "", "serviceaccounts/token")
    );
    assert_eq!(
        judge_resource(&rule(read, r#"[""]"#, r#"["nodes/log"]"#)),
        writable("get", "", "nodes/log")
    );
    assert_eq!(
        judge_resource(&rule(read, r#"[""]"#, r#"["nodes/configz"]"#)),
        writable("get", "", "nodes/configz")
    );
    ["pods/exec", "pods/attach", "pods/portforward", "nodes/proxy", "services/proxy"]
        .iter()
        .try_for_each(|resource| -> TestResult {
            assert_eq!(
                judge_resource(&rule(read, r#"[""]"#, &format!("[\"{resource}\"]"))),
                writable("get", "", resource)
            );
            Ok(())
        })?;
    assert_eq!(judge_resource(&rule(read, r#"[""]"#, r#"["pods","*"]"#)), writable("get", "", "*"));
    assert_eq!(judge_resource(&rule(read, r#"["*"]"#, r#"["pods"]"#)), writable("get", "*", "pods"));
    assert!(grants_more_than_reading(&[String::new()], "secrets"));
    assert!(!grants_more_than_reading(&["apps".to_owned()], "secrets"));
    assert!(!grants_more_than_reading(&[], "pods"));
    Ok(())
}


#[test]
fn a_missing_verbs_list_with_a_risky_resource_is_still_refused() -> TestResult {
    assert_eq!(judge_resource(r#"{"resources":["*"]}"#), writable("", "", "*"));
    assert_eq!(judge_resource(r#"{"verbs":["get"]}"#), Ok(()));
    Ok(())
}


#[test]
fn a_non_resource_rule_may_only_get_and_not_reach_the_logs() -> TestResult {
    assert_eq!(judge_url(&url_rule(r#"["post"]"#, r#"["/healthz"]"#)), writable("post", "", "/healthz"));
    assert_eq!(
        judge_url(&url_rule(r#"["get"]"#, r#"["/healthz","/logs"]"#)),
        writable("get", "", "/logs")
    );
    assert_eq!(
        judge_url(&url_rule(r#"["get"]"#, r#"["/debug/pprof"]"#)),
        writable("get", "", "/debug/pprof")
    );
    assert_eq!(judge_url(&url_rule(r#"["get"]"#, r#"["*"]"#)), writable("get", "", "*"));
    assert_eq!(judge_url(&url_rule(r#"["get"]"#, r#"["/logs**"]"#)), writable("get", "", "/logs**"));
    assert_eq!(
        judge_url(&url_rule(r#"["get"]"#, r#"["/api/*","/apis/*","/openapi/*","/readyz","/logsx"]"#)),
        Ok(())
    );
    assert_eq!(judge_url(r#"{"nonResourceURLs":["/healthz"]}"#), Ok(()));
    assert!(covers_logs("/l*"));
    assert!(covers_logs("/debug/"));
    assert!(!covers_logs("/logsx"));
    assert!(!covers_logs("/x*"));
    Ok(())
}


#[test]
fn the_first_offence_is_named_resource_rules_first() -> TestResult {
    let resource_rules = [
        rule(r#"["delete"]"#, r#"["apps"]"#, r#"["a"]"#),
        rule(r#"["patch"]"#, r#"["apps"]"#, r#"["b"]"#),
    ];
    let urls = [url_rule(r#"["post"]"#, r#"["/x"]"#)];
    assert_eq!(
        judge_rules_status(NAMESPACE, answer(&resource_rules, &urls, "").as_bytes()),
        writable("delete", "apps", "a")
    );
    Ok(())
}


#[test]
fn an_offence_text_is_cut_and_printable() -> TestResult {
    let long = "v".repeat(MAX_SHOWN + 1);
    let outcome = judge_resource(&rule(&format!("[\"{long}\\u001b\"]"), r#"["apps"]"#, r#"["pods"]"#));
    assert_eq!(outcome, writable(&format!("{}...", "v".repeat(MAX_SHOWN)), "apps", "pods"));
    Ok(())
}


#[test]
fn an_incomplete_or_errored_review_is_unverifiable() -> TestResult {
    assert_eq!(
        judge_rules_status(NAMESPACE, answer(&[], &[], r#","incomplete":true"#).as_bytes()),
        Err(RbacError::Unverifiable {
            namespace: NAMESPACE.to_owned(),
            reason: "the rule list is incomplete"
        })
    );
    assert_eq!(
        judge_rules_status(NAMESPACE, answer(&[], &[], r#","incomplete":false"#).as_bytes()),
        Ok(())
    );
    assert_eq!(
        judge_rules_status(NAMESPACE, answer(&[], &[], r#","evaluationError":"x""#).as_bytes()),
        Err(RbacError::Unverifiable {
            namespace: NAMESPACE.to_owned(),
            reason: "the review reported an evaluation error"
        })
    );
    Ok(())
}


#[test]
fn counts_are_refused_before_elements_are_built() -> TestResult {
    let many_rules = vec![rule(r#"["get"]"#, r#"[""]"#, r#"["pods"]"#); MAX_RULES + 1];
    assert_eq!(
        judge_rules_status(NAMESPACE, answer(&many_rules, &[], "").as_bytes()),
        Err(RbacError::TooMany {
            what: "resourceRules",
            max: MAX_RULES
        })
    );
    let many_urls = vec![url_rule(r#"["get"]"#, r#"["/x"]"#); MAX_RULES + 1];
    assert_eq!(
        judge_rules_status(NAMESPACE, answer(&[], &many_urls, "").as_bytes()),
        Err(RbacError::TooMany {
            what: "nonResourceRules",
            max: MAX_RULES
        })
    );
    let names = format!("[{}]", vec!["\"n\""; MAX_ENTRIES + 1].join(","));
    assert_eq!(
        judge_resource(&format!(r#"{{"verbs":["get"],"resourceNames":{names}}}"#)),
        Err(RbacError::TooMany {
            what: "resourceNames",
            max: MAX_ENTRIES
        })
    );
    Ok(())
}


#[test]
fn unreadable_bodies_are_malformed_with_a_category_only() -> TestResult {
    assert_eq!(judge_rules_status(NAMESPACE, b"{"), Err(RbacError::Malformed { category: Category::Eof }));
    assert_eq!(
        judge_rules_status(NAMESPACE, br#"{"status":{"resourceRules":[1]}}"#),
        Err(RbacError::Malformed { category: Category::Data })
    );
    assert_eq!(
        judge_rules_status(NAMESPACE, br#"{"status":{"resourceRules":{}}}"#),
        Err(RbacError::Malformed { category: Category::Data })
    );
    assert_eq!(
        judge_rules_status(NAMESPACE, br#"{"status":{"resourceRules":[{"verbs":"get"}]}}"#),
        Err(RbacError::Malformed { category: Category::Data })
    );
    Ok(())
}


#[test]
fn a_bad_namespace_is_refused_before_anything_else() -> TestResult {
    assert_eq!(judge_rules_status("Bad Name", b"{"), Err(RbacError::BadNamespace));
    assert_eq!(judge_rules_status("", br#"{"status":{}}"#), Err(RbacError::BadNamespace));
    assert_eq!(
        judge_rules_status(&"a".repeat(LABEL_NAME_MAX + 1), br#"{"status":{}}"#),
        Err(RbacError::BadNamespace)
    );
    Ok(())
}


#[test]
fn a_body_over_the_review_cap_is_refused_before_parsing() -> TestResult {
    let body = format!(r#"{{"status":{{}}}}{}"#, " ".repeat(REVIEW_MAX_BYTES as usize));
    assert_eq!(
        judge_rules_status(NAMESPACE, body.as_bytes()),
        Err(RbacError::TooLarge { max: REVIEW_MAX_BYTES })
    );
    Ok(())
}
