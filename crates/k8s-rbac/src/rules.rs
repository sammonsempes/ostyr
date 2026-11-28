use crate::bounded::{count_of, malformed, shown, strings_of};
use crate::error::RbacError;
use crate::grammar::valid_dns_label;
use crate::limits::{MAX_ENTRIES, MAX_RULES, REVIEW_MAX_BYTES};
use serde::de::IgnoredAny;
use serde::Deserialize;
use serde_json::value::RawValue;


pub const READ_VERBS: [&str; 3] = ["get", "list", "watch"];


pub const NON_RESOURCE_VERB: &str = "get";


/// The kube-apiserver `/logs` handler serves the control-plane host's `/var/log`.
pub const PROTECTED_URLS: [&str; 2] = ["/logs", "/debug"];


pub const CREATE_VERB: &str = "create";


pub const WILDCARD: char = '*';


pub const SECRETS: &str = "secrets";


pub const TOKEN_SUBRESOURCE: &str = "serviceaccounts/token";


/// `get` on `nodes/log` returns the node's whole `/var/log` through the kubelet; the stock `view` role does not grant it.
pub const NODE_LOG: &str = "nodes/log";


/// `get` on `nodes/configz` returns the whole KubeletConfiguration, which can carry `staticPodURLHeader` credentials.
pub const NODE_CONFIGZ: &str = "nodes/configz";


/// Subresources whose read verbs reach the kubelet or a pod stream: `get` on `nodes/proxy` runs commands in any container.
pub const ACTIVE_SUFFIXES: [&str; 4] = ["/proxy", "/exec", "/attach", "/portforward"];


/// The only write the token may keep: asking the API what it may do (`system:basic-user`), as group and resource.
pub const SELF_REVIEWS: [(&str, &str); 3] = [
    ("authorization.k8s.io", "selfsubjectaccessreviews"),
    ("authorization.k8s.io", "selfsubjectrulesreviews"),
    ("authentication.k8s.io", "selfsubjectreviews"),
];


#[derive(Deserialize)]
pub struct RulesAnswer<'a> {
    #[serde(borrow)]
    status: RulesStatus<'a>,
}


#[derive(Deserialize)]
pub struct RulesStatus<'a> {
    #[serde(borrow, rename = "resourceRules")]
    resource_rules: Option<&'a RawValue>,
    #[serde(borrow, rename = "nonResourceRules")]
    non_resource_rules: Option<&'a RawValue>,
    incomplete: Option<bool>,
    #[serde(rename = "evaluationError")]
    evaluation_error: Option<IgnoredAny>,
}


#[derive(Deserialize)]
pub struct RawRule<'a> {
    #[serde(borrow)]
    verbs: Option<&'a RawValue>,
    #[serde(borrow, rename = "apiGroups")]
    api_groups: Option<&'a RawValue>,
    #[serde(borrow)]
    resources: Option<&'a RawValue>,
    #[serde(borrow, rename = "resourceNames")]
    resource_names: Option<&'a RawValue>,
    #[serde(borrow, rename = "nonResourceURLs")]
    urls: Option<&'a RawValue>,
}


/// A verb, group and resource named in a refusal, cut for display.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Offence {
    pub verb: String,
    pub group: String,
    pub resource: String,
}


pub fn rules_of<'a>(raw: Option<&'a RawValue>, what: &'static str) -> Result<Vec<RawRule<'a>>, RbacError> {
    count_of(raw, what, MAX_RULES)?;
    raw.map_or_else(
        || Ok(Vec::new()),
        |text| {
            serde_json::from_str::<Vec<&RawValue>>(text.get())
                .map_err(malformed)?
                .into_iter()
                .map(|rule| serde_json::from_str::<RawRule>(rule.get()).map_err(malformed))
                .collect()
        },
    )
}


/// `create` on exactly the self-review resources, and nothing else in the rule.
pub fn is_self_review(verb: &str, groups: &[String], resources: &[String]) -> bool {
    verb == CREATE_VERB
        && !groups.is_empty()
        && !resources.is_empty()
        && groups.iter().all(|group| {
            resources.iter().all(|resource| {
                SELF_REVIEWS
                    .iter()
                    .any(|(allowed_group, allowed_resource)| group == allowed_group && resource == allowed_resource)
            })
        })
}


pub fn offence_of(verb: &str, groups: &[String], resources: &[String]) -> Offence {
    Offence {
        verb: shown(verb),
        group: groups.first().map_or_else(String::new, |group| shown(group)),
        resource: resources.first().map_or_else(String::new, |resource| shown(resource)),
    }
}


/// A read verb on this resource still gives a write or a credential (RBAC good practices, kubelet authorization docs).
pub fn grants_more_than_reading(groups: &[String], resource: &str) -> bool {
    resource.contains(WILDCARD)
        || (resource == SECRETS && groups.iter().any(String::is_empty))
        || resource == TOKEN_SUBRESOURCE
        || resource == NODE_LOG
        || resource == NODE_CONFIGZ
        || ACTIVE_SUFFIXES.iter().any(|suffix| resource.ends_with(suffix))
}


/// A rule naming `*` in its groups or one `grants_more_than_reading` resource is an offence whatever its verbs.
pub fn reach_offence(verbs: &[String], groups: &[String], resources: &[String]) -> Option<Offence> {
    let verb = verbs.first().map_or("", String::as_str);
    let wild_group = groups.iter().find(|group| group.contains(WILDCARD));
    let risky = resources.iter().find(|resource| grants_more_than_reading(groups, resource));
    match (wild_group, risky) {
        (Some(group), _) => Some(offence_of(verb, std::slice::from_ref(group), resources)),
        (None, Some(resource)) => Some(offence_of(verb, groups, std::slice::from_ref(resource))),
        (None, None) => None,
    }
}


/// Every verb outside `get`, `list`, `watch` is an offence, `*` included, except the self-review rules; then the resources a read verb abuses.
pub fn resource_offence(rule: &RawRule) -> Result<Option<Offence>, RbacError> {
    let verbs = strings_of(rule.verbs, "verbs")?;
    let groups = strings_of(rule.api_groups, "apiGroups")?;
    let resources = strings_of(rule.resources, "resources")?;
    count_of(rule.resource_names, "resourceNames", MAX_ENTRIES)?;
    let by_verb = verbs
        .iter()
        .find(|verb| !READ_VERBS.contains(&verb.as_str()) && !is_self_review(verb, &groups, &resources))
        .map(|verb| offence_of(verb, &groups, &resources));
    Ok(by_verb.or_else(|| reach_offence(&verbs, &groups, &resources)))
}


/// A non-resource URL names `/logs` or `/debug`, anything under them, or a trailing-`*` glob (every trailing `*` removed) covering them.
pub fn covers_logs(url: &str) -> bool {
    let glob_prefix = url.trim_end_matches(WILDCARD);
    let is_glob = glob_prefix.len() < url.len();
    PROTECTED_URLS.iter().any(|protected| {
        url == *protected || url.starts_with(&format!("{protected}/")) || (is_glob && format!("{protected}/").starts_with(glob_prefix))
    })
}


/// A non-resource rule may only `get`, and not on `/logs` or a glob covering it.
pub fn non_resource_offence(rule: &RawRule) -> Result<Option<Offence>, RbacError> {
    let verbs = strings_of(rule.verbs, "verbs")?;
    let urls = strings_of(rule.urls, "nonResourceURLs")?;
    let by_verb = verbs
        .iter()
        .find(|verb| verb.as_str() != NON_RESOURCE_VERB)
        .map(|verb| offence_of(verb, &[], &urls));
    let by_url = urls
        .iter()
        .find(|url| covers_logs(url))
        .map(|url| offence_of(NON_RESOURCE_VERB, &[], std::slice::from_ref(url)));
    Ok(by_verb.or(by_url))
}


pub fn first_offence(rules: &[RawRule], judge: fn(&RawRule) -> Result<Option<Offence>, RbacError>) -> Result<Option<Offence>, RbacError> {
    rules
        .iter()
        .try_fold(None, |found: Option<Offence>, rule| if found.is_some() { Ok(found) } else { judge(rule) })
}


/// The rules of one namespace pass only if the review is complete and error free and every rule is read-only; the first offence is named.
pub fn check_status(namespace: &str, status: &RulesStatus) -> Result<(), RbacError> {
    if status.incomplete.unwrap_or(false) {
        Err(RbacError::Unverifiable {
            namespace: namespace.to_owned(),
            reason: "the rule list is incomplete",
        })?;
    }
    if status.evaluation_error.is_some() {
        Err(RbacError::Unverifiable {
            namespace: namespace.to_owned(),
            reason: "the review reported an evaluation error",
        })?;
    }
    let resource_rules = rules_of(status.resource_rules, "resourceRules")?;
    let non_resource_rules = rules_of(status.non_resource_rules, "nonResourceRules")?;
    let offence = match first_offence(&resource_rules, resource_offence)? {
        Some(found) => Some(found),
        None => first_offence(&non_resource_rules, non_resource_offence)?,
    };
    offence.map_or(Ok(()), |found| {
        Err(RbacError::Writable {
            verb: found.verb,
            group: found.group,
            resource: found.resource,
        })
    })
}


/// A namespace that is not a DNS label and a body over `REVIEW_MAX_BYTES` are refused before parsing; then the status is judged.
pub fn judge_rules_status(namespace: &str, body: &[u8]) -> Result<(), RbacError> {
    if !valid_dns_label(namespace) {
        Err(RbacError::BadNamespace)?;
    }
    if body.len() as u64 > REVIEW_MAX_BYTES {
        Err(RbacError::TooLarge { max: REVIEW_MAX_BYTES })?;
    }
    check_status(namespace, &serde_json::from_slice::<RulesAnswer>(body).map_err(malformed)?.status)
}
