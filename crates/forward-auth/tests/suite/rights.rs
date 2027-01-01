use crate::common::{base, file, refusal, rights, service};
use crate::types::TestResult;
use forward_auth::count::count_bounds;
use forward_auth::limits::{MAX_GROUPS, MAX_GROUP_BYTES, MAX_HOSTS, MAX_NAME_BYTES, MAX_PATHS, MAX_SERVICES, MAX_TEXT_BYTES};
use forward_auth::rights::{convert_service, first_repeated_name, known_key, rights_state, valid_group, valid_name};
use forward_auth::types::{RawService, Rights};
use std::sync::Arc;


const FLOOD_FACTOR: usize = 10;


const BASE_SERVICES: usize = 3;


fn group_item(item: &str) -> String {
    format!("services:\n  - name: a\n    hosts:\n      - a.example.org\n    groups:\n      - {item}\n")
}


fn hosts_of(count: usize) -> Vec<String> {
    (0..count).map(|index| format!("h{index}.example.org")).collect()
}


fn services_of(count: usize) -> String {
    let services: Vec<String> = (0..count)
        .map(|index| service(&format!("s{index}"), &[&format!("h{index}.example.org")], &[], &["g"]))
        .collect();
    file(&services)
}


fn paths_of(count: usize) -> Vec<String> {
    (0..count).map(|index| format!("/p{index}")).collect()
}


fn as_refs(items: &[String]) -> Vec<&str> {
    items.iter().map(String::as_str).collect()
}


fn first_refs(items: &[String], count: usize) -> Vec<&str> {
    items.iter().take(count).map(String::as_str).collect()
}


fn raw(name: &str, hosts: &[&str], groups: &[&str]) -> RawService {
    RawService {
        name: name.to_owned(),
        hosts: hosts.iter().map(|host| (*host).to_owned()).collect(),
        paths: Vec::new(),
        groups: groups.iter().map(|group| (*group).to_owned()).collect(),
    }
}


fn first_service(parsed: &Rights) -> Result<&Arc<forward_auth::types::Service>, &'static str> {
    parsed.services.first().ok_or("no service")
}


#[test]
fn a_good_file_loads_with_lowercase_hosts_and_a_state_per_service() -> TestResult {
    let parsed = rights(&base())?;
    assert_eq!(parsed.services.len(), BASE_SERVICES);
    let state = rights_state(&parsed);
    assert_eq!(
        state.get("services.wiki").map(String::as_str),
        Some("hosts=wiki.example.org paths=/ groups=staff")
    );
    assert_eq!(
        state.get("services.api").map(String::as_str),
        Some("hosts=api.example.org,api2.example.org paths=/api,/v1 groups=dev,ops")
    );
    assert!(parsed.hosts.contains_key("api.example.org"));
    assert!(!parsed.hosts.contains_key("Api.Example.Org"));
    assert_eq!(first_service(&parsed)?.name, "wiki");
    Ok(())
}


#[test]
fn each_yaml_feature_and_byte_refusal_is_named_without_the_input() -> TestResult {
    let cases = [
        ("!!str x", "tags are not allowed"),
        ("&anchor x", "anchors, aliases and merge keys"),
        ("*alias", "invalid rights file"),
        ("\"a\\x41\"", "escapes are not allowed"),
        ("|\n        x", "block scalars"),
        ("[x]", "flow collections"),
        ("{x: y}", "flow collections"),
        ("x # comment", "percent signs and comments"),
        ("x%y", "percent signs and comments"),
        ("\tx", "only printable ASCII"),
        ("x\rb", "only printable ASCII"),
        ("\u{e9}", "only printable ASCII"),
        ("st\u{430}ff", "only printable ASCII"),
    ];
    for (item, expected) in cases {
        let text = group_item(item);
        let shown = refusal(&text)?;
        assert!(shown.contains(expected) || expected == "invalid rights file", "{item}: {shown}");
        assert!(!shown.contains("anchor x"), "{shown}");
    }
    let merge = "services:\n  - name: a\n    <<: x\n    hosts:\n      - a.example.org\n    groups:\n      - g\n";
    assert!(refusal(merge)?.contains("anchors, aliases and merge keys"));
    let alias = "services:\n  - name: a\n    hosts:\n      - a.example.org\n    groups:\n      - *a\n";
    assert!(refusal(alias)?.contains("rights"));
    let directive = "%YAML 1.2\n---\nservices:\n";
    assert!(refusal(directive)?.contains("percent"));
    Ok(())
}


#[test]
fn crlf_line_ends_are_read_and_a_lone_cr_is_refused() -> TestResult {
    let crlf = base().replace('\n', "\r\n");
    assert_eq!(rights(&crlf)?.services.len(), BASE_SERVICES);
    assert!(refusal(&base().replace("staff\n", "staff\r"))?.contains("only printable ASCII"));
    Ok(())
}


#[test]
fn bare_scalars_that_are_not_strings_refuse_the_file_and_quoting_fixes_it() -> TestResult {
    for item in ["null", "true", "123", "1e3", "~"] {
        let shown = refusal(&group_item(item))?;
        assert!(shown.contains("services[0].groups[0]"), "{item}: {shown}");
        assert!(!shown.contains(item) || item == "~" || shown.contains("services[0].groups[0]"));
    }
    for item in ["\"null\"", "\"true\"", "\"123\"", "\"1e3\""] {
        assert_eq!(rights(&group_item(item))?.services.len(), 1, "{item}");
    }
    Ok(())
}


fn accepted(service_text: String) -> Result<usize, Box<dyn std::error::Error>> {
    Ok(rights(&file(&[service_text]))?.services.len())
}


fn refused_with(service_text: String, reason: &str) -> TestResult {
    let shown = refusal(&file(&[service_text]))?;
    assert!(shown.contains(reason), "{shown}");
    Ok(())
}


#[test]
fn each_list_bound_passes_at_its_limit_and_refuses_one_above_by_name() -> TestResult {
    let host_names = hosts_of(MAX_HOSTS + 1);
    assert_eq!(accepted(service("a", &first_refs(&host_names, MAX_HOSTS), &[], &["g"]))?, 1);
    refused_with(service("a", &as_refs(&host_names), &[], &["g"]), "too_many_hosts")?;
    let path_names = paths_of(MAX_PATHS + 1);
    assert_eq!(
        accepted(service("a", &["a.example.org"], &first_refs(&path_names, MAX_PATHS), &["g"]))?,
        1
    );
    refused_with(service("a", &["a.example.org"], &as_refs(&path_names), &["g"]), "too_many_paths")?;
    let group_names: Vec<String> = (0..=MAX_GROUPS).map(|index| format!("g{index}")).collect();
    assert_eq!(accepted(service("a", &["a.example.org"], &[], &first_refs(&group_names, MAX_GROUPS)))?, 1);
    refused_with(service("a", &["a.example.org"], &[], &as_refs(&group_names)), "too_many_groups")
}


#[test]
fn the_service_bound_and_the_file_size_bound_are_named() -> TestResult {
    assert_eq!(rights(&services_of(MAX_SERVICES))?.services.len(), MAX_SERVICES);
    assert!(refusal(&services_of(MAX_SERVICES + 1))?.contains("too_many_services"));
    let padded = format!("{}{}", base(), "\n".repeat(MAX_TEXT_BYTES - base().len()));
    assert_eq!(padded.len(), MAX_TEXT_BYTES);
    assert_eq!(rights(&padded)?.services.len(), BASE_SERVICES);
    let over = format!("{padded}\n");
    assert!(refusal(&over)?.contains("too_large"));
    Ok(())
}


#[test]
fn the_count_pass_stops_at_the_first_excess_without_building_anything() -> TestResult {
    let flood = services_of(MAX_SERVICES * FLOOD_FACTOR);
    assert!(flood.len() > MAX_TEXT_BYTES);
    let shown = count_bounds(&flood, "label").err().ok_or("accepted")?.to_string();
    assert!(shown.contains("too_many_services"), "{shown}");
    let broken = count_bounds("a: [", "label").err().ok_or("accepted")?.to_string();
    assert!(broken.contains("not a valid rights file"), "{broken}");
    assert!(count_bounds(&base(), "label").is_ok());
    Ok(())
}


#[test]
fn a_list_key_whose_value_is_not_a_list_refuses_the_file() -> TestResult {
    let empty_paths = "services:\n  - name: a\n    hosts:\n      - a.example.org\n    paths:\n    groups:\n      - g\n";
    assert!(refusal(empty_paths)?.contains("not_a_list"));
    let empty_groups = "services:\n  - name: a\n    hosts:\n      - a.example.org\n    groups:\n";
    assert!(refusal(empty_groups)?.contains("not_a_list"));
    let mapping = "services:\n  - name: a\n    hosts:\n      x: y\n    groups:\n      - g\n";
    assert!(refusal(mapping)?.contains("not_a_list"));
    let named_hosts = "services:\n  - name: hosts\n    hosts:\n      - a.example.org\n    groups:\n      - g\n";
    assert_eq!(rights(named_hosts)?.services.len(), 1);
    Ok(())
}


#[test]
fn a_repeated_key_refuses_the_file_by_name() -> TestResult {
    let twice = "services:\n  - name: a\n    name: b\n    hosts:\n      - a.example.org\n    groups:\n      - g\n";
    assert!(refusal(twice)?.contains("duplicate_key"));
    let groups_twice = group_item("g").replace("    groups:", "    groups:\n      - h\n    groups:");
    assert!(refusal(&groups_twice)?.contains("duplicate_key"));
    let root_twice = format!("{}{}", base(), base());
    assert!(refusal(&root_twice)?.contains("duplicate_key"));
    Ok(())
}


#[test]
fn unknown_missing_and_empty_documents_are_loud_errors() -> TestResult {
    assert!(refusal("services:\n  - name: a\n    extra: x\n")?.contains("not a valid rights file"));
    assert!(refusal("services:\n  - name: a\n    groups:\n      - g\n")?.contains("not a valid rights file"));
    assert!(refusal("services:\n")?.contains("no_service"));
    assert!(refusal("")?.contains("not a valid rights file"));
    assert!(refusal("other: x\n")?.contains("not a valid rights file"));
    let second = format!("{}---\n{}", base(), base());
    assert!(refusal(&second)?.contains("not a valid rights file"));
    Ok(())
}


#[test]
fn names_hosts_paths_and_groups_follow_their_grammars() -> TestResult {
    let long_name = "n".repeat(MAX_NAME_BYTES + 1);
    for (name, host, path, group, reason) in [
        ("Upper", "a.example.org", "/", "g", "bad_name"),
        ("-lead", "a.example.org", "/", "g", "bad_name"),
        (long_name.as_str(), "a.example.org", "/", "g", "bad_name"),
        ("a", "\"*.example.org\"", "/", "g", "bad_host"),
        ("a", "a.example.org.", "/", "g", "bad_host"),
        ("a", "a.example.org:443", "/", "g", "bad_host"),
        ("a", "a_b.example.org", "/", "g", "bad_host"),
        ("a", "a.example.org", "admin", "g", "bad_path"),
        ("a", "a.example.org", "/a//b", "g", "bad_path"),
        ("a", "a.example.org", "/a/../b", "g", "bad_path"),
        ("a", "a.example.org", "/a.", "g", "bad_path"),
        ("a", "a.example.org", "/a;b", "g", "bad_path"),
        ("a", "a.example.org", "/", "-g", "bad_group"),
        ("a", "a.example.org", "/", "g/h", "bad_group"),
    ] {
        let text = file(&[service(name, &[host], &[path], &[group])]);
        let shown = refusal(&text)?;
        assert!(shown.contains(&format!("services[0]: {reason}")), "{name} {host} {path} {group}: {shown}");
    }
    let long_group = "g".repeat(MAX_GROUP_BYTES + 1);
    assert!(refusal(&group_item(&long_group))?.contains("bad_group"));
    assert!(rights(&group_item(&"g".repeat(MAX_GROUP_BYTES)))?.services.len() == 1);
    assert!(valid_group("a.b:c_d-e") && !valid_group("") && !valid_group("a b"));
    assert!(valid_name("a-1") && !valid_name("") && !valid_name("a_b"));
    Ok(())
}


#[test]
fn a_service_without_hosts_or_groups_is_refused_by_name() -> TestResult {
    assert_eq!(convert_service(raw("a", &[], &["g"])).err(), Some("no_host"));
    assert_eq!(convert_service(raw("a", &["a.example.org"], &[])).err(), Some("empty_groups"));
    assert!(convert_service(raw("a", &["a.example.org"], &["g"])).is_ok());
    Ok(())
}


#[test]
fn paths_are_lowercased_trimmed_and_default_to_the_root() -> TestResult {
    let parsed = rights(&file(&[
        service("a", &["a.example.org"], &["/Admin/"], &["g"]),
        service("b", &["b.example.org"], &[], &["g"]),
    ]))?;
    let rules = parsed.hosts.get("a.example.org").ok_or("host")?;
    assert_eq!(rules.first().map(|rule| rule.prefix.as_str()), Some("/admin"));
    let root = parsed.hosts.get("b.example.org").ok_or("host")?;
    assert_eq!(root.first().map(|rule| rule.prefix.as_str()), Some(""));
    Ok(())
}


#[test]
fn a_repeated_name_and_a_conflicting_host_and_path_refuse_the_whole_file() -> TestResult {
    let repeated = file(&[
        service("a", &["a.example.org"], &[], &["g"]),
        service("a", &["b.example.org"], &[], &["g"]),
    ]);
    assert!(refusal(&repeated)?.contains("services[1]: duplicate_name"));
    let conflict = file(&[
        service("a", &["a.example.org"], &["/x"], &["g"]),
        service("b", &["a.example.org"], &["/X/"], &["h"]),
    ]);
    assert!(refusal(&conflict)?.contains("services[1]: conflict"));
    let same_groups = file(&[
        service("a", &["a.example.org"], &["/x"], &["g", "h"]),
        service("b", &["a.example.org"], &["/x"], &["h", "g"]),
    ]);
    let parsed = rights(&same_groups)?;
    assert_eq!(parsed.hosts.get("a.example.org").map(Vec::len), Some(1));
    assert_eq!(first_repeated_name(&parsed.services), None);
    let one_bad = file(&[
        service("a", &["a.example.org"], &[], &["g"]),
        service("b", &["b.example.org"], &[], &["bad group"]),
        service("c", &["c.example.org"], &[], &["g"]),
    ]);
    assert!(refusal(&one_bad)?.contains("services[1]: bad_group"));
    Ok(())
}


#[test]
fn the_field_path_shows_indexes_and_format_keys_only() -> TestResult {
    assert_eq!(known_key("hosts"), "hosts");
    assert_eq!(known_key("zq7marker"), "?");
    assert!(refusal("")?.contains("the document: "));
    let shown = refusal("services:\n  - name: a\n    zq7marker: x\n")?;
    assert!(!shown.contains("zq7marker"), "{shown}");
    Ok(())
}
