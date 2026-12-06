use crate::types::TestResult;
use serde_json::{json, Value};
use std::path::Path;
use std::process::Command;


const FEATURE: &str = "unjudged-files";


const CHANNEL_PACKAGE: &str = "agent-channel";


const COMMAND_PACKAGE: &str = "agent-command";


const CHANNEL_DEFINITION: &str = "agent-command/unjudged-files";


const DEV_KIND: &str = "dev";


const UNNAMED: &str = "?";


static NOTHING: Value = Value::Null;


fn field<'a>(value: &'a Value, key: &str) -> &'a Value {
    value.get(key).unwrap_or(&NOTHING)
}


fn items(value: &Value) -> impl Iterator<Item = &Value> {
    value.as_array().into_iter().flatten()
}


fn name_of(value: &Value) -> &str {
    field(value, "name").as_str().unwrap_or(UNNAMED)
}


fn names_feature(text: &Value) -> bool {
    text.as_str().is_some_and(|name| name.ends_with(FEATURE))
}


fn allowed_definition(package: &str, members: &Value) -> bool {
    let list: Vec<&Value> = items(members).collect();
    match package {
        CHANNEL_PACKAGE => list.len() == 1 && list.iter().all(|member| member.as_str() == Some(CHANNEL_DEFINITION)),
        COMMAND_PACKAGE => list.is_empty(),
        _ => false,
    }
}


fn feature_violations(package: &Value) -> Vec<String> {
    let name = name_of(package);
    let features = field(package, "features").as_object().into_iter().flatten();
    features
        .filter_map(|(feature, members)| {
            let defines = feature == FEATURE;
            let bad = if defines {
                !allowed_definition(name, members)
            } else {
                items(members).any(names_feature)
            };
            bad.then(|| format!("{name}: feature {feature} defines or forwards {FEATURE}"))
        })
        .collect()
}


fn dependency_violations(package: &Value) -> Vec<String> {
    let name = name_of(package);
    items(field(package, "dependencies"))
        .filter(|dependency| field(dependency, "kind").as_str() != Some(DEV_KIND))
        .filter(|dependency| items(field(dependency, "features")).any(names_feature))
        .map(|dependency| format!("{name}: a non-dev dependency on {} enables {FEATURE}", name_of(dependency)))
        .collect()
}


pub fn violations(metadata: &Value) -> Vec<String> {
    items(field(metadata, "packages"))
        .flat_map(|package| feature_violations(package).into_iter().chain(dependency_violations(package)))
        .collect()
}


fn real_metadata() -> Result<Value, Box<dyn std::error::Error>> {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let output = Command::new(cargo)
        .args(["metadata", "--format-version", "1", "--offline", "--locked"])
        .current_dir(root)
        .output()?;
    assert!(output.status.success());
    Ok(serde_json::from_slice(&output.stdout)?)
}


fn package(name: &str, features: Value, dependencies: Value) -> Value {
    json!({ "packages": [{ "name": name, "features": features, "dependencies": dependencies }] })
}


fn dependency(kind: Value, target: Value) -> Value {
    json!([{ "name": "agent-channel", "kind": kind, "target": target, "features": ["unjudged-files"] }])
}


#[test]
fn the_real_workspace_enables_the_feature_only_through_dev_dependencies() -> TestResult {
    let metadata = real_metadata()?;
    let packages: Vec<&Value> = items(field(&metadata, "packages")).collect();
    assert!(packages.iter().any(|entry| name_of(entry) == CHANNEL_PACKAGE));
    assert!(packages.iter().any(|entry| name_of(entry) == COMMAND_PACKAGE));
    let found = violations(&metadata);
    assert!(found.is_empty(), "{found:?}");
    let dev_use = packages.iter().any(|entry| {
        items(field(entry, "dependencies")).any(|item| field(item, "kind") == DEV_KIND && items(field(item, "features")).any(names_feature))
    });
    assert!(dev_use);
    Ok(())
}


#[test]
fn every_normal_or_build_form_naming_the_feature_is_found() -> TestResult {
    let inline = package("agent-windows", json!({}), dependency(Value::Null, Value::Null));
    assert_eq!(violations(&inline).len(), 1);
    let windows_only = package("agent-windows", json!({}), dependency(Value::Null, json!("cfg(windows)")));
    assert_eq!(violations(&windows_only).len(), 1);
    let build = package("x", json!({}), dependency(json!("build"), Value::Null));
    assert_eq!(violations(&build).len(), 1);
    let forwarded = package("agent-windows", json!({ "x": ["agent-channel/unjudged-files"] }), json!([]));
    assert_eq!(violations(&forwarded).len(), 1);
    let default = package("agent-command", json!({ "default": ["unjudged-files"], "unjudged-files": [] }), json!([]));
    assert_eq!(violations(&default).len(), 1);
    Ok(())
}


#[test]
fn the_two_definitions_are_exact_and_nothing_else_may_define_the_feature() -> TestResult {
    let channel = package(CHANNEL_PACKAGE, json!({ "unjudged-files": ["agent-command/unjudged-files"] }), json!([]));
    assert!(violations(&channel).is_empty());
    let command = package(COMMAND_PACKAGE, json!({ "unjudged-files": [] }), json!([]));
    assert!(violations(&command).is_empty());
    let widened = package(
        CHANNEL_PACKAGE,
        json!({ "unjudged-files": ["agent-command/unjudged-files", "x"] }),
        json!([]),
    );
    assert_eq!(violations(&widened).len(), 1);
    let swapped = package(CHANNEL_PACKAGE, json!({ "unjudged-files": ["x"] }), json!([]));
    assert_eq!(violations(&swapped).len(), 1);
    let emptied = package(CHANNEL_PACKAGE, json!({ "unjudged-files": [] }), json!([]));
    assert_eq!(violations(&emptied).len(), 1);
    let stranger = package("crates-x", json!({ "unjudged-files": [] }), json!([]));
    assert_eq!(violations(&stranger).len(), 1);
    let nameless = json!({ "packages": [{ "features": { "unjudged-files": [] } }] });
    assert_eq!(violations(&nameless).len(), 1);
    let no_lists = json!({ "packages": [{ "name": "x" }] });
    assert!(violations(&no_lists).is_empty());
    Ok(())
}


#[test]
fn a_dev_dependency_naming_the_feature_is_allowed() -> TestResult {
    let plain = package("patch-rollout", json!({}), dependency(json!("dev"), Value::Null));
    assert!(violations(&plain).is_empty());
    let windows = package("x", json!({}), dependency(json!("dev"), json!("cfg(windows)")));
    assert!(violations(&windows).is_empty());
    let untouched = package(
        "x",
        json!({ "default": [] }),
        json!([{ "name": "y", "kind": null, "features": ["other"] }]),
    );
    assert!(violations(&untouched).is_empty());
    Ok(())
}
