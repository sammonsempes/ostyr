use crate::types::TestResult;
use std::fs;
use std::path::{Path, PathBuf};


const FEATURE: &str = "unjudged-files";


const FEATURES_SECTION: &str = "[features]";


const CHANNEL_MANIFEST: &str = "crates/agent-channel/Cargo.toml";


const COMMAND_MANIFEST: &str = "crates/agent-command/Cargo.toml";


const CHANNEL_DEFINITION: &str = r#"unjudged-files = ["agent-command/unjudged-files"]"#;


const COMMAND_DEFINITION: &str = "unjudged-files = []";


const WORKSPACE_DIRECTORIES: [&str; 2] = ["crates", "tools"];


fn definition_of(manifest: &str) -> Option<&'static str> {
    match manifest {
        CHANNEL_MANIFEST => Some(CHANNEL_DEFINITION),
        COMMAND_MANIFEST => Some(COMMAND_DEFINITION),
        _ => None,
    }
}


fn is_section(line: &str) -> bool {
    line.starts_with('[') && line.ends_with(']')
}


fn is_allowed(manifest: &str, section: &str, line: &str) -> bool {
    section.trim_end_matches(']').ends_with("dev-dependencies") || (section == FEATURES_SECTION && definition_of(manifest) == Some(line))
}


pub fn violations(manifest: &str, text: &str) -> Vec<String> {
    let mut section = String::new();
    let mut found = Vec::new();
    for (index, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if is_section(line) {
            section = line.to_owned();
        } else if line.contains(FEATURE) && !is_allowed(manifest, &section, line) {
            found.push(format!("{manifest}:{}: {FEATURE} outside a dev-dependency in {section}", index + 1));
        }
    }
    found
}


fn manifests(root: &Path) -> Result<Vec<(String, PathBuf)>, std::io::Error> {
    let mut found = Vec::new();
    for directory in WORKSPACE_DIRECTORIES {
        for entry in fs::read_dir(root.join(directory))? {
            let name = entry?.file_name().to_string_lossy().into_owned();
            let path = root.join(directory).join(&name).join("Cargo.toml");
            if path.is_file() {
                found.push((format!("{directory}/{name}/Cargo.toml"), path));
            }
        }
    }
    Ok(found)
}


#[test]
fn no_workspace_manifest_enables_the_unjudged_files_outside_a_dev_dependency() -> TestResult {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let all = manifests(&root)?;
    assert!(all.iter().any(|(name, _)| name == CHANNEL_MANIFEST));
    assert!(all.iter().any(|(name, _)| name == COMMAND_MANIFEST));
    let mut found = Vec::new();
    for (name, path) in &all {
        found.extend(violations(name, &fs::read_to_string(path)?));
    }
    assert!(found.is_empty(), "{found:?}");
    let channel = fs::read_to_string(root.join(CHANNEL_MANIFEST))?;
    let command = fs::read_to_string(root.join(COMMAND_MANIFEST))?;
    assert!(channel.lines().any(|line| line == CHANNEL_DEFINITION));
    assert!(command.lines().any(|line| line == COMMAND_DEFINITION));
    Ok(())
}


#[test]
fn a_normal_build_or_default_entry_naming_the_feature_is_found() -> TestResult {
    let dependency = "[dependencies]\nagent-channel = { path = \"../agent-channel\", features = [\"unjudged-files\"] }\n";
    assert_eq!(violations("crates/agent-windows/Cargo.toml", dependency).len(), 1);
    let build = "[build-dependencies]\nagent-command = { path = \"../agent-command\", features = [\"unjudged-files\"] }\n";
    assert_eq!(violations("crates/x/Cargo.toml", build).len(), 1);
    let forwarded = "[features]\nx = [\"agent-channel/unjudged-files\"]\n";
    assert_eq!(violations("crates/agent-windows/Cargo.toml", forwarded).len(), 1);
    let default = "[features]\ndefault = [\"unjudged-files\"]\nunjudged-files = []\n";
    assert_eq!(violations(COMMAND_MANIFEST, default).len(), 1);
    let wrong_home = "[features]\nunjudged-files = []\n";
    assert_eq!(violations("crates/x/Cargo.toml", wrong_home).len(), 1);
    let swapped = "[features]\nunjudged-files = []\n";
    assert_eq!(violations(CHANNEL_MANIFEST, swapped).len(), 1);
    Ok(())
}


#[test]
fn a_dev_dependency_naming_the_feature_is_allowed() -> TestResult {
    let plain = "[dev-dependencies]\nagent-command = { path = \"../agent-command\", features = [\"unjudged-files\"] }\n";
    assert!(violations("crates/patch-rollout/Cargo.toml", plain).is_empty());
    let target = "[target.'cfg(windows)'.dev-dependencies]\nagent-command = { features = [\"unjudged-files\"] }\n";
    assert!(violations("crates/x/Cargo.toml", target).is_empty());
    assert!(violations(COMMAND_MANIFEST, "[features]\nunjudged-files = []\n").is_empty());
    Ok(())
}
