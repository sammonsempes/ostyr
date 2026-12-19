#![cfg(unix)]

#[path = "rule_pack_support/types.rs"]
mod types;


use std::fs;
use std::path::Path;
use stream_correlation::pack_reload::load_pack;
use tempfile::{tempdir_in, TempDir};
use types::TestResult;


fn scratch() -> Result<TempDir, std::io::Error> {
    tempdir_in(env!("CARGO_TARGET_TMPDIR"))
}


fn put(dir: &Path, name: &str, text: &str) -> TestResult {
    fs::write(dir.join(name), text)?;
    Ok(())
}


const SHIPPED_MAPPING: &str = include_str!("../../../deploy/compose/config/detection-mapping.yaml");


const SHIPPED_RULES: &str = include_str!("../../../deploy/compose/config/detection-rules.yaml");


const DECOY_OPEN: &str = r#"{"@timestamp":"2026-12-19T10:00:00Z","ecs":{"version":"8.11"},"event":{"id":"d1","kind":"event","category":["file"],"type":["access"],"action":"open","dataset":"ostyr.file"},"file":{"path":"/tmp/anything","inode":"7","device":1},"ostyr":{"file":{"decoy":1}},"host":{"name":"h1"}}"#;


const DECOY_LOST: &str = r#"{"@timestamp":"2026-12-19T10:00:01Z","ecs":{"version":"8.11"},"event":{"id":"d2","kind":"event","category":["file"],"type":["access"],"action":"open","dataset":"ostyr.file"},"message":"decoy index 0 opened 3 times, records lost","ostyr":{"file":{"decoy":1}},"host":{"name":"h1"}}"#;


const PLAIN_OPEN: &str = r#"{"@timestamp":"2026-12-19T10:00:02Z","ecs":{"version":"8.11"},"event":{"id":"d3","kind":"event","category":["file"],"type":["access"],"action":"open","dataset":"ostyr.file"},"file":{"path":"/root/.aws/credentials","inode":"7","device":1},"host":{"name":"h1"}}"#;


const PATH_NAMED_PLAIN: &str = r#"{"@timestamp":"2026-12-19T10:00:03Z","ecs":{"version":"8.11"},"event":{"id":"d4","kind":"event","category":["file"],"type":["access"],"action":"open","dataset":"ostyr.file"},"file":{"path":"/root/passwords.kdbx","inode":"9","device":1},"ostyr":{"file":{"decoy":0}},"host":{"name":"h1"}}"#;


const TMP_PROCESS: &str = r#"{"@timestamp":"2026-12-19T10:00:04Z","ecs":{"version":"8.11"},"event":{"id":"p1","kind":"event","category":["process"]},"process":{"executable":"/tmp/x","name":"x"},"host":{"name":"h1"}}"#;


const WHOAMI_PROCESS: &str = r#"{"@timestamp":"2026-12-19T10:00:05Z","ecs":{"version":"8.11"},"event":{"id":"p2","kind":"event","category":["process"]},"process":{"executable":"/usr/bin/whoami","name":"whoami"},"host":{"name":"h1"}}"#;


fn case(name: &str, rule: &str, count: u32) -> String {
    format!("  - name: {name}\n    events: {name}.jsonl\n    expect:\n      - rule: {rule}\n        count: {count}\n")
}


fn write_pack(pack: &Path, rules: &str, mapping: &str, flagged: &str, flagged_count: u32) -> TestResult {
    let manifest = format!(
        "mapping: ecs.yaml\nrules:\n  - rules.yml\ncorpus:\n{}{}{}{}",
        case("flagged", "decoy-file-opened-seen", flagged_count),
        case("plain", "decoy-file-opened-seen", 0),
        case("tmp", "tmp-process-seen", 1),
        case("whoami", "whoami-run-seen", 1),
    );
    fs::create_dir_all(pack)?;
    put(pack, "pack.yaml", &manifest)?;
    put(pack, "ecs.yaml", mapping)?;
    put(pack, "rules.yml", rules)?;
    put(pack, "flagged.jsonl", &format!("{flagged}\n"))?;
    put(pack, "plain.jsonl", &format!("{PLAIN_OPEN}\n{PATH_NAMED_PLAIN}\n"))?;
    put(pack, "tmp.jsonl", &format!("{TMP_PROCESS}\n"))?;
    put(pack, "whoami.jsonl", &format!("{WHOAMI_PROCESS}\n"))
}


#[test]
fn the_shipped_rules_alert_on_a_decoy_open_and_on_the_records_lost_line_only() -> TestResult {
    let dir = scratch()?;
    let pack = dir.path().join("pack");
    write_pack(&pack, SHIPPED_RULES, SHIPPED_MAPPING, DECOY_OPEN, 1)?;
    assert!(!load_pack(&pack)?.correlations.is_empty());
    write_pack(&pack, SHIPPED_RULES, SHIPPED_MAPPING, DECOY_LOST, 1)?;
    load_pack(&pack)?;
    Ok(())
}


#[test]
fn a_rule_on_the_opener_path_instead_of_the_flag_is_caught() -> TestResult {
    let dir = scratch()?;
    let pack = dir.path().join("pack");
    let mutant = SHIPPED_RULES.replace("    Decoy: 1\n", "    TargetFilename: /root/.aws/credentials\n");
    assert_ne!(mutant, SHIPPED_RULES);
    write_pack(&pack, &mutant, SHIPPED_MAPPING, DECOY_OPEN, 1)?;
    assert!(load_pack(&pack).is_err());
    Ok(())
}


#[test]
fn a_rule_that_alerts_on_every_file_open_is_caught() -> TestResult {
    let dir = scratch()?;
    let pack = dir.path().join("pack");
    let mutant = SHIPPED_RULES.replace("    Decoy: 1\n", "    TargetFilename|startswith: /\n");
    write_pack(&pack, &mutant, SHIPPED_MAPPING, DECOY_OPEN, 1)?;
    assert!(load_pack(&pack).is_err());
    Ok(())
}


#[test]
fn a_mapping_without_the_flag_is_refused() -> TestResult {
    let dir = scratch()?;
    let pack = dir.path().join("pack");
    let mapping = SHIPPED_MAPPING.replace("      Decoy: ostyr.file.decoy\n", "");
    assert_ne!(mapping, SHIPPED_MAPPING);
    write_pack(&pack, SHIPPED_RULES, &mapping, DECOY_OPEN, 1)?;
    assert!(load_pack(&pack).is_err());
    Ok(())
}
