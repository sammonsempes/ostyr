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


const CONTAINER_TAIL: &str = r#","container":{"id":"c0ffee","runtime":"docker"}"#;


fn process_named(id: &str, name: &str, container: &str) -> String {
    format!(
        r#"{{"@timestamp":"2026-12-19T10:00:06Z","ecs":{{"version":"8.11"}},"event":{{"id":"{id}","kind":"event","category":["process"]}},"process":{{"name":"{name}"}},"host":{{"name":"h1"}}{container}}}"#
    )
}


const ALERT_EVENT: &str = r#"{"@timestamp":"2026-12-19T10:00:07Z","ecs":{"version":"8.11"},"event":{"id":"i1","kind":"event","category":["network"]},"rule":{"name":"ET probe"},"host":{"name":"h1"}}"#;


const CANARY_HIT: &str = r#"{"@timestamp":"2026-12-19T10:00:08Z","ecs":{"version":"8.11"},"event":{"id":"k1","kind":"event","category":["network"],"dataset":"collector.canary_hit"},"source":{"ip":"10.99.0.2"},"destination":{"port":23}}"#;


const CANARY_SUMMARY: &str = r#"{"@timestamp":"2026-12-19T10:00:09Z","ecs":{"version":"8.11"},"event":{"id":"k2","kind":"event","category":["network"],"dataset":"collector.canary_summary"}}"#;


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
    ) + &case("ids", "ids-alert-seen", 1)
        + &case("escape", "container-escape-tool-seen", 1)
        + &case("shell", "container-shell-seen", 1)
        + &case("account", "account-change-seen", 1)
        + &case("canary", "canary-hit-seen", 1)
        + &case("summary", "canary-summary-seen", 1);
    fs::create_dir_all(pack)?;
    put(pack, "pack.yaml", &manifest)?;
    put(pack, "ecs.yaml", mapping)?;
    put(pack, "rules.yml", rules)?;
    put(pack, "flagged.jsonl", &format!("{flagged}\n"))?;
    put(pack, "plain.jsonl", &format!("{PLAIN_OPEN}\n{PATH_NAMED_PLAIN}\n"))?;
    put(pack, "tmp.jsonl", &format!("{TMP_PROCESS}\n"))?;
    put(pack, "ids.jsonl", &format!("{ALERT_EVENT}\n"))?;
    put(pack, "escape.jsonl", &format!("{}\n", process_named("e1", "chroot", CONTAINER_TAIL)))?;
    put(pack, "shell.jsonl", &format!("{}\n", process_named("e2", "sh", CONTAINER_TAIL)))?;
    put(pack, "canary.jsonl", &format!("{CANARY_HIT}\n"))?;
    put(pack, "summary.jsonl", &format!("{CANARY_SUMMARY}\n"))?;
    put(pack, "account.jsonl", &format!("{}\n", process_named("e3", "useradd", "")))?;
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
