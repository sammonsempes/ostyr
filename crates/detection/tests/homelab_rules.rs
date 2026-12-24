#![cfg(unix)]

#[path = "rule_pack_support/types.rs"]
mod types;


use serde_json::{json, Value};
use sigma_sql::mapping::parse_mapping;
use std::fs;
use std::path::Path;
use stream_correlation::engine::step;
use stream_correlation::field::event_time_ms;
use stream_correlation::pack_reload::load_pack;
use stream_correlation::ruleset::{parse_ruleset, RuleSet};
use stream_correlation::types::RuleTexts;
use stream_correlation::window::State;
use tempfile::{tempdir_in, TempDir};
use types::TestResult;


const SHIPPED_MAPPING: &str = include_str!("../../../deploy/compose/config/detection-mapping.yaml");


const SHIPPED_RULES: &str = include_str!("../../../deploy/compose/config/detection-rules.yaml");


const CORRELATION_COUNT: usize = 9;


const CONTAINER: &str = r#","container":{"id":"c0ffee","runtime":"docker"}"#;


struct Case {
    rule: &'static str,
    positive: String,
    negative: String,
}


fn scratch() -> Result<TempDir, std::io::Error> {
    tempdir_in(env!("CARGO_TARGET_TMPDIR"))
}


fn process(id: &str, name: &str, executable: &str, container: &str) -> String {
    format!(
        r#"{{"@timestamp":"2026-12-20T10:00:00Z","ecs":{{"version":"8.11"}},"event":{{"id":"{id}","kind":"event","category":["process"],"type":["start"]}},"process":{{"executable":"{executable}","name":"{name}"}},"host":{{"name":"h1"}}{container}}}"#
    )
}


fn network(id: &str, rule: &str) -> String {
    format!(
        r#"{{"@timestamp":"2026-12-20T10:00:00Z","ecs":{{"version":"8.11"}},"event":{{"id":"{id}","kind":"event","category":["network"],"type":["info"],"dataset":"suricata.alert"}},"source":{{"ip":"10.0.0.2"}},"host":{{"name":"h1"}}{rule}}}"#
    )
}


fn canary(id: &str, dataset: &str) -> String {
    format!(
        r#"{{"@timestamp":"2026-12-20T10:00:00Z","ecs":{{"version":"8.11"}},"event":{{"id":"{id}","kind":"event","category":["network"],"dataset":"{dataset}"}},"source":{{"ip":"10.0.0.2"}},"destination":{{"port":23}}}}"#
    )
}


fn file(id: &str, decoy: u8) -> String {
    format!(
        r#"{{"@timestamp":"2026-12-20T10:00:00Z","ecs":{{"version":"8.11"}},"event":{{"id":"{id}","kind":"event","category":["file"],"type":["access"]}},"file":{{"path":"/root/x"}},"ostyr":{{"file":{{"decoy":{decoy}}}}},"host":{{"name":"h1"}}}}"#
    )
}


fn cases() -> Vec<Case> {
    let alert = r#","rule":{"name":"ET SCAN probe","id":"2001"}"#;
    let bin = "/usr/bin/x";
    vec![
        Case {
            rule: "whoami-run-seen",
            positive: process("w1", "whoami", "/usr/bin/whoami", ""),
            negative: process("w2", "whoamix", bin, ""),
        },
        Case {
            rule: "decoy-file-opened-seen",
            positive: file("d1", 1),
            negative: file("d2", 0),
        },
        Case {
            rule: "tmp-process-seen",
            positive: process("a1", "x", "/dev/shm/x", ""),
            negative: process("a2", "x", "/tmpfile/x", ""),
        },
        Case {
            rule: "tmp-process-seen",
            positive: process("a3", "x", "/var/tmp/x", ""),
            negative: process("a4", "x", "/var/tmpx/x", ""),
        },
        Case {
            rule: "tmp-process-seen",
            positive: process("a5", "x", "/tmp/x", ""),
            negative: process("a6", "x", "/usr/tmp/x", ""),
        },
        Case {
            rule: "ids-alert-seen",
            positive: network("n1", alert),
            negative: network("n2", ""),
        },
        Case {
            rule: "container-escape-tool-seen",
            positive: process("c1", "nsenter", "/usr/bin/nsenter", CONTAINER),
            negative: process("c2", "nsenter", "/usr/bin/nsenter", ""),
        },
        Case {
            rule: "container-escape-tool-seen",
            positive: process("c3", "apt-get", "/usr/bin/apt-get", CONTAINER),
            negative: process("c4", "apt-getx", bin, CONTAINER),
        },
        Case {
            rule: "container-shell-seen",
            positive: process("s1", "bash", "/bin/bash", CONTAINER),
            negative: process("s2", "bash", "/bin/bash", ""),
        },
        Case {
            rule: "account-change-seen",
            positive: process("u1", "useradd", "/usr/sbin/useradd", ""),
            negative: process("u2", "useraddx", bin, ""),
        },
        Case {
            rule: "account-change-seen",
            positive: process("u3", "crontab", "/usr/bin/crontab", CONTAINER),
            negative: process("u4", "cron", "/usr/sbin/cron", ""),
        },
        Case {
            rule: "container-escape-tool-seen",
            positive: process("v1", "chroot", "/usr/bin/chroot", CONTAINER),
            negative: process("m1", "chrootx", bin, CONTAINER),
        },
        Case {
            rule: "container-escape-tool-seen",
            positive: process("v2", "apt", "/usr/bin/apt", CONTAINER),
            negative: process("m2", "aptx", bin, CONTAINER),
        },
        Case {
            rule: "container-escape-tool-seen",
            positive: process("v3", "dpkg", "/usr/bin/dpkg", CONTAINER),
            negative: process("m3", "dpkgx", bin, CONTAINER),
        },
        Case {
            rule: "container-escape-tool-seen",
            positive: process("v4", "pip", "/usr/bin/pip", CONTAINER),
            negative: process("m4", "pipx", bin, CONTAINER),
        },
        Case {
            rule: "container-shell-seen",
            positive: process("v5", "sh", "/usr/bin/sh", CONTAINER),
            negative: process("m5", "shx", bin, CONTAINER),
        },
        Case {
            rule: "account-change-seen",
            positive: process("v6", "usermod", "/usr/bin/usermod", ""),
            negative: process("m6", "usermodx", bin, ""),
        },
        Case {
            rule: "account-change-seen",
            positive: process("v7", "adduser", "/usr/bin/adduser", ""),
            negative: process("m7", "adduserx", bin, ""),
        },
        Case {
            rule: "account-change-seen",
            positive: process("v8", "at", "/usr/bin/at", ""),
            negative: process("m8", "atx", bin, ""),
        },
        Case {
            rule: "canary-hit-seen",
            positive: canary("k1", "collector.canary_hit"),
            negative: canary("k2", "collector.canary_hits"),
        },
        Case {
            rule: "canary-summary-seen",
            positive: canary("k3", "collector.canary_summary"),
            negative: canary("k4", "collector.netflow"),
        },
    ]
}


fn write_pack(pack: &Path, rules: &str, mapping: &str, with_positive: bool) -> TestResult {
    let all = cases();
    let manifest_cases: String = all
        .iter()
        .enumerate()
        .map(|(i, case)| {
            let count = u32::from(with_positive);
            format!(
                "  - name: p{i}\n    events: p{i}.jsonl\n    expect:\n      - rule: {rule}\n        count: {count}\n  - name: n{i}\n    events: n{i}.jsonl\n    expect:\n      - rule: {rule}\n        count: 0\n",
                rule = case.rule
            )
        })
        .collect();
    fs::create_dir_all(pack)?;
    fs::write(
        pack.join("pack.yaml"),
        format!("mapping: ecs.yaml\nrules:\n  - rules.yml\ncorpus:\n{manifest_cases}"),
    )?;
    fs::write(pack.join("ecs.yaml"), mapping)?;
    fs::write(pack.join("rules.yml"), rules)?;
    all.iter().enumerate().try_for_each(|(i, case)| -> TestResult {
        fs::write(pack.join(format!("p{i}.jsonl")), format!("{}\n", case.positive))?;
        fs::write(pack.join(format!("n{i}.jsonl")), format!("{}\n", case.negative))?;
        Ok(())
    })
}


fn loads(rules: &str, mapping: &str) -> Result<bool, std::io::Error> {
    let dir = scratch()?;
    let pack = dir.path().join("pack");
    write_pack(&pack, rules, mapping, true).map_err(std::io::Error::other)?;
    Ok(load_pack(&pack).is_ok())
}


#[test]
fn every_shipped_rule_matches_its_event_and_rejects_its_near_miss() -> TestResult {
    let dir = scratch()?;
    let pack = dir.path().join("pack");
    write_pack(&pack, SHIPPED_RULES, SHIPPED_MAPPING, true)?;
    assert_eq!(load_pack(&pack)?.correlations.len(), CORRELATION_COUNT);
    Ok(())
}


#[test]
fn the_corpus_alerts_when_the_positives_are_expected_to_miss() -> TestResult {
    let dir = scratch()?;
    let pack = dir.path().join("pack");
    write_pack(&pack, SHIPPED_RULES, SHIPPED_MAPPING, false)?;
    assert!(load_pack(&pack).is_err());
    Ok(())
}


#[test]
fn a_wrong_field_name_in_a_rule_is_caught() -> TestResult {
    let mutant = SHIPPED_RULES.replace("ContainerId|exists: true", "ContainerIdent|exists: true");
    assert_ne!(mutant, SHIPPED_RULES);
    assert!(!loads(&mutant, SHIPPED_MAPPING)?);
    let wrong_map = SHIPPED_MAPPING.replace("RuleName: rule.name", "RuleName: rule.label");
    assert_ne!(wrong_map, SHIPPED_MAPPING);
    assert!(!loads(SHIPPED_RULES, &wrong_map)?);
    Ok(())
}


#[test]
fn a_rule_that_ignores_the_container_is_caught() -> TestResult {
    let mutant = SHIPPED_RULES.replace("    ContainerId|exists: true\n", "");
    assert_ne!(mutant, SHIPPED_RULES);
    assert!(!loads(&mutant, SHIPPED_MAPPING)?);
    Ok(())
}


#[test]
fn a_dropped_rule_is_caught() -> TestResult {
    let start = SHIPPED_RULES.find("---\ntitle: Account or scheduled").ok_or("account rule missing")?;
    let mutant = SHIPPED_RULES.get(..start).ok_or("cut")?;
    assert!(!loads(mutant, SHIPPED_MAPPING)?);
    Ok(())
}


#[test]
fn the_ids_correlation_groups_by_host_and_rule() -> TestResult {
    let start = SHIPPED_RULES.find("id: ids-alert-seen").ok_or("ids rule missing")?;
    let block = SHIPPED_RULES.get(start..).ok_or("cut")?;
    let end = block.find("\n---").unwrap_or(block.len());
    let group = block.get(..end).ok_or("cut")?;
    assert!(group.contains("  group-by:\n    - host.name\n    - rule.name\n"));
    Ok(())
}


fn parsed(rules: &str) -> Result<RuleSet, Box<dyn std::error::Error + Send + Sync>> {
    let texts = RuleTexts::from([("detection-rules.yaml".to_owned(), rules.to_owned())]);
    Ok(parse_ruleset(&texts, &parse_mapping(SHIPPED_MAPPING)?)?)
}


fn judged_late(rules: &RuleSet, rule: &str, positive: &str) -> Result<bool, Box<dyn std::error::Error + Send + Sync>> {
    let mut state = State::default();
    let far = json!({"@timestamp": "9999-12-31T23:59:59Z", "host": {"name": "other"}});
    let quiet = step(&mut state, rules, "far", &far).is_empty();
    let event: Value = serde_json::from_str(positive)?;
    let time = event_time_ms(&event)?;
    let alerts = step(&mut state, rules, "late", &event);
    let own_time = alerts.iter().any(|alert| alert.rule_id == rule && alert.last_ms == time);
    Ok(quiet && own_time && state.counters.late == 0)
}


fn rules_blind_to_a_late_event(rules: &RuleSet) -> Result<Vec<String>, Box<dyn std::error::Error + Send + Sync>> {
    let all = cases();
    rules.correlations.iter().try_fold(Vec::new(), |mut blind, rule| {
        let verdicts = all
            .iter()
            .filter(|case| case.rule == rule.id)
            .map(|case| judged_late(rules, &rule.id, &case.positive))
            .collect::<Result<Vec<bool>, _>>()?;
        if verdicts.is_empty() || verdicts.contains(&false) {
            blind.push(rule.id.clone());
        }
        Ok(blind)
    })
}


#[test]
fn every_shipped_rule_judges_a_late_event() -> TestResult {
    let rules = parsed(SHIPPED_RULES)?;
    assert_eq!(rules.correlations.len(), CORRELATION_COUNT);
    assert_eq!(rules_blind_to_a_late_event(&rules)?, Vec::<String>::new());
    Ok(())
}


#[test]
fn a_shipped_rule_over_several_events_or_without_a_case_is_named() -> TestResult {
    let start = SHIPPED_RULES.find("id: account-change-seen").ok_or("account rule missing")?;
    let (before, block) = SHIPPED_RULES.split_at(start);
    let several = format!("{before}{}", block.replacen("gte: 1", "gte: 2", 1));
    assert_ne!(several, SHIPPED_RULES);
    assert_eq!(rules_blind_to_a_late_event(&parsed(&several)?)?, ["account-change-seen"]);
    let renamed = SHIPPED_RULES.replace("id: whoami-run-seen", "id: whoami-new-seen");
    assert_eq!(rules_blind_to_a_late_event(&parsed(&renamed)?)?, ["whoami-new-seen"]);
    Ok(())
}
