use crate::common::types::TestResult;
use metric_alerts::model::{Condition, Direction, Rule, Severity};
use metric_alerts::rules::{load_rules, parse_rules, MAX_RULES};
use std::collections::BTreeSet;
use std::path::PathBuf;


const SHIPPED_RULES: &str = "../../deploy/compose/config/metric-alerts-rules.yaml";


const README: &str = "../../deploy/compose/README.md";


const TEMPLATE_START: &str = "```yaml\n  - id: host.down.pc01";


const EVERY_MACHINE_START: &str = "```yaml\n  - id: machine.down";


const FENCE: &str = "```";


const SERVERS: usize = 10;


const AGENT_INTERVAL_SECONDS: u64 = 60;


const HOST_LABEL: &str = "host.id";


const TEMPLATE_RULE_COUNT: usize = 3;


pub fn shipped_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(SHIPPED_RULES)
}


pub fn block_text(readme: &str, first: &str) -> Result<String, String> {
    let start = readme.find(first).ok_or("template block not found in the README")?;
    let body = readme.get(start + FENCE.len() + "yaml\n".len()..).ok_or("template block is empty")?;
    let end = body.find(FENCE).ok_or("template block is not closed")?;
    Ok(format!("rules:\n{}", body.get(..end).ok_or("template block is cut")?))
}


pub fn template_text(readme: &str) -> Result<String, String> {
    block_text(readme, TEMPLATE_START)
}


pub fn template_rules() -> Result<Vec<Rule>, Box<dyn std::error::Error>> {
    let readme = std::fs::read_to_string(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(README))?;
    let text = template_text(&readme)?;
    Ok(parse_rules(&mut text.as_bytes(), "README template")?.rules)
}


pub fn find<'a>(rules: &'a [Rule], id: &str) -> Result<&'a Rule, String> {
    rules.iter().find(|rule| rule.id == id).ok_or_else(|| format!("rule {id} missing"))
}


#[test]
fn shipped_file_loads_with_fleet_rules_only() -> TestResult {
    let rules = load_rules(&shipped_path())?.rules;
    let ids: Vec<&str> = rules.iter().map(|rule| rule.id.as_str()).collect();
    assert_eq!(ids, ["host.cpu.high", "fleet.disk.root.low", "fleet.memory.low"]);
    let disk = find(&rules, "fleet.disk.root.low")?;
    assert_eq!(disk.metric, "system.filesystem.free");
    assert_eq!(disk.selector.get("mountpoint").map(String::as_str), Some("/"));
    assert!(matches!(
        disk.condition,
        Condition::Threshold {
            direction: Direction::Below,
            ..
        }
    ));
    assert_eq!(disk.severity, Severity::High);
    let memory = find(&rules, "fleet.memory.low")?;
    assert_eq!(memory.metric, "system.memory.available");
    assert!(matches!(
        memory.condition,
        Condition::Threshold {
            direction: Direction::Below,
            ..
        }
    ));
    assert_eq!(memory.severity, Severity::Medium);
    Ok(())
}


#[test]
fn shipped_file_has_no_absence_rule_and_no_per_host_selector() -> TestResult {
    let rules = load_rules(&shipped_path())?.rules;
    assert!(!rules.iter().any(|rule| matches!(rule.condition, Condition::Absence { .. })));
    assert!(!rules.iter().any(|rule| rule.selector.contains_key(HOST_LABEL)));
    Ok(())
}


#[test]
fn shipped_file_has_no_comment_and_unique_ids() -> TestResult {
    let text = std::fs::read_to_string(shipped_path())?;
    assert!(!text.lines().any(|line| line.trim_start().starts_with('#')));
    assert!(!text.contains(" #"));
    let rules = load_rules(&shipped_path())?.rules;
    let ids: BTreeSet<&str> = rules.iter().map(|rule| rule.id.as_str()).collect();
    assert_eq!(ids.len(), rules.len());
    assert!(rules.iter().all(|rule| !rule.runbook.contains("://")));
    Ok(())
}


#[test]
fn readme_template_has_the_three_kinds_for_one_host() -> TestResult {
    let rules = template_rules()?;
    assert_eq!(rules.len(), TEMPLATE_RULE_COUNT);
    let down = find(&rules, "host.down.pc01")?;
    assert_eq!(
        down.condition,
        Condition::Absence {
            interval: AGENT_INTERVAL_SECONDS
        }
    );
    assert_eq!(down.severity, Severity::High);
    assert_eq!(down.selector.get(HOST_LABEL).map(String::as_str), Some("pc01"));
    let disk = find(&rules, "host.disk.low.pc01")?;
    assert!(matches!(
        disk.condition,
        Condition::Threshold {
            direction: Direction::Below,
            ..
        }
    ));
    assert_eq!(disk.selector.get("mountpoint").map(String::as_str), Some("/"));
    assert_eq!(disk.severity, Severity::High);
    let memory = find(&rules, "host.memory.low.pc01")?;
    assert!(matches!(
        memory.condition,
        Condition::Threshold {
            direction: Direction::Below,
            ..
        }
    ));
    assert_eq!(memory.severity, Severity::Medium);
    assert!(rules.iter().all(|rule| rule.selector.get(HOST_LABEL).map(String::as_str) == Some("pc01")));
    Ok(())
}


#[test]
fn ten_servers_with_the_shipped_rules_fit_the_rule_cap() -> TestResult {
    let total = load_rules(&shipped_path())?.rules.len() + SERVERS * template_rules()?.len();
    assert!(total <= MAX_RULES);
    Ok(())
}


#[test]
fn template_text_refuses_a_missing_or_open_block() -> TestResult {
    assert!(template_text("nothing").is_err());
    assert!(template_text(&format!("{TEMPLATE_START}\n    metric: x\n")).is_err());
    assert!(template_text(TEMPLATE_START.trim_end_matches("pc01")).is_err());
    assert!(template_text(&format!("{TEMPLATE_START}\n{FENCE}\n")).is_ok());
    Ok(())
}


#[test]
fn the_rule_of_the_readme_for_every_machine_loads() -> TestResult {
    let readme = std::fs::read_to_string(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(README))?;
    let rules = parse_rules(&mut block_text(&readme, EVERY_MACHINE_START)?.as_bytes(), "README rule")?.rules;
    let rule = find(&rules, "machine.down")?;
    let interval = AGENT_INTERVAL_SECONDS;
    assert_eq!((rules.len(), &rule.condition), (1, &Condition::Absence { interval }));
    assert_eq!(rule.for_each, Some(vec![HOST_LABEL.to_owned()]));
    Ok(())
}
