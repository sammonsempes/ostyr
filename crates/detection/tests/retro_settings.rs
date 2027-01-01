#[path = "retro_cursor/types.rs"]
mod types;


use detection::model::{DetectionFile, MAX_TENANTS};
use detection::settings::{check_fixed, check_retro, check_rules, fixed_paths, load_detection_file, retro_config_of, retro_state};
use sigma_sql::mapping::parse_mapping;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use stream_correlation::ruleset::parse_ruleset;
use tempfile::tempdir;
use types::TestResult;


const MAPPING: &str = include_str!("../../sigma-sql/mappings/ecs.yaml");


const BASE: &str =
    "audit_file: /a/audit.log\ncheckpoint_dir: /a/checkpoints\nalerts_file: /a/alerts.jsonl\nmapping_file: /a/mapping.yaml\nrule_files: []\n";


const POSTGRES: &str =
    "sink: postgres\npostgres:\n  host: 127.0.0.1\n  database: ostyr\n  user: ostyr\n  password_file: /a/pg.pass\n  ca_file: /a/ca.pem\n";


const READER: &str = "  reader:\n    url: \"http://127.0.0.1:8123\"\n    user: reader\n    password_file: /a/ch.pass\n    database: ostyr\n    timeout_ms: 5000\n    max_rows: 100\n    max_execution_seconds: 30\n    max_rows_to_read: 1000000\n";


fn file_of(sink: &str, retro: &str) -> Result<DetectionFile, Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let path = directory.path().join("detection.yaml");
    fs::write(&path, format!("{BASE}{sink}{retro}"))?;
    Ok(load_detection_file(&path)?)
}


fn retro_text(tenants: &str) -> String {
    format!("retro:\n  tenants: {tenants}\n{READER}")
}


fn refused(sink: &str, tenants: &str) -> Result<String, Box<dyn std::error::Error>> {
    let error = check_retro(&file_of(sink, &retro_text(tenants))?).err().ok_or("accepted")?;
    Ok(error.to_string())
}


#[test]
fn a_file_without_a_retro_section_or_with_a_good_one_passes() -> TestResult {
    assert!(check_retro(&file_of("", "")?).is_ok());
    assert!(check_retro(&file_of(POSTGRES, &retro_text("[t0, t1]"))?).is_ok());
    Ok(())
}


#[test]
fn retro_needs_the_postgres_sink_and_a_clean_tenant_list() -> TestResult {
    assert!(refused("", "[t0]")?.contains("sink: postgres"));
    assert!(refused(POSTGRES, "[]")?.contains("between one and"));
    let many: Vec<String> = (0..=MAX_TENANTS).map(|number| format!("t{number}")).collect();
    assert!(refused(POSTGRES, &format!("[{}]", many.join(", ")))?.contains("between one and"));
    assert!(refused(POSTGRES, "[t0, t0]")?.contains("twice"));
    assert!(refused(POSTGRES, "[\"-x\"]")?.contains("core-pg refuses"));
    let bad_reader = retro_text("[t0]").replace("max_rows: 100", "max_rows: 0");
    let error = check_retro(&file_of(POSTGRES, &bad_reader)?).err().ok_or("accepted")?;
    assert!(error.to_string().contains("max_rows"));
    Ok(())
}


#[test]
fn the_tenants_and_their_presence_are_start_only() -> TestResult {
    let baseline = fixed_paths(&file_of(POSTGRES, &retro_text("[t0]"))?);
    assert!(check_fixed(&baseline, file_of(POSTGRES, &retro_text("[t0]"))?).is_ok());
    assert!(check_fixed(&baseline, file_of(POSTGRES, &retro_text("[t0, t1]"))?).is_err());
    assert!(check_fixed(&baseline, file_of(POSTGRES, "")?).is_err());
    Ok(())
}


#[test]
fn the_retro_reader_and_the_mapping_come_from_the_file_and_a_file_without_them_is_refused() -> TestResult {
    let config = retro_config_of(file_of(POSTGRES, &retro_text("[t0]"))?, MAPPING, None)?;
    assert_eq!(config.mapping_file, Path::new("/a/mapping.yaml"));
    let state = retro_state(&config);
    assert_eq!(state.get("max_rows").map(String::as_str), Some("100"));
    assert_eq!(state.get("ca_file").map(String::as_str), Some(""));
    assert_eq!(state.get("mapping_file").map(String::as_str), Some("/a/mapping.yaml"));
    let with_ca = retro_text("[t0]").replace("    user: reader", "    user: reader\n    ca_file: /a/ca.pem");
    assert_eq!(
        retro_state(&retro_config_of(file_of(POSTGRES, &with_ca)?, MAPPING, None)?)
            .get("ca_file")
            .map(String::as_str),
        Some("/a/ca.pem")
    );
    assert!(retro_config_of(file_of(POSTGRES, "")?, MAPPING, None).is_err());
    let refused = retro_config_of(file_of(POSTGRES, &retro_text("[t0]"))?, "not: [a mapping", None)
        .err()
        .ok_or("accepted")?;
    assert!(refused.to_string().contains("mapping file is not usable"));
    let digest = |text: &str| -> Result<String, Box<dyn std::error::Error>> {
        Ok(retro_config_of(file_of(POSTGRES, &retro_text("[t0]"))?, text, None)?.mapping_digest)
    };
    assert_ne!(digest(MAPPING)?, digest(&format!("{MAPPING}\n"))?);
    assert_eq!(state.get("mapping_digest"), Some(&digest(MAPPING)?));
    Ok(())
}


fn base_rule(id: &str, tagged: bool) -> String {
    let tags = if tagged { "tags:\n  - ostyr.retro\n" } else { "" };
    format!("title: Rule {id}\nid: {id}\n{tags}logsource:\n  category: process_creation\ndetection:\n  selection:\n    Image|endswith: /whoami\n  condition: selection\nlevel: low\n")
}


fn correlation(id: &str) -> String {
    format!("title: Count {id}\nid: {id}\ncorrelation:\n  type: event_count\n  rules:\n    - first\n  timespan: 5m\n  condition:\n    gte: 1\n")
}


fn rules_of(documents: &[(String, String)]) -> Result<stream_correlation::ruleset::RuleSet, Box<dyn std::error::Error>> {
    let texts: BTreeMap<String, String> = documents.iter().cloned().collect();
    Ok(parse_ruleset(&texts, &parse_mapping(MAPPING)?)?)
}


#[test]
fn a_correlation_rule_never_takes_a_retro_alert_id_and_the_tagged_rules_are_capped() -> TestResult {
    let good = rules_of(&[("a".to_owned(), base_rule("first", true)), ("b".to_owned(), correlation("count"))])?;
    assert!(check_rules(&good).is_ok());
    let reserved = rules_of(&[("a".to_owned(), base_rule("first", true)), ("b".to_owned(), correlation("retro:first"))])?;
    assert!(check_rules(&reserved)
        .err()
        .ok_or("accepted")?
        .to_string()
        .contains("reserved retro prefix"));
    let loss = rules_of(&[
        ("a".to_owned(), base_rule("first", true)),
        ("b".to_owned(), correlation("retro.loss:first")),
    ])?;
    assert!(check_rules(&loss).is_err());
    let many: Vec<(String, String)> = (0..=detection::retro_round::MAX_RETRO_RULES)
        .map(|number| (format!("f{number}"), base_rule(&format!("rule-{number}"), true)))
        .collect();
    assert!(check_rules(&rules_of(&many)?)
        .err()
        .ok_or("accepted")?
        .to_string()
        .contains("tagged for retro"));
    let untagged: Vec<(String, String)> = (0..=detection::retro_round::MAX_RETRO_RULES)
        .map(|number| (format!("f{number}"), base_rule(&format!("rule-{number}"), false)))
        .collect();
    assert!(check_rules(&rules_of(&untagged)?).is_ok());
    Ok(())
}
