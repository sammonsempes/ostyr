#[path = "common/types.rs"]
mod types;


use core_config::load::load_file;
use intel_feeds::export_config::{
    as_clickhouse, validate_export_file, validate_export_reader, validate_served_policy, ExportConfigError, ExportFile, ExportReader, ServedPolicy,
};
use intel_feeds::limits::{MAX_CONFIDENCE, MAX_TIMEOUT_MS, MAX_USER_BYTES};
use intel_feeds::model::{IocType, Tlp};
use std::fs;
use std::path::PathBuf;
use tempfile::tempdir;
use types::TestResult;


const DEADLINE_MS: u64 = 1_000;


const CONFIDENT: u8 = 40;


const READER_YAML: &str = "clickhouse:\n  url: https://ch.example:8443\n  user: export_reader\n  password_file: /etc/ostyr/export.password\n  database: ostyr\n  table: iocs\n";


fn reader() -> ExportReader {
    ExportReader {
        url: "https://ch.example:8443".to_owned(),
        user: "export_reader".to_owned(),
        password_file: PathBuf::from("/etc/ostyr/export.password"),
        ca_file: None,
        database: "ostyr".to_owned(),
        table: "iocs".to_owned(),
        timeout_ms: DEADLINE_MS,
    }
}


fn parsed(text: &str) -> Result<ExportFile, Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let path = dir.path().join("export.yaml");
    fs::write(&path, text)?;
    Ok(load_file::<ExportFile>(&path)?)
}


#[test]
fn a_file_parses_with_the_amber_default_and_no_tenant() -> TestResult {
    let file = parsed(READER_YAML)?;
    assert_eq!(file.policy, ServedPolicy::default());
    assert_eq!(file.policy.max_tlp, Tlp::Amber);
    assert_eq!(file.clickhouse.timeout_ms, intel_feeds::limits::DEFAULT_TIMEOUT_MS);
    validate_export_file(&file, &["loader"])?;
    assert!(parsed(&format!("{READER_YAML}  tenant: a\n")).is_err());
    assert!(parsed(&format!("{READER_YAML}policy:\n  mystery: 1\n")).is_err());
    let full = parsed(&format!(
        "{READER_YAML}policy:\n  max_tlp: green\n  min_confidence: 40\n  types: [domain, ipv4]\n"
    ))?;
    assert_eq!(full.policy.max_tlp, Tlp::Green);
    assert_eq!(full.policy.min_confidence, CONFIDENT);
    assert_eq!(full.policy.types, Some(vec![IocType::Domain, IocType::Ipv4]));
    Ok(())
}


#[test]
fn a_red_ceiling_is_a_typed_refusal_in_the_policy_and_the_file() -> TestResult {
    let red = ServedPolicy {
        max_tlp: Tlp::Red,
        ..ServedPolicy::default()
    };
    assert!(matches!(validate_served_policy(&red), Err(ExportConfigError::RedCeiling)));
    let file = parsed(&format!("{READER_YAML}policy:\n  max_tlp: red\n"))?;
    assert!(matches!(validate_export_file(&file, &[]), Err(ExportConfigError::RedCeiling)));
    [Tlp::Clear, Tlp::Green, Tlp::Amber, Tlp::AmberStrict].into_iter().try_for_each(|tlp| {
        validate_served_policy(&ServedPolicy {
            max_tlp: tlp,
            ..ServedPolicy::default()
        })
    })?;
    Ok(())
}


#[test]
fn the_policy_bounds_the_confidence_and_refuses_an_empty_type_list() -> TestResult {
    let over = ServedPolicy {
        min_confidence: MAX_CONFIDENCE + 1,
        ..ServedPolicy::default()
    };
    assert!(matches!(validate_served_policy(&over), Err(ExportConfigError::Confidence)));
    let empty = ServedPolicy {
        types: Some(Vec::new()),
        ..ServedPolicy::default()
    };
    assert!(matches!(validate_served_policy(&empty), Err(ExportConfigError::EmptyTypes)));
    let listed = ServedPolicy {
        types: Some(vec![IocType::Url]),
        min_confidence: MAX_CONFIDENCE,
        ..ServedPolicy::default()
    };
    validate_served_policy(&listed)?;
    Ok(())
}


#[test]
fn the_reader_is_checked_field_by_field() -> TestResult {
    validate_export_reader(&reader(), &[])?;
    let with = |change: fn(&mut ExportReader)| {
        let mut changed = reader();
        change(&mut changed);
        validate_export_reader(&changed, &["loader"])
    };
    assert!(matches!(
        with(|target| target.url = "http://ch.example".to_owned()),
        Err(ExportConfigError::Url(_))
    ));
    assert!(matches!(
        with(|target| target.database = "bad name".to_owned()),
        Err(ExportConfigError::Identifier(_))
    ));
    assert!(matches!(
        with(|target| target.table = "9x".to_owned()),
        Err(ExportConfigError::Identifier(_))
    ));
    assert!(matches!(with(|target| target.user = String::new()), Err(ExportConfigError::User)));
    assert!(matches!(with(|target| target.user = "a b".to_owned()), Err(ExportConfigError::User)));
    assert!(matches!(
        with(|target| target.user = "u".repeat(MAX_USER_BYTES + 1)),
        Err(ExportConfigError::User)
    ));
    assert!(matches!(with(|target| target.timeout_ms = 0), Err(ExportConfigError::Timeout)));
    assert!(matches!(
        with(|target| target.timeout_ms = MAX_TIMEOUT_MS + 1),
        Err(ExportConfigError::Timeout)
    ));
    assert!(matches!(
        with(|target| target.user = "loader".to_owned()),
        Err(ExportConfigError::ReaderIsLoader)
    ));
    Ok(())
}


#[test]
fn a_table_holding_the_staging_marker_is_refused_by_name() -> TestResult {
    let marked = ExportReader {
        table: "iocs_v2_stag".to_owned(),
        ..reader()
    };
    assert!(validate_export_reader(&marked, &[]).is_ok());
    let staging = ExportReader {
        table: "i_v2_staging".to_owned(),
        ..reader()
    };
    assert!(matches!(validate_export_reader(&staging, &[]), Err(ExportConfigError::StagingName)));
    Ok(())
}


#[test]
fn the_shared_helpers_see_the_url_user_ca_and_deadline_and_no_tenant() -> TestResult {
    let config = as_clickhouse(&reader());
    assert_eq!(config.url, "https://ch.example:8443");
    assert_eq!(config.user, "export_reader");
    assert_eq!(config.timeout_ms, DEADLINE_MS);
    assert!(config.tenant.is_empty());
    Ok(())
}
