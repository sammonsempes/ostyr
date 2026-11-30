mod common;


use common::types::TestResult;
use core_audit::error::AuditError;
use core_audit::log::{append, genesis_log};
use core_audit::model::NewEntry;
use core_config::reload::{current_config, reload, ReloadOutcome};
use core_config::types::SharedAuditFn;
use metrics_ingest::consumer_settings::{open_consumer, OpenError};
use std::fs;
use std::io;
use std::sync::Arc;
use tempfile::tempdir;


const BASE: &str = "audit_file: /var/lib/metrics/audit.log\ningest:\n  nats_consumer: metrics-ingest\n  clickhouse_table: metric_samples\n";


const SECTION: &str = "cmdb_postgres:\n  host: postgres\n  database: ostyr\n  user: ostyr_service\n  password_file: /run/secrets/metrics_pg_password\n  ca_file: /run/secrets/pg_ca\n";


fn audit() -> Arc<SharedAuditFn> {
    let log = genesis_log(io::sink());
    Arc::new(move |entry: NewEntry| -> Result<_, AuditError> { append(&log, entry) })
}


#[test]
fn the_cmdb_section_is_optional_and_reloads_on_its_own() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("metrics.yaml");
    fs::write(&path, BASE)?;
    let engines = open_consumer(path.clone(), &audit())?;
    assert!(current_config(&engines.cmdb).is_none());
    fs::write(&path, format!("{BASE}{SECTION}"))?;
    assert!(matches!(reload(&engines.cmdb), ReloadOutcome::Applied { .. }));
    let section = current_config(&engines.cmdb);
    assert_eq!(section.as_ref().as_ref().map(|settings| settings.host.as_str()), Some("postgres"));
    assert!(matches!(reload(&engines.ingest), ReloadOutcome::Unchanged));
    fs::write(&path, BASE)?;
    assert!(matches!(reload(&engines.cmdb), ReloadOutcome::Applied { .. }));
    assert!(current_config(&engines.cmdb).is_none());
    Ok(())
}


#[test]
fn a_refused_cmdb_section_keeps_the_old_one() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("metrics.yaml");
    fs::write(&path, format!("{BASE}{SECTION}"))?;
    let engines = open_consumer(path.clone(), &audit())?;
    fs::write(&path, format!("{BASE}{}", SECTION.replace("host: postgres", "host: -x")))?;
    assert!(!matches!(reload(&engines.cmdb), ReloadOutcome::Applied { .. }));
    let kept = current_config(&engines.cmdb);
    assert_eq!(kept.as_ref().as_ref().map(|settings| settings.host.as_str()), Some("postgres"));
    let unknown = fs::write(&path, format!("{BASE}{SECTION}  extra: 1\n"));
    assert!(unknown.is_ok());
    assert!(!matches!(reload(&engines.cmdb), ReloadOutcome::Applied { .. }));
    let refused = open_consumer(path, &audit()).err().ok_or("opened")?;
    assert!(matches!(refused, OpenError::Config(_)), "{refused}");
    Ok(())
}
