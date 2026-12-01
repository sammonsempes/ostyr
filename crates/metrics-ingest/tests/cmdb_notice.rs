mod common;


use common::types::TestResult;
use core_audit::error::AuditError;
use core_audit::log::{append, genesis_log};
use core_audit::model::NewEntry;
use core_config::reload::{reload, ReloadOutcome};
use core_config::types::SharedAuditFn;
use metrics_ingest::consumer_settings::open_consumer;
use std::fs;
use std::io;
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use tempfile::tempdir;


const BASE: &str = "audit_file: /var/lib/metrics/audit.log\ningest:\n  nats_consumer: metrics-ingest\n  clickhouse_table: metric_samples\n";


const SECTION: &str = "cmdb_postgres:\n  host: postgres\n  database: ostyr\n  user: ostyr_service\n  password_file: /run/secrets/metrics_pg_password\n  ca_file: /run/secrets/pg_ca\n";


const CHANGES: usize = 4;


static ANCHOR: LazyLock<tracing::Dispatch> = LazyLock::new(|| tracing::Dispatch::new(tracing_subscriber::fmt().with_writer(io::sink).finish()));


#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);


impl io::Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


fn audit() -> Arc<SharedAuditFn> {
    let log = genesis_log(io::sink());
    Arc::new(move |entry: NewEntry| -> Result<_, AuditError> { append(&log, entry) })
}


#[test]
fn one_notice_per_change() -> TestResult {
    LazyLock::force(&ANCHOR);
    let bytes = Capture::default();
    let writer = bytes.clone();
    let subscriber = tracing_subscriber::fmt().with_ansi(false).with_writer(move || writer.clone()).finish();
    let dir = tempdir()?;
    let path = dir.path().join("metrics.yaml");
    fs::write(&path, format!("{BASE}{SECTION}"))?;
    let engines = open_consumer(path.clone(), &audit())?;
    let applied = tracing::subscriber::with_default(subscriber, || -> Result<usize, Box<dyn std::error::Error>> {
        fs::write(&path, format!("{BASE}{}", SECTION.replace("host: postgres", "host: other")))?;
        let edited = reload(&engines.cmdb);
        fs::write(&path, BASE)?;
        let disabled = reload(&engines.cmdb);
        fs::write(&path, format!("{BASE}{SECTION}"))?;
        let enabled = reload(&engines.cmdb);
        fs::write(&path, format!("{BASE}{}", SECTION.replace("host: postgres", "host: third")))?;
        let edited_again = reload(&engines.cmdb);
        Ok([edited, disabled, enabled, edited_again]
            .iter()
            .filter(|outcome| matches!(outcome, ReloadOutcome::Applied { .. }))
            .count())
    })?;
    let logs = String::from_utf8(bytes.0.lock().unwrap_or_else(PoisonError::into_inner).clone())?;
    assert_eq!(applied, CHANGES, "{logs}");
    assert_eq!(logs.matches("cmdb writer disabled").count(), 1, "{logs}");
    assert_eq!(logs.matches("cmdb writer enabled").count(), 1, "{logs}");
    Ok(())
}
