#![cfg(unix)]

#[path = "retro_cursor/types.rs"]
mod types;


use agent_channel::app::{alerting_audit, reload_context, shared_log_audit};
use core_audit::log::open_file_log;
use core_audit::tenant::AUDIT_TENANT;
use core_config::reload::{reload, ReloadOutcome};
use detection::model::MODULE;
use detection::settings::{fixed_paths, load_detection_file, open_retro_engine};
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::{Arc, LazyLock, Mutex};
use tempfile::tempdir;
use tracing::dispatcher::{with_default, Dispatch};
use types::TestResult;


const MAPPING: &str = include_str!("../../sigma-sql/mappings/ecs.yaml");


const HOSTILE_KEY_BYTES: usize = 65_536;


const MARKER: &str = "HOSTILEMARKER";


const MODE_SECRET: u32 = 0o600;


const FIXED_TEXT: &str = "the mapping file is not usable: invalid YAML or schema at line";


static ANCHOR: LazyLock<Dispatch> = LazyLock::new(|| Dispatch::new(tracing_subscriber::fmt().with_writer(io::sink).finish()));


#[derive(Clone)]
struct Capture(Arc<Mutex<Vec<u8>>>);


impl Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().map_err(|_| io::Error::other("poisoned"))?.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


fn secret(path: &Path) -> io::Result<()> {
    fs::write(path, "secret")?;
    fs::set_permissions(path, fs::Permissions::from_mode(MODE_SECRET))
}


fn service(base: &Path) -> String {
    let dir = base.display();
    format!(
        "audit_file: {dir}/audit.log\ncheckpoint_dir: {dir}/checkpoints\nalerts_file: {dir}/alerts.jsonl\nmapping_file: {dir}/mapping.yaml\nrule_files:\n  - {dir}/rules.yaml\nsink: postgres\npostgres:\n  host: 127.0.0.1\n  port: 1\n  database: ostyr\n  user: ostyr\n  password_file: {dir}/pg.pass\n  ca_file: {dir}/ca.pem\nretro:\n  tenants: [t0]\n  reader:\n    url: \"http://127.0.0.1:1\"\n    user: reader\n    password_file: {dir}/ch.pass\n    database: ostyr\n    timeout_ms: 5000\n    max_rows: 100\n    max_execution_seconds: 30\n    max_rows_to_read: 1000000\n"
    )
}


#[test]
fn a_refused_retro_reload_logs_and_audits_fixed_text_only() -> TestResult {
    LazyLock::force(&ANCHOR);
    let dir = tempdir()?;
    let base = dir.path();
    fs::write(base.join("mapping.yaml"), MAPPING)?;
    fs::write(base.join("ca.pem"), "ca")?;
    secret(&base.join("pg.pass"))?;
    secret(&base.join("ch.pass"))?;
    let path = base.join("detection.yaml");
    fs::write(&path, service(base))?;
    let file = load_detection_file(&path)?;
    let log = Arc::new(open_file_log(&file.audit_file)?);
    let engine = open_retro_engine(
        path.clone(),
        fixed_paths(&file),
        alerting_audit(shared_log_audit(&log)),
        reload_context(&path, MODULE, AUDIT_TENANT, "retro"),
    )?;
    fs::write(base.join("mapping.yaml"), format!("{MARKER}\u{1b}{}: 1\n", "k".repeat(HOSTILE_KEY_BYTES)))?;
    let captured = Arc::new(Mutex::new(Vec::new()));
    let writer = Capture(Arc::clone(&captured));
    let dispatch = Dispatch::new(tracing_subscriber::fmt().with_ansi(false).with_writer(move || writer.clone()).finish());
    let outcome = with_default(&dispatch, || reload(&engine));
    assert!(matches!(outcome, ReloadOutcome::Refused { .. }));
    let logged = String::from_utf8_lossy(&captured.lock().map_err(|_| "poisoned")?).into_owned();
    let audit = fs::read_to_string(base.join("audit.log"))?;
    assert!(audit.contains(FIXED_TEXT), "{audit}");
    assert!(logged.contains(FIXED_TEXT), "{logged}");
    [&logged, &audit].iter().for_each(|text| {
        assert!(
            !text.contains(MARKER) && !text.contains('\u{1b}') && !text.contains("\\u001b"),
            "{}",
            text.len()
        );
    });
    assert!(logged.len() + audit.len() < HOSTILE_KEY_BYTES);
    Ok(())
}
