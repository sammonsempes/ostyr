#[path = "retro_cursor/types.rs"]
mod types;


use detection::settings::{load_detection_file, retro_config_of};
use std::fs;
use tempfile::tempdir;
use types::TestResult;


const MAPPING: &str = include_str!("../../sigma-sql/mappings/ecs.yaml");


const SERVICE: &str = "audit_file: /a/audit.log\ncheckpoint_dir: /a/checkpoints\nalerts_file: /a/alerts.jsonl\nmapping_file: /a/mapping.yaml\nrule_files: []\nsink: postgres\npostgres:\n  host: 127.0.0.1\n  database: ostyr\n  user: ostyr\n  password_file: /a/pg.pass\n  ca_file: /a/ca.pem\nretro:\n  tenants: [t0]\n  reader:\n    url: \"http://127.0.0.1:8123\"\n    user: reader\n    password_file: /a/ch.pass\n    database: ostyr\n    timeout_ms: 5000\n    max_rows: 100\n    max_execution_seconds: 30\n    max_rows_to_read: 1000000\n";


const HOSTILE_KEY_BYTES: usize = 65_536;


const REFUSAL_LIMIT_BYTES: usize = 512;


const MARKER: &str = "HOSTILEMARKER";


fn mapping_refusal_text(mapping: &str) -> Result<String, Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let path = directory.path().join("detection.yaml");
    fs::write(&path, SERVICE)?;
    let error = retro_config_of(load_detection_file(&path)?, mapping, None).err().ok_or("accepted")?;
    let chain: Vec<String> = std::iter::successors(Some(&error as &dyn std::error::Error), |cause| cause.source())
        .map(|cause| format!("{cause} {cause:?}"))
        .collect();
    Ok(chain.join(" "))
}


#[test]
fn a_mapping_refusal_is_fixed_text_whatever_the_mapping_holds() -> TestResult {
    let long_key = format!("{MARKER}\u{1b}{}", "k".repeat(HOSTILE_KEY_BYTES));
    let hostile = [
        format!("{long_key}: 1\n"),
        format!("{MARKER}: 1\nproducts: {{}}\ncategories: {{}}\n"),
        format!("products: {{}}\ncategories: {{}}\nproducts: {{}}\n{MARKER}: 1\n"),
        format!("products: !{MARKER} x\ncategories: {{}}\n"),
        format!("products: {MARKER}\ncategories: {{}}\n"),
        MAPPING.replace("process.executable", &format!("{MARKER} bad name")),
    ];
    hostile.iter().try_for_each(|mapping| -> TestResult {
        let text = mapping_refusal_text(mapping)?;
        assert!(!text.contains(MARKER) && !text.contains('\u{1b}'), "{text}");
        assert!(text.contains("the mapping file is not usable"));
        assert!(text.len() < REFUSAL_LIMIT_BYTES, "{}", text.len());
        Ok(())
    })?;
    Ok(())
}
