use std::fs;
use std::path::{Path, PathBuf};
use tempfile::TempDir;


#[path = "types.rs"]
mod types;


pub use types::{TestError, TestResult};


pub const MAPPING: &str = include_str!("../../../sigma-sql/mappings/ecs.yaml");


pub const RULES: &str = "title: Whoami
id: whoami
logsource:
  category: process_creation
detection:
  selection:
    Image|endswith: /whoami
  condition: selection
---
title: Whoami seen
id: whoami-seen
correlation:
  type: event_count
  rules:
    - whoami
  timespan: 5m
  condition:
    gte: 1
";


pub const EVENT: &str = r#"{"@timestamp":"2026-11-10T10:00:00Z","ecs":{"version":"8.11"},"event":{"id":"e1","kind":"event","category":["process"]},"process":{"executable":"/usr/bin/whoami"},"host":{"name":"h1"},"tenant":"evil"}"#;


pub const MANIFEST: &str = "mapping: ecs.yaml
rules:
  - rules.yml
corpus:
  - name: whoami
    events: whoami.jsonl
    expect:
      - rule: whoami-seen
        count: 1
";


pub const SERVICE_TAIL: &str = "ingest:\n  nats_url: \"nats://127.0.0.1:1\"\n  nats_consumer: detection\n";


pub fn scratch() -> Result<TempDir, TestError> {
    Ok(tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?)
}


pub fn put(dir: &Path, name: &str, text: &str) -> TestResult {
    fs::write(dir.join(name), text)?;
    Ok(())
}


pub fn write_pack(pack: &Path) -> TestResult {
    fs::create_dir_all(pack)?;
    put(pack, "pack.yaml", MANIFEST)?;
    put(pack, "ecs.yaml", MAPPING)?;
    put(pack, "rules.yml", RULES)?;
    put(pack, "whoami.jsonl", &format!("{EVENT}\n"))
}


pub fn service_text(base: &Path, source: &str, extra: &str) -> String {
    let dir = base.display();
    format!("audit_file: {dir}/audit.log\ncheckpoint_dir: {dir}/checkpoints\nalerts_file: {dir}/alerts.jsonl\n{source}{extra}{SERVICE_TAIL}")
}


pub fn pack_service(base: &Path, pack: &Path, extra: &str) -> Result<PathBuf, TestError> {
    let path = base.join("detection.yaml");
    fs::write(&path, service_text(base, &format!("rule_pack: {}\n", pack.display()), extra))?;
    Ok(path)
}
