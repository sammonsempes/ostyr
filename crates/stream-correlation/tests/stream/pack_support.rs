use crate::support::{failed_login, process, BRUTE_FORCE, LOGIN, MAPPING, SEC_3};
use crate::types::TestResult;
use std::error::Error;
use std::fs;
use std::path::Path;
use stream_correlation::pack::PackError;
use stream_correlation::pack_reload::load_pack;
use tempfile::TempDir;


pub const SEC_6: i64 = 6;


pub const GOOD_MANIFEST: &str = "mapping: ecs.yaml
rules:
  - rules.yml
corpus:
  - name: brute
    events: brute.jsonl
    expect:
      - rule: brute-force
        count: 1
";


pub fn pack_dir() -> Result<TempDir, Box<dyn Error>> {
    Ok(tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?)
}


pub fn put(dir: &Path, name: &str, text: &str) -> TestResult {
    fs::write(dir.join(name), text)?;
    Ok(())
}


pub fn lines(events: &[serde_json::Value]) -> String {
    events.iter().map(|event| format!("{event}\n")).collect()
}


pub fn brute_events() -> String {
    lines(&(0..SEC_3).map(|second| failed_login(second, "x", "h1")).collect::<Vec<_>>())
}


pub fn other_event() -> String {
    lines(&[process(SEC_6, "d", "h1", "/bin/ls", "ls")])
}


pub fn rules_text() -> String {
    [LOGIN, BRUTE_FORCE].join("\n---\n")
}


pub fn good_pack() -> Result<TempDir, Box<dyn Error>> {
    let dir = pack_dir()?;
    put(dir.path(), "pack.yaml", GOOD_MANIFEST)?;
    put(dir.path(), "ecs.yaml", MAPPING)?;
    put(dir.path(), "rules.yml", &rules_text())?;
    put(dir.path(), "brute.jsonl", &brute_events())?;
    Ok(dir)
}


pub fn pack_with(manifest: &str, files: &[(&str, &str)]) -> Result<TempDir, Box<dyn Error>> {
    let dir = good_pack()?;
    put(dir.path(), "pack.yaml", manifest)?;
    files.iter().try_for_each(|(name, text)| put(dir.path(), name, text))?;
    Ok(dir)
}


pub fn refusal(dir: &Path) -> Result<PackError, Box<dyn Error>> {
    load_pack(dir).err().ok_or_else(|| "the pack was accepted".into())
}


pub fn refusal_text(dir: &Path) -> Result<String, Box<dyn Error>> {
    Ok(refusal(dir)?.to_string())
}


pub fn error_chain(error: &dyn Error) -> String {
    std::iter::successors(Some(error), |&current| current.source())
        .map(|cause| format!("{cause} {cause:?}"))
        .collect::<Vec<String>>()
        .join(" ")
}
