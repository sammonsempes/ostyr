use crate::common::types::{Failure, TestResult};
use std::fs;
use std::path::{Path, PathBuf};


const MAX_DIRECTORIES: usize = 10_000;


const OWN_CRATE: &str = "connector-manifest";


/// Every `.rs` file below `crates/*/src` of the workspace except this crate's own, found with a work list (no recursion, a fixed bound).
fn foreign_sources() -> Result<Vec<PathBuf>, Failure> {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut pending: Vec<PathBuf> = fs::read_dir(&crates)?
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .filter(|entry| entry.file_name() != OWN_CRATE)
        .map(|entry| entry.path().join("src"))
        .filter(|path| path.is_dir())
        .collect();
    let mut files = Vec::new();
    (0..MAX_DIRECTORIES).try_for_each(|_| -> Result<(), Failure> {
        if let Some(directory) = pending.pop() {
            for entry in fs::read_dir(directory)? {
                let path = entry?.path();
                if path.is_dir() {
                    pending.push(path);
                } else if path.extension().is_some_and(|extension| extension == "rs") {
                    files.push(path);
                }
            }
        }
        Ok(())
    })?;
    assert!(pending.is_empty(), "the walk stopped before the end of the tree");
    Ok(files)
}


#[test]
fn no_crate_outside_this_one_runs_a_connector_before_its_caller_slice_exists() -> TestResult {
    let sources = foreign_sources()?;
    assert!(!sources.is_empty(), "the walk found no source file");
    let callers: Vec<PathBuf> = sources
        .into_iter()
        .filter(|path| fs::read_to_string(path).is_ok_and(|text| text.contains("run_connector(") || text.contains("run_pooled(")))
        .collect();
    assert!(callers.is_empty(), "callers of the run entry points outside the crate: {callers:?}");
    Ok(())
}
