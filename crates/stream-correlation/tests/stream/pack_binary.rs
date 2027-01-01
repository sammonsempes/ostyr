use crate::pack_support::{good_pack, put, GOOD_MANIFEST};
use crate::types::TestResult;
use std::process::Command;


const PROGRAM: &str = env!("CARGO_BIN_EXE_ostyr-rules");


#[test]
fn the_binary_exits_zero_on_a_good_pack_and_one_with_a_single_line_otherwise() -> TestResult {
    let dir = good_pack()?;
    let passed = Command::new(PROGRAM).arg("check").arg(dir.path()).output()?;
    assert!(passed.status.success());
    assert_eq!(String::from_utf8(passed.stdout)?, "case brute ok events 3 alerts 1\n");
    assert!(passed.stderr.is_empty());
    put(dir.path(), "pack.yaml", &GOOD_MANIFEST.replace("count: 1", "count: 2"))?;
    let failed = Command::new(PROGRAM).arg("check").arg(dir.path()).output()?;
    assert_eq!(failed.status.code(), Some(1));
    assert!(failed.stdout.is_empty());
    let line = String::from_utf8(failed.stderr)?;
    assert_eq!(line.lines().count(), 1);
    assert!(line.contains("count mismatch"), "{line}");
    let usage = Command::new(PROGRAM).output()?;
    assert_eq!(usage.status.code(), Some(1));
    assert!(String::from_utf8(usage.stderr)?.contains("usage: ostyr-rules check <pack-dir>"));
    Ok(())
}


#[test]
fn a_relative_directory_is_joined_to_the_current_directory() -> TestResult {
    let dir = good_pack()?;
    let parent = dir.path().parent().ok_or("no parent")?;
    let name = dir.path().file_name().ok_or("no name")?;
    let passed = Command::new(PROGRAM).arg("check").arg(name).current_dir(parent).output()?;
    assert!(passed.status.success());
    let dotted = Command::new(PROGRAM)
        .arg("check")
        .arg(format!("./{}", name.to_string_lossy()))
        .current_dir(parent)
        .output()?;
    assert_eq!(dotted.status.code(), Some(1));
    Ok(())
}
