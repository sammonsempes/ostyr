use crate::types::TestResult;
use dns_rpz::atomic::write_atomic;
use std::fs;
use std::path::Path;
use tempfile::tempdir;


#[test]
fn a_file_is_replaced_whole_and_no_temporary_file_is_left() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("zone.db");
    write_atomic(&path, b"first\n")?;
    assert_eq!(fs::read_to_string(&path)?, "first\n");
    write_atomic(&path, b"second\n")?;
    assert_eq!(fs::read_to_string(&path)?, "second\n");
    assert_eq!(fs::read_dir(dir.path())?.count(), 1);
    Ok(())
}


#[test]
fn a_missing_directory_is_an_error() -> TestResult {
    let dir = tempdir()?;
    assert!(write_atomic(&dir.path().join("missing").join("zone.db"), b"x").is_err());
    Ok(())
}


#[test]
fn a_path_without_a_parent_is_an_error() -> TestResult {
    assert!(write_atomic(Path::new("/"), b"x").is_err());
    Ok(())
}


#[cfg(unix)]
const COUNTER_MODE: u32 = 0o600;


#[cfg(unix)]
const ZONE_MODE: u32 = 0o640;


#[cfg(unix)]
const MODE_BITS: u32 = 0o777;


#[cfg(unix)]
#[test]
fn the_counter_style_file_is_private_and_the_zone_style_file_is_group_readable() -> TestResult {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let dir = tempdir()?;
    let counter = dir.path().join("counter");
    let zone = dir.path().join("zone.db");
    write_atomic(&counter, b"1\n")?;
    dns_rpz::atomic::write_zone_atomic(&zone, b"z\n")?;
    assert_eq!(fs::metadata(&counter)?.permissions().mode() & MODE_BITS, COUNTER_MODE);
    assert_eq!(fs::metadata(&zone)?.permissions().mode() & MODE_BITS, ZONE_MODE);
    let elsewhere = dir.path().join("elsewhere");
    fs::write(&elsewhere, b"keep\n")?;
    let link = dir.path().join("link.db");
    symlink(&elsewhere, &link)?;
    dns_rpz::atomic::write_zone_atomic(&link, b"new\n")?;
    assert_eq!(fs::read_to_string(&elsewhere)?, "keep\n");
    assert!(!fs::symlink_metadata(&link)?.file_type().is_symlink());
    assert_eq!(fs::metadata(&link)?.permissions().mode() & MODE_BITS, ZONE_MODE);
    Ok(())
}


#[test]
fn a_directory_in_the_way_leaves_it_untouched_and_no_temporary_file() -> TestResult {
    let dir = tempdir()?;
    let target = dir.path().join("zone.db");
    fs::create_dir(&target)?;
    assert!(write_atomic(&target, b"x").is_err());
    assert!(target.is_dir());
    assert_eq!(fs::read_dir(dir.path())?.count(), 1);
    Ok(())
}
