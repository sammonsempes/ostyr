#![cfg(unix)]

#[path = "retro_cursor/types.rs"]
mod types;


use detection::error::StateDirError;
use detection::state_dir::open_state_dir;
use std::fs::{self, DirBuilder};
use std::os::unix::fs::{symlink, DirBuilderExt, PermissionsExt};
use tempfile::tempdir;
use types::TestResult;


const MODE_MASK: u32 = 0o777;


const MODE_OWNER_ONLY: u32 = 0o700;


const MODE_GROUP_READ: u32 = 0o750;


const MODE_OTHER_READ: u32 = 0o705;


#[test]
fn a_missing_directory_is_created_owner_only_with_its_parents() -> TestResult {
    let directory = tempdir()?;
    let nested = directory.path().join("a").join("b");
    open_state_dir(&nested)?;
    assert_eq!(fs::metadata(&nested)?.permissions().mode() & MODE_MASK, MODE_OWNER_ONLY);
    assert_eq!(
        fs::metadata(directory.path().join("a"))?.permissions().mode() & MODE_MASK,
        MODE_OWNER_ONLY
    );
    open_state_dir(&nested)?;
    Ok(())
}


#[test]
fn a_directory_open_to_group_or_others_is_refused() -> TestResult {
    let directory = tempdir()?;
    let shared = directory.path().join("shared");
    DirBuilder::new().mode(MODE_GROUP_READ).create(&shared)?;
    assert!(matches!(open_state_dir(&shared), Err(StateDirError::Refused(_))));
    let readable = directory.path().join("readable");
    DirBuilder::new().mode(MODE_OTHER_READ).create(&readable)?;
    assert!(matches!(open_state_dir(&readable), Err(StateDirError::Refused(_))));
    Ok(())
}


#[test]
fn a_link_planted_in_place_of_the_directory_is_refused() -> TestResult {
    let directory = tempdir()?;
    let real = directory.path().join("real");
    DirBuilder::new().mode(MODE_OWNER_ONLY).create(&real)?;
    let planted = directory.path().join("checkpoints");
    symlink(&real, &planted)?;
    assert!(matches!(open_state_dir(&planted), Err(StateDirError::Trusted(_))));
    Ok(())
}


#[test]
fn a_directory_that_cannot_be_created_or_is_not_canonical_is_an_error() -> TestResult {
    let directory = tempdir()?;
    let file = directory.path().join("file");
    fs::write(&file, "x")?;
    assert!(matches!(open_state_dir(&file.join("child")), Err(StateDirError::Create(_))));
    assert!(matches!(
        open_state_dir(&directory.path().join("a").join("..").join("b")),
        Err(StateDirError::Trusted(_))
    ));
    Ok(())
}
