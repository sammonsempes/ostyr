use crate::harness::long_tempdir;
use crate::seal::{counting_random, failing_random};
use crate::types::TestResult;
use agent_channel::seal::{
    create_key, is_absent, load_or_create_key, load_or_create_key_with, publish_key, read_key, remove_if_present, remove_path, write_synced,
    SealError, KEY_FILE_BYTES, KEY_ID_BYTES,
};
use agent_channel::spool::{suffixed, TEMPORARY_SUFFIX};
use core_config::secret_file::SecretFileError;
use secrecy::ExposeSecret;
use std::fs::{self, File};
use std::io;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::Path;
use std::process::Command;


const KEY_MODE: u32 = 0o600;


const OPEN_MODE: u32 = 0o644;


const WORLD_WRITABLE: u32 = 0o777;


const SHORT_KEY_BYTES: usize = KEY_FILE_BYTES - 1;


const LONG_KEY_BYTES: usize = KEY_FILE_BYTES + 1;


const SPARSE_BYTES: u64 = 1 << 40;


const FILE_NAME: &str = "spool.key";


pub fn failing_remove(_path: &Path) -> io::Result<()> {
    Err(io::Error::other("removal refused"))
}


pub fn write_key_file(path: &Path, length: usize, mode: u32) -> io::Result<()> {
    fs::write(path, vec![1u8; length])?;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
}


#[test]
fn an_absent_key_is_created_private_and_then_reused() -> TestResult {
    let dir = long_tempdir()?;
    let path = dir.path().join(FILE_NAME);
    let first = load_or_create_key(&path, counting_random)?;
    assert!(first.created);
    assert_eq!(fs::metadata(&path)?.mode() & WORLD_WRITABLE, KEY_MODE);
    assert_eq!(fs::read(&path)?.len(), KEY_FILE_BYTES);
    assert!(!suffixed(&path, TEMPORARY_SUFFIX).exists());
    let before = fs::read(&path)?;
    let second = load_or_create_key(&path, failing_random)?;
    assert!(!second.created);
    assert_eq!(fs::read(&path)?, before);
    assert_eq!(second.key.id, first.key.id);
    assert_eq!(second.key.secret.expose_secret(), first.key.secret.expose_secret());
    assert_eq!(first.key.id.len(), KEY_ID_BYTES);
    Ok(())
}


#[test]
fn a_failing_random_generator_creates_no_file() -> TestResult {
    let dir = long_tempdir()?;
    let path = dir.path().join(FILE_NAME);
    assert!(matches!(load_or_create_key(&path, failing_random), Err(SealError::Random)));
    assert_eq!(fs::read_dir(dir.path())?.count(), 0);
    Ok(())
}


#[test]
fn a_symlink_at_the_key_path_is_refused() -> TestResult {
    let dir = long_tempdir()?;
    let target = dir.path().join("target");
    write_key_file(&target, KEY_FILE_BYTES, KEY_MODE)?;
    let path = dir.path().join(FILE_NAME);
    symlink(&target, &path)?;
    let refused = load_or_create_key(&path, counting_random);
    assert!(matches!(refused, Err(SealError::KeyFile(SecretFileError::Symlink { .. }))));
    Ok(())
}


#[test]
fn a_fifo_and_a_directory_are_refused_as_not_regular() -> TestResult {
    let dir = long_tempdir()?;
    let fifo = dir.path().join("fifo.key");
    assert!(Command::new("mkfifo").arg(&fifo).status()?.success());
    assert!(matches!(
        load_or_create_key(&fifo, counting_random),
        Err(SealError::KeyFile(SecretFileError::NotRegular { .. }))
    ));
    let folder = dir.path().join("folder.key");
    fs::create_dir(&folder)?;
    assert!(matches!(
        load_or_create_key(&folder, counting_random),
        Err(SealError::KeyFile(SecretFileError::NotRegular { .. }))
    ));
    Ok(())
}


#[test]
fn a_readable_key_file_is_refused() -> TestResult {
    let dir = long_tempdir()?;
    let path = dir.path().join(FILE_NAME);
    write_key_file(&path, KEY_FILE_BYTES, OPEN_MODE)?;
    assert!(matches!(
        load_or_create_key(&path, counting_random),
        Err(SealError::KeyFile(SecretFileError::Mode { .. }))
    ));
    Ok(())
}


#[test]
fn a_key_file_of_the_wrong_length_is_refused_and_never_regenerated() -> TestResult {
    let dir = long_tempdir()?;
    let path = dir.path().join(FILE_NAME);
    [0, SHORT_KEY_BYTES, LONG_KEY_BYTES].iter().try_for_each(|length| {
        write_key_file(&path, *length, KEY_MODE)?;
        assert!(matches!(load_or_create_key(&path, counting_random), Err(SealError::KeyLength)));
        assert_eq!(fs::metadata(&path)?.len(), *length as u64);
        Ok::<(), io::Error>(())
    })?;
    Ok(())
}


#[test]
fn a_huge_sparse_key_file_is_read_up_to_the_cap_only() -> TestResult {
    let dir = long_tempdir()?;
    let path = dir.path().join(FILE_NAME);
    write_key_file(&path, 0, KEY_MODE)?;
    File::options().write(true).open(&path)?.set_len(SPARSE_BYTES)?;
    assert!(matches!(read_key(&path), Err(SealError::KeyLength)));
    Ok(())
}


#[test]
fn a_key_file_with_a_second_hard_link_is_refused() -> TestResult {
    let dir = long_tempdir()?;
    let path = dir.path().join(FILE_NAME);
    write_key_file(&path, KEY_FILE_BYTES, KEY_MODE)?;
    fs::hard_link(&path, dir.path().join("elsewhere"))?;
    assert!(matches!(load_or_create_key(&path, counting_random), Err(SealError::KeyHardLinked)));
    Ok(())
}


#[test]
fn a_crash_between_the_link_and_the_removal_is_recovered() -> TestResult {
    let dir = long_tempdir()?;
    let path = dir.path().join(FILE_NAME);
    write_key_file(&path, KEY_FILE_BYTES, KEY_MODE)?;
    let temporary = suffixed(&path, TEMPORARY_SUFFIX);
    fs::hard_link(&path, &temporary)?;
    let loaded = load_or_create_key(&path, failing_random)?;
    assert!(!loaded.created);
    assert!(!temporary.exists());
    Ok(())
}


#[test]
fn a_leftover_temporary_that_cannot_be_removed_stops_the_recovery() -> TestResult {
    let dir = long_tempdir()?;
    let path = dir.path().join(FILE_NAME);
    write_key_file(&path, KEY_FILE_BYTES, KEY_MODE)?;
    fs::hard_link(&path, dir.path().join("elsewhere"))?;
    let temporary = suffixed(&path, TEMPORARY_SUFFIX);
    fs::create_dir(&temporary)?;
    fs::write(temporary.join("inside"), b"x")?;
    assert!(matches!(load_or_create_key(&path, counting_random), Err(SealError::Io(_))));
    assert!(matches!(
        load_or_create_key_with(&path, counting_random, failing_remove),
        Err(SealError::Io(_))
    ));
    assert!(remove_if_present(&dir.path().join("absent"), remove_path).is_ok());
    Ok(())
}


#[test]
fn an_untrusted_or_missing_key_directory_is_refused() -> TestResult {
    let dir = long_tempdir()?;
    let open = dir.path().join("open");
    fs::create_dir(&open)?;
    fs::set_permissions(&open, fs::Permissions::from_mode(WORLD_WRITABLE))?;
    assert!(matches!(
        load_or_create_key(&open.join(FILE_NAME), counting_random),
        Err(SealError::Directory(_))
    ));
    assert!(matches!(
        load_or_create_key(&dir.path().join("missing").join(FILE_NAME), counting_random),
        Err(SealError::Directory(_))
    ));
    Ok(())
}


#[test]
fn a_path_below_a_file_is_an_error_not_an_absent_key() -> TestResult {
    let dir = long_tempdir()?;
    let file = dir.path().join("plain");
    fs::write(&file, b"x")?;
    let refused = read_key(&file.join(FILE_NAME));
    assert!(matches!(&refused, Err(SealError::KeyFile(_))));
    assert!(refused.as_ref().is_err_and(|error| !is_absent(error)));
    assert!(read_key(&dir.path().join("absent")).as_ref().is_err_and(is_absent));
    assert!(!is_absent(&SealError::KeyLength));
    Ok(())
}


#[test]
fn a_lost_creation_race_reads_the_winner_and_keeps_its_file() -> TestResult {
    let dir = long_tempdir()?;
    let path = dir.path().join(FILE_NAME);
    let handle = File::open(dir.path())?;
    write_key_file(&path, KEY_FILE_BYTES, KEY_MODE)?;
    let winner = fs::read(&path)?;
    assert!(!create_key(&handle, &path, counting_random, remove_path)?);
    assert_eq!(fs::read(&path)?, winner);
    assert!(!suffixed(&path, TEMPORARY_SUFFIX).exists());
    Ok(())
}


#[test]
fn every_step_of_the_creation_reports_its_failure() -> TestResult {
    let dir = long_tempdir()?;
    let path = dir.path().join(FILE_NAME);
    let handle = File::open(dir.path())?;
    let temporary = suffixed(&path, TEMPORARY_SUFFIX);
    fs::create_dir(&temporary)?;
    fs::write(temporary.join("inside"), b"x")?;
    assert!(matches!(create_key(&handle, &path, counting_random, remove_path), Err(SealError::Io(_))));
    assert!(matches!(create_key(&handle, &path, failing_random, remove_path), Err(SealError::Random)));
    fs::remove_dir_all(&temporary)?;
    assert!(matches!(publish_key(&handle, &temporary, &path, remove_path), Err(SealError::Io(_))));
    fs::write(&temporary, b"x")?;
    assert!(matches!(publish_key(&handle, &temporary, &path, failing_remove), Err(SealError::Io(_))));
    fs::remove_file(&path)?;
    fs::write(&temporary, b"x")?;
    let device = File::open("/dev/null")?;
    assert!(matches!(publish_key(&device, &temporary, &path, remove_path), Err(SealError::Io(_))));
    Ok(())
}


#[test]
fn a_write_or_a_sync_that_fails_is_an_error() -> TestResult {
    let mut read_only = File::open("/dev/null")?;
    assert!(write_synced(&mut read_only, b"x").is_err());
    let mut device = File::options().write(true).open("/dev/null")?;
    assert!(write_synced(&mut device, b"x").is_err());
    let dir = long_tempdir()?;
    let mut file = File::create(dir.path().join("ok"))?;
    write_synced(&mut file, b"x")?;
    Ok(())
}
