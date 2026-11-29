use crate::pack_support::{brute_events, good_pack, pack_dir, pack_with, put, refusal, refusal_text, GOOD_MANIFEST};
use crate::types::TestResult;
use core_config::error::ConfigError;
use rustix::fs::{mknodat, FileType, Mode, CWD};
use std::fs::{self, File};
use std::os::unix::fs::{symlink, PermissionsExt};
use stream_correlation::pack::{PackError, MAX_PACK_BYTES, MAX_PACK_FILE_BYTES, MAX_PACK_YAML_BYTES};
use stream_correlation::pack_files::{open_pack_dir, read_capped, read_pack_file, read_pack_file_with};
use stream_correlation::pack_reload::{build_pack, load_pack};


const TWO_GIB: u64 = 2_147_483_648;


const ALL_WRITABLE: u32 = 0o777;


const FIFO_MODE: u32 = 0o600;


const THREE_BYTES: u64 = 3;


const BIG_FILES: usize = 5;


const EVIDENCE_FILES: usize = 5;


fn sparse(dir: &std::path::Path, name: &str, length: u64) -> TestResult {
    File::create(dir.join(name))?.set_len(length)?;
    Ok(())
}


fn replace_events(dir: &std::path::Path) -> TestResult {
    fs::remove_file(dir.join("brute.jsonl"))?;
    Ok(())
}


#[test]
fn a_corpus_file_that_is_a_symlink_to_a_device_is_refused() -> TestResult {
    let dir = good_pack()?;
    replace_events(dir.path())?;
    symlink("/dev/zero", dir.path().join("brute.jsonl"))?;
    assert!(matches!(refusal(dir.path())?, PackError::Config(ConfigError::Io { .. })));
    Ok(())
}


#[test]
fn a_fifo_and_a_directory_are_refused_without_blocking() -> TestResult {
    let dir = good_pack()?;
    replace_events(dir.path())?;
    mknodat(CWD, dir.path().join("brute.jsonl"), FileType::Fifo, Mode::from_raw_mode(FIFO_MODE), 0)?;
    assert!(refusal_text(dir.path())?.contains("not a regular file"));
    fs::remove_file(dir.path().join("brute.jsonl"))?;
    fs::create_dir(dir.path().join("brute.jsonl"))?;
    assert!(refusal_text(dir.path())?.contains("not a regular file"));
    Ok(())
}


#[test]
fn a_huge_sparse_file_is_cut_at_the_cap_not_read() -> TestResult {
    let dir = good_pack()?;
    replace_events(dir.path())?;
    sparse(dir.path(), "brute.jsonl", TWO_GIB)?;
    assert!(matches!(refusal(dir.path())?, PackError::Config(ConfigError::TooLarge { .. })));
    sparse(dir.path(), "pack.yaml", MAX_PACK_YAML_BYTES + 1)?;
    assert!(matches!(refusal(dir.path())?, PackError::Config(ConfigError::TooLarge { .. })));
    Ok(())
}


#[test]
fn the_pack_is_bounded_in_total_not_only_per_file() -> TestResult {
    let dir = good_pack()?;
    let names: Vec<String> = (0..BIG_FILES).map(|index| format!("z{index}.yml")).collect();
    names.iter().try_for_each(|name| sparse(dir.path(), name, MAX_PACK_FILE_BYTES))?;
    let list: String = names.iter().map(|name| format!("  - {name}\n")).collect();
    put(dir.path(), "pack.yaml", &format!("mapping: ecs.yaml\nrules:\n{list}corpus: []\n"))?;
    let text = refusal_text(dir.path())?;
    assert!(text.contains("larger than the total allowed"), "{text}");
    assert!(MAX_PACK_FILE_BYTES * (BIG_FILES as u64) > MAX_PACK_BYTES);
    Ok(())
}


#[test]
fn a_directory_others_can_write_is_refused() -> TestResult {
    let dir = good_pack()?;
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(ALL_WRITABLE))?;
    assert!(matches!(refusal(dir.path())?, PackError::Directory(_)));
    assert!(matches!(open_pack_dir(std::path::Path::new("relative")), Err(PackError::Directory(_))));
    Ok(())
}


#[test]
fn missing_files_and_a_file_listed_twice() -> TestResult {
    let dir = good_pack()?;
    fs::remove_file(dir.path().join("pack.yaml"))?;
    assert!(matches!(refusal(dir.path())?, PackError::Config(ConfigError::Io { .. })));
    let twice = GOOD_MANIFEST.replace("  - rules.yml", "  - rules.yml\n  - rules.yml");
    put(dir.path(), "pack.yaml", &twice)?;
    assert_eq!(build_pack(dir.path())?.rules.evidence.len(), EVIDENCE_FILES);
    replace_events(dir.path())?;
    assert!(matches!(refusal(dir.path())?, PackError::Config(ConfigError::Io { .. })));
    Ok(())
}


#[test]
fn a_file_name_in_a_refusal_is_the_checked_one() -> TestResult {
    let dir = pack_with(GOOD_MANIFEST, &[("brute.jsonl", &brute_events())])?;
    let handle = open_pack_dir(dir.path())?;
    let error = read_pack_file(&handle, "../x", MAX_PACK_FILE_BYTES)
        .err()
        .map(|failure| failure.to_string());
    assert!(error.is_some_and(|text| text.contains('#') && !text.contains("../x")));
    assert!(load_pack(pack_dir()?.path()).is_err());
    Ok(())
}


struct FailingReader;


impl std::io::Read for FailingReader {
    fn read(&mut self, _buffer: &mut [u8]) -> std::io::Result<usize> {
        Err(std::io::Error::other("read refused"))
    }
}


#[test]
fn a_failing_read_keeps_its_cause_and_the_cap_is_exact() -> TestResult {
    let failure = read_capped(&mut FailingReader, "x.jsonl", MAX_PACK_FILE_BYTES).err().ok_or("accepted")?;
    assert!(matches!(failure, PackError::Config(ConfigError::Io { .. })));
    assert_eq!(read_capped(&mut &b"abc"[..], "x", THREE_BYTES)?, b"abc".to_vec());
    assert!(matches!(
        read_capped(&mut &b"abcd"[..], "x", THREE_BYTES),
        Err(PackError::Config(ConfigError::TooLarge { .. }))
    ));
    Ok(())
}


fn failing_stat(_handle: &std::os::fd::OwnedFd) -> rustix::io::Result<rustix::fs::Stat> {
    Err(rustix::io::Errno::IO)
}


#[test]
fn a_failing_fstat_is_an_io_error() -> TestResult {
    let dir = good_pack()?;
    let handle = open_pack_dir(dir.path())?;
    let failure = read_pack_file_with(&handle, "brute.jsonl", MAX_PACK_FILE_BYTES, failing_stat)
        .err()
        .ok_or("accepted")?;
    assert!(matches!(failure, PackError::Config(ConfigError::Io { .. })));
    Ok(())
}
