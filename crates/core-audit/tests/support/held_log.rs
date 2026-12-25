//! A cut or damaged audit log and the checks on it, shared by the crates that lock their audit log themselves.

use core_audit::cli::sample_entry;
use core_audit::log::{append, genesis_log};
use core_audit::verify::verify;
use std::error::Error;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, BufReader, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};


const RECORDS: usize = 3;


const HALF: usize = 2;


const PRIVATE: u32 = 0o600;


const O_PATH: i32 = 0o10_000_000;


fn whole_log() -> Result<String, Box<dyn Error>> {
    let log = genesis_log(Vec::new());
    (0..RECORDS).try_for_each(|index| append(&log, sample_entry(index)).map(drop))?;
    Ok(String::from_utf8(log.state.into_inner()?.writer)?)
}


fn write_private(path: &Path, content: &[u8]) -> io::Result<()> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(PRIVATE)
        .open(path)?
        .write_all(content)
}


fn whole_lines(content: &[u8]) -> usize {
    content.iter().rposition(|byte| *byte == b'\n').map_or(0, |last| last + 1)
}


/// Writes a log cut in the middle of its last record and returns its bytes.
pub fn plant_cut(path: &Path) -> Result<Vec<u8>, Box<dyn Error>> {
    let full = whole_log()?;
    let ended = full.trim_end();
    let last = whole_lines(ended.as_bytes());
    let content = full.as_bytes().get(..(last + full.len()) / HALF).ok_or("cut out of range")?.to_vec();
    write_private(path, &content)?;
    Ok(content)
}


/// Writes a log whose second line was edited, with a cut last line, and returns its bytes.
pub fn plant_damaged(path: &Path) -> Result<Vec<u8>, Box<dyn Error>> {
    let content = whole_log()?.replace("setting-1", "setting-9").trim_end().as_bytes().to_vec();
    write_private(path, &content)?;
    Ok(content)
}


/// Moves the log to `moved` beside it and puts another cut log under its name.
pub fn replace(path: &Path) -> io::Result<()> {
    fs::rename(path, path.with_file_name("moved"))?;
    plant_cut(path).map(drop).map_err(|error| io::Error::other(error.to_string()))
}


pub fn copies(path: &Path) -> Result<Vec<PathBuf>, Box<dyn Error>> {
    let names = fs::read_dir(path.parent().ok_or("no parent")?)?
        .map(|entry| entry.map(|held| held.path()))
        .collect::<io::Result<Vec<_>>>()?;
    Ok(names.into_iter().filter(|name| name.to_string_lossy().contains(".torn-")).collect())
}


/// The whole lines are kept, one copy holds the cut end, and the chain verifies with exactly one record of the repair.
pub fn check_repaired(path: &Path, content: &[u8]) -> Result<(), Box<dyn Error>> {
    let (kept, rest) = content.split_at(whole_lines(content));
    let found = copies(path)?;
    let [copy] = found.as_slice() else {
        Err(format!("{} copies", found.len()))?
    };
    assert_eq!(fs::read(copy)?, rest);
    let now = fs::read(path)?;
    assert!(now.starts_with(kept));
    assert_eq!(String::from_utf8(now)?.matches("audit.torn_tail").count(), 1);
    assert_eq!(verify(BufReader::new(File::open(path)?), None)?.records, RECORDS);
    Ok(())
}


pub fn check_untouched(path: &Path, content: &[u8]) -> Result<(), Box<dyn Error>> {
    assert_eq!(fs::read(path)?, content);
    assert_eq!(copies(path)?, Vec::<PathBuf>::new());
    Ok(())
}


/// Whether another handle is refused both a shared and an exclusive lock: only an exclusive holder refuses the shared one.
pub fn is_locked_out(path: &Path) -> io::Result<bool> {
    let probe = File::open(path)?;
    Ok(matches!(probe.try_lock_shared(), Err(TryLockError::WouldBlock)) && matches!(probe.try_lock(), Err(TryLockError::WouldBlock)))
}


/// A handle on which every lock call fails with another error than "held elsewhere".
pub fn without_locks(path: &Path) -> io::Result<File> {
    OpenOptions::new().read(true).custom_flags(O_PATH).open(path)
}
