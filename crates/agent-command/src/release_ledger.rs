//! What the offline tool has signed, kept beside the seed: one version of one system names one build.

use crate::release::{parse_size, valid_release_tuple, ReleaseError};
use core_audit::log::owner_only;
use core_config::secret_file::{open_secret, SecretFileError};
use std::fs::{symlink_metadata, File, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use thiserror::Error;


pub const LEDGER_SUFFIX: &str = ".signed";


pub const MAX_LEDGER_LINES: usize = 4_096;


pub const MAX_LEDGER_BYTES: u64 = 1_048_576;


/// A refusal names the file and the line, never a line's content; what is already signed is no secret.
#[derive(Debug, Error)]
pub enum LedgerError {
    #[error(transparent)]
    Release(#[from] ReleaseError),
    #[error("ledger_refused: {0}")]
    Refused(#[from] SecretFileError),
    #[error("ledger_refused: {file}: it has {links} links, one is allowed")]
    Linked { file: String, links: u64 },
    #[error("ledger_refused: {file}: replaced while this run opened it, run again")]
    Replaced { file: String },
    #[error("ledger_invalid: line {line} of {file}")]
    Line { line: usize, file: String },
    #[error("ledger_invalid: {file} is over {MAX_LEDGER_LINES} lines or {MAX_LEDGER_BYTES} bytes")]
    TooLarge { file: String },
    #[error("ledger_full: {file} has no room for one more line")]
    Full { file: String },
    #[error("ledger_failed: {file}: {source}")]
    Io {
        file: String,
        #[source]
        source: io::Error,
    },
    #[error(
        "version_already_signed: {os} {version} is signed for sha256 {sha256}, size {size}: raise version in the root Cargo.toml and build again"
    )]
    AlreadySigned {
        os: String,
        version: String,
        sha256: String,
        size: u64,
    },
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedBuild {
    pub os: String,
    pub version: String,
    pub sha256: String,
    pub size: u64,
}


/// The handle holds the exclusive lock until the ledger is dropped.
#[derive(Debug)]
pub struct Ledger {
    pub path: PathBuf,
    pub handle: File,
    pub builds: Vec<SignedBuild>,
    pub bytes: u64,
}


/// The three steps that make a line durable, injected so that a test can fail each one.
#[derive(Debug, Clone, Copy)]
pub struct LedgerSteps {
    pub append: fn(&mut File, &[u8]) -> io::Result<()>,
    pub sync: fn(&File) -> io::Result<()>,
    pub sync_directory: fn(&Path) -> io::Result<()>,
}


pub const SYSTEM_LEDGER_STEPS: LedgerSteps = LedgerSteps {
    append: append_bytes,
    sync: File::sync_all,
    sync_directory,
};


pub fn append_bytes(handle: &mut File, bytes: &[u8]) -> io::Result<()> {
    handle.write_all(bytes)
}


/// Makes the name of a new file durable; `path` is the file, not its directory.
#[cfg(unix)]
pub fn sync_directory(path: &Path) -> io::Result<()> {
    let parent = path.parent().filter(|directory| !directory.as_os_str().is_empty());
    File::open(parent.unwrap_or(Path::new(".")))?.sync_all()
}


/// Windows opens no directory as a file: only the file itself is synced there.
#[cfg(not(unix))]
pub fn sync_directory(_path: &Path) -> io::Result<()> {
    Ok(())
}


fn failed(path: &Path) -> impl FnOnce(io::Error) -> LedgerError {
    let file = path.display().to_string();
    move |source| LedgerError::Io { file, source }
}


/// The seed's own path with `.signed` after it.
pub fn ledger_path(seed_file: &Path) -> PathBuf {
    let mut name = seed_file.as_os_str().to_owned();
    name.push(LEDGER_SUFFIX);
    PathBuf::from(name)
}


/// Judges the name before the open, so that a link never makes a file somewhere else.
pub fn judge_name(path: &Path) -> Result<(), LedgerError> {
    let file = path.display().to_string();
    match symlink_metadata(path) {
        Ok(metadata) if metadata.is_symlink() => Err(SecretFileError::Symlink { file }.into()),
        Ok(metadata) if !metadata.is_file() => Err(SecretFileError::NotRegular { file }.into()),
        Ok(_) => Ok(()),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(source) => Err(LedgerError::Io { file, source }),
    }
}


/// The locked handle must still be what the name leads to, without following a link, and have no other name.
#[cfg(unix)]
pub fn judge_handle(handle: &File, path: &Path) -> Result<(), LedgerError> {
    let named = open_secret(path)?.metadata().map_err(failed(path))?;
    let held = handle.metadata().map_err(failed(path))?;
    let file = path.display().to_string();
    if (held.dev(), held.ino()) != (named.dev(), named.ino()) {
        Err(LedgerError::Replaced { file })
    } else if held.nlink() != 1 {
        Err(LedgerError::Linked { file, links: held.nlink() })
    } else {
        Ok(())
    }
}


/// Windows checks only a regular file: releases are signed on Linux.
#[cfg(not(unix))]
pub fn judge_handle(_handle: &File, path: &Path) -> Result<(), LedgerError> {
    Ok(open_secret(path).map(drop)?)
}


/// One line without its line feed: `<os> <version> <sha256> <size>`, one space between two fields.
pub fn parse_build(line: &[u8]) -> Option<SignedBuild> {
    let fields: Vec<&str> = std::str::from_utf8(line).ok()?.split(' ').collect();
    match fields.as_slice() {
        [os, version, sha256, size] => parse_size(size)
            .ok()
            .filter(|bytes| valid_release_tuple(os, version, sha256, *bytes))
            .map(|bytes| signed_build(os, version, sha256, bytes)),
        _ => None,
    }
}


pub fn signed_build(os: &str, version: &str, sha256: &str, size: u64) -> SignedBuild {
    SignedBuild {
        os: os.to_owned(),
        version: version.to_owned(),
        sha256: sha256.to_owned(),
        size,
    }
}


/// Every line must parse and end with a line feed; the counts are checked before a line is read.
pub fn parse_ledger(bytes: &[u8], path: &Path) -> Result<Vec<SignedBuild>, LedgerError> {
    let lines = || bytes.split_inclusive(|byte| *byte == b'\n');
    if bytes.len() as u64 > MAX_LEDGER_BYTES || lines().count() > MAX_LEDGER_LINES {
        Err(LedgerError::TooLarge {
            file: path.display().to_string(),
        })
    } else {
        lines()
            .zip(1..)
            .map(|(line, number)| {
                line.strip_suffix(b"\n").and_then(parse_build).ok_or_else(|| LedgerError::Line {
                    line: number,
                    file: path.display().to_string(),
                })
            })
            .collect()
    }
}


/// Opens or makes the ledger, takes its lock, judges the handle and reads through it: one handle for the whole run.
pub fn open_ledger(path: &Path) -> Result<Ledger, LedgerError> {
    judge_name(path)?;
    let handle = owner_only(OpenOptions::new().read(true).append(true).create(true))
        .open(path)
        .map_err(failed(path))?;
    handle.lock().map_err(failed(path))?;
    judge_handle(&handle, path)?;
    let mut bytes = Vec::new();
    (&handle).take(MAX_LEDGER_BYTES + 1).read_to_end(&mut bytes).map_err(failed(path))?;
    Ok(Ledger {
        builds: parse_ledger(&bytes, path)?,
        path: path.to_path_buf(),
        handle,
        bytes: bytes.len() as u64,
    })
}


/// The line of a build, with its line feed, written from the parsed values.
pub fn ledger_line(build: &SignedBuild) -> String {
    format!("{} {} {} {}\n", build.os, build.version, build.sha256, build.size)
}


/// Adds the line of a new version; an empty ledger is told on `notices` first, and its name is synced while it is still empty.
pub fn add_build<Notices: Write>(ledger: &mut Ledger, build: &SignedBuild, notices: &mut Notices, steps: &LedgerSteps) -> Result<(), LedgerError> {
    let line = ledger_line(build);
    let file = ledger.path.display().to_string();
    if ledger.builds.len() >= MAX_LEDGER_LINES || ledger.bytes + line.len() as u64 > MAX_LEDGER_BYTES {
        Err(LedgerError::Full { file })
    } else {
        if ledger.builds.is_empty() {
            writeln!(
                notices,
                "new ledger {file}: if you signed releases before, stop, copy the old .signed file here and run again"
            )
            .map_err(ReleaseError::Io)?;
            (steps.sync_directory)(&ledger.path).map_err(failed(&ledger.path))?;
        }
        (steps.append)(&mut ledger.handle, line.as_bytes()).map_err(failed(&ledger.path))
    }
}


/// Refuses another build of a version already signed; on success the build's line is in the ledger and synced.
pub fn remember_build<Notices: Write>(
    ledger: &mut Ledger,
    build: &SignedBuild,
    notices: &mut Notices,
    steps: &LedgerSteps,
) -> Result<(), LedgerError> {
    let same_version: Vec<&SignedBuild> = ledger
        .builds
        .iter()
        .filter(|known| known.os == build.os && known.version == build.version)
        .collect();
    let known_version = !same_version.is_empty();
    if let Some(other) = same_version.into_iter().find(|known| *known != build) {
        Err(LedgerError::AlreadySigned {
            os: other.os.clone(),
            version: other.version.clone(),
            sha256: other.sha256.clone(),
            size: other.size,
        })
    } else {
        if !known_version {
            add_build(ledger, build, notices, steps)?;
        }
        (steps.sync)(&ledger.handle).map_err(failed(&ledger.path))
    }
}
