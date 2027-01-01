//! The marker of a package: an install of it was begun and has not yet been seen healthy with nothing waiting for a restart.

use crate::deploy_words::{WORD_INSTALL_DEADLINE, WORD_REPAIR_AFTER_RESTART, WORD_STATE_UNWRITABLE};
use crate::types::ProtectFn;
use crate::update_install::{rename_in, write_state, StateFiles};
use crate::update_stage::{entry_exists, remove_if_present};
use std::ffi::OsStr;
use std::fs::read_dir;
use std::io;
use std::path::Path;
use sys_windows::signer::sha256_hex;
use sys_windows::types::ProtectedDir;
use tracing::{error, warn};


pub const MARKER_PREFIX: &str = "repair-";


/// More packages than one PC waits for; the next one is refused, since dropping a marker would let a broken program answer `ok`.
pub const MAX_MARKERS: usize = 64;


/// The hex digits of a SHA-256.
const DIGEST_CHARS: usize = 64;


/// What a run knows of the marker of its package: none, one left by an earlier run, or its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Marker {
    Absent,
    Found,
    Created,
}


/// The digest and never the Id, which can be the name of a device; winget takes an Id in any case.
pub fn package_digest(package: &str) -> String {
    sha256_hex(package.to_ascii_lowercase().as_bytes())
}


pub fn marker_name(package: &str) -> String {
    format!("{MARKER_PREFIX}{}", package_digest(package))
}


/// Anything at the name is a marker and is never read; so is a look-up that fails.
pub fn is_marked(directory: &Path, protect: ProtectFn, package: &str) -> bool {
    let looked = protect(directory)
        .map_err(io::Error::other)
        .and_then(|held| entry_exists(&held.path.join(marker_name(package))));
    looked.unwrap_or_else(|failure| {
        warn!(kind = ?failure.kind(), "the repair marker cannot be looked up, taken as one");
        true
    })
}


fn is_marker_name(name: &OsStr) -> bool {
    name.to_str()
        .and_then(|text| text.strip_prefix(MARKER_PREFIX))
        .is_some_and(|digest| digest.len() == DIGEST_CHARS)
}


fn marker_count(directory: &Path) -> io::Result<usize> {
    read_dir(directory)?.try_fold(0, |count, entry| {
        entry.map(|found| count + usize::from(is_marker_name(&found.file_name())))
    })
}


fn write_marker(held: &ProtectedDir, package: &str) -> Result<(), &'static str> {
    let rename = |from: &str, to: &str| rename_in(held, from, to);
    let files = StateFiles {
        directory: &held.path,
        rename: &rename,
    };
    write_state(&files, &marker_name(package), &format!("{package}\n"))
}


/// Writes the marker before the install; without it nothing is run, or a cut install would answer `ok` at the next order.
pub fn create_marker(directory: &Path, protect: ProtectFn, package: &str) -> Result<(), &'static str> {
    let held = protect(directory).map_err(|failure| {
        error!(%failure, "the state directory is refused, the deploy is not started");
        WORD_STATE_UNWRITABLE
    })?;
    match marker_count(&held.path) {
        Ok(count) if count < MAX_MARKERS => write_marker(&held, package),
        Ok(count) => {
            error!(count, "too many packages wait for a repair, the deploy is not started");
            Err(WORD_STATE_UNWRITABLE)
        }
        Err(failure) => {
            error!(kind = ?failure.kind(), "the repair markers cannot be counted");
            Err(WORD_STATE_UNWRITABLE)
        }
    }
}


/// Whether the marker goes at the end of a run: always after a success; after a failure only one this run wrote, and not while the program may still break.
pub fn marker_goes(marker: Marker, result: Result<(), &'static str>) -> bool {
    match (marker, result) {
        (Marker::Absent, _) | (Marker::Found, Err(_)) => false,
        (Marker::Found | Marker::Created, Ok(())) => true,
        (Marker::Created, Err(word)) => word != WORD_REPAIR_AFTER_RESTART && word != WORD_INSTALL_DEADLINE,
    }
}


/// Deletes the marker; false when it stays, and the next order then installs once more for nothing.
pub fn forget_marker(directory: &Path, protect: ProtectFn, package: &str) -> bool {
    protect(directory)
        .map_err(io::Error::other)
        .and_then(|held| remove_if_present(&held.path.join(marker_name(package))))
        .inspect_err(|failure| error!(kind = ?failure.kind(), "the repair marker was not deleted"))
        .is_ok()
}
