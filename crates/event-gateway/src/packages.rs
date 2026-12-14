//! The package store: `Packages.Fetch` served from a read-only directory of content-addressed files, one handle per fetch.


use crate::model::{Gateway, PackageReason, Refusals, SettingsGuard};
use crate::session::settings_of;
use crate::types::OpenAtFn;
use agent_channel::model::{PackageRefusal, FETCH_FRAME_BYTES};
use agent_channel::packages::valid_digest;
use agent_channel::types::{FetchCapFn, PackageSource, PackageStream};
use agent_command::model::MAX_PACKAGE_BYTES;
use core_config::trusted_dir::open_readable_dir;
use futures_util::stream::{self, StreamExt};
use rustix::fs::{fstat, openat, FileType, Mode, OFlags};
use rustix::io::Errno;
use rustix::process::geteuid;
use std::fs::File;
use std::io::{self, Read};
use std::os::fd::OwnedFd;
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use tokio::task::spawn_blocking;


const ROOT_USER: u32 = 0;


const GROUP_OTHER_WRITE: u32 = 0o022;


/// A file opened for streaming: the handle and the size read from that same handle.
pub struct OpenPackage {
    pub file: File,
    pub size: u64,
}


/// What the stream carries between two chunks.
pub struct ChunkState {
    pub file: Arc<File>,
    pub remaining: u64,
    pub refusals: Arc<Refusals>,
}


/// The fetch cap closure: one atomic load of the cell the settings reload writes, never a lock or I/O.
pub fn package_cap(guard: &SettingsGuard) -> FetchCapFn {
    let cell = Arc::clone(&guard.package_cap);
    Box::new(move || cell.load(Ordering::SeqCst))
}


/// The package source of the gateway: one settings snapshot per fetch, counters in `Refusals`.
pub fn packages_source(gateway: Arc<Gateway>) -> PackageSource {
    Box::new(move |digest| open_package_stream(&gateway, digest))
}


pub fn open_package_stream(gateway: &Gateway, digest: &str) -> Result<PackageStream, PackageRefusal> {
    let settings = settings_of(gateway);
    match open_package(settings.packages_dir.as_deref(), digest, open_digest) {
        Ok(package) => {
            gateway.refusals.packages_served.fetch_add(1, Ordering::SeqCst);
            Ok(file_chunks(package, Arc::clone(&gateway.refusals)))
        }
        Err(reason) => {
            count_reason(&gateway.refusals, reason);
            Err(refusal_of(reason))
        }
    }
}


/// A transient failure is `Unavailable`, everything about the file itself is `NotFound`.
pub fn refusal_of(reason: PackageReason) -> PackageRefusal {
    match reason {
        PackageReason::Directory | PackageReason::Unavailable => PackageRefusal::Unavailable,
        PackageReason::Name
        | PackageReason::Unset
        | PackageReason::Missing
        | PackageReason::Symlink
        | PackageReason::NotRegular
        | PackageReason::Size
        | PackageReason::Link
        | PackageReason::Owner
        | PackageReason::Mode => PackageRefusal::NotFound,
    }
}


pub fn count_reason(refusals: &Refusals, reason: PackageReason) {
    let counter = match reason {
        PackageReason::Name => &refusals.packages_refused_name,
        PackageReason::Unset => &refusals.packages_refused_unset,
        PackageReason::Missing => &refusals.packages_refused_missing,
        PackageReason::Symlink => &refusals.packages_refused_symlink,
        PackageReason::NotRegular => &refusals.packages_refused_not_regular,
        PackageReason::Size => &refusals.packages_refused_size,
        PackageReason::Link => &refusals.packages_refused_link,
        PackageReason::Owner => &refusals.packages_refused_owner,
        PackageReason::Mode => &refusals.packages_refused_mode,
        PackageReason::Directory => &refusals.packages_refused_directory,
        PackageReason::Unavailable => &refusals.packages_refused_unavailable,
    };
    counter.fetch_add(1, Ordering::SeqCst);
}


/// The errno of an open or `fstat` as a reason: a missing name, a link under `O_NOFOLLOW` (`ELOOP`), anything else is transient.
impl From<Errno> for PackageReason {
    fn from(errno: Errno) -> Self {
        match errno {
            Errno::NOENT => Self::Missing,
            Errno::LOOP => Self::Symlink,
            _ => Self::Unavailable,
        }
    }
}


/// The size bound of the file read from the opened handle: at least one byte and at most `MAX_PACKAGE_BYTES`.
pub fn judge_size(size: i64) -> Result<u64, PackageReason> {
    u64::try_from(size)
        .ok()
        .filter(|bytes| (1..=MAX_PACKAGE_BYTES).contains(bytes))
        .ok_or(PackageReason::Size)
}


/// The file as opened is judged on its handle: one link, and written by root or by the gateway's user, no group or other write bit.
pub fn judge_file(links: impl Into<u64>, owner: u32, process_user: u32, mode: u32) -> Result<(), PackageReason> {
    if links.into() != 1 {
        Err(PackageReason::Link)
    } else if owner != process_user && owner != ROOT_USER {
        Err(PackageReason::Owner)
    } else if mode & GROUP_OTHER_WRITE != 0 {
        Err(PackageReason::Mode)
    } else {
        Ok(())
    }
}


/// The one open of a fetch: the digest name below the judged directory, never following a link, never blocking on a FIFO.
pub fn open_digest(dir: &OwnedFd, digest: &str) -> Result<OwnedFd, Errno> {
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC;
    openat(dir, digest, flags, Mode::empty())
}


/// The digest name below the judged directory, opened `O_NOFOLLOW | O_NONBLOCK` and judged on that handle; the stream reads this handle only.
pub fn open_package(directory: Option<&Path>, digest: &str, opener: OpenAtFn) -> Result<OpenPackage, PackageReason> {
    let path = directory.ok_or(PackageReason::Unset)?;
    if !valid_digest(digest) {
        Err(PackageReason::Name)
    } else {
        let dir = open_readable_dir(path, geteuid().as_raw()).map_err(|_| PackageReason::Directory)?;
        let file = File::from(opener(&dir, digest)?);
        let stat = fstat(&file)?;
        if FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile {
            judge_file(stat.st_nlink, stat.st_uid, geteuid().as_raw(), stat.st_mode)?;
            judge_size(stat.st_size).map(|size| OpenPackage { file, size })
        } else {
            Err(PackageReason::NotRegular)
        }
    }
}


/// Reads the next chunk (at most `FETCH_FRAME_BYTES`, at most what the `fstat` promised) from the one handle; a file that shrank is an error.
pub fn read_chunk(file: &File, remaining: u64) -> io::Result<Vec<u8>> {
    let wanted = remaining.min(FETCH_FRAME_BYTES as u64);
    let mut chunk = Vec::new();
    let read = file.take(wanted).read_to_end(&mut chunk)?;
    if read as u64 == wanted {
        Ok(chunk)
    } else {
        Err(io::Error::from(io::ErrorKind::UnexpectedEof))
    }
}


/// One step of the stream: `None` once the promised size is sent or after an error was yielded; the read runs off the async workers.
pub async fn next_chunk(state: ChunkState) -> Option<(io::Result<Vec<u8>>, ChunkState)> {
    if state.remaining == 0 {
        None
    } else {
        let handle = Arc::clone(&state.file);
        let remaining = state.remaining;
        let outcome = spawn_blocking(move || read_chunk(&handle, remaining))
            .await
            .map_err(io::Error::other)
            .and_then(|read| read);
        let left = outcome.as_ref().map_or(0, |chunk| remaining.saturating_sub(chunk.len() as u64));
        outcome.iter().for_each(|chunk| {
            state.refusals.packages_bytes.fetch_add(chunk.len() as u64, Ordering::SeqCst);
        });
        Some((outcome, ChunkState { remaining: left, ..state }))
    }
}


/// Streams exactly the promised size in chunks of at most `FETCH_FRAME_BYTES`, counting the bytes served.
pub fn file_chunks(package: OpenPackage, refusals: Arc<Refusals>) -> PackageStream {
    let state = ChunkState {
        file: Arc::new(package.file),
        remaining: package.size,
        refusals,
    };
    stream::unfold(state, next_chunk).boxed()
}
