use crate::limits::MAX_PATH_STEPS;
use std::fs;
use std::io::{self, ErrorKind};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use tracing::warn;


/// Device and inode of what the path names, links followed.
pub fn identity_of(path: &Path) -> io::Result<(u64, u64)> {
    fs::metadata(path).map(|meta| (meta.dev(), meta.ino()))
}


/// The path without links; the text as it is written when it does not exist.
pub fn resolved(path: &Path) -> io::Result<PathBuf> {
    fs::canonicalize(path).or_else(|failure| {
        if failure.kind() == ErrorKind::NotFound {
            Ok(path.to_path_buf())
        } else {
            Err(failure)
        }
    })
}


/// None for a path that does not exist; any other failure stays one.
pub fn unless_absent(read: io::Result<(u64, u64)>) -> Option<io::Result<(u64, u64)>> {
    match read {
        Err(failure) if failure.kind() == ErrorKind::NotFound => None,
        other => Some(other),
    }
}


/// The identity of every directory from `/` to `directory`, by its text and by its resolved path; one that does not exist is skipped.
pub fn identities_to(directory: &Path) -> io::Result<Vec<(u64, u64)>> {
    let real = resolved(directory)?;
    let steps: Vec<&Path> = directory.ancestors().chain(real.ancestors()).take(MAX_PATH_STEPS + 1).collect();
    if steps.len() > MAX_PATH_STEPS {
        Err(io::Error::other("the path is too deep"))
    } else {
        steps.into_iter().filter_map(|step| unless_absent(identity_of(step))).collect()
    }
}


/// True when `directory` is on the path to `file`, or when that cannot be told.
pub fn passes_through(directory: &Path, file: &Path) -> bool {
    let judged = identity_of(directory).and_then(|own| identities_to(file).map(|steps| steps.contains(&own)));
    judged.unwrap_or_else(|failure| {
        let kind = failure.kind();
        warn!(?kind, "cannot compare a file with front_directory");
        true
    })
}
