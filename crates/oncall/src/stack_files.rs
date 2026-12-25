//! The age of the files that jobs touch at each success: only their metadata is read, no file is ever opened.

use crate::error::FileFault;
use crate::limits::MAX_FILE_AHEAD_SECONDS;
use crate::stack_model::{FileView, WatchedFile};
use std::fs::symlink_metadata;
use std::io::Error as IoError;
use std::path::Path;
use std::time::{Duration, SystemTime};


pub fn read_fault(error: IoError) -> FileFault {
    FileFault::Read { kind: error.kind() }
}


/// The last component is never followed: a link is not a regular file.
pub fn modified_at(path: &Path) -> Result<SystemTime, FileFault> {
    let metadata = symlink_metadata(path).map_err(read_fault)?;
    if metadata.is_file() {
        metadata.modified().map_err(read_fault)
    } else {
        Err(FileFault::NotRegular)
    }
}


pub fn age_fault(modified: SystemTime, limit: Duration, wall: SystemTime) -> Option<FileFault> {
    match wall.duration_since(modified) {
        Ok(age) => (age > limit).then_some(FileFault::Old),
        Err(ahead) => (ahead.duration() > Duration::from_secs(MAX_FILE_AHEAD_SECONDS)).then_some(FileFault::Ahead),
    }
}


pub fn read_file(file: &WatchedFile, wall: SystemTime) -> FileView {
    let limit = Duration::from_secs(file.max_age_seconds);
    FileView {
        name: file.name.clone(),
        path: file.path.clone(),
        fault: modified_at(Path::new(&file.path)).map_or_else(Some, |modified| age_fault(modified, limit, wall)),
    }
}


pub fn read_files(files: &[WatchedFile], wall: SystemTime) -> Vec<FileView> {
    files.iter().map(|file| read_file(file, wall)).collect()
}
