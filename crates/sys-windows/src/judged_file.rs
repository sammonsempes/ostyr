use crate::types::DirAclError;
use crate::walk::leaf_name_fault;
use std::io::Read;
use std::path::Path;


pub const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;


pub const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;


pub const ERROR_SHARING_VIOLATION: i32 = 32;


/// The leaf name of a judged file: valid Unicode, no stream, trailing dot or space, not a reserved device name.
pub fn judged_leaf(path: &Path) -> Result<&str, DirAclError> {
    let bad = |reason: &'static str| DirAclError::BadPath {
        path: path.display().to_string(),
        reason,
    };
    let name = path
        .file_name()
        .and_then(|leaf| leaf.to_str())
        .ok_or_else(|| bad("no Unicode file name"))?;
    leaf_name_fault(name).map_or(Ok(name), |reason| Err(bad(reason)))
}


/// What the opened handle must be: a disk file (`GetFileType`), not a directory, not a reparse point of any tag.
pub fn judge_handle_facts(path: &Path, disk: bool, attributes: u32) -> Result<(), DirAclError> {
    if !disk || attributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
        Err(DirAclError::NotRegularFile { path: path.to_path_buf() })
    } else if attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        Err(DirAclError::ReparsePoint { path: path.to_path_buf() })
    } else {
        Ok(())
    }
}


/// A sharing violation is `InUse`, every other failure keeps only its kind.
pub fn open_error(path: &Path, error: &std::io::Error) -> DirAclError {
    if error.raw_os_error() == Some(ERROR_SHARING_VIOLATION) {
        DirAclError::InUse { path: path.to_path_buf() }
    } else {
        DirAclError::FileOpen {
            path: path.to_path_buf(),
            kind: error.kind(),
        }
    }
}


/// At most `max` bytes; one byte more is `TooLarge`, a read failure keeps only its kind.
pub fn read_judged(source: &mut dyn Read, path: &Path, max: u64) -> Result<Vec<u8>, DirAclError> {
    let mut bytes = Vec::new();
    Read::take(source, max.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|error| DirAclError::FileRead {
            path: path.to_path_buf(),
            kind: error.kind(),
        })?;
    if u64::try_from(bytes.len()).is_ok_and(|length| length > max) {
        Err(DirAclError::TooLarge {
            path: path.to_path_buf(),
            max,
        })
    } else {
        Ok(bytes)
    }
}
