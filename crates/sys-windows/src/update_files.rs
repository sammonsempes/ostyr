#![cfg(windows)]
use crate::console::wide_null;
use crate::native::judge_spool_path;
use crate::service_native::descriptor_from_sddl;
use crate::service_plan::{win32_code, EXECUTABLE_SDDL, PROBE_FILE_NAME};
use crate::types::{ProtectedDir, UpdateFileError};
use crate::update_plan::{check_entry, descriptor_refusal, directory_refusal, update_name, update_names, MOVE_FLAGS, ROLE_FROM, ROLE_NEW, ROLE_TO};
use std::fs::{File, OpenOptions};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::FromRawHandle;
use std::path::{Path, PathBuf};
use windows::core::{BOOL, PCWSTR};
use windows::Win32::Security::SECURITY_ATTRIBUTES;
use windows::Win32::Storage::FileSystem::{
    CreateFileW, GetDiskFreeSpaceExW, MoveFileExW, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, FILE_FLAGS_AND_ATTRIBUTES, FILE_SHARE_MODE, MOVE_FILE_FLAGS,
};


const BACKUP_SEMANTICS: u32 = 0x0200_0000;


const OPEN_REPARSE_POINT: u32 = 0x0020_0000;


const SHARE_READ_WRITE: u32 = 0x1 | 0x2;


const GENERIC_WRITE: u32 = 0x4000_0000;


fn wide_path(path: &Path) -> Vec<u16> {
    path.as_os_str().encode_wide().chain(std::iter::once(0)).collect()
}


fn probe_of(directory: &Path) -> PathBuf {
    directory.join(PROBE_FILE_NAME)
}


/// Opens the program directory once (no delete share, so it cannot be renamed or replaced while held) and judges it and every ancestor: SYSTEM and Administrators only may write, no reparse point in any component.
pub fn judge_program_directory(directory: &Path) -> Result<ProtectedDir, UpdateFileError> {
    let handle = OpenOptions::new()
        .read(true)
        .share_mode(SHARE_READ_WRITE)
        .custom_flags(BACKUP_SEMANTICS | OPEN_REPARSE_POINT)
        .open(directory)
        .map_err(|error| UpdateFileError::Io {
            operation: "open the program directory",
            kind: error.kind(),
        })?;
    judge_spool_path(&handle, &probe_of(directory)).map_err(|error| directory_refusal(&error))?;
    Ok(ProtectedDir {
        path: directory.to_path_buf(),
        handle,
    })
}


fn entry_attributes(path: &Path, operation: &'static str) -> Result<Option<u32>, UpdateFileError> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) => Ok(Some(metadata.file_attributes())),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(UpdateFileError::Io {
            operation,
            kind: error.kind(),
        }),
    }
}


/// Renames `from` to `to` inside the judged directory (`MoveFileExW`, replace-existing and write-through): the names are bare, the directory and its identity are judged again first, neither entry may be a directory or a reparse point. A running image can be renamed.
pub fn rename_replace_write_through(directory: &ProtectedDir, from: &str, to: &str) -> Result<(), UpdateFileError> {
    let (from_name, to_name) = update_names(from, to)?;
    judge_spool_path(&directory.handle, &probe_of(&directory.path)).map_err(|error| directory_refusal(&error))?;
    let from_path = directory.path.join(from_name);
    let to_path = directory.path.join(to_name);
    let source = entry_attributes(&from_path, "read the source entry")?.ok_or(UpdateFileError::Io {
        operation: "read the source entry",
        kind: std::io::ErrorKind::NotFound,
    })?;
    check_entry(ROLE_FROM, source)?;
    entry_attributes(&to_path, "read the target entry")?.map_or(Ok(()), |target| check_entry(ROLE_TO, target))?;
    let from_wide = wide_path(&from_path);
    let to_wide = wide_path(&to_path);
    // SAFETY: both buffers are NUL terminated and outlive the call; the flags are the two plan constants.
    unsafe { MoveFileExW(PCWSTR(from_wide.as_ptr()), PCWSTR(to_wide.as_ptr()), MOVE_FILE_FLAGS(MOVE_FLAGS)) }.map_err(|error| {
        UpdateFileError::Windows {
            operation: "MoveFileExW",
            code: win32_code(error.code().0.cast_unsigned()),
        }
    })
}


/// The bytes the calling user can still write on the volume holding `directory` (`GetDiskFreeSpaceExW`, the quota-aware figure).
pub fn available_bytes(directory: &Path) -> Result<u64, UpdateFileError> {
    let wide = wide_path(directory);
    let mut available: u64 = 0;
    // SAFETY: `wide` is NUL terminated and outlives the call; `available` is a live u64 that only this call writes.
    unsafe { GetDiskFreeSpaceExW(PCWSTR(wide.as_ptr()), Some(&raw mut available), None, None) }.map_err(|error| UpdateFileError::Windows {
        operation: "GetDiskFreeSpaceExW",
        code: win32_code(error.code().0.cast_unsigned()),
    })?;
    Ok(available)
}


/// Creates the bare-named file in the judged directory with `CREATE_NEW` (an existing entry of any kind is refused, a dangling symlink included: the reparse point is opened, never followed), the explicit `EXECUTABLE_SDDL` descriptor (never one inherited from the directory), write access and no sharing; the directory is judged again first.
pub fn create_new_executable(directory: &ProtectedDir, name: &str) -> Result<File, UpdateFileError> {
    let bare = update_name(ROLE_NEW, name)?;
    judge_spool_path(&directory.handle, &probe_of(&directory.path)).map_err(|error| directory_refusal(&error))?;
    let descriptor = descriptor_from_sddl(EXECUTABLE_SDDL).map_err(|error| descriptor_refusal(&error))?;
    let attributes = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(std::mem::size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(u32::MAX),
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: BOOL(0),
    };
    let wide = wide_null(&directory.path.join(bare).to_string_lossy());
    let flags = FILE_FLAGS_AND_ATTRIBUTES(FILE_ATTRIBUTE_NORMAL.0 | OPEN_REPARSE_POINT);
    // SAFETY: `wide` is NUL terminated and `attributes` points at a valid descriptor that `descriptor` keeps allocated; CREATE_NEW refuses an existing entry.
    let created = unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            GENERIC_WRITE,
            FILE_SHARE_MODE(0),
            Some(&attributes),
            CREATE_NEW,
            flags,
            None,
        )
    }
    .map_err(|error| UpdateFileError::Windows {
        operation: "CreateFileW",
        code: win32_code(error.code().0.cast_unsigned()),
    })?;
    // SAFETY: the handle was just returned by `CreateFileW` and nothing else owns it.
    Ok(unsafe { File::from_raw_handle(created.0) })
}
