#![cfg(windows)]
use crate::console::wide_null;
use crate::native::judge_spool_path;
use crate::service_native::descriptor_from_sddl;
use crate::service_plan::{win32_code, PROBE_FILE_NAME, SECRET_FILE_SDDL};
use crate::types::{FileStandard, ProtectedDir, UpdateFileError};
use crate::update_plan::{check_expiry_handle, create_failure, descriptor_refusal, directory_refusal, open_failure, update_name, ROLE_SECRET};
use std::fs::{File, OpenOptions};
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use windows::core::{BOOL, PCWSTR};
use windows::Win32::Foundation::HANDLE;
use windows::Win32::Security::SECURITY_ATTRIBUTES;
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FileDispositionInfo, FileStandardInfo, GetFileInformationByHandleEx, SetFileInformationByHandle, CREATE_NEW, FILE_ATTRIBUTE_NORMAL,
    FILE_DISPOSITION_INFO, FILE_FLAGS_AND_ATTRIBUTES, FILE_SHARE_MODE, FILE_STANDARD_INFO,
};


const OPEN_REPARSE_POINT: u32 = 0x0020_0000;


const GENERIC_READ: u32 = 0x8000_0000;


const GENERIC_WRITE: u32 = 0x4000_0000;


const DELETE: u32 = 0x0001_0000;


const READ_CONTROL: u32 = 0x0002_0000;


const NO_SHARING: u32 = 0;


const CREATE_ACCESS: u32 = GENERIC_WRITE | DELETE | READ_CONTROL;


const EXPIRY_ACCESS: u32 = GENERIC_READ | DELETE;


fn win32_failure(operation: &'static str, error: &windows::core::Error) -> u32 {
    let code = win32_code(error.code().0.cast_unsigned());
    tracing::debug!(operation, code, "secret file call failed");
    code
}


fn windows_error(operation: &'static str, error: &windows::core::Error) -> UpdateFileError {
    UpdateFileError::Windows {
        operation,
        code: win32_failure(operation, error),
    }
}


fn rejudge(directory: &ProtectedDir) -> Result<(), UpdateFileError> {
    judge_spool_path(&directory.handle, &directory.path.join(PROBE_FILE_NAME)).map_err(|error| directory_refusal(&error))
}


/// Creates the bare-named secret file in the judged directory: `CREATE_NEW` with `FILE_FLAG_OPEN_REPARSE_POINT`, the fixed `SECRET_FILE_SDDL` descriptor (owner Administrators, SYSTEM and Administrators full control, protected, nothing inherited), write, delete and read-control access, no sharing; the directory is judged again first.
pub fn create_new_secret(directory: &ProtectedDir, name: &str) -> Result<File, UpdateFileError> {
    let bare = update_name(ROLE_SECRET, name)?;
    rejudge(directory)?;
    let descriptor = descriptor_from_sddl(SECRET_FILE_SDDL).map_err(|error| descriptor_refusal(&error))?;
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
            CREATE_ACCESS,
            FILE_SHARE_MODE(NO_SHARING),
            Some(&attributes),
            CREATE_NEW,
            flags,
            None,
        )
    }
    .map_err(|error| create_failure("CreateFileW", win32_failure("CreateFileW", &error)))?;
    // SAFETY: the handle was just returned by `CreateFileW` and nothing else owns it.
    Ok(unsafe { File::from_raw_handle(created.0) })
}


/// Sets or clears the delete disposition of the open file (`FileDispositionInfo`): the file goes when the last handle closes.
pub fn set_delete_disposition(file: &File, delete: bool) -> Result<(), UpdateFileError> {
    let information = FILE_DISPOSITION_INFO { DeleteFile: delete };
    let size = u32::try_from(std::mem::size_of::<FILE_DISPOSITION_INFO>()).unwrap_or(u32::MAX);
    // SAFETY: the handle is open for the whole call (borrowed from `file`) and `information` is a live `FILE_DISPOSITION_INFO` of the size passed.
    unsafe { SetFileInformationByHandle(HANDLE(file.as_raw_handle()), FileDispositionInfo, (&raw const information).cast(), size) }
        .map_err(|error| windows_error("SetFileInformationByHandle", &error))
}


/// Deletes the file through its own handle: the disposition is set and the handle dropped, so the name is gone when the call returns unless another handle holds it.
pub fn delete_by_handle(file: File) -> Result<(), UpdateFileError> {
    set_delete_disposition(&file, true)
}


/// The link count, delete-pending and directory flags of an open handle (`GetFileInformationByHandleEx`, `FileStandardInfo`).
pub fn file_standard(file: &File) -> Result<FileStandard, UpdateFileError> {
    let mut information = FILE_STANDARD_INFO::default();
    let size = u32::try_from(std::mem::size_of::<FILE_STANDARD_INFO>()).unwrap_or(u32::MAX);
    // SAFETY: the handle is open for the whole call and `information` is a live `FILE_STANDARD_INFO` of the size passed.
    unsafe { GetFileInformationByHandleEx(HANDLE(file.as_raw_handle()), FileStandardInfo, (&raw mut information).cast(), size) }
        .map_err(|error| windows_error("GetFileInformationByHandleEx", &error))?;
    Ok(FileStandard {
        links: information.NumberOfLinks,
        delete_pending: information.DeletePending,
        directory: information.Directory,
    })
}


/// The number of hard links of the open file.
pub fn link_count(file: &File) -> Result<u32, UpdateFileError> {
    file_standard(file).map(|standard| standard.links)
}


/// Opens an existing secret file to expire it: read and delete access, no sharing, no reparse following; the handle itself must be a plain file not already marked for deletion.
pub fn open_for_expiry(directory: &ProtectedDir, name: &str) -> Result<File, UpdateFileError> {
    let bare = update_name(ROLE_SECRET, name)?;
    rejudge(directory)?;
    let file = OpenOptions::new()
        .access_mode(EXPIRY_ACCESS)
        .share_mode(NO_SHARING)
        .custom_flags(OPEN_REPARSE_POINT)
        .open(directory.path.join(bare))
        .map_err(|error| {
            error.raw_os_error().map_or(
                UpdateFileError::Io {
                    operation: "open the secret file",
                    kind: error.kind(),
                },
                |code| open_failure("open the secret file", code.cast_unsigned()),
            )
        })?;
    let attributes = file
        .metadata()
        .map_err(|error| UpdateFileError::Io {
            operation: "read the secret file attributes",
            kind: error.kind(),
        })?
        .file_attributes();
    check_expiry_handle(attributes, &file_standard(&file)?)?;
    Ok(file)
}
