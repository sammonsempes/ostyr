use crate::judged_file::{FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT};
use crate::types::{DirAclError, ServiceError, UpdateFileError};
use crate::walk::leaf_name_fault;


pub const MAX_NAME_UNITS: usize = 255;


pub const MOVEFILE_REPLACE_EXISTING: u32 = 0x1;


pub const MOVEFILE_WRITE_THROUGH: u32 = 0x8;


pub const MOVE_FLAGS: u32 = MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH;


pub const ROLE_FROM: &str = "from";


pub const ROLE_TO: &str = "to";


pub const ROLE_NEW: &str = "new";


/// A bare file name for the directory handle: one component, no separator, `..`, drive prefix, stream, reserved device name, trailing dot or space.
pub fn update_name<'a>(role: &'static str, name: &'a str) -> Result<&'a str, UpdateFileError> {
    let bad = |reason: &'static str| UpdateFileError::BadName { role, reason };
    if name.encode_utf16().count() > MAX_NAME_UNITS {
        Err(bad("longer than a file name can be"))
    } else if name.contains(['\\', '/']) {
        Err(bad("holds a path separator"))
    } else {
        leaf_name_fault(name).map_or(Ok(name), |reason| Err(bad(reason)))
    }
}


/// Both names checked, and different: a rename onto itself is refused.
pub fn update_names<'a>(from: &'a str, to: &'a str) -> Result<(&'a str, &'a str), UpdateFileError> {
    let from_name = update_name(ROLE_FROM, from)?;
    let to_name = update_name(ROLE_TO, to)?;
    if from_name.eq_ignore_ascii_case(to_name) {
        Err(UpdateFileError::SameName)
    } else {
        Ok((from_name, to_name))
    }
}


/// What an entry of the directory must be: a plain file, not a directory, not a reparse point of any tag.
pub fn check_entry(role: &'static str, attributes: u32) -> Result<(), UpdateFileError> {
    if attributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
        Err(UpdateFileError::NotRegularFile { role })
    } else if attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        Err(UpdateFileError::ReparsePoint { role })
    } else {
        Ok(())
    }
}


/// The fixed refusal for a program directory the judge rejected: no path text, one reason per family.
pub fn directory_refusal(error: &DirAclError) -> UpdateFileError {
    let reason = match error {
        DirAclError::ReparsePoint { .. } => "a component is a reparse point",
        DirAclError::NullDacl { .. } | DirAclError::UnknownAceType { .. } | DirAclError::UntrustedAce { .. } | DirAclError::UntrustedRead { .. } => {
            "a principal other than SYSTEM and Administrators can write"
        }
        DirAclError::UntrustedOwner { .. } => "the owner is not SYSTEM or Administrators",
        DirAclError::BadPath { .. } => "not an absolute local path",
        DirAclError::IdentityMismatch { .. } => "the handle names another directory",
        _ => "it could not be judged",
    };
    UpdateFileError::DirectoryRefused { reason }
}


/// The fixed error for a descriptor that could not be built from its SDDL text: the Win32 code when the platform gave one.
pub fn descriptor_refusal(error: &ServiceError) -> UpdateFileError {
    match error {
        ServiceError::Windows { operation, code } => UpdateFileError::Windows { operation, code: *code },
        _ => UpdateFileError::Windows {
            operation: "build the executable descriptor",
            code: 0,
        },
    }
}
