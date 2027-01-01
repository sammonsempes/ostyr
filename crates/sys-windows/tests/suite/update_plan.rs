use crate::types::TestResult;
use std::path::PathBuf;
use sys_windows::types::FileStandard;
use sys_windows::types::{DirAclError, ServiceError, UpdateFileError};
use sys_windows::update_plan::{
    check_entry, descriptor_refusal, directory_refusal, update_name, update_names, MAX_NAME_UNITS, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
    MOVE_FLAGS, ROLE_NEW,
};
use sys_windows::update_plan::{check_expiry_handle, create_failure, open_failure, ROLE_SECRET};


const INVALID_PARAMETER: u32 = 87;


const DIRECTORY: u32 = 0x10;


const REPARSE_POINT: u32 = 0x400;


const ARCHIVE: u32 = 0x20;


const REPLACE_EXISTING_VALUE: u32 = 0x1;


const WRITE_THROUGH_VALUE: u32 = 0x8;


const BOTH_FLAGS_VALUE: u32 = REPLACE_EXISTING_VALUE | WRITE_THROUGH_VALUE;


const UNKNOWN_ACE_KIND: u8 = 9;


const SOME_BITS: u32 = 2;


fn path() -> PathBuf {
    PathBuf::from("C:\\Program Files\\Ostyr")
}


#[test]
fn the_move_flags_replace_and_write_through() -> TestResult {
    assert_eq!(MOVEFILE_REPLACE_EXISTING, REPLACE_EXISTING_VALUE);
    assert_eq!(MOVEFILE_WRITE_THROUGH, WRITE_THROUGH_VALUE);
    assert_eq!(MOVE_FLAGS & MOVEFILE_WRITE_THROUGH, MOVEFILE_WRITE_THROUGH);
    assert_eq!(MOVE_FLAGS & MOVEFILE_REPLACE_EXISTING, MOVEFILE_REPLACE_EXISTING);
    assert_eq!(MOVE_FLAGS, BOTH_FLAGS_VALUE);
    Ok(())
}


#[test]
fn plain_names_are_accepted() -> TestResult {
    assert_eq!(update_name("from", "ostyr-agent.exe")?, "ostyr-agent.exe");
    assert_eq!(update_name("to", "previous.exe")?, "previous.exe");
    assert_eq!(update_name("to", "ostyr-agent.exe.new")?, "ostyr-agent.exe.new");
    Ok(())
}


#[test]
fn every_name_that_could_leave_the_directory_is_refused() -> TestResult {
    let hostile = [
        "",
        "a\\b.exe",
        "..\\a.exe",
        "a/b.exe",
        "/a.exe",
        "\\a.exe",
        "..",
        ".",
        "C:a.exe",
        "C:\\a.exe",
        "a.exe:stream",
        "a.exe::$DATA",
        "CON",
        "nul.exe",
        "COM1",
        "lpt9.txt",
        "a.exe.",
        "a.exe ",
        "a?.exe",
        "a*.exe",
        "a\u{0}b.exe",
        "a\u{1}.exe",
        "\\\\?\\C:\\a.exe",
    ];
    hostile.iter().for_each(|name| {
        let verdict = update_name("from", name);
        assert!(
            matches!(verdict, Err(UpdateFileError::BadName { role: "from", .. })),
            "{name:?}: {verdict:?}"
        );
    });
    Ok(())
}


#[test]
fn a_separator_is_named_before_anything_else() -> TestResult {
    let verdict = update_name("to", "a\\b");
    assert!(
        matches!(
            verdict,
            Err(UpdateFileError::BadName {
                role: "to",
                reason: "holds a path separator"
            })
        ),
        "{verdict:?}"
    );
    Ok(())
}


#[test]
fn a_name_over_the_unit_bound_is_refused() -> TestResult {
    let longest = "a".repeat(MAX_NAME_UNITS);
    assert_eq!(update_name("from", &longest)?, longest);
    let too_long = format!("{longest}a");
    let verdict = update_name("from", &too_long);
    assert!(
        matches!(
            verdict,
            Err(UpdateFileError::BadName {
                reason: "longer than a file name can be",
                ..
            })
        ),
        "{verdict:?}"
    );
    Ok(())
}


#[test]
fn both_names_are_checked_and_must_differ() -> TestResult {
    assert_eq!(update_names("a.exe", "b.exe")?, ("a.exe", "b.exe"));
    assert!(matches!(update_names("..\\a", "b"), Err(UpdateFileError::BadName { role: "from", .. })));
    assert!(matches!(update_names("a", "b\\c"), Err(UpdateFileError::BadName { role: "to", .. })));
    assert!(matches!(update_names("a.exe", "A.EXE"), Err(UpdateFileError::SameName)));
    Ok(())
}


#[test]
fn an_entry_must_be_a_plain_file() -> TestResult {
    assert!(check_entry("from", ARCHIVE).is_ok());
    assert!(check_entry("from", 0).is_ok());
    assert!(matches!(
        check_entry("from", DIRECTORY),
        Err(UpdateFileError::NotRegularFile { role: "from" })
    ));
    assert!(matches!(
        check_entry("to", REPARSE_POINT),
        Err(UpdateFileError::ReparsePoint { role: "to" })
    ));
    assert!(matches!(
        check_entry("to", DIRECTORY | REPARSE_POINT),
        Err(UpdateFileError::NotRegularFile { role: "to" })
    ));
    Ok(())
}


fn reason_of(error: &DirAclError) -> Result<&'static str, Box<dyn std::error::Error>> {
    match directory_refusal(error) {
        UpdateFileError::DirectoryRefused { reason } => Ok(reason),
        other => Err(format!("{other:?}").into()),
    }
}


#[test]
fn a_judge_refusal_becomes_a_fixed_reason_without_the_path() -> TestResult {
    let writer = "a principal other than SYSTEM and Administrators can write";
    assert_eq!(reason_of(&DirAclError::ReparsePoint { path: path() })?, "a component is a reparse point");
    assert_eq!(reason_of(&DirAclError::NullDacl { path: path() })?, writer);
    assert_eq!(
        reason_of(&DirAclError::UnknownAceType {
            path: path(),
            kind: UNKNOWN_ACE_KIND
        })?,
        writer
    );
    assert_eq!(
        reason_of(&DirAclError::UntrustedAce {
            path: path(),
            sid: "S-1-1-0".to_string(),
            bits: SOME_BITS
        })?,
        writer
    );
    assert_eq!(
        reason_of(&DirAclError::UntrustedRead {
            path: path(),
            sid: "S-1-1-0".to_string(),
            bits: 1
        })?,
        writer
    );
    assert_eq!(
        reason_of(&DirAclError::UntrustedOwner {
            path: path(),
            sid: "S-1-5-21-1".to_string()
        })?,
        "the owner is not SYSTEM or Administrators"
    );
    assert_eq!(
        reason_of(&DirAclError::BadPath {
            path: "x".to_string(),
            reason: "r"
        })?,
        "not an absolute local path"
    );
    assert_eq!(
        reason_of(&DirAclError::IdentityMismatch { path: path() })?,
        "the handle names another directory"
    );
    assert_eq!(reason_of(&DirAclError::Malformed("x"))?, "it could not be judged");
    Ok(())
}


#[test]
fn no_refusal_text_holds_the_directory_path() -> TestResult {
    let refusal = directory_refusal(&DirAclError::UntrustedOwner {
        path: path(),
        sid: "S-1-5-21-1".to_string(),
    });
    let text = format!("{refusal} {refusal:?}");
    assert!(!text.contains("Program Files") && !text.contains("S-1-5-21"), "{text}");
    Ok(())
}


#[test]
fn a_descriptor_failure_keeps_its_code_and_any_other_is_a_fixed_word() -> TestResult {
    let coded = descriptor_refusal(&ServiceError::Windows {
        operation: "ConvertStringSecurityDescriptorToSecurityDescriptorW",
        code: INVALID_PARAMETER,
    });
    assert!(matches!(coded, UpdateFileError::Windows { code: INVALID_PARAMETER, .. }), "{coded:?}");
    let other = descriptor_refusal(&ServiceError::NotUnderScm);
    assert!(matches!(other, UpdateFileError::Windows { code: 0, .. }), "{other:?}");
    Ok(())
}


#[test]
fn the_new_role_names_a_refused_name() -> TestResult {
    let refused = update_name(ROLE_NEW, "a\\b");
    assert!(matches!(refused, Err(UpdateFileError::BadName { role: "new", .. })), "{refused:?}");
    Ok(())
}


const FILE_NOT_FOUND: u32 = 2;


const ACCESS_DENIED: u32 = 5;


const SHARING_VIOLATION: u32 = 32;


const FILE_EXISTS: u32 = 80;


const ALREADY_EXISTS: u32 = 183;


const PLAIN: FileStandard = FileStandard {
    links: 1,
    delete_pending: false,
    directory: false,
};


#[test]
fn a_secret_name_with_a_nul_or_a_stream_is_refused() -> TestResult {
    ["a\0b", "a:stream", "..", "NUL", "dot.", "", "a/b"].iter().try_for_each(|name| {
        assert!(
            matches!(update_name(ROLE_SECRET, name), Err(UpdateFileError::BadName { role: ROLE_SECRET, .. })),
            "{name:?}"
        );
        Ok::<(), Box<dyn std::error::Error>>(())
    })?;
    assert_eq!(update_name(ROLE_SECRET, "handoff.secret")?, "handoff.secret");
    Ok(())
}


#[test]
fn a_refused_create_names_only_an_existing_entry() -> TestResult {
    assert!(matches!(create_failure("CreateFileW", FILE_EXISTS), UpdateFileError::Exists));
    assert!(matches!(create_failure("CreateFileW", ALREADY_EXISTS), UpdateFileError::Exists));
    assert!(matches!(
        create_failure("CreateFileW", ACCESS_DENIED),
        UpdateFileError::Windows {
            operation: "CreateFileW",
            code: ACCESS_DENIED
        }
    ));
    Ok(())
}


#[test]
fn a_refused_open_has_a_named_result_per_code() -> TestResult {
    assert!(matches!(open_failure("open", FILE_NOT_FOUND), UpdateFileError::Absent));
    assert!(matches!(open_failure("open", SHARING_VIOLATION), UpdateFileError::InUse));
    assert!(matches!(open_failure("open", ACCESS_DENIED), UpdateFileError::AccessDenied));
    assert!(matches!(
        open_failure("open", INVALID_PARAMETER),
        UpdateFileError::Windows { code: INVALID_PARAMETER, .. }
    ));
    Ok(())
}


#[test]
fn an_opened_entry_is_a_plain_file_that_is_not_pending_deletion() -> TestResult {
    check_expiry_handle(ARCHIVE, &PLAIN)?;
    assert!(matches!(
        check_expiry_handle(DIRECTORY, &PLAIN),
        Err(UpdateFileError::NotRegularFile { role: ROLE_SECRET })
    ));
    assert!(matches!(
        check_expiry_handle(REPARSE_POINT, &PLAIN),
        Err(UpdateFileError::ReparsePoint { role: ROLE_SECRET })
    ));
    let folder = FileStandard { directory: true, ..PLAIN };
    assert!(matches!(
        check_expiry_handle(ARCHIVE, &folder),
        Err(UpdateFileError::NotRegularFile { .. })
    ));
    let pending = FileStandard {
        delete_pending: true,
        ..PLAIN
    };
    assert!(matches!(check_expiry_handle(ARCHIVE, &pending), Err(UpdateFileError::DeletePending)));
    Ok(())
}


#[test]
fn the_error_texts_hold_no_path() -> TestResult {
    let texts = [
        UpdateFileError::Exists,
        UpdateFileError::InUse,
        UpdateFileError::Absent,
        UpdateFileError::DeletePending,
        UpdateFileError::AccessDenied,
    ]
    .map(|error| error.to_string());
    assert!(texts.iter().all(|text| !text.is_empty() && !text.contains('\\')));
    Ok(())
}
