use crate::types::TestResult;
use std::io::{self, Read};
use std::path::Path;
use sys_windows::judge::{
    judge_secret_descriptor, judge_spool_dir, principals_from_token_user, CONTENT_READ_BITS, FILE_GENERIC_READ, GENERIC_ALL, GENERIC_READ,
    SECRET_ALLOWED_RIGHTS,
};
use sys_windows::judged_file::{
    judge_handle_facts, judged_leaf, open_error, read_judged, ERROR_SHARING_VIOLATION, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
};
use sys_windows::types::{Ace, DirAclError, ParsedDescriptor, Principals};
use sys_windows::walk::{is_reserved_device, leaf_name_fault};


const SYSTEM: &str = "S-1-5-18";


const ADMINISTRATORS: &str = "S-1-5-32-544";


const USERS: &str = "S-1-5-32-545";


const EVERYONE: &str = "S-1-1-0";


const STANDARD_USER: &str = "S-1-5-21-1-2-3-1001";


const KIND_ALLOWED: u8 = 0x0;


const KIND_DENIED: u8 = 0x1;


const KIND_AUDIT: u8 = 0x2;


const KIND_ALLOWED_CALLBACK: u8 = 0x9;


const FILE_READ_DATA: u32 = 0x1;


const FILE_WRITE_DATA: u32 = 0x2;


const FILE_READ_EA: u32 = 0x8;


const FILE_EXECUTE: u32 = 0x20;


const FILE_READ_ATTRIBUTES: u32 = 0x80;


const READ_CONTROL: u32 = 0x0002_0000;


const SYNCHRONIZE: u32 = 0x0010_0000;


const MAXIMUM_ALLOWED: u32 = 0x0200_0000;


const DELETE: u32 = 0x0001_0000;


const ARCHIVE: u32 = 0x20;


const CAP_LENGTH: usize = 8;


const OVER_LENGTH: usize = 9;


const MAX_BYTES: u64 = 8;


#[cfg(unix)]
const LETTER: u8 = b'f';


#[cfg(unix)]
const NOT_UTF8: u8 = u8::MAX;


fn ace(kind: u8, sid: &str, mask: u32) -> Ace {
    Ace {
        kind,
        flags: 0,
        sid: sid.to_owned(),
        mask,
    }
}


fn descriptor(owner: &str, aces: Vec<Ace>) -> ParsedDescriptor {
    ParsedDescriptor {
        owner: owner.to_owned(),
        dacl: Some(aces),
    }
}


fn principals() -> Result<Principals, DirAclError> {
    principals_from_token_user(SYSTEM)
}


fn judge(owner: &str, aces: Vec<Ace>) -> Result<(), DirAclError> {
    judge_secret_descriptor(Path::new("agent.key"), &descriptor(owner, aces), &principals()?)
}


#[test]
fn an_installer_shaped_key_is_accepted() -> TestResult {
    judge(
        ADMINISTRATORS,
        vec![
            ace(KIND_ALLOWED, SYSTEM, FILE_GENERIC_READ),
            ace(KIND_ALLOWED, ADMINISTRATORS, GENERIC_ALL),
        ],
    )?;
    Ok(())
}


#[test]
fn an_untrusted_entry_may_hold_only_the_three_metadata_rights() -> TestResult {
    let allowed = READ_CONTROL | SYNCHRONIZE | FILE_READ_ATTRIBUTES;
    assert_eq!(SECRET_ALLOWED_RIGHTS, allowed);
    judge(SYSTEM, vec![ace(KIND_ALLOWED, USERS, allowed)])?;
    judge(SYSTEM, vec![ace(KIND_ALLOWED, USERS, 0)])?;
    Ok(())
}


#[test]
fn every_content_read_right_for_an_untrusted_principal_is_refused_as_a_read() -> TestResult {
    assert_eq!(CONTENT_READ_BITS, FILE_READ_DATA | FILE_READ_EA | FILE_EXECUTE);
    [FILE_READ_DATA, FILE_READ_EA, FILE_EXECUTE, FILE_GENERIC_READ, GENERIC_READ, GENERIC_ALL]
        .iter()
        .try_for_each(|mask| {
            let refusal = judge(SYSTEM, vec![ace(KIND_ALLOWED, USERS, *mask)]).err();
            assert!(
                matches!(&refusal, Some(DirAclError::UntrustedRead { sid, bits, .. }) if sid == USERS && bits & CONTENT_READ_BITS != 0),
                "mask {mask:#x}: {refusal:?}"
            );
            Ok::<(), DirAclError>(())
        })?;
    Ok(())
}


#[test]
fn a_write_or_unmapped_right_without_a_read_is_refused_as_an_entry() -> TestResult {
    [FILE_WRITE_DATA, DELETE, MAXIMUM_ALLOWED].iter().try_for_each(|mask| {
        let refusal = judge(SYSTEM, vec![ace(KIND_ALLOWED, EVERYONE, *mask)]).err();
        assert!(
            matches!(&refusal, Some(DirAclError::UntrustedAce { sid, .. }) if sid == EVERYONE),
            "mask {mask:#x}: {refusal:?}"
        );
        Ok::<(), DirAclError>(())
    })?;
    Ok(())
}


#[test]
fn a_callback_entry_is_judged_like_an_unconditional_one() -> TestResult {
    let refusal = judge(SYSTEM, vec![ace(KIND_ALLOWED_CALLBACK, STANDARD_USER, FILE_READ_DATA)]).err();
    assert!(matches!(refusal, Some(DirAclError::UntrustedRead { .. })));
    Ok(())
}


#[test]
fn deny_entries_never_credit_a_later_allow() -> TestResult {
    let refusal = judge(
        SYSTEM,
        vec![ace(KIND_DENIED, USERS, FILE_READ_DATA), ace(KIND_ALLOWED, USERS, FILE_READ_DATA)],
    )
    .err();
    assert!(matches!(refusal, Some(DirAclError::UntrustedRead { .. })));
    judge(SYSTEM, vec![ace(KIND_DENIED, USERS, FILE_GENERIC_READ)])?;
    Ok(())
}


#[test]
fn an_unknown_entry_type_a_null_dacl_and_an_untrusted_owner_are_refused() -> TestResult {
    assert!(matches!(
        judge(SYSTEM, vec![ace(KIND_AUDIT, SYSTEM, 0)]).err(),
        Some(DirAclError::UnknownAceType { kind: KIND_AUDIT, .. })
    ));
    let null = ParsedDescriptor {
        owner: SYSTEM.to_owned(),
        dacl: None,
    };
    assert!(matches!(
        judge_secret_descriptor(Path::new("agent.key"), &null, &principals()?).err(),
        Some(DirAclError::NullDacl { .. })
    ));
    assert!(matches!(
        judge(STANDARD_USER, vec![ace(KIND_ALLOWED, SYSTEM, GENERIC_ALL)]).err(),
        Some(DirAclError::UntrustedOwner { .. })
    ));
    Ok(())
}


#[test]
fn the_secret_rule_is_stricter_than_the_spool_rule_on_a_read_grant() -> TestResult {
    let readable = descriptor(SYSTEM, vec![ace(KIND_ALLOWED, USERS, FILE_GENERIC_READ)]);
    judge_spool_dir(Path::new("agent.yaml"), &readable, &principals()?)?;
    assert!(judge_secret_descriptor(Path::new("agent.key"), &readable, &principals()?).is_err());
    Ok(())
}


#[test]
fn a_reserved_device_name_is_refused_with_any_extension_and_case() -> TestResult {
    [
        "CON",
        "con",
        "Prn.txt",
        "AUX.key.pem",
        "nul",
        "CONIN$",
        "conout$.x",
        "COM1",
        "com9.pem",
        "LPT1",
        "lpt9",
        "COM\u{b9}",
        "LPT\u{b3}.txt",
    ]
    .iter()
    .for_each(|name| assert!(is_reserved_device(name), "{name}"));
    ["COM0", "COM10", "LPT0", "CONSOLE", "COMA", "agent.key", "com.pem", "nulx", "COM1x"]
        .iter()
        .for_each(|name| assert!(!is_reserved_device(name), "{name}"));
    Ok(())
}


#[test]
fn a_leaf_name_with_a_stream_or_a_trailing_dot_or_space_or_a_device_is_refused() -> TestResult {
    ["agent.key:stream", "agent.key.", "agent.key ", "NUL.key", "a|b", ".", ".."]
        .iter()
        .for_each(|name| assert!(leaf_name_fault(name).is_some(), "{name}"));
    assert_eq!(leaf_name_fault("NUL.key"), Some("reserved device name"));
    assert_eq!(leaf_name_fault("agent.key"), None);
    Ok(())
}


#[test]
fn the_leaf_of_a_judged_path_comes_from_its_file_name() -> TestResult {
    assert_eq!(judged_leaf(Path::new("Ostyr/agent.key"))?, "agent.key");
    assert!(matches!(judged_leaf(Path::new("Ostyr/CON")), Err(DirAclError::BadPath { .. })));
    assert!(matches!(judged_leaf(Path::new("")), Err(DirAclError::BadPath { .. })));
    Ok(())
}


#[cfg(unix)]
#[test]
fn a_leaf_that_is_not_unicode_is_refused() -> TestResult {
    use std::os::unix::ffi::OsStrExt;
    let name = std::ffi::OsStr::from_bytes(&[LETTER, NOT_UTF8]);
    assert!(matches!(
        judged_leaf(Path::new(name)),
        Err(DirAclError::BadPath {
            reason: "no Unicode file name",
            ..
        })
    ));
    Ok(())
}


#[test]
fn only_a_plain_disk_file_passes_the_handle_facts() -> TestResult {
    let path = Path::new("agent.key");
    judge_handle_facts(path, true, ARCHIVE)?;
    assert!(matches!(judge_handle_facts(path, false, 0), Err(DirAclError::NotRegularFile { .. })));
    assert!(matches!(
        judge_handle_facts(path, true, FILE_ATTRIBUTE_DIRECTORY),
        Err(DirAclError::NotRegularFile { .. })
    ));
    assert!(matches!(
        judge_handle_facts(path, true, FILE_ATTRIBUTE_REPARSE_POINT),
        Err(DirAclError::ReparsePoint { .. })
    ));
    assert!(matches!(
        judge_handle_facts(path, true, FILE_ATTRIBUTE_REPARSE_POINT | ARCHIVE),
        Err(DirAclError::ReparsePoint { .. })
    ));
    Ok(())
}


#[test]
fn a_sharing_violation_is_in_use_and_any_other_failure_keeps_only_its_kind() -> TestResult {
    let path = Path::new("agent.key");
    assert!(matches!(
        open_error(path, &io::Error::from_raw_os_error(ERROR_SHARING_VIOLATION)),
        DirAclError::InUse { .. }
    ));
    let other = open_error(path, &io::Error::new(io::ErrorKind::NotFound, "secret peer text"));
    assert!(matches!(
        other,
        DirAclError::FileOpen {
            kind: io::ErrorKind::NotFound,
            ..
        }
    ));
    assert!(!format!("{other:?}{other}").contains("secret peer text"));
    Ok(())
}


struct Broken;


impl Read for Broken {
    fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::new(io::ErrorKind::PermissionDenied, "secret peer text"))
    }
}


#[test]
fn a_read_stops_one_byte_past_the_cap_and_names_the_file() -> TestResult {
    let path = Path::new("agent.key");
    assert_eq!(
        read_judged(&mut io::Cursor::new(vec![1; CAP_LENGTH]), path, MAX_BYTES)?,
        vec![1; CAP_LENGTH]
    );
    assert!(read_judged(&mut io::Cursor::new(Vec::new()), path, MAX_BYTES)?.is_empty());
    let mut endless = io::repeat(1);
    assert!(matches!(
        read_judged(&mut endless, path, MAX_BYTES),
        Err(DirAclError::TooLarge { max: MAX_BYTES, .. })
    ));
    assert!(matches!(
        read_judged(&mut io::Cursor::new(vec![1; OVER_LENGTH]), path, MAX_BYTES),
        Err(DirAclError::TooLarge { .. })
    ));
    let broken = read_judged(&mut Broken, path, MAX_BYTES).err().ok_or("read did not fail")?;
    assert!(matches!(
        broken,
        DirAclError::FileRead {
            kind: io::ErrorKind::PermissionDenied,
            ..
        }
    ));
    assert!(!format!("{broken:?}{broken}").contains("secret peer text"));
    Ok(())
}


#[test]
fn a_file_open_and_a_file_read_have_fixed_texts_and_no_source() -> TestResult {
    let path = Path::new("agent.key");
    let open = open_error(path, &io::Error::new(io::ErrorKind::NotFound, "secret peer text"));
    let read = read_judged(&mut Broken, path, MAX_BYTES).err().ok_or("read did not fail")?;
    assert_eq!(open.to_string(), "cannot open agent.key to read it: NotFound");
    assert_eq!(read.to_string(), "cannot read agent.key: PermissionDenied");
    assert_eq!(format!("{open:?}"), r#"FileOpen { path: "agent.key", kind: NotFound }"#);
    assert_eq!(format!("{read:?}"), r#"FileRead { path: "agent.key", kind: PermissionDenied }"#);
    assert!(std::error::Error::source(&open).is_none());
    assert!(std::error::Error::source(&read).is_none());
    Ok(())
}
