use crate::types::TestResult;
use std::fs::OpenOptions;
use std::io::Write;
use std::time::Duration;
use sys_windows::signature::verify_signed_file;
use sys_windows::signer::open_for_verification;
use sys_windows::types::{SignatureError, SignatureOutcome};


const DEADLINE: Duration = Duration::from_secs(120);


const MICROSOFT_SIGNED_CANDIDATES: [&str; 2] = ["C:\\Program Files\\Windows Defender\\MpCmdRun.exe", "C:\\Windows\\Sysmon64.exe"];


const ROOT_2010: &str = "df545bf919a2439c36983b54cdfc903dfa4f37d3996d8d84b4c31eec6f3c163e";


const ROOT_2011: &str = "847df6a78497943f27fc72eb93f9a637320a02b561d0a91b09e87a7807ed7c61";


#[test]
fn a_microsoft_file_is_judged_on_its_primary_signer_and_a_pinned_root() -> TestResult {
    let path = MICROSOFT_SIGNED_CANDIDATES
        .iter()
        .find(|candidate| std::path::Path::new(candidate).exists())
        .ok_or("no Microsoft-signed file with an embedded signature on this machine")?;
    let file = open_for_verification(std::path::Path::new(path))?;
    let signed = match verify_signed_file(&file, DEADLINE)? {
        SignatureOutcome::Trusted(signed) | SignatureOutcome::RevocationUnknown(signed) => signed,
    };
    assert!(signed.leaf_subject.contains("O=Microsoft Corporation"), "{}", signed.leaf_subject);
    assert!(
        signed.root_sha256 == ROOT_2010 || signed.root_sha256 == ROOT_2011,
        "{}",
        signed.root_sha256
    );
    assert!(signed.version.product_name.is_some());
    Ok(())
}


#[test]
fn an_unsigned_executable_is_refused_by_name() -> TestResult {
    let file = open_for_verification(&std::env::current_exe()?)?;
    let result = verify_signed_file(&file, DEADLINE);
    assert!(matches!(result, Err(SignatureError::Unsigned)), "{result:?}");
    Ok(())
}


const SHARING_VIOLATION: i32 = 32;


#[test]
fn a_held_file_cannot_be_written_or_deleted_by_another_open() -> TestResult {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("held.exe");
    std::fs::write(&path, b"MZ")?;
    let held = open_for_verification(&path)?;
    let violation = Some(SHARING_VIOLATION);
    assert_eq!(
        OpenOptions::new().write(true).open(&path).err().and_then(|error| error.raw_os_error()),
        violation
    );
    let appended = OpenOptions::new().append(true).open(&path).and_then(|mut file| file.write_all(b"x"));
    assert_eq!(appended.err().and_then(|error| error.raw_os_error()), violation);
    assert_eq!(std::fs::remove_file(&path).err().and_then(|error| error.raw_os_error()), violation);
    let renamed = std::fs::rename(&path, directory.path().join("moved.exe"));
    assert_eq!(renamed.err().and_then(|error| error.raw_os_error()), violation);
    drop(held);
    Ok(())
}
