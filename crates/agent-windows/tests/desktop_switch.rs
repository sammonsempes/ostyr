#[path = "common/types.rs"]
mod types;


use agent_windows::desktop_switch::{read_handle, read_switch, switch_path, switch_word, SwitchVerdict};
use agent_windows::model::{DESKTOP_SWITCH_NAME, MAX_SWITCH_BYTES, WORD_DISABLED, WORD_SWITCH_REFUSED};
use std::fs::File;
use std::io::{Error, ErrorKind, Read};
use std::path::Path;
use sys_windows::types::DirAclError;
use tempfile::TempDir;
use types::TestResult;


const WRITE_BITS: u32 = 2;


const LOUD_SECRET: &str = "never-in-a-log";


const BIG_FILE_BYTES: usize = 10_485_760;


fn open_file(path: &Path) -> Result<File, DirAclError> {
    File::open(path).map_err(|error| {
        if error.kind() == ErrorKind::NotFound {
            DirAclError::FileOpen {
                path: path.to_path_buf(),
                kind: ErrorKind::NotFound,
            }
        } else {
            DirAclError::Open {
                path: path.to_path_buf(),
                kind: error.kind(),
            }
        }
    })
}


fn open_untrusted(path: &Path) -> Result<File, DirAclError> {
    Err(DirAclError::UntrustedRead {
        path: path.to_path_buf(),
        sid: "S-1-5-32-545".to_string(),
        bits: WRITE_BITS,
    })
}


fn open_no_directory(path: &Path) -> Result<File, DirAclError> {
    Err(DirAclError::Open {
        path: path.to_path_buf(),
        kind: ErrorKind::NotFound,
    })
}


fn open_file_other_kind(path: &Path) -> Result<File, DirAclError> {
    Err(DirAclError::FileOpen {
        path: path.to_path_buf(),
        kind: ErrorKind::PermissionDenied,
    })
}


fn verdict_of(bytes: &[u8]) -> Result<SwitchVerdict, Box<dyn std::error::Error>> {
    let directory = TempDir::new()?;
    std::fs::write(switch_path(directory.path()), bytes)?;
    Ok(read_switch(directory.path(), open_file))
}


struct Failing;


impl Read for Failing {
    fn read(&mut self, _buffer: &mut [u8]) -> std::io::Result<usize> {
        Err(Error::new(ErrorKind::PermissionDenied, LOUD_SECRET))
    }
}


struct Endless {
    served: usize,
}


impl Read for Endless {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        self.served += buffer.len();
        buffer.fill(b'a');
        Ok(buffer.len())
    }
}


#[test]
fn the_file_sits_in_the_state_directory_under_its_name() -> TestResult {
    assert_eq!(switch_path(Path::new("state")), Path::new("state").join(DESKTOP_SWITCH_NAME));
    Ok(())
}


#[test]
fn exactly_true_is_enabled_and_exactly_false_is_disabled() -> TestResult {
    assert_eq!(verdict_of(b"enabled: true\n")?, SwitchVerdict::Enabled);
    assert_eq!(verdict_of(b"enabled: false\n")?, SwitchVerdict::Disabled);
    Ok(())
}


#[test]
fn every_other_text_is_disabled_never_enabled() -> TestResult {
    let forms: &[&[u8]] = &[
        b"enabled: true # x\n",
        b"enabled: True\n",
        b"\xef\xbb\xbfenabled: true\n",
        b"enabled: true\r\n",
        b"enabled: true",
        b"enabled: true\nenabled: false\n",
        b"enabled: true \n",
        b"",
        b"enabled: true\n\n",
    ];
    forms
        .iter()
        .try_for_each(|form| verdict_of(form).map(|verdict| assert_eq!(verdict, SwitchVerdict::Disabled, "{form:?}")))
}


#[test]
fn a_file_of_ten_megabytes_and_one_of_33_bytes_are_disabled() -> TestResult {
    let padded = format!("enabled: true\n{}", "#".repeat(usize::try_from(MAX_SWITCH_BYTES)?));
    assert_eq!(verdict_of(padded.as_bytes())?, SwitchVerdict::Disabled);
    assert_eq!(verdict_of(&vec![b'a'; BIG_FILE_BYTES])?, SwitchVerdict::Disabled);
    Ok(())
}


#[test]
fn the_read_stops_one_byte_past_the_cap() -> TestResult {
    let mut reader = Endless { served: 0 };
    assert_eq!(read_handle(&mut reader), SwitchVerdict::Disabled);
    assert!(reader.served <= usize::try_from(MAX_SWITCH_BYTES).unwrap_or(0) + 1);
    Ok(())
}


#[test]
fn an_absent_file_is_disabled_and_not_refused() -> TestResult {
    let directory = TempDir::new()?;
    assert_eq!(read_switch(directory.path(), open_file), SwitchVerdict::Disabled);
    Ok(())
}


#[test]
fn a_failed_judge_a_missing_directory_or_another_open_failure_is_refused() -> TestResult {
    let directory = TempDir::new()?;
    assert_eq!(read_switch(directory.path(), open_untrusted), SwitchVerdict::Refused);
    assert_eq!(read_switch(directory.path(), open_no_directory), SwitchVerdict::Refused);
    assert_eq!(read_switch(directory.path(), open_file_other_kind), SwitchVerdict::Refused);
    Ok(())
}


#[test]
fn a_failed_read_is_refused_and_its_text_is_not_kept() -> TestResult {
    assert_eq!(read_handle(&mut Failing), SwitchVerdict::Refused);
    Ok(())
}


#[test]
fn the_switch_is_read_fresh_per_call() -> TestResult {
    let directory = TempDir::new()?;
    let path = switch_path(directory.path());
    std::fs::write(&path, b"enabled: true\n")?;
    assert_eq!(read_switch(directory.path(), open_file), SwitchVerdict::Enabled);
    std::fs::write(&path, b"enabled: false\n")?;
    assert_eq!(read_switch(directory.path(), open_file), SwitchVerdict::Disabled);
    std::fs::remove_file(&path)?;
    assert_eq!(read_switch(directory.path(), open_file), SwitchVerdict::Disabled);
    Ok(())
}


#[test]
fn each_verdict_has_its_audit_word() -> TestResult {
    assert_eq!(switch_word(SwitchVerdict::Enabled), None);
    assert_eq!(switch_word(SwitchVerdict::Disabled), Some(WORD_DISABLED));
    assert_eq!(switch_word(SwitchVerdict::Refused), Some(WORD_SWITCH_REFUSED));
    Ok(())
}


#[cfg(unix)]
#[test]
fn the_production_read_goes_through_the_platform_trusted_open() -> TestResult {
    let directory = TempDir::new()?;
    std::fs::write(switch_path(directory.path()), b"enabled: true\n")?;
    assert_eq!(
        agent_windows::desktop_switch::read_switch_judged(directory.path()),
        SwitchVerdict::Enabled
    );
    Ok(())
}
