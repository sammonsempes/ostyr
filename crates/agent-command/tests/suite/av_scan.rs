use crate::common::types::TestResult;
use crate::common::{
    engine_at, key_entry, replace_file, sensitive_command, sensitive_envelope, signing_key, verifier_with, NOW, SENSITIVE_ID, SENSITIVE_SEED,
};
use agent_command::action::{valid_agent_path, valid_windows_scan_path, validate_action};
use agent_command::cli::parse_action;
use agent_command::codec::signing_message;
use agent_command::error::{ActionError, CommandError, SignError};
use agent_command::model::{Action, Envelope, Verifier, MAX_AGENT_PATH_BYTES};
use agent_command::sign::{memory_signer, sign_command};
use agent_command::verify::{action_is_sensitive, action_name, verify_command};
use ed25519_dalek::Signer;
use std::path::Path;
use tempfile::tempdir;


const BEFORE: u64 = 0;


const AFTER: u64 = 4_000_000_000;


const MARKER: &str = "zq9marker";


const DRIVE_PREFIX: usize = agent_command::model::WINDOWS_DRIVE_PREFIX_BYTES;


fn av(path: &str) -> Action {
    Action::AvScan { path: path.to_owned() }
}


fn scoped_verifier(dir: &Path, scope: &str) -> Result<Verifier, Box<dyn std::error::Error>> {
    let path = dir.join("keys.yaml");
    let entry = key_entry(SENSITIVE_ID, "sensitive", SENSITIVE_SEED, BEFORE, AFTER, false);
    replace_file(&path, &format!("keys:\n{entry}    actions: {scope}\n"))?;
    Ok(verifier_with(engine_at(&path)?, 0))
}


fn hand_built(action: Action) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let bytes = postcard::to_stdvec(&sensitive_command(1, action))?;
    let signature = signing_key(SENSITIVE_SEED).sign(&signing_message(&bytes)).to_bytes().to_vec();
    Ok(postcard::to_stdvec(&Envelope {
        key_id: SENSITIVE_ID.to_owned(),
        command: bytes,
        signature,
    })?)
}


fn refused_at_both(path: &str, dir: &Path) -> TestResult {
    let signer = memory_signer(signing_key(SENSITIVE_SEED));
    let at_signing = sign_command(&sensitive_command(1, av(path)), SENSITIVE_ID, &signer);
    assert!(
        matches!(&at_signing, Err(SignError::Action(ActionError::AvScanPath))),
        "{path:?} {at_signing:?}"
    );
    let verifier = scoped_verifier(dir, "[av_scan]")?;
    let at_check = verify_command(&verifier, &hand_built(av(path))?, NOW);
    assert!(
        matches!(&at_check, Err(CommandError::InvalidAction(ActionError::AvScanPath))),
        "{path:?} {at_check:?}"
    );
    assert_eq!(validate_action(&av(path)), Err(ActionError::AvScanPath));
    Ok(())
}


#[test]
fn valid_posix_and_windows_paths_are_admitted() -> TestResult {
    [
        "/tmp/a",
        "C:\\",
        "c:\\",
        "C:\\-x",
        "C:\\Program Files\\a b.exe",
        "C:\\PROGRA~1",
        "D:\\a\\b.c.d",
        "C:\\CONX\\COM10",
    ]
    .iter()
    .for_each(|path| {
        assert_eq!(validate_action(&av(path)), Ok(()), "{path}");
        assert!(valid_agent_path(path) || valid_windows_scan_path(path));
    });
    assert!(valid_windows_scan_path(&format!(
        "C:\\{}",
        "a".repeat(MAX_AGENT_PATH_BYTES - DRIVE_PREFIX)
    )));
    Ok(())
}


#[test]
fn every_refused_windows_form_is_named_at_signing_and_at_check() -> TestResult {
    let dir = tempdir()?;
    let long = format!("C:\\{}", "a".repeat(MAX_AGENT_PATH_BYTES - DRIVE_PREFIX + 1));
    let refused = [
        "C:\\a\\..\\b",
        "C:\\a\\.",
        "C:\\a/..\\b",
        "C:\\a/b",
        "C:\\a\\",
        "C:",
        "C:a",
        "C:\\\\a",
        "\\\\?\\C:\\x",
        "\\\\.\\PhysicalDrive0",
        "\\\\srv\\share\\x",
        "C:\\a:b",
        "C:\\a:stream",
        "C:\\x\\NUL .txt",
        "C:\\NUL.txt",
        "C:\\COM1.txt",
        "C:\\com1.tar.gz",
        "C:\\COM0",
        "C:\\CONOUT$",
        "C:\\CONIN$",
        "C:\\a%TEMP%",
        "C:\\a.",
        "C:\\a ",
        "C:\\a<b",
        "C:\\a|b",
        "C:\\a*b",
        "C:\\a?b",
        "C:\\a\"b",
        "C:\\a`b",
        "C:\\a\tb",
        "C:\\Jérôme",
        "C:\\a\\x\u{FF02} -Trace",
        "C:\\a\u{2216}b",
        "C:\\a\u{FF3C}b",
        "\u{FF23}:\\a",
        "1:\\a",
        "-x",
        "/",
        "C:/a",
        "",
        long.as_str(),
    ];
    refused.iter().try_for_each(|path| refused_at_both(path, dir.path()))
}


#[test]
fn the_error_never_echoes_the_path() -> TestResult {
    let dir = tempdir()?;
    let path = format!("C:\\{MARKER}\\..");
    let signer = memory_signer(signing_key(SENSITIVE_SEED));
    let signing = sign_command(&sensitive_command(1, av(&path)), SENSITIVE_ID, &signer);
    let text = signing.err().map(|error| error.to_string()).ok_or("signed")?;
    assert!(!text.contains(MARKER));
    refused_at_both(&path, dir.path())
}


#[test]
fn av_scan_is_sensitive_named_and_appended() -> TestResult {
    assert!(action_is_sensitive(&av("/tmp")));
    assert_eq!(action_name(&av("/tmp")), "av_scan");
    assert_eq!(parse_action("av_scan", Some("C:\\x"))?, av("C:\\x"));
    assert_ne!(av("/tmp"), Action::Scan { path: "/tmp".to_owned() });
    Ok(())
}


#[test]
fn av_scan_round_trips_through_sign_encode_decode_and_verify() -> TestResult {
    let dir = tempdir()?;
    let verifier = scoped_verifier(dir.path(), "[av_scan]")?;
    let sent = sensitive_command(1, av("C:\\Users"));
    assert_eq!(verify_command(&verifier, &sensitive_envelope(&sent)?, NOW)?, sent);
    Ok(())
}


#[test]
fn scan_still_verifies_and_is_not_an_av_scan() -> TestResult {
    let dir = tempdir()?;
    let verifier = scoped_verifier(dir.path(), "[scan]")?;
    let sent = sensitive_command(1, Action::Scan { path: "/tmp/a".to_owned() });
    let verified = verify_command(&verifier, &sensitive_envelope(&sent)?, NOW)?;
    assert_eq!(verified, sent);
    assert!(!matches!(verified.action, Action::AvScan { .. }));
    Ok(())
}


#[test]
fn a_scan_key_cannot_sign_av_scan_and_an_av_scan_key_cannot_sign_scan() -> TestResult {
    let dir = tempdir()?;
    let av_envelope = sensitive_envelope(&sensitive_command(1, av("/tmp/a")))?;
    let scan_envelope = sensitive_envelope(&sensitive_command(1, Action::Scan { path: "/tmp/a".to_owned() }))?;
    let scan_key = scoped_verifier(dir.path(), "[scan]")?;
    let scan_refused = verify_command(&scan_key, &av_envelope, NOW);
    assert!(matches!(scan_refused, Err(CommandError::ActionOutOfScope("av_scan"))), "{scan_refused:?}");
    let av_key = scoped_verifier(dir.path(), "[av_scan]")?;
    let av_refused = verify_command(&av_key, &scan_envelope, NOW);
    assert!(matches!(av_refused, Err(CommandError::ActionOutOfScope("scan"))), "{av_refused:?}");
    Ok(())
}


#[test]
fn an_av_scan_for_another_agent_is_refused() -> TestResult {
    let dir = tempdir()?;
    let verifier = scoped_verifier(dir.path(), "[av_scan]")?;
    let other = agent_command::model::Command {
        agent_id: "agent-2".to_owned(),
        ..sensitive_command(1, av("/tmp/a"))
    };
    let refused = verify_command(&verifier, &sensitive_envelope(&other)?, NOW);
    assert!(matches!(refused, Err(CommandError::WrongAgent)), "{refused:?}");
    Ok(())
}


#[test]
fn av_scan_is_not_exclusive() -> TestResult {
    let dir = tempdir()?;
    let verifier = scoped_verifier(dir.path(), "[av_scan, scan]")?;
    let sent = sensitive_command(1, av("/tmp/a"));
    assert_eq!(verify_command(&verifier, &sensitive_envelope(&sent)?, NOW)?, sent);
    Ok(())
}
