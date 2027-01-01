use crate::common::types::TestResult;
use crate::common::{key_entry, signing_key, small_order_cases, SEED_LENGTH, UPDATE_SHA256};
use agent_command::codec::signing_message;
use agent_command::model::RELEASE_SIGNATURE_BYTES;
use agent_command::release::{
    parse_release_keys, parse_signature, parse_size, precheck_keys_bytes, read_seed, release_message, release_public_key, sign_release,
    valid_release_key_id, valid_release_tuple, verify_release, write_release_signature, write_release_verdict, ReleaseError, ReleaseKey, ReleaseKeys,
    FORBIDDEN_KEYS_BYTES, MAX_RELEASE_KEYS_BYTES, RELEASE_CONTEXT,
};
use agent_command::release_ledger::LedgerError;
use data_encoding::{BASE64, HEXLOWER};
use ed25519_dalek::{Signer, VerifyingKey};
use std::collections::BTreeMap;
use std::error::Error;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use tempfile::tempdir;


const OS: &str = "linux";


const VERSION: &str = "1.2.3";


const SIZE: u64 = 128;


const OWNER_SEED: u8 = 21;


const OTHER_SEED: u8 = 22;


const START: u64 = 100;


const END: u64 = 200;


const INSIDE: u64 = 150;


const PRIVATE: u32 = 0o600;


const HEX_SIGNATURE_LENGTH: usize = 128;


const TWO: usize = 2;


const LONG_ID: usize = 65;


const NOT_ON_CURVE: [u8; SEED_LENGTH] = [
    2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];


const IDENTITY_POINT: [u8; SEED_LENGTH] = [
    1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];


const TOO_MANY_KEYS: u8 = 17;


const NON_UTF8_BYTE: u8 = 0xff;


const TWELVE: u64 = 12;


const MARKER: &str = "zq9marker";


const MESSAGE_PIN: &str = "6f737479722d6167656e742d72656c656173652d763100000000056c696e757800000005312e322e3300000040303132333435363738396162636465663031323334353637383961626364656630313233343536373839616263646566303132333435363738396162636465660000000000000080";


fn public_base64(seed: u8) -> String {
    BASE64.encode(&signing_key(seed).verifying_key().to_bytes())
}


fn release_entry(id: &str, seed: u8, not_before: u64, not_after: u64, revoked: bool) -> String {
    format!(
        "  - id: {id}\n    public_key: {}\n    not_before: {not_before}\n    not_after: {not_after}\n    revoked: {revoked}\n",
        public_base64(seed)
    )
}


fn keys_text(revoked: bool) -> String {
    format!("keys:\n{}", release_entry("owner-1", OWNER_SEED, START, END, revoked))
}


fn keys(revoked: bool) -> Result<ReleaseKeys, ReleaseError> {
    parse_release_keys(keys_text(revoked).as_bytes())
}


fn signature_for(seed: u8, os: &str, version: &str, size: u64) -> Result<[u8; RELEASE_SIGNATURE_BYTES], Box<dyn Error>> {
    let mut signature = [0; RELEASE_SIGNATURE_BYTES];
    signature.copy_from_slice(&signing_key(seed).sign(&release_message(os, version, UPDATE_SHA256, size)).to_bytes());
    Ok(signature)
}


#[test]
fn message_is_pinned() -> TestResult {
    let message = release_message(OS, VERSION, UPDATE_SHA256, SIZE);
    assert!(message.starts_with(RELEASE_CONTEXT));
    assert_eq!(HEXLOWER.encode(&message), MESSAGE_PIN);
    Ok(())
}


#[test]
fn good_tuple_verifies_and_each_field_change_is_refused() -> TestResult {
    let release_keys = keys(false)?;
    let signature = signature_for(OWNER_SEED, OS, VERSION, SIZE)?;
    assert_eq!(
        verify_release(&release_keys, INSIDE, OS, VERSION, UPDATE_SHA256, SIZE, &signature)?,
        "owner-1"
    );
    let other_sha = "ab".repeat(SEED_LENGTH);
    let refusals = [
        verify_release(&release_keys, INSIDE, "windows", VERSION, UPDATE_SHA256, SIZE, &signature),
        verify_release(&release_keys, INSIDE, OS, "1.2.4", UPDATE_SHA256, SIZE, &signature),
        verify_release(&release_keys, INSIDE, OS, VERSION, &other_sha, SIZE, &signature),
        verify_release(&release_keys, INSIDE, OS, VERSION, UPDATE_SHA256, SIZE + 1, &signature),
        verify_release(&release_keys, INSIDE, "plan9", VERSION, UPDATE_SHA256, SIZE, &signature),
    ];
    assert!(refusals.iter().all(|result| matches!(result, Err(ReleaseError::BadSignature))));
    let outside_set = signature_for(OWNER_SEED, "plan9", VERSION, SIZE)?;
    assert!(matches!(
        verify_release(&release_keys, INSIDE, "plan9", VERSION, UPDATE_SHA256, SIZE, &outside_set),
        Err(ReleaseError::BadSignature)
    ));
    let flipped = signature.map(|byte| byte ^ 1);
    assert!(matches!(
        verify_release(&release_keys, INSIDE, OS, VERSION, UPDATE_SHA256, SIZE, &flipped),
        Err(ReleaseError::BadSignature)
    ));
    Ok(())
}


#[test]
fn relabelled_old_build_is_refused() -> TestResult {
    let release_keys = keys(false)?;
    let old = signature_for(OWNER_SEED, OS, "1.0.0", SIZE)?;
    assert!(matches!(
        verify_release(&release_keys, INSIDE, OS, "999999999.0.0", UPDATE_SHA256, SIZE, &old),
        Err(ReleaseError::BadSignature)
    ));
    Ok(())
}


#[test]
fn length_prefixes_keep_fields_apart() -> TestResult {
    let first = release_message("linux", "1.2.3", UPDATE_SHA256, SIZE);
    let shifted = release_message("linux1", ".2.3", UPDATE_SHA256, SIZE);
    assert_ne!(first, shifted);
    Ok(())
}


#[test]
fn key_window_and_revocation_have_their_own_words() -> TestResult {
    let signature = signature_for(OWNER_SEED, OS, VERSION, SIZE)?;
    let live = keys(false)?;
    assert!(matches!(
        verify_release(&live, START - 1, OS, VERSION, UPDATE_SHA256, SIZE, &signature),
        Err(ReleaseError::KeyNotLive)
    ));
    assert!(matches!(
        verify_release(&live, END + 1, OS, VERSION, UPDATE_SHA256, SIZE, &signature),
        Err(ReleaseError::KeyNotLive)
    ));
    assert!(verify_release(&live, START, OS, VERSION, UPDATE_SHA256, SIZE, &signature).is_ok());
    assert!(verify_release(&live, END, OS, VERSION, UPDATE_SHA256, SIZE, &signature).is_ok());
    assert!(matches!(
        verify_release(&keys(true)?, INSIDE, OS, VERSION, UPDATE_SHA256, SIZE, &signature),
        Err(ReleaseError::KeyRevoked)
    ));
    let empty = ReleaseKeys { keys: BTreeMap::new() };
    assert!(matches!(
        verify_release(&empty, INSIDE, OS, VERSION, UPDATE_SHA256, SIZE, &signature),
        Err(ReleaseError::KeyUnknown)
    ));
    let stranger = signature_for(OTHER_SEED, OS, VERSION, SIZE)?;
    assert!(matches!(
        verify_release(&live, INSIDE, OS, VERSION, UPDATE_SHA256, SIZE, &stranger),
        Err(ReleaseError::BadSignature)
    ));
    Ok(())
}


#[test]
fn command_keys_file_is_never_release_keys() -> TestResult {
    let command_keys = format!("keys:\n{}", key_entry("routine-1", "routine", OWNER_SEED, START, END, false));
    assert!(matches!(parse_release_keys(command_keys.as_bytes()), Err(ReleaseError::KeysInvalid)));
    let command_signature = signing_key(OTHER_SEED).sign(&signing_message(b"x")).to_bytes();
    assert!(matches!(
        verify_release(&keys(false)?, INSIDE, OS, VERSION, UPDATE_SHA256, SIZE, &command_signature),
        Err(ReleaseError::BadSignature)
    ));
    let from_command_key = signature_for(OTHER_SEED, OS, VERSION, SIZE)?;
    assert!(matches!(
        verify_release(&keys(false)?, INSIDE, OS, VERSION, UPDATE_SHA256, SIZE, &from_command_key),
        Err(ReleaseError::BadSignature)
    ));
    Ok(())
}


#[test]
fn keys_file_refusals() -> TestResult {
    let good = keys_text(false);
    let entry = release_entry("owner-1", OWNER_SEED, START, END, false);
    let second = release_entry("owner-2", OTHER_SEED, START, END, false);
    let many: String = (1..=TOO_MANY_KEYS)
        .map(|seed| release_entry(&format!("k{seed}"), seed, START, END, false))
        .collect();
    let mut cases: Vec<(String, Vec<u8>)> = vec![
        ("oversize".into(), vec![b' '; usize::try_from(MAX_RELEASE_KEYS_BYTES)? + 1]),
        ("non utf8".into(), vec![NON_UTF8_BYTE]),
        ("non ascii".into(), format!("{good}\u{e9}").into_bytes()),
        ("control".into(), format!("{good}\t").into_bytes()),
        ("merge".into(), format!("{good}<<").into_bytes()),
        ("marker".into(), format!("---\n{good}").into_bytes()),
        ("dots".into(), format!("{good}...").into_bytes()),
        ("too many".into(), format!("keys:\n{many}").into_bytes()),
        ("unknown field".into(), format!("{good}    class: routine\n").into_bytes()),
        (
            "duplicate id".into(),
            format!("keys:\n{entry}{}", second.replace("owner-2", "owner-1")).into_bytes(),
        ),
        ("same entry twice".into(), format!("keys:\n{entry}{entry}").into_bytes()),
        (
            "duplicate key".into(),
            format!("keys:\n{entry}{}", entry.replace("owner-1", "owner-2")).into_bytes(),
        ),
        (
            "window".into(),
            format!("keys:\n{}", release_entry("owner-1", OWNER_SEED, END, START, false)).into_bytes(),
        ),
        ("not a list".into(), b"keys: 1\n".to_vec()),
        (
            "empty id".into(),
            format!("keys:\n{}", release_entry("''", OWNER_SEED, START, END, false)).into_bytes(),
        ),
        (
            "leading dash".into(),
            format!("keys:\n{}", release_entry("-a", OWNER_SEED, START, END, false)).into_bytes(),
        ),
        (
            "long id".into(),
            format!("keys:\n{}", release_entry(&"a".repeat(LONG_ID), OWNER_SEED, START, END, false)).into_bytes(),
        ),
        (
            "id punctuation".into(),
            format!("keys:\n{}", release_entry("a:b", OWNER_SEED, START, END, false)).into_bytes(),
        ),
        ("not base64".into(), good.replace(&public_base64(OWNER_SEED), "@@@@").into_bytes()),
        ("short key".into(), good.replace(&public_base64(OWNER_SEED), "AAAA").into_bytes()),
        (
            "weak identity key".into(),
            good.replace(&public_base64(OWNER_SEED), &BASE64.encode(&IDENTITY_POINT)).into_bytes(),
        ),
        ("empty keys".into(), b"keys: []\n".to_vec()),
        ("empty keys block".into(), b"keys:\n".to_vec()),
        ("null keys".into(), b"keys: ~\n".to_vec()),
        (
            "bad point".into(),
            good.replace(&public_base64(OWNER_SEED), &BASE64.encode(&NOT_ON_CURVE)).into_bytes(),
        ),
    ];
    FORBIDDEN_KEYS_BYTES
        .iter()
        .for_each(|byte| cases.push((format!("forbidden {byte}"), format!("{good}{}", char::from(*byte)).into_bytes())));
    let accepted: Vec<&str> = cases
        .iter()
        .filter(|(_, bytes)| parse_release_keys(bytes).is_ok())
        .map(|(name, _)| name.as_str())
        .collect();
    assert!(accepted.is_empty(), "{accepted:?}");
    assert!(parse_release_keys(format!("keys:\n{entry}{second}").as_bytes())?.keys.len() == TWO);
    assert!(precheck_keys_bytes(good.as_bytes()).is_ok());
    Ok(())
}


#[test]
fn every_small_order_encoding_is_refused_as_a_release_key() -> TestResult {
    let accepted = small_order_cases()
        .iter()
        .try_fold(Vec::<&str>::new(), |mut names, case| -> Result<Vec<&str>, Box<dyn Error>> {
            let text = BASE64.encode(&HEXLOWER.decode(case.hex.as_bytes())?);
            if !matches!(release_public_key(&text), Err(ReleaseError::KeysInvalid)) {
                names.push(case.name);
            }
            Ok(names)
        })?;
    assert!(accepted.is_empty(), "{accepted:?}");
    Ok(())
}


#[test]
fn key_id_grammar() -> TestResult {
    assert!(valid_release_key_id("a.b_c-d"));
    assert!(!valid_release_key_id(".a"));
    assert!(!valid_release_key_id(""));
    Ok(())
}


#[test]
fn tuple_grammar() -> TestResult {
    assert!(valid_release_tuple("windows", VERSION, UPDATE_SHA256, 1));
    assert!(!valid_release_tuple(OS, "01.2.3", UPDATE_SHA256, 1));
    assert!(!valid_release_tuple(OS, VERSION, "xx", 1));
    assert!(!valid_release_tuple(OS, VERSION, UPDATE_SHA256, 0));
    Ok(())
}


struct FailingReader;


impl Read for FailingReader {
    fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::other("broken"))
    }
}


struct FailingWriter;


impl Write for FailingWriter {
    fn write(&mut self, _buffer: &[u8]) -> io::Result<usize> {
        Err(io::Error::other("closed"))
    }

    fn flush(&mut self) -> io::Result<()> {
        Err(io::Error::other("closed"))
    }
}


fn error_text(error: &dyn Error) -> String {
    std::iter::successors(Some(error), |inner: &&dyn Error| (*inner).source())
        .map(|inner| format!("{inner} {inner:?}"))
        .collect::<Vec<String>>()
        .join(" ")
}


#[test]
fn seed_reading() -> TestResult {
    let seed_hex = HEXLOWER.encode(&[OWNER_SEED; SEED_LENGTH]);
    assert_eq!(read_seed(&mut seed_hex.as_bytes())?, [OWNER_SEED; SEED_LENGTH]);
    assert_eq!(read_seed(&mut format!("{seed_hex}\n").as_bytes())?, [OWNER_SEED; SEED_LENGTH]);
    let marker_text = format!("{MARKER}{seed_hex}");
    let refusals = [
        read_seed(&mut marker_text.as_bytes()),
        read_seed(&mut "abcd".as_bytes()),
        read_seed(&mut FailingReader),
    ];
    assert!(refusals.iter().all(Result::is_err));
    let texts: Vec<String> = refusals
        .iter()
        .filter_map(|result| result.as_ref().err())
        .map(|error| error_text(error))
        .collect();
    assert!(texts.iter().all(|text| !text.contains(MARKER) && !text.contains(&seed_hex)));
    Ok(())
}


#[test]
fn parsers() -> TestResult {
    assert_eq!(parse_size("12")?, TWELVE);
    assert!(matches!(parse_size("+1"), Err(ReleaseError::Number)));
    assert!(matches!(parse_size("99999999999999999999"), Err(ReleaseError::Number)));
    assert!(matches!(parse_signature("zz"), Err(ReleaseError::Hex)));
    assert!(matches!(parse_signature("ab"), Err(ReleaseError::Hex)));
    assert!(parse_signature(&"ab".repeat(HEX_SIGNATURE_LENGTH / TWO)).is_ok());
    assert!(matches!(
        sign_release(&[1; SEED_LENGTH], "plan9", VERSION, UPDATE_SHA256, SIZE),
        Err(ReleaseError::BadField)
    ));
    Ok(())
}


fn write_secret(path: &Path, text: &str, mode: u32) -> TestResult {
    #[cfg(not(unix))]
    std::hint::black_box(mode);
    std::fs::write(path, text)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
    }
    Ok(())
}


fn paths(directory: &Path) -> (PathBuf, PathBuf) {
    (directory.join("seed"), directory.join("release-keys.yaml"))
}


#[test]
fn cli_round_trip_and_refusals() -> TestResult {
    let directory = tempdir()?;
    let (seed_path, keys_path) = paths(directory.path());
    write_secret(&seed_path, &format!("{}\n", HEXLOWER.encode(&[OWNER_SEED; SEED_LENGTH])), PRIVATE)?;
    std::fs::write(&keys_path, keys_text(false))?;
    let seed = seed_path.to_string_lossy().into_owned();
    let keys_file = keys_path.to_string_lossy().into_owned();
    let size = SIZE.to_string();
    let mut signed = Vec::new();
    write_release_signature(&[&seed, OS, VERSION, UPDATE_SHA256, &size], &mut signed, &mut Vec::new())?;
    let line = String::from_utf8(signed)?;
    let signature = line.trim();
    assert_eq!(signature.len(), HEX_SIGNATURE_LENGTH);
    let mut verdict = Vec::new();
    write_release_verdict(&[&keys_file, OS, VERSION, UPDATE_SHA256, &size, signature], INSIDE, &mut verdict)?;
    assert_eq!(String::from_utf8(verdict)?, "accepted owner-1\n");
    let changed = (SIZE + 1).to_string();
    assert!(matches!(
        write_release_verdict(&[&keys_file, OS, VERSION, UPDATE_SHA256, &changed, signature], INSIDE, &mut Vec::new()),
        Err(ReleaseError::BadSignature)
    ));
    assert!(matches!(
        write_release_signature(&[&seed], &mut Vec::new(), &mut Vec::new()),
        Err(LedgerError::Release(ReleaseError::Usage(_)))
    ));
    assert!(matches!(
        write_release_verdict(&[&keys_file], INSIDE, &mut Vec::new()),
        Err(ReleaseError::Usage(_))
    ));
    assert!(matches!(
        write_release_signature(&[&seed, OS, VERSION, UPDATE_SHA256, &size], &mut FailingWriter, &mut Vec::new()),
        Err(LedgerError::Release(ReleaseError::Io(_)))
    ));
    assert!(matches!(
        write_release_verdict(&[&keys_file, OS, VERSION, UPDATE_SHA256, &size, signature], INSIDE, &mut FailingWriter),
        Err(ReleaseError::Io(_))
    ));
    let missing = directory.path().join("missing").to_string_lossy().into_owned();
    assert!(matches!(
        write_release_signature(&[&missing, OS, VERSION, UPDATE_SHA256, &size], &mut Vec::new(), &mut Vec::new()),
        Err(LedgerError::Release(ReleaseError::SeedFile(_)))
    ));
    assert!(matches!(
        write_release_verdict(&[&missing, OS, VERSION, UPDATE_SHA256, &size, signature], INSIDE, &mut Vec::new()),
        Err(ReleaseError::KeysFile(_))
    ));
    Ok(())
}


#[cfg(unix)]
#[test]
fn seed_with_group_access_is_refused_and_never_echoed() -> TestResult {
    const GROUP_READ: u32 = 0o640;
    let directory = tempdir()?;
    let (seed_path, _) = paths(directory.path());
    write_secret(&seed_path, &format!("{MARKER}{MARKER}"), GROUP_READ)?;
    let seed = seed_path.to_string_lossy().into_owned();
    let mode_refusal = write_release_signature(&[&seed, OS, VERSION, UPDATE_SHA256, "1"], &mut Vec::new(), &mut Vec::new());
    assert!(matches!(mode_refusal, Err(LedgerError::Release(ReleaseError::SeedFile(_)))));
    write_secret(&seed_path, &format!("{MARKER}{MARKER}"), PRIVATE)?;
    let content_refusal = write_release_signature(&[&seed, OS, VERSION, UPDATE_SHA256, "1"], &mut Vec::new(), &mut Vec::new());
    let error = content_refusal.err().ok_or("accepted")?;
    assert!(matches!(error, LedgerError::Release(ReleaseError::SeedInvalid)));
    assert!(!error_text(&error).contains(MARKER));
    Ok(())
}


#[test]
fn bad_field_refused_at_sign() -> TestResult {
    let directory = tempdir()?;
    let (seed_path, _) = paths(directory.path());
    write_secret(&seed_path, &HEXLOWER.encode(&[OWNER_SEED; SEED_LENGTH]), PRIVATE)?;
    let seed = seed_path.to_string_lossy().into_owned();
    assert!(matches!(
        write_release_signature(&[&seed, "plan9", VERSION, UPDATE_SHA256, "1"], &mut Vec::new(), &mut Vec::new()),
        Err(LedgerError::Release(ReleaseError::BadField))
    ));
    assert!(matches!(
        write_release_signature(&[&seed, OS, VERSION, UPDATE_SHA256, "x"], &mut Vec::new(), &mut Vec::new()),
        Err(LedgerError::Release(ReleaseError::Number))
    ));
    Ok(())
}


#[test]
fn weak_key_signature_is_refused_even_past_the_parse() -> TestResult {
    let weak = VerifyingKey::from_bytes(&IDENTITY_POINT)?;
    let padded: Vec<u8> = std::iter::once(1).chain(std::iter::repeat_n(0, RELEASE_SIGNATURE_BYTES - 1)).collect();
    let forged = <[u8; RELEASE_SIGNATURE_BYTES]>::try_from(padded.as_slice())?;
    let set = ReleaseKeys {
        keys: BTreeMap::from([(
            "weak".to_owned(),
            ReleaseKey {
                public_key: weak,
                not_before: START,
                not_after: END,
                revoked: false,
            },
        )]),
    };
    assert!(matches!(
        verify_release(&set, INSIDE, OS, VERSION, UPDATE_SHA256, SIZE, &forged),
        Err(ReleaseError::BadSignature)
    ));
    Ok(())
}
