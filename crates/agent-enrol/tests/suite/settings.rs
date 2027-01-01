use crate::support::{locked, rig};
use agent_enrol::error::CliError;
use agent_enrol::settings::{ca_digest, is_clean_path, load_agent_enrol_settings, parse_agent_enrol_settings, refused, AgentEnrolSettings};
use data_encoding::HEXLOWER;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::CertificateDer;
use sha2::{Digest, Sha256};
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use tempfile::tempdir;


const GOOD: &str =
    "pg_settings: /etc/ostyr-agent-enrol/pg.yaml\nca_file: /etc/ostyr-agent-enrol/ca.pem\naudit_log: /var/lib/ostyr-agent-enrol/audit.log\n";


const MAX_SETTINGS_BYTES: usize = 16_384;


const MAX_PATH_CHARS: usize = 255;


const MAX_CA_BYTES: usize = 65_536;


const DIGEST_HEX_CHARS: usize = 64;


fn parsed(text: &str) -> Result<AgentEnrolSettings, String> {
    parse_agent_enrol_settings(text, "enrol.yaml").map_err(|error| error.to_string())
}


#[test]
fn the_shipped_shape_parses_into_three_paths() -> Result<(), Box<dyn Error>> {
    let settings = parsed(GOOD)?;
    assert_eq!(settings.pg_settings, PathBuf::from("/etc/ostyr-agent-enrol/pg.yaml"));
    assert_eq!(settings.ca_file, PathBuf::from("/etc/ostyr-agent-enrol/ca.pem"));
    assert_eq!(settings.audit_log, PathBuf::from("/var/lib/ostyr-agent-enrol/audit.log"));
    Ok(())
}


#[test]
fn a_clean_path_is_absolute_printable_and_has_no_dot_component() -> Result<(), Box<dyn Error>> {
    assert!(is_clean_path(Path::new("/a")));
    assert!(is_clean_path(Path::new("/a/b.c/d-e_f")));
    assert!(is_clean_path(Path::new(&format!("/{}", "a".repeat(MAX_PATH_CHARS - 1)))));
    for bad in [
        "", "a", "a/b", "/", "/a/", "/a//b", "/a/./b", "/a/../b", "/a b", "/a\u{e9}", "/a\nb", "/a\tb",
    ] {
        assert!(!is_clean_path(Path::new(bad)), "{bad}");
    }
    assert!(!is_clean_path(Path::new(&format!("/{}", "a".repeat(MAX_PATH_CHARS)))));
    Ok(())
}


#[cfg(unix)]
#[test]
fn a_path_that_is_not_text_is_not_clean() -> Result<(), Box<dyn Error>> {
    const NOT_UTF8: [u8; 2] = [0x2f, 0xff];
    let path = <std::ffi::OsStr as std::os::unix::ffi::OsStrExt>::from_bytes(&NOT_UTF8);
    assert!(!is_clean_path(Path::new(path)));
    Ok(())
}


#[test]
fn a_bad_path_in_any_setting_is_refused_by_name() -> Result<(), Box<dyn Error>> {
    for key in ["pg_settings", "ca_file", "audit_log"] {
        let text: String = GOOD
            .lines()
            .map(|line| {
                if line.starts_with(key) {
                    format!("{key}: relative/path\n")
                } else {
                    format!("{line}\n")
                }
            })
            .collect();
        let refusal = parsed(&text).err().ok_or("accepted")?;
        assert!(refusal.contains("must be clean absolute paths"), "{key}: {refusal}");
    }
    Ok(())
}


#[test]
fn unknown_missing_or_hidden_content_is_refused() -> Result<(), Box<dyn Error>> {
    let extra = format!("{GOOD}port: 1\n");
    let anchored = GOOD.replace("pg_settings: ", "pg_settings: &a ");
    let aliased = format!("{GOOD}other: *a\n");
    let tagged = GOOD.replace("ca_file: ", "ca_file: !!str ");
    let escaped = GOOD.replace("/etc/ostyr-agent-enrol/ca.pem", "\"/etc/\\u0041\"");
    let block = format!("{GOOD}x: |\n  text\n");
    let flow = format!("{GOOD}x: [1]\n");
    let tabbed = GOOD.replace("ca_file: ", "ca_file:\t");
    let non_ascii = format!("{GOOD}# \u{e9}\n");
    let missing = GOOD.lines().take(TWO_LINES).map(|line| format!("{line}\n")).collect::<String>();
    for text in [
        extra,
        anchored,
        aliased,
        tagged,
        escaped,
        block,
        flow,
        tabbed,
        non_ascii,
        missing,
        "not: [yaml".to_owned(),
        String::new(),
    ] {
        assert!(parsed(&text).is_err(), "{text}");
    }
    Ok(())
}


const TWO_LINES: usize = 2;


#[test]
fn a_refusal_is_a_fixed_text_naming_the_file() -> Result<(), Box<dyn Error>> {
    let error = refused("enrol.yaml", "because");
    assert!(error.to_string().contains("enrol.yaml"));
    assert!(error.to_string().contains("because"));
    Ok(())
}


#[test]
fn the_settings_file_is_read_once_capped_and_regular() -> Result<(), Box<dyn Error>> {
    let dir = tempdir()?;
    let good = dir.path().join("enrol.yaml");
    fs::write(&good, GOOD)?;
    assert_eq!(load_agent_enrol_settings(&good)?, parsed(GOOD)?);
    let big = dir.path().join("big.yaml");
    fs::write(&big, format!("{GOOD}{}", "#".repeat(MAX_SETTINGS_BYTES)))?;
    assert!(load_agent_enrol_settings(&big).is_err());
    assert!(load_agent_enrol_settings(&dir.path().join("missing.yaml")).is_err());
    assert!(load_agent_enrol_settings(dir.path()).is_err());
    Ok(())
}


fn der_digest(pem: &str) -> Result<String, Box<dyn Error>> {
    let der = CertificateDer::from_pem_slice(pem.as_bytes())?;
    Ok(HEXLOWER.encode(&Sha256::digest(der.as_ref())))
}


#[tokio::test]
async fn the_ca_digest_is_the_sha256_of_the_der_of_the_one_certificate() -> Result<(), Box<dyn Error>> {
    let rig = rig().await?;
    let file = rig.dir.path().join("ca.pem");
    fs::write(&file, &rig.ca_pem)?;
    let digest = ca_digest(&file)?;
    assert_eq!(digest.len(), DIGEST_HEX_CHARS);
    assert_eq!(digest, der_digest(&rig.ca_pem)?);
    assert!(digest.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)));
    assert_ne!(digest, HEXLOWER.encode(&Sha256::digest(rig.ca_pem.as_bytes())));
    assert!(locked(&rig.script.failing).is_empty());
    Ok(())
}


#[tokio::test]
async fn a_ca_file_that_is_not_exactly_one_certificate_is_refused() -> Result<(), Box<dyn Error>> {
    let rig = rig().await?;
    let dir = tempdir()?;
    let broken = rig.ca_pem.replacen("MII", "M!I", 1);
    let cases = [
        ("two.pem", format!("{}{}", rig.ca_pem, rig.ca_pem)),
        ("none.pem", String::new()),
        ("text.pem", "not a certificate\n".to_owned()),
        ("broken.pem", broken),
    ];
    for (name, content) in cases {
        let file = dir.path().join(name);
        fs::write(&file, content)?;
        assert!(matches!(ca_digest(&file), Err(CliError::CaFile)), "{name}");
    }
    let big = dir.path().join("big.pem");
    fs::write(&big, format!("{}{}", rig.ca_pem, "\n".repeat(MAX_CA_BYTES)))?;
    assert!(matches!(ca_digest(&big), Err(CliError::Settings(_))));
    assert!(matches!(ca_digest(&dir.path().join("missing.pem")), Err(CliError::Settings(_))));
    Ok(())
}
