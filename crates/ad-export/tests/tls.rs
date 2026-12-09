#![cfg(target_os = "linux")]
#[path = "common/types.rs"]
mod types;


use ad_export::outcome::ConnectOutcome;
use ad_export::tls::{client_config, client_config_with, parse_ca, read_ca, MAX_CA_BYTES, MAX_CA_CERTS};
use rcgen::{CertificateParams, KeyPair};
use std::error::Error;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use tempfile::TempDir;
use types::TestResult;


const PRIVATE_MODE: u32 = 0o700;


const READABLE_MODE: u32 = 0o644;


const WRITABLE_MODE: u32 = 0o666;


pub fn certificate_pem() -> Result<String, Box<dyn Error>> {
    let key = KeyPair::generate()?;
    Ok(CertificateParams::new(vec!["ca.test".to_owned()])?.self_signed(&key)?.pem())
}


pub fn work_dir() -> Result<TempDir, Box<dyn Error>> {
    let exe = PathBuf::from(env!("CARGO_BIN_EXE_ad_export"));
    let parent = exe.parent().ok_or("no parent")?;
    Ok(tempfile::Builder::new()
        .permissions(PermissionsExt::from_mode(PRIVATE_MODE))
        .tempdir_in(parent)?)
}


pub fn file_with(dir: &Path, name: &str, bytes: &[u8], mode: u32) -> Result<PathBuf, Box<dyn Error>> {
    let path = dir.join(name);
    fs::write(&path, bytes)?;
    fs::set_permissions(&path, PermissionsExt::from_mode(mode))?;
    Ok(path)
}


#[test]
fn the_pem_parser_takes_one_to_sixteen_certificates_and_refuses_the_rest() -> TestResult {
    let pem = certificate_pem()?;
    assert_eq!(parse_ca(pem.as_bytes())?.len(), 1);
    assert_eq!(parse_ca(pem.repeat(MAX_CA_CERTS).as_bytes())?.len(), MAX_CA_CERTS);
    assert_eq!(parse_ca(pem.repeat(MAX_CA_CERTS + 1).as_bytes()).err(), Some(ConnectOutcome::CaRefused));
    assert_eq!(parse_ca(b"").err(), Some(ConnectOutcome::CaRefused));
    assert_eq!(parse_ca(b"no certificate here").err(), Some(ConnectOutcome::CaRefused));
    let broken = pem.replace("-----END CERTIFICATE-----", "-----END CERTIFICATE");
    assert_eq!(parse_ca(broken.as_bytes()).err(), Some(ConnectOutcome::CaRefused));
    let garbage = "-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n";
    assert_eq!(parse_ca(garbage.as_bytes()).err(), Some(ConnectOutcome::CaRefused));
    Ok(())
}


#[test]
fn the_ca_file_is_read_through_the_trusted_reader_and_bounded() -> TestResult {
    let dir = work_dir()?;
    let pem = certificate_pem()?;
    let good = file_with(dir.path(), "good.pem", pem.as_bytes(), READABLE_MODE)?;
    assert_eq!(read_ca(&good)?.len(), 1);
    let large = file_with(dir.path(), "large.pem", &vec![b' '; MAX_CA_BYTES as usize + 1], READABLE_MODE)?;
    assert_eq!(read_ca(&large).err(), Some(ConnectOutcome::CaRefused));
    let writable = file_with(dir.path(), "writable.pem", pem.as_bytes(), WRITABLE_MODE)?;
    assert_eq!(read_ca(&writable).err(), Some(ConnectOutcome::CaRefused));
    let link = dir.path().join("link.pem");
    std::os::unix::fs::symlink(&good, &link)?;
    assert_eq!(read_ca(&link).err(), Some(ConnectOutcome::CaRefused));
    assert_eq!(read_ca(&dir.path().join("absent.pem")).err(), Some(ConnectOutcome::CaRefused));
    let empty = file_with(dir.path(), "empty.pem", b"", READABLE_MODE)?;
    assert_eq!(read_ca(&empty).err(), Some(ConnectOutcome::CaRefused));
    Ok(())
}


#[test]
fn the_ca_file_is_read_once_so_a_replacement_after_the_read_changes_nothing() -> TestResult {
    let dir = work_dir()?;
    let first = certificate_pem()?;
    let path = file_with(dir.path(), "ca.pem", first.as_bytes(), READABLE_MODE)?;
    let read = read_ca(&path)?;
    file_with(dir.path(), "ca.pem", certificate_pem()?.as_bytes(), READABLE_MODE)?;
    assert_eq!(
        read,
        parse_ca(first.as_bytes())?
            .into_iter()
            .map(|der| der.as_ref().to_vec())
            .collect::<Vec<_>>()
    );
    Ok(())
}


#[test]
fn the_client_config_trusts_only_what_it_is_given() -> TestResult {
    let certificates: Vec<Vec<u8>> = parse_ca(certificate_pem()?.as_bytes())?
        .into_iter()
        .map(|der| der.as_ref().to_vec())
        .collect();
    let config = client_config(&certificates)?;
    assert!(config.alpn_protocols.is_empty());
    assert_eq!(client_config(&[b"not a certificate".to_vec()]).err(), Some(ConnectOutcome::CaRefused));
    assert_eq!(client_config_with(&certificates, &[]).err(), Some(ConnectOutcome::CaRefused));
    assert!(client_config(&[]).is_ok());
    Ok(())
}
