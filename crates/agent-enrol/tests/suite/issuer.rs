use crate::support::{fill_pattern, restrict, PLAIN_CSR};
use agent_enrol::cert::issue_certificate;
use agent_enrol::csr::public_key_from_csr;
use agent_enrol::error::EnrolError;
use agent_enrol::issuer::{load_issuer, load_platform_ca, read_limited, single_certificate};
use rcgen::{BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, KeyPair, KeyUsagePurpose};
use std::error::Error;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use tempfile::tempdir;
use time::{Duration, OffsetDateTime};
use x509_parser::parse_x509_certificate;


const MAX_KEY_BYTES: usize = 16_384;


const MAX_CA_BYTES: usize = 65_537;


const NOT_UTF8: [u8; 2] = [u8::MAX, u8::MAX - 1];


const CA_DAYS: i64 = 100;


struct Files {
    pub certificate: PathBuf,
    pub key: PathBuf,
    pub certificate_pem: String,
    pub key_pem: String,
}


struct Broken;


impl Read for Broken {
    fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::other("broken"))
    }
}


fn ca_pem(is_ca: bool, key: &KeyPair) -> Result<String, Box<dyn Error>> {
    let mut params = CertificateParams::default();
    params.is_ca = if is_ca {
        IsCa::Ca(BasicConstraints::Constrained(0))
    } else {
        IsCa::ExplicitNoCa
    };
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    params.not_after = OffsetDateTime::now_utc() + Duration::days(CA_DAYS);
    let mut name = DistinguishedName::new();
    name.push(DnType::CommonName, "device_ca");
    params.distinguished_name = name;
    Ok(params.self_signed(key)?.pem())
}


fn files(dir: &Path, is_ca: bool) -> Result<Files, Box<dyn Error>> {
    let key = KeyPair::generate()?;
    let certificate_pem = ca_pem(is_ca, &key)?;
    let key_pem = key.serialize_pem();
    let certificate = dir.join("device_ca.pem");
    let key_file = dir.join("device_ca.key");
    fs::write(&certificate, &certificate_pem)?;
    fs::write(&key_file, &key_pem)?;
    restrict(&key_file)?;
    Ok(Files {
        certificate,
        key: key_file,
        certificate_pem,
        key_pem,
    })
}


fn refusal(outcome: Result<agent_enrol::issuer::DeviceIssuer, EnrolError>) -> Result<EnrolError, Box<dyn Error>> {
    match outcome {
        Err(error) => Ok(error),
        Ok(_) => Err("the authority was accepted".into()),
    }
}


#[test]
fn a_matching_ca_and_private_key_load_and_sign() -> Result<(), Box<dyn Error>> {
    let dir = tempdir()?;
    let set = files(dir.path(), true)?;
    let loaded = load_issuer(&set.certificate, &set.key)?;
    let certificate = single_certificate(set.certificate_pem.as_bytes())?;
    let (_, parsed) = parse_x509_certificate(certificate.as_ref())?;
    assert_eq!(loaded.not_after.unix_timestamp(), parsed.validity().not_after.timestamp());
    let key = public_key_from_csr(PLAIN_CSR.as_bytes())?;
    let issued = issue_certificate("acme", &key, &loaded.issuer, loaded.not_after, OffsetDateTime::now_utc(), 1, fill_pattern)?;
    assert!(issued.pem.contains("BEGIN CERTIFICATE"));
    Ok(())
}


#[cfg(unix)]
#[test]
fn a_key_file_open_to_group_or_other_is_refused() -> Result<(), Box<dyn Error>> {
    const WIDE_MODE: u32 = 0o644;
    let read_key_text = agent_enrol::issuer::read_key_text;
    let dir = tempdir()?;
    let set = files(dir.path(), true)?;
    fs::set_permissions(&set.key, std::os::unix::fs::PermissionsExt::from_mode(WIDE_MODE))?;
    assert!(matches!(refusal(load_issuer(&set.certificate, &set.key))?, EnrolError::IssuerKeyFile(_)));
    assert!(matches!(read_key_text(&set.key), Err(EnrolError::IssuerKeyFile(_))));
    Ok(())
}


#[cfg(unix)]
#[test]
fn a_symlinked_key_file_is_refused() -> Result<(), Box<dyn Error>> {
    let dir = tempdir()?;
    let set = files(dir.path(), true)?;
    let link = dir.path().join("link.key");
    std::os::unix::fs::symlink(&set.key, &link)?;
    assert!(matches!(refusal(load_issuer(&set.certificate, &link))?, EnrolError::IssuerKeyFile(_)));
    Ok(())
}


#[test]
fn a_key_that_is_too_large_unreadable_or_not_text_is_refused() -> Result<(), Box<dyn Error>> {
    assert!(matches!(read_limited(&mut Broken), Err(EnrolError::IssuerKey)));
    assert!(matches!(
        read_limited(&mut vec![b'a'; MAX_KEY_BYTES + 1].as_slice()),
        Err(EnrolError::IssuerKey)
    ));
    assert_eq!(read_limited(&mut vec![b'a'; MAX_KEY_BYTES].as_slice())?.len(), MAX_KEY_BYTES);
    assert!(matches!(read_limited(&mut NOT_UTF8.as_slice()), Err(EnrolError::IssuerKey)));
    Ok(())
}


#[test]
fn a_garbage_key_is_refused() -> Result<(), Box<dyn Error>> {
    let dir = tempdir()?;
    let set = files(dir.path(), true)?;
    fs::write(&set.key, "not a key")?;
    assert!(matches!(refusal(load_issuer(&set.certificate, &set.key))?, EnrolError::IssuerKey));
    Ok(())
}


#[test]
fn a_key_of_another_certificate_is_refused() -> Result<(), Box<dyn Error>> {
    let dir = tempdir()?;
    let set = files(dir.path(), true)?;
    fs::write(&set.key, KeyPair::generate()?.serialize_pem())?;
    assert!(matches!(refusal(load_issuer(&set.certificate, &set.key))?, EnrolError::IssuerCertificate));
    Ok(())
}


#[test]
fn a_certificate_that_is_not_a_ca_is_refused() -> Result<(), Box<dyn Error>> {
    let dir = tempdir()?;
    let set = files(dir.path(), false)?;
    assert!(matches!(refusal(load_issuer(&set.certificate, &set.key))?, EnrolError::IssuerCertificate));
    Ok(())
}


#[test]
fn a_file_with_no_or_two_certificates_or_bad_pem_is_refused() -> Result<(), Box<dyn Error>> {
    let dir = tempdir()?;
    let set = files(dir.path(), true)?;
    let two = format!("{}{}", set.certificate_pem, set.certificate_pem);
    let bad_base64 = "-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n";
    let bad_der = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
    ["", two.as_str(), bad_base64, bad_der]
        .iter()
        .try_for_each(|text| -> Result<(), Box<dyn Error>> {
            fs::write(&set.certificate, text)?;
            assert!(matches!(refusal(load_issuer(&set.certificate, &set.key))?, EnrolError::IssuerCertificate));
            Ok(())
        })?;
    assert!(set.key_pem.contains("PRIVATE KEY"));
    Ok(())
}


#[test]
fn a_missing_or_oversized_certificate_file_is_refused_with_its_cause() -> Result<(), Box<dyn Error>> {
    let dir = tempdir()?;
    let set = files(dir.path(), true)?;
    assert!(matches!(
        refusal(load_issuer(&dir.path().join("none.pem"), &set.key))?,
        EnrolError::IssuerCertificateFile(_)
    ));
    fs::write(&set.certificate, vec![b'a'; MAX_CA_BYTES])?;
    assert!(matches!(
        refusal(load_issuer(&set.certificate, &set.key))?,
        EnrolError::IssuerCertificateFile(_)
    ));
    Ok(())
}


const BAD_KEY_USAGE_CA: &str = include_str!("vectors/bad_key_usage_ca.pem");


const BAD_KEY_USAGE_KEY: &str = include_str!("vectors/bad_key_usage_ca.key");


#[test]
fn a_ca_whose_key_usage_the_signer_cannot_read_is_refused() -> Result<(), Box<dyn Error>> {
    let dir = tempdir()?;
    let certificate = dir.path().join("bad.pem");
    let key = dir.path().join("bad.key");
    fs::write(&certificate, BAD_KEY_USAGE_CA)?;
    fs::write(&key, BAD_KEY_USAGE_KEY)?;
    restrict(&key)?;
    assert!(matches!(refusal(load_issuer(&certificate, &key))?, EnrolError::IssuerCertificate));
    Ok(())
}


#[test]
fn the_platform_ca_is_exactly_one_certificate_read_once() -> Result<(), Box<dyn Error>> {
    let dir = tempdir()?;
    let set = files(dir.path(), true)?;
    assert_eq!(load_platform_ca(&set.certificate)?, set.certificate_pem);
    let two = dir.path().join("two.pem");
    fs::write(&two, format!("{0}{0}", set.certificate_pem))?;
    assert!(matches!(load_platform_ca(&two), Err(EnrolError::PlatformCa)));
    let none = dir.path().join("none.pem");
    fs::write(&none, "no certificate here\n")?;
    assert!(matches!(load_platform_ca(&none), Err(EnrolError::PlatformCa)));
    let binary = dir.path().join("binary.pem");
    let mut bytes = NOT_UTF8.to_vec();
    bytes.extend_from_slice(b"\n");
    bytes.extend_from_slice(set.certificate_pem.as_bytes());
    fs::write(&binary, bytes)?;
    assert!(matches!(load_platform_ca(&binary), Err(EnrolError::PlatformCa)));
    assert!(matches!(
        load_platform_ca(&dir.path().join("missing.pem")),
        Err(EnrolError::PlatformCaFile(_))
    ));
    let large = dir.path().join("large.pem");
    fs::write(&large, vec![b'a'; MAX_CA_BYTES])?;
    assert!(matches!(load_platform_ca(&large), Err(EnrolError::PlatformCaFile(_))));
    Ok(())
}
