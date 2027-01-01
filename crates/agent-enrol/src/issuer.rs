//! The signing authority (`device_ca`): its certificate and key are read once, the key through the private-file check.

use crate::error::EnrolError;
use crate::limits::{MAX_CA_BYTES, MAX_KEY_BYTES};
use core_config::parse::read_bytes_capped;
use core_config::secret_file::open_secret;
use rcgen::{Issuer, KeyPair, PublicKeyData};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::CertificateDer;
use std::io::Read;
use std::path::Path;
use time::OffsetDateTime;
use x509_parser::parse_x509_certificate;
use zeroize::Zeroizing;


/// The issuer and the end of its certificate, which no leaf may outlive.
pub struct DeviceIssuer {
    pub issuer: Issuer<'static, KeyPair>,
    pub not_after: OffsetDateTime,
}


/// At most `MAX_KEY_BYTES` of key text from a reader, in memory that is wiped on drop.
pub fn read_limited(source: &mut dyn Read) -> Result<Zeroizing<String>, EnrolError> {
    let mut bytes = Zeroizing::new(Vec::new());
    source
        .take(MAX_KEY_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_refused| EnrolError::IssuerKey)?;
    if bytes.len() as u64 > MAX_KEY_BYTES {
        Err(EnrolError::IssuerKey)
    } else {
        std::str::from_utf8(&bytes)
            .map(|text| Zeroizing::new(text.to_owned()))
            .map_err(|_refused| EnrolError::IssuerKey)
    }
}


/// The key text of a private file, judged on the opened handle and read from that handle.
pub fn read_key_text(path: &Path) -> Result<Zeroizing<String>, EnrolError> {
    read_limited(&mut open_secret(path).map_err(EnrolError::IssuerKeyFile)?)
}


/// The one certificate a PEM file holds.
pub fn single_certificate(bytes: &[u8]) -> Result<CertificateDer<'static>, EnrolError> {
    let certificates = CertificateDer::pem_slice_iter(bytes)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_refused| EnrolError::IssuerCertificate)?;
    match <[CertificateDer<'static>; 1]>::try_from(certificates) {
        Ok([only]) => Ok(only),
        Err(_other) => Err(EnrolError::IssuerCertificate),
    }
}


/// Loads `device_ca`: exactly one CA certificate and the key it names; a key that does not match the certificate is refused.
pub fn load_issuer(certificate_file: &Path, key_file: &Path) -> Result<DeviceIssuer, EnrolError> {
    let certificate_bytes = read_bytes_capped(certificate_file, MAX_CA_BYTES).map_err(EnrolError::IssuerCertificateFile)?;
    let certificate = single_certificate(&certificate_bytes)?;
    let key_text = read_key_text(key_file)?;
    let key = KeyPair::from_pem(&key_text).map_err(|_refused| EnrolError::IssuerKey)?;
    let (_, parsed) = parse_x509_certificate(certificate.as_ref()).map_err(|_refused| EnrolError::IssuerCertificate)?;
    let is_ca = parsed.basic_constraints().ok().flatten().is_some_and(|extension| extension.value.ca);
    let matches = parsed.public_key().subject_public_key.data.as_ref() == key.der_bytes();
    let not_after = parsed.validity().not_after.to_datetime();
    if is_ca && matches {
        let issuer = Issuer::from_ca_cert_der(&certificate, key).map_err(|_refused| EnrolError::IssuerCertificate)?;
        Ok(DeviceIssuer { issuer, not_after })
    } else {
        Err(EnrolError::IssuerCertificate)
    }
}


/// The platform CA text handed to the device: exactly one PEM certificate, the very bytes that were checked.
pub fn load_platform_ca(path: &Path) -> Result<String, EnrolError> {
    let bytes = read_bytes_capped(path, MAX_CA_BYTES).map_err(EnrolError::PlatformCaFile)?;
    single_certificate(&bytes).map_err(|_refused| EnrolError::PlatformCa)?;
    String::from_utf8(bytes).map_err(|_refused| EnrolError::PlatformCa)
}
