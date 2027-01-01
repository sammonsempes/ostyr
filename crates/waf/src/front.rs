use crate::apply::read_trusted_text;
use crate::error::WafError;
use crate::limits::{
    CERTIFICATE_LABEL, KEY_LABEL, MAX_CA_ROOT_BYTES, MAX_CHAIN_CERTIFICATES, MAX_KEY_BYTES, PEM_BEGIN, PEM_END, PEM_PKCS8_BEGIN, PEM_PKCS8_END,
    UNTRUSTED_CERTIFICATE_DIR, UNTRUSTED_CERTIFICATE_FILE,
};
use crate::model::Issuer;
use crate::tls::{check_der, encode_certificate};
use crate::types::NowFn;
use core_config::secret_file::judge_secret;
use core_config::trusted_dir::{open_trusted_dir, TrustedDirError};
use core_config::trusted_file::{judge_trusted_file, read_capped, utf8_text, TrustedFileError};
use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, Ed25519KeyPair, KeyPair, RsaKeyPair, ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P384_SHA384_ASN1_SIGNING};
use rustix::fs::{fstat, openat, Mode, OFlags};
use rustix::io::Errno;
use rustix::process::geteuid;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::PrivatePkcs8KeyDer;
use secrecy::{ExposeSecret, SecretString};
use std::collections::BTreeSet;
use std::fs::File;
use std::path::Path;
use tracing::warn;
use x509_parser::error::X509Error;
use x509_parser::extensions::{GeneralName, ParsedExtension};
use x509_parser::parse_x509_certificate;
use x509_parser::prelude::X509Certificate;


const LINK_WINDOW: usize = 2;


pub const BAD_CERTIFICATE: &str = "certificate_file holds no certificate, or a section that is not an X.509 certificate";


pub const TOO_MANY_CERTIFICATES: &str = "certificate_file holds too many certificates";


pub const NOT_YET_VALID: &str = "the certificate is not yet valid";


pub const EXPIRED: &str = "the certificate has expired";


pub const NOT_A_LEAF: &str = "the first certificate is a CA or may sign certificates";


pub const NOT_FOR_SERVERS: &str = "the first certificate is not usable for a TLS server";


pub const BAD_EXTENSIONS: &str = "the first certificate has malformed extensions";


pub const KEY_MISMATCH: &str = "the key does not belong to the first certificate";


pub const BAD_CHAIN: &str = "certificate_file is not a chain, leaf first, each certificate signed by the next";


pub const BAD_KEY: &str = "key_file is not one unencrypted PKCS#8 private key of a supported type";


pub const KEY_UNTRUSTED: &str = "key_file is not a trusted regular file within the size limit";


pub const KEY_MODE: &str = "key_file grants permissions to group or other";


pub const BAD_CERTIFICATE_PATH: &str = "invalid certificate_file path";


pub const BAD_KEY_PATH: &str = "invalid key_file path";


/// The certificate file read through its judged directory, capped at `MAX_CA_ROOT_BYTES`.
pub fn read_certificate_text(path: &str) -> Result<String, WafError> {
    read_trusted_text(
        Path::new(path),
        CERTIFICATE_LABEL,
        UNTRUSTED_CERTIFICATE_DIR,
        UNTRUSTED_CERTIFICATE_FILE,
        MAX_CA_ROOT_BYTES,
    )
    .map_err(WafError::FrontCertificate)
}


/// The refusal of a key file: one fixed text, the cause logged by category only.
#[derive(Debug, PartialEq, Eq)]
pub struct Refused(pub &'static str);


/// Logs the category of a failed check on the key file and gives the one fixed refusal.
pub fn refuse(category: String) -> Refused {
    warn!(category, "front key file refused");
    Refused(KEY_UNTRUSTED)
}


impl From<Errno> for Refused {
    fn from(errno: Errno) -> Self {
        refuse(errno.to_string())
    }
}


impl From<TrustedDirError> for Refused {
    fn from(failure: TrustedDirError) -> Self {
        refuse(failure.to_string())
    }
}


impl From<TrustedFileError> for Refused {
    fn from(failure: TrustedFileError) -> Self {
        refuse(failure.to_string())
    }
}


/// The key file: its directory judged, then one no-follow handle judged (regular, one link, owner, no group or other bit) and read at most `MAX_KEY_BYTES`.
pub fn read_key_text(path: &str) -> Result<SecretString, Refused> {
    let key_path = Path::new(path);
    let (parent, name) = key_path.parent().zip(key_path.file_name()).ok_or(Refused(KEY_UNTRUSTED))?;
    let owner = geteuid().as_raw();
    let directory = open_trusted_dir(parent, owner)?;
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC;
    let mut handle = File::from(openat(&directory, name, flags, Mode::empty())?);
    let stat = fstat(&handle)?;
    judge_trusted_file(stat.st_mode, stat.st_uid, stat.st_nlink, owner)?;
    judge_secret(KEY_LABEL, true, stat.st_mode, stat.st_uid, owner).map_err(|failure| {
        refuse(failure.to_string());
        Refused(KEY_MODE)
    })?;
    let bytes = read_capped(&mut handle, MAX_KEY_BYTES)?;
    Ok(SecretString::from(utf8_text(bytes)?))
}


/// Exactly one unencrypted PKCS#8 section and nothing around it.
pub fn key_der(text: &str) -> Result<PrivatePkcs8KeyDer<'static>, &'static str> {
    let trimmed = text.trim();
    let mut lines = trimmed.lines();
    let shaped = lines.next() == Some(PEM_PKCS8_BEGIN)
        && lines.next_back() == Some(PEM_PKCS8_END)
        && trimmed.matches(PEM_BEGIN).count() == 1
        && trimmed.matches(PEM_END).count() == 1;
    shaped.then_some(()).ok_or(BAD_KEY)?;
    PrivatePkcs8KeyDer::from_pem_slice(trimmed.as_bytes()).map_err(|_| BAD_KEY)
}


/// The public key of a PKCS#8 key, as the bytes of a certificate's subject public key bit string: ECDSA P-256 and P-384, Ed25519, RSA 2048 to 8192.
pub fn derived_public_key(pkcs8: &[u8]) -> Option<Vec<u8>> {
    let rng = SystemRandom::new();
    EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8, &rng)
        .map(|pair| pair.public_key().as_ref().to_vec())
        .ok()
        .or_else(|| {
            EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, pkcs8, &rng)
                .map(|pair| pair.public_key().as_ref().to_vec())
                .ok()
        })
        .or_else(|| Ed25519KeyPair::from_pkcs8(pkcs8).map(|pair| pair.public_key().as_ref().to_vec()).ok())
        .or_else(|| RsaKeyPair::from_pkcs8(pkcs8).map(|pair| pair.public_key().as_ref().to_vec()).ok())
}


/// The certificate is valid at `now` (Unix seconds).
pub fn check_dates(certificate: &X509Certificate, now: i64) -> Result<(), &'static str> {
    let validity = certificate.validity();
    if now < validity.not_before.timestamp() {
        Err(NOT_YET_VALID)
    } else if now > validity.not_after.timestamp() {
        Err(EXPIRED)
    } else {
        Ok(())
    }
}


/// Whether the first certificate is a CA, may sign certificates, and may serve TLS; an extension that does not parse is an error.
pub fn leaf_flags(leaf: &X509Certificate) -> Result<(bool, bool, bool), X509Error> {
    leaf.extensions_map()?;
    let unparsed = leaf
        .extensions()
        .iter()
        .any(|extension| matches!(extension.parsed_extension(), ParsedExtension::ParseError { .. }));
    (!unparsed).then_some(()).ok_or(X509Error::InvalidExtensions)?;
    Ok((
        leaf.basic_constraints()?.is_some_and(|extension| extension.value.ca),
        leaf.key_usage()?.is_some_and(|extension| extension.value.key_cert_sign()),
        leaf.extended_key_usage()?.is_none_or(|extension| extension.value.server_auth),
    ))
}


/// The first certificate is an end entity for a TLS server: not a CA, no `keyCertSign`, and an extended key usage, if any, naming serverAuth.
pub fn check_leaf(leaf: &X509Certificate) -> Result<(), &'static str> {
    let (is_ca, may_sign, for_servers) = leaf_flags(leaf).map_err(|_| BAD_EXTENSIONS)?;
    if is_ca || may_sign {
        Err(NOT_A_LEAF)
    } else if !for_servers {
        Err(NOT_FOR_SERVERS)
    } else {
        Ok(())
    }
}


/// Each certificate names the next as its issuer and carries its signature.
pub fn check_links(chain: &[X509Certificate]) -> Result<(), &'static str> {
    chain.windows(LINK_WINDOW).try_for_each(|pair| match pair {
        [subject, issuer] if subject.issuer() == issuer.subject() && subject.verify_signature(Some(issuer.public_key())).is_ok() => Ok(()),
        _ => Err(BAD_CHAIN),
    })
}


/// The lowercase DNS names of the leaf's subject alternative name extension.
pub fn dns_names(leaf: &X509Certificate) -> BTreeSet<String> {
    leaf.subject_alternative_name()
        .ok()
        .flatten()
        .into_iter()
        .flat_map(|extension| extension.value.general_names.iter())
        .filter_map(|name| match name {
            GeneralName::DNSName(text) => Some(text.to_ascii_lowercase()),
            _ => None,
        })
        .collect()
}


/// The chain checked against the key and the clock: the PEM re-encoded from the DER and the DNS names of the leaf.
pub fn check_front(text: &str, key: &SecretString, now: NowFn) -> Result<Issuer, &'static str> {
    (text.matches(PEM_BEGIN).count() <= MAX_CHAIN_CERTIFICATES)
        .then_some(())
        .ok_or(TOO_MANY_CERTIFICATES)?;
    let ders = check_der(text).map_err(|_| BAD_CERTIFICATE)?;
    let chain: Vec<X509Certificate> = ders
        .iter()
        .flat_map(|der| parse_x509_certificate(der).map(|(_, certificate)| certificate))
        .collect();
    (chain.len() == ders.len()).then_some(()).ok_or(BAD_CERTIFICATE)?;
    let (leaf, _) = chain.split_first().ok_or(BAD_CERTIFICATE)?;
    let moment = now();
    chain.iter().try_for_each(|certificate| check_dates(certificate, moment))?;
    check_leaf(leaf)?;
    let pkcs8 = key_der(key.expose_secret())?;
    let derived = derived_public_key(pkcs8.secret_pkcs8_der()).ok_or(BAD_KEY)?;
    (derived.as_slice() == leaf.public_key().subject_public_key.data.as_ref())
        .then_some(())
        .ok_or(KEY_MISMATCH)?;
    check_links(&chain)?;
    Ok(Issuer::File {
        certificate: ders.iter().map(|der| encode_certificate(der)).collect(),
        names: dns_names(leaf),
    })
}
