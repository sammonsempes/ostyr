use crate::error::CsrError;
use crate::limits::{MAX_CSR_PEM_BYTES, P256_POINT_BYTES, UNCOMPRESSED_POINT_TAG};
use data_encoding::BASE64;
use rcgen::SubjectPublicKeyInfo;
use x509_parser::asn1_rs::{oid, Oid};
use x509_parser::certification_request::X509CertificationRequest;
use x509_parser::prelude::FromDer;


const BEGIN_LINE: &str = "-----BEGIN CERTIFICATE REQUEST-----";


const END_LINE: &str = "-----END CERTIFICATE REQUEST-----";


const BOUNDARY: &str = "-----";


const EC_PUBLIC_KEY: Oid<'static> = oid!(1.2.840 .10045 .2 .1);


const PRIME256V1: Oid<'static> = oid!(1.2.840 .10045 .3 .1 .7);


const ECDSA_WITH_SHA256: Oid<'static> = oid!(1.2.840 .10045 .4 .3 .2);


/// The public key of a CSR whose key is P-256 and whose signature is ecdsa-with-SHA256 and verifies; nothing else of the request is returned.
pub fn public_key_from_csr(pem: &[u8]) -> Result<SubjectPublicKeyInfo, CsrError> {
    let der = decode_single_block(pem)?;
    let (rest, request) = X509CertificationRequest::from_der(&der).map_err(|_refused| CsrError::Parse)?;
    require(rest.is_empty(), CsrError::Parse)?;
    let key_info = &request.certification_request_info.subject_pki;
    require(is_p256_key(key_info), CsrError::KeyType)?;
    require(is_sha256_signature(&request), CsrError::SignatureAlgorithm)?;
    request.verify_signature().map_err(|_refused| CsrError::Signature)?;
    SubjectPublicKeyInfo::from_der(key_info.raw).map_err(|_refused| CsrError::Key)
}


pub fn require(condition: bool, refusal: CsrError) -> Result<(), CsrError> {
    if condition {
        Ok(())
    } else {
        Err(refusal)
    }
}


/// Exactly one block, nothing before or after it (only line breaks may follow), a strict base64 body.
pub fn decode_single_block(pem: &[u8]) -> Result<Vec<u8>, CsrError> {
    require(pem.len() <= MAX_CSR_PEM_BYTES, CsrError::TooLarge)?;
    let text = std::str::from_utf8(pem).map_err(|_refused| CsrError::Pem)?;
    let body = text
        .trim_end_matches(['\r', '\n'])
        .strip_prefix(BEGIN_LINE)
        .and_then(|rest| rest.strip_suffix(END_LINE))
        .filter(|inner| !inner.contains(BOUNDARY))
        .ok_or(CsrError::Pem)?;
    let compact: String = body.chars().filter(|character| !matches!(character, '\r' | '\n')).collect();
    BASE64.decode(compact.as_bytes()).map_err(|_refused| CsrError::Pem)
}


pub fn is_p256_key(key_info: &x509_parser::x509::SubjectPublicKeyInfo<'_>) -> bool {
    let curve = key_info.algorithm.parameters.as_ref().and_then(|parameters| parameters.as_oid().ok());
    let point = key_info.subject_public_key.as_ref();
    key_info.algorithm.algorithm == EC_PUBLIC_KEY
        && curve == Some(PRIME256V1)
        && point.len() == P256_POINT_BYTES
        && point.first() == Some(&UNCOMPRESSED_POINT_TAG)
}


pub fn is_sha256_signature(request: &X509CertificationRequest<'_>) -> bool {
    request.signature_algorithm.algorithm == ECDSA_WITH_SHA256 && request.signature_algorithm.parameters.is_none()
}
