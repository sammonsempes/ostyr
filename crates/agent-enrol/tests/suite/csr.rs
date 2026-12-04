use crate::support::{der_of, request_pem, BEGIN_REQUEST, END_REQUEST, HOSTILE_CSR, PLAIN_CSR};
use agent_enrol::csr::public_key_from_csr;
use agent_enrol::error::CsrError;
use rcgen::PublicKeyData;
use std::error::Error;


const SHA384_CSR: &str = include_str!("vectors/p256_sha384.pem");


const P384_CSR: &str = include_str!("vectors/p384.pem");


const ED25519_CSR: &str = include_str!("vectors/ed25519.pem");


const RSA_CSR: &str = include_str!("vectors/rsa.pem");


const CERTIFICATE_PEM: &str = include_str!("vectors/cert.pem");


const POINT_BYTES: usize = 65;


const SHORT_POINT_BYTES: usize = 33;


const XY_ONLY_BYTES: usize = 64;


const LONG_POINT_BYTES: usize = 66;


const COMPRESSED_BYTES: usize = 33;


const TOO_BIG: usize = 4_097;


const HALF: usize = 2;


const FILLER: u8 = 7;


const SEQUENCE: u8 = 0x30;


const INTEGER: u8 = 0x02;


const OBJECT_ID: u8 = 0x06;


const BIT_STRING: u8 = 0x03;


const NULL_TAG: u8 = 0x05;


const CONTEXT_ZERO: u8 = 0xa0;


const SHORT_LIMIT: usize = 128;


const LONG_TWO: u8 = 0x82;


const EC_PUBLIC_KEY: [u8; 7] = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];


const PRIME256V1: [u8; 8] = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];


const SECP384R1: [u8; 5] = [0x2b, 0x81, 0x04, 0x00, 0x22];


const ECDSA_SHA256: [u8; 8] = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];


const ECDSA_SHA384: [u8; 8] = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03];


const UNCOMPRESSED: u8 = 4;


const COMPRESSED_TAG: u8 = 2;


const BOGUS_SIGNATURE: [u8; 4] = [0, 1, 2, 3];


pub struct Shape<'a> {
    pub key_algorithm: &'a [u8],
    pub curve: Option<&'a [u8]>,
    pub unused_bits: u8,
    pub point: Vec<u8>,
    pub signature_algorithm: &'a [u8],
    pub signature_parameters: bool,
}


pub fn tlv(tag: u8, content: &[u8]) -> Result<Vec<u8>, Box<dyn Error>> {
    let length = content.len();
    let header = if length < SHORT_LIMIT {
        vec![tag, u8::try_from(length)?]
    } else {
        [vec![tag, LONG_TWO], u16::try_from(length)?.to_be_bytes().to_vec()].concat()
    };
    Ok([header.as_slice(), content].concat())
}


pub fn build_csr(shape: &Shape<'_>) -> Result<Vec<u8>, Box<dyn Error>> {
    let curve = match shape.curve {
        Some(oid) => tlv(OBJECT_ID, oid)?,
        None => Vec::new(),
    };
    let key_algorithm = tlv(SEQUENCE, &[tlv(OBJECT_ID, shape.key_algorithm)?, curve].concat())?;
    let key_bits = tlv(BIT_STRING, &[[shape.unused_bits].as_slice(), shape.point.as_slice()].concat())?;
    let key_info = tlv(SEQUENCE, &[key_algorithm, key_bits].concat())?;
    let request_info = tlv(
        SEQUENCE,
        &[tlv(INTEGER, &[0])?, tlv(SEQUENCE, &[])?, key_info, tlv(CONTEXT_ZERO, &[])?].concat(),
    )?;
    let parameters = if shape.signature_parameters { tlv(NULL_TAG, &[])? } else { Vec::new() };
    let signature_algorithm = tlv(SEQUENCE, &[tlv(OBJECT_ID, shape.signature_algorithm)?, parameters].concat())?;
    let signature = tlv(BIT_STRING, &BOGUS_SIGNATURE)?;
    tlv(SEQUENCE, &[request_info, signature_algorithm, signature].concat())
}


pub fn shape() -> Shape<'static> {
    Shape {
        key_algorithm: &EC_PUBLIC_KEY,
        curve: Some(&PRIME256V1),
        unused_bits: 0,
        point: point_of(UNCOMPRESSED, POINT_BYTES),
        signature_algorithm: &ECDSA_SHA256,
        signature_parameters: false,
    }
}


pub fn point_of(tag: u8, length: usize) -> Vec<u8> {
    [vec![tag], vec![FILLER; length - 1]].concat()
}


fn refusal(pem: &[u8]) -> Result<CsrError, Box<dyn Error>> {
    Ok(public_key_from_csr(pem).err().ok_or("the request was accepted")?)
}


fn flip_last(der: &mut [u8]) {
    der.iter_mut().rev().take(1).for_each(|byte| *byte ^= 1);
}


#[test]
fn a_p256_request_gives_its_public_key_only() -> Result<(), Box<dyn Error>> {
    let key = public_key_from_csr(PLAIN_CSR.as_bytes())?;
    assert_eq!(key.der_bytes().len(), POINT_BYTES);
    let hostile = public_key_from_csr(HOSTILE_CSR.as_bytes())?;
    assert_eq!(key.der_bytes(), hostile.der_bytes());
    Ok(())
}


#[test]
fn crlf_lines_and_missing_final_newline_are_accepted() -> Result<(), Box<dyn Error>> {
    let crlf = PLAIN_CSR.replace('\n', "\r\n");
    public_key_from_csr(crlf.as_bytes())?;
    public_key_from_csr(PLAIN_CSR.trim_end().as_bytes())?;
    Ok(())
}


#[test]
fn other_key_types_and_curves_are_refused_by_key_type() -> Result<(), Box<dyn Error>> {
    assert_eq!(refusal(P384_CSR.as_bytes())?, CsrError::KeyType);
    assert_eq!(refusal(ED25519_CSR.as_bytes())?, CsrError::KeyType);
    assert_eq!(refusal(RSA_CSR.as_bytes())?, CsrError::KeyType);
    Ok(())
}


#[test]
fn ecdsa_with_sha384_is_refused_by_signature_algorithm() -> Result<(), Box<dyn Error>> {
    assert_eq!(refusal(SHA384_CSR.as_bytes())?, CsrError::SignatureAlgorithm);
    Ok(())
}


#[test]
fn a_bad_signature_with_a_valid_key_is_refused() -> Result<(), Box<dyn Error>> {
    let mut der = der_of(PLAIN_CSR)?;
    flip_last(&mut der);
    assert_eq!(refusal(request_pem(&der)?.as_bytes())?, CsrError::Signature);
    Ok(())
}


#[test]
fn the_key_type_is_checked_before_the_signature() -> Result<(), Box<dyn Error>> {
    let mut der = der_of(P384_CSR)?;
    flip_last(&mut der);
    assert_eq!(refusal(request_pem(&der)?.as_bytes())?, CsrError::KeyType);
    let mut sha384 = der_of(SHA384_CSR)?;
    flip_last(&mut sha384);
    assert_eq!(refusal(request_pem(&sha384)?.as_bytes())?, CsrError::SignatureAlgorithm);
    Ok(())
}


#[test]
fn each_key_shape_defect_is_refused_before_the_signature() -> Result<(), Box<dyn Error>> {
    let defects = [
        Shape {
            key_algorithm: &ECDSA_SHA256,
            ..shape()
        },
        Shape { curve: None, ..shape() },
        Shape {
            curve: Some(&SECP384R1),
            ..shape()
        },
        Shape {
            point: point_of(COMPRESSED_TAG, COMPRESSED_BYTES),
            ..shape()
        },
        Shape {
            point: point_of(COMPRESSED_TAG, POINT_BYTES),
            ..shape()
        },
        Shape {
            point: Vec::new(),
            ..shape()
        },
        Shape {
            point: point_of(UNCOMPRESSED, SHORT_POINT_BYTES),
            ..shape()
        },
        Shape {
            point: point_of(UNCOMPRESSED, XY_ONLY_BYTES),
            ..shape()
        },
        Shape {
            point: point_of(UNCOMPRESSED, LONG_POINT_BYTES),
            ..shape()
        },
    ];
    defects.iter().try_for_each(|defect| -> Result<(), Box<dyn Error>> {
        assert_eq!(refusal(request_pem(&build_csr(defect)?)?.as_bytes())?, CsrError::KeyType);
        Ok(())
    })
}


#[test]
fn a_key_with_unused_bits_never_reaches_the_key_check() -> Result<(), Box<dyn Error>> {
    let odd = Shape { unused_bits: 1, ..shape() };
    assert_eq!(refusal(request_pem(&build_csr(&odd)?)?.as_bytes())?, CsrError::Parse);
    Ok(())
}


#[test]
fn signature_algorithm_defects_are_refused() -> Result<(), Box<dyn Error>> {
    let defects = [
        Shape {
            signature_algorithm: &ECDSA_SHA384,
            ..shape()
        },
        Shape {
            signature_parameters: true,
            ..shape()
        },
    ];
    defects.iter().try_for_each(|defect| -> Result<(), Box<dyn Error>> {
        assert_eq!(refusal(request_pem(&build_csr(defect)?)?.as_bytes())?, CsrError::SignatureAlgorithm);
        Ok(())
    })
}


#[test]
fn a_well_shaped_request_with_a_bogus_signature_is_refused() -> Result<(), Box<dyn Error>> {
    assert_eq!(refusal(request_pem(&build_csr(&shape())?)?.as_bytes())?, CsrError::Signature);
    Ok(())
}


#[test]
fn the_pem_must_be_exactly_one_request_block() -> Result<(), Box<dyn Error>> {
    let doubled = format!("{PLAIN_CSR}{PLAIN_CSR}");
    let trailing = format!("{PLAIN_CSR}trailing text\n");
    let leading = format!("leading text\n{PLAIN_CSR}");
    let leading_space = format!(" {PLAIN_CSR}");
    let inner_marker = PLAIN_CSR.replacen('\n', "\n-----\n", 1);
    [
        CERTIFICATE_PEM,
        doubled.as_str(),
        trailing.as_str(),
        leading.as_str(),
        leading_space.as_str(),
        inner_marker.as_str(),
        "",
    ]
    .iter()
    .try_for_each(|text| -> Result<(), Box<dyn Error>> {
        assert_eq!(refusal(text.as_bytes())?, CsrError::Pem);
        Ok(())
    })
}


#[test]
fn a_bad_body_or_non_utf8_is_refused() -> Result<(), Box<dyn Error>> {
    let bad_body = format!("{BEGIN_REQUEST}\n!!!!\n{END_REQUEST}\n");
    let spaced = format!("{BEGIN_REQUEST}\nAAAA AAAA\n{END_REQUEST}\n");
    assert_eq!(refusal(bad_body.as_bytes())?, CsrError::Pem);
    assert_eq!(refusal(spaced.as_bytes())?, CsrError::Pem);
    assert_eq!(refusal(&[u8::MAX, u8::MAX - 1])?, CsrError::Pem);
    Ok(())
}


#[test]
fn an_oversized_request_is_refused_before_decoding() -> Result<(), Box<dyn Error>> {
    let big = format!("{BEGIN_REQUEST}\n{}\n{END_REQUEST}\n", "A".repeat(TOO_BIG));
    assert_eq!(refusal(big.as_bytes())?, CsrError::TooLarge);
    Ok(())
}


#[test]
fn garbage_trailing_and_deeply_nested_der_are_refused_as_parse() -> Result<(), Box<dyn Error>> {
    let mut trailing = der_of(PLAIN_CSR)?;
    trailing.push(0);
    let garbage = vec![SEQUENCE, 1, 0];
    let nested = [vec![SEQUENCE; SHORT_LIMIT], vec![0]].concat();
    [trailing, garbage, nested].iter().try_for_each(|der| -> Result<(), Box<dyn Error>> {
        assert_eq!(refusal(request_pem(der)?.as_bytes())?, CsrError::Parse);
        Ok(())
    })
}


#[test]
fn no_error_holds_a_byte_of_the_request() -> Result<(), Box<dyn Error>> {
    let marker = "MARKERxyz";
    let mut bad_signature = der_of(HOSTILE_CSR)?;
    flip_last(&mut bad_signature);
    let mut truncated = der_of(HOSTILE_CSR)?;
    truncated.truncate(truncated.len() / HALF);
    let broken_end = HOSTILE_CSR.replace("-----END", "x-----END");
    [request_pem(&bad_signature)?, request_pem(&truncated)?, broken_end]
        .iter()
        .try_for_each(|text| -> Result<(), Box<dyn Error>> {
            let error = refusal(text.as_bytes())?;
            let shown = format!("{error} {error:?}");
            assert!(!shown.contains(marker));
            assert!(!shown.contains("othertenant"));
            assert!(error.source().is_none());
            Ok(())
        })
}
