mod common;


use common::types::TestResult;
use network_devices::model::{AuthProtocol, PrivProtocol};
use network_devices::snmp_error::CodecError;
use network_devices::snmp_usm::{
    authenticate, decrypt, derive_keys, encrypt, hash_function, initialisation_vector, key_bytes, localise, mac_bytes, password_to_key, verify,
    UsmKeys, IV_BYTES, MAC_BYTES_SHA256, MAC_BYTES_SHA384, MAC_BYTES_SHA512, SALT_BYTES,
};
use zeroize::Zeroizing;


const PASSWORD: &[u8] = b"maplesyrup";


const PRIV_PASSWORD: &[u8] = b"privsecret1";


const ENGINE_ID: &str = "000000000000000000000002";


const PLAINTEXT: &[u8] = b"0123456789abcdef0123456789abcdefXYZ";


const SHA256_BYTES: usize = 32;


const SHA384_BYTES: usize = 48;


const SHA512_BYTES: usize = 64;


const AES128_KEY_BYTES: usize = 16;


const AES192_KEY_BYTES: usize = 24;


const AES256_KEY_BYTES: usize = 32;


const WRONG_KEY_BYTES: usize = 5;


const BOOTS: u32 = 1;


const TIME: u32 = 2;


const HEX_CHARS_PER_BYTE: usize = 2;


const SALT: [u8; SALT_BYTES] = [1, 2, 3, 4, 5, 6, 7, 8];


fn sha1_parts(parts: &[&[u8]]) -> Vec<u8> {
    use sha1::{Digest, Sha1};
    let mut hasher = Sha1::new();
    parts.iter().for_each(|part| hasher.update(part));
    hasher.finalize().to_vec()
}


fn md5_parts(parts: &[&[u8]]) -> Vec<u8> {
    use md5::{Digest, Md5};
    let mut hasher = Md5::new();
    parts.iter().for_each(|part| hasher.update(part));
    hasher.finalize().to_vec()
}


fn keys_for(auth: AuthProtocol, privacy: PrivProtocol) -> Result<UsmKeys, hex::FromHexError> {
    Ok(derive_keys(auth, privacy, PASSWORD, PRIV_PASSWORD, &hex::decode(ENGINE_ID)?))
}


#[test]
fn rfc3414_appendix_a3_vectors() -> TestResult {
    let engine = hex::decode(ENGINE_ID)?;
    let md5_ku = password_to_key(md5_parts, PASSWORD);
    assert_eq!(hex::encode(&*md5_ku), "9faf3283884e92834ebc9847d8edd963");
    assert_eq!(hex::encode(&*localise(md5_parts, &md5_ku, &engine)), "526f5eed9fcce26f8964c2930787d82b");
    let sha1_ku = password_to_key(sha1_parts, PASSWORD);
    assert_eq!(hex::encode(&*sha1_ku), "9fb5cc0381497b3793528939ff788d5d79145211");
    assert_eq!(
        hex::encode(&*localise(sha1_parts, &sha1_ku, &engine)),
        "6695febc9288e36282235fc7151f128497b38f3f"
    );
    Ok(())
}


#[test]
fn empty_password_terminates() -> TestResult {
    let key = password_to_key(hash_function(AuthProtocol::Sha256), b"");
    assert_eq!(key.len(), SHA256_BYTES);
    Ok(())
}


#[test]
fn localised_sha2_keys_match_an_independent_implementation() -> TestResult {
    let sha256 = keys_for(AuthProtocol::Sha256, PrivProtocol::Aes256)?;
    assert_eq!(
        hex::encode(&*sha256.auth_key),
        "8982e0e549e866db361a6b625d84cccc11162d453ee8ce3a6445c2d6776f0f8b"
    );
    assert_eq!(
        hex::encode(&*sha256.priv_key),
        "48052134f0dc97bc44f9d4c14716c18488e336a3e5b8144f6d5e46a2d6c337f2"
    );
    let sha384 = keys_for(AuthProtocol::Sha384, PrivProtocol::Aes192)?;
    assert_eq!(
        hex::encode(&*sha384.auth_key),
        "3b298f16164a11184279d5432bf169e2d2a48307de02b3d3f7e2b4f36eb6f0455a53689a3937eea07319a633d2ccba78"
    );
    assert_eq!(hex::encode(&*sha384.priv_key), "c44ad674eaf12768ab4b4cbfb25217b81aef03e945f770dc");
    let sha512 = keys_for(AuthProtocol::Sha512, PrivProtocol::Aes128)?;
    assert_eq!(
        hex::encode(&*sha512.auth_key),
        "22a5a36cedfcc085807a128d7bc6c2382167ad6c0dbc5fdff856740f3d84c099ad1ea87a8db096714d9788bd544047c9021e4229ce27e4c0a69250adfcffbb0b"
    );
    assert_eq!(hex::encode(&*sha512.priv_key), "6d096c1cfdb46ced063eb5d268ee0b6c");
    assert_eq!(sha512.engine_id, hex::decode(ENGINE_ID)?);
    Ok(())
}


#[test]
fn protocol_sizes_and_hashes() -> TestResult {
    assert_eq!(mac_bytes(AuthProtocol::Sha256), MAC_BYTES_SHA256);
    assert_eq!(mac_bytes(AuthProtocol::Sha384), MAC_BYTES_SHA384);
    assert_eq!(mac_bytes(AuthProtocol::Sha512), MAC_BYTES_SHA512);
    assert_eq!(
        [
            key_bytes(PrivProtocol::Aes128),
            key_bytes(PrivProtocol::Aes192),
            key_bytes(PrivProtocol::Aes256)
        ],
        [AES128_KEY_BYTES, AES192_KEY_BYTES, AES256_KEY_BYTES]
    );
    let abc: &[&[u8]] = &[b"a", b"bc"];
    assert_eq!(hash_function(AuthProtocol::Sha256)(abc).len(), SHA256_BYTES);
    assert_eq!(hash_function(AuthProtocol::Sha384)(abc).len(), SHA384_BYTES);
    assert_eq!(hash_function(AuthProtocol::Sha512)(abc).len(), SHA512_BYTES);
    assert_eq!(
        hex::encode(hash_function(AuthProtocol::Sha256)(abc)),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    Ok(())
}


#[test]
fn hmac_truncation_and_verification() -> TestResult {
    let expected = [
        (AuthProtocol::Sha256, "33550455d79545d9d0ecdd53f316b960ad4c6a9e6fba7fa0dc3ea3d7cf57259a"),
        (
            AuthProtocol::Sha384,
            "5f9bb9bb626fb4a78f398e773216630679f7c8641d31aa7a32b67fb57515aa1c08fc9b1a965d9b1b55aee465c1f6a984",
        ),
        (
            AuthProtocol::Sha512,
            "adc3ee70f5b28198a13007b6120bc667d85fcaf501bfe85e2c4d89ac637f31f8f78b296abd7ed784f007eb5f7664f44ab53e7177b5c741338e1bc44ab873705c",
        ),
    ];
    expected.iter().try_for_each(|(protocol, full)| -> TestResult {
        let keys = keys_for(*protocol, PrivProtocol::Aes128)?;
        let tag = authenticate(&keys, b"hello snmp")?;
        assert_eq!(tag.len(), mac_bytes(*protocol));
        assert_eq!(hex::encode(&tag), full.get(..tag.len() * HEX_CHARS_PER_BYTE).unwrap_or(""));
        assert!(verify(&keys, b"hello snmp", &tag)?);
        assert!(!verify(&keys, b"hello snmq", &tag)?);
        let mut flipped = tag.clone();
        flipped.iter_mut().for_each(|octet| *octet ^= 1);
        assert!(!verify(&keys, b"hello snmp", &flipped)?);
        assert!(!verify(&keys, b"hello snmp", tag.get(..tag.len() - 1).unwrap_or(&[]))?);
        assert!(!verify(&keys, b"hello snmp", &[])?);
        assert!(!verify(&keys, b"hello snmp", &[tag.clone(), vec![0]].concat())?);
        Ok(())
    })
}


#[test]
fn a_wrong_key_does_not_verify() -> TestResult {
    let keys = keys_for(AuthProtocol::Sha256, PrivProtocol::Aes128)?;
    let other = derive_keys(
        AuthProtocol::Sha256,
        PrivProtocol::Aes128,
        b"othersecret",
        PRIV_PASSWORD,
        &hex::decode(ENGINE_ID)?,
    );
    let tag = authenticate(&keys, b"data")?;
    assert!(!verify(&other, b"data", &tag)?);
    Ok(())
}


#[test]
fn aes_cfb_matches_an_independent_implementation() -> TestResult {
    let vector = initialisation_vector(BOOTS, TIME, &SALT);
    assert_eq!(hex::encode(vector), "00000001000000020102030405060708");
    assert_eq!(vector.len(), IV_BYTES);
    let expected = [
        (
            PrivProtocol::Aes128,
            "417c9ec65597758fd965b3da443d11c10bc8faab1e95c71a0a2edd1b88db11b5101815",
        ),
        (
            PrivProtocol::Aes192,
            "d36287543ca90226d118369b6a2f39662573f81530ca33a5e84a4c27dba96523d93799",
        ),
        (
            PrivProtocol::Aes256,
            "4630404eef512300693511deefbcf6159d0f17ce6429e1b671ca06f5d9b308f993bcb0",
        ),
    ];
    expected.iter().try_for_each(|(protocol, ciphertext)| -> TestResult {
        let keys = keys_for(AuthProtocol::Sha256, *protocol)?;
        let mut buffer = PLAINTEXT.to_vec();
        encrypt(&keys, &vector, &mut buffer)?;
        assert_eq!(hex::encode(&buffer), *ciphertext);
        decrypt(&keys, &vector, &mut buffer)?;
        assert_eq!(buffer, PLAINTEXT);
        Ok(())
    })
}


#[test]
fn a_privacy_key_of_the_wrong_size_is_refused() -> TestResult {
    let mut keys = keys_for(AuthProtocol::Sha256, PrivProtocol::Aes256)?;
    keys.priv_key = Zeroizing::new(vec![0; WRONG_KEY_BYTES]);
    let vector = initialisation_vector(0, 0, &SALT);
    let mut buffer = PLAINTEXT.to_vec();
    assert_eq!(encrypt(&keys, &vector, &mut buffer), Err(CodecError::Keys));
    assert_eq!(decrypt(&keys, &vector, &mut buffer), Err(CodecError::Keys));
    Ok(())
}
