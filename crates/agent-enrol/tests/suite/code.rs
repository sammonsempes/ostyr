use crate::support::{fill_failing, fill_pattern, hex_of};
use agent_enrol::code::{check_agent_id, check_serial, digest_of, generate_code, is_lower_hex, is_well_formed};
use agent_enrol::error::EnrolError;
use secrecy::ExposeSecret;
use std::error::Error;


const CODE_CHARS: usize = 32;


const ABC_DIGEST: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";


const SERIAL_BYTES: usize = 16;


const HEX_FOUR: usize = 4;


const POSITIVE_FIRST: u8 = 0x7f;


const NEGATIVE_FIRST: u8 = 0x80;


const ID_HEX: &str = "0123456789abcdef0123456789abcdef";


#[test]
fn a_generated_code_is_32_lowercase_hex_characters() -> Result<(), Box<dyn Error>> {
    let code = generate_code(fill_pattern)?;
    assert_eq!(code.expose_secret().len(), CODE_CHARS);
    assert!(is_well_formed(code.expose_secret()));
    assert_eq!(code.expose_secret(), "07070707070707070707070707070707");
    assert!(!code.expose_secret().starts_with('-'));
    Ok(())
}


#[test]
fn a_failing_random_source_is_a_named_error() -> Result<(), Box<dyn Error>> {
    assert!(matches!(generate_code(fill_failing), Err(EnrolError::Random(_))));
    Ok(())
}


#[test]
fn the_grammar_is_exactly_32_lowercase_hex_characters() -> Result<(), Box<dyn Error>> {
    assert!(is_well_formed(&"a".repeat(CODE_CHARS)));
    assert!(is_well_formed(&"0".repeat(CODE_CHARS)));
    assert!(is_well_formed(ID_HEX));
    assert!(!is_well_formed(""));
    assert!(!is_well_formed(&"a".repeat(CODE_CHARS - 1)));
    assert!(!is_well_formed(&"a".repeat(CODE_CHARS + 1)));
    ["A", "g", "-", "_", " ", "\n", "=", "+", "\u{e9}", "G", "`", "/", ":"]
        .iter()
        .for_each(|bad| assert!(!is_well_formed(&format!("{}{bad}", "a".repeat(CODE_CHARS - bad.len()))), "{bad}"));
    assert!(!is_well_formed(&format!("-{}", "a".repeat(CODE_CHARS - 1))));
    assert!(!is_well_formed(&"A".repeat(CODE_CHARS)));
    Ok(())
}


#[test]
fn the_hex_check_pins_both_ends_of_the_ranges() -> Result<(), Box<dyn Error>> {
    assert!(is_lower_hex("09af", HEX_FOUR));
    assert!(!is_lower_hex("09ag", HEX_FOUR));
    assert!(!is_lower_hex("09a/", HEX_FOUR));
    assert!(!is_lower_hex("09a:", HEX_FOUR));
    assert!(!is_lower_hex("09a`", HEX_FOUR));
    assert!(!is_lower_hex("09a", HEX_FOUR));
    Ok(())
}


#[test]
fn the_digest_is_the_sha256_of_the_code_text() -> Result<(), Box<dyn Error>> {
    assert_eq!(hex_of(&digest_of("abc")), ABC_DIGEST);
    Ok(())
}


#[test]
fn an_agent_id_is_android_and_32_lowercase_hex() -> Result<(), Box<dyn Error>> {
    assert!(check_agent_id(&format!("android-{ID_HEX}")).is_ok());
    for bad in [
        String::new(),
        "android-".to_owned(),
        format!("android-{ID_HEX}0"),
        format!("android-{}", "0".repeat(CODE_CHARS - 1)),
        format!("Android-{ID_HEX}"),
        format!("android-{}", ID_HEX.to_uppercase()),
        format!("pc01-{ID_HEX}"),
        ID_HEX.to_owned(),
        format!(" android-{ID_HEX}"),
    ] {
        assert!(matches!(check_agent_id(&bad), Err(EnrolError::InvalidAgentId)), "{bad}");
    }
    Ok(())
}


#[test]
fn a_serial_is_16_bytes_positive_and_not_zero() -> Result<(), Box<dyn Error>> {
    let with_first = |first: u8| -> [u8; SERIAL_BYTES] { std::array::from_fn(|i| if i == 0 { first } else { 1 }) };
    assert!(check_serial(&with_first(1)).is_ok());
    assert!(check_serial(&with_first(POSITIVE_FIRST)).is_ok());
    assert!(matches!(check_serial(&with_first(0)), Err(EnrolError::InvalidSerial)));
    assert!(matches!(check_serial(&with_first(NEGATIVE_FIRST)), Err(EnrolError::InvalidSerial)));
    assert!(matches!(check_serial(&with_first(u8::MAX)), Err(EnrolError::InvalidSerial)));
    assert!(matches!(check_serial(&[]), Err(EnrolError::InvalidSerial)));
    assert!(matches!(check_serial(&[1u8; SERIAL_BYTES - 1]), Err(EnrolError::InvalidSerial)));
    assert!(matches!(check_serial(&[1u8; SERIAL_BYTES + 1]), Err(EnrolError::InvalidSerial)));
    Ok(())
}
