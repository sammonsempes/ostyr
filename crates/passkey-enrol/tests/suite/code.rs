use crate::support::{fill_failing, fill_pattern, hex_of};
use passkey_enrol::code::{digest_of, generate_code, is_well_formed};
use passkey_enrol::error::EnrolError;
use secrecy::ExposeSecret;
use std::error::Error;


const CODE_CHARS: usize = 43;


const PREFIX_CHARS: usize = 6;


const ABC_DIGEST: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";


#[test]
fn a_generated_code_is_43_shell_inert_characters() -> Result<(), Box<dyn Error>> {
    let code = generate_code(fill_pattern)?;
    assert_eq!(code.expose_secret().len(), CODE_CHARS);
    assert!(is_well_formed(code.expose_secret()));
    assert_eq!(code.expose_secret(), "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc");
    Ok(())
}


#[test]
fn a_failing_random_source_is_a_named_error() -> Result<(), Box<dyn Error>> {
    assert!(matches!(generate_code(fill_failing), Err(EnrolError::Random(_))));
    Ok(())
}


#[test]
fn the_grammar_is_exactly_43_url_safe_characters() -> Result<(), Box<dyn Error>> {
    let good = "a".repeat(CODE_CHARS);
    assert!(is_well_formed(&good));
    assert!(is_well_formed(&format!("-_AZ09{}", "b".repeat(CODE_CHARS - PREFIX_CHARS))));
    assert!(!is_well_formed(""));
    assert!(!is_well_formed(&"a".repeat(CODE_CHARS - 1)));
    assert!(!is_well_formed(&"a".repeat(CODE_CHARS + 1)));
    ["=", "+", "/", " ", "\n", "\u{e9}", "."]
        .iter()
        .for_each(|bad| assert!(!is_well_formed(&format!("{}{bad}", "a".repeat(CODE_CHARS - bad.len())))));
    Ok(())
}


#[test]
fn the_digest_is_the_sha256_of_the_code_text() -> Result<(), Box<dyn Error>> {
    assert_eq!(hex_of(&digest_of("abc")), ABC_DIGEST);
    Ok(())
}
