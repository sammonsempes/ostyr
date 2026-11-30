use device_control::model::Reason;
use device_control::validate::is_forbidden;
use std::error::Error;
use unicode_general_category::{get_general_category, GeneralCategory};


const OLD_FORBIDDEN: [GeneralCategory; 4] = [
    GeneralCategory::Control,
    GeneralCategory::Format,
    GeneralCategory::LineSeparator,
    GeneralCategory::ParagraphSeparator,
];


const MAX_SCALAR: u32 = 0x10FFFF;


const BLANKS: [char; 3] = ['\u{3164}', '\u{034F}', '\u{2800}'];


const VARIATION_SELECTORS: [char; 3] = ['\u{FE0F}', '\u{E0100}', '\u{180B}'];


#[test]
fn every_scalar_forbidden_before_is_still_forbidden() -> Result<(), Box<dyn Error>> {
    let lost = (0..=MAX_SCALAR)
        .filter_map(char::from_u32)
        .filter(|character| OLD_FORBIDDEN.contains(&get_general_category(*character)) && !is_forbidden(*character))
        .count();
    assert_eq!(lost, 0);
    Ok(())
}


#[test]
fn blank_characters_are_forbidden() -> Result<(), Box<dyn Error>> {
    BLANKS.iter().for_each(|character| assert!(is_forbidden(*character)));
    assert!(!is_forbidden('a') && !is_forbidden(' '));
    Ok(())
}


#[test]
fn variation_selectors_are_forbidden() -> Result<(), Box<dyn Error>> {
    VARIATION_SELECTORS.iter().for_each(|character| assert!(is_forbidden(*character)));
    Ok(())
}


#[test]
fn reason_refuses_blank_and_variation_text() -> Result<(), Box<dyn Error>> {
    assert!(Reason::try_from(format!("a{}b", '\u{3164}')).is_err());
    assert!(Reason::try_from(format!("a{}b", '\u{FE0F}')).is_err());
    assert!(Reason::try_from("plain reason".to_string()).is_ok());
    Ok(())
}
