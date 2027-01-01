use core_clickhouse::client::{failure_class, PARSE_CODES};
use core_clickhouse::error::InsertClass;
use std::error::Error;
use ureq::http::StatusCode;


const CANNOT_PARSE_NUMBER: u32 = 72;


const CANNOT_READ_ARRAY_FROM_TEXT: u32 = 130;


const CANNOT_PARSE_ESCAPE_SEQUENCE: u32 = 25;


const ARGUMENT_OUT_OF_BOUND: u32 = 69;


const CANNOT_CONVERT_TYPE: u32 = 70;


const TOO_LARGE_ARRAY_SIZE: u32 = 128;


const TOO_LARGE_STRING_SIZE: u32 = 131;


const VALUE_IS_OUT_OF_RANGE_OF_DATA_TYPE: u32 = 321;


const CANNOT_INSERT_NULL_IN_ORDINARY_COLUMN: u32 = 349;


const CANNOT_PARSE_UUID: u32 = 376;


const DECIMAL_OVERFLOW: u32 = 407;


const CANNOT_PARSE_DOMAIN_VALUE_FROM_STRING: u32 = 441;


const CANNOT_PARSE_BOOL: u32 = 467;


const CANNOT_PARSE_IPV4: u32 = 675;


const CANNOT_PARSE_IPV6: u32 = 676;


const UNKNOWN_ELEMENT_OF_ENUM: u32 = 691;


const ATTEMPT_TO_READ_AFTER_EOF: u32 = 32;


const CANNOT_READ_ALL_DATA: u32 = 33;


const BAD_ARGUMENTS: u32 = 36;


const READONLY: u32 = 164;


fn parse_class(code: u32) -> InsertClass {
    failure_class(StatusCode::BAD_REQUEST, Some(code))
}


#[test]
fn a_negative_unsigned_number_is_a_parse_error() -> Result<(), Box<dyn Error>> {
    assert_eq!(parse_class(CANNOT_PARSE_NUMBER), InsertClass::ParseError);
    assert_eq!(
        failure_class(StatusCode::INTERNAL_SERVER_ERROR, Some(CANNOT_PARSE_NUMBER)),
        InsertClass::ParseError
    );
    Ok(())
}


#[test]
fn a_value_that_is_not_an_array_is_a_parse_error() -> Result<(), Box<dyn Error>> {
    assert_eq!(parse_class(CANNOT_READ_ARRAY_FROM_TEXT), InsertClass::ParseError);
    Ok(())
}


#[test]
fn every_value_parsing_code_probed_on_26_8_is_a_parse_error() -> Result<(), Box<dyn Error>> {
    let probed = [
        CANNOT_PARSE_ESCAPE_SEQUENCE,
        ARGUMENT_OUT_OF_BOUND,
        CANNOT_CONVERT_TYPE,
        TOO_LARGE_ARRAY_SIZE,
        TOO_LARGE_STRING_SIZE,
        VALUE_IS_OUT_OF_RANGE_OF_DATA_TYPE,
        CANNOT_INSERT_NULL_IN_ORDINARY_COLUMN,
        CANNOT_PARSE_UUID,
        DECIMAL_OVERFLOW,
        CANNOT_PARSE_DOMAIN_VALUE_FROM_STRING,
        CANNOT_PARSE_BOOL,
        CANNOT_PARSE_IPV4,
        CANNOT_PARSE_IPV6,
        UNKNOWN_ELEMENT_OF_ENUM,
    ];
    probed.iter().for_each(|code| {
        assert!(PARSE_CODES.contains(code), "code {code} is missing");
        assert_eq!(parse_class(*code), InsertClass::ParseError, "code {code}");
    });
    Ok(())
}


#[test]
fn codes_that_do_not_come_from_a_peer_value_stay_rejected() -> Result<(), Box<dyn Error>> {
    [ATTEMPT_TO_READ_AFTER_EOF, CANNOT_READ_ALL_DATA, BAD_ARGUMENTS, READONLY]
        .iter()
        .for_each(|code| {
            assert_eq!(parse_class(*code), InsertClass::Rejected, "code {code}");
        });
    Ok(())
}


const TOO_MANY_PARTS: u32 = 252;


#[test]
fn too_many_parts_is_its_own_class_and_never_a_parse_code() -> Result<(), Box<dyn Error>> {
    assert!(!PARSE_CODES.contains(&TOO_MANY_PARTS));
    assert_eq!(
        failure_class(StatusCode::INTERNAL_SERVER_ERROR, Some(TOO_MANY_PARTS)),
        InsertClass::TooManyParts
    );
    assert_eq!(failure_class(StatusCode::INTERNAL_SERVER_ERROR, None), InsertClass::Unavailable);
    Ok(())
}
