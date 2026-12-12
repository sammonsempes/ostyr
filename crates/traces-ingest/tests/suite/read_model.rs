#![cfg(unix)]


use crate::common::types::TestResult;
use std::error::Error;
use traces_ingest::read_model::{
    decode_trace_hex, nibble, parse_trace_query, TraceError, MAX_QUERY_BYTES, MAX_ROW_BYTES, MAX_SPAN_ATTRIBUTES, MAX_TEXT_CHARS,
    MAX_TRACE_BODY_BYTES, MAX_TRACE_SPANS, TEXTS_PER_ROW, TRACE_HEX_CHARS, WORST_ESCAPING_FACTOR,
};


const VALID: &str = "trace=0102030405060708090a0b0c0d0e0f10";


const SHORT: &str = "trace=0102030405060708090a0b0c0d0e0f1";


const FIRST_BYTE: u8 = 1;


const LAST_BYTE: u8 = 16;


const ID_BYTES: usize = 16;


const TEN: u8 = 10;


const FIFTEEN: u8 = 15;


const ALL_ONES: u8 = 255;


const FIXED_ROW_BYTES: usize = 2_048;


const BASE_TEXTS: usize = 5;


const SIDES: usize = 2;


const FRAMING: usize = 3;


const KNOWN_ERRORS: usize = 6;


#[test]
fn a_valid_id_decodes_to_its_bytes() -> TestResult {
    let id = parse_trace_query(Some(VALID))?;
    assert_eq!(id.first(), Some(&FIRST_BYTE));
    assert_eq!(id.last(), Some(&LAST_BYTE));
    assert_eq!(id.len(), ID_BYTES);
    Ok(())
}


#[test]
fn every_wrong_form_is_a_fixed_bad_request() -> TestResult {
    let long = format!("trace={}", "a".repeat(MAX_QUERY_BYTES));
    let at_cap = format!("trace={}", "0".repeat(MAX_QUERY_BYTES - "trace=".len()));
    let cases: Vec<(&str, Option<String>)> = vec![
        ("absent", None),
        ("empty", Some(String::new())),
        ("empty value", Some("trace=".to_owned())),
        ("upper case", Some("trace=0102030405060708090A0B0C0D0E0F10".to_owned())),
        ("31 chars", Some(SHORT.to_owned())),
        ("33 chars", Some(format!("{VALID}0"))),
        ("non hex", Some("trace=0102030405060708090a0b0c0d0e0fzz".to_owned())),
        ("nul", Some("trace=0102030405060708090a0b0c0d0e0f\u{0}0".to_owned())),
        ("percent", Some("trace=0102030405060708090a0b0c0d0e0f%31".to_owned())),
        ("plus", Some("trace=0102030405060708090a0b0c0d0e0f+1".to_owned())),
        ("two keys", Some(format!("{VALID}&tenant=b"))),
        ("repeated key", Some(format!("{VALID}&trace=0102030405060708090a0b0c0d0e0f10"))),
        ("semicolon", Some(format!("{VALID};x=1"))),
        ("other key", Some("tenant=0102030405060708090a0b0c0d0e0f10".to_owned())),
        ("prefix only trace", Some("traceX0102030405060708090a0b0c0d0e0f10".to_owned())),
        ("all zero", Some("trace=00000000000000000000000000000000".to_owned())),
        ("257 bytes", Some(long)),
        ("at the cap but long", Some(at_cap)),
        ("non ascii", Some("trace=0102030405060708090a0b0c0d0e0fé".to_owned())),
        ("padding", Some("trace= 0102030405060708090a0b0c0d0e0f1".to_owned())),
    ];
    cases.iter().for_each(|(name, query)| {
        assert_eq!(parse_trace_query(query.as_deref()), Err(TraceError::BadRequest), "{name}");
    });
    Ok(())
}


#[test]
fn the_hex_decoder_is_lower_case_only() -> TestResult {
    assert_eq!(nibble(b'a'), Some(TEN));
    assert_eq!(nibble(b'f'), Some(FIFTEEN));
    assert_eq!(nibble(b'0'), Some(0));
    assert_eq!(nibble(b'A'), None);
    assert_eq!(nibble(b'g'), None);
    assert_eq!(decode_trace_hex(&"f".repeat(TRACE_HEX_CHARS))?, [ALL_ONES; ID_BYTES]);
    Ok(())
}


#[test]
fn the_body_cap_is_derived_from_the_text_caps() -> TestResult {
    let per_text = MAX_TEXT_CHARS * WORST_ESCAPING_FACTOR + FRAMING;
    assert_eq!(TEXTS_PER_ROW, BASE_TEXTS + SIDES * MAX_SPAN_ATTRIBUTES);
    assert_eq!(MAX_ROW_BYTES, TEXTS_PER_ROW * per_text + FIXED_ROW_BYTES);
    assert_eq!(MAX_TRACE_BODY_BYTES, ((MAX_ROW_BYTES + 1) * (MAX_TRACE_SPANS + 1)) as u64);
    Ok(())
}


#[test]
fn a_worst_case_escaped_row_fits_the_row_cap() -> TestResult {
    let worst = "\u{1}".repeat(MAX_TEXT_CHARS);
    let row = crate::read_stub::row_value(1, &worst);
    let line = serde_json::to_string(&row)?;
    assert!(line.len() < MAX_ROW_BYTES, "{} {MAX_ROW_BYTES}", line.len());
    Ok(())
}


#[test]
fn every_error_has_fixed_text_and_no_source() -> TestResult {
    let marker = "MARKER-7731";
    let all = [
        TraceError::BadRequest,
        TraceError::Setup,
        TraceError::ProfileChanged,
        TraceError::BoundReached,
        TraceError::Unavailable,
        TraceError::Refused,
    ];
    all.iter().for_each(|error| {
        let shown = format!("{error} {error:?} {error:#?}");
        assert!(!shown.contains(marker));
        assert!(Error::source(error).is_none());
    });
    assert_eq!(all.len(), KNOWN_ERRORS);
    Ok(())
}
