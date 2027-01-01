use axum::http::StatusCode;
use core_api::paging::{decode_cursor_text, encode_cursor_text, not_found_reply, parse_page_limit};
use http_body_util::BodyExt;


const DEFAULT: usize = 50;


const MAX: usize = 100;


const MAX_CHARS: usize = 16;


const AT_CAP: &str = "abcdefghijkl";


const OVER_CAP: &str = "abcdefghijklm";


#[test]
fn limits_are_digits_only_within_range() -> Result<(), Box<dyn std::error::Error>> {
    assert_eq!(parse_page_limit(None, DEFAULT, MAX), Some(DEFAULT));
    assert_eq!(parse_page_limit(Some("1"), DEFAULT, MAX), Some(1));
    assert_eq!(parse_page_limit(Some("100"), DEFAULT, MAX), Some(MAX));
    [
        "",
        "0",
        "101",
        "+5",
        "-5",
        " 5",
        "5 ",
        "0x10",
        "1e2",
        "99999999999999999999999",
        "\u{0665}",
    ]
    .into_iter()
    .for_each(|text| assert!(parse_page_limit(Some(text), DEFAULT, MAX).is_none(), "{text}"));
    Ok(())
}


#[test]
fn a_cursor_over_the_cap_is_refused_before_it_is_decoded() -> Result<(), Box<dyn std::error::Error>> {
    let at_cap = encode_cursor_text(AT_CAP);
    assert_eq!(at_cap.len(), MAX_CHARS);
    assert_eq!(decode_cursor_text(&at_cap, MAX_CHARS).as_deref(), Some(AT_CAP));
    let over_cap = encode_cursor_text(OVER_CAP);
    assert!(over_cap.len() > MAX_CHARS);
    assert_eq!(decode_cursor_text(&over_cap, usize::MAX).as_deref(), Some(OVER_CAP));
    assert!(decode_cursor_text(&over_cap, MAX_CHARS).is_none());
    Ok(())
}


#[test]
fn a_malformed_cursor_is_refused() -> Result<(), Box<dyn std::error::Error>> {
    assert!(decode_cursor_text("!!!!", MAX_CHARS).is_none());
    assert!(decode_cursor_text("YQ==", MAX_CHARS).is_none());
    assert!(decode_cursor_text("_w", MAX_CHARS).is_none());
    assert_eq!(decode_cursor_text("", MAX_CHARS).as_deref(), Some(""));
    Ok(())
}


#[tokio::test]
async fn the_not_found_body_is_fixed() -> Result<(), Box<dyn std::error::Error>> {
    let response = not_found_reply("not_found", "no such case");
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    let bytes = response.into_body().collect().await?.to_bytes();
    assert_eq!(bytes.as_ref(), br#"{"error":{"code":"not_found","message":"no such case"}}"#);
    Ok(())
}
