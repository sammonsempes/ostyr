use crate::model::{ErrorBody, ErrorDetail};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use data_encoding::BASE64URL_NOPAD;


/// Digits only, no sign or space; `default` when absent, `None` when outside `1..=max`.
pub fn parse_page_limit(text: Option<&str>, default: usize, max: usize) -> Option<usize> {
    text.map_or(Some(default), |digits| {
        digits
            .bytes()
            .all(|byte| byte.is_ascii_digit())
            .then(|| digits.parse::<usize>().ok())
            .flatten()
            .filter(|size| (1..=max).contains(size))
    })
}


/// The length is checked before any base64 work; `None` for a long, malformed or non-UTF-8 cursor.
pub fn decode_cursor_text(text: &str, max_chars: usize) -> Option<String> {
    (text.len() <= max_chars)
        .then(|| BASE64URL_NOPAD.decode(text.as_bytes()).ok())
        .flatten()
        .and_then(|bytes| String::from_utf8(bytes).ok())
}


pub fn encode_cursor_text(text: &str) -> String {
    BASE64URL_NOPAD.encode(text.as_bytes())
}


pub fn not_found_reply(code: &str, message: &str) -> Response {
    let body = ErrorBody {
        error: ErrorDetail {
            code: code.to_owned(),
            message: message.to_owned(),
        },
    };
    (StatusCode::NOT_FOUND, Json(body)).into_response()
}
