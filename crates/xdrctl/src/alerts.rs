use crate::commands::{bad_reply, call_with_session, FIRST_SUCCESS};
use crate::error::CliError;
use crate::model::{AlertPage, AlertView, Context, HttpMethod, Report};
use crate::paste::{paste_decode_optional, paste_if, paste_name, paste_prefix, UNUSABLE_ID};
use crate::vulns::next_cursor_line;
use unicode_general_category::{get_general_category, GeneralCategory};


pub const SHORT_ID_CHARS: usize = 12;


pub const ID_MAX_CHARS: usize = 64;


pub const CURSOR_MAX_CHARS: usize = 1024;


pub const NONE_MARK: &str = "-";


pub const STATUS_UNAUTHORIZED: u16 = 401;


pub const STATUS_FORBIDDEN: u16 = 403;


pub const STATUS_NOT_FOUND: u16 = 404;


pub const STATUS_TOO_MANY: u16 = 429;


pub const UTF16_UNITS_MAX: usize = 2;


/// Letters that render blank (a pinned copy of status-page `INVISIBLE_CHARACTERS`).
pub const BLANK_LETTERS: [char; 15] = [
    '\u{034F}',
    '\u{115F}',
    '\u{1160}',
    '\u{17B4}',
    '\u{17B5}',
    '\u{2800}',
    '\u{180F}',
    '\u{3164}',
    '\u{FFA0}',
    '\u{13441}',
    '\u{13442}',
    '\u{13443}',
    '\u{13444}',
    '\u{13445}',
    '\u{13446}',
];


/// True for control, format (Cf, bidirectional and zero-width included) and line or paragraph separator characters.
pub fn is_hidden(character: char) -> bool {
    matches!(
        get_general_category(character),
        GeneralCategory::Control | GeneralCategory::Format | GeneralCategory::LineSeparator | GeneralCategory::ParagraphSeparator
    )
}


/// What is printed escaped: every hidden character and the blank-rendering letters.
pub fn is_escaped(character: char) -> bool {
    is_hidden(character) || BLANK_LETTERS.contains(&character)
}


/// Escapes control, hidden characters and backslashes so a hostile value cannot drive the terminal.
pub fn printable(text: &str) -> String {
    text.chars()
        .map(|character| {
            if is_escaped(character) {
                character.escape_unicode().to_string()
            } else if character == '\\' {
                "\\\\".to_owned()
            } else {
                character.to_string()
            }
        })
        .collect()
}


/// Rewrites every hidden character of serialised JSON as `\uXXXX` escapes (they only occur inside strings).
pub fn escape_json(json: &str) -> String {
    json.chars()
        .map(|character| {
            if is_escaped(character) {
                character
                    .encode_utf16(&mut [0; UTF16_UNITS_MAX])
                    .iter()
                    .map(|unit| format!("\\u{unit:04x}"))
                    .collect()
            } else {
                character.to_string()
            }
        })
        .collect()
}


pub fn optional(value: Option<&str>) -> String {
    value.map_or_else(|| NONE_MARK.to_owned(), printable)
}


/// Maps the statuses with a fixed meaning to messages of the client's own, so no server text is echoed for them.
pub fn map_status(error: CliError) -> CliError {
    match error {
        CliError::Refused {
            status: STATUS_UNAUTHORIZED, ..
        } => CliError::Unauthorized,
        CliError::Refused {
            status: STATUS_FORBIDDEN, ..
        } => CliError::Forbidden,
        CliError::Refused {
            status: STATUS_NOT_FOUND, ..
        } => CliError::NotFound,
        CliError::Refused { status: STATUS_TOO_MANY, .. } => CliError::RateLimited,
        other => other,
    }
}


pub fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.chars().count() <= ID_MAX_CHARS && id.chars().all(|character| character.is_ascii_hexdigit())
}


pub fn valid_cursor(cursor: &str) -> bool {
    !cursor.is_empty()
        && cursor.chars().count() <= CURSOR_MAX_CHARS
        && cursor
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || character == '-' || character == '_' || character == '=')
}


pub fn page_path(base: &str, limit: Option<u32>, cursor: Option<&str>) -> Result<String, CliError> {
    if cursor.is_some_and(|value| !valid_cursor(value)) {
        Err(CliError::InvalidArgument("cursor"))
    } else {
        let query = limit
            .map(|value| format!("limit={value}"))
            .into_iter()
            .chain(cursor.map(|value| format!("cursor={value}")))
            .collect::<Vec<_>>()
            .join("&");
        Ok(if query.is_empty() { base.to_owned() } else { format!("{base}?{query}") })
    }
}


pub fn list_path(limit: Option<u32>, cursor: Option<&str>) -> Result<String, CliError> {
    page_path("/alerts", limit, cursor)
}


pub fn table_row(alert: &AlertView) -> String {
    [
        paste_prefix(&alert.id, valid_id, UNUSABLE_ID, SHORT_ID_CHARS),
        printable(&alert.severity),
        printable(&alert.rule_title),
        paste_name(alert.host_name.as_deref()),
        paste_name(alert.user_name.as_deref()),
        printable(&alert.event_time),
    ]
    .join("\t")
}


pub fn list_text(page: &AlertPage) -> String {
    let footer = page
        .next_cursor
        .as_deref()
        .map_or_else(|| "no more alerts".to_owned(), |cursor| next_cursor_line(cursor, valid_cursor));
    std::iter::once("id\tseverity\trule\thost\tuser\tevent time".to_owned())
        .chain(page.items.iter().map(table_row))
        .chain(std::iter::once(footer))
        .collect::<Vec<_>>()
        .join("\n")
}


pub fn show_text(alert: &AlertView) -> String {
    [
        format!("id: {}", paste_if(&alert.id, valid_id, UNUSABLE_ID)),
        format!("rule: {} ({})", printable(&alert.rule_title), printable(&alert.rule_id)),
        format!("severity: {}", printable(&alert.severity)),
        format!("event time: {}", printable(&alert.event_time)),
        format!("created: {}", printable(&alert.created)),
        format!("host: {}", paste_name(alert.host_name.as_deref())),
        format!("user: {}", paste_name(alert.user_name.as_deref())),
        format!("events: {}", printable(&alert.event_ids.join(","))),
        format!("summary: {}", printable(&alert.summary.to_string())),
        format!("summary truncated: {}", alert.summary_truncated),
    ]
    .join("\n")
}


pub fn alerts_list(ctx: &Context, limit: Option<u32>, cursor: Option<&str>) -> Result<Report, CliError> {
    let wire_cursor = paste_decode_optional(cursor, "cursor")?;
    let path = list_path(limit, wire_cursor.as_deref())?;
    let body = call_with_session(ctx, HttpMethod::Get, &path).map_err(map_status)?;
    let page: AlertPage = serde_json::from_str(&body).map_err(bad_reply(FIRST_SUCCESS))?;
    Ok(Report {
        text: list_text(&page),
        json: serde_json::from_str(&body)?,
    })
}


pub fn alerts_show(ctx: &Context, id: &str) -> Result<Report, CliError> {
    if valid_id(id) {
        let body = call_with_session(ctx, HttpMethod::Get, &format!("/alerts/{id}")).map_err(map_status)?;
        let alert: AlertView = serde_json::from_str(&body).map_err(bad_reply(FIRST_SUCCESS))?;
        Ok(Report {
            text: show_text(&alert),
            json: serde_json::from_str(&body)?,
        })
    } else {
        Err(CliError::InvalidArgument("alert id"))
    }
}
