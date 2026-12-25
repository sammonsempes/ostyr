use crate::alerts::{map_status, printable};
use crate::assets::{id_segment, valid_asset_id, ID_ENCODE_SET};
use crate::commands::{bad_reply, call_with_session, FIRST_SUCCESS};
use crate::error::CliError;
use crate::model::{Context, FindingView, FindingsAssetReply, FindingsListReply, HttpMethod, Report};
use crate::paste::{paste_decode, paste_form, paste_if, UNUSABLE_ID};
use percent_encoding::utf8_percent_encode;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;


pub const CURSOR_SEPARATOR: char = ' ';


pub const CURSOR_FIELDS: usize = 5;


pub const PRIORITY_MAX_DIGITS: usize = 10;


pub const FIELD_MAX_BYTES: usize = 128;


pub const CVSS_PRECISION: usize = 1;


pub const EPSS_PRECISION: usize = 4;


pub const CURSOR_PUNCTUATION: &str = "._%-";


pub const ASSET_ID_NAME: &str = "asset id";


pub const NONE_MARK: &str = "-";


pub const UNUSABLE_CURSOR_LINE: &str = "unusable server cursor: the server sent a cursor this client cannot use, not printed";


/// web-ui's `LOOK_MAX_AGE_SECONDS`: eight days, an older look vouches for nothing.
pub const LOOK_MAX_AGE_SECONDS: i64 = 691_200;


/// web-ui's `LOOK_MAX_AHEAD_SECONDS`: a date further in the future is not believed.
pub const LOOK_MAX_AHEAD_SECONDS: i64 = 86_400;


pub const UNKNOWN_LOOK_LINE: &str = "date of the last check not known";


pub const NO_FINDING_MARK: &str = "no open finding";


pub const TABLE_HEADER: &str = "asset\tecosystem\tpackage\trecord\tinstalled\tfixed\tcvss\tepss\tkev\tpriority\tfirst seen\tlast seen";


/// The server's stored-text grammar (`is_field`): 1 to 128 printable ASCII bytes without space, no leading `-`.
pub fn valid_field(text: &str) -> bool {
    (1..=FIELD_MAX_BYTES).contains(&text.len()) && !text.starts_with('-') && text.chars().all(|found| found.is_ascii_graphic())
}


/// The cursor the store builds (`cursor_of`): a priority and four fields joined by single spaces; a pre-filter, the server stays the authority.
pub fn valid_vuln_cursor(cursor: &str) -> bool {
    let parts: Vec<&str> = cursor.split(CURSOR_SEPARATOR).collect();
    let priority_fits = parts
        .first()
        .is_some_and(|text| text.len() <= PRIORITY_MAX_DIGITS && text.parse::<u32>().is_ok_and(|parsed| parsed.to_string() == *text));
    parts.len() == CURSOR_FIELDS && priority_fits && parts.iter().skip(1).all(|text| valid_field(text))
}


/// The path with the cursor percent-encoded (space, `&`, `%`, `+` and every other reserved byte), so it is one parameter value.
pub fn list_path(limit: Option<u32>, cursor: Option<&str>) -> Result<String, CliError> {
    if cursor.is_some_and(|value| !valid_vuln_cursor(value)) {
        Err(CliError::InvalidArgument("cursor"))
    } else {
        let query = limit
            .map(|value| format!("limit={value}"))
            .into_iter()
            .chain(cursor.map(|value| format!("cursor={}", utf8_percent_encode(value, ID_ENCODE_SET))))
            .collect::<Vec<_>>()
            .join("&");
        Ok(if query.is_empty() {
            "/vulnerabilities/findings".to_owned()
        } else {
            format!("/vulnerabilities/findings?{query}")
        })
    }
}


/// A fixed precision; a non-finite value is `-`.
pub fn fixed(value: f64, precision: usize) -> String {
    if value.is_finite() {
        format!("{value:.precision$}")
    } else {
        NONE_MARK.to_owned()
    }
}


pub fn finding_row(finding: &FindingView) -> String {
    [
        paste_if(&finding.asset, valid_asset_id, UNUSABLE_ID),
        printable(&finding.ecosystem),
        printable(&finding.package),
        printable(&finding.record_id),
        printable(&finding.installed_version),
        finding.fixed_version.as_deref().map_or_else(|| NONE_MARK.to_owned(), printable),
        fixed(finding.cvss, CVSS_PRECISION),
        fixed(finding.epss, EPSS_PRECISION),
        finding.kev.to_string(),
        finding.priority.to_string(),
        printable(&finding.first_seen),
        printable(&finding.last_seen),
    ]
    .join("\t")
}


pub fn skipped_line(skipped: usize) -> Option<String> {
    (skipped > 0).then(|| format!("skipped: {skipped} stored findings outside the grammar"))
}


/// The footer line for a server cursor: its text form when `usable` accepts it, else a fixed "unusable" line that never carries the cursor.
pub fn next_cursor_line(cursor: &str, usable: fn(&str) -> bool) -> String {
    if usable(cursor) {
        format!("next cursor: {}", paste_form(cursor))
    } else {
        UNUSABLE_CURSOR_LINE.to_owned()
    }
}


/// Decodes the text form: only `[A-Za-z0-9._%-]` with every `%` followed by two hex digits; the result is the store's cursor.
pub fn decode_cursor(text: &str) -> Result<String, CliError> {
    let alphabet_ok = text
        .chars()
        .all(|found| found.is_ascii_alphanumeric() || CURSOR_PUNCTUATION.contains(found));
    if alphabet_ok {
        paste_decode(text, "cursor")
    } else {
        Err(CliError::InvalidArgument("cursor"))
    }
}


pub fn list_text(reply: &FindingsListReply) -> String {
    let footer = reply
        .next_cursor
        .as_deref()
        .map_or_else(|| "no more findings".to_owned(), |cursor| next_cursor_line(cursor, valid_vuln_cursor));
    std::iter::once(TABLE_HEADER.to_owned())
        .chain(reply.items.iter().map(finding_row))
        .chain(skipped_line(reply.skipped))
        .chain(std::iter::once(footer))
        .collect::<Vec<_>>()
        .join("\n")
}


/// What the date of the last complete look vouches for at `now`; `None` when it is absent, unreadable or in the future.
pub fn look_line(scanned_at: Option<&str>, now: i64) -> Option<String> {
    scanned_at.and_then(|text| {
        OffsetDateTime::parse(text, &Rfc3339)
            .ok()
            .map(OffsetDateTime::unix_timestamp)
            .filter(|at| *at <= now.saturating_add(LOOK_MAX_AHEAD_SECONDS))
            .map(|at| {
                let words = if at < now.saturating_sub(LOOK_MAX_AGE_SECONDS) {
                    "not checked since"
                } else {
                    "checked"
                };
                format!("{words} {}", printable(text))
            })
    })
}


/// The table only when there is something to list or a gap to name; "no open finding" only beside a believed date.
pub fn asset_text(reply: &FindingsAssetReply, now: i64) -> String {
    let look = look_line(reply.scanned_at.as_deref(), now);
    if reply.items.is_empty() && reply.skipped == 0 && !reply.truncated {
        look.map_or_else(|| UNKNOWN_LOOK_LINE.to_owned(), |line| format!("{NO_FINDING_MARK}, {line}"))
    } else {
        std::iter::once(TABLE_HEADER.to_owned())
            .chain(reply.items.iter().map(finding_row))
            .chain(skipped_line(reply.skipped))
            .chain(reply.truncated.then(|| "TRUNCATED: the server cut this asset's findings".to_owned()))
            .chain(std::iter::once(look.unwrap_or_else(|| UNKNOWN_LOOK_LINE.to_owned())))
            .collect::<Vec<_>>()
            .join("\n")
    }
}


/// A 404 means never checked only for an asset the server's grammar can hold.
pub fn asset_status(error: CliError, asset: &str) -> CliError {
    match map_status(error) {
        CliError::NotFound if valid_field(asset) => CliError::NeverChecked,
        other => other,
    }
}


pub fn vulns_list(ctx: &Context, limit: Option<u32>, cursor: Option<&str>) -> Result<Report, CliError> {
    let wire_cursor = cursor.map(decode_cursor).transpose()?;
    let path = list_path(limit, wire_cursor.as_deref())?;
    let body = call_with_session(ctx, HttpMethod::Get, &path).map_err(map_status)?;
    let reply: FindingsListReply = serde_json::from_str(&body).map_err(bad_reply(FIRST_SUCCESS))?;
    Ok(Report {
        text: list_text(&reply),
        json: serde_json::from_str(&body)?,
    })
}


pub fn vulns_show(ctx: &Context, asset: &str) -> Result<Report, CliError> {
    let decoded = paste_decode(asset, ASSET_ID_NAME)?;
    if valid_asset_id(&decoded) {
        let path = format!("/vulnerabilities/assets/{}", id_segment(&decoded));
        let body = call_with_session(ctx, HttpMethod::Get, &path).map_err(|error| asset_status(error, &decoded))?;
        let reply: FindingsAssetReply = serde_json::from_str(&body).map_err(bad_reply(FIRST_SUCCESS))?;
        Ok(Report {
            text: asset_text(&reply, OffsetDateTime::now_utc().unix_timestamp()),
            json: serde_json::from_str(&body)?,
        })
    } else {
        Err(CliError::InvalidArgument(ASSET_ID_NAME))
    }
}
