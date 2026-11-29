use crate::alerts::NONE_MARK;
use crate::assets::{id_segment, ID_ENCODE_SET};
use crate::error::CliError;
use crate::model::{Context, Report, StateAssetReply, StateListReply, StateRow, Verdict};
use crate::reports::{fetch, parse_reply, shown, shown_if};
use crate::vulns::{decode_cursor, next_cursor_line};
use data_encoding::HEXLOWER;
use percent_encoding::{percent_decode_str, utf8_percent_encode};


pub const LIST_PATH: &str = "/compliance/state";


pub const ASSET_PATH: &str = "/compliance/assets";


pub const DEFAULT_LIMIT: u32 = 50;


pub const MAX_ID_CHARS: usize = 50;


pub const MAX_ASSET_CHARS: usize = 100;


pub const ID_PUNCTUATION: &str = "._-";


pub const ASSET_PUNCTUATION: &str = "._+-:@/~^";


pub const MAX_CURSOR_HEX: usize = 2 * (2 * MAX_ID_CHARS + MAX_ASSET_CHARS + 2);


pub const FIELD_SEPARATOR: char = '\0';


pub const MAX_ASSET_ROWS: usize = 1_000;


pub const TABLE_HEADER: &str = "baseline\tcontrol\tasset\tverdict\tfirst_failed\tlast_seen";


/// A copy of compliance's `is_grammar`: alphanumeric first, then alphanumerics and `punctuation`, at most `max` characters.
pub fn is_grammar(text: &str, max: usize, punctuation: &str) -> bool {
    let mut characters = text.chars();
    text.chars().take(max + 1).count() <= max
        && characters.next().is_some_and(|first| first.is_ascii_alphanumeric())
        && characters.all(|next| next.is_ascii_alphanumeric() || punctuation.contains(next))
}


pub fn valid_id(text: &str) -> bool {
    is_grammar(text, MAX_ID_CHARS, ID_PUNCTUATION)
}


pub fn valid_asset(text: &str) -> bool {
    is_grammar(text, MAX_ASSET_CHARS, ASSET_PUNCTUATION)
}


/// A copy of compliance's `decode_cursor`: lowercase hex of `baseline NUL control NUL asset`; a pre-filter, the server stays the authority.
pub fn valid_compliance_cursor(cursor: &str) -> bool {
    cursor.len() <= MAX_CURSOR_HEX
        && HEXLOWER
            .decode(cursor.as_bytes())
            .ok()
            .and_then(|bytes| String::from_utf8(bytes).ok())
            .is_some_and(|joined| match joined.split(FIELD_SEPARATOR).collect::<Vec<_>>().as_slice() {
                [baseline, control, asset] => valid_id(baseline) && valid_id(control) && valid_asset(asset),
                _ => false,
            })
}


pub fn verdict_word(verdict: Verdict) -> &'static str {
    match verdict {
        Verdict::Fail => "fail",
        Verdict::Error => "error",
        Verdict::Excepted => "excepted",
        Verdict::Pass => "pass",
        Verdict::All => "all",
    }
}


pub fn list_path(verdict: Option<Verdict>, baseline: Option<&str>, limit: Option<u32>, cursor: Option<&str>) -> Result<String, CliError> {
    if baseline.is_some_and(|name| !valid_id(name)) {
        Err(CliError::InvalidArgument("baseline"))
    } else if cursor.is_some_and(|value| !valid_compliance_cursor(value)) {
        Err(CliError::InvalidArgument("cursor"))
    } else {
        let query = verdict
            .map(|value| format!("verdict={}", verdict_word(value)))
            .into_iter()
            .chain(baseline.map(|name| format!("baseline={}", utf8_percent_encode(name, ID_ENCODE_SET))))
            .chain(limit.map(|value| format!("limit={value}")))
            .chain(cursor.map(|value| format!("cursor={value}")))
            .collect::<Vec<_>>()
            .join("&");
        Ok(if query.is_empty() {
            LIST_PATH.to_owned()
        } else {
            format!("{LIST_PATH}?{query}")
        })
    }
}


pub const UNUSABLE_ID: &str = "<unusable id>";


pub const UNUSABLE_BASELINE: &str = "<unusable baseline>";


/// An asset id printed percent-encoded (shell-inert, pastes back into `compliance show`); one outside the grammar prints a fixed marker.
pub fn asset_text_id(asset: &str) -> String {
    if valid_asset(asset) {
        utf8_percent_encode(asset, ID_ENCODE_SET).to_string()
    } else {
        UNUSABLE_ID.to_owned()
    }
}


/// Decodes the printed form once; a stray `%` stays literal and fails the asset grammar, as does any decoded byte outside it.
pub fn decode_asset(argument: &str) -> Result<String, CliError> {
    let decoded = percent_decode_str(argument).decode_utf8_lossy().into_owned();
    if valid_asset(&decoded) {
        Ok(decoded)
    } else {
        Err(CliError::InvalidArgument("asset"))
    }
}


pub fn state_row(row: &StateRow) -> String {
    [
        shown_if(&row.baseline, valid_id, UNUSABLE_BASELINE),
        shown(&row.control),
        asset_text_id(&row.asset),
        shown(&row.verdict),
        row.first_failed.as_deref().map_or_else(|| NONE_MARK.to_owned(), shown),
        shown(&row.last_seen),
    ]
    .join("\t")
}


pub fn skipped_line(skipped: usize) -> Option<String> {
    (skipped > 0).then(|| format!("skipped: {skipped} stored results the server could not show"))
}


pub fn truncated_line(total: usize, cap: usize) -> Option<String> {
    (total > cap).then(|| format!("TRUNCATED: showing {cap} of {total} results"))
}


pub fn list_text(reply: &StateListReply, limit: Option<u32>) -> String {
    let cap = limit.unwrap_or(DEFAULT_LIMIT) as usize;
    let footer = reply.next_cursor.as_deref().map_or_else(
        || "no more results".to_owned(),
        |cursor| next_cursor_line(cursor, valid_compliance_cursor),
    );
    std::iter::once(TABLE_HEADER.to_owned())
        .chain(reply.items.iter().take(cap).map(state_row))
        .chain(truncated_line(reply.items.len(), cap))
        .chain(skipped_line(reply.skipped))
        .chain(std::iter::once(footer))
        .collect::<Vec<_>>()
        .join("\n")
}


pub fn asset_text(reply: &StateAssetReply) -> String {
    std::iter::once(TABLE_HEADER.to_owned())
        .chain(reply.items.iter().take(MAX_ASSET_ROWS).map(state_row))
        .chain(truncated_line(reply.items.len(), MAX_ASSET_ROWS))
        .chain(skipped_line(reply.skipped))
        .chain(reply.truncated.then(|| "TRUNCATED: the server cut this asset's results".to_owned()))
        .collect::<Vec<_>>()
        .join("\n")
}


pub fn compliance_list(
    ctx: &Context,
    verdict: Option<Verdict>,
    baseline: Option<&str>,
    limit: Option<u32>,
    cursor: Option<&str>,
) -> Result<Report, CliError> {
    let wire_cursor = cursor.map(decode_cursor).transpose()?;
    let path = list_path(verdict, baseline, limit, wire_cursor.as_deref())?;
    let json = fetch(ctx, &path)?;
    let reply: StateListReply = parse_reply(&json)?;
    Ok(Report {
        text: list_text(&reply, limit),
        json,
    })
}


pub fn compliance_show(ctx: &Context, asset: &str) -> Result<Report, CliError> {
    let decoded = decode_asset(asset)?;
    let json = fetch(ctx, &format!("{ASSET_PATH}/{}", id_segment(&decoded)))?;
    let reply: StateAssetReply = parse_reply(&json)?;
    Ok(Report {
        text: asset_text(&reply),
        json,
    })
}
