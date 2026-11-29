use crate::alerts::NONE_MARK;
use crate::assets::{id_segment, ID_ENCODE_SET};
use crate::cases::format_time;
use crate::error::CliError;
use crate::model::{Context, PostureFinding, PostureReply, PostureRun, Report};
use crate::reports::{fetch, parse_reply, shown};
use crate::vulns::{decode_cursor, next_cursor_line};
use percent_encoding::{percent_decode_str, utf8_percent_encode};


pub const READ_PREFIX: &str = "/posture/accounts";


pub const FINDINGS_SUFFIX: &str = "findings";


pub const DEFAULT_LIMIT: u32 = 50;


pub const UNUSABLE_ACCOUNT: &str = "<unusable account>";


pub const MAX_ACCOUNT_BYTES: usize = 256;


pub const MAX_RUN_ID_BYTES: usize = 128;


pub const MAX_CURSOR_BYTES: usize = 512;


pub const CURSOR_FIELDS: usize = 4;


pub const CURSOR_SEPARATOR: char = ' ';


pub const IDENTITY_HEX_CHARACTERS: usize = 64;


pub const IDENTITY_PUNCTUATION: &str = "_.:/@=+,*()$#-";


pub const MICROS_PER_SECOND: i64 = 1_000_000;


pub const TABLE_HEADER: &str = "severity\tstatus\tcheck\tprovider\taccount\tregion\tresource_type\tresource\ttime\ttitle";


/// A copy of cloud-posture's `valid_reference`: ASCII alphanumerics and `_.:/@=+,*()$#-`, non-empty, no leading `-`, within the byte cap.
pub fn valid_reference(text: &str, max_bytes: usize) -> bool {
    !text.is_empty()
        && text.len() <= max_bytes
        && !text.starts_with('-')
        && text
            .chars()
            .all(|next| next.is_ascii_alphanumeric() || IDENTITY_PUNCTUATION.contains(next))
}


pub fn valid_account(text: &str) -> bool {
    valid_reference(text, MAX_ACCOUNT_BYTES)
}


/// An account printed percent-encoded (shell-inert, pastes back into `posture findings`); one outside the grammar prints a fixed marker.
pub fn account_text(account: &str) -> String {
    if valid_account(account) {
        utf8_percent_encode(account, ID_ENCODE_SET).to_string()
    } else {
        UNUSABLE_ACCOUNT.to_owned()
    }
}


/// Decodes the printed form once; a stray `%` stays literal and fails the account grammar.
pub fn decode_account(argument: &str) -> String {
    percent_decode_str(argument).decode_utf8_lossy().into_owned()
}


pub fn canonical<Number: std::str::FromStr + ToString>(text: &str) -> Option<Number> {
    text.parse::<Number>().ok().filter(|number| number.to_string() == text)
}


/// A copy of cloud-posture's `parse_cursor`: `<run id> <finish micros> <rank> <identity hex>`; a pre-filter, the server stays the authority.
pub fn valid_posture_cursor(cursor: &str) -> bool {
    let fields: Vec<&str> = cursor.split(CURSOR_SEPARATOR).collect();
    match fields.as_slice() {
        [run_id, finished, rank, identity] => {
            cursor.len() <= MAX_CURSOR_BYTES
                && valid_reference(run_id, MAX_RUN_ID_BYTES)
                && identity.len() == IDENTITY_HEX_CHARACTERS
                && identity.bytes().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
                && canonical::<i64>(finished).is_some_and(|micros| micros >= 0)
                && canonical::<i16>(rank).is_some()
        }
        _ => false,
    }
}


pub fn findings_path(account: &str, limit: Option<u32>, cursor: Option<&str>) -> Result<String, CliError> {
    if !valid_account(account) {
        Err(CliError::InvalidArgument("account"))
    } else if cursor.is_some_and(|value| !valid_posture_cursor(value)) {
        Err(CliError::InvalidArgument("cursor"))
    } else {
        let query = limit
            .map(|value| format!("limit={value}"))
            .into_iter()
            .chain(cursor.map(|value| format!("cursor={}", utf8_percent_encode(value, ID_ENCODE_SET))))
            .collect::<Vec<_>>()
            .join("&");
        let base = format!("{READ_PREFIX}/{}/{FINDINGS_SUFFIX}", id_segment(account));
        Ok(if query.is_empty() { base } else { format!("{base}?{query}") })
    }
}


pub fn micros_text(micros: Option<i64>) -> String {
    micros.map_or_else(|| NONE_MARK.to_owned(), |value| format_time(value / MICROS_PER_SECOND))
}


pub fn run_lines(run: Option<&PostureRun>) -> Vec<String> {
    run.map_or_else(
        || vec!["no stored run for this account".to_owned()],
        |found| {
            let pending = found
                .refusal_pending
                .then(|| "REFUSAL PENDING: a refused run is waiting to be recorded".to_owned());
            [
                format!(
                    "run: {} finished {}",
                    found.run_id.as_deref().map_or_else(|| NONE_MARK.to_owned(), shown),
                    micros_text(found.finished_micros)
                ),
                format!(
                    "counts: items {} unparsable {} bad_field {} duplicate {} foreign_account {} store_refused {}",
                    found.items, found.unparsable, found.bad_field, found.duplicate, found.foreign_account, found.store_refused
                ),
                format!(
                    "refused: items {} pass {} muted {} manual {} fail {} at {}",
                    found.refused_items,
                    found.refused_pass,
                    found.refused_muted,
                    found.refused_manual,
                    found.refused_fail,
                    micros_text(found.refused_micros)
                ),
            ]
            .into_iter()
            .chain(pending)
            .collect()
        },
    )
}


pub fn finding_row(finding: &PostureFinding) -> String {
    [
        shown(&finding.severity),
        shown(&finding.status),
        shown(&finding.check_id),
        shown(&finding.provider),
        account_text(&finding.account),
        shown(&finding.region),
        shown(&finding.resource_type),
        shown(&finding.resource_uid),
        format_time(finding.time_unix),
        shown(&finding.title),
    ]
    .join("\t")
}


pub fn skipped_line(skipped: usize) -> Option<String> {
    (skipped > 0).then(|| format!("skipped: {skipped} stored findings the server could not show"))
}


pub fn truncated_line(total: usize, cap: usize) -> Option<String> {
    (total > cap).then(|| format!("TRUNCATED: showing {cap} of {total} findings"))
}


pub fn findings_text(reply: &PostureReply, limit: Option<u32>) -> String {
    let cap = limit.unwrap_or(DEFAULT_LIMIT) as usize;
    let footer = reply
        .next_cursor
        .as_deref()
        .map_or_else(|| "no more findings".to_owned(), |cursor| next_cursor_line(cursor, valid_posture_cursor));
    run_lines(reply.run.as_ref())
        .into_iter()
        .chain(std::iter::once(TABLE_HEADER.to_owned()))
        .chain(reply.items.iter().take(cap).map(finding_row))
        .chain(truncated_line(reply.items.len(), cap))
        .chain(skipped_line(reply.unservable))
        .chain(std::iter::once(footer))
        .collect::<Vec<_>>()
        .join("\n")
}


pub fn posture_findings(ctx: &Context, account: &str, limit: Option<u32>, cursor: Option<&str>) -> Result<Report, CliError> {
    let wire_cursor = cursor.map(decode_cursor).transpose()?;
    let decoded = decode_account(account);
    let path = findings_path(&decoded, limit, wire_cursor.as_deref())?;
    let json = fetch(ctx, &path)?;
    let reply: PostureReply = parse_reply(&json)?;
    Ok(Report {
        text: findings_text(&reply, limit),
        json,
    })
}
