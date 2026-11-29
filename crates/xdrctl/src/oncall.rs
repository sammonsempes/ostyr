use crate::alerts::{map_status, NONE_MARK};
use crate::error::CliError;
use crate::model::{Context, OncallAlertView, OncallListReply, Report};
use crate::reports::{fetch, parse_reply, parse_report_id, shown};


pub const LIST_PATH: &str = "/oncall/alerts";


pub const DEFAULT_LIMIT: u32 = 50;


pub const STATUS_UNPROCESSABLE: u16 = 422;


pub const TABLE_HEADER: &str = "id\tfingerprint\tstate\tlevel\toccurrences\topened_at\tacknowledged_at\tresolved_at";


/// 401, 403, 404 and 429 are mapped by `map_status`; 422 is the fixed "cannot show" message.
pub fn map_oncall_status(error: CliError) -> CliError {
    match map_status(error) {
        CliError::Refused {
            status: STATUS_UNPROCESSABLE,
            ..
        } => CliError::Unreadable,
        other => other,
    }
}


pub fn list_path(limit: Option<u32>) -> String {
    limit.map_or_else(|| LIST_PATH.to_owned(), |value| format!("{LIST_PATH}?limit={value}"))
}


pub fn optional_time(text: Option<&String>) -> String {
    text.map_or_else(|| NONE_MARK.to_owned(), |value| shown(value))
}


pub fn alert_row(alert: &OncallAlertView) -> String {
    [
        alert.id.to_string(),
        shown(&alert.fingerprint),
        shown(&alert.state),
        alert.level.to_string(),
        alert.occurrences.to_string(),
        shown(&alert.opened_at),
        optional_time(alert.acknowledged_at.as_ref()),
        optional_time(alert.resolved_at.as_ref()),
    ]
    .join("\t")
}


pub fn skipped_line(skipped: usize) -> Option<String> {
    (skipped > 0).then(|| format!("skipped: {skipped} stored alerts the server could not show"))
}


pub fn truncated_line(total: usize, cap: usize) -> Option<String> {
    (total > cap).then(|| format!("TRUNCATED: showing {cap} of {total} alerts"))
}


pub fn list_text(reply: &OncallListReply, limit: Option<u32>) -> String {
    let cap = limit.unwrap_or(DEFAULT_LIMIT) as usize;
    std::iter::once(TABLE_HEADER.to_owned())
        .chain(reply.items.iter().take(cap).map(alert_row))
        .chain(truncated_line(reply.items.len(), cap))
        .chain(skipped_line(reply.skipped))
        .collect::<Vec<_>>()
        .join("\n")
}


pub fn show_text(alert: &OncallAlertView) -> String {
    [
        format!("id: {}", alert.id),
        format!("fingerprint: {}", shown(&alert.fingerprint)),
        format!("state: {}", shown(&alert.state)),
        format!("level: {}", alert.level),
        format!("occurrences: {}", alert.occurrences),
        format!("opened: {}", shown(&alert.opened_at)),
        format!("acknowledged: {}", optional_time(alert.acknowledged_at.as_ref())),
        format!("resolved: {}", optional_time(alert.resolved_at.as_ref())),
    ]
    .join("\n")
}


pub fn oncall_list(ctx: &Context, limit: Option<u32>) -> Result<Report, CliError> {
    let json = fetch(ctx, &list_path(limit)).map_err(map_oncall_status)?;
    let reply: OncallListReply = parse_reply(&json)?;
    Ok(Report {
        text: list_text(&reply, limit),
        json,
    })
}


pub fn oncall_show(ctx: &Context, id: &str) -> Result<Report, CliError> {
    let number = parse_report_id(id).ok_or(CliError::InvalidArgument("alert id"))?;
    let json = fetch(ctx, &format!("{LIST_PATH}/{number}")).map_err(map_oncall_status)?;
    let alert: OncallAlertView = parse_reply(&json)?;
    Ok(Report {
        text: show_text(&alert),
        json,
    })
}
