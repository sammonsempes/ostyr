use crate::alerts::{map_status, NONE_MARK, STATUS_FORBIDDEN, STATUS_NOT_FOUND, STATUS_TOO_MANY, STATUS_UNAUTHORIZED};
use crate::commands::call_with_session_body;
use crate::error::{CliError, ClientError, TransportKind};
use crate::model::{Context, HttpMethod, OncallAlertView, OncallListReply, Report};
use crate::reports::{fetch, parse_reply, parse_report_id, shown};
use serde_json::Value;


pub const LIST_PATH: &str = "/oncall/alerts";


pub const DEFAULT_LIMIT: u32 = 50;


pub const STATUS_UNPROCESSABLE: u16 = 422;


pub const STATUS_CONFLICT: u16 = 409;


pub const STATUS_TOO_LARGE: u16 = 413;


pub const STATUS_REDIRECT_FIRST: u16 = 300;


pub const STATUS_REDIRECT_LAST: u16 = 399;


pub const STATUS_SERVER_FIRST: u16 = 500;


pub const STATUS_SERVER_LAST: u16 = 599;


pub const ACTION_BODY: &str = "{}";


pub const ACKNOWLEDGE_ACTION: &str = "acknowledge";


pub const RESOLVE_ACTION: &str = "resolve";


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


/// A write reply is named by its status class whatever the body: 422 and 5xx come after the commit, a redirect proves nothing.
pub fn action_error(status: u16) -> Option<CliError> {
    match status {
        STATUS_UNAUTHORIZED => Some(CliError::Unauthorized),
        STATUS_FORBIDDEN => Some(CliError::Forbidden),
        STATUS_NOT_FOUND => Some(CliError::NotFound),
        STATUS_TOO_MANY => Some(CliError::RateLimited),
        STATUS_CONFLICT => Some(CliError::Changed),
        STATUS_TOO_LARGE => Some(CliError::TooLarge),
        STATUS_UNPROCESSABLE => Some(CliError::Applied),
        STATUS_REDIRECT_FIRST..=STATUS_REDIRECT_LAST | STATUS_SERVER_FIRST..=STATUS_SERVER_LAST => Some(CliError::OutcomeUnknown),
        _ => None,
    }
}


pub fn map_action_status(error: CliError) -> CliError {
    let status = match &error {
        CliError::Refused { status, .. } | CliError::BadReply { status, .. } => Some(*status),
        _ => None,
    };
    status.and_then(action_error).unwrap_or(error)
}


/// Only a failed connection proves the request never left; a TLS-class error can come from a record read after it was sent.
pub fn map_write_transport(error: CliError) -> CliError {
    match error {
        CliError::Client(ClientError::Transport(TransportKind::Connect)) => error,
        CliError::Client(ClientError::Transport(_)) => CliError::OutcomeUnknown,
        other => other,
    }
}


pub fn matching_reply(number: i64, alert: &OncallAlertView) -> Result<(), CliError> {
    if alert.id == number {
        Ok(())
    } else {
        Err(CliError::OutcomeUnknown)
    }
}


pub fn oncall_action(ctx: &Context, id: &str, action: &str) -> Result<Report, CliError> {
    let number = parse_report_id(id).ok_or(CliError::InvalidArgument("alert id"))?;
    let body = call_with_session_body(ctx, HttpMethod::Post, &format!("{LIST_PATH}/{number}/{action}"), ACTION_BODY.to_owned())
        .map_err(map_write_transport)
        .map_err(map_action_status)?;
    let json: Value = serde_json::from_str(&body).map_err(|_| CliError::OutcomeUnknown)?;
    let alert: OncallAlertView = parse_reply(&json).map_err(|_| CliError::OutcomeUnknown)?;
    matching_reply(number, &alert)?;
    Ok(Report {
        text: show_text(&alert),
        json,
    })
}


pub fn oncall_acknowledge(ctx: &Context, id: &str) -> Result<Report, CliError> {
    oncall_action(ctx, id, ACKNOWLEDGE_ACTION)
}


pub fn oncall_resolve(ctx: &Context, id: &str) -> Result<Report, CliError> {
    oncall_action(ctx, id, RESOLVE_ACTION)
}
