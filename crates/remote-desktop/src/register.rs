use crate::register_model::{
    ConsentRule, ConsentWord, Cursor, ListFilter, OpenRow, Page, RefusalReason, RegisterError, SessionRecord, StoredState, ViewState,
};
use agent_command::action::valid_desktop_session_id;
use agent_command::desktop_claim::valid_claim_agent;
use core_pg::migrate::Migration;
use core_pg::scope::TenantScope;
use remote_shell::error::StoreError;
use remote_shell::grammar::{valid_reference, valid_subject};
use remote_shell::store::{cell, int_of, optional_int, required, run, text_of};
use remote_shell::store_model::{Param, Statement};
use remote_shell::types::Row;
use std::future::Future;


pub const MIGRATION_NAMESPACE: &str = "remote_desktop";


pub const MIGRATIONS: [Migration; 2] = [
    Migration {
        version: "rdesk_0001",
        sql: include_str!("../migrations/rdesk_0001.sql"),
    },
    Migration {
        version: "rdesk_0002",
        sql: include_str!("../migrations/rdesk_0002.sql"),
    },
];


/// Live desktops one account may hold at once.
pub const MAX_LIVE_DESKTOPS_PER_ACCOUNT: i64 = 2;


/// Live desktops one tenant may hold at once; the agent-channel gate caps its pending orders at the same number.
pub const MAX_LIVE_DESKTOPS_PER_TENANT: i64 = 16;


/// Live desktops one device may hold at once.
pub const MAX_LIVE_DESKTOPS_PER_AGENT: i64 = 1;


pub const MAX_PAGE: u32 = 100;


pub const MAX_CURSOR_BYTES: usize = 64;


pub const MAX_SESSION_SECONDS: u32 = 28_800;


/// Clock skew added to every live deadline; the same number as the signed command's.
pub const LIVE_SKEW_SECONDS: i64 = 5;


/// Time the user has to consent after the order expired; the same number as the agent-channel claim window.
pub const CONSENT_SECONDS: i64 = 120;


/// The most a requested row may live past its opening, the order lifetime included; the table repeats it in a CHECK.
pub const MAX_REQUEST_WINDOW_SECONDS: i64 = 600;


pub const CURSOR_SEPARATOR: char = '.';


pub const NO_FILTER: &str = "";


pub const COL_SESSION: usize = 0;


pub const COL_REQUESTER: usize = 1;


pub const COL_ASSET: usize = 2;


pub const COL_AGENT: usize = 3;


pub const COL_STATE: usize = 4;


pub const COL_RULE: usize = 5;


pub const COL_CONSENT: usize = 6;


pub const COL_REFUSAL: usize = 7;


pub const COL_MAX_SECONDS: usize = 8;


pub const COL_OPENED_AT: usize = 9;


pub const COL_LIVE_UNTIL: usize = 10;


pub const COL_ISSUED_AT: usize = 11;


pub const COL_CLOSED_AT: usize = 12;


pub const COL_STATUS: usize = 0;


/// Params `$2` to `$14`: session, requester, asset, agent, rule, max seconds, opened_at, live_until, now, skew, tenant, account, device caps.
pub const OPEN_SQL: &str = "SELECT out_status FROM remote_desktop_open($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)";


/// Params: `$2` session, `$3` consent word, `$4` now, `$5` skew; only a requested row still inside its claim window, and only with consent given or not required.
pub const ISSUE_SQL: &str = "UPDATE remote_desktop_sessions SET state = 'issued', consent = $3, issued_at = $4, live_until = $4 + max_seconds + $5 \
    WHERE tenant = $1 AND session_id = $2 AND state = 'requested' AND live_until > $4 AND (consent_rule = 'not_required' OR $3 = 'accepted') \
    RETURNING session_id";


/// Params: `$2` session, `$3` reason word, `$4` consent word or empty.
pub const REFUSE_SQL: &str = "UPDATE remote_desktop_sessions SET state = 'refused', refusal_reason = $3, consent = NULLIF($4, '') \
    WHERE tenant = $1 AND session_id = $2 AND state = 'requested' RETURNING session_id";


/// Params: `$2` session, `$3` closed_at.
pub const CLOSE_SQL: &str = "UPDATE remote_desktop_sessions SET state = 'closed', closed_at = $3 \
    WHERE tenant = $1 AND session_id = $2 AND state = 'issued' RETURNING session_id";


/// Params: `$2` session; read only after a refused compare-and-set, to name the refusal.
pub const EXISTS_SQL: &str = "SELECT session_id FROM remote_desktop_sessions WHERE tenant = $1 AND session_id = $2";


pub const GET_SQL: &str = "SELECT session_id, requester, asset, agent_id, state, consent_rule, consent, refusal_reason, max_seconds, opened_at, \
    live_until, issued_at, closed_at FROM remote_desktop_sessions WHERE tenant = $1 AND session_id = $2";


/// Params: `$2` asset or empty, `$3` requester or empty, `$4` limit.
pub const LIST_SQL: &str = "SELECT session_id, requester, asset, agent_id, state, consent_rule, consent, refusal_reason, max_seconds, opened_at, \
    live_until, issued_at, closed_at FROM remote_desktop_sessions WHERE tenant = $1 AND ($2 = '' OR asset = $2) AND ($3 = '' OR requester = $3) \
    ORDER BY opened_at DESC, session_id DESC LIMIT $4";


/// As `LIST_SQL` plus `$5` and `$6`, the opened_at and session id the page starts strictly after.
pub const LIST_AFTER_SQL: &str = "SELECT session_id, requester, asset, agent_id, state, consent_rule, consent, refusal_reason, max_seconds, \
    opened_at, live_until, issued_at, closed_at FROM remote_desktop_sessions WHERE tenant = $1 AND ($2 = '' OR asset = $2) \
    AND ($3 = '' OR requester = $3) AND (opened_at, session_id) < ($5, $6) ORDER BY opened_at DESC, session_id DESC LIMIT $4";


/// Params: `$2` asset or empty, `$3` requester (required, never empty), `$4` limit; read through `remote_desktop_sessions_requester_list`.
pub const LIST_OWN_SQL: &str =
    "SELECT session_id, requester, asset, agent_id, state, consent_rule, consent, refusal_reason, max_seconds, opened_at, \
    live_until, issued_at, closed_at FROM remote_desktop_sessions WHERE tenant = $1 AND requester = $3 AND ($2 = '' OR asset = $2) \
    ORDER BY opened_at DESC, session_id DESC LIMIT $4";


/// As `LIST_OWN_SQL` plus `$5` and `$6`, the opened_at and session id the page starts strictly after.
pub const LIST_OWN_AFTER_SQL: &str = "SELECT session_id, requester, asset, agent_id, state, consent_rule, consent, refusal_reason, max_seconds, \
    opened_at, live_until, issued_at, closed_at FROM remote_desktop_sessions WHERE tenant = $1 AND requester = $3 AND ($2 = '' OR asset = $2) \
    AND (opened_at, session_id) < ($5, $6) ORDER BY opened_at DESC, session_id DESC LIMIT $4";


pub fn rule_word(rule: ConsentRule) -> &'static str {
    match rule {
        ConsentRule::Required => "required",
        ConsentRule::NotRequired => "not_required",
    }
}


pub fn consent_word(consent: ConsentWord) -> &'static str {
    match consent {
        ConsentWord::Accepted => "accepted",
        ConsentWord::Refused => "refused",
        ConsentWord::Missing => "missing",
    }
}


pub fn reason_word(reason: RefusalReason) -> &'static str {
    match reason {
        RefusalReason::ConsentRefused => "consent_refused",
        RefusalReason::ConsentMissing => "consent_missing",
        RefusalReason::Rejected => "rejected",
    }
}


pub fn rule_of(text: &str) -> Result<ConsentRule, RegisterError> {
    match text {
        "required" => Ok(ConsentRule::Required),
        "not_required" => Ok(ConsentRule::NotRequired),
        _ => Err(RegisterError::BadRow { column: "consent_rule" }),
    }
}


pub fn consent_of(text: &str) -> Result<ConsentWord, RegisterError> {
    match text {
        "accepted" => Ok(ConsentWord::Accepted),
        "refused" => Ok(ConsentWord::Refused),
        "missing" => Ok(ConsentWord::Missing),
        _ => Err(RegisterError::BadRow { column: "consent" }),
    }
}


pub fn reason_of(text: &str) -> Result<RefusalReason, RegisterError> {
    match text {
        "consent_refused" => Ok(RefusalReason::ConsentRefused),
        "consent_missing" => Ok(RefusalReason::ConsentMissing),
        "rejected" => Ok(RefusalReason::Rejected),
        _ => Err(RegisterError::BadRow { column: "refusal_reason" }),
    }
}


pub fn state_of(text: &str) -> Result<StoredState, RegisterError> {
    match text {
        "requested" => Ok(StoredState::Requested),
        "issued" => Ok(StoredState::Issued),
        "closed" => Ok(StoredState::Closed),
        "refused" => Ok(StoredState::Refused),
        _ => Err(RegisterError::BadRow { column: "state" }),
    }
}


pub fn check_field(field: &'static str, valid: bool) -> Result<(), RegisterError> {
    if valid {
        Ok(())
    } else {
        Err(RegisterError::Invalid { field })
    }
}


/// A stored requester never starts with `-`, so a later command line never reads it as an option.
pub fn valid_requester(text: &str) -> bool {
    valid_subject(text) && !text.starts_with('-')
}


pub fn check_session_id(text: &str) -> Result<(), RegisterError> {
    check_field("session_id", valid_desktop_session_id(text))
}


pub fn check_open_row(row: &OpenRow, now: i64) -> Result<(), RegisterError> {
    check_session_id(&row.session_id)?;
    check_field("requester", valid_requester(&row.requester))?;
    check_field("asset", valid_reference(&row.asset))?;
    check_field("agent_id", valid_claim_agent(&row.agent_id))?;
    check_field("max_seconds", (1..=MAX_SESSION_SECONDS).contains(&row.max_seconds))?;
    check_field("opened_at", row.opened_at >= 0)?;
    check_field("now", now >= 0)
}


/// The last moment the claim is taken: the order expiry, the skew and the consent time; at most `MAX_REQUEST_WINDOW_SECONDS` after the opening.
pub fn live_until_of(row: &OpenRow) -> Result<i64, RegisterError> {
    let expires = i64::try_from(row.order_expires_at).map_err(|_overflow| RegisterError::OutOfRange { field: "order_expires_at" })?;
    let live_until = expires
        .checked_add(LIVE_SKEW_SECONDS + CONSENT_SECONDS)
        .ok_or(RegisterError::OutOfRange { field: "order_expires_at" })?;
    let window = live_until.checked_sub(row.opened_at);
    check_field(
        "order_expires_at",
        window.is_some_and(|seconds| (0..=MAX_REQUEST_WINDOW_SECONDS).contains(&seconds)),
    )?;
    Ok(live_until)
}


pub fn status_outcome(rows: &[Row]) -> Result<(), RegisterError> {
    let row = rows.first().ok_or(RegisterError::BadRow { column: "out_status" })?;
    let status = text_of(required(cell(row, COL_STATUS, "out_status")?, "out_status")?, "out_status")?;
    match status.as_str() {
        "Opened" => Ok(()),
        "TenantCap" => Err(RegisterError::TenantCap),
        "AccountCap" => Err(RegisterError::AccountCap),
        "DeviceBusy" => Err(RegisterError::DeviceBusy),
        "Duplicate" => Err(RegisterError::Duplicate),
        _ => Err(RegisterError::BadRow { column: "out_status" }),
    }
}


/// Opens one session: one statement, in which the store locks the tenant, counts the live desktops against the caps, then inserts.
pub async fn open_session<Executor, Pending>(exec: &mut Executor, scope: &TenantScope, row: &OpenRow, now: i64) -> Result<(), RegisterError>
where
    Executor: FnMut(&TenantScope, Statement) -> Pending,
    Pending: Future<Output = Result<Vec<Row>, StoreError>>,
{
    check_open_row(row, now)?;
    let live_until = live_until_of(row)?;
    let params = vec![
        Param::Text(row.session_id.clone()),
        Param::Text(row.requester.clone()),
        Param::Text(row.asset.clone()),
        Param::Text(row.agent_id.clone()),
        Param::Text(rule_word(row.consent_rule).to_owned()),
        Param::Int(i64::from(row.max_seconds)),
        Param::Int(row.opened_at),
        Param::Int(live_until),
        Param::Int(now),
        Param::Int(LIVE_SKEW_SECONDS),
        Param::Int(MAX_LIVE_DESKTOPS_PER_TENANT),
        Param::Int(MAX_LIVE_DESKTOPS_PER_ACCOUNT),
        Param::Int(MAX_LIVE_DESKTOPS_PER_AGENT),
    ];
    let rows = run(exec, scope, OPEN_SQL, params).await?;
    status_outcome(&rows)
}


/// An unknown id and another tenant's id are the same `NotFound`; a known row in the wrong state is `StateChanged`.
pub async fn refusal_of<Executor, Pending>(exec: &mut Executor, scope: &TenantScope, session_id: &str) -> Result<RegisterError, RegisterError>
where
    Executor: FnMut(&TenantScope, Statement) -> Pending,
    Pending: Future<Output = Result<Vec<Row>, StoreError>>,
{
    let rows = run(exec, scope, EXISTS_SQL, vec![Param::Text(session_id.to_owned())]).await?;
    Ok(if rows.is_empty() {
        RegisterError::NotFound
    } else {
        RegisterError::StateChanged
    })
}


/// One compare-and-set statement; no row back is read once to name the refusal.
pub async fn transition<Executor, Pending>(
    exec: &mut Executor,
    scope: &TenantScope,
    sql: &'static str,
    session_id: &str,
    extra: Vec<Param>,
) -> Result<(), RegisterError>
where
    Executor: FnMut(&TenantScope, Statement) -> Pending,
    Pending: Future<Output = Result<Vec<Row>, StoreError>>,
{
    check_session_id(session_id)?;
    let params: Vec<Param> = std::iter::once(Param::Text(session_id.to_owned())).chain(extra).collect();
    let rows = run(exec, scope, sql, params).await?;
    if rows.is_empty() {
        Err(refusal_of(exec, scope, session_id).await?)
    } else {
        Ok(())
    }
}


/// `requested -> issued` at `now`, inside the claim window and with consent accepted or not required; the screen lives `max_seconds` plus skew.
pub async fn mark_issued<Executor, Pending>(
    exec: &mut Executor,
    scope: &TenantScope,
    session_id: &str,
    consent: ConsentWord,
    now: i64,
) -> Result<(), RegisterError>
where
    Executor: FnMut(&TenantScope, Statement) -> Pending,
    Pending: Future<Output = Result<Vec<Row>, StoreError>>,
{
    check_field("now", now >= 0)?;
    let extra = vec![
        Param::Text(consent_word(consent).to_owned()),
        Param::Int(now),
        Param::Int(LIVE_SKEW_SECONDS),
    ];
    transition(exec, scope, ISSUE_SQL, session_id, extra).await
}


/// `requested -> refused` with a fixed reason and, when the claim gave one, its consent word.
pub async fn mark_refused<Executor, Pending>(
    exec: &mut Executor,
    scope: &TenantScope,
    session_id: &str,
    reason: RefusalReason,
    consent: Option<ConsentWord>,
) -> Result<(), RegisterError>
where
    Executor: FnMut(&TenantScope, Statement) -> Pending,
    Pending: Future<Output = Result<Vec<Row>, StoreError>>,
{
    let word = consent.map_or(NO_FILTER, consent_word);
    let extra = vec![Param::Text(reason_word(reason).to_owned()), Param::Text(word.to_owned())];
    transition(exec, scope, REFUSE_SQL, session_id, extra).await
}


/// `issued -> closed`. Only a trusted end-of-session signal may call it: nothing in this slice does, and no web request may.
pub async fn mark_closed<Executor, Pending>(exec: &mut Executor, scope: &TenantScope, session_id: &str, now: i64) -> Result<(), RegisterError>
where
    Executor: FnMut(&TenantScope, Statement) -> Pending,
    Pending: Future<Output = Result<Vec<Row>, StoreError>>,
{
    check_field("now", now >= 0)?;
    transition(exec, scope, CLOSE_SQL, session_id, vec![Param::Int(now)]).await
}


pub fn text_col(row: &Row, index: usize, column: &'static str) -> Result<String, RegisterError> {
    Ok(text_of(required(cell(row, index, column)?, column)?, column)?)
}


pub fn int_col(row: &Row, index: usize, column: &'static str) -> Result<i64, RegisterError> {
    Ok(int_of(required(cell(row, index, column)?, column)?, column)?)
}


pub fn optional_text(row: &Row, index: usize, column: &'static str) -> Result<Option<String>, RegisterError> {
    Ok(cell(row, index, column)?.map(|found| text_of(found, column)).transpose()?)
}


/// Decodes one row, refusing any value outside its grammar: the table's CHECKs can be dropped by its owner, so a reader never trusts them.
pub fn decode_record(row: &Row) -> Result<SessionRecord, RegisterError> {
    let session_id = text_col(row, COL_SESSION, "session_id")?;
    let requester = text_col(row, COL_REQUESTER, "requester")?;
    let asset = text_col(row, COL_ASSET, "asset")?;
    let agent_id = text_col(row, COL_AGENT, "agent_id")?;
    check_field("session_id", valid_desktop_session_id(&session_id)).map_err(|_refused| RegisterError::BadRow { column: "session_id" })?;
    check_field("requester", valid_requester(&requester)).map_err(|_refused| RegisterError::BadRow { column: "requester" })?;
    check_field("asset", valid_reference(&asset)).map_err(|_refused| RegisterError::BadRow { column: "asset" })?;
    check_field("agent_id", valid_claim_agent(&agent_id)).map_err(|_refused| RegisterError::BadRow { column: "agent_id" })?;
    Ok(SessionRecord {
        session_id,
        requester,
        asset,
        agent_id,
        state: state_of(&text_col(row, COL_STATE, "state")?)?,
        consent_rule: rule_of(&text_col(row, COL_RULE, "consent_rule")?)?,
        consent: optional_text(row, COL_CONSENT, "consent")?.map(|word| consent_of(&word)).transpose()?,
        refusal: optional_text(row, COL_REFUSAL, "refusal_reason")?
            .map(|word| reason_of(&word))
            .transpose()?,
        max_seconds: int_col(row, COL_MAX_SECONDS, "max_seconds")?,
        opened_at: int_col(row, COL_OPENED_AT, "opened_at")?,
        live_until: int_col(row, COL_LIVE_UNTIL, "live_until")?,
        issued_at: optional_int(row, COL_ISSUED_AT, "issued_at")?,
        closed_at: optional_int(row, COL_CLOSED_AT, "closed_at")?,
    })
}


/// The stored state, or `Expired` for a requested or issued row whose slot ended: the same test as the store's count, at `now`.
pub fn view_state(record: &SessionRecord, now: i64) -> ViewState {
    let past_slot = record.live_until.saturating_add(LIVE_SKEW_SECONDS) <= now;
    match record.state {
        StoredState::Requested if past_slot => ViewState::Expired,
        StoredState::Issued if past_slot => ViewState::Expired,
        StoredState::Requested => ViewState::Requested,
        StoredState::Issued => ViewState::Issued,
        StoredState::Closed => ViewState::Closed,
        StoredState::Refused => ViewState::Refused,
    }
}


/// One session of the tenant; an unknown id and another tenant's id are the same `NotFound`.
pub async fn get_session<Executor, Pending>(exec: &mut Executor, scope: &TenantScope, session_id: &str) -> Result<SessionRecord, RegisterError>
where
    Executor: FnMut(&TenantScope, Statement) -> Pending,
    Pending: Future<Output = Result<Vec<Row>, StoreError>>,
{
    check_session_id(session_id)?;
    let rows = run(exec, scope, GET_SQL, vec![Param::Text(session_id.to_owned())]).await?;
    let row = rows.first().ok_or(RegisterError::NotFound)?;
    decode_record(row)
}


/// `<opened_at>.<session id>`: digits, a dot and lowercase hex, so the text is shell-inert.
pub fn cursor_text(cursor: &Cursor) -> String {
    format!("{}{CURSOR_SEPARATOR}{}", cursor.opened_at, cursor.session_id)
}


pub fn parse_cursor(text: &str) -> Result<Cursor, RegisterError> {
    let (at_text, session_id) = text.split_once(CURSOR_SEPARATOR).ok_or(RegisterError::BadCursor)?;
    let opened_at: i64 = at_text.parse().map_err(|_malformed| RegisterError::BadCursor)?;
    let canonical = text.len() <= MAX_CURSOR_BYTES && opened_at >= 0 && opened_at.to_string() == at_text && valid_desktop_session_id(session_id);
    if canonical {
        Ok(Cursor {
            opened_at,
            session_id: session_id.to_owned(),
        })
    } else {
        Err(RegisterError::BadCursor)
    }
}


/// The cursor of a row read from the store, decoded or not; a key outside the grammar is `BadRow`, never printed.
pub fn raw_cursor(row: &Row) -> Result<String, RegisterError> {
    let session_id = text_col(row, COL_SESSION, "session_id")?;
    let opened_at = int_col(row, COL_OPENED_AT, "opened_at")?;
    check_field("session_id", valid_desktop_session_id(&session_id)).map_err(|_refused| RegisterError::BadRow { column: "session_id" })?;
    check_field("opened_at", opened_at >= 0).map_err(|_refused| RegisterError::BadRow { column: "opened_at" })?;
    Ok(cursor_text(&Cursor { opened_at, session_id }))
}


pub fn check_limit(limit: u32) -> Result<(), RegisterError> {
    if limit == 0 || limit > MAX_PAGE {
        Err(RegisterError::LimitOutOfRange { limit, max: MAX_PAGE })
    } else {
        Ok(())
    }
}


pub fn filter_text(value: Option<&String>, valid: fn(&str) -> bool, field: &'static str) -> Result<String, RegisterError> {
    match value {
        Some(text) => check_field(field, valid(text)).map(|()| text.clone()),
        None => Ok(NO_FILTER.to_owned()),
    }
}


/// The list statement and its params (from `$2`); `rows` is the SQL `LIMIT`.
pub fn list_statement(filter: &ListFilter, after: Option<&Cursor>, rows: u32) -> Result<(&'static str, Vec<Param>), RegisterError> {
    let mut params = vec![
        Param::Text(filter_text(filter.asset.as_ref(), valid_reference, "asset")?),
        Param::Text(filter_text(filter.requester.as_ref(), valid_requester, "requester")?),
        Param::Int(i64::from(rows)),
    ];
    let sql = match after {
        Some(cursor) => {
            params.push(Param::Int(cursor.opened_at));
            params.push(Param::Text(cursor.session_id.clone()));
            LIST_AFTER_SQL
        }
        None => LIST_SQL,
    };
    Ok((sql, params))
}


/// The own-rows statement and its params (from `$2`): the requester is a required value, so an empty one can never mean every row.
pub fn own_statement(requester: &str, asset: Option<&str>, after: Option<&Cursor>, rows: u32) -> Result<(&'static str, Vec<Param>), RegisterError> {
    check_field("requester", valid_requester(requester))?;
    let asset_text = asset.map(str::to_owned);
    let mut params = vec![
        Param::Text(filter_text(asset_text.as_ref(), valid_reference, "asset")?),
        Param::Text(requester.to_owned()),
        Param::Int(i64::from(rows)),
    ];
    let sql = match after {
        Some(cursor) => {
            params.push(Param::Int(cursor.opened_at));
            params.push(Param::Text(cursor.session_id.clone()));
            LIST_OWN_AFTER_SQL
        }
        None => LIST_OWN_SQL,
    };
    Ok((sql, params))
}


/// The first `limit` fetched rows decoded or counted in `skipped`; the cursor is the last raw key when a further row exists.
pub fn page_of(fetched: &[Row], limit: u32) -> Result<Page, RegisterError> {
    let wanted = limit as usize;
    let shown: Vec<&Row> = fetched.iter().take(wanted).collect();
    let next_cursor = if fetched.len() > wanted {
        shown.last().map(|row| raw_cursor(row)).transpose()?
    } else {
        None
    };
    let decoded: Vec<Result<SessionRecord, RegisterError>> = shown.iter().map(|row| decode_record(row)).collect();
    let skipped = decoded.iter().filter(|result| result.is_err()).count();
    let rows = decoded.into_iter().flatten().collect();
    Ok(Page { rows, skipped, next_cursor })
}


/// A page of 1 to `MAX_PAGE` rows: `limit + 1` are read, the first `limit` decoded or counted in `skipped`, the cursor is the last raw key.
pub async fn list_page<Executor, Pending>(
    exec: &mut Executor,
    scope: &TenantScope,
    filter: &ListFilter,
    after: Option<&str>,
    limit: u32,
) -> Result<Page, RegisterError>
where
    Executor: FnMut(&TenantScope, Statement) -> Pending,
    Pending: Future<Output = Result<Vec<Row>, StoreError>>,
{
    check_limit(limit)?;
    let cursor = after.map(parse_cursor).transpose()?;
    let (sql, params) = list_statement(filter, cursor.as_ref(), limit + 1)?;
    let fetched = run(exec, scope, sql, params).await?;
    page_of(&fetched, limit)
}


/// One account's own rows, newest first: the requester is the caller's, checked before any statement, and the plan reads the requester index.
pub async fn list_own_page<Executor, Pending>(
    exec: &mut Executor,
    scope: &TenantScope,
    requester: &str,
    asset: Option<&str>,
    after: Option<&str>,
    limit: u32,
) -> Result<Page, RegisterError>
where
    Executor: FnMut(&TenantScope, Statement) -> Pending,
    Pending: Future<Output = Result<Vec<Row>, StoreError>>,
{
    check_limit(limit)?;
    let cursor = after.map(parse_cursor).transpose()?;
    let (sql, params) = own_statement(requester, asset, cursor.as_ref(), limit + 1)?;
    let fetched = run(exec, scope, sql, params).await?;
    page_of(&fetched, limit)
}


pub fn view_word(state: ViewState) -> &'static str {
    match state {
        ViewState::Requested => "requested",
        ViewState::Issued => "issued",
        ViewState::Closed => "closed",
        ViewState::Refused => "refused",
        ViewState::Expired => "expired",
    }
}
