use crate::export::type_label;
use crate::export_config::{as_clickhouse, validate_export_reader, validate_served_policy, ExportConfigError, ExportReader, ServedPolicy};
use crate::limits::{MAX_EXPORT_LIMIT, MAX_EXPORT_NEXT_BYTES, MAX_EXPORT_REPLY_BYTES, MAX_READ_ROWS};
use crate::lines::numbered_lines;
use crate::load::{agent_for, LoadError};
use crate::model::{Ioc, IocType, Tlp};
use crate::read::{check_profile, clickhouse_time, refuse_canon, remaining_of, send_statement, ReadError, RowError, EXCEPTION_PREFIX};
use crate::store::{epoch_u32, ioc_table, scan_limits, StoreError};
use crate::types::ElapsedFn;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use core_pg::error::PgError;
use core_pg::password::read_password;
use core_pg::scope::tenant_scope;
use serde::Deserialize;
use siem_ingest::clickhouse::{classify_reply, exception_code};
use siem_ingest::reader_profile::pin_clause;
use std::io::{self, BufRead, BufReader, Read};
use std::time::Instant;
use thiserror::Error;
use time::OffsetDateTime;


/// The TLPs below `red`, in rank order (clear 0 to amber_strict 3); every other label, `red` and any case or whitespace variant included, ranks `RED_RANK`.
pub const RANKED: [(Tlp, &str); 4] = [
    (Tlp::Clear, "clear"),
    (Tlp::Green, "green"),
    (Tlp::Amber, "amber"),
    (Tlp::AmberStrict, "amber_strict"),
];


pub const RED_RANK: u8 = 4;


pub const ALL_TYPES: [IocType; 8] = [
    IocType::Ipv4,
    IocType::Ipv6,
    IocType::Cidr,
    IocType::Domain,
    IocType::Url,
    IocType::Md5,
    IocType::Sha1,
    IocType::Sha256,
];


pub const PAIR: usize = 2;


pub const NIBBLE_BITS: u32 = 4;


pub const DECIMAL_DIGITS: usize = 10;


pub const HEX_LETTER_OFFSET: u8 = 10;


/// The one Rust rank: the SQL literals and the ceiling both come from it.
pub fn tlp_rank(label: &str) -> u8 {
    RANKED
        .iter()
        .position(|(_, name)| *name == label)
        .map_or(RED_RANK, |position| position as u8)
}


pub fn tlp_rank_of(tlp: Tlp) -> u8 {
    RANKED
        .iter()
        .position(|(known, _)| *known == tlp)
        .map_or(RED_RANK, |position| position as u8)
}


pub fn rank_tlp(rank: u8) -> Tlp {
    RANKED.get(usize::from(rank)).map_or(Tlp::Red, |(tlp, _)| *tlp)
}


/// `multiIf` over the stored label, built from `tlp_rank`.
pub fn rank_expression() -> String {
    let arms: Vec<String> = RANKED.iter().map(|(_, name)| format!("s.`tlp` = '{name}', {}", tlp_rank(name))).collect();
    format!("multiIf({}, {RED_RANK})", arms.join(", "))
}


#[derive(Debug, Error)]
pub enum CursorError {
    #[error("the cursor is longer than {MAX_EXPORT_NEXT_BYTES} bytes")]
    TooLong,
    #[error("the cursor holds a character outside base64url")]
    Charset,
    #[error("the cursor is not base64url")]
    Base64,
    #[error("the cursor is not three parts")]
    Shape,
    #[error("the cursor date is not a decimal u32")]
    Epoch,
    #[error("the cursor holds an odd or non-hex half")]
    Hex,
    #[error("the cursor names an unknown type")]
    UnknownType,
}


/// The last row of a page: its `date_added` and the uppercase hex of its type and value, exactly as the server wrote them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cursor {
    pub date_added: u32,
    pub type_hex: String,
    pub value_hex: String,
}


fn nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'A'..=b'F' => Some(byte - b'A' + HEX_LETTER_OFFSET),
        _ => None,
    }
}


/// Uppercase hex of an even length only: lowercase, odd length and any other character are `None`.
pub fn hex_decode(text: &str) -> Option<Vec<u8>> {
    text.as_bytes()
        .chunks(PAIR)
        .map(|pair| match pair {
            [high, low] => Some((nibble(*high)? << NIBBLE_BITS) | nibble(*low)?),
            _ => None,
        })
        .collect()
}


pub fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02X}")).collect()
}


pub fn cursor_type(cursor: &Cursor) -> Result<IocType, CursorError> {
    let bytes = hex_decode(&cursor.type_hex).ok_or(CursorError::Hex)?;
    ALL_TYPES
        .iter()
        .copied()
        .find(|known| type_label(*known).as_bytes() == bytes.as_slice())
        .ok_or(CursorError::UnknownType)
}


pub fn cursor_value(cursor: &Cursor) -> Result<Vec<u8>, CursorError> {
    hex_decode(&cursor.value_hex).ok_or(CursorError::Hex)
}


/// Base64url without padding of `<date_added>:<type_hex>:<value_hex>`.
pub fn encode_cursor(cursor: &Cursor) -> String {
    URL_SAFE_NO_PAD.encode(format!("{}:{}:{}", cursor.date_added, cursor.type_hex, cursor.value_hex))
}


pub fn url_safe_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_'
}


/// A client's `next`: bounded, ASCII allowlist, three parts, an uppercase-hex pair and a known type; any refusal is a fixed variant.
pub fn decode_cursor(token: &str) -> Result<Cursor, CursorError> {
    if token.len() > MAX_EXPORT_NEXT_BYTES {
        Err(CursorError::TooLong)
    } else if !token.bytes().all(url_safe_byte) {
        Err(CursorError::Charset)
    } else {
        let bytes = URL_SAFE_NO_PAD.decode(token).map_err(|_| CursorError::Base64)?;
        let text = String::from_utf8(bytes).map_err(|_| CursorError::Shape)?;
        let parts: Vec<&str> = text.split(':').collect();
        match parts.as_slice() {
            [epoch, type_hex, value_hex] => {
                let digits_ok = !epoch.is_empty() && epoch.len() <= DECIMAL_DIGITS && epoch.bytes().all(|byte| byte.is_ascii_digit());
                let date_added = digits_ok.then(|| epoch.parse::<u32>().ok()).flatten().ok_or(CursorError::Epoch)?;
                let cursor = Cursor {
                    date_added,
                    type_hex: (*type_hex).to_owned(),
                    value_hex: (*value_hex).to_owned(),
                };
                cursor_type(&cursor)?;
                cursor_value(&cursor)?;
                Ok(cursor)
            }
            _ => Err(CursorError::Shape),
        }
    }
}


pub fn type_list(types: Option<&[IocType]>) -> Result<String, StoreError> {
    let chosen = types.unwrap_or(&ALL_TYPES);
    if chosen.is_empty() {
        Err(StoreError::Identifier("types".to_owned()))
    } else {
        Ok(chosen
            .iter()
            .map(|known| format!("'{}'", type_label(*known)))
            .collect::<Vec<String>>()
            .join(", "))
    }
}


/// The key two groups share when one is a host CIDR (`/32` of an IPv4 address, `/128` of an IPv6 one) and the other that address; any other value keys as itself.
pub const HOST_KEY: &str =
    "s.`ioc_type` IN ('ipv4', 'ipv6', 'cidr'), replaceRegexpOne(s.`value`, '^([0-9.]+)/32$|^([0-9a-f:]+)/128$', '\\\\1\\\\2'), s.`value`";


/// One page of one tenant's exportable values by `date_added`, type, value: the rank over every stored row and the host-CIDR twin, then the filters (the crate notes explain the shape).
pub fn export_page_statement(database: &str, table: &str, types: Option<&[IocType]>, added_after: bool, cursor: bool) -> Result<String, StoreError> {
    let pins = pin_clause(&scan_limits(MAX_READ_ROWS as u64 + 1), MAX_EXPORT_LIMIT as u64 + 1);
    let rank = rank_expression();
    let conditions: Vec<String> = [
        Some("`tlp_rank` <= {ceiling:UInt8}".to_owned()),
        Some("`live_checked` > 0".to_owned()),
        Some("`top_confidence` >= {min_confidence:UInt8}".to_owned()),
        Some(format!("`row_type` IN ({})", type_list(types)?)),
        added_after.then(|| "`date_added` > {added_after:UInt32}".to_owned()),
        cursor.then(|| {
            "(`date_added`, `row_type`, `row_value`) > ({after_epoch:UInt32}, unhex({after_type:String}), unhex({after_value:String}))".to_owned()
        }),
    ]
    .into_iter()
    .flatten()
    .collect();
    Ok(format!(
        "SELECT `type_hex`, `value_hex`, `utf8`, `tlp_rank`, `top_confidence`, `seen_first`, `seen_last`, `expiry`, `date_added` FROM \
         (SELECT hex(s.`ioc_type`) AS `type_hex`, hex(s.`value`) AS `value_hex`, isValidUTF8(s.`value`) AS `utf8`, s.`ioc_type` AS `row_type`, \
         s.`value` AS `row_value`, max(max({rank})) OVER (PARTITION BY s.`ioc_type` IN ('ipv4', 'ipv6', 'cidr'), if({HOST_KEY})) AS `tlp_rank`, \
         countIf(s.`checked` = 1 AND s.`expires_at` > toDateTime({{now:UInt32}})) AS `live_checked`, max(s.`confidence`) AS `top_confidence`, \
         min(s.`first_seen`) AS `seen_first`, max(s.`last_seen`) AS `seen_last`, max(s.`expires_at`) AS `expiry`, max(s.`version`) AS `date_added` \
         FROM {} AS s FINAL WHERE s.`tenant` = {{tenant:String}} GROUP BY s.`ioc_type`, s.`value`) \
         WHERE {} ORDER BY `date_added`, `row_type`, `row_value` LIMIT {{limit:UInt64}}{pins} FORMAT JSONEachRow",
        ioc_table(database, table)?,
        conditions.join(" AND ")
    ))
}


/// What the client asked for: the page size (cut to `1..=MAX_EXPORT_LIMIT`), `added_after` and the decoded `next`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PageRequest {
    pub limit: usize,
    pub added_after: Option<OffsetDateTime>,
    pub after: Option<Cursor>,
}


pub fn page_limit(request: &PageRequest) -> usize {
    request.limit.clamp(1, MAX_EXPORT_LIMIT)
}


/// Every value travels as a query parameter, never in the statement text.
pub fn export_params(tenant: &str, now: OffsetDateTime, policy: &ServedPolicy, request: &PageRequest) -> Vec<(&'static str, String)> {
    let always = vec![
        ("param_tenant", tenant.to_owned()),
        ("param_now", epoch_u32(now.unix_timestamp()).to_string()),
        ("param_ceiling", tlp_rank_of(policy.max_tlp).to_string()),
        ("param_min_confidence", policy.min_confidence.to_string()),
        ("param_limit", (page_limit(request) + 1).to_string()),
    ];
    let after = request
        .added_after
        .map(|moment| ("param_added_after", epoch_u32(moment.unix_timestamp()).to_string()));
    let keyset = request.after.iter().flat_map(|cursor| {
        [
            ("param_after_epoch", cursor.date_added.to_string()),
            ("param_after_type", cursor.type_hex.clone()),
            ("param_after_value", cursor.value_hex.clone()),
        ]
    });
    always.into_iter().chain(after).chain(keyset).collect()
}


#[derive(Debug, Deserialize)]
pub struct PageRow {
    pub type_hex: String,
    pub value_hex: String,
    pub utf8: u8,
    pub tlp_rank: u8,
    pub top_confidence: u8,
    #[serde(deserialize_with = "clickhouse_time")]
    pub seen_first: OffsetDateTime,
    #[serde(deserialize_with = "clickhouse_time")]
    pub seen_last: OffsetDateTime,
    #[serde(deserialize_with = "clickhouse_time")]
    pub expiry: OffsetDateTime,
    pub date_added: u32,
}


/// Rows left out of a page, by reason: counted for the audit or log, never in the envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ExportSkips {
    pub not_utf8: u64,
    pub too_broad: u64,
    pub not_canonical: u64,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportItem {
    pub ioc: Ioc,
    pub date_added: u32,
}


/// `next` is the last row inside the page (skipped ones included, never the probe row); `more` says a row followed it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Page {
    pub items: Vec<ExportItem>,
    pub skipped: ExportSkips,
    pub next: Option<Cursor>,
    pub more: bool,
}


#[derive(Debug, Error)]
pub enum ExportError {
    #[error(transparent)]
    Config(#[from] ExportConfigError),
    #[error("export tenant is not a valid tenant name")]
    Tenant(#[source] PgError),
    #[error(transparent)]
    Read(#[from] ReadError),
}


#[derive(Debug, Default)]
pub struct PageState {
    pub page: Page,
    pub seen: usize,
}


pub fn ioc_of(row: &PageRow, ioc_type: IocType, value: String, ceiling_tlp: Tlp) -> Ioc {
    Ioc {
        ioc_type,
        value,
        sources: Vec::new(),
        first_seen: row.seen_first,
        last_seen: row.seen_last,
        confidence: row.top_confidence,
        tlp: ceiling_tlp,
        expires_at: Some(row.expiry),
        tags: Default::default(),
    }
}


/// A row inside the page: the server's own checks are repeated, a failure is the server's abnormality; a non-UTF-8, too broad or non canonical value is counted and skipped.
pub fn serve_row(state: PageState, row: &PageRow, policy: &ServedPolicy) -> Result<PageState, ReadError> {
    let cursor = Cursor {
        date_added: row.date_added,
        type_hex: row.type_hex.clone(),
        value_hex: row.value_hex.clone(),
    };
    let ioc_type = cursor_type(&cursor).map_err(|_| ReadError::MalformedReply)?;
    let bytes = cursor_value(&cursor).map_err(|_| ReadError::MalformedReply)?;
    let allowed = policy.types.as_ref().is_none_or(|types| types.contains(&ioc_type));
    let within = row.tlp_rank <= tlp_rank_of(policy.max_tlp) && row.top_confidence >= policy.min_confidence && allowed;
    within.then_some(()).ok_or(ReadError::MalformedReply)?;
    let value = (row.utf8 == 1).then(|| String::from_utf8(bytes).ok()).flatten();
    let mut page = state.page;
    match value.map(|text| refuse_canon(ioc_type, &text).map(|()| text)) {
        None => page.skipped.not_utf8 += 1,
        Some(Err(RowError::TooBroad)) => page.skipped.too_broad += 1,
        Some(Err(_)) => page.skipped.not_canonical += 1,
        Some(Ok(text)) => page.items.push(ExportItem {
            ioc: ioc_of(row, ioc_type, text, rank_tlp(row.tlp_rank)),
            date_added: row.date_added,
        }),
    }
    page.next = Some(cursor);
    Ok(PageState { page, seen: state.seen + 1 })
}


/// The row after the last of the page proves there is more; any further row is a server abnormality.
pub fn absorb_row(state: PageState, row: &PageRow, limit: usize, policy: &ServedPolicy) -> Result<PageState, ReadError> {
    if state.seen > limit {
        Err(ReadError::TooManyRows(limit))
    } else if state.seen == limit {
        Ok(PageState {
            page: Page { more: true, ..state.page },
            seen: state.seen + 1,
        })
    } else {
        serve_row(state, row, policy)
    }
}


fn body_error(error: io::Error) -> ReadError {
    ReadError::Body(io::Error::from(error.kind()))
}


/// Every line parses or the page is a `MalformedReply`; the parse error of the peer's text is never kept.
pub fn read_page_lines(reader: &mut dyn BufRead, limit: usize, policy: &ServedPolicy) -> Result<Page, ReadError> {
    numbered_lines(reader)
        .try_fold(PageState::default(), |state, line| {
            let numbered = line.map_err(body_error)?;
            let text = numbered.text.map_err(|_| ReadError::MalformedReply)?;
            (!text.starts_with(EXCEPTION_PREFIX)).then_some(()).ok_or(ReadError::ExceptionInBody)?;
            let row = serde_json::from_str::<PageRow>(&text).map_err(|_| ReadError::MalformedReply)?;
            absorb_row(state, &row, limit, policy)
        })
        .map(|state| state.page)
}


/// The settings check, then the page, under one deadline measured by the injected `elapsed`.
pub fn export_page_timed(
    reader: &ExportReader,
    tenant: &str,
    now: OffsetDateTime,
    policy: &ServedPolicy,
    request: &PageRequest,
    elapsed: &ElapsedFn,
) -> Result<Page, ExportError> {
    validate_served_policy(policy)?;
    validate_export_reader(reader, &[])?;
    tenant_scope(tenant).map_err(ExportError::Tenant)?;
    let config = as_clickhouse(reader);
    let limit = page_limit(request);
    let statement = export_page_statement(
        &reader.database,
        &reader.table,
        policy.types.as_deref(),
        request.added_after.is_some(),
        request.after.is_some(),
    )
    .map_err(ReadError::Statement)?;
    let password = read_password(&reader.password_file)
        .map_err(LoadError::Password)
        .map_err(ReadError::Setup)?;
    let key = std::str::from_utf8(&password)
        .map_err(LoadError::PasswordEncoding)
        .map_err(ReadError::Setup)?;
    let agent = agent_for(&config).map_err(ReadError::Setup)?;
    check_profile(&agent, &config, key, remaining_of(&config, elapsed)?)?;
    let params = export_params(tenant, now, policy, request);
    let response = send_statement(&agent, &config, key, &statement, &params, remaining_of(&config, elapsed)?)?;
    let code = exception_code(response.headers());
    let refused = crate::budget::rows_error(code, limit + 1);
    refused.map_or(Ok(()), Err)?;
    classify_reply(response.status(), code).map_or(Ok(()), |class| Err(ReadError::Refused(class)))?;
    let mut body = BufReader::new(response.into_body().into_reader().take(MAX_EXPORT_REPLY_BYTES + 1));
    let page = read_page_lines(&mut body, limit, policy);
    if body.get_ref().limit() == 0 {
        Err(ExportError::Read(ReadError::TooManyBytes(MAX_EXPORT_REPLY_BYTES)))
    } else {
        page.map_err(ExportError::Read)
    }
}


pub fn export_page(
    reader: &ExportReader,
    tenant: &str,
    now: OffsetDateTime,
    policy: &ServedPolicy,
    request: &PageRequest,
) -> Result<Page, ExportError> {
    let started = Instant::now();
    export_page_timed(reader, tenant, now, policy, request, &|| started.elapsed())
}
