use crate::api_model::{
    IocBackend, IocFailure, IocItem, IocKeyset, IocPage, IocPageView, IocQueryError, IocRequest, IocSetupError, IocSkips, IocState, IocView,
};
use crate::config::feed_name_ok;
use crate::export::type_label;
use crate::export_config::{as_clickhouse, validate_export_reader, ExportReader};
use crate::export_page::{hex_decode, hex_encode, rank_expression, type_list, url_safe_byte, ALL_TYPES, RANKED, RED_RANK};
use crate::limits::{MAX_CONFIDENCE, MAX_EXPORT_LIMIT, MAX_EXPORT_NEXT_BYTES, MAX_EXPORT_REPLY_BYTES, MAX_READ_ROWS, MAX_URL_BYTES};
use crate::lines::numbered_lines;
use crate::load::{agent_for, LoadError};
use crate::model::IocType;
use crate::read::{check_profile, clickhouse_time, refuse_canon, remaining_of, send_statement, ReadError, RowError, EXCEPTION_PREFIX};
use crate::store::{epoch_u32, ioc_table, scan_limits, StoreError, LEGACY_FEED_PREFIX, WINNER_KEY};
use crate::types::{ElapsedFn, IocReadFn};
use axum::extract::RawQuery;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Extension, Json, Router};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use core_api::failure::error_parts;
use core_api::model::{ApiError, ApiIdentity, ErrorBody, ErrorDetail, Requirement, Rule};
use core_api::routes::route_key;
use core_api::types::AccessTable;
use core_auth::rbac::PERMISSION_ALERTS_READ;
use core_pg::password::read_password;
use core_pg::scope::{tenant_of, tenant_scope};
use serde::Deserialize;
use siem_ingest::clickhouse::{classify_reply, exception_code};
use siem_ingest::reader_profile::pin_clause;
use std::collections::BTreeMap;
use std::io::{self, BufRead, BufReader, Read};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use tokio::sync::Semaphore;
use url::form_urlencoded;
use utoipa::openapi::OpenApi as OpenApiDocument;
use utoipa::OpenApi;


pub const IOC_PATH: &str = "/intel/iocs";


pub const DEFAULT_IOC_LIMIT: usize = 100;


pub const MAX_IOC_QUERY_BYTES: usize = 8_448;


pub const MAX_IOC_QUERY_PAIRS: usize = 3;


/// Concurrent blocking reads the whole route admits; one more is a fixed 503.
pub const MAX_IOC_READS: usize = 8;


pub const KEY_LIMIT: &str = "limit";


pub const KEY_CURSOR: &str = "cursor";


pub const KEY_KIND: &str = "kind";


pub const CURSOR_SEPARATOR: char = ':';


pub const NOT_CONFIGURED_CODE: &str = "intel_not_configured";


pub const BUSY_CODE: &str = "intel_busy";


pub const UNAVAILABLE_CODE: &str = "intel_unavailable";


pub const SCAN_CAP_CODE: &str = "intel_scan_cap";


pub const MALFORMED_CODE: &str = "intel_malformed";


#[derive(Default)]
pub struct Fields {
    pub limit: Option<String>,
    pub cursor: Option<String>,
    pub kind: Option<String>,
}


pub fn take_once(slot: &mut Option<String>, value: &str) -> Result<(), IocQueryError> {
    if slot.is_some() {
        Err(IocQueryError::Repeated)
    } else {
        *slot = Some(value.to_owned());
        Ok(())
    }
}


/// `limit` as digits only, 1 to `MAX_EXPORT_LIMIT`, default `DEFAULT_IOC_LIMIT`.
pub fn parse_limit(text: Option<&str>) -> Result<usize, IocQueryError> {
    text.map_or(Ok(DEFAULT_IOC_LIMIT), |figures| {
        figures
            .bytes()
            .all(|byte| byte.is_ascii_digit())
            .then(|| figures.parse::<usize>().ok())
            .flatten()
            .filter(|size| (1..=MAX_EXPORT_LIMIT).contains(size))
            .ok_or(IocQueryError::Limit)
    })
}


pub fn parse_kind(text: &str) -> Result<IocType, IocQueryError> {
    ALL_TYPES
        .iter()
        .copied()
        .find(|known| type_label(*known) == text)
        .ok_or(IocQueryError::Kind)
}


pub fn type_of_hex(text: &str) -> Option<IocType> {
    let bytes = hex_decode(text)?;
    ALL_TYPES.iter().copied().find(|known| type_label(*known).as_bytes() == bytes.as_slice())
}


/// Base64url without padding of `<type_hex>:<value_hex>`: the tenant is never part of it.
pub fn encode_cursor(keyset: &IocKeyset) -> String {
    URL_SAFE_NO_PAD.encode(format!(
        "{}{CURSOR_SEPARATOR}{}",
        hex_encode(type_label(keyset.ioc_type).as_bytes()),
        keyset.value_hex
    ))
}


/// Bounded, an ASCII allowlist before the decode, a known type and an uppercase-hex value; any refusal is one fixed variant.
pub fn decode_cursor(token: &str) -> Result<IocKeyset, IocQueryError> {
    (token.len() <= MAX_EXPORT_NEXT_BYTES).then_some(()).ok_or(IocQueryError::Cursor)?;
    token.bytes().all(url_safe_byte).then_some(()).ok_or(IocQueryError::CursorCharset)?;
    let bytes = URL_SAFE_NO_PAD.decode(token).map_err(|_| IocQueryError::Cursor)?;
    let text = String::from_utf8(bytes).map_err(|_| IocQueryError::Cursor)?;
    let (type_hex, value_hex) = text.split_once(CURSOR_SEPARATOR).ok_or(IocQueryError::Cursor)?;
    let ioc_type = type_of_hex(type_hex).ok_or(IocQueryError::Cursor)?;
    hex_decode(value_hex).ok_or(IocQueryError::Cursor)?;
    Ok(IocKeyset {
        ioc_type,
        value_hex: value_hex.to_owned(),
    })
}


/// The raw query, bounded in size and pair count before any decoding; only `limit`, `cursor` and `kind`, each once.
pub fn parse_query(raw: Option<&str>) -> Result<IocRequest, IocQueryError> {
    let text = raw.unwrap_or("");
    let sized = text.len() <= MAX_IOC_QUERY_BYTES && text.split('&').count() <= MAX_IOC_QUERY_PAIRS;
    sized.then_some(()).ok_or(IocQueryError::Shape)?;
    let mut fields = Fields::default();
    form_urlencoded::parse(text.as_bytes()).try_for_each(|(key, value)| match key.as_ref() {
        KEY_LIMIT => take_once(&mut fields.limit, &value),
        KEY_CURSOR => take_once(&mut fields.cursor, &value),
        KEY_KIND => take_once(&mut fields.kind, &value),
        _ => Err(IocQueryError::Key),
    })?;
    Ok(IocRequest {
        limit: parse_limit(fields.limit.as_deref())?,
        kind: fields.kind.as_deref().map(parse_kind).transpose()?,
        after: fields.cursor.as_deref().map(decode_cursor).transpose()?,
    })
}


/// One page of one tenant's live, checked IOCs by type then value (the prefix of the table key after the tenant), one more row than asked.
pub fn ioc_page_statement(database: &str, table: &str, kind: Option<IocType>, after: bool, page: usize) -> Result<String, StoreError> {
    let pins = pin_clause(&scan_limits(MAX_READ_ROWS as u64 + 1), page as u64 + 1);
    let rank = rank_expression();
    let kinds = type_list(kind.as_ref().map(std::slice::from_ref))?;
    let keyset = if after {
        " AND (s.`ioc_type`, s.`value`) > ({after_type:String}, unhex({after_value:String}))"
    } else {
        ""
    };
    Ok(format!(
        "SELECT hex(`row_type`) AS `type_hex`, hex(`row_value`) AS `value_hex`, isValidUTF8(`row_value`) AS `utf8`, `top_rank`, `top_confidence`, \
         `winner`, `seen_first`, `seen_last`, `expiry` FROM (SELECT s.`ioc_type` AS `row_type`, s.`value` AS `row_value`, max({rank}) AS `top_rank`, \
         max(s.`confidence`) AS `top_confidence`, argMin(s.`feed`, {WINNER_KEY}) AS `winner`, min(s.`first_seen`) AS `seen_first`, \
         max(s.`last_seen`) AS `seen_last`, max(s.`expires_at`) AS `expiry` FROM {} AS s FINAL WHERE s.`tenant` = {{tenant:String}} \
         AND s.`ioc_type` IN ({kinds}) AND s.`expires_at` > toDateTime({{now:UInt32}}) AND length(s.`value`) <= {MAX_URL_BYTES}{keyset} \
         GROUP BY s.`ioc_type`, s.`value` HAVING max(s.`checked`) = 1) ORDER BY `row_type`, `row_value` LIMIT {{limit:UInt64}}{pins} FORMAT JSONEachRow",
        ioc_table(database, table)?
    ))
}


/// Every value travels as a query parameter, never in the statement text.
pub fn ioc_params(tenant: &str, now: OffsetDateTime, request: &IocRequest) -> Vec<(&'static str, String)> {
    let always = vec![
        ("param_tenant", tenant.to_owned()),
        ("param_now", epoch_u32(now.unix_timestamp()).to_string()),
        ("param_limit", (request.limit + 1).to_string()),
    ];
    let keyset = request.after.iter().flat_map(|after| {
        [
            ("param_after_type", type_label(after.ioc_type).to_owned()),
            ("param_after_value", after.value_hex.clone()),
        ]
    });
    always.into_iter().chain(keyset).collect()
}


#[derive(Debug, Deserialize)]
pub struct IocRow {
    pub type_hex: String,
    pub value_hex: String,
    pub utf8: u8,
    pub top_rank: u8,
    pub top_confidence: u8,
    pub winner: String,
    #[serde(deserialize_with = "clickhouse_time")]
    pub seen_first: OffsetDateTime,
    #[serde(deserialize_with = "clickhouse_time")]
    pub seen_last: OffsetDateTime,
    #[serde(deserialize_with = "clickhouse_time")]
    pub expiry: OffsetDateTime,
}


/// The winner feed as stored, only when it is a feed name (or `legacy:` and one); any other text is withheld.
pub fn feed_label(winner: &str) -> Option<String> {
    let name = winner.strip_prefix(LEGACY_FEED_PREFIX).unwrap_or(winner);
    (!name.is_empty() && feed_name_ok(name)).then(|| winner.to_owned())
}


/// A row inside the page: the server's own checks are repeated, a failure is the server's abnormality; a non-UTF-8, too broad or non canonical value is counted and skipped.
pub fn serve_ioc_row(state: IocState, row: &IocRow, request: &IocRequest) -> Result<IocState, ReadError> {
    let ioc_type = type_of_hex(&row.type_hex).ok_or(ReadError::MalformedReply)?;
    let bytes = hex_decode(&row.value_hex).ok_or(ReadError::MalformedReply)?;
    let sound = request.kind.is_none_or(|kind| kind == ioc_type) && row.top_rank <= RED_RANK && row.top_confidence <= MAX_CONFIDENCE;
    sound.then_some(()).ok_or(ReadError::MalformedReply)?;
    let value = (row.utf8 == 1).then(|| String::from_utf8(bytes).ok()).flatten();
    let feed = feed_label(&row.winner);
    let mut page = state.page;
    match value.map(|text| refuse_canon(ioc_type, &text).map(|()| text)) {
        None => page.skipped.not_utf8 += 1,
        Some(Err(RowError::TooBroad)) => page.skipped.too_broad += 1,
        Some(Err(_)) => page.skipped.not_canonical += 1,
        Some(Ok(text)) => {
            page.skipped.unnamed_feed += u64::from(feed.is_none());
            page.items.push(IocItem {
                ioc_type,
                value: text,
                tlp_rank: row.top_rank,
                confidence: row.top_confidence,
                feed,
                first_seen: row.seen_first,
                last_seen: row.seen_last,
                expires_at: row.expiry,
            });
        }
    }
    page.next = Some(IocKeyset {
        ioc_type,
        value_hex: row.value_hex.clone(),
    });
    Ok(IocState { page, seen: state.seen + 1 })
}


/// The row after the last of the page proves there is more; any further row is a server abnormality.
pub fn absorb_ioc_row(state: IocState, row: &IocRow, request: &IocRequest) -> Result<IocState, ReadError> {
    if state.seen > request.limit {
        Err(ReadError::TooManyRows(request.limit))
    } else if state.seen == request.limit {
        Ok(IocState {
            page: IocPage { more: true, ..state.page },
            seen: state.seen + 1,
        })
    } else {
        serve_ioc_row(state, row, request)
    }
}


pub fn body_error(error: io::Error) -> ReadError {
    ReadError::Body(io::Error::from(error.kind()))
}


/// Every line parses or the page is a `MalformedReply`; the parse error of the peer's text is never kept.
pub fn read_ioc_lines(reader: &mut dyn BufRead, request: &IocRequest) -> Result<IocPage, ReadError> {
    numbered_lines(reader)
        .try_fold(IocState::default(), |state, line| {
            let numbered = line.map_err(body_error)?;
            let text = numbered.text.map_err(|_| ReadError::MalformedReply)?;
            (!text.starts_with(EXCEPTION_PREFIX)).then_some(()).ok_or(ReadError::ExceptionInBody)?;
            let row = serde_json::from_str::<IocRow>(&text).map_err(|_| ReadError::MalformedReply)?;
            absorb_ioc_row(state, &row, request)
        })
        .map(|state| state.page)
}


/// The settings check, then the page, under one deadline measured by the injected `elapsed`; the reply is read through a byte cap.
pub fn ioc_page_timed(
    reader: &ExportReader,
    tenant: &str,
    now: OffsetDateTime,
    request: &IocRequest,
    elapsed: &ElapsedFn,
) -> Result<IocPage, ReadError> {
    let config = as_clickhouse(reader);
    let statement = ioc_page_statement(&reader.database, &reader.table, request.kind, request.after.is_some(), request.limit)?;
    let password = read_password(&reader.password_file).map_err(LoadError::Password)?;
    let key = std::str::from_utf8(&password).map_err(LoadError::PasswordEncoding)?;
    let agent = agent_for(&config)?;
    check_profile(&agent, &config, key, remaining_of(&config, elapsed)?)?;
    let params = ioc_params(tenant, now, request);
    let response = send_statement(&agent, &config, key, &statement, &params, remaining_of(&config, elapsed)?)?;
    let code = exception_code(response.headers());
    let refused = crate::budget::rows_error(code, request.limit + 1);
    refused.map_or(Ok(()), Err)?;
    classify_reply(response.status(), code).map_or(Ok(()), |class| Err(ReadError::Refused(class)))?;
    let mut body = BufReader::new(response.into_body().into_reader().take(MAX_EXPORT_REPLY_BYTES + 1));
    let page = read_ioc_lines(&mut body, request);
    if body.get_ref().limit() == 0 {
        Err(ReadError::TooManyBytes(MAX_EXPORT_REPLY_BYTES))
    } else {
        page
    }
}


/// The production `IocReadFn`.
pub fn ioc_page(reader: &ExportReader, tenant: &str, now: OffsetDateTime, request: &IocRequest) -> Result<IocPage, ReadError> {
    let started = Instant::now();
    ioc_page_timed(reader, tenant, now, request, &|| started.elapsed())
}


pub fn tlp_name(rank: u8) -> &'static str {
    RANKED.get(usize::from(rank)).map_or("red", |(_, name)| name)
}


pub fn time_text(moment: OffsetDateTime) -> Result<String, ReadError> {
    moment.format(&Rfc3339).map_err(|_| ReadError::MalformedReply)
}


/// A time RFC 3339 cannot write makes the page a `MalformedReply`, never a half-written row.
pub fn view_of(item: &IocItem) -> Result<IocView, ReadError> {
    Ok(IocView {
        ioc_type: type_label(item.ioc_type).to_owned(),
        value: item.value.clone(),
        tlp: tlp_name(item.tlp_rank).to_owned(),
        confidence: item.confidence,
        feed: item.feed.clone(),
        first_seen: time_text(item.first_seen)?,
        last_seen: time_text(item.last_seen)?,
        expires_at: time_text(item.expires_at)?,
    })
}


pub fn page_view(page: &IocPage) -> Result<IocPageView, ReadError> {
    Ok(IocPageView {
        items: page.items.iter().map(view_of).collect::<Result<Vec<IocView>, ReadError>>()?,
        skipped: page.skipped,
        next_cursor: page.more.then(|| page.next.as_ref().map(encode_cursor)).flatten(),
    })
}


/// The readers by tenant name: each name a customer tenant, each reader valid and none of the loader users; start-only.
pub fn ioc_readers(readers: BTreeMap<String, ExportReader>, loader_users: &[&str]) -> Result<BTreeMap<String, Arc<ExportReader>>, IocSetupError> {
    readers
        .into_iter()
        .map(|(tenant, reader)| {
            tenant_scope(&tenant).map_err(IocSetupError::Tenant)?;
            validate_export_reader(&reader, loader_users).map_err(IocSetupError::Reader)?;
            Ok((tenant, Arc::new(reader)))
        })
        .collect()
}


pub fn ioc_backend(
    readers: BTreeMap<String, ExportReader>,
    loader_users: &[&str],
    read: IocReadFn,
    permits: usize,
) -> Result<IocBackend, IocSetupError> {
    Ok(IocBackend {
        readers: Arc::new(ioc_readers(readers, loader_users)?),
        read,
        permits: Arc::new(Semaphore::new(permits)),
        busy: Arc::new(AtomicU64::new(0)),
    })
}


/// The tenant is the one of the identity snapshot core-api admitted the request under; it picks the reader and is the bound `tenant` parameter, nothing from the request does.
pub async fn iocs_flow(identity: &ApiIdentity, backend: &IocBackend, raw: Option<&str>) -> Result<Response, IocFailure> {
    let request = parse_query(raw).map_err(IocFailure::Query)?;
    let scope = tenant_scope(&identity.tenant).map_err(|_| IocFailure::Tenant)?;
    let tenant = tenant_of(&scope).to_owned();
    let reader = backend.readers.get(&tenant).map(Arc::clone).ok_or(IocFailure::NotConfigured)?;
    let permit = Arc::clone(&backend.permits).try_acquire_owned().map_err(|_| {
        let refused = backend.busy.fetch_add(1, Ordering::Relaxed) + 1;
        tracing::warn!(refused, "intel ioc reads refused as busy");
        IocFailure::Busy
    })?;
    let read = backend.read;
    let now = OffsetDateTime::now_utc();
    let handle = tokio::task::spawn_blocking(move || {
        let outcome = read(&reader, &tenant, now, &request);
        drop(permit);
        outcome
    });
    let page = handle.await.map_err(|_| IocFailure::Join)?.map_err(IocFailure::Read)?;
    let view = page_view(&page).map_err(IocFailure::Read)?;
    Ok(Json(view).into_response())
}


/// Status, code, message and the logged category: a store error never reaches any of them.
pub fn failure_parts(failure: &IocFailure) -> (StatusCode, &'static str, &'static str, &'static str) {
    let (bad_status, bad_code, bad_message) = error_parts(&ApiError::BadRequest);
    let (internal_status, internal_code, internal_message) = error_parts(&ApiError::Internal);
    match failure {
        IocFailure::Query(_) => (bad_status, bad_code, bad_message, "query"),
        IocFailure::Tenant => (internal_status, internal_code, internal_message, "tenant"),
        IocFailure::NotConfigured => (
            StatusCode::NOT_FOUND,
            NOT_CONFIGURED_CODE,
            "no IOC reader is configured for this tenant",
            "not_configured",
        ),
        IocFailure::Busy => (StatusCode::SERVICE_UNAVAILABLE, BUSY_CODE, "the IOC reader is busy, retry later", "busy"),
        IocFailure::Join => (StatusCode::SERVICE_UNAVAILABLE, UNAVAILABLE_CODE, "the IOC store is unavailable", "task"),
        IocFailure::Read(ReadError::ScanCapHit(_)) => (
            StatusCode::SERVICE_UNAVAILABLE,
            SCAN_CAP_CODE,
            "the tenant holds too many IOC rows to list",
            "scan_cap",
        ),
        IocFailure::Read(ReadError::MalformedReply | ReadError::ExceptionInBody | ReadError::TooManyRows(_) | ReadError::TooManyBytes(_)) => (
            StatusCode::BAD_GATEWAY,
            MALFORMED_CODE,
            "the IOC store gave an unusable reply",
            "malformed",
        ),
        IocFailure::Read(_) => (StatusCode::SERVICE_UNAVAILABLE, UNAVAILABLE_CODE, "the IOC store is unavailable", "store"),
    }
}


pub fn failure_response(failure: &IocFailure) -> Response {
    let (status, code, message, category) = failure_parts(failure);
    tracing::warn!(category, "intel ioc read failed");
    let body = ErrorBody {
        error: ErrorDetail {
            code: code.to_owned(),
            message: message.to_owned(),
        },
    };
    (status, Json(body)).into_response()
}


#[utoipa::path(
    get,
    path = "/intel/iocs",
    params(
        ("limit" = Option<usize>, Query, description = "Page size, digits only"),
        ("cursor" = Option<String>, Query, description = "The next_cursor of the previous page"),
        ("kind" = Option<String>, Query, description = "One IOC type")
    ),
    security(("bearer" = [])),
    responses(
        (status = 200, description = "One page of the tenant's live IOCs", body = IocPageView),
        (status = 400, description = "Invalid query", body = ErrorBody),
        (status = 401, description = "No valid session", body = ErrorBody),
        (status = 403, description = "Permission denied", body = ErrorBody),
        (status = 404, description = "No IOC reader is configured for this tenant", body = ErrorBody),
        (status = 502, description = "The IOC store gave an unusable reply", body = ErrorBody),
        (status = 503, description = "The IOC reader is busy or the store is unavailable", body = ErrorBody)
    )
)]
pub async fn iocs_endpoint(
    Extension(identity): Extension<Arc<ApiIdentity>>,
    Extension(backend): Extension<IocBackend>,
    RawQuery(raw): RawQuery,
) -> Response {
    iocs_flow(&identity, &backend, raw.as_deref())
        .await
        .unwrap_or_else(|failure| failure_response(&failure))
}


#[derive(OpenApi)]
#[openapi(paths(iocs_endpoint), components(schemas(IocPageView, IocView, IocSkips, ErrorBody)))]
pub struct IntelDoc;


pub fn intel_document() -> OpenApiDocument {
    IntelDoc::openapi()
}


pub fn intel_router<State: Clone + Send + Sync + 'static>(backend: IocBackend) -> Router<State> {
    Router::new().route(IOC_PATH, get(iocs_endpoint)).layer(Extension(backend))
}


/// `alerts.read`: the roles that already see every TLP in retro alerts.
pub fn intel_access() -> AccessTable {
    [(
        route_key("GET", IOC_PATH),
        Rule {
            requirement: Requirement::Permission(PERMISSION_ALERTS_READ.to_owned()),
            sensitive: false,
        },
    )]
    .into_iter()
    .collect()
}
