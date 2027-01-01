//! `GET /sbom/diff`: the diff of two stored, signed SBOM versions of one artefact, over an injected backend.

use crate::api_model::{
    ChangeView, CleanText, FailureParts, Gaps, ItemView, Refusal, SbomBackend, SbomFailure, SbomQuery, SbomQueryError, SbomQueryParams, SbomReply,
    SideView, TenantGuard, Truncated,
};
use crate::error::{SigningError, StoreError};
use crate::limits::{HTTP_NOT_FOUND, KEY_ID_FIELD};
use crate::model::{DiffReport, DocumentMeta, SideCounts, VersionChange, VersionSet};
use crate::types::TenantsInFlight;
use axum::extract::RawQuery;
use axum::http::header::RETRY_AFTER;
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Extension, Json, Router};
use core_api::failure::error_parts;
use core_api::model::{ApiError, ApiIdentity, ErrorBody, ErrorDetail, Requirement, Rule};
use core_api::routes::route_key;
use core_api::types::AccessTable;
use core_auth::rbac::PERMISSION_CMDB_READ;
use core_pg::scope::{tenant_of, tenant_scope, TenantScope};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use tokio::sync::Semaphore;
use utoipa::openapi::OpenApi as OpenApiDocument;
use utoipa::OpenApi;


pub const SBOM_PATH: &str = "/sbom/diff";


/// Concurrent diffs the whole route admits: each holds two documents of up to `max_bytes` in memory.
pub const MAX_SBOM_READS: usize = 2;


pub const MAX_QUERY_BYTES: usize = 256;


pub const MAX_ARTEFACT_BYTES: usize = 64;


pub const MAX_VERSION_DIGITS: usize = 10;


pub const DECIMAL_BASE: u64 = 10;


pub const ZERO_DIGIT: u8 = b'0';


pub const MAX_DIFF_ITEMS: usize = 500;


pub const MAX_ITEM_VERSIONS: usize = 16;


pub const MAX_REPLY_TEXT_BYTES: usize = 256;


pub const MAX_REPLY_BYTES: usize = 2_097_152;


/// Room kept for everything that is not a list item: the envelope, the counters and the gaps.
pub const REPLY_RESERVE: usize = 8_192;


/// The serialised size of an item's field names, counters and separators, over-estimated.
pub const ITEM_OVERHEAD: usize = 256;


/// A string costs at most twice its bytes once escaped (control characters are replaced before), plus quotes and a comma.
pub const ESCAPE_FACTOR: usize = 2;


pub const STRING_FRAME: usize = 3;


pub const CUT_MARKER: &str = "\u{2026}[cut]";


pub const REPLACEMENT: char = '\u{fffd}';


pub const RETRY_AFTER_SECONDS: &str = "1";


pub const KEY_ARTEFACT: &str = "artefact";


pub const KEY_OLD: &str = "old";


pub const KEY_NEW: &str = "new";


pub const BUSY_CODE: &str = "busy";


pub const NOT_FOUND_CODE: &str = "version_not_found";


pub const UNAVAILABLE_CODE: &str = "store_unavailable";


pub const SIGNATURE_CODE: &str = "signature_refused";


pub const TOO_LARGE_CODE: &str = "document_too_large";


pub const UNUSABLE_CODE: &str = "document_unusable";


#[derive(Default)]
pub struct Fields {
    pub artefact: Option<String>,
    pub old: Option<String>,
    pub new: Option<String>,
}


#[derive(OpenApi)]
#[openapi(paths(sbom_endpoint), components(schemas(SbomReply, ItemView, ChangeView)))]
pub struct SbomDoc;


/// Releases the tenant's slot when the read ends, however it ends.
impl Drop for TenantGuard {
    fn drop(&mut self) {
        self.tenants.lock().unwrap_or_else(PoisonError::into_inner).remove(&self.tenant);
    }
}


pub fn is_query_byte(byte: &u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'=' | b'&' | b'-')
}


pub fn take_once(slot: &mut Option<String>, key: &'static str, value: &str) -> Result<(), SbomQueryError> {
    if slot.is_some() {
        Err(SbomQueryError::Repeated(key))
    } else {
        *slot = Some(value.to_owned());
        Ok(())
    }
}


pub fn take_pair(fields: &mut Fields, pair: &str) -> Result<(), SbomQueryError> {
    let (key, value) = pair.split_once('=').filter(|(_, found)| !found.is_empty()).ok_or(SbomQueryError::Pair)?;
    match key {
        KEY_ARTEFACT => take_once(&mut fields.artefact, KEY_ARTEFACT, value),
        KEY_OLD => take_once(&mut fields.old, KEY_OLD, value),
        KEY_NEW => take_once(&mut fields.new, KEY_NEW, value),
        _ => Err(SbomQueryError::UnknownKey),
    }
}


/// One ASCII name, starting with a letter or digit, without `..`.
pub fn check_artefact(text: &str) -> Result<(), SbomQueryError> {
    let first_ok = text.bytes().next().is_some_and(|byte| byte.is_ascii_alphanumeric());
    let rest_ok = text
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'));
    let sized = text.len() <= MAX_ARTEFACT_BYTES;
    (first_ok && rest_ok && sized && !text.contains(".."))
        .then_some(())
        .ok_or(SbomQueryError::Invalid(KEY_ARTEFACT))
}


/// A canonical positive decimal of at most ten digits.
pub fn parse_version(text: &str, key: &'static str) -> Result<u64, SbomQueryError> {
    let digits = text.bytes().all(|byte| byte.is_ascii_digit());
    let canonical = !text.is_empty() && !text.starts_with('0') && text.len() <= MAX_VERSION_DIGITS;
    (digits && canonical).then_some(()).ok_or(SbomQueryError::Invalid(key)).map(|()| {
        text.bytes()
            .fold(u64::MIN, |total, byte| total * DECIMAL_BASE + u64::from(byte - ZERO_DIGIT))
    })
}


/// The raw query only, never decoded: a byte allowlist before any split, exactly three keys, each once.
pub fn parse_query(raw: Option<&str>) -> Result<SbomQuery, SbomQueryError> {
    let text = raw.unwrap_or("");
    (text.len() <= MAX_QUERY_BYTES && text.bytes().all(|byte| is_query_byte(&byte)))
        .then_some(())
        .ok_or(SbomQueryError::Shape)?;
    let mut fields = Fields::default();
    text.split('&').try_for_each(|pair| take_pair(&mut fields, pair))?;
    let artefact = fields.artefact.ok_or(SbomQueryError::Missing(KEY_ARTEFACT))?;
    let old_text = fields.old.ok_or(SbomQueryError::Missing(KEY_OLD))?;
    let new_text = fields.new.ok_or(SbomQueryError::Missing(KEY_NEW))?;
    check_artefact(&artefact)?;
    let old = parse_version(&old_text, KEY_OLD)?;
    let new = parse_version(&new_text, KEY_NEW)?;
    (old < new).then_some(()).ok_or(SbomQueryError::Order)?;
    Ok(SbomQuery { artefact, old, new })
}


pub fn is_hostile(character: char) -> bool {
    visible_text::is_invisible(character)
}


/// Hostile characters become U+FFFD and are counted, then the text is cut to `MAX_REPLY_TEXT_BYTES` on a character boundary with a marker.
pub fn clean_text(text: &str) -> CleanText {
    let replaced = text.chars().filter(|character| is_hostile(*character)).count();
    let swapped: String = text
        .chars()
        .map(|character| if is_hostile(character) { REPLACEMENT } else { character })
        .collect();
    let end = swapped
        .char_indices()
        .map(|(start, character)| start + character.len_utf8())
        .take_while(|end| *end <= MAX_REPLY_TEXT_BYTES)
        .last()
        .unwrap_or(0);
    let cut = swapped.len() > MAX_REPLY_TEXT_BYTES;
    let marker = if cut { CUT_MARKER } else { "" };
    CleanText {
        text: format!("{}{marker}", swapped.get(..end).unwrap_or("")),
        replaced,
        cut,
    }
}


/// The first `MAX_ITEM_VERSIONS` versions, cleaned, and how many were left out.
pub fn clean_versions(versions: &[String]) -> (Vec<CleanText>, usize) {
    let kept: Vec<CleanText> = versions.iter().take(MAX_ITEM_VERSIONS).map(|version| clean_text(version)).collect();
    let omitted = versions.len().saturating_sub(kept.len());
    (kept, omitted)
}


/// How many of the texts were cut and how many characters were replaced in all of them.
pub fn tally(texts: &[&CleanText]) -> (usize, usize) {
    (
        texts.iter().filter(|found| found.cut).count(),
        texts.iter().map(|found| found.replaced).sum(),
    )
}


pub fn plain(texts: &[CleanText]) -> Vec<String> {
    texts.iter().map(|found| found.text.clone()).collect()
}


pub fn item_view(set: &VersionSet) -> ItemView {
    let key = clean_text(&set.key);
    let (versions, omitted) = clean_versions(&set.versions);
    let all: Vec<&CleanText> = std::iter::once(&key).chain(versions.iter()).collect();
    let (cut, replaced) = tally(&all);
    ItemView {
        key: key.text.clone(),
        versions: plain(&versions),
        omitted_versions: omitted,
        cut,
        replaced,
    }
}


pub fn change_view(change: &VersionChange) -> ChangeView {
    let key = clean_text(&change.key);
    let (old_versions, old_omitted) = clean_versions(&change.old_versions);
    let (new_versions, new_omitted) = clean_versions(&change.new_versions);
    let all: Vec<&CleanText> = std::iter::once(&key).chain(old_versions.iter()).chain(new_versions.iter()).collect();
    let (cut, replaced) = tally(&all);
    ChangeView {
        key: key.text.clone(),
        old_versions: plain(&old_versions),
        new_versions: plain(&new_versions),
        omitted_versions: old_omitted + new_omitted,
        cut,
        replaced,
    }
}


pub fn text_cost(text: &str) -> usize {
    text.len() * ESCAPE_FACTOR + STRING_FRAME
}


pub fn strings_cost(texts: &[String]) -> usize {
    texts.iter().map(|text| text_cost(text)).sum()
}


pub fn item_cost(item: &ItemView) -> usize {
    ITEM_OVERHEAD + text_cost(&item.key) + strings_cost(&item.versions)
}


pub fn change_cost(change: &ChangeView) -> usize {
    ITEM_OVERHEAD + text_cost(&change.key) + strings_cost(&change.old_versions) + strings_cost(&change.new_versions)
}


/// Keeps items while they fit the remaining budget; the first that does not fit ends the list.
pub fn fit<Item>(items: Vec<Item>, cost: fn(&Item) -> usize, budget: &mut usize) -> Vec<Item> {
    items
        .into_iter()
        .take_while(|item| {
            let price = cost(item);
            let fits = price <= *budget;
            if fits {
                *budget -= price;
            }
            fits
        })
        .collect()
}


pub fn side_view(counts: &SideCounts) -> SideView {
    SideView {
        components: counts.components,
        skipped: counts.skipped,
        bad_purls: counts.bad_purls,
        unmapped: counts.unmapped,
        extra_purls: counts.extra_purls,
    }
}


/// Each list is cut at `MAX_DIFF_ITEMS`, then at the reply budget; every omitted item is counted in `truncated`.
pub fn reply_of(query: &SbomQuery, report: &DiffReport) -> SbomReply {
    let mut budget = MAX_REPLY_BYTES - REPLY_RESERVE;
    let added = fit(
        report.diff.added.iter().take(MAX_DIFF_ITEMS).map(item_view).collect(),
        item_cost,
        &mut budget,
    );
    let removed = fit(
        report.diff.removed.iter().take(MAX_DIFF_ITEMS).map(item_view).collect(),
        item_cost,
        &mut budget,
    );
    let changed = fit(
        report.diff.changed.iter().take(MAX_DIFF_ITEMS).map(change_view).collect(),
        change_cost,
        &mut budget,
    );
    SbomReply {
        artefact: query.artefact.clone(),
        old: query.old,
        new: query.new,
        truncated: Truncated {
            added: report.diff.added.len().saturating_sub(added.len()),
            removed: report.diff.removed.len().saturating_sub(removed.len()),
            changed: report.diff.changed.len().saturating_sub(changed.len()),
        },
        gaps: Gaps {
            old: side_view(&report.old),
            new: side_view(&report.new),
        },
        added,
        removed,
        changed,
    }
}


/// One exhaustive match over every signing error.
pub fn signing_refusal(error: &SigningError) -> Refusal {
    match error {
        SigningError::TooLarge { .. } => Refusal::TooLarge,
        SigningError::UnknownKey | SigningError::KeyRevoked | SigningError::KeyOutsideValidity | SigningError::BadSignature => {
            Refusal::SignatureRefused
        }
        SigningError::Sbom(_) => Refusal::Unusable,
        SigningError::Signer(_)
        | SigningError::VersionNotIncreasing { .. }
        | SigningError::KeyIo(_)
        | SigningError::KeyFile(_)
        | SigningError::KeyNotPrivate(_)
        | SigningError::KeyTooLarge
        | SigningError::KeyNotRegular
        | SigningError::KeyWrongOwner
        | SigningError::KeyHex(_)
        | SigningError::KeyUnsupported
        | SigningError::KeyLength
        | SigningError::KeySeed(_)
        | SigningError::Diff(_) => Refusal::Internal,
    }
}


/// One exhaustive match over every store error: the category only is kept, never the error or its source.
pub fn refusal_of(error: &StoreError) -> Refusal {
    match error {
        StoreError::Status(HTTP_NOT_FOUND) => Refusal::NotFound,
        StoreError::Status(_) | StoreError::Transport(_) => Refusal::Unavailable,
        StoreError::BadSignatureObject | StoreError::SignatureText(_) | StoreError::SignatureHex(_) | StoreError::InvalidName(KEY_ID_FIELD) => {
            Refusal::SignatureRefused
        }
        StoreError::TooLarge { .. } => Refusal::TooLarge,
        StoreError::Signing(inner) => signing_refusal(inner),
        StoreError::InvalidName(_)
        | StoreError::OutsideScope
        | StoreError::Settings(_)
        | StoreError::Bucket(_)
        | StoreError::BadCredential
        | StoreError::CaTooLarge
        | StoreError::Certificate(_)
        | StoreError::File(_) => Refusal::Internal,
    }
}


pub fn refuse_busy(backend: &SbomBackend, reason: &'static str) -> SbomFailure {
    let refused = backend.busy.fetch_add(1, Ordering::Relaxed) + 1;
    tracing::warn!(refused, reason, "sbom diffs refused as busy");
    SbomFailure::Busy
}


/// One diff in flight per tenant: a second claim while the guard lives is `None`.
pub fn claim_tenant(tenants: &TenantsInFlight, tenant: &str) -> Option<TenantGuard> {
    let claimed = tenants.lock().unwrap_or_else(PoisonError::into_inner).insert(tenant.to_owned());
    claimed.then(|| TenantGuard {
        tenants: Arc::clone(tenants),
        tenant: tenant.to_owned(),
    })
}


/// The blocking read: the tenant is the scope's, the clock and the keys are the backend's.
pub fn read_diff(backend: &SbomBackend, scope: &TenantScope, query: &SbomQuery) -> Result<DiffReport, Refusal> {
    let meta = |version: u64| DocumentMeta {
        tenant: tenant_of(scope).to_owned(),
        artefact: query.artefact.clone(),
        version,
    };
    (backend.diff)(
        &backend.store,
        scope,
        &meta(query.old),
        &meta(query.new),
        &backend.keys,
        (backend.now)(),
        &backend.limits,
    )
    .map_err(|error| refusal_of(&error))
}


pub fn sbom_backend(
    store: Arc<crate::model::Store>,
    keys: Arc<crate::types::TrustedKeys>,
    limits: crate::model::Limits,
    now: crate::types::NowFn,
    diff: crate::types::DiffFn,
) -> SbomBackend {
    SbomBackend {
        store,
        keys,
        limits,
        now,
        diff,
        permits: Arc::new(Semaphore::new(MAX_SBOM_READS)),
        tenants: Arc::new(Mutex::new(std::collections::BTreeSet::new())),
        busy: Arc::new(AtomicU64::new(0)),
    }
}


/// The tenant is the identity snapshot's, never the query's; the tenant slot and the pool permit move into the one blocking task.
pub async fn sbom_flow(identity: &ApiIdentity, backend: &SbomBackend, raw: Option<&str>) -> Result<Response, SbomFailure> {
    let scope = tenant_scope(&identity.tenant).map_err(|_| SbomFailure::Tenant)?;
    let query = parse_query(raw).map_err(SbomFailure::Query)?;
    let guard = claim_tenant(&backend.tenants, tenant_of(&scope)).ok_or_else(|| refuse_busy(backend, "tenant"))?;
    let permit = Arc::clone(&backend.permits)
        .try_acquire_owned()
        .map_err(|_| refuse_busy(backend, "pool"))?;
    let running = backend.clone();
    let wanted = query.clone();
    let handle = tokio::task::spawn_blocking(move || {
        let outcome = read_diff(&running, &scope, &wanted);
        drop(permit);
        drop(guard);
        outcome
    });
    let report = handle.await.map_err(|_| SbomFailure::Join)?.map_err(SbomFailure::Store)?;
    Ok(Json(reply_of(&query, &report)).into_response())
}


pub fn refusal_parts(refusal: Refusal) -> FailureParts {
    let (internal_status, internal_code, internal_message) = error_parts(&ApiError::Internal);
    let parts = |status, code, message: &str, category, retry| FailureParts {
        status,
        code,
        message: message.to_owned(),
        category,
        retry,
    };
    match refusal {
        Refusal::NotFound => parts(StatusCode::NOT_FOUND, NOT_FOUND_CODE, "no such signed version", "not_found", false),
        Refusal::Unavailable => parts(
            StatusCode::SERVICE_UNAVAILABLE,
            UNAVAILABLE_CODE,
            "the SBOM store is unavailable",
            "unavailable",
            true,
        ),
        Refusal::SignatureRefused => parts(
            StatusCode::BAD_GATEWAY,
            SIGNATURE_CODE,
            "a stored version failed its signature check",
            "signature",
            false,
        ),
        Refusal::TooLarge => parts(
            StatusCode::BAD_GATEWAY,
            TOO_LARGE_CODE,
            "a stored version is over the size limit",
            "too_large",
            false,
        ),
        Refusal::Unusable => parts(
            StatusCode::BAD_GATEWAY,
            UNUSABLE_CODE,
            "a stored version is not a usable SBOM",
            "unusable",
            false,
        ),
        Refusal::Internal => parts(internal_status, internal_code, internal_message, "internal", false),
    }
}


/// Status, fixed code and message, logged category: a store error never reaches any of them.
pub fn failure_parts(failure: &SbomFailure) -> FailureParts {
    let (bad_status, bad_code, _) = error_parts(&ApiError::BadRequest);
    let (internal_status, internal_code, internal_message) = error_parts(&ApiError::Internal);
    match failure {
        SbomFailure::Query(error) => FailureParts {
            status: bad_status,
            code: bad_code,
            message: error.to_string(),
            category: "query",
            retry: false,
        },
        SbomFailure::Tenant => FailureParts {
            status: internal_status,
            code: internal_code,
            message: internal_message.to_owned(),
            category: "tenant",
            retry: false,
        },
        SbomFailure::Join => FailureParts {
            status: internal_status,
            code: internal_code,
            message: internal_message.to_owned(),
            category: "task",
            retry: false,
        },
        SbomFailure::Busy => FailureParts {
            status: StatusCode::TOO_MANY_REQUESTS,
            code: BUSY_CODE,
            message: "the SBOM reader is busy, retry later".to_owned(),
            category: "busy",
            retry: true,
        },
        SbomFailure::Store(refusal) => refusal_parts(*refusal),
    }
}


/// One line with the fixed category only.
pub fn log_failure(category: &'static str) {
    tracing::warn!(category, "sbom diff failed");
}


pub fn failure_response(failure: &SbomFailure) -> Response {
    let parts = failure_parts(failure);
    log_failure(parts.category);
    let body = ErrorBody {
        error: ErrorDetail {
            code: parts.code.to_owned(),
            message: parts.message,
        },
    };
    let mut response = (parts.status, Json(body)).into_response();
    if parts.retry {
        response.headers_mut().insert(RETRY_AFTER, HeaderValue::from_static(RETRY_AFTER_SECONDS));
    }
    response
}


#[utoipa::path(
    get,
    path = "/sbom/diff",
    params(SbomQueryParams),
    security(("bearer" = [])),
    responses(
        (status = 200, description = "The diff of two signed versions, each list cut and counted", body = SbomReply),
        (status = 400, description = "A missing, repeated, unknown or invalid query key", body = ErrorBody),
        (status = 401, description = "No valid session", body = ErrorBody),
        (status = 403, description = "Permission denied", body = ErrorBody),
        (status = 404, description = "No such signed version", body = ErrorBody),
        (status = 429, description = "Every read slot is taken", body = ErrorBody),
        (status = 502, description = "A stored version failed its signature check or is unusable", body = ErrorBody),
        (status = 503, description = "The SBOM store is unavailable", body = ErrorBody)
    )
)]
pub async fn sbom_endpoint(
    Extension(identity): Extension<Arc<ApiIdentity>>,
    Extension(backend): Extension<SbomBackend>,
    RawQuery(raw): RawQuery,
) -> Response {
    sbom_flow(&identity, &backend, raw.as_deref())
        .await
        .unwrap_or_else(|failure| failure_response(&failure))
}


pub fn sbom_router<State: Clone + Send + Sync + 'static>(backend: SbomBackend) -> Router<State> {
    Router::new().route(SBOM_PATH, get(sbom_endpoint)).layer(Extension(backend))
}


/// `cmdb.read` (analyst, responder, administrator, auditor), every read audited by core-api.
pub fn sbom_access() -> AccessTable {
    [(
        route_key("GET", SBOM_PATH),
        Rule {
            requirement: Requirement::Permission(PERMISSION_CMDB_READ.to_owned()),
            sensitive: true,
        },
    )]
    .into_iter()
    .collect()
}


pub fn sbom_document() -> OpenApiDocument {
    SbomDoc::openapi()
}
