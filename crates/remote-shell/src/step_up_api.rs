use crate::access_api::{denied_outcome, no_store, now_of, path_id, read_bounded, refusal_of_request, refusal_response, try_record, NOT_FOUND};
use crate::access_api::{record, BAD_REQUEST, INTERNAL, REASON_OK};
use crate::access_api_model::{AccessBackend, Caller, Refusal};
use crate::api::{rfc3339, scope_of};
use crate::approval::request_kind_of;
use crate::error::{RequestError, StoreError};
use crate::open::AccessKind;
use crate::request::{valid_request_id, REQUEST_LIFETIME_SECONDS};
use crate::request_model::{RequestKind, RequestRow, RequestState};
use crate::step_up_api_model::{BegunView, CompletedView, Done, OptionsView, PublicKeyView, Step, StepUpInput};
use crate::types::{BoxedCause, ReadFn};
use axum::body::Body;
use axum::extract::rejection::PathRejection;
use axum::extract::{ConnectInfo, Path, Request, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use core_api::mfa_step_up::{
    begin_step_up, complete_step_up, remove_proof, PendingRequest, StepUpCaller, StepUpChallenge, StepUpError, StepUpOrigin, StepUpProof,
    StepUpTarget,
};
use core_api::middleware::{bearer_token, rate_key};
use core_api::model::{ApiIdentity, Authenticated, ErrorBody, RequestId};
use core_api::routes::BODY_LIMIT_BYTES;
use core_api::state::lock_auth;
use core_api::types::{PendingRequestFn, SharedState, StepUpKey};
use core_audit::model::Outcome;
use core_auth::model::IdpBinding;
use core_auth::session::session_binding;
use core_pg::scope::tenant_scope;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::runtime::Handle;
use utoipa::OpenApi;


pub const SHELL_STEP_UP_BEGIN_PATH: &str = "/access-requests/shell/{id}/step-up/begin";


pub const SHELL_STEP_UP_COMPLETE_PATH: &str = "/access-requests/shell/{id}/step-up/complete";


pub const DESKTOP_STEP_UP_BEGIN_PATH: &str = "/access-requests/desktop/{id}/step-up/begin";


pub const DESKTOP_STEP_UP_COMPLETE_PATH: &str = "/access-requests/desktop/{id}/step-up/complete";


pub const DEPLOYMENT_STEP_UP_BEGIN_PATH: &str = "/access-requests/deployment/{id}/step-up/begin";


pub const DEPLOYMENT_STEP_UP_COMPLETE_PATH: &str = "/access-requests/deployment/{id}/step-up/complete";


pub const COMMAND_UPDATE_STEP_UP_BEGIN_PATH: &str = "/access-requests/command/update/{id}/step-up/begin";


pub const COMMAND_UPDATE_STEP_UP_COMPLETE_PATH: &str = "/access-requests/command/update/{id}/step-up/complete";


pub const COMMAND_CHANGE_POLICY_STEP_UP_BEGIN_PATH: &str = "/access-requests/command/change_policy/{id}/step-up/begin";


pub const COMMAND_CHANGE_POLICY_STEP_UP_COMPLETE_PATH: &str = "/access-requests/command/change_policy/{id}/step-up/complete";


pub const OP_STEP_UP_BEGIN: &str = "step_up_begin";


pub const OP_STEP_UP_COMPLETE: &str = "step_up_complete";


pub const TARGET_INVALID: &str = "invalid";


pub const USER_VERIFICATION: &str = "required";


pub const STEP_UP_UNAVAILABLE: Refusal = Refusal {
    status: StatusCode::SERVICE_UNAVAILABLE,
    code: "step_up_unavailable",
    message: "a step-up is not available for this deployment",
};


pub const SESSION_REFUSED: Refusal = Refusal {
    status: StatusCode::UNAUTHORIZED,
    code: "step_up_session",
    message: "this session cannot step up, sign in again",
};


pub const STEP_UP_REFUSED: Refusal = Refusal {
    status: StatusCode::FORBIDDEN,
    code: "step_up_refused",
    message: "the step-up was refused",
};


pub const TOO_MANY_ATTEMPTS: Refusal = Refusal {
    status: StatusCode::TOO_MANY_REQUESTS,
    code: "too_many_attempts",
    message: "too many step-up attempts for this request",
};


pub const BUSY: Refusal = Refusal {
    status: StatusCode::TOO_MANY_REQUESTS,
    code: "busy",
    message: "the identity provider is busy, retry later",
};


pub const PROOFS_FULL: Refusal = Refusal {
    status: StatusCode::TOO_MANY_REQUESTS,
    code: "proofs_full",
    message: "too many step-up proofs are held",
};


pub const TOO_MANY_CEREMONIES: Refusal = Refusal {
    status: StatusCode::TOO_MANY_REQUESTS,
    code: "too_many_ceremonies",
    message: "too many step-up ceremonies are open",
};


pub const PROVIDER_UNAVAILABLE: Refusal = Refusal {
    status: StatusCode::SERVICE_UNAVAILABLE,
    code: "identity_provider_unavailable",
    message: "the identity provider is unavailable",
};


#[derive(OpenApi)]
#[openapi(
    paths(
        shell_step_up_begin,
        shell_step_up_complete,
        desktop_step_up_begin,
        desktop_step_up_complete,
        deployment_step_up_begin,
        deployment_step_up_complete,
        command_update_step_up_begin,
        command_update_step_up_complete,
        command_change_policy_step_up_begin,
        command_change_policy_step_up_complete
    ),
    components(schemas(BegunView, CompletedView, OptionsView, PublicKeyView))
)]
pub struct StepUpDoc;


/// Every core-api refusal has one fixed answer; the grouped ones are byte-identical so no variant is an oracle.
pub fn refusal_of_step_up(error: &StepUpError) -> Refusal {
    match error {
        StepUpError::BadRequestId | StepUpError::NoPendingRequest | StepUpError::RequestExpired => NOT_FOUND,
        StepUpError::StepUpUnavailable => STEP_UP_UNAVAILABLE,
        StepUpError::IdpUnbound | StepUpError::Reloaded | StepUpError::OtherTenant => SESSION_REFUSED,
        StepUpError::AssertionRefused | StepUpError::OtherSubject | StepUpError::CeremonyMissing | StepUpError::CeremonyExpired => STEP_UP_REFUSED,
        StepUpError::TooManyAttempts => TOO_MANY_ATTEMPTS,
        StepUpError::Busy => BUSY,
        StepUpError::ProofsFull => PROOFS_FULL,
        StepUpError::TooManyCeremonies => TOO_MANY_CEREMONIES,
        StepUpError::ProviderUnavailable => PROVIDER_UNAVAILABLE,
        StepUpError::Internal => INTERNAL,
    }
}


/// A full pool is the caller's `busy`, any other read failure a fixed internal one.
pub fn step_up_error_of(error: &RequestError) -> StepUpError {
    match error {
        RequestError::Store(StoreError::Lease(alerts::error::StoreError::Busy)) => StepUpError::Busy,
        _other => StepUpError::Internal,
    }
}


pub fn pending_of(row: &RequestRow) -> PendingRequest {
    PendingRequest {
        requester: row.requester.clone(),
        created_at: row.created_at,
        pending: row.state == RequestState::Pending,
    }
}


/// core-api's read of the request row, run on its blocking thread: the register is read again at every call, never cached, and a row of another kind is no row.
pub fn pending_reader(read: ReadFn, handle: Handle, kind: RequestKind) -> PendingRequestFn {
    Arc::new(move |tenant, request_id| {
        let scope = tenant_scope(tenant).map_err(|_refused| StepUpError::Internal)?;
        handle
            .block_on(read(scope, request_id.to_owned()))
            .map_err(|error| step_up_error_of(&error))
            .map(|found| found.filter(|row| row.kind == kind).map(|row| pending_of(&row)))
    })
}


/// The route's own read of the row: this kind, this requester, pending and inside the lifetime, else the one 404.
pub fn check_row(row: Option<RequestRow>, kind: AccessKind, user: &str, now: i64) -> Result<(), Refusal> {
    row.filter(|found| found.kind == request_kind_of(kind) && found.requester == user && found.state == RequestState::Pending)
        .filter(|found| now.saturating_sub(found.created_at) < REQUEST_LIFETIME_SECONDS)
        .map(|_found| ())
        .ok_or(NOT_FOUND)
}


/// The Zitadel binding of the bearer's session, read once under the auth lock that is released before any await.
pub fn binding_of(app: &SharedState, bearer: Option<&str>) -> Option<IdpBinding> {
    bearer.and_then(|token| session_binding(&lock_auth(app).sessions, token))
}


pub fn begun_view(challenge: StepUpChallenge) -> BegunView {
    BegunView {
        request_id: challenge.request_id,
        options: OptionsView {
            public_key: PublicKeyView {
                challenge: challenge.challenge,
                rp_id: challenge.rp_id,
                timeout: challenge.timeout_millis,
                user_verification: USER_VERIFICATION.to_owned(),
            },
        },
    }
}


pub fn completed_view(proof: &StepUpProof) -> Option<CompletedView> {
    Some(CompletedView {
        request_id: proof.request_id.clone(),
        verified_at: rfc3339(proof.verified_at)?,
    })
}


pub fn proof_key(caller: &Caller, request_id: &str) -> StepUpKey {
    (caller.identity.tenant.clone(), caller.user.clone(), request_id.to_owned())
}


/// The pre-read, then core-api: every refusal before the Zitadel call is the one 404 and makes no Zitadel call.
pub async fn step_up_outcome(input: &StepUpInput, (kind, step): (AccessKind, Step), id: Option<String>, body: Body) -> Result<Done, Refusal> {
    let caller = &input.caller;
    let bytes = read_bounded(body, BODY_LIMIT_BYTES).await?;
    (step == Step::Complete || bytes.is_empty()).then_some(()).ok_or(BAD_REQUEST)?;
    let request_id = id.ok_or(NOT_FOUND)?;
    let scope = scope_of(&caller.identity).map_err(|_refused| INTERNAL)?;
    let row = (caller.backend.read)(scope, request_id.clone())
        .await
        .map_err(|error| refusal_of_request(&error))?;
    check_row(row, kind, &caller.user, now_of(caller))?;
    let target = StepUpTarget {
        request_id,
        pending: pending_reader(Arc::clone(&caller.backend.read), Handle::current(), request_kind_of(kind)),
    };
    let asker = StepUpCaller {
        tenant: caller.identity.tenant.clone(),
        user: caller.user.clone(),
        binding: binding_of(&caller.app, input.bearer.as_deref()),
    };
    let folded = rate_key(input.peer);
    let origin = StepUpOrigin {
        request_id: caller.request_id.clone(),
        peer: folded,
        source: folded.to_string(),
    };
    match step {
        Step::Begin => begin_step_up(&caller.app, (&asker, &origin), &target).await.map(Done::Begun),
        Step::Complete => complete_step_up(&caller.app, (&asker, &origin), &target, bytes.to_vec())
            .await
            .map(Done::Completed),
    }
    .map_err(|error| refusal_of_step_up(&error))
}


/// A success whose `remote_shell.access` record was not written is refused 500, and a completed proof is removed: no evidence without its record.
pub fn settle(caller: &Caller, outcome: Result<Done, Refusal>, audited: Result<(), BoxedCause>) -> Result<Done, Refusal> {
    match (outcome, audited) {
        (Err(refusal), _written) => Err(refusal),
        (Ok(done), Ok(())) => Ok(done),
        (Ok(done), Err(error)) => {
            tracing::error!(%error, "remote shell step-up audit failed");
            drop_proof(caller, &done);
            Err(INTERNAL)
        }
    }
}


pub fn drop_proof(caller: &Caller, done: &Done) {
    if let Done::Completed(proof) = done {
        remove_proof(&caller.app, &proof_key(caller, &proof.request_id));
    }
}


pub fn respond(caller: &Caller, done: Done) -> Result<Response, Refusal> {
    match done {
        Done::Begun(challenge) => Ok(Json(begun_view(challenge)).into_response()),
        Done::Completed(proof) => completed_view(&proof).map(|view| Json(view).into_response()).ok_or_else(|| {
            remove_proof(&caller.app, &proof_key(caller, &proof.request_id));
            INTERNAL
        }),
    }
}


pub fn op_of(step: Step) -> &'static str {
    match step {
        Step::Begin => OP_STEP_UP_BEGIN,
        Step::Complete => OP_STEP_UP_COMPLETE,
    }
}


/// Audits, then answers: the target is the request id only when it passes the grammar, else `invalid`; every answer carries `no-store`.
pub async fn step_up_flow(input: StepUpInput, kind: AccessKind, step: Step, id: Option<String>, body: Body) -> Response {
    let caller = &input.caller;
    let valid = id.filter(|text| valid_request_id(text));
    let target = valid.clone().unwrap_or_else(|| TARGET_INVALID.to_owned());
    let outcome = step_up_outcome(&input, (kind, step), valid, body).await;
    let audited = match &outcome {
        Ok(_done) => try_record(caller, op_of(step), kind, &target, (Outcome::Success, REASON_OK)),
        Err(refusal) => {
            record(caller, op_of(step), kind, &target, (denied_outcome(refusal), refusal.code));
            Ok(())
        }
    };
    let answered = settle(caller, outcome, audited).and_then(|done| respond(caller, done));
    no_store(answered.unwrap_or_else(|refusal| refusal_response(&refusal)))
}


/// The request id and the client address are the edge's own extensions, never a header; the bearer text is read only for the session binding.
pub fn input_of(
    app: SharedState,
    (identity, session): (Arc<ApiIdentity>, Authenticated),
    backend: AccessBackend,
    request: Request,
) -> Result<(StepUpInput, Body), Refusal> {
    let (parts, body) = request.into_parts();
    let request_id = parts.extensions.get::<RequestId>().cloned().ok_or(INTERNAL)?;
    let peer = parts.extensions.get::<ConnectInfo<SocketAddr>>().map(|info| info.0).ok_or(INTERNAL)?;
    let input = StepUpInput {
        caller: Caller {
            app,
            identity,
            user: session.user,
            request_id: request_id.0,
            backend,
        },
        bearer: bearer_token(&parts.headers),
        peer: peer.ip(),
    };
    Ok((input, body))
}


pub async fn step_up_entry(
    app: SharedState,
    who: (Arc<ApiIdentity>, Authenticated),
    backend: AccessBackend,
    (kind, step): (AccessKind, Step),
    id: Option<String>,
    request: Request,
) -> Response {
    match input_of(app, who, backend, request) {
        Ok((input, body)) => step_up_flow(input, kind, step, id, body).await,
        Err(refusal) => no_store(refusal_response(&refusal)),
    }
}


#[utoipa::path(
    post,
    path = "/access-requests/shell/{id}/step-up/begin",
    params(("id" = String, Path, description = "Request id")),
    security(("bearer" = [])),
    responses(
        (status = 200, description = "The challenge to sign", body = BegunView),
        (status = 400, description = "A body", body = ErrorBody),
        (status = 401, description = "No valid session", body = ErrorBody),
        (status = 403, description = "Permission denied", body = ErrorBody),
        (status = 404, description = "No such request of this requester, kind and tenant", body = ErrorBody),
        (status = 429, description = "Too many attempts or ceremonies", body = ErrorBody),
        (status = 503, description = "No step-up here, or the provider is unavailable", body = ErrorBody)
    )
)]
pub async fn shell_step_up_begin(
    State(app): State<SharedState>,
    Extension(identity): Extension<Arc<ApiIdentity>>,
    Extension(session): Extension<Authenticated>,
    Extension(backend): Extension<AccessBackend>,
    id: Result<Path<String>, PathRejection>,
    request: Request,
) -> Response {
    step_up_entry(app, (identity, session), backend, (AccessKind::Shell, Step::Begin), path_id(id), request).await
}


#[utoipa::path(
    post,
    path = "/access-requests/shell/{id}/step-up/complete",
    params(("id" = String, Path, description = "Request id")),
    security(("bearer" = [])),
    responses(
        (status = 200, description = "The proof is stored", body = CompletedView),
        (status = 401, description = "No valid session", body = ErrorBody),
        (status = 403, description = "Permission denied, or the assertion was refused", body = ErrorBody),
        (status = 404, description = "No such request of this requester, kind and tenant", body = ErrorBody),
        (status = 413, description = "Body over 16 KiB", body = ErrorBody),
        (status = 429, description = "Too many attempts", body = ErrorBody),
        (status = 503, description = "No step-up here, or the provider is unavailable", body = ErrorBody)
    )
)]
pub async fn shell_step_up_complete(
    State(app): State<SharedState>,
    Extension(identity): Extension<Arc<ApiIdentity>>,
    Extension(session): Extension<Authenticated>,
    Extension(backend): Extension<AccessBackend>,
    id: Result<Path<String>, PathRejection>,
    request: Request,
) -> Response {
    step_up_entry(
        app,
        (identity, session),
        backend,
        (AccessKind::Shell, Step::Complete),
        path_id(id),
        request,
    )
    .await
}


#[utoipa::path(
    post,
    path = "/access-requests/desktop/{id}/step-up/begin",
    params(("id" = String, Path, description = "Request id")),
    security(("bearer" = [])),
    responses(
        (status = 200, description = "The challenge to sign", body = BegunView),
        (status = 400, description = "A body", body = ErrorBody),
        (status = 401, description = "No valid session", body = ErrorBody),
        (status = 403, description = "Permission denied", body = ErrorBody),
        (status = 404, description = "No such request of this requester, kind and tenant", body = ErrorBody),
        (status = 429, description = "Too many attempts or ceremonies", body = ErrorBody),
        (status = 503, description = "No step-up here, or the provider is unavailable", body = ErrorBody)
    )
)]
pub async fn desktop_step_up_begin(
    State(app): State<SharedState>,
    Extension(identity): Extension<Arc<ApiIdentity>>,
    Extension(session): Extension<Authenticated>,
    Extension(backend): Extension<AccessBackend>,
    id: Result<Path<String>, PathRejection>,
    request: Request,
) -> Response {
    step_up_entry(
        app,
        (identity, session),
        backend,
        (AccessKind::Desktop, Step::Begin),
        path_id(id),
        request,
    )
    .await
}


#[utoipa::path(
    post,
    path = "/access-requests/desktop/{id}/step-up/complete",
    params(("id" = String, Path, description = "Request id")),
    security(("bearer" = [])),
    responses(
        (status = 200, description = "The proof is stored", body = CompletedView),
        (status = 401, description = "No valid session", body = ErrorBody),
        (status = 403, description = "Permission denied, or the assertion was refused", body = ErrorBody),
        (status = 404, description = "No such request of this requester, kind and tenant", body = ErrorBody),
        (status = 413, description = "Body over 16 KiB", body = ErrorBody),
        (status = 429, description = "Too many attempts", body = ErrorBody),
        (status = 503, description = "No step-up here, or the provider is unavailable", body = ErrorBody)
    )
)]
pub async fn desktop_step_up_complete(
    State(app): State<SharedState>,
    Extension(identity): Extension<Arc<ApiIdentity>>,
    Extension(session): Extension<Authenticated>,
    Extension(backend): Extension<AccessBackend>,
    id: Result<Path<String>, PathRejection>,
    request: Request,
) -> Response {
    step_up_entry(
        app,
        (identity, session),
        backend,
        (AccessKind::Desktop, Step::Complete),
        path_id(id),
        request,
    )
    .await
}


#[utoipa::path(
    post,
    path = "/access-requests/deployment/{id}/step-up/begin",
    params(("id" = String, Path, description = "Request id")),
    security(("bearer" = [])),
    responses(
        (status = 200, description = "The challenge to sign", body = BegunView),
        (status = 400, description = "A body", body = ErrorBody),
        (status = 401, description = "No valid session", body = ErrorBody),
        (status = 403, description = "Permission denied", body = ErrorBody),
        (status = 404, description = "No such request of this requester, kind and tenant", body = ErrorBody),
        (status = 429, description = "Too many attempts or ceremonies", body = ErrorBody),
        (status = 503, description = "No step-up here, or the provider is unavailable", body = ErrorBody)
    )
)]
pub async fn deployment_step_up_begin(
    State(app): State<SharedState>,
    Extension(identity): Extension<Arc<ApiIdentity>>,
    Extension(session): Extension<Authenticated>,
    Extension(backend): Extension<AccessBackend>,
    id: Result<Path<String>, PathRejection>,
    request: Request,
) -> Response {
    step_up_entry(
        app,
        (identity, session),
        backend,
        (AccessKind::Deployment, Step::Begin),
        path_id(id),
        request,
    )
    .await
}


#[utoipa::path(
    post,
    path = "/access-requests/deployment/{id}/step-up/complete",
    params(("id" = String, Path, description = "Request id")),
    security(("bearer" = [])),
    responses(
        (status = 200, description = "The proof is stored", body = CompletedView),
        (status = 401, description = "No valid session", body = ErrorBody),
        (status = 403, description = "Permission denied, or the assertion was refused", body = ErrorBody),
        (status = 404, description = "No such request of this requester, kind and tenant", body = ErrorBody),
        (status = 413, description = "Body over 16 KiB", body = ErrorBody),
        (status = 429, description = "Too many attempts", body = ErrorBody),
        (status = 503, description = "No step-up here, or the provider is unavailable", body = ErrorBody)
    )
)]
pub async fn deployment_step_up_complete(
    State(app): State<SharedState>,
    Extension(identity): Extension<Arc<ApiIdentity>>,
    Extension(session): Extension<Authenticated>,
    Extension(backend): Extension<AccessBackend>,
    id: Result<Path<String>, PathRejection>,
    request: Request,
) -> Response {
    step_up_entry(
        app,
        (identity, session),
        backend,
        (AccessKind::Deployment, Step::Complete),
        path_id(id),
        request,
    )
    .await
}


#[utoipa::path(
    post,
    path = "/access-requests/command/update/{id}/step-up/begin",
    params(("id" = String, Path, description = "Request id")),
    security(("bearer" = [])),
    responses(
        (status = 200, description = "The challenge to sign", body = BegunView),
        (status = 400, description = "A body", body = ErrorBody),
        (status = 401, description = "No valid session", body = ErrorBody),
        (status = 403, description = "Permission denied", body = ErrorBody),
        (status = 404, description = "No such request of this requester, kind and tenant", body = ErrorBody),
        (status = 429, description = "Too many attempts or ceremonies", body = ErrorBody),
        (status = 503, description = "No step-up here, or the provider is unavailable", body = ErrorBody)
    )
)]
pub async fn command_update_step_up_begin(
    State(app): State<SharedState>,
    Extension(identity): Extension<Arc<ApiIdentity>>,
    Extension(session): Extension<Authenticated>,
    Extension(backend): Extension<AccessBackend>,
    id: Result<Path<String>, PathRejection>,
    request: Request,
) -> Response {
    step_up_entry(
        app,
        (identity, session),
        backend,
        (AccessKind::Command, Step::Begin),
        path_id(id),
        request,
    )
    .await
}


#[utoipa::path(
    post,
    path = "/access-requests/command/update/{id}/step-up/complete",
    params(("id" = String, Path, description = "Request id")),
    security(("bearer" = [])),
    responses(
        (status = 200, description = "The proof is stored", body = CompletedView),
        (status = 401, description = "No valid session", body = ErrorBody),
        (status = 403, description = "Permission denied, or the assertion was refused", body = ErrorBody),
        (status = 404, description = "No such request of this requester, kind and tenant", body = ErrorBody),
        (status = 413, description = "Body over 16 KiB", body = ErrorBody),
        (status = 429, description = "Too many attempts", body = ErrorBody),
        (status = 503, description = "No step-up here, or the provider is unavailable", body = ErrorBody)
    )
)]
pub async fn command_update_step_up_complete(
    State(app): State<SharedState>,
    Extension(identity): Extension<Arc<ApiIdentity>>,
    Extension(session): Extension<Authenticated>,
    Extension(backend): Extension<AccessBackend>,
    id: Result<Path<String>, PathRejection>,
    request: Request,
) -> Response {
    step_up_entry(
        app,
        (identity, session),
        backend,
        (AccessKind::Command, Step::Complete),
        path_id(id),
        request,
    )
    .await
}


#[utoipa::path(
    post,
    path = "/access-requests/command/change_policy/{id}/step-up/begin",
    params(("id" = String, Path, description = "Request id")),
    security(("bearer" = [])),
    responses(
        (status = 200, description = "The challenge to sign", body = BegunView),
        (status = 400, description = "A body", body = ErrorBody),
        (status = 401, description = "No valid session", body = ErrorBody),
        (status = 403, description = "Permission denied", body = ErrorBody),
        (status = 404, description = "No such request of this requester, kind and tenant", body = ErrorBody),
        (status = 429, description = "Too many attempts or ceremonies", body = ErrorBody),
        (status = 503, description = "No step-up here, or the provider is unavailable", body = ErrorBody)
    )
)]
pub async fn command_change_policy_step_up_begin(
    State(app): State<SharedState>,
    Extension(identity): Extension<Arc<ApiIdentity>>,
    Extension(session): Extension<Authenticated>,
    Extension(backend): Extension<AccessBackend>,
    id: Result<Path<String>, PathRejection>,
    request: Request,
) -> Response {
    step_up_entry(
        app,
        (identity, session),
        backend,
        (AccessKind::Command, Step::Begin),
        path_id(id),
        request,
    )
    .await
}


#[utoipa::path(
    post,
    path = "/access-requests/command/change_policy/{id}/step-up/complete",
    params(("id" = String, Path, description = "Request id")),
    security(("bearer" = [])),
    responses(
        (status = 200, description = "The proof is stored", body = CompletedView),
        (status = 401, description = "No valid session", body = ErrorBody),
        (status = 403, description = "Permission denied, or the assertion was refused", body = ErrorBody),
        (status = 404, description = "No such request of this requester, kind and tenant", body = ErrorBody),
        (status = 413, description = "Body over 16 KiB", body = ErrorBody),
        (status = 429, description = "Too many attempts", body = ErrorBody),
        (status = 503, description = "No step-up here, or the provider is unavailable", body = ErrorBody)
    )
)]
pub async fn command_change_policy_step_up_complete(
    State(app): State<SharedState>,
    Extension(identity): Extension<Arc<ApiIdentity>>,
    Extension(session): Extension<Authenticated>,
    Extension(backend): Extension<AccessBackend>,
    id: Result<Path<String>, PathRejection>,
    request: Request,
) -> Response {
    step_up_entry(
        app,
        (identity, session),
        backend,
        (AccessKind::Command, Step::Complete),
        path_id(id),
        request,
    )
    .await
}
