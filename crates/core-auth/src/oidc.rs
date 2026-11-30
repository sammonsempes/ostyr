use crate::error::{AuthError, OidcDenial};
use crate::model::{Account, PendingLogin};
use crate::random::random_array;
use crate::rbac::{break_glass, check_roles, requires_mfa, webauthn_required};
use crate::service::{check_username, join_roles, record, Context, State, ACTION_LOGIN, ANONYMOUS_ACTOR, OIDC_PREFIX};
use crate::session::{create_session, hash_token, revoke_user_sessions};
use crate::types::{GroupRoleMap, HttpFn, OidcClient, Parameters, PendingMap, RandomFn, ResolveFn, RoleCatalog, RoleSet};
use core_audit::model::Outcome;
use core_config::parse::parse_document;
use core_config::secret::SecretRef;
use data_encoding::{BASE64URL_NOPAD, HEXLOWER};
use openidconnect::core::{CoreAuthenticationFlow, CoreClient, CoreIdToken, CoreJwsSigningAlgorithm, CoreProviderMetadata};
use openidconnect::http::{header, Response};
use openidconnect::url::Url;
use openidconnect::{
    AuthorizationCode, ClaimsVerificationError, ClientId, ClientSecret, CsrfToken, HttpRequest, HttpResponse, IssuerUrl, Nonce, PkceCodeChallenge,
    PkceCodeVerifier, RedirectUrl, Scope, SignatureVerificationError, TokenResponse,
};
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Display;
use std::io::{self, Read, Write};
use std::iter::once;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::Duration as StdDuration;
use time::{Duration, OffsetDateTime};


pub const ACTION_OIDC_MAP: &str = "authz.oidc.map";


pub const OIDC_TARGET: &str = "oidc";


pub const EXTERNAL_PASSWORD_HASH: &str = "!external";


pub const DEFAULT_GROUPS_CLAIM: &str = "groups";


pub const PENDING_TTL_SECONDS: i64 = 600;


pub const PENDING_MAX: usize = 1024;


pub const RESPONSE_MAX_BYTES: u64 = 1_048_576;


pub const HTTPS_SCHEME: &str = "https";


pub const CLAIM_AMR: &str = "amr";


pub const CLAIM_ACR: &str = "acr";


pub const CLAIM_AUD: &str = "aud";


pub const CLAIM_AZP: &str = "azp";


pub const CLAIM_RESOURCE_OWNER: &str = "urn:zitadel:iam:user:resourceowner:id";


pub const ORGANISATION_ID_MAX_BYTES: usize = 64;


pub const KEY_REFRESH_INTERVAL_SECONDS: i64 = 30;


pub const STATE_BYTES: usize = 32;


pub const HTTP_TIMEOUT_SECONDS: u64 = 10;


pub const ALLOWED_ALGORITHMS: [CoreJwsSigningAlgorithm; 2] =
    [CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256, CoreJwsSigningAlgorithm::EcdsaP256Sha256];


#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OidcConfig {
    pub issuer: String,
    pub client_id: String,
    pub client_secret: SecretRef,
    pub redirect_url: String,
    #[serde(default = "default_groups_claim")]
    pub groups_claim: String,
    #[serde(default)]
    pub scopes: Vec<String>,
    pub role_map: GroupRoleMap,
    #[serde(default)]
    pub mfa_amr: Vec<String>,
    #[serde(default)]
    pub mfa_acr: Vec<String>,
    #[serde(default)]
    pub additional_audiences: Vec<String>,
    #[serde(default)]
    pub organisation_id: Option<String>,
}


pub struct OidcContext<'a> {
    pub config: &'a OidcConfig,
    pub http: HttpFn<'a>,
    pub resolve: ResolveFn<'a>,
    pub refresh: &'a KeyRefreshGate,
}


/// Unix seconds of the last provider key refresh, shared by every login of one runtime.
#[derive(Debug, Default)]
pub struct KeyRefreshGate {
    pub last: AtomicI64,
}


#[derive(Debug)]
pub struct Callback {
    pub state: String,
    pub code: SecretString,
    pub source: String,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    pub subject: String,
    pub groups: BTreeSet<String>,
    pub amr: BTreeSet<String>,
    pub acr: Option<String>,
    pub grants: BTreeMap<String, BTreeSet<String>>,
    pub organisation: Option<String>,
}


pub fn default_groups_claim() -> String {
    DEFAULT_GROUPS_CLAIM.to_owned()
}


pub fn require_https(value: &str) -> Result<(), AuthError> {
    if Url::parse(value)?.scheme() == HTTPS_SCHEME {
        Ok(())
    } else {
        Err(AuthError::InsecureUrl(value.to_owned()))
    }
}


pub fn parse_oidc_config(text: &str, file: &str, catalog: &RoleCatalog) -> Result<OidcConfig, AuthError> {
    let config: OidcConfig = parse_document(text, file)?;
    require_https(&config.issuer)?;
    require_https(&config.redirect_url)?;
    check_zitadel_policy(&config)?;
    config.role_map.values().try_for_each(|roles| check_roles(catalog, roles))?;
    config.role_map.values().flatten().try_for_each(|role| {
        if break_glass(catalog, &RoleSet::from([role.clone()])) {
            Err(AuthError::OidcBreakGlassRole(role.clone()))
        } else if webauthn_required(catalog, &RoleSet::from([role.clone()])) {
            Err(AuthError::OidcWebauthnRole(role.clone()))
        } else {
            Ok(())
        }
    })?;
    Ok(config)
}


pub fn check_zitadel_policy(config: &OidcConfig) -> Result<(), AuthError> {
    match config.organisation_id.as_deref() {
        None => Ok(()),
        Some(organisation) if organisation.is_empty() || organisation.len() > ORGANISATION_ID_MAX_BYTES => Err(AuthError::OidcOrganisation),
        Some(organisation) if !organisation.bytes().all(|byte| byte.is_ascii_alphanumeric()) => Err(AuthError::OidcOrganisation),
        Some(_) if config.mfa_amr.is_empty() => Err(AuthError::OidcMfaAmrEmpty),
        Some(_) => Ok(()),
    }
}


pub fn new_agent() -> ureq::Agent {
    ureq::AgentBuilder::new()
        .redirects(0)
        .timeout(StdDuration::from_secs(HTTP_TIMEOUT_SECONDS))
        .build()
}


pub fn http_call(agent: &ureq::Agent, request: HttpRequest) -> Result<HttpResponse, io::Error> {
    let target = agent.request(request.method().as_str(), &request.uri().to_string());
    let prepared = request
        .headers()
        .iter()
        .try_fold(target, |built, (name, value)| value.to_str().map(|text| built.set(name.as_str(), text)))
        .map_err(io::Error::other)?;
    let response = prepared.send_bytes(request.body()).map_err(io::Error::other)?;
    let builder = response
        .header(header::CONTENT_TYPE.as_str())
        .iter()
        .fold(Response::builder().status(response.status()), |built, value| {
            built.header(header::CONTENT_TYPE, *value)
        });
    let mut body = Vec::new();
    response.into_reader().take(RESPONSE_MAX_BYTES + 1).read_to_end(&mut body)?;
    if body.len() as u64 > RESPONSE_MAX_BYTES {
        Err(io::Error::other("identity provider response is too large"))
    } else {
        builder.body(body).map_err(io::Error::other)
    }
}


pub fn provider_error<Cause: Display>(cause: Cause) -> OidcDenial {
    tracing::warn!(%cause, "identity provider exchange failed");
    OidcDenial::Provider
}


pub fn require_secure_endpoints(metadata: &CoreProviderMetadata) -> Result<(), OidcDenial> {
    let endpoints = [
        Some(metadata.authorization_endpoint().url().as_str()),
        metadata.token_endpoint().map(|endpoint| endpoint.url().as_str()),
        Some(metadata.jwks_uri().url().as_str()),
    ];
    endpoints.into_iter().flatten().try_for_each(|endpoint| {
        require_https(endpoint).map_err(|error| {
            tracing::warn!(%error, "identity provider advertises an insecure endpoint");
            OidcDenial::InsecureEndpoint
        })
    })
}


pub fn build_client(oidc: &OidcContext) -> Result<OidcClient, OidcDenial> {
    let secret = (oidc.resolve)(&oidc.config.client_secret).map_err(provider_error)?;
    require_https(&oidc.config.issuer).map_err(provider_error)?;
    require_https(&oidc.config.redirect_url).map_err(provider_error)?;
    let issuer = IssuerUrl::new(oidc.config.issuer.clone()).map_err(provider_error)?;
    let redirect = RedirectUrl::new(oidc.config.redirect_url.clone()).map_err(provider_error)?;
    let metadata = CoreProviderMetadata::discover(&issuer, &oidc.http).map_err(provider_error)?;
    require_secure_endpoints(&metadata)?;
    Ok(CoreClient::from_provider_metadata(
        metadata,
        ClientId::new(oidc.config.client_id.clone()),
        Some(ClientSecret::new(secret.expose_secret().to_owned())),
    )
    .set_redirect_uri(redirect))
}


pub fn random_text(random: RandomFn) -> Result<String, AuthError> {
    Ok(HEXLOWER.encode(&random_array::<STATE_BYTES>(random)?))
}


pub fn prune_pending(pending: &mut PendingMap, now: OffsetDateTime) {
    pending.retain(|_, login| now - login.created_at < Duration::seconds(PENDING_TTL_SECONDS));
}


pub fn start_login(
    oidc: &OidcContext,
    pending: &mut PendingMap,
    now: OffsetDateTime,
    (random, source): (RandomFn, &str),
) -> Result<String, AuthError> {
    prune_pending(pending, now);
    if pending.len() >= PENDING_MAX {
        Err(OidcDenial::TooManyPending)?;
    }
    let seed = random_text(random)?;
    let state = hash_token(&format!("state:{seed}"));
    let nonce = hash_token(&format!("nonce:{seed}"));
    let verifier = hash_token(&format!("verifier:{seed}"));
    let client = build_client(oidc)?;
    let challenge = PkceCodeChallenge::from_code_verifier_sha256(&PkceCodeVerifier::new(verifier.clone()));
    let request = client.authorize_url(
        CoreAuthenticationFlow::AuthorizationCode,
        {
            let own_state = state.clone();
            move || CsrfToken::new(own_state)
        },
        {
            let own_nonce = nonce.clone();
            move || Nonce::new(own_nonce)
        },
    );
    let (url, _, _) = oidc
        .config
        .scopes
        .iter()
        .fold(request, |built, scope| built.add_scope(Scope::new(scope.clone())))
        .set_pkce_challenge(challenge)
        .url();
    pending.insert(
        hash_token(&state),
        PendingLogin {
            nonce,
            verifier: SecretString::from(verifier),
            created_at: now,
            source: source.to_owned(),
        },
    );
    Ok(url.to_string())
}


pub fn begin_login<Output: Write>(
    context: &Context<Output>,
    oidc: &OidcContext,
    pending: &mut PendingMap,
    now: OffsetDateTime,
    source: &str,
) -> Result<String, AuthError> {
    match start_login(oidc, pending, now, (context.random, source)) {
        Err(error) => {
            let denial = match &error {
                AuthError::Oidc(denial) => *denial,
                _ => OidcDenial::Provider,
            };
            audit_denial(context, now, ANONYMOUS_ACTOR, denial, source)?;
            Err(error)
        }
        granted => granted,
    }
}


pub fn claims_denial(error: ClaimsVerificationError) -> OidcDenial {
    tracing::warn!(%error, cause = ?std::error::Error::source(&error), "ID token rejected");
    match error {
        ClaimsVerificationError::Expired(_) => OidcDenial::Expired,
        ClaimsVerificationError::InvalidIssuer(_) => OidcDenial::WrongIssuer,
        ClaimsVerificationError::InvalidNonce(_) => OidcDenial::BadNonce,
        ClaimsVerificationError::SignatureVerification(_) => OidcDenial::BadSignature,
        _ => OidcDenial::InvalidToken,
    }
}


pub fn denial_reason(denial: OidcDenial) -> &'static str {
    match denial {
        OidcDenial::BadState => "bad_state",
        OidcDenial::Provider => "provider_error",
        OidcDenial::MissingIdToken => "missing_id_token",
        OidcDenial::Expired => "expired",
        OidcDenial::WrongAudience => "wrong_audience",
        OidcDenial::WrongIssuer => "wrong_issuer",
        OidcDenial::BadNonce => "bad_nonce",
        OidcDenial::BadSignature => "bad_signature",
        OidcDenial::InvalidToken => "invalid_token",
        OidcDenial::InvalidSubject => "invalid_subject",
        OidcDenial::Unmapped => "unmapped",
        OidcDenial::TooManyPending => "too_many_pending",
        OidcDenial::MfaMissing => "mfa_missing",
        OidcDenial::InsecureEndpoint => "insecure_endpoint",
        OidcDenial::UntrustedAudience => "untrusted_audience",
        OidcDenial::BadAzp => "bad_azp",
        OidcDenial::UnknownRole => "unknown_role",
        OidcDenial::WebauthnRequired => "webauthn_required",
        OidcDenial::BreakGlassRole => "break_glass_role",
        OidcDenial::WrongOrganisation => "wrong_organisation",
    }
}


pub fn audiences_of(payload: &Value) -> Vec<String> {
    match payload.get(CLAIM_AUD) {
        Some(Value::String(audience)) => vec![audience.clone()],
        Some(Value::Array(items)) => items.iter().filter_map(|item| item.as_str().map(str::to_owned)).collect(),
        _ => Vec::new(),
    }
}


pub fn audience_denial(payload: &Value, config: &OidcConfig) -> OidcDenial {
    if audiences_of(payload).contains(&config.client_id) {
        OidcDenial::UntrustedAudience
    } else {
        OidcDenial::WrongAudience
    }
}


pub fn check_azp(payload: &Value, config: &OidcConfig) -> Result<(), OidcDenial> {
    let several = audiences_of(payload).len() > 1;
    match payload.get(CLAIM_AZP).and_then(Value::as_str) {
        Some(party) if party == config.client_id => Ok(()),
        None if !several => Ok(()),
        _ => Err(OidcDenial::BadAzp),
    }
}


pub fn groups_of(payload: &Value, claim: &str) -> BTreeSet<String> {
    match payload.get(claim) {
        Some(Value::Array(items)) => items.iter().filter_map(|item| item.as_str().map(str::to_owned)).collect(),
        Some(Value::Object(entries)) => entries.keys().cloned().collect(),
        _ => BTreeSet::new(),
    }
}


pub fn grants_of(payload: &Value, claim: &str) -> BTreeMap<String, BTreeSet<String>> {
    match payload.get(claim) {
        Some(Value::Object(entries)) => entries
            .iter()
            .map(|(role, holders)| {
                (
                    role.clone(),
                    holders.as_object().map_or_else(BTreeSet::new, |object| object.keys().cloned().collect()),
                )
            })
            .collect(),
        _ => BTreeMap::new(),
    }
}


pub fn payload_of(text: &str) -> Result<Value, OidcDenial> {
    let segment = text.split('.').nth(1).ok_or(OidcDenial::InvalidToken)?;
    let bytes = BASE64URL_NOPAD.decode(segment.as_bytes()).map_err(provider_error)?;
    serde_json::from_slice(&bytes).map_err(provider_error)
}


pub fn take_pending(pending: &mut PendingMap, state: &str, now: OffsetDateTime) -> Result<PendingLogin, OidcDenial> {
    pending
        .remove(&hash_token(state))
        .filter(|login| now - login.created_at < Duration::seconds(PENDING_TTL_SECONDS))
        .ok_or(OidcDenial::BadState)
}


pub fn claim_refresh(gate: &KeyRefreshGate, now: i64) -> bool {
    gate.last
        .try_update(Ordering::SeqCst, Ordering::SeqCst, |last| {
            (now - last >= KEY_REFRESH_INTERVAL_SECONDS).then_some(now)
        })
        .is_ok()
}


pub fn verify_token(client: &OidcClient, oidc: &OidcContext, token: &CoreIdToken, nonce: &str) -> Result<String, ClaimsVerificationError> {
    let verifier = client
        .id_token_verifier()
        .set_allowed_algs(ALLOWED_ALGORITHMS)
        .set_other_audience_verifier_fn(|audience| oidc.config.additional_audiences.iter().any(|trusted| trusted == &**audience));
    token
        .claims(&verifier, &Nonce::new(nonce.to_owned()))
        .map(|claims| claims.subject().to_string())
}


pub fn verify_with_refresh(client: &OidcClient, oidc: &OidcContext, token: &CoreIdToken, nonce: &str) -> Result<String, ClaimsVerificationError> {
    match verify_token(client, oidc, token, nonce) {
        Err(ClaimsVerificationError::SignatureVerification(SignatureVerificationError::NoMatchingKey))
            if claim_refresh(oidc.refresh, OffsetDateTime::now_utc().unix_timestamp()) =>
        {
            tracing::warn!("ID token signed with an unknown key id, refreshing the provider keys once");
            let refreshed =
                build_client(oidc).map_err(|_| ClaimsVerificationError::SignatureVerification(SignatureVerificationError::NoMatchingKey))?;
            verify_token(&refreshed, oidc, token, nonce)
        }
        other => other,
    }
}


pub fn fetch_identity(oidc: &OidcContext, login: PendingLogin, code: &SecretString) -> Result<Identity, OidcDenial> {
    let client = build_client(oidc)?;
    let response = client
        .exchange_code(AuthorizationCode::new(code.expose_secret().to_owned()))
        .map_err(provider_error)?
        .set_pkce_verifier(PkceCodeVerifier::new(login.verifier.expose_secret().to_owned()))
        .request(&oidc.http)
        .map_err(provider_error)?;
    let token = response.id_token().ok_or(OidcDenial::MissingIdToken)?;
    let payload = payload_of(&token.to_string())?;
    let subject = verify_with_refresh(&client, oidc, token, &login.nonce).map_err(|error| match error {
        ClaimsVerificationError::InvalidAudience(_) => {
            tracing::warn!(%error, "ID token rejected");
            audience_denial(&payload, oidc.config)
        }
        other => claims_denial(other),
    })?;
    check_azp(&payload, oidc.config)?;
    Ok(Identity {
        subject,
        groups: groups_of(&payload, &oidc.config.groups_claim),
        amr: groups_of(&payload, CLAIM_AMR),
        acr: payload.get(CLAIM_ACR).and_then(Value::as_str).map(str::to_owned),
        grants: grants_of(&payload, &oidc.config.groups_claim),
        organisation: payload.get(CLAIM_RESOURCE_OWNER).and_then(Value::as_str).map(str::to_owned),
    })
}


pub fn map_roles(config: &OidcConfig, groups: &BTreeSet<String>) -> RoleSet {
    groups.iter().filter_map(|group| config.role_map.get(group)).flatten().cloned().collect()
}


pub fn upsert_external(state: &mut State, username: &str, roles: RoleSet) {
    let changed = state.accounts.get(username).is_none_or(|account| account.roles != roles);
    if changed {
        revoke_user_sessions(&mut state.sessions, username);
    }
    state.credentials.remove(username);
    state.accounts.insert(
        username.to_owned(),
        Account {
            username: username.to_owned(),
            password_hash: EXTERNAL_PASSWORD_HASH.to_owned(),
            roles,
            totp: None,
            sessions_valid_after: None,
        },
    );
}


pub fn audit_denial<Output: Write>(
    context: &Context<Output>,
    now: OffsetDateTime,
    actor: &str,
    denial: OidcDenial,
    source: &str,
) -> Result<(), AuthError> {
    let outcome = if matches!(
        denial,
        OidcDenial::Unmapped
            | OidcDenial::WrongOrganisation
            | OidcDenial::MfaMissing
            | OidcDenial::UnknownRole
            | OidcDenial::WebauthnRequired
            | OidcDenial::BreakGlassRole
    ) {
        Outcome::Denied
    } else {
        Outcome::Failure
    };
    let parameters = [("reason", denial_reason(denial).to_owned()), ("source", source.to_owned())];
    record(context, now, actor, ACTION_LOGIN, OIDC_TARGET, outcome, &parameters)
}


pub fn record_denial<Output: Write>(
    context: &Context<Output>,
    now: OffsetDateTime,
    actor: &str,
    denial: OidcDenial,
    callback: &Callback,
) -> Result<AuthError, AuthError> {
    audit_denial(context, now, actor, denial, &callback.source)?;
    Ok(AuthError::InvalidCredentials)
}


pub fn mfa_satisfied(config: &OidcConfig, identity: &Identity) -> bool {
    identity.amr.iter().any(|method| config.mfa_amr.contains(method)) || identity.acr.as_ref().is_some_and(|class| config.mfa_acr.contains(class))
}


pub fn all_amr_held(config: &OidcConfig, identity: &Identity) -> bool {
    !config.mfa_amr.is_empty() && config.mfa_amr.iter().all(|method| identity.amr.contains(method))
}


pub fn mfa_denied(catalog: &RoleCatalog, config: &OidcConfig, identity: &Identity, roles: &RoleSet) -> bool {
    match config.organisation_id {
        Some(_) => !all_amr_held(config, identity),
        None => requires_mfa(catalog, roles) && !mfa_satisfied(config, identity),
    }
}


pub fn tenant_groups(config: &OidcConfig, identity: &Identity) -> Result<BTreeSet<String>, OidcDenial> {
    match config.organisation_id.as_deref() {
        None => Ok(identity.groups.clone()),
        Some(organisation) if identity.organisation.as_deref() != Some(organisation) => Err(OidcDenial::WrongOrganisation),
        Some(organisation) => Ok(identity
            .groups
            .iter()
            .filter(|group| identity.grants.get(*group).is_some_and(|holders| holders.contains(organisation)))
            .cloned()
            .collect()),
    }
}


pub fn strip_account(state: &mut State, username: &str) -> usize {
    state.accounts.get_mut(username).into_iter().for_each(|account| account.roles.clear());
    state.credentials.remove(username);
    revoke_user_sessions(&mut state.sessions, username)
}


pub fn deny_external<Output: Write>(
    state: &mut State,
    context: &Context<Output>,
    now: OffsetDateTime,
    username: &str,
    denial: OidcDenial,
    mapping: &[(&'static str, String)],
    callback: &Callback,
) -> Result<AuthError, AuthError> {
    let mut working = state.clone();
    let revoked = strip_account(&mut working, username);
    let parameters: Parameters = mapping.iter().cloned().chain(once(("revoked", revoked.to_string()))).collect();
    record(context, now, username, ACTION_OIDC_MAP, username, Outcome::Denied, &parameters)?;
    let error = record_denial(context, now, username, denial, callback)?;
    state.accounts = working.accounts;
    state.sessions = working.sessions;
    state.credentials = working.credentials;
    Ok(error)
}


pub fn grant_external<Output: Write>(
    state: &mut State,
    context: &Context<Output>,
    now: OffsetDateTime,
    username: &str,
    roles: RoleSet,
    callback: &Callback,
) -> Result<SecretString, AuthError> {
    let mut working = state.clone();
    upsert_external(&mut working, username, roles);
    match create_session(&mut working.sessions, username, now, context.random) {
        Ok(token) => {
            let parameters = [("method", "oidc".to_owned()), ("source", callback.source.clone())];
            record(context, now, username, ACTION_LOGIN, OIDC_TARGET, Outcome::Success, &parameters)?;
            state.accounts = working.accounts;
            state.sessions = working.sessions;
            state.credentials = working.credentials;
            Ok(token)
        }
        Err(error) => {
            tracing::error!(%error, "OIDC session creation failed");
            Err(record_denial(context, now, username, OidcDenial::Provider, callback)?)
        }
    }
}


pub fn settle_identity<Output: Write>(
    state: &mut State,
    context: &Context<Output>,
    oidc: &OidcContext,
    now: OffsetDateTime,
    identity: &Identity,
    callback: &Callback,
) -> Result<SecretString, AuthError> {
    let username = format!("{OIDC_PREFIX}{}", identity.subject);
    if check_username(&identity.subject).is_err() {
        Err(record_denial(context, now, ANONYMOUS_ACTOR, OidcDenial::InvalidSubject, callback)?)
    } else {
        let scoped = tenant_groups(oidc.config, identity);
        let groups = scoped.clone().unwrap_or_else(|_| BTreeSet::new());
        let roles = map_roles(oidc.config, &groups);
        let mapping = [("roles", join_roles(&roles)), ("groups", groups.len().to_string())];
        if let Err(denial) = scoped {
            Err(deny_external(state, context, now, &username, denial, &mapping, callback)?)
        } else if roles.is_empty() {
            Err(deny_external(state, context, now, &username, OidcDenial::Unmapped, &mapping, callback)?)
        } else if check_roles(context.catalog, &roles).is_err() {
            Err(deny_external(
                state,
                context,
                now,
                &username,
                OidcDenial::UnknownRole,
                &mapping,
                callback,
            )?)
        } else if break_glass(context.catalog, &roles) {
            Err(deny_external(
                state,
                context,
                now,
                &username,
                OidcDenial::BreakGlassRole,
                &mapping,
                callback,
            )?)
        } else if webauthn_required(context.catalog, &roles) {
            Err(deny_external(
                state,
                context,
                now,
                &username,
                OidcDenial::WebauthnRequired,
                &mapping,
                callback,
            )?)
        } else if mfa_denied(context.catalog, oidc.config, identity, &roles) {
            Err(deny_external(state, context, now, &username, OidcDenial::MfaMissing, &mapping, callback)?)
        } else {
            record(context, now, &username, ACTION_OIDC_MAP, &username, Outcome::Success, &mapping)?;
            grant_external(state, context, now, &username, roles, callback)
        }
    }
}


pub fn complete_login<Output: Write>(
    state: &mut State,
    pending: &mut PendingMap,
    context: &Context<Output>,
    oidc: &OidcContext,
    now: OffsetDateTime,
    callback: &Callback,
) -> Result<SecretString, AuthError> {
    match take_pending(pending, &callback.state, now).and_then(|login| fetch_identity(oidc, login, &callback.code)) {
        Ok(identity) => settle_identity(state, context, oidc, now, &identity, callback),
        Err(denial) => Err(record_denial(context, now, ANONYMOUS_ACTOR, denial, callback)?),
    }
}
