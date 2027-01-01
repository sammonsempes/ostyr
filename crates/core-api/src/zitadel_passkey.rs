//! Zitadel passkey session client (T1127A): challenge, assertion checks Zitadel does not make, assertion, session read, callback. No route.

use crate::zitadel_flow::{login_name, valid_username};
use crate::zitadel_login::{
    create_callback, is_digits, is_visible_text, note_unknown_refusal, parse_reply, require_success, send, verified_since, AuthRequest, Call,
    ErrorReply, Factor, Granted, OpenSession, SessionGuard, SessionRead, ZitadelError, ZitadelRuntime, ID_MAX_DIGITS, LOGIN_SESSION_LIFETIME_SECONDS,
    SECRET_TEXT_MAX, SESSION_CREATE_LIMITS, SESSION_READ_LIMITS,
};
use core_auth::oidc::OidcConfig;
use data_encoding::BASE64URL_NOPAD;
use openidconnect::http::{Method, StatusCode};
use openidconnect::HttpResponse;
use secrecy::{ExposeSecret, SecretString};
use serde::de::IgnoredAny;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use time::OffsetDateTime;


/// The life of a session that only carries a challenge: Zitadel accepts an answer past the challenge timeout, so this is the only bound.
pub const PASSKEY_CEREMONY_SECONDS: u64 = 120;


pub const CHALLENGE_ENCODED_MIN: usize = 22;


pub const CHALLENGE_ENCODED_MAX: usize = 171;


pub const ID_ENCODED_MAX: usize = 1_366;


pub const CLIENT_DATA_ENCODED_MAX: usize = 5_462;


pub const AUTHENTICATOR_DATA_ENCODED_MAX: usize = 1_366;


pub const SIGNATURE_ENCODED_MAX: usize = 1_366;


pub const USER_HANDLE_ENCODED_MAX: usize = 342;


pub const ASSERTION_BODY_MAX: usize = 16_384;


pub const CLIENT_DATA_KEYS_MAX: usize = 16;


pub const RP_ID_HASH_BYTES: usize = 32;


pub const AUTHENTICATOR_DATA_MIN: usize = 37;


pub const FLAGS_INDEX: usize = 32;


pub const FLAG_USER_PRESENT: u8 = 0x01;


pub const FLAG_USER_VERIFIED: u8 = 0x04;


pub const CLIENT_DATA_TYPE: &str = "webauthn.get";


pub const CREDENTIAL_TYPE: &str = "public-key";


pub const UV_REQUIRED: &str = "USER_VERIFICATION_REQUIREMENT_REQUIRED";


pub const NO_PASSKEY_ID: &str = "WEBAU-4G8sw";


pub const ASSERTION_REFUSED_ID: &str = "WEBAU-3M9si";


pub const ASSERTION_REPLAYED_ID: &str = "COMMAND-Ioqu5";


pub const USER_NOT_ACTIVE_ID: &str = "COMMAND-Df4b3";


/// An assertion sent after the session's 120 s lifetime (measured live on v4.20.6): 400.
pub const SESSION_EXPIRED_ID: &str = "COMMAND-Hkl3d";


pub const START_LISTED_IDS: [&str; 4] = [
    crate::zitadel_login::USER_UNKNOWN_ID,
    crate::zitadel_login::USER_INACTIVE_ID,
    USER_NOT_ACTIVE_ID,
    NO_PASSKEY_ID,
];


pub const ASSERT_LISTED_IDS: [&str; 5] = [
    ASSERTION_REFUSED_ID,
    ASSERTION_REPLAYED_ID,
    SESSION_EXPIRED_ID,
    crate::zitadel_login::USER_INACTIVE_ID,
    USER_NOT_ACTIVE_ID,
];


/// The challenge a login page hands to the browser, and the session that holds it; no credential id is ever kept.
#[derive(Debug)]
pub struct PasskeyChallenge {
    pub session: OpenSession,
    pub challenge: String,
}


#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssertionResponse {
    #[serde(rename = "clientDataJSON")]
    pub client_data_json: String,
    #[serde(rename = "authenticatorData")]
    pub authenticator_data: String,
    pub signature: String,
    #[serde(rename = "userHandle", default)]
    pub user_handle: Option<String>,
}


/// The browser's `PublicKeyCredential` JSON; the two optional keys browsers add are accepted and dropped.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PasskeyAssertion {
    pub id: String,
    #[serde(rename = "rawId")]
    pub raw_id: String,
    #[serde(rename = "type")]
    pub credential_type: String,
    pub response: AssertionResponse,
    #[serde(rename = "authenticatorAttachment", default)]
    pub authenticator_attachment: Option<IgnoredAny>,
    #[serde(rename = "clientExtensionResults", default)]
    pub client_extension_results: Option<BTreeMap<String, IgnoredAny>>,
}


#[derive(Deserialize)]
pub struct ClientData {
    #[serde(rename = "type")]
    pub kind: String,
    pub challenge: String,
    pub origin: String,
    #[serde(rename = "crossOrigin", default)]
    pub cross_origin: Option<bool>,
}


#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StartReply {
    pub session_id: String,
    pub session_token: String,
    pub challenges: StartChallenges,
}


#[derive(Deserialize)]
pub struct StartChallenges {
    #[serde(rename = "webAuthN")]
    pub web_authn: StartWebAuthn,
}


#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StartWebAuthn {
    pub public_key_credential_request_options: RequestOptions,
}


#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RequestOptions {
    pub public_key: PublicKeyOptions,
}


#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicKeyOptions {
    pub challenge: String,
    pub rp_id: String,
}


#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionPatched {
    pub session_token: String,
}


/// Base64url without padding: letters, digits, `-` and `_`, within the encoded bounds.
pub fn is_encoded(text: &str, min: usize, max: usize) -> bool {
    (min..=max).contains(&text.len()) && text.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}


/// The shape of every assertion field, checked on the encoded text before any decoding.
pub fn check_shapes(assertion: &PasskeyAssertion) -> Result<(), ZitadelError> {
    let response = &assertion.response;
    let handle_ok = response
        .user_handle
        .as_deref()
        .is_none_or(|handle| is_encoded(handle, 1, USER_HANDLE_ENCODED_MAX));
    let extensions_empty = assertion.client_extension_results.as_ref().is_none_or(BTreeMap::is_empty);
    if is_encoded(&assertion.id, 1, ID_ENCODED_MAX)
        && assertion.id == assertion.raw_id
        && assertion.credential_type == CREDENTIAL_TYPE
        && is_encoded(&response.client_data_json, 1, CLIENT_DATA_ENCODED_MAX)
        && is_encoded(&response.authenticator_data, 1, AUTHENTICATOR_DATA_ENCODED_MAX)
        && is_encoded(&response.signature, 1, SIGNATURE_ENCODED_MAX)
        && handle_ok
        && extensions_empty
    {
        Ok(())
    } else {
        Err(ZitadelError::AssertionRefused)
    }
}


/// The peer's JSON as a typed assertion; every parse failure is one fixed error, never the serde text.
pub fn parse_assertion(body: &[u8]) -> Result<PasskeyAssertion, ZitadelError> {
    if body.len() > ASSERTION_BODY_MAX {
        Err(ZitadelError::AssertionRefused)
    } else {
        let assertion: PasskeyAssertion = serde_json::from_slice(body).map_err(|error| {
            let category = error.classify();
            tracing::debug!(?category, "passkey assertion is malformed");
            ZitadelError::AssertionRefused
        })?;
        check_shapes(&assertion).map(|()| assertion)
    }
}


pub fn decode_field(text: &str) -> Result<Vec<u8>, ZitadelError> {
    BASE64URL_NOPAD.decode(text.as_bytes()).map_err(|_| ZitadelError::AssertionRefused)
}


/// The client data: counted keys, then typed; type, challenge, origin and cross-origin flag.
pub fn read_client_data(assertion: &PasskeyAssertion) -> Result<ClientData, ZitadelError> {
    let bytes = decode_field(&assertion.response.client_data_json)?;
    let keys: BTreeMap<String, IgnoredAny> = serde_json::from_slice(&bytes).map_err(|_| ZitadelError::AssertionRefused)?;
    if keys.len() > CLIENT_DATA_KEYS_MAX {
        Err(ZitadelError::AssertionRefused)
    } else {
        serde_json::from_slice(&bytes).map_err(|_| ZitadelError::AssertionRefused)
    }
}


/// Ostyr's own checks of what Zitadel does not check: client data type, challenge, origin, and the relying party hash and flags.
pub fn check_client_data(assertion: &PasskeyAssertion, expected_challenge: &str, (rp_id, rp_origin): (&str, &str)) -> Result<(), ZitadelError> {
    check_shapes(assertion)?;
    let data = read_client_data(assertion)?;
    let authenticator = decode_field(&assertion.response.authenticator_data)?;
    let hash_ok = authenticator
        .get(..RP_ID_HASH_BYTES)
        .is_some_and(|prefix| prefix == Sha256::digest(rp_id.as_bytes()).as_slice());
    let flags = authenticator.get(FLAGS_INDEX).copied().unwrap_or(0);
    if data.kind == CLIENT_DATA_TYPE
        && data.challenge == expected_challenge
        && data.origin == rp_origin
        && data.cross_origin != Some(true)
        && authenticator.len() >= AUTHENTICATOR_DATA_MIN
        && hash_ok
        && flags & FLAG_USER_PRESENT != 0
        && flags & FLAG_USER_VERIFIED != 0
    {
        Ok(())
    } else {
        Err(ZitadelError::AssertionRefused)
    }
}


/// The error ids of a refusal reply (`details[].id`), empty when the body has none.
pub fn error_ids(reply: &HttpResponse) -> Vec<String> {
    serde_json::from_slice::<ErrorReply>(reply.body()).map_or_else(
        |error| {
            let category = error.classify();
            tracing::debug!(?category, "identity provider refusal has no details");
            Vec::new()
        },
        |parsed| parsed.details.into_iter().filter_map(|detail| detail.id).collect(),
    )
}


/// A refused challenge request by status and error id only: a user without a usable passkey takes the decoy path.
pub fn start_refusal(runtime: &ZitadelRuntime, reply: &HttpResponse) -> ZitadelError {
    let status = reply.status();
    let ids = error_ids(reply);
    let no_passkey = ids.iter().any(|id| id == NO_PASSKEY_ID);
    if matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN) {
        ZitadelError::ClientRejected
    } else if status == StatusCode::TOO_MANY_REQUESTS {
        ZitadelError::Unavailable
    } else {
        note_unknown_refusal(runtime, &ids, &START_LISTED_IDS);
        if status.is_client_error() || (status == StatusCode::INTERNAL_SERVER_ERROR && no_passkey) {
            ZitadelError::NoUsableUser
        } else {
            ZitadelError::Unavailable
        }
    }
}


/// A refused assertion by status and error id only: an unlisted 500 stays unavailable, never a refusal.
pub fn assertion_refusal(runtime: &ZitadelRuntime, reply: &HttpResponse) -> ZitadelError {
    let status = reply.status();
    let ids = error_ids(reply);
    let refused_500 = ids.iter().any(|id| id == ASSERTION_REFUSED_ID);
    if matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN) {
        ZitadelError::ClientRejected
    } else if status == StatusCode::TOO_MANY_REQUESTS {
        ZitadelError::Unavailable
    } else {
        note_unknown_refusal(runtime, &ids, &ASSERT_LISTED_IDS);
        if status.is_client_error() || (status == StatusCode::INTERNAL_SERVER_ERROR && refused_500) {
            ZitadelError::AssertionRefused
        } else {
            ZitadelError::Unavailable
        }
    }
}


/// Step 1: a session holding the user check and a user-verifying WebAuthn challenge, living `PASSKEY_CEREMONY_SECONDS` only.
pub fn start_passkey_session(runtime: &ZitadelRuntime, token: &SecretString, username: &str) -> Result<PasskeyChallenge, ZitadelError> {
    let rp_id = runtime.config.rp_id.as_deref().ok_or(ZitadelError::Internal)?;
    valid_username(username).then_some(()).ok_or(ZitadelError::NoUsableUser)?;
    open_challenge_session(runtime, token, (rp_id, json!({"loginName": login_name(runtime, username)})))
}


/// The same challenge for a user named by its Zitadel id (digits only, measured live on v4.20.6 in AC2C0): a step-up for the session's own user.
pub fn start_passkey_session_by_id(runtime: &ZitadelRuntime, token: &SecretString, user_id: &str) -> Result<PasskeyChallenge, ZitadelError> {
    let rp_id = runtime.config.rp_id.as_deref().ok_or(ZitadelError::Internal)?;
    is_digits(user_id, ID_MAX_DIGITS).then_some(()).ok_or(ZitadelError::NoUsableUser)?;
    open_challenge_session(runtime, token, (rp_id, json!({"userId": user_id})))
}


/// The one `POST /v2/sessions` of both starts: `user_check` is the `checks.user` object.
pub fn open_challenge_session(
    runtime: &ZitadelRuntime,
    token: &SecretString,
    (rp_id, user_check): (&str, Value),
) -> Result<PasskeyChallenge, ZitadelError> {
    let body = json!({
        "checks": {"user": user_check},
        "challenges": {"webAuthN": {"domain": rp_id, "userVerificationRequirement": UV_REQUIRED}},
        "lifetime": format!("{PASSKEY_CEREMONY_SECONDS}s"),
    });
    let call = Call {
        method: Method::POST,
        url: format!("{}/v2/sessions", runtime.origin),
        token: Some(token),
        body: body.to_string().into_bytes(),
    };
    let reply = send(runtime, SESSION_CREATE_LIMITS, call)?;
    let accepted = if matches!(reply.status(), StatusCode::OK | StatusCode::CREATED) {
        Ok(reply)
    } else {
        Err(start_refusal(runtime, &reply))
    }?;
    let started: StartReply = parse_reply(&accepted)?;
    let options = started.challenges.web_authn.public_key_credential_request_options.public_key;
    if is_digits(&started.session_id, ID_MAX_DIGITS)
        && is_visible_text(&started.session_token, SECRET_TEXT_MAX)
        && is_encoded(&options.challenge, CHALLENGE_ENCODED_MIN, CHALLENGE_ENCODED_MAX)
        && options.rp_id == rp_id
    {
        Ok(PasskeyChallenge {
            session: OpenSession {
                id: started.session_id,
                token: SecretString::from(started.session_token),
            },
            challenge: options.challenge,
        })
    } else {
        Err(ZitadelError::BadReply)
    }
}


/// Step 2: the assertion built from the typed fields only; returns the session token Zitadel issues with the factor.
pub fn set_passkey_assertion(
    runtime: &ZitadelRuntime,
    token: &SecretString,
    session: &OpenSession,
    assertion: &PasskeyAssertion,
) -> Result<SecretString, ZitadelError> {
    let response = &assertion.response;
    let data = match response.user_handle.as_ref() {
        Some(handle) => json!({
            "authenticatorData": response.authenticator_data,
            "clientDataJSON": response.client_data_json,
            "signature": response.signature,
            "userHandle": handle,
        }),
        None => json!({
            "authenticatorData": response.authenticator_data,
            "clientDataJSON": response.client_data_json,
            "signature": response.signature,
        }),
    };
    let body = json!({
        "sessionToken": session.token.expose_secret(),
        "checks": {"webAuthN": {"credentialAssertionData": {
            "id": assertion.id,
            "rawId": assertion.raw_id,
            "type": assertion.credential_type,
            "response": data,
        }}},
        "lifetime": format!("{LOGIN_SESSION_LIFETIME_SECONDS}s"),
    });
    let call = Call {
        method: Method::PATCH,
        url: format!("{}/v2/sessions/{}", runtime.origin, session.id),
        token: Some(token),
        body: body.to_string().into_bytes(),
    };
    let reply = send(runtime, SESSION_CREATE_LIMITS, call)?;
    let accepted = if reply.status() == StatusCode::OK {
        Ok(reply)
    } else {
        Err(assertion_refusal(runtime, &reply))
    }?;
    let patched: SessionPatched = parse_reply(&accepted)?;
    if is_visible_text(&patched.session_token, SECRET_TEXT_MAX) {
        Ok(SecretString::from(patched.session_token))
    } else {
        Err(ZitadelError::BadReply)
    }
}


/// Step 3: the session must show a user-verified WebAuthn factor set in this flow and a user of the tenant organisation.
pub fn check_passkey_session(runtime: &ZitadelRuntime, token: &SecretString, session_id: &str, started: OffsetDateTime) -> Result<(), ZitadelError> {
    let call = Call {
        method: Method::GET,
        url: format!("{}/v2/sessions/{session_id}", runtime.origin),
        token: Some(token),
        body: Vec::new(),
    };
    let read: SessionRead = parse_reply(&require_success(send(runtime, SESSION_READ_LIMITS, call)?)?)?;
    let factors = read.session.factors;
    let user_verified = factors.web_authn.as_ref().and_then(|found| found.user_verified);
    let stamped = factors.web_authn.map(|found| Factor {
        verified_at: found.verified_at,
        organization_id: None,
    });
    verified_since(stamped.as_ref(), started)?;
    if user_verified != Some(true) {
        Err(ZitadelError::FactorMissing)
    } else if factors.user.and_then(|user| user.organization_id).as_deref() == Some(runtime.config.organisation_id.as_str()) {
        Ok(())
    } else {
        Err(ZitadelError::WrongOrganisation)
    }
}


/// Steps 1 to 4 of a passkey login on a started challenge; the guard is built first, so any refusal deletes the session.
pub fn passkey_login<'a>(
    runtime: &'a ZitadelRuntime,
    config: &OidcConfig,
    request: &AuthRequest,
    (challenge, assertion): (PasskeyChallenge, &PasskeyAssertion),
    (started, source): (OffsetDateTime, &str),
) -> Result<Granted<'a>, ZitadelError> {
    let token = (runtime.token)()?;
    let guard = SessionGuard {
        runtime,
        token: token.clone(),
        id: challenge.session.id.clone(),
        keep: false,
    };
    let rp_id = runtime.config.rp_id.as_deref().ok_or(ZitadelError::Internal)?;
    let rp_origin = runtime.rp_origin.as_deref().ok_or(ZitadelError::Internal)?;
    check_client_data(assertion, &challenge.challenge, (rp_id, rp_origin))?;
    let fresh = set_passkey_assertion(runtime, &token, &challenge.session, assertion)?;
    check_passkey_session(runtime, &token, &challenge.session.id, started)?;
    let session = OpenSession {
        id: challenge.session.id.clone(),
        token: fresh,
    };
    create_callback(runtime, &token, config, (request, &session), source).map(|callback| Granted { callback, session: guard })
}
