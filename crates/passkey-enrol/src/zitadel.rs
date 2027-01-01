use crate::ceremony::{keep_options, CreateCredential, KeptOptions};
use crate::error::ZitadelFault;
use crate::limits::{DATE_CHARS_MAX, LIST_ENTRIES_MAX, PASSKEY_NAME_PREFIX, ZITADEL_REPLY_MAX};
use crate::selfcheck::parse_body;
use crate::store::{check_user, Claim};
use core_api::types::{TokenFn, ZitadelHttpFn};
use core_api::zitadel_login::{
    classify, is_digits, is_error_id, CallLimits, ErrorReply, ZitadelError, CALL_DEADLINE_SECONDS, ID_MAX_DIGITS, JSON_TYPE,
};
use openidconnect::http::{header, Method, Request, StatusCode};
use openidconnect::HttpResponse;
use secrecy::{ExposeSecret, SecretString};
use serde::de::IgnoredAny;
use serde::Deserialize;
use serde_json::value::RawValue;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io;
use std::time::Duration;


pub const USER_STATE_ACTIVE: &str = "USER_STATE_ACTIVE";


pub const PASSKEY_AUTHENTICATOR: &str = "PASSKEY_AUTHENTICATOR_UNSPECIFIED";


pub const UNRECOGNISED_ID: &str = "unrecognised";


pub const ENROL_CALL_LIMITS: CallLimits = CallLimits {
    max_bytes: ZITADEL_REPLY_MAX,
    deadline: Duration::from_secs(CALL_DEADLINE_SECONDS),
};


/// One tenant's Zitadel: the bare origin, the tenant's organisation id, the injected transport and the enrolment token (read per call).
pub struct ZitadelTarget<'a> {
    pub origin: &'a str,
    pub organisation_id: &'a str,
    pub http: &'a ZitadelHttpFn,
    pub token: &'a TokenFn,
}


/// What a started registration keeps: the passkey id (digits) and the creation options fields that may reach the browser.
#[derive(Debug, PartialEq, Eq)]
pub struct StartedPasskey {
    pub passkey_id: String,
    pub options: KeptOptions,
}


/// What Zitadel said to the verify call: `Unknown` means it may have registered the passkey (a second verify cannot tell, so no retry).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyOutcome {
    Verified,
    Refused,
    Unknown,
}


pub struct Call {
    pub method: Method,
    pub url: String,
    pub body: Vec<u8>,
}


#[derive(Deserialize)]
pub struct UserReply {
    pub user: UserRecord,
}


#[derive(Deserialize)]
pub struct UserRecord {
    #[serde(rename = "userId")]
    pub user_id: String,
    pub state: String,
    pub details: UserDetails,
    #[serde(default)]
    pub human: Option<IgnoredAny>,
}


#[derive(Deserialize)]
pub struct UserDetails {
    #[serde(rename = "resourceOwner")]
    pub resource_owner: String,
}


#[derive(Deserialize)]
pub struct RegisterReply {
    #[serde(rename = "passkeyId")]
    pub passkey_id: String,
    #[serde(rename = "publicKeyCredentialCreationOptions")]
    pub options: CreationOptions,
}


#[derive(Deserialize)]
pub struct CreationOptions {
    #[serde(rename = "publicKey")]
    pub public_key: Box<RawValue>,
}


/// A status that is ours or Zitadel's to answer (401, 403, 429, 5xx, anything not a plain 4xx), never the user's.
pub fn is_unavailable(status: StatusCode) -> bool {
    status == StatusCode::TOO_MANY_REQUESTS || classify(status) != ZitadelError::Refused
}


/// A refused reply's first error id, only in the provider's own `PREFIX-suffix` shape, for the log.
pub fn refusal_id(reply: &HttpResponse) -> String {
    serde_json::from_slice::<ErrorReply>(reply.body())
        .ok()
        .and_then(|parsed| parsed.details.into_iter().filter_map(|detail| detail.id).find(|id| is_error_id(id)))
        .unwrap_or_else(|| UNRECOGNISED_ID.to_owned())
}


/// The user is the claim's own, in the tenant's organisation, a human and exactly `USER_STATE_ACTIVE`.
pub fn is_usable_user(body: &[u8], user_id: &str, organisation_id: &str) -> bool {
    serde_json::from_slice::<UserReply>(body).is_ok_and(|reply| {
        reply.user.user_id == user_id
            && reply.user.details.resource_owner == organisation_id
            && reply.user.state == USER_STATE_ACTIVE
            && reply.user.human.is_some()
    })
}


/// A fixed text and the date (`YYYY-MM-DD`, digits and `-` only), else the fixed text alone.
pub fn passkey_name(date: &str) -> String {
    if date.len() <= DATE_CHARS_MAX && !date.is_empty() && date.bytes().all(|byte| byte.is_ascii_digit() || byte == b'-') {
        format!("{PASSKEY_NAME_PREFIX} {date}")
    } else {
        PASSKEY_NAME_PREFIX.to_owned()
    }
}


pub fn bearer(target: &ZitadelTarget) -> Result<SecretString, ZitadelFault> {
    (target.token)().map_err(|error| {
        tracing::warn!(%error, "enrolment token refused");
        ZitadelFault::Unavailable
    })
}


/// One call: bearer header, no redirect followed; a failure to build, send or read keeps its kind only.
pub fn exchange(target: &ZitadelTarget, token: &SecretString, call: Call) -> Result<HttpResponse, io::Error> {
    let request = Request::builder()
        .method(call.method)
        .uri(call.url)
        .header(header::CONTENT_TYPE, JSON_TYPE)
        .header(header::AUTHORIZATION, format!("Bearer {}", token.expose_secret()))
        .body(call.body)
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    (target.http)(request, ENROL_CALL_LIMITS).map_err(|error| {
        let kind = error.kind();
        tracing::warn!(?kind, "identity provider call failed");
        io::Error::from(kind)
    })
}


/// `exchange` with every failure as one fixed variant.
pub fn transmit(target: &ZitadelTarget, token: &SecretString, call: Call) -> Result<HttpResponse, ZitadelFault> {
    exchange(target, token, call).map_err(|_| ZitadelFault::Unavailable)
}


/// A refused reply as a fault: a plain 4xx is the user's, the rest is ours or Zitadel's.
pub fn fault_of(reply: &HttpResponse) -> ZitadelFault {
    let id = refusal_id(reply);
    let status = reply.status().as_u16();
    tracing::warn!(status, id, "identity provider refused an enrolment call");
    if is_unavailable(reply.status()) {
        ZitadelFault::Unavailable
    } else {
        ZitadelFault::NotUsable
    }
}


pub fn ensure_organisation(target: &ZitadelTarget) -> Result<(), ZitadelFault> {
    is_digits(target.organisation_id, ID_MAX_DIGITS)
        .then_some(())
        .ok_or(ZitadelFault::NotUsable)
}


/// `GET /v2/users/{id}` for a user id alone: in the tenant organisation, human and active; the id is re-checked before the path.
pub fn get_user_id(target: &ZitadelTarget, user_id: &str) -> Result<(), ZitadelFault> {
    check_user(user_id).map_err(|_| ZitadelFault::NotUsable)?;
    ensure_organisation(target)?;
    let token = bearer(target)?;
    let call = Call {
        method: Method::GET,
        url: format!("{}/v2/users/{}", target.origin, user_id),
        body: Vec::new(),
    };
    let reply = transmit(target, &token, call)?;
    if !reply.status().is_success() {
        Err(fault_of(&reply))
    } else if is_usable_user(reply.body(), user_id, target.organisation_id) {
        Ok(())
    } else {
        Err(ZitadelFault::NotUsable)
    }
}


/// The claim's own user: see `get_user_id`.
pub fn get_user(target: &ZitadelTarget, claim: &Claim) -> Result<(), ZitadelFault> {
    get_user_id(target, &claim.user_id)
}


/// The claim's own user: see `register_user`.
pub fn register(target: &ZitadelTarget, claim: &Claim, rp_id: &str) -> Result<StartedPasskey, ZitadelFault> {
    register_user(target, &claim.user_id, rp_id)
}


/// `POST /v2/users/{id}/passkeys`: the passkey id and only the kept creation options.
pub fn register_user(target: &ZitadelTarget, user_id: &str, rp_id: &str) -> Result<StartedPasskey, ZitadelFault> {
    check_user(user_id).map_err(|_| ZitadelFault::NotUsable)?;
    let token = bearer(target)?;
    let call = Call {
        method: Method::POST,
        url: format!("{}/v2/users/{}/passkeys", target.origin, user_id),
        body: json!({"authenticator": PASSKEY_AUTHENTICATOR, "domain": rp_id}).to_string().into_bytes(),
    };
    let reply = transmit(target, &token, call)?;
    if reply.status().is_success() {
        let parsed: RegisterReply = serde_json::from_slice(reply.body()).map_err(|_| ZitadelFault::Unavailable)?;
        is_digits(&parsed.passkey_id, ID_MAX_DIGITS)
            .then_some(())
            .ok_or(ZitadelFault::Unavailable)?;
        let options = keep_options(parsed.options.public_key.get().as_bytes(), rp_id).map_err(|_| ZitadelFault::Options)?;
        let left_out = options.left_out;
        if left_out > 0 {
            tracing::warn!(left_out, "excluded passkeys left out");
        }
        Ok(StartedPasskey {
            passkey_id: parsed.passkey_id,
            options,
        })
    } else {
        Err(fault_of(&reply))
    }
}


/// Start of a ceremony: the user check, then the registration.
pub fn start_passkey(target: &ZitadelTarget, claim: &Claim, rp_id: &str) -> Result<StartedPasskey, ZitadelFault> {
    get_user(target, claim)?;
    register(target, claim, rp_id)
}


/// The typed credential fields only: `transports`, the attachment and the extension results never reach Zitadel.
pub fn verify_body(credential: &CreateCredential, name: &str) -> Value {
    json!({
        "publicKeyCredential": {
            "id": credential.id,
            "rawId": credential.raw_id,
            "type": credential.credential_type,
            "response": {
                "clientDataJSON": credential.response.client_data_json,
                "attestationObject": credential.response.attestation_object,
            },
        },
        "passkeyName": name,
    })
}


/// The ids are checked and the token read before anything is sent: a failure there sent nothing, so it is `Refused`.
pub fn prepare_verify(target: &ZitadelTarget, user_id: &str, passkey_id: &str) -> Result<SecretString, VerifyOutcome> {
    let ids_ok = check_user(user_id).is_ok() && is_digits(passkey_id, ID_MAX_DIGITS);
    ids_ok.then_some(()).ok_or(VerifyOutcome::Refused)?;
    bearer(target).map_err(|_| VerifyOutcome::Refused)
}


/// What the reply to the verify call means: a transport failure, 429, 5xx or a redirect is `Unknown`, any other refusal `Refused`.
pub fn verify_outcome(reply: &HttpResponse) -> VerifyOutcome {
    if reply.status().is_success() {
        VerifyOutcome::Verified
    } else if is_unavailable(reply.status()) && reply.status() != StatusCode::UNAUTHORIZED && reply.status() != StatusCode::FORBIDDEN {
        let id = refusal_id(reply);
        tracing::warn!(id, "identity provider verify outcome unknown");
        VerifyOutcome::Unknown
    } else {
        let id = refusal_id(reply);
        tracing::warn!(id, "identity provider refused the verify call");
        VerifyOutcome::Refused
    }
}


/// The claim's own user: see `verify_user`.
pub fn verify(target: &ZitadelTarget, (claim, passkey_id): (&Claim, &str), (credential, name): (&CreateCredential, &str)) -> VerifyOutcome {
    verify_user(target, (&claim.user_id, passkey_id), (credential, name))
}


/// `POST /v2/users/{id}/passkeys/{passkeyId}` after the spend: nothing here undoes it and no failure is retried.
pub fn verify_user(target: &ZitadelTarget, (user_id, passkey_id): (&str, &str), (credential, name): (&CreateCredential, &str)) -> VerifyOutcome {
    prepare_verify(target, user_id, passkey_id)
        .and_then(|token| {
            let call = Call {
                method: Method::POST,
                url: format!("{}/v2/users/{}/passkeys/{passkey_id}", target.origin, user_id),
                body: verify_body(credential, name).to_string().into_bytes(),
            };
            transmit(target, &token, call).map_err(|_| VerifyOutcome::Unknown)
        })
        .map_or_else(|outcome| outcome, |reply| verify_outcome(&reply))
}


/// The type text `authMethodTypes` carries for a user holding a ready passkey.
pub const PASSKEY_METHOD_RAW: &str = "\"AUTHENTICATION_METHOD_TYPE_PASSKEY\"";


/// The `authentication_methods` reply: a `details` object and an optional list, kept raw so it is counted before any string is built.
#[derive(Deserialize)]
pub struct AuthMethods {
    pub details: BTreeMap<String, IgnoredAny>,
    #[serde(rename = "authMethodTypes", default)]
    pub types: Vec<Box<RawValue>>,
}


/// More than `LIST_ENTRIES_MAX` types is `Over` and nothing of the list is read.
#[derive(Debug, PartialEq, Eq)]
pub enum Presence {
    Over,
    Passkey,
    Absent,
}


/// The count of the list first, then the passkey type looked for in the raw entries; a reply that is not the expected object is `None`.
pub fn parse_presence(body: &[u8]) -> Option<Presence> {
    let methods: AuthMethods = parse_body(body)?;
    Some(if methods.types.len() > LIST_ENTRIES_MAX {
        Presence::Over
    } else if methods.types.iter().any(|raw| raw.get() == PASSKEY_METHOD_RAW) {
        Presence::Passkey
    } else {
        Presence::Absent
    })
}


/// `GET /v2/users/{id}/authentication_methods`: whether the user holds a ready passkey, read under the reply cap with the enrolment role.
pub fn passkey_presence(target: &ZitadelTarget, user_id: &str) -> Result<Presence, ZitadelFault> {
    check_user(user_id).map_err(|_| ZitadelFault::NotUsable)?;
    let token = bearer(target)?;
    let call = Call {
        method: Method::GET,
        url: format!("{}/v2/users/{}/authentication_methods", target.origin, user_id),
        body: Vec::new(),
    };
    let reply = transmit(target, &token, call)?;
    if reply.status().is_success() {
        parse_presence(reply.body()).ok_or(ZitadelFault::Unavailable)
    } else {
        fault_of(&reply);
        Err(ZitadelFault::Unavailable)
    }
}
