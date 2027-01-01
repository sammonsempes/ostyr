use crate::code::is_well_formed;
use crate::error::CeremonyError;
use crate::limits::{
    CHALLENGE_ENCODED_MAX, CHALLENGE_ENCODED_MIN, CLIENT_DATA_KEYS_MAX, CREDENTIAL_BODY_MAX, CREDENTIAL_ID_MAX, CREDENTIAL_ID_START,
    CREDENTIAL_LENGTH_INDEX, ENCODED_BLOB_MAX, ENCODED_ID_MAX, ES256, EXCLUDED_MAX, FLAGS_INDEX, FLAG_ATTESTED, FLAG_USER_PRESENT,
    FLAG_USER_VERIFIED, MILLIS_PER_SECOND, OPTIONS_BODY_MAX, RP_ID_HASH_BYTES, RS256, TRANSPORTS_MAX, USER_HANDLE_ENCODED_MAX, USER_NAME_CHARS_MAX,
};
use core_pg::scope::{tenant_scope, TenantScope};
use data_encoding::BASE64URL_NOPAD;
use serde::de::IgnoredAny;
use serde::Deserialize;
use serde_bytes::ByteBuf;
use serde_json::value::RawValue;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use url::{Origin, Url};
use visible_text::{is_invisible, is_readable};


pub const CLIENT_DATA_TYPE: &str = "webauthn.create";


pub const CREDENTIAL_TYPE: &str = "public-key";


pub const ATTESTATION_FORMAT: &str = "none";


pub const KNOWN_CLIENT_DATA_KEYS: [&str; 4] = ["type", "challenge", "origin", "crossOrigin"];


/// The browser's `PublicKeyCredential` JSON for a creation; `transports`, the attachment and an empty `clientExtensionResults` are accepted and dropped.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateCredential {
    pub id: String,
    #[serde(rename = "rawId")]
    pub raw_id: String,
    #[serde(rename = "type")]
    pub credential_type: String,
    pub response: CreateResponse,
    #[serde(rename = "authenticatorAttachment", default)]
    pub authenticator_attachment: Option<IgnoredAny>,
    #[serde(rename = "clientExtensionResults", default)]
    pub client_extension_results: Option<BTreeMap<String, IgnoredAny>>,
}


#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateResponse {
    #[serde(rename = "clientDataJSON")]
    pub client_data_json: String,
    #[serde(rename = "attestationObject")]
    pub attestation_object: String,
    #[serde(default)]
    pub transports: Option<Vec<IgnoredAny>>,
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


/// `{fmt, attStmt, authData}` and nothing else: any other key is refused before its value is read.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Attestation {
    pub fmt: String,
    #[serde(rename = "attStmt")]
    pub statement: EmptyStatement,
    #[serde(rename = "authData")]
    pub auth_data: ByteBuf,
}


/// An empty map: a key, whatever its value, is refused without descending into the value.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmptyStatement {}


#[derive(Deserialize)]
pub struct ZitadelOptions {
    pub challenge: String,
    pub rp: ZitadelRp,
    pub user: ZitadelUser,
    #[serde(rename = "excludeCredentials", default)]
    pub excluded: Option<Box<RawValue>>,
}


/// One entry of `excludeCredentials`; any other field is dropped.
#[derive(Deserialize)]
pub struct ExcludedEntry {
    #[serde(rename = "type")]
    pub kind: String,
    pub id: String,
}


#[derive(Deserialize)]
pub struct ZitadelRp {
    pub id: String,
}


#[derive(Deserialize)]
pub struct ZitadelUser {
    pub id: String,
    pub name: String,
    #[serde(rename = "displayName")]
    pub display_name: String,
}


/// The only Zitadel creation-option fields that reach the browser; `left_out` counts the excluded entries that do not.
#[derive(Debug, PartialEq, Eq)]
pub struct KeptOptions {
    pub challenge: String,
    pub user_id: String,
    pub user_name: String,
    pub user_display_name: String,
    pub excluded: Vec<String>,
    pub left_out: usize,
}


pub fn ensure(condition: bool, refusal: CeremonyError) -> Result<(), CeremonyError> {
    condition.then_some(()).ok_or(refusal)
}


/// Base64url without padding: letters, digits, `-` and `_`, within the encoded bounds.
pub fn is_encoded(text: &str, min: usize, max: usize) -> bool {
    (min..=max).contains(&text.len()) && text.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}


/// At most `USER_NAME_CHARS_MAX` characters, none invisible or spoofable, and at least one letter or number that renders.
pub fn is_shown_text(text: &str) -> bool {
    text.chars().count() <= USER_NAME_CHARS_MAX && !text.chars().any(is_invisible) && is_readable(text)
}


/// The peer's JSON as a typed credential: body cap, typed parse, then every encoded length before any decoding.
pub fn parse_credential(body: &[u8]) -> Result<CreateCredential, CeremonyError> {
    ensure(body.len() <= CREDENTIAL_BODY_MAX, CeremonyError::Malformed)?;
    let credential: CreateCredential = serde_json::from_slice(body).map_err(|_| CeremonyError::Malformed)?;
    let response = &credential.response;
    ensure(is_encoded(&credential.id, 1, ENCODED_ID_MAX), CeremonyError::Malformed)?;
    ensure(credential.id == credential.raw_id, CeremonyError::Malformed)?;
    ensure(credential.credential_type == CREDENTIAL_TYPE, CeremonyError::Malformed)?;
    ensure(is_encoded(&response.client_data_json, 1, ENCODED_BLOB_MAX), CeremonyError::Malformed)?;
    ensure(is_encoded(&response.attestation_object, 1, ENCODED_BLOB_MAX), CeremonyError::Malformed)?;
    ensure(
        response.transports.as_ref().is_none_or(|transports| transports.len() <= TRANSPORTS_MAX),
        CeremonyError::Malformed,
    )?;
    ensure(
        credential.client_extension_results.as_ref().is_none_or(BTreeMap::is_empty),
        CeremonyError::Malformed,
    )?;
    Ok(credential)
}


/// A key that ASCII-case-folds to a field this service reads without being that field.
pub fn is_case_variant(key: &str) -> bool {
    KNOWN_CLIENT_DATA_KEYS
        .iter()
        .any(|known| key.eq_ignore_ascii_case(known) && key != *known)
}


/// The client data: keys counted and case-checked, then typed (a duplicated known key is refused by the typed parse).
pub fn read_client_data(credential: &CreateCredential) -> Result<ClientData, CeremonyError> {
    let bytes = BASE64URL_NOPAD
        .decode(credential.response.client_data_json.as_bytes())
        .map_err(|_| CeremonyError::ClientData)?;
    let keys: BTreeMap<String, IgnoredAny> = serde_json::from_slice(&bytes).map_err(|_| CeremonyError::ClientData)?;
    ensure(keys.len() <= CLIENT_DATA_KEYS_MAX, CeremonyError::ClientData)?;
    ensure(keys.keys().all(|key| !is_case_variant(key)), CeremonyError::ClientData)?;
    serde_json::from_slice(&bytes).map_err(|_| CeremonyError::ClientData)
}


/// The origin of `rp_origin` as a browser serialises it (scheme, lower-case host, default port dropped); `None` for an opaque origin.
pub fn canonical_origin(rp_origin: &str) -> Option<String> {
    Url::parse(rp_origin)
        .ok()
        .map(|url| url.origin())
        .filter(Origin::is_tuple)
        .map(|origin| origin.ascii_serialization())
}


/// Type, challenge and origin of the client data, and the cross-origin flag.
pub fn check_client_data(credential: &CreateCredential, expected_challenge: &str, rp_origin: &str) -> Result<(), CeremonyError> {
    let data = read_client_data(credential)?;
    ensure(data.kind == CLIENT_DATA_TYPE, CeremonyError::ClientData)?;
    ensure(data.challenge == expected_challenge, CeremonyError::ClientData)?;
    ensure(
        canonical_origin(rp_origin).is_some_and(|origin| data.origin == origin),
        CeremonyError::ClientData,
    )?;
    ensure(data.cross_origin != Some(true), CeremonyError::ClientData)
}


/// The attestation object as the typed `{fmt: "none", attStmt: {}, authData}` and nothing else.
pub fn read_attestation(credential: &CreateCredential) -> Result<Attestation, CeremonyError> {
    let bytes = BASE64URL_NOPAD
        .decode(credential.response.attestation_object.as_bytes())
        .map_err(|_| CeremonyError::Attestation)?;
    let attestation: Attestation = serde_cbor_2::from_slice(&bytes).map_err(|_| CeremonyError::Attestation)?;
    ensure(attestation.fmt == ATTESTATION_FORMAT, CeremonyError::Attestation).map(|()| attestation)
}


/// The relying party hash, the flags, and the attested credential id equal to the raw id with a key after it; only `.get` is used.
pub fn check_auth_data(auth_data: &[u8], rp_id: &str, raw_id: &[u8]) -> Result<(), CeremonyError> {
    let hash_ok = auth_data
        .get(..RP_ID_HASH_BYTES)
        .is_some_and(|prefix| prefix == Sha256::digest(rp_id.as_bytes()).as_slice());
    let flags = auth_data.get(FLAGS_INDEX).copied().unwrap_or(0);
    let high = auth_data.get(CREDENTIAL_LENGTH_INDEX).copied().unwrap_or(0);
    let low = auth_data.get(CREDENTIAL_LENGTH_INDEX + 1).copied().unwrap_or(0);
    let length = usize::from(u16::from_be_bytes([high, low]));
    ensure(hash_ok, CeremonyError::AuthData)?;
    ensure(flags & FLAG_USER_PRESENT != 0, CeremonyError::AuthData)?;
    ensure(flags & FLAG_USER_VERIFIED != 0, CeremonyError::AuthData)?;
    ensure(flags & FLAG_ATTESTED != 0, CeremonyError::AuthData)?;
    ensure(length <= CREDENTIAL_ID_MAX, CeremonyError::AuthData)?;
    let end = CREDENTIAL_ID_START + length;
    let attested = auth_data.get(CREDENTIAL_ID_START..end).ok_or(CeremonyError::AuthData)?;
    ensure(attested == raw_id, CeremonyError::AuthData)?;
    ensure(auth_data.len() > end, CeremonyError::AuthData)
}


/// Every check before any write: client data, attestation format, authenticator data.
pub fn check_credential(credential: &CreateCredential, expected_challenge: &str, (rp_id, rp_origin): (&str, &str)) -> Result<(), CeremonyError> {
    check_client_data(credential, expected_challenge, rp_origin)?;
    let attestation = read_attestation(credential)?;
    let raw_id = BASE64URL_NOPAD
        .decode(credential.raw_id.as_bytes())
        .map_err(|_| CeremonyError::Malformed)?;
    check_auth_data(&attestation.auth_data, rp_id, &raw_id)
}


/// The id of an entry that names a public key and decodes to 1 to `CREDENTIAL_ID_MAX` bytes (`is_encoded` accepts a length `atob` refuses).
pub fn excluded_id(entry: &RawValue) -> Option<String> {
    serde_json::from_str::<ExcludedEntry>(entry.get())
        .ok()
        .filter(|parsed| parsed.kind == CREDENTIAL_TYPE && parsed.id.len() <= ENCODED_ID_MAX)
        .map(|parsed| parsed.id)
        .filter(|id| {
            BASE64URL_NOPAD
                .decode(id.as_bytes())
                .is_ok_and(|bytes| (1..=CREDENTIAL_ID_MAX).contains(&bytes.len()))
        })
}


/// The ids kept from the first `EXCLUDED_MAX` entries and the count left out; a value that is not a list counts as one, never as a refusal.
pub fn keep_excluded(list: &RawValue) -> (Vec<String>, usize) {
    serde_json::from_str::<Vec<Box<RawValue>>>(list.get()).map_or((Vec::new(), 1), |entries| {
        let kept: Vec<String> = entries.iter().take(EXCLUDED_MAX).filter_map(|entry| excluded_id(entry)).collect();
        let left_out = entries.len().saturating_sub(kept.len());
        (kept, left_out)
    })
}


/// The creation options Zitadel returned (the `publicKey` object): only the kept fields survive, and `rp.id` must be ours.
pub fn keep_options(public_key: &[u8], rp_id: &str) -> Result<KeptOptions, CeremonyError> {
    ensure(public_key.len() <= OPTIONS_BODY_MAX, CeremonyError::Options)?;
    let options: ZitadelOptions = serde_json::from_slice(public_key).map_err(|_| CeremonyError::Options)?;
    ensure(options.rp.id == rp_id, CeremonyError::Options)?;
    ensure(
        is_encoded(&options.challenge, CHALLENGE_ENCODED_MIN, CHALLENGE_ENCODED_MAX),
        CeremonyError::Options,
    )?;
    ensure(is_encoded(&options.user.id, 1, USER_HANDLE_ENCODED_MAX), CeremonyError::Options)?;
    ensure(is_shown_text(&options.user.name), CeremonyError::Options)?;
    ensure(is_shown_text(&options.user.display_name), CeremonyError::Options)?;
    let (excluded, left_out) = options.excluded.as_deref().map_or((Vec::new(), 0), keep_excluded);
    Ok(KeptOptions {
        challenge: options.challenge,
        user_id: options.user.id,
        user_name: options.user.name,
        user_display_name: options.user.display_name,
        excluded,
        left_out,
    })
}


/// The reply to the browser, rebuilt from the kept fields and the service's own settings, never forwarded; no key for an empty exclusion.
pub fn creation_options(kept: &KeptOptions, (rp_id, rp_name): (&str, &str), ceremony_seconds: u64) -> Value {
    let mut options = json!({
        "rp": {"id": rp_id, "name": rp_name},
        "user": {"id": kept.user_id, "name": kept.user_name, "displayName": kept.user_display_name},
        "challenge": kept.challenge,
        "pubKeyCredParams": [
            {"type": CREDENTIAL_TYPE, "alg": ES256},
            {"type": CREDENTIAL_TYPE, "alg": RS256},
        ],
        "authenticatorSelection": {"residentKey": "required", "requireResidentKey": true, "userVerification": "required"},
        "attestation": ATTESTATION_FORMAT,
        "timeout": ceremony_seconds.saturating_mul(MILLIS_PER_SECOND),
    });
    if let Some(fields) = options.as_object_mut().filter(|_| !kept.excluded.is_empty()) {
        let excluded = kept.excluded.iter().map(|id| json!({"type": CREDENTIAL_TYPE, "id": id})).collect();
        fields.insert("excludeCredentials".to_owned(), excluded);
    }
    options
}


/// The link fragment `<tenant>.<code>`, split at the last `.` (a tenant may hold a `.`, the code never does).
pub fn split_fragment(fragment: &str) -> Result<(TenantScope, &str), CeremonyError> {
    let (tenant, code) = fragment.rsplit_once('.').ok_or(CeremonyError::Link)?;
    ensure(is_well_formed(code), CeremonyError::Link)?;
    let scope = tenant_scope(tenant).map_err(|_| CeremonyError::Link)?;
    Ok((scope, code))
}
