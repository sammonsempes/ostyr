//! The `decoy` command: one passkey on the login decoy user, its private key made in memory and dropped, so the decoy path is a real ceremony.

use crate::ceremony::{canonical_origin, CreateCredential, CreateResponse, ATTESTATION_FORMAT, CLIENT_DATA_TYPE, CREDENTIAL_TYPE};
use crate::cli::{fault_refusal, open_cli_audit, record, with_target, Deps, Prepared, Request};
use crate::error::{CliError, EnrolError};
use crate::limits::{
    COORDINATE_BYTES, COSE_HEAD, COSE_Y_HEAD, COUNTER_AND_AAGUID_BYTES, DECOY_CREDENTIAL_BYTES, DECOY_CREDENTIAL_LENGTH, FLAG_ATTESTED,
    FLAG_USER_PRESENT, FLAG_USER_VERIFIED, PASSKEY_NAME_PREFIX, POINT_BYTES, POINT_TAG,
};
use crate::recorded::read_decoy;
use crate::settings::EnrolSettings;
use crate::zitadel::{get_user_id, list_passkeys, register_user, verify_user, PasskeyEntry, Passkeys, VerifyOutcome, ZitadelTarget, PASSKEY_READY};
use core_audit::log::AuditLog;
use core_audit::model::Outcome;
use data_encoding::BASE64URL_NOPAD;
use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
use serde::Serialize;
use serde_bytes::ByteBuf;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::File;


pub const DECOY_COMMAND: &str = "decoy";


pub const DECOY_ACTION: &str = "enrol.decoy";


pub const REASON_PRESENT: &str = "decoy_present";


pub const REASON_REGISTERED: &str = "decoy_registered";


pub const REASON_FAILED: &str = "decoy_failed";


pub const REASON_UNKNOWN: &str = "decoy_unknown";


/// What one `decoy` run did; a failure carries its named refusal.
#[derive(Debug)]
pub enum DecoyOutcome {
    Present,
    Registered,
    Unknown,
    Failed(CliError),
}


/// The attestation object of format `none`: `{fmt, attStmt: {}, authData}`, `authData` a CBOR byte string.
#[derive(Serialize)]
pub struct AttestationOut {
    pub fmt: &'static str,
    #[serde(rename = "attStmt")]
    pub statement: BTreeMap<String, String>,
    #[serde(rename = "authData")]
    pub auth_data: ByteBuf,
}


/// A fresh P-256 key made and read back in memory; only the public point leaves, the PKCS#8 bytes and the pair are dropped on return.
pub fn generate_point() -> Result<[u8; POINT_BYTES], CliError> {
    let rng = SystemRandom::new();
    let algorithm = &ECDSA_P256_SHA256_FIXED_SIGNING;
    EcdsaKeyPair::generate_pkcs8(algorithm, &rng)
        .ok()
        .and_then(|document| EcdsaKeyPair::from_pkcs8(algorithm, document.as_ref(), &rng).ok())
        .and_then(|pair| <[u8; POINT_BYTES]>::try_from(pair.public_key().as_ref()).ok())
        .ok_or(CliError::Key)
}


/// The fixed name of the decoy's passkey: the same text names the registration and is looked for in the list.
pub fn decoy_name(rp_id: &str) -> String {
    format!("{PASSKEY_NAME_PREFIX} decoy {rp_id}")
}


/// A ready passkey that carries the decoy's own name; a ready passkey of another name does not count.
pub fn is_present(entries: &[PasskeyEntry], name: &str) -> bool {
    entries.iter().any(|entry| entry.state == PASSKEY_READY && entry.name == name)
}


/// `x` and `y` of an uncompressed point `04 || x || y`, or `None` for any other shape.
pub fn coordinates(point: &[u8; POINT_BYTES]) -> Option<(&[u8], &[u8])> {
    point
        .split_first()
        .filter(|(tag, _rest)| **tag == POINT_TAG)
        .and_then(|(_tag, rest)| rest.split_at_checked(COORDINATE_BYTES))
}


/// The COSE EC2 key (kty 2, alg -7, crv 1, x, y) with `x` and `y` as byte strings.
pub fn cose_key(point: &[u8; POINT_BYTES]) -> Result<Vec<u8>, CliError> {
    coordinates(point)
        .map(|(x_bytes, y_bytes)| [COSE_HEAD.as_slice(), x_bytes, COSE_Y_HEAD.as_slice(), y_bytes].concat())
        .ok_or(CliError::Key)
}


/// `SHA-256(rp_id) || UP UV AT || counter 0 || zero AAGUID || credential id length || credential id || COSE key`.
pub fn auth_data(rp_id: &str, credential_id: &[u8; DECOY_CREDENTIAL_BYTES], point: &[u8; POINT_BYTES]) -> Result<Vec<u8>, CliError> {
    let flags = [FLAG_USER_PRESENT | FLAG_USER_VERIFIED | FLAG_ATTESTED];
    let zeros = [u8::MIN; COUNTER_AND_AAGUID_BYTES];
    let key = cose_key(point)?;
    Ok([
        Sha256::digest(rp_id.as_bytes()).as_slice(),
        flags.as_slice(),
        zeros.as_slice(),
        DECOY_CREDENTIAL_LENGTH.as_slice(),
        credential_id.as_slice(),
        key.as_slice(),
    ]
    .concat())
}


/// The CBOR attestation object of format `none` around the authenticator data.
pub fn attestation_object(auth: Vec<u8>) -> Result<Vec<u8>, CliError> {
    let attestation = AttestationOut {
        fmt: ATTESTATION_FORMAT,
        statement: BTreeMap::new(),
        auth_data: ByteBuf::from(auth),
    };
    serde_cbor_2::to_vec(&attestation).map_err(|_| CliError::Key)
}


/// The credential a browser would post for this challenge: client data of this service's own origin, the public point, no signature.
pub fn build_credential(
    (rp_id, rp_origin): (&str, &str),
    challenge: &str,
    (credential_id, point): (&[u8; DECOY_CREDENTIAL_BYTES], &[u8; POINT_BYTES]),
) -> Result<CreateCredential, CliError> {
    let origin = canonical_origin(rp_origin).ok_or(CliError::Link)?;
    let client_data = json!({"type": CLIENT_DATA_TYPE, "challenge": challenge, "origin": origin, "crossOrigin": false});
    let attestation = attestation_object(auth_data(rp_id, credential_id, point)?)?;
    let id = BASE64URL_NOPAD.encode(credential_id);
    Ok(CreateCredential {
        id: id.clone(),
        raw_id: id,
        credential_type: CREDENTIAL_TYPE.to_owned(),
        response: CreateResponse {
            client_data_json: BASE64URL_NOPAD.encode(client_data.to_string().as_bytes()),
            attestation_object: BASE64URL_NOPAD.encode(&attestation),
            transports: None,
        },
        authenticator_attachment: None,
        client_extension_results: None,
    })
}


/// A fresh credential id and key, then the credential for the started registration's challenge.
pub fn make_credential(deps: &Deps, settings: &EnrolSettings, challenge: &str) -> Result<CreateCredential, CliError> {
    let mut credential_id = [u8::MIN; DECOY_CREDENTIAL_BYTES];
    (deps.fill)(&mut credential_id).map_err(|error| CliError::Store(EnrolError::Random(error)))?;
    let point = (deps.generate_key)()?;
    build_credential((&settings.rp_id, &settings.rp_origin), challenge, (&credential_id, &point))
}


/// Starts a registration, builds the credential in memory and verifies it.
pub fn register_decoy(target: &ZitadelTarget, deps: &Deps, settings: &EnrolSettings, user_id: &str) -> DecoyOutcome {
    match register_user(target, user_id, &settings.rp_id).map_err(fault_refusal) {
        Err(refusal) => DecoyOutcome::Failed(refusal),
        Ok(started) => match make_credential(deps, settings, &started.options.challenge) {
            Err(refusal) => DecoyOutcome::Failed(refusal),
            Ok(credential) => match verify_user(target, (user_id, &started.passkey_id), (&credential, &decoy_name(&settings.rp_id))) {
                VerifyOutcome::Verified => DecoyOutcome::Registered,
                VerifyOutcome::Unknown => DecoyOutcome::Unknown,
                VerifyOutcome::Refused => DecoyOutcome::Failed(CliError::DecoyRefused),
            },
        },
    }
}


/// Lists the decoy's passkeys: a ready one of its name means nothing to do, otherwise one is registered.
pub fn settle_decoy(target: &ZitadelTarget, deps: &Deps, settings: &EnrolSettings, user_id: &str) -> DecoyOutcome {
    match list_passkeys(target, user_id).map_err(fault_refusal) {
        Err(refusal) => DecoyOutcome::Failed(refusal),
        Ok(Passkeys::Over) => DecoyOutcome::Failed(CliError::DecoyListOver),
        Ok(Passkeys::Entries(entries)) if is_present(&entries, &decoy_name(&settings.rp_id)) => DecoyOutcome::Present,
        Ok(Passkeys::Entries(_)) => register_decoy(target, deps, settings, user_id),
    }
}


/// The audit record of the outcome, then the result: a failure keeps its own error even when its record fails.
pub fn conclude(log: &AuditLog<File>, deps: &Deps, request: &Request, outcome: DecoyOutcome) -> Result<(), CliError> {
    let (reason, result, failure) = match outcome {
        DecoyOutcome::Present => (REASON_PRESENT, Outcome::Success, None),
        DecoyOutcome::Registered => (REASON_REGISTERED, Outcome::Success, None),
        DecoyOutcome::Unknown => (REASON_UNKNOWN, Outcome::Failure, Some(CliError::DecoyUnknown)),
        DecoyOutcome::Failed(refusal) => (REASON_FAILED, Outcome::Failure, Some(refusal)),
    };
    let audited = record(log, deps, request, (DECOY_ACTION, result, reason, None));
    match failure {
        Some(refusal) => {
            if let Err(noted) = audited {
                let cause = noted.to_string();
                tracing::warn!(cause, "the decoy failure could not be audited");
            }
            Err(refusal)
        }
        None => audited.inspect(|()| tracing::info!(reason, "decoy done")),
    }
}


/// The decoy id read once from the recorded ids file; the user check, the audit lock held to the last record, the list, the write.
pub fn run_decoy(request: &Request, prepared: &Prepared, deps: &Deps) -> Result<(), CliError> {
    let user_id = read_decoy(&prepared.settings.recorded_ids_file)?;
    let decoy = Request { user_id, ..request.clone() };
    with_target(prepared, deps.build_http, |target| {
        get_user_id(target, &decoy.user_id).map_err(fault_refusal)?;
        let log = open_cli_audit(prepared, deps)?;
        conclude(&log, deps, &decoy, settle_decoy(target, deps, &prepared.settings, &decoy.user_id))
    })
}
