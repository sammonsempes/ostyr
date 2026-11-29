use crate::types::TestError;
use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::{json, Value};
use webauthn_authenticator_rs::prelude::{Url, WebauthnAuthenticator};
use webauthn_authenticator_rs::softpasskey::SoftPasskey;
use webauthn_rs::prelude::{CreationChallengeResponse, PublicKeyCredential, RegisterPublicKeyCredential, RequestChallengeResponse};


pub fn soft_passkey() -> SoftPasskey {
    SoftPasskey::new(true)
}


pub fn origin(text: &str) -> Result<Url, TestError> {
    Ok(Url::parse(text)?)
}


pub fn register_with(soft: &mut SoftPasskey, origin: &Url, options: CreationChallengeResponse) -> Result<RegisterPublicKeyCredential, TestError> {
    Ok(soft.do_registration(origin.clone(), options)?)
}


pub fn assert_with(soft: &mut SoftPasskey, origin: &Url, options: RequestChallengeResponse) -> Result<PublicKeyCredential, TestError> {
    Ok(soft.do_authentication(origin.clone(), options)?)
}


pub fn edited<Document: Serialize + DeserializeOwned>(document: &Document, pointer: &str, replacement: Value) -> Result<Document, TestError> {
    let mut value = serde_json::to_value(document)?;
    *value.pointer_mut(pointer).ok_or("missing JSON member")? = replacement;
    Ok(serde_json::from_value(value)?)
}


pub fn discoverable_assertion(
    soft: &mut SoftPasskey,
    origin: &Url,
    options: RequestChallengeResponse,
    (credential_id, user_handle): (&str, &str),
) -> Result<PublicKeyCredential, TestError> {
    let listed = edited(
        &options,
        "/publicKey/allowCredentials",
        json!([{ "type": "public-key", "id": credential_id }]),
    )?;
    let response = assert_with(soft, origin, listed)?;
    edited(&response, "/response/userHandle", json!(user_handle))
}
