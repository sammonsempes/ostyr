use crate::error::ConnectorError;
use crate::manifest::valid_name;
use crate::model::{ConfigKind, Manifest};
use secrecy::{ExposeSecret, SecretString};
use std::collections::BTreeSet;
use std::io::{Cursor, Write};
use zeroize::Zeroizing;


pub const MAX_SECRETS: usize = 16;


pub const MAX_SECRET_BYTES: usize = 16_384;


pub const MAX_REQUEST_BYTES: usize = 1_048_576;


pub const INVALID_NAME_TEXT: &str = "(not a valid name)";


/// One secret of the request: its `secret_file` field name and its value, which only the child's stdin ever receives.
#[derive(Debug)]
pub struct RunSecret {
    pub name: String,
    pub value: SecretString,
}


/// A name is echoed only when it passes the manifest-name grammar.
pub fn shown_secret_name(name: &str) -> String {
    if valid_name(name) {
        name.to_owned()
    } else {
        INVALID_NAME_TEXT.to_owned()
    }
}


pub fn secret_fields(manifest: &Manifest) -> impl Iterator<Item = &crate::model::ConfigField> {
    manifest.config.iter().filter(|field| field.kind == ConfigKind::SecretFile)
}


/// Count, length, text and duplicate bounds first, then every name must be a `secret_file` field and every required field must be present.
pub fn check_secrets(manifest: &Manifest, secrets: &[RunSecret]) -> Result<(), ConnectorError> {
    (secrets.len() <= MAX_SECRETS)
        .then_some(())
        .ok_or(ConnectorError::SecretBound { bound: "count" })?;
    secrets.iter().try_for_each(|secret| {
        let value = secret.value.expose_secret();
        if value.len() > MAX_SECRET_BYTES {
            Err(ConnectorError::SecretBound { bound: "length" })
        } else if value.contains('\0') {
            Err(ConnectorError::SecretNotText)
        } else {
            Ok(())
        }
    })?;
    let names: BTreeSet<&str> = secrets.iter().map(|secret| secret.name.as_str()).collect();
    (names.len() == secrets.len())
        .then_some(())
        .ok_or(ConnectorError::SecretBound { bound: "duplicate" })?;
    names.iter().try_for_each(|name| {
        secret_fields(manifest)
            .any(|field| field.name == *name)
            .then_some(())
            .ok_or_else(|| ConnectorError::UnknownSecret {
                name: shown_secret_name(name),
            })
    })?;
    secret_fields(manifest).filter(|field| field.required).try_for_each(|field| {
        names
            .contains(field.name.as_str())
            .then_some(())
            .ok_or_else(|| ConnectorError::MissingSecret { name: field.name.clone() })
    })
}


/// Writes the request into a fixed buffer that never grows: a request that does not fit is refused, and the buffer is zeroed on drop.
pub fn encode_request(action: &str, params: &str, secrets: &[RunSecret], proxy: Option<&str>) -> Result<Zeroizing<Vec<u8>>, ConnectorError> {
    let mut buffer: Zeroizing<Vec<u8>> = Zeroizing::new(vec![0; MAX_REQUEST_BYTES]);
    let mut cursor = Cursor::new(buffer.as_mut_slice());
    let written = write_request(&mut cursor, action, params, secrets, proxy);
    let length = cursor.position() as usize;
    written.map_err(|_refused| ConnectorError::RequestTooLarge { max: MAX_REQUEST_BYTES })?;
    buffer.truncate(length);
    Ok(buffer)
}


pub fn write_request(sink: &mut dyn Write, action: &str, params: &str, secrets: &[RunSecret], proxy: Option<&str>) -> std::io::Result<()> {
    write!(sink, "{{\"action\":\"{action}\",\"params\":{params},\"secrets\":{{")?;
    secrets.iter().enumerate().try_for_each(|(index, secret)| {
        if index > 0 {
            sink.write_all(b",")?;
        }
        serde_json::to_writer(&mut *sink, &secret.name)?;
        sink.write_all(b":")?;
        serde_json::to_writer(&mut *sink, secret.value.expose_secret())?;
        Ok::<(), std::io::Error>(())
    })?;
    sink.write_all(b"}")?;
    if let Some(url) = proxy {
        sink.write_all(b",\"proxy\":")?;
        serde_json::to_writer(&mut *sink, url)?;
    }
    sink.write_all(b"}\n")
}
