use crate::model::CredentialFault;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use rustls::crypto::ring::default_provider;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ClientConfig, RootCertStore, ALL_VERSIONS};
use serde::de::IgnoredAny;
use serde::Deserialize;
use std::sync::{Arc, LazyLock};
use ureq::http::Uri;
use ureq::tls::{parse_pem, Certificate, PemItem, PrivateKey};
use zeroize::Zeroizing;


pub const MAX_SERVER_BYTES: usize = 2_048;


pub const MAX_PEM_BASE64_BYTES: usize = 32_768;


pub const MAX_CERTIFICATES: usize = 16;


pub const MAX_TOKEN_BYTES: usize = 4_096;


pub const PEM_BEGIN: &str = "-----BEGIN ";


pub const HTTPS_PREFIX: &str = "https://";


pub const TOKEN_PUNCTUATION: &[u8] = b"._~+/=:-";


pub const AMBIGUOUS_WORDS: &[&str] = &["y", "n", "yes", "no", "true", "false", "on", "off", "null", "~"];


pub const NUMBER_STARTS: &[u8] = b"+-.";


/// The one credential a kubeconfig holds: the API base URL, every certificate of the cluster CA and exactly one way to authenticate.
pub struct Credential {
    pub server: String,
    pub roots: Vec<Certificate<'static>>,
    pub auth: Auth,
    pub provider: Arc<CryptoProvider>,
}


/// A bearer token or a client certificate chain with its key; no `Debug`: both are secrets.
pub enum Auth {
    Token(Zeroizing<String>),
    Certificate {
        chain: Vec<Certificate<'static>>,
        key: PrivateKey<'static>,
    },
}


#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Document {
    #[serde(rename = "apiVersion")]
    pub api_version: Option<IgnoredAny>,
    pub kind: Option<IgnoredAny>,
    pub preferences: Option<IgnoredAny>,
    pub clusters: Option<Vec<ClusterEntry>>,
    pub users: Option<Vec<UserEntry>>,
    pub contexts: Option<Vec<ContextEntry>>,
    #[serde(rename = "current-context")]
    pub current_context: Option<IgnoredAny>,
}


#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClusterEntry {
    pub name: Option<String>,
    pub cluster: ClusterValues,
}


#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClusterValues {
    pub server: Option<String>,
    #[serde(rename = "certificate-authority-data")]
    pub certificate_authority_data: Option<String>,
}


#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserEntry {
    pub name: Option<String>,
    pub user: UserValues,
}


#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserValues {
    pub token: Option<String>,
    #[serde(rename = "client-certificate-data")]
    pub client_certificate_data: Option<String>,
    #[serde(rename = "client-key-data")]
    pub client_key_data: Option<String>,
}


#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContextEntry {
    pub name: Option<String>,
    pub context: ContextValues,
}


#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContextValues {
    pub cluster: Option<String>,
    pub user: Option<String>,
    pub namespace: Option<IgnoredAny>,
}


/// The value-extracting second parse of the bytes `check_content` already judged: the same bytes, never a re-read.
pub fn credential_of(bytes: &[u8], context: &str) -> Result<Credential, CredentialFault> {
    let text = std::str::from_utf8(bytes).map_err(|_| CredentialFault::Shape)?;
    let document: Document = serde_saphyr::from_str(text).map_err(|_| CredentialFault::Shape)?;
    let cluster = exactly_one(document.clusters)?;
    let user = exactly_one(document.users)?;
    let entry = exactly_one(document.contexts)?;
    names_agree(&cluster, &user, &entry, context)?;
    let server = server_of(cluster.cluster.server.as_deref())?;
    let authority = cluster.cluster.certificate_authority_data.ok_or(CredentialFault::CaMissing)?;
    let roots = certificates_of(&authority, CredentialFault::CaInvalid)?;
    let store = root_store_of(&roots)?;
    let provider = Arc::clone(&PROVIDER);
    let auth = auth_of(user.user, &store, &provider)?;
    Ok(Credential {
        server,
        roots,
        auth,
        provider,
    })
}


/// One list holding exactly one entry; absent, empty or longer is `Count`.
pub fn exactly_one<Entry>(list: Option<Vec<Entry>>) -> Result<Entry, CredentialFault> {
    let entries = list.ok_or(CredentialFault::Count)?;
    <[Entry; 1]>::try_from(entries).map(|[only]| only).map_err(|_| CredentialFault::Count)
}


/// The context is the declared one and names the single cluster and user entries.
pub fn names_agree(cluster: &ClusterEntry, user: &UserEntry, entry: &ContextEntry, context: &str) -> Result<(), CredentialFault> {
    let cluster_name = cluster.name.as_deref().ok_or(CredentialFault::Names)?;
    let user_name = user.name.as_deref().ok_or(CredentialFault::Names)?;
    same(entry.name.as_deref(), context)?;
    same(entry.context.cluster.as_deref(), cluster_name)?;
    same(entry.context.user.as_deref(), user_name)
}


pub fn same(found: Option<&str>, wanted: &str) -> Result<(), CredentialFault> {
    if found == Some(wanted) {
        Ok(())
    } else {
        Err(CredentialFault::Names)
    }
}


/// `https://host[:port][/path]` judged by `http::Uri` (printable ASCII only): no userinfo, query, fragment or backslash; the trailing slash is dropped.
pub fn server_of(server: Option<&str>) -> Result<String, CredentialFault> {
    let text = server.ok_or(CredentialFault::Server)?;
    let rest = text.strip_prefix(HTTPS_PREFIX).ok_or(CredentialFault::Server)?;
    Uri::try_from(text).map_err(|_| CredentialFault::Server)?;
    let authority = rest.split_once('/').map_or(rest, |(head, _)| head);
    let plain = text.len() <= MAX_SERVER_BYTES && !rest.contains(['@', '?', '#', '\\']);
    let port_fits = authority
        .rsplit_once(':')
        .is_none_or(|(_, port)| port.contains(']') || port.parse::<u16>().is_ok());
    if plain && port_fits {
        Ok(text.trim_end_matches('/').to_owned())
    } else {
        Err(CredentialFault::Server)
    }
}


/// Strict base64 under a size cap; the decoded bytes are wiped on drop.
pub fn decoded_pem(encoded: &str, fault: CredentialFault) -> Result<Zeroizing<Vec<u8>>, CredentialFault> {
    if encoded.len() > MAX_PEM_BASE64_BYTES {
        Err(fault)
    } else {
        STANDARD.decode(encoded).map(Zeroizing::new).map_err(|_| fault)
    }
}


/// Every PEM item must be a certificate (`parse_pem` skips the other kinds, so the items are counted on the text too); at most `MAX_CERTIFICATES`.
pub fn certificates_of(encoded: &str, fault: CredentialFault) -> Result<Vec<Certificate<'static>>, CredentialFault> {
    let pem = decoded_pem(encoded, fault)?;
    let items = parse_pem(&pem).collect::<Result<Vec<_>, _>>().map_err(|_| fault)?;
    let certificates = items
        .into_iter()
        .filter_map(|item| {
            if let PemItem::Certificate(certificate) = item {
                Some(certificate)
            } else {
                None
            }
        })
        .collect::<Vec<_>>();
    let begins = String::from_utf8_lossy(&pem).matches(PEM_BEGIN).count();
    if certificates.is_empty() || certificates.len() > MAX_CERTIFICATES || begins != certificates.len() {
        Err(fault)
    } else {
        Ok(certificates)
    }
}


/// Every CA certificate must be one the TLS stack can use: an unparsable one would be dropped silently and leave an empty trust store.
pub fn root_store_of(roots: &[Certificate<'static>]) -> Result<RootCertStore, CredentialFault> {
    let mut store = RootCertStore::empty();
    roots
        .iter()
        .try_for_each(|root| store.add(CertificateDer::from(root.der().to_vec())))
        .map_err(|_| CredentialFault::CaInvalid)?;
    Ok(store)
}


/// Exactly one PEM item and it is a private key, in ureq's form and in rustls's (the key decoded twice from the same bytes).
pub fn key_of(encoded: &str) -> Result<(PrivateKey<'static>, PrivateKeyDer<'static>), CredentialFault> {
    let pem = decoded_pem(encoded, CredentialFault::ClientKey)?;
    let begins = String::from_utf8_lossy(&pem).matches(PEM_BEGIN).count();
    if begins == 1 {
        let used = PrivateKey::from_pem(&pem).map_err(|_| CredentialFault::ClientKey)?;
        let checked = PrivateKeyDer::from_pem_slice(&pem).map_err(|_| CredentialFault::ClientKey)?;
        Ok((used, checked))
    } else {
        Err(CredentialFault::ClientKey)
    }
}


/// The one provider of the transport and of the pre-check, whatever default provider the process installs.
pub static PROVIDER: LazyLock<Arc<CryptoProvider>> = LazyLock::new(|| Arc::new(default_provider()));


/// The very call ureq makes (and panics on) when it builds its TLS configuration: a refusal here is a named fault, never a panic in the check.
pub fn client_pair_usable(
    provider: &Arc<CryptoProvider>,
    store: &RootCertStore,
    chain: &[Certificate<'static>],
    key: PrivateKeyDer<'static>,
) -> Result<(), CredentialFault> {
    let der_chain = chain
        .iter()
        .map(|certificate| CertificateDer::from(certificate.der().to_vec()))
        .collect::<Vec<_>>();
    ClientConfig::builder_with_provider(Arc::clone(provider))
        .with_protocol_versions(ALL_VERSIONS)
        .and_then(|versions| versions.with_root_certificates(store.clone()).with_client_auth_cert(der_chain, key))
        .map(|_| ())
        .map_err(|_| CredentialFault::ClientPair)
}


/// Exactly one of a token or a certificate with its key; both or neither is `AuthForm`.
pub fn auth_of(user: UserValues, store: &RootCertStore, provider: &Arc<CryptoProvider>) -> Result<Auth, CredentialFault> {
    match (user.token, user.client_certificate_data, user.client_key_data) {
        (Some(token), None, None) => token_of(token).map(Auth::Token),
        (None, Some(certificate), Some(key)) => {
            let chain = certificates_of(&certificate, CredentialFault::ClientCertificate)?;
            let (used, checked) = key_of(&key)?;
            client_pair_usable(provider, store, &chain, checked)?;
            Ok(Auth::Certificate { chain, key: used })
        }
        _ => Err(CredentialFault::AuthForm),
    }
}


/// `[A-Za-z0-9._~+/=:-]{1,4096}`, and neither a YAML 1.1 bool or null word nor a number start: PyYAML would type it differently from this parser.
pub fn token_of(token: String) -> Result<Zeroizing<String>, CredentialFault> {
    let wiped = Zeroizing::new(token);
    let grammar = !wiped.is_empty()
        && wiped.len() <= MAX_TOKEN_BYTES
        && wiped
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || TOKEN_PUNCTUATION.contains(&byte));
    let number_start = wiped
        .bytes()
        .next()
        .is_some_and(|byte| byte.is_ascii_digit() || NUMBER_STARTS.contains(&byte));
    let word = AMBIGUOUS_WORDS.iter().any(|candidate| wiped.eq_ignore_ascii_case(candidate));
    if grammar && !number_start && !word {
        Ok(wiped)
    } else {
        Err(CredentialFault::Token)
    }
}
