#[cfg(unix)]
use crate::apply::read_trusted_text;
use crate::error::WafError;
#[cfg(unix)]
use crate::front::{check_front, read_certificate_text, read_key_text, BAD_CERTIFICATE_PATH, BAD_KEY_PATH};
use crate::limits::{
    CA_FILE_OUTSIDE, CA_ROOT_IN_FRONT, CA_ROOT_LABEL, CA_ROOT_PREFIX, CA_ROOT_SUFFIX, DEFAULT_HSTS_SECONDS, HTTPS_PREFIX, MAX_CA_ROOT_BYTES,
    MAX_DIRECTORY_BYTES, MAX_EMAIL_BYTES, MAX_HSTS_SECONDS, MAX_LOCAL_BYTES, MAX_PORT_DIGITS, PEM_BEGIN, PEM_CERTIFICATE_BEGIN, PEM_CERTIFICATE_END,
    PEM_DASHES, PEM_LINE_CHARS,
};
#[cfg(unix)]
use crate::limits::{CERTIFICATE_OUTSIDE, CERTIFICATE_OUTSIDE_FRONT, KEY_OUTSIDE, KEY_OUTSIDE_FRONT};
#[cfg(unix)]
use crate::limits::{UNTRUSTED_CA_ROOT_DIR, UNTRUSTED_CA_ROOT_FILE};
use crate::model::{CaRoot, Issuer, Placement, RawIssuer, RawTls, RawUpstreamTls, Route, Tls, UpstreamTls};
use crate::types::NowFn;
use crate::validate::{check_host, check_raw_path, in_directory};
#[cfg(unix)]
use crate::walk::passes_through;
#[cfg(not(unix))]
use core_config::error::ConfigError;
#[cfg(not(unix))]
use core_config::parse::read_text_capped;
use data_encoding::{BASE64, HEXLOWER};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::CertificateDer;
use secrecy::SecretString;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
#[cfg(not(unix))]
use std::fs::File;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};
use x509_parser::parse_x509_certificate;


pub const ACME_FIELDS_MISSING: &str = "the acme issuer needs a directory and an email";


pub const INTERNAL_FIELDS: &str = "the internal issuer takes no directory, email or ca_root_file";


pub const BAD_DIRECTORY: &str = "invalid directory";


pub const BAD_EMAIL: &str = "invalid email";


pub const BAD_CA_ROOT_PATH: &str = "invalid ca_root_file path";


pub const NO_CERTIFICATE: &str = "ca_root_file holds no certificate";


pub const NOT_ONLY_CERTIFICATES: &str = "ca_root_file holds a section that is not a certificate";


pub const NOT_X509: &str = "ca_root_file holds a certificate section that is not an X.509 certificate";


/// The one refusal text of a route's `upstream_tls`: never the path, the bytes or the cause.
pub const BAD_UPSTREAM_TLS: &str = "invalid upstream_tls";


pub const BAD_HSTS: &str = "invalid hsts_max_age_seconds";


fn valid_port(port: &str) -> bool {
    let digits = !port.is_empty() && port.len() <= MAX_PORT_DIGITS && port.chars().all(|character| character.is_ascii_digit());
    digits && port.parse::<u16>().is_ok_and(|number| number > 0)
}


/// An `https://` URL of an ASCII host, an optional port and a path of `-._~/` and alphanumerics: no userinfo, query or escape.
pub fn check_directory(directory: &str) -> Result<String, &'static str> {
    let rest = directory.strip_prefix(HTTPS_PREFIX).ok_or(BAD_DIRECTORY)?;
    let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
    let (host, port) = authority.split_once(':').map_or((authority, None), |(name, number)| (name, Some(number)));
    let path_allowed = path
        .chars()
        .all(|character| character.is_ascii_alphanumeric() || "-._~/".contains(character));
    if directory.len() <= MAX_DIRECTORY_BYTES && check_host(host).is_ok() && port.is_none_or(valid_port) && path_allowed {
        Ok(directory.to_string())
    } else {
        Err(BAD_DIRECTORY)
    }
}


/// `local@host`: a local part of letters, digits and `._+-` not starting with `-`, and an ASCII DNS host.
pub fn check_email(email: &str) -> Result<String, &'static str> {
    let (local, host) = email.split_once('@').ok_or(BAD_EMAIL)?;
    let local_allowed = !local.is_empty()
        && local.len() <= MAX_LOCAL_BYTES
        && !local.starts_with('-')
        && local
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || "._+-".contains(character));
    let host_name = check_host(host).map_err(|_| BAD_EMAIL)?;
    if local_allowed && email.len() <= MAX_EMAIL_BYTES {
        Ok(format!("{local}@{host_name}"))
    } else {
        Err(BAD_EMAIL)
    }
}


/// The `Strict-Transport-Security` value, none for a max age of 0.
pub fn check_hsts(max_age: Option<u64>, include_subdomains: bool) -> Result<Option<String>, &'static str> {
    let seconds = max_age.unwrap_or(DEFAULT_HSTS_SECONDS);
    if seconds > MAX_HSTS_SECONDS {
        Err(BAD_HSTS)
    } else if seconds == 0 {
        Ok(None)
    } else if include_subdomains {
        Ok(Some(format!("max-age={seconds}; includeSubDomains")))
    } else {
        Ok(Some(format!("max-age={seconds}")))
    }
}


/// One certificate as PEM, 64 characters a line.
pub fn encode_certificate(der: &[u8]) -> String {
    let characters: Vec<char> = BASE64.encode(der).chars().collect();
    let lines: Vec<String> = characters.chunks(PEM_LINE_CHARS).map(|line| line.iter().collect()).collect();
    format!("{PEM_CERTIFICATE_BEGIN}\n{}\n{PEM_CERTIFICATE_END}\n", lines.join("\n"))
}


/// A line that starts like a PEM marker and is not the certificate marker: a malformed or foreign section, never silently dropped.
pub fn stray_marker(text: &str) -> bool {
    text.lines()
        .map(str::trim)
        .any(|line| line.starts_with(PEM_DASHES) && line != PEM_CERTIFICATE_BEGIN && line != PEM_CERTIFICATE_END)
}


/// True when the DER is exactly one X.509 certificate, with nothing after it.
pub fn is_x509(der: &[u8]) -> bool {
    parse_x509_certificate(der).is_ok_and(|(rest, _)| rest.is_empty())
}


/// The certificates of `text` as DER; a section that is not a certificate or a malformed one refuses it all.
pub fn check_der(text: &str) -> Result<Vec<CertificateDer<'_>>, &'static str> {
    if stray_marker(text) {
        Err(NOT_ONLY_CERTIFICATES)?;
    }
    let certificates = CertificateDer::pem_slice_iter(text.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| NO_CERTIFICATE)?;
    if text.matches(PEM_BEGIN).count() != certificates.len() {
        Err(NOT_ONLY_CERTIFICATES)
    } else if certificates.is_empty() {
        Err(NO_CERTIFICATE)
    } else if !certificates.iter().all(|der| is_x509(der)) {
        Err(NOT_X509)
    } else {
        Ok(certificates)
    }
}


/// The certificates of `text` re-encoded as PEM, nothing else of the text; a section that is not a certificate or a malformed one refuses it all.
pub fn check_pem(text: &str) -> Result<String, &'static str> {
    check_der(text).map(|certificates| certificates.iter().map(|der| encode_certificate(der)).collect())
}


/// The backend TLS of a route: the CA file (directly in `directory` when given), certificates only, and a DNS server name; one fixed text on failure.
pub fn check_upstream_tls_in(raw: RawUpstreamTls, directory: Option<&Path>) -> Result<UpstreamTls, &'static str> {
    let path = check_raw_path(&raw.ca_file).map_err(|_| BAD_UPSTREAM_TLS)?;
    in_directory(path, directory).then_some(()).ok_or(CA_FILE_OUTSIDE)?;
    let text = read_root_text(path).map_err(|_| BAD_UPSTREAM_TLS)?;
    let certificates = check_der(&text).map_err(|_| BAD_UPSTREAM_TLS)?;
    let server_name = check_host(&raw.server_name).map_err(|_| BAD_UPSTREAM_TLS)?;
    Ok(UpstreamTls {
        root_ca_pool: certificates.iter().map(|der| BASE64.encode(der)).collect(),
        server_name,
    })
}


/// The CA root text read through its judged directory (owner, mode, no symlink), capped at `MAX_CA_ROOT_BYTES`.
#[cfg(unix)]
pub fn read_root_text(path: &str) -> Result<String, WafError> {
    read_trusted_text(
        Path::new(path),
        CA_ROOT_LABEL,
        UNTRUSTED_CA_ROOT_DIR,
        UNTRUSTED_CA_ROOT_FILE,
        MAX_CA_ROOT_BYTES,
    )
    .map_err(WafError::CaRoot)
}


/// The CA root text of a regular file, capped at `MAX_CA_ROOT_BYTES`.
#[cfg(not(unix))]
pub fn read_root_text(path: &str) -> Result<String, WafError> {
    let io_failure = |source| {
        WafError::CaRoot(ConfigError::Io {
            file: CA_ROOT_LABEL.to_owned(),
            source,
        })
    };
    let mut file = File::open(path).map_err(io_failure)?;
    file.metadata().map_err(io_failure)?.is_file().then_some(()).ok_or_else(|| {
        WafError::CaRoot(ConfigError::WatchedFile {
            file: CA_ROOT_LABEL.to_owned(),
            reason: crate::limits::UNTRUSTED_CA_ROOT_FILE.to_owned(),
        })
    })?;
    read_text_capped(&mut file, CA_ROOT_LABEL, MAX_CA_ROOT_BYTES).map_err(WafError::CaRoot)
}


/// Opens the file once and keeps the bytes of that one read: only its certificates, re-encoded, are kept and named by their SHA-256.
pub fn check_ca_root(path: &str) -> Result<CaRoot, WafError> {
    let checked = check_raw_path(path).map_err(|_| WafError::BadTls(BAD_CA_ROOT_PATH))?;
    let text = read_root_text(checked)?;
    let pem = check_pem(&text).map_err(WafError::BadTls)?;
    let name = format!("{CA_ROOT_PREFIX}{}{CA_ROOT_SUFFIX}", HEXLOWER.encode(&Sha256::digest(pem.as_bytes())));
    Ok(CaRoot { name, pem })
}


/// The writer of the front pair must not choose the CA the service trusts for ACME.
pub fn check_root_apart(path: &str, front: Option<&Path>) -> Result<(), WafError> {
    front
        .is_none_or(|directory| !passes_through(directory, Path::new(path)))
        .then_some(())
        .ok_or(WafError::BadTls(CA_ROOT_IN_FRONT))
}


/// Nothing can be compared without the Unix identities, so the file is refused.
#[cfg(not(unix))]
pub fn passes_through(_directory: &Path, _file: &Path) -> bool {
    true
}


fn acme_issuer(raw: RawTls, front: Option<&Path>) -> Result<Issuer, WafError> {
    match (raw.directory, raw.email) {
        (Some(directory), Some(email)) => {
            let checked_directory = check_directory(&directory).map_err(WafError::BadTls)?;
            let checked_email = check_email(&email).map_err(WafError::BadTls)?;
            let ca_root = raw
                .ca_root_file
                .as_deref()
                .map(|path| check_root_apart(path, front).and_then(|()| check_ca_root(path)))
                .transpose()?;
            Ok(Issuer::Acme {
                directory: checked_directory,
                email: checked_email,
                ca_root,
            })
        }
        _ => Err(WafError::BadTls(ACME_FIELDS_MISSING)),
    }
}


pub const FILE_FIELDS: &str = "the file issuer takes only certificate_file and key_file";


pub const FILE_FIELDS_MISSING: &str = "the file issuer needs a certificate_file and a key_file";


pub const NOT_FILE_ISSUER: &str = "certificate_file and key_file belong to the file issuer";


pub const FILE_NOT_SUPPORTED: &str = "the file issuer is not supported on this platform";


pub const HOST_NOT_COVERED: &str = "host not covered by the certificate";


/// The key read on one judged handle, the chain checked against it and the clock.
#[cfg(unix)]
pub fn read_front_pair(certificate_path: &str, key_path: &str, now: NowFn) -> Result<(Issuer, SecretString), WafError> {
    let text = read_certificate_text(certificate_path)?;
    let key = read_key_text(key_path).map_err(|refused| WafError::BadTls(refused.0))?;
    check_front(&text, &key, now).map(|issuer| (issuer, key)).map_err(WafError::BadTls)
}


/// The front pair of the file issuer, read directly in `front_directory` when it is set, else beside the routes file.
#[cfg(unix)]
pub fn file_issuer(raw: RawTls, now: NowFn, placement: Placement) -> Result<(Issuer, SecretString), WafError> {
    let none_else = raw.directory.is_none() && raw.email.is_none() && raw.ca_root_file.is_none();
    let (certificate_file, key_file) = raw.certificate_file.zip(raw.key_file).ok_or(WafError::BadTls(FILE_FIELDS_MISSING))?;
    none_else.then_some(()).ok_or(WafError::BadTls(FILE_FIELDS))?;
    let certificate_path = check_raw_path(&certificate_file).map_err(|_| WafError::BadTls(BAD_CERTIFICATE_PATH))?;
    let key_path = check_raw_path(&key_file).map_err(|_| WafError::BadTls(BAD_KEY_PATH))?;
    let (directory, certificate_outside, key_outside) = match placement.front {
        Some(front) => (Some(front), CERTIFICATE_OUTSIDE_FRONT, KEY_OUTSIDE_FRONT),
        None => (placement.routes, CERTIFICATE_OUTSIDE, KEY_OUTSIDE),
    };
    in_directory(certificate_path, directory)
        .then_some(())
        .ok_or(WafError::BadTls(certificate_outside))?;
    in_directory(key_path, directory).then_some(()).ok_or(WafError::BadTls(key_outside))?;
    let pair = read_front_pair(certificate_path, key_path, now);
    if placement.front.is_some() {
        pair.map_err(|refused| WafError::FrontPair(Box::new(refused)))
    } else {
        pair
    }
}


/// The file issuer needs the Unix file checks.
#[cfg(not(unix))]
pub fn file_issuer(_raw: RawTls, _now: NowFn, _placement: Placement) -> Result<(Issuer, SecretString), WafError> {
    Err(WafError::BadTls(FILE_NOT_SUPPORTED))
}


/// The host is a DNS name of the certificate, or one label below a one-label wildcard name.
pub fn host_covered(names: &BTreeSet<String>, host: &str) -> bool {
    names.contains(host) || host.split_once('.').is_some_and(|(_, parent)| names.contains(&format!("*.{parent}")))
}


/// A route is served only under hosts the front certificate names; other issuers cover every host.
pub fn check_covered(route: Route, issuer: Option<&Issuer>) -> Result<Route, &'static str> {
    let names = issuer.and_then(|value| match value {
        Issuer::File { names, .. } => Some(names),
        _ => None,
    });
    if names.is_none_or(|set| route.hosts.iter().all(|host| host_covered(set, host))) {
        Ok(route)
    } else {
        Err(HOST_NOT_COVERED)
    }
}


/// Validates the `tls:` section with the real clock; the key of a file issuer is dropped.
pub fn check_tls(raw: RawTls) -> Result<Tls, WafError> {
    check_tls_at(raw, system_now).map(|(tls, _)| tls)
}


/// The current Unix time; a clock before 1970 reads 0, so every certificate is not yet valid.
pub fn system_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX))
}


/// Validates the `tls:` section against `now`; any failure refuses the whole file. The key of a file issuer comes back apart from the `Tls`.
pub fn check_tls_at(raw: RawTls, now: NowFn) -> Result<(Tls, Option<SecretString>), WafError> {
    let anywhere = Placement { routes: None, front: None };
    check_tls_in(raw, now, anywhere)
}


/// `check_tls_at` with the certificate and key files demanded directly in the directory `placement` gives them.
pub fn check_tls_in(raw: RawTls, now: NowFn, placement: Placement) -> Result<(Tls, Option<SecretString>), WafError> {
    let hsts = check_hsts(raw.hsts_max_age_seconds, raw.hsts_include_subdomains).map_err(WafError::BadTls)?;
    (raw.issuer == RawIssuer::File || (raw.certificate_file.is_none() && raw.key_file.is_none()))
        .then_some(())
        .ok_or(WafError::BadTls(NOT_FILE_ISSUER))?;
    let (issuer, key) = match raw.issuer {
        RawIssuer::Internal if raw.directory.is_none() && raw.email.is_none() && raw.ca_root_file.is_none() => Ok((Issuer::Internal, None)),
        RawIssuer::Internal => Err(WafError::BadTls(INTERNAL_FIELDS)),
        RawIssuer::Acme => acme_issuer(raw, placement.front).map(|issuer| (issuer, None)),
        RawIssuer::File => file_issuer(raw, now, placement).map(|(issuer, key)| (issuer, Some(key))),
    }?;
    Ok((Tls { issuer, hsts }, key))
}
