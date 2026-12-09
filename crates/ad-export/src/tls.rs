//! The pinned trust store: only the tenant's CA file, read once, TLS 1.2 or later, no system roots.

use crate::outcome::ConnectOutcome;
use core_config::trusted_file::read_trusted_file;
use rustls::crypto::ring::default_provider;
use rustls::version::{TLS12, TLS13};
use rustls::{ClientConfig, RootCertStore, SupportedProtocolVersion};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::CertificateDer;
use std::path::Path;
use std::sync::Arc;
use tracing::warn;


pub const MAX_CA_BYTES: u64 = 65_536;


pub const MAX_CA_CERTS: usize = 16;


pub const PROTOCOL_VERSIONS: [&SupportedProtocolVersion; 2] = [&TLS13, &TLS12];


/// The certificates of one PEM text: at most `MAX_CA_CERTS`, at least one, every block readable; any failure is `ca_refused`.
pub fn parse_ca(bytes: &[u8]) -> Result<Vec<CertificateDer<'static>>, ConnectOutcome> {
    let certificates = CertificateDer::pem_slice_iter(bytes)
        .take(MAX_CA_CERTS + 1)
        .collect::<Result<Vec<_>, _>>()
        .or(Err(ConnectOutcome::CaRefused))?;
    (!certificates.is_empty() && certificates.len() <= MAX_CA_CERTS)
        .then_some(certificates)
        .ok_or(ConnectOutcome::CaRefused)
}


/// The CA file read once through the trusted-file reader (handle checked, at most `MAX_CA_BYTES`), as DER certificates.
pub fn read_ca(path: &Path) -> Result<Vec<Vec<u8>>, ConnectOutcome> {
    let bytes = read_trusted_file(path, MAX_CA_BYTES).map_err(|_| {
        warn!("the CA file was refused");
        ConnectOutcome::CaRefused
    })?;
    Ok(parse_ca(&bytes)?.into_iter().map(|der| der.as_ref().to_vec()).collect())
}


/// The client configuration that trusts exactly these certificates: never system roots, never an unverified connection.
pub fn client_config_with(certificates: &[Vec<u8>], versions: &[&'static SupportedProtocolVersion]) -> Result<Arc<ClientConfig>, ConnectOutcome> {
    let mut roots = RootCertStore::empty();
    certificates
        .iter()
        .try_for_each(|der| roots.add(CertificateDer::from(der.clone())))
        .or(Err(ConnectOutcome::CaRefused))?;
    let config = ClientConfig::builder_with_provider(Arc::new(default_provider()))
        .with_protocol_versions(versions)
        .or(Err(ConnectOutcome::CaRefused))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(config))
}


/// `client_config_with` for TLS 1.3 and 1.2.
pub fn client_config(certificates: &[Vec<u8>]) -> Result<Arc<ClientConfig>, ConnectOutcome> {
    client_config_with(certificates, &PROTOCOL_VERSIONS)
}
