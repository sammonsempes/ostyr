use crate::error::ChannelError;
use crate::model::{ClientTlsPaths, FileReaders, PrivateKeyPem, ServerTlsPaths, ALPN_H2};
use crate::types::{SharedClientConfig, SharedServerConfig};
use core_config::secret_file::{open_secret, SecretFileError};
use rustls::crypto::ring::default_provider;
use rustls::crypto::CryptoProvider;
use rustls::server::WebPkiClientVerifier;
use rustls::version::TLS13;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use secrecy::{ExposeSecret, SecretString};
use std::io::Read;
use std::path::Path;
use std::sync::Arc;


pub fn provider() -> Arc<CryptoProvider> {
    Arc::new(default_provider())
}


/// Reads a private key file, refusing group or other access on Unix.
pub fn read_private_key(path: &Path) -> Result<PrivateKeyPem, ChannelError> {
    let io_error = |source| ChannelError::Io {
        path: path.to_path_buf(),
        source,
    };
    let mut file = open_secret(path).map_err(|refusal| match refusal {
        SecretFileError::Io { source, .. } => io_error(source),
        refused => ChannelError::KeyPermissions {
            path: path.to_path_buf(),
            source: refused,
        },
    })?;
    let mut pem = String::new();
    file.read_to_string(&mut pem).map_err(io_error)?;
    Ok(PrivateKeyPem {
        pem: SecretString::from(pem),
    })
}


pub fn parse_private_key(key: &PrivateKeyPem, path: &Path) -> Result<PrivateKeyDer<'static>, ChannelError> {
    PrivateKeyDer::from_pem_slice(key.pem.expose_secret().as_bytes()).map_err(|source| ChannelError::Pem {
        path: path.to_path_buf(),
        source,
    })
}


pub fn read_certificates(path: &Path) -> Result<Vec<CertificateDer<'static>>, ChannelError> {
    let pem_error = |source| ChannelError::Pem {
        path: path.to_path_buf(),
        source,
    };
    let certificates = CertificateDer::pem_file_iter(path)
        .map_err(pem_error)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(pem_error)?;
    if certificates.is_empty() {
        Err(ChannelError::NoCertificate { path: path.to_path_buf() })
    } else {
        Ok(certificates)
    }
}


pub fn store_of(certificates: Vec<CertificateDer<'static>>) -> Result<RootCertStore, ChannelError> {
    let mut roots = RootCertStore::empty();
    certificates.into_iter().try_for_each(|certificate| roots.add(certificate))?;
    Ok(roots)
}


pub fn root_store(path: &Path) -> Result<RootCertStore, ChannelError> {
    store_of(read_certificates(path)?)
}


/// The agent CA bundle must hold one certificate: revoked serials are matched without the issuer.
pub fn single_authority(path: &Path) -> Result<Vec<CertificateDer<'static>>, ChannelError> {
    let certificates = read_certificates(path)?;
    if certificates.len() > 1 {
        Err(ChannelError::MultipleAgentCa {
            path: path.to_path_buf(),
            count: certificates.len(),
        })
    } else {
        Ok(certificates)
    }
}


/// TLS 1.3 only, client certificate required and verified against the agent CA.
pub fn server_config(paths: &ServerTlsPaths) -> Result<SharedServerConfig, ChannelError> {
    let certificates = read_certificates(&paths.certificate)?;
    let key = parse_private_key(&read_private_key(&paths.key)?, &paths.key)?;
    let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(store_of(single_authority(&paths.agent_ca)?)?), provider()).build()?;
    let mut config = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&TLS13])?
        .with_client_cert_verifier(verifier)
        .with_single_cert(certificates, key)?;
    config.alpn_protocols.push(ALPN_H2.to_vec());
    Ok(Arc::new(config))
}


/// The readers that check the Unix mode of the key and read the files by path.
pub fn plain_readers() -> FileReaders {
    FileReaders {
        key: read_private_key,
        certificates: read_certificates,
        keys_loader: agent_command::keys::keys_loader,
    }
}


/// The most a key, certificate or CA file read through a judged Windows handle may hold.
pub const MAX_TLS_FILE_BYTES: u64 = 1_048_576;


/// The bytes of a file read from its judged handle; a refusal is logged once with the path, SID and bits, never content.
#[cfg(not(unix))]
pub fn judged_bytes(path: &Path, read: fn(&Path, u64) -> Result<Vec<u8>, sys_windows::types::DirAclError>) -> Result<Vec<u8>, ChannelError> {
    read(path, MAX_TLS_FILE_BYTES).map_err(|source| {
        tracing::error!(%source, "file refused");
        ChannelError::FileAcl {
            path: path.to_path_buf(),
            source,
        }
    })
}


/// A private key read through a judged handle: no untrusted principal can read it.
#[cfg(not(unix))]
pub fn read_private_key_judged(path: &Path) -> Result<PrivateKeyPem, ChannelError> {
    let bytes = judged_bytes(path, sys_windows::native::read_judged_secret)?;
    let pem = String::from_utf8(bytes).map_err(|_| ChannelError::Io {
        path: path.to_path_buf(),
        source: std::io::ErrorKind::InvalidData.into(),
    })?;
    Ok(PrivateKeyPem {
        pem: SecretString::from(pem),
    })
}


/// Certificates parsed from the bytes of a judged handle: no untrusted principal can write the file.
#[cfg(not(unix))]
pub fn read_certificates_judged(path: &Path) -> Result<Vec<CertificateDer<'static>>, ChannelError> {
    let bytes = judged_bytes(path, sys_windows::native::read_judged_trusted)?;
    let certificates = CertificateDer::pem_slice_iter(&bytes)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|source| ChannelError::Pem {
            path: path.to_path_buf(),
            source,
        })?;
    if certificates.is_empty() {
        Err(ChannelError::NoCertificate { path: path.to_path_buf() })
    } else {
        Ok(certificates)
    }
}


/// The production readers: judged handles on Windows.
#[cfg(not(unix))]
pub fn platform_readers() -> FileReaders {
    FileReaders {
        key: read_private_key_judged,
        certificates: read_certificates_judged,
        keys_loader: agent_command::keys::keys_loader_judged,
    }
}


/// The production readers: the Unix checks.
#[cfg(unix)]
pub fn platform_readers() -> FileReaders {
    plain_readers()
}


/// TLS 1.3 only, server certificate verified against the platform CA and the server name, client certificate presented.
pub fn client_config(paths: &ClientTlsPaths) -> Result<SharedClientConfig, ChannelError> {
    client_config_with(paths, &plain_readers())
}


/// `client_config` over injected readers: the key, the certificate and the platform CA are each read once, through them.
pub fn client_config_with(paths: &ClientTlsPaths, readers: &FileReaders) -> Result<SharedClientConfig, ChannelError> {
    let certificates = (readers.certificates)(&paths.certificate)?;
    let key = parse_private_key(&(readers.key)(&paths.key)?, &paths.key)?;
    let mut config = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&TLS13])?
        .with_root_certificates(store_of((readers.certificates)(&paths.platform_ca)?)?)
        .with_client_auth_cert(certificates, key)?;
    config.alpn_protocols.push(ALPN_H2.to_vec());
    Ok(Arc::new(config))
}
