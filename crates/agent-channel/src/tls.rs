use crate::authority::{authorities_in_force, authorities_of, tell_authorities};
use crate::blocking::spawn_named;
use crate::error::{ChannelError, IdentityError};
use crate::model::{
    ClientTlsPaths, FileReaders, Identity, PrivateKeyPem, ServerTls, ServerTlsPaths, ALPN_H2, DEVICE_AGENT_PREFIX, MAX_AGENT_AUTHORITIES,
    MAX_SEEN_AGENTS,
};
use crate::types::{AgentOnlyVerifier, SharedClientConfig};
use core_config::secret_file::{open_secret, SecretFileError};
use rustls::crypto::ring::default_provider;
use rustls::crypto::CryptoProvider;
use rustls::server::WebPkiClientVerifier;
use rustls::version::TLS13;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, UnixTime};
use secrecy::{ExposeSecret, SecretString};
use std::io::Read;
use std::path::Path;
use std::sync::Arc;
use time::OffsetDateTime;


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


/// The certificates of an authority file, at most `max` of them.
pub fn bounded_authorities(path: &Path, max: usize) -> Result<Vec<CertificateDer<'static>>, ChannelError> {
    let certificates = read_certificates(path)?;
    if certificates.len() > max {
        Err(ChannelError::MultipleAgentCa {
            path: path.to_path_buf(),
            count: certificates.len(),
            max,
        })
    } else {
        Ok(certificates)
    }
}


/// The device authority file holds exactly one certificate.
pub fn single_authority(path: &Path) -> Result<Vec<CertificateDer<'static>>, ChannelError> {
    bounded_authorities(path, 1)
}


/// The agent authority file holds one certificate, or two different ones during a renewal; a revoked serial is refused under both.
pub fn agent_authorities(path: &Path) -> Result<Vec<CertificateDer<'static>>, ChannelError> {
    let certificates = bounded_authorities(path, MAX_AGENT_AUTHORITIES)?;
    if certificates.first() == certificates.get(1) {
        Err(ChannelError::RepeatedAgentCa { path: path.to_path_buf() })
    } else {
        Ok(certificates)
    }
}


/// The verifier of one store of authorities, built once.
pub fn verifier_of(roots: RootCertStore) -> Result<AgentOnlyVerifier, ChannelError> {
    Ok(WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider()).build()?)
}


/// `server_config_at` the present time.
pub fn server_config(paths: &ServerTlsPaths) -> Result<ServerTls, ChannelError> {
    server_config_at(paths, OffsetDateTime::now_utc())
}


/// TLS 1.3 only, client certificate required and verified against the agent authorities in force at `now` and, when set, the device CA.
pub fn server_config_at(paths: &ServerTlsPaths, now: OffsetDateTime) -> Result<ServerTls, ChannelError> {
    let certificates = read_certificates(&paths.certificate)?;
    let key = parse_private_key(&read_private_key(&paths.key)?, &paths.key)?;
    let in_force = authorities_in_force(&paths.agent_ca, agent_authorities(&paths.agent_ca)?, now)?;
    let agents = authorities_of(&in_force, MAX_SEEN_AGENTS)?;
    let agent_roots = store_of(in_force)?;
    let device_roots = paths.device_ca.as_deref().map(single_authority).transpose()?;
    let agent_only = device_roots.as_ref().map(|_| verifier_of(agent_roots.clone())).transpose()?;
    let all_roots = device_roots
        .into_iter()
        .flatten()
        .try_fold(agent_roots, |mut roots, certificate| roots.add(certificate).map(|()| roots))?;
    let verifier = verifier_of(all_roots)?;
    let mut config = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&TLS13])?
        .with_client_cert_verifier(verifier)
        .with_single_cert(certificates, key)?;
    config.alpn_protocols.push(ALPN_H2.to_vec());
    tell_authorities(&agents);
    Ok(ServerTls {
        config: Arc::new(config),
        agent_only,
        agents: Arc::new(agents),
    })
}


/// With a device CA set, a chain the agent authorities alone do not verify chained to the device CA: its agent id must start with `android-`.
pub fn check_device_chain(
    agent_only: Option<&AgentOnlyVerifier>,
    chain: Option<&[CertificateDer<'_>]>,
    identity: &Identity,
) -> Result<(), IdentityError> {
    let (leaf, rest) = chain.and_then(<[CertificateDer<'_>]>::split_first).ok_or(IdentityError::NoCertificate)?;
    let agent_chain = agent_only.is_none_or(|verifier| verifier.verify_client_cert(leaf, rest, UnixTime::now()).is_ok());
    if agent_chain || identity.agent_id.starts_with(DEVICE_AGENT_PREFIX) {
        Ok(())
    } else {
        Err(IdentityError::DeviceIdentity)
    }
}


/// The readers that check the Unix mode of the key and read the files by path.
#[cfg(any(unix, feature = "unjudged-files"))]
pub fn plain_readers() -> FileReaders {
    FileReaders {
        key: read_private_key,
        certificates: read_certificates,
        keys_loader: agent_command::keys::keys_loader_noted,
        spawn: spawn_named,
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
        spawn: spawn_named,
    }
}


/// The production readers: the Unix checks.
#[cfg(unix)]
pub fn platform_readers() -> FileReaders {
    plain_readers()
}


/// TLS 1.3 only, server certificate verified against the platform CA and the server name, client certificate presented.
#[cfg(any(unix, feature = "unjudged-files"))]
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
