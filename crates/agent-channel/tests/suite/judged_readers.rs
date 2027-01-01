use crate::app::fixture;
use crate::harness::{long_tempdir, TEST_VERSION};
#[cfg(unix)]
use crate::pki::{write_file, PRIVATE_MODE};
use crate::types::TestResult;
#[cfg(unix)]
use agent_channel::agent_app::{load_agent_file, platform_agent_loader};
use agent_channel::agent_app::{require_version, run_agent, run_agent_with, AgentFile};
use agent_channel::error::{AppError, ChannelError};
use agent_channel::model::{ClientTlsPaths, Executors, FileReaders, PrivateKeyPem};
use agent_channel::relay::HoldDown;
use agent_channel::spool::{suffixed, SENDING_SUFFIX};
use agent_channel::spool_dirs::open_spool_dirs_with;
use agent_channel::tls::{client_config, client_config_with, plain_readers, read_certificates};
use agent_command::keys::keys_loader;
use agent_command::types::SeenDigest;
use core_config::error::ConfigError;
use core_config::types::LoaderFn;
use rustls_pki_types::CertificateDer;
use std::path::{Path, PathBuf};


const PLATFORM_CA_NAME: &str = "platform-ca.pem";


fn refused_key(path: &Path) -> Result<PrivateKeyPem, ChannelError> {
    Err(ChannelError::Io {
        path: path.to_path_buf(),
        source: std::io::ErrorKind::InvalidData.into(),
    })
}


fn refused_certificates(path: &Path) -> Result<Vec<CertificateDer<'static>>, ChannelError> {
    Err(ChannelError::NoCertificate { path: path.to_path_buf() })
}


fn refused_platform_ca(path: &Path) -> Result<Vec<CertificateDer<'static>>, ChannelError> {
    if path.file_name().is_some_and(|name| name == PLATFORM_CA_NAME) {
        refused_certificates(path)
    } else {
        read_certificates(path)
    }
}


fn refused_keys(path: PathBuf, _seen: SeenDigest) -> Box<LoaderFn<agent_command::model::TrustedKeys>> {
    Box::new(move || {
        Err(ConfigError::WatchedFile {
            file: path.display().to_string(),
            reason: "refused".to_owned(),
        })
    })
}


fn accept_any_acl(_directory: &std::fs::File, _shown: &Path) -> Result<(), sys_windows::types::DirAclError> {
    Ok(())
}


fn paths_of(agent: &AgentFile) -> ClientTlsPaths {
    ClientTlsPaths {
        certificate: agent.certificate.clone(),
        key: agent.key.clone(),
        platform_ca: agent.platform_ca.clone(),
    }
}


#[test]
fn the_certificate_is_read_through_the_reader_never_again_by_path() -> TestResult {
    let dir = long_tempdir()?;
    let agent = fixture(dir.path())?.agent;
    assert!(client_config(&paths_of(&agent)).is_ok());
    let readers = FileReaders {
        certificates: refused_certificates,
        ..plain_readers()
    };
    let refusal = client_config_with(&paths_of(&agent), &readers).err();
    assert!(matches!(refusal, Some(ChannelError::NoCertificate { path }) if path == agent.certificate));
    Ok(())
}


#[test]
fn the_key_is_read_through_the_reader_never_again_by_path() -> TestResult {
    let dir = long_tempdir()?;
    let agent = fixture(dir.path())?.agent;
    let readers = FileReaders {
        key: refused_key,
        ..plain_readers()
    };
    let refusal = client_config_with(&paths_of(&agent), &readers).err();
    assert!(matches!(refusal, Some(ChannelError::Io { path, .. }) if path == agent.key));
    Ok(())
}


#[test]
fn the_platform_ca_is_read_through_the_reader_never_again_by_path() -> TestResult {
    let dir = long_tempdir()?;
    let agent = fixture(dir.path())?.agent;
    let readers = FileReaders {
        certificates: refused_platform_ca,
        ..plain_readers()
    };
    let refusal = client_config_with(&paths_of(&agent), &readers).err();
    assert!(matches!(refusal, Some(ChannelError::NoCertificate { path }) if path == agent.platform_ca));
    Ok(())
}


async fn refused_run(readers: &FileReaders) -> Result<(AppError, AgentFile), Box<dyn std::error::Error>> {
    let dir = long_tempdir()?;
    let agent = fixture(dir.path())?.agent;
    let dirs = open_spool_dirs_with(&agent, accept_any_acl)?;
    let refusal = run_agent_with(
        &agent,
        &dirs,
        &|_delay| Box::pin(std::future::ready(())),
        &Executors {
            version: TEST_VERSION,
            ..Executors::default()
        },
        &HoldDown::default(),
        &std::sync::Arc::default(),
        readers,
    )
    .await
    .err()
    .ok_or("the run was not refused")?;
    assert!(agent.spool_file.exists());
    assert!(!suffixed(&agent.spool_file, SENDING_SUFFIX).exists());
    Ok((refusal, agent))
}


#[tokio::test]
async fn a_refused_keys_file_stops_the_run_before_any_dial_or_claim() -> TestResult {
    let (refusal, agent) = refused_run(&FileReaders {
        keys_loader: refused_keys,
        ..plain_readers()
    })
    .await?;
    assert!(matches!(refusal, AppError::Config(ConfigError::WatchedFile { file, .. }) if file == agent.keys_file.display().to_string()));
    Ok(())
}


#[tokio::test]
async fn a_refused_key_stops_the_run_before_any_dial_or_claim() -> TestResult {
    let (refusal, agent) = refused_run(&FileReaders {
        key: refused_key,
        ..plain_readers()
    })
    .await?;
    assert!(matches!(refusal, AppError::Channel(ChannelError::Io { path, .. }) if path == agent.key));
    Ok(())
}


#[tokio::test]
async fn a_refused_certificate_stops_the_run_before_any_dial_or_claim() -> TestResult {
    let (refusal, agent) = refused_run(&FileReaders {
        certificates: refused_certificates,
        ..plain_readers()
    })
    .await?;
    assert!(matches!(refusal, AppError::Channel(ChannelError::NoCertificate { path }) if path == agent.certificate));
    Ok(())
}


#[cfg(unix)]
#[test]
fn the_production_loader_of_the_agent_file_is_the_plain_one_on_unix() -> TestResult {
    let dir = long_tempdir()?;
    let agent = fixture(dir.path())?.agent;
    let text = format!(
        "server: 127.0.0.1:1\nserver_name: x\ncertificate: c\nkey: k\nplatform_ca: p\ntenant: t\nagent_id: a\nkeys_file: k\nstate_file: s\n\
         audit_file: a\nspool_file: {}\nsequence_file: q\nexecuted_file: e\n",
        agent.spool_file.display()
    );
    let file = write_file(dir.path(), "production-agent.yaml", &text, PRIVATE_MODE)?;
    assert_eq!(platform_agent_loader()(&file)?.agent_id, load_agent_file(&file)?.agent_id);
    assert!(platform_agent_loader()(&dir.path().join("absent.yaml")).is_err());
    Ok(())
}


#[tokio::test]
async fn the_production_run_reads_the_keys_file_through_the_platform_readers() -> TestResult {
    let dir = long_tempdir()?;
    let mut agent = fixture(dir.path())?.agent;
    agent.keys_file = dir.path().join("absent-keys.yaml");
    let dirs = open_spool_dirs_with(&agent, accept_any_acl)?;
    let refusal = run_agent(
        &agent,
        &dirs,
        &|_delay| Box::pin(std::future::ready(())),
        &Executors {
            version: TEST_VERSION,
            ..Executors::default()
        },
        &HoldDown::default(),
        &std::sync::Arc::default(),
    )
    .await
    .err();
    assert!(matches!(refusal, Some(AppError::Config(_))));
    assert!(keys_loader(agent.keys_file.clone())().is_err());
    Ok(())
}


#[tokio::test]
async fn an_empty_version_is_refused_before_any_file_is_read() -> TestResult {
    let dir = long_tempdir()?;
    let agent = fixture(dir.path())?.agent;
    let dirs = open_spool_dirs_with(&agent, accept_any_acl)?;
    let refusal = run_agent(
        &agent,
        &dirs,
        &|_delay| Box::pin(std::future::ready(())),
        &Executors::default(),
        &HoldDown::default(),
        &std::sync::Arc::default(),
    )
    .await
    .err();
    assert!(matches!(refusal, Some(AppError::EmptyVersion)));
    assert!(Executors::default().version.is_empty());
    assert!(require_version(TEST_VERSION).is_ok());
    assert!(matches!(require_version(""), Err(AppError::EmptyVersion)));
    Ok(())
}
