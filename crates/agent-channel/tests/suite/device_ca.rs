use crate::harness::{
    attempt, bounded, client_paths, finish, long_tempdir, make_platform, server_paths, start_server, start_single, stop_server, Platform,
};
use crate::pki::{
    agent_spec, issue, make_authority, make_intermediate, make_named_authority, make_named_intermediate, write_file, Authority, LeafSpec,
    WORLD_READABLE_MODE,
};
use crate::types::TestResult;
use agent_channel::error::{ChannelError, IdentityError};
use agent_channel::model::{Identity, ServerTlsPaths};
use agent_channel::tls::{check_device_chain, server_config};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::CertificateDer;
use std::fs;
use std::path::Path;


const AGENT_CA_NAME: &str = "Ostyr Agent CA";


const DEVICE_CA_NAME: &str = "Ostyr Device CA";


const PHONE_URI: &str = "urn:ostyr:agent:acme:android-x";


const PC_URI: &str = "urn:ostyr:agent:acme:pc01";


const TWO: usize = 2;


struct Rig {
    platform: Platform,
    device: Authority,
    paths: ServerTlsPaths,
}


fn rig(dir: &Path, configure_device: bool) -> Result<Rig, Box<dyn std::error::Error>> {
    let platform = Platform {
        agent_ca: make_named_authority(AGENT_CA_NAME)?,
        platform_ca: make_authority()?,
    };
    let device = make_named_authority(DEVICE_CA_NAME)?;
    let mut paths = server_paths(dir, &platform)?;
    if configure_device {
        paths.device_ca = Some(write_file(dir, "device-ca.pem", &device.pem, WORLD_READABLE_MODE)?);
    }
    Ok(Rig { platform, device, paths })
}


#[tokio::test]
async fn an_agent_ca_leaf_with_any_id_connects() -> TestResult {
    let dir = long_tempdir()?;
    let rig = rig(dir.path(), true)?;
    let server = start_server(&rig.paths).await?;
    let client = client_paths(dir.path(), "pc", &rig.platform, &rig.platform.agent_ca, &agent_spec(&[PC_URI]))?;
    let reply = bounded(attempt(server.address, &client)).await??;
    assert_eq!(reply.agent_id, "pc01");
    stop_server(server).await
}


#[tokio::test]
async fn an_agent_ca_intermediate_chain_connects_with_device_ca_configured() -> TestResult {
    let dir = long_tempdir()?;
    let rig = rig(dir.path(), true)?;
    let intermediate = make_intermediate(&rig.platform.agent_ca)?;
    let server = start_server(&rig.paths).await?;
    let client = client_paths(dir.path(), "pc", &rig.platform, &intermediate, &agent_spec(&[PC_URI]))?;
    let chain = format!("{}{}", fs::read_to_string(&client.certificate)?, intermediate.pem);
    fs::write(&client.certificate, chain)?;
    let reply = bounded(attempt(server.address, &client)).await??;
    assert_eq!(reply.agent_id, "pc01");
    stop_server(server).await
}


#[tokio::test]
async fn a_device_ca_leaf_android_x_connects() -> TestResult {
    let dir = long_tempdir()?;
    let rig = rig(dir.path(), true)?;
    let server = start_server(&rig.paths).await?;
    let client = client_paths(dir.path(), "phone", &rig.platform, &rig.device, &agent_spec(&[PHONE_URI]))?;
    let reply = bounded(attempt(server.address, &client)).await??;
    assert_eq!(reply.agent_id, "android-x");
    stop_server(server).await
}


#[tokio::test]
async fn a_device_ca_leaf_with_another_id_is_refused_by_name() -> TestResult {
    let dir = long_tempdir()?;
    let rig = rig(dir.path(), true)?;
    let server = start_single(&rig.paths).await?;
    let client = client_paths(dir.path(), "pc", &rig.platform, &rig.device, &agent_spec(&[PC_URI]))?;
    assert!(bounded(attempt(server.address, &client)).await?.is_err());
    let served = finish(server).await?;
    assert!(matches!(served, Err(ChannelError::Identity(IdentityError::DeviceIdentity))), "{served:?}");
    Ok(())
}


#[tokio::test]
async fn a_device_ca_intermediate_named_like_the_agent_ca_gives_no_agent_id() -> TestResult {
    let dir = long_tempdir()?;
    let rig = rig(dir.path(), true)?;
    let intermediate = make_named_intermediate(&rig.device, AGENT_CA_NAME)?;
    let server = start_single(&rig.paths).await?;
    let client = client_paths(dir.path(), "pc", &rig.platform, &intermediate, &agent_spec(&[PC_URI]))?;
    let chain = format!("{}{}", fs::read_to_string(&client.certificate)?, intermediate.pem);
    fs::write(&client.certificate, chain)?;
    assert!(bounded(attempt(server.address, &client)).await?.is_err());
    let served = finish(server).await?;
    assert!(matches!(served, Err(ChannelError::Identity(IdentityError::DeviceIdentity))), "{served:?}");
    Ok(())
}


#[tokio::test]
async fn a_leaf_of_a_third_authority_is_refused() -> TestResult {
    let dir = long_tempdir()?;
    let rig = rig(dir.path(), true)?;
    let server = start_single(&rig.paths).await?;
    let client = client_paths(
        dir.path(),
        "x",
        &rig.platform,
        &make_named_authority("Other CA")?,
        &agent_spec(&[PHONE_URI]),
    )?;
    assert!(bounded(attempt(server.address, &client)).await?.is_err());
    let served = finish(server).await?;
    assert!(matches!(served, Err(ChannelError::Handshake(_))), "{served:?}");
    Ok(())
}


#[tokio::test]
async fn an_expired_agent_ca_leaf_is_still_refused() -> TestResult {
    let dir = long_tempdir()?;
    let rig = rig(dir.path(), true)?;
    let server = start_single(&rig.paths).await?;
    let spec = LeafSpec {
        expired: true,
        ..agent_spec(&[PC_URI])
    };
    let client = client_paths(dir.path(), "pc", &rig.platform, &rig.platform.agent_ca, &spec)?;
    assert!(bounded(attempt(server.address, &client)).await?.is_err());
    let served = finish(server).await?;
    assert!(matches!(served, Err(ChannelError::Handshake(_))), "{served:?}");
    Ok(())
}


#[tokio::test]
async fn without_a_device_ca_a_device_leaf_is_refused() -> TestResult {
    let dir = long_tempdir()?;
    let rig = rig(dir.path(), false)?;
    let server = start_single(&rig.paths).await?;
    let client = client_paths(dir.path(), "phone", &rig.platform, &rig.device, &agent_spec(&[PHONE_URI]))?;
    assert!(bounded(attempt(server.address, &client)).await?.is_err());
    let served = finish(server).await?;
    assert!(matches!(served, Err(ChannelError::Handshake(_))), "{served:?}");
    Ok(())
}


#[test]
fn a_device_ca_bundle_with_two_authorities_is_refused() -> TestResult {
    let dir = long_tempdir()?;
    let mut rig = rig(dir.path(), true)?;
    let second = make_authority()?;
    rig.paths.device_ca = Some(write_file(
        dir.path(),
        "bundle.pem",
        &format!("{}{}", rig.device.pem, second.pem),
        WORLD_READABLE_MODE,
    )?);
    assert!(matches!(
        server_config(&rig.paths),
        Err(ChannelError::MultipleAgentCa { count: TWO, max: 1, .. })
    ));
    Ok(())
}


#[test]
fn a_missing_device_ca_file_fails_the_start() -> TestResult {
    let dir = long_tempdir()?;
    let mut rig = rig(dir.path(), true)?;
    rig.paths.device_ca = Some(dir.path().join("missing.pem"));
    assert!(server_config(&rig.paths).is_err());
    Ok(())
}


#[test]
fn the_chain_check_needs_a_chain_and_is_open_without_a_device_ca() -> TestResult {
    let platform = make_platform()?;
    let leaf = issue(&platform.agent_ca, &agent_spec(&[PC_URI]))?;
    let der = CertificateDer::from_pem_slice(leaf.certificate_pem.as_bytes())?;
    let pc = Identity {
        tenant: "acme".to_string(),
        agent_id: "pc01".to_string(),
    };
    assert!(matches!(check_device_chain(None, None, &pc), Err(IdentityError::NoCertificate)));
    assert!(matches!(check_device_chain(None, Some(&[]), &pc), Err(IdentityError::NoCertificate)));
    assert!(check_device_chain(None, Some(&[der]), &pc).is_ok());
    Ok(())
}
