#![cfg(unix)]


mod common;
#[path = "../../siem-ingest/tests/nats_stub/mod.rs"]
mod nats_stub;


use agent_channel::client::connect_channel;
use agent_channel::desktop_client::call_claim;
use agent_channel::model::ClientTlsPaths;
use agent_channel::server_app::ServerFile;
use agent_channel::tls::client_config;
use common::types::TestResult;
use event_gateway::model::GatewayFile;
use event_gateway::run::run_gateway;
use nats_stub::{kill_connections, lock, start_stub, wait_until};
use rcgen::string::Ia5String;
use rcgen::{BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose, SanType};
use std::error::Error;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::Duration;
use tempfile::tempdir;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::time::timeout;


const HANG_GUARD: Duration = Duration::from_secs(120);


const SERVER_NAME: &str = "localhost";


const AGENT_URI: &str = "urn:ostyr:agent:lab:agent-1";


const PRIVATE_MODE: u32 = 0o600;


const CLAIM: &[u8] = b"opaque claim bytes";


const REPLY: &[u8] = b"opaque reply bytes";


struct Authority {
    pem: String,
    issuer: Issuer<'static, KeyPair>,
}


fn authority() -> Result<Authority, Box<dyn Error + Send + Sync>> {
    let key = KeyPair::generate()?;
    let mut params = CertificateParams::new(Vec::<String>::new())?;
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let certificate = params.self_signed(&key)?;
    Ok(Authority {
        pem: certificate.pem(),
        issuer: Issuer::new(params, key),
    })
}


fn issue(dir: &Path, name: &str, authority: &Authority, dns: &[&str], uri: Option<&str>) -> Result<(), Box<dyn Error + Send + Sync>> {
    let key = KeyPair::generate()?;
    let mut params = CertificateParams::new(dns.iter().map(ToString::to_string).collect::<Vec<_>>())?;
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth, ExtendedKeyUsagePurpose::ServerAuth];
    if let Some(text) = uri {
        params.subject_alt_names.push(SanType::URI(Ia5String::try_from(text)?));
    }
    let certificate = params.signed_by(&key, &authority.issuer)?;
    fs::write(dir.join(format!("{name}.crt")), certificate.pem())?;
    let key_file = dir.join(format!("{name}.key"));
    fs::write(&key_file, key.serialize_pem())?;
    fs::set_permissions(&key_file, fs::Permissions::from_mode(PRIVATE_MODE))?;
    Ok(())
}


fn files(dir: &Path) -> Result<(ServerFile, GatewayFile, ClientTlsPaths), Box<dyn Error + Send + Sync>> {
    let agents = authority()?;
    let platform = authority()?;
    issue(dir, "server", &platform, &[SERVER_NAME], None)?;
    issue(dir, "agent", &agents, &[], Some(AGENT_URI))?;
    fs::write(dir.join("agent-ca.pem"), &agents.pem)?;
    fs::write(dir.join("platform-ca.pem"), &platform.pem)?;
    fs::write(dir.join("revoked.yaml"), "revoked_serials: []\n")?;
    fs::write(dir.join("channel.yaml"), "{}\n")?;
    let server = ServerFile {
        listen: "127.0.0.1:0".to_owned(),
        relay_listen: None,
        device_ca: None,
        agent_ca: dir.join("agent-ca.pem"),
        certificate: dir.join("server.crt"),
        key: dir.join("server.key"),
        revocation_file: dir.join("revoked.yaml"),
        settings_file: dir.join("channel.yaml"),
        audit_file: dir.join("server-audit.log"),
        events_file: dir.join("unused-events.log"),
        commands_dir: dir.join("commands"),
    };
    let gateway = GatewayFile {
        settings_file: dir.join("gateway.yaml"),
        audit_file: dir.join("gateway-audit.log"),
        heartbeat_file: None,
    };
    let paths = ClientTlsPaths {
        certificate: dir.join("agent.crt"),
        key: dir.join("agent.key"),
        platform_ca: dir.join("platform-ca.pem"),
    };
    Ok((server, gateway, paths))
}


#[tokio::test]
async fn run_gateway_mounts_the_claim_route_and_relays_it_over_nats_with_the_certificate_identity() -> TestResult {
    let stub = start_stub(None, |state| state.claim_reply = REPLY.to_vec())?;
    let dir = tempdir()?;
    let (server, gateway, paths) = files(dir.path())?;
    fs::write(&gateway.settings_file, format!("nats_url: \"nats://127.0.0.1:{}\"\n", stub.port))?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let (stop, stopped) = oneshot::channel::<()>();
    let (ready, started) = oneshot::channel::<()>();
    let shutdown = Box::pin(async move {
        if let Err(error) = stopped.await {
            tracing::warn!(%error, "stop sender dropped");
        }
    });
    let serving = tokio::spawn(run_gateway(server, gateway, listener, None, shutdown, Some(ready)));
    timeout(HANG_GUARD, started).await??;
    let config = client_config(&paths)?;
    let channel = timeout(HANG_GUARD, connect_channel(address, config, SERVER_NAME)).await??;
    let reply = timeout(HANG_GUARD, call_claim(channel, CLAIM.to_vec())).await??;
    assert_eq!(reply, REPLY);
    wait_until(&stub, |state| !state.claims.is_empty()).map_err(|error| error.to_string())?;
    assert!(lock(&stub.hub)
        .published
        .iter()
        .all(|sent| sent.subject.is_empty() && sent.headers.is_empty() && sent.payload.is_empty()));
    assert_eq!(lock(&stub.hub).claims, vec![("desktop.claim.lab.agent-1".to_owned(), CLAIM.to_vec())]);
    lock(&stub.hub).claim_status = Some("503".to_owned());
    let channel_again = timeout(HANG_GUARD, connect_channel(address, client_config(&paths)?, SERVER_NAME)).await??;
    assert!(timeout(HANG_GUARD, call_claim(channel_again, CLAIM.to_vec())).await?.is_err());
    kill_connections(&stub);
    stop.send(()).map_err(|()| "already stopped")?;
    timeout(HANG_GUARD, serving).await???;
    Ok(())
}
