#![cfg(unix)]

mod common;
#[path = "../../siem-ingest/tests/nats_stub/mod.rs"]
mod nats_stub;
mod shell_support;


use agent_channel::agent_app::now_seconds;
use agent_channel::client::{connect_channel, heartbeat, push_events, subscribe};
use agent_channel::error::ChannelError;
use agent_channel::model::ClientTlsPaths;
use agent_channel::proto::EventBatch;
use agent_channel::server_app::ServerFile;
use agent_channel::shell_client::attach_shell;
use agent_channel::tls::client_config;
use agent_channel::types::ShellReader;
use agent_command::model::{Action, Command, Envelope, KeyClass, NONCE_LENGTH};
use common::types::TestResult;
use event_gateway::beat::BEAT_INDEX;
use event_gateway::error::GatewayError;
use event_gateway::model::GatewayFile;
use event_gateway::run::run_gateway;
use futures_util::stream;
use nats_stub::{kill_connections, lock, start_stub, wait_until, StoredOrder, Stub};
use rcgen::string::Ia5String;
use rcgen::{BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose, SanType};
use shell_support::deliver_to_subscribers;
use std::error::Error;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tempfile::tempdir;
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tonic::transport::Channel;
use tonic::Code;


const HANG_GUARD: Duration = Duration::from_secs(120);


const SERVER_NAME: &str = "localhost";


const AGENT_URI: &str = "urn:ostyr:agent:lab:agent-1";


const PRIVATE_MODE: u32 = 0o600;


const TWO_MESSAGES: usize = 2;


const FOUR_MESSAGES: usize = 4;


const RECEIPT_POSITION: usize = 2;


const END_POSITION: usize = 3;


const KIND_END: u8 = 2;


const KIND_TAKEN: u8 = 3;


const EXITED: u8 = 1;


const OUTPUT: &[u8] = b"agent output";


const INPUT: &[u8] = b"platform input";


const SUBJECT_IN: &str = "shell.in.lab.agent-1.s1";


const SUBJECT_OUT: &str = "shell.out.lab.agent-1.s1";


const CHANNEL_DEPTH: usize = 8;


const PIPE_FRAMES: usize = 4;


const LIFETIME: u64 = 60;


const SIGNATURE_BYTES: usize = 64;


const SHELL_SECONDS: u32 = 600;


const SHELL_IDLE: u32 = 60;


const FROZEN_HANG_GUARD: Duration = Duration::from_secs(600);


const PING_MS: u64 = 600_000;


/// One line that is no object: it pays the bytes received and publishes nothing.
const LINE_BYTES: usize = 1_000_000;


/// Two values each: 8 002 in the line, for 4 096 allowed.
const HOSTILE_OBJECTS: usize = 4000;


/// 25 lines stay under 24 MiB, the 26th still finds room, the 27th does not.
const ACCEPTED: u64 = 26;


fn open_shell_order() -> Result<Vec<u8>, Box<dyn Error + Send + Sync>> {
    let now = now_seconds();
    let command = Command {
        key_id: "routine-1".to_owned(),
        key_class: KeyClass::Routine,
        agent_id: "agent-1".to_owned(),
        tenant: "lab".to_owned(),
        issued_at: now,
        expires_at: now + LIFETIME,
        sequence: 1,
        nonce: [1; NONCE_LENGTH],
        action: Action::OpenShell {
            session_id: "s1".to_owned(),
            asset: "asset-1".to_owned(),
            ticket: "ticket-1".to_owned(),
            requester: "alice".to_owned(),
            approvers: vec!["bob".to_owned()],
            max_seconds: SHELL_SECONDS,
            idle_seconds: SHELL_IDLE,
        },
    };
    Ok(postcard::to_stdvec(&Envelope {
        key_id: "routine-1".to_owned(),
        command: postcard::to_stdvec(&command)?,
        signature: vec![0; SIGNATURE_BYTES],
    })?)
}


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


async fn until(stub: &Stub, condition: impl Fn(&nats_stub::StubState) -> bool + Send + 'static) -> TestResult {
    let shared = Stub {
        port: stub.port,
        hub: std::sync::Arc::clone(&stub.hub),
    };
    tokio::task::spawn_blocking(move || wait_until(&shared, condition)).await??;
    Ok(())
}


#[tokio::test]
async fn run_gateway_mounts_the_shell_route_and_relays_sealed_frames_both_ways_after_attached() -> TestResult {
    let stub = start_stub(None, |_| {})?;
    lock(&stub.hub).orders.push(StoredOrder {
        subject: "orders.lab.agent-1".to_owned(),
        sequence: 1,
        payload: open_shell_order()?,
    });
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
    let (_unused_sender, unused_receiver) = mpsc::channel::<std::io::Result<Vec<u8>>>(1);
    let unused: ShellReader = Box::pin(stream::unfold(unused_receiver, |mut inbox| async move {
        inbox.recv().await.map(|item| (item, inbox))
    }));
    let (unused_sink, _unused_frames) = mpsc::channel::<Vec<u8>>(1);
    let refused = timeout(HANG_GUARD, attach_shell(channel.clone(), "s1", unused, unused_sink)).await?;
    assert!(matches!(refused, Err(ChannelError::Status(status)) if status.code() == Code::PermissionDenied));
    let mut orders = timeout(HANG_GUARD, subscribe(channel.clone(), 0)).await??;
    assert!(timeout(HANG_GUARD, orders.message()).await??.is_some());
    let (agent_sender, agent_receiver) = mpsc::channel::<std::io::Result<Vec<u8>>>(CHANNEL_DEPTH);
    let reader: ShellReader = Box::pin(stream::unfold(agent_receiver, |mut inbox| async move {
        inbox.recv().await.map(|item| (item, inbox))
    }));
    let (sink, mut display) = mpsc::channel::<Vec<u8>>(PIPE_FRAMES);
    let attaching = tokio::spawn(attach_shell(channel, "s1", reader, sink));
    until(&stub, |state| {
        !state.published.is_empty() && state.subscribed.iter().any(|subject| subject == SUBJECT_IN)
    })
    .await?;
    assert_eq!(
        lock(&stub.hub).published.first().map(|sent| (sent.subject.clone(), sent.payload.clone())),
        Some((SUBJECT_OUT.to_owned(), vec![0]))
    );
    agent_sender.send(Ok(OUTPUT.to_vec())).await?;
    until(&stub, |state| state.published.len() >= TWO_MESSAGES).await?;
    let mut sealed = vec![1];
    sealed.extend_from_slice(INPUT);
    assert_eq!(deliver_to_subscribers(&stub, SUBJECT_IN, None, &sealed)?, 1);
    let received = timeout(HANG_GUARD, display.recv()).await?;
    assert_eq!(received, Some(INPUT.to_vec()));
    let mut expected = vec![1];
    expected.extend_from_slice(OUTPUT);
    assert_eq!(lock(&stub.hub).published.get(1).map(|sent| sent.payload.clone()), Some(expected));
    until(&stub, |state| state.published.len() > RECEIPT_POSITION).await?;
    drop(agent_sender);
    until(&stub, |state| state.published.len() >= FOUR_MESSAGES).await?;
    assert_eq!(
        lock(&stub.hub).published.get(RECEIPT_POSITION).map(|sent| sent.payload.clone()),
        Some(vec![KIND_TAKEN])
    );
    assert_eq!(
        lock(&stub.hub).published.get(END_POSITION).map(|sent| sent.payload.clone()),
        Some(vec![KIND_END, EXITED])
    );
    assert!(lock(&stub.hub).published.iter().all(|sent| sent.headers.is_empty()));
    timeout(HANG_GUARD, attaching).await???;
    kill_connections(&stub);
    stop.send(()).map_err(|()| "already stopped")?;
    timeout(HANG_GUARD, serving).await???;
    Ok(())
}


fn batch(sequence: u64) -> EventBatch {
    EventBatch {
        sequence,
        ecs_json: vec![b'x'; LINE_BYTES],
        ..EventBatch::default()
    }
}


const HELD_SECONDS: u32 = 60;


/// A gateway served by `run_gateway` over mTLS, and one agent connected to it.
struct Served {
    agent: Channel,
    stop: oneshot::Sender<()>,
    serving: JoinHandle<Result<(), GatewayError>>,
}


async fn served(dir: &Path, stub: &Stub) -> Result<Served, Box<dyn Error + Send + Sync>> {
    let (server, gateway, paths) = files(dir)?;
    let settings = format!("nats_url: \"nats://127.0.0.1:{}\"\nping_interval_ms: {PING_MS}\n", stub.port);
    fs::write(&gateway.settings_file, settings)?;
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
    let agent = timeout(HANG_GUARD, connect_channel(address, client_config(&paths)?, SERVER_NAME)).await??;
    Ok(Served { agent, stop, serving })
}


#[tokio::test]
async fn a_line_with_too_many_values_is_refused_between_two_that_are_published() -> TestResult {
    let stub = start_stub(None, |_| {})?;
    let dir = tempdir()?;
    let gateway = served(dir.path(), &stub).await?;
    let hostile = format!("{{\"a\":[{}]}}", vec!["{\"\":0}"; HOSTILE_OBJECTS].join(","));
    let events = EventBatch {
        sequence: 1,
        ecs_json: format!("{{\"event\":0}}\n{hostile}\n{{\"event\":2}}").into_bytes(),
        ..EventBatch::default()
    };
    let acknowledged = timeout(HANG_GUARD, push_events(gateway.agent, vec![events])).await??;
    assert_eq!(acknowledged.len(), 1);
    let mut sent: Vec<Vec<u8>> = lock(&stub.hub).published.iter().map(|event| event.payload.clone()).collect();
    sent.sort();
    assert_eq!(
        sent,
        vec![b"{\"event\":0,\"tenant\":\"lab\"}".to_vec(), b"{\"event\":2,\"tenant\":\"lab\"}".to_vec()]
    );
    gateway.stop.send(()).map_err(|()| "already stopped")?;
    timeout(HANG_GUARD, gateway.serving).await???;
    Ok(())
}


#[tokio::test]
async fn the_shipped_budget_is_24_mib_a_minute_for_a_certificate() -> TestResult {
    let stub = start_stub(None, |_| {})?;
    let dir = tempdir()?;
    let Served { agent, stop, serving } = served(dir.path(), &stub).await?;
    let mut orders = subscribe(agent.clone(), 0).await?;
    assert!(orders.message().await?.is_none());
    let (_release, released) = std::sync::mpsc::channel::<()>();
    tokio::task::spawn_blocking(move || released.recv_timeout(FROZEN_HANG_GUARD).is_ok());
    tokio::time::pause();
    for sequence in 1..=ACCEPTED {
        assert_eq!(push_events(agent.clone(), vec![batch(sequence)]).await?.len(), 1);
    }
    let refused = push_events(agent, vec![batch(ACCEPTED + 1)]).await;
    let answer = match refused {
        Err(ChannelError::Status(status)) => Some(status),
        _ => None,
    };
    let status = answer.ok_or("the batch over the budget was not refused")?;
    assert_eq!((status.code(), status.message()), (Code::Unavailable, "event batch not stored"));
    assert!(lock(&stub.hub).published.is_empty());
    stop.send(()).map_err(|()| "already stopped")?;
    serving.await??;
    Ok(())
}


/// The serial of the agent's certificate, as `openssl` prints it.
fn agent_serial(dir: &Path) -> Result<String, Box<dyn Error + Send + Sync>> {
    let output = std::process::Command::new("openssl")
        .args(["x509", "-noout", "-serial", "-in"])
        .arg(dir.join("agent.crt"))
        .output()?;
    let text = String::from_utf8(output.stdout)?;
    Ok(text.trim().strip_prefix("serial=").ok_or("no serial")?.to_owned())
}


#[tokio::test]
async fn a_held_order_stream_does_not_hold_back_the_stop_of_the_gateway() -> TestResult {
    let stub = start_stub(None, |_| {})?;
    let dir = tempdir()?;
    let Served { agent, stop, serving } = served(dir.path(), &stub).await?;
    let mut held = timeout(HANG_GUARD, subscribe(agent, HELD_SECONDS)).await??;
    until(&stub, |state| !state.requests.is_empty()).await?;
    let (_release, released) = std::sync::mpsc::channel::<()>();
    tokio::task::spawn_blocking(move || released.recv_timeout(FROZEN_HANG_GUARD).is_ok());
    tokio::time::pause();
    stop.send(()).map_err(|()| "already stopped")?;
    serving.await??;
    assert!(futures_util::poll!(Box::pin(held.message())).is_pending());
    Ok(())
}


#[tokio::test]
async fn a_certificate_revoked_while_its_order_stream_is_held_ends_the_stream() -> TestResult {
    let stub = start_stub(None, |_| {})?;
    let dir = tempdir()?;
    let Served { agent, stop, serving } = served(dir.path(), &stub).await?;
    let mut held = timeout(HANG_GUARD, subscribe(agent, HELD_SECONDS)).await??;
    until(&stub, |state| !state.requests.is_empty()).await?;
    let next = dir.path().join("revoked.next");
    fs::write(&next, format!("revoked_serials: [\"{}\"]\n", agent_serial(dir.path())?))?;
    let (_release, released) = std::sync::mpsc::channel::<()>();
    tokio::task::spawn_blocking(move || released.recv_timeout(FROZEN_HANG_GUARD).is_ok());
    tokio::time::pause();
    fs::rename(&next, dir.path().join("revoked.yaml"))?;
    assert!(held.message().await.is_err());
    stop.send(()).map_err(|()| "already stopped")?;
    serving.await??;
    Ok(())
}


fn unix_millis() -> Result<u128, Box<dyn Error + Send + Sync>> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis())
}


#[tokio::test]
async fn a_heartbeat_over_mtls_gives_one_line_of_the_certificate_dated_now() -> TestResult {
    let stub = start_stub(None, |_| {})?;
    let dir = tempdir()?;
    let Served { agent, stop, serving } = served(dir.path(), &stub).await?;
    let before = unix_millis()?;
    timeout(HANG_GUARD, heartbeat(agent, "0.1.0-rc.1+5")).await??;
    let after = unix_millis()?;
    until(&stub, |state| !state.published.is_empty()).await?;
    let (subject, headers, payload) = lock(&stub.hub)
        .published
        .first()
        .map(|sent| (sent.subject.clone(), sent.headers.clone(), sent.payload.clone()))
        .ok_or("nothing published")?;
    let event: serde_json::Value = serde_json::from_slice(&payload)?;
    assert_eq!(subject, "events.lab");
    assert_eq!(event.pointer("/event/dataset"), Some(&"ostyr.agent.beat".into()));
    assert_eq!(event.pointer("/package/version"), Some(&"0.1.0-rc.1+5".into()));
    let id = headers.split("Nats-Msg-Id: ").nth(1).ok_or("no message id")?.trim();
    let millis: u128 = id
        .strip_prefix("lab:agent-1:")
        .and_then(|rest| rest.strip_suffix(&format!(":{BEAT_INDEX}")))
        .ok_or("another message id")?
        .parse()?;
    assert!((before..=after).contains(&millis), "{before} {millis} {after}");
    stop.send(()).map_err(|()| "already stopped")?;
    timeout(HANG_GUARD, serving).await???;
    Ok(())
}
