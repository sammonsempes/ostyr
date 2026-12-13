#![cfg(unix)]


#[path = "common/types.rs"]
mod types;


use agent_channel::agent_app::{AgentFile, ResetMemory};
use agent_channel::model::Executors;
use agent_channel::relay::HoldDown;
use agent_channel::server_app::{bind_server, file_sources, run_server, ServerFile};
use agent_channel::spool_dirs::{accept_any_entries, open_spool_dirs_judged};
use agent_channel::types::PauseFuture;
use agent_windows::dispatch::AGENT_WINDOWS_VERSION;
use agent_windows::session::{boxed_cycles, run_cycles, run_once, SessionConfig};
use rcgen::string::Ia5String;
use rcgen::{BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose, SanType};
use std::fs::{self, File};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;
use sys_windows::types::DirAclError;
use tokio::sync::oneshot;
use tokio::time::timeout;
use types::TestResult;


const PRIVATE_MODE: u32 = 0o600;


const PUBLIC_MODE: u32 = 0o644;


const DIRECTORY_MODE: u32 = 0o700;


const SERVER_NAME: &str = "localhost";


const AGENT_URI: &str = "urn:ostyr:agent:acme:agent-1";


const HANG_GUARD_SECONDS: u64 = 600;


struct Authority {
    pem: String,
    issuer: Issuer<'static, KeyPair>,
}


struct Leaf {
    certificate_pem: String,
    key_pem: String,
}


struct Carrier {
    server: ServerFile,
    agent: AgentFile,
}


fn authority() -> Result<Authority, Box<dyn std::error::Error>> {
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


fn leaf(authority: &Authority, dns: &[&str], uris: &[&str]) -> Result<Leaf, Box<dyn std::error::Error>> {
    let key = KeyPair::generate()?;
    let mut params = CertificateParams::new(dns.iter().map(ToString::to_string).collect::<Vec<_>>())?;
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth, ExtendedKeyUsagePurpose::ServerAuth];
    uris.iter()
        .try_for_each(|uri| Ia5String::try_from(*uri).map(|name| params.subject_alt_names.push(SanType::URI(name))))?;
    let certificate = params.signed_by(&key, &authority.issuer)?;
    Ok(Leaf {
        certificate_pem: certificate.pem(),
        key_pem: key.serialize_pem(),
    })
}


fn write_file(dir: &Path, name: &str, content: &str, mode: u32) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let path = dir.join(name);
    fs::write(&path, content)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(mode))?;
    Ok(path)
}


fn carrier(dir: &Path) -> Result<Carrier, Box<dyn std::error::Error>> {
    fs::set_permissions(dir, fs::Permissions::from_mode(DIRECTORY_MODE))?;
    let agent_ca = authority()?;
    let platform_ca = authority()?;
    let server_leaf = leaf(&platform_ca, &[SERVER_NAME], &[])?;
    let agent_leaf = leaf(&agent_ca, &[], &[AGENT_URI])?;
    let commands_dir = dir.join("commands");
    fs::create_dir_all(commands_dir.join("acme@agent-1"))?;
    Ok(Carrier {
        server: ServerFile {
            listen: "127.0.0.1:0".to_owned(),
            relay_listen: None,
            certificate: write_file(dir, "server.crt", &server_leaf.certificate_pem, PUBLIC_MODE)?,
            key: write_file(dir, "server.key", &server_leaf.key_pem, PRIVATE_MODE)?,
            agent_ca: write_file(dir, "agent-ca.pem", &agent_ca.pem, PUBLIC_MODE)?,
            device_ca: None,
            revocation_file: write_file(dir, "revoked.yaml", "revoked_serials: []\n", PUBLIC_MODE)?,
            settings_file: write_file(dir, "settings.yaml", "{}\n", PUBLIC_MODE)?,
            audit_file: dir.join("server-audit.log"),
            events_file: dir.join("events.log"),
            commands_dir,
        },
        agent: AgentFile {
            server: "127.0.0.1:1".to_owned(),
            server_name: SERVER_NAME.to_owned(),
            relays: Vec::new(),
            certificate: write_file(dir, "agent.crt", &agent_leaf.certificate_pem, PUBLIC_MODE)?,
            key: write_file(dir, "agent.key", &agent_leaf.key_pem, PRIVATE_MODE)?,
            platform_ca: write_file(dir, "platform-ca.pem", &platform_ca.pem, PUBLIC_MODE)?,
            tenant: "acme".to_owned(),
            agent_id: "agent-1".to_owned(),
            keys_file: write_file(dir, "keys.yaml", "keys: []\n", PUBLIC_MODE)?,
            state_file: dir.join("command.state"),
            audit_file: dir.join("agent-audit.log"),
            spool_file: write_file(dir, "spool.txt", "{\"event\":1}\n", PRIVATE_MODE)?,
            sequence_file: dir.join("agent-sequence"),
            executed_file: dir.join("executed.log"),
        },
    })
}


fn accept_acl(_directory: &File, _shown: &Path) -> Result<(), DirAclError> {
    Ok(())
}


fn instant_pause(_delay: Duration) -> PauseFuture {
    Box::pin(async {})
}


async fn production_run(agent: &AgentFile, memory: &Arc<ResetMemory>) -> Result<Result<(), String>, Box<dyn std::error::Error>> {
    let dirs = open_spool_dirs_judged(agent, accept_acl, accept_any_entries)?;
    let hold = HoldDown::default();
    Ok(timeout(
        Duration::from_secs(HANG_GUARD_SECONDS),
        run_once(agent, &dirs, &versioned(), &instant_pause, &hold, memory),
    )
    .await?)
}


fn first_open(memory: &ResetMemory) -> Result<Option<u64>, Box<dyn std::error::Error>> {
    Ok(memory.inner.lock().map_err(|_| "poisoned")?.first_open)
}


#[tokio::test]
async fn the_production_run_opens_its_verifier_on_the_memory_it_is_given() -> TestResult {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
    let Carrier { server, mut agent } = carrier(dir.path())?;
    let listener = bind_server(&server).await?;
    agent.server = listener.local_addr()?.to_string();
    let (stop, stopped) = oneshot::channel::<()>();
    let handle = tokio::spawn(run_server(
        server.clone(),
        listener,
        None,
        Box::pin(async move {
            if let Err(error) = stopped.await {
                tracing::warn!(%error, "stop sender dropped");
            }
        }),
        file_sources(&server)?,
        None,
    ));
    let memory = Arc::new(ResetMemory::default());
    assert!(first_open(&memory)?.is_none());
    assert_eq!(production_run(&agent, &memory).await?, Ok(()));
    let opened = first_open(&memory)?;
    assert!(opened.is_some());
    assert!(!agent.state_file.exists());
    assert_eq!(production_run(&agent, &memory).await?, Ok(()));
    assert_eq!(first_open(&memory)?, opened);
    stop.send(()).map_err(|()| "server already stopped")?;
    timeout(Duration::from_secs(HANG_GUARD_SECONDS), handle).await???;
    Ok(())
}


const CYCLE_RUNS: u64 = 2;


static ANCHOR: LazyLock<tracing::Dispatch> = LazyLock::new(|| tracing::Dispatch::new(tracing_subscriber::fmt().with_writer(std::io::sink).finish()));


struct CaptureWriter(Arc<Mutex<Vec<u8>>>);


impl Write for CaptureWriter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .map_err(|_poisoned| std::io::Error::other("capture poisoned"))
            .map(|mut held| {
                held.extend_from_slice(bytes);
                bytes.len()
            })
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}


#[tokio::test]
async fn two_production_cycles_log_the_absent_state_warning_once() -> TestResult {
    LazyLock::force(&ANCHOR);
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
    let Carrier { server, mut agent } = carrier(dir.path())?;
    let listener = bind_server(&server).await?;
    agent.server = listener.local_addr()?.to_string();
    let (stop, stopped) = oneshot::channel::<()>();
    let handle = tokio::spawn(run_server(
        server.clone(),
        listener,
        None,
        Box::pin(async move {
            if let Err(error) = stopped.await {
                tracing::warn!(%error, "stop sender dropped");
            }
        }),
        file_sources(&server)?,
        None,
    ));
    let buffer = Arc::new(Mutex::new(Vec::new()));
    let writer = Arc::clone(&buffer);
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(move || CaptureWriter(Arc::clone(&writer)))
        .finish();
    let dirs = open_spool_dirs_judged(&agent, accept_acl, accept_any_entries)?;
    let session = SessionConfig {
        pause: instant_pause,
        max_cycles: CYCLE_RUNS,
        cycles: boxed_cycles,
    };
    let succeeded = {
        let _capture = tracing::subscriber::set_default(subscriber);
        timeout(Duration::from_secs(HANG_GUARD_SECONDS), run_cycles(&agent, &dirs, &versioned(), &session)).await?
    };
    stop.send(()).map_err(|()| "server already stopped")?;
    timeout(Duration::from_secs(HANG_GUARD_SECONDS), handle).await???;
    assert_eq!(succeeded, CYCLE_RUNS);
    assert!(!agent.state_file.exists());
    let text = String::from_utf8(buffer.lock().map_err(|_| "poisoned")?.clone())?;
    assert_eq!(text.matches("verifier state absent").count(), 1);
    Ok(())
}


fn versioned() -> Executors<'static> {
    Executors {
        version: AGENT_WINDOWS_VERSION,
        ..Executors::default()
    }
}
