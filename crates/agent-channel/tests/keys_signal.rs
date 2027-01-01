//! `SIGHUP` reaches the command keys of a run before its TLS files are read. Its own binary: a raised signal reaches every engine of the process.
#![cfg(unix)]

use agent_channel::agent_app::{run_agent_with, AgentFile};
use agent_channel::blocking::spawn_named;
use agent_channel::error::ChannelError;
use agent_channel::model::{Executors, FileReaders};
use agent_channel::relay::HoldDown;
use agent_channel::spool_dirs::open_spool_dirs_with;
use agent_channel::tls::plain_readers;
use rustls_pki_types::CertificateDer;
use signal_hook::consts::SIGHUP;
use signal_hook::low_level::raise;
use std::error::Error;
use std::fs::{self, File};
use std::io;
use std::path::Path;
use std::sync::Arc;
use std::thread::sleep;
use std::time::Duration;
use sys_windows::types::DirAclError;


const MAX_LOOKS: u32 = 30_000;


const LOOK_EVERY: Duration = Duration::from_millis(5);


const SIGNALLED: &str = "\"origin\":\"keys-reload/sighup\"";


/// The text of a file that trusts the one key of RFC 8032 test 1 under `id`.
fn keys_text(id: &str) -> String {
    format!(
        "keys:\n  - id: {id}\n    class: routine\n    public_key: d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a\n    \
         not_before: 0\n    not_after: 1900000000\n"
    )
}


fn accept_any_acl(_directory: &File, _shown: &Path) -> Result<(), DirAclError> {
    Ok(())
}


/// The first TLS read: changes the keys where the watch does not look, raises the signal, waits for its record, then refuses.
fn signalled_certificates(path: &Path) -> Result<Vec<CertificateDer<'static>>, ChannelError> {
    let failed = |source: io::Error| ChannelError::Io {
        path: path.to_path_buf(),
        source,
    };
    let dir = path.parent().ok_or_else(|| failed(io::ErrorKind::NotFound.into()))?;
    fs::write(dir.join("target/keys.yaml"), keys_text("key-2")).map_err(failed)?;
    raise(SIGHUP).map_err(failed)?;
    let mut looks = 0;
    while !fs::read_to_string(dir.join("audit.log")).map_err(failed)?.contains(SIGNALLED) && looks < MAX_LOOKS {
        sleep(LOOK_EVERY);
        looks += 1;
    }
    Err(ChannelError::NoCertificate { path: path.to_path_buf() })
}


#[tokio::test]
async fn a_signal_reloads_the_keys_before_the_tls_files_are_read() -> Result<(), Box<dyn Error>> {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
    let at = |name: &str| dir.path().join(name);
    fs::create_dir(at("target"))?;
    fs::write(at("target/keys.yaml"), keys_text("key-1"))?;
    std::os::unix::fs::symlink(at("target/keys.yaml"), at("keys.yaml"))?;
    let agent = AgentFile {
        server: "127.0.0.1:1".to_owned(),
        server_name: "server.test".to_owned(),
        relays: Vec::new(),
        certificate: at("agent.pem"),
        key: at("agent.key"),
        platform_ca: at("platform-ca.pem"),
        tenant: "acme".to_owned(),
        agent_id: "agent-1".to_owned(),
        keys_file: at("keys.yaml"),
        state_file: at("state"),
        audit_file: at("audit.log"),
        spool_file: at("spool"),
        sequence_file: at("sequence"),
        executed_file: at("executed.log"),
    };
    let dirs = open_spool_dirs_with(&agent, accept_any_acl)?;
    let readers = FileReaders {
        certificates: signalled_certificates,
        spawn: spawn_named,
        ..plain_readers()
    };
    let executors = Executors {
        version: "7.8.9",
        ..Executors::default()
    };
    let refusal = run_agent_with(
        &agent,
        &dirs,
        &|_delay| Box::pin(std::future::ready(())),
        &executors,
        &HoldDown::default(),
        &Arc::default(),
        &readers,
    )
    .await;
    assert!(refusal.is_err());
    let text = fs::read_to_string(&agent.audit_file)?;
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 1 + 1, "{text}");
    assert!(
        lines.first().is_some_and(|line| line.contains("\"origin\":\"keys-reload/start\"")),
        "{text}"
    );
    assert!(
        lines.last().is_some_and(|line| line.contains(SIGNALLED) && line.contains("key-2")),
        "{text}"
    );
    Ok(())
}
