use crate::types::{Captured, TestError};
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use tracing::dispatcher::DefaultGuard;
use tracing::Dispatch;
use tracing_subscriber::fmt::writer::BoxMakeWriter;


pub const STATUS_CREATED: u16 = 201;


pub const STATUS_BAD_REQUEST: u16 = 400;


pub const STATUS_UNAUTHORIZED: u16 = 401;


pub const STATUS_FORBIDDEN: u16 = 403;


pub const STATUS_CONFLICT: u16 = 409;


pub const STATUS_TOO_LARGE: u16 = 413;


pub const STATUS_TOO_MANY: u16 = 429;


pub const STATUS_INTERNAL: u16 = 500;


pub const STATUS_UNAVAILABLE: u16 = 503;


pub const STATUS_TIMEOUT: u16 = 504;


pub const SECOND_SEQUENCE: u64 = 2;


pub const THIRD_SEQUENCE: u64 = 3;


pub const FUTURE_EXPIRY: u64 = 9;


pub const ROUTINE_KEY_ID: &str = "routine-1";


pub const ROUTINE_SEED_BYTE: u8 = 7;


pub const ROUTINE_ACTIONS: &str = "[ping, collect_status]";


const SEED_LENGTH: usize = 32;


const DEAD_NATS_PORT: u16 = 1;


const NATS_CONNECT_MS: u64 = 20_000;


const NATS_PUBLISH_MS: u64 = 20_000;


const NATS_BACKOFF_MS: u64 = 60_000;


const FAR_FUTURE: u64 = 4_000_000_000;


const OWNER_ONLY: u32 = 0o600;


pub fn hex_of(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}


pub fn seed_hex(byte: u8) -> String {
    hex_of(&[byte; SEED_LENGTH])
}


pub fn public_hex(byte: u8) -> String {
    hex_of(&ed25519_dalek::SigningKey::from_bytes(&[byte; SEED_LENGTH]).verifying_key().to_bytes())
}


pub fn keys_text(key_id: &str, byte: u8, actions: &str) -> String {
    format!(
        "keys:\n  - id: {key_id}\n    class: routine\n    public_key: {}\n    not_before: 0\n    not_after: {FAR_FUTURE}\n    actions: {actions}\n",
        public_hex(byte)
    )
}


pub fn private_text(path: &Path, text: &str) -> Result<(), TestError> {
    fs::write(path, text)?;
    fs::set_permissions(path, fs::Permissions::from_mode(OWNER_ONLY))?;
    Ok(())
}


/// The NATS settings file of a site: loopback, no auth, short timeouts that only a dead server ever reaches.
pub fn nats_text(port: u16) -> String {
    format!("url: nats://127.0.0.1:{port}\nconnect_timeout_ms: {NATS_CONNECT_MS}\npublish_timeout_ms: {NATS_PUBLISH_MS}\nbackoff_initial_ms: {NATS_BACKOFF_MS}\nbackoff_max_ms: {NATS_BACKOFF_MS}\n")
}


/// The `commands.*` lines of a module file for a NATS server on `port`, with the keys file, the seed file and the NATS file written under `dir`.
pub fn commands_lines_for(dir: &Path, port: u16) -> Result<String, TestError> {
    fs::write(
        dir.join("routine-keys.yaml"),
        keys_text(ROUTINE_KEY_ID, ROUTINE_SEED_BYTE, ROUTINE_ACTIONS),
    )?;
    private_text(&dir.join("routine.seed"), &format!("{}\n", seed_hex(ROUTINE_SEED_BYTE)))?;
    fs::write(dir.join("nats.yaml"), nats_text(port))?;
    fs::write(dir.join("approval-policy.yaml"), "dual_approval_from: critical\n")?;
    fs::write(
        dir.join("agents.yaml"),
        "tenant: acme\nagents:\n  - agent_id: agent1\n    asset: web01\n    criticality: low\n  - agent_id: agent2\n    asset: web02\n    criticality: low\n",
    )?;
    Ok(format!(
        "  commands.nats_file: {}\n  commands.keys_file: {}\n  commands.routine_seed_file: {}\n  commands.key_id: {ROUTINE_KEY_ID}\n  commands.approval_policy_file: {}\n  commands.agent_map_file: {}\n",
        dir.join("nats.yaml").display(),
        dir.join("routine-keys.yaml").display(),
        dir.join("routine.seed").display(),
        dir.join("approval-policy.yaml").display(),
        dir.join("agents.yaml").display()
    ))
}


/// The same lines with a NATS port nothing listens on: the module starts, a publish is refused.
pub fn commands_lines(dir: &Path) -> Result<String, TestError> {
    commands_lines_for(dir, DEAD_NATS_PORT)
}


/// Registers the permanent anchor dispatcher, so no test of the binary caches `never` for a callsite another test captures.
pub fn anchor() {
    LazyLock::force(&ANCHOR);
}


static ANCHOR: LazyLock<Dispatch> = LazyLock::new(|| Dispatch::new(tracing_subscriber::fmt().with_writer(std::io::sink).finish()));


pub struct Sink(pub Captured);


impl Write for Sink {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}


/// Captures this thread's `tracing` output; the permanent anchor dispatcher is forced first, so a parallel test never caches `never` for a callsite.
pub fn capture() -> (DefaultGuard, Captured) {
    LazyLock::force(&ANCHOR);
    let buffer: Captured = Arc::new(Mutex::new(Vec::new()));
    let writer = Arc::clone(&buffer);
    let dispatch = Dispatch::new(
        tracing_subscriber::fmt()
            .with_ansi(false)
            .with_max_level(tracing::Level::TRACE)
            .with_writer(BoxMakeWriter::new(move || Sink(Arc::clone(&writer))))
            .finish(),
    );
    (tracing::dispatcher::set_default(&dispatch), buffer)
}


pub fn logged(buffer: &Captured) -> String {
    String::from_utf8_lossy(&buffer.lock().unwrap_or_else(PoisonError::into_inner)).into_owned()
}
