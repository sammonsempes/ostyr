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


pub const PRIVATE_DIRECTORY_MODE: u32 = 0o700;


pub const SECOND_SEQUENCE: u64 = 2;


pub const THIRD_SEQUENCE: u64 = 3;


pub const FUTURE_EXPIRY: u64 = 9;


pub const ROUTINE_KEY_ID: &str = "routine-1";


pub const ROUTINE_SEED_BYTE: u8 = 7;


pub const ROUTINE_ACTIONS: &str = "[ping, collect_status]";


const SEED_LENGTH: usize = 32;


const FAR_FUTURE: u64 = 4_000_000_000;


const PRIVATE_DIRECTORY: u32 = 0o700;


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


/// The `commands.*` lines of a module file, with the commands directory, the keys file and the seed file written under `dir`.
pub fn commands_lines(dir: &Path) -> Result<String, TestError> {
    let commands = dir.join("commands");
    fs::create_dir_all(&commands)?;
    fs::set_permissions(&commands, fs::Permissions::from_mode(PRIVATE_DIRECTORY))?;
    fs::write(
        dir.join("routine-keys.yaml"),
        keys_text(ROUTINE_KEY_ID, ROUTINE_SEED_BYTE, ROUTINE_ACTIONS),
    )?;
    private_text(&dir.join("routine.seed"), &format!("{}\n", seed_hex(ROUTINE_SEED_BYTE)))?;
    Ok(format!(
        "  commands.dir: {}\n  commands.keys_file: {}\n  commands.routine_seed_file: {}\n  commands.key_id: {ROUTINE_KEY_ID}\n",
        commands.display(),
        dir.join("routine-keys.yaml").display(),
        dir.join("routine.seed").display()
    ))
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
