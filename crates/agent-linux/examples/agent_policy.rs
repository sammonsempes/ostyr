//! Usage: `agent_policy <settings.yaml> <state-dir> <spool> <version> <policy-file>`. Runs one `ChangePolicy` through the production executor path and prints the spool lines and the live value. Unix only.
#[cfg(unix)]
use agent_channel::app::{reload_context, shared_log_audit};
#[cfg(unix)]
use agent_channel::blocking::spawn_named;
#[cfg(unix)]
use agent_command::model::KeyClass;
#[cfg(unix)]
use agent_linux::cursor::open_state_dir;
#[cfg(unix)]
use agent_linux::dispatch::{outcome_sink, ticket_of, AdminKind, AdminOrder};
#[cfg(unix)]
use agent_linux::model::{Paths, LINUX_MODULE};
#[cfg(unix)]
use agent_linux::policy_change::{production_policy_env, settle_policy, PolicyOrder};
#[cfg(unix)]
use agent_linux::settings::open_settings_engine;
#[cfg(unix)]
use agent_linux::types::SpoolLock;
#[cfg(unix)]
use core_audit::log::open_file_log;
#[cfg(unix)]
use core_config::reload::current_config;
#[cfg(unix)]
use std::error::Error;
#[cfg(unix)]
use std::io::{stdout, Write};
#[cfg(unix)]
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::sync::atomic::Ordering;
#[cfg(unix)]
use std::sync::Arc;


#[cfg(unix)]
const USAGE: &str = "usage: agent_policy <settings.yaml> <state-dir> <spool> <version> <policy-file>";


#[cfg(unix)]
const POLL_LIMIT: u32 = 3_000;


#[cfg(unix)]
const POLL_MILLIS: u64 = 10;


#[cfg(unix)]
#[tokio::main]
async fn main() -> Result<(), Box<dyn Error + Send + Sync>> {
    tracing_subscriber::fmt().with_writer(std::io::stderr).try_init()?;
    let mut arguments = std::env::args().skip(1);
    let mut argument = || arguments.next().ok_or(USAGE);
    let (settings, state_dir, spool, version, policy) = (argument()?, argument()?, argument()?, argument()?, argument()?);
    let settings_path = Path::new(&settings);
    let state = open_state_dir(&Path::new(&state_dir).join("cursor"))?;
    let log = Arc::new(open_file_log(&Path::new(&state_dir).join("audit"))?);
    let context = reload_context(settings_path, LINUX_MODULE, "t1", "agent-linux-reload");
    let (engine, shared, ..) = open_settings_engine(settings_path.to_path_buf(), shared_log_audit(&log), context)?;
    let paths = Paths {
        export: PathBuf::from("/nonexistent"),
        cursor_file: Path::new(&state_dir).join("cursor"),
        spool: PathBuf::from(&spool),
        sending: PathBuf::from(format!("{spool}.sending")),
        lock: SpoolLock::default(),
        spawn: spawn_named,
        host: None,
        monotonic: agent_linux::sensor::monotonic_seconds,
        look: agent_linux::fim::look_at_host,
    };
    let sink = Arc::new(outcome_sink(&paths, &shared));
    let engine_ref = Arc::new(engine);
    let env = Arc::new(production_policy_env(
        Arc::clone(&engine_ref),
        settings_path.to_path_buf(),
        Arc::new(state),
        "t1".to_owned(),
        Arc::from(shared_log_audit(&log)),
        Arc::clone(&sink),
    ));
    let order = AdminOrder {
        kind: AdminKind::Ping,
        sequence: 1,
        key_class: KeyClass::Sensitive,
        issued_at: 0,
    };
    let ticket = ticket_of(&sink, &order);
    let change = PolicyOrder {
        sequence: 1,
        key_class: KeyClass::Sensitive,
        issued_at: 0,
        version: version.parse()?,
    };
    settle_policy(&env, change, std::fs::read_to_string(&policy)?, &ticket).await;
    let freed = (0..POLL_LIMIT).any(|_| {
        let free = !env.slot.load(Ordering::SeqCst);
        if !free {
            std::thread::sleep(std::time::Duration::from_millis(POLL_MILLIS));
        }
        free
    });
    writeln!(stdout(), "slot freed: {freed}")?;
    writeln!(stdout(), "{}", std::fs::read_to_string(&spool)?)?;
    let live = current_config(&engine_ref);
    writeln!(
        stdout(),
        "live poll_millis={} policy_sha256={:?}",
        live.settings.poll_millis,
        live.policy_sha256
    )?;
    Ok(())
}


#[cfg(not(unix))]
fn main() {}
