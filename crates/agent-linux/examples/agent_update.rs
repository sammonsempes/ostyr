//! Usage: `agent_update <state-dir> <release-keys.yaml> <order-file>`. Stands in for the agent under a unit: reaps at start, waits for an order file (`<version> <window> <source-file>`), runs it through the production update path against the real root, ends with the update restart status. Window: `none`, `marker` (SIGKILL before the marker), `rename` (SIGKILL after the marker, before the rename), `after` (SIGKILL after the rename). Unix only.
#[cfg(unix)]
use agent_channel::app::shared_log_audit;
#[cfg(unix)]
use agent_channel::blocking::spawn_named;
#[cfg(unix)]
use agent_channel::error::{ChannelError, FetchError};
#[cfg(unix)]
use agent_channel::model::Staged;
#[cfg(unix)]
use agent_command::release::sign_release;
#[cfg(unix)]
use agent_linux::cursor::{open_state_dir, write_state_text};
#[cfg(unix)]
use agent_linux::error::{ServeError, SourceError};
#[cfg(unix)]
use agent_linux::model::{EndHandles, OutcomeSink, SourceSettings, StateDir, Totals};
#[cfg(unix)]
use agent_linux::serve::exit_code;
#[cfg(unix)]
use agent_linux::stop::end_reason_of;
#[cfg(unix)]
use agent_linux::types::StageFetchFn;
#[cfg(unix)]
use agent_linux::update_install::{reap_install_temps, PRODUCTION_INSTALL_ROOT};
#[cfg(unix)]
use agent_linux::update_stage::{production_stage_env, reap_stage, run_update_order, StageEnv, UpdateOrder, PENDING_FILE};
#[cfg(unix)]
use agent_linux::update_swap::{production_hooks, rename_in, InstallHooks, EXE_NAME};
#[cfg(unix)]
use arc_swap::ArcSwap;
#[cfg(unix)]
use core_audit::log::open_file_log;
#[cfg(unix)]
use rustix::process::{getpid, kill_process, Signal};
#[cfg(unix)]
use sha2::{Digest, Sha256};
#[cfg(unix)]
use std::error::Error;
#[cfg(unix)]
use std::fs;
#[cfg(unix)]
use std::io;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
#[cfg(unix)]
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::process::ExitCode;
#[cfg(unix)]
use std::sync::atomic::AtomicU64;
#[cfg(unix)]
use std::sync::Arc;
#[cfg(unix)]
use std::time::Duration;


#[cfg(unix)]
const USAGE: &str = "usage: agent_update <state-dir> <release-keys.yaml> <order-file>";


#[cfg(unix)]
const POLL_LIMIT: u32 = 3_000;


#[cfg(unix)]
const POLL_MILLIS: u64 = 200;


#[cfg(unix)]
const SEED: [u8; 32] = [1; 32];


#[cfg(unix)]
const PRIVATE_MODE: u32 = 0o600;


#[cfg(unix)]
const ORDER_FIELDS: usize = 3;


#[cfg(unix)]
fn die_by_sigkill() -> io::Result<()> {
    kill_process(getpid(), Signal::KILL).map_err(io::Error::from)?;
    Err(io::Error::other("the SIGKILL did not end the process"))
}


#[cfg(unix)]
fn kill_before_marker(state: &StateDir, path: &Path, text: &str) -> Result<(), SourceError> {
    if path == Path::new(PENDING_FILE) {
        die_by_sigkill()?;
    }
    write_state_text(state, path, text)
}


#[cfg(unix)]
fn kill_before_swap(from: &StateDir, from_name: &str, to: &StateDir, to_name: &str) -> io::Result<()> {
    if to_name == EXE_NAME {
        die_by_sigkill()?;
    }
    rename_in(from, from_name, to, to_name)
}


#[cfg(unix)]
fn kill_after_swap(_directory: &StateDir) -> io::Result<()> {
    die_by_sigkill()
}


#[cfg(unix)]
fn hooks_of(window: &str) -> InstallHooks {
    match window {
        "marker" => InstallHooks {
            write: kill_before_marker,
            ..production_hooks()
        },
        "rename" => InstallHooks {
            rename: kill_before_swap,
            ..production_hooks()
        },
        "after" => InstallHooks {
            sync_dir: kill_after_swap,
            ..production_hooks()
        },
        _ => production_hooks(),
    }
}


#[cfg(unix)]
fn copying_fetch(source: PathBuf) -> StageFetchFn {
    Box::new(move |_runtime, sha256, size, directory| {
        let target = directory.join(sha256);
        let mut staged = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(PRIVATE_MODE)
            .open(&target)
            .map_err(FetchError::Io)?;
        io::copy(&mut fs::File::open(&source).map_err(FetchError::Io)?, &mut staged).map_err(FetchError::Io)?;
        Ok(Staged {
            path: target,
            sha256: sha256.to_owned(),
            size,
        })
    })
}


#[cfg(unix)]
fn read_order(order_file: &Path) -> Option<(String, String, PathBuf)> {
    let text = fs::read_to_string(order_file).ok()?;
    let fields: Vec<&str> = text.split_whitespace().collect();
    match fields.as_slice() {
        [version, window, source] if fields.len() == ORDER_FIELDS => Some(((*version).to_owned(), (*window).to_owned(), PathBuf::from(source))),
        _ => None,
    }
}


#[cfg(unix)]
fn signed_order(version: &str, source: &Path) -> Result<UpdateOrder, Box<dyn Error + Send + Sync>> {
    let bytes = fs::read(source)?;
    let sha256 = format!("{:x}", Sha256::digest(&bytes));
    let size = u64::try_from(bytes.len())?;
    let signature = sign_release(&SEED, "linux", version, &sha256, size)?;
    Ok(UpdateOrder {
        sequence: 1,
        key_class: agent_command::model::KeyClass::Routine,
        issued_at: 0,
        version: version.to_owned(),
        sha256,
        size,
        signature,
    })
}


#[cfg(unix)]
fn production_env(state_dir: &Path, keys: &Path, source: PathBuf, window: &str) -> Result<StageEnv, Box<dyn Error + Send + Sync>> {
    let state = open_state_dir(&state_dir.join("cursor"))?;
    let log = Arc::new(open_file_log(&state_dir.join("update-audit"))?);
    let sink = Arc::new(OutcomeSink {
        settings: Arc::new(ArcSwap::from_pointee(SourceSettings::default())),
        lock: Arc::default(),
        spool: state_dir.join("spool"),
        sending: state_dir.join("spool.sending"),
        now: time::OffsetDateTime::now_utc,
        failed: AtomicU64::new(0),
        spawn: spawn_named,
    });
    let dial: Arc<agent_channel::types::DialFn> = Arc::new(|| {
        Box::pin(async {
            Err(ChannelError::Io {
                path: PathBuf::new(),
                source: io::Error::other("no dial in this stand-in"),
            })
        })
    });
    let end = EndHandles {
        reason: Arc::new(parking_lot::Mutex::new(agent_linux::model::EndReason::None)),
        requested: Arc::new(tokio::sync::Notify::new()),
    };
    let built = production_stage_env(
        state_dir.to_path_buf(),
        Arc::new(state),
        "t1".to_owned(),
        Arc::from(shared_log_audit(&log)),
        sink,
        dial,
        end,
    );
    Ok(StageEnv {
        keys_path: keys.to_path_buf(),
        fetch: copying_fetch(source),
        hooks: hooks_of(window),
        ..built
    })
}


#[cfg(unix)]
fn start_reap(state_dir: &Path) -> Result<(), Box<dyn Error + Send + Sync>> {
    let state = open_state_dir(&state_dir.join("cursor"))?;
    let staged = reap_stage(&state)?;
    let temps = reap_install_temps(&state, Path::new(PRODUCTION_INSTALL_ROOT));
    tracing::info!(staged, ?temps, "start reaped");
    Ok(())
}


#[cfg(unix)]
#[tokio::main]
async fn main() -> Result<ExitCode, Box<dyn Error + Send + Sync>> {
    tracing_subscriber::fmt().with_writer(std::io::stderr).try_init()?;
    let mut arguments = std::env::args().skip(1);
    let mut argument = || arguments.next().ok_or(USAGE);
    let (state_dir, keys, order_file) = (argument()?, argument()?, argument()?);
    start_reap(Path::new(&state_dir))?;
    let found = (0..POLL_LIMIT).find_map(|_| {
        std::thread::sleep(Duration::from_millis(POLL_MILLIS));
        read_order(Path::new(&order_file))
    });
    match found {
        None => Ok(ExitCode::FAILURE),
        Some((version, window, source)) => {
            fs::remove_file(&order_file)?;
            let env = production_env(Path::new(&state_dir), Path::new(&keys), source.clone(), &window)?;
            let order = signed_order(&version, &source)?;
            run_update_order(&env, &order, &tokio::runtime::Handle::current());
            let totals = Totals {
                end: end_reason_of(&env.end.reason),
                ..Totals::default()
            };
            Ok(exit_code(
                Ok::<Totals, ServeError>(totals),
                &mut std::io::stdout(),
                &mut std::io::stderr(),
            ))
        }
    }
}


#[cfg(not(unix))]
fn main() -> std::process::ExitCode {
    std::process::ExitCode::FAILURE
}
