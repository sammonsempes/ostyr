use crate::audit::{append_entry, lifecycle_entry, reload_context, shared_audit, START_ACTION, STOP_ACTION};
use crate::error::RelayError;
use crate::model::{Options, Paths, Runtime, DEBOUNCE_MILLIS};
use crate::samples::real_sampling;
use crate::server::{run_relay, tcp_accept, tcp_connect};
use crate::settings::{nofile_soft_limit, open_settings_engine};
use crate::types::{RuntimeBuildFn, ShutdownSignal};
use core_audit::log::{continue_locked_log, open_checked, AuditLog, SYSTEM_OPENER};
use core_config::heartbeat::{check_heartbeat_path, remove_stale};
use core_config::reload::current_config;
use core_config::signal::reload_on_signals;
use core_config::watch::watch_files;
use rustix::fs::{flock, fstat, statat, AtFlags, FlockOperation, CWD};
use rustix::io::Errno;
use std::fs::File;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::signal::unix::{signal, SignalKind};


pub fn parse_args(args: &[String]) -> Result<Paths, RelayError> {
    match args {
        [settings, audit] => Ok(Paths {
            settings: PathBuf::from(settings),
            audit: PathBuf::from(audit),
            heartbeat: None,
        }),
        [settings, audit, heartbeat] => Ok(Paths {
            settings: PathBuf::from(settings),
            audit: PathBuf::from(audit),
            heartbeat: Some(PathBuf::from(heartbeat)),
        }),
        _ => Err(RelayError::Usage),
    }
}


/// The relay holds no secret and needs one capability only: a root process is refused.
pub fn refuse_root(euid: u32) -> Result<(), RelayError> {
    if euid == 0 {
        Err(RelayError::Root)
    } else {
        Ok(())
    }
}


/// One writer per audit file: a non-blocking exclusive `flock` on the handle that is then verified and appended to.
pub fn lock_audit(file: &File) -> Result<(), RelayError> {
    flock(file, FlockOperation::NonBlockingLockExclusive).map_err(lock_error)
}


/// `EWOULDBLOCK` is another relay holding the lock; any other `flock` errno (`ENOLCK`, `EINTR`, ...) is named apart and also refuses the start.
pub fn lock_error(errno: Errno) -> RelayError {
    if errno == Errno::WOULDBLOCK {
        RelayError::AuditLocked(io::Error::from(errno))
    } else {
        RelayError::AuditLockFailed(io::Error::from(errno))
    }
}


/// The path must still name the locked handle's inode (device and inode number), else the lock guards a file nobody appends to.
pub fn same_inode(file: &File, path: &Path) -> Result<(), RelayError> {
    let held = fstat(file).map_err(io::Error::from)?;
    let named = statat(CWD, path, AtFlags::SYMLINK_NOFOLLOW).map_err(io::Error::from)?;
    if (held.st_dev, held.st_ino) == (named.st_dev, named.st_ino) {
        Ok(())
    } else {
        Err(RelayError::AuditReplaced)
    }
}


/// Opens the audit file once, locks that handle, then verifies and continues the log through the same handle: the head is read under the lock.
pub fn open_locked_log(path: &Path, lock: &dyn Fn(&File) -> Result<(), RelayError>) -> Result<(AuditLog<File>, File), RelayError> {
    let file = open_checked(path, &SYSTEM_OPENER)?;
    lock(&file)?;
    same_inode(&file, path)?;
    let audit_lock = file.try_clone()?;
    Ok((continue_locked_log(path, file)?, audit_lock))
}


/// The heartbeat path rules, then the removal of a stale file, before the engine and the watch.
pub fn prepare_heartbeat(paths: &Paths) -> Result<(), RelayError> {
    match &paths.heartbeat {
        None => Ok(()),
        Some(heartbeat) => {
            check_heartbeat_path(heartbeat, &paths.settings, &[&paths.audit]).map_err(RelayError::HeartbeatPath)?;
            Ok(remove_stale(heartbeat, &[&paths.settings, &paths.audit])?)
        }
    }
}


/// Opens the audit log under its lock, then opens the settings engine; the first settings must be valid.
pub fn open_runtime(paths: &Paths, soft: u64) -> Result<Runtime, RelayError> {
    open_runtime_with(paths, soft, &lock_audit)
}


/// `lock` is the lock step (`lock_audit` in production), run after the open and before the head is read: a test delays or replaces it.
pub fn open_runtime_with(paths: &Paths, soft: u64, lock: &dyn Fn(&File) -> Result<(), RelayError>) -> Result<Runtime, RelayError> {
    let (opened_log, audit_lock) = open_locked_log(&paths.audit, lock)?;
    let log = Arc::new(opened_log);
    prepare_heartbeat(paths)?;
    let engine = Arc::new(open_settings_engine(
        paths.settings.clone(),
        shared_audit(&log),
        reload_context(&paths.settings),
        soft,
    )?);
    Ok(Runtime {
        log,
        engine,
        audit_lock,
        settings_path: paths.settings.clone(),
        heartbeat: paths.heartbeat.clone(),
    })
}


/// Watches the settings file and `SIGHUP`, audits start and stop (with the number of connections cut), serves on `listener` until `stop`.
pub async fn run_runtime(runtime: Runtime, listener: TcpListener, stop: ShutdownSignal, options: Options) -> Result<(), RelayError> {
    let _watch = watch_files(
        Arc::clone(&runtime.engine),
        std::slice::from_ref(&runtime.settings_path),
        Duration::from_millis(DEBOUNCE_MILLIS),
    )?;
    let _signals = reload_on_signals(Arc::clone(&runtime.engine), &[signal_hook::consts::SIGHUP])?;
    let settings = current_config(&runtime.engine);
    let heartbeat_file = runtime.heartbeat.iter().map(|path| ("heartbeat_file", path.display().to_string()));
    let started: Vec<(&str, String)> = [("listen", settings.listen.to_string()), ("upstream", settings.upstream.to_string())]
        .into_iter()
        .chain(heartbeat_file)
        .collect();
    append_entry(&runtime.log, lifecycle_entry(&runtime.settings_path, START_ACTION, &started))?;
    let cut = run_relay(
        tcp_accept(listener),
        tcp_connect(),
        Arc::clone(&runtime.engine),
        stop,
        options,
        runtime.heartbeat.clone(),
        real_sampling(),
    )
    .await;
    append_entry(
        &runtime.log,
        lifecycle_entry(&runtime.settings_path, STOP_ACTION, &[("cut", cut.to_string())]),
    )?;
    Ok(())
}


pub async fn run_from_args(args: &[String], euid: u32, stop: ShutdownSignal) -> Result<(), RelayError> {
    refuse_root(euid)?;
    let paths = parse_args(args)?;
    let runtime = open_runtime(&paths, nofile_soft_limit())?;
    let listener = TcpListener::bind(current_config(&runtime.engine).listen).await?;
    run_runtime(runtime, listener, stop, Options::default()).await
}


/// Completes on `SIGTERM` or `SIGINT`; both handlers are installed when this returns.
pub fn stop_signals() -> io::Result<ShutdownSignal> {
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    Ok(Box::pin(async move {
        tokio::select! {
            _ = terminate.recv() => (),
            _ = interrupt.recv() => (),
        }
    }))
}


pub fn exit_code(result: Result<(), RelayError>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            tracing::error!(%error, "relay stopped");
            ExitCode::FAILURE
        }
    }
}


pub async fn run_main(args: &[String], euid: u32) -> Result<(), RelayError> {
    let stop = stop_signals()?;
    run_from_args(args, euid, stop).await
}


pub async fn main_exit(args: Vec<String>) -> ExitCode {
    let subscriber = tracing_subscriber::fmt().with_writer(io::stderr).finish();
    let installed = tracing::subscriber::set_global_default(subscriber).is_ok();
    tracing::debug!(installed, "log subscriber");
    let euid = rustix::process::geteuid().as_raw();
    exit_code(run_main(&args, euid).await)
}


/// The process body `main` calls: the real stderr is the refusal's destination.
pub fn run_process(args: Vec<String>, workers: usize, build: RuntimeBuildFn) -> ExitCode {
    run_process_to(args, workers, build, &mut io::stderr())
}


/// Builds the runtime through `build` (a refused worker is a named error written to `out` and a failure code), then runs `main_exit`.
pub fn run_process_to(args: Vec<String>, workers: usize, build: RuntimeBuildFn, out: &mut impl Write) -> ExitCode {
    match build(workers).map_err(RelayError::Runtime) {
        Ok(runtime) => runtime.block_on(main_exit(args)),
        Err(error) => report_refusal(out, &error),
    }
}


pub fn report_refusal(out: &mut impl Write, error: &RelayError) -> ExitCode {
    writeln!(out, "{error}").unwrap_or_else(|failure| tracing::error!(%failure, "cannot write the startup error"));
    ExitCode::FAILURE
}
