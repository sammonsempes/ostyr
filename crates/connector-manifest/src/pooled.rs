use crate::error::ConnectorError;
use crate::kill::{signal_as_user, system_kill_host};
use crate::model::Verified;
use crate::pool::{allocate, dirty_reason, quarantine, Lease, Pool};
use crate::run::{
    run_connector, spawn_piped, terminate_child, LaunchPlan, Programs, RunHost, RunOutcome, RunSpec, PRLIMIT_PATH, PYTHON_PATH, SETPRIV_PATH,
    SHELL_PATH,
};
use crate::scratch::{clean_scratch, create_scratch, no_hook, CleanupHost, Scratch, CLEANUP_SECONDS, FIND_PATH};
use crate::secrets::RunSecret;
use crate::types::HookFn;
use crate::writer::system_writer;
use script_library::fsdir::random_name;
use script_library::model::{Limits, RunAs};
use serde_json::value::RawValue;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;


pub const SETPRIV_ARGUMENTS: [&str; 4] = ["--clear-groups", "--no-new-privs", "--inh-caps=-all", "--ambient-caps=-all"];


/// A run request without a user: the pool picks the uid.
#[derive(Debug)]
pub struct PooledSpec<'a> {
    pub verified: &'a Verified,
    pub package: &'a Path,
    pub code_root: &'a Path,
    pub cgroup_root: &'a Path,
    pub limits: Limits,
    pub deadline: Duration,
    pub action: &'a str,
    pub params: &'a RawValue,
    pub secrets: &'a [RunSecret],
}


/// The run host, the cleanup program and deadline, and the hook between the scratch `mkdirat` and its open (a no-op in production).
#[derive(Debug, Clone)]
pub struct PooledHost {
    pub run: RunHost,
    pub find: PathBuf,
    pub cleanup_deadline: Duration,
    pub hook: HookFn,
}


/// The reply of the run and whether the scratch cleanup failed (the uid is then quarantined, the reply is kept).
#[derive(Debug)]
pub struct PooledOutcome {
    pub outcome: RunOutcome,
    pub cleanup_failed: bool,
}


/// `setpriv` with the numeric ids (no passwd entry is needed), no supplementary group, `no_new_privs`, and an empty inheritable and ambient set; then the plan's argument vector.
pub fn setpriv_launch(plan: &LaunchPlan) -> Command {
    let mut command = Command::new(&plan.setpriv);
    command
        .arg(format!("--reuid={}", plan.run_as.uid))
        .arg(format!("--regid={}", plan.run_as.gid))
        .args(SETPRIV_ARGUMENTS)
        .arg("--")
        .args(&plan.argv);
    command
}


pub fn system_pooled_host(runner_uid: u32) -> PooledHost {
    let mut kill = system_kill_host();
    kill.signal = signal_as_user;
    PooledHost {
        run: RunHost {
            launch: setpriv_launch,
            spawn: spawn_piped,
            kill,
            cgroup: script_library::cgroup::SYSTEM_CGROUP,
            namer: random_name,
            programs: Programs {
                setpriv: PathBuf::from(SETPRIV_PATH),
                shell: PathBuf::from(SHELL_PATH),
                prlimit: PathBuf::from(PRLIMIT_PATH),
                python: PathBuf::from(PYTHON_PATH),
            },
            writer: system_writer(),
            terminate: terminate_child,
            runner_uid,
        },
        find: PathBuf::from(FIND_PATH),
        cleanup_deadline: Duration::from_secs(CLEANUP_SECONDS),
        hook: no_hook,
    }
}


/// The marker is written first when there is a reason; a marker that cannot be written is the error, whatever the result was.
pub fn conclude(
    pool: &Pool,
    lease: &Lease,
    reason: Option<&str>,
    spec: &PooledSpec<'_>,
    result: Result<PooledOutcome, ConnectorError>,
) -> Result<PooledOutcome, ConnectorError> {
    let package = spec.verified.manifest.name.as_str();
    let version = spec.verified.manifest.version.to_string();
    reason
        .map_or(Ok(()), |kind| quarantine(pool, lease.uid, kind, package, &version))
        .and(result)
}


/// A run without a scratch directory ends here: only a leftover marks the uid.
pub fn seal_without_scratch(pool: &Pool, lease: &Lease, error: ConnectorError, spec: &PooledSpec<'_>) -> Result<PooledOutcome, ConnectorError> {
    let reason = matches!(error, ConnectorError::ScratchLeftover { .. }).then_some("scratch leftover");
    conclude(pool, lease, reason, spec, Err(error))
}


/// The run, the cleanup as the run uid, the dirty check and the marker, in that order; the lease is released by the caller's drop afterwards.
pub fn run_with_scratch(
    spec: &PooledSpec<'_>,
    host: &PooledHost,
    pool: &Pool,
    lease: &Lease,
    scratch: &Scratch,
) -> Result<PooledOutcome, ConnectorError> {
    let run_spec = RunSpec {
        verified: spec.verified,
        package: spec.package,
        code_root: spec.code_root,
        cgroup_root: spec.cgroup_root,
        run_as: RunAs {
            uid: lease.uid,
            gid: lease.gid,
        },
        limits: spec.limits,
        deadline: spec.deadline,
        action: spec.action,
        params: spec.params,
        secrets: spec.secrets,
        scratch: Some(&scratch.path),
    };
    let result = run_connector(&run_spec, &host.run);
    let cleanup = CleanupHost {
        launch: host.run.launch,
        find: &host.find,
        setpriv: &host.run.programs.setpriv,
        kill: &host.run.kill,
        deadline: host.cleanup_deadline,
    };
    let cleaned = clean_scratch(&cleanup, pool, lease, scratch);
    if let Err(error) = &cleaned {
        let failure = error.to_string();
        let uid = lease.uid;
        log::warn!("the scratch directory of uid {uid} was not cleaned: {failure}");
    }
    let kill_failed = matches!(result, Err(ConnectorError::KillFailed | ConnectorError::Pipe(_)));
    let reason = dirty_reason(pool, lease, cleaned.is_ok(), kill_failed);
    let finished = result.map(|outcome| PooledOutcome {
        outcome,
        cleanup_failed: cleaned.is_err(),
    });
    conclude(pool, lease, reason, spec, finished)
}


/// The only entry point a caller uses: lease, scratch, run as the leased uid, cleanup as that uid, quarantine decision, release by drop, on every path.
pub fn run_pooled(spec: &PooledSpec<'_>, host: &PooledHost, pool: &Pool) -> Result<PooledOutcome, ConnectorError> {
    let lease = allocate(pool)?;
    match create_scratch(pool, &lease, host.hook) {
        Ok(scratch) => run_with_scratch(spec, host, pool, &lease, &scratch),
        Err(error) => seal_without_scratch(pool, &lease, error, spec),
    }
}
