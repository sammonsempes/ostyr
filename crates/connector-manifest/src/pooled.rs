use crate::egress_run::{finish_egress, policy_of, probe_chain, report_line, socket_path, start_egress, PooledEgress, RunningEgress, EGRESS_ROOT};
use crate::error::ConnectorError;
use crate::kill::{signal_as_user, system_kill_host};
use crate::model::Verified;
use crate::netfile::{own_subnets, read_private_networks, NETWORKS_PATH};
use crate::pool::{allocate, dirty_reason, quarantine, Lease, Pool};
use crate::proxy::{default_limits, system_egress_host, EgressReport};
use crate::run::{
    run_connector, spawn_piped, system_netns_host, terminate_child, LaunchPlan, Programs, RunEgress, RunHost, RunOutcome, RunSpec, PRLIMIT_PATH,
    PYTHON_PATH, SETPRIV_PATH, SHELL_PATH,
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
#[derive(Clone)]
pub struct PooledHost {
    pub run: RunHost,
    pub find: PathBuf,
    pub cleanup_deadline: Duration,
    pub hook: HookFn,
    pub egress: PooledEgress,
}


/// The reply of the run and whether the scratch cleanup failed (the uid is then quarantined, the reply is kept).
#[derive(Debug)]
pub struct PooledOutcome {
    pub outcome: RunOutcome,
    pub cleanup_failed: bool,
    pub egress: EgressReport,
}


pub const UNSHARE_ARGUMENTS: [&str; 4] = ["--user", "--net", "--ipc", "--keep-caps"];


/// `setpriv` with the numeric ids (no passwd entry is needed), no supplementary group, `no_new_privs`, and an empty inheritable and ambient set; then the plan's argument vector.
pub fn setpriv_launch(plan: &LaunchPlan) -> Command {
    let mut command = Command::new(&plan.setpriv);
    command
        .arg(format!("--reuid={}", plan.run_as.uid))
        .arg(format!("--regid={}", plan.run_as.gid))
        .args(SETPRIV_ARGUMENTS)
        .arg("--");
    if let Some(unshare) = &plan.unshare {
        command
            .arg(unshare)
            .args(UNSHARE_ARGUMENTS)
            .arg(format!("--map-user={}", plan.run_as.uid))
            .arg(format!("--map-group={}", plan.run_as.gid))
            .arg("--");
    }
    command.args(&plan.argv);
    command
}


pub fn system_pooled_host(runner_uid: u32) -> Result<PooledHost, ConnectorError> {
    let mut kill = system_kill_host();
    kill.signal = signal_as_user;
    Ok(PooledHost {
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
            netns: Some(system_netns_host()),
        },
        find: PathBuf::from(FIND_PATH),
        cleanup_deadline: Duration::from_secs(CLEANUP_SECONDS),
        hook: no_hook,
        egress: PooledEgress {
            root: PathBuf::from(EGRESS_ROOT),
            networks: PathBuf::from(NETWORKS_PATH),
            host: system_egress_host(),
            limits: default_limits(),
            own: own_subnets()?,
        },
    })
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


/// The proxy address the connector is told: the relay's inside the namespace, or the socket path when the run has no namespace (tests).
pub fn proxy_text(host: &PooledHost, socket: &Path) -> String {
    host.run
        .netns
        .as_ref()
        .map_or_else(|| format!("unix:{}", socket.display()), |netns| netns.proxy_url.clone())
}


/// A run that failed on a host whose chain no longer starts is `NetnsUnavailable`, never a connector failure.
pub fn explain_failure(result: Result<RunOutcome, ConnectorError>, host: &PooledHost, lease: &Lease) -> Result<RunOutcome, ConnectorError> {
    match (&result, &host.run.netns) {
        (Err(ConnectorError::RunFailed { .. }), Some(netns)) => probe_chain(
            host.run.launch,
            netns,
            &host.run.programs.setpriv,
            &host.run.kill,
            RunAs {
                uid: lease.uid,
                gid: lease.gid,
            },
            host.cleanup_deadline,
        )
        .inspect_err(|error| log::error!("the network namespace chain no longer starts: {error}"))
        .and(result),
        _ => result,
    }
}


/// The proxy of the run, the run itself, and the proxy stopped again before anything else happens; the counters are logged once.
pub fn run_inside_proxy(
    spec: &PooledSpec<'_>,
    host: &PooledHost,
    lease: &Lease,
    scratch: &Scratch,
    running: RunningEgress,
) -> (Result<RunOutcome, ConnectorError>, EgressReport) {
    let socket = socket_path(&host.egress, lease);
    let proxy = proxy_text(host, &socket);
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
        egress: Some(RunEgress {
            proxy: &proxy,
            socket: &socket,
        }),
    };
    let result = run_connector(&run_spec, &host.run);
    let report = finish_egress(running);
    let line = report_line(spec.verified, &report);
    log::info!("{line}");
    (explain_failure(result, host, lease), report)
}


/// The run, the cleanup as the run uid, the dirty check and the marker, in that order; the lease is released by the caller's drop afterwards.
pub fn run_with_scratch(
    spec: &PooledSpec<'_>,
    host: &PooledHost,
    pool: &Pool,
    lease: &Lease,
    scratch: &Scratch,
    lifted: Vec<crate::deny::Cidr>,
) -> Result<PooledOutcome, ConnectorError> {
    let policy = policy_of(spec.verified, lifted, &host.egress.own);
    let (result, egress) = match start_egress(&host.egress, host.run.runner_uid, lease, policy) {
        Ok(running) => run_inside_proxy(spec, host, lease, scratch, running),
        Err(error) => (Err(error), EgressReport::default()),
    };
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
        egress,
    });
    conclude(pool, lease, reason, spec, finished)
}


/// The only entry point a caller uses: the operator file, lease, scratch, proxy, run as the leased uid, cleanup as that uid, quarantine decision, release by drop, on every path.
pub fn run_pooled(spec: &PooledSpec<'_>, host: &PooledHost, pool: &Pool) -> Result<PooledOutcome, ConnectorError> {
    let lifted = read_private_networks(&host.egress.networks).inspect_err(|error| log::error!("the private networks file refuses runs: {error}"))?;
    let lease = allocate(pool)?;
    match create_scratch(pool, &lease, host.hook) {
        Ok(scratch) => run_with_scratch(spec, host, pool, &lease, &scratch, lifted),
        Err(error) => seal_without_scratch(pool, &lease, error, spec),
    }
}
