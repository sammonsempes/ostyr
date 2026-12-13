use crate::deny::Cidr;
use crate::egress::egress_entries;
use crate::error::ConnectorError;
use crate::kill::{signal_user, KillHost};
use crate::model::Verified;
use crate::pool::{allocate, Lease, Pool};
use crate::proxy::{serve_egress, stop_egress, EgressHost, EgressLimits, EgressPolicy, EgressReport, EgressServer};
use crate::run::{check_program, LaunchPlan, NetnsHost, ROOT_UID};
use crate::scratch::{wait_failed, REAP_SECONDS};
use crate::types::{LaunchFn, PrepareFn};
use core_config::trusted_dir::open_trusted_dir;
use rustix::fs::{chmodat, chownat, fchmod, fchown, mkdirat, openat, unlinkat, AtFlags, Gid, Mode, OFlags};
use rustix::io::Errno;
use script_library::launch::wait_deadline;
use script_library::model::RunAs;
use std::ffi::OsString;
use std::io;
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;


pub const EGRESS_ROOT: &str = "/run/ostyr-connector/egress";


pub const EGRESS_PREFIX: &str = "egress-";


pub const SOCKET_NAME: &str = "proxy.sock";


pub const DIRECTORY_MODE: u32 = 0o710;


pub const SOCKET_MODE: u32 = 0o660;


pub const PROBE_SECONDS: u64 = 10;


pub const PROBE_ARGUMENTS: [&str; 3] = ["link", "show", "lo"];


/// The runner's own settings for the proxy: where its sockets live, the operator file, the injected network and the subnets it sits on.
#[derive(Clone)]
pub struct PooledEgress {
    pub root: PathBuf,
    pub networks: PathBuf,
    pub host: EgressHost,
    pub limits: EgressLimits,
    pub own: Vec<Cidr>,
}


/// The per-run socket directory: removed again through the held handles on drop, socket first.
#[derive(Debug)]
pub struct EgressDir {
    pub root: OwnedFd,
    pub directory: OwnedFd,
    pub name: String,
}


/// The run's directory, listener and server; `finish_egress` stops the server and removes the socket.
pub struct RunningEgress {
    pub server: EgressServer,
    pub dir: EgressDir,
}


impl Drop for EgressDir {
    fn drop(&mut self) {
        let socket = unlinkat(self.directory.as_fd(), SOCKET_NAME, AtFlags::empty());
        let removed = unlinkat(self.root.as_fd(), self.name.as_str(), AtFlags::REMOVEDIR);
        [socket, removed]
            .into_iter()
            .filter_map(Result::err)
            .filter(|errno| *errno != Errno::NOENT)
            .for_each(|errno| log::warn!("an egress socket entry was not removed: {errno}"));
    }
}


pub fn socket_error(errno: Errno) -> ConnectorError {
    ConnectorError::EgressSocket(io::Error::from(errno))
}


/// `mkdirat` 0710 below the held root (never an existing name), then mode and group through its own handle; a refusal removes the empty directory again.
pub fn create_egress_dir(root_path: &Path, runner_uid: u32, lease: &Lease) -> Result<EgressDir, ConnectorError> {
    create_egress_dir_with(root_path, runner_uid, lease, prepare_directory)
}


pub fn create_egress_dir_with(root_path: &Path, runner_uid: u32, lease: &Lease, prepare: PrepareFn) -> Result<EgressDir, ConnectorError> {
    let root = open_trusted_dir(root_path, runner_uid)?;
    let name = format!("{EGRESS_PREFIX}{}", lease.uid);
    mkdirat(root.as_fd(), name.as_str(), Mode::from_bits_truncate(DIRECTORY_MODE)).map_err(socket_error)?;
    match prepare(&root, &name, lease) {
        Ok(directory) => Ok(EgressDir { root, directory, name }),
        Err(error) => {
            if let Err(errno) = unlinkat(root.as_fd(), name.as_str(), AtFlags::REMOVEDIR) {
                log::warn!("a refused egress directory was not removed: {errno}");
            }
            Err(error)
        }
    }
}


pub fn prepare_directory(root: &OwnedFd, name: &str, lease: &Lease) -> Result<OwnedFd, ConnectorError> {
    let directory = openat(
        root.as_fd(),
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(socket_error)?;
    fchmod(directory.as_fd(), Mode::from_bits_truncate(DIRECTORY_MODE)).map_err(socket_error)?;
    fchown(directory.as_fd(), None, Some(Gid::from_raw(lease.gid))).map_err(socket_error)?;
    Ok(directory)
}


/// Binds the proxy socket through the held directory handle and gives it to the run's group alone.
pub fn bind_socket(dir: &EgressDir, lease: &Lease) -> Result<UnixListener, ConnectorError> {
    let path = format!("/proc/self/fd/{}/{SOCKET_NAME}", dir.directory.as_raw_fd());
    let listener = UnixListener::bind(path).map_err(ConnectorError::EgressSocket)?;
    chmodat(
        dir.directory.as_fd(),
        SOCKET_NAME,
        Mode::from_bits_truncate(SOCKET_MODE),
        AtFlags::empty(),
    )
    .map_err(socket_error)?;
    chownat(
        dir.directory.as_fd(),
        SOCKET_NAME,
        None,
        Some(Gid::from_raw(lease.gid)),
        AtFlags::SYMLINK_NOFOLLOW,
    )
    .map_err(socket_error)?;
    Ok(listener)
}


/// The signed destinations of the verified manifest (never the request's), the operator's lifted networks and the runner's own subnets.
pub fn policy_of(verified: &Verified, lifted: Vec<Cidr>, own: &[Cidr]) -> EgressPolicy {
    EgressPolicy {
        entries: egress_entries(&verified.manifest.egress),
        lifted,
        own: own.to_vec(),
    }
}


/// The directory, the listener and the running proxy of one run.
pub fn start_egress(settings: &PooledEgress, runner_uid: u32, lease: &Lease, policy: EgressPolicy) -> Result<RunningEgress, ConnectorError> {
    let dir = create_egress_dir(&settings.root, runner_uid, lease)?;
    let listener = bind_socket(&dir, lease)?;
    let server = serve_egress(listener, policy, settings.host.clone(), settings.limits.clone()).map_err(ConnectorError::EgressSocket)?;
    Ok(RunningEgress { server, dir })
}


/// The socket path the relay forwards to, as the run sees it.
pub fn socket_path(settings: &PooledEgress, lease: &Lease) -> PathBuf {
    settings.root.join(format!("{EGRESS_PREFIX}{}", lease.uid)).join(SOCKET_NAME)
}


/// Stops the proxy, then the directory is removed by its drop; the counters are the run's report.
pub fn finish_egress(running: RunningEgress) -> EgressReport {
    let RunningEgress { mut server, dir } = running;
    let report = stop_egress(&mut server);
    drop(server);
    drop(dir);
    report
}


/// One line of a run's proxy report for the runner's log: counts only, never host text.
pub fn report_line(verified: &Verified, report: &EgressReport) -> String {
    format!(
        "egress of {} {}: not-declared {} bad-request {} denied-address {} resolve-failed {} limit {} connection-cap {} resolver-cap {} bytes {} at-cap {}",
        verified.manifest.name,
        verified.manifest.version,
        report.not_declared,
        report.bad_request,
        report.denied_address,
        report.resolve_failed,
        report.limit,
        report.connection_cap,
        report.resolver_cap,
        report.relayed_bytes,
        report.bytes_at_cap
    )
}


/// The chain of a run, through the production launcher, around `ip link show lo`: it must start and exit 0; one that outlives its deadline is killed as the run user and reaped.
pub fn probe_chain(
    launch: LaunchFn,
    netns: &NetnsHost,
    setpriv: &Path,
    kill: &KillHost,
    run_as: RunAs,
    deadline: Duration,
) -> Result<(), ConnectorError> {
    check_program(&netns.ip, ROOT_UID).map_err(|_| ConnectorError::NetnsUnavailable)?;
    let plan = LaunchPlan {
        argv: std::iter::once(netns.ip.clone().into_os_string())
            .chain(PROBE_ARGUMENTS.iter().map(OsString::from))
            .collect(),
        run_as,
        directory: PathBuf::from("/"),
        setpriv: setpriv.to_path_buf(),
        unshare: Some(netns.unshare.clone()),
    };
    let mut command = launch(&plan);
    let mut child = command
        .env_clear()
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| ConnectorError::NetnsUnavailable)?;
    let finished = wait_deadline(&mut child, deadline).map_err(wait_failed).unwrap_or(None);
    let ended = finished.map_or_else(
        || {
            let killed = signal_user(kill, run_as.uid).is_ok();
            let reaped = wait_deadline(&mut child, Duration::from_secs(REAP_SECONDS)).is_ok();
            log::warn!("a namespace probe timed out: killed {killed}, reaped {reaped}");
            None
        },
        Some,
    );
    ended.filter(|status| status.success()).map(drop).ok_or(ConnectorError::NetnsUnavailable)
}


/// At runner start: one pool lease runs the chain once, so a host without unprivileged namespaces refuses to serve.
pub fn check_netns_support(launch: LaunchFn, netns: &NetnsHost, setpriv: &Path, kill: &KillHost, pool: &Pool) -> Result<(), ConnectorError> {
    let lease = allocate(pool)?;
    probe_chain(
        launch,
        netns,
        setpriv,
        kill,
        RunAs {
            uid: lease.uid,
            gid: lease.gid,
        },
        Duration::from_secs(PROBE_SECONDS),
    )
}
