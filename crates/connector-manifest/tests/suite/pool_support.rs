use crate::common::types::Failure;
use crate::support::{kill_host, limits, runner_uid, Fixture};
use connector_manifest::egress_run::PooledEgress;
use connector_manifest::pool::{open_pool, Pool, PoolConfig, IPC_TABLES, MAX_PROC_ENTRIES};
use connector_manifest::pooled::{system_pooled_host, PooledHost, PooledSpec};
use connector_manifest::proxy::{default_limits, system_egress_host};
use serde_json::value::RawValue;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;
use tempfile::TempDir;


pub const SHM_DIRECTORY: &str = "/dev/shm";


pub const PRIVATE: u32 = 0o700;


pub const OPEN: u32 = 0o755;


pub const SHARED: u32 = 0o777;


pub const PASSWD: &str = "root:x:0:0:root:/root:/bin/sh\nnobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n";


pub const GROUP: &str = "root:x:0:\nnogroup:x:65534:\n";


pub const MOUNTINFO: &str = "25 29 0:23 / /proc rw,nosuid,nodev,noexec,relatime shared:12 - proc proc rw\n";


pub const KEY_USERS: &str = "    0:     63 62/62 35/1000000 714/25000000\n";


pub const SHM_HEADER: &str =
    "       key      shmid perms                  size  cpid  lpid nattch   uid   gid  cuid  cgid      atime      dtime      ctime                   rss                  swap\n";


pub const MSG_HEADER: &str =
    "       key      msqid perms      cbytes       qnum lspid lrpid   uid   gid  cuid  cgid      stime      rtime      ctime\n";


pub const SEM_HEADER: &str = "       key      semid perms      nsems   uid   gid  cuid  cgid      otime      ctime\n";


pub const POLL_ATTEMPTS: usize = 600;


pub const POLL_STEP_MILLISECONDS: u64 = 20;


pub const TRAVERSABLE: u32 = 0o711;


/// A private pool environment: a lease directory, a tmpfs work root, injected account and kernel tables.
pub struct Env {
    pub dir: TempDir,
    pub work: TempDir,
    pub egress: TempDir,
    pub config: PoolConfig,
}


pub fn set_mode(path: &Path, mode: u32) -> Result<(), Failure> {
    fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    Ok(())
}


pub fn ipc_header(table: &str) -> &'static str {
    match table {
        "shm" => SHM_HEADER,
        "msg" => MSG_HEADER,
        _ => SEM_HEADER,
    }
}


pub fn env(base: u32, size: u32) -> Result<Env, Failure> {
    crate::secret_log::ensure_capture()?;
    let dir = tempfile::tempdir()?;
    let leases = dir.path().join("leases");
    fs::create_dir(&leases)?;
    set_mode(&leases, PRIVATE)?;
    let ipc = dir.path().join("sysvipc");
    fs::create_dir(&ipc)?;
    IPC_TABLES.iter().try_for_each(|table| fs::write(ipc.join(table), ipc_header(table)))?;
    fs::write(dir.path().join("passwd"), PASSWD)?;
    fs::write(dir.path().join("group"), GROUP)?;
    fs::write(dir.path().join("subuid"), "")?;
    fs::write(dir.path().join("subgid"), "")?;
    fs::write(dir.path().join("mountinfo"), MOUNTINFO)?;
    fs::write(dir.path().join("key-users"), KEY_USERS)?;
    let work = tempfile::tempdir_in(SHM_DIRECTORY)?;
    set_mode(work.path(), PRIVATE)?;
    let egress = tempfile::tempdir_in(SHM_DIRECTORY)?;
    set_mode(egress.path(), TRAVERSABLE)?;
    let config = PoolConfig {
        base,
        size,
        max_proc_entries: MAX_PROC_ENTRIES,
        lease_dir: leases,
        work_root: work.path().to_path_buf(),
        passwd: dir.path().join("passwd"),
        group: dir.path().join("group"),
        subuid: dir.path().join("subuid"),
        subgid: dir.path().join("subgid"),
        mountinfo: dir.path().join("mountinfo"),
        proc_root: PathBuf::from("/proc"),
        sysvipc_dir: ipc,
        key_users: dir.path().join("key-users"),
    };
    Ok(Env { dir, work, egress, config })
}


pub fn runner_gid() -> u32 {
    rustix::process::getegid().as_raw()
}


pub fn pool_of(env: &Env) -> Result<Pool, Failure> {
    Ok(open_pool(env.config.clone(), runner_uid(), runner_gid())?)
}


pub fn pooled_host(environment: &Env) -> Result<PooledHost, Failure> {
    let mut host = system_pooled_host(runner_uid())?;
    host.run.netns = None;
    host.egress = PooledEgress {
        root: environment.egress.path().to_path_buf(),
        networks: environment.dir.path().join("private-networks.txt"),
        host: system_egress_host(),
        limits: default_limits(),
        own: Vec::new(),
    };
    host.run.kill = connector_manifest::kill::KillHost {
        signal: host.run.kill.signal,
        ..kill_host()
    };
    Ok(host)
}


pub fn pooled_spec<'a>(fixture: &'a Fixture, cgroup_root: &'a Path, deadline: Duration, params: &'a RawValue) -> PooledSpec<'a> {
    PooledSpec {
        verified: &fixture.verified,
        package: fixture.package.path(),
        code_root: fixture.code_root.path(),
        cgroup_root,
        limits: limits(),
        deadline,
        action: "restart-service",
        params,
        secrets: &fixture.secrets,
    }
}


pub fn marker_exists(env: &Env, uid: u32) -> bool {
    env.config.lease_dir.join(format!("{uid}.quarantine")).exists()
}


pub fn work_entries(env: &Env) -> Result<usize, Failure> {
    Ok(fs::read_dir(env.work.path())?.count())
}


/// A child that holds the flock of a lease file until it is killed.
pub fn hold_lease(path: &Path) -> Result<Child, Failure> {
    let script = format!(
        "import fcntl, sys\nf = open({:?}, 'a')\nfcntl.flock(f, fcntl.LOCK_EX)\nprint('held', flush=True)\nsys.stdin.read()\n",
        path.display().to_string()
    );
    let mut child = Command::new("/usr/bin/python3")
        .args(["-I", "-c", &script])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut line = String::new();
    std::io::BufRead::read_line(&mut std::io::BufReader::new(child.stdout.take().ok_or("no stdout")?), &mut line)?;
    assert_eq!(line.trim(), "held");
    Ok(child)
}
