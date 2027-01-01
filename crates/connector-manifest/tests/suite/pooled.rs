use crate::common::types::{Failure, TestResult};
use crate::pool_support::{
    env, marker_exists, pool_of, pooled_host, pooled_spec, set_mode, work_entries, Env, OPEN, POLL_ATTEMPTS, POLL_STEP_MILLISECONDS, PRIVATE, SHARED,
    SHM_HEADER,
};
use crate::support::{long_deadline, own_cgroup_root, params, processes_with, python_fixture, run_base, short_deadline, token_secret, ParentCgroup};
use connector_manifest::error::ConnectorError;
use connector_manifest::pool::Pool;
use connector_manifest::pooled::{run_pooled, PooledHost, PooledOutcome};
use connector_manifest::reply::Reply;
use connector_manifest::scratch::CLEANUP_SECONDS;
use rustix::fs::{mkdirat, Mode};
use serde_json::Value;
use std::fs;
use std::os::fd::BorrowedFd;
use std::os::unix::fs::{chown, MetadataExt};
use std::path::Path;
use std::thread;
use std::time::Duration;


const BASE_OFFSET: u32 = 200;


fn base_uid() -> u32 {
    run_base(BASE_OFFSET)
}


const ARGUMENTS_LINE: usize = 2;


const TWO_UIDS: u32 = 2;


const THREE_UIDS: u32 = 3;


const FOUR_UIDS: u32 = 4;


const ID_FIELDS: usize = 4;


const EXIT_THREE_CODE: i32 = 3;


const MODE_BITS: u32 = 0o777;


const WORLD_READABLE: u32 = 0o755;


const PLAN_UID: u32 = 59_001;


const PLAN_GID: u32 = 59_002;


const FAKE_RUNNER_UID: u32 = 7;


const SYSV_THIRD_UID_OFFSET: u32 = 282;


fn sysv_third_uid() -> u32 {
    run_base(SYSV_THIRD_UID_OFFSET)
}


const BARRIER_BASE_OFFSET: u32 = 210;


fn barrier_base() -> u32 {
    run_base(BARRIER_BASE_OFFSET)
}


const NEVER_ENDS_BASE_OFFSET: u32 = 220;


fn never_ends_base() -> u32 {
    run_base(NEVER_ENDS_BASE_OFFSET)
}


const FAILED_RUN_BASE_OFFSET: u32 = 230;


fn failed_run_base() -> u32 {
    run_base(FAILED_RUN_BASE_OFFSET)
}


const HOSTILE_BASE_OFFSET: u32 = 240;


fn hostile_base() -> u32 {
    run_base(HOSTILE_BASE_OFFSET)
}


const SLOW_FIND_BASE_OFFSET: u32 = 250;


fn slow_find_base() -> u32 {
    run_base(SLOW_FIND_BASE_OFFSET)
}


const FAILING_FIND_BASE_OFFSET: u32 = 260;


fn failing_find_base() -> u32 {
    run_base(FAILING_FIND_BASE_OFFSET)
}


const UNTRUSTED_FIND_BASE_OFFSET: u32 = 263;


fn untrusted_find_base() -> u32 {
    run_base(UNTRUSTED_FIND_BASE_OFFSET)
}


const UNLAUNCHABLE_BASE_OFFSET: u32 = 266;


fn unlaunchable_base() -> u32 {
    run_base(UNLAUNCHABLE_BASE_OFFSET)
}


const LEFTOVER_BASE_OFFSET: u32 = 270;


fn leftover_base() -> u32 {
    run_base(LEFTOVER_BASE_OFFSET)
}


const SYSV_BASE_OFFSET: u32 = 280;


fn sysv_base() -> u32 {
    run_base(SYSV_BASE_OFFSET)
}


const KILL_FAILS_BASE_OFFSET: u32 = 290;


fn kill_fails_base() -> u32 {
    run_base(KILL_FAILS_BASE_OFFSET)
}


const SECRET_REFUSED_BASE_OFFSET: u32 = 300;


fn secret_refused_base() -> u32 {
    run_base(SECRET_REFUSED_BASE_OFFSET)
}


const LIMITS_BASE_OFFSET: u32 = 310;


fn limits_base() -> u32 {
    run_base(LIMITS_BASE_OFFSET)
}


const RECORDING_BASE_OFFSET: u32 = 320;


fn recording_base() -> u32 {
    run_base(RECORDING_BASE_OFFSET)
}


const MARKER_FAILS_BASE_OFFSET: u32 = 330;


fn marker_fails_base() -> u32 {
    run_base(MARKER_FAILS_BASE_OFFSET)
}


const MARKER: &str = "pooled-secret-marker-5521";


const INSPECT: &str = r#"
import json, os, sys
request = json.loads(sys.stdin.readline())
def read(path):
    with open(path, "rb") as handle:
        return handle.read().decode("latin-1")
status = {}
for line in read("/proc/self/status").splitlines():
    key, _, value = line.partition(":")
    status[key] = value.split()
print(json.dumps({"status": "ok", "result": {
    "uid": os.getuid(), "gid": os.getgid(), "euid": os.geteuid(), "groups": os.getgroups(),
    "status": status, "fds": sorted(os.listdir("/proc/self/fd")), "cwd": os.getcwd(),
    "cmdline": read("/proc/self/cmdline").replace("\0", " "), "environ": read("/proc/self/environ").replace("\0", " "),
    "listing": sorted(os.listdir(".")), "filter": read("/proc/self/coredump_filter").strip(),
    "secrets": request["secrets"],
}}, separators=(",", ":")))
"#;


const HOSTILE: &str = r#"
import json, os, shutil, sys
request = json.loads(sys.stdin.readline())
given = request["params"]
os.symlink(given["canary_dir"], "linkdir")
os.symlink(given["canary_file"], "linkfile")
os.link(given["owned_canary"], "hard")
os.mkfifo("fifo")
shutil.copy("/bin/true", "suid")
os.chmod("suid", 0o4755)
os.mkdir("deep")
os.chdir("deep")
for _ in range(200):
    os.mkdir("d")
    os.chdir("d")
print('{"status": "ok", "result": 1}')
"#;


const BARRIER: &str = r#"
import json, os, sys, time
request = json.loads(sys.stdin.readline())
sync = request["params"]["sync"]
open(os.path.join(sync, "ready-%d" % os.getuid()), "w").close()
for _ in range(1500):
    if os.path.exists(os.path.join(sync, "go")):
        break
    time.sleep(0.02)
print(json.dumps({"status": "ok", "result": {"uid": os.getuid()}}))
"#;


const SLEEPER: &str = "import time\ntime.sleep(3600)";


const OK_REPLY: &str = "print('{\"status\": \"ok\", \"result\": 1}')";


const FAILS: &str = "import sys\nsys.exit(3)";


fn at(value: &Value, pointer: &str) -> Value {
    value.pointer(pointer).cloned().unwrap_or(Value::Null)
}


fn value_of(outcome: &PooledOutcome) -> Result<Value, Failure> {
    match &outcome.outcome.reply {
        Reply::Success { result: Some(raw) } => Ok(serde_json::from_str(raw.get())?),
        other => Err(format!("not a success with a result: {other:?}").into()),
    }
}


pub struct Rig {
    pub environment: Env,
    pub pool: Pool,
    pub host: PooledHost,
    pub parent: ParentCgroup,
}


pub fn rig(base: u32, size: u32) -> Result<Rig, Failure> {
    rig_in(env(base, size)?)
}


pub fn rig_in(environment: Env) -> Result<Rig, Failure> {
    let pool = pool_of(&environment)?;
    let host = pooled_host(&environment)?;
    Ok(Rig {
        environment,
        pool,
        host,
        parent: own_cgroup_root()?,
    })
}


fn run_code(rig: &Rig, code: &str, params_text: &str, deadline: Duration) -> Result<Result<PooledOutcome, ConnectorError>, Failure> {
    let package = python_fixture(code)?;
    let value = params(params_text)?;
    let result = run_pooled(&pooled_spec(&package, &rig.parent.path, deadline, &value), &rig.host, &rig.pool);
    assert_eq!(crate::support::leftovers(package.code_root.path())?, 0, "the private copy must vanish");
    Ok(result)
}


#[test]
fn a_pooled_run_drops_every_privilege_and_works_in_its_own_scratch_directory() -> TestResult {
    let rig = rig(base_uid(), FOUR_UIDS)?;
    let package = python_fixture(INSPECT)?;
    let secrets = vec![token_secret(MARKER)];
    let value = params("{}")?;
    let mut spec = pooled_spec(&package, &rig.parent.path, long_deadline(), &value);
    spec.secrets = &secrets;
    let outcome = run_pooled(&spec, &rig.host, &rig.pool)?;
    assert!(!outcome.cleanup_failed);
    let seen = value_of(&outcome)?;
    assert_eq!(at(&seen, "/uid"), base_uid());
    assert_eq!(at(&seen, "/gid"), base_uid());
    assert_eq!(at(&seen, "/euid"), base_uid());
    assert_eq!(at(&seen, "/groups"), serde_json::json!([]));
    let zero = serde_json::json!(["0000000000000000"]);
    assert_eq!(at(&seen, "/status/Uid"), serde_json::json!(vec![base_uid().to_string(); ID_FIELDS]));
    assert_eq!(at(&seen, "/status/Gid"), serde_json::json!(vec![base_uid().to_string(); ID_FIELDS]));
    assert_eq!(at(&seen, "/status/NoNewPrivs"), serde_json::json!(["1"]));
    ["CapInh", "CapPrm", "CapEff", "CapAmb"]
        .iter()
        .for_each(|field| assert_eq!(at(&seen, &format!("/status/{field}")), zero, "{field}"));
    assert_eq!(
        at(&seen, "/fds"),
        serde_json::json!(["0", "1", "2", "3"]),
        "only stdio and the listing handle"
    );
    assert_eq!(
        at(&seen, "/cwd"),
        rig.environment
            .work
            .path()
            .join(format!("scratch-{base}", base = base_uid()))
            .display()
            .to_string()
    );
    assert_eq!(at(&seen, "/listing"), serde_json::json!([]));
    assert_eq!(
        at(&seen, "/filter"),
        "00000000",
        "the inherited core dump filter keeps every page out of a dump"
    );
    assert_eq!(at(&seen, "/secrets/token-file"), MARKER);
    assert!(!at(&seen, "/cmdline").to_string().contains(MARKER) && !at(&seen, "/environ").to_string().contains(MARKER));
    assert_eq!(work_entries(&rig.environment)?, 0, "the scratch directory is gone");
    assert!(!marker_exists(&rig.environment, base_uid()));
    Ok(())
}


#[test]
fn two_concurrent_runs_get_two_uids_and_a_third_is_refused_without_waiting() -> TestResult {
    let rig = rig(barrier_base(), TWO_UIDS)?;
    let sync = tempfile::tempdir()?;
    set_mode(sync.path(), SHARED)?;
    let text = format!("{{\"sync\": {:?}}}", sync.path().display().to_string());
    let (first, second) = thread::scope(|scope| -> Result<_, Failure> {
        let one = scope.spawn(|| run_code(&rig, BARRIER, &text, long_deadline()).map_err(|error| error.to_string()));
        let two = scope.spawn(|| run_code(&rig, BARRIER, &text, long_deadline()).map_err(|error| error.to_string()));
        let ready = (0..POLL_ATTEMPTS).find(|_| {
            thread::sleep(Duration::from_millis(POLL_STEP_MILLISECONDS));
            fs::read_dir(sync.path()).is_ok_and(|entries| entries.count() == TWO_UIDS as usize)
        });
        assert!(ready.is_some(), "both runs are inside the barrier");
        let third = run_code(&rig, OK_REPLY, "{}", long_deadline())?;
        assert!(
            matches!(
                third,
                Err(ConnectorError::PoolExhausted {
                    size: TWO_UIDS,
                    busy: TWO_UIDS,
                    quarantined: 0
                })
            ),
            "{third:?}"
        );
        fs::write(sync.path().join("go"), "")?;
        Ok((one.join().map_err(|_| "a run panicked")??, two.join().map_err(|_| "a run panicked")??))
    })?;
    let mut uids = [at(&value_of(&first?)?, "/uid").as_u64(), at(&value_of(&second?)?, "/uid").as_u64()];
    uids.sort_unstable();
    assert_eq!(uids, [Some(u64::from(barrier_base())), Some(u64::from(barrier_base()) + 1)]);
    Ok(())
}


#[test]
fn a_run_that_never_ends_holds_its_uid_until_the_deadline_kill_and_then_frees_it() -> TestResult {
    let rig = rig(never_ends_base(), TWO_UIDS)?;
    assert!(matches!(
        run_code(&rig, SLEEPER, "{}", short_deadline())?,
        Err(ConnectorError::RunTimeout)
    ));
    assert!(!marker_exists(&rig.environment, never_ends_base()), "a killed run leaves a clean uid");
    assert_eq!(work_entries(&rig.environment)?, 0);
    let again = run_code(&rig, INSPECT, "{}", long_deadline())??;
    assert_eq!(at(&value_of(&again)?, "/uid"), never_ends_base(), "the freed uid is handed out again");
    Ok(())
}


#[test]
fn a_failed_run_still_cleans_and_releases_its_uid() -> TestResult {
    let rig = rig(failed_run_base(), TWO_UIDS)?;
    assert!(matches!(
        run_code(&rig, FAILS, "{}", long_deadline())?,
        Err(ConnectorError::RunFailed { code: Some(EXIT_THREE_CODE) })
    ));
    assert_eq!(work_entries(&rig.environment)?, 0);
    assert!(!marker_exists(&rig.environment, failed_run_base()));
    Ok(())
}


#[test]
fn a_hostile_scratch_tree_is_removed_whole_and_nothing_outside_it_is_touched() -> TestResult {
    let rig = rig(hostile_base(), TWO_UIDS)?;
    let outside = tempfile::tempdir_in(crate::pool_support::SHM_DIRECTORY)?;
    set_mode(outside.path(), OPEN)?;
    let canary_dir = outside.path().join("canary-dir");
    fs::create_dir(&canary_dir)?;
    fs::write(canary_dir.join("keep"), "keep")?;
    let canary_file = outside.path().join("canary-file");
    fs::write(&canary_file, "keep")?;
    let owned = outside.path().join("owned");
    fs::write(&owned, "keep")?;
    chown(&owned, Some(hostile_base()), Some(hostile_base()))?;
    let text = serde_json::json!({
        "canary_dir": canary_dir, "canary_file": canary_file, "owned_canary": owned
    })
    .to_string();
    let outcome = run_code(&rig, HOSTILE, &text, long_deadline())??;
    assert!(!outcome.cleanup_failed);
    assert_eq!(work_entries(&rig.environment)?, 0, "the whole tree is gone");
    assert_eq!(fs::read_to_string(canary_dir.join("keep"))?, "keep");
    assert_eq!(fs::read_to_string(&canary_file)?, "keep");
    assert_eq!(fs::read_to_string(&owned)?, "keep");
    assert_eq!(fs::metadata(&owned)?.nlink(), 1, "the hard link was removed, the file stays");
    assert_eq!(fs::metadata(&canary_dir)?.mode() & MODE_BITS, WORLD_READABLE);
    assert!(!marker_exists(&rig.environment, hostile_base()));
    Ok(())
}


const SLOW_FIND: &str = "#!/bin/sh\nexec /bin/sleep SECONDS\n";


const FAILING_FIND: &str = "#!/bin/sh\nexit 3\n";


const SHORT_CLEANUP_MILLISECONDS: u64 = 300;


const SYSV_ROW: &str = "0 0 644 4096 1 0 0";


const LIMITS_REPORT: &str = r#"
import json
limits = {}
for line in open("/proc/self/limits").read().splitlines()[1:]:
    soft, hard = line[25:].split()[:2]
    limits[line[:25].strip()] = [soft, hard]
print(json.dumps({"status": "ok", "result": limits}, separators=(",", ":")))
"#;


fn find_script(directory: &Path, text: &str) -> Result<std::path::PathBuf, Failure> {
    let path = directory.join("find");
    fs::write(&path, text)?;
    set_mode(&path, OPEN)?;
    Ok(path)
}


fn trusted_scripts() -> Result<tempfile::TempDir, Failure> {
    let directory = tempfile::tempdir()?;
    set_mode(directory.path(), OPEN)?;
    Ok(directory)
}


fn broken_launcher(_plan: &connector_manifest::run::LaunchPlan) -> std::process::Command {
    std::process::Command::new("/nonexistent/launcher")
}


fn failing_signal(_host: &connector_manifest::kill::KillHost, _leaf: std::os::fd::BorrowedFd<'_>, _uid: u32) -> std::io::Result<()> {
    Err(std::io::Error::other("injected signal failure"))
}


#[test]
fn a_cleanup_that_times_out_is_killed_and_reaped_quarantines_the_uid_and_keeps_the_reply() -> TestResult {
    let mut rig = rig(slow_find_base(), THREE_UIDS)?;
    let scripts = trusted_scripts()?;
    let seconds = format!("3600.{}", std::process::id());
    rig.host.find = find_script(scripts.path(), &SLOW_FIND.replace("SECONDS", &seconds))?;
    rig.host.cleanup_deadline = Duration::from_millis(SHORT_CLEANUP_MILLISECONDS);
    let outcome = run_code(&rig, OK_REPLY, "{}", long_deadline())??;
    assert!(outcome.cleanup_failed, "the reply is kept and the failure reported");
    assert_eq!(value_of(&outcome)?, 1);
    assert_eq!(processes_with(&seconds)?, 0, "the stuck find was killed and reaped");
    assert!(marker_exists(&rig.environment, slow_find_base()));
    let next = run_code(&rig, INSPECT, "{}", long_deadline())??;
    assert_eq!(
        at(&value_of(&next)?, "/uid"),
        slow_find_base() + 1,
        "a quarantined uid is never handed out again"
    );
    Ok(())
}


#[test]
fn a_cleanup_that_fails_or_cannot_start_quarantines_the_uid_and_keeps_the_reply() -> TestResult {
    let mut failing = rig(failing_find_base(), THREE_UIDS)?;
    let scripts = trusted_scripts()?;
    failing.host.find = find_script(scripts.path(), FAILING_FIND)?;
    let outcome = run_code(&failing, OK_REPLY, "{}", long_deadline())??;
    assert!(outcome.cleanup_failed);
    assert!(marker_exists(&failing.environment, failing_find_base()));
    let mut untrusted = rig(untrusted_find_base(), THREE_UIDS)?;
    untrusted.host.find = scripts.path().join("absent");
    let untrusted_outcome = run_code(&untrusted, OK_REPLY, "{}", long_deadline())??;
    assert!(untrusted_outcome.cleanup_failed, "a find the runner does not trust is a failed cleanup");
    assert!(marker_exists(&untrusted.environment, untrusted_find_base()));
    let mut unlaunchable = rig(unlaunchable_base(), THREE_UIDS)?;
    unlaunchable.host.run.launch = broken_launcher;
    assert!(matches!(
        run_code(&unlaunchable, OK_REPLY, "{}", long_deadline())?,
        Err(ConnectorError::Launch(_))
    ));
    assert!(
        marker_exists(&unlaunchable.environment, unlaunchable_base()),
        "the cleanup that could not start marks the uid"
    );
    Ok(())
}


#[test]
fn a_leftover_scratch_directory_quarantines_its_uid_and_the_next_run_gets_another() -> TestResult {
    let rig = rig(leftover_base(), THREE_UIDS)?;
    let leftover = rig.environment.work.path().join(format!("scratch-{}", leftover_base()));
    fs::create_dir(&leftover)?;
    assert!(matches!(
        run_code(&rig, OK_REPLY, "{}", long_deadline())?,
        Err(ConnectorError::ScratchLeftover { uid }) if uid == leftover_base()
    ));
    assert!(marker_exists(&rig.environment, leftover_base()));
    assert!(leftover.exists(), "the leftover is not touched");
    assert_eq!(
        at(&value_of(&run_code(&rig, INSPECT, "{}", long_deadline())??)?, "/uid"),
        leftover_base() + 1
    );
    Ok(())
}


#[test]
fn a_sysv_object_or_a_kernel_key_of_the_uid_quarantines_it_after_the_run() -> TestResult {
    let rig = rig(sysv_base(), FOUR_UIDS)?;
    fs::write(
        rig.environment.config.sysvipc_dir.join("shm"),
        format!("{SHM_HEADER}{SYSV_ROW} {} {} 0 0 0 0 0 0 0\n", sysv_base(), sysv_base()),
    )?;
    let outcome = run_code(&rig, OK_REPLY, "{}", long_deadline())??;
    assert!(!outcome.cleanup_failed);
    assert!(marker_exists(&rig.environment, sysv_base()), "the object makes the uid dirty");
    fs::write(&rig.environment.config.key_users, format!("{}: 1 1/1 1/200 9/20000\n", sysv_base() + 1))?;
    run_code(&rig, OK_REPLY, "{}", long_deadline())??;
    assert!(marker_exists(&rig.environment, sysv_base() + 1), "the kernel key makes the uid dirty");
    assert!(!marker_exists(&rig.environment, sysv_third_uid()));
    Ok(())
}


#[test]
fn a_kill_that_fails_quarantines_the_uid_even_when_the_reply_never_came() -> TestResult {
    let mut rig = rig(kill_fails_base(), THREE_UIDS)?;
    rig.host.run.kill.signal = failing_signal;
    let verdict = run_code(&rig, OK_REPLY, "{}", long_deadline())?;
    assert!(matches!(verdict, Err(ConnectorError::Pipe(_))), "{verdict:?}");
    assert!(marker_exists(&rig.environment, kill_fails_base()));
    Ok(())
}


#[test]
fn a_refused_secret_stops_the_run_cleans_and_frees_the_uid() -> TestResult {
    let rig = rig(secret_refused_base(), TWO_UIDS)?;
    let package = python_fixture(OK_REPLY)?;
    let value = params("{}")?;
    let stray = [token_secret("x"), token_secret("x")];
    let mut spec = pooled_spec(&package, &rig.parent.path, long_deadline(), &value);
    spec.secrets = &stray;
    assert!(matches!(
        run_pooled(&spec, &rig.host, &rig.pool),
        Err(ConnectorError::SecretBound { bound: "duplicate" })
    ));
    assert_eq!(work_entries(&rig.environment)?, 0);
    assert!(!marker_exists(&rig.environment, secret_refused_base()));
    assert_eq!(
        at(&value_of(&run_code(&rig, INSPECT, "{}", long_deadline())??)?, "/uid"),
        secret_refused_base()
    );
    Ok(())
}


#[test]
fn the_limits_of_the_run_are_the_pinned_prlimit_list() -> TestResult {
    let rig = rig(limits_base(), TWO_UIDS)?;
    let seen = value_of(&run_code(&rig, LIMITS_REPORT, "{}", long_deadline())??)?;
    let pairs = [
        ("Max address space", "8589934592"),
        ("Max cpu time", "600"),
        ("Max file size", "67108864"),
        ("Max open files", "256"),
        ("Max core file size", "0"),
        ("Max processes", "256"),
        ("Max msgqueue size", "0"),
        ("Max locked memory", "0"),
        ("Max realtime priority", "0"),
        ("Max nice priority", "0"),
    ];
    pairs
        .iter()
        .for_each(|(name, value)| assert_eq!(at(&seen, &format!("/{name}")), serde_json::json!([value, value]), "{name}"));
    Ok(())
}


#[test]
fn the_setpriv_launcher_builds_the_pinned_argument_vector_with_numeric_ids() -> TestResult {
    let plan = connector_manifest::run::LaunchPlan {
        argv: vec!["/bin/a".into(), "b".into()],
        run_as: script_library::model::RunAs {
            uid: PLAN_UID,
            gid: PLAN_GID,
        },
        directory: "/work".into(),
        setpriv: "/x/setpriv".into(),
        unshare: None,
    };
    let command = connector_manifest::pooled::setpriv_launch(&plan);
    assert_eq!(command.get_program(), "/x/setpriv");
    let arguments: Vec<String> = command.get_args().map(|argument| argument.to_string_lossy().into_owned()).collect();
    assert_eq!(
        arguments,
        [
            "--reuid=59001",
            "--regid=59002",
            "--clear-groups",
            "--no-new-privs",
            "--inh-caps=-all",
            "--ambient-caps=-all",
            "--",
            "/bin/a",
            "b"
        ]
    );
    Ok(())
}


#[test]
fn the_production_host_is_the_setpriv_chain_with_the_pinned_paths() -> TestResult {
    let host = connector_manifest::pooled::system_pooled_host(FAKE_RUNNER_UID)?;
    assert_eq!(host.run.runner_uid, FAKE_RUNNER_UID);
    assert_eq!(host.run.programs.setpriv, Path::new("/usr/bin/setpriv"));
    assert_eq!(host.run.kill.killer, Path::new("/usr/bin/kill"));
    assert_eq!(host.find, Path::new("/usr/bin/find"));
    assert_eq!(host.cleanup_deadline, Duration::from_secs(CLEANUP_SECONDS));
    Ok(())
}


const UNUSED_SIGNAL_UID_OFFSET: u32 = 450;


fn unused_signal_uid() -> u32 {
    run_base(UNUSED_SIGNAL_UID_OFFSET)
}


const SIGNAL_POLLS: u32 = 400;


const SIGNAL_POLL_PAUSE: Duration = Duration::from_millis(25);


struct ReapOnDrop(std::process::Child);


impl Drop for ReapOnDrop {
    fn drop(&mut self) {
        if let Err(error) = self.0.kill() {
            tracing::debug!("the sleeper was already gone: {error}");
        }
        if let Err(error) = self.0.wait() {
            tracing::debug!("the sleeper could not be reaped: {error}");
        }
    }
}


#[test]
fn the_production_signaller_kills_a_process_of_the_run_uid_without_cap_kill() -> TestResult {
    let host = connector_manifest::pooled::system_pooled_host(FAKE_RUNNER_UID)?;
    let leaf = tempfile::tempdir()?;
    let directory = fs::File::open(leaf.path())?;
    let mut command = std::process::Command::new("/bin/sleep");
    command.arg(format!("3600.{}", std::process::id()));
    std::os::unix::process::CommandExt::uid(&mut command, unused_signal_uid());
    let mut sleeper = ReapOnDrop(command.spawn()?);
    (host.run.kill.signal)(&host.run.kill, std::os::fd::AsFd::as_fd(&directory), unused_signal_uid())?;
    let gone = (0..SIGNAL_POLLS).find_map(|_| {
        std::thread::sleep(SIGNAL_POLL_PAUSE);
        sleeper.0.try_wait().ok().flatten()
    });
    assert!(gone.is_some(), "the process of the run uid is gone after the signal");
    Ok(())
}


const RECORDING_FIND: &str = "#!/bin/sh\nid -u > REPORT\npwd >> REPORT\nprintf '%s ' \"$@\" >> REPORT\nexit 0\n";


#[test]
fn the_cleanup_runs_as_the_run_uid_in_the_scratch_directory_with_the_pinned_arguments() -> TestResult {
    let mut rig = rig(recording_base(), TWO_UIDS)?;
    let scripts = trusted_scripts()?;
    let reports = tempfile::tempdir()?;
    set_mode(reports.path(), SHARED)?;
    let report = reports.path().join("report");
    rig.host.find = find_script(scripts.path(), &RECORDING_FIND.replace("REPORT", &report.display().to_string()))?;
    let outcome = run_code(&rig, OK_REPLY, "{}", long_deadline())??;
    assert!(!outcome.cleanup_failed);
    let lines: Vec<String> = fs::read_to_string(&report)?.lines().map(str::to_owned).collect();
    assert_eq!(
        lines.first().map(String::as_str),
        Some((recording_base()).to_string().as_str()),
        "find ran as the run uid"
    );
    assert_eq!(
        lines.get(1),
        Some(
            &rig.environment
                .work
                .path()
                .join(format!("scratch-{}", recording_base()))
                .display()
                .to_string()
        )
    );
    assert_eq!(lines.get(ARGUMENTS_LINE).map(String::as_str), Some(". -mindepth 1 -delete "));
    assert_eq!(work_entries(&rig.environment)?, 0, "the runner removes the empty directory");
    Ok(())
}


fn plant_marker_directory(root: BorrowedFd<'_>, name: &str) {
    let uid = name.trim_start_matches("scratch-");
    if let Err(errno) = mkdirat(root, format!("leases/{uid}.quarantine").as_str(), Mode::from_bits_truncate(PRIVATE)) {
        log::warn!("the test could not plant the marker directory: {errno}");
    }
}


#[test]
fn a_marker_that_cannot_be_written_is_the_error_and_never_a_silent_release() -> TestResult {
    let mut environment = env(marker_fails_base(), TWO_UIDS)?;
    let leases = environment.work.path().join("leases");
    fs::create_dir(&leases)?;
    set_mode(&leases, PRIVATE)?;
    environment.config.lease_dir = leases;
    let mut rig = rig_in(environment)?;
    let scripts = trusted_scripts()?;
    rig.host.find = find_script(scripts.path(), FAILING_FIND)?;
    rig.host.hook = plant_marker_directory;
    let verdict = run_code(&rig, OK_REPLY, "{}", long_deadline())?;
    assert!(matches!(verdict, Err(ConnectorError::Io { .. })), "{verdict:?}");
    Ok(())
}
