use crate::stage_support::{counting, fake_hooks, good, stage_env, stage_order, RUNNING_CONTENT, STAGE_CONTENT, STAGE_NOW, STAGE_SEED};
use crate::support::scoped_logging;
use crate::types::TestResult;
use agent_channel::blocking::spawn_named;
use agent_linux::cursor::open_state_dir;
use agent_linux::model::{EndHandles, EndReason, OutcomeSink, SourceSettings, StateDir, HEALTH_DEADLINE_SECONDS, RESTART_MARGIN_SECONDS};
use agent_linux::update_check::{rollback_check, CheckMode, CheckOutcome};
use agent_linux::update_confirm::{check_start_held, settle_start, StartOutcome, WatchEnv};
use agent_linux::update_rollback::{REASON_AGE, REASON_STARTS};
use agent_linux::update_stage::{stage_and_install, StageEnv, HIGHEST_FILE, PENDING_FILE, ROLLED_BACK_FILE, UPDATE_DIR};
use agent_linux::update_swap::{InstallHooks, EXE_NAME};
use arc_swap::ArcSwap;
use core_config::types::SharedAuditFn;
use parking_lot::Mutex;
use std::fs;
use std::os::fd::OwnedFd;
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::{AtomicU64, AtomicUsize};
use std::sync::Arc;
use std::time::Duration;
use tempfile::{tempdir, TempDir};
use tokio::runtime::Handle;
use tokio::sync::Notify;


const NEW_VERSION: &str = "0.2.0";


/// Installed once before the update under test: the floor every rollback must give back.
const FLOOR: &str = "0.1.5";


/// Above the running version, below the floor.
const UNDER_THE_FLOOR: &str = "0.1.4";


const PRIVATE: u32 = 0o700;


const ONE_MINUTE: u64 = 60;


const TEN_MINUTES: u64 = 600;


const SECONDS_AFTER_A_BOOT: u64 = 20;


const TOO_OLD: u64 = STAGE_NOW + HEALTH_DEADLINE_SECONDS + RESTART_MARGIN_SECONDS + 1;


const HANG_GUARD: Duration = Duration::from_secs(60);


/// One machine: its state directory, its fake root and the production path of an order.
struct Machine {
    dir: TempDir,
    state: Arc<StateDir>,
    env: StageEnv,
}


/// An install keeps its lock until its process ends, and here one process plays every start.
fn no_lock(_file: &OwnedFd) -> Result<(), rustix::io::Errno> {
    Ok(())
}


/// No boot since the install: the machine is up since before it.
fn up_since_before_the_install() -> Option<u64> {
    Some(u64::MAX)
}


fn up_since_a_moment() -> Option<u64> {
    Some(SECONDS_AFTER_A_BOOT)
}


fn unknown() -> Option<u64> {
    None
}


fn machine_hooks(uptime: agent_linux::types::UptimeFn) -> InstallHooks {
    InstallHooks {
        lock: no_lock,
        uptime,
        ..fake_hooks()
    }
}


fn new_machine() -> Result<Machine, Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let update = dir.path().join(UPDATE_DIR);
    fs::create_dir(&update)?;
    fs::set_permissions(&update, fs::Permissions::from_mode(PRIVATE))?;
    fs::write(update.join(HIGHEST_FILE), format!("{FLOOR}\n"))?;
    let state = Arc::new(open_state_dir(&dir.path().join("cursor"))?);
    let sink = Arc::new(OutcomeSink {
        settings: Arc::new(ArcSwap::from_pointee(SourceSettings::default())),
        lock: Arc::default(),
        spool: dir.path().join("events"),
        sending: dir.path().join("events.sending"),
        now: time::OffsetDateTime::now_utc,
        failed: AtomicU64::new(0),
        spawn: spawn_named,
    });
    let audit: Arc<SharedAuditFn> = Arc::new(|_entry| Err(core_audit::error::AuditError::LogPoisoned));
    let env = StageEnv {
        hooks: machine_hooks(unknown),
        ..stage_env(dir.path(), &state, sink, &audit, counting(&Arc::new(AtomicUsize::new(0)), good))?
    };
    Ok(Machine { dir, state, env })
}


fn order_version(machine: &Machine, version: &str) -> Result<Result<(), &'static str>, Box<dyn std::error::Error>> {
    Ok(stage_and_install(&machine.env, &stage_order(version, STAGE_SEED, 1)?, &Handle::current()))
}


fn update_file(machine: &Machine, name: &str) -> Option<String> {
    fs::read_to_string(machine.dir.path().join(UPDATE_DIR).join(name)).ok()
}


fn installed_bytes(machine: &Machine) -> std::io::Result<Vec<u8>> {
    fs::read(machine.env.install_root.join("usr/local/bin").join(EXE_NAME))
}


fn before_a_start(machine: &Machine, now: u64, uptime: agent_linux::types::UptimeFn) -> CheckOutcome {
    rollback_check(&machine.state, &machine.env.install_root, &machine_hooks(uptime), CheckMode::Start, now)
}


/// The check of the previous program, then the count of the new one: what one start of the unit does.
fn full_start(machine: &Machine, now: u64) {
    assert_eq!(before_a_start(machine, now, up_since_before_the_install), CheckOutcome::Waiting);
    let (outcome, _lock) = check_start_held(&machine.state, &machine.env.install_root, &machine_hooks(up_since_before_the_install));
    assert!(matches!(outcome, StartOutcome::Pending(_)), "{outcome:?}");
}


fn installed_machine() -> Result<Machine, Box<dyn std::error::Error>> {
    let made = new_machine()?;
    assert_eq!(order_version(&made, NEW_VERSION)?, Ok(()));
    assert_eq!(installed_bytes(&made)?, STAGE_CONTENT);
    Ok(made)
}


fn rolled_back(reason: &'static str) -> CheckOutcome {
    CheckOutcome::RolledBack { reason, kill: false }
}


fn taken_back(machine: &Machine) -> TestResult {
    assert_eq!(installed_bytes(machine)?, RUNNING_CONTENT);
    assert_eq!(update_file(machine, PENDING_FILE), None);
    assert_eq!(update_file(machine, HIGHEST_FILE), Some(format!("{FLOOR}\n")));
    Ok(())
}


/// The version is in no list, an older one stays refused, and the same order installs again.
fn accepted_again(machine: &Machine) -> TestResult {
    taken_back(machine)?;
    assert_eq!(update_file(machine, ROLLED_BACK_FILE), None);
    assert_eq!(order_version(machine, UNDER_THE_FLOOR)?, Err("not_newer"));
    assert_eq!(order_version(machine, NEW_VERSION)?, Ok(()));
    assert_eq!(installed_bytes(machine)?, STAGE_CONTENT);
    Ok(())
}


fn refused_for_ever(machine: &Machine) -> TestResult {
    taken_back(machine)?;
    assert_eq!(update_file(machine, ROLLED_BACK_FILE), Some(format!("{NEW_VERSION}\n")));
    assert_eq!(order_version(machine, NEW_VERSION)?, Err("rolled_back_before"));
    assert_eq!(installed_bytes(machine)?, RUNNING_CONTENT);
    Ok(())
}


#[tokio::test]
async fn a_machine_switched_off_after_one_full_start_is_rolled_back_and_accepts_the_same_order() -> TestResult {
    let _logging = scoped_logging();
    [ONE_MINUTE, TEN_MINUTES].iter().try_for_each(|off| -> TestResult {
        let machine = installed_machine()?;
        full_start(&machine, STAGE_NOW + 1);
        let back = STAGE_NOW + off;
        assert_eq!(before_a_start(&machine, back, up_since_a_moment), rolled_back(REASON_STARTS));
        accepted_again(&machine)
    })
}


#[tokio::test]
async fn three_starts_without_a_boot_refuse_the_version_for_ever() -> TestResult {
    let _logging = scoped_logging();
    let crashing = installed_machine()?;
    full_start(&crashing, STAGE_NOW + 1);
    assert_eq!(
        before_a_start(&crashing, STAGE_NOW + ONE_MINUTE, up_since_before_the_install),
        rolled_back(REASON_STARTS)
    );
    refused_for_ever(&crashing)
}


#[tokio::test]
async fn an_uptime_that_cannot_be_read_refuses_the_version_as_a_crash_does() -> TestResult {
    let _logging = scoped_logging();
    let machine = installed_machine()?;
    full_start(&machine, STAGE_NOW + 1);
    assert_eq!(before_a_start(&machine, STAGE_NOW + ONE_MINUTE, unknown), rolled_back(REASON_STARTS));
    refused_for_ever(&machine)
}


#[tokio::test]
async fn a_version_rolled_back_for_its_age_accepts_the_same_order() -> TestResult {
    let _logging = scoped_logging();
    let machine = installed_machine()?;
    assert_eq!(before_a_start(&machine, TOO_OLD, up_since_before_the_install), rolled_back(REASON_AGE));
    accepted_again(&machine)
}


#[tokio::test]
async fn at_the_third_start_the_cap_wins_over_the_age() -> TestResult {
    let _logging = scoped_logging();
    let crashing = installed_machine()?;
    full_start(&crashing, STAGE_NOW + 1);
    assert_eq!(
        before_a_start(&crashing, TOO_OLD, up_since_before_the_install),
        rolled_back(REASON_STARTS)
    );
    refused_for_ever(&crashing)?;
    let switched_off = installed_machine()?;
    full_start(&switched_off, STAGE_NOW + 1);
    assert_eq!(before_a_start(&switched_off, TOO_OLD, up_since_a_moment), rolled_back(REASON_STARTS));
    accepted_again(&switched_off)
}


fn one_minute_later() -> u64 {
    STAGE_NOW + ONE_MINUTE
}


/// The new program's own part of a start: it counts, judges, and waits for the heartbeat that never comes.
async fn watched(machine: &Machine, version: &'static str, uptime: agent_linux::types::UptimeFn) -> Result<String, Box<dyn std::error::Error>> {
    let healthy = Notify::new();
    let env = WatchEnv {
        state: Arc::clone(&machine.state),
        root: machine.env.install_root.clone(),
        hooks: machine_hooks(uptime),
        spool: machine.dir.path().join("spool"),
        lock: Arc::default(),
        healthy: &healthy,
        deadline: Duration::ZERO,
        now: one_minute_later,
        version,
        end: EndHandles {
            reason: Arc::new(Mutex::new(EndReason::None)),
            requested: Arc::new(Notify::new()),
        },
        spawn: spawn_named,
    };
    let (outcome, held) = check_start_held(&machine.state, &machine.env.install_root, &env.hooks);
    tokio::time::timeout(HANG_GUARD, settle_start(&env, &outcome, held, None)).await?;
    Ok(fs::read_to_string(&env.spool)?)
}


#[tokio::test]
async fn a_silent_channel_is_rolled_back_by_the_watchdog_and_accepts_the_same_order() -> TestResult {
    let _logging = scoped_logging();
    let machine = installed_machine()?;
    assert!(watched(&machine, NEW_VERSION, up_since_before_the_install)
        .await?
        .contains(r#""reason":"watchdog""#));
    accepted_again(&machine)
}


#[tokio::test]
async fn a_program_that_is_not_the_version_ordered_is_refused_for_ever_even_after_a_boot() -> TestResult {
    let _logging = scoped_logging();
    let machine = installed_machine()?;
    assert!(watched(&machine, "0.2.1", up_since_a_moment)
        .await?
        .contains(r#""reason":"version_mismatch""#));
    refused_for_ever(&machine)
}


#[tokio::test]
async fn the_new_program_judges_its_third_start_by_the_boot_too() -> TestResult {
    let _logging = scoped_logging();
    let crashing = installed_machine()?;
    full_start(&crashing, STAGE_NOW + 1);
    assert!(watched(&crashing, NEW_VERSION, up_since_before_the_install)
        .await?
        .contains(r#""reason":"starts""#));
    refused_for_ever(&crashing)?;
    let switched_off = installed_machine()?;
    full_start(&switched_off, STAGE_NOW + 1);
    assert!(watched(&switched_off, NEW_VERSION, up_since_a_moment)
        .await?
        .contains(r#""reason":"starts""#));
    accepted_again(&switched_off)
}
