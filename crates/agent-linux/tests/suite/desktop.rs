use crate::support::scoped_logging;
use crate::types::TestResult;
use agent_channel::agent_app::AgentFile;
use agent_channel::app::shared_log_audit;
use agent_channel::error::{BlockingError, ChannelError};
use agent_channel::model::{DesktopGranted, ExecuteRefusal, DESKTOP_REPLY_SECONDS};
use agent_channel::types::{ClockFn, PauseFn};
use agent_command::desktop_claim::{Consent, Grant};
use agent_command::model::{Action, Command, KeyClass, NONCE_LENGTH};
use agent_linux::desktop::{
    admit_desktop, check_window, claim_over_channel, consent_of, desktop_channel, desktop_execute_fn, desktop_queue, entry_uid, error_word,
    first_sight, handoff_word, load_keys, open_order, run_desktop_worker, session_word, settle_order, sweep_at_start, sweep_handoffs,
    sweep_handoffs_with, sweep_user, tally, ClaimCall, DesktopChannel, DesktopEnv, HandoffFns, OpenOrder, SweepReport, AUDIT_ACTION,
    AUDIT_EXPIRE_ACTION, CONSENT_WINDOW_SECONDS, EXPIRE_THREAD, MAX_SEEN_DESKTOP_SESSIONS, MAX_SWEEP_ENTRIES, WRITE_THREAD,
};
use agent_linux::desktop_consent::{PromptAnswer, CONSENT_GRACE_SECONDS, CONSENT_WAIT_SECONDS};
use agent_linux::desktop_handoff::{Expiry, Hooks, HANDOFF_EXPIRY_SECONDS, HANDOFF_NAME, PRODUCTION_HOOKS};
use agent_linux::desktop_indicator::{IndicatorEnv, NO_START_SECONDS};
use agent_linux::desktop_session::SESSION_DEADLINE_SECONDS;
use agent_linux::desktop_unit::UNIT_DEADLINE_SECONDS;
use agent_linux::error::{DesktopError, DesktopUnitError, HandoffError, SensorError, SessionError, SourceError};
use agent_linux::model::{CommandSpec, PromptReply};
use agent_linux::types::{ClaimFuture, PromptFuture, UpdateFuture};
use core_audit::log::open_file_log;
use core_config::error::ConfigError;
use parking_lot::Mutex;
use rcgen::{BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose};
use secrecy::SecretString;
use serde_json::Value;
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, LazyLock, Mutex as StdMutex};
use std::time::Duration;
use tempfile::{tempdir, TempDir};
use tokio::sync::mpsc::error::TryRecvError;


const SESSION: &str = "0123456789abcdef0123456789abcdef";


const OTHER_SESSION: &str = "fedcba9876543210fedcba9876543210";


const PASSWORD: &str = "00112233445566778899aabbccddeeff";


const NOW: u64 = 1_000;


const FAR_PAST: u64 = 200;


const WINDOW_AHEAD: u64 = 10;


const UID: u32 = 1000;


const PRIVATE_DIR: u32 = 0o700;


const PRIVATE_FILE: u32 = 0o600;


const WORLD_READABLE: u32 = 0o644;


const SECRET_MARKER: &str = "SECRET-MARKER-77";


const SERVER_WINDOW_SECONDS: u64 = 125;


const SERVER_CONSENT_SECONDS: u64 = 120;


const BEFORE_CLAIM_SECONDS: u64 = 120;


const HANG_GUARD_SECONDS: u64 = 30;


const EXPIRY_SECONDS: u64 = 65;


const LOGINCTL_RUNS: u64 = 2;


const EXPIRY_DEADLINE_INDEX: usize = 2;


const EXIT_PROMPT_TIMEOUT: i32 = 5;


const ORDER_SECONDS: u32 = 600;


const SECOND: u64 = 2;


const THIRD: u64 = 3;


const FOURTH: u64 = 4;


pub const LIST_ONE: &str = "165 1000 ubuntu seat0 -\n";


pub const SHOW_UID: &str = "Id=165\nUser=1000\nRemote=no\nType=x11\nClass=user\nState=active\nLockedHint=no\n";


const SHOW_OTHER: &str = "Id=165\nUser=1001\nRemote=no\nType=x11\nClass=user\nState=active\nLockedHint=no\n";


const SHOW_LOCKED: &str = "Id=165\nUser=1000\nRemote=no\nType=x11\nClass=user\nState=active\nLockedHint=yes\n";


pub const ACTIVE: &str = "LoadState=loaded\nActiveState=active\nSubState=running\nExecMainPID=4242\n";


const INACTIVE: &str = "LoadState=loaded\nActiveState=inactive\nSubState=dead\nExecMainPID=0\n";


const KEYS_TEXT: &str = "keys:\n  - id: desktop-1\n    class: routine\n    public_key: d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a\n    not_before: 1\n    not_after: 4102444800\n";


static WRITE_GATE: LazyLock<(StdMutex<bool>, Condvar)> = LazyLock::new(|| (StdMutex::new(false), Condvar::new()));


static EXPIRE_GATE: LazyLock<(StdMutex<bool>, Condvar)> = LazyLock::new(|| (StdMutex::new(false), Condvar::new()));


static SWEEP_GATE: LazyLock<(StdMutex<bool>, Condvar)> = LazyLock::new(|| (StdMutex::new(false), Condvar::new()));


fn text_of(spec: &CommandSpec) -> String {
    spec.arguments
        .iter()
        .map(|argument| argument.to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join(" ")
}


pub fn route(spec: &CommandSpec, unit: &'static str, list: &'static str, show: &'static str) -> Result<Vec<u8>, SensorError> {
    let program = spec.program.to_string_lossy().into_owned();
    let arguments = text_of(spec);
    let answer = if program.ends_with("systemctl") {
        unit
    } else if program.ends_with("loginctl") && arguments.starts_with("list-sessions") {
        list
    } else if program.ends_with("loginctl") {
        show
    } else {
        "7\n"
    };
    Ok(answer.as_bytes().to_vec())
}


pub fn run_ok(spec: CommandSpec, _deadline: Duration) -> UpdateFuture {
    let answer = route(&spec, ACTIVE, LIST_ONE, SHOW_UID);
    Box::pin(async move { answer })
}


fn run_inactive(spec: CommandSpec, _deadline: Duration) -> UpdateFuture {
    let answer = route(&spec, INACTIVE, LIST_ONE, SHOW_UID);
    Box::pin(async move { answer })
}


fn run_empty(spec: CommandSpec, _deadline: Duration) -> UpdateFuture {
    let answer = route(&spec, ACTIVE, "", SHOW_UID);
    Box::pin(async move { answer })
}


fn run_locked(spec: CommandSpec, _deadline: Duration) -> UpdateFuture {
    let answer = route(&spec, ACTIVE, LIST_ONE, SHOW_LOCKED);
    Box::pin(async move { answer })
}


fn run_other_user(spec: CommandSpec, _deadline: Duration) -> UpdateFuture {
    let answer = route(&spec, ACTIVE, LIST_ONE, SHOW_OTHER);
    Box::pin(async move { answer })
}


fn prompt_with(exit: i32, entry: &'static [u8]) -> PromptFuture {
    Box::pin(async move {
        Ok(PromptReply {
            exit: Some(exit),
            entry: entry.to_vec(),
        })
    })
}


fn prompt_grant(_spec: CommandSpec, _deadline: Duration) -> PromptFuture {
    prompt_with(0, b"000001\n")
}


fn prompt_refuse(_spec: CommandSpec, _deadline: Duration) -> PromptFuture {
    prompt_with(1, b"")
}


fn prompt_none(_spec: CommandSpec, _deadline: Duration) -> PromptFuture {
    prompt_with(EXIT_PROMPT_TIMEOUT, b"")
}


fn draw_one(buffer: &mut [u8]) -> io::Result<usize> {
    buffer.iter_mut().for_each(|byte| *byte = 0);
    if let Some(first) = buffer.first_mut() {
        *first = 1;
    }
    Ok(buffer.len())
}


fn granted_with(token: &str) -> DesktopGranted {
    DesktopGranted {
        device_token: SecretString::from(token.to_owned()),
        password: SecretString::from(PASSWORD.to_owned()),
    }
}


pub fn claim_ok<'call>(_channel: &'call DesktopChannel, call: &'call ClaimCall<'call>) -> ClaimFuture<'call> {
    let token = format!(
        "T{}{}",
        call.session_id,
        if call.consent == Consent::Granted { "Granted" } else { "NotRequired" }
    );
    Box::pin(async move { Ok(granted_with(&token)) })
}


fn claim_fail<'call>(_channel: &'call DesktopChannel, _call: &'call ClaimCall<'call>) -> ClaimFuture<'call> {
    Box::pin(async { Err(ChannelError::DesktopReply) })
}


fn claim_hang<'call>(_channel: &'call DesktopChannel, _call: &'call ClaimCall<'call>) -> ClaimFuture<'call> {
    Box::pin(std::future::pending())
}


fn write_file(root: &Path, uid: u32, session: &str, grant: &Grant) -> Result<(), HandoffError> {
    fs::write(
        root.join("written"),
        format!("{uid}\n{session}\n{}\n{}\n", grant.device_token.as_str(), grant.password.as_str()),
    )?;
    Ok(())
}


fn write_busy(_root: &Path, _uid: u32, _session: &str, _grant: &Grant) -> Result<(), HandoffError> {
    Err(HandoffError::Busy)
}


fn write_io(_root: &Path, _uid: u32, _session: &str, _grant: &Grant) -> Result<(), HandoffError> {
    Err(HandoffError::Io(io::Error::other(SECRET_MARKER)))
}


fn hold(gate: &(StdMutex<bool>, Condvar)) {
    if let Ok(guard) = gate.0.lock() {
        if let Err(error) = gate.1.wait_while(guard, |released| !*released) {
            tracing::warn!(%error, "the gate was poisoned");
        }
    }
}


fn release(gate: &(StdMutex<bool>, Condvar)) {
    if let Ok(mut released) = gate.0.lock() {
        *released = true;
        gate.1.notify_all();
    }
}


fn write_hang(_root: &Path, _uid: u32, _session: &str, _grant: &Grant) -> Result<(), HandoffError> {
    hold(&WRITE_GATE);
    Ok(())
}


fn expire_file(root: &Path, uid: u32, session: &str) -> Result<Expiry, HandoffError> {
    fs::write(root.join("expired"), format!("{uid} {session}"))?;
    Ok(Expiry::Removed)
}


fn expire_err(_root: &Path, _uid: u32, _session: &str) -> Result<Expiry, HandoffError> {
    Err(HandoffError::Directory)
}


fn expire_hang(_root: &Path, _uid: u32, _session: &str) -> Result<Expiry, HandoffError> {
    hold(&EXPIRE_GATE);
    Ok(Expiry::Absent)
}


fn sweep_file(root: &Path) -> SweepReport {
    if let Err(error) = fs::write(root.join("swept"), "1") {
        tracing::warn!(%error, "the sweep marker was not written");
    }
    SweepReport {
        removed: 1,
        ..SweepReport::default()
    }
}


fn sweep_hang(_root: &Path) -> SweepReport {
    hold(&SWEEP_GATE);
    SweepReport::default()
}


fn spawn_refusing_all(_name: &'static str, _job: Box<dyn FnOnce() + Send + 'static>) -> io::Result<()> {
    Err(io::Error::other("no thread"))
}


fn spawn_refusing_expire(name: &'static str, job: Box<dyn FnOnce() + Send + 'static>) -> io::Result<()> {
    if name == EXPIRE_THREAD {
        Err(io::Error::other("no thread"))
    } else {
        agent_channel::blocking::spawn_named(name, job)
    }
}


fn spawn_refusing_write(name: &'static str, job: Box<dyn FnOnce() + Send + 'static>) -> io::Result<()> {
    if name == WRITE_THREAD {
        Err(io::Error::other("no thread"))
    } else {
        agent_channel::blocking::spawn_named(name, job)
    }
}


fn clock_now() -> u64 {
    NOW
}


pub fn jumping_clock() -> &'static ClockFn {
    let ticks = AtomicU64::new(0);
    let clock: Box<ClockFn> = Box::new(move || ticks.fetch_add(NO_START_SECONDS + 1, Ordering::SeqCst));
    Box::leak(clock)
}


fn immediate_pause() -> &'static PauseFn {
    let pause: Box<PauseFn> = Box::new(|_wait| Box::pin(async {}));
    Box::leak(pause)
}


fn recording_pause(seen: Arc<Mutex<Vec<Duration>>>, fire_on: Option<usize>) -> &'static PauseFn {
    let deadlines = AtomicUsize::new(0);
    let pause: Box<PauseFn> = Box::new(move |wait| {
        seen.lock().push(wait);
        let is_wait = wait == Duration::from_secs(HANDOFF_EXPIRY_SECONDS);
        if is_wait || Some(deadlines.fetch_add(1, Ordering::SeqCst)) == fire_on {
            Box::pin(async {})
        } else {
            Box::pin(std::future::pending())
        }
    });
    Box::leak(pause)
}


fn expiry_waits(seen: &Mutex<Vec<Duration>>) -> usize {
    seen.lock()
        .iter()
        .filter(|wait| **wait == Duration::from_secs(HANDOFF_EXPIRY_SECONDS))
        .count()
}


fn waits_pause() -> &'static PauseFn {
    recording_pause(Arc::new(Mutex::new(Vec::new())), None)
}


fn agent_with(directory: &Path, server: &str) -> Result<AgentFile, Box<dyn std::error::Error>> {
    let authority_key = KeyPair::generate()?;
    let mut authority_params = CertificateParams::new(Vec::<String>::new())?;
    authority_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    authority_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let authority = authority_params.self_signed(&authority_key)?;
    let issuer = Issuer::new(authority_params, authority_key);
    let leaf_key = KeyPair::generate()?;
    let mut leaf_params = CertificateParams::new(vec!["agent.test".to_owned()])?;
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let leaf = leaf_params.signed_by(&leaf_key, &issuer)?;
    let write = |name: &str, text: &str, mode: u32| -> Result<PathBuf, Box<dyn std::error::Error>> {
        let path = directory.join(name);
        fs::write(&path, text)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(mode))?;
        Ok(path)
    };
    Ok(AgentFile {
        server: server.to_owned(),
        server_name: "localhost".to_owned(),
        relays: Vec::new(),
        certificate: write("agent.crt", &leaf.pem(), WORLD_READABLE)?,
        key: write("agent.key", &leaf_key.serialize_pem(), PRIVATE_FILE)?,
        platform_ca: write("ca.crt", &authority.pem(), WORLD_READABLE)?,
        tenant: "t1".to_owned(),
        agent_id: "a1".to_owned(),
        keys_file: directory.join("keys.yaml"),
        state_file: directory.join("state"),
        audit_file: directory.join("audit"),
        spool_file: directory.join("spool"),
        sequence_file: directory.join("sequence"),
        executed_file: directory.join("executed"),
    })
}


pub struct Rig {
    pub dir: TempDir,
    pub env: DesktopEnv<'static>,
}


pub fn rig() -> Result<Rig, Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let agent = agent_with(dir.path(), "127.0.0.1:1")?;
    fs::write(&agent.keys_file, KEYS_TEXT)?;
    let log = Arc::new(open_file_log(&dir.path().join("audit-log"))?);
    let clock: &'static ClockFn = &clock_now;
    let env = DesktopEnv {
        tenant: "t1".to_owned(),
        audit: shared_log_audit(&log),
        switch: Arc::new(|| true),
        run: run_ok,
        recheck: run_ok,
        prompt: prompt_grant,
        draw: draw_one,
        channel: desktop_channel(&agent),
        keys_file: agent.keys_file.clone(),
        root: dir.path().to_path_buf(),
        spawn: agent_channel::blocking::spawn_named,
        clock,
        pause: waits_pause(),
        fill: agent_command::sign::os_random,
        sign: agent_channel::desktop_client::sign_message,
        claim: claim_ok,
        handoff: HandoffFns {
            write: write_file,
            expire: expire_file,
            sweep: sweep_file,
        },
        indicator: IndicatorEnv {
            proc_root: dir.path().join("no-proc"),
            cgroup_procs: dir.path().join("no-procs"),
            clock: jumping_clock(),
            pause: immediate_pause(),
        },
        seen: Mutex::default(),
    };
    Ok(Rig { dir, env })
}


pub fn order_for(session: &str) -> OpenOrder {
    OpenOrder {
        sequence: 1,
        key_id: "desktop-1".to_owned(),
        session_id: session.to_owned(),
        requester: "alice@example.test".to_owned(),
        max_seconds: ORDER_SECONDS,
        expires_at: NOW + WINDOW_AHEAD,
    }
}


fn command_for(session: &str, sequence: u64) -> Command {
    Command {
        key_id: "desktop-1".to_owned(),
        key_class: KeyClass::Routine,
        agent_id: "a1".to_owned(),
        tenant: "t1".to_owned(),
        issued_at: 0,
        expires_at: NOW + WINDOW_AHEAD,
        sequence,
        nonce: [0; NONCE_LENGTH],
        action: Action::OpenDesktop {
            session_id: session.to_owned(),
            requester: "alice@example.test".to_owned(),
            max_seconds: ORDER_SECONDS,
        },
    }
}


fn audit_text(rig: &Rig) -> Result<String, Box<dyn std::error::Error>> {
    Ok(fs::read_to_string(rig.dir.path().join("audit-log"))?)
}


pub fn audit_rows(rig: &Rig) -> Result<Vec<(String, String)>, Box<dyn std::error::Error>> {
    audit_text(rig)?
        .lines()
        .map(|line| {
            let record: Value = serde_json::from_str(line)?;
            let action = record.get("action").and_then(Value::as_str).ok_or("no action")?.to_owned();
            let result = record
                .get("parameters")
                .and_then(|parameters| parameters.get("result"))
                .and_then(Value::as_str)
                .ok_or("no result")?
                .to_owned();
            Ok((action, result))
        })
        .collect()
}


fn open_rows(rig: &Rig) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    Ok(audit_rows(rig)?
        .into_iter()
        .filter(|(action, _result)| action == AUDIT_ACTION)
        .map(|(_action, result)| result)
        .collect())
}


async fn guarded(env: &DesktopEnv<'_>, order: OpenOrder) -> TestResult {
    tokio::time::timeout(Duration::from_secs(HANG_GUARD_SECONDS), settle_order(env, order))
        .await
        .map_err(|_elapsed| "the order did not finish: a deadline is missing")?;
    Ok(())
}


fn exists(rig: &Rig, name: &str) -> bool {
    rig.dir.path().join(name).exists()
}


#[tokio::test]
async fn a_granted_order_writes_one_handoff_notifies_audits_once_and_expires_after_the_window() -> TestResult {
    let _log = scoped_logging();
    let mut rig = rig()?;
    let waits = Arc::new(Mutex::new(Vec::new()));
    rig.env.pause = recording_pause(Arc::clone(&waits), None);
    settle_order(&rig.env, order_for(SESSION)).await;
    let written = fs::read_to_string(rig.dir.path().join("written"))?;
    assert_eq!(written, format!("{UID}\n{SESSION}\nT{SESSION}Granted\n{PASSWORD}\n"));
    assert_eq!(open_rows(&rig)?, ["handed_off"]);
    assert_eq!(expiry_waits(&waits), 1);
    assert_eq!(fs::read_to_string(rig.dir.path().join("expired"))?, format!("{UID} {SESSION}"));
    let audit = audit_text(&rig)?;
    assert!(!audit.contains(PASSWORD) && !audit.contains("Granted") && !audit.contains("000001"));
    assert!(audit.contains(&format!("uid={UID} requester=alice@example.test")));
    Ok(())
}


#[tokio::test]
async fn an_unanswered_prompt_claims_not_required_and_a_refusal_never_reaches_the_claim() -> TestResult {
    let _log = scoped_logging();
    let mut missing = rig()?;
    missing.env.prompt = prompt_none;
    settle_order(&missing.env, order_for(SESSION)).await;
    assert!(fs::read_to_string(missing.dir.path().join("written"))?.contains(&format!("T{SESSION}NotRequired")));
    let mut refused = rig()?;
    refused.env.prompt = prompt_refuse;
    refused.env.claim = claim_fail;
    refused.env.handoff.write = write_file;
    settle_order(&refused.env, order_for(SESSION)).await;
    assert_eq!(open_rows(&refused)?, ["refused_consent"]);
    assert!(!exists(&refused, "written") && !exists(&refused, "expired"));
    Ok(())
}


#[tokio::test]
async fn a_replayed_session_is_refused_and_a_second_handoff_is_never_written() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    settle_order(&rig.env, order_for(SESSION)).await;
    fs::remove_file(rig.dir.path().join("written"))?;
    settle_order(&rig.env, order_for(SESSION)).await;
    assert_eq!(open_rows(&rig)?, ["handed_off", "replayed"]);
    assert!(!exists(&rig, "written"));
    Ok(())
}


#[tokio::test]
async fn a_disabled_switch_an_inactive_endpoint_and_no_user_are_refused_before_any_prompt_or_claim() -> TestResult {
    let _log = scoped_logging();
    let mut disabled = rig()?;
    disabled.env.switch = Arc::new(|| false);
    settle_order(&disabled.env, order_for(SESSION)).await;
    assert_eq!(open_rows(&disabled)?, ["disabled"]);
    let mut inactive = rig()?;
    inactive.env.run = run_inactive;
    settle_order(&inactive.env, order_for(SESSION)).await;
    assert_eq!(open_rows(&inactive)?, ["endpoint_inactive"]);
    let mut nobody = rig()?;
    nobody.env.run = run_empty;
    settle_order(&nobody.env, order_for(SESSION)).await;
    assert_eq!(open_rows(&nobody)?, ["no_session"]);
    let mut locked = rig()?;
    locked.env.run = run_locked;
    settle_order(&locked.env, order_for(SESSION)).await;
    assert_eq!(open_rows(&locked)?, ["locked"]);
    for rig in [&disabled, &inactive, &nobody, &locked] {
        assert!(!exists(rig, "written"));
    }
    Ok(())
}


#[tokio::test]
async fn a_user_switch_during_the_prompt_never_hands_the_grant_to_the_new_user() -> TestResult {
    let _log = scoped_logging();
    let mut rig = rig()?;
    rig.env.recheck = run_other_user;
    settle_order(&rig.env, order_for(SESSION)).await;
    assert_eq!(open_rows(&rig)?, ["session_changed"]);
    assert!(!exists(&rig, "written"));
    Ok(())
}


#[tokio::test]
async fn a_claim_window_already_over_is_refused_before_the_claim() -> TestResult {
    let _log = scoped_logging();
    let mut rig = rig()?;
    rig.env.claim = claim_fail;
    let mut late = order_for(SESSION);
    late.expires_at = NOW - FAR_PAST;
    settle_order(&rig.env, late).await;
    assert_eq!(open_rows(&rig)?, ["expired"]);
    Ok(())
}


#[test]
fn the_window_check_counts_the_reply_time_against_the_server_window() -> TestResult {
    let clock: &ClockFn = &clock_now;
    let latest = NOW + DESKTOP_REPLY_SECONDS - CONSENT_WINDOW_SECONDS;
    assert!(check_window(clock, latest).is_ok());
    assert!(matches!(check_window(clock, latest - 1), Err(DesktopError::Expired)));
    assert!(check_window(clock, u64::MAX).is_ok());
    Ok(())
}


#[test]
fn the_agent_deadlines_before_the_claim_stay_inside_the_server_window() -> TestResult {
    let before_claim = UNIT_DEADLINE_SECONDS + LOGINCTL_RUNS * SESSION_DEADLINE_SECONDS + CONSENT_WAIT_SECONDS + CONSENT_GRACE_SECONDS;
    assert_eq!(before_claim, BEFORE_CLAIM_SECONDS);
    assert!(before_claim <= SERVER_WINDOW_SECONDS);
    assert_eq!(CONSENT_WINDOW_SECONDS, SERVER_CONSENT_SECONDS);
    assert_eq!(HANDOFF_EXPIRY_SECONDS, EXPIRY_SECONDS);
    Ok(())
}


#[tokio::test]
async fn a_claim_not_answered_in_ten_seconds_writes_no_file() -> TestResult {
    let _log = scoped_logging();
    let mut rig = rig()?;
    rig.env.claim = claim_hang;
    rig.env.pause = recording_pause(Arc::new(Mutex::new(Vec::new())), Some(0));
    guarded(&rig.env, order_for(SESSION)).await?;
    assert_eq!(open_rows(&rig)?, ["claim_failed"]);
    assert!(!exists(&rig, "written"));
    Ok(())
}


#[tokio::test]
async fn a_failed_claim_keys_not_readable_and_a_missing_channel_each_have_their_word() -> TestResult {
    let _log = scoped_logging();
    let mut failed = rig()?;
    failed.env.claim = claim_fail;
    settle_order(&failed.env, order_for(SESSION)).await;
    assert_eq!(open_rows(&failed)?, ["claim_failed"]);
    let mut keys = rig()?;
    keys.env.keys_file = keys.dir.path().join("absent-keys");
    settle_order(&keys.env, order_for(SESSION)).await;
    assert_eq!(open_rows(&keys)?, ["keys_unreadable"]);
    let mut channel = rig()?;
    channel.env.channel = None;
    settle_order(&channel.env, order_for(SESSION)).await;
    assert_eq!(open_rows(&channel)?, ["no_channel"]);
    Ok(())
}


#[tokio::test]
async fn a_failed_write_is_audited_by_word_and_never_names_its_cause() -> TestResult {
    let _log = scoped_logging();
    let mut busy = rig()?;
    busy.env.handoff.write = write_busy;
    settle_order(&busy.env, order_for(SESSION)).await;
    assert_eq!(open_rows(&busy)?, ["busy_handoff"]);
    let mut io = rig()?;
    io.env.handoff.write = write_io;
    settle_order(&io.env, order_for(SESSION)).await;
    assert_eq!(open_rows(&io)?, ["handoff_failed"]);
    assert!(!audit_text(&io)?.contains(SECRET_MARKER));
    let mut thread = rig()?;
    thread.env.spawn = spawn_refusing_write;
    settle_order(&thread.env, order_for(SESSION)).await;
    assert_eq!(open_rows(&thread)?, ["handoff_failed"]);
    Ok(())
}


#[tokio::test]
async fn a_hung_write_is_a_named_timeout_on_its_own_thread() -> TestResult {
    let _log = scoped_logging();
    let mut rig = rig()?;
    rig.env.handoff.write = write_hang;
    rig.env.pause = recording_pause(Arc::new(Mutex::new(Vec::new())), Some(1));
    guarded(&rig.env, order_for(SESSION)).await?;
    release(&WRITE_GATE);
    assert_eq!(open_rows(&rig)?, ["handoff_timeout"]);
    Ok(())
}


#[tokio::test]
async fn a_failed_audit_expires_the_handoff_at_once_without_the_wait() -> TestResult {
    let _log = scoped_logging();
    let mut rig = rig()?;
    let waits = Arc::new(Mutex::new(Vec::new()));
    rig.env.pause = recording_pause(Arc::clone(&waits), None);
    rig.env.audit = Box::new(|_entry| Err(core_audit::error::AuditError::Io(io::Error::other("audit down"))));
    settle_order(&rig.env, order_for(SESSION)).await;
    assert!(exists(&rig, "written") && exists(&rig, "expired"));
    assert_eq!(expiry_waits(&waits), 0);
    Ok(())
}


#[tokio::test]
async fn an_expiry_that_cannot_get_a_thread_runs_at_once_and_is_audited() -> TestResult {
    let _log = scoped_logging();
    let mut refused = rig()?;
    refused.env.spawn = spawn_refusing_expire;
    settle_order(&refused.env, order_for(SESSION)).await;
    assert!(audit_rows(&refused)?.contains(&(AUDIT_EXPIRE_ACTION.to_owned(), "handoff_expired_now".to_owned())));
    assert!(exists(&refused, "expired"));
    let mut failing = rig()?;
    failing.env.spawn = spawn_refusing_expire;
    failing.env.handoff.expire = expire_err;
    settle_order(&failing.env, order_for(SESSION)).await;
    assert!(audit_rows(&failing)?.contains(&(AUDIT_EXPIRE_ACTION.to_owned(), "handoff_failed".to_owned())));
    let mut erring = rig()?;
    erring.env.handoff.expire = expire_err;
    settle_order(&erring.env, order_for(SESSION)).await;
    assert!(audit_rows(&erring)?.contains(&(AUDIT_EXPIRE_ACTION.to_owned(), "handoff_failed".to_owned())));
    Ok(())
}


#[tokio::test]
async fn a_hung_expiry_is_a_named_timeout() -> TestResult {
    let _log = scoped_logging();
    let mut rig = rig()?;
    rig.env.handoff.expire = expire_hang;
    rig.env.pause = recording_pause(Arc::new(Mutex::new(Vec::new())), Some(EXPIRY_DEADLINE_INDEX));
    guarded(&rig.env, order_for(SESSION)).await?;
    release(&EXPIRE_GATE);
    assert_eq!(
        audit_rows(&rig)?,
        vec![
            (AUDIT_ACTION.to_owned(), "handed_off".to_owned()),
            (AUDIT_EXPIRE_ACTION.to_owned(), "handoff_timeout".to_owned())
        ]
    );
    Ok(())
}


#[tokio::test]
async fn the_session_of_the_claim_is_the_session_of_the_order() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    settle_order(&rig.env, order_for(OTHER_SESSION)).await;
    let written = fs::read_to_string(rig.dir.path().join("written"))?;
    assert!(written.starts_with(&format!("{UID}\n{OTHER_SESSION}\nT{OTHER_SESSION}")));
    Ok(())
}


#[test]
fn the_seen_set_keeps_the_newest_sessions_and_evicts_the_oldest() -> TestResult {
    let rig = rig()?;
    assert!(first_sight(&rig.env, "a0"));
    assert!(!first_sight(&rig.env, "a0"));
    (0..MAX_SEEN_DESKTOP_SESSIONS + 1).for_each(|index| {
        first_sight(&rig.env, &format!("b{index}"));
    });
    assert!(first_sight(&rig.env, "a0"));
    assert!(!first_sight(&rig.env, &format!("b{}", MAX_SEEN_DESKTOP_SESSIONS)));
    Ok(())
}


#[test]
fn consent_maps_granted_missing_and_refused() -> TestResult {
    assert_eq!(consent_of(PromptAnswer::Granted)?, Consent::Granted);
    assert_eq!(consent_of(PromptAnswer::Missing)?, Consent::NotRequired);
    assert!(matches!(consent_of(PromptAnswer::Refused), Err(DesktopError::RefusedConsent)));
    Ok(())
}


#[test]
fn the_keys_are_read_afresh_and_a_missing_file_is_refused() -> TestResult {
    let _log = scoped_logging();
    let dir = tempdir()?;
    let path = dir.path().join("keys.yaml");
    assert!(matches!(load_keys(&path), Err(DesktopError::KeysUnreadable(_))));
    fs::write(&path, KEYS_TEXT)?;
    assert!(load_keys(&path).is_ok());
    fs::remove_file(&path)?;
    assert!(load_keys(&path).is_err());
    Ok(())
}


#[test]
fn every_error_has_its_own_closed_word() -> TestResult {
    let source = || SourceError::Blocking {
        site: "x",
        source: BlockingError::Lost,
    };
    let words = [
        error_word(&DesktopError::Disabled),
        error_word(&DesktopError::Endpoint(DesktopUnitError::Unreadable)),
        error_word(&DesktopError::Replayed),
        error_word(&DesktopError::RefusedConsent),
        error_word(&DesktopError::SessionChanged),
        error_word(&DesktopError::Expired),
        error_word(&DesktopError::KeysUnreadable(ConfigError::WatchedFile {
            file: "k".to_owned(),
            reason: "r".to_owned(),
        })),
        error_word(&DesktopError::NoChannel),
        error_word(&DesktopError::Claim(ChannelError::DesktopClaim)),
        error_word(&DesktopError::HandoffTimeout),
        error_word(&DesktopError::HandoffThread(source())),
        error_word(&DesktopError::Session(SessionError::NoActiveSession)),
        error_word(&DesktopError::Handoff(HandoffError::Busy)),
    ];
    assert_eq!(
        words,
        [
            "disabled",
            "endpoint_inactive",
            "replayed",
            "refused_consent",
            "session_changed",
            "expired",
            "keys_unreadable",
            "no_channel",
            "claim_failed",
            "handoff_timeout",
            "handoff_failed",
            "no_session",
            "busy_handoff"
        ]
    );
    let sessions = [
        session_word(&SessionError::NoActiveSession),
        session_word(&SessionError::Ambiguous),
        session_word(&SessionError::Locked),
        session_word(&SessionError::Unreadable),
        session_word(&SessionError::Command(SensorError::Timeout)),
    ];
    assert_eq!(sessions, ["no_session", "ambiguous", "locked", "session_unreadable", "session_command"]);
    let handoffs = [
        handoff_word(&HandoffError::Uid),
        handoff_word(&HandoffError::Field),
        handoff_word(&HandoffError::NoSession),
        handoff_word(&HandoffError::Directory),
        handoff_word(&HandoffError::NotOurs),
        handoff_word(&HandoffError::Errno(rustix::io::Errno::NOENT)),
        handoff_word(&HandoffError::Io(io::Error::other("x"))),
    ];
    assert!(handoffs.iter().all(|word| *word == "handoff_failed"));
    Ok(())
}


#[tokio::test]
async fn the_executor_judges_the_switch_takes_one_slot_and_refuses_a_second_order() -> TestResult {
    let _log = scoped_logging();
    let slot = Arc::new(AtomicBool::new(false));
    let (sender, mut orders) = desktop_queue();
    let executor = desktop_execute_fn(Arc::clone(&slot), sender, Arc::new(|| true));
    assert_eq!(executor(command_for(SESSION, 1)), Ok(()));
    assert!(slot.load(Ordering::SeqCst));
    assert_eq!(executor(command_for(OTHER_SESSION, SECOND)), Err(ExecuteRefusal::Busy));
    assert_eq!(orders.try_recv().map(|order| order.session_id), Ok(SESSION.to_owned()));
    assert_eq!(orders.try_recv().err(), Some(TryRecvError::Empty));
    Ok(())
}


#[test]
fn the_executor_refuses_a_disabled_switch_another_action_and_a_gone_worker() -> TestResult {
    let _log = scoped_logging();
    let slot = AtomicBool::new(false);
    let (sender, orders) = desktop_queue();
    assert_eq!(
        admit_desktop(&slot, &sender, &|| false, command_for(SESSION, 1)),
        Err(ExecuteRefusal::Invalid)
    );
    assert!(!slot.load(Ordering::SeqCst));
    let mut ping = command_for(SESSION, SECOND);
    ping.action = Action::Ping;
    assert_eq!(admit_desktop(&slot, &sender, &|| true, ping), Err(ExecuteRefusal::Invalid));
    drop(orders);
    assert_eq!(
        admit_desktop(&slot, &sender, &|| true, command_for(SESSION, THIRD)),
        Err(ExecuteRefusal::Busy)
    );
    assert!(!slot.load(Ordering::SeqCst));
    assert!(open_order(command_for(SESSION, FOURTH)).is_some());
    Ok(())
}


#[tokio::test]
async fn the_worker_sweeps_once_then_settles_each_order_and_frees_the_slot() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    let slot = AtomicBool::new(true);
    let (sender, orders) = desktop_queue();
    sender.send(order_for(SESSION)).await?;
    drop(sender);
    assert_eq!(run_desktop_worker(orders, &rig.env, &slot).await, 1);
    assert!(!slot.load(Ordering::SeqCst));
    assert!(exists(&rig, "swept") && exists(&rig, "written"));
    assert_eq!(open_rows(&rig)?, ["handed_off"]);
    Ok(())
}


#[tokio::test]
async fn a_sweep_that_hangs_or_cannot_start_never_blocks_the_worker() -> TestResult {
    let _log = scoped_logging();
    let mut hung = rig()?;
    hung.env.handoff.sweep = sweep_hang;
    hung.env.pause = recording_pause(Arc::new(Mutex::new(Vec::new())), Some(0));
    tokio::time::timeout(Duration::from_secs(HANG_GUARD_SECONDS), sweep_at_start(&hung.env))
        .await
        .map_err(|_elapsed| "the sweep did not end: its deadline is missing")?;
    release(&SWEEP_GATE);
    let mut refused = rig()?;
    refused.env.spawn = spawn_refusing_all;
    sweep_at_start(&refused.env).await;
    assert!(!exists(&refused, "swept"));
    Ok(())
}


fn user_directory(root: &Path, name: &str) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let directory = root.join(name);
    fs::create_dir(&directory)?;
    fs::set_permissions(&directory, fs::Permissions::from_mode(PRIVATE_DIR))?;
    Ok(directory)
}


fn accept_all(_uid: u32) -> bool {
    true
}


fn unlink_gone(_directory: &std::os::fd::OwnedFd) -> Result<(), rustix::io::Errno> {
    Err(rustix::io::Errno::NOENT)
}


fn unlink_fails(_directory: &std::os::fd::OwnedFd) -> Result<(), rustix::io::Errno> {
    Err(rustix::io::Errno::IO)
}


#[test]
fn the_sweep_removes_every_handoff_of_every_session_never_by_age() -> TestResult {
    let _log = scoped_logging();
    let root = tempdir()?;
    let uid = rustix::process::getuid().as_raw();
    let mine = user_directory(root.path(), &uid.to_string())?;
    fs::write(mine.join(HANDOFF_NAME), format!("{OTHER_SESSION}\n"))?;
    fs::set_permissions(mine.join(HANDOFF_NAME), fs::Permissions::from_mode(PRIVATE_FILE))?;
    fs::write(root.path().join("not-a-uid"), "x")?;
    user_directory(root.path(), "999999")?;
    let report = sweep_handoffs_with(root.path(), accept_all, &PRODUCTION_HOOKS);
    assert_eq!((report.removed, report.failed, report.capped), (1, 1, false));
    assert!(!mine.join(HANDOFF_NAME).exists());
    assert_eq!(sweep_user(root.path(), uid, &PRODUCTION_HOOKS)?, Expiry::Absent);
    assert_eq!(sweep_user(root.path(), uid + 1, &PRODUCTION_HOOKS)?, Expiry::Absent);
    Ok(())
}


#[test]
fn the_sweep_counts_a_fifo_a_failed_unlink_and_leaves_a_vanished_one_alone() -> TestResult {
    let _log = scoped_logging();
    let root = tempdir()?;
    let uid = rustix::process::getuid().as_raw();
    let mine = user_directory(root.path(), &uid.to_string())?;
    rustix::fs::mknodat(
        rustix::fs::CWD,
        mine.join(HANDOFF_NAME),
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::from_raw_mode(PRIVATE_FILE),
        0,
    )?;
    assert_eq!(
        tally(SweepReport::default(), root.path(), uid, &PRODUCTION_HOOKS),
        SweepReport {
            failed: 1,
            ..SweepReport::default()
        }
    );
    fs::remove_file(mine.join(HANDOFF_NAME))?;
    fs::write(mine.join(HANDOFF_NAME), format!("{SESSION}\n"))?;
    fs::set_permissions(mine.join(HANDOFF_NAME), fs::Permissions::from_mode(PRIVATE_FILE))?;
    let gone = Hooks {
        unlink: unlink_gone,
        ..PRODUCTION_HOOKS
    };
    assert_eq!(sweep_user(root.path(), uid, &gone)?, Expiry::Absent);
    let failing = Hooks {
        unlink: unlink_fails,
        ..PRODUCTION_HOOKS
    };
    assert!(sweep_user(root.path(), uid, &failing).is_err());
    assert_eq!(tally(SweepReport::default(), root.path(), uid, &gone), SweepReport::default());
    Ok(())
}


#[test]
fn the_sweep_reads_at_most_its_entry_cap_and_says_so() -> TestResult {
    let _log = scoped_logging();
    let root = tempdir()?;
    (0..=MAX_SWEEP_ENTRIES).try_for_each(|index| fs::write(root.path().join(format!("f{index}")), ""))?;
    let report = sweep_handoffs_with(root.path(), accept_all, &PRODUCTION_HOOKS);
    assert!(report.capped);
    assert_eq!(report.removed, 0);
    Ok(())
}


#[test]
fn an_unreadable_runtime_root_and_a_real_root_are_counted_not_fatal() -> TestResult {
    let _log = scoped_logging();
    let dir = tempdir()?;
    let missing = sweep_handoffs(&dir.path().join("absent"));
    assert_eq!(missing.failed, 1);
    user_directory(dir.path(), "1")?;
    user_directory(dir.path(), "0")?;
    let present = sweep_handoffs(dir.path());
    assert!(!present.capped && present.removed == 0);
    assert_eq!(entry_uid(Err(io::Error::other("entry"))), None);
    Ok(())
}


#[tokio::test]
async fn the_production_claim_dials_and_claims_and_ends_in_a_named_failure() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    let channel = rig.env.channel.as_ref().ok_or("no channel")?;
    let keys = load_keys(&rig.env.keys_file)?;
    let clock: &ClockFn = &clock_now;
    let call = ClaimCall {
        keys: &keys,
        key_id: "desktop-1",
        session_id: SESSION,
        consent: Consent::Granted,
        fill: agent_command::sign::os_random,
        sign: agent_channel::desktop_client::sign_message,
        clock,
    };
    assert!(claim_over_channel(channel, &call).await.is_err());
    let lazy = DesktopChannel {
        dial: Box::new(|| Box::pin(async { Ok(tonic::transport::Endpoint::from_static("http://127.0.0.1:1").connect_lazy()) })),
        config: Arc::clone(&channel.config),
    };
    assert!(claim_over_channel(&lazy, &call).await.is_err());
    Ok(())
}


#[test]
fn the_channel_is_built_once_and_a_bad_address_or_certificate_gives_none() -> TestResult {
    let _log = scoped_logging();
    let dir = tempdir()?;
    let agent = agent_with(dir.path(), "127.0.0.1:1")?;
    assert!(desktop_channel(&agent).is_some());
    let bad_address = AgentFile {
        server: "not an address".to_owned(),
        ..agent.clone()
    };
    assert!(desktop_channel(&bad_address).is_none());
    let bad_certificate = AgentFile {
        certificate: dir.path().join("absent.crt"),
        ..agent
    };
    assert!(desktop_channel(&bad_certificate).is_none());
    Ok(())
}
