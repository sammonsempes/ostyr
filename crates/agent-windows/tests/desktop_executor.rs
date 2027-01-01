#![cfg(unix)]

#[path = "common/types.rs"]
mod types;


use agent_channel::agent_app::AgentFile;
use agent_channel::blocking::spawn_named;
use agent_channel::error::{BlockingError, ChannelError};
use agent_channel::model::{DesktopGranted, ExecuteRefusal, DESKTOP_REPLY_SECONDS};
use agent_channel::types::PauseFuture;
use agent_command::desktop_claim::{Consent, Grant};
use agent_command::model::{Action, Command, KeyClass, NONCE_LENGTH};
use agent_windows::desktop::{
    admit_desktop, ask, blocking_sleep, check_window, claim_over_channel, command_context, desktop_channel, desktop_queue, error_word, first_sight,
    handoff_word, judged_keys, no_expire, no_launch, no_session, no_write, record, run_desktop_worker, settle_desktop_order, take_slot, write_grant,
    ClaimCall, DesktopEnv, DesktopJob, OpenOrder, AUDIT_ACTION, AUDIT_EXPIRE_ACTION, AUDIT_STARTED_ACTION, CONSENT_STEP_SECONDS,
    CONSENT_WINDOW_SECONDS, ENDPOINT_DEADLINE_SECONDS, HANDOFF_DEADLINE_SECONDS, MAX_SEEN_DESKTOP_SESSIONS, SESSION_DEADLINE_SECONDS, SESSION_THREAD,
    SWITCH_DEADLINE_SECONDS, SWITCH_THREAD, WRITE_THREAD,
};
use agent_windows::desktop_consent::{wait_millis, CONSENT_GRACE_SECONDS};
use agent_windows::desktop_handoff::{Expiry, HANDOFF_EXPIRY_SECONDS};
use agent_windows::desktop_unit::EndpointState;
use agent_windows::dispatch::{COMMAND_DECLARED_KEYS, MAX_ORDER_POLLS};
use agent_windows::error::{DesktopError, HandoffError, SessionError};
use core_audit::log::{append_declared, open_file_log, AuditLog};
use core_audit::model::{NewEntry, Record};
use core_config::error::ConfigError;
use core_config::reload::ReloadContext;
use rcgen::{BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose};
use secrecy::SecretString;
use serde_json::Value;
use std::collections::VecDeque;
use std::error::Error;
use std::fs::{self, File};
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;
use sys_windows::types::{
    ActiveSession, ActiveSessionError, ConsentOutcome, ConsoleError, DirAclError, ServiceInfo, ServiceState, StartType, SysmonReadError,
    UpdateFileError,
};
use tempfile::{tempdir, TempDir};
use types::TestResult;


const SESSION: &str = "0123456789abcdef0123456789abcdef";


const OTHER_SESSION: &str = "fedcba9876543210fedcba9876543210";


const PASSWORD: &str = "00112233445566778899aabbccddeeff";


const SID: &str = "S-1-5-21-1-2-3-1001";


const OTHER_SID: &str = "S-1-5-21-1-2-3-1002";


const NOW: u64 = 1_000;


const FAR_FUTURE: u64 = 1_000_000;


const WINDOW_AHEAD: u64 = 10;


const FAR_PAST: u64 = 200;


const ORDER_SECONDS: u32 = 600;


const HANG_GUARD_SECONDS: u64 = 60;


const GATE_ATTEMPTS: u32 = 3_000;


const GATE_POLL_MILLIS: u64 = 10;


const HANG_PARKS: u32 = 120;


const CODE_GRANTED: u32 = 10;


const CODE_REFUSED: u32 = 11;


const CODE_OTHER: u32 = 12;


const WTS_SESSION: u32 = 2;


const OTHER_WTS_SESSION: u32 = 3;


const MODE_PUBLIC: u32 = 0o644;


const MODE_PRIVATE: u32 = 0o600;


const MODE_DIRECTORY: u32 = 0o700;


const THREAD_SWITCH: usize = 0;


const THREAD_ENDPOINT: usize = 1;


const THREAD_SESSION: usize = 2;


const THREAD_WRITE: usize = 3;


const THREAD_EXPIRE: usize = 4;


const THREAD_CONSENT: usize = 5;


const THREAD_NAMES: [&str; 6] = [
    "desktop-switch",
    "desktop-endpoint",
    "desktop-session",
    "desktop-write",
    "desktop-expire",
    "desktop-consent",
];


static LOGGING: LazyLock<bool> = LazyLock::new(|| {
    tracing::subscriber::set_global_default(
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_writer(std::io::sink)
            .finish(),
    )
    .is_ok()
});


const SECOND: u64 = 2;


const THIRD: u64 = 3;


const FOURTH: u64 = 4;


const PINNED_MILLIS: u64 = 1_000;


const PINNED_GRACE: u64 = 5;


const PINNED_EXPIRY: u64 = 65;


const ORDERS: u64 = 2;


const POLL_ATTEMPTS: u32 = 3_000;


const POLL_MILLIS: u64 = 10;


const SECRET_MARKER: &str = "SECRET-MARKER-TOKEN-77";


const SERVER_CONSENT_SECONDS: u64 = 120;


const SERVER_WINDOW_LIMIT: u64 = 125;


const KEYS_TEXT: &str = "keys:\n  - id: desktop-1\n    class: routine\n    public_key: d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a\n    not_before: 1\n    not_after: 4102444800\n";


const SERVICE_TYPE: u32 = 16;


fn hold_for(path: &Path) {
    let released = (0..GATE_ATTEMPTS).find(|_| {
        path.exists() || {
            std::thread::sleep(Duration::from_millis(GATE_POLL_MILLIS));
            false
        }
    });
    if released.is_none() {
        tracing::warn!("the gate was never released");
    }
}


fn hold_forever() {
    (0..HANG_PARKS).for_each(|_| std::thread::park_timeout(Duration::from_secs(1)));
}


fn flag_path(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("ostyr-desktop-{}-{name}", std::process::id()))
}


fn flag_set(name: &str) -> bool {
    flag_path(name).exists()
}


fn raise_flag(name: &str) {
    if let Err(error) = fs::write(flag_path(name), "") {
        tracing::warn!(%error, "the flag was not written");
    }
}


fn clear(name: &str) -> TestResult {
    let path = flag_path(name);
    if path.exists() {
        fs::remove_file(path)?;
    }
    Ok(())
}


fn session_of(sid: &str) -> Result<ActiveSession, ActiveSessionError> {
    Ok(ActiveSession {
        session_id: WTS_SESSION,
        sid: sid.to_owned(),
        account: "D\\user".to_owned(),
    })
}


fn session_ok() -> Result<ActiveSession, ActiveSessionError> {
    session_of(SID)
}


fn session_other() -> Result<ActiveSession, ActiveSessionError> {
    session_of(OTHER_SID)
}


fn session_other_id() -> Result<ActiveSession, ActiveSessionError> {
    Ok(ActiveSession {
        session_id: OTHER_WTS_SESSION,
        sid: SID.to_owned(),
        account: "D\\user".to_owned(),
    })
}


fn session_none() -> Result<ActiveSession, ActiveSessionError> {
    Err(ActiveSessionError::NoSession)
}


fn session_ambiguous() -> Result<ActiveSession, ActiveSessionError> {
    Err(ActiveSessionError::Ambiguous)
}


fn session_broken() -> Result<ActiveSession, ActiveSessionError> {
    Err(ActiveSessionError::TooManySessions)
}


fn session_hang() -> Result<ActiveSession, ActiveSessionError> {
    hold_forever();
    session_of(SID)
}


fn session_after_claim() -> Result<ActiveSession, ActiveSessionError> {
    if flag_set("session") {
        session_of(OTHER_SID)
    } else {
        session_of(SID)
    }
}


fn info_with(state: ServiceState) -> Result<ServiceInfo, SysmonReadError> {
    Ok(ServiceInfo {
        state,
        start_type: StartType::Auto,
        service_type: SERVICE_TYPE,
        image_path: "C:\\x.exe".to_owned(),
    })
}


fn service_running(_name: &str, _deadline: Duration) -> Result<ServiceInfo, SysmonReadError> {
    info_with(ServiceState::Running)
}


fn service_stopped(_name: &str, _deadline: Duration) -> Result<ServiceInfo, SysmonReadError> {
    info_with(ServiceState::Stopped)
}


fn service_hang(_name: &str, _deadline: Duration) -> Result<ServiceInfo, SysmonReadError> {
    hold_forever();
    info_with(ServiceState::Running)
}


fn launch_with(code: u32) -> Result<ConsentOutcome, ConsoleError> {
    Ok(ConsentOutcome::Ended(code))
}


fn launch_grant(_session: u32, _program: &str, _requester: &str, _minutes: u32, _wait: u32) -> Result<ConsentOutcome, ConsoleError> {
    launch_with(CODE_GRANTED)
}


fn launch_refuse(_session: u32, _program: &str, _requester: &str, _minutes: u32, _wait: u32) -> Result<ConsentOutcome, ConsoleError> {
    launch_with(CODE_REFUSED)
}


fn launch_missing(_session: u32, _program: &str, _requester: &str, _minutes: u32, _wait: u32) -> Result<ConsentOutcome, ConsoleError> {
    launch_with(CODE_OTHER)
}


fn launch_hang(_session: u32, _program: &str, _requester: &str, _minutes: u32, _wait: u32) -> Result<ConsentOutcome, ConsoleError> {
    hold_forever();
    launch_with(CODE_OTHER)
}


fn granted_with(token: &str) -> DesktopGranted {
    DesktopGranted {
        device_token: SecretString::from(token.to_owned()),
        password: SecretString::from(PASSWORD.to_owned()),
    }
}


fn claim_ok<'call>(
    _channel: &'call agent_windows::desktop::DesktopChannel,
    call: &'call ClaimCall<'call>,
) -> agent_windows::types::ClaimFuture<'call> {
    let token = format!(
        "T{}{}",
        call.session_id,
        if call.consent == Consent::Granted { "Granted" } else { "NotRequired" }
    );
    Box::pin(async move { Ok(granted_with(&token)) })
}


fn claim_fail<'call>(
    _channel: &'call agent_windows::desktop::DesktopChannel,
    _call: &'call ClaimCall<'call>,
) -> agent_windows::types::ClaimFuture<'call> {
    Box::pin(async { Err(ChannelError::DesktopReply) })
}


fn claim_hang<'call>(
    _channel: &'call agent_windows::desktop::DesktopChannel,
    _call: &'call ClaimCall<'call>,
) -> agent_windows::types::ClaimFuture<'call> {
    Box::pin(std::future::pending())
}


fn claim_flag_session<'call>(
    _channel: &'call agent_windows::desktop::DesktopChannel,
    _call: &'call ClaimCall<'call>,
) -> agent_windows::types::ClaimFuture<'call> {
    raise_flag("session");
    Box::pin(async { Ok(granted_with("Tflag")) })
}


fn claim_flag_switch<'call>(
    _channel: &'call agent_windows::desktop::DesktopChannel,
    _call: &'call ClaimCall<'call>,
) -> agent_windows::types::ClaimFuture<'call> {
    raise_flag("switch");
    Box::pin(async { Ok(granted_with("Tflag")) })
}


fn claim_secret<'call>(
    _channel: &'call agent_windows::desktop::DesktopChannel,
    _call: &'call ClaimCall<'call>,
) -> agent_windows::types::ClaimFuture<'call> {
    Box::pin(async { Ok(granted_with(SECRET_MARKER)) })
}


fn write_file(directory: &Path, session: &str, grant: &Grant) -> Result<(), HandoffError> {
    fs::write(
        directory.join("written"),
        format!("{session}\n{}\n{}\n", grant.device_token.as_str(), grant.password.as_str()),
    )
    .map_err(|error| HandoffError::Io(error.kind()))
}


fn write_busy(_directory: &Path, _session: &str, _grant: &Grant) -> Result<(), HandoffError> {
    Err(HandoffError::Busy)
}


fn write_io(_directory: &Path, _session: &str, _grant: &Grant) -> Result<(), HandoffError> {
    Err(HandoffError::Io(io::ErrorKind::Other))
}


fn write_hang(directory: &Path, session: &str, grant: &Grant) -> Result<(), HandoffError> {
    hold_for(&directory.join("release-write"));
    write_file(directory, session, grant)
}


fn expire_file(directory: &Path, _session: &str) -> Result<Expiry, HandoffError> {
    let order = if directory.join("written").exists() {
        "after-write"
    } else {
        "before-write"
    };
    fs::write(directory.join("expired"), order).map_err(|error| HandoffError::Io(error.kind()))?;
    Ok(Expiry::Removed)
}


fn expire_err(_directory: &Path, _session: &str) -> Result<Expiry, HandoffError> {
    Err(HandoffError::NotOurs)
}


fn expire_gated(directory: &Path, session: &str) -> Result<Expiry, HandoffError> {
    hold_for(&directory.join("release-expire"));
    expire_file(directory, session)
}


fn expire_hang(directory: &Path, session: &str) -> Result<Expiry, HandoffError> {
    hold_forever();
    expire_file(directory, session)
}


fn sleep_checking(delay: Duration) {
    if delay != Duration::from_secs(HANDOFF_EXPIRY_SECONDS) {
        hold_forever();
    }
}


fn never_pause(_delay: Duration) -> PauseFuture {
    Box::pin(std::future::pending())
}


fn pause_only<const SECONDS: u64>(delay: Duration) -> PauseFuture {
    if delay == Duration::from_secs(SECONDS) {
        Box::pin(async {})
    } else {
        Box::pin(std::future::pending())
    }
}


fn refuse_named<const WHICH: usize>(name: &'static str, job: Box<dyn FnOnce() + Send + 'static>) -> io::Result<()> {
    let names = [
        "desktop-switch",
        "desktop-endpoint",
        "desktop-session",
        "desktop-write",
        "desktop-expire",
        "desktop-consent",
    ];
    if names.get(WHICH) == Some(&name) {
        Err(io::Error::other("no thread"))
    } else {
        spawn_named(name, job)
    }
}


fn drop_named<const WHICH: usize>(name: &'static str, job: Box<dyn FnOnce() + Send + 'static>) -> io::Result<()> {
    if THREAD_NAMES.get(WHICH) == Some(&name) {
        drop(job);
        Ok(())
    } else {
        spawn_named(name, job)
    }
}


fn clock_now() -> u64 {
    NOW
}


fn clock_late_after_first() -> u64 {
    if flag_set("clock") {
        FAR_FUTURE
    } else {
        raise_flag("clock");
        NOW
    }
}


fn keys_ok(_path: &Path) -> Result<agent_command::model::TrustedKeys, ConfigError> {
    core_config::parse::parse_document::<agent_command::model::TrustedKeys>(KEYS_TEXT, "keys.yaml")
}


fn keys_fail(path: &Path) -> Result<agent_command::model::TrustedKeys, ConfigError> {
    Err(ConfigError::WatchedFile {
        file: path.display().to_string(),
        reason: "refused".to_owned(),
    })
}


fn append_refusing_started(log: &AuditLog<File>, entry: NewEntry, declared: &[&str]) -> Result<Record, core_audit::error::AuditError> {
    if entry.action == AUDIT_STARTED_ACTION {
        Err(core_audit::error::AuditError::LogPoisoned)
    } else {
        append_declared(log, entry, declared)
    }
}


fn append_refusing_handed_off(log: &AuditLog<File>, entry: NewEntry, declared: &[&str]) -> Result<Record, core_audit::error::AuditError> {
    if entry.action == AUDIT_ACTION {
        Err(core_audit::error::AuditError::LogPoisoned)
    } else {
        append_declared(log, entry, declared)
    }
}


fn open_flippable(path: &Path) -> Result<File, DirAclError> {
    let chosen = if flag_set("switch") {
        path.with_file_name("off.yaml")
    } else {
        path.to_path_buf()
    };
    File::open(&chosen).map_err(|error| DirAclError::FileOpen {
        path: chosen,
        kind: error.kind(),
    })
}


fn open_hang(path: &Path) -> Result<File, DirAclError> {
    hold_forever();
    (agent_windows::agent_file::platform_openers().trusted)(path)
}


fn agent_with(directory: &Path, server: &str) -> Result<AgentFile, Box<dyn Error>> {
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
    let write = |name: &str, text: &str, mode: u32| -> Result<PathBuf, Box<dyn Error>> {
        let path = directory.join(name);
        fs::write(&path, text)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(mode))?;
        Ok(path)
    };
    Ok(AgentFile {
        server: server.to_owned(),
        server_name: "localhost".to_owned(),
        relays: Vec::new(),
        certificate: write("agent.crt", &leaf.pem(), MODE_PUBLIC)?,
        key: write("agent.key", &leaf_key.serialize_pem(), MODE_PRIVATE)?,
        platform_ca: write("ca.crt", &authority.pem(), MODE_PUBLIC)?,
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


struct Rig {
    dir: TempDir,
    handoff: PathBuf,
    env: DesktopEnv,
}


fn force_logging() -> TestResult {
    if *LOGGING || tracing::dispatcher::has_been_set() {
        Ok(())
    } else {
        Err("no tracing subscriber could be installed".into())
    }
}


fn rig() -> Result<Rig, Box<dyn Error>> {
    let dir = tempdir()?;
    let state = dir.path().join("state");
    let handoff = dir.path().join("rd");
    fs::create_dir(&state)?;
    fs::create_dir(&handoff)?;
    fs::write(state.join("desktop.yaml"), "enabled: true\n")?;
    fs::write(state.join("off.yaml"), "enabled: false\n")?;
    let agent = agent_with(dir.path(), "127.0.0.1:1")?;
    fs::write(&agent.keys_file, KEYS_TEXT)?;
    let log = Arc::new(open_file_log(&dir.path().join("audit-log"))?);
    let env = DesktopEnv {
        state_dir: state,
        handoff_dir: handoff.clone(),
        keys_file: agent.keys_file.clone(),
        audit: log,
        append: append_declared::<File>,
        context: ReloadContext {
            actor_id: "agent_windows_command".to_owned(),
            tenant: "t1".to_owned(),
            module: "agent_windows_command".to_owned(),
            target: "settings.yaml".to_owned(),
            origin: "reload".to_owned(),
        },
        open: agent_windows::agent_file::platform_openers().trusted,
        service_read: service_running,
        read: session_ok,
        recheck: session_ok,
        launch: launch_grant,
        program: "C:\\program.exe".to_owned(),
        prompt_open: Arc::new(AtomicBool::new(false)),
        spawn: spawn_named,
        pause: never_pause,
        sleep: sleep_checking,
        clock: clock_now,
        fill: agent_command::sign::os_random,
        sign: agent_channel::desktop_client::sign_message,
        keys: keys_ok,
        channel: desktop_channel(&agent),
        claim: claim_ok,
        write: write_file,
        expire: expire_file,
    };
    Ok(Rig { dir, handoff, env })
}


fn order_for(session: &str) -> OpenOrder {
    OpenOrder {
        sequence: 1,
        key_id: "desktop-1".to_owned(),
        session_id: session.to_owned(),
        requester: "alice@example.test".to_owned(),
        max_seconds: ORDER_SECONDS,
        expires_at: NOW + WINDOW_AHEAD,
        replayed: false,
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


fn job_for(order: OpenOrder) -> Result<DesktopJob, Box<dyn Error>> {
    let slot = Arc::new(AtomicBool::new(false));
    let guard = take_slot(&slot).ok_or("slot taken")?;
    Ok(DesktopJob { order, guard })
}


async fn settle_one(rig: &Rig, order: OpenOrder) -> TestResult {
    let job = job_for(order)?;
    tokio::time::timeout(Duration::from_secs(HANG_GUARD_SECONDS), settle_desktop_order(&rig.env, job))
        .await
        .map_err(|_elapsed| "the order did not finish: a deadline is missing")?;
    Ok(())
}


fn records(rig: &Rig) -> Result<Vec<Value>, Box<dyn Error>> {
    fs::read_to_string(rig.dir.path().join("audit-log"))?
        .lines()
        .map(|line| Ok(serde_json::from_str(line)?))
        .collect()
}


fn rows(rig: &Rig) -> Result<Vec<(String, String)>, Box<dyn Error>> {
    records(rig)?
        .iter()
        .map(|record| {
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


fn row(action: &str, result: &str) -> (String, String) {
    (action.to_owned(), result.to_owned())
}


fn exists(rig: &Rig, name: &str) -> bool {
    rig.handoff.join(name).exists()
}


fn admit(slot: &Arc<AtomicBool>, sender: &tokio::sync::mpsc::Sender<DesktopJob>, seen: &Mutex<VecDeque<String>>, command: Command) -> TestResult {
    admit_desktop(slot, sender, seen, command).map_err(|refusal| refusal.to_string())?;
    Ok(())
}


async fn until(mut done: impl FnMut() -> bool) -> bool {
    let mut attempts = 0;
    let mut reached = done();
    while !reached && attempts < POLL_ATTEMPTS {
        attempts += 1;
        tokio::time::sleep(Duration::from_millis(POLL_MILLIS)).await;
        reached = done();
    }
    reached
}


#[tokio::test]
async fn a_granted_order_writes_one_handoff_audits_started_then_the_outcome_and_expires_after_the_window() -> TestResult {
    force_logging()?;
    let rig = rig()?;
    settle_one(&rig, order_for(SESSION)).await?;
    assert_eq!(
        fs::read_to_string(rig.handoff.join("written"))?,
        format!("{SESSION}\nT{SESSION}Granted\n{PASSWORD}\n")
    );
    assert_eq!(rows(&rig)?, [row(AUDIT_STARTED_ACTION, "started"), row(AUDIT_ACTION, "handed_off")]);
    assert_eq!(fs::read_to_string(rig.handoff.join("expired"))?, "after-write");
    let audit = fs::read_to_string(rig.dir.path().join("audit-log"))?;
    assert!(!audit.contains(PASSWORD) && !audit.contains("Granted"), "{audit}");
    assert!(!audit.contains("[REDACTED]"), "{audit}");
    let outcome = records(&rig)?.pop().ok_or("no record")?;
    let parameters = outcome.get("parameters").ok_or("no parameters")?;
    assert_eq!(parameters.get("sid").and_then(Value::as_str), Some(SID));
    assert_eq!(parameters.get("requester").and_then(Value::as_str), Some("alice@example.test"));
    assert_eq!(outcome.get("target").and_then(Value::as_str), Some(SESSION));
    Ok(())
}


#[tokio::test]
async fn an_unanswered_prompt_claims_not_required_and_a_refusal_never_reaches_the_claim() -> TestResult {
    force_logging()?;
    let mut missing = rig()?;
    missing.env.launch = launch_missing;
    settle_one(&missing, order_for(SESSION)).await?;
    assert!(fs::read_to_string(missing.handoff.join("written"))?.contains(&format!("T{SESSION}NotRequired")));
    let mut refused = rig()?;
    refused.env.launch = launch_refuse;
    refused.env.claim = claim_secret;
    settle_one(&refused, order_for(SESSION)).await?;
    assert_eq!(rows(&refused)?, [row(AUDIT_ACTION, "refused_consent")]);
    assert!(!exists(&refused, "written") && !exists(&refused, "expired"));
    Ok(())
}


#[tokio::test]
async fn a_consent_that_does_not_end_in_time_is_no_answer_and_a_consent_thread_that_cannot_start_ends_the_order() -> TestResult {
    force_logging()?;
    let mut slow = rig()?;
    slow.env.launch = launch_hang;
    slow.env.pause = pause_only::<{ CONSENT_STEP_SECONDS }>;
    settle_one(&slow, order_for(SESSION)).await?;
    assert!(fs::read_to_string(slow.handoff.join("written"))?.contains("NotRequired"));
    let mut refusing = rig()?;
    refusing.env.spawn = refuse_named::<THREAD_CONSENT>;
    settle_one(&refusing, order_for(SESSION)).await?;
    assert_eq!(rows(&refusing)?, [row(AUDIT_ACTION, "worker_unavailable")]);
    let busy = rig()?;
    busy.env.prompt_open.store(true, Ordering::SeqCst);
    settle_one(&busy, order_for(SESSION)).await?;
    assert_eq!(rows(&busy)?, [row(AUDIT_ACTION, "busy")]);
    assert!(!exists(&busy, "written"));
    let lost = rig()?;
    let order = order_for(SESSION);
    assert!(matches!(ask(&lost.env, &order).await, Ok(Consent::Granted)));
    Ok(())
}


#[tokio::test]
async fn a_replayed_session_is_refused_through_the_executor_and_audited_replayed() -> TestResult {
    force_logging()?;
    let rig = rig()?;
    let slot = Arc::new(AtomicBool::new(false));
    let seen = Mutex::new(VecDeque::new());
    let (sender, mut receiver) = desktop_queue();
    admit(&slot, &sender, &seen, command_for(SESSION, 1))?;
    let first = receiver.try_recv()?;
    assert!(!first.order.replayed);
    tokio::time::timeout(Duration::from_secs(HANG_GUARD_SECONDS), settle_desktop_order(&rig.env, first)).await?;
    assert!(!slot.load(Ordering::SeqCst));
    fs::remove_file(rig.handoff.join("written"))?;
    admit(&slot, &sender, &seen, command_for(SESSION, SECOND))?;
    let second = receiver.try_recv()?;
    assert!(second.order.replayed);
    tokio::time::timeout(Duration::from_secs(HANG_GUARD_SECONDS), settle_desktop_order(&rig.env, second)).await?;
    assert_eq!(rows(&rig)?.last(), Some(&row(AUDIT_ACTION, "replayed")));
    assert!(!exists(&rig, "written"));
    assert!(!slot.load(Ordering::SeqCst));
    Ok(())
}


#[test]
fn a_second_order_while_one_is_in_flight_is_busy_and_a_foreign_or_orphan_order_gives_the_slot_back() -> TestResult {
    force_logging()?;
    let slot = Arc::new(AtomicBool::new(false));
    let seen = Mutex::new(VecDeque::new());
    let (sender, receiver) = desktop_queue();
    admit(&slot, &sender, &seen, command_for(SESSION, 1))?;
    assert_eq!(
        admit_desktop(&slot, &sender, &seen, command_for(OTHER_SESSION, SECOND)),
        Err(ExecuteRefusal::Busy)
    );
    drop(receiver);
    let (other_sender, other_receiver) = desktop_queue();
    drop(other_receiver);
    let free = Arc::new(AtomicBool::new(false));
    assert_eq!(
        admit_desktop(&free, &other_sender, &seen, command_for(OTHER_SESSION, THIRD)),
        Err(ExecuteRefusal::Busy)
    );
    assert!(!free.load(Ordering::SeqCst));
    let mut ping = command_for(SESSION, FOURTH);
    ping.action = Action::Ping;
    assert_eq!(admit_desktop(&free, &other_sender, &seen, ping), Err(ExecuteRefusal::Invalid));
    assert!(!free.load(Ordering::SeqCst));
    Ok(())
}


#[test]
fn the_seen_set_keeps_sixty_four_sessions_and_evicts_the_oldest() -> TestResult {
    force_logging()?;
    let seen = Mutex::new(VecDeque::new());
    assert!(first_sight(&seen, "first"));
    assert!(!first_sight(&seen, "first"));
    (0..MAX_SEEN_DESKTOP_SESSIONS).for_each(|index| {
        first_sight(&seen, &format!("other-{index}"));
    });
    assert!(first_sight(&seen, "first"));
    assert_eq!(seen.lock().map_err(|_poisoned| "poisoned")?.len(), MAX_SEEN_DESKTOP_SESSIONS);
    Ok(())
}


#[tokio::test]
async fn a_disabled_or_unjudged_switch_an_inactive_endpoint_and_no_user_are_refused_before_any_prompt_or_claim() -> TestResult {
    force_logging()?;
    let mut disabled = rig()?;
    fs::write(disabled.env.state_dir.join("desktop.yaml"), "enabled: false\n")?;
    let mut unjudged = rig()?;
    fs::remove_file(unjudged.env.state_dir.join("desktop.yaml"))?;
    let mut stopped = rig()?;
    stopped.env.service_read = service_stopped;
    let mut nobody = rig()?;
    nobody.env.read = session_none;
    let mut two = rig()?;
    two.env.read = session_ambiguous;
    let mut broken = rig()?;
    broken.env.read = session_broken;
    for (made, word) in [
        (&mut disabled, "disabled"),
        (&mut unjudged, "switch_refused"),
        (&mut stopped, "endpoint_inactive"),
        (&mut nobody, "no_session"),
        (&mut two, "ambiguous_session"),
        (&mut broken, "session_unreadable"),
    ] {
        made.env.claim = claim_secret;
        made.env.launch = launch_refuse;
        settle_one(made, order_for(SESSION)).await?;
        assert_eq!(rows(made)?, [row(AUDIT_ACTION, word)]);
        assert!(!exists(made, "written") && !exists(made, "expired"));
    }
    Ok(())
}


#[tokio::test]
async fn a_step_that_does_not_answer_or_cannot_start_gives_its_word_and_no_file() -> TestResult {
    force_logging()?;
    let mut switch = rig()?;
    switch.env.open = open_hang;
    switch.env.pause = pause_only::<{ SWITCH_DEADLINE_SECONDS }>;
    let mut endpoint = rig()?;
    endpoint.env.service_read = service_hang;
    endpoint.env.pause = pause_only::<{ ENDPOINT_DEADLINE_SECONDS }>;
    let mut session = rig()?;
    session.env.read = session_hang;
    session.env.pause = pause_only::<{ SESSION_DEADLINE_SECONDS }>;
    let mut no_switch_thread = rig()?;
    no_switch_thread.env.spawn = refuse_named::<THREAD_SWITCH>;
    let mut no_endpoint_thread = rig()?;
    no_endpoint_thread.env.spawn = refuse_named::<THREAD_ENDPOINT>;
    let mut no_session_thread = rig()?;
    no_session_thread.env.spawn = refuse_named::<THREAD_SESSION>;
    let mut lost_switch = rig()?;
    lost_switch.env.spawn = drop_named::<THREAD_SWITCH>;
    let mut broken_recheck = rig()?;
    broken_recheck.env.recheck = session_broken;
    for (made, word) in [
        (&lost_switch, "switch_refused"),
        (&broken_recheck, "session_unreadable"),
        (&switch, "switch_refused"),
        (&endpoint, "endpoint_inactive"),
        (&session, "session_unreadable"),
        (&no_switch_thread, "switch_refused"),
        (&no_endpoint_thread, "endpoint_inactive"),
        (&no_session_thread, "session_unreadable"),
    ] {
        settle_one(made, order_for(SESSION)).await?;
        assert_eq!(rows(made)?, [row(AUDIT_ACTION, word)]);
        assert!(!exists(made, "written"));
    }
    assert_eq!(SWITCH_THREAD, "desktop-switch");
    assert_eq!(SESSION_THREAD, "desktop-session");
    Ok(())
}


#[tokio::test]
async fn a_user_who_changes_during_the_prompt_never_gets_the_grant() -> TestResult {
    force_logging()?;
    let mut early = rig()?;
    early.env.recheck = session_other;
    early.env.claim = claim_secret;
    settle_one(&early, order_for(SESSION)).await?;
    assert_eq!(rows(&early)?, [row(AUDIT_ACTION, "session_changed")]);
    assert!(!exists(&early, "written"));
    clear("session")?;
    let mut late = rig()?;
    late.env.recheck = session_after_claim;
    late.env.claim = claim_flag_session;
    settle_one(&late, order_for(SESSION)).await?;
    clear("session")?;
    assert_eq!(rows(&late)?, [row(AUDIT_STARTED_ACTION, "started"), row(AUDIT_ACTION, "session_changed")]);
    assert!(!exists(&late, "written") && !exists(&late, "expired"));
    Ok(())
}


#[tokio::test]
async fn a_switch_turned_off_during_the_claim_burns_the_grant() -> TestResult {
    force_logging()?;
    clear("switch")?;
    let mut rig = rig()?;
    rig.env.open = open_flippable;
    rig.env.claim = claim_flag_switch;
    settle_one(&rig, order_for(SESSION)).await?;
    clear("switch")?;
    assert_eq!(rows(&rig)?, [row(AUDIT_STARTED_ACTION, "started"), row(AUDIT_ACTION, "disabled")]);
    assert!(!exists(&rig, "written"));
    Ok(())
}


#[tokio::test]
async fn a_claim_window_already_over_or_over_after_the_prompt_is_refused_before_the_claim() -> TestResult {
    force_logging()?;
    let mut late = rig()?;
    late.env.claim = claim_secret;
    let mut order = order_for(SESSION);
    order.expires_at = NOW - FAR_PAST;
    settle_one(&late, order).await?;
    assert_eq!(rows(&late)?, [row(AUDIT_ACTION, "expired")]);
    clear("clock")?;
    let mut slow = rig()?;
    slow.env.clock = clock_late_after_first;
    slow.env.claim = claim_secret;
    settle_one(&slow, order_for(SESSION)).await?;
    clear("clock")?;
    assert_eq!(rows(&slow)?, [row(AUDIT_ACTION, "expired")]);
    assert!(!exists(&slow, "written"));
    Ok(())
}


#[test]
fn the_window_check_counts_the_reply_time_against_the_server_window_and_the_budget_is_pinned() -> TestResult {
    force_logging()?;
    let latest = NOW + DESKTOP_REPLY_SECONDS - CONSENT_WINDOW_SECONDS;
    assert!(check_window(clock_now, latest).is_ok());
    assert!(matches!(check_window(clock_now, latest - 1), Err(DesktopError::Expired)));
    assert!(check_window(clock_now, u64::MAX).is_ok());
    assert_eq!(CONSENT_WINDOW_SECONDS, SERVER_CONSENT_SECONDS);
    let before_claim = [
        ENDPOINT_DEADLINE_SECONDS,
        SESSION_DEADLINE_SECONDS,
        CONSENT_STEP_SECONDS,
        DESKTOP_REPLY_SECONDS,
    ]
    .iter()
    .sum::<u64>();
    assert!(before_claim < SERVER_WINDOW_LIMIT);
    assert_eq!(u64::from(wait_millis()) / PINNED_MILLIS + 1, CONSENT_STEP_SECONDS);
    assert_eq!(u64::from(CONSENT_GRACE_SECONDS), PINNED_GRACE);
    assert_eq!(HANDOFF_EXPIRY_SECONDS, PINNED_EXPIRY);
    Ok(())
}


#[tokio::test]
async fn a_write_ahead_record_that_cannot_be_written_means_no_claim_and_no_file() -> TestResult {
    force_logging()?;
    let mut rig = rig()?;
    rig.env.append = append_refusing_started;
    rig.env.claim = claim_secret;
    settle_one(&rig, order_for(SESSION)).await?;
    assert_eq!(rows(&rig)?, [row(AUDIT_ACTION, "audit_unavailable")]);
    assert!(!exists(&rig, "written"));
    Ok(())
}


#[tokio::test]
async fn an_outcome_record_that_cannot_be_written_removes_the_handoff_at_once() -> TestResult {
    force_logging()?;
    let mut rig = rig()?;
    rig.env.append = append_refusing_handed_off;
    settle_one(&rig, order_for(SESSION)).await?;
    assert_eq!(
        rows(&rig)?,
        [row(AUDIT_STARTED_ACTION, "started"), row(AUDIT_EXPIRE_ACTION, "handoff_expired_now")]
    );
    assert!(exists(&rig, "expired"));
    Ok(())
}


#[tokio::test]
async fn a_claim_that_fails_hangs_or_has_no_channel_is_refused_with_its_word() -> TestResult {
    force_logging()?;
    let mut failing = rig()?;
    failing.env.claim = claim_fail;
    let mut hanging = rig()?;
    hanging.env.claim = claim_hang;
    hanging.env.pause = pause_only::<{ DESKTOP_REPLY_SECONDS }>;
    let mut channel = rig()?;
    channel.env.channel = None;
    let mut keys = rig()?;
    keys.env.keys = keys_fail;
    for (made, word) in [
        (&failing, "claim_failed"),
        (&hanging, "claim_failed"),
        (&channel, "no_channel"),
        (&keys, "keys_unreadable"),
    ] {
        settle_one(made, order_for(SESSION)).await?;
        assert_eq!(rows(made)?, [row(AUDIT_STARTED_ACTION, "started"), row(AUDIT_ACTION, word)]);
        assert!(!exists(made, "written"));
    }
    Ok(())
}


#[tokio::test]
async fn a_failed_write_gives_its_word_and_starts_no_expiry_unless_a_file_may_exist() -> TestResult {
    force_logging()?;
    let mut busy = rig()?;
    busy.env.write = write_busy;
    let mut failing = rig()?;
    failing.env.write = write_io;
    let mut no_thread = rig()?;
    no_thread.env.spawn = refuse_named::<THREAD_WRITE>;
    for (made, word) in [(&busy, "busy_handoff"), (&failing, "handoff_failed"), (&no_thread, "worker_unavailable")] {
        settle_one(made, order_for(SESSION)).await?;
        assert_eq!(rows(made)?.last(), Some(&row(AUDIT_ACTION, word)));
        assert!(!exists(made, "written") && !exists(made, "expired"));
    }
    let mut hanging = rig()?;
    hanging.env.write = write_hang;
    hanging.env.pause = pause_only::<{ HANDOFF_DEADLINE_SECONDS }>;
    settle_one(&hanging, order_for(SESSION)).await?;
    assert_eq!(rows(&hanging)?.last(), Some(&row(AUDIT_ACTION, "handoff_timeout")));
    assert!(exists(&hanging, "expired"));
    assert_eq!(WRITE_THREAD, "desktop-write");
    Ok(())
}


#[tokio::test]
async fn an_expiry_that_fails_hangs_or_cannot_start_is_audited_with_its_word() -> TestResult {
    force_logging()?;
    let mut failing = rig()?;
    failing.env.expire = expire_err;
    settle_one(&failing, order_for(SESSION)).await?;
    assert_eq!(rows(&failing)?.last(), Some(&row(AUDIT_EXPIRE_ACTION, "handoff_failed")));
    let mut hanging = rig()?;
    hanging.env.expire = expire_hang;
    hanging.env.pause = pause_only::<{ HANDOFF_EXPIRY_SECONDS + HANDOFF_DEADLINE_SECONDS }>;
    settle_one(&hanging, order_for(SESSION)).await?;
    assert_eq!(rows(&hanging)?.last(), Some(&row(AUDIT_EXPIRE_ACTION, "handoff_timeout")));
    let mut refused = rig()?;
    refused.env.spawn = refuse_named::<THREAD_EXPIRE>;
    let mut lost = rig()?;
    lost.env.spawn = drop_named::<THREAD_EXPIRE>;
    for made in [&refused, &lost] {
        settle_one(made, order_for(SESSION)).await?;
        assert_eq!(rows(made)?.last(), Some(&row(AUDIT_EXPIRE_ACTION, "handoff_expired_now")));
        assert!(exists(made, "expired"));
    }
    Ok(())
}


#[tokio::test]
async fn the_slot_is_held_until_the_expiry_has_run_and_only_one_handoff_exists_at_a_time() -> TestResult {
    force_logging()?;
    let mut rig = rig()?;
    rig.env.expire = expire_gated;
    let handoff = rig.handoff.clone();
    let slot = Arc::new(AtomicBool::new(false));
    let seen = Arc::new(Mutex::new(VecDeque::new()));
    let (sender, receiver) = desktop_queue();
    let worker = tokio::spawn(run_desktop_worker(receiver, Arc::new(rig.env), MAX_ORDER_POLLS));
    admit(&slot, &sender, &seen, command_for(SESSION, 1))?;
    assert!(until(|| handoff.join("written").exists()).await);
    assert_eq!(
        admit_desktop(&slot, &sender, &seen, command_for(OTHER_SESSION, SECOND)),
        Err(ExecuteRefusal::Busy)
    );
    fs::write(handoff.join("release-expire"), "")?;
    assert!(until(|| !slot.load(Ordering::SeqCst)).await);
    assert!(handoff.join("expired").exists());
    admit(&slot, &sender, &seen, command_for(OTHER_SESSION, THIRD))?;
    drop(sender);
    let settled = tokio::time::timeout(Duration::from_secs(HANG_GUARD_SECONDS), worker).await??;
    assert_eq!(settled, ORDERS);
    Ok(())
}


#[tokio::test]
async fn the_worker_ends_when_the_queue_closes_or_after_its_poll_cap() -> TestResult {
    force_logging()?;
    let rig = rig()?;
    let env = Arc::new(rig.env);
    let (sender, receiver) = desktop_queue();
    drop(sender);
    assert_eq!(run_desktop_worker(receiver, Arc::clone(&env), 1).await, 0);
    let (kept, capped) = desktop_queue();
    assert_eq!(run_desktop_worker(capped, env, 0).await, 0);
    drop(kept);
    Ok(())
}


#[tokio::test]
async fn no_secret_reaches_the_audit_or_any_error_text_of_a_failed_write() -> TestResult {
    force_logging()?;
    let mut rig = rig()?;
    rig.env.claim = claim_secret;
    rig.env.write = write_busy;
    settle_one(&rig, order_for(SESSION)).await?;
    let audit = fs::read_to_string(rig.dir.path().join("audit-log"))?;
    assert!(!audit.contains(SECRET_MARKER) && !audit.contains(PASSWORD));
    let failure = write_grant(&rig.env, &order_for(SESSION), granted_with(SECRET_MARKER))
        .await
        .err()
        .ok_or("no error")?;
    let text: String = std::iter::successors(Some(&failure as &dyn Error), |cause| (*cause).source())
        .map(|inner| format!(" {inner} {inner:?}"))
        .collect();
    assert!(!text.contains(SECRET_MARKER) && !text.contains(PASSWORD));
    Ok(())
}


#[test]
fn every_error_has_its_one_word_and_every_handoff_failure_maps() -> TestResult {
    force_logging()?;
    let words = [
        (DesktopError::Disabled, "disabled"),
        (DesktopError::SwitchRefused, "switch_refused"),
        (DesktopError::Replayed, "replayed"),
        (DesktopError::Endpoint(EndpointState::Absent), "endpoint_inactive"),
        (DesktopError::Session(SessionError::NoSession), "no_session"),
        (DesktopError::Session(SessionError::Ambiguous), "ambiguous_session"),
        (
            DesktopError::Session(SessionError::Unreadable(ActiveSessionError::TooManySessions)),
            "session_unreadable",
        ),
        (DesktopError::SessionStalled, "session_unreadable"),
        (DesktopError::Busy, "busy"),
        (DesktopError::RefusedConsent, "refused_consent"),
        (DesktopError::SessionChanged, "session_changed"),
        (DesktopError::Expired, "expired"),
        (
            DesktopError::KeysUnreadable(ConfigError::TooLarge { file: String::new(), max: 1 }),
            "keys_unreadable",
        ),
        (DesktopError::NoChannel, "no_channel"),
        (DesktopError::Claim(ChannelError::DesktopReply), "claim_failed"),
        (DesktopError::Handoff(HandoffError::Busy), "busy_handoff"),
        (DesktopError::Handoff(HandoffError::Field), "handoff_failed"),
        (DesktopError::HandoffTimeout, "handoff_timeout"),
        (DesktopError::AuditUnavailable, "audit_unavailable"),
        (DesktopError::WorkerUnavailable(BlockingError::Lost), "worker_unavailable"),
    ];
    words.iter().for_each(|(error, word)| assert_eq!(error_word(error), *word));
    [
        HandoffError::NoDirectory,
        HandoffError::NotOurs,
        HandoffError::Refused,
        HandoffError::Descriptor,
        HandoffError::Io(io::ErrorKind::Other),
        HandoffError::Update(UpdateFileError::Absent),
    ]
    .iter()
    .for_each(|error| assert_eq!(handoff_word(error), "handoff_failed"));
    Ok(())
}


#[test]
fn the_declared_keys_carry_the_desktop_keys_and_a_record_reads_them_back() -> TestResult {
    force_logging()?;
    ["requester", "session_id", "sid"]
        .iter()
        .for_each(|key| assert!(COMMAND_DECLARED_KEYS.contains(key)));
    Ok(())
}


#[tokio::test]
async fn the_production_keys_read_and_the_stand_ins_off_windows_are_fixed() -> TestResult {
    force_logging()?;
    let rig = rig()?;
    assert!(judged_keys(&rig.env.keys_file).is_ok());
    assert!(judged_keys(&rig.dir.path().join("absent.yaml")).is_err());
    assert!(matches!(no_session(), Err(ActiveSessionError::NoSession)));
    assert!(matches!(no_launch(1, "p", "r", 1, 1), Err(ConsoleError::AlreadyClosed)));
    assert!(matches!(
        no_write(
            rig.dir.path(),
            SESSION,
            &Grant {
                device_token: String::new().into(),
                password: String::new().into()
            }
        ),
        Err(HandoffError::NoDirectory)
    ));
    assert!(matches!(no_expire(rig.dir.path(), SESSION), Err(HandoffError::NoDirectory)));
    blocking_sleep(Duration::from_millis(1));
    assert_eq!(command_context(&started_for(&rig)?).module, "agent_windows_command");
    assert!(record(&rig.env, AUDIT_ACTION, &order_for(SESSION), SID, "handed_off"));
    Ok(())
}


fn started_for(rig: &Rig) -> Result<agent_windows::serve::Started, Box<dyn Error>> {
    let state = rig.dir.path().join("site-state");
    let spool = rig.dir.path().join("site-spool");
    fs::create_dir(&state)?;
    fs::create_dir(&spool)?;
    fs::set_permissions(&state, fs::Permissions::from_mode(MODE_DIRECTORY))?;
    fs::set_permissions(&spool, fs::Permissions::from_mode(MODE_DIRECTORY))?;
    fs::write(state.join("settings.yaml"), "audit_file: audit-log\n")?;
    let pki = rig.dir.path().join("pki");
    fs::create_dir_all(&pki)?;
    ["agent.pem", "agent.key", "platform-ca.pem", "keys.yaml"]
        .iter()
        .try_for_each(|name| fs::write(pki.join(name), ""))?;
    let quoted = |path: &Path| format!("{:?}", path.display().to_string());
    fs::write(
        state.join("agent.yaml"),
        format!(
            "server: 127.0.0.1:8443\nserver_name: ostyr.example\ncertificate: {}\nkey: {}\nplatform_ca: {}\ntenant: lab\nagent_id: pc01\nkeys_file: {}\n\
             state_file: {}\naudit_file: {}\nspool_file: {}\nsequence_file: {}\nexecuted_file: {}\n",
            quoted(&pki.join("agent.pem")),
            quoted(&pki.join("agent.key")),
            quoted(&pki.join("platform-ca.pem")),
            quoted(&pki.join("keys.yaml")),
            quoted(&state.join("command.state")),
            quoted(&state.join("channel-audit.log")),
            quoted(&spool.join("spool")),
            quoted(&state.join("spool.sequence")),
            quoted(&state.join("executed.log")),
        ),
    )?;
    Ok(agent_windows::serve::start_site(
        &state,
        &spool.join("spool"),
        agent_channel::spool_dirs::accept_any_entries,
    )?)
}


#[tokio::test]
async fn the_channel_is_built_once_and_a_bad_address_or_certificate_gives_none_and_the_claim_ends_in_an_error() -> TestResult {
    force_logging()?;
    let dir = tempdir()?;
    let agent = agent_with(dir.path(), "127.0.0.1:1")?;
    let channel = desktop_channel(&agent).ok_or("no channel")?;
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
    let keys = keys_ok(dir.path())?;
    let clock = &clock_now;
    let call = ClaimCall {
        keys: &keys,
        key_id: "desktop-1",
        session_id: SESSION,
        consent: Consent::Granted,
        fill: agent_command::sign::os_random,
        sign: agent_channel::desktop_client::sign_message,
        clock,
    };
    assert!(claim_over_channel(&channel, &call).await.is_err());
    let lazy = agent_windows::desktop::DesktopChannel {
        dial: Box::new(|| Box::pin(async { Ok(tonic::transport::Endpoint::from_static("http://127.0.0.1:1").connect_lazy()) })),
        config: Arc::clone(&channel.config),
    };
    assert!(claim_over_channel(&lazy, &call).await.is_err());
    Ok(())
}


#[tokio::test]
async fn a_consent_thread_that_is_lost_ends_the_order_and_an_inline_expiry_that_fails_is_audited() -> TestResult {
    force_logging()?;
    let mut lost = rig()?;
    lost.env.spawn = drop_named::<THREAD_CONSENT>;
    settle_one(&lost, order_for(SESSION)).await?;
    assert_eq!(rows(&lost)?, [row(AUDIT_ACTION, "worker_unavailable")]);
    let mut failing = rig()?;
    failing.env.spawn = refuse_named::<THREAD_EXPIRE>;
    failing.env.expire = expire_err;
    settle_one(&failing, order_for(SESSION)).await?;
    assert_eq!(rows(&failing)?.last(), Some(&row(AUDIT_EXPIRE_ACTION, "handoff_failed")));
    Ok(())
}


#[tokio::test]
async fn another_session_id_with_the_same_sid_is_a_changed_user_and_a_timed_out_write_expires_even_when_the_outcome_cannot_be_written() -> TestResult
{
    force_logging()?;
    let mut moved = rig()?;
    moved.env.recheck = session_other_id;
    moved.env.claim = claim_secret;
    settle_one(&moved, order_for(SESSION)).await?;
    assert_eq!(rows(&moved)?, [row(AUDIT_ACTION, "session_changed")]);
    let mut hanging = rig()?;
    hanging.env.write = write_hang;
    hanging.env.append = append_refusing_handed_off;
    hanging.env.pause = pause_only::<{ HANDOFF_DEADLINE_SECONDS }>;
    settle_one(&hanging, order_for(SESSION)).await?;
    assert_eq!(rows(&hanging)?, [row(AUDIT_STARTED_ACTION, "started")]);
    assert!(exists(&hanging, "expired"));
    Ok(())
}
