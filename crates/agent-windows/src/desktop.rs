//! The `OpenDesktop` executor of the Windows agent: the switch, the endpoint, the consent, the claim and the handoff file for one signed order.

use crate::agent_file::platform_openers;
use crate::desktop_consent::{requester_text, start_consent, ConsentRequest, PromptAnswer};
use crate::desktop_handoff::{Expiry, HANDOFF_DIRECTORY, HANDOFF_EXPIRY_SECONDS};
use crate::desktop_session::{session_user, session_word};
use crate::desktop_switch::{read_switch, SwitchVerdict};
use crate::desktop_unit::{endpoint_state, EndpointState, READ_DEADLINE_SECONDS, SERVICE_READ_FN};
use crate::dispatch::{COMMAND_DECLARED_KEYS, COMMAND_MODULE, MAX_ORDER_POLLS};
use crate::error::{DesktopError, HandoffError};
use crate::model::{WORD_DISABLED, WORD_SESSION_UNREADABLE, WORD_SWITCH_REFUSED};
use crate::serve::{Started, AUDIT_REQUEST, AUDIT_TARGET};
use crate::types::{
    ActiveSessionFn, AppendFn, ClaimFn, ClaimFuture, HandoffExpireFn, HandoffWriteFn, KeysFn, LaunchFn, OpenFn, ServiceReadFn, SessionPause, SleepFn,
};
use agent_channel::agent_app::{action_kind, dialer, now_seconds, AgentFile};
use agent_channel::blocking::start_on_thread;
use agent_channel::desktop_client::{claim_desktop, sign_message};
use agent_channel::error::{BlockingError, ChannelError};
use agent_channel::model::{ClientTlsPaths, DesktopClaimInput, DesktopGranted, DesktopOrder, ExecuteRefusal, DESKTOP_REPLY_SECONDS};
use agent_channel::tls::{client_config_with, platform_readers};
use agent_channel::types::{ClockFn, DialFn, ExecuteFn, SharedClientConfig, SignFn, SpawnFn};
use agent_command::desktop_claim::{Consent, Grant};
use agent_command::model::{Action, Command, TrustedKeys};
use agent_command::sign::os_random;
use agent_command::types::FillFn;
use core_audit::log::{append_declared, AuditLog};
use core_audit::model::{NewEntry, Outcome};
use core_config::reload::{reload_entry, ReloadContext};
use secrecy::ExposeSecret;
use std::collections::VecDeque;
use std::fs::File;
use std::future::Future;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use sys_windows::types::ActiveSession;
use tokio::sync::mpsc::{channel, Receiver, Sender};
use tracing::{error, info, warn};


pub const AUDIT_ACTION: &str = "desktop.open";


pub const AUDIT_STARTED_ACTION: &str = "desktop.open.started";


pub const AUDIT_EXPIRE_ACTION: &str = "desktop.expire";


pub const WORD_STARTED: &str = "started";


pub const WORD_HANDED_OFF: &str = "handed_off";


pub const WORD_REPLAYED: &str = "replayed";


pub const WORD_ENDPOINT_INACTIVE: &str = "endpoint_inactive";


pub const WORD_BUSY: &str = "busy";


pub const WORD_REFUSED_CONSENT: &str = "refused_consent";


pub const WORD_SESSION_CHANGED: &str = "session_changed";


pub const WORD_EXPIRED: &str = "expired";


pub const WORD_KEYS_UNREADABLE: &str = "keys_unreadable";


pub const WORD_NO_CHANNEL: &str = "no_channel";


pub const WORD_CLAIM_FAILED: &str = "claim_failed";


pub const WORD_BUSY_HANDOFF: &str = "busy_handoff";


pub const WORD_HANDOFF_FAILED: &str = "handoff_failed";


pub const WORD_HANDOFF_TIMEOUT: &str = "handoff_timeout";


pub const WORD_AUDIT_UNAVAILABLE: &str = "audit_unavailable";


pub const WORD_WORKER_UNAVAILABLE: &str = "worker_unavailable";


pub const WORD_EXPIRED_NOW: &str = "handoff_expired_now";


pub const NO_SID: &str = "none";


pub const MAX_SEEN_DESKTOP_SESSIONS: usize = 64;


pub const DESKTOP_QUEUE: usize = 1;


/// The seconds past `expires_at` the server still accepts a claim (`remote_desktop::register::CONSENT_SECONDS`), mirrored by a test.
pub const CONSENT_WINDOW_SECONDS: u64 = 120;


/// The server window plus the margin the worst case of the steps before the claim must stay under.
pub const BEFORE_CLAIM_LIMIT_SECONDS: u64 = 125;


pub const SWITCH_DEADLINE_SECONDS: u64 = 3;


pub const SESSION_DEADLINE_SECONDS: u64 = 2;


/// The service read has its own 5 s deadline; this one covers a thread that never answers.
pub const ENDPOINT_DEADLINE_SECONDS: u64 = READ_DEADLINE_SECONDS + 1;


/// The helper waits 105 s at most (the dialog's 100 s plus the 5 s grace); one more second for the lookups around it.
pub const CONSENT_STEP_SECONDS: u64 = 106;


/// The deadline of one write of the handoff file, on its own thread.
pub const HANDOFF_DEADLINE_SECONDS: u64 = 5;


pub const SWITCH_THREAD: &str = "desktop-switch";


pub const ENDPOINT_THREAD: &str = "desktop-endpoint";


pub const SESSION_THREAD: &str = "desktop-session";


pub const WRITE_THREAD: &str = "desktop-write";


pub const EXPIRE_THREAD: &str = "desktop-expire";


/// One verified `OpenDesktop` order: what the worker needs and nothing of the signature; `replayed` is decided by the executor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenOrder {
    pub sequence: u64,
    pub key_id: String,
    pub session_id: String,
    pub requester: String,
    pub max_seconds: u32,
    pub expires_at: u64,
    pub replayed: bool,
}


/// The one order that may be in flight: taken by the executor, released when the worker has settled the order and its expiry.
#[derive(Debug)]
pub struct SlotGuard {
    slot: Arc<AtomicBool>,
}


impl Drop for SlotGuard {
    fn drop(&mut self) {
        self.slot.store(false, Ordering::SeqCst);
    }
}


/// An order with the slot it holds.
#[derive(Debug)]
pub struct DesktopJob {
    pub order: OpenOrder,
    pub guard: SlotGuard,
}


/// The claim channel, built once from the agent file: the dial and the TLS configuration it was made from.
pub struct DesktopChannel {
    pub dial: Box<DialFn>,
    pub config: SharedClientConfig,
}


/// What the claim step reads once: the keys, the two ids of the order, the consent, the random, the signer and the clock.
pub struct ClaimCall<'call> {
    pub keys: &'call TrustedKeys,
    pub key_id: &'call str,
    pub session_id: &'call str,
    pub consent: Consent,
    pub fill: FillFn,
    pub sign: SignFn,
    pub clock: &'call ClockFn,
}


/// Why a step on its own thread gave no answer.
#[derive(Debug)]
pub enum StepFault {
    Unavailable(BlockingError),
    Timeout,
}


/// Everything the desktop worker uses; one value per process, shared with the spawned worker task.
pub struct DesktopEnv {
    pub state_dir: PathBuf,
    pub handoff_dir: PathBuf,
    pub keys_file: PathBuf,
    pub audit: Arc<AuditLog<File>>,
    pub append: AppendFn,
    pub context: ReloadContext,
    pub open: OpenFn,
    pub service_read: ServiceReadFn,
    pub read: ActiveSessionFn,
    pub recheck: ActiveSessionFn,
    pub launch: LaunchFn,
    pub program: String,
    pub prompt_open: Arc<AtomicBool>,
    pub spawn: SpawnFn,
    pub pause: SessionPause,
    pub sleep: SleepFn,
    pub clock: fn() -> u64,
    pub fill: FillFn,
    pub sign: SignFn,
    pub keys: KeysFn,
    pub channel: Option<DesktopChannel>,
    pub claim: ClaimFn,
    pub write: HandoffWriteFn,
    pub expire: HandoffExpireFn,
}


/// The word of a handoff failure: a file already there is `busy_handoff`, every other cause `handoff_failed`.
pub fn handoff_word(error: &HandoffError) -> &'static str {
    match error {
        HandoffError::Busy => WORD_BUSY_HANDOFF,
        HandoffError::Field
        | HandoffError::NoDirectory
        | HandoffError::NotOurs
        | HandoffError::Refused
        | HandoffError::Descriptor
        | HandoffError::Io(_)
        | HandoffError::Update(_) => WORD_HANDOFF_FAILED,
    }
}


/// The one closed table of result words: one arm per variant and no wildcard, so a new variant must be given its word.
pub fn error_word(error: &DesktopError) -> &'static str {
    match error {
        DesktopError::Disabled => WORD_DISABLED,
        DesktopError::SwitchRefused => WORD_SWITCH_REFUSED,
        DesktopError::Replayed => WORD_REPLAYED,
        DesktopError::Endpoint(_) => WORD_ENDPOINT_INACTIVE,
        DesktopError::Session(cause) => session_word(cause),
        DesktopError::SessionStalled => WORD_SESSION_UNREADABLE,
        DesktopError::Busy => WORD_BUSY,
        DesktopError::RefusedConsent => WORD_REFUSED_CONSENT,
        DesktopError::SessionChanged => WORD_SESSION_CHANGED,
        DesktopError::Expired => WORD_EXPIRED,
        DesktopError::KeysUnreadable(_) => WORD_KEYS_UNREADABLE,
        DesktopError::NoChannel => WORD_NO_CHANNEL,
        DesktopError::Claim(_) => WORD_CLAIM_FAILED,
        DesktopError::Handoff(cause) => handoff_word(cause),
        DesktopError::HandoffTimeout => WORD_HANDOFF_TIMEOUT,
        DesktopError::AuditUnavailable => WORD_AUDIT_UNAVAILABLE,
        DesktopError::WorkerUnavailable(_) => WORD_WORKER_UNAVAILABLE,
    }
}


/// The order out of the verified command; any other action is `None`.
pub fn open_order(command: Command, replayed: bool) -> Option<OpenOrder> {
    match command.action {
        Action::OpenDesktop {
            session_id,
            requester,
            max_seconds,
        } => Some(OpenOrder {
            sequence: command.sequence,
            key_id: command.key_id,
            session_id,
            requester,
            max_seconds,
            expires_at: command.expires_at,
            replayed,
        }),
        _ => None,
    }
}


pub fn desktop_queue() -> (Sender<DesktopJob>, Receiver<DesktopJob>) {
    channel(DESKTOP_QUEUE)
}


/// True the first time a session id is seen; the oldest of `MAX_SEEN_DESKTOP_SESSIONS` ids is evicted. Defence in depth: the server already refuses a replay.
pub fn first_sight(seen: &Mutex<VecDeque<String>>, session_id: &str) -> bool {
    let mut known = seen.lock().unwrap_or_else(PoisonError::into_inner);
    let fresh = !known.iter().any(|id| id == session_id);
    if fresh {
        known.push_back(session_id.to_owned());
    }
    if known.len() > MAX_SEEN_DESKTOP_SESSIONS {
        known.pop_front();
    }
    fresh
}


/// Takes the one slot; `None` when an order is in flight.
pub fn take_slot(slot: &Arc<AtomicBool>) -> Option<SlotGuard> {
    slot.compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_ok()
        .then(|| SlotGuard { slot: Arc::clone(slot) })
}


/// Judges nothing that waits: takes the slot, marks a repeated session id and queues the order; every refusal is logged by kind and sequence only.
pub fn admit_desktop(
    slot: &Arc<AtomicBool>,
    queue: &Sender<DesktopJob>,
    seen: &Mutex<VecDeque<String>>,
    command: Command,
) -> Result<(), ExecuteRefusal> {
    let kind = action_kind(&command.action);
    let sequence = command.sequence;
    let word = WORD_BUSY;
    let order = open_order(command, false).ok_or_else(|| {
        warn!(kind, sequence, "desktop command refused: not an open-desktop order");
        ExecuteRefusal::Invalid
    })?;
    let guard = take_slot(slot).ok_or_else(|| {
        warn!(kind, sequence, word, "desktop command refused: an order is running, command lost");
        ExecuteRefusal::Busy
    })?;
    let replayed = !first_sight(seen, &order.session_id);
    queue
        .try_send(DesktopJob {
            order: OpenOrder { replayed, ..order },
            guard,
        })
        .map_err(|_refused| {
            warn!(kind, sequence, word, "desktop command refused: the worker is gone, command lost");
            ExecuteRefusal::Busy
        })
}


/// The executor of `OpenDesktop`: it only admits and queues, so the channel task never waits for a prompt.
pub fn desktop_execute_fn(slot: Arc<AtomicBool>, queue: Sender<DesktopJob>, seen: Arc<Mutex<VecDeque<String>>>) -> Box<ExecuteFn<'static>> {
    Box::new(move |command| admit_desktop(&slot, &queue, &seen, command))
}


/// Refuses a claim the server would no longer accept: the reply may take `DESKTOP_REPLY_SECONDS` after the agent's clock reads `now`.
pub fn check_window(clock: fn() -> u64, expires_at: u64) -> Result<(), DesktopError> {
    let latest = expires_at.saturating_add(CONSENT_WINDOW_SECONDS);
    let needed = clock().saturating_add(DESKTOP_REPLY_SECONDS);
    if needed > latest {
        Err(DesktopError::Expired)
    } else {
        Ok(())
    }
}


/// The work's value, or `None` when the injected pause of `seconds` ends first (production: a real sleep).
pub async fn within<Output>(env: &DesktopEnv, seconds: u64, work: impl Future<Output = Output>) -> Option<Output> {
    tokio::select! {
        done = work => Some(done),
        () = (env.pause)(Duration::from_secs(seconds)) => None,
    }
}


/// Runs `work` on its own named thread under a deadline; a thread that cannot start, is lost or does not answer in time is a fault, logged by name only.
pub async fn on_thread<Output: Send + 'static>(
    env: &DesktopEnv,
    name: &'static str,
    seconds: u64,
    work: impl FnOnce() -> Output + Send + 'static,
) -> Result<Output, StepFault> {
    let started = start_on_thread(env.spawn, name, work).map_err(StepFault::Unavailable);
    let answer = match started {
        Ok(pending) => match within(env, seconds, pending).await {
            Some(Ok(output)) => Ok(output),
            Some(Err(failure)) => Err(StepFault::Unavailable(failure)),
            None => Err(StepFault::Timeout),
        },
        Err(fault) => Err(fault),
    };
    answer.inspect_err(|fault| warn!(name, ?fault, "a desktop step did not answer"))
}


/// The switch, read fresh through the judged open on its own thread.
pub async fn switch_enabled(env: &DesktopEnv) -> Result<(), DesktopError> {
    let (state_dir, open) = (env.state_dir.clone(), env.open);
    match on_thread(env, SWITCH_THREAD, SWITCH_DEADLINE_SECONDS, move || read_switch(&state_dir, open)).await {
        Ok(SwitchVerdict::Enabled) => Ok(()),
        Ok(SwitchVerdict::Disabled) => Err(DesktopError::Disabled),
        Ok(SwitchVerdict::Refused) | Err(_) => Err(DesktopError::SwitchRefused),
    }
}


/// The endpoint service state, read fresh: only `Running` is usable, a read that does not answer is `Unknown`.
pub async fn endpoint_active(env: &DesktopEnv) -> Result<(), DesktopError> {
    let read = env.service_read;
    match on_thread(env, ENDPOINT_THREAD, ENDPOINT_DEADLINE_SECONDS, move || endpoint_state(read)).await {
        Ok(EndpointState::Active) => Ok(()),
        Ok(other) => Err(DesktopError::Endpoint(other)),
        Err(_) => Err(DesktopError::Endpoint(EndpointState::Unknown)),
    }
}


/// The one user at the screen, whole, on its own thread.
pub async fn read_session(env: &DesktopEnv, read: ActiveSessionFn) -> Result<ActiveSession, DesktopError> {
    match on_thread(env, SESSION_THREAD, SESSION_DEADLINE_SECONDS, move || session_user(read)).await {
        Ok(found) => found.map_err(DesktopError::Session),
        Err(_) => Err(DesktopError::SessionStalled),
    }
}


/// The user at the screen is read again: the same session id and the same SID (never the account text), else the grant is burned.
pub async fn confirm_session(env: &DesktopEnv, before: &ActiveSession) -> Result<(), DesktopError> {
    let now = read_session(env, env.recheck).await?;
    if now.session_id == before.session_id && now.sid == before.sid {
        Ok(())
    } else {
        Err(DesktopError::SessionChanged)
    }
}


/// The consent: always asked; a grant is `Granted`, no answer is `NotRequired` (the server decides again against the signed rule), a refusal ends the order.
pub async fn ask(env: &DesktopEnv, order: &OpenOrder) -> Result<Consent, DesktopError> {
    let request = ConsentRequest {
        read: env.read,
        recheck: env.recheck,
        launch: env.launch,
        open: Arc::clone(&env.prompt_open),
        program: env.program.clone(),
        requester: order.requester.clone(),
        max_seconds: u64::from(order.max_seconds),
    };
    let pending = start_consent(env.spawn, request).map_err(DesktopError::WorkerUnavailable)?;
    match within(env, CONSENT_STEP_SECONDS, pending).await {
        Some(Ok(PromptAnswer::Granted)) => Ok(Consent::Granted),
        Some(Ok(PromptAnswer::Refused)) => Err(DesktopError::RefusedConsent),
        Some(Ok(PromptAnswer::Busy)) => Err(DesktopError::Busy),
        Some(Ok(PromptAnswer::Missing)) => Ok(Consent::NotRequired),
        Some(Err(failure)) => Err(DesktopError::WorkerUnavailable(failure)),
        None => {
            warn!("the consent prompt did not end in time");
            Ok(Consent::NotRequired)
        }
    }
}


/// The command keys read afresh through the judged open for this one claim; a failed read is refused, never cached.
pub fn load_keys(env: &DesktopEnv) -> Result<TrustedKeys, DesktopError> {
    (env.keys)(&env.keys_file).map_err(|error| {
        warn!("the command keys could not be read for a desktop claim");
        DesktopError::KeysUnreadable(error)
    })
}


/// The production keys read: the judged handle of `platform_readers`, never the plain loader.
pub fn judged_keys(path: &Path) -> Result<TrustedKeys, core_config::error::ConfigError> {
    (platform_readers().keys_loader)(path.to_path_buf(), Arc::default())()
}


/// The production claim: dial a fresh channel from the agent identity and claim over it.
pub fn claim_over_channel<'call>(channel: &'call DesktopChannel, call: &'call ClaimCall<'call>) -> ClaimFuture<'call> {
    Box::pin(async move {
        let connected = (channel.dial)().await?;
        let input = DesktopClaimInput {
            config: channel.config.as_ref(),
            keys: call.keys,
            fill: call.fill,
            sign: call.sign,
            clock: call.clock,
        };
        let order = DesktopOrder {
            key_id: call.key_id,
            session_id: call.session_id,
        };
        claim_desktop(connected, &input, &order, call.consent).await
    })
}


/// The whole dial and claim must end within `DESKTOP_REPLY_SECONDS`, the dial included.
pub async fn claim_grant(env: &DesktopEnv, order: &OpenOrder, keys: &TrustedKeys, consent: Consent) -> Result<DesktopGranted, DesktopError> {
    let channel = env.channel.as_ref().ok_or(DesktopError::NoChannel)?;
    let call = ClaimCall {
        keys,
        key_id: &order.key_id,
        session_id: &order.session_id,
        consent,
        fill: env.fill,
        sign: env.sign,
        clock: &env.clock,
    };
    within(env, DESKTOP_REPLY_SECONDS, (env.claim)(channel, &call))
        .await
        .ok_or_else(|| {
            warn!(seconds = DESKTOP_REPLY_SECONDS, "the desktop claim did not finish in time");
            DesktopError::Claim(ChannelError::CallTimedOut {
                seconds: DESKTOP_REPLY_SECONDS,
            })
        })?
        .map_err(DesktopError::Claim)
}


/// The secrets pass from the wiped `SecretString` pair into a wiped `Grant`; the one extra copy is the `String` that moves into the `Zeroizing`, wiped with it.
pub fn grant_of(granted: &DesktopGranted) -> Grant {
    Grant {
        device_token: granted.device_token.expose_secret().to_owned().into(),
        password: granted.password.expose_secret().to_owned().into(),
    }
}


/// Writes the handoff on its own thread under a deadline; a thread that was lost or timed out may still have written the file, so both are `handoff_timeout`.
pub async fn write_grant(env: &DesktopEnv, order: &OpenOrder, granted: DesktopGranted) -> Result<(), DesktopError> {
    let grant = grant_of(&granted);
    drop(granted);
    let (writer, directory, session) = (env.write, env.handoff_dir.clone(), order.session_id.clone());
    match on_thread(env, WRITE_THREAD, HANDOFF_DEADLINE_SECONDS, move || writer(&directory, &session, &grant)).await {
        Ok(written) => written.map_err(DesktopError::Handoff),
        Err(StepFault::Unavailable(failure @ BlockingError::Unavailable { .. })) => Err(DesktopError::WorkerUnavailable(failure)),
        Err(StepFault::Unavailable(BlockingError::Lost) | StepFault::Timeout) => Err(DesktopError::HandoffTimeout),
    }
}


/// The audit result of a word: the started, handed-off and expired-now words are successes.
pub fn outcome_of(word: &str) -> Outcome {
    if word == WORD_HANDED_OFF || word == WORD_STARTED || word == WORD_EXPIRED_NOW {
        Outcome::Success
    } else {
        Outcome::Failure
    }
}


/// One audit record of an order: the action, the result word, the filtered requester and the account SID, the session id as the target (a parameter named `session_id` is always stored redacted by core-redact); never a token, a password, a length or a hash.
pub fn desktop_entry(context: &ReloadContext, action: &str, order: &OpenOrder, sid: &str, word: &str) -> NewEntry {
    let base = reload_entry(context, outcome_of(word), [("result", word.to_owned()), ("reason", String::new())]);
    NewEntry {
        action: action.to_owned(),
        target: order.session_id.clone(),
        request_id: format!("{}-{}", action.replace('.', "-"), order.sequence),
        justification: None,
        parameters: [
            ("result", word.to_owned()),
            ("requester", requester_text(&order.requester)),
            ("sid", sid.to_owned()),
        ]
        .into_iter()
        .map(|(key, value)| (key.to_owned(), value))
        .collect(),
        ..base
    }
}


/// One audit record; a failed append is logged and reported, never ignored.
pub fn record(env: &DesktopEnv, action: &str, order: &OpenOrder, sid: &str, word: &str) -> bool {
    (env.append)(&env.audit, desktop_entry(&env.context, action, order, sid, word), &COMMAND_DECLARED_KEYS)
        .inspect_err(|failure| error!(%failure, word, "desktop audit failed"))
        .is_ok()
}


/// The switch, the replay flag, the endpoint service, the user at the screen and the claim window; the session on success.
pub async fn judge(env: &DesktopEnv, order: &OpenOrder) -> Result<ActiveSession, DesktopError> {
    if order.replayed {
        Err(DesktopError::Replayed)
    } else {
        switch_enabled(env).await?;
        endpoint_active(env).await?;
        let session = read_session(env, env.read).await?;
        check_window(env.clock, order.expires_at)?;
        Ok(session)
    }
}


/// Consent, the session and the window again, the write-ahead record, the keys, the claim, the switch and the session once more, then the write.
pub async fn hand_over(env: &DesktopEnv, order: &OpenOrder, session: &ActiveSession) -> Result<(), DesktopError> {
    let consent = ask(env, order).await?;
    confirm_session(env, session).await?;
    check_window(env.clock, order.expires_at)?;
    record(env, AUDIT_STARTED_ACTION, order, &session.sid, WORD_STARTED)
        .then_some(())
        .ok_or(DesktopError::AuditUnavailable)?;
    let keys = load_keys(env)?;
    let granted = claim_grant(env, order, &keys, consent).await?;
    switch_enabled(env).await?;
    confirm_session(env, session).await?;
    write_grant(env, order, granted).await
}


/// Starts the expiry on its own thread: a fresh wait of `HANDOFF_EXPIRY_SECONDS` that begins once the write has returned, then the expiry of the file.
pub fn start_expiry(
    env: &DesktopEnv,
    order: &OpenOrder,
) -> Result<impl Future<Output = Result<Result<Expiry, HandoffError>, BlockingError>> + Unpin + Send, BlockingError> {
    let (sleeper, expirer) = (env.sleep, env.expire);
    let (directory, session) = (env.handoff_dir.clone(), order.session_id.clone());
    start_on_thread(env.spawn, EXPIRE_THREAD, move || {
        sleeper(Duration::from_secs(HANDOFF_EXPIRY_SECONDS));
        expirer(&directory, &session)
    })
}


/// Removes the handoff of the order at once, on the calling thread; the result is audited with its word.
pub fn expire_now(env: &DesktopEnv, order: &OpenOrder, sid: &str) -> bool {
    let word = (env.expire)(&env.handoff_dir, &order.session_id).map_or_else(|failure| handoff_word(&failure), |_expiry| WORD_EXPIRED_NOW);
    record(env, AUDIT_EXPIRE_ACTION, order, sid, word)
}


/// Waits for the expiry thread under its deadline; a fault is audited with its word, a thread that did not run removes the file at once.
pub async fn settle_expiry(
    env: &DesktopEnv,
    order: &OpenOrder,
    sid: &str,
    pending: impl Future<Output = Result<Result<Expiry, HandoffError>, BlockingError>> + Unpin,
) {
    match within(env, HANDOFF_EXPIRY_SECONDS + HANDOFF_DEADLINE_SECONDS, pending).await {
        Some(Ok(Ok(_expiry))) => info!("the desktop handoff expiry ran"),
        Some(Ok(Err(failure))) => {
            record(env, AUDIT_EXPIRE_ACTION, order, sid, handoff_word(&failure));
        }
        Some(Err(failure)) => {
            error!(%failure, "the expiry thread was lost, the handoff is removed at once");
            expire_now(env, order, sid);
        }
        None => {
            error!("the handoff expiry did not finish in time");
            record(env, AUDIT_EXPIRE_ACTION, order, sid, WORD_HANDOFF_TIMEOUT);
        }
    }
}


/// The outcome record and the expiry: a file may exist after a write or a write that timed out, so the expiry starts at once; an audit that fails, or an expiry thread that did not start, removes the file now.
pub async fn finish(env: &DesktopEnv, order: &OpenOrder, sid: &str, result: Result<(), DesktopError>) {
    let word = result.as_ref().map_or_else(error_word, |()| WORD_HANDED_OFF);
    if matches!(result, Ok(()) | Err(DesktopError::HandoffTimeout)) {
        let started = start_expiry(env, order);
        let recorded = record(env, AUDIT_ACTION, order, sid, word);
        match started {
            Ok(pending) if recorded || result.is_err() => settle_expiry(env, order, sid, pending).await,
            Ok(_stopped) => {
                expire_now(env, order, sid);
            }
            Err(failure) => {
                error!(%failure, "the expiry thread did not start, the handoff is removed at once");
                expire_now(env, order, sid);
            }
        }
    } else {
        record(env, AUDIT_ACTION, order, sid, word);
    }
}


/// One order from the switch to the expiry; the slot is released when everything is settled.
pub async fn settle_desktop_order(env: &DesktopEnv, job: DesktopJob) {
    let DesktopJob { order, guard } = job;
    let sequence = order.sequence;
    let judged = judge(env, &order).await;
    let (sid, result) = match judged {
        Ok(session) => {
            let handed = hand_over(env, &order, &session).await;
            (session.sid, handed)
        }
        Err(refusal) => (NO_SID.to_owned(), Err(refusal)),
    };
    let word = result.as_ref().map_or_else(error_word, |()| WORD_HANDED_OFF);
    info!(sequence, word, "desktop order settled");
    finish(env, &order, &sid, result).await;
    drop(guard);
}


/// The worker: settles orders one at a time, ending when every sender is gone or after `max_polls` waits; returns the number settled.
pub async fn run_desktop_worker(mut jobs: Receiver<DesktopJob>, env: Arc<DesktopEnv>, max_polls: u64) -> u64 {
    let mut settled = 0;
    let mut polls = 0;
    let mut open = true;
    while open && polls < max_polls.min(MAX_ORDER_POLLS) {
        polls += 1;
        match jobs.recv().await {
            Some(job) => {
                Box::pin(settle_desktop_order(&env, job)).await;
                settled += 1;
            }
            None => open = false,
        }
    }
    settled
}


/// The claim channel from the agent file, built once; a failure is logged and every order is then refused `no_channel`.
pub fn desktop_channel(agent: &AgentFile) -> Option<DesktopChannel> {
    let address = agent
        .server
        .parse::<SocketAddr>()
        .inspect_err(|error| warn!(%error, "the desktop channel could not be prepared, orders will be refused"))
        .ok()?;
    let config = client_config_with(
        &ClientTlsPaths {
            certificate: agent.certificate.clone(),
            key: agent.key.clone(),
            platform_ca: agent.platform_ca.clone(),
        },
        &platform_readers(),
    )
    .inspect_err(|error| warn!(%error, "the desktop channel could not be prepared, orders will be refused"))
    .ok()?;
    Some(DesktopChannel {
        dial: dialer(address, Arc::clone(&config), agent.server_name.clone()),
        config,
    })
}


/// A blocking sleep on the calling thread.
pub fn blocking_sleep(delay: Duration) {
    std::thread::sleep(delay);
}


#[cfg(windows)]
pub const SESSION_FN: ActiveSessionFn = sys_windows::active_session::active_user_session;


#[cfg(windows)]
pub const LAUNCH_FN: LaunchFn = crate::desktop_consent::production_launch;


#[cfg(windows)]
pub const WRITE_FN: HandoffWriteFn = crate::desktop_handoff::write_handoff;


#[cfg(windows)]
pub const EXPIRE_FN: HandoffExpireFn = crate::desktop_handoff::expire_handoff;


/// Off Windows there is no user session: the lookup finds nobody.
#[cfg(not(windows))]
pub fn no_session() -> Result<ActiveSession, sys_windows::types::ActiveSessionError> {
    Err(sys_windows::types::ActiveSessionError::NoSession)
}


#[cfg(not(windows))]
pub const SESSION_FN: ActiveSessionFn = no_session;


/// Off Windows no helper can be launched.
#[cfg(not(windows))]
pub fn no_launch(
    _session_id: u32,
    _program: &str,
    _requester: &str,
    _minutes: u32,
    _wait: u32,
) -> Result<sys_windows::types::ConsentOutcome, sys_windows::types::ConsoleError> {
    Err(sys_windows::types::ConsoleError::AlreadyClosed)
}


#[cfg(not(windows))]
pub const LAUNCH_FN: LaunchFn = no_launch;


/// Off Windows no endpoint exists to read the file: the directory is absent.
#[cfg(not(windows))]
pub fn no_write(_directory: &Path, _session_id: &str, _grant: &Grant) -> Result<(), HandoffError> {
    Err(HandoffError::NoDirectory)
}


#[cfg(not(windows))]
pub const WRITE_FN: HandoffWriteFn = no_write;


/// Off Windows there is no file to expire.
#[cfg(not(windows))]
pub fn no_expire(_directory: &Path, _session_id: &str) -> Result<Expiry, HandoffError> {
    Err(HandoffError::NoDirectory)
}


#[cfg(not(windows))]
pub const EXPIRE_FN: HandoffExpireFn = no_expire;


/// The audit context of a command record for a tenant.
pub fn command_context_for(tenant: &str) -> ReloadContext {
    ReloadContext {
        actor_id: COMMAND_MODULE.to_owned(),
        tenant: tenant.to_owned(),
        module: COMMAND_MODULE.to_owned(),
        target: AUDIT_TARGET.to_owned(),
        origin: AUDIT_REQUEST.to_owned(),
    }
}


/// The audit context of a command record, built from the one `Started`.
pub fn command_context(started: &Started) -> ReloadContext {
    command_context_for(&started.agent.tenant)
}


/// The production environment of the desktop worker, built from the one `Started`: the judged opens, the audit opened at start and the channel built once.
pub fn production_desktop(started: &Started, state_dir: &Path, spawn: SpawnFn, pause: SessionPause) -> DesktopEnv {
    DesktopEnv {
        state_dir: state_dir.to_path_buf(),
        handoff_dir: PathBuf::from(HANDOFF_DIRECTORY),
        keys_file: started.agent.keys_file.clone(),
        audit: Arc::clone(&started.audit),
        append: append_declared::<File>,
        context: command_context(started),
        open: platform_openers().trusted,
        service_read: SERVICE_READ_FN,
        read: SESSION_FN,
        recheck: SESSION_FN,
        launch: LAUNCH_FN,
        program: crate::install::PROGRAM_PATH.to_owned(),
        prompt_open: Arc::new(AtomicBool::new(false)),
        spawn,
        pause,
        sleep: blocking_sleep,
        clock: now_seconds,
        fill: os_random,
        sign: sign_message,
        keys: judged_keys,
        channel: desktop_channel(&started.agent),
        claim: claim_over_channel,
        write: WRITE_FN,
        expire: EXPIRE_FN,
    }
}
