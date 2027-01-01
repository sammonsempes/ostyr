//! The desktop claim responder of the `remote_desktop` module: its start-only settings, its context and the NATS subscription that feeds `claim_loop`.
#![cfg(unix)]


use crate::commands::{now_seconds, sign_claim_reply};
use crate::commands_nats::{backoff_delay, connect_options, settings_of, NatsSettings, Publisher};
use crate::error::PlatformError;
use crate::merge::{
    SETTING_AGENT_CA_FILE, SETTING_MAX_CLAIMS, SETTING_RELAY_KEYS_FILE, SETTING_RELAY_KEY_ID, SETTING_RELAY_SEED_FILE, SETTING_REVOCATION_FILE,
};
use crate::remote_desktop::{store_fn, DesktopRuntime};
use crate::types::{OpenFuture, SessionFn, SessionFuture, SpawnFn};
use agent_channel::model::Revocations;
use agent_channel::revocation::open_revocation_engine;
use agent_command::desktop_claim::MAX_DESKTOP_CLAIM_BYTES;
use alerts::settings::module_audit;
use async_nats::{Client, Message, Subject};
use bytes::Bytes;
use command_issue::key::Role;
use core_api::server::listening_address;
use core_api::types::SharedListener;
use core_audit::error::AuditError;
use core_audit::log::append_declared;
use core_audit::model::Outcome;
use core_config::reload::{current_config, ReloadEngine};
use core_config::trusted_file::read_trusted_utf8;
use core_config::types::{SettingsMap, SharedAuditFn};
use core_pg::settings::PgSettings;
use ed25519_dalek::SigningKey;
use futures_util::future::ready;
use futures_util::{FutureExt, StreamExt};
use remote_desktop::api_model::{new_read_counts, ReadCounts};
use remote_desktop::claim_check::{parse_subject, trust_anchors};
use remote_desktop::claim_model::{
    ClaimContext, ClaimParts, ClaimPeer, Credentials, Incoming, Verification, CLAIM_REFUSED_ACTION, MAX_CLAIMS_IN_FLIGHT,
};
use remote_desktop::claim_responder::{claim_context, claim_entry, claim_loop, count_refusal};
use remote_desktop::cli::read_signing_key;
use remote_desktop::credentials::new_credentials;
use remote_desktop::keys::load_keys;
use remote_desktop::peer_map::resolve_peer;
use remote_desktop::sign::{memory_signer, os_random};
use remote_desktop::types::KeyWindow;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, TrustAnchor};
use siem_ingest::error::NatsError;
use siem_ingest::nats::{bounded, millis};
use std::error::Error;
use std::io;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use tokio::sync::{watch, Semaphore};
use tokio::task::JoinHandle;
use tokio::time::sleep;
use tracing::warn;


/// The one subscription: tenant and agent are the last two tokens, never a wider subject.
pub const CLAIM_SUBJECT: &str = "desktop.claim.*.*";


/// The audit parameters a claim record may carry.
pub const CLAIM_AUDIT_KEYS: [&str; 3] = ["agent", "reason", "session_id"];


pub const MAX_CLAIMS_CEILING: usize = 64;


pub const MAX_CA_FILE_BYTES: u64 = 65_536;


pub const MAX_CLAIM_SESSIONS: u32 = u32::MAX;


pub const WORD_NO_REPLY: &str = "no_reply";


pub const AUDIT_NOT_OPEN: &str = "the audit log is not open";


pub const WORD_NATS_DOWN: &str = "nats_down";


/// The start-only settings of the responder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimFiles {
    pub agent_ca: PathBuf,
    pub revocations: PathBuf,
    pub relay_seed: PathBuf,
    pub relay_key_id: String,
    pub relay_keys: PathBuf,
    pub max_in_flight: usize,
}


/// What the responder holds from start: the authority, the live revocation list, the relay signing key and the stores shared with the credentials route.
#[derive(Clone)]
pub struct ClaimSetup {
    pub anchors: Vec<TrustAnchor<'static>>,
    pub revocations: watch::Receiver<Revocations>,
    pub revocation_engine: Arc<ReloadEngine<Revocations>>,
    pub relay: Arc<SigningKey>,
    pub relay_key_id: String,
    pub relay_window: KeyWindow,
    pub max_in_flight: usize,
    pub credentials: Arc<Credentials>,
    pub reads: Arc<ReadCounts>,
}


/// The responder task; dropping it stops the subscription loop.
pub struct ClaimTask {
    pub handle: JoinHandle<()>,
}


impl Drop for ClaimTask {
    fn drop(&mut self) {
        self.handle.abort();
    }
}


/// `max_claims_in_flight` is optional (the crate's cap), at least 1 and at most `MAX_CLAIMS_CEILING`.
pub fn max_in_flight_of(settings: &SettingsMap) -> Result<usize, PlatformError> {
    settings.get(SETTING_MAX_CLAIMS).map_or(Ok(MAX_CLAIMS_IN_FLIGHT), |text| {
        text.parse::<usize>()
            .ok()
            .filter(|count| (1..=MAX_CLAIMS_CEILING).contains(count))
            .ok_or(PlatformError::InvalidRemoteDesktopSetting(SETTING_MAX_CLAIMS))
    })
}


pub fn claim_files_of(settings: &SettingsMap) -> Result<ClaimFiles, PlatformError> {
    let value_of = |key: &'static str| settings.get(key).ok_or(PlatformError::MissingRemoteDesktopSetting(key));
    Ok(ClaimFiles {
        agent_ca: PathBuf::from(value_of(SETTING_AGENT_CA_FILE)?),
        revocations: PathBuf::from(value_of(SETTING_REVOCATION_FILE)?),
        relay_seed: PathBuf::from(value_of(SETTING_RELAY_SEED_FILE)?),
        relay_key_id: value_of(SETTING_RELAY_KEY_ID)?.clone(),
        relay_keys: PathBuf::from(value_of(SETTING_RELAY_KEYS_FILE)?),
        max_in_flight: max_in_flight_of(settings)?,
    })
}


/// The agent authority: every certificate of the file becomes an anchor; a file with none is refused.
pub fn authority_of(files: &ClaimFiles) -> Result<Vec<TrustAnchor<'static>>, Box<dyn Error>> {
    let text = read_trusted_utf8(&files.agent_ca, MAX_CA_FILE_BYTES)?;
    let certificates = CertificateDer::pem_slice_iter(text.as_bytes()).collect::<Result<Vec<_>, _>>()?;
    if certificates.is_empty() {
        Err(PlatformError::InvalidRemoteDesktopSetting(SETTING_AGENT_CA_FILE).into())
    } else {
        Ok(trust_anchors(&certificates)?)
    }
}


/// The relay key's validity window, read from the relay keys file: the seed must be that file's key of this id, not revoked.
pub fn relay_window_of(files: &ClaimFiles, relay: &SigningKey) -> Result<KeyWindow, Box<dyn Error>> {
    let keys = load_keys(&files.relay_keys, None)?;
    keys.keys
        .get(&files.relay_key_id)
        .filter(|entry| !entry.revoked && entry.public_key == relay.verifying_key())
        .map(|entry| (entry.not_before, entry.not_after))
        .ok_or_else(|| PlatformError::InvalidRemoteDesktopSetting(SETTING_RELAY_KEY_ID).into())
}


pub fn open_claim_setup(files: &ClaimFiles, tenant: &str, module: &str, listener: &SharedListener) -> Result<ClaimSetup, Box<dyn Error>> {
    let anchors = authority_of(files)?;
    let relay = read_signing_key(&files.relay_seed)?;
    let relay_window = relay_window_of(files, &relay)?;
    let (engine, revocations) = open_revocation_engine(
        files.revocations.clone(),
        module_audit(listener.clone()),
        crate::traces::context_of(tenant, module, &files.revocations),
    )?;
    Ok(ClaimSetup {
        anchors,
        revocations,
        revocation_engine: Arc::new(engine),
        relay: Arc::new(relay),
        relay_key_id: files.relay_key_id.clone(),
        relay_window,
        max_in_flight: files.max_in_flight,
        credentials: Arc::new(new_credentials()),
        reads: Arc::new(new_read_counts()),
    })
}


/// The claim audit append: the process audit log with the claim record's declared keys; none until the log is open.
pub fn claim_audit(listener: SharedListener) -> Box<SharedAuditFn> {
    Box::new(move |entry| match listener.state.get() {
        Some(state) => append_declared(&state.audit, entry, &CLAIM_AUDIT_KEYS),
        None => Err(AuditError::Io(io::Error::other(AUDIT_NOT_OPEN))),
    })
}


/// The responder's context: the module's own store lease, the live peer map, the desktop pair as the reply signer (checked against the keys in force at each reply) and the shared credential store.
pub fn claim_context_of(runtime: &DesktopRuntime, engine: &Arc<ReloadEngine<PgSettings>>, permits: &Arc<Semaphore>) -> ClaimContext {
    let setup = &runtime.claims;
    let store = store_fn(engine, permits);
    let peers = Arc::clone(&runtime.peers);
    let (signing_pair, keys) = (Arc::clone(&runtime.pair), Arc::clone(&runtime.commands.keys));
    let mut context = claim_context(ClaimParts {
        verification: Verification {
            anchors: setup.anchors.clone(),
            revocations: setup.revocations.clone(),
        },
        store: Box::new(move |scope, statement| store(scope, statement)),
        peers: Box::new(move |tenant, asset| {
            resolve_peer(&current_config(&peers), tenant, asset).map(|entry| ClaimPeer {
                agent_id: entry.agent_id,
                peer: entry.peer,
            })
        }),
        audit: claim_audit(runtime.listener.clone()),
        credentials: Arc::clone(&setup.credentials),
        reply_signer: Box::new(move |message| sign_claim_reply(&current_config(&keys), &signing_pair.load(), now_seconds(), Role::Desktop, message)),
        reply_key_id: runtime.pair.load().key_id.clone(),
        relay_signer: memory_signer(setup.relay.as_ref().clone()),
        relay_key_id: setup.relay_key_id.clone(),
        relay_window: setup.relay_window,
        fill: os_random,
        now: now_seconds,
    });
    context.permits = Semaphore::new(setup.max_in_flight);
    context
}


/// A request with no reply subject is refused before the responder sees it: counted and audited, the row and the store untouched.
pub fn with_reply(context: &ClaimContext, message: Message) -> Option<(Message, Subject)> {
    match message.reply.clone() {
        Some(reply) => Some((message, reply)),
        None => {
            count_refusal(context, WORD_NO_REPLY);
            if let Ok(subject) = parse_subject(message.subject.as_str()) {
                let entry = claim_entry(&subject, None, CLAIM_REFUSED_ACTION, Outcome::Denied, WORD_NO_REPLY);
                if let Err(error) = (context.audit)(entry) {
                    let reason = error.to_string();
                    warn!(reason = reason.as_str(), "no reply refusal audit failed");
                }
            }
            None
        }
    }
}


/// One request of the subscription: the payload is cut one byte past the claim limit (so the size check still refuses it) and the reply goes to the request's reply subject.
pub fn incoming_of(client: &Client, message: Message, reply: Subject) -> Incoming {
    let sender = client.clone();
    let kept = message.payload.len().min(MAX_DESKTOP_CLAIM_BYTES + 1);
    Incoming {
        subject: message.subject.to_string(),
        payload: message.payload.slice(..kept).to_vec(),
        respond: Box::new(move |bytes| {
            Box::pin(async move {
                sender.publish(reply, Bytes::from(bytes)).await?;
                Ok(())
            })
        }),
    }
}


/// One connection and subscription, served until the stream ends.
pub async fn claim_session(context: &ClaimContext, settings: &Arc<NatsSettings>) -> Result<(), NatsError> {
    let options = connect_options(settings, Arc::new(AtomicBool::new(false)))?;
    let limit = millis(settings.connect_timeout_ms);
    let client = bounded(limit, options.connect(settings.url.as_str())).await?;
    let subscriber = bounded(limit, client.subscribe(CLAIM_SUBJECT)).await?;
    claim_loop(
        context,
        subscriber.filter_map(|message| ready(with_reply(context, message).map(|(held, reply)| incoming_of(&client, held, reply)))),
    )
    .map(Ok)
    .await
}


pub fn session_of(context: Arc<ClaimContext>, settings: Arc<NatsSettings>) -> SessionFuture {
    Box::pin(async move { claim_session(&context, &settings).await })
}


/// Reconnects with the commands module's backoff after every ended or failed session, so a dead server never makes the loop spin.
pub async fn run_claims(context: Arc<ClaimContext>, publisher: Arc<Publisher>, session: SessionFn, max_sessions: u32) {
    let mut failures: u32 = 0;
    for _session in 0..max_sessions {
        let settings = settings_of(&publisher);
        failures = match session(Arc::clone(&context), Arc::clone(&settings)).await {
            Ok(()) => 1,
            Err(error) => {
                warn!(%error, "the desktop claim subscription failed, backing off");
                count_refusal(&context, WORD_NATS_DOWN);
                failures.saturating_add(1)
            }
        };
        sleep(backoff_delay(&settings, failures)).await;
    }
}


pub fn spawn_claims(context: Arc<ClaimContext>, publisher: Arc<Publisher>) -> ClaimTask {
    ClaimTask {
        handle: tokio::spawn(run_claims(context, publisher, session_of, MAX_CLAIM_SESSIONS)),
    }
}


/// The start of the responder, held until the audit log is open; dropping it stops the wait or the responder.
pub struct ClaimStart {
    pub handle: JoinHandle<ClaimTask>,
}


impl Drop for ClaimStart {
    fn drop(&mut self) {
        self.handle.abort();
    }
}


/// Resolves once the server is up, which is after the audit log is open: a claim can then never commit and fail its audit.
pub fn wait_open(listener: SharedListener) -> OpenFuture {
    Box::pin(async move {
        listening_address(&listener).await;
    })
}


/// The responder is spawned only after `open` resolves.
pub async fn spawn_when_open(open: OpenFuture, context: Arc<ClaimContext>, publisher: Arc<Publisher>, spawn: SpawnFn) -> ClaimTask {
    open.await;
    spawn(context, publisher)
}


/// The production entry `serve::run` calls once the module is mounted: the responder starts after the audit log opens.
pub fn start_claims_when_open(
    runtime: &DesktopRuntime,
    engine: &Arc<ReloadEngine<PgSettings>>,
    permits: &Arc<Semaphore>,
    listener: SharedListener,
) -> ClaimStart {
    ClaimStart {
        handle: tokio::spawn(spawn_when_open(
            wait_open(listener),
            Arc::new(claim_context_of(runtime, engine, permits)),
            Arc::clone(&runtime.commands.publisher),
            spawn_claims,
        )),
    }
}


/// The production entry without the wait: the responder starts at once, without waiting for the audit log.
pub fn start_claims(runtime: &DesktopRuntime, engine: &Arc<ReloadEngine<PgSettings>>, permits: &Arc<Semaphore>) -> ClaimTask {
    spawn_claims(
        Arc::new(claim_context_of(runtime, engine, permits)),
        Arc::clone(&runtime.commands.publisher),
    )
}
