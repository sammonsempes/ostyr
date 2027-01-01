//! The shell claim responder of the `remote_shell` module: its start-only files, its context and the NATS subscription that feeds `claim_loop`.
#![cfg(unix)]


use crate::commands::{now_seconds, sign_claim_reply};
use crate::commands_nats::{backoff_delay, connect_options, settings_of, NatsSettings, Publisher};
use crate::desktop_claim::{wait_open, ClaimStart, ClaimTask, AUDIT_NOT_OPEN, MAX_CA_FILE_BYTES};
use crate::error::PlatformError;
use crate::merge::{SETTING_SHELL_AGENT_CA_FILE, SETTING_SHELL_REVOCATION_FILE};
use crate::shell_open::ShellOpenRuntime;
use crate::traces::context_of;
use crate::types::{OpenFuture, SessionFuture, ShellSessionFn, ShellSpawnFn};
use agent_channel::model::Revocations;
use agent_channel::revocation::open_revocation_engine;
use agent_command::shell_claim::MAX_SHELL_CLAIM_BYTES;
use agent_command::sign::os_random;
use alerts::settings::module_audit;
use async_nats::{Client, Message, Subject as ReplySubject};
use bytes::Bytes;
use command_issue::key::Role;
use core_api::types::SharedListener;
use core_audit::error::AuditError;
use core_audit::log::append_declared;
use core_audit::model::Outcome;
use core_config::reload::{current_config, ReloadEngine};
use core_config::trusted_file::read_trusted_utf8;
use core_config::types::{SettingsMap, SharedAuditFn};
use core_pg::settings::PgSettings;
use futures_util::future::ready;
use futures_util::{FutureExt, StreamExt};
use remote_shell::backend::pg_store_fn;
use remote_shell::claim_check::{parse_subject, trust_anchors};
use remote_shell::claim_model::{ClaimContext, ClaimParts, Incoming, SecretStore, Verification, COUNT_REFUSED};
use remote_shell::claim_responder::{claim_context, claim_entry, claim_loop, count};
use remote_shell::types::{RespondFn, RespondFuture};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, TrustAnchor};
use siem_ingest::error::NatsError;
use siem_ingest::nats::{bounded, millis};
use std::error::Error;
use std::io;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{watch, Semaphore};
use tokio::time::{sleep, timeout};
use tracing::warn;


/// The one subscription: tenant and agent are the last two tokens, never a wider subject.
pub const SHELL_CLAIM_SUBJECT: &str = "shell.claim.*.*";


/// The audit parameters a shell claim record may carry.
pub const SHELL_CLAIM_AUDIT_KEYS: [&str; 3] = ["agent", "reason", "shell_id"];


/// The reply publish is cut here, so a stuck connection holds a claim permit for the claim deadline plus this at most.
pub const SHELL_REPLY_PUBLISH_MS: u64 = 2_000;


/// Messages the subscription may hold; the async-nats default is 65 536, each up to the server's `max_payload`.
pub const SHELL_SUBSCRIPTION_CAPACITY: usize = 64;


pub const MAX_SHELL_CLAIM_SESSIONS: u32 = u32::MAX;


pub const WORD_NO_REPLY: &str = "shell_claims_no_reply";


pub const WORD_NATS_DOWN: &str = "shell_claims_nats_down";


/// The two start-only files of the responder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShellClaimFiles {
    pub agent_ca: PathBuf,
    pub revocations: PathBuf,
}


/// What the responder holds from start: the authority, the live revocation list and the one secret store.
#[derive(Clone)]
pub struct ShellClaimSetup {
    pub anchors: Vec<TrustAnchor<'static>>,
    pub revocations: watch::Receiver<Revocations>,
    pub revocation_engine: Arc<ReloadEngine<Revocations>>,
    pub secrets: Arc<SecretStore>,
}


/// The handle the terminal bridge takes secrets through: the same store the responder fills.
pub struct TerminalSecrets(pub Arc<SecretStore>);


pub fn shell_claim_files_of(settings: &SettingsMap) -> Result<ShellClaimFiles, PlatformError> {
    let value_of = |key: &'static str| settings.get(key).ok_or(PlatformError::MissingShellSetting(key));
    Ok(ShellClaimFiles {
        agent_ca: PathBuf::from(value_of(SETTING_SHELL_AGENT_CA_FILE)?),
        revocations: PathBuf::from(value_of(SETTING_SHELL_REVOCATION_FILE)?),
    })
}


/// The agent authority: every certificate of the file becomes an anchor; a file with none is refused.
pub fn authority_of(files: &ShellClaimFiles) -> Result<Vec<TrustAnchor<'static>>, Box<dyn Error>> {
    let text = read_trusted_utf8(&files.agent_ca, MAX_CA_FILE_BYTES)?;
    let certificates = CertificateDer::pem_slice_iter(text.as_bytes()).collect::<Result<Vec<_>, _>>()?;
    if certificates.is_empty() {
        Err(PlatformError::InvalidShellSetting(SETTING_SHELL_AGENT_CA_FILE).into())
    } else {
        Ok(trust_anchors(&certificates)?)
    }
}


pub fn open_claim_setup(files: &ShellClaimFiles, tenant: &str, module: &str, listener: &SharedListener) -> Result<ShellClaimSetup, Box<dyn Error>> {
    let anchors = authority_of(files)?;
    let (engine, revocations) = open_revocation_engine(
        files.revocations.clone(),
        module_audit(listener.clone()),
        context_of(tenant, module, &files.revocations),
    )?;
    Ok(ShellClaimSetup {
        anchors,
        revocations,
        revocation_engine: Arc::new(engine),
        secrets: Arc::new(SecretStore::default()),
    })
}


/// The terminal bridge's handle on the one secret store of the process.
pub fn terminal_secrets(runtime: &ShellOpenRuntime) -> TerminalSecrets {
    TerminalSecrets(Arc::clone(&runtime.claims.secrets))
}


/// The claim audit append: the process audit log with the shell claim's declared keys; none until the log is open.
pub fn shell_claim_audit(listener: SharedListener) -> Box<SharedAuditFn> {
    Box::new(move |entry| match listener.state.get() {
        Some(state) => append_declared(&state.audit, entry, &SHELL_CLAIM_AUDIT_KEYS),
        None => Err(AuditError::Io(io::Error::other(AUDIT_NOT_OPEN))),
    })
}


/// The responder's context: one snapshot of the shell pair gives both the reply key id and the reply signer, checked against the keys in force at each reply; the fill is the OS random source.
pub fn shell_claim_context_of(runtime: &ShellOpenRuntime, engine: &Arc<ReloadEngine<PgSettings>>, permits: &Arc<Semaphore>) -> ClaimContext {
    let setup = &runtime.claims;
    let pair = current_config(&runtime.shell);
    let (signing_pair, keys) = (Arc::clone(&pair), Arc::clone(&runtime.commands.keys));
    claim_context(ClaimParts {
        verification: Verification {
            anchors: setup.anchors.clone(),
            revocations: setup.revocations.clone(),
        },
        store: pg_store_fn(engine, permits),
        audit: shell_claim_audit(runtime.listener.clone()),
        secrets: Arc::clone(&setup.secrets),
        reply_signer: Box::new(move |message| sign_claim_reply(&current_config(&keys), &signing_pair, now_seconds(), Role::Shell, message)),
        reply_key_id: pair.key_id.clone(),
        fill: os_random,
        now: now_seconds,
    })
}


/// A request with no reply subject is refused before the responder sees it: counted and audited, the row and the store untouched.
pub fn with_reply(context: &ClaimContext, message: Message) -> Option<(Message, ReplySubject)> {
    match message.reply.clone() {
        Some(reply) => Some((message, reply)),
        None => {
            count(context, COUNT_REFUSED);
            count(context, WORD_NO_REPLY);
            if let Ok(subject) = parse_subject(message.subject.as_str()) {
                let entry = claim_entry(&subject, None, Outcome::Denied, WORD_NO_REPLY);
                if let Err(error) = (context.audit)(entry) {
                    let reason = error.to_string();
                    warn!(reason = reason.as_str(), "no reply refusal audit failed");
                }
            }
            None
        }
    }
}


/// The publish cut at `limit`: a reply that is not out by then is an error, never a wait.
pub async fn publish_bounded(publish: RespondFuture, limit: Duration) -> Result<(), agent_command::types::BoxError> {
    match timeout(limit, publish).await {
        Ok(done) => done,
        Err(elapsed) => Err(Box::new(elapsed)),
    }
}


pub fn bounded_respond(publish: RespondFn, limit: Duration) -> RespondFn {
    Box::new(move |bytes| Box::pin(publish_bounded(publish(bytes), limit)))
}


/// The reply of a request on its own reply subject.
pub fn nats_respond(client: &Client, reply: ReplySubject) -> RespondFn {
    let sender = client.clone();
    Box::new(move |bytes| {
        Box::pin(async move {
            sender.publish(reply, Bytes::from(bytes)).await?;
            Ok(())
        })
    })
}


/// One request: the payload is cut one byte past the claim limit (so the size check still refuses it) and the reply publish is bounded.
pub fn incoming_of(client: &Client, message: Message, reply: ReplySubject) -> Incoming {
    let kept = message.payload.len().min(MAX_SHELL_CLAIM_BYTES + 1);
    Incoming {
        subject: message.subject.to_string(),
        payload: message.payload.slice(..kept).to_vec(),
        respond: bounded_respond(nats_respond(client, reply), Duration::from_millis(SHELL_REPLY_PUBLISH_MS)),
    }
}


/// One connection and subscription, served until the stream ends.
pub async fn shell_claim_session(context: &ClaimContext, settings: &Arc<NatsSettings>) -> Result<(), NatsError> {
    let options = connect_options(settings, Arc::new(AtomicBool::new(false)))?.subscription_capacity(SHELL_SUBSCRIPTION_CAPACITY);
    let limit = millis(settings.connect_timeout_ms);
    let client = bounded(limit, options.connect(settings.url.as_str())).await?;
    let subscriber = bounded(limit, client.subscribe(SHELL_CLAIM_SUBJECT)).await?;
    claim_loop(
        context,
        subscriber.filter_map(|message| ready(with_reply(context, message).map(|(held, reply)| incoming_of(&client, held, reply)))),
    )
    .map(Ok)
    .await
}


pub fn session_of(context: Arc<ClaimContext>, settings: Arc<NatsSettings>) -> SessionFuture {
    Box::pin(async move { shell_claim_session(&context, &settings).await })
}


/// Reconnects with the commands module's backoff after every ended or failed session, so a dead server never makes the loop spin.
pub async fn run_shell_claims(context: Arc<ClaimContext>, publisher: Arc<Publisher>, session: ShellSessionFn, max_sessions: u32) {
    let mut failures: u32 = 0;
    for _session in 0..max_sessions {
        let settings = settings_of(&publisher);
        failures = match session(Arc::clone(&context), Arc::clone(&settings)).await {
            Ok(()) => 1,
            Err(error) => {
                warn!(%error, "the shell claim subscription failed, backing off");
                count(&context, COUNT_REFUSED);
                count(&context, WORD_NATS_DOWN);
                failures.saturating_add(1)
            }
        };
        sleep(backoff_delay(&settings, failures)).await;
    }
}


pub fn spawn_shell_claims(context: Arc<ClaimContext>, publisher: Arc<Publisher>) -> ClaimTask {
    ClaimTask {
        handle: tokio::spawn(run_shell_claims(context, publisher, session_of, MAX_SHELL_CLAIM_SESSIONS)),
    }
}


/// The responder is spawned only after `open` resolves.
pub async fn spawn_when_open(open: OpenFuture, context: Arc<ClaimContext>, publisher: Arc<Publisher>, spawn: ShellSpawnFn) -> ClaimTask {
    open.await;
    spawn(context, publisher)
}


/// The production entry `serve::run` calls once the route is mounted: the responder starts after the audit log opens, so a claim never commits and fails its audit.
pub fn start_shell_claims_when_open(
    runtime: &ShellOpenRuntime,
    engine: &Arc<ReloadEngine<PgSettings>>,
    permits: &Arc<Semaphore>,
    listener: SharedListener,
) -> ClaimStart {
    ClaimStart {
        handle: tokio::spawn(spawn_when_open(
            wait_open(listener),
            Arc::new(shell_claim_context_of(runtime, engine, permits)),
            Arc::clone(&runtime.commands.publisher),
            spawn_shell_claims,
        )),
    }
}
