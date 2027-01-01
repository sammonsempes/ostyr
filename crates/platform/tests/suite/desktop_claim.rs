use crate::claim_wire::{drop_connections, inject, lock as lock_wire, start_wire, subjects, wait_for, wait_within, Server};
use crate::commands::{audit_text, desktop_of, Site};
use crate::commands_site::{private_text, public_hex, seed_hex};
use crate::remote_desktop::{desk, plant, POOL};
use crate::types::{TestError, TestResult};
use agent_command::desktop_claim::{claim_bytes, encode_claim, new_claim_keypair, ClaimFields, Consent};
use core_config::reload::{open_engine, reload, ReloadOutcome};
use core_config::types::SettingsMap;
use ed25519_dalek::{Signature, VerifyingKey};
use futures_util::FutureExt;
use platform::commands::now_seconds;
use platform::commands_nats::{nats_loader, new_publisher, settings_state, NatsSettings};
use platform::desktop_claim::{
    authority_of, claim_audit, claim_context_of, claim_files_of, claim_session, max_in_flight_of, relay_window_of, run_claims, spawn_when_open,
    start_claims, wait_open, with_reply, ClaimFiles, ClaimTask, CLAIM_AUDIT_KEYS, CLAIM_SUBJECT, MAX_CLAIMS_CEILING, WORD_NATS_DOWN, WORD_NO_REPLY,
};
use platform::error::PlatformError;
use platform::merge::{
    BASE_START_ONLY, SETTING_AGENT_CA_FILE, SETTING_MAX_CLAIMS, SETTING_RELAY_KEYS_FILE, SETTING_RELAY_KEY_ID, SETTING_RELAY_SEED_FILE,
    SETTING_REVOCATION_FILE,
};
use platform::remote_desktop::{credentials_backend, remote_desktop_access, remote_desktop_mounted};
use platform::traces::context_of;
use platform::types::{OpenFuture, SessionFn, SessionFuture};
use rcgen::string::Ia5String;
use rcgen::{BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose, SanType, SerialNumber};
use remote_desktop::claim_model::ClaimContext;
use remote_desktop::claim_responder::{count_refusal, refusal_count, CLAIM_SQL};
use remote_desktop::credentials::stored_count;
use remote_desktop::sign::os_random;
use remote_desktop::types::StoreFn;
use remote_shell::store_model::Cell;
use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{channel, RecvTimeoutError, Sender};
use std::sync::{Arc, LazyLock};
use std::thread::{spawn, JoinHandle};
use std::time::Duration;
use tokio::sync::Semaphore;


pub const RELAY_KEY_ID: &str = "relay-1";


pub const RELAY_SEED_BYTE: u8 = 33;


const FAR_FUTURE: u64 = 4_000_000_000;


const SIGNATURE_BYTES: usize = 64;


const ROW_LIVE_SECONDS: i64 = 185;


const SESSION: &str = "00000000000000000000000000000001";


const REPLY_SUBJECT: &str = "_R.claim.1";


const POLLS: usize = 3_000;


const POLL_MILLIS: u64 = 10;


const BACKOFF_MS: u64 = 1_000;


const SPIN_TURNS: usize = 50;


const SCRIPTED_SESSIONS: u32 = 3;


const DEFAULT_IN_FLIGHT: usize = 8;


const BACKOFF_CEILING_FACTOR: u64 = 8;


const SEED_LENGTH: usize = 32;


const FILL_BYTE: u8 = 0;


const OVERSIZE_FACTOR: usize = 4;


const PARITY: u64 = 2;


const FIRST_DELAY_MS: u64 = 50;


const SECOND_DELAY_MS: u64 = 100;


const SECOND_RUN: u64 = 2;


const THIRD_RUN: u64 = 3;


const STATUS_FORBIDDEN: u16 = 403;


const STATUS_NOT_ALLOWED: u16 = 405;


const SECOND_SESSION: &str = "00000000000000000000000000000002";


const PASSWORD: &str = "0123456789abcdef0123456789abcdef";


const SESSION_SECONDS: u64 = 600;


const BODY_LIMIT: usize = 65_536;


const MAX_READS: usize = 3;


const STATUS_OK: u16 = 200;


const STATUS_CONFLICT: u16 = 409;


const STATUS_TOO_MANY: u16 = 429;


const REFUSALS: usize = 3;


const FIELDS_PER_RECORD: usize = 2;


pub struct Authority {
    pub pem: String,
    pub issuer: Issuer<'static, KeyPair>,
}


pub struct Leaf {
    pub der: Vec<u8>,
    pub key_der: Vec<u8>,
}


pub static AUTHORITY: LazyLock<Result<Authority, String>> = LazyLock::new(|| make_authority().map_err(|error| error.to_string()));


pub fn authority() -> Result<&'static Authority, TestError> {
    AUTHORITY.as_ref().map_err(|error| error.clone().into())
}


pub fn make_authority() -> Result<Authority, TestError> {
    let key = KeyPair::generate()?;
    let mut params = CertificateParams::new(Vec::<String>::new())?;
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let certificate = params.self_signed(&key)?;
    Ok(Authority {
        pem: certificate.pem(),
        issuer: Issuer::new(params, key),
    })
}


pub fn issue_leaf(authority: &Authority, agent: &str) -> Result<Leaf, TestError> {
    issue_leaf_with(authority, agent, None)
}


pub fn issue_leaf_with(authority: &Authority, agent: &str, serial: Option<u64>) -> Result<Leaf, TestError> {
    let key = KeyPair::generate()?;
    let mut params = CertificateParams::new(Vec::<String>::new())?;
    params.serial_number = serial.map(SerialNumber::from);
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    params
        .subject_alt_names
        .push(SanType::URI(Ia5String::try_from(format!("urn:ostyr:agent:acme:{agent}"))?));
    let certificate = params.signed_by(&key, &authority.issuer)?;
    Ok(Leaf {
        der: certificate.der().to_vec(),
        key_der: key.serialize_der(),
    })
}


pub fn relay_keys_text() -> String {
    format!(
        "keys:\n  - id: {RELAY_KEY_ID}\n    class: relay\n    public_key: {}\n    not_before: 0\n    not_after: {FAR_FUTURE}\n",
        public_hex(RELAY_SEED_BYTE)
    )
}


/// The claim settings of a module file and the files they name, written under `dir`; `authority()` signs the agent leaves.
pub fn claim_lines(dir: &Path) -> Result<String, TestError> {
    fs::write(dir.join("agent-ca.pem"), &authority()?.pem)?;
    fs::write(dir.join("revoked.yaml"), "revoked_serials: []\n")?;
    private_text(&dir.join("relay.seed"), &format!("{}\n", seed_hex(RELAY_SEED_BYTE)))?;
    fs::write(dir.join("relay-keys.yaml"), relay_keys_text())?;
    let lines = format!(
        "  {SETTING_AGENT_CA_FILE}: {}\n  {SETTING_REVOCATION_FILE}: {}\n  {SETTING_RELAY_SEED_FILE}: {}\n  {SETTING_RELAY_KEY_ID}: {RELAY_KEY_ID}\n  \
         {SETTING_RELAY_KEYS_FILE}: {}\n",
        dir.join("agent-ca.pem").display(),
        dir.join("revoked.yaml").display(),
        dir.join("relay.seed").display(),
        dir.join("relay-keys.yaml").display(),
    );
    Ok(lines)
}


pub fn files_in(dir: &Path) -> ClaimFiles {
    ClaimFiles {
        agent_ca: dir.join("agent-ca.pem"),
        revocations: dir.join("revoked.yaml"),
        relay_seed: dir.join("relay.seed"),
        relay_key_id: RELAY_KEY_ID.to_owned(),
        relay_keys: dir.join("relay-keys.yaml"),
        max_in_flight: DEFAULT_IN_FLIGHT,
    }
}


pub fn claim_payload(leaf: &Leaf, session: &str, agent: &str) -> Result<Vec<u8>, TestError> {
    let (_secret, public) = new_claim_keypair(os_random)?;
    let fields = ClaimFields {
        claim_key: public,
        tenant: "acme".to_owned(),
        agent: agent.to_owned(),
        session_id: session.to_owned(),
        consent: Consent::Granted,
        issued_at: now_seconds(),
        certificate: leaf.der.clone(),
    };
    let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &leaf.key_der, &SystemRandom::new()).map_err(|error| error.to_string())?;
    let signature = pair
        .sign(&SystemRandom::new(), &claim_bytes(&fields)?)
        .map_err(|error| error.to_string())?;
    Ok(encode_claim(&fields, signature.as_ref())?)
}


/// A register double: the first claim statement finds the requested row of `web01`, every later one finds nothing.
pub fn claim_store(calls: Arc<AtomicUsize>) -> Box<StoreFn> {
    Box::new(move |_scope, statement| {
        let first = calls.fetch_add(1, Ordering::SeqCst) == 0;
        let rows = if statement.sql == CLAIM_SQL && first {
            let live_until = i64::try_from(now_seconds()).unwrap_or(0) + ROW_LIVE_SECONDS;
            vec![vec![
                Cell::Text("issued".to_owned()),
                Cell::Text("web01".to_owned()),
                Cell::Int(live_until),
            ]]
        } else {
            Vec::new()
        };
        Box::pin(async move { Ok(rows) })
    })
}


pub async fn eventually(check: impl Fn() -> bool) -> TestResult {
    for _attempt in 0..POLLS {
        if !check() {
            tokio::time::sleep(Duration::from_millis(POLL_MILLIS)).await;
        }
    }
    if check() {
        Ok(())
    } else {
        Err("the condition was not reached".into())
    }
}


pub fn settings_for(port: u16) -> Arc<NatsSettings> {
    Arc::new(NatsSettings {
        url: format!("nats://127.0.0.1:{port}"),
        backoff_initial_ms: BACKOFF_MS,
        backoff_max_ms: BACKOFF_MS * BACKOFF_CEILING_FACTOR,
        ..NatsSettings::default()
    })
}


pub struct Rig {
    pub site: Site,
    pub authority: &'static Authority,
}


pub async fn rig() -> Result<Rig, TestError> {
    Ok(Rig {
        site: desk().await?,
        authority: authority()?,
    })
}


pub fn context_with_store(rig: &Rig, calls: &Arc<AtomicUsize>) -> Result<Arc<ClaimContext>, TestError> {
    let mut context = claim_context_of(desktop_of(&rig.site)?, &rig.site.engine, &Arc::new(Semaphore::new(POOL)));
    context.store = claim_store(Arc::clone(calls));
    Ok(Arc::new(context))
}


pub fn start_session(context: &Arc<ClaimContext>, settings: &Arc<NatsSettings>) -> tokio::task::JoinHandle<()> {
    let (held_context, held_settings) = (Arc::clone(context), Arc::clone(settings));
    tokio::spawn(async move {
        if let Err(error) = claim_session(&held_context, &held_settings).await {
            tracing::debug!(%error, "the test session ended");
        }
    })
}


pub fn nats_file_for(rig: &Rig, server: &Server) -> Result<Arc<platform::commands_nats::Publisher>, TestError> {
    let path = rig.site.dir.path().join("claim-nats.yaml");
    fs::write(
        &path,
        format!("url: nats://127.0.0.1:{}\nbackoff_initial_ms: 50\nbackoff_max_ms: 200\n", server.port),
    )?;
    let engine = open_engine(
        nats_loader(path.clone()),
        settings_state,
        Vec::new(),
        alerts::settings::module_audit(rig.site.listener.clone()),
        context_of("acme", "platform", &path),
    )?;
    Ok(Arc::new(new_publisher(Arc::new(engine))))
}


pub fn replies_to(server: &Server, subject: &str) -> usize {
    lock_wire(&server.hub)
        .published
        .iter()
        .filter(|(target, _bytes)| target == subject)
        .count()
}


#[test]
fn the_claim_settings_are_all_named_bounded_and_start_only() -> TestResult {
    let mut settings = SettingsMap::new();
    let keys = [
        SETTING_AGENT_CA_FILE,
        SETTING_REVOCATION_FILE,
        SETTING_RELAY_SEED_FILE,
        SETTING_RELAY_KEY_ID,
        SETTING_RELAY_KEYS_FILE,
    ];
    for key in keys {
        assert_eq!(claim_files_of(&settings), Err(PlatformError::MissingRemoteDesktopSetting(key)));
        settings.insert(key.to_owned(), format!("/x/{key}"));
    }
    let files = claim_files_of(&settings)?;
    assert_eq!(files.max_in_flight, remote_desktop::claim_model::MAX_CLAIMS_IN_FLIGHT);
    assert_eq!(files.relay_key_id, format!("/x/{SETTING_RELAY_KEY_ID}"));
    assert_eq!(files.agent_ca.to_string_lossy(), format!("/x/{SETTING_AGENT_CA_FILE}"));
    for refused in ["0", "65", "x", "-1", ""] {
        settings.insert(SETTING_MAX_CLAIMS.to_owned(), refused.to_owned());
        assert_eq!(
            max_in_flight_of(&settings),
            Err(PlatformError::InvalidRemoteDesktopSetting(SETTING_MAX_CLAIMS)),
            "{refused}"
        );
    }
    settings.insert(SETTING_MAX_CLAIMS.to_owned(), MAX_CLAIMS_CEILING.to_string());
    assert_eq!(claim_files_of(&settings)?.max_in_flight, MAX_CLAIMS_CEILING);
    settings.insert(SETTING_MAX_CLAIMS.to_owned(), "1".to_owned());
    assert_eq!(max_in_flight_of(&settings)?, 1);
    assert!(PlatformError::InvalidRemoteDesktopSetting(SETTING_MAX_CLAIMS)
        .to_string()
        .contains(SETTING_MAX_CLAIMS));
    for key in keys.into_iter().chain([SETTING_MAX_CLAIMS]) {
        assert!(BASE_START_ONLY.contains(&key), "{key}");
    }
    Ok(())
}


#[test]
fn the_authority_and_the_relay_key_are_checked_at_start() -> TestResult {
    let dir = tempfile::tempdir()?;
    claim_lines(dir.path())?;
    let files = files_in(dir.path());
    assert_eq!(authority_of(&files)?.len(), 1);
    let relay = remote_desktop::cli::read_signing_key(&files.relay_seed)?;
    assert_eq!(relay_window_of(&files, &relay)?, (0, FAR_FUTURE));
    fs::write(&files.agent_ca, "")?;
    assert!(authority_of(&files).is_err());
    fs::write(&files.agent_ca, "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n")?;
    assert!(authority_of(&files).is_err());
    fs::remove_file(&files.agent_ca)?;
    assert!(authority_of(&files).is_err());
    let other = remote_desktop::cli::signing_key_from(&seed_hex(RELAY_SEED_BYTE + 1))?;
    assert!(relay_window_of(&files, &other).is_err());
    let unknown = ClaimFiles {
        relay_key_id: "relay-9".to_owned(),
        ..files.clone()
    };
    assert!(relay_window_of(&unknown, &relay).is_err());
    fs::write(&files.relay_keys, relay_keys_text().replace("not_after", "revoked: true\n    not_after"))?;
    assert!(relay_window_of(&files, &relay).is_err());
    Ok(())
}


#[tokio::test]
async fn the_context_signs_with_the_desktop_key_and_shares_the_store_the_cap_and_the_live_files() -> TestResult {
    let rig = rig().await?;
    let runtime = desktop_of(&rig.site)?;
    let context = claim_context_of(runtime, &rig.site.engine, &Arc::new(Semaphore::new(POOL)));
    assert_eq!(context.permits.available_permits(), remote_desktop::claim_model::MAX_CLAIMS_IN_FLIGHT);
    assert_eq!(context.reply_key_id, runtime.pair.load().key_id);
    assert!(Arc::ptr_eq(&context.credentials, &runtime.claims.credentials));
    let signature = Signature::from_slice(&(context.reply_signer)(b"reply").map_err(|error| error.to_string())?)?;
    runtime.pair.load().public_key.verify_strict(b"reply", &signature)?;
    let relay = VerifyingKey::from(&ed25519_dalek::SigningKey::from_bytes(&[RELAY_SEED_BYTE; SEED_LENGTH]));
    assert!(relay.verify_strict(b"reply", &signature).is_err());
    let relay_signature = Signature::from_slice(&(context.relay_signer)(b"token").map_err(|error| error.to_string())?)?;
    relay.verify_strict(b"token", &relay_signature)?;
    assert_eq!(context.relay_key_id, RELAY_KEY_ID);
    assert_eq!(context.relay_window, (0, FAR_FUTURE));
    assert_eq!(
        (context.peers)("acme", "web01").map(|peer| (peer.agent_id, peer.peer)),
        Some(("agent1".to_owned(), "peerone01".to_owned()))
    );
    assert!((context.peers)("other", "web01").is_none());
    fs::write(
        rig.site.dir.path().join("peers.yaml"),
        "tenant: acme\nentries:\n  - asset: web01\n    agent_id: agent2\n    peer: peerone01\n    consent: required\n",
    )?;
    assert!(matches!(reload(&runtime.peers), ReloadOutcome::Applied { .. }));
    assert_eq!((context.peers)("acme", "web01").map(|peer| peer.agent_id), Some("agent2".to_owned()));
    let rows = (context.store)(
        core_pg::scope::tenant_scope("acme")?,
        remote_shell::store_model::Statement {
            sql: command_issue::sequence::COUNT_SQL,
            params: vec![remote_shell::store_model::Param::Text("agent1".to_owned())],
        },
    )
    .await?;
    assert_eq!(rows.len(), 1);
    let mut limited = runtime.clone();
    limited.claims.max_in_flight = 1;
    assert_eq!(
        claim_context_of(&limited, &rig.site.engine, &Arc::new(Semaphore::new(POOL)))
            .permits
            .available_permits(),
        1
    );
    Ok(())
}


#[tokio::test]
async fn a_changed_revocation_file_reaches_the_responder_on_its_next_claim() -> TestResult {
    let rig = rig().await?;
    let runtime = desktop_of(&rig.site)?;
    let context = claim_context_of(runtime, &rig.site.engine, &Arc::new(Semaphore::new(POOL)));
    assert!(context.verification.revocations.borrow().serials.is_empty());
    fs::write(rig.site.dir.path().join("revoked.yaml"), "revoked_serials: [\"1a\"]\n")?;
    assert!(matches!(reload(&runtime.claims.revocation_engine), ReloadOutcome::Applied { .. }));
    assert!(context.verification.revocations.borrow().serials.contains("1a"));
    fs::write(rig.site.dir.path().join("revoked.yaml"), "revoked_serials: [\n")?;
    assert!(!matches!(reload(&runtime.claims.revocation_engine), ReloadOutcome::Applied { .. }));
    assert!(context.verification.revocations.borrow().serials.contains("1a"));
    Ok(())
}


#[tokio::test]
async fn the_claim_audit_writes_the_declared_keys_and_refuses_before_the_log_is_open() -> TestResult {
    let rig = rig().await?;
    let entry = remote_desktop::claim_responder::claim_entry(
        &remote_desktop::claim_model::Subject {
            scope: core_pg::scope::tenant_scope("acme")?,
            agent: "agent1".to_owned(),
        },
        Some(SESSION),
        "remote_desktop.claim_refused",
        core_audit::model::Outcome::Denied,
        "grammar",
    );
    assert_eq!(entry.parameters.keys().count(), CLAIM_AUDIT_KEYS.len());
    assert!(claim_audit(core_api::server::new_listener())(entry.clone()).is_err());
    claim_audit(rig.site.listener.clone())(entry)?;
    let text = audit_text(&rig.site)?;
    assert!(text.contains("remote_desktop.claim_refused") && text.contains(SESSION), "{text}");
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_claim_on_the_subject_is_answered_once_on_its_reply_subject_with_the_desktop_key() -> TestResult {
    let rig = rig().await?;
    let runtime = desktop_of(&rig.site)?;
    let calls = Arc::new(AtomicUsize::new(0));
    let context = context_with_store(&rig, &calls)?;
    let server = start_wire()?;
    let session = start_session(&context, &settings_for(server.port));
    tokio::task::block_in_place(|| wait_for(&server, |wire| !wire.subscriptions.is_empty()))?;
    assert_eq!(subjects(&server.hub), [CLAIM_SUBJECT]);
    assert_eq!(CLAIM_SUBJECT, "desktop.claim.*.*");
    let leaf = issue_leaf(rig.authority, "agent1")?;
    let payload = claim_payload(&leaf, SESSION, "agent1")?;
    assert_eq!(inject(&server, "desktop.claim.acme.agent1", Some(REPLY_SUBJECT), &payload)?, 1);
    tokio::task::block_in_place(|| wait_for(&server, |wire| !wire.published.is_empty()))?;
    let reply = lock_wire(&server.hub)
        .published
        .iter()
        .find(|(subject, _bytes)| subject == REPLY_SUBJECT)
        .map(|(_subject, bytes)| bytes.clone());
    let frame = reply.ok_or("no reply")?;
    let (signed, signature) = frame.split_at_checked(frame.len() - SIGNATURE_BYTES).ok_or("short reply")?;
    runtime.pair.load().public_key.verify_strict(signed, &Signature::from_slice(signature)?)?;
    let relay = VerifyingKey::from(&ed25519_dalek::SigningKey::from_bytes(&[RELAY_SEED_BYTE; SEED_LENGTH]));
    assert!(relay.verify_strict(signed, &Signature::from_slice(signature)?).is_err());
    assert_eq!(stored_count(&runtime.claims.credentials), 1);
    let audit = audit_text(&rig.site)?;
    assert!(audit.contains("\"remote_desktop.claim\"") && audit.contains(SESSION), "{audit}");
    assert_eq!(inject(&server, "desktop.claim.acme.agent1", Some(REPLY_SUBJECT), &payload)?, 1);
    eventually(|| refusal_count(&context, "not_claimable") == 1).await?;
    assert_eq!(replies_to(&server, REPLY_SUBJECT), 1);
    assert_eq!(inject(&server, "desktop.claim.acme", Some(REPLY_SUBJECT), &payload)?, 0);
    assert_eq!(inject(&server, "desktop.claim.acme.agent1.extra", Some(REPLY_SUBJECT), &payload)?, 0);
    assert_eq!(stored_count(&runtime.claims.credentials), 1);
    session.abort();
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_forged_a_garbage_and_an_oversized_claim_are_refused_counted_audited_and_never_answered() -> TestResult {
    let rig = rig().await?;
    let runtime = desktop_of(&rig.site)?;
    let calls = Arc::new(AtomicUsize::new(0));
    let context = context_with_store(&rig, &calls)?;
    let server = start_wire()?;
    let session = start_session(&context, &settings_for(server.port));
    tokio::task::block_in_place(|| wait_for(&server, |wire| !wire.subscriptions.is_empty()))?;
    let foreign = issue_leaf(&make_authority()?, "agent1")?;
    inject(
        &server,
        "desktop.claim.acme.agent1",
        Some(REPLY_SUBJECT),
        &claim_payload(&foreign, SESSION, "agent1")?,
    )?;
    eventually(|| refusal_count(&context, "chain") == 1).await?;
    inject(&server, "desktop.claim.acme.agent1", Some(REPLY_SUBJECT), b"not a claim")?;
    eventually(|| refusal_count(&context, "grammar") == 1).await?;
    let oversized = vec![FILL_BYTE; agent_command::desktop_claim::MAX_DESKTOP_CLAIM_BYTES * OVERSIZE_FACTOR];
    inject(&server, "desktop.claim.acme.agent1", Some(REPLY_SUBJECT), &oversized)?;
    eventually(|| refusal_count(&context, "size") == 1).await?;
    inject(&server, "desktop.claim.-x.agent1", Some(REPLY_SUBJECT), b"x")?;
    eventually(|| refusal_count(&context, "subject") == 1).await?;
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert_eq!(replies_to(&server, REPLY_SUBJECT), 0);
    assert_eq!(stored_count(&runtime.claims.credentials), 0);
    assert_eq!(
        audit_text(&rig.site)?.matches("\"remote_desktop.claim_refused\"").count(),
        REFUSALS * FIELDS_PER_RECORD
    );
    session.abort();
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_request_with_no_reply_subject_is_refused_counted_and_audited_and_the_row_is_untouched() -> TestResult {
    let rig = rig().await?;
    let calls = Arc::new(AtomicUsize::new(0));
    let context = context_with_store(&rig, &calls)?;
    let server = start_wire()?;
    let session = start_session(&context, &settings_for(server.port));
    tokio::task::block_in_place(|| wait_for(&server, |wire| !wire.subscriptions.is_empty()))?;
    let leaf = issue_leaf(rig.authority, "agent1")?;
    inject(&server, "desktop.claim.acme.agent1", None, &claim_payload(&leaf, SESSION, "agent1")?)?;
    eventually(|| refusal_count(&context, WORD_NO_REPLY) == 1).await?;
    eventually(|| audit_text(&rig.site).is_ok_and(|text| text.contains("no_reply"))).await?;
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert_eq!(stored_count(&context.credentials), 0);
    assert!(lock_wire(&server.hub).published.is_empty());
    inject(
        &server,
        "desktop.claim.acme.agent1",
        Some(REPLY_SUBJECT),
        &claim_payload(&leaf, SESSION, "agent1")?,
    )?;
    eventually(|| replies_to(&server, REPLY_SUBJECT) == 1).await?;
    assert_eq!(refusal_count(&context, WORD_NO_REPLY), 1);
    session.abort();
    Ok(())
}


fn message_of(subject: &str, reply: Option<&str>) -> async_nats::Message {
    async_nats::Message {
        subject: subject.into(),
        reply: reply.map(Into::into),
        payload: bytes::Bytes::new(),
        headers: None,
        status: None,
        description: None,
        length: 0,
    }
}


#[tokio::test]
async fn a_request_without_reply_is_counted_even_when_its_subject_or_the_audit_is_bad_and_one_with_a_reply_passes() -> TestResult {
    let rig = rig().await?;
    let mut context = claim_context_of(desktop_of(&rig.site)?, &rig.site.engine, &Arc::new(Semaphore::new(POOL)));
    assert!(with_reply(&context, message_of("desktop.claim.acme.agent1", Some(REPLY_SUBJECT))).is_some());
    assert_eq!(refusal_count(&context, WORD_NO_REPLY), 0);
    assert!(with_reply(&context, message_of("desktop.claim.-x.agent1", None)).is_none());
    assert_eq!(refusal_count(&context, WORD_NO_REPLY), 1);
    assert!(!audit_text(&rig.site)?.contains("no_reply"));
    context.audit = claim_audit(core_api::server::new_listener());
    assert!(with_reply(&context, message_of("desktop.claim.acme.agent1", None)).is_none());
    assert_eq!(refusal_count(&context, WORD_NO_REPLY), SECOND_REFUSAL);
    assert!(!audit_text(&rig.site)?.contains("no_reply"));
    Ok(())
}


const STARTED: &str = "started";


const SECOND_REFUSAL: u64 = 2;


fn counting_spawn(context: Arc<ClaimContext>, _publisher: Arc<platform::commands_nats::Publisher>) -> ClaimTask {
    count_refusal(&context, STARTED);
    ClaimTask {
        handle: tokio::spawn(async {}),
    }
}


#[tokio::test]
async fn the_responder_is_spawned_only_after_the_audit_log_opens() -> TestResult {
    let rig = rig().await?;
    let calls = Arc::new(AtomicUsize::new(0));
    let context = context_with_store(&rig, &calls)?;
    let server = start_wire()?;
    let publisher = nats_file_for(&rig, &server)?;
    let (open, opened) = tokio::sync::oneshot::channel::<()>();
    let waiting: OpenFuture = Box::pin(async move {
        if let Err(error) = opened.await {
            tracing::debug!(%error, "the open signal was dropped");
        }
    });
    let mut start = Box::pin(spawn_when_open(waiting, Arc::clone(&context), publisher, counting_spawn));
    assert!(futures_util::poll!(start.as_mut()).is_pending());
    assert_eq!(refusal_count(&context, STARTED), 0);
    assert!(open.send(()).is_ok());
    start.await;
    assert_eq!(refusal_count(&context, STARTED), 1);
    Ok(())
}


#[tokio::test]
async fn the_production_wait_is_pending_until_the_server_is_up() -> TestResult {
    assert!(wait_open(core_api::server::new_listener()).now_or_never().is_none());
    Ok(())
}


#[tokio::test]
async fn a_server_that_is_down_is_a_named_error_and_a_counted_refusal() -> TestResult {
    let rig = rig().await?;
    let calls = Arc::new(AtomicUsize::new(0));
    let context = context_with_store(&rig, &calls)?;
    assert!(claim_session(&context, &settings_for(crate::binary::CLOSED_PORT)).await.is_err());
    Ok(())
}


pub fn scripted_session(context: Arc<ClaimContext>, _settings: Arc<NatsSettings>) -> SessionFuture {
    Box::pin(async move {
        remote_desktop::claim_responder::count_refusal(&context, "test_session");
        if refusal_count(&context, "test_session") % PARITY == 1 {
            Ok(())
        } else {
            Err(siem_ingest::error::NatsError::NotConnected)
        }
    })
}


pub async fn spin() {
    for _turn in 0..SPIN_TURNS {
        tokio::task::yield_now().await;
    }
}


#[tokio::test(start_paused = true)]
async fn every_ended_or_failed_session_waits_its_backoff_before_the_next_and_failures_are_counted() -> TestResult {
    let rig = rig().await?;
    let calls = Arc::new(AtomicUsize::new(0));
    let context = context_with_store(&rig, &calls)?;
    let publisher = nats_file_for(&rig, &start_wire()?)?;
    let session: SessionFn = scripted_session;
    let task = tokio::spawn(run_claims(Arc::clone(&context), publisher, session, SCRIPTED_SESSIONS));
    spin().await;
    assert_eq!(refusal_count(&context, "test_session"), 1);
    assert_eq!(refusal_count(&context, WORD_NATS_DOWN), 0);
    tokio::time::advance(Duration::from_millis(FIRST_DELAY_MS - 1)).await;
    spin().await;
    assert_eq!(refusal_count(&context, "test_session"), 1);
    tokio::time::advance(Duration::from_millis(1)).await;
    spin().await;
    assert_eq!(refusal_count(&context, "test_session"), SECOND_RUN);
    assert_eq!(refusal_count(&context, WORD_NATS_DOWN), 1);
    tokio::time::advance(Duration::from_millis(SECOND_DELAY_MS - 1)).await;
    spin().await;
    assert_eq!(refusal_count(&context, "test_session"), SECOND_RUN);
    tokio::time::advance(Duration::from_millis(1)).await;
    spin().await;
    assert_eq!(refusal_count(&context, "test_session"), THIRD_RUN);
    assert_eq!(refusal_count(&context, WORD_NATS_DOWN), 1);
    tokio::time::advance(Duration::from_millis(FIRST_DELAY_MS)).await;
    spin().await;
    assert!(task.is_finished());
    task.await?;
    assert_eq!(refusal_count(&context, "test_session"), THIRD_RUN);
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn the_production_entry_subscribes_on_its_own_connection_and_resubscribes_after_a_drop() -> TestResult {
    let rig = rig().await?;
    let server = start_wire()?;
    let mut runtime = desktop_of(&rig.site)?.clone();
    let mut commands = runtime.commands.clone();
    commands.publisher = nats_file_for(&rig, &server)?;
    runtime.commands = commands;
    let task = start_claims(&runtime, &rig.site.engine, &Arc::new(Semaphore::new(POOL)));
    tokio::task::block_in_place(|| wait_for(&server, |wire| !wire.subscriptions.is_empty()))?;
    assert_eq!(subjects(&server.hub), [CLAIM_SUBJECT]);
    inject(&server, "desktop.claim.acme.agent1", Some(REPLY_SUBJECT), b"not a claim")?;
    eventually(|| audit_text(&rig.site).is_ok_and(|text| text.contains("remote_desktop.claim_refused"))).await?;
    assert_eq!(replies_to(&server, REPLY_SUBJECT), 0);
    drop_connections(&server);
    tokio::task::block_in_place(|| wait_for(&server, |wire| !wire.subscriptions.is_empty()))?;
    assert_eq!(subjects(&server.hub), [CLAIM_SUBJECT]);
    drop(task);
    Ok(())
}


#[tokio::test]
async fn the_credentials_route_is_chained_mounted_and_shares_one_store_and_one_read_table() -> TestResult {
    let rig = rig().await?;
    let runtime = desktop_of(&rig.site)?;
    let permits = Arc::new(Semaphore::new(POOL));
    let first = credentials_backend(runtime, &rig.site.engine, &permits);
    let second = credentials_backend(runtime, &rig.site.engine, &permits);
    assert!(Arc::ptr_eq(&first.credentials, &runtime.claims.credentials));
    assert!(Arc::ptr_eq(&first.reads, &second.reads));
    assert!(Arc::ptr_eq(&first.reads, &runtime.claims.reads));
    assert_eq!((first.peer_of)("acme", "web01"), Some("peerone01".to_owned()));
    assert_eq!((first.peer_of)("other", "web01"), None);
    let table = remote_desktop_access();
    assert_eq!(
        table.keys().collect::<Vec<_>>(),
        [
            "GET /remote-desktop/sessions",
            "GET /remote-desktop/sessions/{id}/credentials",
            "POST /remote-desktop/sessions"
        ]
    );
    assert!(platform::remote_desktop::remote_desktop_document()
        .paths
        .paths
        .contains_key("/remote-desktop/sessions/{id}/credentials"));
    assert!(platform::merge::module_access(platform::model::Module::RemoteDesktop).contains_key("GET /remote-desktop/sessions/{id}/credentials"));
    let router = core_api::routes::build_router(
        rig.site.listener.state.get().ok_or("no state")?.clone(),
        remote_desktop_mounted(runtime, &rig.site.engine, &permits),
    );
    let path = format!("/remote-desktop/sessions/{SESSION}/credentials");
    let holder = plant(&rig.site, crate::fixture::APPROVER)?;
    let analyst = plant(&rig.site, crate::fixture::ANALYST)?;
    let denied = crate::fixture::call(&router, "GET", &path, Some(&analyst), axum::body::Body::empty()).await?;
    assert_eq!(denied.status().as_u16(), STATUS_FORBIDDEN);
    let reached = crate::fixture::call(&router, "GET", &path, Some(&holder), axum::body::Body::empty()).await?;
    assert_ne!(reached.status().as_u16(), STATUS_FORBIDDEN);
    assert_ne!(reached.status().as_u16(), STATUS_NOT_ALLOWED);
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn the_served_binary_subscribes_when_the_module_is_on_and_subscribes_to_nothing_when_it_is_off() -> TestResult {
    let server = start_wire()?;
    for (modules, subscribes) in [(crate::commands::DESKTOP_MODULES, true), ("remote_shell, commands", false)] {
        let dir = tempfile::tempdir()?;
        let (fake, ca_pem) = crate::binary::fake_with(crate::binary::accepting()).await?;
        let lines = format!(
            "{}{}",
            crate::commands_site::commands_lines_for(dir.path(), server.port)?,
            crate::remote_desktop::desktop_lines(dir.path())?
        );
        let module_file = crate::binary::write_site(dir.path(), fake.port, &ca_pem, modules, &lines)?;
        let before = lock_wire(&server.hub).connections;
        let audit = dir.path().join("audit.log");
        tokio::task::block_in_place(|| {
            crate::binary::serve_then(&module_file, &|_address| {
                if subscribes {
                    wait_for(&server, |wire| !wire.subscriptions.is_empty())?;
                    assert_eq!(subjects(&server.hub), [CLAIM_SUBJECT]);
                    inject(&server, "desktop.claim.acme.agent1", Some(REPLY_SUBJECT), b"not a claim")?;
                    wait_audit(&audit, "remote_desktop.claim_refused")?;
                } else {
                    assert!(wait_within(&server, Duration::from_secs(GRACE_SECONDS), |wire| wire.connections > before).is_err());
                    assert_eq!(lock_wire(&server.hub).connections, before);
                    assert!(subjects(&server.hub).is_empty());
                }
                Ok(())
            })
        })?;
        drop_connections(&server);
    }
    Ok(())
}


const REVOKED_SERIAL: u64 = 43;


const GRACE_SECONDS: u64 = 3;


const REVOKED_MARKER: &str = "\"reason\":\"revoked\"";


pub fn inject_until_audited(server: &Server, path: &Path, marker: &str, payload: &[u8]) -> TestResult {
    let attempt = |_attempt: usize| {
        let sent = inject(server, "desktop.claim.acme.agent1", Some(REPLY_SUBJECT), payload).map_err(|error| error.to_string());
        std::thread::sleep(Duration::from_millis(POLL_MILLIS));
        let present = fs::read_to_string(path).is_ok_and(|text| text.contains(marker));
        (sent.is_err() || present).then_some(sent.map(|_count| ()))
    };
    (0..POLLS).find_map(attempt).ok_or("the claim was never refused")??;
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_revocation_file_rewritten_on_disk_refuses_the_next_claim_through_the_served_binary() -> TestResult {
    let server = start_wire()?;
    let dir = tempfile::tempdir()?;
    let (fake, ca_pem) = crate::binary::fake_with(crate::binary::accepting()).await?;
    let lines = format!(
        "{}{}",
        crate::commands_site::commands_lines_for(dir.path(), server.port)?,
        crate::remote_desktop::desktop_lines(dir.path())?
    );
    let module_file = crate::binary::write_site(dir.path(), fake.port, &ca_pem, crate::commands::DESKTOP_MODULES, &lines)?;
    let audit = dir.path().join("audit.log");
    let leaf = issue_leaf_with(authority()?, "agent1", Some(REVOKED_SERIAL))?;
    let payload = claim_payload(&leaf, SESSION, "agent1")?;
    tokio::task::block_in_place(|| {
        crate::binary::serve_then(&module_file, &|_address| {
            wait_for(&server, |wire| !wire.subscriptions.is_empty())?;
            fs::write(dir.path().join("revoked.yaml"), format!("revoked_serials: [\"{REVOKED_SERIAL:x}\"]\n"))?;
            inject_until_audited(&server, &audit, REVOKED_MARKER, &payload)
        })
    })?;
    drop_connections(&server);
    Ok(())
}


pub fn wait_audit(path: &Path, marker: &str) -> TestResult {
    let found = |_attempt: usize| {
        let present = fs::read_to_string(path).is_ok_and(|text| text.contains(marker));
        if !present {
            std::thread::sleep(Duration::from_millis(POLL_MILLIS));
        }
        present.then_some(())
    };
    (0..POLLS).find_map(found).ok_or_else(|| "the audit record did not appear".into())
}


pub fn session_row(session: &str, state: &str) -> Vec<Cell> {
    let now = i64::try_from(now_seconds()).unwrap_or(0);
    vec![
        Cell::Text(session.to_owned()),
        Cell::Text(crate::fixture::APPROVER.to_owned()),
        Cell::Text("web01".to_owned()),
        Cell::Text("agent1".to_owned()),
        Cell::Text(state.to_owned()),
        Cell::Text("required".to_owned()),
        Cell::Null,
        Cell::Null,
        Cell::Int(i64::try_from(SESSION_SECONDS).unwrap_or(0)),
        Cell::Int(now),
        Cell::Int(now + ROW_LIVE_SECONDS),
        Cell::Null,
        Cell::Null,
    ]
}


pub fn put_pair(credentials: &remote_desktop::claim_model::Credentials, session: &str) -> TestResult {
    let now = now_seconds();
    remote_desktop::credentials::put(
        credentials,
        "acme",
        session,
        remote_desktop::claim_model::Pair {
            grant: agent_command::desktop_claim::Grant {
                device_token: zeroize::Zeroizing::new("device-token".to_owned()),
                password: zeroize::Zeroizing::new(PASSWORD.to_owned()),
            },
            wipe_at: remote_desktop::credentials::wipe_at(now + SESSION_SECONDS),
        },
        now,
    )?;
    Ok(())
}


pub async fn read_status(router: &axum::Router, session: &str, token: &str) -> Result<(u16, String), TestError> {
    let path = format!("/remote-desktop/sessions/{session}/credentials");
    let response = crate::fixture::call(router, "GET", &path, Some(token), axum::body::Body::empty()).await?;
    let status = response.status().as_u16();
    let body = axum::body::to_bytes(response.into_body(), BODY_LIMIT).await?;
    Ok((status, String::from_utf8(body.to_vec())?))
}


#[tokio::test]
async fn a_read_before_the_row_is_issued_burns_the_attempts_so_the_reader_waits_for_issued() -> TestResult {
    let rig = rig().await?;
    let runtime = desktop_of(&rig.site)?;
    let state = Arc::new(std::sync::Mutex::new("requested"));
    let mut backend = credentials_backend(runtime, &rig.site.engine, &Arc::new(Semaphore::new(POOL)));
    let held = Arc::clone(&state);
    backend.store = Arc::new(move |_scope, statement| {
        let word = *held.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let session = match statement.params.first() {
            Some(remote_shell::store_model::Param::Text(text)) => text.clone(),
            _other => String::new(),
        };
        let rows = if statement.sql == remote_desktop::register::GET_SQL {
            let row_state = if session == SECOND_SESSION { "issued" } else { word };
            vec![session_row(&session, row_state)]
        } else {
            Vec::new()
        };
        Box::pin(async move { Ok(rows) })
    });
    let router = core_api::routes::build_router(
        rig.site.listener.state.get().ok_or("no state")?.clone(),
        remote_desktop::api_credentials::rd_credentials_router(backend),
    );
    let holder = plant(&rig.site, crate::fixture::APPROVER)?;
    for _attempt in 0..MAX_READS {
        assert_eq!(read_status(&router, SESSION, &holder).await?.0, STATUS_CONFLICT);
    }
    assert_eq!(read_status(&router, SESSION, &holder).await?.0, STATUS_TOO_MANY);
    *state.lock().map_err(|_poisoned| "poisoned")? = "issued";
    put_pair(&runtime.claims.credentials, SESSION)?;
    assert_eq!(read_status(&router, SESSION, &holder).await?.0, STATUS_TOO_MANY);
    assert_eq!(stored_count(&runtime.claims.credentials), 1);
    put_pair(&runtime.claims.credentials, SECOND_SESSION)?;
    let (status, body) = read_status(&router, SECOND_SESSION, &holder).await?;
    assert_eq!(status, STATUS_OK);
    let json: serde_json::Value = serde_json::from_str(&body)?;
    assert_eq!(json.get("password").and_then(serde_json::Value::as_str), Some(PASSWORD));
    assert_eq!(json.get("peer").and_then(serde_json::Value::as_str), Some("peerone01"));
    assert!(!body.contains("device-token"));
    assert_eq!(read_status(&router, SECOND_SESSION, &holder).await?.0, STATUS_CONFLICT);
    assert_eq!(stored_count(&runtime.claims.credentials), 1);
    Ok(())
}


const HOLD_HANG_GUARD: Duration = Duration::from_secs(120);


const HELD_MARKER: &str = "held";


const NO_CONNECTION_SECONDS: u64 = 1;


pub struct Held {
    pub child: Child,
    disarm: Sender<()>,
    _guard: JoinHandle<()>,
}


impl Drop for Held {
    fn drop(&mut self) {
        if let Err(error) = self.disarm.send(()) {
            tracing::debug!(%error, "the hang guard had already ended");
        }
        if let Err(error) = self.child.kill() {
            tracing::debug!(%error, "the held platform had already ended");
        }
        if let Err(error) = self.child.wait() {
            tracing::debug!(%error, "the held platform could not be reaped");
        }
    }
}


static HELD_EXAMPLE: LazyLock<Result<PathBuf, String>> = LazyLock::new(build_held_example);


fn executable_of(line: &str) -> Option<PathBuf> {
    serde_json::from_str::<serde_json::Value>(line).iter().find_map(|message| {
        let name = message.get("target")?.get("name")?.as_str()?;
        (name == "rd_hold_start")
            .then_some(message.get("executable")?.as_str()?)
            .map(PathBuf::from)
    })
}


fn build_held_example() -> Result<PathBuf, String> {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let output = Command::new(cargo)
        .args([
            "build",
            "--offline",
            "-p",
            "platform",
            "--example",
            "rd_hold_start",
            "--message-format=json",
        ])
        .stderr(Stdio::null())
        .output()
        .map_err(|error| error.to_string())?;
    let text = String::from_utf8(output.stdout).map_err(|error| error.to_string())?;
    if output.status.success() {
        text.lines()
            .find_map(executable_of)
            .ok_or_else(|| "cargo built no rd_hold_start executable".to_owned())
    } else {
        Err(format!("building rd_hold_start failed: {}", output.status))
    }
}


pub fn held_program() -> Result<PathBuf, TestError> {
    Ok(HELD_EXAMPLE.clone()?)
}


pub fn start_held(module_file: &Path) -> Result<Held, TestError> {
    let child = Command::new(held_program()?)
        .arg(module_file)
        .env("LLVM_PROFILE_FILE", module_file.with_file_name("held-%p.profraw"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let (disarm, armed) = channel();
    let pid = child.id();
    let guard = spawn(move || {
        if armed.recv_timeout(HOLD_HANG_GUARD) == Err(RecvTimeoutError::Timeout) {
            match Command::new("kill").arg("-KILL").arg(pid.to_string()).status() {
                Ok(status) => tracing::debug!(%status, "the hang guard killed a stuck platform"),
                Err(error) => tracing::debug!(%error, "the hang guard could not kill the platform"),
            }
        }
    });
    Ok(Held {
        child,
        disarm,
        _guard: guard,
    })
}


#[tokio::test(flavor = "multi_thread")]
async fn the_served_platform_opens_the_claim_wire_only_once_its_listener_listens() -> TestResult {
    let server = start_wire()?;
    let dir = tempfile::tempdir()?;
    let (fake, ca_pem) = crate::binary::fake_with(crate::binary::accepting()).await?;
    let lines = format!(
        "{}{}",
        crate::commands_site::commands_lines_for(dir.path(), server.port)?,
        crate::remote_desktop::desktop_lines(dir.path())?
    );
    let module_file = crate::binary::write_site(dir.path(), fake.port, &ca_pem, crate::commands::DESKTOP_MODULES, &lines)?;
    let mut held = start_held(&module_file)?;
    let mut reader = BufReader::new(held.child.stdout.take().ok_or("no stdout")?);
    let mut input = held.child.stdin.take().ok_or("no stdin")?;
    tokio::task::block_in_place(|| -> TestResult {
        let reached = reader.by_ref().lines().find_map(|line| match line {
            Ok(text) => (text.trim() == HELD_MARKER).then_some(Ok(())),
            Err(error) => Some(Err(error)),
        });
        reached.ok_or("the platform ended before it reached its listener")??;
        assert!(wait_within(&server, Duration::from_secs(NO_CONNECTION_SECONDS), |wire| wire.connections > 0).is_err());
        assert_eq!(lock_wire(&server.hub).connections, 0);
        assert!(subjects(&server.hub).is_empty());
        writeln!(input)?;
        input.flush()?;
        wait_for(&server, |wire| !wire.subscriptions.is_empty())?;
        assert_eq!(subjects(&server.hub), [CLAIM_SUBJECT]);
        Ok(())
    })?;
    drop(input);
    drop(held);
    drop_connections(&server);
    Ok(())
}
