use crate::claim_wire::{drop_connections, inject, inject_burst, lock as lock_wire, start_wire, subjects, wait_for, wait_within, Server};
use crate::commands::{audit_text, SHELL_MODULES};
use crate::desktop_claim::{authority, issue_leaf, issue_leaf_with, make_authority, settings_for, wait_audit, Leaf};
use crate::shell_open::{shell_lines, shell_site, POOL, SESSION_ID, SHELL_KEY_ID, SHELL_SEED_BYTE};
use crate::types::{TestError, TestResult};
use agent_command::desktop_claim::new_claim_keypair;
use agent_command::model::{KeyClass, TrustedKey, TrustedKeys};
use agent_command::shell_claim::{
    check_shell_reply, encode_shell_claim, new_shell_secret, open_secret, parse_shell_claim, shell_claim_bytes, ParsedShellClaim, ShellClaimFields,
    ShellReplyExpectation, ShellSecret, MAX_SHELL_CLAIM_BYTES,
};
use agent_command::shell_frame::{open_channel, seal, Outgoing, Role};
use agent_command::sign::os_random;
use agent_command::types::{BoxError, ClaimSecret, FillFn};
use core_config::reload::{open_engine, reload};
use core_config::types::SettingsMap;
use ed25519_dalek::{Signer, SigningKey};
use futures_util::FutureExt;
use platform::commands::now_seconds;
use platform::commands_nats::{nats_loader, new_publisher, settings_state, NatsSettings};
use platform::desktop_claim::{ClaimStart, ClaimTask, AUDIT_NOT_OPEN, MAX_CA_FILE_BYTES};
use platform::error::PlatformError;
use platform::merge::{BASE_START_ONLY, SETTING_SHELL_AGENT_CA_FILE, SETTING_SHELL_REVOCATION_FILE};
use platform::shell_claim::{
    authority_of, bounded_respond, incoming_of, open_claim_setup, publish_bounded, run_shell_claims, shell_claim_audit, shell_claim_context_of,
    shell_claim_files_of, shell_claim_session, spawn_shell_claims, spawn_when_open, start_shell_claims_when_open, terminal_secrets, with_reply,
    ShellClaimFiles, SHELL_CLAIM_AUDIT_KEYS, SHELL_CLAIM_SUBJECT, SHELL_REPLY_PUBLISH_MS, WORD_NATS_DOWN, WORD_NO_REPLY,
};
use platform::traces::context_of;
use platform::types::{OpenFuture, SessionFuture, ShellSessionFn};
use remote_shell::claim_model::{ClaimContext, Incoming, TakeError, COUNT_CLAIMS, COUNT_REFUSED, MAX_CLAIMS_IN_FLIGHT};
use remote_shell::claim_responder::{answer_claim, counted, CLAIM_SQL};
use remote_shell::secret_store::take_secret;
use remote_shell::store_model::{Cell, Param};
use remote_shell::types::{RespondFn, SharedStore};
use ring::digest::{digest, SHA256};
use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;


const AGENT: &str = "agent1";


const SUBJECT: &str = "shell.claim.acme.agent1";


const REPLY_SUBJECT: &str = "_R.shell.1";


const SPIN_TURNS: usize = 50;


const SCRIPTED_SESSIONS: u32 = 3;


const FIRST_DELAY_MS: u64 = 50;


const SECOND_DELAY_MS: u64 = 100;


const OVERSIZE_FACTOR: usize = 4;


const STALE_SECONDS: u64 = 10_000;


const REVOKED_SERIAL: u64 = 43;


const GRACE_SECONDS: u64 = 3;


const POLLS: usize = 3_000;


const POLL_MILLIS: u64 = 10;


const SECOND_RUN: u64 = 2;


const THIRD_RUN: u64 = 3;


const PARITY: u64 = 2;


const OTHER_KEY_ID: &str = "shell-9";


const SEED_LENGTH: usize = 32;


const SECOND_SESSION_INDEX: usize = 2;


const CONSTANT_FILL: u8 = 0x5a;


pub struct Session(pub JoinHandle<()>);


impl Drop for Session {
    fn drop(&mut self) {
        self.0.abort();
    }
}


pub struct Built {
    pub payload: Vec<u8>,
    pub secret: ClaimSecret,
    pub parsed: ParsedShellClaim,
}


/// The register double: the first claim of each session finds the row signed under `key_id`, every later one finds nothing; the gate holds the statement.
pub struct Register {
    pub claimed: Mutex<BTreeSet<String>>,
    pub entered: AtomicUsize,
    pub gate: Semaphore,
}


pub fn open_register() -> Arc<Register> {
    Arc::new(Register {
        claimed: Mutex::new(BTreeSet::new()),
        entered: AtomicUsize::new(0),
        gate: Semaphore::new(Semaphore::MAX_PERMITS),
    })
}


pub fn held_register() -> Arc<Register> {
    Arc::new(Register {
        claimed: Mutex::new(BTreeSet::new()),
        entered: AtomicUsize::new(0),
        gate: Semaphore::new(0),
    })
}


pub fn register_store(register: Arc<Register>, key_id: &'static str) -> SharedStore {
    Arc::new(move |_scope, statement| {
        let held = Arc::clone(&register);
        Box::pin(async move {
            held.entered.fetch_add(1, Ordering::SeqCst);
            match held.gate.acquire().await {
                Ok(permit) => permit.forget(),
                Err(error) => tracing::debug!(%error, "the register gate was closed"),
            }
            let session = match statement.params.first() {
                Some(Param::Text(text)) => text.clone(),
                _other => String::new(),
            };
            let fresh = statement.sql == CLAIM_SQL && held.claimed.lock().unwrap_or_else(PoisonError::into_inner).insert(session);
            Ok(if fresh { vec![vec![Cell::Text(key_id.to_owned())]] } else { Vec::new() })
        })
    })
}


pub fn shell_keys() -> TrustedKeys {
    TrustedKeys {
        keys: BTreeMap::from([(
            SHELL_KEY_ID.to_owned(),
            TrustedKey {
                class: KeyClass::Sensitive,
                public_key: SigningKey::from_bytes(&[SHELL_SEED_BYTE; SEED_LENGTH]).verifying_key(),
                not_before: 0,
                not_after: u64::MAX,
                revoked: false,
                actions: Some(BTreeSet::from(["open_shell".to_owned()])),
            },
        )]),
    }
}


pub fn build_claim(leaf: &Leaf, agent: &str, session: &str, issued_at: u64) -> Result<Built, TestError> {
    let (secret, public) = new_claim_keypair(os_random)?;
    let fields = ShellClaimFields {
        claim_key: public,
        tenant: "acme".to_owned(),
        agent: agent.to_owned(),
        session_id: session.to_owned(),
        issued_at,
        certificate: leaf.der.clone(),
    };
    let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &leaf.key_der, &SystemRandom::new()).map_err(|error| error.to_string())?;
    let signature = pair
        .sign(&SystemRandom::new(), &shell_claim_bytes(&fields)?)
        .map_err(|error| error.to_string())?;
    let payload = encode_shell_claim(&fields, signature.as_ref())?;
    let parsed = parse_shell_claim(&payload)?;
    Ok(Built { payload, secret, parsed })
}


pub fn open_reply(built: &Built, reply: &[u8]) -> Result<ShellSecret, TestError> {
    let expectation = ShellReplyExpectation {
        key_id: SHELL_KEY_ID,
        session_id: &built.parsed.fields.session_id,
        claim: &built.parsed,
    };
    let sealed = check_shell_reply(&shell_keys(), reply, &expectation, now_seconds())?;
    Ok(open_secret(&built.secret, &built.parsed, &sealed)?)
}


pub fn proof_of(secret: ShellSecret) -> Result<Vec<u8>, TestError> {
    let mut channel = open_channel(secret, Role::Agent, "acme", AGENT, SESSION_ID)?;
    let probe = seal(&mut channel.send, &Outgoing::Tick)?;
    Ok(digest(&SHA256, &probe).as_ref().to_vec())
}


pub const CONSTANT_FILL_FN: FillFn = |buffer| os_random(&mut []).map(|()| buffer.fill(CONSTANT_FILL));


pub fn session_text(index: usize) -> String {
    format!("{index:032x}")
}


pub fn replies_to(server: &Server, subject: &str) -> Vec<Vec<u8>> {
    lock_wire(&server.hub)
        .published
        .iter()
        .filter(|(target, _bytes)| target == subject)
        .map(|(_target, bytes)| bytes.clone())
        .collect()
}


pub fn published_count(server: &Server) -> usize {
    lock_wire(&server.hub).published.len()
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


pub struct Rig {
    pub site: crate::commands::Site,
}


pub async fn rig() -> Result<Rig, TestError> {
    Ok(Rig { site: shell_site().await? })
}


pub fn runtime_of(rig: &Rig) -> Result<&platform::shell_open::ShellOpenRuntime, TestError> {
    Ok(rig.site.shell.as_ref().ok_or("no shell runtime")?)
}


pub fn context_with(rig: &Rig, store: SharedStore) -> Result<ClaimContext, TestError> {
    let mut context = shell_claim_context_of(runtime_of(rig)?, &rig.site.engine, &Arc::new(Semaphore::new(POOL)));
    context.store = store;
    Ok(context)
}


pub fn open_context(rig: &Rig) -> Result<Arc<ClaimContext>, TestError> {
    Ok(Arc::new(context_with(rig, register_store(open_register(), SHELL_KEY_ID))?))
}


pub fn start_session(context: &Arc<ClaimContext>, settings: &Arc<NatsSettings>) -> Session {
    let (held_context, held_settings) = (Arc::clone(context), Arc::clone(settings));
    Session(tokio::spawn(async move {
        if let Err(error) = shell_claim_session(&held_context, &held_settings).await {
            tracing::debug!(%error, "the test session ended");
        }
    }))
}


pub async fn subscribed(server: &Server) -> TestResult {
    eventually(|| !subjects(&server.hub).is_empty()).await
}


pub fn nats_file_for(rig: &Rig, server: &Server) -> Result<Arc<platform::commands_nats::Publisher>, TestError> {
    let path = rig.site.dir.path().join("shell-claim-nats.yaml");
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


pub async fn claim_answered(server: &Server, built: &Built, reply: &str) -> Result<Vec<u8>, TestError> {
    inject(server, SUBJECT, Some(reply), &built.payload)?;
    eventually(|| !replies_to(server, reply).is_empty()).await?;
    Ok(replies_to(server, reply).into_iter().next().ok_or("no reply")?)
}


#[test]
fn the_two_claim_settings_are_named_and_start_only() -> TestResult {
    let mut settings = SettingsMap::new();
    for key in [SETTING_SHELL_AGENT_CA_FILE, SETTING_SHELL_REVOCATION_FILE] {
        assert_eq!(shell_claim_files_of(&settings), Err(PlatformError::MissingShellSetting(key)));
        settings.insert(key.to_owned(), format!("/x/{key}"));
        assert!(BASE_START_ONLY.contains(&key), "{key}");
    }
    let files = shell_claim_files_of(&settings)?;
    assert_eq!(files.agent_ca.to_string_lossy(), format!("/x/{SETTING_SHELL_AGENT_CA_FILE}"));
    assert_eq!(files.revocations.to_string_lossy(), format!("/x/{SETTING_SHELL_REVOCATION_FILE}"));
    assert!(PlatformError::InvalidShellSetting(SETTING_SHELL_AGENT_CA_FILE)
        .to_string()
        .contains(SETTING_SHELL_AGENT_CA_FILE));
    assert_eq!(SHELL_CLAIM_SUBJECT, "shell.claim.*.*");
    assert_eq!(SHELL_CLAIM_AUDIT_KEYS, ["agent", "reason", "shell_id"]);
    assert!(Duration::from_millis(SHELL_REPLY_PUBLISH_MS) < Duration::from_secs(remote_shell::claim_model::CLAIM_DEADLINE_SECONDS));
    Ok(())
}


#[test]
fn the_authority_and_the_revocation_list_are_read_and_bad_files_are_refused() -> TestResult {
    let dir = tempfile::tempdir()?;
    shell_lines(dir.path())?;
    let files = ShellClaimFiles {
        agent_ca: dir.path().join("shell-agent-ca.pem"),
        revocations: dir.path().join("shell-revoked.yaml"),
    };
    assert_eq!(authority_of(&files)?.len(), 1);
    let listener = core_api::server::new_listener();
    let setup = open_claim_setup(&files, "acme", "platform", &listener)?;
    assert_eq!(setup.anchors.len(), 1);
    assert!(Arc::ptr_eq(&setup.secrets, &setup.secrets.clone()));
    fs::write(&files.agent_ca, "no certificate here\n")?;
    assert!(authority_of(&files).is_err_and(|error| error.to_string().contains(SETTING_SHELL_AGENT_CA_FILE)));
    fs::write(&files.agent_ca, "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n")?;
    assert!(authority_of(&files).is_err());
    fs::write(&files.agent_ca, vec![b'a'; usize::try_from(MAX_CA_FILE_BYTES)? + 1])?;
    assert!(authority_of(&files).is_err());
    let missing = ShellClaimFiles {
        agent_ca: dir.path().join("absent.pem"),
        revocations: files.revocations.clone(),
    };
    assert!(authority_of(&missing).is_err());
    fs::write(&files.agent_ca, &authority()?.pem)?;
    fs::write(&files.revocations, "revoked_serials: [\n")?;
    assert!(open_claim_setup(&files, "acme", "platform", &listener).is_err());
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_valid_claim_is_answered_and_the_stored_secret_is_the_one_the_reply_seals() -> TestResult {
    let rig = rig().await?;
    let context = open_context(&rig)?;
    let server = start_wire()?;
    let _session = start_session(&context, &settings_for(server.port));
    subscribed(&server).await?;
    assert_eq!(subjects(&server.hub), [SHELL_CLAIM_SUBJECT]);
    let built = build_claim(&issue_leaf(authority()?, AGENT)?, AGENT, SESSION_ID, now_seconds())?;
    let reply = claim_answered(&server, &built, REPLY_SUBJECT).await?;
    let sealed = open_reply(&built, &reply)?;
    let handle = terminal_secrets(runtime_of(&rig)?);
    assert!(Arc::ptr_eq(&handle.0, &runtime_of(&rig)?.claims.secrets));
    let taken = take_secret(&handle.0, "acme", SESSION_ID, now_seconds())?;
    assert_eq!(proof_of(taken)?, proof_of(sealed)?);
    assert_eq!(take_secret(&handle.0, "acme", SESSION_ID, now_seconds()).err(), Some(TakeError::Missing));
    assert_eq!(counted(&context, COUNT_CLAIMS), 1);
    let audit = audit_text(&rig.site)?;
    assert!(
        audit.contains("shell.claim") && audit.contains("issued") && audit.contains(SESSION_ID),
        "{audit}"
    );
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_second_claim_of_the_same_session_is_refused_with_no_reply() -> TestResult {
    let rig = rig().await?;
    let context = open_context(&rig)?;
    let server = start_wire()?;
    let _session = start_session(&context, &settings_for(server.port));
    subscribed(&server).await?;
    let leaf = issue_leaf(authority()?, AGENT)?;
    let first = build_claim(&leaf, AGENT, SESSION_ID, now_seconds())?;
    claim_answered(&server, &first, REPLY_SUBJECT).await?;
    let second = build_claim(&leaf, AGENT, SESSION_ID, now_seconds())?;
    inject(&server, SUBJECT, Some("_R.shell.2"), &second.payload)?;
    eventually(|| counted(&context, "shell_claims_not_open") == 1 || counted(&context, "shell_claims_already_claimed") == 1).await?;
    assert!(replies_to(&server, "_R.shell.2").is_empty());
    assert_eq!(counted(&context, COUNT_CLAIMS), 1);
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn every_refusal_publishes_nothing_and_is_counted_under_its_word() -> TestResult {
    let rig = rig().await?;
    let context = open_context(&rig)?;
    let server = start_wire()?;
    let _session = start_session(&context, &settings_for(server.port));
    subscribed(&server).await?;
    let good = issue_leaf(authority()?, AGENT)?;
    let foreign = issue_leaf(&make_authority()?, AGENT)?;
    let revoked = issue_leaf_with(authority()?, AGENT, Some(REVOKED_SERIAL))?;
    let files = &rig.site.dir.path().join("shell-revoked.yaml");
    fs::write(files, format!("revoked_serials: [\"{REVOKED_SERIAL:x}\"]\n"))?;
    reload(&runtime_of(&rig)?.claims.revocation_engine);
    let cases: Vec<(&str, &str, Vec<u8>)> = vec![
        ("shell_claims_grammar", SUBJECT, b"not a claim".to_vec()),
        (
            "shell_claims_bad_chain",
            SUBJECT,
            build_claim(&foreign, AGENT, SESSION_ID, now_seconds())?.payload,
        ),
        (
            "shell_claims_revoked",
            SUBJECT,
            build_claim(&revoked, AGENT, SESSION_ID, now_seconds())?.payload,
        ),
        (
            "shell_claims_identity",
            "shell.claim.acme.agent2",
            build_claim(&good, AGENT, SESSION_ID, now_seconds())?.payload,
        ),
        (
            "shell_claims_window",
            SUBJECT,
            build_claim(&good, AGENT, SESSION_ID, now_seconds() - STALE_SECONDS)?.payload,
        ),
    ];
    for (word, subject, payload) in &cases {
        inject(&server, subject, Some(REPLY_SUBJECT), payload)?;
        eventually(|| counted(&context, word) == 1).await?;
    }
    assert_eq!(counted(&context, COUNT_REFUSED), u64::try_from(cases.len())?);
    assert_eq!(published_count(&server), 0);
    assert_eq!(counted(&context, COUNT_CLAIMS), 0);
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn an_oversized_claim_is_cut_and_refused_by_size_before_any_parse() -> TestResult {
    let rig = rig().await?;
    let context = open_context(&rig)?;
    let server = start_wire()?;
    let _session = start_session(&context, &settings_for(server.port));
    subscribed(&server).await?;
    let built = build_claim(&issue_leaf(authority()?, AGENT)?, AGENT, SESSION_ID, now_seconds())?;
    let mut payload = built.payload.clone();
    payload.resize(MAX_SHELL_CLAIM_BYTES * OVERSIZE_FACTOR, 0);
    inject(&server, SUBJECT, Some(REPLY_SUBJECT), &payload)?;
    eventually(|| counted(&context, "shell_claims_size") == 1).await?;
    assert_eq!(counted(&context, "shell_claims_grammar"), 0);
    assert_eq!(published_count(&server), 0);
    assert!(!audit_text(&rig.site)?.contains(SESSION_ID));
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_register_row_signed_under_another_key_gets_no_reply_and_frees_its_slot() -> TestResult {
    let rig = rig().await?;
    let context = Arc::new(context_with(&rig, register_store(open_register(), OTHER_KEY_ID))?);
    assert_eq!(context.reply_key_id, SHELL_KEY_ID);
    let server = start_wire()?;
    let _session = start_session(&context, &settings_for(server.port));
    subscribed(&server).await?;
    let built = build_claim(&issue_leaf(authority()?, AGENT)?, AGENT, SESSION_ID, now_seconds())?;
    inject(&server, SUBJECT, Some(REPLY_SUBJECT), &built.payload)?;
    eventually(|| counted(&context, "shell_claims_key_mismatch") == 1).await?;
    assert_eq!(published_count(&server), 0);
    assert_eq!(
        take_secret(&runtime_of(&rig)?.claims.secrets, "acme", SESSION_ID, now_seconds()).err(),
        Some(TakeError::Missing)
    );
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_claim_with_the_audit_log_closed_gets_no_reply_and_keeps_no_secret() -> TestResult {
    let rig = rig().await?;
    let mut closed = context_with(&rig, register_store(open_register(), SHELL_KEY_ID))?;
    closed.audit = shell_claim_audit(core_api::server::new_listener());
    let context = Arc::new(closed);
    let server = start_wire()?;
    let _session = start_session(&context, &settings_for(server.port));
    subscribed(&server).await?;
    let built = build_claim(&issue_leaf(authority()?, AGENT)?, AGENT, SESSION_ID, now_seconds())?;
    inject(&server, SUBJECT, Some(REPLY_SUBJECT), &built.payload)?;
    eventually(|| counted(&context, "shell_claims_audit") == 1).await?;
    assert_eq!(published_count(&server), 0);
    assert_eq!(
        take_secret(&runtime_of(&rig)?.claims.secrets, "acme", SESSION_ID, now_seconds()).err(),
        Some(TakeError::Missing)
    );
    assert!((context.audit)(remote_shell::claim_responder::claim_entry(
        &remote_shell::claim_check::parse_subject(SUBJECT)?,
        None,
        core_audit::model::Outcome::Denied,
        "x"
    ))
    .is_err_and(|error| error.to_string().contains(AUDIT_NOT_OPEN)));
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn claims_beyond_the_responders_own_cap_are_counted_and_dropped_while_eight_are_held() -> TestResult {
    let rig = rig().await?;
    let register = held_register();
    let context = Arc::new(context_with(&rig, register_store(Arc::clone(&register), SHELL_KEY_ID))?);
    let server = start_wire()?;
    let _session = start_session(&context, &settings_for(server.port));
    subscribed(&server).await?;
    let leaf = issue_leaf(authority()?, AGENT)?;
    for index in 0..MAX_CLAIMS_IN_FLIGHT {
        let built = build_claim(&leaf, AGENT, &session_text(index), now_seconds())?;
        inject(&server, SUBJECT, Some(&format!("_R.cap.{index}")), &built.payload)?;
    }
    eventually(|| register.entered.load(Ordering::SeqCst) == MAX_CLAIMS_IN_FLIGHT).await?;
    let extra = build_claim(&leaf, AGENT, &session_text(MAX_CLAIMS_IN_FLIGHT), now_seconds())?;
    inject(&server, SUBJECT, Some("_R.cap.extra"), &extra.payload)?;
    eventually(|| counted(&context, "shell_claims_cap") == 1).await?;
    assert_eq!(register.entered.load(Ordering::SeqCst), MAX_CLAIMS_IN_FLIGHT);
    assert_eq!(published_count(&server), 0);
    register.gate.add_permits(MAX_CLAIMS_IN_FLIGHT);
    eventually(|| published_count(&server) == MAX_CLAIMS_IN_FLIGHT).await?;
    assert!(replies_to(&server, "_R.cap.extra").is_empty());
    eventually(|| context.permits.available_permits() == MAX_CLAIMS_IN_FLIGHT).await?;
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn two_claims_are_sealed_with_two_different_os_random_secrets() -> TestResult {
    let rig = rig().await?;
    let context = open_context(&rig)?;
    let server = start_wire()?;
    let _session = start_session(&context, &settings_for(server.port));
    subscribed(&server).await?;
    let leaf = issue_leaf(authority()?, AGENT)?;
    let first = build_claim(&leaf, AGENT, &session_text(1), now_seconds())?;
    let second = build_claim(&leaf, AGENT, &session_text(SECOND_SESSION_INDEX), now_seconds())?;
    let first_secret = open_reply(&first, &claim_answered(&server, &first, "_R.fill.1").await?)?;
    let second_secret = open_reply(&second, &claim_answered(&server, &second, "_R.fill.2").await?)?;
    let first_proof = proof_of(first_secret)?;
    let second_proof = proof_of(second_secret)?;
    let constant_proof = proof_of(new_shell_secret(CONSTANT_FILL_FN)?)?;
    assert_ne!(first_proof, second_proof);
    assert_ne!(first_proof, constant_proof);
    assert_ne!(second_proof, constant_proof);
    Ok(())
}


pub fn wrong_fill_lines(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|line| line.contains("fill:") && *line != "fill: os_random,")
        .map(str::to_owned)
        .collect()
}


#[test]
fn no_platform_source_line_passes_another_fill_to_the_claim_parts() -> TestResult {
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let files = fs::read_dir(&source)?
        .map(|entry| entry.map(|found| found.path()))
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .filter(|path| path.is_file())
        .collect::<Vec<_>>();
    let texts = files.iter().map(fs::read_to_string).collect::<Result<Vec<_>, _>>()?;
    texts
        .iter()
        .zip(&files)
        .for_each(|(text, path)| assert_eq!(wrong_fill_lines(text), Vec::<String>::new(), "{}", path.display()));
    let checked: usize = texts
        .iter()
        .map(|text| text.lines().filter(|line| line.trim() == "fill: os_random,").count())
        .sum();
    assert!(checked > 1);
    let shell = fs::read_to_string(source.join("shell_claim.rs"))?;
    assert!(shell.lines().any(|line| line.trim() == "fill: os_random,"));
    assert_eq!(wrong_fill_lines("    fill: constant_fill,\n"), ["fill: constant_fill,"]);
    assert_eq!(wrong_fill_lines("    fill: os_random as FillFn,\n").len(), 1);
    Ok(())
}


pub fn message_of(subject: &str, reply: Option<&str>) -> async_nats::Message {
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
    let mut context = context_with(&rig, register_store(open_register(), SHELL_KEY_ID))?;
    assert!(with_reply(&context, message_of(SUBJECT, Some(REPLY_SUBJECT))).is_some());
    assert_eq!(counted(&context, WORD_NO_REPLY), 0);
    assert!(with_reply(&context, message_of("shell.claim.-x.agent1", None)).is_none());
    assert_eq!(counted(&context, WORD_NO_REPLY), 1);
    assert!(!audit_text(&rig.site)?.contains("no_reply"));
    assert!(with_reply(&context, message_of(SUBJECT, None)).is_none());
    assert_eq!(counted(&context, WORD_NO_REPLY), SECOND_RUN);
    assert_eq!(counted(&context, COUNT_REFUSED), SECOND_RUN);
    assert!(audit_text(&rig.site)?.contains("no_reply"));
    context.audit = shell_claim_audit(core_api::server::new_listener());
    assert!(with_reply(&context, message_of(SUBJECT, None)).is_none());
    assert_eq!(counted(&context, WORD_NO_REPLY), THIRD_RUN);
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_request_without_a_reply_subject_never_claims_the_row() -> TestResult {
    let rig = rig().await?;
    let register = open_register();
    let context = Arc::new(context_with(&rig, register_store(Arc::clone(&register), SHELL_KEY_ID))?);
    let server = start_wire()?;
    let _session = start_session(&context, &settings_for(server.port));
    subscribed(&server).await?;
    let built = build_claim(&issue_leaf(authority()?, AGENT)?, AGENT, SESSION_ID, now_seconds())?;
    inject(&server, SUBJECT, None, &built.payload)?;
    eventually(|| counted(&context, WORD_NO_REPLY) == 1).await?;
    assert_eq!(register.entered.load(Ordering::SeqCst), 0);
    assert_eq!(published_count(&server), 0);
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_reply_publish_that_never_returns_is_cut_at_its_deadline() -> TestResult {
    let never: RespondFn = Box::new(|_bytes| Box::pin(std::future::pending::<Result<(), BoxError>>()));
    let limit = Duration::from_millis(SHELL_REPLY_PUBLISH_MS);
    let mut cut = Box::pin(bounded_respond(never, limit)(vec![1]));
    assert!(futures_util::poll!(cut.as_mut()).is_pending());
    tokio::time::advance(limit - Duration::from_millis(1)).await;
    assert!(futures_util::poll!(cut.as_mut()).is_pending());
    tokio::time::advance(Duration::from_millis(1)).await;
    assert!(cut.await.is_err_and(|error| error.to_string().contains("deadline")));
    let finished: RespondFn = Box::new(|_bytes| Box::pin(async { Ok(()) }));
    assert!(bounded_respond(finished, limit)(vec![1]).await.is_ok());
    let failing: RespondFn = Box::new(|_bytes| Box::pin(async { Err("refused".into()) }));
    assert!(bounded_respond(failing, limit)(vec![1])
        .await
        .is_err_and(|error| error.to_string() == "refused"));
    assert!(publish_bounded(Box::pin(async { Ok(()) }), limit).await.is_ok());
    Ok(())
}


pub fn spin_turns() -> std::ops::Range<usize> {
    0..SPIN_TURNS
}


pub async fn spin() {
    for _turn in spin_turns() {
        tokio::task::yield_now().await;
    }
}


#[tokio::test(start_paused = true)]
async fn a_claim_whose_reply_never_publishes_gives_its_permit_back_after_the_publish_deadline() -> TestResult {
    let rig = rig().await?;
    let context = context_with(&rig, register_store(open_register(), SHELL_KEY_ID))?;
    let built = build_claim(&issue_leaf(authority()?, AGENT)?, AGENT, SESSION_ID, now_seconds())?;
    let never: RespondFn = Box::new(|_bytes| Box::pin(std::future::pending::<Result<(), BoxError>>()));
    let incoming = Incoming {
        subject: SUBJECT.to_owned(),
        payload: built.payload.clone(),
        respond: bounded_respond(never, Duration::from_millis(SHELL_REPLY_PUBLISH_MS)),
    };
    let task = tokio::spawn(async move {
        answer_claim(&context, incoming).await;
        context.permits.available_permits()
    });
    spin().await;
    assert!(!task.is_finished());
    tokio::time::advance(Duration::from_millis(SHELL_REPLY_PUBLISH_MS)).await;
    spin().await;
    assert_eq!(task.await?, MAX_CLAIMS_IN_FLIGHT);
    Ok(())
}


pub fn scripted_session(context: Arc<ClaimContext>, _settings: Arc<NatsSettings>) -> SessionFuture {
    Box::pin(async move {
        remote_shell::claim_responder::count(&context, "test_session");
        if counted(&context, "test_session") % PARITY == 1 {
            Ok(())
        } else {
            Err(siem_ingest::error::NatsError::NotConnected)
        }
    })
}


#[tokio::test(start_paused = true)]
async fn every_ended_or_failed_session_waits_its_backoff_before_the_next_and_failures_are_counted() -> TestResult {
    let rig = rig().await?;
    let context = open_context(&rig)?;
    let publisher = nats_file_for(&rig, &start_wire()?)?;
    let session: ShellSessionFn = scripted_session;
    let task = tokio::spawn(run_shell_claims(Arc::clone(&context), publisher, session, SCRIPTED_SESSIONS));
    spin().await;
    assert_eq!(counted(&context, "test_session"), 1);
    assert_eq!(counted(&context, WORD_NATS_DOWN), 0);
    tokio::time::advance(Duration::from_millis(FIRST_DELAY_MS - 1)).await;
    spin().await;
    assert_eq!(counted(&context, "test_session"), 1);
    tokio::time::advance(Duration::from_millis(1)).await;
    spin().await;
    assert_eq!(counted(&context, "test_session"), SECOND_RUN);
    assert_eq!(counted(&context, WORD_NATS_DOWN), 1);
    assert_eq!(counted(&context, COUNT_REFUSED), 1);
    tokio::time::advance(Duration::from_millis(SECOND_DELAY_MS - 1)).await;
    spin().await;
    assert_eq!(counted(&context, "test_session"), SECOND_RUN);
    tokio::time::advance(Duration::from_millis(1)).await;
    spin().await;
    assert_eq!(counted(&context, "test_session"), THIRD_RUN);
    assert_eq!(counted(&context, WORD_NATS_DOWN), 1);
    tokio::time::advance(Duration::from_millis(FIRST_DELAY_MS)).await;
    spin().await;
    assert!(task.is_finished());
    task.await?;
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn the_production_entry_subscribes_on_its_own_connection_and_resubscribes_after_a_drop() -> TestResult {
    let rig = rig().await?;
    let server = start_wire()?;
    let context = open_context(&rig)?;
    let task: ClaimTask = spawn_shell_claims(Arc::clone(&context), nats_file_for(&rig, &server)?);
    subscribed(&server).await?;
    assert_eq!(subjects(&server.hub), [SHELL_CLAIM_SUBJECT]);
    inject(&server, SUBJECT, Some(REPLY_SUBJECT), b"not a claim")?;
    eventually(|| audit_text(&rig.site).is_ok_and(|text| text.contains("shell_claims_grammar"))).await?;
    assert_eq!(published_count(&server), 0);
    drop_connections(&server);
    tokio::time::sleep(Duration::from_millis(POLL_MILLIS)).await;
    subscribed(&server).await?;
    assert_eq!(subjects(&server.hub), [SHELL_CLAIM_SUBJECT]);
    drop(task);
    Ok(())
}


#[tokio::test]
async fn a_server_that_is_down_is_a_named_error() -> TestResult {
    let rig = rig().await?;
    let context = open_context(&rig)?;
    assert!(shell_claim_session(&context, &settings_for(crate::binary::CLOSED_PORT)).await.is_err());
    Ok(())
}


pub fn counting_spawn(context: Arc<ClaimContext>, _publisher: Arc<platform::commands_nats::Publisher>) -> ClaimTask {
    remote_shell::claim_responder::count(&context, "started");
    ClaimTask {
        handle: tokio::spawn(async {}),
    }
}


#[tokio::test]
async fn the_responder_is_spawned_only_after_the_audit_log_opens() -> TestResult {
    let rig = rig().await?;
    let context = open_context(&rig)?;
    let publisher = nats_file_for(&rig, &start_wire()?)?;
    let (open, opened) = tokio::sync::oneshot::channel::<()>();
    let waiting: OpenFuture = Box::pin(async move {
        if let Err(error) = opened.await {
            tracing::debug!(%error, "the open signal was dropped");
        }
    });
    let mut begun = Box::pin(spawn_when_open(waiting, Arc::clone(&context), publisher, counting_spawn));
    assert!(futures_util::poll!(begun.as_mut()).is_pending());
    assert_eq!(counted(&context, "started"), 0);
    assert!(open.send(()).is_ok());
    begun.await;
    assert_eq!(counted(&context, "started"), 1);
    Ok(())
}


#[tokio::test]
async fn the_production_start_waits_for_the_server_and_stops_on_drop() -> TestResult {
    let rig = rig().await?;
    let listener = core_api::server::new_listener();
    let started: ClaimStart = start_shell_claims_when_open(runtime_of(&rig)?, &rig.site.engine, &Arc::new(Semaphore::new(POOL)), listener);
    assert!(!started.handle.is_finished());
    drop(started);
    assert!(platform::desktop_claim::wait_open(core_api::server::new_listener())
        .now_or_never()
        .is_none());
    Ok(())
}


pub fn inject_until_audited(server: &Server, path: &Path, marker: &str, payload: &[u8]) -> TestResult {
    let attempt = |_attempt: usize| {
        let sent = inject(server, SUBJECT, Some(REPLY_SUBJECT), payload).map_err(|error| error.to_string());
        std::thread::sleep(Duration::from_millis(POLL_MILLIS));
        let present = fs::read_to_string(path).is_ok_and(|text| text.contains(marker));
        (sent.is_err() || present).then_some(sent.map(|_count| ()))
    };
    (0..POLLS).find_map(attempt).ok_or("the claim was never refused")??;
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn the_served_binary_subscribes_with_the_shell_pair_and_to_nothing_without_it() -> TestResult {
    let server = start_wire()?;
    for with_pair in [true, false] {
        let dir = tempfile::tempdir()?;
        let (fake, ca_pem) = crate::binary::fake_with(crate::binary::accepting()).await?;
        let base = crate::commands_site::commands_lines_for(dir.path(), server.port)?;
        let pair = if with_pair { shell_lines(dir.path())? } else { String::new() };
        let lines = format!("{base}{pair}");
        let module_file = crate::binary::write_site(dir.path(), fake.port, &ca_pem, SHELL_MODULES, &lines)?;
        let before = lock_wire(&server.hub).connections;
        let audit = dir.path().join("audit.log");
        tokio::task::block_in_place(|| {
            crate::binary::serve_then(&module_file, &|_address| {
                if with_pair {
                    wait_for(&server, |wire| !wire.subscriptions.is_empty())?;
                    assert_eq!(subjects(&server.hub), [SHELL_CLAIM_SUBJECT]);
                    inject(&server, SUBJECT, Some(REPLY_SUBJECT), b"not a claim")?;
                    wait_audit(&audit, "shell_claims_grammar")
                } else {
                    assert!(wait_within(&server, Duration::from_secs(GRACE_SECONDS), |wire| wire.connections > before).is_err());
                    assert!(subjects(&server.hub).is_empty());
                    Ok(())
                }
            })
        })?;
        drop_connections(&server);
    }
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
        shell_lines(dir.path())?
    );
    let module_file = crate::binary::write_site(dir.path(), fake.port, &ca_pem, SHELL_MODULES, &lines)?;
    let audit = dir.path().join("audit.log");
    let leaf = issue_leaf_with(authority()?, AGENT, Some(REVOKED_SERIAL))?;
    let built = build_claim(&leaf, AGENT, SESSION_ID, now_seconds())?;
    tokio::task::block_in_place(|| {
        crate::binary::serve_then(&module_file, &|_address| {
            wait_for(&server, |wire| !wire.subscriptions.is_empty())?;
            fs::write(
                dir.path().join("shell-revoked.yaml"),
                format!("revoked_serials: [\"{REVOKED_SERIAL:x}\"]\n"),
            )?;
            inject_until_audited(&server, &audit, "\"reason\":\"shell_claims_revoked\"", &built.payload)
        })
    })?;
    drop_connections(&server);
    Ok(())
}


#[test]
fn the_nats_reply_publish_of_a_claim_is_always_wrapped_in_the_deadline() -> TestResult {
    let shell = fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("src").join("shell_claim.rs"))?;
    let respond_lines: Vec<&str> = shell.lines().map(str::trim).filter(|line| line.starts_with("respond:")).collect();
    assert_eq!(respond_lines.len(), 1);
    assert!(respond_lines
        .iter()
        .all(|line| line.starts_with("respond: bounded_respond(nats_respond(")));
    assert!(respond_lines.iter().all(|line| line.contains("SHELL_REPLY_PUBLISH_MS")));
    Ok(())
}


const SECOND_SHELL_KEY_ID: &str = "shell-2";


const SECOND_SHELL_SEED_BYTE: u8 = 32;


const EXTRA_PAYLOAD_BYTES: usize = 1 << 20;


const BURST_FRAMES: usize = 4_000;


const BURST_BOUND: u64 = 512;


const SENTINEL_POLLS: usize = 500;


#[tokio::test]
async fn the_payload_of_a_request_is_cut_one_byte_past_the_claim_limit_before_any_copy() -> TestResult {
    let server = start_wire()?;
    let client = async_nats::connect(format!("nats://127.0.0.1:{}", server.port)).await?;
    let mut message = message_of(SUBJECT, Some(REPLY_SUBJECT));
    message.payload = bytes::Bytes::from(vec![u8::MIN; MAX_SHELL_CLAIM_BYTES + EXTRA_PAYLOAD_BYTES]);
    let incoming = incoming_of(&client, message, REPLY_SUBJECT.into());
    assert_eq!(incoming.payload.len(), MAX_SHELL_CLAIM_BYTES + 1);
    let mut short = message_of(SUBJECT, Some(REPLY_SUBJECT));
    short.payload = bytes::Bytes::from_static(b"abc");
    assert_eq!(incoming_of(&client, short, REPLY_SUBJECT.into()).payload, b"abc");
    Ok(())
}


#[tokio::test]
async fn the_reply_signer_and_key_id_come_from_the_one_snapshot_taken_at_start_across_a_rotation() -> TestResult {
    let rig = rig().await?;
    let runtime = runtime_of(&rig)?;
    let context = shell_claim_context_of(runtime, &rig.site.engine, &Arc::new(Semaphore::new(POOL)));
    let text = fs::read_to_string(&rig.site.module_file)?
        .replace(
            &format!("{}: {SHELL_KEY_ID}", platform::merge::SETTING_SHELL_KEY_ID),
            &format!("{}: {SECOND_SHELL_KEY_ID}", platform::merge::SETTING_SHELL_KEY_ID),
        )
        .replace("shell.seed", "shell2.seed");
    fs::write(&rig.site.module_file, text)?;
    assert!(matches!(
        core_config::reload::reload(&runtime.shell),
        core_config::reload::ReloadOutcome::Applied { .. }
    ));
    assert_eq!(core_config::reload::current_config(&runtime.shell).key_id, SECOND_SHELL_KEY_ID);
    let message = b"one snapshot";
    let signed = (context.reply_signer)(message).map_err(|error| error.to_string())?;
    let before = SigningKey::from_bytes(&[SHELL_SEED_BYTE; SEED_LENGTH]).sign(message).to_bytes().to_vec();
    let after = SigningKey::from_bytes(&[SECOND_SHELL_SEED_BYTE; SEED_LENGTH])
        .sign(message)
        .to_bytes()
        .to_vec();
    assert_ne!(before, after);
    assert_eq!(context.reply_key_id, SHELL_KEY_ID);
    assert_eq!(signed, before);
    Ok(())
}


pub async fn run_listener(listener: &core_api::types::SharedListener, dir: &Path) -> Result<JoinHandle<()>, TestError> {
    crate::single_read::private_file(&dir.join("store.key"), &[crate::single_read::KEY_FILL; crate::single_read::KEY_BYTES])?;
    fs::write(dir.join("compromised.txt"), "passwordpassword\n")?;
    let module_file = dir.join("platform.yaml");
    fs::write(&module_file, crate::single_read::module_text(dir))?;
    let loaded = core_config::load::load_module(&module_file)?;
    let running = listener.clone();
    let parts = (axum::Router::new(), core_api::types::AccessTable::new(), vec![]);
    Ok(tokio::spawn(async move {
        if let Err(error) = core_api::server::run_loaded(&module_file, loaded, parts, &["modules"], running, None, Vec::new()).await {
            tracing::debug!(%error, "the stand-in server ended");
        }
    }))
}


#[tokio::test(flavor = "multi_thread")]
async fn the_production_start_subscribes_only_once_the_listener_listens() -> TestResult {
    let rig = rig().await?;
    let server = start_wire()?;
    let mut runtime = runtime_of(&rig)?.clone();
    runtime.commands.publisher = nats_file_for(&rig, &server)?;
    let listener = core_api::server::new_listener();
    let started: ClaimStart = start_shell_claims_when_open(&runtime, &rig.site.engine, &Arc::new(Semaphore::new(POOL)), listener.clone());
    assert!(tokio::task::block_in_place(|| wait_within(&server, Duration::from_secs(GRACE_SECONDS), |wire| wire.connections > 0)).is_err());
    assert!(subjects(&server.hub).is_empty());
    let dir = tempfile::tempdir()?;
    let serving = run_listener(&listener, dir.path()).await?;
    core_api::server::listening_address(&listener)
        .await
        .ok_or("the stand-in server did not start")?;
    subscribed(&server).await?;
    assert_eq!(subjects(&server.hub), [SHELL_CLAIM_SUBJECT]);
    core_api::server::stop_listener(&listener, None);
    serving.await?;
    drop(started);
    Ok(())
}


#[tokio::test]
async fn a_burst_far_larger_than_the_small_subscription_capacity_is_cut_by_the_client_buffer() -> TestResult {
    let rig = rig().await?;
    let context = open_context(&rig)?;
    let server = start_wire()?;
    let _session = start_session(&context, &settings_for(server.port));
    subscribed(&server).await?;
    inject_burst(&server, SUBJECT, REPLY_SUBJECT, b"x", BURST_FRAMES)?;
    let sentinel_seen = || counted(&context, WORD_NO_REPLY) > 0;
    for _attempt in 0..SENTINEL_POLLS {
        if !sentinel_seen() {
            inject(&server, SUBJECT, None, b"x")?;
            tokio::time::sleep(Duration::from_millis(POLL_MILLIS)).await;
        }
    }
    assert!(sentinel_seen());
    let answered = counted(&context, "shell_claims_grammar");
    assert!(answered > 0);
    assert!(answered < BURST_BOUND, "{answered} of {BURST_FRAMES} frames were queued");
    Ok(())
}
