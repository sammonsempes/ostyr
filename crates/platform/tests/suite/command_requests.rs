use crate::commands::{audit_text, code_of, post, published, site_with_runtime, Site, HANG_GUARD};
use crate::commands_sensitive::{sensitive_lines, session_for, Wiring, FULL};
use crate::fixture::{ANALYST, AUDITOR, COMMANDER, POLICIER, READER, RESPONDER, UPDATER};
use crate::types::{Case, Failure, Seen, TestError, TestResult};
use agent_command::model::Action;
use axum::body::Body;
use command_issue::limits::Limits;
use core_api::server::new_listener;
use notify::event::{AccessKind, EventKind};
use notify::{recommended_watcher, RecursiveMode, Watcher};
use platform::command_requests::{
    command_digest, hex_of, pg_store, policy_summary, request_refusal, requested_view, update_summary, StoredCommand, DIGEST_DOMAIN, SEPARATOR,
};
use platform::commands::{append_record, commands_access, commands_document, CommandsRuntime, Refusal, INTERNAL};
use platform::merge::ACTOR;
use platform::types::{EncodeFn, StoreCommandFn, StoreFuture};
use remote_shell::error::{RequestError, StoreError};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs;
use std::sync::mpsc::channel;
use std::sync::{Arc, Mutex, PoisonError};
use tokio::sync::Semaphore;


const UPDATE_REQUESTS: &str = "/commands/update/requests";


const POLICY_REQUESTS: &str = "/commands/change_policy/requests";


const POOL: usize = 4;


const SHA_BYTES: usize = 32;


const SIGNATURE_BYTES: usize = 64;


const SIGNATURE_BYTE: u8 = 0xcd;


const UPDATE_SIZE: u64 = 1_000;


const POLICY_VERSION: u64 = 3;


const POLICY_TEXT: &str = "settings:\n  poll_seconds: 90\n";


const TICKET: &str = "CHG-1";


const FAKE_ID: &str = "0123456789abcdef0123456789abcdef";


const STATUS_CREATED: u16 = 201;


const STATUS_BAD_REQUEST: u16 = 400;


const STATUS_UNAUTHORIZED: u16 = 401;


const STATUS_FORBIDDEN: u16 = 403;


const STATUS_NOT_FOUND: u16 = 404;


const STATUS_TOO_LARGE: u16 = 413;


const STATUS_UNPROCESSABLE: u16 = 422;


const STATUS_TOO_MANY: u16 = 429;


const STATUS_INTERNAL: u16 = 500;


const STATUS_UNAVAILABLE: u16 = 503;


const LIFETIME: i64 = 900;


const ID_CHARS: usize = 32;


const DIGEST_CHARS: usize = 64;


const BYTE_FIFTEEN: u8 = 15;


const BYTE_MAX: u8 = 255;


const SMALL_SIZE: u64 = 5;


const TWO: usize = 2;


const BIG_BODY: usize = 2_048;


const MAX_EVENTS: usize = 10_000;


const PREFIX_CHARS: usize = 12;


const BAD_UTF8: [u8; 2] = [0xff, 0xfe];


fn locked<Value>(mutex: &Mutex<Value>) -> std::sync::MutexGuard<'_, Value> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}


fn recording(seen: &Seen, failure: &Failure) -> StoreCommandFn {
    let (kept, refusal) = (Arc::clone(seen), Arc::clone(failure));
    Arc::new(move |_engine, _permits, tenant, stored, now| -> StoreFuture {
        locked(&kept).push((tenant, stored, now));
        let outcome = locked(&refusal).map_or_else(|| Ok(FAKE_ID.to_owned()), |make| Err(make()));
        Box::pin(async move { outcome })
    })
}


fn failing_encode(_action: &Action) -> Result<Vec<u8>, postcard::Error> {
    Err(postcard::Error::SerializeBufferFull)
}


pub struct Harness {
    pub site: Site,
    pub seen: Seen,
    failure: Failure,
}


pub async fn harness_with(wiring: Wiring, pool: usize, encode: Option<EncodeFn>, injected: bool) -> Result<Harness, TestError> {
    let seen: Seen = Arc::new(Mutex::new(Vec::new()));
    let failure: Failure = Arc::new(Mutex::new(None));
    let (seen_for, failure_for) = (Arc::clone(&seen), Arc::clone(&failure));
    let site = site_with_runtime(
        Limits::default(),
        pool,
        append_record,
        &|dir| sensitive_lines(dir, wiring),
        &move |runtime: CommandsRuntime| CommandsRuntime {
            store_request: if injected {
                recording(&seen_for, &failure_for)
            } else {
                runtime.store_request
            },
            encode: encode.unwrap_or(runtime.encode),
            ..runtime
        },
    )
    .await?;
    Ok(Harness { site, seen, failure })
}


pub async fn harness() -> Result<Harness, TestError> {
    harness_with(FULL, POOL, None, true).await
}


pub fn update_body(agent: &str) -> Value {
    json!({
        "agent": agent,
        "version": "1.2.3",
        "sha256": "ab".repeat(SHA_BYTES),
        "size": UPDATE_SIZE,
        "release_signature": "cd".repeat(SIGNATURE_BYTES),
        "ticket": TICKET,
    })
}


pub fn policy_body(agent: &str, name: &str) -> Value {
    json!({"agent": agent, "version": POLICY_VERSION, "policy_name": name, "ticket": TICKET})
}


pub fn with_field(mut body: Value, key: &str, value: Value) -> Value {
    if let Some(map) = body.as_object_mut() {
        map.insert(key.to_owned(), value);
    }
    body
}


fn without_field(mut body: Value, key: &str) -> Value {
    if let Some(map) = body.as_object_mut() {
        map.remove(key);
    }
    body
}


fn expected_digest(agent: &str, action: &Action) -> Result<String, TestError> {
    let digest = Sha256::new()
        .chain_update(b"ostyr-command-approval/v1\0")
        .chain_update(b"acme")
        .chain_update([0])
        .chain_update(agent.as_bytes())
        .chain_update([0])
        .chain_update(postcard::to_stdvec(action)?)
        .finalize();
    Ok(digest.iter().map(|byte| format!("{byte:02x}")).collect())
}


fn update_action() -> Action {
    Action::Update {
        version: "1.2.3".to_owned(),
        sha256: "ab".repeat(SHA_BYTES),
        size: UPDATE_SIZE,
        release_signature: [SIGNATURE_BYTE; SIGNATURE_BYTES],
    }
}


fn sha_prefix(text: &str) -> String {
    hex_of(&Sha256::digest(text.as_bytes())).chars().take(PREFIX_CHARS).collect()
}


async fn as_user(harness: &Harness, user: &str, path: &str, body: &Value) -> Result<(u16, Value), TestError> {
    let token = session_for(&harness.site, user)?;
    post(&harness.site, Some(&token), path, body.to_string()).await
}


pub async fn admin(harness: &Harness, path: &str, body: &Value) -> Result<(u16, Value), TestError> {
    as_user(harness, COMMANDER, path, body).await
}


pub fn stored_of(harness: &Harness) -> Vec<(String, StoredCommand, i64)> {
    locked(&harness.seen).clone()
}


#[tokio::test]
async fn an_update_request_stores_the_platforms_digest_and_issues_nothing() -> TestResult {
    let harness = harness().await?;
    let (status, json) = admin(&harness, UPDATE_REQUESTS, &update_body("agent1")).await?;
    assert_eq!(status, STATUS_CREATED, "{json}");
    assert_eq!(json.get("request_id"), Some(&json!(FAKE_ID)));
    assert_eq!(
        json.get("summary").and_then(Value::as_str),
        Some(format!("update version=1.2.3 sha256={} size={UPDATE_SIZE}", "ab".repeat(SHA_BYTES)).as_str())
    );
    let created = json.get("created_at").and_then(Value::as_i64).ok_or("no created_at")?;
    assert_eq!(json.get("expires_at").and_then(Value::as_i64), Some(created + LIFETIME));
    let stored = stored_of(&harness);
    let (tenant, row, now) = stored.first().ok_or("nothing stored")?;
    assert_eq!(stored.len(), 1);
    assert_eq!((tenant.as_str(), *now), ("acme", created));
    assert_eq!(
        (row.requester.as_str(), row.asset.as_str(), row.ticket.as_str(), row.action.as_str()),
        (COMMANDER, "agent1", TICKET, "update")
    );
    assert_eq!(row.digest, expected_digest("agent1", &update_action())?);
    assert_eq!(row.digest.len(), DIGEST_CHARS);
    for (key, kept) in [
        ("agent", &row.asset),
        ("action", &row.action),
        ("ticket", &row.ticket),
        ("digest", &row.digest),
    ] {
        assert_eq!(json.get(key).and_then(Value::as_str), Some(kept.as_str()), "{key}");
    }
    assert_eq!(
        Some(&row.summary),
        json.get("summary").and_then(Value::as_str).map(str::to_owned).as_ref()
    );
    assert!(published(&harness.site).is_empty());
    assert_eq!(harness.site.script.counter.load(std::sync::atomic::Ordering::SeqCst), 0);
    let audit = audit_text(&harness.site)?;
    assert!(
        audit.contains("\"command.request\"") && audit.contains("approval_request") && audit.contains(FAKE_ID),
        "{audit}"
    );
    assert!(
        !audit.contains(&row.digest) && !audit.contains(&"cd".repeat(SIGNATURE_BYTES)) && !audit.contains("REDACTED"),
        "{audit}"
    );
    Ok(())
}


#[tokio::test]
async fn the_digest_binds_the_tenant_the_agent_and_every_field_of_the_action() -> TestResult {
    let harness = harness().await?;
    let bodies = [
        update_body("agent1"),
        update_body("agent2"),
        with_field(update_body("agent1"), "version", json!("1.2.4")),
        with_field(update_body("agent1"), "size", json!(UPDATE_SIZE + 1)),
        with_field(update_body("agent1"), "sha256", json!("ac".repeat(SHA_BYTES))),
        with_field(update_body("agent1"), "release_signature", json!("ce".repeat(SIGNATURE_BYTES))),
    ];
    for body in &bodies {
        assert_eq!(admin(&harness, UPDATE_REQUESTS, body).await?.0, STATUS_CREATED);
    }
    let digests = stored_of(&harness).into_iter().map(|(_, row, _)| row.digest).collect::<Vec<_>>();
    assert_eq!(digests.len(), bodies.len());
    assert!(digests
        .iter()
        .enumerate()
        .all(|(i, first)| digests.iter().skip(i + 1).all(|second| first != second)));
    let ticket_only = with_field(update_body("agent1"), "ticket", json!("CHG-2"));
    assert_eq!(admin(&harness, UPDATE_REQUESTS, &ticket_only).await?.0, STATUS_CREATED);
    let stored = stored_of(&harness);
    assert_eq!(stored.last().map(|(_, row, _)| row.digest.clone()), digests.first().cloned());
    Ok(())
}


#[test]
fn the_digest_domain_the_separators_and_the_tenant_are_fixed() -> TestResult {
    assert_eq!(DIGEST_DOMAIN, b"ostyr-command-approval/v1\0");
    assert_eq!(SEPARATOR, [0]);
    let encode: EncodeFn = postcard::to_stdvec::<Action>;
    let first = command_digest(encode, "acme", "agent1", &update_action())?;
    assert_eq!(first, expected_digest("agent1", &update_action())?);
    assert_ne!(first, command_digest(encode, "acme2", "agent1", &update_action())?);
    assert_ne!(
        command_digest(encode, "ab", "c", &update_action())?,
        command_digest(encode, "a", "bc", &update_action())?
    );
    assert!(command_digest(failing_encode, "acme", "agent1", &update_action()).is_err());
    assert_eq!(hex_of(&[0, BYTE_FIFTEEN, BYTE_MAX]), "000fff");
    assert_eq!(update_summary("1.2.3", "ab", SMALL_SIZE), "update version=1.2.3 sha256=ab size=5");
    assert_eq!(
        policy_summary("web", POLICY_VERSION, "abc"),
        "change_policy name=web version=3 digest12=abc"
    );
    assert_eq!(Refusal::from(postcard::Error::SerializeBufferFull).code, INTERNAL.code);
    Ok(())
}


#[tokio::test]
async fn a_policy_request_digests_the_bytes_it_read_and_never_a_client_digest() -> TestResult {
    let harness = harness().await?;
    let tree = harness.site.dir.path().join("policies");
    fs::write(tree.join("web-1.yaml"), POLICY_TEXT)?;
    let (status, json) = admin(&harness, POLICY_REQUESTS, &policy_body("agent1", "web-1")).await?;
    assert_eq!(status, STATUS_CREATED, "{json}");
    let action = Action::ChangePolicy {
        version: POLICY_VERSION,
        policy: POLICY_TEXT.to_owned(),
    };
    let stored = stored_of(&harness);
    let (_, row, _) = stored.first().ok_or("nothing stored")?;
    assert_eq!(row.digest, expected_digest("agent1", &action)?);
    assert_eq!(row.action, "change_policy");
    assert_eq!(json.get("action"), Some(&json!("change_policy")));
    assert_eq!(json.get("digest"), Some(&json!(row.digest)));
    assert_eq!(
        row.summary,
        format!("change_policy name=web-1 version=3 digest12={}", sha_prefix(POLICY_TEXT))
    );
    assert!(!json.to_string().contains("poll_seconds") && !audit_text(&harness.site)?.contains("poll_seconds"));
    fs::write(tree.join("web-1.yaml"), "settings:\n  poll_seconds: 91\n")?;
    assert_eq!(admin(&harness, POLICY_REQUESTS, &policy_body("agent1", "web-1")).await?.0, STATUS_CREATED);
    let after = stored_of(&harness);
    assert_ne!(after.last().map(|(_, newer, _)| newer.digest.clone()), Some(row.digest.clone()));
    let with_digest = with_field(policy_body("agent1", "web-1"), "digest", json!("00".repeat(SHA_BYTES)));
    assert_eq!(admin(&harness, POLICY_REQUESTS, &with_digest).await?.0, STATUS_BAD_REQUEST);
    assert_eq!(stored_of(&harness).len(), TWO);
    Ok(())
}


#[test]
fn the_reply_repeats_what_was_stored_field_by_field() -> TestResult {
    let stored = StoredCommand {
        requester: "r".to_owned(),
        asset: "a".to_owned(),
        ticket: "t".to_owned(),
        action: "c".to_owned(),
        digest: "d".to_owned(),
        summary: "s".to_owned(),
    };
    assert_eq!(
        serde_json::to_value(requested_view(stored, "i".to_owned(), 1))?,
        json!({"request_id": "i", "created_at": 1, "expires_at": 1 + LIFETIME, "agent": "a", "action": "c", "ticket": "t", "digest": "d", "summary": "s"})
    );
    Ok(())
}


#[tokio::test]
async fn a_policy_request_opens_the_policy_file_once() -> TestResult {
    let harness = harness().await?;
    let tree = harness.site.dir.path().join("policies");
    fs::write(tree.join("web-1.yaml"), POLICY_TEXT)?;
    let token = session_for(&harness.site, COMMANDER)?;
    let (sender, receiver) = channel();
    let mut watcher = recommended_watcher(sender)?;
    watcher.watch(&tree, RecursiveMode::NonRecursive)?;
    let (status, _) = post(&harness.site, Some(&token), POLICY_REQUESTS, policy_body("agent1", "web-1").to_string()).await?;
    assert_eq!(status, STATUS_CREATED);
    fs::write(tree.join("sentinel-end"), "x")?;
    let mut opens = 0;
    let mut done = false;
    let mut events = 0;
    while !done && events < MAX_EVENTS {
        let event = receiver.recv_timeout(HANG_GUARD)??;
        events += 1;
        let ours = event.paths.iter().any(|path| path.file_name().is_some_and(|file| file == "web-1.yaml"));
        let sentinel = event.paths.iter().any(|path| path.file_name().is_some_and(|file| file == "sentinel-end"));
        opens += usize::from(ours && matches!(event.kind, EventKind::Access(AccessKind::Open(_))));
        done = sentinel && matches!(event.kind, EventKind::Create(_));
    }
    assert_eq!(opens, 1);
    Ok(())
}


#[tokio::test]
async fn each_request_route_needs_the_actions_own_permission() -> TestResult {
    let harness = harness().await?;
    fs::write(harness.site.dir.path().join("policies").join("web.yaml"), POLICY_TEXT)?;
    for (path, body) in [(UPDATE_REQUESTS, update_body("agent1")), (POLICY_REQUESTS, policy_body("agent1", "web"))] {
        assert_eq!(post(&harness.site, None, path, body.to_string()).await?.0, STATUS_UNAUTHORIZED);
        for user in [READER, ANALYST, AUDITOR, RESPONDER] {
            assert_eq!(as_user(&harness, user, path, &body).await?.0, STATUS_FORBIDDEN, "{user} {path}");
        }
    }
    assert!(stored_of(&harness).is_empty());
    assert_eq!(
        as_user(&harness, POLICIER, UPDATE_REQUESTS, &update_body("agent1")).await?.0,
        STATUS_FORBIDDEN
    );
    assert_eq!(
        as_user(&harness, UPDATER, POLICY_REQUESTS, &policy_body("agent1", "web")).await?.0,
        STATUS_FORBIDDEN
    );
    assert!(stored_of(&harness).is_empty());
    assert_eq!(
        as_user(&harness, UPDATER, UPDATE_REQUESTS, &update_body("agent1")).await?.0,
        STATUS_CREATED
    );
    assert_eq!(
        as_user(&harness, POLICIER, POLICY_REQUESTS, &policy_body("agent1", "web")).await?.0,
        STATUS_CREATED
    );
    assert_eq!(stored_of(&harness).len(), TWO);
    let access = commands_access();
    assert!(access.values().all(|rule| rule.sensitive));
    let paths = commands_document().paths.paths.keys().cloned().collect::<Vec<_>>();
    assert!(paths.iter().any(|path| path == UPDATE_REQUESTS) && paths.iter().any(|path| path == POLICY_REQUESTS));
    Ok(())
}


#[tokio::test]
async fn a_refused_body_stores_nothing_and_is_audited_denied() -> TestResult {
    let harness = harness().await?;
    let token = session_for(&harness.site, COMMANDER)?;
    let good = update_body("agent1");
    let cases: Vec<(String, String, u16)> = vec![
        (
            UPDATE_REQUESTS.to_owned(),
            with_field(good.clone(), "digest", json!("x")).to_string(),
            STATUS_BAD_REQUEST,
        ),
        (
            UPDATE_REQUESTS.to_owned(),
            with_field(good.clone(), "tenant", json!("b")).to_string(),
            STATUS_BAD_REQUEST,
        ),
        (
            UPDATE_REQUESTS.to_owned(),
            with_field(good.clone(), "requester", json!("eve")).to_string(),
            STATUS_BAD_REQUEST,
        ),
        (
            UPDATE_REQUESTS.to_owned(),
            without_field(good.clone(), "ticket").to_string(),
            STATUS_BAD_REQUEST,
        ),
        (UPDATE_REQUESTS.to_owned(), "not json".to_owned(), STATUS_BAD_REQUEST),
        (format!("{UPDATE_REQUESTS}?tenant=b"), good.to_string(), STATUS_BAD_REQUEST),
        (
            UPDATE_REQUESTS.to_owned(),
            with_field(good.clone(), "ticket", json!("x".repeat(BIG_BODY))).to_string(),
            STATUS_TOO_LARGE,
        ),
        (UPDATE_REQUESTS.to_owned(), update_body("-x").to_string(), STATUS_BAD_REQUEST),
        (
            UPDATE_REQUESTS.to_owned(),
            with_field(good.clone(), "release_signature", json!("zz")).to_string(),
            STATUS_BAD_REQUEST,
        ),
        (
            UPDATE_REQUESTS.to_owned(),
            with_field(good, "version", json!("../x")).to_string(),
            STATUS_BAD_REQUEST,
        ),
    ];
    for (path, body, expected) in cases {
        let (status, json) = post(&harness.site, Some(&token), &path, body).await?;
        assert_eq!(status, expected, "{path} {json}");
    }
    assert!(stored_of(&harness).is_empty());
    let audit = audit_text(&harness.site)?;
    assert!(audit.contains("\"command.request\"") && audit.contains("\"denied\""), "{audit}");
    Ok(())
}


#[tokio::test]
async fn a_policy_request_refuses_each_bad_name_file_and_configuration() -> TestResult {
    let harness = harness().await?;
    let tree = harness.site.dir.path().join("policies");
    for name in ["../x", "A", "a b", ""] {
        let (status, json) = admin(&harness, POLICY_REQUESTS, &policy_body("agent1", name)).await?;
        assert_eq!((status, code_of(&json)), (STATUS_BAD_REQUEST, "invalid_policy_name"), "{name}");
    }
    let (missing, json) = admin(&harness, POLICY_REQUESTS, &policy_body("agent1", "absent")).await?;
    assert_eq!((missing, code_of(&json)), (STATUS_NOT_FOUND, "policy_not_found"));
    fs::write(tree.join("bad.yaml"), BAD_UTF8)?;
    let (unusable, unusable_json) = admin(&harness, POLICY_REQUESTS, &policy_body("agent1", "bad")).await?;
    assert_eq!((unusable, code_of(&unusable_json)), (STATUS_UNPROCESSABLE, "policy_unusable"));
    let (agent, _) = admin(&harness, POLICY_REQUESTS, &policy_body("-x", "bad")).await?;
    assert_eq!(agent, STATUS_BAD_REQUEST);
    let (version, _) = admin(&harness, POLICY_REQUESTS, &with_field(policy_body("agent1", "bad"), "version", json!(0))).await?;
    assert_eq!(version, STATUS_BAD_REQUEST);
    assert!(stored_of(&harness).is_empty());
    let bare = harness_with(
        Wiring {
            release: false,
            policy: false,
            policies_dir: false,
        },
        POOL,
        None,
        true,
    )
    .await?;
    let (policy_off, off_json) = admin(&bare, POLICY_REQUESTS, &policy_body("agent1", "web")).await?;
    assert_eq!((policy_off, code_of(&off_json)), (STATUS_UNAVAILABLE, "not_configured"));
    let (update_off, update_json) = admin(&bare, UPDATE_REQUESTS, &update_body("agent1")).await?;
    assert_eq!((update_off, code_of(&update_json)), (STATUS_UNAVAILABLE, "not_configured"));
    assert!(stored_of(&bare).is_empty());
    Ok(())
}


fn invalid_ticket() -> RequestError {
    RequestError::Invalid { field: "ticket" }
}


fn invalid_asset() -> RequestError {
    RequestError::Invalid { field: "asset" }
}


fn invalid_requester() -> RequestError {
    RequestError::Invalid { field: "requester" }
}


fn requester_full() -> RequestError {
    RequestError::RequesterFull
}


fn tenant_full() -> RequestError {
    RequestError::TenantFull
}


fn day_full() -> RequestError {
    RequestError::DayFull
}


fn pool_busy() -> RequestError {
    RequestError::Store(StoreError::Lease(alerts::error::StoreError::Busy))
}


fn pool_down() -> RequestError {
    RequestError::Store(StoreError::Lease(alerts::error::StoreError::Pg(core_pg::error::PgError::InvalidTenant)))
}


fn store_down() -> RequestError {
    RequestError::Store(StoreError::Pg(core_pg::error::PgError::InvalidTenant))
}


fn other_field() -> RequestError {
    RequestError::Invalid { field: "summary" }
}


fn not_available() -> RequestError {
    RequestError::NotAvailable
}


#[tokio::test]
async fn every_store_refusal_has_its_own_fixed_answer() -> TestResult {
    let harness = harness().await?;
    let table: Vec<Case> = vec![
        (invalid_ticket, STATUS_BAD_REQUEST, "invalid_ticket"),
        (invalid_asset, STATUS_BAD_REQUEST, "invalid_agent"),
        (invalid_requester, STATUS_FORBIDDEN, "identity_refused"),
        (requester_full, STATUS_TOO_MANY, "too_many_pending"),
        (tenant_full, STATUS_TOO_MANY, "too_many_pending"),
        (day_full, STATUS_TOO_MANY, "too_many_pending"),
        (pool_busy, STATUS_TOO_MANY, "too_many_requests"),
        (pool_down, STATUS_UNAVAILABLE, "command_unavailable"),
        (store_down, STATUS_UNAVAILABLE, "command_unavailable"),
        (other_field, STATUS_INTERNAL, "internal"),
        (not_available, STATUS_INTERNAL, "internal"),
        (day_full, STATUS_TOO_MANY, "too_many_pending"),
    ];
    for (make, expected, code) in table {
        *locked(&harness.failure) = Some(make);
        let (status, json) = admin(&harness, UPDATE_REQUESTS, &update_body("agent1")).await?;
        assert_eq!((status, code_of(&json)), (expected, code));
        assert_eq!(request_refusal(&make()).code, code);
        let text = json.to_string();
        assert!(!text.contains("ticket=") && !text.contains("PgError"), "{text}");
    }
    let audit = audit_text(&harness.site)?;
    assert!(audit.contains("identity_refused") && audit.contains("too_many_pending"), "{audit}");
    Ok(())
}


#[tokio::test]
async fn an_encoding_failure_is_a_fixed_500_and_stores_nothing() -> TestResult {
    let harness = harness_with(FULL, POOL, Some(failing_encode), true).await?;
    let (status, json) = admin(&harness, UPDATE_REQUESTS, &update_body("agent1")).await?;
    assert_eq!((status, code_of(&json)), (STATUS_INTERNAL, "internal"));
    assert!(stored_of(&harness).is_empty());
    Ok(())
}


#[tokio::test]
async fn the_production_store_registers_the_row_with_the_digest_through_the_register_function() -> TestResult {
    let mut harness = harness_with(FULL, POOL, None, false).await?;
    let (status, json) = admin(&harness, UPDATE_REQUESTS, &update_body("agent1")).await?;
    assert_eq!(status, STATUS_CREATED, "{json}");
    let id = json.get("request_id").and_then(Value::as_str).ok_or("no id")?;
    assert!(id.len() == ID_CHARS && id.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)));
    let statements = std::iter::from_fn(|| harness.site.fake.statements.try_recv().ok()).collect::<Vec<_>>();
    let params = statements
        .iter()
        .find(|text| text.starts_with("PARAMS") && text.contains("agent1") && text.contains("CHG-1"))
        .ok_or("no bind of the create")?;
    assert!(
        params.contains(&expected_digest("agent1", &update_action())?) && params.contains(COMMANDER) && params.contains(id),
        "{params}"
    );
    assert!(
        statements.iter().any(|text| text.contains("remote_shell_command_request_create")),
        "{statements:?}"
    );
    *locked(&harness.site.script.failing) = Some("remote_shell_command_request_create");
    let (down, down_json) = admin(&harness, UPDATE_REQUESTS, &update_body("agent1")).await?;
    assert_eq!((down, code_of(&down_json)), (STATUS_UNAVAILABLE, "command_unavailable"));
    Ok(())
}


#[tokio::test]
async fn a_bad_tenant_is_a_store_refusal_before_any_connection() -> TestResult {
    let harness = harness_with(FULL, POOL, None, false).await?;
    let (engine, _pg) = alerts::settings::open_pg_engine_as(&harness.site.module_file, new_listener(), ACTOR)?;
    let stored = StoredCommand {
        requester: "a".to_owned(),
        asset: "agent1".to_owned(),
        ticket: TICKET.to_owned(),
        action: "update".to_owned(),
        digest: "0".repeat(DIGEST_CHARS),
        summary: "s".to_owned(),
    };
    let refused = pg_store(Arc::new(engine), Arc::new(Semaphore::new(1)), "-x".to_owned(), stored, 0).await;
    assert!(matches!(refused, Err(RequestError::Store(StoreError::Pg(_)))), "{refused:?}");
    Ok(())
}


#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_held_inside_the_store_keeps_its_permit_until_the_create_ends() -> TestResult {
    let harness = harness_with(FULL, 1, None, false).await?;
    harness.site.script.gated.store(true, std::sync::atomic::Ordering::SeqCst);
    let token = session_for(&harness.site, COMMANDER)?;
    let router = harness.site.router.clone();
    let first_token = token.clone();
    let first = tokio::spawn(async move {
        let response = crate::fixture::call(
            &router,
            "POST",
            UPDATE_REQUESTS,
            Some(&first_token),
            Body::from(update_body("agent1").to_string()),
        )
        .await;
        response.map(|reply| reply.status().as_u16()).map_err(|error| error.to_string())
    });
    let script = Arc::clone(&harness.site.script);
    tokio::task::spawn_blocking(move || locked(&script.entered).recv_timeout(HANG_GUARD)).await??;
    let (busy, json) = post(&harness.site, Some(&token), UPDATE_REQUESTS, update_body("agent2").to_string()).await?;
    assert_eq!((busy, code_of(&json)), (STATUS_TOO_MANY, "too_many_requests"));
    harness.site.script.gate.send(())?;
    assert_eq!(tokio::time::timeout(HANG_GUARD, first).await???, STATUS_CREATED);
    harness.site.script.gated.store(false, std::sync::atomic::Ordering::SeqCst);
    let (again, _) = post(&harness.site, Some(&token), UPDATE_REQUESTS, update_body("agent2").to_string()).await?;
    assert_eq!(again, STATUS_CREATED);
    Ok(())
}


#[tokio::test]
async fn an_audit_failure_after_the_store_still_answers_201() -> TestResult {
    fn failing_append(
        _app: &core_api::types::SharedState,
        _entry: core_audit::model::NewEntry,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        Err("audit down".into())
    }
    let seen: Seen = Arc::new(Mutex::new(Vec::new()));
    let failure: Failure = Arc::new(Mutex::new(None));
    let site = site_with_runtime(
        Limits::default(),
        POOL,
        failing_append,
        &|dir| sensitive_lines(dir, FULL),
        &|runtime: CommandsRuntime| CommandsRuntime {
            store_request: recording(&seen, &failure),
            ..runtime
        },
    )
    .await?;
    let harness = Harness { site, seen, failure };
    assert_eq!(admin(&harness, UPDATE_REQUESTS, &update_body("agent1")).await?.0, STATUS_CREATED);
    assert_eq!(admin(&harness, UPDATE_REQUESTS, &update_body("-x")).await?.0, STATUS_BAD_REQUEST);
    assert_eq!(stored_of(&harness).len(), 1);
    Ok(())
}
