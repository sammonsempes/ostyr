use crate::command_confirm::{confirm_policy, confirm_update, with_request, REQUEST_ID};
use crate::commands::{audit_text, code_of, post, published, site_with_extra, Site};
use crate::commands_site::{
    private_text, public_hex, seed_hex, ROUTINE_KEY_ID, STATUS_BAD_REQUEST, STATUS_CREATED, STATUS_FORBIDDEN, STATUS_TOO_LARGE, STATUS_TOO_MANY,
    STATUS_UNAUTHORIZED, STATUS_UNAVAILABLE,
};
use crate::fixture::{ANALYST, AUDITOR, COMMANDER, POLICIER, READER, RESPONDER, UPDATER};
use crate::nats_stub::lock;
use crate::types::{TestError, TestResult};
use command_issue::key::Role;
use command_issue::limits::Limits;
use core_api::state::lock_auth;
use core_auth::model::Session;
use core_auth::session::hash_token;
use core_config::trusted_file::TrustedFileError;
use platform::commands::{
    action_parameters, action_text, body_bytes, parse_json, policy_digest, role_settings, signature_of, stub_policy, stub_update, UpdateBody,
    BAD_REQUEST, BODY_LIMIT, POLICY_NOT_FOUND, POLICY_STORE, POLICY_UNUSABLE, TOO_LARGE,
};
use platform::policies::{policy_joined, policy_path, policy_refusal_of, valid_policy_name, MAX_POLICY_NAME_BYTES};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;
use std::process::Command;


const UPDATE: &str = "/commands/update";


const POLICY: &str = "/commands/change_policy";


const RELEASE_KEY_ID: &str = "release-1";


const POLICY_KEY_ID: &str = "policy-1";


const RELEASE_SEED_BYTE: u8 = 11;


const POLICY_SEED_BYTE: u8 = 13;


const ROUTINE_SEED_BYTE: u8 = 7;


const FAR_FUTURE: u64 = 4_000_000_000;


const SIGNATURE_HEX: usize = 128;


const DIGEST_HEX: usize = 12;


const POLICY_TEXT: &str = "settings:\n  poll_seconds: 90\n";


const POLICY_MARKER: &str = "poll_seconds";


const OUTSIDE_MARKER: &str = "outside-tree-marker-7731";


const BIG_BODY: usize = 2_048;


const OVER_POLICY: usize = 16_385;


const WORLD_WRITABLE: u32 = 0o666;


const SUBJECT_FULL: &str = "maximum messages per subject exceeded";


const STORE_CODE: u64 = 10_077;


const STORE_STATUS: u64 = 503;


const SECOND: usize = 2;


const CASES_PER_SITE: usize = 15;


const POOL: usize = 4;


const SHA_BYTES: usize = 32;


const SIGNATURE_BYTES: usize = 64;


const UPDATE_SIZE: u64 = 1_000;


const POLICY_VERSION: u64 = 3;


const DIGEST_BYTES: usize = 6;


const VIEW_FIELDS: usize = 4;


const BAD_UTF8: [u8; 2] = [0xff, 0xfe];


const STATUS_NOT_FOUND: u16 = 404;


const STATUS_UNPROCESSABLE: u16 = 422;


const FIRST_BYTE: u8 = 15;


const REPEATED_BYTE: u8 = 0xaa;


const SHELL_MAX_SECONDS: u32 = 60;


const SHELL_IDLE_SECONDS: u32 = 30;


#[derive(Clone, Copy)]
pub struct Wiring {
    pub release: bool,
    pub policy: bool,
    pub policies_dir: bool,
}


pub const FULL: Wiring = Wiring {
    release: true,
    policy: true,
    policies_dir: true,
};


pub fn keys_file_text() -> String {
    let entry = |id: &str, class: &str, byte: u8, actions: &str| {
        format!(
            "  - id: {id}\n    class: {class}\n    public_key: {}\n    not_before: 0\n    not_after: {FAR_FUTURE}\n    actions: {actions}\n",
            public_hex(byte)
        )
    };
    format!(
        "keys:\n{}{}{}",
        entry(ROUTINE_KEY_ID, "routine", ROUTINE_SEED_BYTE, "[ping, collect_status]"),
        entry(RELEASE_KEY_ID, "sensitive", RELEASE_SEED_BYTE, "[update]"),
        entry(POLICY_KEY_ID, "sensitive", POLICY_SEED_BYTE, "[change_policy]")
    )
}


pub fn sensitive_lines(dir: &Path, wiring: Wiring) -> Result<String, TestError> {
    fs::write(dir.join("routine-keys.yaml"), keys_file_text())?;
    private_text(&dir.join("release.seed"), &format!("{}\n", seed_hex(RELEASE_SEED_BYTE)))?;
    private_text(&dir.join("policy.seed"), &format!("{}\n", seed_hex(POLICY_SEED_BYTE)))?;
    fs::create_dir_all(dir.join("policies"))?;
    let release = format!(
        "  commands.release_seed_file: {}\n  commands.release_key_id: {RELEASE_KEY_ID}\n",
        dir.join("release.seed").display()
    );
    let policy = format!(
        "  commands.policy_seed_file: {}\n  commands.policy_key_id: {POLICY_KEY_ID}\n",
        dir.join("policy.seed").display()
    );
    let policies = format!("  commands.policies_dir: {}\n", dir.join("policies").display());
    Ok(format!(
        "{}{}{}",
        if wiring.release { release } else { String::new() },
        if wiring.policy { policy } else { String::new() },
        if wiring.policies_dir { policies } else { String::new() }
    ))
}


pub async fn site_of(wiring: Wiring) -> Result<Site, TestError> {
    site_with_extra(Limits::default(), POOL, platform::commands::append_record, &|dir| {
        sensitive_lines(dir, wiring)
    })
    .await
}


pub fn update_body(agent: &str) -> Value {
    json!({"agent": agent, "version": "1.2.3", "sha256": "ab".repeat(SHA_BYTES), "size": UPDATE_SIZE, "release_signature": "cd".repeat(SIGNATURE_BYTES)})
}


pub fn policy_body(agent: &str, name: &str) -> Value {
    json!({"agent": agent, "version": POLICY_VERSION, "policy_name": name})
}


fn with_field(mut body: Value, key: &str, value: Value) -> Value {
    if let Some(map) = body.as_object_mut() {
        map.insert(key.to_owned(), value);
    }
    body
}


pub fn policies(site: &Site) -> std::path::PathBuf {
    site.dir.path().join("policies")
}


fn fifo_at(path: &Path) -> TestResult {
    assert!(Command::new("mkfifo").arg(path).status()?.success());
    Ok(())
}


pub async fn admin_post(site: &Site, path: &str, body: &Value) -> Result<(u16, Value), TestError> {
    let token = session_for(site, COMMANDER)?;
    post(site, Some(&token), path, body.to_string()).await
}


pub fn session_for(site: &Site, user: &str) -> Result<String, TestError> {
    let state = site.listener.state.get().ok_or("no state")?;
    let token = format!("planted-{user}");
    let now = (state.clock)();
    lock_auth(state).sessions.insert(
        hash_token(&token),
        Session {
            user: user.to_owned(),
            created_at: now,
            last_seen: now,
            idp: None,
        },
    );
    Ok(token)
}


fn sha_prefix(text: &str) -> String {
    Sha256::digest(text.as_bytes())
        .iter()
        .take(DIGEST_BYTES)
        .map(|byte| format!("{byte:02x}"))
        .collect()
}


#[tokio::test]
async fn an_update_is_201_published_on_the_agent_subject_and_audited_with_its_version() -> TestResult {
    let site = site_of(FULL).await?;
    let order = with_request(update_body("agent1"), REQUEST_ID);
    confirm_update(&site, COMMANDER, "agent1")?;
    let (status, json) = admin_post(&site, UPDATE, &order).await?;
    assert_eq!(status, STATUS_CREATED, "{json}");
    assert_eq!(json.as_object().map(|object| object.len()), Some(VIEW_FIELDS));
    let sent = published(&site);
    assert_eq!(sent.len(), 1);
    assert!(sent
        .iter()
        .all(|(subject, headers, _)| subject == "orders.acme.agent1" && headers.contains("acme:agent1:sensitive:1")));
    let audit = audit_text(&site)?;
    assert!(
        audit.contains("\"command.issue\"") && audit.contains("\"update\"") && audit.contains("1.2.3"),
        "{audit}"
    );
    assert!(!audit.contains(&seed_hex(RELEASE_SEED_BYTE)) && !audit.contains(&"cd".repeat(SIGNATURE_BYTES)));
    confirm_update(&site, COMMANDER, "agent1")?;
    let (again, second) = admin_post(&site, UPDATE, &order).await?;
    assert_eq!(again, STATUS_CREATED);
    assert_eq!(second.get("sequence"), Some(&json!(SECOND)));
    Ok(())
}


#[tokio::test]
async fn a_policy_is_read_from_the_tree_issued_as_read_and_audited_by_name_and_digest_only() -> TestResult {
    let site = site_of(FULL).await?;
    fs::write(policies(&site).join("web-1.yaml"), POLICY_TEXT)?;
    let order = with_request(policy_body("agent1", "web-1"), REQUEST_ID);
    confirm_policy(&site, COMMANDER, POLICY_TEXT)?;
    let (status, json) = admin_post(&site, POLICY, &order).await?;
    assert_eq!(status, STATUS_CREATED, "{json}");
    let sent = published(&site);
    let payload = &sent.first().ok_or("no publish")?.2;
    assert!(payload.windows(POLICY_TEXT.len()).any(|window| window == POLICY_TEXT.as_bytes()));
    let audit = audit_text(&site)?;
    assert!(audit.contains("web-1") && audit.contains(&sha_prefix(POLICY_TEXT)), "{audit}");
    assert_eq!(sha_prefix(POLICY_TEXT).len(), DIGEST_HEX);
    assert!(!audit.contains(POLICY_MARKER) && !json.to_string().contains(POLICY_MARKER));
    fs::write(policies(&site).join("web-1.yaml"), "settings:\n  poll_seconds: 91\n")?;
    confirm_policy(&site, COMMANDER, "settings:\n  poll_seconds: 91\n")?;
    let (second, _) = admin_post(&site, POLICY, &order).await?;
    assert_eq!(second, STATUS_CREATED);
    assert!(audit_text(&site)?.contains(&sha_prefix("settings:\n  poll_seconds: 91\n")));
    Ok(())
}


#[tokio::test]
async fn only_the_administrator_may_issue_and_a_missing_token_publishes_nothing() -> TestResult {
    let site = site_of(FULL).await?;
    fs::write(policies(&site).join("web.yaml"), POLICY_TEXT)?;
    for (path, body) in [(UPDATE, update_body("agent1")), (POLICY, policy_body("agent1", "web"))] {
        assert_eq!(post(&site, None, path, body.to_string()).await?.0, STATUS_UNAUTHORIZED);
        for user in [READER, ANALYST, AUDITOR, RESPONDER] {
            let token = session_for(&site, user)?;
            assert_eq!(
                post(&site, Some(&token), path, body.to_string()).await?.0,
                STATUS_FORBIDDEN,
                "{user} {path}"
            );
        }
    }
    assert!(published(&site).is_empty());
    let updater = session_for(&site, UPDATER)?;
    let policier = session_for(&site, POLICIER)?;
    assert_eq!(
        post(&site, Some(&updater), POLICY, policy_body("agent1", "web").to_string()).await?.0,
        STATUS_FORBIDDEN
    );
    assert_eq!(
        post(&site, Some(&policier), UPDATE, update_body("agent1").to_string()).await?.0,
        STATUS_FORBIDDEN
    );
    assert!(published(&site).is_empty());
    confirm_update(&site, UPDATER, "agent1")?;
    let update = with_request(update_body("agent1"), REQUEST_ID).to_string();
    assert_eq!(post(&site, Some(&updater), UPDATE, update).await?.0, STATUS_CREATED);
    confirm_policy(&site, POLICIER, POLICY_TEXT)?;
    let policy = with_request(policy_body("agent1", "web"), REQUEST_ID).to_string();
    assert_eq!(post(&site, Some(&policier), POLICY, policy).await?.0, STATUS_CREATED);
    assert_eq!(published(&site).len(), SECOND);
    Ok(())
}


#[tokio::test]
async fn a_tenant_field_a_query_a_big_body_and_every_bad_payload_are_refused_before_any_publish() -> TestResult {
    let with_tenant = with_field(update_body("agent1"), "tenant", json!("b"));
    let policy_tenant = with_field(policy_body("agent1", "web"), "tenant", json!("b"));
    let bad_version = with_field(update_body("agent1"), "version", json!("1.2"));
    let bad_sha = with_field(update_body("agent1"), "sha256", json!("ab"));
    let zero_size = with_field(update_body("agent1"), "size", json!(0));
    let mut cases: Vec<(String, String, u16, &str)> = vec![
        (UPDATE.into(), with_tenant.to_string(), STATUS_BAD_REQUEST, "bad_request"),
        (POLICY.into(), policy_tenant.to_string(), STATUS_BAD_REQUEST, "bad_request"),
        (UPDATE.into(), "{".into(), STATUS_BAD_REQUEST, "bad_request"),
        (POLICY.into(), "{".into(), STATUS_BAD_REQUEST, "bad_request"),
        (
            format!("{UPDATE}?x=1"),
            update_body("agent1").to_string(),
            STATUS_BAD_REQUEST,
            "bad_request",
        ),
        (
            format!("{POLICY}?x=1"),
            policy_body("agent1", "web").to_string(),
            STATUS_BAD_REQUEST,
            "bad_request",
        ),
        (UPDATE.into(), "x".repeat(BIG_BODY), STATUS_TOO_LARGE, "payload_too_large"),
        (POLICY.into(), "x".repeat(BIG_BODY), STATUS_TOO_LARGE, "payload_too_large"),
        (UPDATE.into(), bad_version.to_string(), STATUS_BAD_REQUEST, "invalid_payload"),
        (UPDATE.into(), bad_sha.to_string(), STATUS_BAD_REQUEST, "invalid_payload"),
        (UPDATE.into(), zero_size.to_string(), STATUS_BAD_REQUEST, "invalid_payload"),
        (
            POLICY.into(),
            json!({"agent": "agent1", "version": 0, "policy_name": "web"}).to_string(),
            STATUS_BAD_REQUEST,
            "invalid_payload",
        ),
    ];
    for agent in ["x.orders", "a>", "-x", "a/b", ".."] {
        cases.push((UPDATE.into(), update_body(agent).to_string(), STATUS_BAD_REQUEST, "invalid_agent"));
        cases.push((POLICY.into(), policy_body(agent, "web").to_string(), STATUS_BAD_REQUEST, "invalid_agent"));
    }
    for signature in [
        "cd".repeat(SIGNATURE_BYTES - 1),
        "cd".repeat(SIGNATURE_BYTES + 1),
        format!("{}f", "cd".repeat(SIGNATURE_BYTES)),
        "CD".repeat(SIGNATURE_BYTES),
        "zz".repeat(SIGNATURE_BYTES),
        String::new(),
    ] {
        let body = with_field(update_body("agent1"), "release_signature", json!(signature));
        cases.push((UPDATE.into(), body.to_string(), STATUS_BAD_REQUEST, "invalid_payload"));
    }
    for name in ["../x", "a/b", "-x", ".x", "", "Web", "a.b", "a b", &"a".repeat(MAX_POLICY_NAME_BYTES + 1)] {
        cases.push((
            POLICY.into(),
            policy_body("agent1", name).to_string(),
            STATUS_BAD_REQUEST,
            "invalid_policy_name",
        ));
    }
    for chunk in cases.chunks(CASES_PER_SITE) {
        let fresh = site_of(FULL).await?;
        fs::write(policies(&fresh).join("web.yaml"), POLICY_TEXT)?;
        let fresh_token = session_for(&fresh, COMMANDER)?;
        for (path, body, status, code) in chunk {
            let (got, json) = post(&fresh, Some(&fresh_token), path, body.clone()).await?;
            assert_eq!((got, code_of(&json)), (*status, *code), "{path} {body}");
        }
        assert!(published(&fresh).is_empty());
        assert!(audit_text(&fresh)?.contains("\"denied\""));
    }
    Ok(())
}


#[tokio::test]
async fn a_policy_file_that_is_missing_unsafe_or_unusable_is_a_fixed_refusal_and_nothing_outside_the_tree_is_read() -> TestResult {
    let site = site_of(FULL).await?;
    let tree = policies(&site);
    let outside = site.dir.path().join("outside.yaml");
    fs::write(&outside, format!("settings:\n  {OUTSIDE_MARKER}: 1\n"))?;
    std::os::unix::fs::symlink(&outside, tree.join("link.yaml"))?;
    fifo_at(&tree.join("pipe.yaml"))?;
    fs::write(tree.join("big.yaml"), "a".repeat(OVER_POLICY))?;
    fs::write(tree.join("binary.yaml"), BAD_UTF8)?;
    fs::write(tree.join("empty.yaml"), "")?;
    fs::write(tree.join("tabs.yaml"), "a:\tb\n")?;
    fs::create_dir(tree.join("dir.yaml"))?;
    fs::write(tree.join("loose.yaml"), POLICY_TEXT)?;
    fs::set_permissions(tree.join("loose.yaml"), std::os::unix::fs::PermissionsExt::from_mode(WORLD_WRITABLE))?;
    fs::write(tree.join("first.yaml"), POLICY_TEXT)?;
    fs::hard_link(tree.join("first.yaml"), tree.join("second.yaml"))?;
    let (missing, missing_json) = admin_post(&site, POLICY, &policy_body("agent1", "absent")).await?;
    assert_eq!((missing, code_of(&missing_json)), (STATUS_NOT_FOUND, "policy_not_found"));
    for name in ["link", "pipe", "big", "binary", "empty", "tabs", "dir", "loose", "second"] {
        let (status, json) = admin_post(&site, POLICY, &policy_body("agent1", name)).await?;
        assert_eq!((status, code_of(&json)), (STATUS_UNPROCESSABLE, "policy_unusable"), "{name}");
        assert!(!json.to_string().contains(OUTSIDE_MARKER) && !json.to_string().contains(site.dir.path().to_str().unwrap_or("?")));
    }
    assert!(published(&site).is_empty());
    assert!(!audit_text(&site)?.contains(OUTSIDE_MARKER));
    Ok(())
}


#[tokio::test]
async fn an_unwired_route_is_503_not_configured_and_never_signs_with_another_pair() -> TestResult {
    let bare = site_of(Wiring {
        release: false,
        policy: false,
        policies_dir: false,
    })
    .await?;
    assert_eq!(
        admin_post(&bare, UPDATE, &update_body("agent1")).await?.1.pointer("/error/code"),
        Some(&json!("not_configured"))
    );
    assert_eq!(admin_post(&bare, POLICY, &policy_body("agent1", "web")).await?.0, STATUS_UNAVAILABLE);
    assert!(published(&bare).is_empty());
    for wiring in [
        Wiring {
            release: false,
            policy: true,
            policies_dir: false,
        },
        Wiring {
            release: false,
            policy: false,
            policies_dir: true,
        },
    ] {
        let site = site_of(wiring).await?;
        fs::write(policies(&site).join("web.yaml"), POLICY_TEXT)?;
        let (status, json) = admin_post(&site, POLICY, &policy_body("agent1", "web")).await?;
        assert_eq!((status, code_of(&json)), (STATUS_UNAVAILABLE, "not_configured"));
        assert_eq!(admin_post(&site, UPDATE, &update_body("agent1")).await?.0, STATUS_UNAVAILABLE);
        assert!(published(&site).is_empty());
    }
    let release_only = site_of(Wiring {
        release: true,
        policy: false,
        policies_dir: false,
    })
    .await?;
    confirm_update(&release_only, COMMANDER, "agent1")?;
    let order = with_request(update_body("agent1"), REQUEST_ID);
    assert_eq!(admin_post(&release_only, UPDATE, &order).await?.0, STATUS_CREATED);
    assert_eq!(
        admin_post(&release_only, POLICY, &policy_body("agent1", "web")).await?.0,
        STATUS_UNAVAILABLE
    );
    Ok(())
}


#[tokio::test]
async fn a_missing_policy_directory_is_a_fixed_503() -> TestResult {
    let site = site_of(FULL).await?;
    fs::remove_dir(policies(&site))?;
    let (status, json) = admin_post(&site, POLICY, &policy_body("agent1", "web")).await?;
    assert_eq!((status, code_of(&json)), (STATUS_UNAVAILABLE, "policies_unavailable"));
    assert!(!json.to_string().contains(site.dir.path().to_str().unwrap_or("?")));
    Ok(())
}


#[tokio::test]
async fn a_refused_publish_after_the_commit_is_audited_with_the_policy_name_for_both_routes() -> TestResult {
    let site = site_of(FULL).await?;
    fs::write(policies(&site).join("web.yaml"), POLICY_TEXT)?;
    lock(&site.nats.hub).publish_body = Some(json!({"error": {"code": STORE_STATUS, "err_code": STORE_CODE, "description": SUBJECT_FULL}}));
    confirm_policy(&site, COMMANDER, POLICY_TEXT)?;
    let (status, json) = admin_post(&site, POLICY, &with_request(policy_body("agent1", "web"), REQUEST_ID)).await?;
    assert_eq!((status, code_of(&json)), (STATUS_TOO_MANY, "agent_queue_full"));
    confirm_update(&site, COMMANDER, "agent2")?;
    let (update_status, _) = admin_post(&site, UPDATE, &with_request(update_body("agent2"), REQUEST_ID)).await?;
    assert_eq!(update_status, STATUS_TOO_MANY);
    let audit = audit_text(&site)?;
    assert_eq!(audit.matches("command.publish_failed").count(), SECOND, "{audit}");
    assert!(audit.contains("policy_name") && audit.contains("queue_full") && !audit.contains(POLICY_MARKER));
    Ok(())
}


#[test]
fn the_name_grammar_the_signature_text_and_the_digest_have_fixed_forms() -> TestResult {
    for good in ["a", "0", "web-1", "a_b", &"a".repeat(MAX_POLICY_NAME_BYTES)] {
        assert!(valid_policy_name(good), "{good}");
    }
    for bad in ["", "-a", "_a", ".a", "A", "a.b", "a/b", "é", &"a".repeat(MAX_POLICY_NAME_BYTES + 1)] {
        assert!(!valid_policy_name(bad), "{bad}");
    }
    assert_eq!(policy_path(Path::new("/p"), "x"), Path::new("/p/x.yaml"));
    assert_eq!(
        signature_of(&"0f".repeat(SIGNATURE_BYTES)).map(|bytes| (bytes.first().copied(), bytes.len())),
        Some((Some(FIRST_BYTE), SIGNATURE_BYTES))
    );
    assert_eq!(
        signature_of(&"a".repeat(SIGNATURE_HEX)).and_then(|bytes| bytes.get(SIGNATURE_BYTES - 1).copied()),
        Some(REPEATED_BYTE)
    );
    assert!(
        signature_of(&"a".repeat(SIGNATURE_HEX + 1)).is_none() && signature_of("").is_none() && signature_of(&"G".repeat(SIGNATURE_HEX)).is_none()
    );
    assert_eq!(policy_digest("abc"), "ba7816bf8f01");
    assert_eq!(
        role_settings(
            &[
                ("commands.release_seed_file".to_owned(), "/s".to_owned()),
                ("commands.release_key_id".to_owned(), "k".to_owned())
            ]
            .into(),
            Role::Release
        )?
        .1,
        "k"
    );
    assert!(role_settings(&[("commands.release_seed_file".to_owned(), "/s".to_owned())].into(), Role::Policy).is_err());
    assert!(role_settings(&[("commands.desktop_seed_file".to_owned(), "/s".to_owned())].into(), Role::Desktop).is_err());
    assert_eq!((action_text(&stub_update()), action_text(&stub_policy())), ("update", "change_policy"));
    assert!(action_parameters(&command_issue::issue::IssueAction::Ping).is_empty());
    assert_eq!(action_parameters(&stub_policy()).len(), SECOND);
    let shell = command_issue::issue::IssueAction::OpenShell {
        session_id: "s1".to_owned(),
        asset: "host-1".to_owned(),
        ticket: "INC-1".to_owned(),
        requester: "alice".to_owned(),
        approvers: vec!["carol".to_owned(), "dave".to_owned()],
        max_seconds: SHELL_MAX_SECONDS,
        idle_seconds: SHELL_IDLE_SECONDS,
    };
    let recorded = action_parameters(&shell);
    assert_eq!(
        recorded,
        vec![
            ("shell_id", "s1".to_owned()),
            ("asset", "host-1".to_owned()),
            ("requester", "alice".to_owned()),
            ("approved_by", "carol,dave".to_owned())
        ]
    );
    assert!(recorded.iter().all(|(key, _value)| platform::commands::AUDIT_DECLARED_KEYS.contains(key)));
    Ok(())
}


#[test]
fn the_body_is_counted_before_any_parse() -> TestResult {
    let big = axum::body::Bytes::from(vec![b'x'; BODY_LIMIT + 1]);
    assert_eq!(body_bytes(None, Ok(big.clone())), Err(TOO_LARGE));
    assert_eq!(parse_json::<UpdateBody>(&big), Err(BAD_REQUEST));
    assert!(body_bytes(None, Ok(axum::body::Bytes::from(vec![b'x'; BODY_LIMIT]))).is_ok());
    assert_eq!(body_bytes(Some(String::new()), Ok(big)), Err(BAD_REQUEST));
    Ok(())
}


#[tokio::test]
async fn each_file_judgement_maps_to_its_own_refusal_and_a_lost_task_is_a_fixed_503() -> TestResult {
    let io = |kind| TrustedFileError::Io(std::io::Error::from(kind));
    assert_eq!(policy_refusal_of(&io(std::io::ErrorKind::NotFound)), POLICY_NOT_FOUND);
    assert_eq!(policy_refusal_of(&io(std::io::ErrorKind::PermissionDenied)), POLICY_STORE);
    assert_eq!(policy_refusal_of(&TrustedFileError::TooLarge), POLICY_UNUSABLE);
    let handle = tokio::spawn(std::future::pending::<()>());
    handle.abort();
    let joined = handle.await.map(|()| Ok(String::new()));
    assert_eq!(policy_joined(joined), Err(POLICY_STORE));
    assert_eq!(policy_joined(Ok(Ok("x".to_owned()))), Ok("x".to_owned()));
    assert_eq!(policy_joined(Ok(Err(TrustedFileError::NotRegular))), Err(POLICY_UNUSABLE));
    Ok(())
}
