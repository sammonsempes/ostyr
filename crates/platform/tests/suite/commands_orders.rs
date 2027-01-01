use crate::commands::{audit_text, body_of, code_of, post, published, site, site_with, Site};
use crate::commands_site::{
    anchor, capture, logged, nats_text, private_text, STATUS_BAD_REQUEST, STATUS_CREATED, STATUS_TIMEOUT, STATUS_TOO_MANY, STATUS_UNAUTHORIZED,
    STATUS_UNAVAILABLE,
};
use crate::fixture::{login, ANALYST};
use crate::nats_stub::{kill_connections, lock, start_stub, wait_until};
use crate::types::{TestError, TestResult};
use async_nats::jetstream::context::{PublishError, PublishErrorKind};
use command_issue::limits::Limits;
use command_issue::order::{Order, PublishRefusal};
use core_config::reload::{current_config, reload, ReloadOutcome};
use platform::commands_nats::{
    backoff_delay, classify, connect_options, connect_or_back_off, new_publisher, publish_order, settings_of, stream_refusal, validate_settings,
    within, Link, NatsSettings, Phase, Publisher,
};
use serde_json::{json, Value};
use std::fs;
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::time::Instant;


const PING: &str = "/commands/ping";


const POOL: usize = 4;


const SHORT_PUBLISH_MS: u64 = 500;


const MARKER: &str = "PEERMARKER-8f3a";


const SUBJECT_FULL: &str = "maximum messages per subject exceeded";


const STORE_CODE: u64 = 10_077;


const STORE_STATUS: u64 = 503;


const FOURTH_FAILURE: u32 = 4;


const DOUBLE: u64 = 2;


const THIRD_DELAY: usize = 2;


const QUADRUPLE: u64 = 4;


const BACKOFF_INITIAL_TEST_MS: u64 = 10;


const HANG_GUARD_STEPS: usize = 200;


const POLL_STEP: Duration = Duration::from_millis(50);


const HOUR: Duration = Duration::from_secs(3_600);


const PASSWORD: &str = "SECRETPASSWORD-41c9";


const TWO: usize = 2;


const SMALL_PAYLOAD: usize = 8;


const WRONG_CODE: u64 = 10_003;


const UNUSED_PORT: u16 = 1;


const GROUP_READABLE: u32 = 0o640;


fn refusal_body(description: &str) -> Value {
    json!({"error": {"code": STORE_STATUS, "err_code": STORE_CODE, "description": description}})
}


fn rewrite_nats(site: &Site, text: &str) -> Result<(), TestError> {
    fs::write(site.dir.path().join("nats.yaml"), text)?;
    assert!(matches!(reload(&site.runtime.publisher.settings), ReloadOutcome::Applied { .. }));
    Ok(())
}


fn sample_order(sequence: u64) -> Order {
    Order {
        subject: "orders.acme.agent1".to_owned(),
        message_id: format!("acme:agent1:routine:{sequence}"),
        payload: b"payload".to_vec(),
    }
}


fn local_settings(port: u16) -> Arc<NatsSettings> {
    Arc::new(NatsSettings {
        url: format!("nats://127.0.0.1:{port}"),
        ..NatsSettings::default()
    })
}


fn audit_count(audit: &str, action: &str) -> usize {
    audit.matches(&format!("\"{action}\"")).count()
}


#[tokio::test]
async fn one_issue_is_one_publish_with_the_subject_and_the_message_id() -> TestResult {
    let site = site().await?;
    let token = login(&site.router, ANALYST).await?;
    let (status, _) = post(&site, Some(&token), PING, body_of("agent1")).await?;
    assert_eq!(status, STATUS_CREATED);
    let sent = published(&site);
    assert_eq!(sent.len(), 1);
    let (subject, headers, _payload) = sent.first().ok_or("nothing published")?;
    assert_eq!(subject, "orders.acme.agent1");
    assert!(headers.contains("Nats-Msg-Id: acme:agent1:routine:1"), "{headers}");
    Ok(())
}


#[tokio::test]
async fn a_full_agent_subject_is_429_and_audited_as_a_publish_failure() -> TestResult {
    let site = site().await?;
    let token = login(&site.router, ANALYST).await?;
    lock(&site.nats.hub).publish_body = Some(refusal_body(SUBJECT_FULL));
    let (status, json) = post(&site, Some(&token), PING, body_of("agent1")).await?;
    assert_eq!((status, code_of(&json)), (STATUS_TOO_MANY, "agent_queue_full"));
    let audit = audit_text(&site)?;
    assert_eq!(audit_count(&audit, "command.publish_failed"), 1, "{audit}");
    assert_eq!(audit_count(&audit, "command.issue"), 1, "{audit}");
    assert!(audit.contains("queue_full") && audit.contains("\"sequence\":\"1\""), "{audit}");
    assert_eq!(audit_count(&audit, "command.publish_unconfirmed"), 0);
    Ok(())
}


#[tokio::test]
async fn any_other_store_refusal_is_503_and_its_text_never_reaches_a_response_the_audit_or_the_log() -> TestResult {
    let site = site().await?;
    let token = login(&site.router, ANALYST).await?;
    lock(&site.nats.hub).publish_body = Some(refusal_body(&format!("maximum bytes exceeded {MARKER}")));
    let (guard, buffer) = capture();
    let (status, json) = post(&site, Some(&token), PING, body_of("agent1")).await?;
    drop(guard);
    assert_eq!((status, code_of(&json)), (STATUS_UNAVAILABLE, "orders_unavailable"));
    assert!(!json.to_string().contains(MARKER));
    assert!(!audit_text(&site)?.contains(MARKER));
    assert!(!logged(&buffer).contains(MARKER), "{}", logged(&buffer));
    assert_eq!(audit_count(&audit_text(&site)?, "command.publish_failed"), 1);
    Ok(())
}


#[tokio::test]
async fn a_server_that_never_confirms_is_504_audited_unconfirmed_and_the_next_issue_goes_through() -> TestResult {
    let site = site().await?;
    let token = login(&site.router, ANALYST).await?;
    rewrite_nats(
        &site,
        &format!(
            "{}publish_timeout_ms: {SHORT_PUBLISH_MS}\n",
            nats_text(site.nats.port).replace("publish_timeout_ms: 20000\n", "")
        ),
    )?;
    lock(&site.nats.hub).silent_publish = true;
    let (status, json) = post(&site, Some(&token), PING, body_of("agent1")).await?;
    assert_eq!((status, code_of(&json)), (STATUS_TIMEOUT, "orders_timeout"));
    let audit = audit_text(&site)?;
    assert_eq!(audit_count(&audit, "command.publish_unconfirmed"), 1, "{audit}");
    assert_eq!(audit_count(&audit, "command.publish_failed"), 0, "{audit}");
    lock(&site.nats.hub).silent_publish = false;
    let (again, _) = post(&site, Some(&token), PING, body_of("agent1")).await?;
    assert_eq!(again, STATUS_CREATED);
    assert_eq!(published(&site).len(), TWO);
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_publish_that_never_answers_ends_at_its_deadline_as_timed_out() -> TestResult {
    anchor();
    let waited = within(HOUR, std::future::pending::<Result<(), PublishRefusal>>()).await;
    assert_eq!(waited, Err(PublishRefusal::TimedOut));
    let done = within(HOUR, async { Ok(()) }).await;
    assert_eq!(done, Ok(()));
    Ok(())
}


#[tokio::test]
async fn a_refused_connect_is_503_audited_and_starts_the_backoff() -> TestResult {
    let site = site().await?;
    let token = login(&site.router, ANALYST).await?;
    rewrite_nats(&site, &nats_text(UNUSED_PORT))?;
    let (status, json) = post(&site, Some(&token), PING, body_of("agent1")).await?;
    assert_eq!((status, code_of(&json)), (STATUS_UNAVAILABLE, "orders_unavailable"));
    assert_eq!(audit_count(&audit_text(&site)?, "command.publish_failed"), 1);
    assert_eq!(site.runtime.publisher.link.lock().await.failures, 1);
    let (again, _) = post(&site, Some(&token), PING, body_of("agent1")).await?;
    assert_eq!(again, STATUS_UNAVAILABLE);
    assert_eq!(site.runtime.publisher.link.lock().await.failures, 1);
    Ok(())
}


#[tokio::test]
async fn a_server_that_accepts_and_never_speaks_is_503_at_the_connect_deadline() -> TestResult {
    let site = site().await?;
    let token = login(&site.router, ANALYST).await?;
    let silent = TcpListener::bind("127.0.0.1:0")?;
    rewrite_nats(
        &site,
        &format!(
            "url: nats://127.0.0.1:{}\nconnect_timeout_ms: {SHORT_PUBLISH_MS}\n",
            silent.local_addr()?.port()
        ),
    )?;
    let (status, json) = post(&site, Some(&token), PING, body_of("agent1")).await?;
    assert_eq!((status, code_of(&json)), (STATUS_UNAVAILABLE, "orders_unavailable"));
    assert_eq!(audit_count(&audit_text(&site)?, "command.publish_failed"), 1);
    Ok(())
}


#[tokio::test]
async fn inside_its_backoff_a_connect_is_refused_at_once_and_the_delay_doubles_to_its_ceiling() -> TestResult {
    anchor();
    let stub = start_stub(None, |_| {})?;
    let settings = local_settings(stub.port);
    let mut link = Link {
        retry_at: Some(Instant::now() + HOUR),
        ..Link::default()
    };
    let refused = connect_or_back_off(&mut link, &settings).await.err();
    assert_eq!(refused, Some(PublishRefusal::Unavailable));
    assert_eq!(lock(&stub.hub).connections, 0);
    let initial = settings.backoff_initial_ms;
    let delays: Vec<Duration> = (1..=FOURTH_FAILURE).map(|failures| backoff_delay(&settings, failures)).collect();
    assert_eq!(delays.first(), Some(&Duration::from_millis(initial)));
    assert_eq!(delays.get(1), Some(&Duration::from_millis(initial * DOUBLE)));
    assert_eq!(delays.get(THIRD_DELAY), Some(&Duration::from_millis(initial * QUADRUPLE)));
    assert_eq!(backoff_delay(&settings, u32::MAX), Duration::from_millis(settings.backoff_max_ms));
    link.retry_at = Some(Instant::now());
    tokio::time::sleep(POLL_STEP).await;
    assert!(connect_or_back_off(&mut link, &settings).await.is_ok());
    assert_eq!((link.failures, link.retry_at.is_none()), (0, true));
    Ok(())
}


#[tokio::test]
async fn a_reload_applies_to_the_next_issue_and_one_issue_keeps_its_snapshot() -> TestResult {
    let site = site().await?;
    let second = start_stub(None, |_| {})?;
    let publisher = &site.runtime.publisher;
    let snapshot = settings_of(publisher);
    rewrite_nats(&site, &nats_text(second.port))?;
    publish_order(publisher, &snapshot, sample_order(1)).await?;
    assert_eq!((published(&site).len(), lock(&second.hub).published.len()), (1, 0));
    publish_order(publisher, &settings_of(publisher), sample_order(TWO as u64)).await?;
    assert_eq!((published(&site).len(), lock(&second.hub).published.len()), (1, 1));
    Ok(())
}


#[tokio::test]
async fn a_dropped_connection_is_rebuilt_from_the_current_settings() -> TestResult {
    anchor();
    let stub = start_stub(None, |_| {})?;
    let engine = Arc::new(open_test_engine(stub.port)?.0);
    let publisher = new_publisher(engine);
    let settings = settings_of(&publisher);
    publish_order(&publisher, &settings, sample_order(1)).await?;
    kill_connections(&stub);
    let dropped = wait_for_drop(&publisher).await;
    assert!(dropped);
    publish_order(&publisher, &settings, sample_order(TWO as u64)).await?;
    assert_eq!(lock(&stub.hub).published.len(), TWO);
    wait_until(&stub, |state| state.connections >= TWO).map_err(|error| error.to_string())?;
    Ok(())
}


async fn wait_for_drop(publisher: &Publisher) -> bool {
    let mut seen = false;
    for _step in 0..HANG_GUARD_STEPS {
        if !seen {
            seen = publisher
                .link
                .lock()
                .await
                .session
                .as_ref()
                .is_some_and(|session| session.dropped.load(std::sync::atomic::Ordering::SeqCst));
            if !seen {
                tokio::time::sleep(POLL_STEP).await;
            }
        }
    }
    seen
}


fn open_test_engine(port: u16) -> Result<(core_config::reload::ReloadEngine<NatsSettings>, tempfile::TempDir), TestError> {
    let dir = tempfile::tempdir()?;
    let file = dir.path().join("nats.yaml");
    fs::write(&file, nats_text(port))?;
    let opened = core_config::reload::open_engine(
        platform::commands_nats::nats_loader(file.clone()),
        platform::commands_nats::settings_state,
        Vec::new(),
        Box::new(|_entry| Err(core_audit::error::AuditError::Io(std::io::Error::other("closed")))),
        core_config::reload::ReloadContext {
            actor_id: "test".to_owned(),
            tenant: "acme".to_owned(),
            module: "platform".to_owned(),
            target: file.display().to_string(),
            origin: "test".to_owned(),
        },
    )?;
    Ok((opened, dir))
}


#[tokio::test]
async fn the_password_and_its_file_never_reach_a_log_at_trace() -> TestResult {
    let stub = start_stub(None, |_| {})?;
    let dir = tempfile::tempdir()?;
    private_text(&dir.path().join("nats.pass"), &format!("{PASSWORD}\n"))?;
    let file = dir.path().join("nats.yaml");
    fs::write(
        &file,
        format!(
            "{}user: platform\npassword_file: {}\n",
            nats_text(stub.port),
            dir.path().join("nats.pass").display()
        ),
    )?;
    let settings = Arc::new(platform::commands_nats::nats_loader(file)().map_err(|error| error.to_string())?);
    let engine = open_test_engine(stub.port)?;
    let publisher = new_publisher(Arc::new(engine.0));
    let (guard, buffer) = capture();
    publish_order(&publisher, &settings, sample_order(1)).await?;
    drop(guard);
    let sent = lock(&stub.hub).connects.first().cloned().ok_or("no connect")?;
    assert_eq!(sent.get("user").and_then(Value::as_str), Some("platform"));
    assert_eq!(sent.get("pass").and_then(Value::as_str), Some(PASSWORD));
    assert!(!logged(&buffer).contains(PASSWORD), "{}", logged(&buffer));
    assert_eq!(current_config(&publisher.settings).user, None);
    Ok(())
}


#[tokio::test]
async fn a_caller_without_a_token_publishes_nothing_and_hostile_agent_ids_never_reach_a_subject() -> TestResult {
    let site = site().await?;
    let (status, _) = post(&site, None, PING, body_of("agent1")).await?;
    assert_eq!(status, STATUS_UNAUTHORIZED);
    let token = login(&site.router, ANALYST).await?;
    for agent in ["x.orders", "a.b", "a>", "a*", "a b", "orders.acme.agent1"] {
        let (refused, json) = post(&site, Some(&token), PING, body_of(agent)).await?;
        assert_eq!((refused, code_of(&json)), (STATUS_BAD_REQUEST, "invalid_agent"), "{agent}");
    }
    let body = json!({"agent_id": "agent1", "tenant": "other"}).to_string();
    assert_eq!(post(&site, Some(&token), PING, body).await?.0, STATUS_BAD_REQUEST);
    assert!(published(&site).is_empty());
    Ok(())
}


#[tokio::test]
async fn each_issue_leases_its_own_connection_even_with_a_pool_of_one() -> TestResult {
    let mut site = site_with(Limits::default(), 1).await?;
    let token = login(&site.router, ANALYST).await?;
    assert_eq!(post(&site, Some(&token), PING, body_of("agent1")).await?.0, STATUS_CREATED);
    assert_eq!(post(&site, Some(&token), PING, body_of("agent1")).await?.0, STATUS_CREATED);
    let mut connections = 0;
    while site.fake.passwords.try_recv().is_ok() && connections < POOL * POOL {
        connections += 1;
    }
    assert_eq!(connections, TWO);
    Ok(())
}


#[test]
fn the_settings_refuse_what_the_gateway_grammar_refuses() -> TestResult {
    let good = NatsSettings::default();
    assert!(validate_settings(&good).is_ok());
    let tls_first_off = NatsSettings {
        url: "nats://nats.example.test:4222".to_owned(),
        ..NatsSettings::default()
    };
    assert!(validate_settings(&tls_first_off).is_err());
    let tls_first_on = NatsSettings {
        tls_first: true,
        ..tls_first_off
    };
    assert!(validate_settings(&tls_first_on).is_ok());
    let userinfo = NatsSettings {
        url: "nats://user@127.0.0.1:4222".to_owned(),
        ..NatsSettings::default()
    };
    assert!(validate_settings(&userinfo).is_err());
    let zero = NatsSettings {
        connect_timeout_ms: 0,
        ..NatsSettings::default()
    };
    assert!(validate_settings(&zero).is_err());
    let inverted = NatsSettings {
        backoff_initial_ms: BACKOFF_INITIAL_TEST_MS,
        backoff_max_ms: 1,
        ..NatsSettings::default()
    };
    assert!(validate_settings(&inverted).is_err());
    let user_alone = NatsSettings {
        user: Some("platform".to_owned()),
        ..NatsSettings::default()
    };
    assert!(validate_settings(&user_alone).is_err());
    let password_alone = NatsSettings {
        password_file: Some("/run/nats.pass".into()),
        ..NatsSettings::default()
    };
    assert!(validate_settings(&password_alone).is_err());
    for broken in [
        NatsSettings {
            publish_timeout_ms: 0,
            ..NatsSettings::default()
        },
        NatsSettings {
            backoff_initial_ms: 0,
            ..NatsSettings::default()
        },
        NatsSettings {
            backoff_max_ms: 0,
            backoff_initial_ms: 1,
            ..NatsSettings::default()
        },
        NatsSettings {
            ca_file: Some(PathBuf::new()),
            ..NatsSettings::default()
        },
        NatsSettings {
            user: Some("platform".to_owned()),
            password_file: Some(PathBuf::new()),
            ..NatsSettings::default()
        },
    ] {
        assert!(validate_settings(&broken).is_err(), "{broken:?}");
    }
    let bad_user = NatsSettings {
        user: Some("pl atform".to_owned()),
        password_file: Some("/run/nats.pass".into()),
        ..NatsSettings::default()
    };
    assert!(validate_settings(&bad_user).is_err());
    Ok(())
}


#[tokio::test]
async fn a_file_with_an_unknown_field_or_a_group_readable_password_is_refused_and_the_old_settings_stay() -> TestResult {
    let site = site().await?;
    let before = current_config(&site.runtime.publisher.settings);
    fs::write(
        site.dir.path().join("nats.yaml"),
        format!("{}commands_dir: /x\n", nats_text(site.nats.port)),
    )?;
    assert!(matches!(reload(&site.runtime.publisher.settings), ReloadOutcome::Refused { .. }));
    fs::write(site.dir.path().join("nats.pass"), PASSWORD)?;
    fs::set_permissions(site.dir.path().join("nats.pass"), fs::Permissions::from_mode(GROUP_READABLE))?;
    fs::write(
        site.dir.path().join("nats.yaml"),
        format!(
            "{}user: platform\npassword_file: {}\n",
            nats_text(site.nats.port),
            site.dir.path().join("nats.pass").display()
        ),
    )?;
    assert!(matches!(reload(&site.runtime.publisher.settings), ReloadOutcome::Applied { .. }));
    let token = login(&site.router, ANALYST).await?;
    let (status, json) = post(&site, Some(&token), PING, body_of("agent1")).await?;
    assert_eq!((status, code_of(&json)), (STATUS_UNAVAILABLE, "orders_unavailable"));
    assert!(published(&site).is_empty());
    assert_eq!(current_config(&site.runtime.publisher.settings).user.as_deref(), Some("platform"));
    assert_eq!(before.user, None);
    Ok(())
}


#[tokio::test]
async fn a_duplicate_confirmation_is_503_and_a_garbled_one_is_504_unconfirmed() -> TestResult {
    let site = site().await?;
    let token = login(&site.router, ANALYST).await?;
    lock(&site.nats.hub).publish_body = Some(json!({"stream": "orders", "seq": 1, "duplicate": true}));
    let (status, json) = post(&site, Some(&token), PING, body_of("agent1")).await?;
    assert_eq!((status, code_of(&json)), (STATUS_UNAVAILABLE, "orders_unavailable"));
    lock(&site.nats.hub).publish_body = Some(json!("not an acknowledgement"));
    let (garbled, json_garbled) = post(&site, Some(&token), PING, body_of("agent1")).await?;
    assert_eq!((garbled, code_of(&json_garbled)), (STATUS_TIMEOUT, "orders_timeout"));
    let audit = audit_text(&site)?;
    assert_eq!(audit_count(&audit, "command.publish_failed"), 1, "{audit}");
    assert_eq!(audit_count(&audit, "command.publish_unconfirmed"), 1, "{audit}");
    assert!(audit.contains("duplicate") && audit.contains("unconfirmed"));
    Ok(())
}


#[tokio::test]
async fn an_order_above_the_server_payload_limit_never_leaves_and_is_503() -> TestResult {
    let site = site().await?;
    let token = login(&site.router, ANALYST).await?;
    lock(&site.nats.hub).max_payload = SMALL_PAYLOAD;
    let (status, json) = post(&site, Some(&token), PING, body_of("agent1")).await?;
    assert_eq!((status, code_of(&json)), (STATUS_UNAVAILABLE, "orders_unavailable"));
    assert!(published(&site).is_empty());
    Ok(())
}


#[test]
fn every_publish_error_kind_maps_to_one_fixed_refusal() -> TestResult {
    let table = [
        (Phase::Send, PublishErrorKind::TimedOut, PublishRefusal::TimedOut),
        (Phase::Confirm, PublishErrorKind::TimedOut, PublishRefusal::TimedOut),
        (Phase::Send, PublishErrorKind::StreamNotFound, PublishRefusal::Unavailable),
        (Phase::Confirm, PublishErrorKind::StreamNotFound, PublishRefusal::Unavailable),
        (Phase::Send, PublishErrorKind::BrokenPipe, PublishRefusal::Unavailable),
        (Phase::Send, PublishErrorKind::MaxPayloadExceeded, PublishRefusal::Unavailable),
        (Phase::Confirm, PublishErrorKind::BrokenPipe, PublishRefusal::Unconfirmed),
        (Phase::Confirm, PublishErrorKind::Other, PublishRefusal::Unconfirmed),
    ];
    for (phase, kind, expected) in table {
        assert_eq!(classify(phase, &PublishError::new(kind)), expected, "{phase:?} {kind:?}");
    }
    let stored = |description: &str, err_code: u64| -> Result<async_nats::jetstream::Error, serde_json::Error> {
        serde_json::from_value(json!({"code": STORE_STATUS, "err_code": err_code, "description": description}))
    };
    let full = stored(SUBJECT_FULL, STORE_CODE)?;
    let bytes = stored("maximum bytes exceeded", STORE_CODE)?;
    let other = stored(SUBJECT_FULL, WRONG_CODE)?;
    assert_eq!(stream_refusal(&full), PublishRefusal::Full);
    assert_eq!(stream_refusal(&bytes), PublishRefusal::Unavailable);
    assert_eq!(stream_refusal(&other), PublishRefusal::Unavailable);
    let with_source = PublishError::with_source(PublishErrorKind::Other, full);
    assert_eq!(classify(Phase::Confirm, &with_source), PublishRefusal::Full);
    assert_eq!(classify(Phase::Send, &with_source), PublishRefusal::Full);
    Ok(())
}


#[tokio::test]
async fn a_tls_first_server_with_the_operators_ca_takes_the_order() -> TestResult {
    anchor();
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])?;
    let certificate = rustls::pki_types::CertificateDer::from(certified.cert.der().to_vec());
    let key = rustls::pki_types::PrivateKeyDer::from(rustls::pki_types::PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der()));
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(vec![certificate], key)?;
    let stub = start_stub(Some(Arc::new(config)), |_| {})?;
    let dir = tempfile::tempdir()?;
    let ca = dir.path().join("ca.pem");
    fs::write(&ca, certified.cert.pem())?;
    let settings = Arc::new(NatsSettings {
        url: format!("tls://localhost:{}", stub.port),
        tls_first: true,
        ca_file: Some(ca),
        ..NatsSettings::default()
    });
    validate_settings(&settings).map_err(|error| error.to_string())?;
    let publisher = new_publisher(Arc::new(open_test_engine(stub.port)?.0));
    publish_order(&publisher, &settings, sample_order(1)).await?;
    assert_eq!(lock(&stub.hub).published.len(), 1);
    let unreadable = NatsSettings {
        ca_file: Some(dir.path().join("missing.pem")),
        ..NatsSettings::default()
    };
    assert!(connect_options(&unreadable, Arc::new(std::sync::atomic::AtomicBool::new(false))).is_err());
    Ok(())
}


#[test]
fn the_loader_names_the_file_and_the_check_that_refused_it() -> TestResult {
    let dir = tempfile::tempdir()?;
    let file = dir.path().join("nats.yaml");
    fs::write(&file, "url: http://127.0.0.1:4222\n")?;
    let refused = platform::commands_nats::nats_loader(file.clone())().err().ok_or("loaded")?;
    let text = refused.to_string();
    assert!(text.contains("nats.yaml") && text.contains("nats_url"), "{text}");
    fs::write(&file, nats_text(1))?;
    assert!(platform::commands_nats::nats_loader(file)().is_ok());
    Ok(())
}
