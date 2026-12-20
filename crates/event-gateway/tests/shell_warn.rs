#![cfg(unix)]


mod common;


use agent_channel::agent_app::now_seconds;
use agent_channel::model::{GateError, Identity, MAX_SHELL_SESSIONS_PER_TENANT};
use agent_command::model::{Action, Command, Envelope, KeyClass, NONCE_LENGTH};
use async_nats::Event;
use common::types::TestResult;
use core_audit::log::{append, genesis_log};
use core_config::reload::ReloadContext;
use event_gateway::error::ShellRefusal;
use event_gateway::model::Gateway;
use event_gateway::publish::log_summary;
use event_gateway::session::new_gateway;
use event_gateway::settings::open_settings;
use event_gateway::shell_gate::{gate_from_order, warn_cap_hit, MAX_WARNED_TENANTS, WARN_OVERFLOW_MARKER};
use event_gateway::shell_stream::note_shell_event;
use std::error::Error;
use std::fs;
use std::io::{self, Write};
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use std::sync::{Arc, LazyLock, Mutex};
use tempfile::{tempdir, TempDir};
use tokio::sync::watch;
use tracing::subscriber::with_default;


const SLOW_WARN: &str = "a shell subscription lost messages";


const DROPPED_FLOOD: u64 = 50;


const TWO_TENANTS: usize = 2;


const LIFETIME: u64 = 60;


const PAST: u64 = 1000;


const TOO_LONG: u64 = 100_000;


const SIGNATURE_BYTES: usize = 64;


const SHELL_SECONDS: u32 = 600;


const SHELL_IDLE: u32 = 60;


const TENANT_WARN: &str = "shell gate cap reached, a tenant may be unable";


const GLOBAL_WARN: &str = "shell gate cap reached for more tenants";


static ANCHOR: LazyLock<Result<(), String>> = LazyLock::new(|| {
    tracing::subscriber::set_global_default(tracing_subscriber::fmt().with_writer(io::sink).finish()).map_err(|error| error.to_string())
});


#[derive(Clone)]
struct Capture(Arc<Mutex<Vec<u8>>>);


impl Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().map_err(|_| io::Error::other("poisoned"))?.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


struct Rig {
    _dir: TempDir,
    gateway: Gateway,
}


fn rig() -> Result<Rig, Box<dyn Error + Send + Sync>> {
    LazyLock::force(&ANCHOR).clone()?;
    let dir = tempdir()?;
    let path = dir.path().join("gateway.yaml");
    fs::write(&path, "nats_url: \"nats://127.0.0.1:1\"\n")?;
    let log = genesis_log(io::sink());
    let engine = Arc::new(open_settings(
        path.clone(),
        Box::new(move |entry| append(&log, entry)),
        ReloadContext {
            actor_id: "test".to_owned(),
            tenant: core_audit::tenant::PLATFORM_TENANT.to_owned(),
            module: "event-gateway".to_owned(),
            target: path.display().to_string(),
            origin: "test".to_owned(),
        },
    )?);
    Ok(Rig {
        _dir: dir,
        gateway: new_gateway(engine),
    })
}


fn identity(tenant: &str, agent: &str) -> Identity {
    Identity {
        tenant: tenant.to_owned(),
        agent_id: agent.to_owned(),
    }
}


fn shell_order(tenant: &str, agent: &str, session: &str) -> Result<Vec<u8>, Box<dyn Error + Send + Sync>> {
    let now = now_seconds();
    shell_order_at(tenant, agent, session, now, now + LIFETIME)
}


fn shell_order_at(tenant: &str, agent: &str, session: &str, issued_at: u64, expires_at: u64) -> Result<Vec<u8>, Box<dyn Error + Send + Sync>> {
    let command = Command {
        key_id: "routine-1".to_owned(),
        key_class: KeyClass::Routine,
        agent_id: agent.to_owned(),
        tenant: tenant.to_owned(),
        issued_at,
        expires_at,
        sequence: 1,
        nonce: [1; NONCE_LENGTH],
        action: Action::OpenShell {
            session_id: session.to_owned(),
            asset: "asset-1".to_owned(),
            ticket: "ticket-1".to_owned(),
            requester: "alice".to_owned(),
            approvers: vec!["bob".to_owned()],
            max_seconds: SHELL_SECONDS,
            idle_seconds: SHELL_IDLE,
        },
    };
    Ok(postcard::to_stdvec(&Envelope {
        key_id: "routine-1".to_owned(),
        command: postcard::to_stdvec(&command)?,
        signature: vec![0; SIGNATURE_BYTES],
    })?)
}


fn captured<Output>(work: impl FnOnce() -> Output) -> Result<(Output, String), Box<dyn Error + Send + Sync>> {
    let sink = Arc::new(Mutex::new(Vec::new()));
    let writer = Capture(Arc::clone(&sink));
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    let result = with_default(subscriber, work);
    let text = String::from_utf8(sink.lock().map_err(|_| "poisoned")?.clone())?;
    Ok((result, text))
}


fn warnings(text: &str, needle: &str) -> usize {
    text.lines().filter(|line| line.contains("WARN") && line.contains(needle)).count()
}


fn fill_and_hit(rig: &Rig, tenant: &str) -> TestResult {
    for index in 0..=MAX_SHELL_SESSIONS_PER_TENANT {
        let agent = format!("agent-{index}");
        gate_from_order(&rig.gateway, &identity(tenant, &agent), &shell_order(tenant, &agent, "s1")?);
    }
    Ok(())
}


#[test]
fn a_tenant_cap_hit_warns_naming_the_tenant_once_per_interval() -> TestResult {
    let rig = rig()?;
    let (outcome, text) = captured(|| {
        let first = fill_and_hit(&rig, "noisy");
        let again = fill_and_hit(&rig, "noisy");
        (first, again)
    })?;
    outcome.0?;
    outcome.1?;
    assert_eq!(warnings(&text, TENANT_WARN), 1, "{text}");
    assert!(text.lines().any(|line| line.contains("WARN") && line.contains("tenant=noisy")), "{text}");
    let (_logged, after_summary) = captured(|| {
        log_summary(&rig.gateway.refusals);
        fill_and_hit(&rig, "noisy")
    })?;
    assert_eq!(warnings(&after_summary, TENANT_WARN), 1, "{after_summary}");
    Ok(())
}


#[test]
fn a_second_tenant_gets_its_own_warning() -> TestResult {
    let rig = rig()?;
    let (outcome, text) = captured(|| {
        fill_and_hit(&rig, "noisy")?;
        fill_and_hit(&rig, "loud")
    })?;
    outcome?;
    assert_eq!(warnings(&text, TENANT_WARN), TWO_TENANTS, "{text}");
    Ok(())
}


#[test]
fn the_warned_set_is_bounded_and_its_overflow_is_one_named_global_warning() -> TestResult {
    let rig = rig()?;
    let refusal = ShellRefusal::Gate(GateError::TenantFull);
    let (_unit, text) = captured(|| {
        for index in 0..=MAX_WARNED_TENANTS + 1 {
            warn_cap_hit(&rig.gateway.refusals, &format!("t{index}"), &refusal);
        }
    })?;
    assert_eq!(warnings(&text, TENANT_WARN), MAX_WARNED_TENANTS, "{text}");
    assert_eq!(warnings(&text, GLOBAL_WARN), 1, "{text}");
    assert_eq!(
        rig.gateway.refusals.shell_warned.lock().map_err(|_| "poisoned")?.len(),
        MAX_WARNED_TENANTS + 1
    );
    assert!(rig
        .gateway
        .refusals
        .shell_warned
        .lock()
        .map_err(|_| "poisoned")?
        .contains(WARN_OVERFLOW_MARKER));
    Ok(())
}


#[test]
fn a_refusal_that_is_not_a_cap_hit_warns_nothing() -> TestResult {
    let rig = rig()?;
    let mismatched = shell_order("lab", "agent-2", "s1")?;
    let (_unit, text) = captured(|| {
        gate_from_order(&rig.gateway, &identity("lab", "agent-1"), &mismatched);
        gate_from_order(&rig.gateway, &identity("lab", "agent-1"), b"junk");
    })?;
    assert_eq!(warnings(&text, "cap reached"), 0, "{text}");
    Ok(())
}


#[test]
fn a_duplicate_expired_lifetime_or_invalid_session_refusal_warns_nothing() -> TestResult {
    let rig = rig()?;
    let who = identity("lab", "agent-1");
    let now = now_seconds();
    let first = shell_order("lab", "agent-1", "s1")?;
    let expired = shell_order_at("lab", "agent-1", "s2", now - PAST, now - PAST + LIFETIME)?;
    let long = shell_order_at("lab", "agent-1", "s3", now, now + TOO_LONG)?;
    let invalid = shell_order("lab", "agent-1", "bad session!")?;
    let (_unit, text) = captured(|| {
        gate_from_order(&rig.gateway, &who, &first);
        gate_from_order(&rig.gateway, &who, &first);
        gate_from_order(&rig.gateway, &who, &expired);
        gate_from_order(&rig.gateway, &who, &long);
        gate_from_order(&rig.gateway, &who, &invalid);
    })?;
    assert_eq!(warnings(&text, "cap reached"), 0, "{text}");
    assert_eq!(rig.gateway.refusals.shell_gate_duplicate.load(Ordering::Relaxed), 1);
    assert_eq!(rig.gateway.refusals.shell_gate_expired.load(Ordering::Relaxed), 1);
    assert_eq!(rig.gateway.refusals.shell_gate_lifetime.load(Ordering::Relaxed), 1);
    assert_eq!(rig.gateway.refusals.shell_gate_invalid.load(Ordering::Relaxed), 1);
    Ok(())
}


#[test]
fn a_flood_of_dropped_shell_messages_warns_once_per_interval_and_counts_all() -> TestResult {
    let rig = rig()?;
    let dropped = AtomicBool::new(false);
    let (notifier, _watcher) = watch::channel(u64::MIN);
    let flood = || (0..DROPPED_FLOOD).for_each(|sid| note_shell_event(&dropped, &notifier, &rig.gateway.refusals, &Event::SlowConsumer(sid)));
    let (_unit, text) = captured(flood)?;
    assert_eq!(warnings(&text, SLOW_WARN), 1, "{text}");
    assert_eq!(text.lines().filter(|line| line.contains(SLOW_WARN)).count(), 1, "{text}");
    assert_eq!(rig.gateway.refusals.shell_slow_consumer.load(Ordering::SeqCst), DROPPED_FLOOD);
    let (_logged, after_summary) = captured(|| {
        log_summary(&rig.gateway.refusals);
        flood()
    })?;
    assert_eq!(warnings(&after_summary, SLOW_WARN), 1, "{after_summary}");
    Ok(())
}
