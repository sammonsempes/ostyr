#![cfg(unix)]


mod common;
#[path = "../../siem-ingest/tests/nats_stub/mod.rs"]
mod nats_stub;


use agent_channel::model::{Identity, Subscription, MAX_SHELL_SESSIONS, MAX_SHELL_SESSIONS_PER_TENANT};
use agent_channel::shell_gate::{gate_has_pending, gate_take, lock_gate, new_gate};
use agent_command::model::{Action, Command, Envelope, KeyClass, CLOCK_SKEW_SECONDS, MAX_LIFETIME_SECONDS, MAX_SHELL_SECONDS, NONCE_LENGTH};
use common::types::TestResult;
use core_audit::log::{append, genesis_log};
use core_config::reload::ReloadContext;
use event_gateway::model::{Gateway, RefusalCounts};
use event_gateway::orders::{order_stream, orders_source};
use event_gateway::publish::refusal_counts;
use event_gateway::session::new_gateway;
use event_gateway::settings::open_settings;
use event_gateway::shell_gate::{gate_from_order, MAX_SEEN_SESSIONS, MAX_SEEN_SESSIONS_PER_TENANT};
use futures_util::StreamExt;
use nats_stub::{kill_connections, lock, start_stub, wait_until, StoredOrder, Stub, WAIT_SECONDS};
use std::error::Error;
use std::fs;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tempfile::{tempdir, TempDir};


const GENEROUS_MS: u64 = 20_000;


const NOW: u64 = 1_700_000_000;


const LIFETIME: u64 = 60;


const REPLAY_FLOOD: usize = 10_000;


const FOUR_TENANTS: usize = 4;


const TENANT_ROUNDS: usize = 4;


const TENANTS_FOR_SEEN_CAP: usize = 16;


const BOMB_COUNT: [u8; 5] = [FILL_BYTE, FILL_BYTE, FILL_BYTE, FILL_BYTE, 0x0f];


const SHELL_SECONDS: u32 = 600;


const SHELL_IDLE: u32 = 60;


const SIGNATURE_BYTES: usize = 64;


const FILL_BYTE: u8 = 0xff;


const JUNK_BYTES: usize = 4;


const TWO: u64 = 2;


const THREE: u64 = 3;


const SIX: u64 = 6;


const OVER_SIZE: usize = 70_000;


struct Rig {
    _dir: TempDir,
    clock: Arc<AtomicU64>,
    gateway: Arc<Gateway>,
}


fn rig_at(port: u16) -> Result<Rig, Box<dyn Error + Send + Sync>> {
    let dir = tempdir()?;
    let path = dir.path().join("gateway.yaml");
    fs::write(
        &path,
        format!("nats_url: \"nats://127.0.0.1:{port}\"\nconnect_timeout_ms: {GENEROUS_MS}\npublish_timeout_ms: {GENEROUS_MS}\n"),
    )?;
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
    let clock = Arc::new(AtomicU64::new(NOW));
    let reader = Arc::clone(&clock);
    Ok(Rig {
        _dir: dir,
        clock,
        gateway: Arc::new(Gateway {
            shell_gate: new_gate(Box::new(move || reader.load(Ordering::SeqCst))),
            ..new_gateway(engine)
        }),
    })
}


fn rig() -> Result<Rig, Box<dyn Error + Send + Sync>> {
    rig_at(1)
}


fn identity(tenant: &str, agent: &str) -> Identity {
    Identity {
        tenant: tenant.to_owned(),
        agent_id: agent.to_owned(),
    }
}


fn counts(rig: &Rig) -> RefusalCounts {
    refusal_counts(&rig.gateway.refusals)
}


fn pending(rig: &Rig) -> usize {
    lock_gate(&rig.gateway.shell_gate).pending.len()
}


fn open_shell(session: &str, max_seconds: u32) -> Action {
    Action::OpenShell {
        session_id: session.to_owned(),
        asset: "asset-1".to_owned(),
        ticket: "ticket-1".to_owned(),
        requester: "alice".to_owned(),
        approvers: vec!["bob".to_owned()],
        max_seconds,
        idle_seconds: SHELL_IDLE,
    }
}


fn command(tenant: &str, agent: &str, action: Action) -> Command {
    Command {
        key_id: "routine-1".to_owned(),
        key_class: KeyClass::Routine,
        agent_id: agent.to_owned(),
        tenant: tenant.to_owned(),
        issued_at: NOW,
        expires_at: NOW + LIFETIME,
        sequence: 1,
        nonce: [1; NONCE_LENGTH],
        action,
    }
}


fn envelope_of(command_bytes: Vec<u8>) -> Result<Vec<u8>, Box<dyn Error + Send + Sync>> {
    Ok(postcard::to_stdvec(&Envelope {
        key_id: "routine-1".to_owned(),
        command: command_bytes,
        signature: vec![0; SIGNATURE_BYTES],
    })?)
}


fn order(command: &Command) -> Result<Vec<u8>, Box<dyn Error + Send + Sync>> {
    envelope_of(postcard::to_stdvec(command)?)
}


fn shell_order(tenant: &str, agent: &str, session: &str) -> Result<Vec<u8>, Box<dyn Error + Send + Sync>> {
    order(&command(tenant, agent, open_shell(session, SHELL_SECONDS)))
}


fn relay(rig: &Rig, who: &Identity, payload: &[u8]) {
    gate_from_order(&rig.gateway, who, payload);
}


#[test]
fn a_relayed_open_shell_adds_one_pending_entry_under_the_identity() -> TestResult {
    let rig = rig()?;
    let who = identity("lab", "agent-1");
    relay(&rig, &who, &shell_order("lab", "agent-1", "s1")?);
    assert_eq!(
        counts(&rig),
        RefusalCounts {
            shell_gate_added: 1,
            ..RefusalCounts::default()
        }
    );
    assert!(gate_has_pending(&rig.gateway.shell_gate, &who));
    assert!(!gate_has_pending(&rig.gateway.shell_gate, &identity("lab", "agent-2")));
    let entry = lock_gate(&rig.gateway.shell_gate)
        .pending
        .get(&(who, "s1".to_owned()))
        .copied()
        .ok_or("no entry")?;
    assert_eq!(
        (entry.start_deadline, entry.max_seconds),
        (NOW + LIFETIME + CLOCK_SKEW_SECONDS, u64::from(SHELL_SECONDS))
    );
    Ok(())
}


#[test]
fn a_session_id_with_a_dot_adds_no_gate_entry_and_is_counted_invalid() -> TestResult {
    let rig = rig()?;
    let who = identity("lab", "agent-1");
    relay(&rig, &who, &shell_order("lab", "agent-1", "s.1")?);
    assert_eq!(pending(&rig), 0);
    assert!(!gate_has_pending(&rig.gateway.shell_gate, &who));
    assert_eq!(
        counts(&rig),
        RefusalCounts {
            shell_gate_invalid: 1,
            ..RefusalCounts::default()
        }
    );
    Ok(())
}


#[test]
fn an_order_for_another_agent_or_tenant_adds_nothing_and_is_counted() -> TestResult {
    let rig = rig()?;
    let who = identity("lab", "agent-1");
    relay(&rig, &who, &shell_order("lab", "agent-2", "s1")?);
    relay(&rig, &who, &shell_order("other", "agent-1", "s2")?);
    assert_eq!(pending(&rig), 0);
    assert_eq!(
        counts(&rig),
        RefusalCounts {
            shell_gate_mismatch: TWO,
            ..RefusalCounts::default()
        }
    );
    Ok(())
}


#[test]
fn the_entry_deadline_is_the_agent_window_and_an_old_order_adds_nothing() -> TestResult {
    let rig = rig()?;
    let who = identity("lab", "agent-1");
    rig.clock.store(NOW + LIFETIME + CLOCK_SKEW_SECONDS, Ordering::SeqCst);
    relay(&rig, &who, &shell_order("lab", "agent-1", "edge")?);
    assert_eq!(counts(&rig).shell_gate_added, 1);
    rig.clock.store(NOW + LIFETIME + CLOCK_SKEW_SECONDS + 1, Ordering::SeqCst);
    relay(&rig, &who, &shell_order("lab", "agent-1", "late")?);
    assert_eq!((pending(&rig), counts(&rig).shell_gate_expired, counts(&rig).shell_gate_added), (1, 1, 1));
    Ok(())
}


#[test]
fn a_forged_lifetime_or_issue_time_adds_nothing() -> TestResult {
    let rig = rig()?;
    let who = identity("lab", "agent-1");
    let times = [
        (NOW, NOW),
        (NOW + 1, NOW),
        (NOW, NOW + MAX_LIFETIME_SECONDS + 1),
        (NOW + CLOCK_SKEW_SECONDS + 1, NOW + CLOCK_SKEW_SECONDS + 1 + LIFETIME),
        (0, u64::MAX),
    ];
    for (index, (issued_at, expires_at)) in times.into_iter().enumerate() {
        let forged = Command {
            issued_at,
            expires_at,
            ..command("lab", "agent-1", open_shell(&format!("f{index}"), SHELL_SECONDS))
        };
        relay(&rig, &who, &order(&forged)?);
    }
    assert_eq!((pending(&rig), counts(&rig).shell_gate_lifetime), (0, times.len() as u64));
    let limits = Command {
        issued_at: NOW + CLOCK_SKEW_SECONDS,
        expires_at: NOW + CLOCK_SKEW_SECONDS + MAX_LIFETIME_SECONDS,
        ..command("lab", "agent-1", open_shell("limits", SHELL_SECONDS))
    };
    relay(&rig, &who, &order(&limits)?);
    assert_eq!(counts(&rig).shell_gate_added, 1);
    Ok(())
}


#[test]
fn another_order_or_junk_adds_nothing() -> TestResult {
    let rig = rig()?;
    let who = identity("lab", "agent-1");
    relay(&rig, &who, &order(&command("lab", "agent-1", Action::Ping))?);
    assert_eq!(counts(&rig), RefusalCounts::default());
    let good = shell_order("lab", "agent-1", "s1")?;
    let truncated = good.get(..good.len() - 1).ok_or("short")?.to_vec();
    let trailing = [good.clone(), vec![0]].concat();
    let bad_inner = envelope_of(vec![FILL_BYTE; JUNK_BYTES])?;
    let inner_trailing = envelope_of([postcard::to_stdvec(&command("lab", "agent-1", Action::Ping))?, vec![0]].concat())?;
    let oversize = vec![FILL_BYTE; OVER_SIZE];
    for junk in [Vec::new(), truncated, trailing, bad_inner, inner_trailing, oversize] {
        relay(&rig, &who, &junk);
    }
    assert_eq!((pending(&rig), counts(&rig).shell_gate_invalid), (0, SIX));
    Ok(())
}


#[test]
fn an_invalid_session_id_is_counted_by_the_gate() -> TestResult {
    let rig = rig()?;
    relay(&rig, &identity("lab", "agent-1"), &shell_order("lab", "agent-1", "-bad id")?);
    assert_eq!((pending(&rig), counts(&rig).shell_gate_invalid), (0, 1));
    Ok(())
}


#[test]
fn a_varint_bomb_in_the_approvers_adds_nothing_and_costs_no_count_sized_allocation() -> TestResult {
    let rig = rig()?;
    let who = identity("lab", "agent-1");
    let honest = postcard::to_stdvec(&command("lab", "agent-1", open_shell("bomb", SHELL_SECONDS)))?;
    let marker = postcard::to_stdvec(&vec!["bob".to_owned()])?;
    let at = honest
        .windows(marker.len())
        .position(|window| window == marker.as_slice())
        .ok_or("no approvers")?;
    let head = honest.get(..at).ok_or("head")?;
    let tail = honest.get(at + 1..).ok_or("tail")?;
    let bombed = envelope_of([head, &BOMB_COUNT, tail].concat())?;
    relay(&rig, &who, &bombed);
    assert_eq!((pending(&rig), counts(&rig).shell_gate_invalid), (0, 1));
    Ok(())
}


#[test]
fn a_session_lifetime_above_the_agent_maximum_is_clamped() -> TestResult {
    let rig = rig()?;
    let who = identity("lab", "agent-1");
    relay(&rig, &who, &order(&command("lab", "agent-1", open_shell("long", u32::MAX)))?);
    let entry = lock_gate(&rig.gateway.shell_gate)
        .pending
        .get(&(who, "long".to_owned()))
        .copied()
        .ok_or("no entry")?;
    assert_eq!(entry.max_seconds, u64::from(MAX_SHELL_SECONDS));
    Ok(())
}


#[test]
fn a_duplicate_is_counted_and_a_taken_or_finished_session_is_not_added_again() -> TestResult {
    let rig = rig()?;
    let who = identity("lab", "agent-1");
    let payload = shell_order("lab", "agent-1", "s1")?;
    relay(&rig, &who, &payload);
    relay(&rig, &who, &payload);
    assert_eq!((counts(&rig).shell_gate_added, counts(&rig).shell_gate_duplicate), (1, 1));
    let taken = gate_take(&rig.gateway.shell_gate, &who, "s1").ok_or("not taken")?;
    relay(&rig, &who, &payload);
    drop(taken);
    relay(&rig, &who, &payload);
    assert_eq!(
        (pending(&rig), counts(&rig).shell_gate_added, counts(&rig).shell_gate_duplicate),
        (0, 1, THREE)
    );
    rig.clock.store(NOW + LIFETIME + CLOCK_SKEW_SECONDS, Ordering::SeqCst);
    relay(&rig, &who, &payload);
    assert_eq!(counts(&rig).shell_gate_duplicate, FOUR_TENANTS as u64);
    Ok(())
}


#[test]
fn an_entry_the_gate_already_holds_is_a_duplicate_of_the_gate() -> TestResult {
    let rig = rig()?;
    agent_channel::shell_gate::gate_add(&rig.gateway.shell_gate, "lab", "agent-1", "s1", NOW + LIFETIME, 1)?;
    relay(&rig, &identity("lab", "agent-1"), &shell_order("lab", "agent-1", "s1")?);
    assert_eq!(
        (pending(&rig), counts(&rig).shell_gate_duplicate, counts(&rig).shell_gate_added),
        (1, 1, 0)
    );
    Ok(())
}


#[test]
fn a_tenant_at_its_cap_is_counted_and_other_tenants_still_get_entries_up_to_the_global_cap() -> TestResult {
    let rig = rig()?;
    for tenant_index in 0..FOUR_TENANTS {
        let tenant = format!("t{tenant_index}");
        for session in 0..=MAX_SHELL_SESSIONS_PER_TENANT {
            let agent = format!("agent-{session}");
            relay(&rig, &identity(&tenant, &agent), &shell_order(&tenant, &agent, &format!("s{session}"))?);
        }
    }
    assert_eq!(
        (counts(&rig).shell_gate_tenant_full, counts(&rig).shell_gate_full),
        (FOUR_TENANTS as u64 - 1, 1)
    );
    assert_eq!(pending(&rig), MAX_SHELL_SESSIONS);
    relay(&rig, &identity("t4", "agent-0"), &shell_order("t4", "agent-0", "s0")?);
    assert_eq!((counts(&rig).shell_gate_full, pending(&rig)), (TWO, MAX_SHELL_SESSIONS));
    Ok(())
}


#[test]
fn a_replay_flood_fills_the_caps_and_stops() -> TestResult {
    let rig = rig()?;
    let victim = identity("noisy", "agent-1");
    for session in 0..REPLAY_FLOOD {
        relay(&rig, &victim, &shell_order("noisy", "agent-1", &format!("s{session}"))?);
    }
    assert_eq!(
        (pending(&rig), counts(&rig).shell_gate_added),
        (MAX_SHELL_SESSIONS_PER_TENANT, MAX_SHELL_SESSIONS_PER_TENANT as u64)
    );
    relay(&rig, &identity("quiet", "agent-1"), &shell_order("quiet", "agent-1", "s1")?);
    assert_eq!(counts(&rig).shell_gate_added, MAX_SHELL_SESSIONS_PER_TENANT as u64 + 1);
    Ok(())
}


fn add_and_finish(rig: &Rig, who: &Identity, session: &str) -> TestResult {
    relay(rig, who, &shell_order(&who.tenant, &who.agent_id, session)?);
    drop(gate_take(&rig.gateway.shell_gate, who, session).ok_or("not taken")?);
    Ok(())
}


#[test]
fn finished_sessions_are_remembered_up_to_a_tenant_cap_and_a_global_cap() -> TestResult {
    let rig = rig()?;
    let who = identity("t0", "agent-1");
    for round in 0..TENANT_ROUNDS {
        for session in 0..MAX_SHELL_SESSIONS_PER_TENANT {
            add_and_finish(&rig, &who, &format!("r{round}s{session}"))?;
        }
    }
    assert_eq!(
        (counts(&rig).shell_gate_added, MAX_SEEN_SESSIONS_PER_TENANT),
        (MAX_SEEN_SESSIONS_PER_TENANT as u64, MAX_SEEN_SESSIONS_PER_TENANT)
    );
    relay(&rig, &who, &shell_order("t0", "agent-1", "one-more")?);
    assert_eq!((counts(&rig).shell_gate_tenant_full, pending(&rig)), (1, 0));
    for tenant_index in 1..TENANTS_FOR_SEEN_CAP {
        let other = identity(&format!("t{tenant_index}"), "agent-1");
        for round in 0..TENANT_ROUNDS {
            for session in 0..MAX_SHELL_SESSIONS_PER_TENANT {
                add_and_finish(&rig, &other, &format!("r{round}s{session}"))?;
            }
        }
    }
    assert_eq!(counts(&rig).shell_gate_added, MAX_SEEN_SESSIONS as u64);
    relay(&rig, &identity("last", "agent-1"), &shell_order("last", "agent-1", "s1")?);
    assert_eq!((counts(&rig).shell_gate_full, pending(&rig)), (1, 0));
    rig.clock.store(NOW + LIFETIME + CLOCK_SKEW_SECONDS + 1, Ordering::SeqCst);
    let later = Command {
        issued_at: NOW + LIFETIME + 1,
        expires_at: NOW + LIFETIME + 1 + LIFETIME,
        ..command("last", "agent-1", open_shell("s1", SHELL_SECONDS))
    };
    relay(&rig, &identity("last", "agent-1"), &order(&later)?);
    assert_eq!(pending(&rig), 1);
    Ok(())
}


fn store(stub: &Stub, subject: &str, sequence: u64, payload: &[u8]) {
    lock(&stub.hub).orders.push(StoredOrder {
        subject: subject.to_owned(),
        sequence,
        payload: payload.to_vec(),
    });
}


fn asked(who: &Identity) -> Subscription {
    Subscription {
        identity: who.clone(),
        wait: false,
    }
}


#[tokio::test]
async fn the_order_stream_adds_the_entry_once_per_session_with_one_shared_gate() -> TestResult {
    let stub = start_stub(None, |_| {})?;
    store(&stub, "orders.lab.agent-1", 1, &shell_order("lab", "agent-1", "s1")?);
    store(&stub, "orders.lab.agent-1", TWO, &order(&command("lab", "agent-1", Action::Ping))?);
    store(&stub, "orders.lab.agent-2", THREE, &shell_order("lab", "agent-2", "s2")?);
    let rig = rig_at(stub.port)?;
    let who = identity("lab", "agent-1");
    let first: Vec<Vec<u8>> = order_stream(Arc::clone(&rig.gateway), &asked(&who)).collect().await;
    assert_eq!(first.len(), TWO as usize);
    assert_eq!(counts(&rig).shell_gate_added, 1);
    assert!(gate_has_pending(&rig.gateway.shell_gate, &who));
    assert!(!gate_has_pending(&rig.gateway.shell_gate, &identity("lab", "agent-2")));
    let source = orders_source(Arc::clone(&rig.gateway));
    let second: Vec<Vec<u8>> = source(asked(&who)).collect().await;
    assert_eq!(second.len(), TWO as usize);
    assert_eq!((counts(&rig).shell_gate_added, counts(&rig).shell_gate_duplicate), (1, 1));
    wait_until(&stub, |state| !state.requests.is_empty()).map_err(|error| error.to_string())?;
    let nothing_published = lock(&stub.hub)
        .published
        .iter()
        .map(|sent| (sent.subject.clone(), sent.headers.clone(), sent.payload.clone()))
        .next();
    assert!(nothing_published.is_none());
    assert_eq!(Duration::from_secs(WAIT_SECONDS).as_secs(), WAIT_SECONDS);
    kill_connections(&stub);
    Ok(())
}


#[tokio::test]
async fn an_order_the_relay_refuses_for_size_adds_nothing() -> TestResult {
    let stub = start_stub(None, |_| {})?;
    let mut padded = shell_order("lab", "agent-1", "s1")?;
    padded.resize(OVER_SIZE, 0);
    store(&stub, "orders.lab.agent-1", 1, &padded);
    let rig = rig_at(stub.port)?;
    let relayed: Vec<Vec<u8>> = order_stream(Arc::clone(&rig.gateway), &asked(&identity("lab", "agent-1")))
        .collect()
        .await;
    assert!(relayed.is_empty());
    assert_eq!((pending(&rig), counts(&rig).orders_oversized, counts(&rig).shell_gate_invalid), (0, 1, 0));
    Ok(())
}


#[test]
fn every_gateway_builds_its_own_gate_with_the_wall_clock() -> TestResult {
    let first = rig()?;
    let second = rig()?;
    assert!(!Arc::ptr_eq(&first.gateway.shell_gate, &second.gateway.shell_gate));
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
    let gateway = new_gateway(engine);
    let now = (gateway.shell_gate.clock)();
    assert!(now > NOW);
    Ok(())
}
