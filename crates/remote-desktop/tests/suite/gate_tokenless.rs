use crate::common::gate::{
    actions, client, connect_count, device_claims, device_request, drive, finished, pending_count, refusal_counts, request_with, rig_capped,
    rig_keyed, rig_tokenless, set_tokenless, two_keys, viewer_request, wait_until, Rig, DEVICE_IP, DEVICE_NONCE, FOUR, OTHER_IP, SHORT_MILLIS, TWO,
    VIEWER_IP, VIEWER_NONCE,
};
use crate::common::types::TestResult;
use crate::common::{claims, replace_file, token_with, OTHER_SEED, PEER};
use core_audit::model::NewEntry;
use core_config::reload::reload;
use remote_desktop::admission::{gauges, take_permit};
use remote_desktop::frame::read_frame_async;
use remote_desktop::gate::{
    admit_half, admit_tokenless, check_tokenless, is_canonical_uuid, refuse_tokenless, remove_tokenless, PAIRED_ACTION, REFUSED_ACTION,
};
use remote_desktop::gate_model::{Admission, Arrival, GateSettings, Limits, Refusal, TokenlessAdmission, TokenlessArrival, UUID_LENGTH};
use remote_desktop::model::{RelayClaims, RequestRelay};
use remote_desktop::types::{Delivery, TokenlessDelivery};
use std::sync::PoisonError;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::oneshot;
use tokio::time::sleep;


const CANONICAL: &str = "0123abcd-4567-89ab-cdef-0123456789ab";


const OTHER_CANONICAL: &str = "fedc0123-4567-89ab-cdef-0123456789ab";


const WRONG_PEER: &str = "987654321";


const TWO_COUNT: u64 = 2;


const PING: &[u8] = b"ping";


const SECOND_SESSION: u8 = 7;


const SECOND_DEVICE_NONCE: u8 = 8;


fn short_wait() -> Limits {
    Limits {
        tokenless_wait: Duration::from_millis(SHORT_MILLIS),
        ..Limits::default()
    }
}


fn tokenless_request(uuid: &str, id: &str) -> RequestRelay {
    RequestRelay {
        id: id.to_owned(),
        uuid: uuid.to_owned(),
        licence_key: "clientPublicKeyBase64Text=".to_owned(),
        ..RequestRelay::default()
    }
}


fn tokenless_count(rig: &Rig) -> usize {
    rig.gate.pending.lock().unwrap_or_else(PoisonError::into_inner).tokenless.len()
}


fn dead_tokenless_count(rig: &Rig) -> usize {
    rig.gate.pending.lock().unwrap_or_else(PoisonError::into_inner).dead_tokenless.len()
}


fn dead_count(rig: &Rig) -> usize {
    rig.gate.pending.lock().unwrap_or_else(PoisonError::into_inner).dead.len()
}


fn live_keys(rig: &Rig) -> Vec<Vec<String>> {
    rig.gate
        .pending
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .live
        .values()
        .map(|session| session.key_ids.clone())
        .collect()
}


fn audit_of(rig: &Rig, action: &str) -> Vec<NewEntry> {
    rig.audit
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .iter()
        .filter(|entry| entry.action == action)
        .cloned()
        .collect()
}


fn param(entry: &NewEntry, key: &str) -> Option<String> {
    entry.parameters.get(key).cloned()
}


fn tokenless_arrival(rig: &Rig, source: std::net::IpAddr) -> Result<TokenlessArrival, Box<dyn std::error::Error>> {
    let (halves, _far) = client();
    Ok(TokenlessArrival {
        client: halves,
        permit: take_permit(&rig.gate.sessions, source)?,
        source,
    })
}


fn signed_arrival(rig: &Rig, claims_value: RelayClaims, source: std::net::IpAddr) -> Result<Arrival, Box<dyn std::error::Error>> {
    let (halves, _far) = client();
    Ok(Arrival {
        client: halves,
        permit: take_permit(&rig.gate.sessions, source)?,
        source,
        claims: claims_value,
    })
}


fn viewer_waiting(
    admission: TokenlessAdmission,
) -> Result<(oneshot::Receiver<TokenlessDelivery>, Box<TokenlessArrival>), Box<dyn std::error::Error>> {
    match admission {
        TokenlessAdmission::Waiting(receiver, held) => Ok((receiver, held)),
        TokenlessAdmission::Paired => Err("the viewer did not wait".into()),
    }
}


fn device_waiting(admission: Admission) -> Result<(oneshot::Receiver<Delivery>, Box<Arrival>), Box<dyn std::error::Error>> {
    match admission {
        Admission::Waiting(receiver, held) => Ok((receiver, held)),
        Admission::Paired => Err("the device did not wait".into()),
    }
}


fn reason_of(result: Result<TokenlessAdmission, Refusal>) -> Result<Refusal, Box<dyn std::error::Error>> {
    match result {
        Err(refusal) => Ok(refusal),
        Ok(_admitted) => Err("the tokenless half was admitted".into()),
    }
}


#[tokio::test]
async fn the_setting_is_off_by_default_and_a_tokenless_half_is_refused_before_any_state() -> TestResult {
    let rig = crate::common::gate::rig(Limits::default())?;
    assert!(!GateSettings::clone(&rig.settings.lock().unwrap_or_else(PoisonError::into_inner)).allow_tokenless_viewer);
    let (task, _far) = drive(&rig, tokenless_request(CANONICAL, PEER), VIEWER_IP).await?;
    finished(task).await?;
    assert_eq!(refusal_counts(&rig).get("tokenless_disabled"), Some(&1));
    assert_eq!((tokenless_count(&rig), pending_count(&rig), connect_count(&rig)), (0, 0, 0));
    assert_eq!(gauges(&rig.gate.tokenless_pool), (0, 0));
    Ok(())
}


#[tokio::test]
async fn a_tokenless_viewer_arriving_first_pairs_with_the_device_and_copies_bytes() -> TestResult {
    let rig = rig_tokenless(Limits::default())?;
    let (viewer_task, mut viewer) = drive(&rig, tokenless_request(CANONICAL, PEER), VIEWER_IP).await?;
    wait_until(|| tokenless_count(&rig) == 1).await;
    assert_eq!(gauges(&rig.gate.pending_pool), (0, 0));
    assert_eq!(gauges(&rig.gate.tokenless_pool), (1, 1));
    assert_eq!((pending_count(&rig), connect_count(&rig)), (0, 0));
    let (device_task, mut device) = drive(&rig, device_request(VIEWER_NONCE, DEVICE_NONCE, CANONICAL)?, DEVICE_IP).await?;
    finished(device_task).await?;
    wait_until(|| connect_count(&rig) == TWO).await;
    wait_until(|| rig.upstreams.lock().unwrap_or_else(PoisonError::into_inner).len() == TWO).await;
    let mut far = std::mem::take(&mut *rig.upstreams.lock().unwrap_or_else(PoisonError::into_inner));
    let mut device_upstream = far.pop().ok_or("no device upstream")?;
    let mut viewer_upstream = far.pop().ok_or("no viewer upstream")?;
    read_frame_async(&mut viewer_upstream).await?;
    read_frame_async(&mut device_upstream).await?;
    viewer.write_all(PING).await?;
    let mut seen = [u8::MIN; FOUR];
    viewer_upstream.read_exact(&mut seen).await?;
    assert_eq!(seen, *b"ping");
    device.write_all(PING).await?;
    device_upstream.read_exact(&mut seen).await?;
    assert_eq!((tokenless_count(&rig), dead_count(&rig), dead_tokenless_count(&rig)), (0, 1, 1));
    assert_eq!(live_keys(&rig), vec![vec!["relay-1".to_owned()]]);
    assert_eq!(gauges(&rig.gate.tokenless_pool), (0, 0));
    assert_eq!(gauges(&rig.gate.pending_pool), (0, 0));
    drop(viewer_upstream);
    drop(device_upstream);
    drop(viewer);
    drop(device);
    finished(viewer_task).await?;
    let paired = audit_of(&rig, PAIRED_ACTION);
    let entry = paired.first().ok_or("no paired record")?;
    assert_eq!(
        (param(entry, "viewer_mode").as_deref(), param(entry, "viewer_subject")),
        (Some("tokenless"), None)
    );
    assert_eq!(entry.tenant, crate::common::TENANT);
    Ok(())
}


#[tokio::test]
async fn a_tokenless_viewer_arriving_after_the_device_pairs_at_once() -> TestResult {
    let rig = rig_tokenless(Limits::default())?;
    let (device_task, mut device) = drive(&rig, device_request(VIEWER_NONCE, DEVICE_NONCE, CANONICAL)?, DEVICE_IP).await?;
    wait_until(|| pending_count(&rig) == 1).await;
    let (viewer_task, mut viewer) = drive(&rig, tokenless_request(CANONICAL, PEER), VIEWER_IP).await?;
    finished(viewer_task).await?;
    wait_until(|| connect_count(&rig) == TWO).await;
    wait_until(|| rig.upstreams.lock().unwrap_or_else(PoisonError::into_inner).len() == TWO).await;
    let mut far = std::mem::take(&mut *rig.upstreams.lock().unwrap_or_else(PoisonError::into_inner));
    let mut device_upstream = far.pop().ok_or("no device upstream")?;
    let mut viewer_upstream = far.pop().ok_or("no viewer upstream")?;
    read_frame_async(&mut viewer_upstream).await?;
    read_frame_async(&mut device_upstream).await?;
    device.write_all(PING).await?;
    let mut seen = [u8::MIN; FOUR];
    device_upstream.read_exact(&mut seen).await?;
    viewer.write_all(PING).await?;
    viewer_upstream.read_exact(&mut seen).await?;
    assert_eq!(
        (pending_count(&rig), tokenless_count(&rig), dead_count(&rig), dead_tokenless_count(&rig)),
        (0, 0, 1, 1)
    );
    drop(viewer_upstream);
    drop(device_upstream);
    drop(viewer);
    drop(device);
    finished(device_task).await?;
    let paired = audit_of(&rig, PAIRED_ACTION);
    assert_eq!(paired.len(), 1);
    assert!(paired
        .iter()
        .all(|entry| param(entry, "viewer_mode").as_deref() == Some("tokenless") && param(entry, "viewer_subject").is_none()));
    let ended = audit_of(&rig, "remote_desktop.relay.ended");
    assert!(ended
        .iter()
        .all(|entry| param(entry, "viewer_mode").as_deref() == Some("tokenless") && param(entry, "viewer_subject").is_none()));
    Ok(())
}


#[tokio::test]
async fn a_second_tokenless_half_after_the_pair_is_session_used_and_audited_with_the_session() -> TestResult {
    let rig = rig_tokenless(Limits::default())?;
    let (device_task, _device) = drive(&rig, device_request(VIEWER_NONCE, DEVICE_NONCE, CANONICAL)?, DEVICE_IP).await?;
    wait_until(|| pending_count(&rig) == 1).await;
    let (first, _first_far) = drive(&rig, tokenless_request(CANONICAL, PEER), VIEWER_IP).await?;
    finished(first).await?;
    let connects = connect_count(&rig);
    let (second, _second_far) = drive(&rig, tokenless_request(CANONICAL, PEER), OTHER_IP).await?;
    finished(second).await?;
    assert_eq!(refusal_counts(&rig).get("session_used"), Some(&1));
    assert_eq!(tokenless_count(&rig), 0);
    assert_eq!(connect_count(&rig), connects);
    remote_desktop::gate::flush_refusals(&rig.gate);
    let refused = audit_of(&rig, REFUSED_ACTION);
    let entry = refused.first().ok_or("no refusal audited")?;
    assert_eq!(
        entry.target,
        remote_desktop::gate::session_hex([VIEWER_NONCE; remote_desktop::model::SESSION_ID_LENGTH])
    );
    assert_eq!(
        (param(entry, "reason").as_deref(), param(entry, "count").as_deref()),
        (Some("session_used"), Some("1"))
    );
    assert_eq!(entry.tenant, crate::common::TENANT);
    device_task.abort();
    Ok(())
}


#[tokio::test]
async fn a_tokenless_half_with_no_device_waits_then_expires_and_never_reaches_hbbr() -> TestResult {
    let rig = rig_tokenless(short_wait())?;
    let (task, _far) = drive(&rig, tokenless_request(CANONICAL, PEER), VIEWER_IP).await?;
    wait_until(|| tokenless_count(&rig) == 1).await;
    finished(task).await?;
    assert_eq!(refusal_counts(&rig).get("tokenless_timeout"), Some(&1));
    assert_eq!((tokenless_count(&rig), connect_count(&rig), dead_count(&rig)), (0, 0, 0));
    assert_eq!(gauges(&rig.gate.tokenless_pool), (0, 0));
    assert_eq!(gauges(&rig.gate.sessions), (0, 0));
    Ok(())
}


#[tokio::test]
async fn a_wrong_peer_id_matches_nothing_and_never_blocks_the_real_viewer() -> TestResult {
    let rig = rig_tokenless(Limits::default())?;
    let (device_task, _device) = drive(&rig, device_request(VIEWER_NONCE, DEVICE_NONCE, CANONICAL)?, DEVICE_IP).await?;
    wait_until(|| pending_count(&rig) == 1).await;
    let (wrong, _wrong_far) = drive(&rig, tokenless_request(CANONICAL, WRONG_PEER), OTHER_IP).await?;
    wait_until(|| tokenless_count(&rig) == 1).await;
    assert_eq!((pending_count(&rig), connect_count(&rig)), (1, 0));
    let (real, _real_far) = drive(&rig, tokenless_request(CANONICAL, PEER), VIEWER_IP).await?;
    finished(real).await?;
    wait_until(|| connect_count(&rig) == TWO).await;
    assert_eq!(tokenless_count(&rig), 1);
    assert!(!refusal_counts(&rig).contains_key("pair_mismatch"));
    wrong.abort();
    device_task.abort();
    Ok(())
}


#[tokio::test]
async fn another_uuid_of_the_same_peer_does_not_pair() -> TestResult {
    let rig = rig_tokenless(Limits::default())?;
    let (device_task, _device) = drive(&rig, device_request(VIEWER_NONCE, DEVICE_NONCE, CANONICAL)?, DEVICE_IP).await?;
    wait_until(|| pending_count(&rig) == 1).await;
    let (other, _far) = drive(&rig, tokenless_request(OTHER_CANONICAL, PEER), VIEWER_IP).await?;
    wait_until(|| tokenless_count(&rig) == 1).await;
    assert_eq!((pending_count(&rig), connect_count(&rig), dead_count(&rig)), (1, 0, 0));
    other.abort();
    device_task.abort();
    Ok(())
}


#[tokio::test]
async fn a_second_tokenless_half_on_a_waiting_key_is_refused_and_the_first_stays() -> TestResult {
    let rig = rig_tokenless(Limits::default())?;
    let (first, _first_far) = drive(&rig, tokenless_request(CANONICAL, PEER), VIEWER_IP).await?;
    wait_until(|| tokenless_count(&rig) == 1).await;
    let (second, _second_far) = drive(&rig, tokenless_request(CANONICAL, PEER), OTHER_IP).await?;
    finished(second).await?;
    assert_eq!(refusal_counts(&rig).get("second_half"), Some(&1));
    assert_eq!(tokenless_count(&rig), 1);
    let (device_task, _device) = drive(&rig, device_request(VIEWER_NONCE, DEVICE_NONCE, CANONICAL)?, DEVICE_IP).await?;
    finished(device_task).await?;
    wait_until(|| connect_count(&rig) == TWO).await;
    first.abort();
    Ok(())
}


#[tokio::test]
async fn a_second_device_half_of_a_pending_key_is_refused_and_the_first_stays() -> TestResult {
    let rig = rig_tokenless(Limits::default())?;
    let (first, _first_far) = drive(&rig, device_request(VIEWER_NONCE, DEVICE_NONCE, CANONICAL)?, DEVICE_IP).await?;
    wait_until(|| pending_count(&rig) == 1).await;
    let (second, _second_far) = drive(&rig, device_request(SECOND_SESSION, SECOND_DEVICE_NONCE, CANONICAL)?, OTHER_IP).await?;
    finished(second).await?;
    assert_eq!(refusal_counts(&rig).get("second_half"), Some(&1));
    assert_eq!(pending_count(&rig), 1);
    let (viewer, _viewer_far) = drive(&rig, tokenless_request(CANONICAL, PEER), VIEWER_IP).await?;
    finished(viewer).await?;
    wait_until(|| connect_count(&rig) == TWO).await;
    first.abort();
    Ok(())
}


#[tokio::test]
async fn only_a_canonical_lowercase_uuid_is_paired_without_a_token() -> TestResult {
    let upper = CANONICAL.to_uppercase();
    let short = &CANONICAL[..UUID_LENGTH - 1];
    let dashless = CANONICAL.replace('-', "x");
    let bad = [
        upper.as_str(),
        short,
        dashless.as_str(),
        "client-chosen-uuid-0001",
        "",
        "0123abcd-4567-89ab-cdef-0123456789ag",
    ];
    assert!(is_canonical_uuid(CANONICAL));
    assert!(bad.iter().all(|uuid| !is_canonical_uuid(uuid)));
    let rig = rig_tokenless(Limits::default())?;
    let device = device_request(VIEWER_NONCE, DEVICE_NONCE, "client-chosen-uuid-0001")?;
    let (device_task, _device) = drive(&rig, device, DEVICE_IP).await?;
    wait_until(|| pending_count(&rig) == 1).await;
    let (viewer, _far) = drive(&rig, tokenless_request("client-chosen-uuid-0001", PEER), VIEWER_IP).await?;
    finished(viewer).await?;
    assert_eq!(refusal_counts(&rig).get("bad_uuid"), Some(&1));
    assert_eq!((pending_count(&rig), tokenless_count(&rig), connect_count(&rig)), (1, 0, 0));
    device_task.abort();
    Ok(())
}


#[tokio::test]
async fn a_token_field_that_is_not_absent_goes_through_the_signed_path() -> TestResult {
    let rig = rig_tokenless(Limits::default())?;
    let (blank, _blank_far) = drive(
        &rig,
        RequestRelay {
            token: " ".to_owned(),
            ..tokenless_request(CANONICAL, PEER)
        },
        VIEWER_IP,
    )
    .await?;
    finished(blank).await?;
    let (one, _one_far) = drive(
        &rig,
        RequestRelay {
            token: "a".to_owned(),
            ..tokenless_request(CANONICAL, PEER)
        },
        VIEWER_IP,
    )
    .await?;
    finished(one).await?;
    let counts = refusal_counts(&rig);
    assert!(counts.keys().all(|reason| !reason.starts_with("tokenless")));
    assert_eq!(counts.values().sum::<u64>(), TWO as u64);
    assert_eq!((tokenless_count(&rig), connect_count(&rig)), (0, 0));
    Ok(())
}


#[tokio::test]
async fn a_tokenless_half_refuses_a_bad_connection_type_and_a_bad_peer_id_before_any_slot() -> TestResult {
    let rig = rig_tokenless(Limits::default())?;
    let settings = rig.settings.lock().unwrap_or_else(PoisonError::into_inner).clone();
    let relay_type = RequestRelay {
        conn_type: 1,
        ..tokenless_request(CANONICAL, PEER)
    };
    assert_eq!(
        check_tokenless(&settings, &relay_type).err().map(|refusal| refusal.reason),
        Some("conn_type".to_owned())
    );
    assert_eq!(
        check_tokenless(&settings, &tokenless_request(CANONICAL, ""))
            .err()
            .map(|refusal| refusal.reason),
        Some("bad_peer".to_owned())
    );
    assert_eq!(
        check_tokenless(&settings, &tokenless_request(CANONICAL, "-bad"))
            .err()
            .map(|refusal| refusal.reason),
        Some("bad_peer".to_owned())
    );
    assert!(check_tokenless(&settings, &tokenless_request(CANONICAL, PEER)).is_ok());
    let (task, _far) = drive(&rig, relay_type, VIEWER_IP).await?;
    finished(task).await?;
    assert_eq!(refusal_counts(&rig).get("conn_type"), Some(&1));
    assert_eq!(gauges(&rig.gate.tokenless_pool), (0, 0));
    Ok(())
}


#[tokio::test]
async fn the_tokenless_pool_has_a_per_source_and_a_total_cap_and_never_takes_a_pending_slot() -> TestResult {
    let limits = Limits {
        max_tokenless: TWO,
        max_tokenless_per_source: 1,
        ..Limits::default()
    };
    let rig = rig_tokenless(limits)?;
    let (first, _first_far) = drive(&rig, tokenless_request(CANONICAL, PEER), VIEWER_IP).await?;
    wait_until(|| tokenless_count(&rig) == 1).await;
    let (same_source, _same_far) = drive(&rig, tokenless_request(OTHER_CANONICAL, PEER), VIEWER_IP).await?;
    finished(same_source).await?;
    assert_eq!(refusal_counts(&rig).get("tokenless_source"), Some(&1));
    let (second, _second_far) = drive(&rig, tokenless_request(OTHER_CANONICAL, PEER), OTHER_IP).await?;
    wait_until(|| tokenless_count(&rig) == TWO).await;
    let (third, _third_far) = drive(&rig, tokenless_request("11111111-4567-89ab-cdef-0123456789ab", PEER), DEVICE_IP).await?;
    finished(third).await?;
    assert_eq!(refusal_counts(&rig).get("tokenless_full"), Some(&1));
    assert_eq!(gauges(&rig.gate.pending_pool), (0, 0));
    assert_eq!(gauges(&rig.gate.tokenless_pool), (TWO, TWO));
    first.abort();
    second.abort();
    Ok(())
}


#[tokio::test]
async fn a_tokenless_half_takes_a_session_slot_and_is_refused_when_the_source_has_none() -> TestResult {
    let limits = Limits {
        max_sessions_per_source: 1,
        ..Limits::default()
    };
    let rig = rig_tokenless(limits)?;
    let held = take_permit(&rig.gate.sessions, VIEWER_IP)?;
    let (task, _far) = drive(&rig, tokenless_request(CANONICAL, PEER), VIEWER_IP).await?;
    finished(task).await?;
    assert_eq!(refusal_counts(&rig).get("sessions_source"), Some(&1));
    assert_eq!((tokenless_count(&rig), gauges(&rig.gate.tokenless_pool)), (0, (0, 0)));
    drop(held);
    Ok(())
}


#[tokio::test]
async fn turning_the_setting_off_refuses_every_waiting_tokenless_half_and_keeps_the_device() -> TestResult {
    let rig = rig_tokenless(Limits::default())?;
    let (device_task, _device) = drive(&rig, device_request(VIEWER_NONCE, DEVICE_NONCE, CANONICAL)?, DEVICE_IP).await?;
    wait_until(|| pending_count(&rig) == 1).await;
    let (waiting, _far) = drive(&rig, tokenless_request(OTHER_CANONICAL, PEER), VIEWER_IP).await?;
    wait_until(|| tokenless_count(&rig) == 1).await;
    set_tokenless(&rig, false);
    assert_eq!(refuse_tokenless(&rig.gate), 1);
    finished(waiting).await?;
    assert_eq!(refusal_counts(&rig).get("tokenless_disabled"), Some(&1));
    assert_eq!((tokenless_count(&rig), pending_count(&rig)), (0, 1));
    let (late, _late_far) = drive(&rig, tokenless_request(CANONICAL, PEER), VIEWER_IP).await?;
    finished(late).await?;
    assert_eq!(refusal_counts(&rig).get("tokenless_disabled"), Some(&TWO_COUNT));
    assert_eq!((pending_count(&rig), connect_count(&rig)), (1, 0));
    device_task.abort();
    Ok(())
}


#[tokio::test]
async fn a_waiting_viewer_that_is_gone_is_removed_but_not_counted_when_the_setting_turns_off() -> TestResult {
    let rig = rig_tokenless(Limits::default())?;
    let admitted = admit_tokenless(&rig.gate, CANONICAL, PEER, tokenless_arrival(&rig, VIEWER_IP)?)?;
    let (receiver, _held) = viewer_waiting(admitted)?;
    drop(receiver);
    assert_eq!(refuse_tokenless(&rig.gate), 0);
    assert_eq!(tokenless_count(&rig), 0);
    Ok(())
}


#[tokio::test]
async fn a_device_that_meets_a_gone_viewer_is_refused_and_leaves_no_session() -> TestResult {
    let rig = rig_tokenless(Limits::default())?;
    let admitted = admit_tokenless(&rig.gate, CANONICAL, PEER, tokenless_arrival(&rig, VIEWER_IP)?)?;
    let (receiver, _held) = viewer_waiting(admitted)?;
    drop(receiver);
    let device = device_claims(VIEWER_NONCE, DEVICE_NONCE);
    let refusal = admit_half(&rig.gate, CANONICAL, signed_arrival(&rig, device, DEVICE_IP)?)
        .err()
        .ok_or("admitted")?;
    assert_eq!(refusal.reason, "pair_timeout");
    assert_eq!((dead_count(&rig), dead_tokenless_count(&rig), tokenless_count(&rig)), (0, 0, 0));
    Ok(())
}


#[tokio::test]
async fn a_viewer_that_meets_a_gone_device_is_refused_and_leaves_no_session() -> TestResult {
    let rig = rig_tokenless(Limits::default())?;
    let device = device_claims(VIEWER_NONCE, DEVICE_NONCE);
    let admitted = admit_half(&rig.gate, CANONICAL, signed_arrival(&rig, device, DEVICE_IP)?)?;
    let (receiver, _held) = device_waiting(admitted)?;
    drop(receiver);
    let refusal = reason_of(admit_tokenless(&rig.gate, CANONICAL, PEER, tokenless_arrival(&rig, VIEWER_IP)?))?;
    assert_eq!((refusal.reason.as_str(), refusal.session.is_none()), ("pair_timeout", true));
    assert_eq!((dead_count(&rig), dead_tokenless_count(&rig), tokenless_count(&rig)), (0, 0, 0));
    Ok(())
}


#[tokio::test]
async fn a_full_dead_set_refuses_the_tokenless_pairing_either_way_and_the_waiting_half_stays() -> TestResult {
    let rig = rig_capped(Limits::default(), 1)?;
    set_tokenless(&rig, true);
    let device = device_claims(VIEWER_NONCE, DEVICE_NONCE);
    assert!(matches!(
        admit_half(&rig.gate, CANONICAL, signed_arrival(&rig, device, DEVICE_IP)?)?,
        Admission::Waiting(..)
    ));
    let viewer = reason_of(admit_tokenless(&rig.gate, CANONICAL, PEER, tokenless_arrival(&rig, VIEWER_IP)?))?;
    assert_eq!(viewer.reason, "dead_sessions_full");
    assert_eq!((pending_count(&rig), tokenless_count(&rig), dead_count(&rig)), (1, 0, 0));
    let other = rig_capped(Limits::default(), 1)?;
    set_tokenless(&other, true);
    assert!(matches!(
        admit_tokenless(&other.gate, CANONICAL, PEER, tokenless_arrival(&other, VIEWER_IP)?)?,
        TokenlessAdmission::Waiting(..)
    ));
    let late = device_claims(VIEWER_NONCE, DEVICE_NONCE);
    let refusal = admit_half(&other.gate, CANONICAL, signed_arrival(&other, late, DEVICE_IP)?)
        .err()
        .ok_or("admitted")?;
    assert_eq!(refusal.reason, "dead_sessions_full");
    assert_eq!((tokenless_count(&other), dead_count(&other)), (1, 0));
    Ok(())
}


#[tokio::test]
async fn a_revoked_device_key_refuses_the_tokenless_viewer_alone() -> TestResult {
    let rig = rig_keyed(Limits::default(), &two_keys(false, false))?;
    set_tokenless(&rig, true);
    let device = RelayClaims {
        key_id: "relay-2".to_owned(),
        ..device_claims(VIEWER_NONCE, DEVICE_NONCE)
    };
    let request = RequestRelay {
        token: token_with(&device, OTHER_SEED)?,
        ..request_with(&device, CANONICAL)?
    };
    let (device_task, _device) = drive(&rig, request, DEVICE_IP).await?;
    wait_until(|| pending_count(&rig) == 1).await;
    replace_file(&rig.keys_path, &two_keys(false, true))?;
    reload(&rig.gate.verifier.keys);
    let refusal = reason_of(admit_tokenless(&rig.gate, CANONICAL, PEER, tokenless_arrival(&rig, VIEWER_IP)?))?;
    assert_eq!(refusal.reason, "key_changed");
    assert_eq!((pending_count(&rig), tokenless_count(&rig), connect_count(&rig)), (1, 0, 0));
    device_task.abort();
    Ok(())
}


#[tokio::test]
async fn a_stale_expiry_never_removes_a_newer_waiting_viewer() -> TestResult {
    let rig = rig_tokenless(Limits::default())?;
    let admitted = admit_tokenless(&rig.gate, CANONICAL, PEER, tokenless_arrival(&rig, VIEWER_IP)?)?;
    let (_receiver, _held) = viewer_waiting(admitted)?;
    let key = (CANONICAL.to_owned(), PEER.to_owned());
    let generation = rig.gate.pending.lock().unwrap_or_else(PoisonError::into_inner).generation;
    remove_tokenless(&rig.gate.pending, &key, generation + 1);
    assert_eq!(tokenless_count(&rig), 1);
    remove_tokenless(&rig.gate.pending, &key, generation);
    assert_eq!(tokenless_count(&rig), 0);
    remove_tokenless(&rig.gate.pending, &key, generation);
    Ok(())
}


#[tokio::test]
async fn nothing_the_viewer_or_the_device_chose_reaches_the_audit() -> TestResult {
    let rig = rig_tokenless(short_wait())?;
    let (timeout_task, _far) = drive(&rig, tokenless_request(CANONICAL, PEER), VIEWER_IP).await?;
    finished(timeout_task).await?;
    let (device_task, _device) = drive(&rig, device_request(VIEWER_NONCE, DEVICE_NONCE, CANONICAL)?, DEVICE_IP).await?;
    wait_until(|| pending_count(&rig) == 1).await;
    let (viewer_task, _viewer) = drive(&rig, tokenless_request(CANONICAL, PEER), VIEWER_IP).await?;
    finished(viewer_task).await?;
    let (late_task, _late) = drive(&rig, tokenless_request(CANONICAL, PEER), OTHER_IP).await?;
    finished(late_task).await?;
    sleep(Duration::from_millis(SHORT_MILLIS)).await;
    remote_desktop::gate::flush_refusals(&rig.gate);
    let text = actions(&rig).join(" ")
        + &rig
            .audit
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .map(|entry| format!("{} {:?} {}", entry.target, entry.parameters, entry.tenant))
            .collect::<String>();
    assert!(!text.contains(CANONICAL) && !text.contains(PEER));
    device_task.abort();
    Ok(())
}


#[tokio::test]
async fn a_signed_viewer_still_pairs_with_a_device_under_the_same_canonical_uuid() -> TestResult {
    let rig = rig_tokenless(Limits::default())?;
    let (viewer_task, _viewer) = drive(&rig, viewer_request(VIEWER_NONCE, CANONICAL)?, VIEWER_IP).await?;
    wait_until(|| pending_count(&rig) == 1).await;
    let (device_task, _device) = drive(&rig, device_request(VIEWER_NONCE, DEVICE_NONCE, CANONICAL)?, DEVICE_IP).await?;
    finished(device_task).await?;
    wait_until(|| connect_count(&rig) == TWO).await;
    let paired = audit_of(&rig, PAIRED_ACTION);
    assert!(paired
        .iter()
        .all(|entry| param(entry, "viewer_subject").as_deref() == Some("alice") && param(entry, "viewer_mode").is_none()));
    assert!(claims(VIEWER_NONCE).device_peer_id == PEER);
    viewer_task.abort();
    Ok(())
}


#[tokio::test]
async fn the_setting_is_read_again_under_the_table_lock() -> TestResult {
    let rig = rig_tokenless(Limits::default())?;
    set_tokenless(&rig, false);
    let refusal = reason_of(admit_tokenless(&rig.gate, CANONICAL, PEER, tokenless_arrival(&rig, VIEWER_IP)?))?;
    assert_eq!(refusal.reason, "tokenless_disabled");
    assert_eq!((tokenless_count(&rig), gauges(&rig.gate.tokenless_pool)), (0, (0, 0)));
    Ok(())
}


#[test]
fn the_declared_audit_keys_keep_the_tokenless_marker_through_the_redactor() -> TestResult {
    let log = core_audit::log::genesis_log(std::io::sink());
    let parameters = [("viewer_mode", "tokenless".to_owned()), ("viewer_source", "192.0.2.10".to_owned())];
    let entry = remote_desktop::gate::audit_entry("acme", PAIRED_ACTION, "session", &parameters);
    let record = core_audit::log::append_declared(&log, entry, &remote_desktop::gate::DECLARED_KEYS)?;
    assert_eq!(record.parameters.get("viewer_mode").map(String::as_str), Some("tokenless"));
    assert_eq!(record.parameters.get("viewer_source").map(String::as_str), Some("192.0.2.10"));
    Ok(())
}
