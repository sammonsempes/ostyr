use crate::common::gate::{
    client, device_claims, drive, pending_count, refusal_counts, request_with, rig, rig_tokenless, wait_until, DEVICE_IP, DEVICE_NONCE,
    HANG_GUARD_SECONDS, TWO, VIEWER_IP, VIEWER_NONCE,
};
use crate::common::types::TestResult;
use crate::common::{claims, token_for, NOW, PEER};
use core_audit::model::NewEntry;
use remote_desktop::admission::take_permit;
use remote_desktop::error::TokenError;
use remote_desktop::gate::{admit_half, admit_tokenless, current_settings, deadline_of, end_name, identify, token_reason};
use remote_desktop::gate_model::{Admission, Arrival, End, Limits, PendingHalf, TokenlessArrival, MAX_SESSION_SECONDS, REASON_SESSION_ENDED};
use remote_desktop::model::{RelayClaims, RequestRelay, Role, SESSION_SKEW_SECONDS};
use remote_desktop::register::LIVE_SKEW_SECONDS;
use remote_desktop::register::MAX_SESSION_SECONDS as REGISTER_MAX_SESSION_SECONDS;
use remote_desktop::replay::observe_clock;
use std::sync::PoisonError;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::oneshot;
use tokio::time::{sleep, sleep_until, timeout, Instant};


const CANONICAL: &str = "0123abcd-4567-89ab-cdef-0123456789ab";


const NEAR_SECONDS: u64 = 30;


const SHORT_SECONDS: u64 = 5;


const OVER_SECONDS: u64 = 10;


const MIX_SECONDS: u64 = 20;


const AFTER_SECONDS: u64 = 7;


const PING: &[u8] = b"ping";


const HELD_SECONDS: u64 = 3;


const BEFORE_CUT_SECONDS: u64 = 4;


const CUT_MARGIN_MILLIS: u64 = 500;


fn ending_at(base: RelayClaims, session_until: u64) -> RelayClaims {
    RelayClaims { session_until, ..base }
}


fn arrival_of(rig: &crate::common::gate::Rig, claims_value: RelayClaims, source: std::net::IpAddr) -> Result<Arrival, Box<dyn std::error::Error>> {
    let (halves, _far) = client();
    Ok(Arrival {
        client: halves,
        permit: take_permit(&rig.gate.sessions, source)?,
        source,
        claims: claims_value,
    })
}


fn refusal_of<Admitted>(result: Result<Admitted, remote_desktop::gate_model::Refusal>) -> Result<String, Box<dyn std::error::Error>> {
    match result {
        Err(refusal) => Ok(refusal.reason),
        Ok(_admitted) => Err("the half was admitted".into()),
    }
}


fn ended_reasons(rig: &crate::common::gate::Rig) -> Vec<Option<String>> {
    let entries = rig.audit.lock().unwrap_or_else(PoisonError::into_inner);
    entries
        .iter()
        .filter(|entry: &&NewEntry| entry.action.ends_with(".ended"))
        .map(|entry| entry.parameters.get("reason").cloned())
        .collect()
}


fn plant_waiting(rig: &crate::common::gate::Rig, claims_value: RelayClaims, uuid: &str) -> oneshot::Receiver<remote_desktop::types::Delivery> {
    let (deliver, receiver) = oneshot::channel();
    rig.gate.pending.lock().unwrap_or_else(PoisonError::into_inner).pending.insert(
        (claims_value.session_id, uuid.to_owned()),
        PendingHalf {
            role: claims_value.role,
            claims: claims_value,
            deliver,
        },
    );
    receiver
}


#[tokio::test(start_paused = true)]
async fn the_deadline_is_the_nearer_of_the_session_end_and_the_lifetime() -> TestResult {
    let rig_default = rig(Limits::default())?;
    let before = Instant::now();
    let session = deadline_of(&rig_default.gate, NOW + NEAR_SECONDS);
    assert_eq!((session.end, session.at - before), (End::SessionEnd, Duration::from_secs(NEAR_SECONDS)));
    let capped = rig(Limits {
        lifetime: Duration::from_secs(OVER_SECONDS),
        ..Limits::default()
    })?;
    let outer = deadline_of(&capped.gate, NOW + NEAR_SECONDS);
    assert_eq!((outer.end, outer.at - before), (End::Lifetime, Duration::from_secs(OVER_SECONDS)));
    let equal = deadline_of(&capped.gate, NOW + OVER_SECONDS);
    assert_eq!((equal.end, equal.at - before), (End::SessionEnd, Duration::from_secs(OVER_SECONDS)));
    let past = deadline_of(&capped.gate, NOW - 1);
    assert_eq!((past.end, past.at - before), (End::SessionEnd, Duration::ZERO));
    assert_eq!(end_name(End::SessionEnd), "session_end");
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn the_deadline_uses_the_high_water_clock_so_a_backward_wall_jump_never_lengthens_a_session() -> TestResult {
    let built = rig(Limits::default())?;
    observe_clock(&built.gate.verifier, NOW + MIX_SECONDS);
    let before = Instant::now();
    let session = deadline_of(&built.gate, NOW + NEAR_SECONDS);
    assert_eq!(session.at - before, Duration::from_secs(NEAR_SECONDS - MIX_SECONDS));
    Ok(())
}


#[tokio::test]
async fn halves_with_different_session_ends_are_refused_alone_as_a_pair_mismatch() -> TestResult {
    let built = rig(Limits::default())?;
    let waiting = admit_half(&built.gate, CANONICAL, arrival_of(&built, claims(VIEWER_NONCE), VIEWER_IP)?)?;
    assert!(matches!(waiting, Admission::Waiting(..)));
    let longer = ending_at(device_claims(VIEWER_NONCE, DEVICE_NONCE), claims(VIEWER_NONCE).session_until + 1);
    let reason = refusal_of(admit_half(&built.gate, CANONICAL, arrival_of(&built, longer, DEVICE_IP)?))?;
    assert_eq!(reason, "pair_mismatch");
    assert_eq!(pending_count(&built), 1);
    Ok(())
}


#[tokio::test]
async fn an_ended_session_takes_no_slot_at_arrival() -> TestResult {
    let built = rig(Limits::default())?;
    let at_now = ending_at(claims(VIEWER_NONCE), NOW);
    assert_eq!(
        refusal_of(admit_half(&built.gate, CANONICAL, arrival_of(&built, at_now, VIEWER_IP)?))?,
        REASON_SESSION_ENDED
    );
    let past = ending_at(claims(VIEWER_NONCE), NOW - 1);
    assert_eq!(
        refusal_of(admit_half(&built.gate, CANONICAL, arrival_of(&built, past, VIEWER_IP)?))?,
        "session_ended"
    );
    assert_eq!(pending_count(&built), 0);
    Ok(())
}


#[tokio::test]
async fn a_waiting_half_whose_session_ended_refuses_the_arriving_half_alone() -> TestResult {
    let built = rig(Limits::default())?;
    let _receiver = plant_waiting(&built, ending_at(claims(VIEWER_NONCE), NOW), CANONICAL);
    let device = device_claims(VIEWER_NONCE, DEVICE_NONCE);
    let reason = refusal_of(admit_half(&built.gate, CANONICAL, arrival_of(&built, device, DEVICE_IP)?))?;
    assert_eq!(reason, "session_ended");
    assert_eq!(pending_count(&built), 1);
    Ok(())
}


#[tokio::test]
async fn a_waiting_device_whose_session_ended_refuses_the_tokenless_viewer_alone() -> TestResult {
    let built = rig_tokenless(Limits::default())?;
    let _receiver = plant_waiting(&built, ending_at(device_claims(VIEWER_NONCE, DEVICE_NONCE), NOW), CANONICAL);
    let (halves, _far) = client();
    let viewer = TokenlessArrival {
        client: halves,
        permit: take_permit(&built.gate.sessions, VIEWER_IP)?,
        source: VIEWER_IP,
    };
    let reason = refusal_of(admit_tokenless(&built.gate, CANONICAL, PEER, viewer))?;
    assert_eq!(reason, "session_ended");
    assert_eq!(pending_count(&built), 1);
    Ok(())
}


#[tokio::test]
async fn a_token_whose_session_already_ended_is_refused_at_identify() -> TestResult {
    let built = rig(Limits::default())?;
    let ended = RelayClaims {
        not_before: NOW - 1,
        session_until: NOW,
        ..claims(VIEWER_NONCE)
    };
    let request = request_with(&ended, CANONICAL)?;
    let refusal = identify(&built.gate, &current_settings(&built.gate), &request).err().ok_or("accepted")?;
    assert_eq!(refusal.reason, "session_ended");
    assert_eq!(token_reason(&TokenError::SessionEnded), "session_ended");
    assert!(token_for(&ended).is_ok());
    Ok(())
}


async fn session_ends_on_every_leg(built: &crate::common::gate::Rig, mut far: Vec<tokio::io::DuplexStream>) -> TestResult {
    sleep(Duration::from_secs(AFTER_SECONDS)).await;
    assert_eq!(ended_reasons(built), vec![Some("session_end".to_owned())]);
    for leg in &mut far {
        let mut rest = Vec::new();
        timeout(Duration::from_secs(HANG_GUARD_SECONDS), leg.read_to_end(&mut rest)).await??;
    }
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_signed_pair_is_cut_on_all_four_legs_at_the_session_end() -> TestResult {
    let built = rig(Limits::default())?;
    let viewer = ending_at(claims(VIEWER_NONCE), NOW + SHORT_SECONDS);
    let device = ending_at(device_claims(VIEWER_NONCE, DEVICE_NONCE), NOW + SHORT_SECONDS);
    let (_viewer_task, viewer_far) = drive(&built, request_with(&viewer, CANONICAL)?, VIEWER_IP).await?;
    wait_until(|| pending_count(&built) == 1).await;
    let (_device_task, device_far) = drive(&built, request_with(&device, CANONICAL)?, DEVICE_IP).await?;
    wait_until(|| built.upstreams.lock().unwrap_or_else(PoisonError::into_inner).len() == TWO).await;
    let mut far = std::mem::take(&mut *built.upstreams.lock().unwrap_or_else(PoisonError::into_inner));
    far.push(viewer_far);
    far.push(device_far);
    session_ends_on_every_leg(&built, far).await
}


#[tokio::test(start_paused = true)]
async fn time_between_pairing_and_the_copy_start_never_moves_the_cut() -> TestResult {
    let built = rig(Limits {
        upstream_gap: Duration::from_secs(HELD_SECONDS),
        ..Limits::default()
    })?;
    let viewer = ending_at(claims(VIEWER_NONCE), NOW + SHORT_SECONDS);
    let device = ending_at(device_claims(VIEWER_NONCE, DEVICE_NONCE), NOW + SHORT_SECONDS);
    let (_viewer_task, _viewer_far) = drive(&built, request_with(&viewer, CANONICAL)?, VIEWER_IP).await?;
    wait_until(|| pending_count(&built) == 1).await;
    let paired_about = Instant::now();
    let (_device_task, _device_far) = drive(&built, request_with(&device, CANONICAL)?, DEVICE_IP).await?;
    sleep_until(paired_about + Duration::from_secs(BEFORE_CUT_SECONDS)).await;
    assert!(ended_reasons(&built).is_empty());
    sleep_until(paired_about + Duration::from_secs(SHORT_SECONDS) + Duration::from_millis(CUT_MARGIN_MILLIS)).await;
    assert_eq!(ended_reasons(&built), vec![Some("session_end".to_owned())]);
    Ok(())
}


fn tokenless_request() -> RequestRelay {
    RequestRelay {
        id: PEER.to_owned(),
        uuid: CANONICAL.to_owned(),
        licence_key: "clientPublicKeyBase64Text=".to_owned(),
        ..RequestRelay::default()
    }
}


#[tokio::test(start_paused = true)]
async fn a_tokenless_pair_is_cut_at_the_device_session_end_whichever_half_came_first() -> TestResult {
    let device = ending_at(device_claims(VIEWER_NONCE, DEVICE_NONCE), NOW + SHORT_SECONDS);
    let first_device = rig_tokenless(Limits::default())?;
    let (_device_task, device_far) = drive(&first_device, request_with(&device, CANONICAL)?, DEVICE_IP).await?;
    wait_until(|| pending_count(&first_device) == 1).await;
    let (_viewer_task, viewer_far) = drive(&first_device, tokenless_request(), VIEWER_IP).await?;
    wait_until(|| first_device.upstreams.lock().unwrap_or_else(PoisonError::into_inner).len() == TWO).await;
    let mut far = std::mem::take(&mut *first_device.upstreams.lock().unwrap_or_else(PoisonError::into_inner));
    far.push(viewer_far);
    far.push(device_far);
    session_ends_on_every_leg(&first_device, far).await?;
    let first_viewer = rig_tokenless(Limits::default())?;
    let (_waiting_task, mut waiting_far) = drive(&first_viewer, tokenless_request(), VIEWER_IP).await?;
    waiting_far.write_all(PING).await?;
    let (_late_task, late_far) = drive(&first_viewer, request_with(&device, CANONICAL)?, DEVICE_IP).await?;
    wait_until(|| first_viewer.upstreams.lock().unwrap_or_else(PoisonError::into_inner).len() == TWO).await;
    let mut legs = std::mem::take(&mut *first_viewer.upstreams.lock().unwrap_or_else(PoisonError::into_inner));
    legs.push(waiting_far);
    legs.push(late_far);
    session_ends_on_every_leg(&first_viewer, legs).await?;
    assert!(refusal_counts(&first_viewer).is_empty());
    Ok(())
}


#[test]
fn the_token_and_register_session_bounds_agree() -> TestResult {
    assert_eq!(i64::try_from(SESSION_SKEW_SECONDS)?, LIVE_SKEW_SECONDS);
    assert_eq!(MAX_SESSION_SECONDS, u64::from(REGISTER_MAX_SESSION_SECONDS));
    assert_eq!(Role::Device, device_claims(VIEWER_NONCE, DEVICE_NONCE).role);
    Ok(())
}
