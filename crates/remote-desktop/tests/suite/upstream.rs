use crate::common::gate::{
    client, connect_count, drive, finished, refusal_counts, request_with, rig, rig_with, Rig, DEVICE_IP, DUPLEX_BYTES, RELAY_KEY, TWO,
    UPSTREAM_ADDRESS, VIEWER_IP,
};
use crate::common::types::{Far, TestResult};
use crate::common::{claims, NOW};
use remote_desktop::admission::{gauges, take_permit};
use remote_desktop::frame::{decode_request_relay, read_frame_async};
use remote_desktop::gate::relay_pair;
use remote_desktop::gate_model::{Halves, Limits, Pair, Snapshot, MAX_UPSTREAM_ATTEMPTS};
use remote_desktop::model::RelayClaims;
use remote_desktop::sign::os_random;
use remote_desktop::types::ConnectFn;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use tokio::io::{duplex, split, AsyncReadExt, AsyncWriteExt};
use tokio::sync::watch;


const EARLY_BYTE: u8 = b'x';


const NO_EARLY: usize = 0;


struct Script {
    connects: Arc<AtomicUsize>,
    far: Arc<Mutex<Vec<Far>>>,
}


fn scripted(lost_attempts: usize, early_first: bool) -> (ConnectFn, Script) {
    let connects = Arc::new(AtomicUsize::new(0));
    let far: Arc<Mutex<Vec<Far>>> = Arc::new(Mutex::new(Vec::new()));
    let (counted, kept) = (Arc::clone(&connects), Arc::clone(&far));
    let connector: ConnectFn = Box::new(move |_address| {
        let index = counted.fetch_add(1, Ordering::SeqCst);
        let streams = Arc::clone(&kept);
        Box::pin(async move {
            let (near, mut distant) = duplex(DUPLEX_BYTES);
            if early_first && index == NO_EARLY {
                distant.write_all(&[EARLY_BYTE]).await?;
            }
            let second_leg_of_a_lost_attempt = index % TWO == 1 && index / TWO < lost_attempts;
            let first_leg = streams
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(index.saturating_sub(1))
                .cloned()
                .filter(|_first| second_leg_of_a_lost_attempt);
            if let Some(first) = first_leg {
                first.lock().await.shutdown().await?;
            }
            streams
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(Arc::new(tokio::sync::Mutex::new(distant)));
            let (read, write) = split(near);
            Ok(Halves {
                read: Box::new(read),
                write: Box::new(write),
            })
        })
    });
    (connector, Script { connects, far })
}


fn pair_with(rig: &Rig, relay_claims: &RelayClaims, viewer: Halves, device: Halves) -> Result<Pair, Box<dyn std::error::Error>> {
    Ok(Pair {
        deadline: crate::common::gate::far_deadline(),
        tokenless: false,
        viewer,
        device,
        viewer_source: VIEWER_IP,
        device_source: DEVICE_IP,
        claims: relay_claims.clone(),
        snapshot: Snapshot {
            upstream: UPSTREAM_ADDRESS,
            relay_key: RELAY_KEY.to_owned(),
        },
        permits: [take_permit(&rig.gate.sessions, VIEWER_IP)?, take_permit(&rig.gate.sessions, DEVICE_IP)?],
    })
}


async fn uuid_of(script: &Script, index: usize) -> Result<String, Box<dyn std::error::Error>> {
    let stream = script
        .far
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get(index)
        .cloned()
        .ok_or("no leg")?;
    let mut guard = stream.lock().await;
    Ok(decode_request_relay(&read_frame_async(&mut *guard).await?)?.uuid)
}


fn limits_with_settle() -> Limits {
    Limits {
        upstream_settle: std::time::Duration::from_millis(crate::common::gate::SHORT_MILLIS),
        ..Limits::default()
    }
}


#[tokio::test(start_paused = true)]
async fn a_first_leg_closed_after_the_second_connect_retries_with_a_fresh_uuid() -> TestResult {
    let (connector, script) = scripted(1, false);
    let rig = rig_with(limits_with_settle(), Some(connector), os_random, RELAY_KEY, None)?;
    let relay_claims = claims(1);
    let (viewer, _viewer_far) = client();
    let (device, _device_far) = client();
    let (_keep, cancel) = watch::channel(false);
    relay_pair(&rig.gate, pair_with(&rig, &relay_claims, viewer, device)?, cancel).await?;
    assert_eq!(script.connects.load(Ordering::SeqCst), TWO * TWO);
    let uuids = [
        uuid_of(&script, 0).await?,
        uuid_of(&script, 1).await?,
        uuid_of(&script, TWO).await?,
        uuid_of(&script, TWO + 1).await?,
    ];
    assert_eq!(uuids.first(), uuids.get(1));
    assert_eq!(uuids.get(TWO), uuids.get(TWO + 1));
    assert_ne!(uuids.first(), uuids.get(TWO));
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn every_attempt_lost_is_refused_as_a_lost_registration_and_frees_the_slots() -> TestResult {
    let (connector, script) = scripted(MAX_UPSTREAM_ATTEMPTS, false);
    let rig = rig_with(limits_with_settle(), Some(connector), os_random, RELAY_KEY, None)?;
    let relay_claims = claims(1);
    let (viewer, _viewer_far) = client();
    let (device, _device_far) = client();
    let (_keep, cancel) = watch::channel(false);
    let outcome = relay_pair(&rig.gate, pair_with(&rig, &relay_claims, viewer, device)?, cancel).await;
    assert_eq!(outcome.err().map(|lost| lost.reason), Some("upstream_registration_lost".to_owned()));
    assert_eq!(script.connects.load(Ordering::SeqCst), TWO * MAX_UPSTREAM_ATTEMPTS);
    assert_eq!(gauges(&rig.gate.sessions), (0, 0));
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_byte_that_arrives_in_the_settle_window_is_not_lost() -> TestResult {
    let (connector, script) = scripted(0, true);
    let rig = rig_with(limits_with_settle(), Some(connector), os_random, RELAY_KEY, None)?;
    let relay_claims = claims(1);
    let (viewer, mut viewer_far) = client();
    let (device, _device_far) = client();
    let (cancel_sender, cancel) = watch::channel(false);
    let gate = Arc::clone(&rig.gate);
    let pair = pair_with(&rig, &relay_claims, viewer, device)?;
    let running = tokio::spawn(async move { relay_pair(&gate, pair, cancel).await });
    let mut received = [u8::MIN; 1];
    viewer_far.read_exact(&mut received).await?;
    assert_eq!(received, [EARLY_BYTE]);
    cancel_sender.send(true)?;
    running.await??;
    assert_eq!(script.connects.load(Ordering::SeqCst), TWO);
    Ok(())
}


#[tokio::test]
async fn an_expired_token_is_refused_before_any_slot_is_taken() -> TestResult {
    let limits = Limits {
        max_pending: 0,
        ..Limits::default()
    };
    let rig = rig(limits)?;
    let expired = RelayClaims {
        not_before: NOW - TWO as u64 * crate::common::LIFETIME,
        expires_at: NOW - crate::common::LIFETIME,
        session_until: NOW - crate::common::LIFETIME,
        ..claims(1)
    };
    let (task, _far) = drive(&rig, request_with(&expired, "uuid-expired")?, VIEWER_IP).await?;
    finished(task).await?;
    let counts = refusal_counts(&rig);
    assert_eq!(counts.get("expired"), Some(&1));
    assert_eq!(counts.get("pending_total"), None);
    assert!(rig.gate.book.lock().unwrap_or_else(PoisonError::into_inner).signed.is_empty());
    assert_eq!(gauges(&rig.gate.pending_pool), (0, 0));
    let valid = request_with(&claims(TWO as u8), "uuid-valid")?;
    let (second, _far_second) = drive(&rig, valid, VIEWER_IP).await?;
    finished(second).await?;
    assert_eq!(refusal_counts(&rig).get("pending_total"), Some(&1));
    assert_eq!(connect_count(&rig), 0);
    Ok(())
}
