use crate::common::gate::{
    actions, client, connect_count, device_claims, device_request, drive, drive_bytes, failing_fill, finished, frame_of, pending_count,
    refusal_counts, rig, rig_with, viewer_request, wait_until, DEVICE_IP, DEVICE_NONCE, FOUR, LENGTH_SHIFT, OTHER_IP, RELAY_KEY, SHORT_MILLIS,
    THIRD_NONCE, THREE, TWO, UUID, VIEWER_IP, VIEWER_NONCE,
};
use crate::common::types::TestResult;
use crate::common::{claims, PEER, TENANT};
use remote_desktop::admission::gauges;
use remote_desktop::frame::{decode_request_relay, read_frame_async};
use remote_desktop::gate::{
    flush_refusals, handle_connection, identify, note_refusal, open_upstream, pair_device, refuse, refuse_signed, register_viewer, remove_pending,
    same_session, upstream_uuid, verify_claims,
};
use remote_desktop::gate_model::{Halves, Limits, Paired};
use remote_desktop::model::{RequestRelay, SESSION_ID_LENGTH};
use remote_desktop::sign::os_random;
use std::sync::atomic::AtomicUsize;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tokio::io::{duplex, split, AsyncReadExt, AsyncWriteExt};
use tokio::time::sleep;


const TWO_COUNT: u64 = 2;


const THREE_COUNT: u64 = 3;


const PING: &[u8] = b"ping";


const PONG: &[u8] = b"pong";


const STATE_SHORT_MILLIS: u64 = 30;


const TINY_BUFFER: usize = 1;


const SESSION_BYTE: u8 = 9;


const OVERFLOW_LIMIT: usize = 2;


const NOT_A_FRAME: [u8; 4] = [0x0c, 0xff, 0xff, 0xff];


fn short_pair() -> Limits {
    Limits {
        pair: Duration::from_millis(SHORT_MILLIS),
        ..Limits::default()
    }
}


fn dead_half() -> Halves {
    let (halves, _far) = client();
    halves
}


fn paired_with_permit(rig: &crate::common::gate::Rig) -> Result<Paired, Box<dyn std::error::Error>> {
    let permit = remote_desktop::admission::take_permit(&rig.gate.sessions, DEVICE_IP)?;
    Ok(Paired { device: dead_half(), permit })
}


#[tokio::test]
async fn a_viewer_and_a_device_are_paired_then_copied_through_two_fresh_upstream_connections() -> TestResult {
    let rig = rig(Limits::default())?;
    let (viewer_task, mut viewer) = drive(&rig, viewer_request(VIEWER_NONCE, UUID)?, VIEWER_IP).await?;
    wait_until(|| pending_count(&rig) == 1).await;
    assert_eq!(connect_count(&rig), 0);
    let (device_task, mut device) = drive(&rig, device_request(VIEWER_NONCE, DEVICE_NONCE, UUID)?, DEVICE_IP).await?;
    finished(device_task).await?;
    wait_until(|| connect_count(&rig) == TWO).await;
    wait_until(|| rig.upstreams.lock().unwrap_or_else(PoisonError::into_inner).len() == TWO).await;
    let mut far = std::mem::take(&mut *rig.upstreams.lock().unwrap_or_else(PoisonError::into_inner));
    let mut device_upstream = far.pop().ok_or("no device upstream")?;
    let mut viewer_upstream = far.pop().ok_or("no viewer upstream")?;
    let first = decode_request_relay(&read_frame_async(&mut viewer_upstream).await?)?;
    let second = decode_request_relay(&read_frame_async(&mut device_upstream).await?)?;
    assert_eq!(first, second);
    assert_ne!(first.uuid, UUID);
    assert_eq!(first.licence_key, RELAY_KEY);
    assert!(first.id.is_empty() && first.token.is_empty() && first.socket_addr.is_empty() && first.relay_server.is_empty());
    viewer.write_all(PING).await?;
    let mut seen = [u8::MIN; FOUR];
    viewer_upstream.read_exact(&mut seen).await?;
    assert_eq!(seen, *b"ping");
    device_upstream.write_all(PONG).await?;
    device.read_exact(&mut seen).await?;
    assert_eq!(seen, *b"pong");
    drop(viewer);
    finished(viewer_task).await?;
    let names = actions(&rig);
    assert!(names.iter().any(|name| name.ends_with(".paired")) && names.iter().any(|name| name.ends_with(".ended")));
    assert!(refusal_counts(&rig).is_empty());
    assert_eq!(gauges(&rig.gate.sessions), (0, 0));
    Ok(())
}


#[tokio::test]
async fn the_audit_and_the_book_never_hold_the_token_the_uuid_or_the_peer_id() -> TestResult {
    let rig = rig(Limits::default())?;
    let request = viewer_request(VIEWER_NONCE, UUID)?;
    let token = request.token.clone();
    let (first_task, _first) = drive(&rig, request.clone(), VIEWER_IP).await?;
    wait_until(|| pending_count(&rig) == 1).await;
    let (replay_task, _replay) = drive(&rig, request, OTHER_IP).await?;
    finished(replay_task).await?;
    flush_refusals(&rig.gate);
    let text = format!("{:?}", rig.audit.lock().unwrap_or_else(PoisonError::into_inner));
    assert!(!text.contains(&token) && !text.contains(UUID) && !text.contains(PEER));
    first_task.abort();
    Ok(())
}


#[tokio::test]
async fn a_device_with_no_pending_viewer_is_refused_and_hbbr_sees_nothing() -> TestResult {
    let rig = rig(Limits::default())?;
    let (task, _far) = drive(&rig, device_request(VIEWER_NONCE, DEVICE_NONCE, UUID)?, DEVICE_IP).await?;
    finished(task).await?;
    assert_eq!(refusal_counts(&rig).get("no_pending_viewer"), Some(&1));
    assert_eq!(connect_count(&rig), 0);
    assert_eq!(pending_count(&rig), 0);
    Ok(())
}


#[tokio::test]
async fn a_second_device_for_the_same_uuid_is_refused_after_the_pair() -> TestResult {
    let rig = rig(Limits::default())?;
    let (viewer_task, _viewer) = drive(&rig, viewer_request(VIEWER_NONCE, UUID)?, VIEWER_IP).await?;
    wait_until(|| pending_count(&rig) == 1).await;
    let (first, _device) = drive(&rig, device_request(VIEWER_NONCE, DEVICE_NONCE, UUID)?, DEVICE_IP).await?;
    finished(first).await?;
    let (second, _extra) = drive(&rig, device_request(VIEWER_NONCE, THIRD_NONCE, UUID)?, OTHER_IP).await?;
    finished(second).await?;
    assert_eq!(refusal_counts(&rig).get("no_pending_viewer"), Some(&1));
    viewer_task.abort();
    Ok(())
}


#[tokio::test]
async fn a_second_viewer_for_the_same_uuid_is_refused_and_the_first_stays_pending() -> TestResult {
    let rig = rig(Limits::default())?;
    let (first, _viewer) = drive(&rig, viewer_request(VIEWER_NONCE, UUID)?, VIEWER_IP).await?;
    wait_until(|| pending_count(&rig) == 1).await;
    let (second, _other) = drive(&rig, viewer_request(DEVICE_NONCE, UUID)?, OTHER_IP).await?;
    finished(second).await?;
    assert_eq!(refusal_counts(&rig).get("second_half"), Some(&1));
    assert_eq!(pending_count(&rig), 1);
    first.abort();
    Ok(())
}


#[tokio::test]
async fn a_replayed_viewer_token_is_refused_and_audited_with_its_count() -> TestResult {
    let rig = rig(Limits::default())?;
    let request = viewer_request(VIEWER_NONCE, UUID)?;
    let (first, _viewer) = drive(&rig, request.clone(), VIEWER_IP).await?;
    wait_until(|| pending_count(&rig) == 1).await;
    let (second, _replay) = drive(&rig, request.clone(), OTHER_IP).await?;
    finished(second).await?;
    let (third, _again) = drive(&rig, request, OTHER_IP).await?;
    finished(third).await?;
    assert_eq!(refusal_counts(&rig).get("replayed"), Some(&TWO_COUNT));
    flush_refusals(&rig.gate);
    let entries = rig.audit.lock().unwrap_or_else(PoisonError::into_inner);
    let refused: Vec<_> = entries.iter().filter(|entry| entry.action.ends_with(".refused")).collect();
    assert_eq!(refused.len(), 1);
    assert_eq!(
        refused.first().and_then(|entry| entry.parameters.get("count")).map(String::as_str),
        Some("2")
    );
    first.abort();
    Ok(())
}


#[tokio::test]
async fn a_device_of_another_session_is_refused_and_the_viewer_keeps_waiting() -> TestResult {
    let rig = rig(Limits::default())?;
    let (viewer_task, _viewer) = drive(&rig, viewer_request(VIEWER_NONCE, UUID)?, VIEWER_IP).await?;
    wait_until(|| pending_count(&rig) == 1).await;
    let (task, _device) = drive(&rig, device_request(THIRD_NONCE, DEVICE_NONCE, UUID)?, DEVICE_IP).await?;
    finished(task).await?;
    assert_eq!(refusal_counts(&rig).get("pair_mismatch"), Some(&1));
    assert_eq!(pending_count(&rig), 1);
    assert_eq!(connect_count(&rig), 0);
    viewer_task.abort();
    Ok(())
}


#[tokio::test]
async fn a_device_token_alone_never_registers_as_a_viewer() -> TestResult {
    let rig = rig(Limits::default())?;
    let (task, _far) = drive(&rig, device_request(VIEWER_NONCE, DEVICE_NONCE, UUID)?, DEVICE_IP).await?;
    finished(task).await?;
    assert_eq!(pending_count(&rig), 0);
    assert!(refusal_counts(&rig).keys().all(|reason| reason == "no_pending_viewer"));
    Ok(())
}


#[tokio::test]
async fn a_viewer_with_no_device_times_out_and_leaves_the_table_empty() -> TestResult {
    let rig = rig(short_pair())?;
    let (task, _viewer) = drive(&rig, viewer_request(VIEWER_NONCE, UUID)?, VIEWER_IP).await?;
    finished(task).await?;
    assert_eq!(refusal_counts(&rig).get("pair_timeout"), Some(&1));
    assert_eq!(pending_count(&rig), 0);
    assert_eq!(connect_count(&rig), 0);
    assert_eq!(gauges(&rig.gate.pending_pool), (0, 0));
    Ok(())
}


#[tokio::test]
async fn the_pending_caps_refuse_before_the_token_is_checked_so_the_token_is_not_burned() -> TestResult {
    let limits = Limits {
        max_pending: 1,
        ..Limits::default()
    };
    let rig = rig(limits)?;
    let (first, _viewer) = drive(&rig, viewer_request(VIEWER_NONCE, UUID)?, VIEWER_IP).await?;
    wait_until(|| pending_count(&rig) == 1).await;
    let second_request = viewer_request(DEVICE_NONCE, "other-uuid")?;
    let (second, _other) = drive(&rig, second_request.clone(), OTHER_IP).await?;
    finished(second).await?;
    assert_eq!(refusal_counts(&rig).get("pending_total"), Some(&1));
    first.abort();
    wait_until(|| gauges(&rig.gate.pending_pool).0 == 0).await;
    let (retry, _again) = drive(&rig, second_request, OTHER_IP).await?;
    wait_until(|| pending_count(&rig) == TWO || refusal_counts(&rig).contains_key("replayed")).await;
    assert_eq!(pending_count(&rig), TWO);
    assert_eq!(refusal_counts(&rig).get("replayed"), None);
    retry.abort();
    Ok(())
}


#[tokio::test]
async fn one_source_cannot_hold_more_pending_viewers_than_its_cap() -> TestResult {
    let limits = Limits {
        max_pending_per_source: 1,
        ..Limits::default()
    };
    let rig = rig(limits)?;
    let (first, _viewer) = drive(&rig, viewer_request(VIEWER_NONCE, UUID)?, VIEWER_IP).await?;
    wait_until(|| pending_count(&rig) == 1).await;
    let (second, _other) = drive(&rig, viewer_request(DEVICE_NONCE, "other-uuid")?, VIEWER_IP).await?;
    finished(second).await?;
    assert_eq!(refusal_counts(&rig).get("pending_source"), Some(&1));
    first.abort();
    Ok(())
}


#[tokio::test]
async fn the_session_caps_refuse_a_device_before_its_token_is_checked() -> TestResult {
    let total = Limits {
        max_sessions: 0,
        ..Limits::default()
    };
    let rig_total = rig(total)?;
    let (task, _far) = drive(&rig_total, device_request(VIEWER_NONCE, DEVICE_NONCE, UUID)?, DEVICE_IP).await?;
    finished(task).await?;
    assert_eq!(refusal_counts(&rig_total).get("sessions_total"), Some(&1));
    let source = Limits {
        max_sessions_per_source: 0,
        ..Limits::default()
    };
    let rig_source = rig(source)?;
    let (other, _extra) = drive(&rig_source, device_request(VIEWER_NONCE, DEVICE_NONCE, UUID)?, DEVICE_IP).await?;
    finished(other).await?;
    assert_eq!(refusal_counts(&rig_source).get("sessions_source"), Some(&1));
    Ok(())
}


#[tokio::test]
async fn the_handshake_caps_hold_for_silent_sockets() -> TestResult {
    let limits = Limits {
        max_handshakes: 1,
        max_handshakes_per_source: 1,
        first_frame: Duration::from_secs(STATE_SHORT_MILLIS),
        ..Limits::default()
    };
    let rig = rig(limits)?;
    let (silent, _quiet) = client();
    let held = tokio::spawn(handle_connection(Arc::clone(&rig.gate), silent, VIEWER_IP));
    wait_until(|| gauges(&rig.gate.handshakes).0 == 1).await;
    let (same_source, _one) = client();
    handle_connection(Arc::clone(&rig.gate), same_source, VIEWER_IP).await;
    let (other_source, _two) = client();
    handle_connection(Arc::clone(&rig.gate), other_source, OTHER_IP).await;
    assert_eq!(refusal_counts(&rig).get("handshake_total"), Some(&TWO_COUNT));
    held.abort();
    let wide = Limits {
        max_handshakes: TWO,
        max_handshakes_per_source: 1,
        ..limits
    };
    let rig_source = rig_with(wide, None, os_random, RELAY_KEY, None)?;
    let (again, _held) = client();
    let waiting = tokio::spawn(handle_connection(Arc::clone(&rig_source.gate), again, VIEWER_IP));
    wait_until(|| gauges(&rig_source.gate.handshakes).0 == 1).await;
    let (blocked, _other) = client();
    handle_connection(Arc::clone(&rig_source.gate), blocked, VIEWER_IP).await;
    assert_eq!(refusal_counts(&rig_source).get("handshake_source"), Some(&1));
    waiting.abort();
    Ok(())
}


#[tokio::test]
async fn a_silent_first_frame_times_out_and_a_bad_one_is_named() -> TestResult {
    let limits = Limits {
        first_frame: Duration::from_millis(SHORT_MILLIS),
        ..Limits::default()
    };
    let rig = rig(limits)?;
    let (silent, _quiet) = client();
    handle_connection(Arc::clone(&rig.gate), silent, VIEWER_IP).await;
    assert_eq!(refusal_counts(&rig).get("first_frame_timeout"), Some(&1));
    let (task, _far) = drive_bytes(&rig, &NOT_A_FRAME, VIEWER_IP).await?;
    finished(task).await?;
    assert_eq!(refusal_counts(&rig).get("frame_body"), Some(&1));
    Ok(())
}


#[tokio::test]
async fn a_frame_with_a_wrong_connection_type_or_peer_or_token_is_refused_before_any_pool() -> TestResult {
    let rig = rig(Limits::default())?;
    let valid = viewer_request(VIEWER_NONCE, UUID)?;
    let wrong_type = RequestRelay {
        conn_type: 1,
        ..valid.clone()
    };
    let wrong_peer = RequestRelay {
        id: "-bad".to_owned(),
        ..valid.clone()
    };
    let wrong_token = RequestRelay {
        token: "not-a-token".to_owned(),
        ..valid
    };
    let (first, _a) = drive(&rig, wrong_type, VIEWER_IP).await?;
    finished(first).await?;
    let (second, _b) = drive(&rig, wrong_peer, VIEWER_IP).await?;
    finished(second).await?;
    let (third, _c) = drive(&rig, wrong_token, VIEWER_IP).await?;
    finished(third).await?;
    let counts = refusal_counts(&rig);
    assert_eq!(counts.get("conn_type"), Some(&1));
    assert_eq!(counts.get("bad_peer"), Some(&1));
    assert_eq!(counts.values().sum::<u64>(), THREE_COUNT);
    assert_eq!(gauges(&rig.gate.pending_pool), (0, 0));
    Ok(())
}


#[tokio::test]
async fn a_token_for_another_peer_is_refused_after_the_signature_with_its_session() -> TestResult {
    let rig = rig(Limits::default())?;
    let request = RequestRelay {
        id: "987654321".to_owned(),
        ..viewer_request(VIEWER_NONCE, UUID)?
    };
    let (task, _far) = drive(&rig, request, VIEWER_IP).await?;
    finished(task).await?;
    assert_eq!(refusal_counts(&rig).get("wrong_peer"), Some(&1));
    let book = rig.gate.book.lock().unwrap_or_else(PoisonError::into_inner);
    assert_eq!(book.signed.len(), 1);
    Ok(())
}


#[tokio::test]
async fn note_refusal_bounds_the_audited_pairs_and_counts_the_overflow() -> TestResult {
    let limits = Limits {
        max_audit_keys: OVERFLOW_LIMIT,
        ..Limits::default()
    };
    let rig = rig(limits)?;
    let sessions: Vec<[u8; SESSION_ID_LENGTH]> = (1..=OVERFLOW_LIMIT as u8 + 1).map(|byte| [byte; SESSION_ID_LENGTH]).collect();
    sessions
        .iter()
        .for_each(|session| note_refusal(&rig.gate, &refuse_signed("reason", *session)));
    sessions
        .iter()
        .take(1)
        .for_each(|session| note_refusal(&rig.gate, &refuse_signed("reason", *session)));
    note_refusal(&rig.gate, &refuse("pre"));
    {
        let book = rig.gate.book.lock().unwrap_or_else(PoisonError::into_inner);
        assert_eq!(book.signed.len(), OVERFLOW_LIMIT);
        assert_eq!(book.overflow, 1);
        assert_eq!(book.counts.get("reason"), Some(&(OVERFLOW_LIMIT as u64 + TWO_COUNT)));
    }
    flush_refusals(&rig.gate);
    assert!(rig.gate.book.lock().unwrap_or_else(PoisonError::into_inner).counts.is_empty());
    let names = actions(&rig);
    assert_eq!(names.iter().filter(|name| name.ends_with(".refused")).count(), OVERFLOW_LIMIT);
    assert_eq!(names.iter().filter(|name| name.ends_with(".refusals")).count(), THREE);
    Ok(())
}


#[tokio::test]
async fn a_failing_audit_is_logged_and_never_stops_the_flush() -> TestResult {
    let failing: Box<core_config::types::SharedAuditFn> =
        Box::new(|_entry| Err(core_audit::error::AuditError::TooManyParameters { count: 1, max: 0 }));
    let rig = rig_with(Limits::default(), None, os_random, RELAY_KEY, Some(failing))?;
    note_refusal(&rig.gate, &refuse("pre"));
    flush_refusals(&rig.gate);
    assert!(rig.gate.book.lock().unwrap_or_else(PoisonError::into_inner).counts.is_empty());
    Ok(())
}


#[tokio::test]
async fn identify_and_verify_claims_follow_the_check_order() -> TestResult {
    let rig = rig(Limits::default())?;
    let request = viewer_request(VIEWER_NONCE, UUID)?;
    let found = identify(&rig.gate, &request)?;
    assert_eq!(found.tenant, TENANT);
    verify_claims(&rig.gate, &request, &found)?;
    let replay = verify_claims(&rig.gate, &request, &found).err().ok_or("replay accepted")?;
    assert_eq!(replay.session, Some(found.session_id));
    Ok(())
}


#[tokio::test]
async fn register_viewer_refuses_a_second_entry_and_the_expiry_removes_only_its_own() -> TestResult {
    let rig = rig(short_pair())?;
    let first = claims(VIEWER_NONCE);
    let second = claims(DEVICE_NONCE);
    let receiver = register_viewer(&rig.gate, UUID, &first)?;
    let refused = register_viewer(&rig.gate, UUID, &second).err().ok_or("second accepted")?;
    assert_eq!(refused.reason, "second_half");
    remove_pending(&rig.gate.pending, UUID, second.nonce);
    assert_eq!(pending_count(&rig), 1);
    remove_pending(&rig.gate.pending, "absent", first.nonce);
    wait_until(|| pending_count(&rig) == 0).await;
    assert!(receiver.await.is_err());
    Ok(())
}


#[tokio::test]
async fn pair_device_covers_vacant_mismatch_unsent_and_delivered() -> TestResult {
    let rig = rig(Limits::default())?;
    let viewer = claims(VIEWER_NONCE);
    let device = device_claims(VIEWER_NONCE, DEVICE_NONCE);
    let vacant = pair_device(&rig.gate.pending, UUID, &device, paired_with_permit(&rig)?)
        .err()
        .ok_or("vacant paired")?;
    assert_eq!(vacant.reason, "no_pending_viewer");
    let receiver = register_viewer(&rig.gate, UUID, &viewer)?;
    let other = device_claims(THIRD_NONCE, DEVICE_NONCE);
    let mismatch = pair_device(&rig.gate.pending, UUID, &other, paired_with_permit(&rig)?)
        .err()
        .ok_or("mismatch paired")?;
    assert_eq!(mismatch.reason, "pair_mismatch");
    drop(receiver);
    let unsent = pair_device(&rig.gate.pending, UUID, &device, paired_with_permit(&rig)?)
        .err()
        .ok_or("unsent paired")?;
    assert_eq!(unsent.reason, "no_pending_viewer");
    assert_eq!(pending_count(&rig), 0);
    let waiting = register_viewer(&rig.gate, UUID, &viewer)?;
    pair_device(&rig.gate.pending, UUID, &device, paired_with_permit(&rig)?)?;
    assert!(waiting.await.is_ok());
    Ok(())
}


#[test]
fn same_session_compares_every_bound_field() -> TestResult {
    let viewer = claims(VIEWER_NONCE);
    let device = device_claims(VIEWER_NONCE, DEVICE_NONCE);
    assert!(same_session(&viewer, &device));
    let mut other_session = device.clone();
    other_session.session_id = [THIRD_NONCE; SESSION_ID_LENGTH];
    let mut other_peer = device.clone();
    other_peer.device_peer_id = "555555555".to_owned();
    let mut other_tenant = device;
    other_tenant.tenant = "other".to_owned();
    assert!(!same_session(&viewer, &other_session) && !same_session(&viewer, &other_peer) && !same_session(&viewer, &other_tenant));
    Ok(())
}


#[tokio::test]
async fn upstream_uuid_is_random_hex_and_a_failing_source_is_refused() -> TestResult {
    let rig = rig(Limits::default())?;
    let session = [SESSION_BYTE; SESSION_ID_LENGTH];
    let first = upstream_uuid(&rig.gate, session)?;
    let second = upstream_uuid(&rig.gate, session)?;
    assert_eq!(first.len(), TWO * remote_desktop::gate_model::UPSTREAM_UUID_BYTES);
    assert_ne!(first, second);
    let failing = rig_with(Limits::default(), None, failing_fill, RELAY_KEY, None)?;
    let refusal = upstream_uuid(&failing.gate, session).err().ok_or("random accepted")?;
    assert_eq!(refusal.reason, "random_failed");
    Ok(())
}


#[tokio::test]
async fn open_upstream_refuses_a_failed_connect_a_stalled_connect_and_a_failed_or_stalled_write() -> TestResult {
    let session = [SESSION_BYTE; SESSION_ID_LENGTH];
    let failed: remote_desktop::types::ConnectFn =
        Box::new(|_address| Box::pin(async { Err(std::io::Error::from(std::io::ErrorKind::ConnectionRefused)) }));
    let limits = Limits {
        connect: Duration::from_millis(SHORT_MILLIS),
        write: Duration::from_millis(SHORT_MILLIS),
        ..Limits::default()
    };
    let refused = rig_with(limits, Some(failed), os_random, RELAY_KEY, None)?;
    assert_eq!(
        open_upstream(&refused.gate, b"x", session).await.err().map(|refusal| refusal.reason),
        Some("upstream_failed".to_owned())
    );
    let stalled: remote_desktop::types::ConnectFn = Box::new(|_address| Box::pin(std::future::pending()));
    let stuck = rig_with(limits, Some(stalled), os_random, RELAY_KEY, None)?;
    assert_eq!(
        open_upstream(&stuck.gate, b"x", session).await.err().map(|refusal| refusal.reason),
        Some("upstream_failed".to_owned())
    );
    let closed: remote_desktop::types::ConnectFn = Box::new(|_address| {
        Box::pin(async {
            let (near, far) = duplex(TINY_BUFFER);
            drop(far);
            let (read, write) = split(near);
            Ok(Halves {
                read: Box::new(read),
                write: Box::new(write),
            })
        })
    });
    let broken = rig_with(limits, Some(closed), os_random, RELAY_KEY, None)?;
    assert_eq!(
        open_upstream(&broken.gate, b"x", session).await.err().map(|refusal| refusal.reason),
        Some("upstream_failed".to_owned())
    );
    let full: remote_desktop::types::ConnectFn = Box::new(|_address| {
        Box::pin(async {
            let (near, far) = duplex(TINY_BUFFER);
            std::mem::forget(far);
            let (read, write) = split(near);
            Ok(Halves {
                read: Box::new(read),
                write: Box::new(write),
            })
        })
    });
    let blocked = rig_with(limits, Some(full), os_random, RELAY_KEY, None)?;
    assert_eq!(
        open_upstream(&blocked.gate, b"too long", session)
            .await
            .err()
            .map(|refusal| refusal.reason),
        Some("upstream_failed".to_owned())
    );
    Ok(())
}


#[tokio::test]
async fn a_session_whose_upstream_or_encoding_fails_is_refused_after_pairing_with_its_session() -> TestResult {
    let failed: remote_desktop::types::ConnectFn =
        Box::new(|_address| Box::pin(async { Err(std::io::Error::from(std::io::ErrorKind::ConnectionRefused)) }));
    let upstream_down = rig_with(Limits::default(), Some(failed), os_random, RELAY_KEY, None)?;
    let (viewer_task, _viewer) = drive(&upstream_down, viewer_request(VIEWER_NONCE, UUID)?, VIEWER_IP).await?;
    wait_until(|| pending_count(&upstream_down) == 1).await;
    let (device_task, _device) = drive(&upstream_down, device_request(VIEWER_NONCE, DEVICE_NONCE, UUID)?, DEVICE_IP).await?;
    finished(device_task).await?;
    finished(viewer_task).await?;
    assert_eq!(refusal_counts(&upstream_down).get("upstream_failed"), Some(&1));
    let empty_key = rig_with(Limits::default(), None, os_random, "", None)?;
    let (viewer_two, _viewer_far) = drive(&empty_key, viewer_request(VIEWER_NONCE, UUID)?, VIEWER_IP).await?;
    wait_until(|| pending_count(&empty_key) == 1).await;
    let (device_two, _device_far) = drive(&empty_key, device_request(VIEWER_NONCE, DEVICE_NONCE, UUID)?, DEVICE_IP).await?;
    finished(device_two).await?;
    finished(viewer_two).await?;
    assert_eq!(refusal_counts(&empty_key).get("encode_failed"), Some(&1));
    assert_eq!(connect_count(&empty_key), 0);
    let no_random = rig_with(Limits::default(), None, failing_fill, RELAY_KEY, None)?;
    let (viewer_three, _third_far) = drive(&no_random, viewer_request(VIEWER_NONCE, UUID)?, VIEWER_IP).await?;
    wait_until(|| pending_count(&no_random) == 1).await;
    let (device_three, _fourth_far) = drive(&no_random, device_request(VIEWER_NONCE, DEVICE_NONCE, UUID)?, DEVICE_IP).await?;
    finished(device_three).await?;
    finished(viewer_three).await?;
    assert_eq!(refusal_counts(&no_random).get("random_failed"), Some(&1));
    Ok(())
}


#[tokio::test]
async fn a_second_upstream_that_fails_closes_the_first() -> TestResult {
    let calls = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&calls);
    let upstreams = Arc::new(Mutex::new(Vec::new()));
    let kept = Arc::clone(&upstreams);
    let flaky: remote_desktop::types::ConnectFn = Box::new(move |_address| {
        let seen = counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let store = Arc::clone(&kept);
        Box::pin(async move {
            if seen == 0 {
                let (near, far) = duplex(crate::common::gate::DUPLEX_BYTES);
                store.lock().unwrap_or_else(PoisonError::into_inner).push(far);
                let (read, write) = split(near);
                Ok(Halves {
                    read: Box::new(read),
                    write: Box::new(write),
                })
            } else {
                Err(std::io::Error::from(std::io::ErrorKind::ConnectionRefused))
            }
        })
    });
    let rig = rig_with(Limits::default(), Some(flaky), os_random, RELAY_KEY, None)?;
    let (viewer_task, _viewer) = drive(&rig, viewer_request(VIEWER_NONCE, UUID)?, VIEWER_IP).await?;
    wait_until(|| pending_count(&rig) == 1).await;
    let (device_task, _device) = drive(&rig, device_request(VIEWER_NONCE, DEVICE_NONCE, UUID)?, DEVICE_IP).await?;
    finished(device_task).await?;
    finished(viewer_task).await?;
    assert_eq!(refusal_counts(&rig).get("upstream_failed"), Some(&1));
    let mut first = upstreams
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .pop()
        .ok_or("no first upstream")?;
    let mut rest = Vec::new();
    first.read_to_end(&mut rest).await?;
    assert!(!rest.is_empty());
    Ok(())
}


#[tokio::test]
async fn a_pending_viewer_pool_slot_is_released_when_the_pair_forms() -> TestResult {
    let rig = rig(Limits::default())?;
    let (viewer_task, _viewer) = drive(&rig, viewer_request(VIEWER_NONCE, UUID)?, VIEWER_IP).await?;
    wait_until(|| gauges(&rig.gate.pending_pool).0 == 1).await;
    let (device_task, _device) = drive(&rig, device_request(VIEWER_NONCE, DEVICE_NONCE, UUID)?, DEVICE_IP).await?;
    finished(device_task).await?;
    wait_until(|| gauges(&rig.gate.pending_pool).0 == 0).await;
    assert_eq!(gauges(&rig.gate.sessions).0, 1);
    viewer_task.abort();
    sleep(Duration::from_millis(SHORT_MILLIS)).await;
    Ok(())
}


#[test]
fn frame_of_matches_the_wire_form_the_reader_expects() -> TestResult {
    let request = RequestRelay {
        uuid: UUID.to_owned(),
        ..RequestRelay::default()
    };
    let frame = frame_of(request);
    assert_eq!(frame.first().map(|byte| usize::from(byte >> LENGTH_SHIFT)), Some(frame.len() - 1));
    Ok(())
}
