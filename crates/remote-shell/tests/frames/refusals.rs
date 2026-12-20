use crate::support::{
    agent_channel, closed_with, deliver, identity, is_quiet, keep, live, only_publish, opened, plain, waiting, COLS, MAX_SIDE, NOW, ROWS, SESSION,
    TENANT, TOO_BIG_SIDE,
};
use crate::types::TestResult;
use agent_command::shell_frame::{Message, Outgoing, MAX_SHELL_FRAME_BYTES};
use remote_shell::claim_model::SecretStore;
use remote_shell::frames::{classify, on_browser, on_clock, on_nats, start, MAX_INBOUND_BYTES};
use remote_shell::frames_model::{
    BrowserItem, Identity, Inbound, NatsMessage, Phase, ATTACH_DEADLINE_SECONDS, KIND_ATTACHED, KIND_END, KIND_FRAME, MAX_BROWSER_MESSAGE_BYTES,
};
use remote_shell::secret_store::pending_count;
use remote_shell::session::CloseReason;


const BAD_KIND: u8 = 9;


const LIMIT_PAD: usize = 1;


fn frame_error_of_waiting(message: &NatsMessage) -> TestResult {
    let mut rig = waiting()?;
    assert_eq!(
        closed_with(&on_nats(&mut rig.session, &rig.store, NOW, message))?,
        CloseReason::FrameError
    );
    assert!(matches!(rig.session.phase, Phase::Closed));
    Ok(())
}


fn frame_error_of_live(message: &NatsMessage) -> TestResult {
    let (mut rig, _first) = live()?;
    assert_eq!(
        closed_with(&on_nats(&mut rig.session, &rig.store, NOW, message))?,
        CloseReason::FrameError
    );
    Ok(())
}


#[test]
fn every_malformed_message_ends_the_session_frame_error() -> TestResult {
    let flagged = NatsMessage {
        payload: &[KIND_ATTACHED],
        flagged: true,
    };
    let oversized = vec![KIND_FRAME; MAX_INBOUND_BYTES + LIMIT_PAD];
    [
        flagged,
        plain(&[]),
        plain(&[BAD_KIND]),
        plain(&[KIND_ATTACHED, 1]),
        plain(&[KIND_FRAME, 1, 1]),
        plain(&oversized),
    ]
    .iter()
    .try_for_each(|message| {
        frame_error_of_waiting(message)?;
        frame_error_of_live(message)
    })
}


#[test]
fn the_size_bound_is_one_kind_byte_and_one_frame() -> TestResult {
    assert_eq!(MAX_INBOUND_BYTES, 1 + MAX_SHELL_FRAME_BYTES);
    let longest = vec![KIND_END; MAX_INBOUND_BYTES];
    assert!(matches!(classify(&plain(&longest)), Inbound::GatewayEnd(_)));
    assert!(matches!(classify(&plain(&[KIND_END])), Inbound::GatewayEnd(_)));
    assert!(matches!(classify(&plain(&[KIND_ATTACHED])), Inbound::Attached));
    Ok(())
}


#[test]
fn a_frame_before_the_attach_is_refused_and_takes_no_secret() -> TestResult {
    let mut rig = waiting()?;
    let step = deliver(&mut rig, NOW, &Outgoing::Tick)?;
    assert_eq!(closed_with(&step)?, CloseReason::FrameError);
    assert_eq!(pending_count(&rig.store), 1);
    Ok(())
}


#[test]
fn a_second_attach_is_a_frame_error() -> TestResult {
    let (mut rig, _first) = live()?;
    let step = on_nats(&mut rig.session, &rig.store, NOW, &plain(&[KIND_ATTACHED]));
    assert_eq!(closed_with(&step)?, CloseReason::FrameError);
    Ok(())
}


#[test]
fn a_replayed_or_skipped_frame_is_a_sequence_error() -> TestResult {
    let (mut rig, _first) = live()?;
    let first = crate::support::from_agent(&mut rig.agent, &Outgoing::Tick)?;
    assert!(on_nats(&mut rig.session, &rig.store, NOW, &plain(&first)).closed.is_none());
    assert_eq!(
        closed_with(&on_nats(&mut rig.session, &rig.store, NOW, &plain(&first)))?,
        CloseReason::FrameError
    );
    let (mut skipping, _opening) = live()?;
    let _lost = crate::support::from_agent(&mut skipping.agent, &Outgoing::Tick)?;
    assert_eq!(closed_with(&deliver(&mut skipping, NOW, &Outgoing::Tick)?)?, CloseReason::FrameError);
    Ok(())
}


#[test]
fn a_flipped_bit_is_a_frame_error() -> TestResult {
    let (mut rig, _first) = live()?;
    let mut message = crate::support::from_agent(&mut rig.agent, &Outgoing::Data(b"abc"))?;
    let last = message.last_mut().ok_or("empty")?;
    *last ^= 1;
    assert_eq!(
        closed_with(&on_nats(&mut rig.session, &rig.store, NOW, &plain(&message)))?,
        CloseReason::FrameError
    );
    Ok(())
}


#[test]
fn an_end_whose_counts_differ_is_a_count_mismatch() -> TestResult {
    let (mut rig, _first) = live()?;
    let mut honest = agent_channel(SESSION)?;
    let _undelivered = crate::support::from_agent(&mut honest, &Outgoing::Data(b"12345"))?;
    let delivered = crate::support::from_agent(&mut rig.agent, &Outgoing::Data(b"1234567"))?;
    assert!(on_nats(&mut rig.session, &rig.store, NOW, &plain(&delivered)).closed.is_none());
    let end = crate::support::from_agent(&mut honest, &Outgoing::End { reason: 0 })?;
    let step = on_nats(&mut rig.session, &rig.store, NOW, &plain(&end));
    assert_eq!(closed_with(&step)?, CloseReason::CountMismatch);
    assert!(step.publish.is_empty());
    Ok(())
}


#[test]
fn a_missing_or_expired_secret_closes_secret_expired() -> TestResult {
    let store = SecretStore::default();
    let mut session = start(identity(), NOW);
    assert_eq!(
        closed_with(&on_nats(&mut session, &store, NOW, &plain(&[KIND_ATTACHED])))?,
        CloseReason::SecretExpired
    );
    keep(&store, TENANT, SESSION, NOW)?;
    let mut late = start(identity(), NOW);
    let after_ttl = NOW + remote_shell::claim_model::SECRET_TTL_SECONDS;
    assert_eq!(
        closed_with(&on_nats(&mut late, &store, after_ttl, &plain(&[KIND_ATTACHED])))?,
        CloseReason::SecretExpired
    );
    assert_eq!(pending_count(&store), 0);
    Ok(())
}


#[test]
fn an_invalid_identity_closes_frame_error_and_still_consumes_the_secret() -> TestResult {
    let store = SecretStore::default();
    keep(&store, TENANT, SESSION, NOW)?;
    let mut session = start(
        Identity {
            agent: String::new(),
            ..identity()
        },
        NOW,
    );
    assert_eq!(
        closed_with(&on_nats(&mut session, &store, NOW, &plain(&[KIND_ATTACHED])))?,
        CloseReason::FrameError
    );
    assert_eq!(pending_count(&store), 0);
    Ok(())
}


#[test]
fn browser_items_before_the_first_tick_are_refused_alone_and_nothing_is_queued() -> TestResult {
    let mut rig = waiting()?;
    let data = on_browser(&mut rig.session, NOW, BrowserItem::Data(b"ls"));
    let resize = on_browser(&mut rig.session, NOW, BrowserItem::Resize { cols: COLS, rows: ROWS });
    assert_eq!((data.refused, resize.refused), (1, 1));
    assert!(data.publish.is_empty() && resize.publish.is_empty());
    let attached = on_nats(&mut rig.session, &rig.store, NOW, &plain(&[KIND_ATTACHED]));
    assert_eq!(attached.publish.len(), 1);
    assert!(matches!(opened(&mut rig.agent, only_publish(&attached)?)?, Message::Tick));
    Ok(())
}


#[test]
fn an_empty_oversized_or_badly_sized_browser_item_is_refused_alone() -> TestResult {
    let (mut rig, first) = live()?;
    assert!(matches!(opened(&mut rig.agent, only_publish(&first)?)?, Message::Tick));
    let huge = vec![b'a'; MAX_BROWSER_MESSAGE_BYTES + LIMIT_PAD];
    let refused = [
        BrowserItem::Data(&[]),
        BrowserItem::Data(&huge),
        BrowserItem::Resize { cols: 0, rows: ROWS },
        BrowserItem::Resize { cols: COLS, rows: 0 },
        BrowserItem::Resize {
            cols: TOO_BIG_SIDE,
            rows: ROWS,
        },
        BrowserItem::Resize {
            cols: COLS,
            rows: TOO_BIG_SIDE,
        },
    ];
    refused.iter().try_for_each(|item| {
        let step = on_browser(&mut rig.session, NOW, *item);
        assert!(step.refused == 1 && step.publish.is_empty() && step.closed.is_none());
        Ok::<(), Box<dyn std::error::Error>>(())
    })?;
    let edge = on_browser(&mut rig.session, NOW, BrowserItem::Resize { cols: MAX_SIDE, rows: 1 });
    assert!(matches!(
        opened(&mut rig.agent, only_publish(&edge)?)?,
        Message::Resize { cols: MAX_SIDE, rows: 1 }
    ));
    assert!(!is_quiet(&on_browser(&mut rig.session, NOW, BrowserItem::Close(CloseReason::UserClose))));
    Ok(())
}


#[test]
fn nothing_is_published_before_the_attach_and_the_attach_deadline_closes_claim_failed() -> TestResult {
    let mut rig = waiting()?;
    assert!(is_quiet(&on_clock(&mut rig.session, NOW + ATTACH_DEADLINE_SECONDS - 1)));
    let step = on_clock(&mut rig.session, NOW + ATTACH_DEADLINE_SECONDS);
    assert_eq!(closed_with(&step)?, CloseReason::ClaimFailed);
    assert!(step.publish.is_empty());
    assert!(is_quiet(&on_clock(&mut rig.session, NOW + ATTACH_DEADLINE_SECONDS)));
    assert_eq!(pending_count(&rig.store), 1);
    Ok(())
}
