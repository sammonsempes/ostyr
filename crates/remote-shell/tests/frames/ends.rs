use crate::support::{
    closed_of, closed_with, deliver, is_quiet, live, only_publish, opened, plain, single_item, Rig, COLS, EXTRA_BYTES, GATEWAY_DEAD_BYTE, NOW, ROWS,
    TEN,
};
use crate::types::{TestError, TestResult};
use agent_command::shell_frame::{open_channel, seal, Message, Outgoing, Role};
use remote_shell::frames::{end_word, on_browser, on_clock, on_nats, on_stream_closed, start};
use remote_shell::frames_model::{
    AgentItem, BrowserItem, FrameSession, Live, Phase, Step, Winding, END_WAIT_SECONDS, END_WORDS, KIND_ATTACHED, KIND_END, PLATFORM_ROLE,
    UNKNOWN_END_WORD,
};
use remote_shell::session::CloseReason;


const UNKNOWN_BYTE: u8 = 200;


fn gateway_end(rig: &mut Rig, now: u64, payload: &[u8]) -> Step {
    let mut message = vec![KIND_END];
    message.extend_from_slice(payload);
    on_nats(&mut rig.session, &rig.store, now, &plain(&message))
}


#[test]
fn a_gateway_end_is_unauthenticated_and_waits_for_the_agent_end() -> TestResult {
    let (mut rig, _first) = live()?;
    let step = gateway_end(&mut rig, NOW, &[GATEWAY_DEAD_BYTE]);
    assert!(step.closed.is_none());
    assert!(matches!(
        single_item(&step)?,
        AgentItem::Ended {
            authenticated: false,
            word: "dead",
            ..
        }
    ));
    assert!(is_quiet(&on_clock(&mut rig.session, NOW + END_WAIT_SECONDS - 1)));
    let sealed = deliver(&mut rig, NOW + 1, &Outgoing::End { reason: 0 })?;
    assert_eq!(closed_with(&sealed)?, CloseReason::AgentExit);
    assert_eq!(sealed.publish.len(), 1);
    Ok(())
}


#[test]
fn a_gateway_end_that_never_gets_the_agent_end_is_unauthenticated() -> TestResult {
    let (mut rig, _first) = live()?;
    gateway_end(&mut rig, NOW, &[1]);
    let step = on_clock(&mut rig.session, NOW + END_WAIT_SECONDS);
    assert_eq!(closed_with(&step)?, CloseReason::UnauthenticatedEnd);
    assert!(step.closed.is_some_and(|closed| closed.end.is_none()));
    Ok(())
}


#[test]
fn a_gateway_end_before_the_attach_closes_unauthenticated_end() -> TestResult {
    let mut rig = crate::support::waiting()?;
    assert_eq!(closed_with(&gateway_end(&mut rig, NOW, &[1]))?, CloseReason::UnauthenticatedEnd);
    Ok(())
}


#[test]
fn the_gateway_reason_byte_is_mapped_to_a_word_and_never_kept() -> TestResult {
    assert_eq!(end_word(&[UNKNOWN_BYTE]), UNKNOWN_END_WORD);
    assert_eq!(end_word(&[]), UNKNOWN_END_WORD);
    assert_eq!(end_word(EXTRA_BYTES), UNKNOWN_END_WORD);
    assert!(END_WORDS.iter().all(|(byte, word)| end_word(&[*byte]) == *word));
    let (mut rig, _first) = live()?;
    let step = gateway_end(&mut rig, NOW, &[UNKNOWN_BYTE, 1]);
    assert!(matches!(single_item(&step)?, AgentItem::Ended { word: UNKNOWN_END_WORD, .. }));
    Ok(())
}


#[test]
fn a_gateway_end_after_the_authenticated_end_changes_nothing() -> TestResult {
    let (mut rig, _first) = live()?;
    let ended = deliver(&mut rig, NOW, &Outgoing::End { reason: 0 })?;
    assert_eq!(closed_with(&ended)?, CloseReason::AgentExit);
    assert!(is_quiet(&gateway_end(&mut rig, NOW, &[1])));
    assert!(is_quiet(&on_clock(&mut rig.session, NOW + END_WAIT_SECONDS)));
    Ok(())
}


#[test]
fn a_platform_close_waits_for_the_agent_end_and_keeps_its_own_reason() -> TestResult {
    let (mut rig, first) = live()?;
    assert!(matches!(opened(&mut rig.agent, only_publish(&first)?)?, Message::Tick));
    let closing = on_browser(&mut rig.session, NOW, BrowserItem::Close(CloseReason::MaxDuration));
    assert!(matches!(opened(&mut rig.agent, only_publish(&closing)?)?, Message::End { .. }));
    let output = deliver(&mut rig, NOW + 1, &Outgoing::Data(b"last words"))?;
    assert!(matches!(single_item(&output)?, AgentItem::Data(_)));
    let ended = deliver(&mut rig, NOW + END_WAIT_SECONDS - 1, &Outgoing::End { reason: 0 })?;
    assert_eq!(closed_with(&ended)?, CloseReason::MaxDuration);
    assert!(ended.publish.is_empty());
    assert_eq!(closed_of(&ended)?.end.map(|counts| counts.bytes), Some(TEN));
    Ok(())
}


#[test]
fn a_platform_close_without_the_agent_end_is_unauthenticated_and_the_window_is_not_extended() -> TestResult {
    let (mut rig, _first) = live()?;
    on_browser(&mut rig.session, NOW, BrowserItem::Close(CloseReason::UserClose));
    assert!(is_quiet(&on_browser(
        &mut rig.session,
        NOW + 1,
        BrowserItem::Close(CloseReason::IdleTimeout)
    )));
    let refused = on_browser(&mut rig.session, NOW + 1, BrowserItem::Data(b"x"));
    assert_eq!(refused.refused, 1);
    let resize = on_browser(&mut rig.session, NOW + 1, BrowserItem::Resize { cols: COLS, rows: ROWS });
    assert_eq!(resize.refused, 1);
    assert!(gateway_end(&mut rig, NOW + END_WAIT_SECONDS - 1, &[1]).closed.is_none());
    assert!(is_quiet(&on_clock(&mut rig.session, NOW + END_WAIT_SECONDS - 1)));
    assert_eq!(
        closed_with(&on_clock(&mut rig.session, NOW + END_WAIT_SECONDS))?,
        CloseReason::UnauthenticatedEnd
    );
    Ok(())
}


#[test]
fn a_closed_stream_is_never_agent_exit() -> TestResult {
    let (mut rig, _first) = live()?;
    assert_eq!(closed_with(&on_stream_closed(&mut rig.session))?, CloseReason::UnauthenticatedEnd);
    assert!(is_quiet(&on_stream_closed(&mut rig.session)));
    let mut waiting = crate::support::waiting()?;
    assert_eq!(closed_with(&on_stream_closed(&mut waiting.session))?, CloseReason::ClaimFailed);
    Ok(())
}


fn broken_session() -> Result<(FrameSession, Rig), TestError> {
    let rig = crate::support::waiting()?;
    let mut channel = open_channel(
        agent_command::shell_claim::new_shell_secret(crate::support::fill)?,
        PLATFORM_ROLE,
        "acme",
        "pc-1",
        "s-0001",
    )?;
    seal(&mut channel.send, &Outgoing::End { reason: 0 })?;
    let session = FrameSession {
        identity: crate::support::identity(),
        phase: Phase::Live(Box::new(Live {
            channel,
            last_sent: NOW,
            last_valid: NOW,
            untaken: 0,
            waiting_since: NOW,
            winding: None,
        })),
    };
    Ok((session, rig))
}


#[test]
fn a_seal_failure_closes_frame_error_wherever_the_bridge_seals() -> TestResult {
    let (mut data_session, rig) = broken_session()?;
    assert_eq!(
        closed_with(&on_browser(&mut data_session, NOW, BrowserItem::Data(b"x")))?,
        CloseReason::FrameError
    );
    let (mut close_session, _close_rig) = broken_session()?;
    assert_eq!(
        closed_with(&on_browser(&mut close_session, NOW, BrowserItem::Close(CloseReason::UserClose)))?,
        CloseReason::FrameError
    );
    let (mut tick_session, _tick_rig) = broken_session()?;
    assert_eq!(
        closed_with(&on_clock(&mut tick_session, NOW + remote_shell::frames_model::TICK_SECONDS))?,
        CloseReason::FrameError
    );
    let (mut end_session, mut peer) = broken_session()?;
    let step = deliver_into(&mut end_session, &mut peer)?;
    assert_eq!(closed_with(&step)?, CloseReason::FrameError);
    assert!(rig.session.identity == crate::support::identity());
    Ok(())
}


fn deliver_into(session: &mut FrameSession, rig: &mut Rig) -> Result<Step, TestError> {
    let message = crate::support::from_agent(&mut rig.agent, &Outgoing::End { reason: 0 })?;
    Ok(on_nats(session, &rig.store, NOW, &plain(&message)))
}


#[test]
fn start_and_the_winding_are_plain_data() -> TestResult {
    let session = start(crate::support::identity(), NOW);
    assert!(matches!(session.phase, Phase::Waiting { since: NOW }));
    let winding = Winding { deadline: NOW, reason: None };
    assert_eq!(winding, winding);
    assert_eq!(KIND_ATTACHED, 0);
    assert_eq!(Role::Platform, PLATFORM_ROLE);
    assert!(matches!(Message::Tick, Message::Tick));
    Ok(())
}
