use crate::support::{
    agent_channel, closed_of, closed_with, deliver, fill, identity, live, only_publish, opened, plain, single_item, waiting, AGENT, COLS, FIVE, NOW,
    OTHER_SESSION, PRIME, ROWS, SESSION, TENANT, THREE, TWO,
};
use crate::types::TestResult;
use agent_command::shell_claim::new_shell_secret;
use agent_command::shell_frame::{open, open_channel, Message, Outgoing, Role, MAX_SHELL_DATA_BYTES};
use remote_shell::frames::{event_of, item_of, on_browser, on_nats, start};
use remote_shell::frames_model::{AgentItem, BrowserItem, Phase, KIND_ATTACHED, KIND_FRAME, PLATFORM_ROLE};
use remote_shell::policy::{validate_policy, ShellPolicy};
use remote_shell::secret_store::pending_count;
use remote_shell::session::{session_step, CloseReason, SessionEvent, SessionState};


const BIG: usize = 65_536;


const IDLE: u64 = 100;


const HALF_IDLE: i64 = 50;


#[test]
fn start_takes_nothing_and_the_first_attach_takes_the_secret_once() -> TestResult {
    let rig = waiting()?;
    assert_eq!(pending_count(&rig.store), 1);
    assert!(matches!(rig.session.phase, Phase::Waiting { .. }));
    let (live_rig, step) = live()?;
    assert_eq!(pending_count(&live_rig.store), 0);
    assert!(matches!(live_rig.session.phase, Phase::Live(_)));
    assert!(matches!(single_item(&step)?, AgentItem::Attached));
    Ok(())
}


#[test]
fn the_first_published_frame_is_a_sealed_tick_the_agent_opens() -> TestResult {
    let (mut rig, step) = live()?;
    assert!(matches!(opened(&mut rig.agent, only_publish(&step)?)?, Message::Tick));
    Ok(())
}


#[test]
fn a_session_round_trips_data_resize_and_the_two_ends() -> TestResult {
    let (mut rig, first) = live()?;
    assert!(matches!(opened(&mut rig.agent, only_publish(&first)?)?, Message::Tick));
    let output = deliver(&mut rig, NOW, &Outgoing::Data(b"hello"))?;
    assert!(matches!(single_item(&output)?, AgentItem::Data(bytes) if bytes.as_slice() == b"hello"));
    let typed = on_browser(&mut rig.session, NOW, BrowserItem::Data(b"ls\n"));
    assert!(matches!(opened(&mut rig.agent, only_publish(&typed)?)?, Message::Data(bytes) if bytes.as_slice() == b"ls\n"));
    let resized = on_browser(&mut rig.session, NOW, BrowserItem::Resize { cols: COLS, rows: ROWS });
    assert!(matches!(
        opened(&mut rig.agent, only_publish(&resized)?)?,
        Message::Resize { cols: COLS, rows: ROWS }
    ));
    let closing = on_browser(&mut rig.session, NOW, BrowserItem::Close(CloseReason::UserClose));
    assert!(matches!(
        opened(&mut rig.agent, only_publish(&closing)?)?,
        Message::End {
            frames: THREE,
            bytes: THREE,
            ..
        }
    ));
    assert!(closing.closed.is_none());
    let ended = deliver(&mut rig, NOW, &Outgoing::End { reason: 0 })?;
    let closed = closed_of(&ended)?;
    assert_eq!(closed.reason, CloseReason::UserClose);
    assert_eq!(closed.end.map(|counts| (counts.frames, counts.bytes)), Some((1, FIVE)));
    assert!(matches!(
        single_item(&ended)?,
        AgentItem::Ended {
            authenticated: true,
            frames: 1,
            bytes: FIVE,
            ..
        }
    ));
    Ok(())
}


#[test]
fn an_agent_end_is_answered_by_the_platform_end_and_closes_agent_exit() -> TestResult {
    let (mut rig, first) = live()?;
    assert!(matches!(opened(&mut rig.agent, only_publish(&first)?)?, Message::Tick));
    let queued = crate::support::from_agent(&mut rig.agent, &Outgoing::Tick)?;
    assert!(on_nats(&mut rig.session, &rig.store, NOW, &plain(&queued)).closed.is_none());
    let ended = deliver(&mut rig, NOW, &Outgoing::End { reason: 0 })?;
    assert_eq!(closed_with(&ended)?, CloseReason::AgentExit);
    assert!(matches!(
        opened(&mut rig.agent, only_publish(&ended)?)?,
        Message::End { frames: 1, bytes: 0, .. }
    ));
    assert!(matches!(rig.session.phase, Phase::Closed));
    let later = on_browser(&mut rig.session, NOW, BrowserItem::Data(b"x"));
    assert!(later.publish.is_empty() && later.closed.is_none() && later.refused == 0);
    let again = on_nats(&mut rig.session, &rig.store, NOW, &plain(&queued));
    assert!(again.items.is_empty() && again.closed.is_none());
    Ok(())
}


#[test]
fn a_browser_message_of_the_cap_is_split_in_two_and_reopened_in_order() -> TestResult {
    let (mut rig, first) = live()?;
    assert!(matches!(opened(&mut rig.agent, only_publish(&first)?)?, Message::Tick));
    let payload: Vec<u8> = (0..BIG).map(|index| (index % PRIME) as u8).collect();
    let step = on_browser(&mut rig.session, NOW, BrowserItem::Data(&payload));
    assert_eq!(step.publish.len(), TWO);
    let parts: Vec<Vec<u8>> = step
        .publish
        .iter()
        .map(|published| match opened(&mut rig.agent, published)? {
            Message::Data(bytes) => Ok(bytes.to_vec()),
            _ => Err("not data".into()),
        })
        .collect::<Result<_, Box<dyn std::error::Error>>>()?;
    assert_eq!(parts.first().map(Vec::len), Some(MAX_SHELL_DATA_BYTES));
    assert_eq!(parts.concat(), payload);
    Ok(())
}


#[test]
fn the_bridge_seals_under_the_platform_role_only() -> TestResult {
    let (rig, step) = live()?;
    let published = only_publish(&step)?;
    let frame = published.get(1..).ok_or("short")?;
    let mut as_platform = open_channel(new_shell_secret(fill)?, Role::Platform, TENANT, AGENT, SESSION)?;
    assert!(open(&mut as_platform.receive, frame).is_err());
    let mut as_agent = open_channel(new_shell_secret(fill)?, Role::Agent, TENANT, AGENT, SESSION)?;
    assert!(open(&mut as_agent.receive, frame).is_ok());
    assert_eq!(PLATFORM_ROLE, Role::Platform);
    assert!(matches!(rig.session.phase, Phase::Live(_)));
    Ok(())
}


#[test]
fn a_secret_of_another_tenant_or_session_opens_nothing() -> TestResult {
    let store = remote_shell::claim_model::SecretStore::default();
    crate::support::keep(&store, "globex", SESSION, NOW)?;
    crate::support::keep(&store, TENANT, OTHER_SESSION, NOW)?;
    let mut session = start(identity(), NOW);
    let step = on_nats(&mut session, &store, NOW, &plain(&[KIND_ATTACHED]));
    assert_eq!(closed_with(&step)?, CloseReason::SecretExpired);
    assert_eq!(pending_count(&store), TWO);
    Ok(())
}


#[test]
fn a_frame_sealed_for_another_session_or_agent_is_refused() -> TestResult {
    let (mut rig, _first) = live()?;
    let mut other = agent_channel(OTHER_SESSION)?;
    let replay = crate::support::from_agent(&mut other, &Outgoing::Tick)?;
    let step = on_nats(&mut rig.session, &rig.store, NOW, &plain(&replay));
    assert_eq!(closed_with(&step)?, CloseReason::FrameError);
    let (mut again, _opening) = live()?;
    let mut foreign = open_channel(new_shell_secret(fill)?, Role::Agent, TENANT, "pc-9", SESSION)?;
    let forged = crate::support::from_agent(&mut foreign, &Outgoing::Tick)?;
    assert_eq!(
        closed_with(&on_nats(&mut again.session, &again.store, NOW, &plain(&forged)))?,
        CloseReason::FrameError
    );
    Ok(())
}


#[test]
fn a_frame_reflected_back_on_shell_out_is_refused() -> TestResult {
    let (mut rig, first) = live()?;
    let mut reflected = vec![KIND_FRAME];
    reflected.extend_from_slice(only_publish(&first)?.get(1..).ok_or("short")?);
    let step = on_nats(&mut rig.session, &rig.store, NOW, &plain(&reflected));
    assert_eq!(closed_with(&step)?, CloseReason::FrameError);
    Ok(())
}


#[test]
fn ticks_and_output_never_refresh_the_idle_timer() -> TestResult {
    let policy = validate_policy(
        &ShellPolicy {
            idle_timeout_seconds: IDLE,
            ..ShellPolicy::default()
        },
        "frames-policy",
    )?;
    let (mut rig, _first) = live()?;
    let tick = deliver(&mut rig, NOW, &Outgoing::Tick)?;
    let data = deliver(&mut rig, NOW, &Outgoing::Data(b"x"))?;
    let tick_event = event_of(single_item(&tick)?);
    let data_event = event_of(single_item(&data)?);
    assert_eq!(tick_event, Some(SessionEvent::Tick));
    assert_eq!(data_event, Some(SessionEvent::Output));
    assert_eq!(event_of(&AgentItem::Attached), None);
    let origin = i64::try_from(NOW)?;
    let open_state = SessionState::Open {
        opened_at: origin,
        last_activity: origin,
    };
    let halfway = session_step(&policy, open_state, tick_event.ok_or("no event")?, origin + HALF_IDLE);
    let late = session_step(&policy, halfway, data_event.ok_or("no event")?, origin + i64::try_from(IDLE)?);
    assert_eq!(late, SessionState::Closed(CloseReason::IdleTimeout));
    Ok(())
}


#[test]
fn a_resize_cannot_come_from_the_agent() -> TestResult {
    assert!(item_of(Message::Resize { cols: 1, rows: 1 }).is_err());
    assert!(matches!(item_of(Message::Tick), Ok(AgentItem::Tick)));
    Ok(())
}


#[test]
fn a_close_before_the_attach_closes_with_the_given_reason_and_publishes_nothing() -> TestResult {
    let mut session = start(identity(), NOW);
    let step = on_browser(&mut session, NOW, BrowserItem::Close(CloseReason::UserClose));
    assert_eq!(closed_with(&step)?, CloseReason::UserClose);
    assert!(step.publish.is_empty());
    Ok(())
}
