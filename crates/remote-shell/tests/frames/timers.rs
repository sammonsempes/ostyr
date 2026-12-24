use crate::support::{clock, closed_with, deliver, live, only_publish, opened, plain, receipt, settled, Rig, NOW, TWO};
use crate::types::{TestError, TestResult};
use agent_command::shell_frame::{Message, Outgoing};
use remote_shell::frames::{on_browser, on_nats};
use remote_shell::frames_model::{BrowserItem, KIND_END, TICK_DEAD_SECONDS, TICK_SECONDS};
use remote_shell::session::CloseReason;


const JUST_BEFORE_DEAD: u64 = TICK_DEAD_SECONDS - 1;


const LATE_TICK: u64 = 40;


/// The ticks sent up to `until`, each taken by the gateway at once.
fn ticks_until(rig: &mut Rig, until: u64) -> Result<usize, TestError> {
    (1..=until).try_fold(usize::MIN, |count, now| {
        let step = clock(rig, NOW + now);
        step.publish.iter().for_each(|_tick| assert!(receipt(rig, NOW + now).closed.is_none()));
        Ok(count + usize::from(!step.publish.is_empty()))
    })
}


#[test]
fn a_tick_goes_out_every_interval_when_nothing_was_sent() -> TestResult {
    let (mut rig, first) = live()?;
    assert!(matches!(opened(&mut rig.agent, only_publish(&first)?)?, Message::Tick));
    assert!(clock(&mut rig, NOW + TICK_SECONDS - 1).publish.is_empty());
    let tick = clock(&mut rig, NOW + TICK_SECONDS);
    assert!(matches!(opened(&mut rig.agent, only_publish(&tick)?)?, Message::Tick));
    assert!(clock(&mut rig, NOW + TICK_SECONDS + 1).publish.is_empty());
    Ok(())
}


#[test]
fn a_send_postpones_the_tick() -> TestResult {
    let (mut rig, _first) = live()?;
    on_browser(&mut rig.session, NOW + TICK_SECONDS - 1, BrowserItem::Data(b"x"));
    assert!(clock(&mut rig, NOW + TICK_SECONDS).publish.is_empty());
    assert_eq!(clock(&mut rig, NOW + TICK_SECONDS - 1 + TICK_SECONDS).publish.len(), 1);
    Ok(())
}


#[test]
fn the_channel_is_dead_after_the_dead_interval_without_a_valid_frame() -> TestResult {
    let mut rig = settled()?;
    assert!(ticks_until(&mut rig, JUST_BEFORE_DEAD)? >= TWO);
    let step = clock(&mut rig, NOW + TICK_DEAD_SECONDS);
    assert_eq!(closed_with(&step)?, CloseReason::ChannelDead);
    assert!(step.publish.is_empty());
    Ok(())
}


#[test]
fn a_valid_tick_or_data_frame_resets_the_dead_timer() -> TestResult {
    let mut rig = settled()?;
    assert!(deliver(&mut rig, NOW + LATE_TICK, &Outgoing::Tick)?.closed.is_none());
    assert_eq!(clock(&mut rig, NOW + TICK_DEAD_SECONDS).publish.len(), 1);
    assert!(receipt(&mut rig, NOW + TICK_DEAD_SECONDS).closed.is_none());
    assert!(deliver(&mut rig, NOW + TICK_DEAD_SECONDS + LATE_TICK, &Outgoing::Data(b"x"))?
        .closed
        .is_none());
    assert!(clock(&mut rig, NOW + TICK_DEAD_SECONDS + TICK_DEAD_SECONDS).closed.is_none());
    Ok(())
}


#[test]
fn an_unauthenticated_gateway_end_does_not_reset_the_dead_timer() -> TestResult {
    let mut rig = settled()?;
    let message = [KIND_END, 1];
    assert!(on_nats(&mut rig.session, &rig.store, NOW + JUST_BEFORE_DEAD, &plain(&message))
        .closed
        .is_none());
    let step = clock(&mut rig, NOW + TICK_DEAD_SECONDS);
    assert_eq!(closed_with(&step)?, CloseReason::ChannelDead);
    Ok(())
}


const GATEWAY_END_AT: u64 = 12;


#[test]
fn no_tick_goes_out_during_the_gateway_end_grace() -> TestResult {
    let (mut rig, _first) = live()?;
    let message = [KIND_END, 1];
    assert!(on_nats(&mut rig.session, &rig.store, NOW + GATEWAY_END_AT, &plain(&message))
        .closed
        .is_none());
    assert!(clock(&mut rig, NOW + TICK_SECONDS).publish.is_empty());
    Ok(())
}
