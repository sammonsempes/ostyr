use crate::support::{clock, closed_with, deliver, is_quiet, live, plain, receipt, settled, waiting, Rig, COLS, NOW, ROWS, TWO};
use crate::types::{TestError, TestResult};
use agent_command::shell_frame::Outgoing;
use remote_shell::frames::{classify, on_browser, on_nats, takes_input};
use remote_shell::frames_model::{
    BrowserItem, Inbound, Phase, Step, END_WAIT_SECONDS, INPUT_WINDOW, KIND_TAKEN, MAX_BROWSER_MESSAGE_BYTES, TAKEN_DEAD_SECONDS, TICK_SECONDS,
};
use remote_shell::session::CloseReason;


/// The rules of the task, written out: a changed constant fails here.
const DEAD_AFTER: u64 = 30;


const WINDOW: usize = 4;


const AN_HOUR: u64 = 3_600;


const FIVE_MINUTES: u64 = 300;


/// The window's messages are three keys after the first tick.
const KEYS_IN_THE_WINDOW: usize = WINDOW - 1;


/// Three messages, one item cut in two, one end.
const WORST_BURST: usize = 6;


fn untaken(rig: &Rig) -> Result<usize, TestError> {
    match &rig.session.phase {
        Phase::Live(live) => Ok(live.untaken),
        Phase::Waiting { .. } | Phase::Closed => Err("not live".into()),
    }
}


fn typed(rig: &mut Rig, now: u64) -> Step {
    on_browser(&mut rig.session, now, BrowserItem::Data(b"k"))
}


/// The agent's own ticks keep the channel alive, so only the receipts are missing.
fn quiet_second(rig: &mut Rig, now: u64) -> Result<Step, TestError> {
    assert!(deliver(rig, now, &Outgoing::Tick)?.closed.is_none());
    Ok(clock(rig, now))
}


#[test]
fn the_receipt_is_one_byte_and_nothing_else() -> TestResult {
    assert_eq!(classify(&plain(&[KIND_TAKEN])), Inbound::Taken);
    assert_eq!(classify(&plain(&[KIND_TAKEN, 0])), Inbound::Bad);
    Ok(())
}


#[test]
fn every_message_sent_is_counted() -> TestResult {
    let (mut rig, first) = live()?;
    assert_eq!((first.publish.len(), untaken(&rig)?), (1, 1));
    let mut rig_of_kinds = settled()?;
    assert_eq!(typed(&mut rig_of_kinds, NOW).publish.len(), 1);
    assert_eq!(untaken(&rig_of_kinds)?, 1);
    let large = vec![1; MAX_BROWSER_MESSAGE_BYTES];
    assert_eq!(on_browser(&mut rig_of_kinds.session, NOW, BrowserItem::Data(&large)).publish.len(), TWO);
    assert_eq!(untaken(&rig_of_kinds)?, 1 + TWO);
    on_browser(&mut rig_of_kinds.session, NOW, BrowserItem::Resize { cols: COLS, rows: ROWS });
    assert_eq!(untaken(&rig_of_kinds)?, TWO + TWO);
    assert_eq!(on_browser(&mut rig_of_kinds.session, NOW, BrowserItem::Data(b"")).refused, 1);
    assert_eq!(untaken(&rig_of_kinds)?, TWO + TWO);
    assert_eq!(clock(&mut rig, NOW + TICK_SECONDS).publish.len(), 1);
    assert_eq!(untaken(&rig)?, TWO);
    assert_eq!(
        on_browser(&mut rig.session, NOW + TICK_SECONDS, BrowserItem::Close(CloseReason::UserClose))
            .publish
            .len(),
        1
    );
    assert_eq!(untaken(&rig)?, TWO + 1);
    (0..=TWO).for_each(|_| assert!(is_quiet(&receipt(&mut rig, NOW + TICK_SECONDS))));
    assert_eq!(untaken(&rig)?, 0);
    Ok(())
}


#[test]
fn the_window_closes_on_the_fourth_message_and_one_receipt_opens_it() -> TestResult {
    assert_eq!(INPUT_WINDOW, WINDOW);
    let mut before = waiting()?;
    assert!(!takes_input(&before.session));
    assert!(before.session.identity.tenant == crate::support::TENANT);
    let (mut rig, _first) = live()?;
    (0..KEYS_IN_THE_WINDOW).for_each(|_| {
        assert!(takes_input(&rig.session));
        typed(&mut rig, NOW);
    });
    assert!(!takes_input(&rig.session));
    receipt(&mut rig, NOW);
    assert!(takes_input(&rig.session));
    typed(&mut rig, NOW);
    assert!(!takes_input(&rig.session));
    assert_eq!(closed_with(&receipt(&mut before, NOW))?, CloseReason::FrameError);
    assert!(!takes_input(&before.session));
    Ok(())
}


/// The most that may ever wait: the window is one short of closed, then an item of two frames, then the end; the ticks stop at the window.
#[test]
fn the_worst_burst_is_six_messages() -> TestResult {
    let mut rig = settled()?;
    (0..KEYS_IN_THE_WINDOW).for_each(|_| assert_eq!(typed(&mut rig, NOW).publish.len(), 1));
    assert!(takes_input(&rig.session));
    let large = vec![1; MAX_BROWSER_MESSAGE_BYTES];
    on_browser(&mut rig.session, NOW, BrowserItem::Data(&large));
    assert!(clock(&mut rig, NOW + TICK_SECONDS).publish.is_empty());
    on_browser(&mut rig.session, NOW + TICK_SECONDS, BrowserItem::Close(CloseReason::UserClose));
    assert_eq!(untaken(&rig)?, WORST_BURST);
    Ok(())
}


#[test]
fn a_receipt_out_of_place_is_a_frame_error() -> TestResult {
    let mut nothing_sent = settled()?;
    assert_eq!(closed_with(&receipt(&mut nothing_sent, NOW))?, CloseReason::FrameError);
    assert!(is_quiet(&receipt(&mut nothing_sent, NOW)));
    let (mut with_payload, _first) = live()?;
    let step = on_nats(&mut with_payload.session, &with_payload.store, NOW, &plain(&[KIND_TAKEN, 1]));
    assert_eq!(closed_with(&step)?, CloseReason::FrameError);
    let mut unattached = waiting()?;
    assert_eq!(closed_with(&receipt(&mut unattached, NOW))?, CloseReason::FrameError);
    Ok(())
}


#[test]
fn a_missing_receipt_ends_the_session_at_30_seconds() -> TestResult {
    assert_eq!(TAKEN_DEAD_SECONDS, DEAD_AFTER);
    let mut rig = settled()?;
    let began = NOW + 1;
    typed(&mut rig, began);
    assert!(quiet_second(&mut rig, began + DEAD_AFTER - 1)?.closed.is_none());
    receipt(&mut rig, began + DEAD_AFTER - 1);
    assert_eq!(untaken(&rig)?, 1);
    let again = began + DEAD_AFTER - 1;
    assert!(quiet_second(&mut rig, again + DEAD_AFTER - 1)?.closed.is_none());
    let step = quiet_second(&mut rig, again + DEAD_AFTER)?;
    assert_eq!(closed_with(&step)?, CloseReason::ChannelDead);
    assert!(step.publish.is_empty());
    Ok(())
}


#[test]
fn a_session_that_owes_nothing_waits_for_no_receipt() -> TestResult {
    let mut rig = settled()?;
    (1..=AN_HOUR).try_for_each(|second| {
        let step = quiet_second(&mut rig, NOW + second)?;
        assert!(step.closed.is_none(), "closed after {second} s");
        step.publish.iter().for_each(|_tick| assert!(is_quiet(&receipt(&mut rig, NOW + second))));
        Ok::<(), TestError>(())
    })?;
    let late = NOW + AN_HOUR + 1;
    typed(&mut rig, late);
    assert!(quiet_second(&mut rig, late + DEAD_AFTER - 1)?.closed.is_none());

    let mut skipped = settled()?;
    let step = quiet_second(&mut skipped, NOW + DEAD_AFTER)?;
    assert!(
        step.closed.is_none(),
        "a clock that skips the whole wait ends nothing when nothing is owed"
    );
    assert_eq!(step.publish.len(), 1);
    Ok(())
}


/// The second message does not restart the wait of the first.
#[test]
fn a_message_sent_while_one_is_owed_does_not_restart_the_wait() -> TestResult {
    let mut rig = settled()?;
    typed(&mut rig, NOW);
    typed(&mut rig, NOW + DEAD_AFTER - 1);
    assert_eq!(closed_with(&quiet_second(&mut rig, NOW + DEAD_AFTER)?)?, CloseReason::ChannelDead);
    Ok(())
}


/// The receipts come 29 s apart, so the session lives: with the window closed it still sends no tick, however long that lasts.
#[test]
fn a_closed_window_sends_no_tick() -> TestResult {
    let (mut rig, _first) = live()?;
    let mut sent = 1;
    (0..KEYS_IN_THE_WINDOW).for_each(|_| sent += typed(&mut rig, NOW).publish.len());
    assert_eq!(sent, WINDOW);
    (1..=FIVE_MINUTES).try_for_each(|second| {
        let now = NOW + second;
        if second % (DEAD_AFTER - 1) == 0 {
            assert!(is_quiet(&receipt(&mut rig, now)));
            assert!(takes_input(&rig.session));
            assert_eq!(typed(&mut rig, now).publish.len(), 1);
        }
        let step = quiet_second(&mut rig, now)?;
        assert!(step.closed.is_none(), "closed after {second} s");
        assert!(step.publish.is_empty(), "a tick after {second} s");
        assert_eq!(untaken(&rig)?, WINDOW);
        Ok::<(), TestError>(())
    })
}


/// The awaited end is read before the missing receipt.
#[test]
fn an_awaited_end_is_named_before_a_missing_receipt() -> TestResult {
    let mut rig = settled()?;
    typed(&mut rig, NOW);
    let closed_at = NOW + DEAD_AFTER - END_WAIT_SECONDS;
    assert!(deliver(&mut rig, closed_at, &Outgoing::Tick)?.closed.is_none());
    on_browser(&mut rig.session, closed_at, BrowserItem::Close(CloseReason::UserClose));
    assert_eq!(closed_with(&clock(&mut rig, NOW + DEAD_AFTER))?, CloseReason::UnauthenticatedEnd);
    Ok(())
}
