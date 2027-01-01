use crate::app::{epoch_seconds, keys_text, signed_by, signed_until, KEY_ID, KEY_SEED};
use crate::harness::{bounded, scoped_logging, TEST_VERSION};
use crate::key_records::{all_told, other_keys, replace, row, sha256};
use crate::plan::{bare_executors, plan_of, Parts};
use crate::site::{
    append_lines, beats, close, dials, inline_spawn, kept, received, run, seconds, set, site, steps, turns, until, wide, Answer, Site,
};
use crate::spool_refused::captured_log;
use crate::types::{Ended, TestResult};
use agent_channel::client::{connect_channel, heartbeat, open_event_stream, open_pending};
use agent_channel::error::{AppError, ChannelError};
use agent_channel::gate::{gate_open, hold_events, urgent, urgent_delay, EventGate, MAX_URGENT_RETRIES, URGENT_JITTER_MILLIS, URGENT_PAUSE_MILLIS};
use agent_channel::model::{ChannelSettings, ClientTlsPaths, Executors, MAX_RECONNECT_ATTEMPTS, SUBSCRIBE_STREAM_SECONDS};
use agent_channel::proto::EventBatch;
use agent_channel::relay::{hold_internal, is_held, is_rate_refusal};
use agent_channel::session::{
    deliver_claims, drop_idle, keep_beating, lane_dialer, run_end, EventLane, RunPlan, CLAIM_PAUSE_SECONDS, EVENTS_IDLE_SECONDS, HEARTBEAT_SECONDS,
    MAX_BEATS_PER_SESSION, MAX_CLAIMS_PER_RUN, ORDER_WAIT_SECONDS, RUN_MAX_SECONDS,
};
use agent_channel::spool::{claim_spool, suffixed, MAX_SPOOL_BATCHES, SENDING_SUFFIX};
use agent_channel::tls::client_config;
use agent_channel::types::DialFn;
use futures_util::future::try_join;
use futures_util::{stream, FutureExt};
use std::future::Future;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tokio::sync::{watch, Notify};
use tokio::time::{timeout, Instant};
use tonic::transport::Channel;
use tonic::Status;


const LARGE_LINE: usize = 1_000_000;


const LARGE_LINES: u64 = 5;


const WITHIN: Duration = Duration::from_secs(5);


const LINE_AT: u64 = 12;


const TEN: u64 = 10;


const CUT_AT: u64 = 20;


const ORDER_AT: u64 = 40;


const TWO: usize = 2;


const THREE: usize = 3;


const FOUR: usize = 4;


const TWO_AND_A_HALF: usize = 2_500;


const WINDOW_BUDGET: u32 = 200;


const TEN_MINUTES: u64 = 600;


const LONGEST_GAP: u64 = 35;


const REFUSALS: u32 = 3;


/// The reload is audited before the keys are swapped, so the first orders of the new key can come too early.
const MAX_NEW_KEY_ORDERS: u64 = 50;


const EXECUTED: u32 = 2;


const MAX_IDLE_STEPS: u64 = RUN_MAX_SECONDS;


const SHORT_STEP: Duration = Duration::from_millis(50);


const MAX_SHORT_STEPS: u64 = 600;


/// Lets the run ask for its orders with the clock stopped, does the script, then steps the clock until the run ended; gives the second it ended.
async fn ended_after(
    site: &Site,
    executors: &Executors<'_>,
    script: impl Future<Output = TestResult>,
) -> Result<(Ended, u64), Box<dyn std::error::Error>> {
    let started = Instant::now();
    let over = Mutex::new(None);
    let agent = async {
        let ended = run(site, executors).await;
        *kept(&over) = Some(started.elapsed().as_secs());
        Ok(ended)
    };
    let asked = site.desk.asked.load(Ordering::SeqCst);
    let steps = async {
        until("the request for the orders", || site.desk.asked.load(Ordering::SeqCst) > asked).await?;
        turns().await?;
        script.await?;
        let mut stepped = 0;
        while kept(&over).is_none() && stepped < RUN_MAX_SECONDS * TEN {
            seconds(1).await?;
            stepped += 1;
        }
        TestResult::Ok(())
    };
    let (ended, ()) = bounded(try_join(agent, steps)).await??;
    let at = kept(&over).ok_or("the run never ended")?;
    Ok((ended, at))
}


async fn nothing() -> TestResult {
    Ok(())
}


fn sending(site: &Site) -> std::path::PathBuf {
    suffixed(&site.agent.spool_file, SENDING_SUFFIX)
}


fn numbers(last: u64) -> Vec<u64> {
    (1..=last).collect()
}


async fn channel_to(site: &Site) -> Result<Channel, Box<dyn std::error::Error>> {
    let config = client_config(&ClientTlsPaths {
        certificate: site.agent.certificate.clone(),
        key: site.agent.key.clone(),
        platform_ca: site.agent.platform_ca.clone(),
    })?;
    Ok(connect_channel(site.front.address, config, &site.agent.server_name).await?)
}


#[test]
fn the_figures_of_a_run_agree_with_each_other_and_with_both_agents() -> TestResult {
    assert_eq!(u64::from(ORDER_WAIT_SECONDS), SUBSCRIBE_STREAM_SECONDS);
    let at_two_hundred = RUN_MAX_SECONDS * u64::from(WINDOW_BUDGET) / u64::try_from(MAX_SPOOL_BATCHES)?;
    assert_eq!(u64::from(MAX_CLAIMS_PER_RUN), RUN_MAX_SECONDS / CLAIM_PAUSE_SECONDS + at_two_hundred);
    let expected = format!("pub const AGENT_CYCLE_SECONDS: u64 = {CLAIM_PAUSE_SECONDS};");
    for source in ["../agent-linux/src/app.rs", "../agent-windows/src/session.rs"] {
        let text = std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(source))?;
        assert!(text.contains(&expected), "{source}");
    }
    Ok(())
}


#[tokio::test]
async fn an_agent_with_nothing_to_do_keeps_one_connection_and_beats_every_thirty_seconds() -> TestResult {
    let _logging = scoped_logging();
    let site = site(wide(), true).await?;
    let healthy = Notify::new();
    let executors = Executors {
        healthy: Some(&healthy),
        ..bare_executors()
    };
    let script = async {
        until("the order stream", || site.desk.subscriptions.load(Ordering::SeqCst) == 1).await?;
        assert!(healthy.notified().now_or_never().is_some());
        assert_eq!(beats(&site), vec![0]);
        seconds(HEARTBEAT_SECONDS + 1).await?;
        assert_eq!(beats(&site), vec![0, HEARTBEAT_SECONDS]);
        Ok(())
    };
    let (ended, at) = ended_after(&site, &executors, script).await?;
    assert!(ended.is_ok());
    assert!((SUBSCRIBE_STREAM_SECONDS..=SUBSCRIBE_STREAM_SECONDS + 1).contains(&at), "{at}");
    assert_eq!((dials(&site), site.desk.subscriptions.load(Ordering::SeqCst)), (1, 1));
    assert!(!is_held(&site.hold));
    close(site).await
}


#[tokio::test]
async fn a_line_written_during_a_run_goes_at_the_next_claim_and_the_events_keep_their_connection() -> TestResult {
    let _logging = scoped_logging();
    let site = site(wide(), true).await?;
    let script = async {
        seconds(LINE_AT).await?;
        assert_eq!((received(&site).len(), dials(&site)), (0, 1));
        append_lines(&site.agent.spool_file, 1)?;
        seconds(CLAIM_PAUSE_SECONDS + 1).await?;
        assert_eq!((received(&site), dials(&site)), (numbers(1), TWO));
        assert!(!sending(&site).exists());
        append_lines(&site.agent.spool_file, 1)?;
        seconds(CLAIM_PAUSE_SECONDS + 1).await?;
        assert_eq!((received(&site), dials(&site)), (numbers(TWO as u64), TWO));
        assert_eq!(site.desk.subscriptions.load(Ordering::SeqCst), 1);
        Ok(())
    };
    let (ended, _at) = ended_after(&site, &bare_executors(), script).await?;
    assert_eq!(ended?.acknowledged, numbers(TWO as u64));
    close(site).await
}


#[tokio::test]
async fn a_backlog_is_claimed_without_a_pause_until_a_claim_is_not_full() -> TestResult {
    let _logging = scoped_logging();
    let site = site(wide(), true).await?;
    append_lines(&site.agent.spool_file, TWO_AND_A_HALF)?;
    *kept(&site.desk.line_at) = Some((TWO_AND_A_HALF, site.agent.spool_file.clone()));
    let script = async {
        until("the whole backlog, the clock stopped", || received(&site).len() >= TWO_AND_A_HALF).await?;
        assert!(kept(&site.desk.received).iter().all(|(_sequence, at)| *at == 0));
        seconds(1).await?;
        assert_eq!(received(&site).len(), TWO_AND_A_HALF);
        seconds(CLAIM_PAUSE_SECONDS).await?;
        assert_eq!(received(&site), numbers(TWO_AND_A_HALF as u64 + 1));
        Ok(())
    };
    let (ended, _at) = ended_after(&site, &bare_executors(), script).await?;
    assert_eq!(ended?.acknowledged.len(), TWO_AND_A_HALF + 1);
    close(site).await
}


#[tokio::test]
async fn lines_without_end_stop_at_the_bound_of_claims_and_the_run_ends() -> TestResult {
    let _logging = scoped_logging();
    let site = site(wide(), true).await?;
    append_lines(&site.agent.spool_file, MAX_SPOOL_BATCHES)?;
    *kept(&site.desk.endless_lines) = Some(site.agent.spool_file.clone());
    let all = MAX_SPOOL_BATCHES * usize::try_from(MAX_CLAIMS_PER_RUN)?;
    let (ended, at) = ended_after(&site, &bare_executors(), nothing()).await?;
    assert_eq!((ended?.acknowledged.len(), received(&site).len()), (all, all));
    assert!(at < SUBSCRIBE_STREAM_SECONDS, "{at}");
    assert_eq!(dials(&site), TWO);
    close(site).await
}


#[tokio::test]
async fn a_cut_connection_is_dialled_once_more_and_the_lines_go_again_with_the_same_numbers() -> TestResult {
    let _logging = scoped_logging();
    let site = site(wide(), true).await?;
    append_lines(&site.agent.spool_file, THREE)?;
    site.desk.sink_open.send_replace(false);
    let script = async {
        seconds(CUT_AT).await?;
        assert_eq!((received(&site), dials(&site)), (vec![1], TWO));
        site.front.cut.send_modify(|cuts| *cuts += 1);
        turns().await?;
        site.desk.sink_open.send_replace(true);
        seconds(TEN).await?;
        assert_eq!(
            dials(&site),
            FOUR,
            "{:?} asked {:?} beats {:?}",
            received(&site),
            site.desk.asked,
            beats(&site)
        );
        let sent = received(&site);
        assert!(sent.len() > THREE && sent.ends_with(&numbers(THREE as u64)), "{sent:?}");
        assert!(!sending(&site).exists());
        Ok(())
    };
    let (ended, _at) = ended_after(&site, &bare_executors(), script).await?;
    assert_eq!(ended?.acknowledged, numbers(THREE as u64));
    assert!(!is_held(&site.hold));
    close(site).await
}


#[tokio::test]
async fn a_heartbeat_that_fails_ends_the_run_and_holds_the_endpoint_down() -> TestResult {
    let _logging = scoped_logging();
    let site = site(wide(), true).await?;
    let script = async {
        seconds(1).await?;
        set(&site.desk.beat_answer, Answer::Failed);
        Ok(())
    };
    let (ended, at) = ended_after(&site, &bare_executors(), script).await?;
    assert!(matches!(ended, Err(AppError::Channel(ChannelError::EndpointLost))));
    assert_eq!((at, dials(&site)), (HEARTBEAT_SECONDS, 1));
    assert!(is_held(&site.hold));
    close(site).await
}


#[tokio::test]
async fn a_heartbeat_that_is_never_answered_ends_the_run_at_its_deadline() -> TestResult {
    let _logging = scoped_logging();
    let mut site = site(wide(), true).await?;
    set(&site.desk.subscribe_answer, Answer::Real);
    site.agent.relays = Vec::new();
    let order_stream_never_ends = async {
        seconds(1).await?;
        set(&site.desk.beat_answer, Answer::Silent);
        Ok(())
    };
    let (ended, at) = ended_after(&site, &bare_executors(), order_stream_never_ends).await?;
    assert!(at >= HEARTBEAT_SECONDS + CUT_AT, "{at}");
    assert!(at <= SUBSCRIBE_STREAM_SECONDS + 1, "{at}");
    assert_eq!(site.desk.subscriptions.load(Ordering::SeqCst), 1);
    drop(ended);
    close(site).await
}


#[tokio::test]
async fn a_heartbeat_refused_on_rate_is_sent_again_each_second_while_the_events_wait() -> TestResult {
    let _logging = scoped_logging();
    let site = site(wide(), true).await?;
    let script = async {
        seconds(HEARTBEAT_SECONDS - 1).await?;
        set(&site.desk.beat_answer, Answer::RefusedOnRate);
        seconds(TWO as u64).await?;
        let refused = beats(&site).len();
        assert!(refused > 1);
        append_lines(&site.agent.spool_file, 1)?;
        seconds(TEN).await?;
        let tries = beats(&site).len() - refused;
        assert!((FOUR..=usize::try_from(TEN)?).contains(&tries), "{tries}");
        assert!(received(&site).is_empty());
        set(&site.desk.beat_answer, Answer::Real);
        seconds(TWO as u64).await?;
        assert_eq!(received(&site), vec![1]);
        Ok(())
    };
    let (ended, _at) = ended_after(&site, &bare_executors(), script).await?;
    assert!(ended.is_ok());
    assert!(!is_held(&site.hold));
    close(site).await
}


#[tokio::test]
async fn a_periodic_heartbeat_refused_on_rate_is_sent_again_and_answered_before_the_next_one() -> TestResult {
    let _logging = scoped_logging();
    let site = site(wide(), true).await?;
    let script = async {
        seconds(HEARTBEAT_SECONDS - 1).await?;
        set(&site.desk.beat_answer, Answer::RefusedOnRate);
        let mut stepped = 0;
        while beats(&site).len() < TWO && stepped < MAX_SHORT_STEPS {
            steps(1, SHORT_STEP).await?;
            stepped += 1;
        }
        set(&site.desk.beat_answer, Answer::Real);
        assert_eq!(kept(&site.desk.answered).len(), 1);
        seconds(TWO as u64).await?;
        assert_eq!((beats(&site).len(), kept(&site.desk.answered).len()), (THREE, TWO));
        Ok(())
    };
    let (ended, _at) = ended_after(&site, &bare_executors(), script).await?;
    assert!(ended.is_ok());
    close(site).await
}


#[tokio::test]
async fn a_heartbeat_refused_on_rate_to_the_end_of_its_tries_trips_nothing() -> TestResult {
    let _logging = scoped_logging();
    let site = site(wide(), true).await?;
    let script = async {
        set(&site.desk.beat_answer, Answer::RefusedOnRate);
        seconds(HEARTBEAT_SECONDS - 1).await?;
        let tries = TWO + usize::try_from(MAX_URGENT_RETRIES)?;
        let mut stepped = 0;
        while beats(&site).len() < tries && stepped < MAX_SHORT_STEPS {
            steps(1, SHORT_STEP).await?;
            stepped += 1;
        }
        assert_eq!(beats(&site).len(), tries);
        Ok(())
    };
    let (ended, at) = ended_after(&site, &bare_executors(), script).await?;
    assert!(ended.is_ok());
    assert!(at >= SUBSCRIBE_STREAM_SECONDS);
    assert!(!is_held(&site.hold));
    close(site).await
}


/// Starts a run whose first claim is held by the sink, does `cut` at `CUT_AT`, and gives how the run ended and when.
async fn cut_during_a_delivery(site: &Site, executors: &Executors<'_>, cut: impl FnOnce()) -> Result<(Ended, u64), Box<dyn std::error::Error>> {
    append_lines(&site.agent.spool_file, TWO)?;
    site.desk.sink_open.send_replace(false);
    let script = async {
        seconds(CUT_AT).await?;
        assert_eq!(received(site), vec![1]);
        cut();
        Ok(())
    };
    ended_after(site, executors, script).await
}


#[tokio::test]
async fn a_restart_cuts_a_delivery_at_once_and_keeps_the_claim() -> TestResult {
    let _logging = scoped_logging();
    let site = site(wide(), true).await?;
    let restart = Notify::new();
    let executors = Executors {
        restart: Some(&restart),
        ..bare_executors()
    };
    let (ended, at) = cut_during_a_delivery(&site, &executors, || restart.notify_one()).await?;
    let outcome = ended?;
    assert_eq!((outcome.event_failures, outcome.acknowledged.len()), (1, 0));
    assert!(at <= CUT_AT + 1, "{at}");
    assert!(sending(&site).exists());
    assert!(!is_held(&site.hold));
    site.desk.sink_open.send_replace(true);
    let (again, _at) = ended_after(&site, &executors, nothing()).await?;
    assert_eq!(again?.acknowledged, numbers(TWO as u64));
    close(site).await
}


#[tokio::test]
async fn a_restart_during_the_wait_ends_the_run_at_once_and_starts_no_claim() -> TestResult {
    let _logging = scoped_logging();
    let site = site(wide(), true).await?;
    let restart = Notify::new();
    let executors = Executors {
        restart: Some(&restart),
        ..bare_executors()
    };
    let script = async {
        seconds(CUT_AT + 1).await?;
        append_lines(&site.agent.spool_file, 1)?;
        restart.notify_one();
        Ok(())
    };
    let (ended, at) = ended_after(&site, &executors, script).await?;
    assert!(ended.is_ok());
    assert!(at <= CUT_AT + TWO as u64, "{at}");
    assert!(received(&site).is_empty() && site.agent.spool_file.exists() && !sending(&site).exists());
    close(site).await
}


#[tokio::test]
async fn a_trip_cuts_a_delivery_at_once_and_keeps_the_claim() -> TestResult {
    let _logging = scoped_logging();
    let site = site(wide(), true).await?;
    let failing = || set(&site.desk.beat_answer, Answer::Failed);
    let (ended, at) = cut_during_a_delivery(&site, &bare_executors(), failing).await?;
    assert!(matches!(ended, Err(AppError::Channel(ChannelError::EndpointLost))));
    assert_eq!(at, HEARTBEAT_SECONDS);
    assert!(sending(&site).exists());
    close(site).await
}


/// The internal endpoint is held down until `CUT_AT` and does not answer, so the front is the relay of the run.
async fn relayed(site: &mut Site) -> TestResult {
    site.agent.relays = vec![site.agent.server.clone()];
    site.agent.server = "127.0.0.1:1".to_owned();
    hold_internal(&site.hold);
    *kept(&site.hold.until) = Instant::now() + Duration::from_secs(CUT_AT);
    Ok(())
}


#[tokio::test]
async fn the_cut_of_a_relay_ends_the_run_during_the_wait_and_starts_no_claim() -> TestResult {
    let _logging = scoped_logging();
    let mut site = site(wide(), true).await?;
    relayed(&mut site).await?;
    let script = async {
        seconds(CUT_AT - TWO as u64).await?;
        append_lines(&site.agent.spool_file, 1)?;
        Ok(())
    };
    let (ended, at) = ended_after(&site, &bare_executors(), script).await?;
    let outcome = ended?;
    assert_eq!((outcome.relay_runs, outcome.internal_runs), (1, 0));
    assert!((CUT_AT..=CUT_AT + 1).contains(&at), "{at}");
    close(site).await
}


#[tokio::test]
async fn the_cut_of_a_relay_lets_the_delivery_in_flight_end() -> TestResult {
    let _logging = scoped_logging();
    let mut site = site(wide(), true).await?;
    relayed(&mut site).await?;
    append_lines(&site.agent.spool_file, TWO)?;
    site.desk.sink_open.send_replace(false);
    let script = async {
        seconds(CUT_AT + CLAIM_PAUSE_SECONDS).await?;
        append_lines(&site.agent.spool_file, 1)?;
        site.desk.sink_open.send_replace(true);
        Ok(())
    };
    let (ended, at) = ended_after(&site, &bare_executors(), script).await?;
    assert_eq!(ended?.acknowledged, numbers(TWO as u64));
    assert!((CUT_AT + CLAIM_PAUSE_SECONDS..=CUT_AT + CLAIM_PAUSE_SECONDS + 1).contains(&at), "{at}");
    assert_eq!(received(&site), numbers(TWO as u64));
    close(site).await
}


#[tokio::test]
async fn a_restart_after_the_orders_ended_still_cuts_the_delivery() -> TestResult {
    let _logging = scoped_logging();
    let site = site(wide(), false).await?;
    let restart = Notify::new();
    let executors = Executors {
        restart: Some(&restart),
        ..bare_executors()
    };
    let (ended, at) = cut_during_a_delivery(&site, &executors, || restart.notify_one()).await?;
    assert_eq!(ended?.event_failures, 1);
    assert!(at <= CUT_AT + 1, "{at}");
    assert!(sending(&site).exists());
    close(site).await
}


#[tokio::test]
async fn an_old_gateway_gets_one_claim_and_the_run_ends_at_once() -> TestResult {
    let _logging = scoped_logging();
    let site = site(wide(), false).await?;
    append_lines(&site.agent.spool_file, MAX_SPOOL_BATCHES + 1)?;
    site.desk.sink_open.send_replace(false);
    let script = async {
        until("the first line", || !received(&site).is_empty()).await?;
        turns().await?;
        site.desk.sink_open.send_replace(true);
        Ok(())
    };
    let (ended, at) = ended_after(&site, &bare_executors(), script).await?;
    assert_eq!(ended?.acknowledged.len(), MAX_SPOOL_BATCHES);
    assert!(at <= 1, "{at}");
    assert_eq!(
        (site.desk.subscriptions.load(Ordering::SeqCst), received(&site).len()),
        (1, MAX_SPOOL_BATCHES)
    );
    close(site).await
}


#[tokio::test]
async fn an_order_given_late_in_a_run_is_judged_and_reported_on_the_same_connection_even_when_the_report_is_refused_on_rate() -> TestResult {
    let _logging = scoped_logging();
    let site = site(wide(), true).await?;
    let script = async {
        seconds(ORDER_AT).await?;
        set(&site.desk.report_answer, Answer::RefusedOnRate);
        site.desk.orders.send_modify(|orders| orders.push(b"junk".to_vec()));
        append_lines(&site.agent.spool_file, 1)?;
        seconds(CLAIM_PAUSE_SECONDS + 1).await?;
        assert!(site.desk.reports.load(Ordering::SeqCst) >= u64::try_from(THREE)?);
        assert!(received(&site).is_empty());
        set(&site.desk.report_answer, Answer::Real);
        seconds(TWO as u64).await?;
        assert_eq!(received(&site), vec![1]);
        Ok(())
    };
    let (ended, _at) = ended_after(&site, &bare_executors(), script).await?;
    assert_eq!(ended?.run.refused, 1);
    assert_eq!((dials(&site), site.desk.subscriptions.load(Ordering::SeqCst)), (TWO, 1));
    close(site).await
}


#[tokio::test]
async fn a_subscription_refused_on_rate_is_asked_again_on_the_same_connection() -> TestResult {
    let _logging = scoped_logging();
    let site = site(wide(), true).await?;
    set(&site.desk.subscribe_answer, Answer::RefusedOnRate);
    let script = async {
        seconds(CLAIM_PAUSE_SECONDS).await?;
        set(&site.desk.subscribe_answer, Answer::Real);
        seconds(TWO as u64).await?;
        assert_eq!((dials(&site), site.desk.subscriptions.load(Ordering::SeqCst)), (1, 1));
        Ok(())
    };
    let (ended, _at) = ended_after(&site, &bare_executors(), script).await?;
    assert!(ended.is_ok());
    close(site).await
}


#[tokio::test]
async fn a_server_that_never_ends_the_stream_is_left_at_the_end_of_the_run() -> TestResult {
    let _logging = scoped_logging();
    let site = site(wide(), true).await?;
    let gate = EventGate::default();
    let never: Box<DialFn> = Box::new(|| Box::pin(std::future::pending()));
    let parts = Parts::default();
    let executors = bare_executors();
    let start = Instant::now();
    let plan = plan_of(&parts, &site.agent, &executors, (never.as_ref(), never.as_ref()), run_end(start, None));
    assert_eq!(plan.stop_at - start, Duration::from_secs(RUN_MAX_SECONDS));
    let cut = start + Duration::from_secs(CUT_AT);
    assert_eq!(run_end(start, Some(cut)), cut);
    assert_eq!(run_end(start, Some(start + Duration::from_secs(TEN_MINUTES))), plan.stop_at);
    let endless = async {
        let started = Instant::now();
        let verifier = crate::services::agent_verifier(site.agent.spool_file.parent().ok_or("no directory")?)?;
        let stop = Box::pin(tokio::time::sleep_until(plan.stop_at));
        let run = crate::site::orders_without_end(&site, &verifier, stop, &gate).await?;
        assert_eq!(run.refused, 0);
        assert_eq!(started.elapsed().as_secs(), RUN_MAX_SECONDS);
        TestResult::Ok(())
    };
    let (ended, stepped) = tokio::join!(endless, seconds(RUN_MAX_SECONDS + 1));
    ended?;
    stepped?;
    close(site).await
}


#[tokio::test]
async fn an_event_stream_that_is_never_read_blocks_its_own_connection_only() -> TestResult {
    let _logging = scoped_logging();
    let site = site(wide(), true).await?;
    set(&site.desk.events_answer, Answer::Silent);
    let shared = channel_to(&site).await?;
    let apart = channel_to(&site).await?;
    let batches: Vec<EventBatch> = numbers(LARGE_LINES)
        .into_iter()
        .map(|sequence| EventBatch {
            sequence,
            ecs_json: vec![b'x'; LARGE_LINE],
            ..EventBatch::default()
        })
        .collect();
    let unread = tokio::spawn(open_event_stream(shared.clone(), stream::iter(batches)));
    turns().await?;
    let asked = async {
        let same = timeout(WITHIN, heartbeat(shared, TEST_VERSION)).await.is_ok();
        let other = timeout(WITHIN, heartbeat(apart, TEST_VERSION)).await.is_ok_and(|beat| beat.is_ok());
        (same, other)
    };
    let (answered, stepped) = tokio::join!(asked, seconds(LINE_AT));
    stepped?;
    assert_eq!(answered, (false, true));
    unread.abort();
    close(site).await
}


#[tokio::test]
async fn a_server_that_stops_reading_the_events_still_gets_the_heartbeats_and_trips_nothing() -> TestResult {
    let _logging = scoped_logging();
    let site = site(wide(), true).await?;
    let line = format!("{{\"event\":\"{}\"}}\n", "x".repeat(LARGE_LINE));
    std::fs::write(&site.agent.spool_file, line.repeat(usize::try_from(LARGE_LINES)?))?;
    set(&site.desk.events_answer, Answer::Silent);
    let script = async {
        seconds(HEARTBEAT_SECONDS + 1).await?;
        assert_eq!(kept(&site.desk.answered).last(), Some(&HEARTBEAT_SECONDS));
        set(&site.desk.events_answer, Answer::Real);
        Ok(())
    };
    let (ended, _at) = ended_after(&site, &bare_executors(), script).await?;
    assert!(ended.is_ok());
    assert!(!is_held(&site.hold));
    close(site).await
}


#[tokio::test]
async fn a_flood_of_lines_never_keeps_the_machine_silent() -> TestResult {
    let _logging = scoped_logging();
    let limits = ChannelSettings {
        max_requests_per_window: WINDOW_BUDGET,
        ..wide()
    };
    let site = site(limits, true).await?;
    append_lines(&site.agent.spool_file, MAX_SPOOL_BATCHES)?;
    *kept(&site.desk.endless_lines) = Some(site.agent.spool_file.clone());
    let executors = bare_executors();
    let started = Instant::now();
    while started.elapsed() < Duration::from_secs(TEN_MINUTES) && beats(&site).len() < received(&site).len() + TEN_MINUTES as usize {
        let (ended, _at) = ended_after(&site, &executors, nothing()).await?;
        assert!(ended.is_ok(), "{ended:?}");
        seconds(CLAIM_PAUSE_SECONDS).await?;
    }
    let answered = kept(&site.desk.answered).clone();
    let longest = answered.iter().zip(answered.iter().skip(1)).map(|(one, next)| next - one).max();
    assert!(longest.is_some_and(|gap| gap <= LONGEST_GAP), "{answered:?}");
    assert!(answered.last().is_some_and(|last| *last >= TEN_MINUTES - LONGEST_GAP));
    assert!(received(&site).len() > MAX_SPOOL_BATCHES * usize::try_from(TEN)?);
    assert!(!is_held(&site.hold));
    close(site).await
}


#[tokio::test]
async fn the_endpoint_is_told_when_it_changes_and_not_at_each_run() -> TestResult {
    let _logging = scoped_logging();
    let mut site = site(wide(), false).await?;
    let (captured, _guard) = captured_log();
    let executors = bare_executors();
    let told = || String::from_utf8_lossy(&kept(&captured)).matches("agent endpoint selected").count();
    for _ in 0..THREE {
        ended_after(&site, &executors, nothing()).await?.0?;
    }
    assert_eq!(told(), 1);
    let internal = site.agent.server.clone();
    relayed(&mut site).await?;
    ended_after(&site, &executors, nothing()).await?.0?;
    assert_eq!(told(), TWO);
    site.agent.server = internal;
    site.agent.relays = Vec::new();
    ended_after(&site, &executors, nothing()).await?.0?;
    assert_eq!(told(), THREE);
    close(site).await
}


#[tokio::test]
async fn the_connection_of_the_events_is_kept_while_it_answers_and_a_refusal_on_rate_keeps_it() -> TestResult {
    let _logging = scoped_logging();
    let site = site(wide(), true).await?;
    let first = channel_to(&site).await?;
    let opened = Arc::new(AtomicU32::new(0));
    let counted = Arc::clone(&opened);
    let dial: Box<DialFn> = Box::new(move || {
        counted.fetch_add(1, Ordering::SeqCst);
        let channel = first.clone();
        Box::pin(async move { Ok(channel) })
    });
    let lane = Arc::new(EventLane::default());
    let events = lane_dialer(dial, Arc::clone(&lane), TEST_VERSION.to_owned());
    events().await?;
    events().await?;
    assert_eq!(opened.load(Ordering::SeqCst), 1);
    set(&site.desk.beat_answer, Answer::RefusedOnRate);
    assert!(events().await.is_err_and(|error| is_rate_refusal(&error)));
    assert_eq!(opened.load(Ordering::SeqCst), 1);
    set(&site.desk.beat_answer, Answer::Failed);
    events().await?;
    assert_eq!(opened.load(Ordering::SeqCst), TWO as u32);
    drop_idle(&lane, Duration::from_secs(EVENTS_IDLE_SECONDS) - Duration::from_millis(1));
    assert!(kept(&lane.channel).is_some());
    drop_idle(&lane, Duration::from_secs(EVENTS_IDLE_SECONDS));
    assert!(kept(&lane.channel).is_none());
    let broken: Box<DialFn> = Box::new(|| Box::pin(std::future::ready(Err(ChannelError::EndpointLost))));
    let lost = lane_dialer(broken, Arc::clone(&lane), TEST_VERSION.to_owned());
    assert!(lost().await.is_err());
    assert!(kept(&lane.channel).is_none());
    close(site).await
}


#[tokio::test]
async fn an_urgent_request_is_tried_again_on_a_refusal_on_rate_only_and_opens_the_gate_after() -> TestResult {
    let _logging = scoped_logging();
    tokio::time::pause();
    let gate = EventGate::default();
    let calls = AtomicU32::new(0);
    let refused = || ChannelError::Status(Box::new(Status::resource_exhausted("slow down")));
    let started = Instant::now();
    let passed = urgent(&gate, || async {
        let call = calls.fetch_add(1, Ordering::SeqCst);
        assert_eq!(*gate.holders.borrow() > 0, call > 0);
        (call == REFUSALS).then_some(call).ok_or_else(refused)
    })
    .await?;
    let shortest = Duration::from_millis(URGENT_PAUSE_MILLIS) * REFUSALS;
    let longest = Duration::from_millis(URGENT_PAUSE_MILLIS + URGENT_JITTER_MILLIS + 1) * REFUSALS;
    assert_eq!((passed, *gate.holders.borrow()), (REFUSALS, 0));
    assert!((shortest..=longest).contains(&started.elapsed()), "{:?}", started.elapsed());
    calls.store(0, Ordering::SeqCst);
    let never: Result<(), ChannelError> = urgent(&gate, || async {
        calls.fetch_add(1, Ordering::SeqCst);
        Err(refused())
    })
    .await;
    assert!(never.is_err_and(|error| is_rate_refusal(&error)));
    assert_eq!((calls.load(Ordering::SeqCst), *gate.holders.borrow()), (MAX_URGENT_RETRIES + 1, 0));
    calls.store(0, Ordering::SeqCst);
    let failed: Result<(), ChannelError> = urgent(&gate, || async {
        calls.fetch_add(1, Ordering::SeqCst);
        Err(ChannelError::EndpointLost)
    })
    .await;
    assert!(failed.is_err());
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(urgent_delay(0), Duration::from_millis(URGENT_PAUSE_MILLIS));
    assert_eq!(
        urgent_delay(URGENT_JITTER_MILLIS),
        Duration::from_millis(URGENT_PAUSE_MILLIS + URGENT_JITTER_MILLIS)
    );
    assert_eq!(urgent_delay(URGENT_JITTER_MILLIS + 1), Duration::from_millis(URGENT_PAUSE_MILLIS));
    Ok(())
}


#[tokio::test]
async fn the_gate_opens_when_the_last_holder_is_gone_and_a_lost_gate_is_open() -> TestResult {
    let _logging = scoped_logging();
    let gate = EventGate::default();
    let one = hold_events(&gate);
    let two = hold_events(&gate);
    let mut waiting = Box::pin(gate_open(gate.holders.subscribe()));
    assert!((&mut waiting).now_or_never().is_none());
    drop(one);
    assert!((&mut waiting).now_or_never().is_none());
    drop(two);
    bounded(waiting).await?;
    let lost = watch::Sender::new(1);
    let orphan = lost.subscribe();
    drop(lost);
    bounded(gate_open(orphan)).await?;
    Ok(())
}


fn reloads(site: &Site) -> usize {
    std::fs::read_to_string(&site.agent.audit_file).map_or(0, |text| text.matches("config.reload").count())
}


#[tokio::test]
async fn a_key_removed_during_a_held_run_signs_nothing_more_and_the_new_one_does() -> TestResult {
    let _logging = scoped_logging();
    let site = site(wide(), true).await?;
    let pings = AtomicU32::new(0);
    let ping = |_command| {
        pings.fetch_add(1, Ordering::SeqCst);
        Ok(())
    };
    let executors = Executors {
        ping: Some(&ping),
        ..bare_executors()
    };
    let give = |envelope| site.desk.orders.send_modify(|orders: &mut Vec<Vec<u8>>| orders.push(envelope));
    let reports = &site.desk.reports;
    let answered = |count| move || reports.load(Ordering::SeqCst) == count;
    let new_key = ("key-new", KEY_SEED + 1);
    let script = async {
        let first_open = site.memory.inner.lock().unwrap_or_else(PoisonError::into_inner).first_open;
        assert!(first_open.is_some());
        let before = reloads(&site);
        give(signed_by(1, (KEY_ID, KEY_SEED))?);
        until("the first verdict", answered(1)).await?;
        assert_eq!(pings.load(Ordering::SeqCst), 1);
        let staged = site.agent.keys_file.with_extension("new");
        std::fs::write(&staged, keys_text(new_key))?;
        std::fs::rename(&staged, &site.agent.keys_file)?;
        until("the reload of the keys", || reloads(&site) == before + 1).await?;
        let mut last = 1;
        while pings.load(Ordering::SeqCst) < EXECUTED && last < MAX_NEW_KEY_ORDERS {
            last += 1;
            give(signed_by(last, new_key)?);
            until("a verdict on an order of the new key", answered(last)).await?;
        }
        assert_eq!(pings.load(Ordering::SeqCst), EXECUTED);
        give(signed_by(last + 1, (KEY_ID, KEY_SEED))?);
        until("the verdict on the removed key", answered(last + 1)).await?;
        assert_eq!(pings.load(Ordering::SeqCst), EXECUTED);
        assert_eq!(site.memory.inner.lock().unwrap_or_else(PoisonError::into_inner).first_open, first_open);
        assert_eq!((dials(&site), reloads(&site)), (1, before + 1));
        Ok(())
    };
    let (ended, _at) = ended_after(&site, &executors, script).await?;
    let run = ended?.run;
    assert_eq!(run.accepted, u64::from(EXECUTED));
    assert!(
        run.refusals.iter().any(|verdict| verdict.reason.contains("unknown")),
        "{:?}",
        run.refusals
    );
    close(site).await
}


#[tokio::test]
async fn a_keys_file_changed_during_a_held_run_is_named_by_the_watch_and_not_again_by_the_next_run() -> TestResult {
    let _logging = scoped_logging();
    let site = site(wide(), true).await?;
    let first = sha256(&std::fs::read(&site.agent.keys_file)?);
    let text = other_keys();
    let script = async {
        replace(&site.agent.keys_file, &text)?;
        until("the record of the new file", || all_told(&site.agent).is_ok_and(|list| list.len() > 1)).await
    };
    ended_after(&site, &bare_executors(), script).await?.0?;
    let expected = [
        row("keys-reload/start", "applied", &first),
        row("keys-reload/watch", "applied", &sha256(text.as_bytes())),
    ];
    assert_eq!(all_told(&site.agent)?, expected);
    ended_after(&site, &bare_executors(), nothing()).await?.0?;
    assert_eq!(all_told(&site.agent)?, expected);
    close(site).await
}


/// The order is valid when the stream opened and expired when it comes: only a clock read for each order refuses it.
#[tokio::test]
async fn an_order_that_expired_while_the_stream_was_held_is_refused() -> TestResult {
    let _logging = scoped_logging();
    let site = site(wide(), true).await?;
    let pings = AtomicU32::new(0);
    let ping = |_command| {
        pings.fetch_add(1, Ordering::SeqCst);
        Ok(())
    };
    let executors = Executors {
        ping: Some(&ping),
        ..bare_executors()
    };
    let script = async {
        let expires_at = epoch_seconds() + 1;
        let order = signed_until(1, (KEY_ID, KEY_SEED), expires_at)?;
        until("the end of the order", || epoch_seconds() >= expires_at).await?;
        site.desk.orders.send_modify(|orders| orders.push(order));
        until("the verdict", || site.desk.reports.load(Ordering::SeqCst) == 1).await?;
        site.desk
            .orders
            .send_modify(|orders| orders.extend(signed_by(u64::from(EXECUTED), (KEY_ID, KEY_SEED))));
        until("the verdict on an order in time", || site.desk.reports.load(Ordering::SeqCst) > 1).await
    };
    let run = ended_after(&site, &executors, script).await?.0?.run;
    assert_eq!((run.accepted, run.refused, pings.load(Ordering::SeqCst)), (1, 1, 1));
    assert!(
        run.refusals.iter().all(|verdict| verdict.reason.contains("expired")),
        "{:?}",
        run.refusals
    );
    close(site).await
}


#[tokio::test]
async fn the_heartbeats_of_a_run_are_counted_and_their_end_is_no_failure() -> TestResult {
    let _logging = scoped_logging();
    let site = site(wide(), true).await?;
    let channel = channel_to(&site).await?;
    let never: Box<DialFn> = Box::new(|| Box::pin(std::future::pending()));
    let parts = Parts::default();
    let executors = bare_executors();
    let plan = plan_of(
        &parts,
        &site.agent,
        &executors,
        (never.as_ref(), never.as_ref()),
        run_end(Instant::now(), None),
    );
    let stepped = tokio::select! {
        failed = keep_beating(channel, &plan) => Err(failed.into()),
        stepped = seconds(RUN_MAX_SECONDS + HEARTBEAT_SECONDS + TEN) => stepped,
    };
    stepped?;
    assert_eq!(beats(&site).len(), usize::try_from(MAX_BEATS_PER_SESSION)?);
    assert!(!*parts.flags.trip.borrow());
    close(site).await
}


#[tokio::test]
async fn a_full_claim_that_was_not_delivered_waits_before_it_is_claimed_again() -> TestResult {
    let _logging = scoped_logging();
    let site = site(wide(), true).await?;
    append_lines(&site.agent.spool_file, MAX_SPOOL_BATCHES)?;
    let tried = Arc::new(AtomicU32::new(0));
    let counted = Arc::clone(&tried);
    let refused: Box<DialFn> = Box::new(move || {
        counted.fetch_add(1, Ordering::SeqCst);
        Box::pin(std::future::ready(Err(ChannelError::EndpointLost)))
    });
    let parts = Parts::default();
    let executors = bare_executors();
    let plan = RunPlan {
        spawn: inline_spawn,
        ..plan_of(
            &parts,
            &site.agent,
            &executors,
            (refused.as_ref(), refused.as_ref()),
            run_end(Instant::now(), None),
        )
    };
    let script = async {
        until("the attempts of the first claim", || {
            tried.load(Ordering::SeqCst) == MAX_RECONNECT_ATTEMPTS
        })
        .await?;
        seconds(1).await?;
        assert_eq!(tried.load(Ordering::SeqCst), MAX_RECONNECT_ATTEMPTS);
        seconds(CLAIM_PAUSE_SECONDS).await?;
        until("the attempts of the second claim", || {
            tried.load(Ordering::SeqCst) == MAX_RECONNECT_ATTEMPTS + MAX_RECONNECT_ATTEMPTS
        })
        .await?;
        parts.flags.ending.send_replace(true);
        TestResult::Ok(())
    };
    let first = claim_spool(&site.agent)?;
    let (settled, ()) = bounded(try_join(async { Ok(deliver_claims(&plan, first).await) }, script)).await??;
    assert_eq!(settled?.failures, 1 + 1);
    close(site).await
}


#[tokio::test]
async fn a_batch_waits_for_the_gate_before_the_dial_and_again_after_it() -> TestResult {
    let _logging = scoped_logging();
    let site = site(wide(), true).await?;
    let channel = channel_to(&site).await?;
    let gate = EventGate::default();
    let shut_by_the_dial = gate.holders.clone();
    let dialled = Arc::new(AtomicU32::new(0));
    let counted = Arc::clone(&dialled);
    let dial: Box<DialFn> = Box::new(move || {
        counted.fetch_add(1, Ordering::SeqCst);
        shut_by_the_dial.send_modify(|holders| *holders += 1);
        Box::pin(std::future::ready(Ok(channel.clone())))
    });
    let pending = [EventBatch {
        sequence: 1,
        ecs_json: b"{}".to_vec(),
        ..EventBatch::default()
    }];
    let first = hold_events(&gate);
    let script = async {
        seconds(TEN).await?;
        assert_eq!(dialled.load(Ordering::SeqCst), 0);
        drop(first);
        until("the dial", || dialled.load(Ordering::SeqCst) == 1).await?;
        seconds(TEN).await?;
        assert!(received(&site).is_empty());
        gate.holders.send_modify(|holders| *holders -= 1);
        until("the batch", || received(&site) == vec![1]).await
    };
    let (opened, ()) = bounded(try_join(async { Ok(open_pending(dial.as_ref(), &pending, &gate).await) }, script)).await??;
    assert!(opened.is_ok());
    close(site).await
}


#[tokio::test]
async fn the_connection_of_the_events_is_dropped_a_minute_after_the_last_line_of_the_run() -> TestResult {
    let _logging = scoped_logging();
    let site = site(wide(), true).await?;
    append_lines(&site.agent.spool_file, 1)?;
    let channel = channel_to(&site).await?;
    let lane = Arc::new(EventLane::default());
    let dial: Box<DialFn> = Box::new(move || Box::pin(std::future::ready(Ok(channel.clone()))));
    let events = lane_dialer(dial, Arc::clone(&lane), TEST_VERSION.to_owned());
    let parts = Parts::default();
    let executors = bare_executors();
    let plan = RunPlan {
        lane: lane.as_ref(),
        spawn: inline_spawn,
        ..plan_of(
            &parts,
            &site.agent,
            &executors,
            (events.as_ref(), events.as_ref()),
            run_end(Instant::now(), None),
        )
    };
    let first = claim_spool(&site.agent)?;
    let script = async {
        until("the first line", || received(&site).len() == 1).await?;
        seconds(ORDER_AT).await?;
        append_lines(&site.agent.spool_file, 1)?;
        for _ in 0..MAX_IDLE_STEPS {
            if received(&site).len() < TWO {
                seconds(1).await?;
            }
        }
        assert_eq!(received(&site).len(), TWO);
        assert!(kept(&lane.channel).is_some());
        let last_line = Instant::now();
        for _ in 0..MAX_IDLE_STEPS {
            if kept(&lane.channel).is_some() {
                seconds(1).await?;
            }
        }
        let idle = last_line.elapsed();
        assert!(kept(&lane.channel).is_none());
        let shortest = Duration::from_secs(EVENTS_IDLE_SECONDS);
        let longest = Duration::from_secs(EVENTS_IDLE_SECONDS + CLAIM_PAUSE_SECONDS + 1);
        assert!((shortest..=longest).contains(&idle), "{idle:?}");
        parts.flags.ending.send_replace(true);
        TestResult::Ok(())
    };
    let (delivered, ()) = bounded(try_join(async { Ok(deliver_claims(&plan, first).await) }, script)).await??;
    assert_eq!(delivered?.acknowledged.len(), TWO);
    close(site).await
}
