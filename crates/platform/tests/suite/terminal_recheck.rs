use crate::commands::Site;
use crate::commands_site::{capture, logged};
use crate::shell_open::shell_site;
use crate::types::{AskedChecks, TestError, TestResult};
use core_api::idp_check::{Held, HeldRequest};
use core_api::model::ClientSource;
use core_api::types::SharedState;
use platform::terminal_recheck::{
    delay_from, first_delay, recheck_parts, start_recheck, watch, RecheckParts, MAX_RECHECKS, RECHECK_CAP, RECHECK_DEFERRED, RECHECK_SECONDS,
};
use platform::types::{DelayFn, HeldCheckFn, HeldFuture};
use remote_shell::policy::CEILING_MAX_DURATION_SECONDS;
use std::collections::BTreeSet;
use std::future::pending;
use std::net::{Ipv4Addr, SocketAddr};
use std::panic::resume_unwind;
use std::sync::{Arc, MutexGuard, PoisonError};
use std::time::Duration;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout, Instant};


const HANG_GUARD: Duration = Duration::from_secs(86_400);


const SECOND_AT: u64 = 7;


const TURN: u64 = 30;


/// The draw that gives the longest first delay.
const LAST_DRAW: u8 = 29;


const LIMIT: u64 = 10;


const SLACK: Duration = Duration::from_millis(5);


const ENDED: Held = Held::Ended("permission_lost");


fn after_seven() -> Duration {
    Duration::from_secs(SECOND_AT)
}


fn with_check(check: HeldCheckFn) -> RecheckParts {
    RecheckParts {
        check,
        first_delay: after_seven,
    }
}


/// The same answer at each check.
pub fn always(answer: Held) -> RecheckParts {
    with_check(Arc::new(move |_app, _held| Box::pin(async move { answer })))
}


fn asks(asked: &AskedChecks) -> MutexGuard<'_, Vec<(HeldRequest, Instant)>> {
    asked.lock().unwrap_or_else(PoisonError::into_inner)
}


/// The answers in their order, the last one for every check after them.
pub fn scripted(asked: &AskedChecks, answers: &'static [Held]) -> RecheckParts {
    let seen = Arc::clone(asked);
    with_check(Arc::new(move |_app, held| {
        let mut checks = asks(&seen);
        let answer = answers.get(checks.len()).or(answers.last()).copied().unwrap_or(ENDED);
        checks.push((held, Instant::now()));
        Box::pin(async move { answer })
    }))
}


fn app_of(site: &Site) -> Result<SharedState, TestError> {
    Ok(Arc::clone(site.listener.state.get().ok_or("no state")?))
}


fn held() -> HeldRequest {
    HeldRequest {
        route: "GET /terminal/ws".to_owned(),
        bearer: "bearer".to_owned().into(),
        source: ClientSource {
            address: SocketAddr::from((Ipv4Addr::LOCALHOST, 1)),
            forwarded_by: None,
        },
        request_id: "request-1".to_owned(),
        user: "alice".to_owned(),
    }
}


/// The word of the checks and the virtual seconds it took.
async fn watched(app: SharedState, parts: RecheckParts) -> Result<(&'static str, Duration), TestError> {
    let began = Instant::now();
    let word = timeout(HANG_GUARD, watch(app, held(), parts)).await?;
    Ok((word, began.elapsed()))
}


fn assert_at(measured: Duration, seconds: u64) {
    let expected = Duration::from_secs(seconds);
    assert!(measured >= expected && measured <= expected + SLACK, "{measured:?} for {expected:?}");
}


#[tokio::test]
async fn the_checks_come_at_once_after_the_delay_then_every_thirty_seconds() -> TestResult {
    let site = shell_site().await?;
    tokio::time::pause();
    let (asked, began) = (AskedChecks::default(), Instant::now());
    let parts = scripted(&asked, &[Held::Alive, Held::Alive, Held::Alive, ENDED]);
    let (word, took) = watched(app_of(&site)?, parts).await?;
    assert_eq!(word, "permission_lost");
    let times: Vec<_> = asks(&asked).iter().map(|(_held, at)| at.duration_since(began)).collect();
    let expected = [0, SECOND_AT, SECOND_AT + TURN, SECOND_AT + TURN + TURN];
    assert_eq!(times.len(), expected.len());
    times.iter().zip(expected).for_each(|(at, seconds)| assert_at(*at, seconds));
    assert_at(took, SECOND_AT + TURN + TURN);
    Ok(())
}


/// Two undecided checks in a row are borne, however often; the third in a row is the end.
#[tokio::test]
async fn only_three_undecided_checks_in_a_row_end_the_terminal() -> TestResult {
    const BORNE: &[Held] = &[
        Held::Deferred,
        Held::Deferred,
        Held::Alive,
        Held::Deferred,
        Held::Deferred,
        Held::Alive,
        ENDED,
    ];
    let site = shell_site().await?;
    tokio::time::pause();
    let asked = AskedChecks::default();
    assert_eq!(watched(app_of(&site)?, scripted(&asked, BORNE)).await?.0, "permission_lost");
    assert_eq!(asks(&asked).len(), BORNE.len());
    let (word, took) = watched(app_of(&site)?, always(Held::Deferred)).await?;
    assert_eq!(word, RECHECK_DEFERRED);
    assert_at(took, SECOND_AT + TURN);
    Ok(())
}


/// Each check is given up after 10 s: the second starts then, the third at its own time.
#[tokio::test]
async fn a_check_that_never_answers_is_undecided() -> TestResult {
    let site = shell_site().await?;
    tokio::time::pause();
    let silent = with_check(Arc::new(|_app, _held| -> HeldFuture { Box::pin(pending()) }));
    let (word, took) = watched(app_of(&site)?, silent).await?;
    assert_eq!(word, RECHECK_DEFERRED);
    assert_at(took, LIMIT + TURN + LIMIT);
    Ok(())
}


#[tokio::test]
async fn the_number_of_checks_has_a_cap_above_the_longest_session() -> TestResult {
    let site = shell_site().await?;
    tokio::time::pause();
    let asked = AskedChecks::default();
    assert_eq!(watched(app_of(&site)?, scripted(&asked, &[Held::Alive])).await?.0, RECHECK_CAP);
    assert_eq!(asks(&asked).len(), usize::try_from(MAX_RECHECKS)?);
    assert!(u64::from(MAX_RECHECKS - 1) * RECHECK_SECONDS > CEILING_MAX_DURATION_SECONDS);
    Ok(())
}


/// The sender goes with the task: a panic gives no word, and so does a guard that is dropped; a word is given once.
#[tokio::test]
async fn a_task_that_panics_or_is_dropped_gives_no_word() -> TestResult {
    let site = shell_site().await?;
    let lost = with_check(Arc::new(|_app, _held| resume_unwind(Box::new("a check that panics"))));
    let (_task, word) = start_recheck(app_of(&site)?, held(), lost);
    assert!(timeout(HANG_GUARD, word).await?.is_err());
    let silent = with_check(Arc::new(|_app, _held| -> HeldFuture { Box::pin(pending()) }));
    let (task, mut unsaid) = start_recheck(app_of(&site)?, held(), silent);
    tokio::task::yield_now().await;
    assert!(unsaid
        .try_recv()
        .is_err_and(|error| error == tokio::sync::oneshot::error::TryRecvError::Empty));
    drop(task);
    assert!(timeout(HANG_GUARD, unsaid).await?.is_err());
    let (_kept, said) = start_recheck(app_of(&site)?, held(), always(ENDED));
    assert_eq!(timeout(HANG_GUARD, said).await??, "permission_lost");
    Ok(())
}


/// Eight terminals open at the same instant and the checks have two places, with no queue: their second turns are apart, so nobody is refused three times.
#[tokio::test]
async fn terminals_opened_together_do_not_end_each_other() -> TestResult {
    const DELAYS: [DelayFn; 8] = [
        || Duration::from_secs(1),
        || Duration::from_secs(5),
        || Duration::from_secs(9),
        || Duration::from_secs(13),
        || Duration::from_secs(17),
        || Duration::from_secs(21),
        || Duration::from_secs(25),
        || Duration::from_secs(29),
    ];
    const PLACES: usize = 2;
    let site = shell_site().await?;
    let app = app_of(&site)?;
    tokio::time::pause();
    for (apart, expected) in [(true, RECHECK_CAP), (false, RECHECK_DEFERRED)] {
        let places = Arc::new(Semaphore::new(PLACES));
        let busy = with_check(Arc::new(move |_app, _held| {
            let place = Arc::clone(&places).try_acquire_owned();
            Box::pin(async move {
                sleep(Duration::from_secs(1)).await;
                if place.is_ok() {
                    Held::Alive
                } else {
                    Held::Deferred
                }
            })
        }));
        let mut sockets = JoinSet::new();
        for delay in DELAYS {
            let parts = RecheckParts {
                first_delay: if apart { delay } else { after_seven },
                ..busy.clone()
            };
            sockets.spawn(watch(Arc::clone(&app), held(), parts));
        }
        let words = timeout(HANG_GUARD, sockets.join_all()).await?;
        let others = words.iter().filter(|word| **word == expected).count();
        assert_eq!(others, if apart { DELAYS.len() } else { DELAYS.len() - PLACES }, "{words:?}");
    }
    Ok(())
}


/// 1 to 30 s, both reached, and not one same value for everybody; a system without randomness waits the whole period.
#[test]
fn the_first_delay_is_drawn_between_one_and_thirty_seconds() -> TestResult {
    const DRAWS: usize = 400;
    let drawn: BTreeSet<u64> = (0..DRAWS).map(|_draw| first_delay().as_secs()).collect();
    assert!(drawn.len() > 1 && drawn.iter().all(|seconds| (1..=TURN).contains(seconds)), "{drawn:?}");
    assert_eq!((recheck_parts().first_delay)().subsec_nanos(), 0);
    let least = delay_from(|buffer| {
        buffer.fill(0);
        Ok(())
    });
    let most = delay_from(|buffer| {
        buffer.fill(0);
        buffer.first_mut().into_iter().for_each(|first| *first = LAST_DRAW);
        Ok(())
    });
    assert_eq!((least, most), (Duration::from_secs(1), Duration::from_secs(TURN)));
    let (_guard, buffer) = capture();
    assert_eq!(delay_from(|_buffer| Err("no entropy".into())), Duration::from_secs(TURN));
    let log = logged(&buffer);
    assert!(
        log.contains("WARN") && log.contains("terminal_recheck_delay") && log.contains("no entropy"),
        "{log}"
    );
    Ok(())
}
