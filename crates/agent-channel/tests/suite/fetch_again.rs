//! The opening of a package fetch is tried again within its bounds; what follows the opening never is.
use crate::fetch::{
    dial_of, dialer, failure, finish, letters, listing, private_stage, real_router, rig_of, size_of, small_free, text_of_chain, Rig, GOOD, MARKER,
    SMALL, SMALL_DIGEST, THREE_MIB,
};
use crate::harness::{bounded, init_logging, long_tempdir};
use crate::pki::SERVER_NAME;
use crate::services::{agent_identity, counter, patient_settings, settings};
use crate::spool_refused::captured_log;
use crate::state::{discarding_audit, envelope_source, make_state, new_stored, recording_sink};
use crate::types::TestResult;
use agent_channel::client::{backoff_delay, connect_channel, heartbeat};
use agent_channel::error::{ChannelError, FetchError};
use agent_channel::fetch::{fetch_limits, fetch_package, fetch_with_limits, is_passing, may_start_again, open_again, opening_word};
use agent_channel::fetch_unix::unix_platform;
use agent_channel::limits::system_now;
use agent_channel::model::{
    Counters, FetchLimits, FetchOpener, FetchPlatform, ServerState, Staged, StagingDir, StagingFault, FETCH_DEADLINE_SECONDS,
    FETCH_LAST_START_SECONDS, FETCH_PATH, MAX_FETCH_ATTEMPTS,
};
use agent_channel::proto::{FetchRequest, PackageFrame};
use agent_channel::services::channel_router;
use agent_channel::settings::shared_settings;
use agent_channel::types::{DialFn, FrameStream, PauseFn, SharedState};
use axum::body::Body;
use futures_util::stream;
use http::Request;
use std::collections::{HashMap, VecDeque};
use std::convert::Infallible;
use std::error::Error;
use std::fs;
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tokio::time::{sleep, timeout, Instant};
use tonic::server::Grpc;
use tonic::{Code, Status};
use tonic_prost::ProstCodec;
use tower::service_fn;


const PINNED_ATTEMPTS: u32 = 40;


const PINNED_LAST_START: u64 = 600;


const JITTER: u64 = 123;


/// Gives the whole random half of the longest pause.
const LARGE_JITTER: u64 = 15_000;


const TWO: usize = 2;


const THREE: usize = 3;


const FOUR: usize = 4;


const HOUR: Duration = Duration::from_secs(3_600);


const POLL: Duration = Duration::from_millis(10);


const MAX_POLLS: usize = 60_000;


const FULL_MARK: &str = "full";


/// What the scripted gateway does with one request.
#[derive(Clone, Copy)]
enum Step {
    Refuse(Code),
    CutAfterSome(Code),
    Serve,
}


fn kept<Value>(shared: &Mutex<Value>) -> std::sync::MutexGuard<'_, Value> {
    shared.lock().unwrap_or_else(PoisonError::into_inner)
}


fn fixed_jitter() -> u64 {
    JITTER
}


fn large_jitter() -> u64 {
    LARGE_JITTER
}


fn recording(waits: &Arc<Mutex<Vec<Duration>>>) -> Box<PauseFn> {
    let list = Arc::clone(waits);
    Box::new(move |delay| {
        kept(&list).push(delay);
        Box::pin(std::future::ready(()))
    })
}


fn whole() -> Result<PackageFrame, Status> {
    Ok(PackageFrame { data: SMALL.clone() })
}


fn answer(step: Step) -> Result<tonic::Response<FrameStream>, Status> {
    let items = match step {
        Step::Refuse(code) => Err(Status::new(code, MARKER)),
        Step::CutAfterSome(code) => Ok(vec![Ok(PackageFrame { data: vec![1] }), Err(Status::new(code, MARKER))]),
        Step::Serve => Ok(vec![whole()]),
    };
    items.map(|frames| tonic::Response::new(Box::pin(stream::iter(frames)) as FrameStream))
}


/// A gateway that follows the script, one step for each request, then serves.
async fn scripted(steps: Vec<Step>) -> Result<Rig, Box<dyn Error>> {
    let state = make_state(patient_settings(), recording_sink(new_stored()), envelope_source(Vec::new()));
    let script = Arc::new(Mutex::new(VecDeque::from(steps)));
    let router = channel_router(Arc::clone(&state)).route_service(
        FETCH_PATH,
        service_fn(move |request: Request<Body>| {
            let step = kept(&script).pop_front().unwrap_or(Step::Serve);
            async move {
                let handler = service_fn(move |_asked: tonic::Request<FetchRequest>| std::future::ready(answer(step)));
                Ok::<_, Infallible>(
                    Grpc::new(ProstCodec::<PackageFrame, FetchRequest>::default())
                        .server_streaming(handler, request)
                        .await,
                )
            }
        }),
    );
    rig_of(state, router).await
}


async fn fetch_small(dial: &DialFn, pause: &PauseFn, platform: &FetchPlatform, stage: &Path) -> Result<Result<Staged, FetchError>, Box<dyn Error>> {
    let opener = FetchOpener {
        dial,
        pause,
        jitter: fixed_jitter,
    };
    let size = size_of(SMALL.len())?;
    bounded(fetch_with_limits(
        &opener,
        platform,
        &fetch_limits(),
        &SMALL_DIGEST,
        size,
        stage,
        Instant::now(),
    ))
    .await
}


fn failing_dial(dials: &Arc<AtomicUsize>) -> Box<DialFn> {
    let counted = Arc::clone(dials);
    Box::new(move || {
        counted.fetch_add(1, Ordering::SeqCst);
        Box::pin(std::future::ready(Err(ChannelError::EndpointLost)))
    })
}


#[test]
fn the_bounds_of_the_opening_are_pinned() -> TestResult {
    assert_eq!((MAX_FETCH_ATTEMPTS, FETCH_LAST_START_SECONDS), (PINNED_ATTEMPTS, PINNED_LAST_START));
    let last = Duration::from_secs(PINNED_LAST_START);
    let step = Duration::from_millis(1);
    assert!(may_start_again(last, Duration::ZERO));
    assert!(may_start_again(last - step, step));
    assert!(!may_start_again(last + step, Duration::ZERO));
    assert!(!may_start_again(last, step));
    assert!(!may_start_again(Duration::MAX, Duration::MAX));
    Ok(())
}


#[test]
fn only_a_refusal_on_load_a_cut_or_a_failed_dial_can_pass_later() -> TestResult {
    let passing: Vec<i32> = (0..=i32::from(Code::Unauthenticated as u8))
        .filter(|code| is_passing(&FetchError::Refused(Code::from(*code))))
        .collect();
    let wanted = [Code::Cancelled, Code::Unknown, Code::ResourceExhausted, Code::Unavailable].map(|code| code as i32);
    assert_eq!(passing, wanted);
    assert!(is_passing(&FetchError::Connect));
    let last_ones = [
        FetchError::BadDigest,
        FetchError::TooLarge,
        FetchError::StagingDir(StagingFault::Missing),
        FetchError::FreeSpace { available: 0, needed: 1 },
        FetchError::Exists,
        FetchError::FrameTooLarge,
        FetchError::EmptyFrame,
        FetchError::Oversize,
        FetchError::Short { received: 0 },
        FetchError::DigestMismatch,
        FetchError::Idle,
        FetchError::Deadline,
        FetchError::Io(io::Error::other("disk")),
    ];
    let wrong: Vec<&FetchError> = last_ones.iter().filter(|error| is_passing(error)).collect();
    assert!(wrong.is_empty(), "{wrong:?}");
    Ok(())
}


#[test]
fn the_end_of_an_opening_has_a_fixed_word() -> TestResult {
    assert_eq!(opening_word(None), "opened");
    assert_eq!(opening_word(Some(&FetchError::Connect)), "given_up");
    assert_eq!(opening_word(Some(&FetchError::Refused(Code::NotFound))), "refused");
    Ok(())
}


#[tokio::test]
async fn a_fetch_refused_twice_by_the_real_rate_is_served_at_the_third_connection() -> TestResult {
    init_logging()?;
    let base = system_now();
    let passed = Arc::new(AtomicU64::new(0));
    let clock = Arc::clone(&passed);
    let state: SharedState = Arc::new(ServerState {
        settings: shared_settings(settings(|bounds| bounds.max_requests_per_window = 1)),
        counters: Counters::default(),
        load: Mutex::new(HashMap::new()),
        events: recording_sink(new_stored()),
        commands: envelope_source(Vec::new()),
        presence: Mutex::new(HashMap::new()),
        audit: discarding_audit(),
        now: Box::new(move || base + Duration::from_secs(clock.load(Ordering::SeqCst))),
        beats: None,
    });
    let rig = rig_of(Arc::clone(&state), real_router(&state)).await?;
    let spender = connect_channel(rig.server.address, Arc::clone(&rig.config), SERVER_NAME).await?;
    heartbeat(spender, "1").await?;
    let waits = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&waits);
    let window = state.settings.load().rate_window_seconds;
    let pause: Box<PauseFn> = Box::new(move |delay| {
        let mut list = kept(&seen);
        list.push(delay);
        if list.len() == TWO {
            passed.fetch_add(window, Ordering::SeqCst);
        }
        Box::pin(std::future::ready(()))
    });
    let staged = fetch_small(&dial_of(&rig), pause.as_ref(), &unix_platform(), &rig.stage).await??;
    assert_eq!(fs::read(&staged.path)?, *SMALL);
    assert_eq!(rig.dials.load(Ordering::SeqCst), THREE);
    assert_eq!(counter(&state.counters.rate_limited), u64::try_from(TWO)?);
    assert_eq!(*kept(&waits), vec![backoff_delay(0, JITTER), backoff_delay(1, JITTER)]);
    finish(rig).await
}


#[tokio::test]
async fn each_passing_code_is_tried_again_on_a_new_connection_with_growing_pauses_and_no_peer_text_in_the_log() -> TestResult {
    let (captured, _guard) = captured_log();
    let codes = [Code::ResourceExhausted, Code::Unavailable, Code::Unknown, Code::Cancelled];
    let rig = scripted(codes.map(Step::Refuse).to_vec()).await?;
    let waits = Arc::new(Mutex::new(Vec::new()));
    let staged = fetch_small(&dial_of(&rig), recording(&waits).as_ref(), &unix_platform(), &rig.stage).await??;
    assert_eq!(fs::read(&staged.path)?, *SMALL);
    assert_eq!(rig.dials.load(Ordering::SeqCst), codes.len() + 1);
    let wanted: Vec<Duration> = (0..u32::try_from(FOUR)?).map(|attempt| backoff_delay(attempt, JITTER)).collect();
    assert_eq!(*kept(&waits), wanted);
    let log = String::from_utf8(kept(&captured).clone())?;
    assert!(log.contains("package fetch was tried again attempts=5 result=\"opened\""), "{log}");
    assert!(!log.contains(MARKER), "{log}");
    finish(rig).await
}


#[tokio::test]
async fn a_failed_dial_is_tried_again() -> TestResult {
    init_logging()?;
    let rig = scripted(Vec::new()).await?;
    let real = dialer(rig.server.address, Arc::clone(&rig.config), Arc::clone(&rig.dials));
    let tries = AtomicUsize::new(0);
    let dial: Box<DialFn> = Box::new(move || {
        if tries.fetch_add(1, Ordering::SeqCst) == 0 {
            Box::pin(std::future::ready(Err(ChannelError::EndpointLost)))
        } else {
            real()
        }
    });
    let waits = Arc::new(Mutex::new(Vec::new()));
    fetch_small(&dial, recording(&waits).as_ref(), &unix_platform(), &rig.stage).await??;
    assert_eq!((rig.dials.load(Ordering::SeqCst), kept(&waits).len()), (1, 1));
    finish(rig).await
}


#[tokio::test]
async fn a_connection_dropped_after_the_handshake_is_tried_again() -> TestResult {
    let (captured, _guard) = captured_log();
    let limits = settings(|bounds| bounds.max_connections_per_agent = 1);
    let state = make_state(limits, recording_sink(new_stored()), envelope_source(Vec::new()));
    let rig = rig_of(Arc::clone(&state), real_router(&state)).await?;
    let holder = connect_channel(rig.server.address, Arc::clone(&rig.config), SERVER_NAME).await?;
    heartbeat(holder.clone(), "1").await?;
    let held = Arc::new(Mutex::new(Some(holder)));
    let shared = Arc::clone(&state);
    let pause: Box<PauseFn> = Box::new(move |_delay| {
        drop(kept(&held).take());
        let watched = Arc::clone(&shared);
        Box::pin(async move {
            let mut polls = 0;
            while connections_of(&watched) > 0 && polls < MAX_POLLS {
                sleep(POLL).await;
                polls += 1;
            }
        })
    });
    let staged = fetch_small(&dial_of(&rig), pause.as_ref(), &unix_platform(), &rig.stage).await??;
    assert_eq!(fs::read(&staged.path)?, *SMALL);
    assert_eq!(rig.dials.load(Ordering::SeqCst), TWO);
    let log = String::from_utf8(kept(&captured).clone())?;
    assert!(log.contains("result=\"opened\""), "{log}");
    finish(rig).await
}


fn connections_of(state: &ServerState) -> usize {
    kept(&state.load).get(&agent_identity()).map_or(0, |load| load.connections)
}


#[tokio::test]
async fn a_final_refusal_is_given_at_once_with_one_connection_and_no_pause() -> TestResult {
    let (captured, _guard) = captured_log();
    for code in [
        Code::NotFound,
        Code::PermissionDenied,
        Code::InvalidArgument,
        Code::Unimplemented,
        Code::DeadlineExceeded,
    ] {
        let rig = scripted(vec![Step::Refuse(code)]).await?;
        let waits = Arc::new(Mutex::new(Vec::new()));
        let error = failure(fetch_small(&dial_of(&rig), recording(&waits).as_ref(), &unix_platform(), &rig.stage).await?)?;
        assert!(matches!(error, FetchError::Refused(seen) if seen == code), "{error:?}");
        assert_eq!((rig.dials.load(Ordering::SeqCst), kept(&waits).len()), (1, 0));
        assert!(!text_of_chain(&error).contains(MARKER));
        finish(rig).await?;
    }
    let log = String::from_utf8(kept(&captured).clone())?;
    assert!(!log.contains("tried again"), "{log}");
    Ok(())
}


#[tokio::test]
async fn a_stream_cut_after_its_opening_is_never_asked_again_and_leaves_no_file() -> TestResult {
    init_logging()?;
    for code in [Code::ResourceExhausted, Code::Unavailable, Code::Unknown, Code::Cancelled] {
        let rig = scripted(vec![Step::CutAfterSome(code)]).await?;
        let waits = Arc::new(Mutex::new(Vec::new()));
        let error = failure(fetch_small(&dial_of(&rig), recording(&waits).as_ref(), &unix_platform(), &rig.stage).await?)?;
        assert!(matches!(error, FetchError::Refused(seen) if seen == code), "{error:?}");
        assert_eq!((rig.dials.load(Ordering::SeqCst), kept(&waits).len()), (1, 0));
        assert!(listing(&rig.stage)?.is_empty());
        finish(rig).await?;
    }
    Ok(())
}


#[tokio::test]
async fn wrong_bytes_and_a_short_stream_are_final() -> TestResult {
    init_logging()?;
    let state = make_state(patient_settings(), recording_sink(new_stored()), envelope_source(Vec::new()));
    let rig = rig_of(Arc::clone(&state), real_router(&state)).await?;
    let waits = Arc::new(Mutex::new(Vec::new()));
    let pause = recording(&waits);
    let dial = dial_of(&rig);
    let opener = FetchOpener {
        dial: &dial,
        pause: &pause,
        jitter: fixed_jitter,
    };
    let size = size_of(THREE_MIB)?;
    let limits = fetch_limits();
    let platform = unix_platform();
    let wrong = letters('a');
    let mismatch = failure(bounded(fetch_with_limits(&opener, &platform, &limits, &wrong, size, &rig.stage, Instant::now())).await?)?;
    assert!(matches!(mismatch, FetchError::DigestMismatch), "{mismatch:?}");
    let short = failure(
        bounded(fetch_with_limits(
            &opener,
            &platform,
            &limits,
            &GOOD,
            size + 1,
            &rig.stage,
            Instant::now(),
        ))
        .await?,
    )?;
    assert!(matches!(short, FetchError::Short { .. }), "{short:?}");
    assert_eq!((rig.dials.load(Ordering::SeqCst), kept(&waits).len()), (TWO, 0));
    assert!(listing(&rig.stage)?.is_empty());
    finish(rig).await
}


/// A disk that is full once the mark is in the staging directory.
fn free_until_marked(dir: &StagingDir) -> io::Result<u64> {
    if dir.path.join(FULL_MARK).exists() {
        Ok(0)
    } else {
        small_free(dir)
    }
}


#[tokio::test]
async fn a_disk_filled_during_a_pause_ends_the_fetch_before_the_next_connection() -> TestResult {
    init_logging()?;
    let root = long_tempdir()?;
    let stage = private_stage(root.path())?;
    let dials = Arc::new(AtomicUsize::new(0));
    let mark = stage.join(FULL_MARK);
    let pauses = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&pauses);
    let pause: Box<PauseFn> = Box::new(move |_delay| {
        counted.fetch_add(1, Ordering::SeqCst);
        let marked = fs::write(&mark, "");
        Box::pin(async move { assert!(marked.is_ok()) })
    });
    let platform = FetchPlatform {
        free_bytes: free_until_marked,
        ..unix_platform()
    };
    let error = failure(fetch_small(&failing_dial(&dials), pause.as_ref(), &platform, &stage).await?)?;
    assert!(matches!(error, FetchError::FreeSpace { available: 0, .. }), "{error:?}");
    assert_eq!((dials.load(Ordering::SeqCst), pauses.load(Ordering::SeqCst)), (1, 1));
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn an_opening_always_refused_stops_after_forty_attempts_with_the_last_error() -> TestResult {
    let (captured, _guard) = captured_log();
    let asked = AtomicUsize::new(0);
    let waits = Arc::new(Mutex::new(Vec::new()));
    let dial = failing_dial(&Arc::default());
    let pause = recording(&waits);
    let opener = FetchOpener {
        dial: &dial,
        pause: &pause,
        jitter: fixed_jitter,
    };
    let refused = open_again(&opener, Instant::now(), || {
        let before = asked.fetch_add(1, Ordering::SeqCst);
        std::future::ready(Err::<(), _>(if before == 0 {
            FetchError::Connect
        } else {
            FetchError::Refused(Code::ResourceExhausted)
        }))
    })
    .await;
    let error = failure(refused)?;
    assert!(matches!(error, FetchError::Refused(Code::ResourceExhausted)), "{error:?}");
    let attempts = usize::try_from(PINNED_ATTEMPTS)?;
    assert_eq!((asked.load(Ordering::SeqCst), kept(&waits).len()), (attempts, attempts - 1));
    let log = String::from_utf8(kept(&captured).clone())?;
    assert!(log.contains("attempts=40 result=\"given_up\""), "{log}");
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn no_attempt_starts_after_the_last_start_and_the_next_pause_would_have_passed_it() -> TestResult {
    init_logging()?;
    let root = long_tempdir()?;
    let stage = private_stage(root.path())?;
    let now = Instant::now();
    let starts = Arc::new(Mutex::new(Vec::new()));
    let noted = Arc::clone(&starts);
    let dial: Box<DialFn> = Box::new(move || {
        kept(&noted).push(now.elapsed());
        Box::pin(std::future::ready(Err(ChannelError::EndpointLost)))
    });
    let opener = FetchOpener {
        dial: &dial,
        pause: &|delay| Box::pin(sleep(delay)),
        jitter: large_jitter,
    };
    let outcome = fetch_with_limits(&opener, &unix_platform(), &fetch_limits(), &SMALL_DIGEST, 1, &stage, now).await;
    let error = failure(outcome)?;
    assert!(matches!(error, FetchError::Connect), "{error:?}");
    let list = kept(&starts).clone();
    let last = list.last().copied().ok_or("no attempt")?;
    let next = backoff_delay(u32::try_from(list.len() - 1)?, LARGE_JITTER);
    let bound = Duration::from_secs(PINNED_LAST_START);
    assert!(last <= bound && last + next > bound, "{last:?} {next:?}");
    assert!(list.len() < usize::try_from(PINNED_ATTEMPTS)?);
    assert!(listing(&stage)?.is_empty());
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn the_deadline_counts_from_the_first_attempt() -> TestResult {
    init_logging()?;
    let root = long_tempdir()?;
    let stage = private_stage(root.path())?;
    let tries = AtomicUsize::new(0);
    let dial: Box<DialFn> = Box::new(move || {
        if tries.fetch_add(1, Ordering::SeqCst) == 0 {
            Box::pin(std::future::ready(Err(ChannelError::EndpointLost)))
        } else {
            Box::pin(std::future::pending())
        }
    });
    let opener = FetchOpener {
        dial: &dial,
        pause: &|delay| Box::pin(sleep(delay)),
        jitter: fixed_jitter,
    };
    let limits = FetchLimits {
        idle: HOUR,
        ..fetch_limits()
    };
    let now = Instant::now();
    let error = failure(fetch_with_limits(&opener, &unix_platform(), &limits, &SMALL_DIGEST, 1, &stage, now).await)?;
    assert!(matches!(error, FetchError::Deadline), "{error:?}");
    let total = Duration::from_secs(FETCH_DEADLINE_SECONDS);
    assert!(now.elapsed() >= total && now.elapsed() < total + backoff_delay(0, JITTER));
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_fetch_dropped_during_a_pause_dials_no_more_and_leaves_no_file() -> TestResult {
    init_logging()?;
    let root = long_tempdir()?;
    let stage = private_stage(root.path())?;
    let dials = Arc::new(AtomicUsize::new(0));
    let dial = failing_dial(&dials);
    let cut = Duration::from_millis(1);
    let outcome = timeout(cut, fetch_package(&dial, &unix_platform(), &SMALL_DIGEST, 1, &stage, Instant::now())).await;
    assert!(outcome.is_err());
    sleep(HOUR).await;
    assert_eq!(dials.load(Ordering::SeqCst), 1);
    assert!(listing(&stage)?.is_empty());
    Ok(())
}


#[tokio::test]
async fn the_production_fetch_passes_one_refusal() -> TestResult {
    init_logging()?;
    let rig = scripted(vec![Step::Refuse(Code::ResourceExhausted)]).await?;
    let dial = dial_of(&rig);
    let size = size_of(SMALL.len())?;
    let staged = bounded(fetch_package(&dial, &unix_platform(), &SMALL_DIGEST, size, &rig.stage, Instant::now())).await??;
    assert_eq!(fs::read(&staged.path)?, *SMALL);
    assert_eq!(rig.dials.load(Ordering::SeqCst), TWO);
    finish(rig).await
}
