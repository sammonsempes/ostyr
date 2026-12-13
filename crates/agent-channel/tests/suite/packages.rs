use crate::harness::long_tempdir;
use crate::harness::{bounded, client_paths, empty_revocation, make_platform, server_paths, start_server_routed, stop_server, Platform};
use crate::pki::{agent_spec, AGENT_URI, SERVER_NAME};
use crate::services::{agent_identity, counter, patient_settings};
use crate::state::{envelope_source, make_state, new_stored, recording_sink};
use crate::types::TestResult;
use agent_channel::client::{connect_channel, heartbeat, ready_grpc};
use agent_channel::model::{
    Identity, PackageRefusal, FETCH_DEADLINE_SECONDS, FETCH_DIGEST_CHARS, FETCH_FRAME_BYTES, FETCH_IDLE_SECONDS, FETCH_PATH, MAX_CONCURRENT_FETCHES,
    MAX_FETCH_REQUEST_BYTES,
};
use agent_channel::packages::{
    new_packages, open_fetch, packages_route, packages_router, valid_digest, FETCH_AGENT_BUSY_TEXT, FETCH_DEADLINE_TEXT, FETCH_FAILED_TEXT,
    FETCH_FULL_TEXT, FETCH_IDLE_TEXT, FETCH_MALFORMED_TEXT, FETCH_NOT_FOUND_TEXT, FETCH_OVERSIZED_TEXT, FETCH_UNAVAILABLE_TEXT,
};
use agent_channel::proto::{FetchRequest, PackageFrame};
use agent_channel::services::channel_router;
use agent_channel::tls::client_config;
use agent_channel::types::{FrameStream, PackageStream, SharedPackages, SharedState};
use agent_command::model::MAX_PACKAGE_BYTES;
use axum::body::Body;
use data_encoding::HEXLOWER;
use futures_util::{stream, StreamExt};
use http::uri::PathAndQuery;
use http::Request;
use http_body_util::BodyExt;
use prost::Message;
use std::error::Error;
use std::io;
use std::io::Write;
use std::sync::{Arc, LazyLock};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio::time::{sleep, Instant};
use tonic::{Code, Status};
use tonic_prost::ProstCodec;
use tower::ServiceExt;


const FILLER: u8 = 1;


const PINNED_FRAME_BYTES: usize = 65_536;


const PINNED_DEADLINE_SECONDS: u64 = 900;


const PINNED_IDLE_SECONDS: u64 = 30;


const PINNED_CONCURRENT: usize = 8;


const DOTS: usize = 3;


const OTHER_AGENT: usize = 2;


const GUARD_FACTOR: u64 = 2;


const MIB: usize = 1_048_576;


const THREE_MIB: usize = 3 * MIB;


const SIXTY_FOUR_MIB: usize = 64 * MIB;


const ODD_CHUNK: usize = 100_000;


const FILL_PERIOD: usize = 251;


const SMALL_CHUNK: usize = 10;


const TRICKLE_SECONDS: u64 = 7;


const TRICKLE_CHUNKS: usize = 128;


const FLOOD_AGENTS: usize = 20;


const FLOOD_CAP: usize = 2;


const MIN_THREE_MIB_FRAMES: usize = 48;


const PADDING: usize = 100;


const SETTLE_MILLIS: u64 = 1;


const BUDGET_PERMITS: usize = 200;


const MAX_PRODUCED_UNREAD: usize = 2;


static HELD: LazyLock<Semaphore> = LazyLock::new(|| Semaphore::new(0));


static CAPPED: LazyLock<Semaphore> = LazyLock::new(|| Semaphore::new(0));


static BUDGET: LazyLock<Semaphore> = LazyLock::new(|| Semaphore::new(0));


static MALFORMED_CALLS: LazyLock<Semaphore> = LazyLock::new(|| Semaphore::new(0));


fn fill_of(index: usize) -> u8 {
    u8::try_from(index % FILL_PERIOD).unwrap_or(0)
}


fn chunked(total: usize, chunk: usize) -> PackageStream {
    let count = total.div_ceil(chunk);
    Box::pin(stream::iter(0..count).map(move |index| Ok(vec![fill_of(index); chunk.min(total.saturating_sub(index * chunk))])))
}


fn gated(gate: &'static Semaphore) -> PackageStream {
    Box::pin(stream::iter([Ok(vec![FILLER; SMALL_CHUNK])]).chain(stream::once(async move {
        gate.acquire()
            .await
            .map(|permit| {
                permit.forget();
                Vec::new()
            })
            .map_err(|_closed| io::Error::other("closed"))
    })))
}


fn trickle() -> PackageStream {
    Box::pin(stream::unfold((), |()| async {
        sleep(Duration::from_secs(TRICKLE_SECONDS)).await;
        Some((Ok(vec![FILLER; SMALL_CHUNK]), ()))
    }))
}


fn budgeted() -> PackageStream {
    Box::pin(stream::unfold(0, |index: usize| async move {
        if index * MIB < SIXTY_FOUR_MIB {
            BUDGET.acquire().await.ok().map(|permit| {
                permit.forget();
                (Ok(vec![fill_of(index); MIB]), index + 1)
            })
        } else {
            None
        }
    }))
}


fn failing() -> PackageStream {
    Box::pin(stream::iter([Ok(vec![FILLER; SMALL_CHUNK]), Err(io::Error::other("secret-marker-9921"))]))
}


fn source(digest: &str) -> Result<PackageStream, PackageRefusal> {
    if !valid_digest(digest) {
        MALFORMED_CALLS.add_permits(1);
    }
    match digest.chars().next() {
        Some('0') => Ok(chunked(THREE_MIB, ODD_CHUNK)),
        Some('1') => Ok(chunked(usize::try_from(MAX_PACKAGE_BYTES).unwrap_or(0) + 1, MIB)),
        Some('2') => Ok(gated(&HELD)),
        Some('3') => Ok(Box::pin(stream::pending())),
        Some('4') => Ok(trickle()),
        Some('6') => Err(PackageRefusal::NotFound),
        Some('7') => Ok(failing()),
        Some('8') => Ok(budgeted()),
        Some('9') => Ok(gated(&CAPPED)),
        _ => Err(PackageRefusal::Unavailable),
    }
}


fn digest_of(first: char) -> String {
    first.to_string().repeat(FETCH_DIGEST_CHARS)
}


fn agent(index: usize) -> Identity {
    Identity {
        tenant: "acme".to_owned(),
        agent_id: format!("agent-{index}"),
    }
}


fn rig(max_concurrent: usize) -> (SharedState, SharedPackages) {
    let state = make_state(patient_settings(), recording_sink(new_stored()), envelope_source(Vec::new()));
    let mut packages = new_packages(Box::new(source));
    packages.max_concurrent = Box::new(move || max_concurrent);
    (state, Arc::new(packages))
}


fn open(state: &SharedState, packages: &SharedPackages, who: &Identity, first: char) -> Result<FrameStream, Status> {
    open_fetch(Arc::clone(state), Arc::clone(packages), who.clone(), &digest_of(first)).map(tonic::Response::into_inner)
}


fn refusal(outcome: Result<FrameStream, Status>) -> Result<Status, Box<dyn Error>> {
    outcome.err().ok_or_else(|| "the fetch was served".into())
}


async fn drained(frames: FrameStream) -> Result<Vec<Result<PackageFrame, Status>>, Box<dyn Error>> {
    bounded(frames.collect::<Vec<_>>()).await
}


fn bytes_of(items: &[Result<PackageFrame, Status>]) -> Vec<u8> {
    items
        .iter()
        .filter_map(|item| item.as_ref().ok())
        .flat_map(|frame| frame.data.clone())
        .collect()
}


fn end_of(items: &[Result<PackageFrame, Status>]) -> Option<Status> {
    items.last().and_then(|item| item.as_ref().err()).cloned()
}


async fn expected(total: usize) -> Vec<u8> {
    chunked(total, ODD_CHUNK).filter_map(|chunk| async move { chunk.ok() }).concat().await
}


#[tokio::test]
async fn three_mib_is_streamed_in_bounded_frames_equal_to_the_source() -> TestResult {
    let (state, packages) = rig(MAX_CONCURRENT_FETCHES);
    let items = drained(open(&state, &packages, &agent(1), '0')?).await?;
    assert!(items.iter().all(|item| item
        .as_ref()
        .is_ok_and(|frame| !frame.data.is_empty() && frame.data.len() <= FETCH_FRAME_BYTES)));
    assert!(items.len() >= MIN_THREE_MIB_FRAMES);
    assert_eq!(bytes_of(&items), expected(THREE_MIB).await);
    assert_eq!(counter(&state.counters.fetch_served), 1);
    Ok(())
}


#[test]
fn the_constants_are_pinned() -> TestResult {
    assert_eq!(FETCH_FRAME_BYTES, PINNED_FRAME_BYTES);
    assert_eq!(FETCH_DEADLINE_SECONDS, PINNED_DEADLINE_SECONDS);
    assert_eq!(FETCH_IDLE_SECONDS, PINNED_IDLE_SECONDS);
    assert_eq!(MAX_CONCURRENT_FETCHES, PINNED_CONCURRENT);
    let largest = FetchRequest { sha256: digest_of('f') };
    assert_eq!(largest.encoded_len(), MAX_FETCH_REQUEST_BYTES);
    assert_eq!(PackageFrame::default().encoded_len(), 0);
    Ok(())
}


#[test]
fn the_digest_grammar_is_lowercase_hex_of_exactly_64_characters() -> TestResult {
    assert!(valid_digest(&digest_of('a')));
    assert!(valid_digest(&digest_of('0')));
    assert!(!valid_digest(""));
    assert!(!valid_digest(&digest_of('A')));
    assert!(!valid_digest(&digest_of('g')));
    assert!(!valid_digest(&digest_of('0')[1..]));
    assert!(!valid_digest(&format!("{}0", digest_of('0'))));
    assert!(!valid_digest(&format!("-{}", &digest_of('0')[1..])));
    assert!(!valid_digest(&format!("../{}", &digest_of('0')[DOTS..])));
    Ok(())
}


#[tokio::test]
async fn a_bad_digest_never_reaches_the_source() -> TestResult {
    let (state, packages) = rig(MAX_CONCURRENT_FETCHES);
    let bad = [
        "",
        "abc",
        "-1",
        "../etc/passwd",
        &digest_of('G'),
        &digest_of('A'),
        &format!("{}0", digest_of('0')),
    ];
    for digest in bad {
        let status = refusal(open_fetch(Arc::clone(&state), Arc::clone(&packages), agent(1), digest).map(tonic::Response::into_inner))?;
        assert_eq!(status.code(), Code::InvalidArgument);
        assert_eq!(status.message(), FETCH_MALFORMED_TEXT);
    }
    assert_eq!(counter(&state.counters.fetch_malformed), u64::try_from(bad.len())?);
    assert_eq!(counter(&state.counters.fetch_source_failed), 0);
    assert_eq!(MALFORMED_CALLS.available_permits(), 0);
    Ok(())
}


#[tokio::test]
async fn an_over_long_source_is_cut_at_the_package_cap_with_an_error() -> TestResult {
    let (state, packages) = rig(MAX_CONCURRENT_FETCHES);
    let items = drained(open(&state, &packages, &agent(1), '1')?).await?;
    assert_eq!(u64::try_from(bytes_of(&items).len())?, MAX_PACKAGE_BYTES);
    let end = end_of(&items).ok_or("no error at the end")?;
    assert_eq!(end.code(), Code::FailedPrecondition);
    assert_eq!(end.message(), FETCH_OVERSIZED_TEXT);
    assert_eq!(counter(&state.counters.fetch_oversized), 1);
    Ok(())
}


#[tokio::test]
async fn a_second_concurrent_fetch_by_one_agent_is_refused_and_another_agent_is_served() -> TestResult {
    let (state, packages) = rig(MAX_CONCURRENT_FETCHES);
    let first = open(&state, &packages, &agent(1), '2')?;
    let busy = refusal(open(&state, &packages, &agent(1), '0'))?;
    assert_eq!(busy.code(), Code::ResourceExhausted);
    assert_eq!(busy.message(), FETCH_AGENT_BUSY_TEXT);
    assert_eq!(counter(&state.counters.fetch_agent_limited), 1);
    assert_eq!(counter(&state.counters.fetch_capped), 0);
    let other = open(&state, &packages, &agent(OTHER_AGENT), '0')?;
    assert!(!bytes_of(&drained(other).await?).is_empty());
    HELD.add_permits(1);
    assert_eq!(bytes_of(&drained(first).await?).len(), SMALL_CHUNK);
    assert!(open(&state, &packages, &agent(1), '0').is_ok());
    Ok(())
}


#[tokio::test]
async fn the_gateway_wide_cap_refuses_the_next_agent_until_a_stream_ends() -> TestResult {
    let (state, packages) = rig(1);
    let holder = open(&state, &packages, &agent(1), '9')?;
    let full = refusal(open(&state, &packages, &agent(OTHER_AGENT), '0'))?;
    assert_eq!(full.code(), Code::ResourceExhausted);
    assert_eq!(full.message(), FETCH_FULL_TEXT);
    assert_eq!(counter(&state.counters.fetch_capped), 1);
    assert_eq!(counter(&state.counters.fetch_agent_limited), 0);
    CAPPED.add_permits(1);
    drained(holder).await?;
    let served = open(&state, &packages, &agent(OTHER_AGENT), '0')?;
    assert!(!bytes_of(&drained(served).await?).is_empty());
    Ok(())
}


#[tokio::test]
async fn a_flood_of_distinct_agents_never_exceeds_the_gateway_cap() -> TestResult {
    let (state, packages) = rig(FLOOD_CAP);
    let outcomes: Vec<Result<FrameStream, Status>> = (0..FLOOD_AGENTS).map(|index| open(&state, &packages, &agent(index), '3')).collect();
    let served = outcomes.iter().filter(|outcome| outcome.is_ok()).count();
    assert_eq!(served, FLOOD_CAP);
    assert_eq!(counter(&state.counters.fetch_capped), u64::try_from(FLOOD_AGENTS - FLOOD_CAP)?);
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn an_idle_source_ends_the_fetch_after_the_idle_gap() -> TestResult {
    let (state, packages) = rig(MAX_CONCURRENT_FETCHES);
    let started = Instant::now();
    let items = drained(open(&state, &packages, &agent(1), '3')?).await?;
    let end = end_of(&items).ok_or("no error at the end")?;
    assert_eq!(end.code(), Code::DeadlineExceeded);
    assert_eq!(end.message(), FETCH_IDLE_TEXT);
    assert_eq!(started.elapsed().as_secs(), FETCH_IDLE_SECONDS);
    assert_eq!(counter(&state.counters.fetch_idle_timeouts), 1);
    assert_eq!(counter(&state.counters.fetch_deadlines), 0);
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_trickling_source_ends_at_the_total_deadline() -> TestResult {
    let (state, packages) = rig(MAX_CONCURRENT_FETCHES);
    let started = Instant::now();
    let items = tokio::time::timeout(
        Duration::from_secs(FETCH_DEADLINE_SECONDS * GUARD_FACTOR),
        open(&state, &packages, &agent(1), '4')?.collect::<Vec<_>>(),
    )
    .await?;
    let end = end_of(&items).ok_or("no error at the end")?;
    assert_eq!(end.code(), Code::DeadlineExceeded);
    assert_eq!(end.message(), FETCH_DEADLINE_TEXT);
    assert_eq!(started.elapsed().as_secs(), FETCH_DEADLINE_SECONDS);
    assert_eq!(bytes_of(&items).len(), TRICKLE_CHUNKS * SMALL_CHUNK);
    assert_eq!(counter(&state.counters.fetch_deadlines), 1);
    assert_eq!(counter(&state.counters.fetch_idle_timeouts), 0);
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_client_that_takes_no_frame_loses_its_fetch_and_its_slot() -> TestResult {
    let (state, packages) = rig(MAX_CONCURRENT_FETCHES);
    let unread = open(&state, &packages, &agent(1), '0')?;
    assert!(refusal(open(&state, &packages, &agent(1), '0')).is_ok());
    sleep(Duration::from_secs(FETCH_IDLE_SECONDS + 1)).await;
    assert_eq!(counter(&state.counters.fetch_send_timeouts), 1);
    assert!(open(&state, &packages, &agent(1), '0').is_ok());
    drop(unread);
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_client_that_goes_away_gives_the_slot_back() -> TestResult {
    let (state, packages) = rig(MAX_CONCURRENT_FETCHES);
    drop(open(&state, &packages, &agent(1), '0')?);
    sleep(Duration::from_millis(SETTLE_MILLIS)).await;
    assert_eq!(counter(&state.counters.fetch_send_timeouts), 0);
    assert!(open(&state, &packages, &agent(1), '0').is_ok());
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn nothing_accumulates_when_the_client_reads_nothing_and_all_64_mib_flow_when_it_reads() -> TestResult {
    let (state, packages) = rig(MAX_CONCURRENT_FETCHES);
    BUDGET.add_permits(BUDGET_PERMITS);
    let frames = open(&state, &packages, &agent(1), '8')?;
    sleep(Duration::from_millis(SETTLE_MILLIS)).await;
    assert!(BUDGET_PERMITS - BUDGET.available_permits() <= MAX_PRODUCED_UNREAD);
    let items = drained(frames).await?;
    assert_eq!(bytes_of(&items).len(), SIXTY_FOUR_MIB);
    assert!(items
        .iter()
        .all(|item| item.as_ref().is_ok_and(|frame| frame.data.len() <= FETCH_FRAME_BYTES)));
    assert!(end_of(&items).is_none());
    Ok(())
}


#[tokio::test]
async fn source_refusals_are_named_counted_and_free_the_slot() -> TestResult {
    let (state, packages) = rig(MAX_CONCURRENT_FETCHES);
    let missing = refusal(open(&state, &packages, &agent(1), '6'))?;
    assert_eq!((missing.code(), missing.message()), (Code::NotFound, FETCH_NOT_FOUND_TEXT));
    let down = refusal(open(&state, &packages, &agent(1), '5'))?;
    assert_eq!((down.code(), down.message()), (Code::Unavailable, FETCH_UNAVAILABLE_TEXT));
    assert_eq!(counter(&state.counters.fetch_not_found), 1);
    assert_eq!(counter(&state.counters.fetch_source_failed), 1);
    assert!(open(&state, &packages, &agent(1), '0').is_ok());
    Ok(())
}


#[tokio::test]
async fn a_source_that_fails_mid_stream_ends_with_a_fixed_status_and_no_source_text() -> TestResult {
    let (state, packages) = rig(MAX_CONCURRENT_FETCHES);
    let items = drained(open(&state, &packages, &agent(1), '7')?).await?;
    assert_eq!(bytes_of(&items).len(), SMALL_CHUNK);
    let end = end_of(&items).ok_or("no error at the end")?;
    assert_eq!((end.code(), end.message()), (Code::Unavailable, FETCH_FAILED_TEXT));
    assert!(!format!("{end:?}").contains("secret-marker"));
    assert_eq!(counter(&state.counters.fetch_source_failed), 1);
    Ok(())
}


fn grpc_body(payload: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0];
    bytes.extend(u32::try_from(payload.len()).unwrap_or(u32::MAX).to_be_bytes());
    bytes.extend(payload);
    bytes
}


fn route_request(identity: Option<&Identity>, digest: &str) -> Result<Request<Body>, Box<dyn Error>> {
    let payload = FetchRequest { sha256: digest.to_owned() }.encode_to_vec();
    let mut request = Request::builder()
        .method("POST")
        .uri(FETCH_PATH)
        .header("content-type", "application/grpc")
        .body(Body::from(grpc_body(&payload)))?;
    if let Some(known) = identity {
        request.extensions_mut().insert(known.clone());
    }
    Ok(request)
}


#[tokio::test]
async fn the_route_serves_an_identified_agent_and_refuses_the_rest() -> TestResult {
    let (state, packages) = rig(MAX_CONCURRENT_FETCHES);
    let anonymous = packages_route(Arc::clone(&state), Arc::clone(&packages), route_request(None, &digest_of('0'))?).await?;
    let status = Status::from_header_map(anonymous.headers()).ok_or("no status")?;
    assert_eq!(status.code(), Code::Unauthenticated);
    assert_eq!(counter(&state.counters.fetch_served), 0);
    let served = packages_router(Arc::clone(&state), Arc::clone(&packages))
        .oneshot(route_request(Some(&agent(1)), &digest_of('0'))?)
        .await?;
    assert_eq!(served.status(), http::StatusCode::OK);
    let body = bounded(served.into_body().collect()).await??.to_bytes();
    assert!(body.len() > THREE_MIB);
    assert_eq!(body.get(..1), Some(&[0][..]));
    let plain = channel_router(Arc::clone(&state))
        .oneshot(route_request(Some(&agent(1)), &digest_of('0'))?)
        .await?;
    assert_eq!(plain.status(), http::StatusCode::NOT_FOUND);
    Ok(())
}


#[tokio::test]
async fn a_padded_request_is_refused_by_the_codec_and_counted_before_any_source_call() -> TestResult {
    let (state, packages) = rig(MAX_CONCURRENT_FETCHES);
    let padded = format!("{}{}", digest_of('0'), "0".repeat(PADDING));
    let response = packages_router(Arc::clone(&state), Arc::clone(&packages))
        .oneshot(route_request(Some(&agent(1)), &padded)?)
        .await?;
    let status = Status::from_header_map(response.headers()).ok_or("no status")?;
    assert_eq!(status.code(), Code::OutOfRange);
    assert_eq!(counter(&state.counters.oversized), 1);
    assert_eq!(counter(&state.counters.fetch_malformed), 0);
    assert_eq!(counter(&state.counters.fetch_served), 0);
    Ok(())
}


#[tokio::test]
async fn over_real_tls_a_package_is_fetched_beside_the_heartbeat_and_a_bad_source_is_refused() -> TestResult {
    let (state, packages) = rig(MAX_CONCURRENT_FETCHES);
    let dir = long_tempdir()?;
    let platform: Platform = make_platform()?;
    let paths = server_paths(dir.path(), &platform)?;
    let router = packages_router(Arc::clone(&state), Arc::clone(&packages));
    let server = start_server_routed(
        &paths,
        empty_revocation(&paths)?,
        Arc::clone(&state),
        TcpListener::bind("127.0.0.1:0").await?,
        router,
    )
    .await?;
    let agent_paths = client_paths(dir.path(), "agent", &platform, &platform.agent_ca, &agent_spec(&[AGENT_URI]))?;
    let fetching = bounded(connect_channel(server.address, client_config(&agent_paths)?, SERVER_NAME)).await??;
    let shared = bounded(connect_channel(server.address, client_config(&agent_paths)?, SERVER_NAME)).await??;
    assert_eq!(bounded(heartbeat(shared.clone(), "test")).await??.agent_id, agent_identity().agent_id);
    let received = fetch_over(fetching.clone(), &digest_of('0')).await?;
    let sum = HEXLOWER.encode(ring::digest::digest(&ring::digest::SHA256, &bytes_of(&received)).as_ref());
    let wanted = HEXLOWER.encode(ring::digest::digest(&ring::digest::SHA256, &expected(THREE_MIB).await).as_ref());
    writeln!(io::stdout(), "fetched {} bytes over TLS, sha256 {sum}", bytes_of(&received).len())?;
    assert_eq!(sum, wanted);
    assert!(end_of(&received).is_none());
    let cut = fetch_over(fetching.clone(), &digest_of('7')).await?;
    writeln!(
        io::stdout(),
        "truncated source: {} bytes then {:?}",
        bytes_of(&cut).len(),
        end_of(&cut).map(|status| status.code())
    )?;
    assert_eq!(end_of(&cut).map(|status| status.code()), Some(Code::Unavailable));
    let over = fetch_over(fetching, &digest_of('1')).await?;
    writeln!(
        io::stdout(),
        "over-cap source: {} bytes then {:?}",
        bytes_of(&over).len(),
        end_of(&over).map(|status| status.code())
    )?;
    assert_eq!(u64::try_from(bytes_of(&over).len())?, MAX_PACKAGE_BYTES);
    assert_eq!(end_of(&over).map(|status| status.code()), Some(Code::FailedPrecondition));
    let missing = fetch_over(shared, &digest_of('6')).await?;
    assert_eq!(end_of(&missing).map(|status| status.code()), Some(Code::NotFound));
    stop_server(server).await?;
    Ok(())
}


async fn fetch_over(channel: tonic::transport::Channel, digest: &str) -> Result<Vec<Result<PackageFrame, Status>>, Box<dyn Error>> {
    let mut grpc = ready_grpc(channel).await?;
    let outcome = grpc
        .server_streaming(
            tonic::Request::new(FetchRequest { sha256: digest.to_owned() }),
            PathAndQuery::from_static(FETCH_PATH),
            ProstCodec::<FetchRequest, PackageFrame>::default(),
        )
        .await;
    match outcome {
        Ok(response) => Ok(bounded(response.into_inner().collect::<Vec<_>>()).await?),
        Err(status) => Ok(vec![Err(status)]),
    }
}
