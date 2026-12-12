use crate::harness::{bounded, init_logging};
use crate::spool_refused::captured_log;
use crate::state::{envelope_source, make_state, new_stored, recording_sink};
use crate::types::TestResult;
use agent_channel::client::record_verdict;
use agent_channel::commands::MAX_ENVELOPE_FILE_BYTES;
use agent_channel::limits::open_stream;
use agent_channel::model::{
    ChannelSettings, CommandRun, CommandVerdict, Identity, MAX_KEPT_REFUSALS, MAX_SUBSCRIBE_ENVELOPES, SUBSCRIBE_STREAM_SECONDS,
};
use agent_channel::proto::SubscribeRequest;
use agent_channel::services::subscribe;
use agent_channel::types::{CommandSource, SharedState};
use futures_util::{stream, StreamExt};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tonic::{Code, Request};


const SMALL: &[u8] = b"small";


const SECRET_MARKER: &str = "SECRET-MARKER-9f3a";


const EXTRA_ITEMS: usize = 1;


const JUNK_VERDICTS: usize = MAX_KEPT_REFUSALS + 6;


fn identity() -> Identity {
    Identity {
        tenant: "acme".to_owned(),
        agent_id: "agent-1".to_owned(),
    }
}


fn identified(message: SubscribeRequest) -> Request<SubscribeRequest> {
    let mut request = Request::new(message);
    request.extensions_mut().insert(identity());
    request
}


fn state_with(commands: CommandSource, streams: usize) -> SharedState {
    make_state(
        ChannelSettings {
            max_streams_per_agent: streams,
            ..ChannelSettings::default()
        },
        recording_sink(new_stored()),
        commands,
    )
}


async fn delivered(state: &SharedState) -> Result<Vec<Vec<u8>>, Box<dyn std::error::Error>> {
    let response = subscribe(Arc::clone(state), identified(SubscribeRequest::default())).await?;
    let items = bounded(response.into_inner().collect::<Vec<_>>()).await?;
    Ok(items
        .into_iter()
        .map(|item| item.map(|envelope| envelope.envelope))
        .collect::<Result<_, _>>()?)
}


#[tokio::test]
async fn a_source_above_the_count_cap_delivers_the_cap() -> TestResult {
    let state = state_with(envelope_source(vec![SMALL.to_vec(); MAX_SUBSCRIBE_ENVELOPES + EXTRA_ITEMS]), 1);
    assert_eq!(delivered(&state).await?.len(), MAX_SUBSCRIBE_ENVELOPES);
    Ok(())
}


#[tokio::test]
async fn an_oversized_item_is_dropped_counted_and_logged_by_size_while_the_next_is_delivered() -> TestResult {
    init_logging()?;
    let (captured, _guard) = captured_log();
    let largest = vec![b'a'; usize::try_from(MAX_ENVELOPE_FILE_BYTES)?];
    let mut oversized = vec![b'b'; usize::try_from(MAX_ENVELOPE_FILE_BYTES)? + 1];
    oversized.extend_from_slice(SECRET_MARKER.as_bytes());
    let oversized_size = oversized.len();
    let state = state_with(envelope_source(vec![oversized, largest.clone(), SMALL.to_vec()]), 1);
    assert_eq!(delivered(&state).await?, vec![largest, SMALL.to_vec()]);
    assert_eq!(state.counters.envelopes_oversized.load(Ordering::Relaxed), 1);
    let log = String::from_utf8(captured.lock().map_err(|_| "poisoned")?.clone())?;
    assert!(log.contains("command envelope too large, dropped"));
    assert!(log.contains(&oversized_size.to_string()));
    assert!(log.contains("command envelope delivered") && log.contains("agent-1"));
    assert!(!log.contains(SECRET_MARKER) && !log.contains("bbbb"));
    Ok(())
}


#[tokio::test]
async fn a_pending_source_ends_after_the_deadline_and_gives_its_slot_back() -> TestResult {
    let commands: CommandSource = Box::new(|_identity| Box::pin(stream::iter(vec![SMALL.to_vec()]).chain(stream::pending())));
    let state = state_with(commands, 1);
    tokio::time::pause();
    let response = subscribe(Arc::clone(&state), identified(SubscribeRequest::default())).await?;
    let refused = subscribe(Arc::clone(&state), identified(SubscribeRequest::default())).await;
    assert_eq!(refused.err().map(|status| status.code()), Some(Code::ResourceExhausted));
    let mut held = response.into_inner();
    assert_eq!(
        bounded(held.next()).await?.map(|item| item.map(|envelope| envelope.envelope).ok()),
        Some(Some(SMALL.to_vec()))
    );
    let started = tokio::time::Instant::now();
    assert!(bounded(held.next()).await?.is_none());
    assert!(started.elapsed() >= Duration::from_secs(SUBSCRIBE_STREAM_SECONDS));
    drop(held);
    assert!(open_stream(&state, &identity()).is_ok());
    Ok(())
}


#[tokio::test]
async fn the_source_gets_the_certificate_identity_and_a_foreign_claim_never_reaches_it() -> TestResult {
    let seen: Arc<Mutex<Vec<Identity>>> = Arc::default();
    let calls = Arc::new(AtomicU64::new(0));
    let (recorded, counted) = (Arc::clone(&seen), Arc::clone(&calls));
    let commands: CommandSource = Box::new(move |who| {
        counted.fetch_add(1, Ordering::SeqCst);
        recorded.lock().unwrap_or_else(PoisonError::into_inner).push(who);
        Box::pin(stream::iter(vec![SMALL.to_vec()]))
    });
    let state = state_with(commands, 1);
    let foreign = subscribe(
        Arc::clone(&state),
        identified(SubscribeRequest {
            agent_id: "agent-2".to_owned(),
            ..SubscribeRequest::default()
        }),
    )
    .await;
    assert_eq!(foreign.err().map(|status| status.code()), Some(Code::PermissionDenied));
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert_eq!(delivered(&state).await?, vec![SMALL.to_vec()]);
    assert_eq!(*seen.lock().map_err(|_| "poisoned")?, vec![identity()]);
    Ok(())
}


#[test]
fn more_refusals_than_the_kept_cap_are_counted_and_only_the_cap_is_kept() -> TestResult {
    init_logging()?;
    let run = (0..JUNK_VERDICTS).fold(CommandRun::default(), |run, _index| {
        record_verdict(
            run,
            CommandVerdict {
                digest: vec![0],
                accepted: false,
                reason: "junk".to_owned(),
            },
        )
    });
    assert_eq!(run.refused, u64::try_from(JUNK_VERDICTS)?);
    assert_eq!(run.refusals.len(), MAX_KEPT_REFUSALS);
    Ok(())
}
