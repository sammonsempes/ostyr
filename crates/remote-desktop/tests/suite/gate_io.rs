use crate::common::gate::{
    actions, failing_keepalive, finished, refusal_counts, rig, rig_full, wait_until, GARBAGE_FRAME, HANG_GUARD_SECONDS, RELAY_KEY, SHORT_MILLIS,
    THREE,
};
use crate::common::types::TestResult;
use crate::common::NOW;
use futures_util::FutureExt;
use remote_desktop::error::{ClaimError, CodecError, FrameError, TokenError};
use remote_desktop::gate::{
    admit_stream, enable_keepalive, end_name, frame_reason, handle_accepted, is_resource_error, pool_reason, serve, session_hex, split_stream,
    tcp_connect, token_reason, unix_now,
};
use remote_desktop::gate_model::{End, Limits, ListenSwitch, PoolRefusal};
use remote_desktop::model::SESSION_ID_LENGTH;
use remote_desktop::sign::os_random;
use remote_desktop::types::ShutdownSignal;
use socket2::SockRef;
use std::io;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::time::timeout;


const EMFILE: i32 = 24;


const SESSION_BYTE: u8 = 0xab;


const TWO_COUNT: u64 = 2;


const EPERM: i32 = 1;


async fn pair() -> Result<(TcpStream, TcpStream), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let connecting = TcpStream::connect(listener.local_addr()?);
    let (accepted, outcome) = tokio::join!(listener.accept(), connecting);
    Ok((accepted?.0, outcome?))
}


fn stop_of(receiver: oneshot::Receiver<()>) -> ShutdownSignal {
    Box::pin(async move {
        drop(receiver.await);
    })
}


#[test]
fn reasons_are_fixed_names_for_every_frame_error_end_and_pool_refusal() -> TestResult {
    let frame_cases = [
        (FrameError::Truncated, "frame_read"),
        (FrameError::Read(io::ErrorKind::TimedOut), "frame_read"),
        (FrameError::TooLarge, "frame_header"),
        (FrameError::EmptyBody, "frame_header"),
        (FrameError::NonMinimalHeader, "frame_header"),
        (FrameError::Malformed, "frame_body"),
        (FrameError::WrongVariant, "frame_body"),
        (FrameError::NonCanonical, "frame_body"),
        (FrameError::EmptyField, "frame_body"),
    ];
    assert!(frame_cases.iter().all(|(error, name)| frame_reason(error) == *name));
    assert_eq!(pool_reason(PoolRefusal::Total, "t", "s"), "t");
    assert_eq!(pool_reason(PoolRefusal::Source, "t", "s"), "s");
    let ends = [
        (End::PeerClosed, "peer_closed"),
        (End::ReadFailed, "read_failed"),
        (End::WriteFailed, "write_failed"),
        (End::WriteTimeout, "write_timeout"),
        (End::Idle, "idle"),
        (End::Lifetime, "lifetime"),
        (End::Cancelled, "cancelled"),
    ];
    assert!(ends.iter().all(|(end, name)| end_name(*end) == *name));
    assert_eq!(session_hex([SESSION_BYTE; SESSION_ID_LENGTH]), "ab".repeat(SESSION_ID_LENGTH));
    assert!(is_resource_error(&io::Error::from_raw_os_error(EMFILE)));
    assert!(!is_resource_error(&io::Error::from_raw_os_error(EPERM)));
    assert!(!is_resource_error(&io::Error::from(io::ErrorKind::Other)));
    Ok(())
}


#[test]
fn every_token_refusal_has_a_fixed_name_without_the_word_token() -> TestResult {
    let encoding = data_encoding::BASE64URL_NOPAD.decode(b"!!").err().ok_or("decoded")?;
    let cases = [
        (TokenError::TooLarge, "oversize"),
        (TokenError::BadEncoding(encoding), "bad_encoding"),
        (TokenError::Malformed(CodecError::TrailingBytes), "malformed"),
        (TokenError::UnknownKey, "unknown_key"),
        (TokenError::KeyRevoked, "key_revoked"),
        (TokenError::KeyOutsideValidity, "key_validity"),
        (TokenError::BadSignature, "bad_signature"),
        (TokenError::KeyIdMismatch, "key_id_mismatch"),
        (TokenError::InvalidLifetime, "invalid_lifetime"),
        (TokenError::LifetimeTooLong, "lifetime_too_long"),
        (TokenError::Expired, "expired"),
        (TokenError::NotYetValid, "not_yet_valid"),
        (TokenError::Claims(ClaimError::Subject), "claims"),
        (TokenError::BadExpectation, "bad_expectation"),
        (TokenError::MissingRole, "missing_role"),
        (TokenError::MissingSessionEnd, "missing_session_end"),
        (TokenError::InvalidSessionEnd, "invalid_session_end"),
        (TokenError::SessionEndTooLong, "session_end_too_long"),
        (TokenError::WrongRole, "wrong_role"),
        (TokenError::WrongPeer, "wrong_peer"),
        (TokenError::WrongTenant, "wrong_tenant"),
        (TokenError::Replayed, "replayed"),
        (TokenError::ReplayFull, "replay_full"),
    ];
    assert!(cases.iter().all(|(error, name)| token_reason(error) == *name && !name.contains("token")));
    Ok(())
}


#[tokio::test]
async fn the_clock_the_keepalive_and_the_connector_work_on_real_sockets() -> TestResult {
    assert!(unix_now() > NOW);
    let (server, client) = pair().await?;
    enable_keepalive(&server)?;
    assert!(SockRef::from(&server).keepalive()?);
    drop(client);
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let connect = tcp_connect();
    let mut halves = timeout(Duration::from_secs(HANG_GUARD_SECONDS), connect(listener.local_addr()?)).await??;
    let (mut accepted, _peer) = listener.accept().await?;
    halves.write.write_all(b"abc").await?;
    let mut seen = [u8::MIN; THREE];
    accepted.read_exact(&mut seen).await?;
    assert_eq!(&seen, b"abc");
    let (other_server, other_client) = pair().await?;
    let mut split = split_stream(other_client);
    drop(other_server);
    let mut rest = Vec::new();
    split.read.read_to_end(&mut rest).await?;
    assert!(rest.is_empty());
    Ok(())
}


#[tokio::test]
async fn accept_errors_are_counted_and_a_resource_error_pauses_first() -> TestResult {
    let limits = Limits {
        accept_pause: Duration::from_millis(SHORT_MILLIS),
        ..Limits::default()
    };
    let rig = rig(limits)?;
    handle_accepted(&rig.gate, Err(io::Error::from_raw_os_error(EMFILE))).await;
    handle_accepted(&rig.gate, Err(io::Error::from_raw_os_error(EPERM))).await;
    assert_eq!(refusal_counts(&rig).get("accept_failed"), Some(&TWO_COUNT));
    Ok(())
}


#[tokio::test]
async fn a_failing_keepalive_closes_the_socket_and_is_counted() -> TestResult {
    let rig = rig_full(Limits::default(), None, os_random, RELAY_KEY, None, failing_keepalive)?;
    let (server, mut client) = pair().await?;
    admit_stream(&rig.gate, server, client.local_addr()?);
    assert_eq!(refusal_counts(&rig).get("keepalive_failed"), Some(&1));
    let mut rest = Vec::new();
    client.read_to_end(&mut rest).await?;
    assert!(rest.is_empty());
    Ok(())
}


#[tokio::test]
async fn serve_handles_a_real_connection_flushes_each_interval_and_a_last_time_at_stop() -> TestResult {
    let limits = Limits {
        summary: Duration::from_millis(SHORT_MILLIS),
        ..Limits::default()
    };
    let rig = rig(limits)?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let (stop, stopped) = oneshot::channel::<()>();
    let serving = tokio::spawn(serve(
        Arc::clone(&rig.gate),
        listener,
        Arc::new(ListenSwitch::default()),
        TcpListener::from_std,
        stop_of(stopped).shared(),
    ));
    let mut client = TcpStream::connect(address).await?;
    client.write_all(&GARBAGE_FRAME).await?;
    wait_until(|| actions(&rig).iter().any(|name| name.ends_with(".refusals"))).await;
    assert!(actions(&rig).iter().any(|name| name.ends_with(".refusals")));
    drop(stop);
    finished(tokio::spawn(async move {
        drop(serving.await);
    }))
    .await?;
    Ok(())
}
