use crate::harness::{bounded, scoped_logging};
use crate::types::TestResult;
use crate::unary::dial;
use agent_channel::desktop_client::{claim_desktop, granted_of, valid_password, valid_token};
use agent_channel::error::ChannelError;
use agent_channel::model::{DESKTOP_CLIENT_REFUSED_TEXT, DESKTOP_PATH, DESKTOP_REPLY_SECONDS, MAX_DESKTOP_GRANT_BYTES, MAX_DESKTOP_TOKEN_BYTES};
use agent_channel::proto::{DesktopClaim, DesktopConsent, DesktopGrant};
use axum::Router;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder;
use hyper_util::service::TowerToHyperService;
use secrecy::ExposeSecret;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};
use tonic::server::Grpc;
use tonic::{Code, Status};
use tonic_prost::ProstCodec;
use tower::service_fn;


const SESSION: &str = "0123456789abcdef0123456789abcdef";


const PASSWORD: &str = "00112233445566778899aabbccddeeff";


const MARKER: &str = "SERVER-MARKER-5521";


const LONG_WAIT_SECONDS: u64 = 600;


const TOKEN_LENGTH: usize = 64;


const PADDING_BYTES: usize = 1_000;


const PASSWORD_SHORT: usize = 31;


const PASSWORD_LONG: usize = 33;


const REMOTE_DESKTOP_MODEL: &str = include_str!("../../../remote-desktop/src/model.rs");


#[derive(Clone, PartialEq, prost::Message)]
pub struct Reply {
    #[prost(string, tag = "1")]
    pub device_token: String,
    #[prost(string, tag = "2")]
    pub password: String,
    #[prost(bytes = "vec", tag = "99")]
    pub padding: Vec<u8>,
}


#[derive(Clone)]
pub enum Script {
    Reply(Reply),
    Refuse(Code),
}


pub struct Served {
    pub address: SocketAddr,
    pub seen: Arc<Mutex<Vec<DesktopClaim>>>,
    pub handle: JoinHandle<()>,
}


fn reply_of(token: &str, password: &str) -> Reply {
    Reply {
        device_token: token.to_owned(),
        password: password.to_owned(),
        padding: Vec::new(),
    }
}


fn router(script: Script, delay: Option<Duration>, seen: Arc<Mutex<Vec<DesktopClaim>>>) -> Router {
    Router::new().route_service(
        DESKTOP_PATH,
        service_fn(move |request: http::Request<axum::body::Body>| {
            let outer_script = script.clone();
            let outer_seen = Arc::clone(&seen);
            async move {
                let response = Grpc::new(ProstCodec::<Reply, DesktopClaim>::default())
                    .unary(
                        service_fn(move |claim: tonic::Request<DesktopClaim>| {
                            let inner_script = outer_script.clone();
                            let inner_seen = Arc::clone(&outer_seen);
                            async move {
                                inner_seen.lock().map_err(|_| Status::internal("poisoned"))?.push(claim.into_inner());
                                if let Some(pause) = delay {
                                    sleep(pause).await;
                                }
                                match inner_script {
                                    Script::Reply(reply) => Ok(tonic::Response::new(reply)),
                                    Script::Refuse(code) => {
                                        let mut metadata = tonic::metadata::MetadataMap::new();
                                        metadata.insert("x-marker-trailer", tonic::metadata::MetadataValue::from_static(MARKER));
                                        Err(Status::with_details_and_metadata(
                                            code,
                                            MARKER,
                                            MARKER.as_bytes().to_vec().into(),
                                            metadata,
                                        ))
                                    }
                                }
                            }
                        }),
                        request,
                    )
                    .await;
                let mut marked = response;
                marked.headers_mut().insert("x-marker-header", http::HeaderValue::from_static(MARKER));
                Ok::<_, std::convert::Infallible>(marked)
            }
        }),
    )
}


async fn serve(script: Script, delay: Option<Duration>) -> Result<Served, Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let seen = Arc::new(Mutex::new(Vec::new()));
    let app = router(script, delay, Arc::clone(&seen));
    let handle = tokio::spawn(async move {
        match listener.accept().await {
            Ok((tcp, _peer)) => {
                let served = Builder::new(TokioExecutor::new())
                    .http2_only()
                    .serve_connection(TokioIo::new(tcp), TowerToHyperService::new(app))
                    .await;
                tracing::debug!(?served, "desktop test server connection ended");
            }
            Err(error) => tracing::warn!(%error, "desktop test server accept failed"),
        }
    });
    Ok(Served { address, seen, handle })
}


async fn claim_against(script: Script) -> Result<(Result<agent_channel::model::DesktopGranted, ChannelError>, Served), Box<dyn std::error::Error>> {
    let served = serve(script, None).await?;
    let channel = bounded(dial(served.address)).await??;
    let outcome = bounded(claim_desktop(channel, SESSION, DesktopConsent::Granted)).await?;
    Ok((outcome, served))
}


fn is_grant_refusal(outcome: &Result<agent_channel::model::DesktopGranted, ChannelError>) -> bool {
    matches!(outcome, Err(ChannelError::DesktopGrant))
}


fn status_of(outcome: Result<agent_channel::model::DesktopGranted, ChannelError>) -> Option<Status> {
    match outcome {
        Err(ChannelError::Status(status)) => Some(*status),
        _ => None,
    }
}


#[tokio::test]
async fn a_valid_grant_is_returned_as_secrets_and_the_claim_carries_the_session_and_consent() -> TestResult {
    let _logging = scoped_logging();
    let token = "A-b_9".repeat(TOKEN_LENGTH);
    let (outcome, served) = claim_against(Script::Reply(reply_of(&token, PASSWORD))).await?;
    let granted = outcome?;
    assert_eq!(granted.device_token.expose_secret(), token);
    assert_eq!(granted.password.expose_secret(), PASSWORD);
    let printed = format!("{granted:?}");
    assert!(!printed.contains(&token) && !printed.contains(PASSWORD));
    let seen = served.seen.lock().map_err(|_| "poisoned")?;
    assert_eq!(seen.len(), 1);
    assert_eq!(seen.first().map(|claim| claim.session_id.as_str()), Some(SESSION));
    assert_eq!(seen.first().map(|claim| claim.consent), Some(DesktopConsent::Granted as i32));
    served.handle.abort();
    Ok(())
}


#[tokio::test]
async fn a_token_outside_the_grammar_is_refused_over_the_wire() -> TestResult {
    let _logging = scoped_logging();
    let longest = "a".repeat(MAX_DESKTOP_TOKEN_BYTES);
    let (accepted, served) = claim_against(Script::Reply(reply_of(&longest, PASSWORD))).await?;
    assert!(accepted.is_ok());
    served.handle.abort();
    let too_long = "a".repeat(MAX_DESKTOP_TOKEN_BYTES + 1);
    let (oversized, big) = claim_against(Script::Reply(reply_of(&too_long, PASSWORD))).await?;
    assert_eq!(status_of(oversized).map(|status| status.code()), Some(Code::OutOfRange));
    big.handle.abort();
    for bad in ["", "abc=", "a+b", "a/b", "a b", "tok\u{e9}n"] {
        let (outcome, rejected) = claim_against(Script::Reply(reply_of(bad, PASSWORD))).await?;
        assert!(is_grant_refusal(&outcome), "token {bad:?}");
        rejected.handle.abort();
    }
    Ok(())
}


#[tokio::test]
async fn a_password_outside_the_grammar_is_refused_over_the_wire() -> TestResult {
    let _logging = scoped_logging();
    let upper = PASSWORD.to_uppercase();
    let non_hex = "g".repeat(PASSWORD.len());
    let short = "a".repeat(PASSWORD_SHORT);
    let long = "a".repeat(PASSWORD_LONG);
    for bad in ["", upper.as_str(), non_hex.as_str(), short.as_str(), long.as_str()] {
        let (outcome, served) = claim_against(Script::Reply(reply_of("token", bad))).await?;
        assert!(is_grant_refusal(&outcome), "password {bad:?}");
        served.handle.abort();
    }
    Ok(())
}


#[test]
fn the_grammar_functions_decide_each_condition_alone() -> TestResult {
    assert!(valid_token("a") && valid_token("Z-_9"));
    assert!(!valid_token(&"a".repeat(MAX_DESKTOP_TOKEN_BYTES + 1)) && valid_token(&"a".repeat(MAX_DESKTOP_TOKEN_BYTES)));
    assert!(!valid_token("") && !valid_token("a=") && !valid_token("a+"));
    assert!(valid_password(PASSWORD));
    assert!(!valid_password("") && !valid_password(&PASSWORD.to_uppercase()));
    assert!(granted_of(DesktopGrant {
        device_token: "token".to_owned(),
        password: PASSWORD.to_owned(),
    })
    .is_ok());
    assert!(granted_of(DesktopGrant {
        device_token: "=".to_owned(),
        password: PASSWORD.to_owned(),
    })
    .is_err());
    assert!(granted_of(DesktopGrant {
        device_token: "token".to_owned(),
        password: "x".to_owned(),
    })
    .is_err());
    Ok(())
}


#[tokio::test]
async fn a_reply_above_the_grant_bound_is_refused_even_when_the_padding_is_an_unknown_field() -> TestResult {
    let _logging = scoped_logging();
    let mut padded = reply_of("token", PASSWORD);
    padded.padding = vec![0; PADDING_BYTES];
    let (outcome, served) = claim_against(Script::Reply(padded)).await?;
    assert_eq!(status_of(outcome).map(|status| status.code()), Some(Code::OutOfRange));
    served.handle.abort();
    Ok(())
}


#[tokio::test]
async fn a_server_status_reaches_the_caller_as_its_code_and_a_fixed_text() -> TestResult {
    let _logging = scoped_logging();
    let (outcome, served) = claim_against(Script::Refuse(Code::PermissionDenied)).await?;
    let shown = match &outcome {
        Err(error) => {
            let sources = std::iter::successors(std::error::Error::source(error), |source| source.source())
                .map(|source| format!("{source} {source:?}"))
                .collect::<Vec<_>>()
                .join(" ");
            format!("{error} {error:?} {sources}")
        }
        Ok(_granted) => String::new(),
    };
    assert!(!shown.contains(MARKER));
    assert!(!shown.to_ascii_lowercase().contains("x-marker"));
    let status = status_of(outcome).ok_or("no status")?;
    assert_eq!(status.code(), Code::PermissionDenied);
    assert_eq!(status.message(), DESKTOP_CLIENT_REFUSED_TEXT);
    served.handle.abort();
    Ok(())
}


#[tokio::test]
async fn a_bad_session_id_is_refused_before_anything_is_sent() -> TestResult {
    let _logging = scoped_logging();
    let served = serve(Script::Reply(reply_of("token", PASSWORD)), None).await?;
    let channel = bounded(dial(served.address)).await??;
    for bad in ["", "0123456789ABCDEF0123456789abcdef", "0123456789abcdef0123456789abcde", "../x"] {
        let outcome = bounded(claim_desktop(channel.clone(), bad, DesktopConsent::Granted)).await?;
        assert!(matches!(outcome, Err(ChannelError::DesktopSessionId)), "id {bad:?}");
    }
    assert!(served.seen.lock().map_err(|_| "poisoned")?.is_empty());
    served.handle.abort();
    Ok(())
}


#[tokio::test]
async fn a_reply_after_the_window_is_a_timeout_never_a_grant() -> TestResult {
    let _logging = scoped_logging();
    let late = Duration::from_secs(DESKTOP_REPLY_SECONDS + 1);
    let served = serve(Script::Reply(reply_of("token", PASSWORD)), Some(late)).await?;
    let channel = bounded(dial(served.address)).await??;
    tokio::time::pause();
    let outcome = timeout(
        Duration::from_secs(LONG_WAIT_SECONDS),
        claim_desktop(channel, SESSION, DesktopConsent::Granted),
    )
    .await?;
    assert!(matches!(outcome, Err(ChannelError::CallTimedOut { seconds }) if seconds == DESKTOP_REPLY_SECONDS));
    served.handle.abort();
    Ok(())
}


#[tokio::test]
async fn a_reply_inside_the_window_is_a_grant() -> TestResult {
    let _logging = scoped_logging();
    let prompt = Duration::from_secs(DESKTOP_REPLY_SECONDS - 1);
    let served = serve(Script::Reply(reply_of("token", PASSWORD)), Some(prompt)).await?;
    let channel = bounded(dial(served.address)).await??;
    tokio::time::pause();
    let outcome = timeout(
        Duration::from_secs(LONG_WAIT_SECONDS),
        claim_desktop(channel, SESSION, DesktopConsent::Granted),
    )
    .await?;
    assert!(outcome.is_ok());
    served.handle.abort();
    Ok(())
}


#[test]
fn the_constants_agree_with_the_server_and_remote_desktop() -> TestResult {
    let expected = format!("pub const MAX_TOKEN_BYTES: usize = {MAX_DESKTOP_TOKEN_BYTES};");
    assert!(REMOTE_DESKTOP_MODEL.contains(&expected));
    let largest = DesktopGrant {
        device_token: "a".repeat(MAX_DESKTOP_TOKEN_BYTES),
        password: PASSWORD.to_owned(),
    };
    assert_eq!(prost::Message::encoded_len(&largest), MAX_DESKTOP_GRANT_BYTES);
    Ok(())
}
