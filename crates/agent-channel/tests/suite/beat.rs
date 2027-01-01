//! What the server hands on for a heartbeat: the certificate's identity and a checked version, once for each one accepted.


use crate::harness::{bounded, scoped_logging};
use crate::mounted::{finish, start_from, Gateway};
use crate::types::{TestResult, Told};
use agent_channel::client::{connect_channel, ready_grpc};
use agent_channel::model::{Identity, Sources, DEFAULT_MAX_REQUESTS_PER_WINDOW, HEARTBEAT_PATH};
use agent_channel::presence::{INVALID_VERSION, MAX_VERSION_BYTES};
use agent_channel::proto::{BeatReply, BeatRequest};
use agent_channel::types::BeatSink;
use http::uri::PathAndQuery;
use std::error::Error;
use std::sync::{Arc, PoisonError};
use tonic::transport::Channel;
use tonic::{Code, Status};
use tonic_prost::ProstCodec;


const FLOOD: u32 = 1000;


const FOUR_MIB: usize = 4_194_304;


fn recording(told: &Told) -> BeatSink {
    let kept = Arc::clone(told);
    Arc::new(move |identity, version| {
        kept.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((identity.clone(), version.to_owned()));
    })
}


fn versions(told: &Told) -> Vec<String> {
    let kept = told.lock().unwrap_or_else(PoisonError::into_inner);
    kept.iter().map(|(_identity, version)| version.clone()).collect()
}


fn certified() -> Identity {
    Identity {
        tenant: "acme".to_owned(),
        agent_id: "agent-1".to_owned(),
    }
}


async fn listening(told: &Told, window: Option<u32>) -> Result<(Gateway, Channel), Box<dyn Error>> {
    let beats = Some(recording(told));
    let gateway = start_from(|base| Sources { beats, ..base }, window).await?;
    let channel = bounded(connect_channel(gateway.address, Arc::clone(&gateway.config), &gateway.server_name)).await??;
    Ok((gateway, channel))
}


async fn beat_with(channel: &Channel, request: BeatRequest) -> Result<Result<BeatReply, Status>, Box<dyn Error>> {
    let mut grpc = ready_grpc(channel.clone()).await?;
    let answer = bounded(grpc.unary(
        tonic::Request::new(request),
        PathAndQuery::from_static(HEARTBEAT_PATH),
        ProstCodec::<BeatRequest, BeatReply>::default(),
    ))
    .await?;
    Ok(answer.map(tonic::Response::into_inner))
}


fn claiming(version: &str) -> BeatRequest {
    BeatRequest {
        agent_version: version.to_owned(),
        ..BeatRequest::default()
    }
}


fn code_of(answer: Result<BeatReply, Status>) -> Option<Code> {
    answer.err().map(|status| status.code())
}


#[tokio::test]
async fn one_heartbeat_is_handed_on_once_with_the_certificate_identity_and_its_version() -> TestResult {
    let _logging = scoped_logging();
    let told = Told::default();
    let (gateway, channel) = listening(&told, None).await?;
    let reply = beat_with(&channel, claiming("0.1.0")).await??;
    assert_eq!((reply.tenant.as_str(), reply.agent_id.as_str()), ("acme", "agent-1"));
    assert_eq!(
        *told.lock().unwrap_or_else(PoisonError::into_inner),
        vec![(certified(), "0.1.0".to_owned())]
    );
    finish(gateway).await
}


#[tokio::test]
async fn a_heartbeat_naming_another_agent_or_tenant_is_refused_and_never_handed_on() -> TestResult {
    let _logging = scoped_logging();
    let told = Told::default();
    let (gateway, channel) = listening(&told, None).await?;
    let other_agent = BeatRequest {
        agent_id: "agent-2".to_owned(),
        ..claiming("0.1.0")
    };
    let other_tenant = BeatRequest {
        tenant: "umbrella".to_owned(),
        ..claiming("0.1.0")
    };
    assert_eq!(code_of(beat_with(&channel, other_agent).await?), Some(Code::PermissionDenied));
    assert_eq!(code_of(beat_with(&channel, other_tenant).await?), Some(Code::PermissionDenied));
    assert!(versions(&told).is_empty());
    finish(gateway).await
}


#[tokio::test]
async fn a_flood_hands_on_what_the_request_limit_lets_through_and_nothing_more() -> TestResult {
    let _logging = scoped_logging();
    let told = Told::default();
    let (gateway, channel) = listening(&told, Some(DEFAULT_MAX_REQUESTS_PER_WINDOW)).await?;
    let mut refused = 0;
    for _beat in 0..FLOOD {
        let code = code_of(beat_with(&channel, claiming("0.1.0")).await?);
        assert!(matches!(code, None | Some(Code::ResourceExhausted)), "{code:?}");
        refused += u32::from(code.is_some());
    }
    assert_eq!(refused, FLOOD - DEFAULT_MAX_REQUESTS_PER_WINDOW);
    assert_eq!(versions(&told).len(), usize::try_from(DEFAULT_MAX_REQUESTS_PER_WINDOW)?);
    finish(gateway).await
}


#[tokio::test]
async fn a_version_that_is_none_is_handed_on_as_a_fixed_word_and_the_heartbeat_still_answered() -> TestResult {
    let _logging = scoped_logging();
    let told = Told::default();
    let (gateway, channel) = listening(&told, None).await?;
    let longest = "1".repeat(MAX_VERSION_BYTES);
    let good = ["0.1.0", "0.1.0-rc.1+5", "9", longest.as_str()];
    let too_long = "1".repeat(MAX_VERSION_BYTES + 1);
    let fragment = "0\",\"tenant\":\"b";
    let bad = [
        "",
        too_long.as_str(),
        "1.0\n",
        "1\u{1b}[31m",
        "1.0\u{e9}",
        "1\"",
        "1 0",
        "1_0",
        "v1.0",
        ".1",
        "-1",
        fragment,
    ];
    for version in good.iter().chain(&bad) {
        assert_eq!(beat_with(&channel, claiming(version)).await??.agent_id, "agent-1", "{version:?}");
    }
    let expected: Vec<&str> = good.into_iter().chain(bad.map(|_version| INVALID_VERSION)).collect();
    assert_eq!(versions(&told), expected);
    finish(gateway).await
}


#[tokio::test]
async fn a_version_of_four_mebibytes_is_refused_by_the_message_bound_and_never_handed_on() -> TestResult {
    let _logging = scoped_logging();
    let told = Told::default();
    let (gateway, channel) = listening(&told, None).await?;
    let answer = beat_with(&channel, claiming(&"1".repeat(FOUR_MIB))).await?;
    assert_eq!(code_of(answer), Some(Code::OutOfRange));
    assert!(versions(&told).is_empty());
    finish(gateway).await
}


#[tokio::test]
async fn the_reply_is_the_same_with_and_without_a_listener() -> TestResult {
    let _logging = scoped_logging();
    let told = Told::default();
    let (heard, heard_channel) = listening(&told, None).await?;
    let silent = start_from(|base| base, None).await?;
    let silent_channel = bounded(connect_channel(silent.address, Arc::clone(&silent.config), &silent.server_name)).await??;
    let with_listener = beat_with(&heard_channel, claiming("0.1.0")).await??;
    assert_eq!(beat_with(&silent_channel, claiming("0.1.0")).await??, with_listener);
    assert_eq!(versions(&told).len(), 1);
    finish(heard).await?;
    finish(silent).await
}
