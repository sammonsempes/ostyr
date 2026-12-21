use crate::harness::{bounded, init_logging};
use crate::pki::{make_authority, Authority};
use crate::types::TestResult;
use crate::unary::dial;
use agent_channel::desktop_client::sign_message;
use agent_channel::error::ChannelError;
use agent_channel::model::{
    ShellClaimInput, ShellOrder, CLAIM_SIGNATURE_SCHEME, SHELL_CLAIM_CLIENT_REFUSED_TEXT, SHELL_CLAIM_PATH, SHELL_CLAIM_SECONDS,
};
use agent_channel::proto::{ShellClaimReply, ShellClaimRequest};
use agent_channel::shell_claim_client::{
    build_shell_claim, claim_shell, claim_shell_identified, claim_shell_with_keys, production_claim, shell_expectation_of, shell_unready_failure,
};
use agent_channel::tls::provider;
use agent_command::desktop_claim::{new_claim_keypair, MAX_CLAIM_CERT_BYTES};
use agent_command::model::{KeyClass, TrustedKey, TrustedKeys};
use agent_command::shell_claim::{
    new_shell_secret, parse_shell_claim, seal_secret, sign_shell_reply, ParsedShellClaim, ShellClaimFields, ShellReplyFields, ShellSecret,
};
use agent_command::shell_frame::{open_channel, seal, Outgoing, Role};
use agent_command::sign::os_random;
use agent_command::types::BoxError;
use axum::Router;
use ed25519_dalek::{Signer, SigningKey};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder;
use hyper_util::service::TowerToHyperService;
use rcgen::string::Ia5String;
use rcgen::{CertificateParams, ExtendedKeyUsagePurpose, KeyPair, SanType, PKCS_ED25519};
use ring::digest::{digest, SHA256};
use ring::signature::{UnparsedPublicKey, ECDSA_P256_SHA256_ASN1};
use rustls::version::TLS13;
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::error::Error;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tonic::server::Grpc;
use tonic::{Code, Status};
use tonic_prost::ProstCodec;
use tower::service_fn;
use x509_parser::parse_x509_certificate;


const TENANT: &str = "acme";


const AGENT: &str = "pc-1";


const IDENTITY_URI: &str = "urn:ostyr:agent:acme:pc-1";


const SESSION: &str = "shell-session_01.A";


const OTHER_SESSION: &str = "shell-session_02.B";


const KEY_ID: &str = "shell-1";


const PROOF_TENANT: &str = "proof-tenant";


const PROOF_AGENT: &str = "proof-agent";


const PROOF_SESSION: &str = "proof-session";


const SECRET_FILL: u8 = 0x77;


const MARKER: &str = "SERVER-MARKER-5521";


const NOW: u64 = 1_800_000_000;


const VALID_FOR: u64 = 1_000_000;


const REPLY_SEED: u8 = 9;


const OTHER_SEED: u8 = 10;


const SEED_BYTES: usize = 32;


const LONG_WAIT_SECONDS: u64 = 600;


const OVERSIZED_REPLY_BYTES: usize = 2_000;


const FILL: u8 = 0x5a;


const TWO_CALLS: usize = 2;


const BIG_NAME_COUNT: usize = 40;


const BIG_LABEL_BYTES: usize = 60;


const BIG_LABELS: usize = 2;


#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Good,
    WrongClassKey,
    WrongDigest,
    OtherSession,
    OtherClaimKey,
    WrongKeyId,
    Replay,
    Oversized,
    Refuse,
    RefuseOnce,
    Hang,
}


pub struct Served {
    pub address: SocketAddr,
    pub seen: Arc<Mutex<Vec<Vec<u8>>>>,
    pub handle: JoinHandle<()>,
}


pub struct Fixture {
    pub config: ClientConfig,
    pub leaf: Vec<u8>,
}


pub struct Memory {
    pub seen: Arc<Mutex<Vec<Vec<u8>>>>,
    pub replies: Arc<Mutex<Vec<Vec<u8>>>>,
}


pub fn clock() -> u64 {
    NOW
}


pub fn order() -> ShellOrder<'static> {
    ShellOrder {
        key_id: KEY_ID,
        session_id: SESSION,
    }
}


pub fn class_key(seed: u8) -> Result<SigningKey, Box<dyn Error>> {
    Ok(SigningKey::from_bytes(&[seed; SEED_BYTES]))
}


pub fn command_keys(seed: u8) -> Result<TrustedKeys, Box<dyn Error>> {
    let key = TrustedKey {
        class: KeyClass::Sensitive,
        public_key: class_key(seed)?.verifying_key(),
        not_before: 0,
        not_after: NOW + VALID_FOR,
        revoked: false,
        actions: Some(BTreeSet::from(["open_shell".to_owned()])),
    };
    Ok(TrustedKeys {
        keys: BTreeMap::from([(KEY_ID.to_owned(), key)]),
    })
}


pub fn issue_leaf(authority: &Authority, key: &KeyPair, uris: &[&str], dns: Vec<String>) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut params = CertificateParams::new(dns)?;
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    uris.iter()
        .try_for_each(|uri| Ia5String::try_from(*uri).map(|name| params.subject_alt_names.push(SanType::URI(name))))?;
    let certificate = params.signed_by(key, &authority.issuer)?;
    Ok(certificate.der().to_vec())
}


pub fn config_of(leaf: Vec<u8>, key: &KeyPair) -> Result<Fixture, Box<dyn Error>> {
    let key_der = PrivateKeyDer::from_pem_slice(key.serialize_pem().as_bytes())?;
    let config = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&TLS13])?
        .with_root_certificates(RootCertStore::empty())
        .with_client_auth_cert(vec![CertificateDer::from(leaf.clone())], key_der)?;
    Ok(Fixture { config, leaf })
}


pub fn fixture() -> Result<Fixture, Box<dyn Error>> {
    let authority = make_authority()?;
    let key = KeyPair::generate()?;
    config_of(issue_leaf(&authority, &key, &[IDENTITY_URI], Vec::new())?, &key)
}


pub fn leaf_public_key(leaf: &[u8]) -> Result<Vec<u8>, Box<dyn Error>> {
    let (_, certificate) = parse_x509_certificate(leaf)?;
    Ok(certificate.tbs_certificate.subject_pki.subject_public_key.data.to_vec())
}


pub fn signature_holds(claim: &ParsedShellClaim) -> Result<bool, Box<dyn Error>> {
    let key = leaf_public_key(&claim.fields.certificate)?;
    Ok(UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, key)
        .verify(&claim.signed, &claim.signature)
        .is_ok())
}


pub fn const_fill(buffer: &mut [u8]) -> Result<(), getrandom::Error> {
    buffer.fill(SECRET_FILL);
    Ok(())
}


pub fn proof_of(secret: ShellSecret) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut channel = open_channel(secret, Role::Agent, PROOF_TENANT, PROOF_AGENT, PROOF_SESSION)?;
    let probe = seal(&mut channel.send, &Outgoing::Tick)?;
    Ok(digest(&SHA256, &probe).as_ref().to_vec())
}


pub fn expected_proof() -> Result<Vec<u8>, Box<dyn Error>> {
    proof_of(new_shell_secret(const_fill).map_err(|error| error.to_string())?)
}


pub fn reply_for(claim: &ParsedShellClaim, mode: Mode) -> Result<Vec<u8>, Box<dyn Error>> {
    let class_seed = if mode == Mode::WrongClassKey { OTHER_SEED } else { REPLY_SEED };
    let target = if mode == Mode::OtherClaimKey {
        ParsedShellClaim {
            fields: ShellClaimFields {
                claim_key: new_claim_keypair(os_random).map_err(|error| error.to_string())?.1,
                ..claim.fields.clone()
            },
            ..claim.clone()
        }
    } else {
        claim.clone()
    };
    let secret = new_shell_secret(const_fill).map_err(|error| error.to_string())?;
    let sealed = seal_secret(&target, &secret, os_random).map_err(|error| error.to_string())?;
    let digest_source: &[u8] = if mode == Mode::WrongDigest { b"another claim" } else { &claim.signed };
    let fields = ShellReplyFields {
        key_id: if mode == Mode::WrongKeyId {
            "other-key".to_owned()
        } else {
            KEY_ID.to_owned()
        },
        claim_digest: digest(&SHA256, digest_source).as_ref().to_vec(),
        session_id: if mode == Mode::OtherSession {
            OTHER_SESSION.to_owned()
        } else {
            claim.fields.session_id.clone()
        },
        issued_at: claim.fields.issued_at,
        sealed,
    };
    let key = class_key(class_seed)?;
    let signer = move |message: &[u8]| Ok::<_, BoxError>(key.sign(message).to_bytes().to_vec());
    Ok(sign_shell_reply(&fields, &signer).map_err(|error| error.to_string())?)
}


pub fn refusal_status() -> Status {
    let mut metadata = tonic::metadata::MetadataMap::new();
    metadata.insert("x-marker-trailer", tonic::metadata::MetadataValue::from_static(MARKER));
    Status::with_details_and_metadata(Code::PermissionDenied, MARKER, MARKER.as_bytes().to_vec().into(), metadata)
}


pub async fn answer(mode: Mode, memory: &Memory, frame: Vec<u8>) -> Result<Vec<u8>, Status> {
    let claim = parse_shell_claim(&frame).map_err(|_| Status::invalid_argument("claim"))?;
    let verified = signature_holds(&claim).map_err(|_| Status::internal("key"))?;
    let earlier = {
        let mut seen = memory.seen.lock().map_err(|_| Status::internal("poisoned"))?;
        seen.push(frame);
        seen.len()
    };
    if !verified {
        Err(Status::unauthenticated("bad claim signature"))
    } else if mode == Mode::Hang {
        std::future::pending().await
    } else if mode == Mode::Refuse || (mode == Mode::RefuseOnce && earlier == 1) {
        Err(refusal_status())
    } else if mode == Mode::Oversized {
        Ok(vec![FILL; OVERSIZED_REPLY_BYTES])
    } else {
        let stored = memory.replies.lock().map_err(|_| Status::internal("poisoned"))?.first().cloned();
        match stored {
            Some(first) if mode == Mode::Replay => Ok(first),
            _ => {
                let reply = reply_for(&claim, mode).map_err(|_| Status::internal("reply"))?;
                memory.replies.lock().map_err(|_| Status::internal("poisoned"))?.push(reply.clone());
                Ok(reply)
            }
        }
    }
}


pub fn router(mode: Mode, memory: Arc<Memory>) -> Router {
    Router::new().route_service(
        SHELL_CLAIM_PATH,
        service_fn(move |request: http::Request<axum::body::Body>| {
            let shared = Arc::clone(&memory);
            async move {
                let response = Grpc::new(ProstCodec::<ShellClaimReply, ShellClaimRequest>::default())
                    .unary(
                        service_fn(move |claim: tonic::Request<ShellClaimRequest>| {
                            let inner = Arc::clone(&shared);
                            async move {
                                answer(mode, &inner, claim.into_inner().claim)
                                    .await
                                    .map(|reply| tonic::Response::new(ShellClaimReply { reply }))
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


pub async fn serve(mode: Mode) -> Result<Served, Box<dyn Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let seen = Arc::new(Mutex::new(Vec::new()));
    let memory = Arc::new(Memory {
        seen: Arc::clone(&seen),
        replies: Arc::new(Mutex::new(Vec::new())),
    });
    let app = router(mode, memory);
    let handle = tokio::spawn(async move {
        match listener.accept().await {
            Ok((tcp, _peer)) => {
                let served = Builder::new(TokioExecutor::new())
                    .http2_only()
                    .serve_connection(TokioIo::new(tcp), TowerToHyperService::new(app))
                    .await;
                tracing::debug!(?served, "desktop client test server connection ended");
            }
            Err(error) => tracing::warn!(%error, "desktop client test server accept failed"),
        }
    });
    Ok(Served { address, seen, handle })
}


pub async fn calls(mode: Mode, fixture: &Fixture, count: usize) -> Result<(Vec<Result<ShellSecret, ChannelError>>, Served), Box<dyn Error>> {
    init_logging()?;
    let served = serve(mode).await?;
    let channel = bounded(dial(served.address)).await??;
    let keys = command_keys(REPLY_SEED)?;
    let input = ShellClaimInput {
        config: &fixture.config,
        keys: &keys,
        fill: os_random,
        sign: sign_message,
        clock: &clock,
    };
    let mut outcomes = Vec::new();
    for _round in 0..count {
        outcomes.push(bounded(claim_shell(channel.clone(), &input, &order())).await?);
    }
    Ok((outcomes, served))
}


pub async fn one(mode: Mode) -> Result<(Result<ShellSecret, ChannelError>, Served), Box<dyn Error>> {
    let (mut outcomes, served) = calls(mode, &fixture()?, 1).await?;
    let outcome = outcomes.pop().ok_or("no outcome")?;
    Ok((outcome, served))
}


pub fn seen_claims(served: &Served) -> Result<Vec<ParsedShellClaim>, Box<dyn Error>> {
    let frames = served.seen.lock().map_err(|_| "poisoned")?.clone();
    Ok(frames
        .iter()
        .map(|frame| parse_shell_claim(frame))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| error.to_string())?)
}


pub fn chain_text(error: &ChannelError) -> String {
    std::iter::successors(Some(error as &dyn Error), |current: &&dyn Error| (*current).source())
        .map(|current| format!("{current} {current:?}"))
        .collect::<Vec<_>>()
        .join(" | ")
}


pub fn is_reply_refusal(outcome: &Result<ShellSecret, ChannelError>) -> bool {
    matches!(outcome, Err(ChannelError::ShellReply))
}


#[tokio::test]
async fn a_good_reply_returns_the_secrets_for_a_claim_the_server_could_verify() -> TestResult {
    init_logging()?;
    let (outcome, served) = one(Mode::Good).await?;
    assert_eq!(proof_of(outcome?)?, expected_proof()?);
    let claims = seen_claims(&served)?;
    let claim = claims.first().ok_or("no claim")?;
    assert!(signature_holds(claim)?);
    assert_eq!(claim.fields.tenant, TENANT);
    assert_eq!(claim.fields.agent, AGENT);
    assert_eq!(claim.fields.session_id, SESSION);
    assert_eq!(claim.fields.issued_at, NOW);
    served.handle.abort();
    Ok(())
}


#[tokio::test]
async fn the_identified_claim_returns_the_tenant_and_agent_of_the_one_certificate_read() -> TestResult {
    init_logging()?;
    let fixture = fixture()?;
    let served = serve(Mode::Good).await?;
    let channel = bounded(dial(served.address)).await??;
    let keys = command_keys(REPLY_SEED)?;
    let input = ShellClaimInput {
        config: &fixture.config,
        keys: &keys,
        fill: os_random,
        sign: sign_message,
        clock: &clock,
    };
    let claimed = bounded(claim_shell_identified(channel, &input, &order())).await??;
    assert_eq!((claimed.tenant.as_str(), claimed.agent_id.as_str()), (TENANT, AGENT));
    assert_eq!(proof_of(claimed.secret)?, expected_proof()?);
    let claims = seen_claims(&served)?;
    let claim = claims.first().ok_or("no claim")?;
    assert_eq!((claim.fields.tenant.as_str(), claim.fields.agent.as_str()), (TENANT, AGENT));
    served.handle.abort();
    Ok(())
}


#[tokio::test]
async fn the_production_claim_reads_the_keys_afresh_for_each_call_and_refuses_unreadable_ones() -> TestResult {
    init_logging()?;
    let fixture = fixture()?;
    let served = serve(Mode::Good).await?;
    let channel = bounded(dial(served.address)).await??;
    let reads = Arc::new(Mutex::new(Vec::new()));
    let counting = Arc::clone(&reads);
    let load = move || {
        counting.lock().map_err(|_| std::io::Error::other("poisoned"))?.push(());
        command_keys(REPLY_SEED).map_err(|error| std::io::Error::other(error.to_string()))
    };
    let claimed = bounded(claim_shell_with_keys(channel.clone(), &fixture.config, &load, &clock, &order())).await??;
    assert_eq!((claimed.tenant.as_str(), claimed.agent_id.as_str()), (TENANT, AGENT));
    assert_eq!(proof_of(claimed.secret)?, expected_proof()?);
    assert_eq!(reads.lock().map_err(|_| "poisoned")?.len(), 1);
    let unreadable = || Err(std::io::Error::other("keys unreadable MARKER-KEYS"));
    let refused = bounded(claim_shell_with_keys(channel.clone(), &fixture.config, &unreadable, &clock, &order())).await?;
    assert!(matches!(refused, Err(ChannelError::ShellClaim)));
    assert_eq!(seen_claims(&served)?.len(), 1);
    let hook = production_claim(Arc::new(fixture.config), Arc::new(load), Arc::new(clock));
    let hooked = bounded(hook(channel, KEY_ID.to_owned(), SESSION.to_owned())).await??;
    assert_eq!((hooked.tenant.as_str(), hooked.agent_id.as_str()), (TENANT, AGENT));
    served.handle.abort();
    Ok(())
}


fn needs_zeroize_on_drop<Key: zeroize::ZeroizeOnDrop>() {}


#[test]
fn the_claim_key_type_keeps_its_zeroize_on_drop_bound() -> TestResult {
    needs_zeroize_on_drop::<x25519_dalek::StaticSecret>();
    Ok(())
}


#[tokio::test]
async fn the_claim_carries_the_leaf_the_channel_presents() -> TestResult {
    init_logging()?;
    let prepared = fixture()?;
    let (outcomes, served) = calls(Mode::Good, &prepared, 1).await?;
    assert!(outcomes.iter().all(Result::is_ok));
    let claims = seen_claims(&served)?;
    assert_eq!(claims.first().ok_or("no claim")?.fields.certificate, prepared.leaf);
    served.handle.abort();
    Ok(())
}


#[tokio::test]
async fn a_claim_changed_after_signing_no_longer_verifies() -> TestResult {
    init_logging()?;
    let (_outcome, served) = one(Mode::Good).await?;
    let claims = seen_claims(&served)?;
    let claim = claims.first().ok_or("no claim")?;
    let mut changed = claim.clone();
    changed.signed.last_mut().map(|byte| *byte ^= 1).ok_or("empty")?;
    assert!(!signature_holds(&changed)?);
    served.handle.abort();
    Ok(())
}


#[tokio::test]
async fn a_reply_signed_by_another_class_key_is_refused() -> TestResult {
    init_logging()?;
    let (outcome, served) = one(Mode::WrongClassKey).await?;
    assert!(is_reply_refusal(&outcome));
    served.handle.abort();
    Ok(())
}


#[tokio::test]
async fn a_reply_for_another_claim_digest_is_refused() -> TestResult {
    init_logging()?;
    let (outcome, served) = one(Mode::WrongDigest).await?;
    assert!(is_reply_refusal(&outcome));
    served.handle.abort();
    Ok(())
}


#[tokio::test]
async fn a_reply_for_another_session_is_refused() -> TestResult {
    init_logging()?;
    let (outcome, served) = one(Mode::OtherSession).await?;
    assert!(is_reply_refusal(&outcome));
    served.handle.abort();
    Ok(())
}


#[tokio::test]
async fn a_reply_sealed_to_another_claim_key_is_refused() -> TestResult {
    init_logging()?;
    let (outcome, served) = one(Mode::OtherClaimKey).await?;
    assert!(is_reply_refusal(&outcome));
    served.handle.abort();
    Ok(())
}


#[tokio::test]
async fn a_reply_naming_another_key_id_is_refused() -> TestResult {
    init_logging()?;
    let (outcome, served) = one(Mode::WrongKeyId).await?;
    assert!(is_reply_refusal(&outcome));
    served.handle.abort();
    Ok(())
}


#[tokio::test]
async fn a_replayed_earlier_reply_is_refused() -> TestResult {
    init_logging()?;
    let (outcomes, served) = calls(Mode::Replay, &fixture()?, TWO_CALLS).await?;
    assert!(matches!(outcomes.first(), Some(Ok(_))));
    assert!(outcomes.get(1).is_some_and(is_reply_refusal));
    served.handle.abort();
    Ok(())
}


#[tokio::test]
async fn an_oversized_reply_is_cut_by_the_reply_bound_as_a_status() -> TestResult {
    init_logging()?;
    let (outcome, served) = one(Mode::Oversized).await?;
    assert!(matches!(&outcome, Err(ChannelError::Status(status)) if status.code() == Code::OutOfRange));
    served.handle.abort();
    Ok(())
}


#[tokio::test]
async fn a_status_carrying_markers_reaches_no_text_of_the_error() -> TestResult {
    init_logging()?;
    let (outcome, served) = one(Mode::Refuse).await?;
    let error = outcome.err().ok_or("accepted")?;
    assert!(
        matches!(&error, ChannelError::Status(status) if status.code() == Code::PermissionDenied && status.message() == SHELL_CLAIM_CLIENT_REFUSED_TEXT)
    );
    assert!(!chain_text(&error).contains(MARKER));
    served.handle.abort();
    Ok(())
}


#[tokio::test]
async fn a_reply_after_the_window_fails_on_a_paused_clock() -> TestResult {
    init_logging()?;
    let served = serve(Mode::Hang).await?;
    let prepared = fixture()?;
    let channel = bounded(dial(served.address)).await??;
    let keys = command_keys(REPLY_SEED)?;
    let input = ShellClaimInput {
        config: &prepared.config,
        keys: &keys,
        fill: os_random,
        sign: sign_message,
        clock: &clock,
    };
    tokio::time::pause();
    let outcome = timeout(Duration::from_secs(LONG_WAIT_SECONDS), claim_shell(channel, &input, &order())).await?;
    assert!(matches!(outcome, Err(ChannelError::CallTimedOut { seconds }) if seconds == SHELL_CLAIM_SECONDS));
    served.handle.abort();
    Ok(())
}


#[tokio::test]
async fn the_claim_key_is_fresh_for_each_call() -> TestResult {
    init_logging()?;
    let (outcomes, served) = calls(Mode::Good, &fixture()?, TWO_CALLS).await?;
    assert!(outcomes.iter().all(Result::is_ok));
    let claims = seen_claims(&served)?;
    let first = claims.first().ok_or("no first")?;
    let second = claims.get(1).ok_or("no second")?;
    assert_ne!(first.fields.claim_key, second.fields.claim_key);
    assert_ne!(first.signature, second.signature);
    served.handle.abort();
    Ok(())
}


#[tokio::test]
async fn a_call_after_a_refusal_still_works() -> TestResult {
    init_logging()?;
    let (outcomes, served) = calls(Mode::RefuseOnce, &fixture()?, TWO_CALLS).await?;
    assert!(matches!(outcomes.first(), Some(Err(ChannelError::Status(_)))));
    assert!(matches!(outcomes.get(1), Some(Ok(_))));
    served.handle.abort();
    Ok(())
}


#[tokio::test]
async fn the_result_and_every_error_never_print_a_secret() -> TestResult {
    init_logging()?;
    let (outcome, served) = one(Mode::Good).await?;
    assert!(outcome.is_ok());
    served.handle.abort();
    let (refused, other) = one(Mode::WrongDigest).await?;
    let error = refused.err().ok_or("accepted")?;
    assert!(!chain_text(&error).contains(&data_encoding::HEXLOWER.encode(&expected_proof()?)));
    other.handle.abort();
    Ok(())
}


#[tokio::test]
async fn a_key_that_cannot_sign_ecdsa_p256_sends_no_claim() -> TestResult {
    init_logging()?;
    let authority = make_authority()?;
    let key = KeyPair::generate_for(&PKCS_ED25519)?;
    let prepared = config_of(issue_leaf(&authority, &key, &[IDENTITY_URI], Vec::new())?, &key)?;
    let (outcomes, served) = calls(Mode::Good, &prepared, 1).await?;
    assert!(matches!(outcomes.first(), Some(Err(ChannelError::ShellClaim))));
    assert!(seen_claims(&served)?.is_empty());
    served.handle.abort();
    Ok(())
}


#[tokio::test]
async fn a_leaf_above_the_certificate_bound_sends_no_claim() -> TestResult {
    init_logging()?;
    let authority = make_authority()?;
    let key = KeyPair::generate()?;
    let label = "a".repeat(BIG_LABEL_BYTES);
    let names = (0..BIG_NAME_COUNT)
        .map(|index| {
            format!(
                "{}.{}.example",
                (0..BIG_LABELS).map(|_| label.clone()).collect::<Vec<_>>().join("."),
                index
            )
        })
        .collect::<Vec<_>>();
    let leaf = issue_leaf(&authority, &key, &[IDENTITY_URI], names)?;
    assert!(leaf.len() > MAX_CLAIM_CERT_BYTES);
    let prepared = config_of(leaf, &key)?;
    let (outcomes, served) = calls(Mode::Good, &prepared, 1).await?;
    assert!(matches!(outcomes.first(), Some(Err(ChannelError::ShellClaim))));
    assert!(seen_claims(&served)?.is_empty());
    served.handle.abort();
    Ok(())
}


#[tokio::test]
async fn a_leaf_without_an_agent_identity_sends_no_claim() -> TestResult {
    init_logging()?;
    let authority = make_authority()?;
    let key = KeyPair::generate()?;
    let prepared = config_of(issue_leaf(&authority, &key, &[], Vec::new())?, &key)?;
    let (outcomes, served) = calls(Mode::Good, &prepared, 1).await?;
    assert!(matches!(outcomes.first(), Some(Err(ChannelError::ShellClaim))));
    assert!(seen_claims(&served)?.is_empty());
    served.handle.abort();
    Ok(())
}


#[tokio::test]
async fn a_config_without_a_client_certificate_sends_no_claim() -> TestResult {
    init_logging()?;
    let bare = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&TLS13])?
        .with_root_certificates(RootCertStore::empty())
        .with_no_client_auth();
    let keys = command_keys(REPLY_SEED)?;
    let input = ShellClaimInput {
        config: &bare,
        keys: &keys,
        fill: os_random,
        sign: sign_message,
        clock: &clock,
    };
    assert!(matches!(build_shell_claim(&input, &order()), Err(ChannelError::ShellClaim)));
    Ok(())
}


#[tokio::test]
async fn a_malformed_session_id_sends_no_claim() -> TestResult {
    init_logging()?;
    let prepared = fixture()?;
    let keys = command_keys(REPLY_SEED)?;
    let input = ShellClaimInput {
        config: &prepared.config,
        keys: &keys,
        fill: os_random,
        sign: sign_message,
        clock: &clock,
    };
    let bad = ShellOrder {
        key_id: KEY_ID,
        session_id: "-not a session",
    };
    assert!(matches!(build_shell_claim(&input, &bad), Err(ChannelError::ShellClaim)));
    Ok(())
}


#[tokio::test]
async fn the_expectation_and_the_claim_name_one_session() -> TestResult {
    init_logging()?;
    let prepared = fixture()?;
    let keys = command_keys(REPLY_SEED)?;
    let input = ShellClaimInput {
        config: &prepared.config,
        keys: &keys,
        fill: os_random,
        sign: sign_message,
        clock: &clock,
    };
    let (_secret, claim, _frame) = build_shell_claim(&input, &order())?;
    let expected = shell_expectation_of(&order(), &claim);
    assert_eq!(expected.session_id, claim.fields.session_id);
    assert_eq!(expected.key_id, KEY_ID);
    Ok(())
}


#[tokio::test]
async fn the_signature_scheme_is_pinned_to_ecdsa_p256() -> TestResult {
    init_logging()?;
    assert_eq!(CLAIM_SIGNATURE_SCHEME, rustls::SignatureScheme::ECDSA_NISTP256_SHA256);
    Ok(())
}


#[tokio::test]
async fn an_unready_channel_is_a_fixed_unavailable() -> TestResult {
    init_logging()?;
    let cause = tonic::transport::Endpoint::new("http://[").err().ok_or("endpoint accepted")?;
    let error = shell_unready_failure(cause);
    assert!(
        matches!(&error, ChannelError::Status(status) if status.code() == Code::Unavailable && status.message() == SHELL_CLAIM_CLIENT_REFUSED_TEXT)
    );
    assert!(!chain_text(&error).contains(MARKER));
    Ok(())
}


pub fn failing_fill(_buffer: &mut [u8]) -> Result<(), getrandom::Error> {
    Err(getrandom::Error::UNSUPPORTED)
}


pub fn failing_sign(_signer: &dyn rustls::sign::Signer, _message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
    Err(rustls::Error::General(MARKER.to_owned()))
}


pub fn empty_sign(_signer: &dyn rustls::sign::Signer, _message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
    Ok(Vec::new())
}


pub fn build_with(fill: agent_command::types::FillFn, sign: agent_channel::types::SignFn) -> Result<ChannelError, Box<dyn Error>> {
    let prepared = fixture()?;
    let keys = command_keys(REPLY_SEED)?;
    let input = ShellClaimInput {
        config: &prepared.config,
        keys: &keys,
        fill,
        sign,
        clock: &clock,
    };
    Ok(build_shell_claim(&input, &order()).err().ok_or("built")?)
}


#[tokio::test]
async fn a_failing_random_sends_no_claim() -> TestResult {
    init_logging()?;
    assert!(matches!(build_with(failing_fill, sign_message)?, ChannelError::ShellClaim));
    Ok(())
}


#[tokio::test]
async fn a_failing_signature_sends_no_claim_and_keeps_no_text() -> TestResult {
    init_logging()?;
    let error = build_with(os_random, failing_sign)?;
    assert!(matches!(error, ChannelError::ShellClaim));
    assert!(!chain_text(&error).contains(MARKER));
    Ok(())
}


#[tokio::test]
async fn an_empty_signature_sends_no_claim() -> TestResult {
    init_logging()?;
    assert!(matches!(build_with(os_random, empty_sign)?, ChannelError::ShellClaim));
    Ok(())
}


#[tokio::test]
async fn a_leaf_whose_tenant_the_claim_grammar_refuses_sends_no_claim() -> TestResult {
    init_logging()?;
    let authority = make_authority()?;
    let key = KeyPair::generate()?;
    let prepared = config_of(issue_leaf(&authority, &key, &["urn:ostyr:agent:acme.corp:pc-1"], Vec::new())?, &key)?;
    let (outcomes, served) = calls(Mode::Good, &prepared, 1).await?;
    assert!(matches!(outcomes.first(), Some(Err(ChannelError::ShellClaim))));
    assert!(seen_claims(&served)?.is_empty());
    served.handle.abort();
    Ok(())
}
