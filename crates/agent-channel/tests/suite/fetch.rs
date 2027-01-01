use crate::harness::{bounded, client_paths, empty_revocation, make_platform, server_paths, start_server_routed, stop_server, RunningServer};
use crate::harness::{init_logging, long_tempdir};
use crate::pki::{agent_spec, AGENT_URI, SERVER_NAME};
use crate::plan::ready_pause;
use crate::services::patient_settings;
use crate::spool_refused::captured_log;
use crate::state::{envelope_source, make_state, new_stored, recording_sink};
use crate::types::{BodyItem, TestResult};
use agent_channel::client::{connect_channel, random_jitter};
use agent_channel::error::{ChannelError, FetchError};
use agent_channel::fetch::{
    check_request, connect_failed, fetch_limits, fetch_package, fetch_with_limits, read_cap, read_frame, status_failure, step_wait, timed_out,
};
use agent_channel::fetch_unix::{
    create_fault, create_staged_file, free_bytes_of, open_fault, open_staging_dir, remove_staged_file, staging_dir_fault, unix_platform,
};
use agent_channel::model::{
    FetchLimits, FetchOpener, FetchPlatform, PackageRefusal, StagedGuard, StagingDir, StagingFault, FETCH_DEADLINE_SECONDS, FETCH_FRAME_BYTES,
    FETCH_FRAME_OVERHEAD_BYTES, FETCH_IDLE_SECONDS, FETCH_PATH, FREE_SPACE_MARGIN_BYTES, STAGED_FILE_MODE,
};
use agent_channel::packages::{new_packages, packages_router};
use agent_channel::proto::{FetchRequest, PackageFrame};
use agent_channel::services::channel_router;
use agent_channel::tls::client_config;
use agent_channel::types::{DialFn, FrameStream, PackageStream, SharedClientConfig, SharedState};
use agent_command::model::MAX_PACKAGE_BYTES;
use axum::body::{Body, Bytes};
use axum::Router;
use data_encoding::HEXLOWER;
use futures_util::{stream, StreamExt};
use http::{HeaderMap, HeaderValue, Request, StatusCode};
use http_body_util::StreamBody;
use hyper::body::Frame;
use prost::Message;
use ring::digest::{digest, SHA256};
use rustix::io::Errno;
use std::convert::Infallible;
use std::error::Error;
use std::fs;
use std::io;
use std::io::Write;
use std::net::SocketAddr;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::time::Instant;
use tonic::codec::{Codec, Streaming};
use tonic::server::Grpc;
use tonic::{Code, Status};
use tonic_prost::ProstCodec;
use tower::service_fn;


const MIB: usize = 1_048_576;


pub const THREE_MIB: usize = 3 * MIB;


const ODD_CHUNK: usize = 100_000;


const FILL_PERIOD: usize = 251;


const PRIVATE_MODE: u32 = 0o700;


const GROUP_WRITABLE_MODE: u32 = 0o770;


const GROUP_READABLE_MODE: u32 = 0o750;


pub const MARKER: &str = "peer-marker-5521-ESC";


const SHORT_IDLE_MILLIS: u64 = 500;


const TOTAL_MILLIS: u64 = 200;


const SLOW_CREATE_MILLIS: u64 = 400;


const SMALL_FRAME: usize = 10;


const LONG_NAME: usize = 5000;


const PINNED_FRAME_OVERHEAD: usize = 16;


const PINNED_MARGIN: u64 = 67_108_864;


const PINNED_MODE: u32 = 0o600;


const MODE_MASK: u32 = 0o777;


const TWO_BYTES: u64 = 2;


const TWO_DIALS: usize = 2;


pub static CONTENT: LazyLock<Vec<u8>> = LazyLock::new(|| (0..THREE_MIB).map(|index| u8::try_from(index % FILL_PERIOD).unwrap_or(0)).collect());


pub const SMALL_BYTES: usize = 1000;


pub static SMALL: LazyLock<Vec<u8>> = LazyLock::new(|| vec![FILL_BYTE; SMALL_BYTES]);


pub static SMALL_DIGEST: LazyLock<String> = LazyLock::new(|| HEXLOWER.encode(digest(&SHA256, &SMALL).as_ref()));


pub const FILL_BYTE: u8 = 7;


pub static GOOD: LazyLock<String> = LazyLock::new(|| HEXLOWER.encode(digest(&SHA256, &CONTENT).as_ref()));


pub fn letters(first: char) -> String {
    first.to_string().repeat(agent_channel::model::FETCH_DIGEST_CHARS)
}


fn served(bytes: &[u8]) -> PackageStream {
    let chunks: Vec<io::Result<Vec<u8>>> = bytes.chunks(ODD_CHUNK).map(|chunk| Ok(chunk.to_vec())).collect();
    Box::pin(stream::iter(chunks))
}


fn source(requested: &str) -> Result<PackageStream, PackageRefusal> {
    if requested == *GOOD || requested == letters('a') {
        Ok(served(&CONTENT))
    } else if requested == *SMALL_DIGEST {
        Ok(served(&SMALL))
    } else if requested == letters('b') {
        Ok(Box::pin(stream::pending()))
    } else {
        Err(PackageRefusal::NotFound)
    }
}


async fn custom_fetch(request: tonic::Request<FetchRequest>) -> Result<tonic::Response<FrameStream>, Status> {
    let first = request.get_ref().sha256.chars().next();
    let items: Vec<Result<PackageFrame, Status>> = match first {
        Some('c') => vec![Ok(PackageFrame {
            data: vec![1; FETCH_FRAME_BYTES + FETCH_FRAME_OVERHEAD_BYTES + SMALL_FRAME],
        })],
        Some('e') => vec![Ok(PackageFrame { data: vec![1; SMALL_FRAME] }), Err(Status::internal(MARKER))],
        _ => vec![Ok(PackageFrame { data: Vec::new() })],
    };
    Ok(tonic::Response::new(Box::pin(stream::iter(items))))
}


fn custom_router(state: SharedState) -> Router {
    channel_router(state).route_service(
        FETCH_PATH,
        service_fn(|request: Request<Body>| async move {
            Ok::<_, Infallible>(
                Grpc::new(ProstCodec::<PackageFrame, FetchRequest>::default())
                    .server_streaming(service_fn(custom_fetch), request)
                    .await,
            )
        }),
    )
}


pub struct Rig {
    pub server: RunningServer,
    pub config: SharedClientConfig,
    pub stage: PathBuf,
    pub dials: Arc<AtomicUsize>,
    _dir: tempfile::TempDir,
}


async fn rig(custom: bool) -> Result<Rig, Box<dyn Error>> {
    let state = make_state(patient_settings(), recording_sink(new_stored()), envelope_source(Vec::new()));
    let router = if custom {
        custom_router(Arc::clone(&state))
    } else {
        real_router(&state)
    };
    rig_of(state, router).await
}


pub fn real_router(state: &SharedState) -> Router {
    packages_router(Arc::clone(state), Arc::new(new_packages(Box::new(source))))
}


pub async fn rig_of(state: SharedState, router: Router) -> Result<Rig, Box<dyn Error>> {
    let dir = long_tempdir()?;
    let platform = make_platform()?;
    let paths = server_paths(dir.path(), &platform)?;
    let server = start_server_routed(&paths, empty_revocation(&paths)?, state, TcpListener::bind("127.0.0.1:0").await?, router).await?;
    let agent_paths = client_paths(dir.path(), "agent", &platform, &platform.agent_ca, &agent_spec(&[AGENT_URI]))?;
    let stage = private_stage(dir.path())?;
    Ok(Rig {
        server,
        config: client_config(&agent_paths)?,
        stage,
        dials: Arc::new(AtomicUsize::new(0)),
        _dir: dir,
    })
}


pub fn private_stage(dir: &Path) -> io::Result<PathBuf> {
    let stage = dir.join("stage");
    fs::create_dir(&stage)?;
    fs::set_permissions(&stage, fs::Permissions::from_mode(PRIVATE_MODE))?;
    Ok(stage)
}


pub fn dialer(address: SocketAddr, config: SharedClientConfig, dials: Arc<AtomicUsize>) -> Box<DialFn> {
    Box::new(move || {
        dials.fetch_add(1, Ordering::SeqCst);
        let dial_config = Arc::clone(&config);
        Box::pin(async move { connect_channel(address, dial_config, SERVER_NAME).await })
    })
}


pub fn dial_of(rig: &Rig) -> Box<DialFn> {
    dialer(rig.server.address, Arc::clone(&rig.config), Arc::clone(&rig.dials))
}


pub fn listing(dir: &Path) -> Result<Vec<String>, Box<dyn Error>> {
    fs::read_dir(dir)?
        .map(|entry| entry.map(|found| found.file_name().to_string_lossy().into_owned()).map_err(Into::into))
        .collect()
}


pub fn failure<Output>(outcome: Result<Output, FetchError>) -> Result<FetchError, Box<dyn Error>> {
    outcome.err().ok_or_else(|| "the fetch succeeded".into())
}


pub fn size_of(total: usize) -> Result<u64, Box<dyn Error>> {
    Ok(u64::try_from(total)?)
}


/// Production's opener without its waits.
pub fn quick(dial: &DialFn) -> FetchOpener<'_> {
    FetchOpener {
        dial,
        pause: &ready_pause,
        jitter: random_jitter,
    }
}


async fn run(rig: &Rig, wanted: &str, size: u64) -> Result<Result<agent_channel::model::Staged, FetchError>, Box<dyn Error>> {
    let dial = dial_of(rig);
    bounded(fetch_package(&dial, &unix_platform(), wanted, size, &rig.stage, Instant::now())).await
}


pub async fn finish(rig: Rig) -> TestResult {
    stop_server(rig.server).await
}


#[tokio::test]
async fn three_mib_is_fetched_hashed_and_staged_on_its_own_connection() -> TestResult {
    init_logging()?;
    let rig = rig(false).await?;
    let staged = run(&rig, &GOOD, size_of(THREE_MIB)?).await??;
    writeln!(io::stdout(), "staged {} bytes, sha256 {}", staged.size, staged.sha256)?;
    assert_eq!(staged.sha256, *GOOD);
    assert_eq!(staged.size, size_of(THREE_MIB)?);
    assert_eq!(staged.path, rig.stage.join(&*GOOD));
    assert_eq!(fs::read(&staged.path)?, *CONTENT);
    assert_eq!(fs::metadata(&staged.path)?.permissions().mode() & MODE_MASK, PINNED_MODE);
    assert_eq!(rig.dials.load(Ordering::SeqCst), 1);
    assert_eq!(listing(&rig.stage)?, vec![GOOD.clone()]);
    finish(rig).await
}


#[tokio::test]
async fn each_fetch_dials_its_own_connection() -> TestResult {
    init_logging()?;
    let rig = rig(false).await?;
    let first = run(&rig, &GOOD, size_of(THREE_MIB)?).await??;
    fs::remove_file(&first.path)?;
    run(&rig, &GOOD, size_of(THREE_MIB)?).await??;
    assert_eq!(rig.dials.load(Ordering::SeqCst), TWO_DIALS);
    finish(rig).await
}


#[tokio::test]
async fn one_byte_over_the_size_is_refused_and_the_file_removed() -> TestResult {
    init_logging()?;
    let rig = rig(false).await?;
    let error = failure(run(&rig, &GOOD, size_of(THREE_MIB)? - 1).await?)?;
    assert!(matches!(error, FetchError::Oversize), "{error:?}");
    assert!(listing(&rig.stage)?.is_empty());
    finish(rig).await
}


#[tokio::test]
async fn a_stream_ending_under_the_size_with_status_ok_is_short_and_removed() -> TestResult {
    init_logging()?;
    let rig = rig(false).await?;
    let error = failure(run(&rig, &GOOD, size_of(THREE_MIB)? + 1).await?)?;
    writeln!(io::stdout(), "truncated source refused: {error}")?;
    assert!(
        matches!(error, FetchError::Short { received } if received == size_of(THREE_MIB).unwrap_or(0)),
        "{error:?}"
    );
    assert!(listing(&rig.stage)?.is_empty());
    finish(rig).await
}


#[tokio::test]
async fn a_wrong_digest_is_refused_and_the_file_removed() -> TestResult {
    init_logging()?;
    let rig = rig(false).await?;
    let error = failure(run(&rig, &letters('a'), size_of(THREE_MIB)?).await?)?;
    assert!(matches!(error, FetchError::DigestMismatch), "{error:?}");
    assert!(listing(&rig.stage)?.is_empty());
    finish(rig).await
}


#[tokio::test]
async fn a_digest_mismatch_with_a_failing_removal_is_still_the_mismatch() -> TestResult {
    init_logging()?;
    let rig = rig(false).await?;
    let platform = FetchPlatform {
        remove_file: failing_remove,
        ..unix_platform()
    };
    let dial = dial_of(&rig);
    let error = failure(
        bounded(fetch_package(
            &dial,
            &platform,
            &letters('a'),
            size_of(THREE_MIB)?,
            &rig.stage,
            Instant::now(),
        ))
        .await?,
    )?;
    assert!(matches!(error, FetchError::DigestMismatch), "{error:?}");
    finish(rig).await
}


fn failing_remove(_dir: &StagingDir, _name: &str) -> io::Result<()> {
    Err(io::Error::other("removal refused"))
}


#[tokio::test]
async fn a_source_refusal_is_a_named_code_and_creates_no_file() -> TestResult {
    init_logging()?;
    let rig = rig(false).await?;
    let error = failure(run(&rig, &letters('d'), 1).await?)?;
    assert!(matches!(error, FetchError::Refused(Code::NotFound)), "{error:?}");
    assert!(listing(&rig.stage)?.is_empty());
    finish(rig).await
}


#[tokio::test]
async fn a_malformed_digest_and_an_oversized_declaration_are_refused_before_any_io() -> TestResult {
    init_logging()?;
    let rig = rig(false).await?;
    let bad = failure(run(&rig, "../etc/passwd", 1).await?)?;
    assert!(matches!(bad, FetchError::BadDigest), "{bad:?}");
    let large = failure(run(&rig, &GOOD, MAX_PACKAGE_BYTES + 1).await?)?;
    assert!(matches!(large, FetchError::TooLarge), "{large:?}");
    assert_eq!(rig.dials.load(Ordering::SeqCst), 0);
    assert!(listing(&rig.stage)?.is_empty());
    assert!(check_request(&GOOD, MAX_PACKAGE_BYTES).is_ok());
    finish(rig).await
}


#[tokio::test]
async fn a_pre_existing_file_at_the_name_is_refused_and_left_alone() -> TestResult {
    init_logging()?;
    let rig = rig(false).await?;
    fs::write(rig.stage.join(&*GOOD), b"mine")?;
    let error = failure(run(&rig, &GOOD, size_of(THREE_MIB)?).await?)?;
    assert!(matches!(error, FetchError::Exists), "{error:?}");
    assert_eq!(fs::read(rig.stage.join(&*GOOD))?, b"mine");
    finish(rig).await
}


#[tokio::test]
async fn a_symlink_at_the_name_is_never_followed() -> TestResult {
    init_logging()?;
    let rig = rig(false).await?;
    let target = rig.stage.join("target");
    symlink(&target, rig.stage.join(&*GOOD))?;
    let error = failure(run(&rig, &GOOD, size_of(THREE_MIB)?).await?)?;
    assert!(matches!(error, FetchError::Exists), "{error:?}");
    assert!(!target.exists());
    finish(rig).await
}


#[tokio::test]
async fn a_staging_directory_that_is_a_link_or_open_to_others_is_refused() -> TestResult {
    init_logging()?;
    let rig = rig(false).await?;
    let link = rig.stage.with_file_name("link");
    symlink(&rig.stage, &link)?;
    let linked = failure(fetch_package(&dial_of(&rig), &unix_platform(), &GOOD, 1, &link, Instant::now()).await)?;
    assert!(matches!(linked, FetchError::StagingDir(StagingFault::NotDirectory)), "{linked:?}");
    fs::set_permissions(&rig.stage, fs::Permissions::from_mode(GROUP_WRITABLE_MODE))?;
    let writable = failure(run(&rig, &GOOD, 1).await?)?;
    assert!(matches!(writable, FetchError::StagingDir(StagingFault::TooOpen)), "{writable:?}");
    fs::set_permissions(&rig.stage, fs::Permissions::from_mode(GROUP_READABLE_MODE))?;
    let readable = failure(run(&rig, &GOOD, 1).await?)?;
    assert!(matches!(readable, FetchError::StagingDir(StagingFault::TooOpen)), "{readable:?}");
    assert_eq!(rig.dials.load(Ordering::SeqCst), 0);
    finish(rig).await
}


#[tokio::test]
async fn a_file_or_a_missing_directory_is_not_a_staging_directory() -> TestResult {
    init_logging()?;
    let rig = rig(false).await?;
    let plain = rig.stage.with_file_name("plain");
    fs::write(&plain, b"x")?;
    let file = failure(open_staging_dir(&plain))?;
    assert!(matches!(file, FetchError::StagingDir(StagingFault::NotDirectory)), "{file:?}");
    let missing = failure(open_staging_dir(&rig.stage.join("absent")))?;
    assert!(matches!(missing, FetchError::StagingDir(StagingFault::Missing)), "{missing:?}");
    let long = failure(open_staging_dir(Path::new(&"a".repeat(LONG_NAME))))?;
    assert!(matches!(long, FetchError::Io(_)), "{long:?}");
    finish(rig).await
}


#[test]
fn the_directory_judgement_names_each_fault() -> TestResult {
    init_logging()?;
    assert_eq!(staging_dir_fault(1, 0, PRIVATE_MODE), Some(StagingFault::WrongOwner));
    assert_eq!(staging_dir_fault(0, 0, GROUP_READABLE_MODE), Some(StagingFault::TooOpen));
    assert_eq!(staging_dir_fault(0, 0, PRIVATE_MODE), None);
    assert!(matches!(open_fault(Errno::ACCESS), FetchError::Io(_)));
    assert!(matches!(open_fault(Errno::LOOP), FetchError::StagingDir(StagingFault::NotDirectory)));
    assert!(matches!(create_fault(Errno::NOSPC), FetchError::Io(_)));
    assert!(matches!(create_fault(Errno::EXIST), FetchError::Exists));
    Ok(())
}


#[test]
fn the_platform_functions_work_on_one_handle() -> TestResult {
    init_logging()?;
    let dir = long_tempdir()?;
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(PRIVATE_MODE))?;
    let staging = open_staging_dir(dir.path())?;
    assert!(free_bytes_of(&staging)? > 0);
    let name = letters('a');
    assert!(matches!(failure(create_staged_file(&staging, "../escape")), Ok(FetchError::BadDigest)));
    create_staged_file(&staging, &name)?;
    assert!(remove_staged_file(&staging, &name).is_ok());
    assert!(remove_staged_file(&staging, &name).is_err());
    Ok(())
}


#[test]
fn the_constants_are_pinned() -> TestResult {
    init_logging()?;
    assert_eq!(FETCH_FRAME_OVERHEAD_BYTES, PINNED_FRAME_OVERHEAD);
    assert_eq!(FREE_SPACE_MARGIN_BYTES, PINNED_MARGIN);
    assert_eq!(STAGED_FILE_MODE, PINNED_MODE);
    let limits = fetch_limits();
    assert_eq!(limits.idle, Duration::from_secs(FETCH_IDLE_SECONDS));
    assert_eq!(limits.total, Duration::from_secs(FETCH_DEADLINE_SECONDS));
    let largest = PackageFrame {
        data: vec![1; FETCH_FRAME_BYTES],
    };
    assert!(prost::Message::encoded_len(&largest) <= FETCH_FRAME_BYTES + FETCH_FRAME_OVERHEAD_BYTES);
    assert_eq!(read_cap(0), 1);
    assert_eq!(read_cap(u64::MAX), usize::MAX);
    Ok(())
}


pub fn small_free(_dir: &StagingDir) -> io::Result<u64> {
    Ok(MAX_PACKAGE_BYTES)
}


fn exact_free(_dir: &StagingDir) -> io::Result<u64> {
    Ok(FREE_SPACE_MARGIN_BYTES + 1)
}


#[tokio::test]
async fn too_little_free_space_is_refused_before_any_connection() -> TestResult {
    init_logging()?;
    let rig = rig(false).await?;
    let dial = dial_of(&rig);
    let short = FetchPlatform {
        free_bytes: exact_free,
        ..unix_platform()
    };
    let error = failure(fetch_package(&dial, &short, &GOOD, TWO_BYTES, &rig.stage, Instant::now()).await)?;
    assert!(
        matches!(error, FetchError::FreeSpace { available, needed } if available == FREE_SPACE_MARGIN_BYTES + 1 && needed == FREE_SPACE_MARGIN_BYTES + TWO_BYTES)
    );
    assert_eq!(rig.dials.load(Ordering::SeqCst), 0);
    let enough = FetchPlatform {
        free_bytes: small_free,
        ..unix_platform()
    };
    assert!(fetch_package(&dial, &enough, &GOOD, size_of(THREE_MIB)?, &rig.stage, Instant::now())
        .await
        .is_ok());
    finish(rig).await
}


#[tokio::test]
async fn a_silent_peer_ends_at_the_idle_bound_and_leaves_no_file() -> TestResult {
    init_logging()?;
    let rig = rig(false).await?;
    let channel = bounded(connect_channel(rig.server.address, Arc::clone(&rig.config), SERVER_NAME)).await??;
    let dial: Box<DialFn> = Box::new(move || {
        let held = channel.clone();
        Box::pin(async move { Ok(held) })
    });
    let limits = FetchLimits {
        idle: Duration::from_millis(SHORT_IDLE_MILLIS),
        total: Duration::from_secs(FETCH_DEADLINE_SECONDS),
    };
    let outcome = bounded(fetch_with_limits(
        &quick(&dial),
        &unix_platform(),
        &limits,
        &letters('b'),
        1,
        &rig.stage,
        Instant::now(),
    ))
    .await?;
    let error = failure(outcome)?;
    assert!(matches!(error, FetchError::Idle), "{error:?}");
    assert!(listing(&rig.stage)?.is_empty());
    finish(rig).await
}


fn slow_create(dir: &StagingDir, name: &str) -> Result<std::fs::File, FetchError> {
    std::thread::sleep(Duration::from_millis(SLOW_CREATE_MILLIS));
    create_staged_file(dir, name)
}


#[tokio::test(flavor = "multi_thread")]
async fn frames_that_are_always_ready_cannot_outrun_the_total_deadline() -> TestResult {
    init_logging()?;
    let rig = rig(false).await?;
    let platform = FetchPlatform {
        create_file: slow_create,
        ..unix_platform()
    };
    let limits = FetchLimits {
        idle: Duration::from_secs(FETCH_IDLE_SECONDS),
        total: Duration::from_millis(TOTAL_MILLIS),
    };
    let dial = dial_of(&rig);
    let outcome = bounded(fetch_with_limits(
        &quick(&dial),
        &platform,
        &limits,
        &SMALL_DIGEST,
        size_of(SMALL_BYTES)?,
        &rig.stage,
        Instant::now(),
    ))
    .await?;
    let error = failure(outcome)?;
    assert!(matches!(error, FetchError::Deadline), "{error:?}");
    assert!(listing(&rig.stage)?.is_empty());
    finish(rig).await
}


#[tokio::test]
async fn a_started_deadline_refuses_before_dialling_and_the_wait_is_cut_to_it() -> TestResult {
    init_logging()?;
    let rig = rig(false).await?;
    let limits = FetchLimits {
        idle: Duration::from_secs(FETCH_IDLE_SECONDS),
        total: Duration::ZERO,
    };
    let dial = dial_of(&rig);
    let error = failure(fetch_with_limits(&quick(&dial), &unix_platform(), &limits, &GOOD, 1, &rig.stage, Instant::now()).await)?;
    assert!(matches!(error, FetchError::Deadline), "{error:?}");
    assert_eq!(rig.dials.load(Ordering::SeqCst), 0);
    assert_eq!(step_wait(limits.idle, Instant::now()), Duration::ZERO);
    finish(rig).await
}


#[tokio::test]
async fn a_frame_over_the_limit_is_refused_by_name_and_the_file_removed() -> TestResult {
    init_logging()?;
    let rig = rig(true).await?;
    let error = failure(run(&rig, &letters('c'), size_of(THREE_MIB)?).await?)?;
    assert!(matches!(error, FetchError::FrameTooLarge), "{error:?}");
    assert!(listing(&rig.stage)?.is_empty());
    finish(rig).await
}


#[tokio::test]
async fn an_empty_frame_is_refused() -> TestResult {
    init_logging()?;
    let rig = rig(true).await?;
    let error = failure(run(&rig, &letters('f'), 1).await?)?;
    assert!(matches!(error, FetchError::EmptyFrame), "{error:?}");
    assert!(listing(&rig.stage)?.is_empty());
    finish(rig).await
}


pub fn text_of_chain(error: &FetchError) -> String {
    let causes = std::iter::successors(error.source(), |inner: &&(dyn Error + 'static)| (*inner).source());
    let rest: Vec<String> = causes.map(|inner| format!("{inner} {inner:?}")).collect();
    format!("{error} {error:?} {}", rest.join(" "))
}


#[tokio::test]
async fn peer_status_text_never_reaches_display_debug_or_source() -> TestResult {
    init_logging()?;
    let rig = rig(true).await?;
    let error = failure(run(&rig, &letters('e'), THREE_MIB.try_into()?).await?)?;
    assert!(matches!(error, FetchError::Refused(Code::Internal)), "{error:?}");
    assert!(!text_of_chain(&error).contains(MARKER));
    assert!(listing(&rig.stage)?.is_empty());
    let status_dial: Box<DialFn> = Box::new(|| Box::pin(async { Err(ChannelError::Status(Box::new(Status::internal(MARKER)))) }));
    let status_error = failure(
        fetch_with_limits(
            &quick(&status_dial),
            &unix_platform(),
            &fetch_limits(),
            &GOOD,
            1,
            &rig.stage,
            Instant::now(),
        )
        .await,
    )?;
    assert!(matches!(status_error, FetchError::Connect), "{status_error:?}");
    assert!(!text_of_chain(&status_error).contains(MARKER));
    let other_dial: Box<DialFn> = Box::new(|| Box::pin(async { Err(ChannelError::CallTimedOut { seconds: 1 }) }));
    let other = failure(
        fetch_with_limits(
            &quick(&other_dial),
            &unix_platform(),
            &fetch_limits(),
            &GOOD,
            1,
            &rig.stage,
            Instant::now(),
        )
        .await,
    )?;
    assert!(matches!(other, FetchError::Connect), "{other:?}");
    finish(rig).await
}


fn failing_free(_dir: &StagingDir) -> io::Result<u64> {
    Err(io::Error::other("statvfs refused"))
}


fn full_file(_dir: &StagingDir, _name: &str) -> Result<std::fs::File, FetchError> {
    Ok(std::fs::OpenOptions::new().write(true).open("/dev/full")?)
}


fn null_file(_dir: &StagingDir, _name: &str) -> Result<std::fs::File, FetchError> {
    Ok(std::fs::OpenOptions::new().write(true).open("/dev/null")?)
}


fn real_temp_file(_dir: &StagingDir, _name: &str) -> Result<std::fs::File, FetchError> {
    Ok(tempfile::tempfile()?)
}


fn null_dir(_path: &Path) -> Result<StagingDir, FetchError> {
    Ok(StagingDir {
        handle: std::fs::File::open("/dev/null")?,
        path: PathBuf::from("/dev/null"),
    })
}


#[tokio::test]
async fn local_file_failures_are_named_io_errors() -> TestResult {
    init_logging()?;
    let rig = rig(false).await?;
    let dial = dial_of(&rig);
    let free = FetchPlatform {
        free_bytes: failing_free,
        ..unix_platform()
    };
    let free_error = failure(fetch_package(&dial, &free, &GOOD, 1, &rig.stage, Instant::now()).await)?;
    assert!(matches!(free_error, FetchError::Io(_)), "{free_error:?}");
    let full = FetchPlatform {
        create_file: full_file,
        ..unix_platform()
    };
    let write_error = failure(run_with(&rig, &full).await?)?;
    assert!(matches!(write_error, FetchError::Io(_)), "{write_error:?}");
    let null = FetchPlatform {
        create_file: null_file,
        ..unix_platform()
    };
    let file_sync = failure(run_with(&rig, &null).await?)?;
    assert!(matches!(file_sync, FetchError::Io(_)), "{file_sync:?}");
    let wrong = failure(
        bounded(fetch_package(
            &dial,
            &null,
            &letters('a'),
            size_of(THREE_MIB)?,
            &rig.stage,
            Instant::now(),
        ))
        .await?,
    )?;
    assert!(matches!(wrong, FetchError::DigestMismatch), "{wrong:?}");
    let directory = FetchPlatform {
        open_dir: null_dir,
        create_file: real_temp_file,
        free_bytes: small_free,
        ..unix_platform()
    };
    let directory_sync = failure(run_with(&rig, &directory).await?)?;
    assert!(matches!(directory_sync, FetchError::Io(_)), "{directory_sync:?}");
    finish(rig).await
}


async fn run_with(rig: &Rig, platform: &FetchPlatform) -> Result<Result<agent_channel::model::Staged, FetchError>, Box<dyn Error>> {
    let dial = dial_of(rig);
    bounded(fetch_package(&dial, platform, &GOOD, size_of(THREE_MIB)?, &rig.stage, Instant::now())).await
}


#[tokio::test]
async fn a_dial_that_never_answers_ends_at_the_idle_or_the_total_bound() -> TestResult {
    init_logging()?;
    let rig = rig(false).await?;
    let hung: Box<DialFn> = Box::new(|| Box::pin(std::future::pending()));
    let idle = FetchLimits {
        idle: Duration::from_millis(SHORT_IDLE_MILLIS),
        total: Duration::from_secs(FETCH_DEADLINE_SECONDS),
    };
    let idle_error = failure(fetch_with_limits(&quick(&hung), &unix_platform(), &idle, &GOOD, 1, &rig.stage, Instant::now()).await)?;
    assert!(matches!(idle_error, FetchError::Idle), "{idle_error:?}");
    let total = FetchLimits {
        idle: Duration::from_secs(FETCH_IDLE_SECONDS),
        total: Duration::from_millis(SHORT_IDLE_MILLIS),
    };
    let total_error = failure(fetch_with_limits(&quick(&hung), &unix_platform(), &total, &GOOD, 1, &rig.stage, Instant::now()).await)?;
    assert!(matches!(total_error, FetchError::Deadline), "{total_error:?}");
    finish(rig).await
}


async fn dead_channel(address: SocketAddr, config: SharedClientConfig) -> Result<tonic::transport::Channel, Box<dyn Error>> {
    let worker = std::thread::spawn(move || -> Result<tonic::transport::Channel, String> {
        let runtime = tokio::runtime::Runtime::new().map_err(|error| error.to_string())?;
        let channel = runtime
            .block_on(connect_channel(address, config, SERVER_NAME))
            .map_err(|error| error.to_string())?;
        drop(runtime);
        Ok(channel)
    });
    let joined = tokio::task::spawn_blocking(move || worker.join()).await?;
    let outcome = joined.map_err(|_panic| "the connecting thread panicked")?;
    Ok(outcome?)
}


#[tokio::test]
async fn a_channel_whose_worker_is_gone_is_a_connect_error() -> TestResult {
    init_logging()?;
    let rig = rig(false).await?;
    let channel = dead_channel(rig.server.address, Arc::clone(&rig.config)).await?;
    let dead: Box<DialFn> = Box::new(move || {
        let held = channel.clone();
        Box::pin(async move { Ok(held) })
    });
    let error = failure(
        bounded(fetch_with_limits(
            &quick(&dead),
            &unix_platform(),
            &fetch_limits(),
            &GOOD,
            1,
            &rig.stage,
            Instant::now(),
        ))
        .await?,
    )?;
    assert!(matches!(error, FetchError::Connect), "{error:?}");
    finish(rig).await
}


const PAUSED_HOUR_SECONDS: u64 = 3600;


const PAUSED_TOTAL_SECONDS: u64 = 10;


const PAUSED_IDLE_SECONDS: u64 = 30;


const GRPC_STATUS_INTERNAL: &str = "13";


const GRPC_PREFIX_BYTES: usize = 5;


fn pending_frames() -> Streaming<PackageFrame> {
    streaming_of(Vec::new())
}


fn streaming_of(ready: Vec<BodyItem>) -> Streaming<PackageFrame> {
    let body = StreamBody::new(stream::iter(ready).chain(stream::pending::<BodyItem>()));
    let decoder = ProstCodec::<FetchRequest, PackageFrame>::default().decoder();
    Streaming::new_response(decoder, body, StatusCode::OK, None, None)
}


fn grpc_message(data: &[u8]) -> Result<Bytes, Box<dyn Error>> {
    let encoded = PackageFrame { data: data.to_vec() }.encode_to_vec();
    let mut message = vec![0];
    message.extend_from_slice(&u32::try_from(encoded.len())?.to_be_bytes());
    message.extend_from_slice(&encoded);
    assert_eq!(message.len(), encoded.len() + GRPC_PREFIX_BYTES);
    Ok(Bytes::from(message))
}


#[tokio::test(start_paused = true)]
async fn a_started_deadline_is_refused_by_read_frame_before_any_read() -> TestResult {
    init_logging()?;
    let mut frames = streaming_of(vec![Ok(Frame::data(grpc_message(&[FILL_BYTE])?))]);
    let error = failure(
        read_frame(&mut frames, Duration::from_secs(PAUSED_IDLE_SECONDS), Instant::now())
            .await
            .map(|_frame| ()),
    )?;
    assert!(matches!(error, FetchError::Deadline), "{error:?}");
    let mut silent = pending_frames();
    let silent_error = failure(
        read_frame(&mut silent, Duration::from_secs(PAUSED_IDLE_SECONDS), Instant::now())
            .await
            .map(|_frame| ()),
    )?;
    assert!(matches!(silent_error, FetchError::Deadline), "{silent_error:?}");
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_silent_stream_ends_read_frame_at_the_idle_bound_under_a_distant_deadline() -> TestResult {
    init_logging()?;
    let mut frames = pending_frames();
    let deadline = Instant::now() + Duration::from_secs(PAUSED_HOUR_SECONDS);
    let started = Instant::now();
    let error = failure(
        read_frame(&mut frames, Duration::from_secs(PAUSED_IDLE_SECONDS), deadline)
            .await
            .map(|_frame| ()),
    )?;
    assert!(matches!(error, FetchError::Idle), "{error:?}");
    assert_eq!(started.elapsed(), Duration::from_secs(PAUSED_IDLE_SECONDS));
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_silent_stream_ends_read_frame_at_the_total_deadline_when_it_comes_first() -> TestResult {
    init_logging()?;
    let mut frames = pending_frames();
    let deadline = Instant::now() + Duration::from_secs(PAUSED_TOTAL_SECONDS);
    let started = Instant::now();
    let error = failure(
        read_frame(&mut frames, Duration::from_secs(PAUSED_IDLE_SECONDS), deadline)
            .await
            .map(|_frame| ()),
    )?;
    assert!(matches!(error, FetchError::Deadline), "{error:?}");
    assert_eq!(started.elapsed(), Duration::from_secs(PAUSED_TOTAL_SECONDS));
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn read_frame_returns_a_ready_frame_then_the_gateway_status_by_code_only() -> TestResult {
    init_logging()?;
    let mut trailers = HeaderMap::new();
    trailers.insert("grpc-status", HeaderValue::from_static(GRPC_STATUS_INTERNAL));
    trailers.insert("grpc-message", HeaderValue::from_static(MARKER));
    let mut frames = streaming_of(vec![Ok(Frame::data(grpc_message(&[FILL_BYTE])?)), Ok(Frame::trailers(trailers))]);
    let deadline = Instant::now() + Duration::from_secs(PAUSED_HOUR_SECONDS);
    let first = read_frame(&mut frames, Duration::from_secs(PAUSED_IDLE_SECONDS), deadline).await;
    assert!(matches!(first, Ok(Some(ref frame)) if frame.data == [FILL_BYTE]));
    let error = failure(
        read_frame(&mut frames, Duration::from_secs(PAUSED_IDLE_SECONDS), deadline)
            .await
            .map(|_frame| ()),
    )?;
    assert!(matches!(error, FetchError::Refused(Code::Internal)), "{error:?}");
    assert!(!text_of_chain(&error).contains(MARKER));
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn timed_out_names_the_deadline_only_once_it_has_passed() -> TestResult {
    init_logging()?;
    let deadline = Instant::now() + Duration::from_secs(PAUSED_TOTAL_SECONDS);
    assert!(matches!(timed_out(deadline), FetchError::Idle));
    tokio::time::advance(Duration::from_secs(PAUSED_TOTAL_SECONDS)).await;
    assert!(matches!(timed_out(deadline), FetchError::Deadline));
    Ok(())
}


#[test]
fn a_gateway_status_is_kept_by_code_alone_and_the_size_refusal_is_named() -> TestResult {
    init_logging()?;
    let internal = status_failure(Status::internal(MARKER));
    assert!(matches!(internal, FetchError::Refused(Code::Internal)), "{internal:?}");
    assert!(!text_of_chain(&internal).contains(MARKER));
    let oversized = status_failure(Status::out_of_range(MARKER));
    assert!(matches!(oversized, FetchError::FrameTooLarge), "{oversized:?}");
    Ok(())
}


#[test]
fn a_failed_connection_is_a_fixed_connect_error_whatever_the_cause() -> TestResult {
    init_logging()?;
    let from_status = connect_failed(ChannelError::Status(Box::new(Status::internal(MARKER))));
    assert!(matches!(from_status, FetchError::Connect), "{from_status:?}");
    assert!(!text_of_chain(&from_status).contains(MARKER));
    let from_transport = connect_failed(ChannelError::CallTimedOut { seconds: 1 });
    assert!(matches!(from_transport, FetchError::Connect), "{from_transport:?}");
    Ok(())
}


#[test]
fn a_guard_whose_removal_fails_logs_and_drops_without_panicking() -> TestResult {
    init_logging()?;
    let (captured, _guard) = captured_log();
    let staging = Arc::new(null_dir(Path::new("/dev/null"))?);
    drop(StagedGuard {
        dir: Arc::clone(&staging),
        name: letters('a'),
        remove: failing_remove,
        keep: false,
    });
    drop(StagedGuard {
        dir: staging,
        name: letters('a'),
        remove: failing_remove,
        keep: true,
    });
    let log = String::from_utf8(captured.lock().map_err(|_| "poisoned")?.clone())?;
    assert_eq!(log.lines().count(), 1, "{log}");
    assert!(log.contains("staged package file could not be removed"), "{log}");
    assert!(log.contains("kind=Other"), "{log}");
    Ok(())
}
