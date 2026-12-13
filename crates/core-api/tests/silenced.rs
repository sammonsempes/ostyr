#[path = "support/fixture.rs"]
mod fixture;
#[path = "support/types.rs"]
mod types;


use core_api::logging::{reloadable_dispatch, SILENCED_TARGETS};
use core_api::model::{ApiConfig, TlsFiles};
use core_api::server::serve;
use core_api::types::ServerHandle;
use fixture::{fixture, private_file};
use rcgen::generate_simple_self_signed;
use std::fs::{self, File};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{LazyLock, Mutex};
use std::time::Duration;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tracing::level_filters::LevelFilter;
use tracing_subscriber::fmt::writer::BoxMakeWriter;
use tracing_subscriber::util::SubscriberInitExt;
use types::{TestError, TestResult};


const U16_BYTES: usize = 2;


const SILENCED_COUNT: usize = 6;


const MARKER: &str = "SNIMARKER";


const NAME_BYTES: usize = 45_000;


const RECORD_BYTES: usize = 10_000;


const HANG_GUARD: Duration = Duration::from_secs(120);


const HANDSHAKE_RECORD: u8 = 22;


const CLIENT_HELLO: u8 = 1;


const LEGACY_VERSION: [u8; 2] = [3, 3];


const RANDOM_BYTES: usize = 32;


const TLS13_AES_128_GCM_SHA256: [u8; 2] = [0x13, 0x01];


const SERVER_NAME_EXTENSION: [u8; 2] = [0, 0];


const HOST_NAME_TYPE: u8 = 0;


const SERVER_ADDRESS: &str = "localhost";


const LOG_NAME: &str = "log.json";


struct Capture {
    directory: TempDir,
}


static LOG: LazyLock<Result<Capture, String>> = LazyLock::new(|| {
    let directory = tempfile::tempdir().map_err(|error| error.to_string())?;
    let file = File::create(directory.path().join(LOG_NAME)).map_err(|error| error.to_string())?;
    let (dispatch, _handle) = reloadable_dispatch(BoxMakeWriter::new(Mutex::new(file)), LevelFilter::TRACE);
    dispatch.try_init().map_err(|error| error.to_string())?;
    Ok(Capture { directory })
});


fn length_u16(length: usize) -> Result<[u8; U16_BYTES], TestError> {
    Ok(u16::try_from(length)?.to_be_bytes())
}


fn length_u24(length: usize) -> Result<Vec<u8>, TestError> {
    Ok(u32::try_from(length)?.to_be_bytes().iter().skip(1).copied().collect())
}


fn client_hello(name: &[u8]) -> Result<Vec<u8>, TestError> {
    let entry: Vec<u8> = [&[HOST_NAME_TYPE][..], &length_u16(name.len())?, name].concat();
    let list: Vec<u8> = [&length_u16(entry.len())?[..], &entry].concat();
    let extension: Vec<u8> = [&SERVER_NAME_EXTENSION[..], &length_u16(list.len())?, &list].concat();
    let body: Vec<u8> = [
        &LEGACY_VERSION[..],
        &[0; RANDOM_BYTES],
        &[0],
        &length_u16(TLS13_AES_128_GCM_SHA256.len())?,
        &TLS13_AES_128_GCM_SHA256,
        &[1, 0],
        &length_u16(extension.len())?,
        &extension,
    ]
    .concat();
    Ok([&[CLIENT_HELLO][..], &length_u24(body.len())?, &body].concat())
}


fn records(handshake: &[u8]) -> Result<Vec<u8>, TestError> {
    let framed = handshake
        .chunks(RECORD_BYTES)
        .map(|chunk| Ok([&[HANDSHAKE_RECORD][..], &LEGACY_VERSION, &length_u16(chunk.len())?, chunk].concat()))
        .collect::<Result<Vec<Vec<u8>>, TestError>>()?;
    Ok(framed.concat())
}


fn tls_config(directory: &Path, base: &ApiConfig) -> Result<ApiConfig, TestError> {
    let generated = generate_simple_self_signed(vec![SERVER_ADDRESS.to_owned()])?;
    let files = TlsFiles {
        certificate: directory.join("server.pem"),
        key: directory.join("server.key"),
    };
    fs::write(&files.certificate, generated.cert.pem())?;
    private_file(&files.key, generated.signing_key.serialize_pem().as_bytes())?;
    Ok(ApiConfig {
        tls: Some(files),
        ..base.clone()
    })
}


async fn send_forged_hello(address: SocketAddr, name: &[u8]) -> Result<(), TestError> {
    let mut stream = TcpStream::connect(address).await?;
    stream.write_all(&records(&client_hello(name)?)?).await?;
    let mut reply = Vec::new();
    tokio::time::timeout(HANG_GUARD, stream.read_to_end(&mut reply)).await??;
    Ok(())
}


#[tokio::test]
async fn an_invalid_sni_name_reaches_no_log_through_a_real_tls_listener() -> TestResult {
    let capture = LOG.as_ref().map_err(|error| error.clone())?;
    let fx = fixture()?;
    let config = tls_config(fx.dir.path(), &fx.config)?;
    let handle = ServerHandle::new();
    let running = handle.clone();
    let router = fx.router.clone();
    let task = tokio::spawn(async move { serve(&config, router, running).await });
    assert!(fx.state.auth.lock().is_ok());
    let address = handle.listening().await.ok_or("server did not start")?;
    let name = format!("{MARKER}!{}", "x".repeat(NAME_BYTES));
    send_forged_hello(address, name.as_bytes()).await?;
    send_forged_hello(address, name.as_bytes()).await?;
    handle.shutdown();
    task.await??;
    let log = fs::read_to_string(capture.directory.path().join(LOG_NAME))?;
    assert!(!log.contains(MARKER));
    assert!(!log.contains("Illegal SNI"));
    assert!(log.len() < NAME_BYTES);
    Ok(())
}


#[test]
fn every_silenced_target_logs_nothing_at_any_level() -> TestResult {
    LazyLock::force(&LOG);
    let buffer = std::sync::Arc::new(Mutex::new(Vec::new()));
    let sink = std::sync::Arc::clone(&buffer);
    let (dispatch, _handle) = reloadable_dispatch(BoxMakeWriter::new(move || SharedBuffer(std::sync::Arc::clone(&sink))), LevelFilter::TRACE);
    tracing::dispatcher::with_default(&dispatch, || {
        tracing::error!(target: "webauthn_rs_core::internals", "silenced error");
        tracing::error!(target: "webauthn_attestation_ca", "silenced error");
        tracing::error!(target: "crypto_glue::x509", "silenced error");
        tracing::error!(target: "rustls::msgs::handshake", "silenced error");
        tracing::error!(target: "ureq::unit", "silenced error");
        tracing::error!(target: "async_nats::connector", "silenced error");
        tracing::debug!(target: "ureq::stream", "silenced debug");
        tracing::warn!(target: "rustls::msgs::handshake", "silenced warn");
        tracing::error!(target: "probe", "kept error");
    });
    let text = String::from_utf8(buffer.lock().map_err(|_| "poisoned")?.clone())?;
    assert!(!text.contains("silenced"));
    assert!(text.contains("kept error"));
    assert_eq!(SILENCED_TARGETS.len(), SILENCED_COUNT);
    Ok(())
}


struct SharedBuffer(std::sync::Arc<Mutex<Vec<u8>>>);


impl std::io::Write for SharedBuffer {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().map_err(|_| std::io::Error::other("poisoned"))?.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
