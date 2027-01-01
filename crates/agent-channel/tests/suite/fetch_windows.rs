use crate::harness::{bounded, client_paths, empty_revocation, long_tempdir, make_platform, server_paths, start_server_routed, stop_server};
use crate::pki::{agent_spec, AGENT_URI, SERVER_NAME};
use crate::services::patient_settings;
use crate::state::{envelope_source, make_state, new_stored, recording_sink};
use crate::types::TestResult;
use agent_channel::client::connect_channel;
use agent_channel::error::FetchError;
use agent_channel::fetch::fetch_package;
use agent_channel::model::{FetchPlatform, PackageRefusal, Staged, StagingDir, StagingFault, FETCH_FRAME_BYTES};
use agent_channel::packages::{new_packages, packages_router, valid_digest};
use agent_channel::tls::client_config;
use agent_channel::types::{DialFn, PackageStream};
use data_encoding::HEXLOWER;
use futures_util::stream;
use ring::digest::{digest, SHA256};
use std::error::Error;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock};
use sys_windows::service_native::create_protected_directory;
use sys_windows::update_files::{available_bytes, judge_program_directory};
use tokio::net::TcpListener;
use tokio::time::Instant;


const PROGRAM_FILES: &str = "C:\\Program Files";


const SHARE_READ_WRITE: u32 = 0x1 | 0x2;


const DIRECTORY_FLAGS: u32 = 0x0200_0000 | 0x0020_0000;


const PACKAGE_BYTES: usize = 3 * FETCH_FRAME_BYTES + 1;


const FILL_BYTE: u8 = 9;


static CONTENT: LazyLock<Vec<u8>> = LazyLock::new(|| vec![FILL_BYTE; PACKAGE_BYTES]);


static CONTENT_DIGEST: LazyLock<String> = LazyLock::new(|| HEXLOWER.encode(digest(&SHA256, &CONTENT).as_ref()));


struct Cleanup {
    directory: PathBuf,
}


impl Drop for Cleanup {
    fn drop(&mut self) {
        if let Err(error) = fs::remove_dir_all(&self.directory) {
            tracing::warn!(%error, "directory cleanup failed");
        }
    }
}


fn source(_requested: &str) -> Result<PackageStream, PackageRefusal> {
    let chunks: Vec<io::Result<Vec<u8>>> = CONTENT.chunks(FETCH_FRAME_BYTES).map(|chunk| Ok(chunk.to_vec())).collect();
    Ok(Box::pin(stream::iter(chunks)))
}


fn open_judged(path: &Path) -> Result<StagingDir, FetchError> {
    judge_program_directory(path)
        .map(|held| StagingDir {
            handle: held.handle,
            path: held.path,
        })
        .map_err(|_refused| FetchError::StagingDir(StagingFault::TooOpen))
}


fn open_read_only(path: &Path) -> Result<StagingDir, FetchError> {
    let handle = OpenOptions::new()
        .read(true)
        .share_mode(SHARE_READ_WRITE)
        .custom_flags(DIRECTORY_FLAGS)
        .open(path)?;
    Ok(StagingDir {
        handle,
        path: path.to_path_buf(),
    })
}


fn create_new(dir: &StagingDir, name: &str) -> Result<File, FetchError> {
    if valid_digest(name) {
        Ok(OpenOptions::new().write(true).create_new(true).open(dir.path.join(name))?)
    } else {
        Err(FetchError::BadDigest)
    }
}


fn free_bytes(dir: &StagingDir) -> io::Result<u64> {
    available_bytes(&dir.path).map_err(io::Error::other)
}


fn remove(dir: &StagingDir, name: &str) -> io::Result<()> {
    fs::remove_file(dir.path.join(name))
}


fn platform_with(open_dir: agent_channel::types::OpenDirFn) -> FetchPlatform {
    FetchPlatform {
        open_dir,
        create_file: create_new,
        free_bytes,
        remove_file: remove,
    }
}


async fn fetch_into(stage: &Path, platform: &FetchPlatform) -> Result<Result<Staged, FetchError>, Box<dyn Error>> {
    let dir = long_tempdir()?;
    let authorities = make_platform()?;
    let paths = server_paths(dir.path(), &authorities)?;
    let state = make_state(patient_settings(), recording_sink(new_stored()), envelope_source(Vec::new()));
    let router = packages_router(Arc::clone(&state), Arc::new(new_packages(Box::new(source))));
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let server = start_server_routed(&paths, empty_revocation(&paths)?, state, listener, router).await?;
    let config = client_config(&client_paths(
        dir.path(),
        "agent",
        &authorities,
        &authorities.agent_ca,
        &agent_spec(&[AGENT_URI]),
    )?)?;
    let address = server.address;
    let dial: Box<DialFn> = Box::new(move || {
        let dial_config = Arc::clone(&config);
        Box::pin(async move { connect_channel(address, dial_config, SERVER_NAME).await })
    });
    let size = u64::try_from(PACKAGE_BYTES)?;
    let outcome = bounded(fetch_package(&dial, platform, &CONTENT_DIGEST, size, stage, Instant::now())).await?;
    stop_server(server).await?;
    Ok(outcome)
}


#[tokio::test]
async fn a_whole_fetch_ends_well_in_a_directory_opened_only_to_read() -> TestResult {
    let root = long_tempdir()?;
    let staged = fetch_into(root.path(), &platform_with(open_read_only)).await??;
    assert_eq!(staged.sha256, *CONTENT_DIGEST);
    assert_eq!(fs::read(&staged.path)?, *CONTENT);
    Ok(())
}


#[tokio::test]
async fn a_whole_fetch_ends_well_in_a_directory_judged_by_production() -> TestResult {
    let path = Path::new(PROGRAM_FILES).join(format!("OstyrR02D12{}", std::process::id()));
    let _cleanup = Cleanup { directory: path.clone() };
    drop(create_protected_directory(&path)?);
    let staged = fetch_into(&path, &platform_with(open_judged)).await??;
    assert_eq!(staged.sha256, *CONTENT_DIGEST);
    assert_eq!(fs::read(&staged.path)?, *CONTENT);
    Ok(())
}
