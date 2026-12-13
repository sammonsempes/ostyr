#![cfg(target_os = "linux")]


#[path = "common/refused_site.rs"]
mod refused_site;
#[path = "common/types.rs"]
mod types;


use cert_inventory::serve::start_with_reload_spawn;
use refused_site::{at_once, instant, refuse, write_site};
use std::fs;
use std::path::{Path, PathBuf};
use tempfile::tempdir;
use types::TestResult;


const REPEATS: usize = 5;


const SOCKET_PREFIX: &str = "socket:";


fn open_sockets() -> std::io::Result<usize> {
    let links = fs::read_dir("/proc/self/fd")?
        .map(|entry| entry.and_then(|handle| fs::read_link(handle.path())).or_else(vanished))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(links.iter().filter(|link| link.to_string_lossy().starts_with(SOCKET_PREFIX)).count())
}


fn vanished(error: std::io::Error) -> std::io::Result<PathBuf> {
    if error.kind() == std::io::ErrorKind::NotFound {
        Ok(PathBuf::new())
    } else {
        Err(error)
    }
}


async fn refused_start(base: &Path) -> TestResult {
    let settings_file = write_site(base)?;
    let ended = start_with_reload_spawn(&settings_file, 1, at_once, instant, refuse).await;
    assert!(ended.is_err());
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_refused_start_releases_the_sighup_registration() -> TestResult {
    let dir = tempdir()?;
    refused_start(dir.path()).await?;
    let warm = open_sockets()?;
    for _ in 0..REPEATS {
        refused_start(dir.path()).await?;
    }
    assert_eq!(open_sockets()?, warm, "a refused start left its SIGHUP socket pair open");
    Ok(())
}
