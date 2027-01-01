#![cfg(unix)]

use dns_rpz::atomic::{write_atomic, write_zone_atomic};
use rustix::fs::Mode;
use rustix::process::umask;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use tempfile::tempdir;
use types::TestResult;


#[path = "common/types.rs"]
mod types;


const MODE_BITS: u32 = 0o777;


const ZONE_MODE: u32 = 0o640;


const COUNTER_MODE: u32 = 0o600;


const MASKS: [u32; 3] = [0o077, 0o022, 0];


fn mode_of(path: &Path) -> Result<u32, std::io::Error> {
    Ok(fs::metadata(path)?.permissions().mode() & MODE_BITS)
}


#[test]
fn modes_are_exact_under_any_umask() -> TestResult {
    let dir = tempdir()?;
    MASKS.iter().try_for_each(|mask| -> TestResult {
        umask(Mode::from_raw_mode(*mask));
        let zone = dir.path().join("zone.db");
        let counter = dir.path().join("counter");
        write_zone_atomic(&zone, b"z\n")?;
        write_atomic(&counter, b"1\n")?;
        assert_eq!(mode_of(&zone)?, ZONE_MODE);
        assert_eq!(mode_of(&counter)?, COUNTER_MODE);
        Ok(())
    })
}
