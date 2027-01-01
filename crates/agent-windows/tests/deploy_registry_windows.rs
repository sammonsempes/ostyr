#![cfg(windows)]

use agent_windows::deploy_pending::{read_pending, SESSION_MANAGER_KEY};
use agent_windows::serve::deploy_env;
use std::error::Error;
use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;
use sys_windows::signer::sha256_hex;


/// A hang guard, never a speed bound.
const HANG_GUARD: Duration = Duration::from_secs(600);


#[test]
fn the_production_environment_reads_the_real_registry() -> Result<(), Box<dyn Error>> {
    let env = deploy_env(Path::new("unused"), &Arc::new(AtomicBool::new(false)));
    let read = (env.registry)(SESSION_MANAGER_KEY, HANG_GUARD)?;
    assert!(!read.subkeys.is_empty() || !read.values.is_empty());
    assert!(read_pending(&env).is_some());
    assert!((env.registry)(r"SYSTEM\No such key", HANG_GUARD).is_err());
    Ok(())
}


#[test]
fn the_production_environment_makes_sees_and_deletes_the_real_restart_key() -> Result<(), Box<dyn Error>> {
    let keys = deploy_env(Path::new("unused"), &Arc::new(AtomicBool::new(false))).restart;
    let digest = sha256_hex(format!("production keys {}", std::process::id()).as_bytes());
    let before = (keys.exists)(&digest, HANG_GUARD)?;
    (keys.make)(&digest, HANG_GUARD)?;
    let made = (keys.exists)(&digest, HANG_GUARD)?;
    (keys.forget)(&digest, HANG_GUARD)?;
    assert_eq!((before, made, (keys.exists)(&digest, HANG_GUARD)?), (false, true, false));
    Ok(())
}
