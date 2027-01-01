use crate::probes::{create_lasting_child, with_volatile_child};
use crate::types::TestResult;
use std::time::Duration;
use sys_windows::restart_key_name::restart_key_path;
use sys_windows::restart_key_native::{delete_restart_key, make_restart_key, restart_key_exists};
use sys_windows::signer::sha256_hex;
use sys_windows::types::SysmonReadError;


/// A hang guard, never a speed bound.
const DEADLINE: Duration = Duration::from_secs(60);


const CHILD_MUST_BE_VOLATILE: u32 = 1021;


const ALREADY_EXISTS: u32 = 183;


const ACCESS_DENIED: u32 = 5;


/// A key no other test nor process names, deleted when dropped.
struct OwnKey {
    digest: String,
}


impl Drop for OwnKey {
    fn drop(&mut self) {
        if let Err(error) = delete_restart_key(&self.digest, DEADLINE) {
            tracing::debug!(%error, "the test key stays");
        }
    }
}


fn own_key(label: &str) -> OwnKey {
    OwnKey {
        digest: sha256_hex(format!("{label} {}", std::process::id()).as_bytes()),
    }
}


#[test]
fn a_key_is_made_seen_deleted_and_no_longer_there() -> TestResult {
    let key = own_key("whole life");
    assert!(!restart_key_exists(&key.digest, DEADLINE)?);
    make_restart_key(&key.digest, DEADLINE)?;
    assert!(restart_key_exists(&key.digest, DEADLINE)?);
    assert!(!restart_key_exists(&own_key("another").digest, DEADLINE)?);
    delete_restart_key(&key.digest, DEADLINE)?;
    assert!(!restart_key_exists(&key.digest, DEADLINE)?);
    delete_restart_key(&key.digest, DEADLINE)?;
    Ok(())
}


#[test]
fn the_key_is_volatile() -> TestResult {
    let key = own_key("volatile");
    make_restart_key(&key.digest, DEADLINE)?;
    let child = create_lasting_child(&restart_key_path(&key.digest)?);
    assert_eq!(child, Err(CHILD_MUST_BE_VOLATILE), "a lasting key takes a lasting subkey");
    Ok(())
}


#[test]
fn a_key_that_is_already_there_is_not_taken_for_a_new_one() -> TestResult {
    let key = own_key("twice");
    make_restart_key(&key.digest, DEADLINE)?;
    let again = make_restart_key(&key.digest, DEADLINE);
    assert!(matches!(again, Err(SysmonReadError::Windows { code: ALREADY_EXISTS, .. })), "{again:?}");
    assert!(restart_key_exists(&key.digest, DEADLINE)?);
    Ok(())
}


#[test]
fn a_key_that_cannot_be_deleted_says_so_and_stays() -> TestResult {
    let key = own_key("stays");
    make_restart_key(&key.digest, DEADLINE)?;
    let refused = with_volatile_child(&restart_key_path(&key.digest)?, || delete_restart_key(&key.digest, DEADLINE))
        .map_err(|code| format!("the subkey answered {code:#x}"))?;
    assert!(
        matches!(refused, Err(SysmonReadError::Windows { code: ACCESS_DENIED, .. })),
        "{refused:?}"
    );
    assert!(restart_key_exists(&key.digest, DEADLINE)?);
    Ok(())
}


#[test]
fn a_digest_out_of_its_grammar_reaches_no_call() -> TestResult {
    let refused = |answer: Result<(), SysmonReadError>| matches!(answer, Err(SysmonReadError::BadName { .. }));
    assert!(refused(make_restart_key("x", DEADLINE)) && refused(delete_restart_key("x", DEADLINE)));
    assert!(refused(restart_key_exists("x", DEADLINE).map(drop)));
    Ok(())
}
