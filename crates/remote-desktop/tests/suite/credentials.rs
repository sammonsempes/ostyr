use crate::common::types::TestResult;
use agent_command::desktop_claim::Grant;
use remote_desktop::claim_model::{Pair, Refusal, MAX_STORED_PAIRS};
use remote_desktop::credentials::{new_credentials, prune, put, stored_count, take_once, wipe_at};
use remote_desktop::gate_model::PAIR_SECONDS;
use remote_desktop::register::MAX_LIVE_DESKTOPS_PER_TENANT;
use zeroize::Zeroizing;


const NOW: u64 = 1_000;


const EXPIRES: u64 = 1_060;


fn pair(expires: u64) -> Pair {
    Pair {
        grant: Grant {
            device_token: Zeroizing::new("token".to_owned()),
            password: Zeroizing::new("password".to_owned()),
        },
        wipe_at: wipe_at(expires),
    }
}


#[test]
fn take_once_removes_what_it_reads() -> TestResult {
    let store = new_credentials();
    put(&store, "acme", "s1", pair(EXPIRES), NOW)?;
    assert!(take_once(&store, "acme", "s1").is_some());
    assert!(take_once(&store, "acme", "s1").is_none());
    assert_eq!(stored_count(&store), 0);
    Ok(())
}


#[test]
fn a_pair_is_wiped_at_its_expiry_plus_the_pair_window() -> TestResult {
    let store = new_credentials();
    put(&store, "acme", "s1", pair(EXPIRES), NOW)?;
    assert_eq!(prune(&store, EXPIRES + PAIR_SECONDS - 1), 0);
    assert_eq!(prune(&store, EXPIRES + PAIR_SECONDS), 1);
    assert!(take_once(&store, "acme", "s1").is_none());
    Ok(())
}


#[test]
fn the_tenant_cap_and_the_absolute_cap_refuse() -> TestResult {
    let store = new_credentials();
    let tenant_cap = usize::try_from(MAX_LIVE_DESKTOPS_PER_TENANT)?;
    (0..tenant_cap).try_for_each(|index| put(&store, "acme", &format!("s{index}"), pair(EXPIRES), NOW))?;
    assert!(matches!(put(&store, "acme", "extra", pair(EXPIRES), NOW), Err(Refusal::Full)));
    assert!(put(&store, "globex", "s", pair(EXPIRES), NOW).is_ok());
    let fresh = new_credentials();
    (0..MAX_STORED_PAIRS).try_for_each(|index| put(&fresh, &format!("t{}", index / tenant_cap), &format!("s{index}"), pair(EXPIRES), NOW))?;
    assert!(matches!(put(&fresh, "another", "s", pair(EXPIRES), NOW), Err(Refusal::Full)));
    Ok(())
}


#[test]
fn a_put_prunes_first() -> TestResult {
    let store = new_credentials();
    put(&store, "acme", "old", pair(EXPIRES), NOW)?;
    put(&store, "acme", "new", pair(EXPIRES), EXPIRES + PAIR_SECONDS)?;
    assert_eq!(stored_count(&store), 1);
    Ok(())
}
