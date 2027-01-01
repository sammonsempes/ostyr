#[path = "support/fixture.rs"]
mod fixture;
#[path = "support/types.rs"]
mod types;


use core_api::state::roles_of;
use fixture::{fixture, READER};
use types::TestResult;


const TENANT: &str = "acme";


const OTHER_TENANT: &str = "globex";


const UNKNOWN: &str = "nobody";


#[test]
fn a_user_with_roles_gets_them() -> TestResult {
    let fx = fixture()?;
    assert!(fx.dir.path().exists());
    assert!(fx.config.accounts_store.starts_with(fx.dir.path()));
    assert!(fx.router.clone().has_routes());
    assert_eq!(roles_of(&fx.state, TENANT, READER), vec!["reader".to_owned()]);
    Ok(())
}


#[test]
fn an_unknown_user_gets_none() -> TestResult {
    let fx = fixture()?;
    assert!(roles_of(&fx.state, TENANT, UNKNOWN).is_empty());
    Ok(())
}


#[test]
fn another_tenant_gets_none() -> TestResult {
    let fx = fixture()?;
    assert!(roles_of(&fx.state, OTHER_TENANT, READER).is_empty());
    Ok(())
}


#[test]
fn a_cleared_account_map_gets_none() -> TestResult {
    let fx = fixture()?;
    assert!(!roles_of(&fx.state, TENANT, READER).is_empty());
    fx.state.auth.lock().map_err(|_| "poisoned")?.accounts.clear();
    assert!(roles_of(&fx.state, TENANT, READER).is_empty());
    Ok(())
}


#[test]
fn a_role_change_is_seen_at_once() -> TestResult {
    let fx = fixture()?;
    fx.state
        .auth
        .lock()
        .map_err(|_| "poisoned")?
        .accounts
        .get_mut(READER)
        .ok_or("missing")?
        .roles = ["admin".to_owned()].into();
    assert_eq!(roles_of(&fx.state, TENANT, READER), vec!["admin".to_owned()]);
    Ok(())
}
