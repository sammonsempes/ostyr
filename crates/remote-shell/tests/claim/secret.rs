use crate::support::{FILL_BYTE, NOW, OTHER_TENANT, SESSION, SESSION_TWO, TENANT};
use crate::types::TestResult;
use agent_command::shell_claim::new_shell_secret;
use agent_command::shell_frame::{open_channel, seal, Outgoing, Role};
use remote_shell::claim_model::{Refusal, SecretStore, TakeError, MAX_PENDING_PER_TENANT, MAX_PENDING_SECRETS, SECRET_TTL_SECONDS};
use remote_shell::secret_store::{keep_secret, pending_count, release_secret, reserve_secret, take_secret};


const TWO: usize = 2;


fn fill(buffer: &mut [u8]) -> Result<(), getrandom::Error> {
    buffer.fill(FILL_BYTE);
    Ok(())
}


fn keep(store: &SecretStore, tenant: &str, session: &str, now: u64) -> TestResult {
    reserve_secret(store, tenant, session, now)?;
    keep_secret(store, tenant, session, new_shell_secret(fill)?, now);
    Ok(())
}


#[test]
fn a_secret_is_taken_once() -> TestResult {
    let store = SecretStore::default();
    keep(&store, TENANT, SESSION, NOW)?;
    assert_eq!(pending_count(&store), 1);
    let secret = take_secret(&store, TENANT, SESSION, NOW)?;
    let mut channel = open_channel(secret, Role::Agent, TENANT, "agent-1", SESSION)?;
    assert!(!seal(&mut channel.send, &Outgoing::Tick)?.is_empty());
    assert_eq!(pending_count(&store), 0);
    assert_eq!(take_secret(&store, TENANT, SESSION, NOW).err(), Some(TakeError::Missing));
    Ok(())
}


#[test]
fn a_secret_is_scoped_to_its_tenant() -> TestResult {
    let store = SecretStore::default();
    keep(&store, TENANT, SESSION, NOW)?;
    assert_eq!(take_secret(&store, OTHER_TENANT, SESSION, NOW).err(), Some(TakeError::Missing));
    assert_eq!(take_secret(&store, TENANT, SESSION_TWO, NOW).err(), Some(TakeError::Missing));
    assert!(take_secret(&store, TENANT, SESSION, NOW).is_ok());
    Ok(())
}


#[test]
fn a_secret_expires_after_its_ttl_and_is_dropped_by_the_take() -> TestResult {
    let store = SecretStore::default();
    keep(&store, TENANT, SESSION, NOW)?;
    assert_eq!(
        take_secret(&store, TENANT, SESSION, NOW + SECRET_TTL_SECONDS).err(),
        Some(TakeError::Expired)
    );
    assert_eq!(pending_count(&store), 0);
    keep(&store, TENANT, SESSION, NOW)?;
    assert!(take_secret(&store, TENANT, SESSION, NOW + SECRET_TTL_SECONDS - 1).is_ok());
    Ok(())
}


#[test]
fn a_session_held_is_refused_a_second_time_reserved_or_ready() -> TestResult {
    let store = SecretStore::default();
    reserve_secret(&store, TENANT, SESSION, NOW)?;
    assert!(matches!(reserve_secret(&store, TENANT, SESSION, NOW), Err(Refusal::AlreadyClaimed)));
    keep_secret(&store, TENANT, SESSION, new_shell_secret(fill)?, NOW);
    assert!(matches!(reserve_secret(&store, TENANT, SESSION, NOW), Err(Refusal::AlreadyClaimed)));
    Ok(())
}


#[test]
fn a_released_slot_is_free_again() -> TestResult {
    let store = SecretStore::default();
    reserve_secret(&store, TENANT, SESSION, NOW)?;
    release_secret(&store, TENANT, SESSION);
    assert_eq!(pending_count(&store), 0);
    reserve_secret(&store, TENANT, SESSION, NOW)?;
    Ok(())
}


#[test]
fn a_tenant_is_held_to_its_own_cap() -> TestResult {
    let store = SecretStore::default();
    (0..MAX_PENDING_PER_TENANT).try_for_each(|index| reserve_secret(&store, TENANT, &format!("s-{index}"), NOW))?;
    assert!(matches!(reserve_secret(&store, TENANT, "s-extra", NOW), Err(Refusal::Full)));
    reserve_secret(&store, OTHER_TENANT, "s-extra", NOW)?;
    Ok(())
}


#[test]
fn the_global_cap_holds_over_every_tenant() -> TestResult {
    let store = SecretStore::default();
    (0..MAX_PENDING_SECRETS).try_for_each(|index| {
        let tenant = format!("tenant{}", index / MAX_PENDING_PER_TENANT);
        reserve_secret(&store, &tenant, &format!("s-{index}"), NOW)
    })?;
    assert_eq!(pending_count(&store), MAX_PENDING_SECRETS);
    assert!(matches!(reserve_secret(&store, "another", SESSION, NOW), Err(Refusal::Full)));
    Ok(())
}


#[test]
fn a_full_store_frees_slots_once_their_time_is_up() -> TestResult {
    let store = SecretStore::default();
    (0..MAX_PENDING_PER_TENANT).try_for_each(|index| keep(&store, TENANT, &format!("s-{index}"), NOW))?;
    reserve_secret(&store, TENANT, "s-late", NOW + SECRET_TTL_SECONDS)?;
    assert_eq!(pending_count(&store), 1);
    reserve_secret(&store, OTHER_TENANT, "s-a", NOW)?;
    reserve_secret(&store, OTHER_TENANT, "s-b", NOW + SECRET_TTL_SECONDS)?;
    assert_eq!(pending_count(&store), TWO);
    Ok(())
}
