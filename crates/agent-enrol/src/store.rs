use crate::code::{check_agent_id, check_serial, digest_of, generate_code, is_well_formed};
use crate::error::EnrolError;
use crate::limits::{
    DIGEST_BYTES, MAX_CLAIMS, MAX_CLAIM_SECONDS, MAX_OPEN_CODES_PER_TENANT, MAX_TTL_MINUTES, MIN_CLAIM_SECONDS, MIN_TTL_MINUTES, SECONDS_PER_MINUTE,
    SPENT_RETENTION_DAYS,
};
use crate::types::FillFn;
use core_pg::error::reduce;
use core_pg::migrate::Migration;
use core_pg::query::scoped_query;
use core_pg::scope::{tenant_of, tenant_scope, TenantScope};
use core_pg::transaction::{begin, commit, rollback};
use secrecy::{ExposeSecret, SecretBox, SecretString};
use std::ops::RangeInclusive;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio_postgres::{Client, Row};
use tracing::warn;


pub const MIGRATION_NAMESPACE: &str = "agent_enrol";


pub const MIGRATIONS: [Migration; 1] = [Migration {
    version: "agent_enrol_0001",
    sql: include_str!("../migrations/agent_enrol_0001.sql"),
}];


/// Param: `$1` tenant. The 64-bit key keeps two tenants from sharing a lock.
pub const LOCK_SQL: &str = include_str!("../sql/lock.sql");


/// Params: `$1` tenant, `$2` the burn limit, `$3` days a spent row is kept. Never deletes an unspent burnt row whose last claim still runs.
pub const PURGE_SQL: &str = include_str!("../sql/purge.sql");


/// Param: `$1` tenant. An index range on the primary key prefix; spent rows are history, not live codes.
pub const COUNT_SQL: &str = include_str!("../sql/count.sql");


/// Params: `$1` tenant, `$2` digest, `$3` lifetime in seconds.
pub const INSERT_SQL: &str = include_str!("../sql/insert.sql");


/// Params: `$1` tenant, `$2` digest, `$3` claim hold in seconds, `$4` the burn limit. One statement: no row means no usable code.
pub const CLAIM_SQL: &str = include_str!("../sql/claim.sql");


/// Params: `$1` tenant, `$2` digest, `$3` the claim generation, `$4` serial, `$5` agent id.
pub const SPEND_SQL: &str = include_str!("../sql/spend.sql");


pub const GENERATION_COLUMN: usize = 0;


/// One enrolment's hold on a code; the digest is secret-wrapped so `Debug` redacts it, and the code itself is never kept.
#[derive(Debug)]
pub struct Claim {
    pub tenant: String,
    pub digest: SecretBox<[u8; DIGEST_BYTES]>,
    pub generation: i32,
}


pub fn seconds_in(duration: Duration, bounds: RangeInclusive<u64>, refusal: EnrolError) -> Result<i32, EnrolError> {
    let seconds = duration.as_secs();
    if bounds.contains(&seconds) && duration.subsec_nanos() == 0 {
        i32::try_from(seconds).map_err(|_large| EnrolError::Range)
    } else {
        Err(refusal)
    }
}


/// Refuses when the tenant already holds the maximum; the counter warns on the first refusal and on each power of two.
pub fn check_capacity(tenant: &str, count: i64, refusals: &AtomicU64) -> Result<(), EnrolError> {
    if count >= MAX_OPEN_CODES_PER_TENANT {
        let refused = refusals.fetch_add(1, Ordering::Relaxed).saturating_add(1);
        if refused.is_power_of_two() {
            warn!(tenant, count, refused, "tenant enrolment code limit reached, a new code is refused");
        }
        Err(EnrolError::TenantFull)
    } else {
        Ok(())
    }
}


pub fn column_count(rows: &[Row]) -> Result<i64, EnrolError> {
    rows.first()
        .ok_or(EnrolError::Range)
        .and_then(|row| row.try_get::<usize, i64>(0).map_err(reduce).map_err(EnrolError::from))
}


pub async fn rollback_logged(client: &Client, deadline: Duration) {
    if let Err(error) = rollback(client, deadline).await {
        warn!(%error, "enrolment code rollback failed");
    }
}


/// Commits a finished unit of work, or rolls it back when the work or the commit failed.
pub async fn finish(client: &Client, work: Result<(), EnrolError>, deadline: Duration) -> Result<(), EnrolError> {
    match work {
        Ok(()) => match commit(client, deadline).await {
            Ok(()) => Ok(()),
            Err(error) => {
                rollback_logged(client, deadline).await;
                Err(EnrolError::Pg(error))
            }
        },
        Err(error) => {
            rollback_logged(client, deadline).await;
            Err(error)
        }
    }
}


pub async fn locked_insert(
    client: &Client,
    scope: &TenantScope,
    digest: &[u8; DIGEST_BYTES],
    seconds: i32,
    refusals: &AtomicU64,
    deadline: Duration,
) -> Result<(), EnrolError> {
    let digest_bytes = digest.as_slice();
    scoped_query(client, scope, LOCK_SQL, &[], deadline).await?;
    scoped_query(client, scope, PURGE_SQL, &[&MAX_CLAIMS, &SPENT_RETENTION_DAYS], deadline).await?;
    let counted = scoped_query(client, scope, COUNT_SQL, &[], deadline).await?;
    check_capacity(tenant_of(scope), column_count(&counted)?, refusals)?;
    scoped_query(client, scope, INSERT_SQL, &[&digest_bytes, &seconds], deadline).await?;
    Ok(())
}


/// Issues one code for one tenant and returns it once; only its digest is stored.
pub async fn issue_with(
    client: &Client,
    tenant: &str,
    ttl: Duration,
    refusals: &AtomicU64,
    fill: FillFn,
    deadline: Duration,
) -> Result<SecretString, EnrolError> {
    let scope = tenant_scope(tenant)?;
    let bounds = u64::from(MIN_TTL_MINUTES) * SECONDS_PER_MINUTE..=u64::from(MAX_TTL_MINUTES) * SECONDS_PER_MINUTE;
    let seconds = seconds_in(ttl, bounds, EnrolError::InvalidTtl)?;
    let code = generate_code(fill)?;
    let digest = digest_of(code.expose_secret());
    begin(client, deadline).await?;
    let work = locked_insert(client, &scope, &digest, seconds, refusals, deadline).await;
    finish(client, work, deadline).await?;
    Ok(code)
}


pub async fn issue(client: &Client, tenant: &str, ttl: Duration, refusals: &AtomicU64, deadline: Duration) -> Result<SecretString, EnrolError> {
    issue_with(client, tenant, ttl, refusals, getrandom::fill, deadline).await
}


pub fn claim_of(scope: &TenantScope, digest: [u8; DIGEST_BYTES], rows: &[Row]) -> Result<Claim, EnrolError> {
    let row = rows.first().ok_or(EnrolError::NotUsable)?;
    Ok(Claim {
        tenant: tenant_of(scope).to_owned(),
        digest: SecretBox::new(Box::new(digest)),
        generation: row.try_get::<usize, i32>(GENERATION_COLUMN).map_err(reduce)?,
    })
}


/// One statement; unknown, expired, spent, in flight, burnt and other-tenant codes all answer `NotUsable`, and a malformed code sends nothing.
pub async fn claim(client: &Client, scope: &TenantScope, code: &str, hold: Duration, deadline: Duration) -> Result<Claim, EnrolError> {
    let seconds = seconds_in(hold, MIN_CLAIM_SECONDS..=MAX_CLAIM_SECONDS, EnrolError::InvalidClaim)?;
    if is_well_formed(code) {
        let digest = digest_of(code);
        let digest_bytes = digest.as_slice();
        let rows = scoped_query(client, scope, CLAIM_SQL, &[&digest_bytes, &seconds, &MAX_CLAIMS], deadline).await?;
        claim_of(scope, digest, &rows)
    } else {
        Err(EnrolError::NotUsable)
    }
}


/// Marks the claimed code spent and records the serial and agent id, only for the generation this claim made and only while the claim still runs.
pub async fn spend(client: &Client, claim: &Claim, agent_id: &str, serial: &[u8], deadline: Duration) -> Result<(), EnrolError> {
    check_agent_id(agent_id)?;
    check_serial(serial)?;
    let scope = tenant_scope(&claim.tenant)?;
    let digest_bytes = claim.digest.expose_secret().as_slice();
    let rows = scoped_query(
        client,
        &scope,
        SPEND_SQL,
        &[&digest_bytes, &claim.generation, &serial, &agent_id],
        deadline,
    )
    .await?;
    rows.first().map(|_row| ()).ok_or(EnrolError::ClaimLost)
}
