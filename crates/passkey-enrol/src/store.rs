use crate::code::{digest_of, generate_code, is_well_formed};
use crate::error::EnrolError;
use crate::limits::{
    DIGEST_BYTES, MAX_CEREMONY_SECONDS, MAX_CLAIMS, MAX_OPEN_CODES_PER_TENANT, MAX_TTL_SECONDS, MAX_USER_ID_CHARS, MIN_CEREMONY_SECONDS,
    MIN_TTL_SECONDS,
};
use crate::seal::{check_row, sign_code, ClaimedRow};
use crate::types::{CodeKey, FillFn};
use core_pg::error::reduce;
use core_pg::migrate::Migration;
use core_pg::query::{global_query, scoped_query};
use core_pg::scope::{tenant_of, tenant_scope, TenantScope};
use core_pg::transaction::{begin, commit, rollback};
use secrecy::{ExposeSecret, SecretBox, SecretString};
use std::ops::RangeInclusive;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio_postgres::{Client, Row};
use tracing::warn;


pub const MIGRATION_NAMESPACE: &str = "passkey_enrol";


pub const MIGRATIONS: [Migration; 2] = [
    Migration {
        version: "passkey_enrol_0001",
        sql: include_str!("../migrations/passkey_enrol_0001.sql"),
    },
    Migration {
        version: "passkey_enrol_0002",
        sql: include_str!("../migrations/passkey_enrol_0002.sql"),
    },
];


/// Param: `$1` tenant. The 64-bit key keeps two tenants from sharing a lock.
pub const LOCK_SQL: &str = include_str!("../sql/lock.sql");


/// Params: `$1` tenant, `$2` the burn limit. Deletes expired, spent and burnt rows, but never a burnt row whose last claim is still running.
pub const PURGE_SQL: &str = include_str!("../sql/purge.sql");


/// Params: `$1` tenant, `$2` user: a new link revokes every earlier code of the same user.
pub const REVOKE_USER_SQL: &str = include_str!("../sql/revoke_user.sql");


/// Param: `$1` tenant. An index range on the primary key prefix.
pub const COUNT_SQL: &str = include_str!("../sql/count.sql");


/// The database's clock in whole seconds: it reads no table, so it has no tenant.
pub const CLOCK_SQL: &str = include_str!("../sql/clock.sql");


/// Params: `$1` tenant, `$2` user, `$3` digest, `$4` expiry in seconds since the epoch, `$5` signature.
pub const INSERT_SQL: &str = include_str!("../sql/insert.sql");


/// Params: `$1` tenant, `$2` digest, `$3` ceremony in seconds, `$4` the burn limit. One statement: no row means no usable code. A text or a signature that is too long comes back cut.
pub const CLAIM_SQL: &str = include_str!("../sql/claim.sql");


/// Params: `$1` tenant, `$2` digest, `$3` the claim generation.
pub const SPEND_SQL: &str = include_str!("../sql/spend.sql");


pub const USER_COLUMN: usize = 0;


pub const GENERATION_COLUMN: usize = 1;


pub const EXPIRES_COLUMN: usize = 2;


pub const MAC_COLUMN: usize = 3;


/// Stands in the audit for a user id that is not one: whoever wrote the row chose that text.
pub const UNREADABLE_USER: &str = "unreadable";


/// One ceremony's hold on a code; the digest is secret-wrapped so `Debug` redacts it, and the code itself is never kept.
#[derive(Debug)]
pub struct Claim {
    pub tenant: String,
    pub user_id: String,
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


/// Digits only, 1 to 32 of them: a Zitadel user id.
pub fn check_user(user_id: &str) -> Result<(), EnrolError> {
    if !user_id.is_empty() && user_id.len() <= MAX_USER_ID_CHARS && user_id.bytes().all(|byte| byte.is_ascii_digit()) {
        Ok(())
    } else {
        Err(EnrolError::InvalidUser)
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
    user_id: &str,
    (key, digest): (&CodeKey, &[u8; DIGEST_BYTES]),
    seconds: i32,
    refusals: &AtomicU64,
    deadline: Duration,
) -> Result<(), EnrolError> {
    let digest_bytes = digest.as_slice();
    scoped_query(client, scope, LOCK_SQL, &[], deadline).await?;
    scoped_query(client, scope, PURGE_SQL, &[&MAX_CLAIMS], deadline).await?;
    scoped_query(client, scope, REVOKE_USER_SQL, &[&user_id], deadline).await?;
    let counted = scoped_query(client, scope, COUNT_SQL, &[], deadline).await?;
    check_capacity(tenant_of(scope), column_count(&counted)?, refusals)?;
    let clock = column_count(&global_query(client, CLOCK_SQL, deadline).await?)?;
    let expires = clock.checked_add(i64::from(seconds)).ok_or(EnrolError::Range)?;
    let mac = sign_code(key, (tenant_of(scope), user_id), digest, expires);
    scoped_query(client, scope, INSERT_SQL, &[&user_id, &digest_bytes, &expires, &mac.as_ref()], deadline).await?;
    Ok(())
}


/// Issues one code for one user and returns it once; only its digest is stored, signed with its tenant, user and expiry.
pub async fn issue_with(
    client: &Client,
    tenant: &str,
    user_id: &str,
    ttl: Duration,
    refusals: &AtomicU64,
    (key, fill): (&CodeKey, FillFn),
    deadline: Duration,
) -> Result<SecretString, EnrolError> {
    let scope = tenant_scope(tenant)?;
    check_user(user_id)?;
    let seconds = seconds_in(ttl, MIN_TTL_SECONDS..=MAX_TTL_SECONDS, EnrolError::InvalidTtl)?;
    let code = generate_code(fill)?;
    let digest = digest_of(code.expose_secret());
    begin(client, deadline).await?;
    let work = locked_insert(client, &scope, user_id, (key, &digest), seconds, refusals, deadline).await;
    finish(client, work, deadline).await?;
    Ok(code)
}


pub async fn issue(
    client: &Client,
    tenant: &str,
    user_id: &str,
    ttl: Duration,
    refusals: &AtomicU64,
    key: &CodeKey,
    deadline: Duration,
) -> Result<SecretString, EnrolError> {
    issue_with(client, tenant, user_id, ttl, refusals, (key, getrandom::fill), deadline).await
}


pub fn row_of(row: &Row) -> Result<ClaimedRow, EnrolError> {
    Ok(ClaimedRow {
        user_id: row.try_get(USER_COLUMN).map_err(reduce)?,
        generation: row.try_get(GENERATION_COLUMN).map_err(reduce)?,
        expires: row.try_get(EXPIRES_COLUMN).map_err(reduce)?,
        mac: row.try_get(MAC_COLUMN).map_err(reduce)?,
    })
}


/// The user id of a refused row, only when it is one.
pub fn audited_user(user_id: &str) -> String {
    check_user(user_id).map_or(UNREADABLE_USER, |()| user_id).to_owned()
}


/// A row this service did not sign, or whose signed expiry has passed, is refused with its reason.
pub fn claim_of(scope: &TenantScope, digest: [u8; DIGEST_BYTES], rows: &[Row], (key, now): (&CodeKey, i64)) -> Result<Claim, EnrolError> {
    let row = row_of(rows.first().ok_or(EnrolError::NotUsable)?)?;
    check_row(key, tenant_of(scope), &digest, &row, now).map_err(|reason| EnrolError::Rejected {
        reason,
        user_id: audited_user(&row.user_id),
    })?;
    Ok(Claim {
        tenant: tenant_of(scope).to_owned(),
        user_id: row.user_id,
        digest: SecretBox::new(Box::new(digest)),
        generation: row.generation,
    })
}


/// One statement; unknown, expired, spent, in flight and burnt codes all answer `NotUsable`, a malformed code sends nothing, and `now` judges the signed expiry.
pub async fn claim(
    client: &Client,
    scope: &TenantScope,
    code: &str,
    ceremony: Duration,
    signing: (&CodeKey, i64),
    deadline: Duration,
) -> Result<Claim, EnrolError> {
    let seconds = seconds_in(ceremony, MIN_CEREMONY_SECONDS..=MAX_CEREMONY_SECONDS, EnrolError::InvalidCeremony)?;
    if is_well_formed(code) {
        let digest = digest_of(code);
        let digest_bytes = digest.as_slice();
        let rows = scoped_query(client, scope, CLAIM_SQL, &[&digest_bytes, &seconds, &MAX_CLAIMS], deadline).await?;
        claim_of(scope, digest, &rows, signing)
    } else {
        Err(EnrolError::NotUsable)
    }
}


/// Marks the claimed code spent, only for the generation this claim made and only while the claim still runs.
pub async fn spend(client: &Client, claim: &Claim, deadline: Duration) -> Result<(), EnrolError> {
    let scope = tenant_scope(&claim.tenant)?;
    let digest_bytes = claim.digest.expose_secret().as_slice();
    let rows = scoped_query(client, &scope, SPEND_SQL, &[&digest_bytes, &claim.generation], deadline).await?;
    rows.first().map(|_row| ()).ok_or(EnrolError::ClaimLost)
}


pub async fn locked_revoke(client: &Client, scope: &TenantScope, user_id: &str, deadline: Duration) -> Result<(), EnrolError> {
    scoped_query(client, scope, LOCK_SQL, &[], deadline).await?;
    scoped_query(client, scope, REVOKE_USER_SQL, &[&user_id], deadline).await?;
    Ok(())
}


/// Deletes every code of the user, in flight ones included (installer rerun and recovery).
pub async fn revoke_user(client: &Client, tenant: &str, user_id: &str, deadline: Duration) -> Result<(), EnrolError> {
    let scope = tenant_scope(tenant)?;
    check_user(user_id)?;
    begin(client, deadline).await?;
    let work = locked_revoke(client, &scope, user_id, deadline).await;
    finish(client, work, deadline).await
}
