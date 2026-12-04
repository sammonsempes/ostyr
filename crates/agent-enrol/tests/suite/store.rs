use crate::support::{
    capture, count_of, drain, fill_failing, fill_pattern, hex_of, locked, logged, rig, Rig, AGENT_ID, CODE, DEADLINE, GENERATION, HOLD, SERIAL,
    TENANT, TTL,
};
use agent_enrol::code::digest_of;
use agent_enrol::error::EnrolError;
use agent_enrol::limits::{MAX_CLAIMS, MAX_OPEN_CODES_PER_TENANT, SPENT_RETENTION_DAYS};
use agent_enrol::store::{
    check_capacity, claim, issue, issue_with, seconds_in, spend, Claim, CLAIM_SQL, COUNT_SQL, INSERT_SQL, LOCK_SQL, MIGRATIONS, MIGRATION_NAMESPACE,
    PURGE_SQL, SPEND_SQL,
};
use core_pg::migrate::check_embedded;
use core_pg::scope::tenant_scope;
use secrecy::{ExposeSecret, SecretBox};
use std::error::Error;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;


const FIVE_REFUSALS: usize = 5;


const SHORT_HOLD: u64 = 9;


const LONG_HOLD: u64 = 301;


const SHORT_TTL: u64 = 59;


const LONG_TTL: u64 = 86_401;


const MAX_TTL: u64 = 86_400;


const MIN_TTL: u64 = 60;


const MIN_TTL_I32: i32 = 60;


const MAX_TTL_I32: i32 = 86_400;


const FAILURE: &str = "XX000";


const HALF_SECOND_NANOS: u32 = 500_000_000;


const TWO: usize = 2;


const THREE: usize = 3;


const NEGATIVE_FIRST: u8 = 0x80;


const SERIAL_LEN: usize = 16;


const TTL_PARAM: &str = "3600";


fn digest_hex() -> String {
    hex_of(&digest_of(CODE))
}


fn digest_param() -> String {
    format!("oid17:{}", digest_hex())
}


async fn issued(rig: &Rig) -> Result<String, Box<dyn Error>> {
    let code = issue_with(&rig.client, TENANT, TTL, &rig.refusals, fill_pattern, DEADLINE).await?;
    Ok(code.expose_secret().to_owned())
}


async fn claimed(rig: &Rig, code: &str) -> Result<Claim, EnrolError> {
    claim(&rig.client, &tenant_scope(TENANT)?, code, HOLD, DEADLINE).await
}


fn sent(rig: &mut Rig) -> Vec<String> {
    drain(&mut rig.fake.statements)
}


fn held(generation: i32) -> Claim {
    Claim {
        tenant: TENANT.to_owned(),
        digest: SecretBox::new(Box::new(digest_of(CODE))),
        generation,
    }
}


#[test]
fn the_migration_is_embedded_and_valid() -> Result<(), Box<dyn Error>> {
    check_embedded(&MIGRATIONS)?;
    assert_eq!(MIGRATION_NAMESPACE, "agent_enrol");
    let sql = MIGRATIONS.first().ok_or("no migration")?.sql;
    assert!(sql.contains("CREATE TABLE agent_enrolment_codes"));
    assert!(sql.contains("code_digest bytea NOT NULL CHECK (octet_length(code_digest) = 32)"));
    assert!(sql.contains("PRIMARY KEY (tenant, code_digest)"));
    assert!(sql.contains("serial bytea CHECK (octet_length(serial) = 16)"));
    assert!(sql.contains("claims int NOT NULL DEFAULT 0"));
    assert!(sql.contains("CHECK ((spent_at IS NULL) = (serial IS NULL AND agent_id IS NULL))"));
    assert!(!sql.contains("user_id"));
    Ok(())
}


#[test]
fn the_statements_pin_the_row_rules() -> Result<(), Box<dyn Error>> {
    assert!(LOCK_SQL.contains("hashtextextended('agent_enrol/issue/' || $1::text, 0::bigint)"));
    assert!(PURGE_SQL.contains("WHERE tenant = $1 AND ((spent_at IS NULL AND (expires_at <= clock_timestamp() OR (claims >= $2::int"));
    assert!(PURGE_SQL.contains("claimed_until IS NULL OR claimed_until <= clock_timestamp()"));
    assert!(PURGE_SQL.contains("spent_at IS NOT NULL AND spent_at <= clock_timestamp() - $3::int * interval '1 day'"));
    assert!(COUNT_SQL.contains("WHERE tenant = $1 AND spent_at IS NULL"));
    assert!(INSERT_SQL.contains("VALUES ($1, $2::bytea, clock_timestamp(), clock_timestamp() + $3::int * interval '1 second')"));
    assert!(CLAIM_SQL.contains("SET claimed_until = now() + $3::int * interval '1 second', claims = claims + 1"));
    assert!(CLAIM_SQL.contains("WHERE tenant = $1 AND code_digest = $2::bytea AND spent_at IS NULL AND expires_at > now()"));
    assert!(CLAIM_SQL.contains("AND (claimed_until IS NULL OR claimed_until < now()) AND claims < $4::int RETURNING claims"));
    assert!(SPEND_SQL.contains("SET spent_at = now(), serial = $4::bytea, agent_id = $5"));
    assert!(SPEND_SQL.contains(
        "WHERE tenant = $1 AND code_digest = $2::bytea AND claims = $3::int AND spent_at IS NULL AND claimed_until >= now() AND expires_at > now()"
    ));
    Ok(())
}


#[test]
fn a_duration_must_be_whole_seconds_inside_its_bounds() -> Result<(), Box<dyn Error>> {
    assert_eq!(
        seconds_in(Duration::from_secs(MIN_TTL), MIN_TTL..=MAX_TTL, EnrolError::InvalidTtl)?,
        MIN_TTL_I32
    );
    assert_eq!(
        seconds_in(Duration::from_secs(MAX_TTL), MIN_TTL..=MAX_TTL, EnrolError::InvalidTtl)?,
        MAX_TTL_I32
    );
    assert!(matches!(
        seconds_in(Duration::from_secs(SHORT_TTL), MIN_TTL..=MAX_TTL, EnrolError::InvalidTtl),
        Err(EnrolError::InvalidTtl)
    ));
    assert!(matches!(
        seconds_in(Duration::from_secs(LONG_TTL), MIN_TTL..=MAX_TTL, EnrolError::InvalidTtl),
        Err(EnrolError::InvalidTtl)
    ));
    assert!(matches!(
        seconds_in(Duration::new(MIN_TTL, HALF_SECOND_NANOS), MIN_TTL..=MAX_TTL, EnrolError::InvalidTtl),
        Err(EnrolError::InvalidTtl)
    ));
    assert!(matches!(
        seconds_in(Duration::from_secs(u64::MAX), 0..=u64::MAX, EnrolError::InvalidTtl),
        Err(EnrolError::Range)
    ));
    Ok(())
}


#[test]
fn the_tenant_cap_warns_on_the_first_refusal_and_each_power_of_two() -> Result<(), Box<dyn Error>> {
    let (dispatch, buffer) = capture();
    let _guard = tracing::dispatcher::set_default(&dispatch);
    let refusals = AtomicU64::new(0);
    assert!(check_capacity(TENANT, MAX_OPEN_CODES_PER_TENANT - 1, &refusals).is_ok());
    assert_eq!(refusals.load(Ordering::Relaxed), 0);
    let counts = (0..FIVE_REFUSALS)
        .map(|_| {
            assert!(matches!(
                check_capacity(TENANT, MAX_OPEN_CODES_PER_TENANT, &refusals),
                Err(EnrolError::TenantFull)
            ));
            logged(&buffer).matches("tenant enrolment code limit reached").count()
        })
        .collect::<Vec<usize>>();
    assert_eq!(counts, vec![1, TWO, TWO, THREE, THREE]);
    assert!(logged(&buffer).contains(TENANT));
    Ok(())
}


#[tokio::test]
async fn an_issue_runs_one_locked_transaction_and_stores_only_the_digest() -> Result<(), Box<dyn Error>> {
    let mut rig = rig().await?;
    let code = issued(&rig).await?;
    assert_eq!(code, CODE);
    let statements = sent(&mut rig);
    let expected = [
        "BEGIN".to_owned(),
        LOCK_SQL.to_owned(),
        "PARAMS acme".to_owned(),
        PURGE_SQL.to_owned(),
        format!("PARAMS acme|{MAX_CLAIMS}|{SPENT_RETENTION_DAYS}"),
        COUNT_SQL.to_owned(),
        "PARAMS acme".to_owned(),
        INSERT_SQL.to_owned(),
        format!("PARAMS acme|{}|{TTL_PARAM}", digest_param()),
        "COMMIT".to_owned(),
    ];
    assert_eq!(statements, expected);
    assert!(!statements.iter().any(|statement| statement.contains(&code)));
    Ok(())
}


#[tokio::test]
async fn the_public_issue_draws_from_the_operating_system() -> Result<(), Box<dyn Error>> {
    let rig = rig().await?;
    let first = issue(&rig.client, TENANT, TTL, &rig.refusals, DEADLINE).await?;
    let second = issue(&rig.client, TENANT, TTL, &rig.refusals, DEADLINE).await?;
    assert_ne!(first.expose_secret(), second.expose_secret());
    assert_eq!(first.expose_secret().len(), CODE.len());
    Ok(())
}


#[tokio::test]
async fn a_full_tenant_refuses_and_rolls_back_without_inserting() -> Result<(), Box<dyn Error>> {
    let mut rig = rig().await?;
    *locked(&rig.script.count) = Some(MAX_OPEN_CODES_PER_TENANT);
    let refused = issue_with(&rig.client, TENANT, TTL, &rig.refusals, fill_pattern, DEADLINE).await;
    assert!(matches!(refused, Err(EnrolError::TenantFull)));
    let statements = sent(&mut rig);
    assert_eq!(count_of(&statements, "INSERT"), 0);
    assert_eq!(statements.last().map(String::as_str), Some("ROLLBACK"));
    assert_eq!(rig.refusals.load(Ordering::Relaxed), 1);
    *locked(&rig.script.count) = Some(MAX_OPEN_CODES_PER_TENANT - 1);
    assert!(issued(&rig).await.is_ok());
    Ok(())
}


#[tokio::test]
async fn an_issue_refused_before_any_statement_sends_nothing() -> Result<(), Box<dyn Error>> {
    let mut rig = rig().await?;
    for tenant in ["-x", "platform", "all", ""] {
        let refused = issue_with(&rig.client, tenant, TTL, &rig.refusals, fill_pattern, DEADLINE).await;
        assert!(matches!(refused, Err(EnrolError::Pg(_))));
    }
    for seconds in [SHORT_TTL, LONG_TTL] {
        let refused = issue_with(&rig.client, TENANT, Duration::from_secs(seconds), &rig.refusals, fill_pattern, DEADLINE).await;
        assert!(matches!(refused, Err(EnrolError::InvalidTtl)));
    }
    let random = issue_with(&rig.client, TENANT, TTL, &rig.refusals, fill_failing, DEADLINE).await;
    assert!(matches!(random, Err(EnrolError::Random(_))));
    assert_eq!(sent(&mut rig), Vec::<String>::new());
    Ok(())
}


#[tokio::test]
async fn every_failing_statement_of_an_issue_is_an_error_with_a_rollback() -> Result<(), Box<dyn Error>> {
    for step in [LOCK_SQL, PURGE_SQL, COUNT_SQL, INSERT_SQL, "COMMIT"] {
        let mut rig = rig().await?;
        locked(&rig.script.failing).push((step, FAILURE));
        let refused = issue_with(&rig.client, TENANT, TTL, &rig.refusals, fill_pattern, DEADLINE).await;
        assert!(matches!(refused, Err(EnrolError::Pg(_))), "{step}");
        assert_eq!(count_of(&sent(&mut rig), "ROLLBACK"), 1, "{step}");
    }
    let rig = rig().await?;
    locked(&rig.script.failing).push(("BEGIN", FAILURE));
    let refused = issue_with(&rig.client, TENANT, TTL, &rig.refusals, fill_pattern, DEADLINE).await;
    assert!(matches!(refused, Err(EnrolError::Pg(_))));
    Ok(())
}


#[tokio::test]
async fn an_issue_without_a_count_row_is_a_range_error() -> Result<(), Box<dyn Error>> {
    let rig = rig().await?;
    *locked(&rig.script.count) = None;
    let refused = issue_with(&rig.client, TENANT, TTL, &rig.refusals, fill_pattern, DEADLINE).await;
    assert!(matches!(refused, Err(EnrolError::Range)));
    Ok(())
}


#[tokio::test]
async fn a_failing_rollback_is_logged_and_the_first_error_kept() -> Result<(), Box<dyn Error>> {
    let (dispatch, buffer) = capture();
    let _guard = tracing::dispatcher::set_default(&dispatch);
    let rig = rig().await?;
    locked(&rig.script.failing).push((INSERT_SQL, FAILURE));
    locked(&rig.script.failing).push(("ROLLBACK", FAILURE));
    let refused = issue_with(&rig.client, TENANT, TTL, &rig.refusals, fill_pattern, DEADLINE).await;
    assert!(matches!(refused, Err(EnrolError::Pg(_))));
    assert!(logged(&buffer).contains("enrolment code rollback failed"));
    Ok(())
}


#[tokio::test]
async fn a_claim_binds_the_tenant_the_digest_the_hold_and_the_burn_limit() -> Result<(), Box<dyn Error>> {
    let mut rig = rig().await?;
    *locked(&rig.script.claim_row) = Some(GENERATION);
    let taken = claimed(&rig, CODE).await?;
    assert_eq!((taken.tenant.as_str(), taken.generation), (TENANT, GENERATION));
    assert_eq!(taken.digest.expose_secret(), &digest_of(CODE));
    assert_eq!(
        sent(&mut rig),
        vec![CLAIM_SQL.to_owned(), format!("PARAMS acme|{}|60|{MAX_CLAIMS}", digest_param())]
    );
    assert!(!format!("{taken:?}").contains(&digest_hex()));
    Ok(())
}


#[tokio::test]
async fn a_claim_without_a_row_is_not_usable_with_one_statement() -> Result<(), Box<dyn Error>> {
    let mut rig = rig().await?;
    let refused = claimed(&rig, CODE).await;
    assert!(matches!(refused, Err(EnrolError::NotUsable)));
    assert_eq!(count_of(&sent(&mut rig), "UPDATE"), 1);
    assert_eq!(EnrolError::NotUsable.to_string(), "the enrolment code is not usable");
    Ok(())
}


#[tokio::test]
async fn a_malformed_code_is_refused_before_any_statement() -> Result<(), Box<dyn Error>> {
    let mut rig = rig().await?;
    *locked(&rig.script.claim_row) = Some(GENERATION);
    let base = "b".repeat(CODE.len() - 1);
    let candidates = [
        base.clone(),
        format!("{base}bb"),
        format!("{base}G"),
        format!("{base}B"),
        format!("-{}", "b".repeat(CODE.len() - 1)),
        format!("{base}="),
        format!("{}\u{e9}", "b".repeat(CODE.len() - TWO)),
        "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc".to_owned(),
        String::new(),
    ];
    for candidate in &candidates {
        assert!(matches!(claimed(&rig, candidate).await, Err(EnrolError::NotUsable)), "{candidate}");
    }
    assert_eq!(sent(&mut rig), Vec::<String>::new());
    assert!(claimed(&rig, CODE).await.is_ok());
    Ok(())
}


#[tokio::test]
async fn a_hold_outside_its_bounds_is_refused_before_any_statement() -> Result<(), Box<dyn Error>> {
    let mut rig = rig().await?;
    *locked(&rig.script.claim_row) = Some(GENERATION);
    for seconds in [SHORT_HOLD, LONG_HOLD] {
        let refused = claim(&rig.client, &tenant_scope(TENANT)?, CODE, Duration::from_secs(seconds), DEADLINE).await;
        assert!(matches!(refused, Err(EnrolError::InvalidClaim)));
    }
    assert_eq!(sent(&mut rig), Vec::<String>::new());
    Ok(())
}


#[tokio::test]
async fn a_claim_row_of_the_wrong_shape_is_a_database_error() -> Result<(), Box<dyn Error>> {
    let rig = rig().await?;
    *locked(&rig.script.claim_row) = Some(GENERATION);
    *locked(&rig.script.claim_columns) = vec![pg_fake::fake::TEXT_OID];
    assert!(matches!(claimed(&rig, CODE).await, Err(EnrolError::Pg(_))));
    locked(&rig.script.failing).push((CLAIM_SQL, FAILURE));
    assert!(matches!(claimed(&rig, CODE).await, Err(EnrolError::Pg(_))));
    Ok(())
}


#[tokio::test]
async fn a_spend_binds_the_generation_the_serial_and_the_agent_id() -> Result<(), Box<dyn Error>> {
    let mut rig = rig().await?;
    rig.script.spend_row.store(true, Ordering::SeqCst);
    spend(&rig.client, &held(GENERATION), AGENT_ID, &SERIAL, DEADLINE).await?;
    assert_eq!(
        sent(&mut rig),
        vec![
            SPEND_SQL.to_owned(),
            format!("PARAMS acme|{}|{GENERATION}|oid17:{}|{AGENT_ID}", digest_param(), hex_of(&SERIAL))
        ]
    );
    Ok(())
}


#[tokio::test]
async fn a_spend_that_matches_no_row_is_a_lost_claim() -> Result<(), Box<dyn Error>> {
    let rig = rig().await?;
    let refused = spend(&rig.client, &held(GENERATION), AGENT_ID, &SERIAL, DEADLINE).await;
    assert!(matches!(refused, Err(EnrolError::ClaimLost)));
    locked(&rig.script.failing).push((SPEND_SQL, FAILURE));
    let failed = spend(&rig.client, &held(GENERATION), AGENT_ID, &SERIAL, DEADLINE).await;
    assert!(matches!(failed, Err(EnrolError::Pg(_))));
    Ok(())
}


#[tokio::test]
async fn a_spend_with_a_bad_agent_id_serial_or_tenant_sends_nothing() -> Result<(), Box<dyn Error>> {
    let mut rig = rig().await?;
    rig.script.spend_row.store(true, Ordering::SeqCst);
    let bad_id = spend(&rig.client, &held(GENERATION), "pc01", &SERIAL, DEADLINE).await;
    assert!(matches!(bad_id, Err(EnrolError::InvalidAgentId)));
    let negative = [NEGATIVE_FIRST; SERIAL_LEN];
    let bad_serial = spend(&rig.client, &held(GENERATION), AGENT_ID, &negative, DEADLINE).await;
    assert!(matches!(bad_serial, Err(EnrolError::InvalidSerial)));
    let foreign = Claim {
        tenant: "platform".to_owned(),
        digest: SecretBox::new(Box::new(digest_of(CODE))),
        generation: GENERATION,
    };
    let bad_tenant = spend(&rig.client, &foreign, AGENT_ID, &SERIAL, DEADLINE).await;
    assert!(matches!(bad_tenant, Err(EnrolError::Pg(_))));
    assert_eq!(sent(&mut rig), Vec::<String>::new());
    Ok(())
}
