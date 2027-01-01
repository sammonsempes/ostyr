use crate::support::{
    capture, count_of, drain, fill_failing, fill_pattern, hex_of, locked, logged, rig, signed_row, store_key, Rig, CEREMONY, CLAIM_COLUMNS,
    CLOCK_SECONDS, DEADLINE, GENERATION, KEY_FILL, OTHER_KEY_FILL, TENANT, TTL, USER,
};
use core_pg::migrate::check_embedded;
use core_pg::scope::tenant_scope;
use data_encoding::HEXLOWER;
use passkey_enrol::code::digest_of;
use passkey_enrol::error::EnrolError;
use passkey_enrol::limits::{MAX_CLAIMS, MAX_OPEN_CODES_PER_TENANT};
use passkey_enrol::seal::{code_key, sign_code, ClaimedRow, REASON_EXPIRED, REASON_NOT_OURS, REASON_UNSIGNED};
use passkey_enrol::store::{
    check_capacity, check_user, claim, issue, issue_with, revoke_user, seconds_in, spend, Claim, CLAIM_SQL, CLOCK_SQL, COUNT_SQL, INSERT_SQL,
    LOCK_SQL, MIGRATIONS, MIGRATION_NAMESPACE, PURGE_SQL, REVOKE_USER_SQL, SPEND_SQL, UNREADABLE_USER,
};
use passkey_enrol::types::CodeKey;
use secrecy::{ExposeSecret, SecretBox};
use std::error::Error;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio_postgres::Client;


const CODE: &str = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc";


const FIVE_REFUSALS: usize = 5;


const SHORT_CEREMONY: u64 = 59;


const LONG_CEREMONY: u64 = 601;


const SHORT_TTL: u64 = 299;


const LONG_TTL: u64 = 86_401;


const MAX_TTL: u64 = 86_400;


const FAILURE: &str = "XX000";


const HALF_SECOND_NANOS: u32 = 500_000_000;


const MIN_TTL: u64 = 300;


const MIN_TTL_I32: i32 = 300;


const MAX_TTL_I32: i32 = 86_400;


const MAX_USER_CHARS: usize = 32;


const CODE_CHARS: usize = 43;


const BOOL_OID: i32 = 16;


const TWO: usize = 2;


const THREE: usize = 3;


fn digest_hex() -> String {
    hex_of(&digest_of(CODE))
}


fn digest_param() -> String {
    format!("oid17:{}", digest_hex())
}


fn key() -> Result<CodeKey, EnrolError> {
    code_key(&store_key(KEY_FILL))
}


async fn issued(rig: &Rig) -> Result<String, Box<dyn Error>> {
    let code = issue_with(&rig.client, TENANT, USER, TTL, &rig.refusals, (&key()?, fill_pattern), DEADLINE).await?;
    Ok(code.expose_secret().to_owned())
}


async fn claimed(rig: &Rig, code: &str) -> Result<Claim, EnrolError> {
    claim(&rig.client, &tenant_scope(TENANT)?, code, CEREMONY, (&key()?, CLOCK_SECONDS), DEADLINE).await
}


fn sent(rig: &mut Rig) -> Vec<String> {
    drain(&mut rig.fake.statements)
}


#[test]
fn the_migration_is_embedded_and_valid() -> Result<(), Box<dyn Error>> {
    check_embedded(&MIGRATIONS)?;
    assert_eq!(MIGRATION_NAMESPACE, "passkey_enrol");
    let sql = MIGRATIONS.first().ok_or("no migration")?.sql;
    assert!(sql.contains("PRIMARY KEY (tenant, code_digest)"));
    assert!(sql.contains("CREATE INDEX passkey_enrolment_codes_user ON passkey_enrolment_codes (tenant, user_id)"));
    assert!(sql.contains("claims int NOT NULL DEFAULT 0"));
    let second = MIGRATIONS.get(1).ok_or("no second migration")?;
    assert_eq!(second.version, "passkey_enrol_0002");
    assert!(second.sql.contains("ADD COLUMN expires_epoch bigint,"));
    assert!(second.sql.contains("ADD COLUMN code_mac bytea CHECK (octet_length(code_mac) = 32);"));
    assert!(!second.sql.contains("NOT NULL"));
    Ok(())
}


#[test]
fn the_statements_pin_the_row_rules() -> Result<(), Box<dyn Error>> {
    assert!(LOCK_SQL.contains("hashtextextended('passkey-enrol/' || $1::text, 0::bigint)"));
    assert!(PURGE_SQL.contains("WHERE tenant = $1 AND (expires_at <= clock_timestamp() OR spent_at IS NOT NULL OR (claims >= $2::int"));
    assert!(PURGE_SQL.contains("claimed_until IS NULL OR claimed_until <= clock_timestamp()"));
    assert!(REVOKE_USER_SQL.contains("WHERE tenant = $1 AND user_id = $2"));
    assert!(COUNT_SQL.contains("WHERE tenant = $1"));
    assert!(INSERT_SQL.contains("(tenant, user_id, code_digest, created_at, expires_at, expires_epoch, code_mac)"));
    assert!(INSERT_SQL.contains("VALUES ($1, $2, $3::bytea, clock_timestamp(), to_timestamp($4::bigint), $4::bigint, $5::bytea)"));
    assert!(CLOCK_SQL.contains("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint"));
    assert!(CLAIM_SQL.contains("SET claimed_until = now() + $3::int * interval '1 second', claims = claims + 1"));
    assert!(CLAIM_SQL.contains("WHERE tenant = $1 AND code_digest = $2::bytea AND spent_at IS NULL AND expires_at > now()"));
    assert!(CLAIM_SQL.contains("AND (claimed_until IS NULL OR claimed_until < now()) AND claims < $4::int RETURNING left(user_id, 33), claims, expires_epoch, substring(code_mac FROM 1 FOR 33)"));
    assert!(SPEND_SQL.contains("SET spent_at = now()"));
    assert!(SPEND_SQL.contains(
        "WHERE tenant = $1 AND code_digest = $2::bytea AND claims = $3::int AND spent_at IS NULL AND claimed_until >= now() AND expires_at > now()"
    ));
    Ok(())
}


#[test]
fn the_user_id_is_digits_only_and_bounded() -> Result<(), Box<dyn Error>> {
    assert!(check_user("1").is_ok());
    assert!(check_user(&"9".repeat(MAX_USER_CHARS)).is_ok());
    ["", "a", "12a", "-1", "1 ", &"9".repeat(MAX_USER_CHARS + 1)]
        .iter()
        .for_each(|bad| assert!(matches!(check_user(bad), Err(EnrolError::InvalidUser))));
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
    let expires = CLOCK_SECONDS + i64::from(MIN_TTL_I32);
    let mac = sign_code(&key()?, (TENANT, USER), &digest_of(CODE), expires);
    let expected = [
        "BEGIN".to_owned(),
        LOCK_SQL.to_owned(),
        "PARAMS acme".to_owned(),
        PURGE_SQL.to_owned(),
        "PARAMS acme|5".to_owned(),
        REVOKE_USER_SQL.to_owned(),
        format!("PARAMS acme|{USER}"),
        COUNT_SQL.to_owned(),
        "PARAMS acme".to_owned(),
        CLOCK_SQL.to_owned(),
        "PARAMS ".to_owned(),
        INSERT_SQL.to_owned(),
        format!("PARAMS acme|{USER}|{}|{expires}|oid17:{}", digest_param(), hex_of(mac.as_ref())),
        "COMMIT".to_owned(),
    ];
    assert_eq!(statements, expected);
    assert_eq!(statements.len(), expected.len());
    assert!(!statements.iter().any(|statement| statement.contains(&code)));
    Ok(())
}


#[tokio::test]
async fn the_public_issue_draws_from_the_operating_system() -> Result<(), Box<dyn Error>> {
    let rig = rig().await?;
    let first = issue(&rig.client, TENANT, USER, TTL, &rig.refusals, &key()?, DEADLINE).await?;
    let second = issue(&rig.client, TENANT, USER, TTL, &rig.refusals, &key()?, DEADLINE).await?;
    assert_ne!(first.expose_secret(), second.expose_secret());
    assert_eq!(first.expose_secret().len(), CODE_CHARS);
    Ok(())
}


#[tokio::test]
async fn a_full_tenant_refuses_and_rolls_back_without_inserting() -> Result<(), Box<dyn Error>> {
    let mut rig = rig().await?;
    *locked(&rig.script.count) = Some(MAX_OPEN_CODES_PER_TENANT);
    let refused = issue_with(&rig.client, TENANT, USER, TTL, &rig.refusals, (&key()?, fill_pattern), DEADLINE).await;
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
    let bad_tenants = ["-x", "platform", "all", ""];
    for tenant in bad_tenants {
        let refused = issue_with(&rig.client, tenant, USER, TTL, &rig.refusals, (&key()?, fill_pattern), DEADLINE).await;
        assert!(matches!(refused, Err(EnrolError::Pg(_))));
    }
    for user in ["", "x", "12-3"] {
        let refused = issue_with(&rig.client, TENANT, user, TTL, &rig.refusals, (&key()?, fill_pattern), DEADLINE).await;
        assert!(matches!(refused, Err(EnrolError::InvalidUser)));
    }
    for seconds in [SHORT_TTL, LONG_TTL] {
        let refused = issue_with(
            &rig.client,
            TENANT,
            USER,
            Duration::from_secs(seconds),
            &rig.refusals,
            (&key()?, fill_pattern),
            DEADLINE,
        )
        .await;
        assert!(matches!(refused, Err(EnrolError::InvalidTtl)));
    }
    let random = issue_with(&rig.client, TENANT, USER, TTL, &rig.refusals, (&key()?, fill_failing), DEADLINE).await;
    assert!(matches!(random, Err(EnrolError::Random(_))));
    assert_eq!(sent(&mut rig), Vec::<String>::new());
    Ok(())
}


#[tokio::test]
async fn every_failing_statement_of_an_issue_is_an_error_with_a_rollback() -> Result<(), Box<dyn Error>> {
    let steps = [LOCK_SQL, PURGE_SQL, REVOKE_USER_SQL, COUNT_SQL, CLOCK_SQL, INSERT_SQL, "COMMIT"];
    for step in steps {
        let mut rig = rig().await?;
        locked(&rig.script.failing).push((step, FAILURE));
        let refused = issue_with(&rig.client, TENANT, USER, TTL, &rig.refusals, (&key()?, fill_pattern), DEADLINE).await;
        assert!(matches!(refused, Err(EnrolError::Pg(_))), "{step}");
        assert_eq!(count_of(&sent(&mut rig), "ROLLBACK"), 1, "{step}");
    }
    let rig = rig().await?;
    locked(&rig.script.failing).push(("BEGIN", FAILURE));
    let refused = issue_with(&rig.client, TENANT, USER, TTL, &rig.refusals, (&key()?, fill_pattern), DEADLINE).await;
    assert!(matches!(refused, Err(EnrolError::Pg(_))));
    Ok(())
}


#[tokio::test]
async fn an_issue_without_a_count_row_is_a_range_error() -> Result<(), Box<dyn Error>> {
    let rig = rig().await?;
    *locked(&rig.script.count) = None;
    let refused = issue_with(&rig.client, TENANT, USER, TTL, &rig.refusals, (&key()?, fill_pattern), DEADLINE).await;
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
    let refused = issue_with(&rig.client, TENANT, USER, TTL, &rig.refusals, (&key()?, fill_pattern), DEADLINE).await;
    assert!(matches!(refused, Err(EnrolError::Pg(_))));
    assert!(logged(&buffer).contains("enrolment code rollback failed"));
    Ok(())
}


#[tokio::test]
async fn a_claim_binds_the_tenant_the_digest_the_ceremony_and_the_burn_limit() -> Result<(), Box<dyn Error>> {
    let mut rig = rig().await?;
    *locked(&rig.script.claim_row) = signed_row(TENANT, USER, CODE)?;
    let held = claimed(&rig, CODE).await?;
    assert_eq!((held.tenant.as_str(), held.user_id.as_str(), held.generation), (TENANT, USER, GENERATION));
    assert_eq!(held.digest.expose_secret(), &digest_of(CODE));
    assert_eq!(
        sent(&mut rig),
        vec![CLAIM_SQL.to_owned(), format!("PARAMS acme|{}|60|{MAX_CLAIMS}", digest_param())]
    );
    Ok(())
}


fn issued_row(statements: &[String]) -> Result<ClaimedRow, Box<dyn Error>> {
    let insert = statements.iter().position(|statement| statement == INSERT_SQL).ok_or("no insert")?;
    let text = statements.get(insert + 1).ok_or("no parameters")?;
    match text.split('|').collect::<Vec<&str>>().as_slice() {
        [_tenant, user, _digest, expires, mac] => Ok(ClaimedRow {
            user_id: (*user).to_owned(),
            generation: 1,
            expires: Some(expires.parse()?),
            mac: Some(HEXLOWER.decode(mac.trim_start_matches("oid17:").as_bytes())?),
        }),
        _ => Err("another shape".into()),
    }
}


#[tokio::test]
async fn the_row_an_issue_writes_is_the_row_a_claim_accepts_until_its_end() -> Result<(), Box<dyn Error>> {
    let mut rig = rig().await?;
    let code = issued(&rig).await?;
    let row = issued_row(&sent(&mut rig))?;
    let end = row.expires.ok_or("no expiry")?;
    *locked(&rig.script.claim_row) = Some(row);
    assert_eq!(claimed(&rig, &code).await?.user_id, USER);
    let scope = tenant_scope(TENANT)?;
    assert!(claim(&rig.client, &scope, &code, CEREMONY, (&key()?, end - 1), DEADLINE).await.is_ok());
    let late = claim(&rig.client, &scope, &code, CEREMONY, (&key()?, end), DEADLINE).await;
    assert_eq!(rejected(late)?, (REASON_EXPIRED, USER.to_owned()));
    let elsewhere = code_key(&store_key(OTHER_KEY_FILL))?;
    let foreign = claim(&rig.client, &scope, &code, CEREMONY, (&elsewhere, end - 1), DEADLINE).await;
    assert_eq!(rejected(foreign)?, (REASON_NOT_OURS, USER.to_owned()));
    let other_tenant = claim(&rig.client, &tenant_scope("globex")?, &code, CEREMONY, (&key()?, end - 1), DEADLINE).await;
    assert_eq!(rejected(other_tenant)?, (REASON_NOT_OURS, USER.to_owned()));
    Ok(())
}


fn rejected(outcome: Result<Claim, EnrolError>) -> Result<(&'static str, String), Box<dyn Error>> {
    match outcome {
        Err(EnrolError::Rejected { reason, user_id }) => Ok((reason, user_id)),
        Err(other) => Err(other.into()),
        Ok(_claim) => Err("accepted".into()),
    }
}


#[tokio::test]
async fn a_refused_row_names_its_user_only_when_it_is_a_user_id() -> Result<(), Box<dyn Error>> {
    let rig = rig().await?;
    let cases = [
        (USER.to_owned(), USER),
        ("9".repeat(MAX_USER_CHARS + 1), UNREADABLE_USER),
        ("x\u{1b}[2J".to_owned(), UNREADABLE_USER),
        (String::new(), UNREADABLE_USER),
    ];
    for (user_id, named) in cases {
        *locked(&rig.script.claim_row) = Some(ClaimedRow {
            user_id,
            generation: 1,
            expires: None,
            mac: None,
        });
        assert_eq!(rejected(claimed(&rig, CODE).await)?, (REASON_UNSIGNED, named.to_owned()));
    }
    Ok(())
}


#[tokio::test]
async fn a_database_clock_at_the_end_of_time_issues_nothing() -> Result<(), Box<dyn Error>> {
    let mut rig = rig().await?;
    *locked(&rig.script.clock) = i64::MAX;
    assert!(matches!(issued(&rig).await, Err(error) if error.to_string().contains("out of range")));
    let statements = sent(&mut rig);
    assert_eq!(count_of(&statements, "INSERT"), 0);
    assert_eq!(statements.last().map(String::as_str), Some("ROLLBACK"));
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
    *locked(&rig.script.claim_row) = signed_row(TENANT, USER, CODE)?;
    let base = "B".repeat(CODE_CHARS - 1);
    let too_long = format!("{base}BB");
    let candidates = [
        base.clone(),
        too_long,
        format!("{base}="),
        format!("{base}+"),
        format!("{base}/"),
        format!("{}\u{e9}", "B".repeat(CODE_CHARS - TWO)),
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
async fn a_ceremony_outside_its_bounds_is_refused_before_any_statement() -> Result<(), Box<dyn Error>> {
    let mut rig = rig().await?;
    *locked(&rig.script.claim_row) = signed_row(TENANT, USER, CODE)?;
    for seconds in [SHORT_CEREMONY, LONG_CEREMONY] {
        let refused = claim(
            &rig.client,
            &tenant_scope(TENANT)?,
            CODE,
            Duration::from_secs(seconds),
            (&key()?, CLOCK_SECONDS),
            DEADLINE,
        )
        .await;
        assert!(matches!(refused, Err(EnrolError::InvalidCeremony)));
    }
    assert_eq!(sent(&mut rig), Vec::<String>::new());
    Ok(())
}


#[tokio::test]
async fn a_claim_row_of_the_wrong_shape_is_a_database_error() -> Result<(), Box<dyn Error>> {
    let rig = rig().await?;
    *locked(&rig.script.claim_row) = signed_row(TENANT, USER, CODE)?;
    for i in 0..CLAIM_COLUMNS.len() {
        let mut columns = CLAIM_COLUMNS.to_vec();
        *columns.get_mut(i).ok_or("no column")? = BOOL_OID;
        *locked(&rig.script.claim_columns) = columns;
        assert!(matches!(claimed(&rig, CODE).await, Err(EnrolError::Pg(_))), "{i}");
    }
    *locked(&rig.script.claim_columns) = CLAIM_COLUMNS.to_vec();
    assert!(claimed(&rig, CODE).await.is_ok());
    locked(&rig.script.failing).push((CLAIM_SQL, FAILURE));
    assert!(matches!(claimed(&rig, CODE).await, Err(EnrolError::Pg(_))));
    Ok(())
}


fn held(generation: i32) -> Claim {
    Claim {
        tenant: TENANT.to_owned(),
        user_id: USER.to_owned(),
        digest: SecretBox::new(Box::new(digest_of(CODE))),
        generation,
    }
}


async fn spent(client: &Client, claim: &Claim) -> Result<(), EnrolError> {
    spend(client, claim, DEADLINE).await
}


#[tokio::test]
async fn a_spend_is_bound_to_its_claim_generation() -> Result<(), Box<dyn Error>> {
    let mut rig = rig().await?;
    rig.script.spend_row.store(true, Ordering::SeqCst);
    spent(&rig.client, &held(GENERATION)).await?;
    assert_eq!(
        sent(&mut rig),
        vec![SPEND_SQL.to_owned(), format!("PARAMS acme|{}|{GENERATION}", digest_param())]
    );
    rig.script.spend_row.store(false, Ordering::SeqCst);
    assert!(matches!(spent(&rig.client, &held(GENERATION - 1)).await, Err(EnrolError::ClaimLost)));
    assert_eq!(EnrolError::ClaimLost.to_string(), "the claim ended before the code was spent");
    Ok(())
}


#[tokio::test]
async fn a_spend_with_a_forged_tenant_or_a_failing_statement_is_an_error() -> Result<(), Box<dyn Error>> {
    let mut rig = rig().await?;
    let forged = Claim {
        tenant: "-x".to_owned(),
        ..held(GENERATION)
    };
    assert!(matches!(spent(&rig.client, &forged).await, Err(EnrolError::Pg(_))));
    assert_eq!(sent(&mut rig), Vec::<String>::new());
    locked(&rig.script.failing).push((SPEND_SQL, FAILURE));
    assert!(matches!(spent(&rig.client, &held(GENERATION)).await, Err(EnrolError::Pg(_))));
    Ok(())
}


#[tokio::test]
async fn revoking_a_user_deletes_under_the_tenant_lock() -> Result<(), Box<dyn Error>> {
    let mut rig = rig().await?;
    revoke_user(&rig.client, TENANT, USER, DEADLINE).await?;
    assert_eq!(
        sent(&mut rig),
        vec![
            "BEGIN".to_owned(),
            LOCK_SQL.to_owned(),
            "PARAMS acme".to_owned(),
            REVOKE_USER_SQL.to_owned(),
            format!("PARAMS acme|{USER}"),
            "COMMIT".to_owned()
        ]
    );
    for tenant in ["-x", "platform"] {
        assert!(matches!(revoke_user(&rig.client, tenant, USER, DEADLINE).await, Err(EnrolError::Pg(_))));
    }
    assert!(matches!(
        revoke_user(&rig.client, TENANT, "x", DEADLINE).await,
        Err(EnrolError::InvalidUser)
    ));
    assert_eq!(sent(&mut rig), Vec::<String>::new());
    locked(&rig.script.failing).push((REVOKE_USER_SQL, FAILURE));
    assert!(matches!(revoke_user(&rig.client, TENANT, USER, DEADLINE).await, Err(EnrolError::Pg(_))));
    assert_eq!(count_of(&sent(&mut rig), "ROLLBACK"), 1);
    Ok(())
}


#[tokio::test]
async fn neither_the_code_nor_its_digest_reaches_an_error_a_debug_or_a_log() -> Result<(), Box<dyn Error>> {
    let (dispatch, buffer) = capture();
    let _guard = tracing::dispatcher::set_default(&dispatch);
    let rig = rig().await?;
    let digest = digest_of(CODE);
    let markers = [
        CODE.to_owned(),
        digest_hex(),
        digest_hex().to_uppercase(),
        format!("{digest:?}"),
        format!("{:?}", digest.to_vec()),
    ];
    *locked(&rig.script.claim_row) = signed_row(TENANT, USER, CODE)?;
    let held_claim = claimed(&rig, CODE).await?;
    *locked(&rig.script.count) = Some(MAX_OPEN_CODES_PER_TENANT);
    locked(&rig.script.failing).push((CLAIM_SQL, FAILURE));
    let texts = [
        format!("{held_claim:?}"),
        format!(
            "{:?}",
            issue_with(&rig.client, TENANT, USER, TTL, &rig.refusals, (&key()?, fill_pattern), DEADLINE).await
        ),
        format!("{:?}", claimed(&rig, CODE).await),
        format!("{:?}", EnrolError::NotUsable),
        EnrolError::TenantFull.to_string(),
        EnrolError::ClaimLost.to_string(),
        logged(&buffer),
    ];
    for text in &texts {
        assert!(markers.iter().all(|marker| !text.contains(marker.as_str())), "{text}");
    }
    assert!(texts.first().is_some_and(|text| text.contains("REDACTED")));
    Ok(())
}
