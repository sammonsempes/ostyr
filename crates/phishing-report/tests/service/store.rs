use crate::support::{memory_insert, rows_of, server, Db, CHILD_CODES, ID_CHARS, SERVER_ERROR, TENANT_CAP, TOO_MANY, UNPROCESSABLE};
use crate::types::TestResult;
use alerts::error::StoreError;
use alerts::types::RowFuture;
use core_pg::error::PgError;
use core_pg::scope::{tenant_scope, TenantScope};
use phishing_report::api::{encode_failure, join_failure, report_failure, scope_failure, store_refusal, triage_code};
use phishing_report::backend::{lease_failure, unix_micros};
use phishing_report::error::TriageError;
use phishing_report::limits::{MAX_ATTACHMENTS, MAX_NAME_CHARS, MAX_URLS, MAX_URL_BYTES};
use phishing_report::model::{AttachmentInfo, LevelInfo, Triage, UrlHit};
use phishing_report::report_error::ReportError;
use phishing_report::store::{
    insert_report, refusal_of, report_id, reporter_key, NewReport, Stored, INSERT_SQL, MAX_RECORD_BYTES, MAX_REPORTS_PER_REPORTER,
    MAX_REPORTS_PER_TENANT, MIGRATIONS,
};
use std::future::ready;


const WORST_LEVELS: usize = 4;


const TENTH: usize = 10;


const SUBJECT_CHARS: usize = 200;


const MANY: usize = 3;


fn new_report(id: &str, record: String) -> NewReport {
    NewReport {
        id: id.to_owned(),
        received_micros: 1,
        reporter_key: "unverified".to_owned(),
        record,
    }
}


async fn store_one(db: &Db, scope: &TenantScope, report: &NewReport) -> Result<Stored, ReportError> {
    let executor =
        |who: TenantScope, sql: &'static str, params: Vec<String>| -> RowFuture<'_> { Box::pin(ready(memory_insert(db, &who, sql, &params))) };
    insert_report(&executor, scope, report).await
}


fn forwarded(sender: Option<&str>, reporter: &str) -> Triage {
    Triage {
        reporter: reporter.to_owned(),
        levels: vec![LevelInfo {
            level: 0,
            sender: sender.map(str::to_owned),
            return_path: None,
            subject: None,
            senders: Vec::new(),
            auth: Default::default(),
        }],
        ..Triage::default()
    }
}


#[test]
fn the_id_is_a_length_prefixed_digest_of_the_tenant_and_the_bytes() -> TestResult {
    let one = report_id("acme", b"mail");
    assert_eq!(one, report_id("acme", b"mail"));
    assert_ne!(one, report_id("globex", b"mail"));
    assert_ne!(report_id("aaaa", b"m"), report_id("bbbb", b"m"));
    assert_ne!(report_id("ab", b"cmail"), report_id("abc", b"mail"));
    assert_eq!(one.len(), ID_CHARS);
    Ok(())
}


#[test]
fn only_a_verified_forward_has_its_own_sub_cap_key() -> TestResult {
    assert_eq!(reporter_key(&forwarded(Some("Alice@Corp.Test"), "forward")), "alice@corp.test");
    assert_eq!(reporter_key(&forwarded(Some("alice@corp.test"), "external")), "unverified");
    assert_eq!(reporter_key(&forwarded(None, "forward")), "unverified");
    assert_eq!(reporter_key(&forwarded(Some(""), "forward")), "unverified");
    assert_eq!(reporter_key(&forwarded(Some(&"a".repeat(MAX_URL_BYTES)), "forward")), "unverified");
    assert_eq!(reporter_key(&Triage::default()), "unverified");
    Ok(())
}


#[tokio::test]
async fn the_store_creates_then_answers_existing_and_refuses_by_sqlstate() -> TestResult {
    let db = Db::default();
    let scope = tenant_scope("acme")?;
    assert_eq!(store_one(&db, &scope, &new_report("a", "{}".to_owned())).await?, Stored::Created);
    assert_eq!(store_one(&db, &scope, &new_report("a", "{}".to_owned())).await?, Stored::Existing);
    for number in 1..TENANT_CAP {
        let mut report = new_report(&format!("n{number}"), "{}".to_owned());
        report.reporter_key = format!("k{number}");
        store_one(&db, &scope, &report).await?;
    }
    let mut late = new_report("late", "{}".to_owned());
    late.reporter_key = "fresh".to_owned();
    assert!(matches!(store_one(&db, &scope, &late).await, Err(ReportError::TenantFull)));
    assert_eq!(rows_of(&db).len(), TENANT_CAP);
    let nul = new_report("nul", "{\"s\":\"\\u0000\"}".to_owned());
    assert!(matches!(store_one(&Db::default(), &scope, &nul).await, Err(ReportError::Unstorable)));
    let too_big = new_report("big", " ".repeat(MAX_RECORD_BYTES + 1));
    assert!(matches!(
        store_one(&Db::default(), &scope, &too_big).await,
        Err(ReportError::RecordTooLarge)
    ));
    let wrong_sql = memory_insert(&db, &scope, "SELECT 1", &[]);
    assert!(wrong_sql.is_err());
    Ok(())
}


#[test]
fn every_refusal_and_failure_maps_to_one_fixed_answer() -> TestResult {
    assert!(matches!(refusal_of(server("PH001")), ReportError::TenantFull));
    assert!(matches!(refusal_of(server("PH002")), ReportError::ReporterFull));
    assert!(matches!(refusal_of(server("22P05")), ReportError::Unstorable));
    assert!(matches!(refusal_of(server("40001")), ReportError::Pg(_)));
    let codes: Vec<(u16, &str)> = [
        ReportError::TenantFull,
        ReportError::ReporterFull,
        ReportError::Unstorable,
        ReportError::RecordTooLarge,
        ReportError::Busy,
        ReportError::Lease(StoreError::TaskFailed),
        ReportError::Pg(PgError::InvalidTenant),
        ReportError::Task,
        ReportError::Encode,
    ]
    .iter()
    .map(|error| {
        let failure = report_failure(error);
        (failure.status.as_u16(), failure.code)
    })
    .collect();
    assert_eq!(
        codes,
        vec![
            (TOO_MANY, "reports_full"),
            (TOO_MANY, "reporter_full"),
            (UNPROCESSABLE, "record_unstorable"),
            (UNPROCESSABLE, "record_too_large"),
            (TOO_MANY, "busy"),
            (SERVER_ERROR, "internal_error"),
            (SERVER_ERROR, "internal_error"),
            (SERVER_ERROR, "internal_error"),
            (SERVER_ERROR, "internal_error"),
        ]
    );
    assert!(report_failure(&ReportError::Busy).retry);
    assert!(!report_failure(&ReportError::TenantFull).retry);
    assert_eq!(store_refusal(ReportError::TenantFull).code, "reports_full");
    assert_eq!(scope_failure(PgError::InvalidTenant).status.as_u16(), SERVER_ERROR);
    Ok(())
}


#[test]
fn the_migration_pins_the_lock_the_settings_the_sqlstates_and_the_caps() -> TestResult {
    let sql = MIGRATIONS.first().ok_or("no migration")?.sql;
    let tenant_cap = format!("tenant_cap CONSTANT bigint := {MAX_REPORTS_PER_TENANT};");
    let reporter_cap = format!("reporter_cap CONSTANT bigint := {MAX_REPORTS_PER_REPORTER};");
    for needle in [
        "pg_advisory_xact_lock(hashtextextended('phishing_insert/' || NEW.tenant, 0))",
        "SET search_path = pg_catalog, public, pg_temp",
        "SET enable_seqscan = off",
        "SET enable_bitmapscan = off",
        "SET jit = off",
        "SET plan_cache_mode = force_generic_plan",
        "ERRCODE = 'PH001'",
        "ERRCODE = 'PH002'",
        "BEFORE INSERT ON phishing_reports",
        "LIMIT tenant_cap",
        "LIMIT reporter_cap",
        tenant_cap.as_str(),
        reporter_cap.as_str(),
    ] {
        assert!(sql.contains(needle), "{needle}");
    }
    let exists = sql.find("IF EXISTS").ok_or("no exists check")?;
    let count = sql.find("SELECT count(*)").ok_or("no count")?;
    assert!(exists < count, "the idempotent check comes before any count");
    assert_eq!(MAX_REPORTS_PER_TENANT / MAX_REPORTS_PER_REPORTER, TENTH);
    Ok(())
}


#[test]
fn an_encoding_error_is_the_fixed_encode_refusal() -> TestResult {
    let error = serde_json::from_str::<u8>("x").err().ok_or("parsed")?;
    assert!(matches!(encode_failure(error), ReportError::Encode));
    Ok(())
}


#[tokio::test]
async fn a_join_error_is_the_generic_failure() -> TestResult {
    let handle = tokio::spawn(std::future::pending::<()>());
    handle.abort();
    let failed = handle.await.err().ok_or("not aborted")?;
    assert_eq!(join_failure(failed).code, "internal_error");
    Ok(())
}


#[test]
fn every_triage_error_has_a_fixed_code_and_a_lease_failure_keeps_busy_apart() -> TestResult {
    let codes: Vec<&str> = [
        TriageError::TooLarge,
        TriageError::PolicyRefused,
        TriageError::Unparsable,
        TriageError::ChildMemory,
        TriageError::ChildUnwaitable,
        TriageError::ChildDeadline,
        TriageError::ChildFailed,
        TriageError::ChildOutput,
        TriageError::ChildProgram,
        TriageError::LimitsRefused,
    ]
    .into_iter()
    .map(triage_code)
    .collect();
    assert_eq!(codes.iter().filter(|code| **code == "child_failed").count(), CHILD_CODES);
    assert!(matches!(lease_failure(StoreError::Busy), ReportError::Busy));
    assert!(matches!(lease_failure(StoreError::TaskFailed), ReportError::Lease(_)));
    assert!(unix_micros() > 0);
    assert_eq!(MIGRATIONS.len(), 1);
    Ok(())
}


#[tokio::test]
async fn the_largest_record_at_the_crate_limits_is_stored_and_a_nul_is_refused_alone() -> TestResult {
    let worst = Triage {
        subject: Some("\"".repeat(SUBJECT_CHARS)),
        urls: (0..MAX_URLS)
            .map(|number| UrlHit {
                level: number % MANY,
                url: "\\".repeat(MAX_URL_BYTES),
            })
            .collect(),
        attachments: (0..MAX_ATTACHMENTS)
            .map(|number| AttachmentInfo {
                level: number % MANY,
                file_name: Some("\"".repeat(MAX_NAME_CHARS)),
                content_type: "\"".repeat(MAX_NAME_CHARS),
                size: usize::MAX,
                sha256: "f".repeat(ID_CHARS),
            })
            .collect(),
        levels: (0..WORST_LEVELS)
            .map(|level| LevelInfo {
                level,
                sender: Some("\"".repeat(MAX_NAME_CHARS)),
                return_path: Some("\"".repeat(MAX_NAME_CHARS)),
                subject: Some("\"".repeat(SUBJECT_CHARS)),
                senders: vec!["\"".repeat(MAX_NAME_CHARS); MANY],
                auth: Default::default(),
            })
            .collect(),
        ..Triage::default()
    };
    let record = serde_json::to_string(&worst)?;
    assert!(record.len() < MAX_RECORD_BYTES, "{} bytes", record.len());
    let db = Db::default();
    let scope = tenant_scope("acme")?;
    assert_eq!(store_one(&db, &scope, &new_report("worst", record)).await?, Stored::Created);
    let hostile = Triage {
        subject: Some("a\u{0}b".to_owned()),
        urls: vec![UrlHit {
            level: 0,
            url: "http://x.test/\u{0}".to_owned(),
        }],
        attachments: vec![AttachmentInfo {
            level: 0,
            file_name: Some("\u{0}\u{1b}".to_owned()),
            content_type: "x/\u{0}".to_owned(),
            size: 1,
            sha256: String::new(),
        }],
        ..Triage::default()
    };
    let refused = store_one(&db, &scope, &new_report("nul", serde_json::to_string(&hostile)?)).await;
    assert!(matches!(refused, Err(ReportError::Unstorable)));
    assert_eq!(store_one(&db, &scope, &new_report("next", "{}".to_owned())).await?, Stored::Created);
    Ok(())
}


#[test]
fn the_insert_statement_casts_every_text_parameter_through_text() -> TestResult {
    assert!(INSERT_SQL.contains("$3::text::bigint"));
    assert!(INSERT_SQL.contains("$5::text::jsonb"));
    assert!(!INSERT_SQL.contains("$3::bigint"));
    assert!(!INSERT_SQL.contains("$5::jsonb"));
    Ok(())
}
