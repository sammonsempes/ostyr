#[path = "common/types.rs"]
mod types;


use alerts::error::StoreError;
use cloud_cost::fetch::{key_digest, refusal_line};
use cloud_cost::fetch_error::{HttpClass, Refusal};
use cloud_cost::load::{BatchFailure, LoadError};
use cloud_cost::outcome::{
    alerts_wording, batch_outcome, class_outcome, load_error_class, load_error_outcome, load_wording, refusal_outcome, refusal_wording,
    store_error_outcome, Outcome, WORDING_ALERTS_FAILED, WORDING_ALERTS_UNKNOWN, WORDING_LEDGER_FAILED, WORDING_LEDGER_UNKNOWN, WORDING_LOAD_FAILED,
    WORDING_LOAD_UNKNOWN, WORDING_REFUSED,
};
use core_pg::error::PgError;
use siem_ingest::error::{InsertClass, InsertError};
use types::TestResult;


const SECONDS: u64 = 1;


const TWO: usize = 2;


const COLUMN: usize = 0;


const CLASSES: [InsertClass; 5] = [
    InsertClass::ParseError,
    InsertClass::Unavailable,
    InsertClass::Timeout,
    InsertClass::Unauthorized,
    InsertClass::Rejected,
];


#[test]
fn only_a_timeout_or_an_unreachable_server_is_unknown() -> TestResult {
    let unknown: Vec<bool> = CLASSES.iter().map(|class| class_outcome(*class) == Outcome::Unknown).collect();
    assert_eq!(unknown, vec![false, true, true, false, false]);
    Ok(())
}


#[test]
fn a_load_error_is_unknown_only_through_a_class_after_the_send() -> TestResult {
    let after_send = [
        LoadError::Replace {
            done: 1,
            total: TWO,
            class: InsertClass::Timeout,
        },
        LoadError::Schema(InsertClass::Unavailable),
        LoadError::State(InsertClass::Timeout),
        LoadError::Agent(InsertError::Class(InsertClass::Unavailable)),
    ];
    after_send
        .iter()
        .for_each(|error| assert_eq!(load_error_outcome(error), Outcome::Unknown));
    let refused = [
        LoadError::Replace {
            done: 0,
            total: 1,
            class: InsertClass::Rejected,
        },
        LoadError::Schema(InsertClass::Unauthorized),
        LoadError::State(InsertClass::ParseError),
        LoadError::Agent(InsertError::Class(InsertClass::Rejected)),
        LoadError::TenantMismatch,
        LoadError::NoCoveredDay,
        LoadError::Agent(InsertError::CredentialsTooLarge),
    ];
    refused.iter().for_each(|error| assert_eq!(load_error_outcome(error), Outcome::Failed));
    assert_eq!(load_error_class(&LoadError::State(InsertClass::Rejected)), Some(InsertClass::Rejected));
    assert_eq!(load_error_class(&LoadError::TenantMismatch), None);
    Ok(())
}


#[test]
fn a_batch_failure_follows_its_class() -> TestResult {
    let failure = |class| BatchFailure { index: 0, rows: 1, class };
    assert_eq!(batch_outcome(&failure(InsertClass::Timeout)), Outcome::Unknown);
    assert_eq!(batch_outcome(&failure(InsertClass::Rejected)), Outcome::Failed);
    Ok(())
}


#[test]
fn the_alert_store_outcome_separates_server_refusals_from_unknown_answers() -> TestResult {
    let failed = [
        StoreError::Pg(PgError::Server {
            code: "42501".to_owned(),
            class: "syntax error or access rule violation",
        }),
        StoreError::Pg(PgError::StatementTimeout { seconds: SECONDS }),
        StoreError::Pg(PgError::ConnectTimeout { seconds: SECONDS }),
        StoreError::TenantMismatch,
        StoreError::IdMismatch,
        StoreError::TooManyAlerts { limit: 1 },
    ];
    failed.iter().for_each(|error| assert_eq!(store_error_outcome(error), Outcome::Failed));
    let parse = "x".parse::<usize>().err().ok_or("parsed")?;
    let unknown = [
        StoreError::Pg(PgError::ClientDeadline { seconds: SECONDS }),
        StoreError::Pg(PgError::InvalidTenant),
        StoreError::BadRow { column: COLUMN },
        StoreError::BadNumber {
            column: COLUMN,
            source: parse,
        },
    ];
    unknown.iter().for_each(|error| assert_eq!(store_error_outcome(error), Outcome::Unknown));
    Ok(())
}


#[test]
fn every_outcome_has_its_own_wording_and_an_unknown_one_never_reads_as_failed() -> TestResult {
    assert_eq!(load_wording(Outcome::Failed), WORDING_LOAD_FAILED);
    assert_eq!(load_wording(Outcome::Unknown), WORDING_LOAD_UNKNOWN);
    assert_eq!(alerts_wording(Outcome::Failed), WORDING_ALERTS_FAILED);
    assert_eq!(alerts_wording(Outcome::Unknown), WORDING_ALERTS_UNKNOWN);
    let all = [
        WORDING_LOAD_FAILED,
        WORDING_LOAD_UNKNOWN,
        WORDING_LEDGER_UNKNOWN,
        WORDING_LEDGER_FAILED,
        WORDING_ALERTS_FAILED,
        WORDING_ALERTS_UNKNOWN,
        WORDING_REFUSED,
    ];
    let distinct: std::collections::BTreeSet<&str> = all.into_iter().collect();
    assert_eq!(distinct.len(), all.len());
    all.iter()
        .filter(|wording| wording.ends_with("unknown"))
        .for_each(|wording| assert!(!wording.contains("fail") && !wording.contains("loaded")));
    Ok(())
}


#[test]
fn a_refusal_is_worded_by_its_cause() -> TestResult {
    let wording = |refusal| refusal_wording(&refusal);
    assert_eq!(wording(Refusal::Load(Some(InsertClass::Timeout))), WORDING_LOAD_UNKNOWN);
    assert_eq!(wording(Refusal::Load(Some(InsertClass::Unavailable))), WORDING_LOAD_UNKNOWN);
    assert_eq!(wording(Refusal::Load(Some(InsertClass::Rejected))), WORDING_LOAD_FAILED);
    assert_eq!(wording(Refusal::Load(None)), WORDING_LOAD_FAILED);
    assert_eq!(wording(Refusal::LedgerUnknown), WORDING_LEDGER_UNKNOWN);
    assert_eq!(wording(Refusal::Ledger), WORDING_LEDGER_FAILED);
    assert_eq!(wording(Refusal::TooLarge), WORDING_REFUSED);
    assert_eq!(wording(Refusal::Transport(HttpClass::Timeout)), WORDING_REFUSED);
    assert_eq!(refusal_outcome(&Refusal::LedgerUnknown), Outcome::Unknown);
    assert_eq!(refusal_outcome(&Refusal::Ledger), Outcome::Failed);
    assert_eq!(refusal_outcome(&Refusal::Load(Some(InsertClass::Timeout))), Outcome::Unknown);
    Ok(())
}


#[test]
fn the_refusal_log_line_names_the_digest_and_the_unknown_wording() -> TestResult {
    let digest = key_digest("p/a.csv");
    let unknown = refusal_line(&digest, &Refusal::Load(Some(InsertClass::Timeout)));
    assert!(unknown.starts_with("object load_unknown: key digest "));
    assert!(unknown.contains(&digest));
    assert!(!unknown.contains("failed") && !unknown.contains("loaded"));
    let ledger = refusal_line(&digest, &Refusal::LedgerUnknown);
    assert!(ledger.starts_with("object ledger_unknown: "));
    let plain = refusal_line(&digest, &Refusal::Load(Some(InsertClass::Rejected)));
    assert!(plain.starts_with("object load_failed: "));
    Ok(())
}
