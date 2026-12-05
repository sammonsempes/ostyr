#[path = "common/types.rs"]
mod types;


use core_pg::settings::PgSettings;
use std::time::Duration;
use synthetic_checks::bounds::{query_bound, round_bound, start_bound, stop_bound, store_bound};
use types::TestResult;


const PG_PORT: u16 = 5432;


const DEFAULT_CONNECT: u64 = 5;


const DEFAULT_STATEMENT: u64 = 30;


const SMALL: u64 = 1;


const LONG_STATEMENT: u64 = 4000;


const DEFAULT_QUERY: u64 = 65;


const DEFAULT_STORE: u64 = 200;


const DEFAULT_START: u64 = 47_130;


const DEFAULT_STOP_MILLIS: u64 = 880_100;


const DEFAULT_ROUND: u64 = 42_775;


const SMALL_QUERY: u64 = 7;


const SMALL_STORE: u64 = 22;


const SMALL_START: u64 = 46_894;


const SMALL_STOP_MILLIS: u64 = 640_100;


const LONG_START: u64 = 84_086;


fn settings(connect: u64, statement: u64) -> PgSettings {
    PgSettings {
        host: "db.example".to_owned(),
        port: PG_PORT,
        database: "ostyr".to_owned(),
        user: "synthetic".to_owned(),
        password_file: "/p".to_owned(),
        ca_file: "/c".to_owned(),
        connect_timeout_secs: connect,
        statement_timeout_secs: statement,
    }
}


#[test]
fn the_bounds_with_the_default_deadlines_are_pinned() -> TestResult {
    let pg = settings(DEFAULT_CONNECT, DEFAULT_STATEMENT);
    assert_eq!(query_bound(&pg), Duration::from_secs(DEFAULT_QUERY));
    assert_eq!(store_bound(&pg), Duration::from_secs(DEFAULT_STORE));
    assert_eq!(start_bound(&pg), Duration::from_secs(DEFAULT_START));
    assert_eq!(stop_bound(&pg), Duration::from_millis(DEFAULT_STOP_MILLIS));
    assert_eq!(round_bound(&pg), Duration::from_secs(DEFAULT_ROUND));
    Ok(())
}


#[test]
fn the_bounds_follow_the_pg_settings() -> TestResult {
    let pg = settings(SMALL, SMALL);
    assert_eq!(query_bound(&pg), Duration::from_secs(SMALL_QUERY));
    assert_eq!(store_bound(&pg), Duration::from_secs(SMALL_STORE));
    assert_eq!(start_bound(&pg), Duration::from_secs(SMALL_START));
    assert_eq!(stop_bound(&pg), Duration::from_millis(SMALL_STOP_MILLIS));
    let long = settings(SMALL, LONG_STATEMENT);
    assert_eq!(start_bound(&long), Duration::from_secs(LONG_START));
    assert!(round_bound(&long) > round_bound(&pg));
    Ok(())
}
