#![cfg(unix)]

#[path = "retro_cursor/types.rs"]
mod types;


use alerts::store::MIGRATIONS;
use core_pg::settings::PgSettings;
use detection::retro::{RetroSettings, MAX_RETRO_ROWS, MAX_TIMEOUT_MS};
use detection::retro_thread::{retro_stop_bound_seconds, FSYNC_ALLOWANCE_SECONDS, LOSS_RECORDS_PER_STEP, MIGRATE_READS, START_PHASE_FILES};
use types::TestResult;


const SECONDS_300: u32 = 300;


const DOCUMENTED_BOUND: u64 = 56_475;


const README: &str = include_str!("../README.md");


fn reader() -> RetroSettings {
    RetroSettings {
        url: "https://x".to_owned(),
        user: "u".to_owned(),
        password_file: "p".into(),
        ca_file: None,
        database: "d".to_owned(),
        timeout_ms: MAX_TIMEOUT_MS,
        max_rows: MAX_RETRO_ROWS,
        max_execution_seconds: SECONDS_300,
        max_rows_to_read: 1,
    }
}


fn pg() -> Result<PgSettings, Box<dyn std::error::Error>> {
    Ok(serde_json::from_str(
        r#"{"host":"h","database":"d","user":"u","password_file":"/p","ca_file":"/c","connect_timeout_secs":5,"statement_timeout_secs":30}"#,
    )?)
}


#[test]
fn the_documented_stop_bound_is_the_one_the_consts_give() -> TestResult {
    let bound = retro_stop_bound_seconds(&reader(), &pg()?);
    assert!(README.contains(&format!("the bound is {bound} s")));
    assert_eq!(bound, DOCUMENTED_BOUND);
    assert!(README.contains(&format!("`start phase` = {START_PHASE_FILES} x {FSYNC_ALLOWANCE_SECONDS} s")));
    assert!(README.contains(&format!("`timeout_ms` {MAX_TIMEOUT_MS}")));
    assert!(README.contains(&format!("`max_rows` {MAX_RETRO_ROWS}")));
    assert!(README.contains(&format!("(`max_rows` + {LOSS_RECORDS_PER_STEP})")));
    assert!(README.contains(&format!("each of the {} migrations pending", MIGRATIONS.len())));
    assert!(README.contains(&format!("{MIGRATE_READS} insert windows")));
    assert!(README.contains(&format!("`fsync` = {FSYNC_ALLOWANCE_SECONDS} s")));
    assert!(README.contains("`statement_timeout_secs` 30"));
    assert!(README.contains("`connect_timeout_secs` 5"));
    assert!(README.contains("rounded up"));
    Ok(())
}
