use crate::stub::{finish, serve, stall, Server};
use crate::types::TestResult;
use cloud_cost::load::{
    account_batches, agent_for, item_cost, load_table, post, previous_generation, replace_statements, request_url_len, BatchFailure, LoadError,
    LoadOutcome, Statement, MAX_REPLACE_ACCOUNTS, MAX_TOTAL_ACCOUNTS, MAX_URL_BYTES,
};
use cloud_cost::model::{CostTable, Limits};
use cloud_cost::settings::CostLoadConfig;
use cloud_cost::source::{read_export, Export};
use cloud_cost::store::ROWS_PER_BATCH;
use siem_ingest::clickhouse::MAX_CA_BYTES;
use siem_ingest::error::InsertClass;
use std::cell::Cell;
use std::error::Error;
use std::fs;
use std::io;
use std::net::{TcpListener, TcpStream};
use std::process::Command;
use std::sync::mpsc::{channel, Receiver};
use std::time::Duration;
use tempfile::{tempdir, TempDir};


const HEADER: &str = "BilledCost,BillingCurrency,BillingAccountId,ChargePeriodStart,ServiceName,Tags";


const PASSWORD: &str = "TRACEPW-5b2e8d40";


const TWICE: usize = 2;


const PREVIOUS_STEP: u64 = 6;


const OK: &str = "200 OK";


const SERVER_ERROR: &str = "500 Internal Server Error";


const VERSION: u64 = 1_700_000_000_000;


const SCHEMA_REQUESTS: usize = 3;


const BEFORE_DELETE: usize = 5;


const LOAD_REQUESTS: usize = 8;


const REQUESTS_BEFORE_INSERT: usize = 6;


const STALL_TIMEOUT_MS: u64 = 2_000;


const SETTLE: Duration = Duration::from_secs(5);


const STALL_ATTEMPTS: usize = 12;


const LONG_TIMEOUT_MS: u64 = 60_000;


const ONE_HOUR: Duration = Duration::from_secs(3600);


const OVER_PASSWORD: usize = 8192;


const NOT_UTF8: [u8; 2] = [0xff, 0xfe];


const JANUARY_ROWS: usize = 4;


const SECOND_BATCH_ROWS: usize = 1;


const MANY_ACCOUNTS: usize = 2500;


const MANY_BATCHES: usize = 3;


const HEAVY_PARTS: usize = 3;


const PLAIN_ITEM_COST: usize = 10;


const QUOTE_ITEM_COST: usize = 15;


const LONG_NAME: usize = 57;


const QUOTE_NAMES: usize = 130;


const QUOTE_RUN: usize = 1000;


struct Rig {
    dir: TempDir,
    config: CostLoadConfig,
    listener: TcpListener,
}


fn rig(timeout_ms: u64) -> Result<Rig, Box<dyn Error>> {
    let dir = tempdir()?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    write_secret(dir.path().join("password"), format!("{PASSWORD}\n"))?;
    let config = CostLoadConfig {
        url: format!("http://127.0.0.1:{port}"),
        user: "ostyr".to_owned(),
        password_file: dir.path().join("password"),
        ca_file: None,
        database: "ostyr".to_owned(),
        table: "cloud_cost_daily".to_owned(),
        timeout_ms,
        ttl_days: 1,
        tenant: "acme".to_owned(),
    };
    Ok(Rig { dir, config, listener })
}


fn export_of(lines: &[&str], tenant: &str) -> Result<Export, Box<dyn Error>> {
    let text = format!("{HEADER}\n{}\n", lines.join("\n"));
    Ok(read_export(text.as_bytes(), &Limits::default(), tenant)?)
}


fn january() -> Result<Export, Box<dyn Error>> {
    export_of(
        &["1.5,USD,acct,2026-01-05T10:00:00Z,compute,", "2.5,USD,acct,2026-01-07T10:00:00Z,compute,"],
        "acme",
    )
}


fn idle() -> Duration {
    Duration::ZERO
}


fn untouched(listener: &TcpListener) -> Result<bool, Box<dyn Error>> {
    listener.set_nonblocking(true)?;
    Ok(listener.accept().is_err_and(|error| error.kind() == io::ErrorKind::WouldBlock))
}


fn joined<Output>(handle: std::thread::JoinHandle<io::Result<Output>>) -> Result<Output, Box<dyn Error>> {
    Ok(handle.join().map_err(|_| "server thread panicked")??)
}


fn until_server_sees_it<Output>(requested: &Receiver<()>, attempt: impl Fn() -> Output) -> Result<Output, Box<dyn Error>> {
    (0..STALL_ATTEMPTS)
        .find_map(|_round| {
            let outcome = attempt();
            requested.recv_timeout(SETTLE).ok().map(|()| outcome)
        })
        .ok_or_else(|| "the server never saw a request".into())
}


fn finished(server: Server) -> Result<Vec<String>, Box<dyn Error>> {
    Ok(finish(server)?)
}


fn body_of(request: &str) -> &str {
    request.split_once("\r\n\r\n").map_or("", |(_, body)| body)
}


#[test]
fn schema_replace_then_insert_in_order_with_the_key_in_a_header_only() -> TestResult {
    let rig = rig(LONG_TIMEOUT_MS)?;
    let server = serve(rig.listener.try_clone()?, vec![OK; LOAD_REQUESTS]);
    let outcome = load_table(&rig.config, &january()?, VERSION, &idle)?;
    assert_eq!(outcome.failure, None);
    assert_eq!(outcome.batches_planned, 1);
    let seen = finished(server)?;
    let head = |index: usize| -> Result<&str, Box<dyn Error>> { Ok(seen.get(index).ok_or("missing request")?.lines().next().unwrap_or("")) };
    assert!(
        head(0)?.contains("CREATE+DATABASE") || head(0)?.contains("CREATE%20DATABASE"),
        "{}",
        head(0)?
    );
    assert!(head(1)?.contains("CREATE"));
    let delete = head(BEFORE_DELETE)?;
    assert!(delete.contains("DELETE"), "{delete}");
    assert!(delete.contains("param_tenant=acme"), "{delete}");
    assert!(delete.contains("param_first=2026-01-05"), "{delete}");
    assert!(delete.contains("param_last=2026-01-07"), "{delete}");
    assert!(delete.contains("account+IN") || delete.contains("account%20IN"), "{delete}");
    assert!(head(REQUESTS_BEFORE_INSERT)?.contains("INSERT"));
    assert!(seen
        .iter()
        .all(|request| request.lines().next().is_some_and(|line| !line.contains(PASSWORD))));
    assert!(seen
        .iter()
        .all(|request| request.to_lowercase().contains(&format!("x-clickhouse-key: {}", PASSWORD.to_lowercase()))));
    let insert = body_of(seen.get(REQUESTS_BEFORE_INSERT).ok_or("no insert")?);
    assert!(insert.lines().all(|line| line.contains("\"tenant\":\"acme\"")));
    assert_eq!(insert.lines().count(), JANUARY_ROWS);
    Ok(())
}


#[test]
fn a_rerun_of_the_same_file_sends_identical_rows() -> TestResult {
    let rig = rig(LONG_TIMEOUT_MS)?;
    let export = january()?;
    let again = january()?;
    let server = serve(rig.listener.try_clone()?, vec![OK; LOAD_REQUESTS * TWICE]);
    load_table(&rig.config, &export, VERSION, &idle)?;
    load_table(&rig.config, &again, VERSION, &idle)?;
    let seen = finished(server)?;
    let first = body_of(seen.get(REQUESTS_BEFORE_INSERT).ok_or("no insert")?);
    let second = body_of(seen.get(LOAD_REQUESTS + REQUESTS_BEFORE_INSERT).ok_or("no insert")?);
    assert!(!first.is_empty());
    assert_eq!(first, second);
    Ok(())
}


#[test]
fn a_corrected_export_deletes_the_covered_days_before_inserting_its_own_source() -> TestResult {
    let rig = rig(LONG_TIMEOUT_MS)?;
    let original = january()?;
    let corrected = export_of(
        &["1.5,USD,acct,2026-01-05T10:00:00Z,compute,", "9.5,USD,acct,2026-01-07T10:00:00Z,compute,"],
        "acme",
    )?;
    assert_ne!(original.source, corrected.source);
    let server = serve(rig.listener.try_clone()?, vec![OK; LOAD_REQUESTS * TWICE]);
    load_table(&rig.config, &original, VERSION, &idle)?;
    load_table(&rig.config, &corrected, VERSION, &idle)?;
    let seen = finished(server)?;
    let second_delete = seen.get(LOAD_REQUESTS + BEFORE_DELETE).ok_or("no delete")?;
    assert!(second_delete.contains("DELETE"));
    assert!(second_delete.contains("param_tenant=acme"));
    assert!(second_delete.contains("param_accounts=%5B%27acct%27%5D"), "{second_delete}");
    let second_insert = body_of(seen.get(LOAD_REQUESTS + REQUESTS_BEFORE_INSERT).ok_or("no insert")?);
    assert!(second_insert.contains(&corrected.source));
    assert!(!second_insert.contains(&original.source));
    assert!(second_insert.contains("\"cost\":\"9.5\""));
    Ok(())
}


#[test]
fn another_tenant_deletes_only_its_own_rows() -> TestResult {
    let mut rig = rig(LONG_TIMEOUT_MS)?;
    rig.config.tenant = "globex".to_owned();
    let server = serve(rig.listener.try_clone()?, vec![OK; LOAD_REQUESTS]);
    let other = export_of(&["1,USD,acct,2026-01-05T10:00:00Z,compute,"], "globex")?;
    load_table(&rig.config, &other, VERSION, &idle)?;
    let seen = finished(server)?;
    let delete = seen.get(BEFORE_DELETE).ok_or("no delete")?;
    assert!(delete.contains("param_tenant=globex"));
    assert!(!delete.contains("acme"));
    Ok(())
}


#[test]
fn the_delete_names_every_account_of_the_export_and_no_other() -> TestResult {
    let rig = rig(LONG_TIMEOUT_MS)?;
    let server = serve(rig.listener.try_clone()?, vec![OK; LOAD_REQUESTS]);
    let export = export_of(
        &["1,USD,acct2,2026-01-06T10:00:00Z,compute,", "2,USD,it's,2026-01-06T10:00:00Z,compute,"],
        "acme",
    )?;
    load_table(&rig.config, &export, VERSION, &idle)?;
    let seen = finished(server)?;
    let delete = seen.get(BEFORE_DELETE).ok_or("no delete")?;
    assert!(delete.contains("param_accounts=%5B%27acct2%27%2C%27it%5C%27s%27%5D"), "{delete}");
    assert!(!delete.contains("acct1"), "{delete}");
    Ok(())
}


#[test]
fn too_many_accounts_are_refused_before_any_io() -> TestResult {
    let mut rig = rig(LONG_TIMEOUT_MS)?;
    fs::remove_file(&rig.config.password_file)?;
    let wide = wide_export()?;
    let accounts = (0..=MAX_TOTAL_ACCOUNTS).map(|number| format!("a{number}")).collect();
    let many = Export {
        table: CostTable {
            seen_accounts: accounts,
            ..wide.table.clone()
        },
        source: wide.source.clone(),
    };
    assert!(matches!(load_table(&rig.config, &many, VERSION, &idle), Err(LoadError::TooManyAccounts)));
    let long = Export {
        table: CostTable {
            seen_accounts: ["a".to_owned(), "x".repeat(MAX_URL_BYTES)].into_iter().collect(),
            ..wide.table
        },
        source: wide.source,
    };
    assert!(matches!(load_table(&rig.config, &long, VERSION, &idle), Err(LoadError::AccountTooLong)));
    rig.config.tenant = "acme".to_owned();
    assert!(untouched(&rig.listener)?);
    Ok(())
}


#[test]
fn a_url_over_the_cap_from_the_settings_is_refused_before_any_io() -> TestResult {
    let mut rig = rig(LONG_TIMEOUT_MS)?;
    fs::remove_file(&rig.config.password_file)?;
    rig.config.url = format!("{}/{}", rig.config.url, "p".repeat(MAX_URL_BYTES));
    assert!(matches!(
        replace_statements(&rig.config, (time::Date::MIN, time::Date::MAX), &[]),
        Err(LoadError::RequestTooLong)
    ));
    assert!(matches!(
        load_table(&rig.config, &january()?, VERSION, &idle),
        Err(LoadError::Settings(_))
    ));
    assert!(untouched(&rig.listener)?);
    Ok(())
}


#[test]
fn a_tenant_mismatch_is_refused_before_any_io() -> TestResult {
    let mut rig = rig(LONG_TIMEOUT_MS)?;
    rig.config.tenant = "globex".to_owned();
    fs::remove_file(&rig.config.password_file)?;
    let failed = load_table(&rig.config, &january()?, VERSION, &idle);
    assert!(matches!(failed, Err(LoadError::TenantMismatch)));
    assert!(untouched(&rig.listener)?);
    Ok(())
}


#[test]
fn invalid_settings_are_refused_before_any_io() -> TestResult {
    let mut rig = rig(LONG_TIMEOUT_MS)?;
    rig.config.tenant = "-x".to_owned();
    fs::remove_file(&rig.config.password_file)?;
    let failed = load_table(&rig.config, &january()?, VERSION, &idle);
    assert!(matches!(failed, Err(LoadError::Settings(_))));
    assert!(untouched(&rig.listener)?);
    Ok(())
}


#[test]
fn a_quote_in_the_tenant_is_refused_before_any_io() -> TestResult {
    let mut rig = rig(LONG_TIMEOUT_MS)?;
    rig.config.tenant = "a'b".to_owned();
    let failed = load_table(&rig.config, &january()?, VERSION, &idle);
    assert!(matches!(failed, Err(LoadError::Settings(_))));
    assert!(untouched(&rig.listener)?);
    Ok(())
}


#[test]
fn an_empty_export_sends_nothing() -> TestResult {
    let rig = rig(LONG_TIMEOUT_MS)?;
    let empty = export_of(&[], "acme")?;
    let outcome = load_table(&rig.config, &empty, VERSION, &idle)?;
    assert_eq!(outcome, LoadOutcome::default());
    assert!(untouched(&rig.listener)?);
    Ok(())
}


#[test]
fn a_spent_deadline_sends_nothing() -> TestResult {
    let rig = rig(LONG_TIMEOUT_MS)?;
    let spent = || ONE_HOUR;
    assert!(matches!(
        load_table(&rig.config, &january()?, VERSION, &spent),
        Err(LoadError::Schema(InsertClass::Timeout))
    ));
    assert!(untouched(&rig.listener)?);
    let calls = Cell::new(0);
    let late = || {
        calls.set(calls.get() + 1);
        if calls.get() > BEFORE_DELETE {
            ONE_HOUR
        } else {
            Duration::ZERO
        }
    };
    rig.listener.set_nonblocking(false)?;
    let server = serve(rig.listener.try_clone()?, vec![OK; BEFORE_DELETE]);
    let failed = load_table(&rig.config, &january()?, VERSION, &late);
    assert!(matches!(
        failed,
        Err(LoadError::Replace {
            class: InsertClass::Timeout,
            ..
        })
    ));
    assert_eq!(finished(server)?.len(), BEFORE_DELETE);
    let after_delete = Cell::new(0);
    let last = || {
        after_delete.set(after_delete.get() + 1);
        if after_delete.get() > REQUESTS_BEFORE_INSERT {
            ONE_HOUR
        } else {
            Duration::ZERO
        }
    };
    let second = serve(rig.listener.try_clone()?, vec![OK; REQUESTS_BEFORE_INSERT]);
    let outcome = load_table(&rig.config, &january()?, VERSION, &last)?;
    assert_eq!(outcome.failure.map(|failure| failure.class), Some(InsertClass::Timeout));
    assert_eq!(finished(second)?.len(), REQUESTS_BEFORE_INSERT);
    Ok(())
}


#[test]
fn a_server_that_never_answers_hits_the_deadline() -> TestResult {
    let rig = rig(STALL_TIMEOUT_MS)?;
    let (release, held) = channel();
    let (ready, requested) = channel();
    let server = stall(rig.listener.try_clone()?, ready, held);
    let export = january()?;
    let failed = until_server_sees_it(&requested, || load_table(&rig.config, &export, VERSION, &idle))?;
    release.send(())?;
    joined(server)?;
    assert!(matches!(failed, Err(LoadError::Schema(InsertClass::Timeout))));
    Ok(())
}


#[test]
fn refusals_are_classified_without_reading_the_message() -> TestResult {
    let rig = rig(LONG_TIMEOUT_MS)?;
    let server = serve(rig.listener.try_clone()?, vec!["401 Unauthorized"]);
    let failed = load_table(&rig.config, &january()?, VERSION, &idle);
    assert!(matches!(failed, Err(LoadError::Schema(InsertClass::Unauthorized))));
    finished(server)?;
    let delete_refused = serve(rig.listener.try_clone()?, vec![OK, OK, OK, OK, OK, SERVER_ERROR]);
    let replace = load_table(&rig.config, &january()?, VERSION, &idle);
    assert!(matches!(
        replace,
        Err(LoadError::Replace {
            done: 0,
            total: 1,
            class: InsertClass::Unavailable
        })
    ));
    finished(delete_refused)?;
    let insert_refused = serve(rig.listener.try_clone()?, vec![OK, OK, OK, OK, OK, OK, "302 Found"]);
    let outcome = load_table(&rig.config, &january()?, VERSION, &idle)?;
    assert_eq!(outcome.failure.map(|failure| failure.class), Some(InsertClass::Rejected));
    assert_eq!(outcome.batches_planned, 1);
    finished(insert_refused)?;
    Ok(())
}


fn wide_export() -> Result<Export, Box<dyn Error>> {
    let first = export_of(&["1,USD,a,2026-01-05T00:00:00Z,s,"], "acme")?;
    let table = CostTable {
        account_rows: (0..=ROWS_PER_BATCH)
            .map(|number| {
                (
                    first.table.day_totals.keys().next().copied().unwrap_or(time::Date::MIN),
                    "a".to_owned(),
                    "account_service",
                    format!("s{number}"),
                    String::new(),
                )
            })
            .map(|key| (key, rust_decimal::Decimal::ONE))
            .collect(),
        ..first.table
    };
    Ok(Export { source: first.source, table })
}


#[test]
fn a_failed_second_batch_is_reported_with_the_first_as_stored() -> TestResult {
    let rig = rig(LONG_TIMEOUT_MS)?;
    let server = serve(rig.listener.try_clone()?, vec![OK, OK, OK, OK, OK, OK, OK, SERVER_ERROR]);
    let outcome = load_table(&rig.config, &wide_export()?, VERSION, &idle)?;
    assert_eq!(outcome.rows_per_batch, vec![ROWS_PER_BATCH]);
    assert_eq!(outcome.batches_planned, TWICE);
    assert_eq!(
        outcome.failure,
        Some(BatchFailure {
            index: 1,
            rows: SECOND_BATCH_ROWS,
            class: InsertClass::Unavailable
        })
    );
    finished(server)?;
    Ok(())
}


#[test]
fn password_and_ca_files_are_bounded_and_checked() -> TestResult {
    let mut rig = rig(LONG_TIMEOUT_MS)?;
    write_secret(&rig.config.password_file, vec![b'a'; OVER_PASSWORD])?;
    assert!(matches!(
        load_table(&rig.config, &january()?, VERSION, &idle),
        Err(LoadError::Password(_))
    ));
    write_secret(&rig.config.password_file, NOT_UTF8)?;
    assert!(matches!(
        load_table(&rig.config, &january()?, VERSION, &idle),
        Err(LoadError::PasswordEncoding(_))
    ));
    write_secret(&rig.config.password_file, PASSWORD)?;
    let fifo = rig.dir.path().join("ca.fifo");
    assert!(Command::new("mkfifo").arg(&fifo).status()?.success());
    rig.config.ca_file = Some(fifo);
    assert!(matches!(agent_for(&rig.config), Err(LoadError::CaFile(_))));
    let link = rig.dir.path().join("ca.link");
    assert!(Command::new("ln").arg("-s").arg("/dev/zero").arg(&link).status()?.success());
    rig.config.ca_file = Some(link);
    assert!(matches!(agent_for(&rig.config), Err(LoadError::CaFile(_))));
    let big = rig.dir.path().join("ca.big");
    fs::write(&big, vec![b'a'; usize::try_from(MAX_CA_BYTES)? + 1])?;
    rig.config.ca_file = Some(big);
    assert!(matches!(load_table(&rig.config, &january()?, VERSION, &idle), Err(LoadError::CaFile(_))));
    let junk = rig.dir.path().join("ca.junk");
    fs::write(&junk, "not a certificate")?;
    rig.config.ca_file = Some(junk);
    assert!(matches!(agent_for(&rig.config), Err(LoadError::Agent(_))));
    assert!(untouched(&rig.listener)?);
    Ok(())
}


#[test]
fn a_zero_remaining_budget_posts_nothing() -> TestResult {
    let rig = rig(LONG_TIMEOUT_MS)?;
    let agent = agent_for(&rig.config)?;
    let statement = Statement {
        text: "SELECT 1".to_owned(),
        params: Vec::new(),
        body: String::new(),
    };
    assert_eq!(
        post(&agent, &rig.config, PASSWORD, &statement, Duration::ZERO),
        Some(InsertClass::Timeout)
    );
    assert!(untouched(&rig.listener)?);
    Ok(())
}


#[test]
fn many_accounts_are_replaced_in_bounded_batches_before_the_insert() -> TestResult {
    let rig = rig(LONG_TIMEOUT_MS)?;
    let names: Vec<String> = (0..MANY_ACCOUNTS).map(|number| format!("a{number}")).collect();
    let lines: Vec<String> = names.iter().map(|name| format!("1,USD,{name},2026-01-05T10:00:00Z,compute,")).collect();
    let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
    let export = export_of(&refs, "acme")?;
    let server = serve(rig.listener.try_clone()?, vec![OK; BEFORE_DELETE + MANY_BATCHES + TWICE]);
    let outcome = load_table(&rig.config, &export, VERSION, &idle)?;
    assert_eq!(outcome.failure, None);
    let seen = finished(server)?;
    let deletes: Vec<&String> = seen.iter().filter(|request| request.contains("param_accounts")).collect();
    assert_eq!(deletes.len(), MANY_BATCHES);
    assert!(seen.get(BEFORE_DELETE + MANY_BATCHES).ok_or("no insert")?.contains("INSERT"));
    assert!(deletes.iter().all(|request| request.contains("param_tenant=acme")));
    assert!(deletes.iter().all(|request| request.contains("param_first=2026-01-05")));
    let named = |name: &str| deletes.iter().filter(|request| request.contains(&format!("%27{name}%27"))).count();
    assert!(names.iter().all(|name| named(name) == 1));
    Ok(())
}


#[test]
fn a_failed_second_delete_batch_names_the_batches_done() -> TestResult {
    let rig = rig(LONG_TIMEOUT_MS)?;
    let lines: Vec<String> = (0..MANY_ACCOUNTS)
        .map(|number| format!("1,USD,a{number},2026-01-05T10:00:00Z,compute,"))
        .collect();
    let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
    let server = serve(rig.listener.try_clone()?, vec![OK, OK, OK, OK, OK, OK, SERVER_ERROR]);
    let failed = load_table(&rig.config, &export_of(&refs, "acme")?, VERSION, &idle);
    assert!(matches!(
        failed,
        Err(LoadError::Replace {
            done: 1,
            total: MANY_BATCHES,
            class: InsertClass::Unavailable
        })
    ));
    finished(server)?;
    Ok(())
}


#[test]
fn an_account_whose_rows_are_all_skipped_is_still_replaced() -> TestResult {
    let rig = rig(LONG_TIMEOUT_MS)?;
    let export = export_of(
        &[
            "1,USD,acct1,2026-01-05T10:00:00Z,compute,",
            "2,EUR,acct2,2026-01-05T10:00:00Z,compute,",
            "x,USD,acct3,2026-01-05T10:00:00Z,compute,",
        ],
        "acme",
    )?;
    let server = serve(rig.listener.try_clone()?, vec![OK; LOAD_REQUESTS]);
    load_table(&rig.config, &export, VERSION, &idle)?;
    let seen = finished(server)?;
    let delete = seen.get(BEFORE_DELETE).ok_or("no delete")?;
    assert!(
        delete.contains("acct1") && delete.contains("acct2") && delete.contains("acct3"),
        "{delete}"
    );
    let insert = body_of(seen.get(REQUESTS_BEFORE_INSERT).ok_or("no insert")?);
    assert!(!insert.contains("acct2") && !insert.contains("acct3"));
    Ok(())
}


#[test]
fn batches_respect_the_name_count_and_the_url_cap() -> TestResult {
    let counted: Vec<String> = (0..=MAX_REPLACE_ACCOUNTS).map(|number| number.to_string()).collect();
    let counted_sizes: Vec<usize> = account_batches(0, &counted)?.iter().map(Vec::len).collect();
    assert_eq!(counted_sizes, vec![MAX_REPLACE_ACCOUNTS, 1]);
    let heavy = vec!["x".repeat(MAX_URL_BYTES / HEAVY_PARTS * (HEAVY_PARTS - 1)); HEAVY_PARTS];
    let heavy_sizes: Vec<usize> = account_batches(0, &heavy)?.iter().map(Vec::len).collect();
    assert_eq!(heavy_sizes, vec![1; HEAVY_PARTS]);
    assert!(account_batches(0, &[])?.is_empty());
    assert!(matches!(account_batches(0, &["x".repeat(MAX_URL_BYTES)]), Err(LoadError::AccountTooLong)));
    assert!(matches!(
        account_batches(MAX_URL_BYTES, &["x".to_owned()]),
        Err(LoadError::AccountTooLong)
    ));
    Ok(())
}


#[test]
fn an_item_costs_its_escaped_and_encoded_form() -> TestResult {
    assert_eq!(item_cost("a"), PLAIN_ITEM_COST);
    assert_eq!(item_cost("'"), QUOTE_ITEM_COST);
    assert_eq!(item_cost("\\"), QUOTE_ITEM_COST);
    Ok(())
}


#[test]
fn the_computed_url_length_matches_the_url_ureq_builds() -> TestResult {
    let rig = rig(LONG_TIMEOUT_MS)?;
    let statement = Statement {
        text: "SELECT 'a b' + é \\ \"q\" {x:String} ~-._!*()".to_owned(),
        params: vec![
            ("accounts".to_owned(), "['x y','\\'z','é€','a,b']".to_owned()),
            ("tenant".to_owned(), "acme".to_owned()),
        ],
        body: String::new(),
    };
    let server = serve(rig.listener.try_clone()?, vec![OK]);
    let agent = agent_for(&rig.config)?;
    assert_eq!(post(&agent, &rig.config, PASSWORD, &statement, ONE_HOUR), None);
    let seen = finished(server)?;
    let target = seen
        .first()
        .and_then(|request| request.split_whitespace().nth(1))
        .ok_or("no request line")?;
    assert_eq!(request_url_len(&rig.config, &statement), rig.config.url.len() + target.len(), "{target}");
    Ok(())
}


fn target_of(request: &str) -> usize {
    request.split_whitespace().nth(1).map_or(0, str::len)
}


#[test]
fn long_plain_names_load_in_batches_whose_urls_stay_under_the_cap() -> TestResult {
    let rig = rig(LONG_TIMEOUT_MS)?;
    let lines: Vec<String> = (0..=MAX_REPLACE_ACCOUNTS)
        .map(|number| format!("1,USD,{number:0>width$},2026-01-05T10:00:00Z,compute,", width = LONG_NAME))
        .collect();
    let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
    let server = serve(rig.listener.try_clone()?, vec![OK; BEFORE_DELETE + MANY_BATCHES + TWICE]);
    let outcome = load_table(&rig.config, &export_of(&refs, "acme")?, VERSION, &idle)?;
    assert_eq!(outcome.failure, None);
    let seen = finished(server)?;
    let deletes = deletes_of(&seen);
    assert!(deletes.len() > 1);
    assert!(deletes.iter().all(|request| target_of(request) + rig.config.url.len() <= MAX_URL_BYTES));
    Ok(())
}


#[test]
fn quote_heavy_names_load_in_small_batches() -> TestResult {
    let rig = rig(LONG_TIMEOUT_MS)?;
    let lines: Vec<String> = (0..QUOTE_NAMES)
        .map(|number| format!("1,USD,\"{number:0>5}{}\",2026-01-05T10:00:00Z,compute,", "'".repeat(QUOTE_RUN)))
        .collect();
    let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
    let server = serve(rig.listener.try_clone()?, vec![OK; QUOTE_NAMES + BEFORE_DELETE + TWICE]);
    let outcome = load_table(&rig.config, &export_of(&refs, "acme")?, VERSION, &idle)?;
    assert_eq!(outcome.failure, None);
    let seen = finished(server)?;
    let deletes = deletes_of(&seen);
    assert!(deletes.len() > MANY_BATCHES);
    assert!(deletes.iter().all(|request| target_of(request) + rig.config.url.len() <= MAX_URL_BYTES));
    Ok(())
}


fn deletes_of(seen: &[String]) -> Vec<&String> {
    seen.iter().filter(|request| request.contains("param_accounts")).collect()
}


#[test]
fn skipped_rows_widen_the_delete_range_and_name_their_accounts() -> TestResult {
    let rig = rig(LONG_TIMEOUT_MS)?;
    let export = export_of(
        &[
            "1,USD,acct1,2026-01-05T10:00:00Z,compute,",
            "x,USD,acct31,2026-01-07T10:00:00Z,compute,",
            "2,EUR,acct32,2026-01-03T10:00:00Z,compute,",
        ],
        "acme",
    )?;
    let server = serve(rig.listener.try_clone()?, vec![OK; LOAD_REQUESTS]);
    load_table(&rig.config, &export, VERSION, &idle)?;
    let seen = finished(server)?;
    let deletes = deletes_of(&seen);
    assert_eq!(deletes.len(), 1);
    let delete = deletes.first().ok_or("no delete")?;
    assert!(
        delete.contains("param_first=2026-01-03") && delete.contains("param_last=2026-01-07"),
        "{delete}"
    );
    assert!(
        delete.contains("acct1") && delete.contains("acct31") && delete.contains("acct32"),
        "{delete}"
    );
    Ok(())
}


#[test]
fn an_export_of_only_skipped_rows_replaces_their_days() -> TestResult {
    let rig = rig(LONG_TIMEOUT_MS)?;
    let export = export_of(
        &["x,USD,acct1,2026-01-05T10:00:00Z,compute,", "y,USD,acct2,2026-01-06T10:00:00Z,compute,"],
        "acme",
    )?;
    let server = serve(rig.listener.try_clone()?, vec![OK; LOAD_REQUESTS - 1]);
    let outcome = load_table(&rig.config, &export, VERSION, &idle)?;
    assert_eq!(outcome.failure, None);
    let seen = finished(server)?;
    let deletes = deletes_of(&seen);
    let delete = deletes.first().ok_or("no delete")?;
    assert!(
        delete.contains("param_first=2026-01-05") && delete.contains("param_last=2026-01-06"),
        "{delete}"
    );
    assert!(delete.contains("acct1") && delete.contains("acct2"), "{delete}");
    Ok(())
}


#[test]
fn accounts_without_a_readable_day_are_refused_before_any_io() -> TestResult {
    let rig = rig(LONG_TIMEOUT_MS)?;
    fs::remove_file(&rig.config.password_file)?;
    let export = export_of(&["1,USD,acct1,not-a-day,compute,"], "acme")?;
    assert!(matches!(load_table(&rig.config, &export, VERSION, &idle), Err(LoadError::NoCoveredDay)));
    assert!(untouched(&rig.listener)?);
    let empty = export_of(&[], "acme")?;
    assert_eq!(load_table(&rig.config, &empty, VERSION, &idle)?, LoadOutcome::default());
    assert!(untouched(&rig.listener)?);
    Ok(())
}


#[cfg(unix)]
const SECRET_MODE: u32 = 0o600;


#[cfg(unix)]
fn write_secret(path: impl AsRef<std::path::Path>, content: impl AsRef<[u8]>) -> std::io::Result<()> {
    std::fs::write(path.as_ref(), content)?;
    std::fs::set_permissions(path.as_ref(), std::os::unix::fs::PermissionsExt::from_mode(SECRET_MODE))
}


#[cfg(not(unix))]
fn write_secret(path: impl AsRef<std::path::Path>, content: impl AsRef<[u8]>) -> std::io::Result<()> {
    std::fs::write(path.as_ref(), content)
}


fn heads_of(seen: &[String]) -> Vec<&str> {
    seen.iter().map(|request| request.lines().next().unwrap_or("")).collect()
}


fn state_write<'a>(seen: &'a [String], state: &str) -> Result<&'a str, Box<dyn Error>> {
    let mark = format!("\"state\":\"{state}\"");
    let found = seen.iter().find(|request| {
        let head = request.lines().next().unwrap_or("");
        head.contains("load_state") && head.contains("async_insert") && request.contains(&mark)
    });
    Ok(body_of(found.ok_or("no such state write")?))
}


fn state_body(digest: &str, generation: u64, state: &str) -> String {
    format!("{{\"generation\":{generation},\"source\":\"{digest}\",\"state\":\"{state}\",\"tenant\":\"acme\"}}")
}


#[test]
fn the_export_is_marked_in_progress_before_the_delete_and_done_after_the_insert() -> TestResult {
    let rig = rig(LONG_TIMEOUT_MS)?;
    let export = january()?;
    let server = serve(rig.listener.try_clone()?, vec![OK; LOAD_REQUESTS]);
    load_table(&rig.config, &export, VERSION, &idle)?;
    let seen = finished(server)?;
    assert_eq!(seen.len(), LOAD_REQUESTS);
    let heads = heads_of(&seen);
    assert!(heads
        .get(SCHEMA_REQUESTS - 1)
        .is_some_and(|head| head.contains("cloud_cost_daily_load_state")));
    let generation_head = heads.get(SCHEMA_REQUESTS).ok_or("no generation read")?;
    assert!(
        generation_head.contains("max") && generation_head.contains("load_state"),
        "{generation_head}"
    );
    assert!(generation_head.contains(&format!("param_source={}", export.source)), "{generation_head}");
    assert!(generation_head.contains("param_tenant=acme"), "{generation_head}");
    let before = body_of(seen.get(SCHEMA_REQUESTS + 1).ok_or("no in_progress")?);
    assert_eq!(before, state_body(&export.source, VERSION, "in_progress"));
    assert!(heads
        .get(SCHEMA_REQUESTS + 1)
        .is_some_and(|head| head.contains("load_state") && head.contains("async_insert")));
    assert!(heads.get(BEFORE_DELETE).is_some_and(|head| head.contains("DELETE")));
    let after = body_of(seen.get(LOAD_REQUESTS - 1).ok_or("no done")?);
    assert_eq!(after, state_body(&export.source, VERSION, "done"));
    assert!(heads
        .get(LOAD_REQUESTS - 1)
        .is_some_and(|head| head.contains("load_state") && head.contains("async_insert")));
    Ok(())
}


#[test]
fn the_generation_never_goes_backwards() -> TestResult {
    let rig = rig(LONG_TIMEOUT_MS)?;
    let export = january()?;
    let ahead = serve(rig.listener.try_clone()?, vec![OK, OK, OK, "200 OK|1700000000005\n", OK, OK, OK, OK]);
    load_table(&rig.config, &export, VERSION, &idle)?;
    let seen = finished(ahead)?;
    let expected = VERSION + PREVIOUS_STEP;
    assert_eq!(state_write(&seen, "in_progress")?, state_body(&export.source, expected, "in_progress"));
    assert_eq!(state_write(&seen, "done")?, state_body(&export.source, expected, "done"));
    let behind = serve(rig.listener.try_clone()?, vec![OK, OK, OK, "200 OK|5\n", OK, OK, OK, OK]);
    load_table(&rig.config, &export, VERSION, &idle)?;
    let later = finished(behind)?;
    assert_eq!(state_write(&later, "in_progress")?, state_body(&export.source, VERSION, "in_progress"));
    Ok(())
}


#[test]
fn an_empty_connection_is_not_a_request() -> TestResult {
    let rig = rig(LONG_TIMEOUT_MS)?;
    let export = january()?;
    let server = serve(rig.listener.try_clone()?, vec![OK; LOAD_REQUESTS]);
    drop(TcpStream::connect(rig.listener.local_addr()?)?);
    load_table(&rig.config, &export, VERSION, &idle)?;
    let seen = finished(server)?;
    assert_eq!(seen.len(), LOAD_REQUESTS);
    assert!(seen.iter().all(|request| !request.is_empty()));
    Ok(())
}


#[test]
fn a_bad_generation_reply_is_a_named_error_before_any_write() -> TestResult {
    let rig = rig(LONG_TIMEOUT_MS)?;
    [
        "200 OK|abc\n",
        "200 OK|\n",
        "200 OK|-1\n",
        "200 OK|99999999999999999999\n",
        "200 OK|1\n2\n",
    ]
    .into_iter()
    .try_for_each(|reply| -> TestResult {
        let server = serve(rig.listener.try_clone()?, vec![OK, OK, OK, reply]);
        assert!(
            matches!(load_table(&rig.config, &january()?, VERSION, &idle), Err(LoadError::GenerationReply)),
            "{reply}"
        );
        assert_eq!(finished(server)?.len(), SCHEMA_REQUESTS + 1);
        Ok(())
    })
}


#[test]
fn a_generation_body_that_cannot_be_read_keeps_its_error_kind_and_writes_nothing() -> TestResult {
    let rig = rig(LONG_TIMEOUT_MS)?;
    let server = serve(rig.listener.try_clone()?, vec![OK, OK, OK, "200 OK|cut"]);
    let outcome = load_table(&rig.config, &january()?, VERSION, &idle);
    assert!(
        matches!(
            outcome,
            Err(LoadError::GenerationBody(
                io::ErrorKind::UnexpectedEof | io::ErrorKind::Other | io::ErrorKind::ConnectionReset
            ))
        ),
        "{outcome:?}"
    );
    assert!(format!("{outcome:?}").contains("GenerationBody"));
    assert_eq!(finished(server)?.len(), SCHEMA_REQUESTS + 1);
    Ok(())
}


#[test]
fn a_failed_batch_or_delete_leaves_the_export_in_progress() -> TestResult {
    let rig = rig(LONG_TIMEOUT_MS)?;
    let server = serve(rig.listener.try_clone()?, vec![OK, OK, OK, OK, OK, OK, SERVER_ERROR]);
    let outcome = load_table(&rig.config, &january()?, VERSION, &idle)?;
    assert!(outcome.failure.is_some());
    assert_eq!(finished(server)?.len(), REQUESTS_BEFORE_INSERT + 1);
    let delete_failed = serve(rig.listener.try_clone()?, vec![OK, OK, OK, OK, OK, SERVER_ERROR]);
    assert!(load_table(&rig.config, &january()?, VERSION, &idle).is_err());
    assert_eq!(finished(delete_failed)?.len(), BEFORE_DELETE + 1);
    Ok(())
}


#[test]
fn a_refused_generation_or_state_write_is_a_named_error_and_nothing_follows() -> TestResult {
    let rig = rig(LONG_TIMEOUT_MS)?;
    let generation = serve(rig.listener.try_clone()?, vec![OK, OK, OK, SERVER_ERROR]);
    assert!(matches!(
        load_table(&rig.config, &january()?, VERSION, &idle),
        Err(LoadError::State(InsertClass::Unavailable))
    ));
    assert_eq!(finished(generation)?.len(), SCHEMA_REQUESTS + 1);
    let first = serve(rig.listener.try_clone()?, vec![OK, OK, OK, OK, SERVER_ERROR]);
    assert!(matches!(
        load_table(&rig.config, &january()?, VERSION, &idle),
        Err(LoadError::State(InsertClass::Unavailable))
    ));
    assert_eq!(finished(first)?.len(), BEFORE_DELETE);
    let last = serve(rig.listener.try_clone()?, vec![OK, OK, OK, OK, OK, OK, OK, SERVER_ERROR]);
    assert!(matches!(
        load_table(&rig.config, &january()?, VERSION, &idle),
        Err(LoadError::State(InsertClass::Unavailable))
    ));
    assert_eq!(finished(last)?.len(), LOAD_REQUESTS);
    Ok(())
}


fn spent_after(limit: usize, calls: &Cell<usize>) -> Duration {
    calls.set(calls.get() + 1);
    if calls.get() > limit {
        ONE_HOUR
    } else {
        Duration::ZERO
    }
}


#[test]
fn a_spent_deadline_stops_the_generation_read_and_each_state_write() -> TestResult {
    let rig = rig(LONG_TIMEOUT_MS)?;
    [SCHEMA_REQUESTS, SCHEMA_REQUESTS + 1, LOAD_REQUESTS - 1]
        .into_iter()
        .try_for_each(|limit| -> TestResult {
            let calls = Cell::new(0);
            let elapsed = || spent_after(limit, &calls);
            let server = serve(rig.listener.try_clone()?, vec![OK; limit]);
            assert!(matches!(
                load_table(&rig.config, &january()?, VERSION, &elapsed),
                Err(LoadError::State(InsertClass::Timeout))
            ));
            assert_eq!(finished(server)?.len(), limit);
            Ok(())
        })
}


#[test]
fn a_server_that_never_answers_the_generation_read_hits_the_deadline() -> TestResult {
    let rig = rig(STALL_TIMEOUT_MS)?;
    let (release, held) = channel();
    let (ready, requested) = channel();
    let server = stall(rig.listener.try_clone()?, ready, held);
    let agent = agent_for(&rig.config)?;
    let failed = until_server_sees_it(&requested, || previous_generation(&agent, &rig.config, PASSWORD, "digest", &idle))?;
    release.send(())?;
    joined(server)?;
    assert!(matches!(failed, Err(LoadError::State(InsertClass::Timeout))));
    Ok(())
}
