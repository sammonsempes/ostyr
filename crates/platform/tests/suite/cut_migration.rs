use crate::binary::{fake_with, guarded_start, interrupt, serving_address, status_line, write_site, SERVING_MARKER};
use crate::types::{Checked, TestError, TestResult};
use cmdb::store::{MIGRATIONS as CMDB_PLAN, MIGRATION_NAMESPACE as CMDB_NAMESPACE};
use core_pg::migrate::{digest_of, functions_sql, Migration, REQUIRED_SEARCH_PATH};
use pg_fake::fake::Reply;
use pg_fake::types::Handler;
use serde_json::Value;
use std::collections::HashSet;
use std::fs;
use std::io::{BufRead, BufReader, Read};
use std::ops::ControlFlow;
use std::path::Path;
use std::process::ChildStdout;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tempfile::tempdir;
use tokio::sync::mpsc::UnboundedReceiver;
use tokio::time::timeout;


const MODULES: &str = "alerts,cases,cmdb";


const REPAIR: &str = "006_cmdb_search_path_pg_temp";


const FUNCTION: &str = "cmdb_tenant_room(text)";


const RECORD_INSERT: &str = "INSERT INTO public.schema_migrations";


const RECORD_READ: &str = "FROM public.schema_migrations";


const LEGACY_COUNT: &str = "count(*)::text FROM cmdb_identity_keys";


const WAITING: &str = "not started: waiting for these functions to be repaired";


const CHECKED: &str = "migrations checked";


const NAMESPACES: &str = "alerts,cases,cmdb";


const DEFAULT_DEADLINE: &str = "SET statement_timeout = 30000;";


const NO_PARAMETERS: &str = "PARAMS ";


const ALERTS_APPLIED: u64 = 10;


const CASES_APPLIED: u64 = 5;


const CMDB_APPLIED: u64 = 3;


const TWO_READS: usize = 2;


const MAX_STATEMENTS: usize = 500;


const HANG_GUARD: Duration = Duration::from_secs(120);


const LISTEN_STATE: &str = "0A";


const STATE_FIELD: usize = 3;


const INODE_FIELD: usize = 9;


/// The store a kill leaves: every cmdb migration before the repair is recorded, its function is bad until the repair's record is inserted.
fn cut_store(repairable: bool) -> Handler {
    let repaired = AtomicBool::new(false);
    let records: Vec<Vec<String>> = CMDB_PLAN
        .iter()
        .take_while(|migration| migration.version != REPAIR)
        .map(record_of)
        .collect();
    let cmdb_read = format!("'{CMDB_NAMESPACE}'");
    Arc::new(move |sql| {
        if sql.contains(RECORD_INSERT) {
            repaired.fetch_or(repairable && sql.contains(REPAIR), Ordering::SeqCst);
            Reply::Done
        } else if sql.contains(RECORD_READ) && sql.contains(&cmdb_read) {
            Reply::Rows(records.clone())
        } else if sql == functions_sql() {
            let setting = if repaired.load(Ordering::SeqCst) { REQUIRED_SEARCH_PATH } else { "" };
            Reply::Rows(vec![vec![FUNCTION.to_owned(), setting.to_owned()]])
        } else {
            Reply::Done
        }
    })
}


fn record_of(migration: &Migration) -> Vec<String> {
    vec![CMDB_NAMESPACE.to_owned(), migration.version.to_owned(), digest_of(migration.sql)]
}


/// Every line up to the one that names the served address.
fn log_until_served(reader: &mut BufReader<ChildStdout>) -> Result<Vec<String>, TestError> {
    let outcome = reader.by_ref().lines().map_while(Result::ok).try_fold(Vec::new(), |mut log, line| {
        let served = line.contains(SERVING_MARKER);
        log.push(line);
        if served {
            ControlFlow::Break(log)
        } else {
            ControlFlow::Continue(log)
        }
    });
    match outcome {
        ControlFlow::Break(log) => Ok(log),
        ControlFlow::Continue(log) => Err(format!("the child ended before it served: {log:?}").into()),
    }
}


/// The sockets process `pid` listens on, by inode.
fn listening_sockets(pid: u32) -> Result<usize, TestError> {
    let owned: HashSet<String> = fs::read_dir(format!("/proc/{pid}/fd"))?
        .filter_map(|entry| fs::read_link(entry.ok()?.path()).ok())
        .map(|target| target.display().to_string())
        .collect();
    let listens = |line: &str| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        fields.get(STATE_FIELD) == Some(&LISTEN_STATE) && fields.get(INODE_FIELD).is_some_and(|inode| owned.contains(&format!("socket:[{inode}]")))
    };
    Ok(fs::read_to_string(format!("/proc/{pid}/net/tcp"))?
        .lines()
        .filter(|line| listens(line))
        .count())
}


/// The namespace and the applied count of each "migrations checked" line, in order.
fn checked_lines(log: &[String]) -> Result<Checked, TestError> {
    log.iter()
        .filter(|line| line.contains(CHECKED))
        .map(|line| {
            let json: Value = serde_json::from_str(line)?;
            let namespace = json.get("namespace").and_then(Value::as_str).ok_or("no namespace")?.to_owned();
            Ok((namespace, json.get("applied").and_then(Value::as_u64).ok_or("no count")?))
        })
        .collect()
}


/// Every statement up to and including the function read number `reads`.
async fn statements_until(statements: &mut UnboundedReceiver<String>, reads: usize) -> Result<Vec<String>, TestError> {
    let sql = functions_sql();
    let mut seen = Vec::new();
    let mut found = 0;
    while found < reads && seen.len() < MAX_STATEMENTS {
        let statement = timeout(HANG_GUARD, statements.recv()).await?.ok_or("the fake ended")?;
        found += usize::from(statement == sql);
        seen.push(statement);
    }
    assert_eq!(found, reads, "{seen:?}");
    Ok(seen)
}


fn serve_after_the_cut(module_file: &Path) -> Result<Vec<String>, TestError> {
    let mut running = guarded_start(module_file)?;
    let mut reader = BufReader::new(running.child.stdout.take().ok_or("no stdout")?);
    let log = log_until_served(&mut reader)?;
    let address = log.last().map(|line| serving_address(line)).transpose()?.flatten().ok_or("no address")?;
    let status = status_line(address)?;
    assert!(status.contains("401"), "{status}");
    assert_eq!(listening_sockets(running.child.id())?, 1);
    interrupt(&running.child)?;
    let mut rest = String::new();
    reader.read_to_string(&mut rest)?;
    assert!(running.child.wait()?.success(), "{rest}");
    Ok(log)
}


#[tokio::test(flavor = "multi_thread")]
async fn a_function_cut_from_its_repair_is_repaired_before_the_one_check_and_the_platform_serves() -> TestResult {
    let dir = tempdir()?;
    let (mut fake, ca_pem) = fake_with(cut_store(true)).await?;
    let module_file = write_site(dir.path(), fake.port, &ca_pem, MODULES, "")?;
    let log = tokio::task::block_in_place(|| serve_after_the_cut(&module_file))?;
    let expected =
        [("alerts", ALERTS_APPLIED), ("cases", CASES_APPLIED), ("cmdb", CMDB_APPLIED)].map(|(namespace, applied)| (namespace.to_owned(), applied));
    assert_eq!(checked_lines(&log)?, expected);
    assert!(log.iter().all(|line| !line.contains(WAITING)), "{log:?}");
    let before = statements_until(&mut fake.statements, 1).await?;
    let last = CMDB_PLAN.last().ok_or("no migration")?.version;
    assert!(before.iter().any(|sql| sql.contains(RECORD_INSERT) && sql.contains(last)));
    assert!(before.iter().all(|sql| !sql.contains(LEGACY_COUNT)));
    let after: Vec<String> = std::iter::from_fn(|| fake.statements.try_recv().ok()).take(MAX_STATEMENTS).collect();
    assert!(
        after.iter().all(|sql| *sql != functions_sql() && !sql.contains(RECORD_INSERT)),
        "{after:?}"
    );
    assert!(after.iter().any(|sql| sql.contains(LEGACY_COUNT)));
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_function_that_no_migration_repairs_is_named_and_the_platform_never_listens() -> TestResult {
    let dir = tempdir()?;
    let (mut fake, ca_pem) = fake_with(cut_store(false)).await?;
    let module_file = write_site(dir.path(), fake.port, &ca_pem, MODULES, "")?;
    let mut running = guarded_start(&module_file)?;
    let mut reader = BufReader::new(running.child.stdout.take().ok_or("no stdout")?);
    let statements = statements_until(&mut fake.statements, TWO_READS).await?;
    assert!(running.child.try_wait()?.is_none());
    assert_eq!(listening_sockets(running.child.id())?, 0);
    running.child.kill()?;
    let mut log = String::new();
    reader.read_to_string(&mut log)?;
    let named = log.lines().filter(|line| line.contains(WAITING)).collect::<Vec<_>>();
    assert_eq!(named.len(), 1, "{log}");
    assert!(named.iter().all(|line| line.contains(FUNCTION) && line.contains(NAMESPACES)), "{log}");
    assert!(!log.contains(SERVING_MARKER) && !log.contains(CHECKED), "{log}");
    let read = functions_sql();
    let while_waiting = |sql: &&String| **sql == read || **sql == NO_PARAMETERS || sql.starts_with(DEFAULT_DEADLINE);
    assert!(
        statements.iter().skip_while(|sql| **sql != read).all(|sql| while_waiting(&sql)),
        "{statements:?}"
    );
    Ok(())
}
