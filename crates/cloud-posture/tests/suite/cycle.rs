use crate::fake::scratch;
use crate::types::TestResult;
use cloud_posture::cycle::{
    declared_keys, fits_budget, list_stored, name_stale, next_finish, rotation_offset, run_cycle, seed_finish_times, stale_accounts, still_declared,
    stored_run_of, CycleInput, CycleReport, CycleState, StoredRun, CYCLE_DECLARED_KEYS, MAX_LISTED_ACCOUNTS, MAX_STALE_NAMED, SEED_SQL, STORED_SQL,
};
use cloud_posture::error::ScanError;
use cloud_posture::model::{Cluster, Declarations, Findings, Skipped};
use cloud_posture::store::REPLACE_SQL;
use cloud_posture::types::{RowFuture, ScanFn};
use core_audit::error::AuditError;
use core_audit::log::{append_declared, open_file_log};
use core_config::types::SharedAuditFn;
use core_pg::error::PgError;
use core_pg::scope::{tenant_of, tenant_scope};
use std::collections::BTreeSet;
use std::future::ready;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;


const TENANT: &str = "lab";


const NOW: u64 = 1_700_000_000_000_000;


const BUDGET_SECONDS: u64 = 100;


const DEADLINE_SECONDS: u64 = 40;


const STEP_SECONDS: u64 = 40;


const TWO: usize = 2;


const THREE: usize = 3;


const FOUR: usize = 4;


const SAVED_FINISH: u64 = 500;


const EXTRA_STALE: usize = 5;


const STALE_TOTAL: usize = MAX_STALE_NAMED + EXTRA_STALE;


const SIXTY: u64 = 60;


const SIXTY_ONE: u64 = 61;


const NINE: u64 = 9;


const FIVE: u64 = 5;


const FOUND_FINISH: u64 = 10;


const TWO_FINISH: u64 = 2;


const FINISHED_PARAM: usize = 3;


const TWELVE: u64 = 12;


#[derive(Clone)]
struct Call {
    tenant: String,
    sql: &'static str,
    params: Vec<String>,
}


struct World {
    calls: Mutex<Vec<Call>>,
    stored_rows: Vec<Vec<String>>,
    seed_extra: Vec<Vec<String>>,
    fail_list: bool,
    fail_seed: bool,
    fail_replace: bool,
    snapshot: RwLock<Arc<Declarations>>,
    elapsed: AtomicU64,
    stop: AtomicBool,
    scanned: Mutex<Vec<String>>,
    audit: Box<SharedAuditFn>,
    log_file: PathBuf,
    _directory: tempfile::TempDir,
}


fn cluster(name: &str) -> Cluster {
    Cluster {
        name: name.to_owned(),
        tenant_directory: "/srv/secrets/lab".into(),
        kubeconfig_file: format!("{name}.yaml").into(),
        context: format!("ctx-{name}"),
    }
}


fn declarations(names: &[&str]) -> Result<Arc<Declarations>, Box<dyn std::error::Error>> {
    Ok(Arc::new(Declarations {
        tenant: tenant_scope(TENANT)?,
        clusters: names.iter().map(|name| cluster(name)).collect(),
        refused: Vec::new(),
    }))
}


fn audit_into(path: &Path) -> Result<Box<SharedAuditFn>, Box<dyn std::error::Error>> {
    let log = Arc::new(open_file_log(path)?);
    let keys = declared_keys();
    Ok(Box::new(move |entry| append_declared(&log, entry, &keys)))
}


fn world(names: &[&str]) -> Result<World, Box<dyn std::error::Error>> {
    let directory = scratch()?;
    let log_file = directory.path().join("audit.log");
    Ok(World {
        calls: Mutex::new(Vec::new()),
        stored_rows: Vec::new(),
        seed_extra: Vec::new(),
        fail_list: false,
        fail_seed: false,
        fail_replace: false,
        snapshot: RwLock::new(declarations(names)?),
        elapsed: AtomicU64::new(0),
        stop: AtomicBool::new(false),
        scanned: Mutex::new(Vec::new()),
        audit: audit_into(&log_file)?,
        log_file,
        _directory: directory,
    })
}


fn snapshot_of(world: &World) -> Arc<Declarations> {
    world
        .snapshot
        .read()
        .map(|guard| Arc::clone(&guard))
        .unwrap_or_else(|poisoned| Arc::clone(&poisoned.into_inner()))
}


fn set_snapshot(world: &World, declarations: Arc<Declarations>) {
    world
        .snapshot
        .write()
        .map(|mut guard| *guard = Arc::clone(&declarations))
        .unwrap_or_else(|poisoned| *poisoned.into_inner() = Arc::clone(&declarations));
}


fn executor(world: &World) -> impl Fn(core_pg::scope::TenantScope, &'static str, Vec<String>) -> RowFuture<'_> + Sync + '_ {
    move |scope, sql, params| -> RowFuture<'_> {
        let answer = match world.calls.lock() {
            Ok(mut calls) => {
                calls.push(Call {
                    tenant: tenant_of(&scope).to_owned(),
                    sql,
                    params,
                });
                if sql == STORED_SQL && !world.fail_list {
                    let limit = params_limit(calls.last());
                    Ok(world.stored_rows.iter().take(limit).cloned().collect())
                } else if sql == SEED_SQL && !world.fail_seed {
                    declared_of(calls.last())
                        .map(|declared| {
                            world
                                .stored_rows
                                .iter()
                                .filter(|row| row.first().is_some_and(|account| declared.contains(account)))
                                .chain(world.seed_extra.iter())
                                .cloned()
                                .collect()
                        })
                        .ok_or(PgError::InvalidTenant)
                } else if sql == REPLACE_SQL && !world.fail_replace {
                    Ok(vec![vec!["stored".to_owned(), "0".to_owned(), "0".to_owned()]])
                } else {
                    Err(PgError::InvalidTenant)
                }
            }
            Err(_poisoned) => Err(PgError::InvalidTenant),
        };
        Box::pin(ready(answer))
    }
}


fn params_limit(call: Option<&Call>) -> usize {
    call.and_then(|last| last.params.first())
        .and_then(|limit| limit.parse().ok())
        .unwrap_or(0)
}


fn declared_of(call: Option<&Call>) -> Option<Vec<String>> {
    call.and_then(|last| last.params.first()).and_then(|text| serde_json::from_str(text).ok())
}


fn findings_for(cluster: &Cluster) -> Result<Findings, Box<dyn std::error::Error>> {
    Ok(Findings {
        tenant: tenant_scope(TENANT)?,
        account: cluster.context.clone(),
        items: Vec::new(),
        skipped: Skipped::default(),
    })
}


fn note_scan(world: &World, cluster: &Cluster) {
    world.scanned.lock().map(|mut names| names.push(cluster.name.clone())).unwrap_or(());
    world.elapsed.fetch_add(STEP_SECONDS, Ordering::SeqCst);
}


async fn cycle_with(world: &World, scan: &ScanFn<'_>, state: &mut CycleState, now: u64) -> Result<CycleReport, Box<dyn std::error::Error>> {
    let scope = tenant_scope(TENANT)?;
    let exec = executor(world);
    let snapshot = || snapshot_of(world);
    let now_micros = move || now;
    let elapsed = || Duration::from_secs(world.elapsed.load(Ordering::SeqCst));
    let stopped = || world.stop.load(Ordering::SeqCst);
    let input = CycleInput {
        scope: &scope,
        exec: &exec,
        scan,
        snapshot: &snapshot,
        audit: &*world.audit,
        now_micros: &now_micros,
        elapsed: &elapsed,
        stopped: &stopped,
        budget: Duration::from_secs(BUDGET_SECONDS),
        deadline: Duration::from_secs(DEADLINE_SECONDS),
    };
    Ok(run_cycle(&input, state).await)
}


async fn plain_cycle(world: &World, state: &mut CycleState, now: u64) -> Result<CycleReport, Box<dyn std::error::Error>> {
    let scan = |cluster: &Cluster| {
        note_scan(world, cluster);
        findings_for(cluster).map_err(|_refused| ScanError::Spawn)
    };
    cycle_with(world, &scan, state, now).await
}


fn calls_of(world: &World) -> Result<Vec<Call>, Box<dyn std::error::Error>> {
    Ok(world.calls.lock().map_err(|_poisoned| "poisoned")?.clone())
}


fn replaces_of(world: &World) -> Result<Vec<Call>, Box<dyn std::error::Error>> {
    Ok(calls_of(world)?.into_iter().filter(|call| call.sql == REPLACE_SQL).collect())
}


fn scanned_of(world: &World) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    Ok(world.scanned.lock().map_err(|_poisoned| "poisoned")?.clone())
}


fn log_of(world: &World) -> Result<String, Box<dyn std::error::Error>> {
    Ok(std::fs::read_to_string(&world.log_file)?)
}


fn param_of(call: &Call, index: usize) -> &str {
    call.params.get(index).map_or("", String::as_str)
}


#[tokio::test]
async fn each_declared_cluster_is_stored_under_the_tenant_with_a_run_id_from_its_finish_time() -> TestResult {
    let world = world(&["a", "b"])?;
    let mut state = CycleState::default();
    let report = plain_cycle(&world, &mut state, NOW).await?;
    assert_eq!((report.stored, report.failed, report.discarded), (TWO, 0, 0));
    assert!(report.not_run.is_empty() && report.stale.is_empty());
    let replaces = replaces_of(&world)?;
    assert_eq!(replaces.len(), TWO);
    assert!(replaces.iter().all(|call| call.tenant == TENANT));
    let first = replaces.first().ok_or("no call")?;
    assert_eq!(param_of(first, 0), "ctx-a");
    assert_eq!(param_of(first, 1), format!("run-{NOW}"));
    assert_eq!(param_of(first, FINISHED_PARAM), NOW.to_string());
    let log = log_of(&world)?;
    assert_eq!(log.lines().count(), TWO);
    assert!(log.contains(&format!("\"run_id\":\"run-{NOW}\"")), "{log}");
    assert!(log.contains("\"result\":\"stored\"") && log.contains("\"account\":\"ctx-a\""), "{log}");
    assert!(log.contains("\"action\":\"posture.scan\"") && log.contains("\"tenant\":\"all\""), "{log}");
    assert!(
        log.contains("\"stored\":\"0\"") && log.contains("\"store_refused\":\"0\"") && log.contains("\"duplicate\":\"0\""),
        "{log}"
    );
    Ok(())
}


#[tokio::test]
async fn the_finish_time_is_strictly_increasing_per_account_with_a_frozen_clock() -> TestResult {
    let world = world(&["a"])?;
    let mut state = CycleState::default();
    plain_cycle(&world, &mut state, NOW).await?;
    world.elapsed.store(0, Ordering::SeqCst);
    plain_cycle(&world, &mut state, NOW).await?;
    world.elapsed.store(0, Ordering::SeqCst);
    plain_cycle(&world, &mut state, NOW - 1).await?;
    let finishes = replaces_of(&world)?
        .iter()
        .map(|call| param_of(call, FINISHED_PARAM).to_owned())
        .collect::<Vec<_>>();
    assert_eq!(finishes, [NOW, NOW + 1, NOW + TWO_FINISH].map(|value| value.to_string()));
    let ids = replaces_of(&world)?.iter().map(|call| param_of(call, 1).to_owned()).collect::<Vec<_>>();
    assert_eq!(ids.iter().collect::<BTreeSet<_>>().len(), THREE);
    assert_eq!(next_finish(None, FIVE), FIVE);
    assert_eq!(next_finish(Some(NINE), FIVE), FOUND_FINISH);
    assert_eq!(next_finish(Some(FIVE), NINE), NINE);
    assert_eq!(next_finish(Some(u64::MAX), FIVE), u64::MAX);
    Ok(())
}


#[tokio::test]
async fn a_failed_store_still_moves_the_finish_time_forward() -> TestResult {
    let mut world = world(&["a"])?;
    world.fail_replace = true;
    let mut state = CycleState::default();
    let report = plain_cycle(&world, &mut state, NOW).await?;
    assert_eq!((report.stored, report.failed), (0, 1));
    world.fail_replace = false;
    world.elapsed.store(0, Ordering::SeqCst);
    plain_cycle(&world, &mut state, NOW).await?;
    let stored = replaces_of(&world)?;
    assert_eq!(
        stored.last().map(|call| param_of(call, FINISHED_PARAM).to_owned()),
        Some((NOW + 1).to_string())
    );
    let log = log_of(&world)?;
    assert!(log.contains("\"result\":\"failed\"") && log.contains("\"outcome\":\"failure\""), "{log}");
    Ok(())
}


#[tokio::test]
async fn the_stored_finish_time_seeds_a_fresh_process() -> TestResult {
    let mut world = world(&["a"])?;
    world.stored_rows = vec![vec!["ctx-a".to_owned(), (NOW + SAVED_FINISH).to_string()]];
    let mut state = CycleState::default();
    plain_cycle(&world, &mut state, NOW).await?;
    let stored = replaces_of(&world)?;
    assert_eq!(
        stored.first().map(|call| param_of(call, FINISHED_PARAM).to_owned()),
        Some((NOW + SAVED_FINISH + 1).to_string())
    );
    let mut seeded = CycleState::default();
    seeded.last_finish.insert("ctx-a".to_owned(), NOW + SAVED_FINISH + FIVE);
    seed_finish_times(
        &mut seeded,
        &[StoredRun {
            account: "ctx-a".to_owned(),
            finished_micros: Some(NOW),
        }],
        &BTreeSet::from(["ctx-a"]),
    );
    assert_eq!(seeded.last_finish.get("ctx-a"), Some(&(NOW + SAVED_FINISH + FIVE)));
    Ok(())
}


#[tokio::test]
async fn an_undeclared_account_leaves_the_state() -> TestResult {
    let world = world(&["a"])?;
    let mut state = CycleState::default();
    state.last_finish.insert("gone".to_owned(), 1);
    plain_cycle(&world, &mut state, NOW).await?;
    assert!(!state.last_finish.contains_key("gone") && state.last_finish.contains_key("ctx-a"));
    Ok(())
}


#[test]
fn a_scan_that_finished_after_its_cluster_left_the_declarations_is_discarded_named() -> TestResult {
    let changes: Vec<(&str, Arc<Declarations>)> = {
        let moved = Declarations {
            tenant: tenant_scope(TENANT)?,
            clusters: vec![Cluster {
                kubeconfig_file: "other.yaml".into(),
                ..cluster("a")
            }],
            refused: Vec::new(),
        };
        let recontexted = Declarations {
            tenant: tenant_scope(TENANT)?,
            clusters: vec![Cluster {
                context: "ctx-z".to_owned(),
                ..cluster("a")
            }],
            refused: Vec::new(),
        };
        vec![
            ("removed", declarations(&["b"])?),
            ("empty", declarations(&[])?),
            ("file", Arc::new(moved)),
            ("context", Arc::new(recontexted)),
        ]
    };
    changes.into_iter().try_for_each(|(label, replacement)| {
        let world = world(&["a"])?;
        let scan = |cluster: &Cluster| {
            set_snapshot(&world, Arc::clone(&replacement));
            findings_for(cluster).map_err(|_refused| ScanError::Spawn)
        };
        let mut state = CycleState::default();
        let report = tokio::runtime::Builder::new_current_thread()
            .build()?
            .block_on(cycle_with(&world, &scan, &mut state, NOW))?;
        assert_eq!((report.stored, report.discarded), (0, 1), "{label}");
        assert!(replaces_of(&world)?.is_empty(), "{label}");
        assert!(state.last_finish.is_empty(), "{label}");
        let log = log_of(&world)?;
        assert!(
            log.contains("\"result\":\"discarded\"") && log.contains("\"outcome\":\"denied\""),
            "{label}: {log}"
        );
        Ok::<(), Box<dyn std::error::Error>>(())
    })
}


#[test]
fn only_the_same_name_context_and_file_count_as_declared() -> TestResult {
    let base = declarations(&["a"])?;
    assert!(still_declared(&base, &cluster("a")));
    assert!(!still_declared(
        &base,
        &Cluster {
            name: "x".to_owned(),
            ..cluster("a")
        }
    ));
    assert!(!still_declared(
        &base,
        &Cluster {
            context: "x".to_owned(),
            ..cluster("a")
        }
    ));
    assert!(!still_declared(
        &base,
        &Cluster {
            kubeconfig_file: "x".into(),
            ..cluster("a")
        }
    ));
    assert!(still_declared(
        &base,
        &Cluster {
            tenant_directory: "/elsewhere".into(),
            ..cluster("a")
        }
    ));
    Ok(())
}


#[tokio::test]
async fn a_scan_of_another_account_is_refused_before_the_store() -> TestResult {
    let world = world(&["a"])?;
    let scan = |cluster: &Cluster| {
        findings_for(&Cluster {
            context: "ctx-other".to_owned(),
            ..cluster.clone()
        })
        .map_err(|_refused| ScanError::Spawn)
    };
    let mut state = CycleState::default();
    let report = cycle_with(&world, &scan, &mut state, NOW).await?;
    assert_eq!((report.stored, report.failed), (0, 1));
    assert!(replaces_of(&world)?.is_empty());
    Ok(())
}


#[tokio::test]
async fn findings_of_another_tenant_never_reach_the_store_call() -> TestResult {
    let world = world(&["a"])?;
    let scan = |cluster: &Cluster| {
        tenant_scope("other")
            .map(|tenant| Findings {
                tenant,
                account: cluster.context.clone(),
                items: Vec::new(),
                skipped: Skipped::default(),
            })
            .map_err(|_refused| ScanError::Spawn)
    };
    let mut state = CycleState::default();
    let report = cycle_with(&world, &scan, &mut state, NOW).await?;
    assert_eq!((report.stored, report.failed), (0, 1));
    assert!(replaces_of(&world)?.is_empty());
    Ok(())
}


#[tokio::test]
async fn a_failed_scan_is_named_and_the_other_clusters_run() -> TestResult {
    let world = world(&["a", "b"])?;
    let scan = |cluster: &Cluster| {
        note_scan(&world, cluster);
        if cluster.name == "a" {
            Err(ScanError::Timeout)
        } else {
            findings_for(cluster).map_err(|_refused| ScanError::Spawn)
        }
    };
    let mut state = CycleState::default();
    let report = cycle_with(&world, &scan, &mut state, NOW).await?;
    assert_eq!((report.stored, report.failed), (1, 1));
    let log = log_of(&world)?;
    assert!(log.contains("prowler ran past its deadline") && log.contains("\"target\":\"a\""), "{log}");
    assert_eq!(replaces_of(&world)?.len(), 1);
    Ok(())
}


#[tokio::test]
async fn an_overrun_names_the_clusters_that_did_not_run_and_the_next_cycle_starts_with_them() -> TestResult {
    let world = world(&["a", "b", "c", "d"])?;
    let mut state = CycleState::default();
    let report = plain_cycle(&world, &mut state, NOW).await?;
    assert_eq!((report.stored, report.not_run.clone()), (TWO, vec!["c".to_owned(), "d".to_owned()]));
    assert_eq!(state.start, TWO);
    let log = log_of(&world)?;
    assert_eq!(log.matches("\"result\":\"not_run\"").count(), TWO);
    world.elapsed.store(0, Ordering::SeqCst);
    plain_cycle(&world, &mut state, NOW).await?;
    assert_eq!(scanned_of(&world)?, ["a", "b", "c", "d"].map(str::to_owned));
    assert_eq!(state.start, 0);
    Ok(())
}


#[tokio::test]
async fn a_cycle_that_fits_keeps_its_start_and_an_empty_one_starts_at_zero() -> TestResult {
    let world = world(&["a", "b"])?;
    let mut state = CycleState {
        start: 1,
        ..CycleState::default()
    };
    plain_cycle(&world, &mut state, NOW).await?;
    assert_eq!(scanned_of(&world)?, ["b", "a"].map(str::to_owned));
    assert_eq!(state.start, 1);
    let empty = self::world(&[])?;
    let mut empty_state = CycleState {
        start: FOUR,
        ..CycleState::default()
    };
    let report = plain_cycle(&empty, &mut empty_state, NOW).await?;
    assert_eq!(report, CycleReport::default());
    assert_eq!(empty_state.start, 0);
    assert_eq!(rotation_offset(FOUR, 0), 0);
    assert_eq!(rotation_offset(FOUR, THREE), 1);
    Ok(())
}


#[test]
fn a_scan_starts_only_while_its_deadline_fits_the_budget() -> TestResult {
    let budget = Duration::from_secs(BUDGET_SECONDS);
    let deadline = Duration::from_secs(DEADLINE_SECONDS);
    assert!(fits_budget(Duration::from_secs(SIXTY), deadline, budget));
    assert!(!fits_budget(Duration::from_secs(SIXTY_ONE), deadline, budget));
    assert!(!fits_budget(Duration::MAX, deadline, budget));
    Ok(())
}


#[tokio::test]
async fn accounts_stored_but_no_longer_declared_are_named_never_deleted() -> TestResult {
    let mut world = world(&["a"])?;
    world.stored_rows = vec![
        vec!["ctx-a".to_owned(), NOW.to_string()],
        vec!["gone".to_owned(), String::new()],
        vec!["old".to_owned(), "x".to_owned()],
    ];
    let mut state = CycleState::default();
    let report = plain_cycle(&world, &mut state, NOW).await?;
    assert_eq!(report.stale, ["gone", "old"].map(str::to_owned));
    let log = log_of(&world)?;
    assert_eq!(log.matches("\"result\":\"stale\"").count(), TWO);
    assert!(calls_of(&world)?
        .iter()
        .all(|call| call.sql == STORED_SQL || call.sql == SEED_SQL || call.sql == REPLACE_SQL));
    let listing = calls_of(&world)?.into_iter().find(|call| call.sql == STORED_SQL).ok_or("no listing")?;
    assert_eq!(listing.tenant, TENANT);
    assert_eq!(param_of(&listing, 0), (MAX_LISTED_ACCOUNTS + 1).to_string());
    Ok(())
}


#[tokio::test]
async fn stale_accounts_are_named_up_to_the_bound_and_the_rest_counted() -> TestResult {
    let mut world = world(&["a"])?;
    world.stored_rows = (0..STALE_TOTAL).map(|index| vec![format!("gone{index}"), String::new()]).collect();
    let mut state = CycleState::default();
    let report = plain_cycle(&world, &mut state, NOW).await?;
    assert_eq!(report.stale.len(), STALE_TOTAL);
    assert_eq!(log_of(&world)?.matches("\"result\":\"stale\"").count(), MAX_STALE_NAMED);
    Ok(())
}


#[tokio::test]
async fn the_listing_is_cut_and_a_row_of_another_shape_is_skipped() -> TestResult {
    let mut world = world(&["a"])?;
    world.stored_rows = (0..=MAX_LISTED_ACCOUNTS)
        .map(|index| vec![format!("gone{index}"), String::new()])
        .collect();
    world.stored_rows.insert(0, vec!["lonely".to_owned()]);
    let scope = tenant_scope(TENANT)?;
    let exec = executor(&world);
    let scan = |cluster: &Cluster| findings_for(cluster).map_err(|_refused| ScanError::Spawn);
    let snapshot = || snapshot_of(&world);
    let now = || NOW;
    let elapsed = || Duration::ZERO;
    let stopped = || false;
    let input = CycleInput {
        scope: &scope,
        exec: &exec,
        scan: &scan,
        snapshot: &snapshot,
        audit: &*world.audit,
        now_micros: &now,
        elapsed: &elapsed,
        stopped: &stopped,
        budget: Duration::from_secs(BUDGET_SECONDS),
        deadline: Duration::from_secs(DEADLINE_SECONDS),
    };
    let runs = list_stored(&input).await?;
    assert_eq!(runs.len(), MAX_LISTED_ACCOUNTS - 1);
    assert!(runs.iter().all(|run| run.account != "lonely"));
    assert_eq!(
        stored_run_of(&["a".to_owned(), TWELVE.to_string()]),
        Some(StoredRun {
            account: "a".to_owned(),
            finished_micros: Some(TWELVE)
        })
    );
    assert_eq!(
        stored_run_of(&["a".to_owned(), "-1".to_owned()]).map(|run| run.finished_micros),
        Some(None)
    );
    assert_eq!(stored_run_of(&[]), None);
    assert_eq!(stale_accounts(&runs, &BTreeSet::new()).len(), runs.len());
    name_stale(&input, &[]);
    Ok(())
}


#[tokio::test]
async fn a_failed_listing_is_named_and_the_scans_still_run() -> TestResult {
    let mut world = world(&["a"])?;
    world.fail_list = true;
    let mut state = CycleState::default();
    let report = plain_cycle(&world, &mut state, NOW).await?;
    assert_eq!((report.stored, report.stale.len()), (1, 0));
    let log = log_of(&world)?;
    assert!(
        log.contains("\"result\":\"list_failed\"") && log.contains("\"target\":\"posture\""),
        "{log}"
    );
    Ok(())
}


#[tokio::test]
async fn a_refused_audit_record_never_stops_the_cycle() -> TestResult {
    let mut world = world(&["a", "b"])?;
    world.audit = Box::new(|_entry| Err(AuditError::TooManyParameters { count: 1, max: 0 }));
    let mut state = CycleState::default();
    let report = plain_cycle(&world, &mut state, NOW).await?;
    assert_eq!(report.stored, TWO);
    assert_eq!(replaces_of(&world)?.len(), TWO);
    Ok(())
}


#[test]
fn the_declared_keys_hold_the_reload_keys_and_every_cycle_key() -> TestResult {
    let keys = declared_keys();
    assert!(CYCLE_DECLARED_KEYS.iter().all(|key| keys.contains(key)));
    assert!(keys.contains(&"diff_sha256") && keys.contains(&"origin"));
    Ok(())
}


#[tokio::test]
async fn a_stored_finish_time_above_the_in_process_one_wins() -> TestResult {
    let mut world = world(&["a"])?;
    world.stored_rows = vec![vec!["ctx-a".to_owned(), (NOW + SAVED_FINISH).to_string()]];
    let mut state = CycleState::default();
    state.last_finish.insert("ctx-a".to_owned(), NOW);
    plain_cycle(&world, &mut state, NOW).await?;
    let stored = replaces_of(&world)?;
    assert_eq!(
        stored.first().map(|call| param_of(call, FINISHED_PARAM).to_owned()),
        Some((NOW + SAVED_FINISH + 1).to_string())
    );
    let mut seeded = CycleState::default();
    seeded.last_finish.insert("ctx-a".to_owned(), NOW);
    seed_finish_times(
        &mut seeded,
        &[StoredRun {
            account: "ctx-a".to_owned(),
            finished_micros: Some(NOW + SAVED_FINISH),
        }],
        &BTreeSet::from(["ctx-a"]),
    );
    assert_eq!(seeded.last_finish.get("ctx-a"), Some(&(NOW + SAVED_FINISH)));
    Ok(())
}


#[tokio::test]
async fn a_declared_account_behind_more_stale_ones_than_the_listing_holds_is_still_seeded() -> TestResult {
    let mut world = world(&["a"])?;
    let mut rows = (0..=MAX_LISTED_ACCOUNTS)
        .map(|index| vec![format!("aaa{index}"), String::new()])
        .collect::<Vec<_>>();
    rows.push(vec!["ctx-a".to_owned(), (NOW + SAVED_FINISH).to_string()]);
    world.stored_rows = rows;
    let mut state = CycleState::default();
    plain_cycle(&world, &mut state, NOW).await?;
    let stored = replaces_of(&world)?;
    assert_eq!(
        stored.first().map(|call| param_of(call, FINISHED_PARAM).to_owned()),
        Some((NOW + SAVED_FINISH + 1).to_string())
    );
    let seeding = calls_of(&world)?.into_iter().find(|call| call.sql == SEED_SQL).ok_or("no seeding read")?;
    assert_eq!(seeding.tenant, TENANT);
    assert_eq!(param_of(&seeding, 0), "[\"ctx-a\"]");
    Ok(())
}


#[test]
fn both_statements_filter_on_the_tenant_and_the_seeding_one_on_the_declared_accounts() -> TestResult {
    assert_eq!(STORED_SQL.matches("WHERE tenant = $1 ORDER BY account").count(), 1);
    assert_eq!(SEED_SQL.matches("WHERE tenant = $1 AND account IN").count(), 1);
    assert!(SEED_SQL.contains("AND account IN (SELECT jsonb_array_elements_text($2::text::jsonb))"));
    Ok(())
}


#[tokio::test]
async fn an_undeclared_row_returned_by_the_seeding_read_never_seeds_the_state() -> TestResult {
    let mut world = world(&["a"])?;
    world.seed_extra = vec![vec!["intruder".to_owned(), (NOW + SAVED_FINISH).to_string()]];
    let mut state = CycleState::default();
    plain_cycle(&world, &mut state, NOW).await?;
    assert!(!state.last_finish.contains_key("intruder"));
    assert!(state.last_finish.contains_key("ctx-a"));
    Ok(())
}


#[tokio::test]
async fn a_failed_seeding_read_is_named_and_the_scans_still_run() -> TestResult {
    let mut world = world(&["a"])?;
    world.fail_seed = true;
    let mut state = CycleState::default();
    let report = plain_cycle(&world, &mut state, NOW).await?;
    assert_eq!(report.stored, 1);
    let log = log_of(&world)?;
    assert!(log.contains("\"result\":\"seed_failed\""), "{log}");
    Ok(())
}


#[tokio::test]
async fn a_stop_requested_during_a_scan_starts_no_further_cluster() -> TestResult {
    let world = world(&["a", "b", "c"])?;
    let scan = |cluster: &Cluster| {
        note_scan(&world, cluster);
        world.stop.store(true, Ordering::SeqCst);
        findings_for(cluster).map_err(|_refused| ScanError::Spawn)
    };
    let mut state = CycleState::default();
    let report = cycle_with(&world, &scan, &mut state, NOW).await?;
    assert_eq!((report.stored, report.failed, report.discarded), (1, 0, 0));
    assert!(report.not_run.is_empty());
    assert_eq!(scanned_of(&world)?, vec!["a".to_owned()]);
    assert_eq!(replaces_of(&world)?.len(), 1);
    Ok(())
}
