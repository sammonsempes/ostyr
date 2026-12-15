use crate::chain::{chain_of, chain_valid};
use crate::inventory_types::{Between, Calls};
use crate::store_fake::{capture_dispatch, executor, fixed, Capture, Fake};
use crate::types::TestResult;
use alerts::error::StoreError;
use cert_inventory::error::InventoryStoreError;
use cert_inventory::model::{SourceKind, StoreCounts, StoreLimits};
use cert_inventory::store::{source_ok, DEFAULT_LIMITS};
use core_audit::log::open_file_log;
use core_config::reload::{reload, ReloadEngine};
use core_pg::error::PgError;
use core_pg::scope::tenant_scope;
use sha2::{Digest, Sha256};
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use synthetic_checks::inventory::{
    inventory_category, log_inventory, note_leaf, part_of, pending_of, reference_of, round_records, store_pending, store_round, InventoryTotals,
    Pending, Refusal, CATEGORY_FAILED, CATEGORY_UNKNOWN,
};
use synthetic_checks::model::{Check, CheckKind};
use synthetic_checks::probe::{FetchCaps, HttpRequest, HttpResponse, Presented, ProbeOutcome, MAX_CERT_BYTES};
use synthetic_checks::round::new_runner;
use synthetic_checks::samples::{SampleTotals, SendFailure};
use synthetic_checks::serve::{boxed_reload_audit, load_service, open_live, serve_rounds, Finish, LiveConfig, ProbeTools, RunControl};
use synthetic_checks::types::{Clock, InventoryStore, Leaves, Remembered};
use tempfile::tempdir;


const TEN_SECONDS: u64 = 10;


const WALL_NANOS: u64 = 1_700_000_000_000_000_000;


const CAP_SIGHTINGS: usize = 100;


const LEAF_BYTE: u8 = 2;


const OTHER_LEAF_BYTE: u8 = 3;


const LAST_LEAF_BYTE: u8 = 5;


const JUNK: [u8; 3] = [1, 2, 3];


const UNCHANGED_SKIPS: usize = 3;


const SLICES_PER_PAUSE: usize = 10;


const LONG_COMMON_NAME: usize = 5_000;


const SMALL_CAP: usize = 2;


const FOUR_ROUNDS: usize = 4;


const FIVE_ROUNDS: usize = 5;


const THREE_ROUNDS: usize = 3;


const TWO_ROUNDS: usize = 2;


const EXPIRED_FROM: i32 = 2001;


const EXPIRED_UNTIL: i32 = 2002;


const EXPIRED_UNTIL_SECONDS: i64 = 1_009_843_200;


const EXPIRED_FROM_SECONDS: i64 = 978_307_200;


const NANOS_PER_SECOND: u64 = 1_000_000_000;


const NAME_PIECES: usize = 60;


const WEB_CHECK: &str = "  - name: web\n    kind: tls\n    target: 127.0.0.1\n    interval_seconds: 10\n    locations: [paris]\n";


const DOWN_CHECK: &str =
    "  - name: down\n    kind: tcp\n    target: 127.0.0.1:80\n    interval_seconds: 10\n    consecutive_failures: 1\n    locations: [paris]\n";


const HEADER: &str = "scope: [127.0.0.0/8]\nchecks:\n";


struct Plan<'a> {
    tenant: &'a str,
    checks: String,
    chains: Vec<Vec<Vec<u8>>>,
    rounds: usize,
    handshake_down: bool,
    verified: bool,
    stop_in_round: bool,
    between: &'a Between<'a>,
}


fn leaf_sha(der: &[u8]) -> String {
    format!("{:x}", Sha256::digest(der))
}


fn plan<'a>(checks: String, chains: Vec<Vec<Vec<u8>>>, rounds: usize, between: &'a Between<'a>) -> Plan<'a> {
    Plan {
        tenant: "acme",
        checks,
        chains,
        rounds,
        handshake_down: false,
        verified: true,
        stop_in_round: false,
        between,
    }
}


fn nothing(_round: usize, _engine: &ReloadEngine<LiveConfig>) {}


struct Served {
    alerts: usize,
    handshakes: usize,
}


fn serve(dir: &Path, plan: &Plan, inventory: &InventoryStore) -> Result<Served, Box<dyn std::error::Error>> {
    fs::write(dir.join("checks.yaml"), &plan.checks)?;
    let settings_file = dir.join("synthetic.yaml");
    fs::write(
        &settings_file,
        format!(
            "tenant: {}\nlocation: paris\nchecks_file: {}\npg_settings: {}\naudit_file: {}\n",
            plan.tenant,
            dir.join("checks.yaml").display(),
            dir.join("pg.yaml").display(),
            dir.join("audit.log").display()
        ),
    )?;
    let log = Arc::new(open_file_log(&dir.join("audit.log"))?);
    let engine = open_live(&settings_file, load_service(&settings_file)?, boxed_reload_audit(&log))?;
    let scope = tenant_scope(plan.tenant)?;
    let mut runner = new_runner(&scope, "paris")?;
    let alerts = Cell::new(0);
    let store = |stored: &[alerts::model::Alert]| {
        alerts.set(alerts.get() + stored.len());
        Ok(stored.len())
    };
    let handshakes = AtomicUsize::new(0);
    let stop = AtomicBool::new(false);
    let down = AtomicBool::new(plan.handshake_down);
    let resolve = |_name: &str, _left: Duration, _cap: usize| Ok(Vec::new());
    let fetch = |_request: &HttpRequest, _left: Duration, _caps: FetchCaps, _roots: &[Vec<u8>]| -> io::Result<HttpResponse> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    };
    let connect = |_socket: SocketAddr, _left: Duration| Err(io::Error::from(io::ErrorKind::TimedOut));
    let ping = |_address: std::net::IpAddr, _left: Duration| Ok(());
    let handshake = |_socket: SocketAddr, _name: &str, _left: Duration, _certs: usize, _bytes: usize, _roots: &[Vec<u8>]| {
        let turn = handshakes.fetch_add(1, Ordering::SeqCst);
        stop.store(plan.stop_in_round, Ordering::SeqCst);
        if down.load(Ordering::SeqCst) {
            Err(io::Error::from(io::ErrorKind::ConnectionRefused))
        } else {
            plan.chains
                .get(turn)
                .or_else(|| plan.chains.last())
                .cloned()
                .map(|chain| Presented {
                    chain,
                    verified: plan.verified,
                })
                .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))
        }
    };
    let clock_seconds = std::sync::atomic::AtomicU64::new(TEN_SECONDS);
    let clock = || Duration::from_secs(clock_seconds.load(Ordering::SeqCst));
    let slices = AtomicUsize::new(0);
    let sleep = |_slice: Duration| {
        clock_seconds.fetch_add(1, Ordering::SeqCst);
        let done = slices.fetch_add(1, Ordering::SeqCst) + 1;
        if done.is_multiple_of(SLICES_PER_PAUSE) {
            (plan.between)(done / SLICES_PER_PAUSE, &engine);
        }
    };
    let wall = || Some(WALL_NANOS);
    let send = |_settings: &metrics_ingest::settings::MetricsSettings,
                _elapsed: &Clock,
                _batches: &[metrics_ingest::insert::Batch]|
     -> Result<usize, SendFailure> { Ok(0) };
    let totals = SampleTotals::default();
    let tools = ProbeTools {
        resolve: &resolve,
        fetch: &fetch,
        connect: &connect,
        ping: &ping,
        handshake: &handshake,
        clock: &clock,
        wall_nanos: &wall,
        send: &send,
        samples: &totals,
    };
    let control = RunControl {
        rounds: plan.rounds,
        stop: &stop,
        sleep: &sleep,
    };
    let finish = serve_rounds(&mut runner, &engine, &scope, (&store, inventory), &tools, &control, None);
    assert_eq!(finish, if plan.stop_in_round { Finish::Interrupted } else { Finish::RoundCap });
    Ok(Served {
        alerts: alerts.get(),
        handshakes: handshakes.load(Ordering::SeqCst),
    })
}


fn recorder<'a>(calls: &'a Calls) -> impl Fn(&[Pending], i64) -> Result<Vec<StoreCounts>, InventoryStoreError> + 'a {
    move |pending, _now| {
        calls.borrow_mut().push(pending.to_vec());
        Ok(vec![
            StoreCounts {
                inserted: 1,
                ..StoreCounts::default()
            };
            pending.len()
        ])
    }
}


fn first_pending(calls: &Calls, index: usize) -> Result<Pending, Box<dyn std::error::Error>> {
    Ok(calls.borrow().get(index).and_then(|pending| pending.first()).ok_or("no call")?.clone())
}


fn check_of(kind: CheckKind) -> Result<Check, Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let file = dir.path().join("checks.yaml");
    fs::write(&file, format!("{HEADER}{WEB_CHECK}"))?;
    let mut check = synthetic_checks::load::load_checks(&file)?.checks.first().ok_or("none")?.clone();
    check.kind = kind;
    Ok(check)
}


fn outcome(chain: Vec<Vec<u8>>, succeeded: bool) -> ProbeOutcome {
    ProbeOutcome {
        status: None,
        latency_ms: 0,
        succeeded,
        body_excerpt: String::new(),
        certificate_chain: chain,
        certificate_verified: Some(true),
    }
}


#[test]
fn only_the_leaf_of_a_chain_of_three_is_stored_under_the_probe_source() -> TestResult {
    let dir = tempdir()?;
    let chain = chain_of("leaf.example", &["leaf.example".to_owned()])?;
    let calls = Calls::default();
    let served = serve(
        dir.path(),
        &plan(format!("{HEADER}{WEB_CHECK}"), vec![chain.clone()], 1, &nothing),
        &recorder(&calls),
    )?;
    assert_eq!(served.handshakes, 1);
    assert_eq!(calls.borrow().len(), 1);
    assert_eq!(calls.borrow().first().map(Vec::len), Some(1));
    let stored = first_pending(&calls, 0)?;
    let leaf = chain.first().ok_or("leaf")?;
    let middle = chain.get(1).ok_or("middle")?;
    assert_eq!(stored.record.fingerprint_sha256, leaf_sha(leaf));
    assert_ne!(stored.record.fingerprint_sha256, leaf_sha(middle));
    assert!(stored.record.subject.contains("leaf.example"));
    assert_eq!(stored.record.dns_names, vec!["leaf.example".to_owned()]);
    assert_eq!(stored.source.kind, SourceKind::Probe);
    assert_eq!(stored.source.reference, "probe/paris/web");
    assert_eq!(stored.check, "web");
    Ok(())
}


#[test]
fn a_non_tls_check_a_failed_handshake_or_an_unparsable_leaf_stores_nothing() -> TestResult {
    let dir = tempdir()?;
    let calls = Calls::default();
    serve(
        dir.path(),
        &plan(format!("{HEADER}{DOWN_CHECK}"), vec![vec![vec![1]]], TWO_ROUNDS, &nothing),
        &recorder(&calls),
    )?;
    assert!(calls.borrow().is_empty());
    let mut down = plan(format!("{HEADER}{WEB_CHECK}"), vec![chain_of("a", &[])?], TWO_ROUNDS, &nothing);
    down.handshake_down = true;
    serve(dir.path(), &down, &recorder(&calls))?;
    assert!(calls.borrow().is_empty());
    let capture = Capture::default();
    let junk = plan(
        format!("{HEADER}{WEB_CHECK}"),
        vec![vec![b"ZZJUNK\x1b\xe2\x80\xae".to_vec()]],
        1,
        &nothing,
    );
    tracing::dispatcher::with_default(&capture_dispatch(&capture), || serve(dir.path(), &junk, &recorder(&calls)))?;
    assert!(calls.borrow().is_empty());
    let text = String::from_utf8(capture.bytes.lock().map_err(|_poisoned| "poisoned")?.clone())?;
    assert!(text.contains("unparsable: 1"), "{text}");
    assert!(
        !text.contains("ZZJUNK") && !text.contains('\u{1b}') && !text.contains("90, 90") && !text.contains("[90"),
        "{text}"
    );
    Ok(())
}


#[test]
fn an_unverified_chain_is_never_stored() -> TestResult {
    let dir = tempdir()?;
    let calls = Calls::default();
    let mut forged = plan(format!("{HEADER}{WEB_CHECK}"), vec![chain_of("a", &[])?], TWO_ROUNDS, &nothing);
    forged.verified = false;
    let capture = Capture::default();
    let served = tracing::dispatcher::with_default(&capture_dispatch(&capture), || serve(dir.path(), &forged, &recorder(&calls)))?;
    assert!(served.handshakes >= 1);
    assert!(calls.borrow().is_empty());
    let text = String::from_utf8(capture.bytes.lock().map_err(|_poisoned| "poisoned")?.clone())?;
    assert!(text.contains("certificate not verified"), "{text}");
    let tls = check_of(CheckKind::Tls)?;
    let leaves = Leaves::default();
    let mut unverified = outcome(vec![vec![LEAF_BYTE]], true);
    unverified.certificate_verified = Some(false);
    note_leaf(&leaves, &tls, &unverified);
    unverified.certificate_verified = None;
    note_leaf(&leaves, &tls, &unverified);
    assert!(leaves.lock().map_err(|_poisoned| "poisoned")?.is_empty());
    Ok(())
}


#[test]
fn note_leaf_keeps_only_the_leaf_of_a_successful_tls_probe_within_the_size_cap() -> TestResult {
    let tls = check_of(CheckKind::Tls)?;
    let tcp = check_of(CheckKind::Tcp)?;
    let leaves = Leaves::default();
    note_leaf(&leaves, &tcp, &outcome(vec![vec![1]], true));
    note_leaf(&leaves, &tls, &outcome(vec![vec![LEAF_BYTE]], false));
    note_leaf(&leaves, &tls, &outcome(vec![vec![0; MAX_CERT_BYTES + 1]], true));
    note_leaf(&leaves, &tls, &outcome(Vec::new(), true));
    assert!(leaves.lock().map_err(|_poisoned| "poisoned")?.is_empty());
    note_leaf(&leaves, &tls, &outcome(vec![vec![OTHER_LEAF_BYTE], vec![OTHER_LEAF_BYTE + 1]], true));
    note_leaf(&leaves, &tls, &outcome(vec![vec![LAST_LEAF_BYTE; MAX_CERT_BYTES]], true));
    let held = leaves.lock().map_err(|_poisoned| "poisoned")?.clone();
    assert_eq!(held, BTreeMap::from([("web".to_owned(), vec![LAST_LEAF_BYTE; MAX_CERT_BYTES])]));
    Ok(())
}


#[test]
fn an_unchanged_fingerprint_is_not_stored_again_and_a_changed_one_is() -> TestResult {
    let dir = tempdir()?;
    let first = chain_of("a.example", &[])?;
    let second = chain_of("b.example", &[])?;
    let calls = Calls::default();
    let chains = vec![first.clone(), first.clone(), first, second.clone(), second];
    serve(
        dir.path(),
        &plan(format!("{HEADER}{WEB_CHECK}"), chains, FIVE_ROUNDS, &nothing),
        &recorder(&calls),
    )?;
    assert_eq!(calls.borrow().len(), TWO_ROUNDS);
    assert!(first_pending(&calls, 0)?.record.subject.contains("a.example"));
    assert!(first_pending(&calls, 1)?.record.subject.contains("b.example"));
    Ok(())
}


#[test]
fn a_failing_inventory_store_is_retried_next_round_and_never_stops_the_outage_alert() -> TestResult {
    let dir = tempdir()?;
    let chain = chain_of("a.example", &[])?;
    let calls = Cell::new(0);
    let store = |pending: &[Pending], _now: i64| {
        calls.set(calls.get() + 1);
        if calls.get() <= TWO_ROUNDS {
            Err(InventoryStoreError::BadNow)
        } else {
            Ok(vec![StoreCounts::default(); pending.len()])
        }
    };
    let capture = Capture::default();
    let both = format!("{HEADER}{WEB_CHECK}{DOWN_CHECK}");
    let served = tracing::dispatcher::with_default(&capture_dispatch(&capture), || {
        serve(dir.path(), &plan(both, vec![chain], FIVE_ROUNDS, &nothing), &store)
    })?;
    assert_eq!(calls.get(), THREE_ROUNDS);
    assert!(served.alerts >= 1);
    let text = String::from_utf8(capture.bytes.lock().map_err(|_poisoned| "poisoned")?.clone())?;
    assert!(text.contains("inventory store failed"), "{text}");
    assert!(text.contains("category=\"failed\""), "{text}");
    Ok(())
}


#[test]
fn a_removed_check_forgets_its_fingerprint_and_stops_producing_records() -> TestResult {
    let dir = tempdir()?;
    let chain = chain_of("a.example", &[])?;
    let calls = Calls::default();
    let checks_path = dir.path().join("checks.yaml");
    let without = format!("{HEADER}{DOWN_CHECK}");
    let with = format!("{HEADER}{WEB_CHECK}");
    let between = |round: usize, engine: &ReloadEngine<LiveConfig>| {
        let text = if round == 1 { &without } else { &with };
        let written = fs::write(&checks_path, text);
        assert!(written.is_ok());
        reload(engine);
    };
    serve(dir.path(), &plan(with.clone(), vec![chain], FOUR_ROUNDS, &between), &recorder(&calls))?;
    assert_eq!(calls.borrow().len(), TWO_ROUNDS);
    Ok(())
}


fn stored_through_the_fake<'a>(
    fake: &'a Fake,
    scope: &'a core_pg::scope::TenantScope,
    limits: &'a StoreLimits,
    runtime: &'a tokio::runtime::Runtime,
) -> impl Fn(&[Pending], i64) -> Result<Vec<StoreCounts>, InventoryStoreError> + 'a {
    move |pending, now| runtime.block_on(store_pending(&executor(fake), scope, pending, now, limits, &|| false))
}


#[test]
fn two_tenants_storing_one_certificate_hold_two_independent_rows() -> TestResult {
    let dir = tempdir()?;
    let chain = chain_of("shared.example", &[])?;
    let fake = Fake::default();
    let runtime = tokio::runtime::Builder::new_current_thread().build()?;
    let fingerprint = leaf_sha(chain.first().ok_or("leaf")?);
    ["acme", "globex"].iter().try_for_each(|tenant| {
        let scope = tenant_scope(tenant)?;
        let store = stored_through_the_fake(&fake, &scope, &DEFAULT_LIMITS, &runtime);
        let mut run = plan(format!("{HEADER}{WEB_CHECK}"), vec![chain.clone()], 1, &nothing);
        run.tenant = tenant;
        serve(dir.path(), &run, &store).map(|_served| ())
    })?;
    let state = fake.state.lock().map_err(|_poisoned| "poisoned")?;
    assert_eq!(state.certs.len(), TWO_ROUNDS);
    assert!(state.certs.contains_key(&("acme".to_owned(), fingerprint.clone())));
    assert!(state.certs.contains_key(&("globex".to_owned(), fingerprint.clone())));
    assert!(state
        .sightings
        .contains_key(&("globex".to_owned(), fingerprint, "probe".to_owned(), "probe/paris/web".to_owned())));
    Ok(())
}


#[test]
fn a_second_service_for_one_tenant_sees_the_certificate_again_without_a_duplicate() -> TestResult {
    let dir = tempdir()?;
    let chain = chain_of("shared.example", &[])?;
    let fake = Fake::default();
    let runtime = tokio::runtime::Builder::new_current_thread().build()?;
    let scope = tenant_scope("acme")?;
    let counts: RefCell<Vec<StoreCounts>> = RefCell::new(Vec::new());
    let real = stored_through_the_fake(&fake, &scope, &DEFAULT_LIMITS, &runtime);
    let store = |pending: &[Pending], now: i64| {
        let answered = real(pending, now)?;
        counts.borrow_mut().extend(answered.iter().copied());
        Ok(answered)
    };
    (0..TWO_ROUNDS).try_for_each(|_service| {
        serve(
            dir.path(),
            &plan(format!("{HEADER}{WEB_CHECK}"), vec![chain.clone()], 1, &nothing),
            &store,
        )
        .map(|_served| ())
    })?;
    let seen: Vec<(usize, usize)> = counts.borrow().iter().map(|answer| (answer.inserted, answer.seen_again)).collect();
    assert_eq!(seen, vec![(1, 0), (0, 1)]);
    assert_eq!(fake.state.lock().map_err(|_poisoned| "poisoned")?.certs.len(), 1);
    Ok(())
}


#[test]
fn a_certificate_that_changes_every_round_fills_the_cap_and_no_further_and_other_tenants_are_unaffected() -> TestResult {
    let dir = tempdir()?;
    let chains = (0..FOUR_ROUNDS)
        .map(|turn| chain_of(&format!("c{turn}.example"), &[]))
        .collect::<Result<Vec<_>, _>>()?;
    let fake = Fake::default();
    let runtime = tokio::runtime::Builder::new_current_thread().build()?;
    let small = StoreLimits {
        max_certs: SMALL_CAP,
        max_sightings: CAP_SIGHTINGS,
    };
    let scope = tenant_scope("acme")?;
    let store = stored_through_the_fake(&fake, &scope, &small, &runtime);
    let capture = Capture::default();
    tracing::dispatcher::with_default(&capture_dispatch(&capture), || {
        serve(
            dir.path(),
            &plan(format!("{HEADER}{WEB_CHECK}"), chains.clone(), FOUR_ROUNDS, &nothing),
            &store,
        )
        .map(|_served| ())
    })?;
    let other_scope = tenant_scope("globex")?;
    let other = stored_through_the_fake(&fake, &other_scope, &small, &runtime);
    let mut globex = plan(format!("{HEADER}{WEB_CHECK}"), chains, FOUR_ROUNDS, &nothing);
    globex.tenant = "globex";
    serve(dir.path(), &globex, &other)?;
    let state = fake.state.lock().map_err(|_poisoned| "poisoned")?;
    let held = |tenant: &str| state.certs.keys().filter(|(owner, _)| owner == tenant).count();
    assert_eq!((held("acme"), held("globex")), (SMALL_CAP, SMALL_CAP));
    let text = String::from_utf8(capture.bytes.lock().map_err(|_poisoned| "poisoned")?.clone())?;
    assert!(text.contains("refused_full: 1"), "{text}");
    Ok(())
}


#[test]
fn a_hostile_subject_never_reaches_a_log_line_and_is_stored_cut() -> TestResult {
    let dir = tempdir()?;
    let marker = format!("\u{1b}[31m\u{202e}ZZMARKER{}", "A".repeat(LONG_COMMON_NAME));
    let chain = chain_of(&marker, &[])?;
    let fake = Fake::default();
    let runtime = tokio::runtime::Builder::new_current_thread().build()?;
    let scope = tenant_scope("acme")?;
    let store = stored_through_the_fake(&fake, &scope, &DEFAULT_LIMITS, &runtime);
    let capture = Capture::default();
    tracing::dispatcher::with_default(&capture_dispatch(&capture), || {
        serve(dir.path(), &plan(format!("{HEADER}{WEB_CHECK}"), vec![chain], 1, &nothing), &store).map(|_served| ())
    })?;
    let text = String::from_utf8(capture.bytes.lock().map_err(|_poisoned| "poisoned")?.clone())?;
    assert!(text.contains("inserted: 1"), "{text}");
    assert!(
        !text.contains('\u{1b}') && !text.contains('\u{202e}') && !text.contains("ZZMARKER") && !text.contains("AAAAAAAA"),
        "{text}"
    );
    let state = fake.state.lock().map_err(|_poisoned| "poisoned")?;
    let stored = state.certs.values().next().ok_or("none")?;
    assert!(stored.subject.len() < LONG_COMMON_NAME);
    Ok(())
}


#[test]
fn a_reference_is_percent_encoded_unique_and_inside_the_source_allowlist_or_refused_by_name() -> TestResult {
    let chain = chain_of("a.example", &[])?;
    let leaf = chain.first().ok_or("leaf")?;
    assert_eq!(reference_of("paris", "web"), "probe/paris/web");
    assert_eq!(reference_of("pa ris", "my site #1/\u{e9}"), "probe/pa%20ris/my%20site%20%231%2F%C3%A9");
    assert_ne!(reference_of("a", "b/c"), reference_of("a/b", "c"));
    assert_eq!(part_of("a%b"), "a%25b");
    let hostile = pending_of("a\u{1b}[31m\u{202e}\0-x", leaf, "pa ris").map_err(|_refused| "refused")?;
    assert!(source_ok(&hostile.source));
    assert!(hostile.source.reference.is_ascii());
    assert_eq!(
        pending_of(&"\u{e9}".repeat(NAME_PIECES), leaf, &" ".repeat(NAME_PIECES)),
        Err(Refusal::ReferenceTooLong)
    );
    assert_eq!(pending_of("web", &JUNK, "paris"), Err(Refusal::Unparsable));
    let long = BTreeMap::from([("\u{e9}".repeat(NAME_PIECES), leaf.clone())]);
    let capture = Capture::default();
    let (pending, counted) = tracing::dispatcher::with_default(&capture_dispatch(&capture), || {
        round_records(&long, &" ".repeat(NAME_PIECES), &Remembered::new())
    });
    let text = String::from_utf8(capture.bytes.lock().map_err(|_poisoned| "poisoned")?.clone())?;
    assert!(text.contains("inventory reference too long"), "{text}");
    assert!(text.contains("probe/%20%20"), "{text}");
    assert!(!text.contains(&"%20".repeat(NAME_PIECES)), "{text}");
    assert!(pending.is_empty());
    assert_eq!(counted.reference_too_long, 1);
    Ok(())
}


#[test]
fn a_record_the_store_refuses_is_counted_once_and_not_retried() -> TestResult {
    let chain = chain_of("bad\0name", &[])?;
    let fake = Fake::default();
    let runtime = tokio::runtime::Builder::new_current_thread().build()?;
    let scope = tenant_scope("acme")?;
    let answers: RefCell<Vec<StoreCounts>> = RefCell::new(Vec::new());
    let real = stored_through_the_fake(&fake, &scope, &DEFAULT_LIMITS, &runtime);
    let store = |pending: &[Pending], now: i64| {
        let answered = real(pending, now)?;
        answers.borrow_mut().extend(answered.iter().copied());
        Ok(answered)
    };
    let dir = tempdir()?;
    serve(
        dir.path(),
        &plan(format!("{HEADER}{WEB_CHECK}"), vec![chain], TWO_ROUNDS, &nothing),
        &store,
    )?;
    assert_eq!(answers.borrow().iter().map(|answer| answer.refused_record).collect::<Vec<_>>(), vec![1]);
    assert!(fake.state.lock().map_err(|_poisoned| "poisoned")?.certs.is_empty());
    Ok(())
}


#[test]
fn the_failure_category_is_a_fixed_word_and_only_a_client_deadline_is_unknown() -> TestResult {
    let deadline = || PgError::ClientDeadline { seconds: 1 };
    assert_eq!(inventory_category(&InventoryStoreError::Pg(deadline())), CATEGORY_UNKNOWN);
    assert_eq!(
        inventory_category(&InventoryStoreError::Lease(StoreError::Pg(deadline()))),
        CATEGORY_UNKNOWN
    );
    assert_eq!(inventory_category(&InventoryStoreError::BadNow), CATEGORY_FAILED);
    assert_eq!(inventory_category(&InventoryStoreError::Pg(PgError::InvalidTenant)), CATEGORY_FAILED);
    Ok(())
}


#[test]
fn the_round_line_is_written_only_when_something_other_than_a_skip_happened() -> TestResult {
    assert!(!log_inventory(&InventoryTotals::default()));
    assert!(!log_inventory(&InventoryTotals {
        unchanged: UNCHANGED_SKIPS,
        ..InventoryTotals::default()
    }));
    assert!(log_inventory(&InventoryTotals {
        refused_source: 1,
        ..InventoryTotals::default()
    }));
    assert!(log_inventory(&InventoryTotals {
        store_failed: 1,
        ..InventoryTotals::default()
    }));
    Ok(())
}


#[test]
fn the_first_failed_store_ends_the_stores_of_the_round() -> TestResult {
    let dir = tempdir()?;
    let chain = chain_of("a.example", &[])?;
    let two = format!("{HEADER}{WEB_CHECK}{}", WEB_CHECK.replace("web", "web2"));
    let fake = Fake {
        fail: true,
        ..Fake::default()
    };
    let runtime = tokio::runtime::Builder::new_current_thread().build()?;
    let scope = tenant_scope("acme")?;
    let store = stored_through_the_fake(&fake, &scope, &DEFAULT_LIMITS, &runtime);
    serve(dir.path(), &plan(two, vec![chain.clone()], 1, &nothing), &store)?;
    assert_eq!(fake.state.lock().map_err(|_poisoned| "poisoned")?.reads.len(), 1);
    let pending = [pending_of("web", chain.first().ok_or("leaf")?, "paris").map_err(|_refused| "refused")?];
    let answered = runtime.block_on(store_pending(&fixed(Vec::new()), &scope, &pending, 1, &DEFAULT_LIMITS, &|| false));
    assert!(matches!(answered, Err(InventoryStoreError::BadRow { column: 0 })));
    Ok(())
}


#[test]
fn a_stop_during_the_round_stores_no_inventory() -> TestResult {
    let dir = tempdir()?;
    let chain = chain_of("a.example", &[])?;
    let calls = Calls::default();
    let mut stopping = plan(format!("{HEADER}{WEB_CHECK}"), vec![chain], TWO_ROUNDS, &nothing);
    stopping.stop_in_round = true;
    let served = serve(dir.path(), &stopping, &recorder(&calls))?;
    assert_eq!(served.handshakes, 1);
    assert!(calls.borrow().is_empty());
    Ok(())
}


#[test]
fn an_expired_leaf_is_stored_with_its_real_dates() -> TestResult {
    let dir = tempdir()?;
    let chain = chain_valid("old.example", &[], Some((EXPIRED_FROM, EXPIRED_UNTIL)))?;
    let calls = Calls::default();
    serve(
        dir.path(),
        &plan(format!("{HEADER}{WEB_CHECK}"), vec![chain], TWO_ROUNDS, &nothing),
        &recorder(&calls),
    )?;
    assert_eq!(first_pending(&calls, 0)?.record.not_after, EXPIRED_UNTIL_SECONDS);
    assert_eq!(first_pending(&calls, 0)?.record.not_before, EXPIRED_FROM_SECONDS);
    assert!(first_pending(&calls, 0)?.record.not_after < i64::try_from(WALL_NANOS / NANOS_PER_SECOND)?);
    Ok(())
}


#[test]
fn a_stop_set_by_the_first_inventory_statement_runs_no_second_one() -> TestResult {
    let chain = chain_of("a.example", &[])?;
    let leaf = chain.first().ok_or("leaf")?;
    let pending = [
        pending_of("web", leaf, "paris").map_err(|_refused| "refused")?,
        pending_of("web2", leaf, "paris").map_err(|_refused| "refused")?,
    ];
    let fake = Fake::default();
    let runtime = tokio::runtime::Builder::new_current_thread().build()?;
    let scope = tenant_scope("acme")?;
    let stopped = || fake.state.lock().map(|state| !state.reads.is_empty()).unwrap_or(true);
    let answered = runtime.block_on(store_pending(&executor(&fake), &scope, &pending, 1, &DEFAULT_LIMITS, &stopped))?;
    assert_eq!(answered.len(), 1);
    assert_eq!(fake.state.lock().map_err(|_poisoned| "poisoned")?.reads.len(), 1);
    Ok(())
}


#[test]
fn leaves_not_stored_because_of_a_stop_are_counted_and_not_remembered() -> TestResult {
    let chain = chain_of("a.example", &[])?;
    let leaf = chain.first().ok_or("leaf")?;
    let pending = [
        pending_of("web", leaf, "paris").map_err(|_refused| "refused")?,
        pending_of("web2", leaf, "paris").map_err(|_refused| "refused")?,
    ];
    let mut remembered = Remembered::new();
    let store = |_pending: &[Pending], _now: i64| Ok(vec![StoreCounts::default()]);
    let totals = store_round(&pending, InventoryTotals::default(), &mut remembered, &store, 1);
    assert_eq!(totals.stopped, 1);
    assert_eq!(remembered.len(), 1);
    assert!(log_inventory(&totals));
    Ok(())
}
