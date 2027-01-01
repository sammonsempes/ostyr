use crate::binary::{act_then_interrupt, fake_with, write_site};
use crate::fixture::{body_json, call, config_in, fixture, login, module_text, seed_accounts, ANALYST};
use crate::permits::{capture, text_of};
use crate::types::{Scripted, TestError, TestResult};
use axum::body::{to_bytes, Body};
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::Router;
use core_api::model::Requirement;
use core_api::routes::build_router;
use core_api::server::new_listener;
use core_api::state::{build_state_from_files, RATE_MAX_REQUESTS};
use core_api::types::SharedState;
use core_config::reload::ReloadEngine;
use core_pg::error::{PgError, TlsClass};
use core_pg::settings::PgSettings;
use pg_fake::certs::{loopback, make_pki};
use pg_fake::fake::{Fake, Reply};
use platform::database_health::{
    ask_database, cause_of, database_health, database_health_access, database_health_document, database_health_endpoint, database_health_router,
    database_reached, pg_probe, DatabaseHealth, CAUSE_CERTIFICATE, CAUSE_DEADLINE, CAUSE_FILES, CAUSE_TLS, CAUSE_UNREACHABLE, DATABASE_HEALTH_PATH,
    PROBE_SQL,
};
use platform::merge::{module_parts, Runtimes, ACTOR};
use platform::model::Module;
use rcgen::SanType;
use std::fs;
use std::future::{ready, Future};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::os::unix::fs::PermissionsExt;
use std::panic::resume_unwind;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::channel as gate_channel;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tempfile::{tempdir, TempDir};
use tokio::io::{copy, split};
use tokio::net::{TcpListener, TcpStream as AsyncStream};
use tokio::sync::{oneshot, Semaphore};
use tokio::task::{spawn_blocking, yield_now, JoinHandle};
use tokio::time::{advance, sleep, timeout, Instant};


const GOOD: &str = r#"{"status":"ok"}"#;


const BAD: &str = r#"{"status":"database"}"#;


const REFUSED: &str = "scripted refusal";


const MANY: usize = 1_000;


const CROWD: usize = 50;


const OPEN_GATE: usize = 100_000;


const INTERVAL: Duration = Duration::from_secs(10);


const OLDEST: Duration = Duration::from_secs(20);


const DEADLINE: Duration = Duration::from_secs(3);


const ONE_MILLISECOND: Duration = Duration::from_millis(1);


const TWO_HOURS: Duration = Duration::from_secs(7_200);


const HANG_GUARD: Duration = Duration::from_secs(60);


const SECOND: usize = 2;


const TURNS: usize = 20;


const POLLS: usize = 50;


const POLL_PAUSE: Duration = Duration::from_millis(10);


const CHANGES: usize = 10;


const BODY_LIMIT: usize = 1_024;


const PG_PASSWORD: &str = "p";


const OWNER_ONLY: u32 = 0o600;


const CLOSED_PORT: u16 = 1;


const FULL_SERVER: &str = "53300";


const REQUEST: &str = "GET /health/database HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";


struct Bench {
    health: DatabaseHealth,
    starts: Arc<AtomicUsize>,
    gate: Arc<Semaphore>,
    script: Scripted,
}


/// The injected query counts its start, waits for a place at `gate`, then answers what the script holds.
fn bench(places: usize) -> Bench {
    let starts = Arc::new(AtomicUsize::new(0));
    let gate = Arc::new(Semaphore::new(places));
    let script: Scripted = Arc::new(Mutex::new(Ok(())));
    let (counted, door, answers) = (Arc::clone(&starts), Arc::clone(&gate), Arc::clone(&script));
    let health = database_health(Arc::new(move || {
        counted.fetch_add(1, Ordering::SeqCst);
        let (entry, said) = (Arc::clone(&door), Arc::clone(&answers));
        Box::pin(async move {
            entry.acquire().await.map_err(|_closed| "gate closed")?.forget();
            *said.lock().unwrap_or_else(PoisonError::into_inner)
        })
    }));
    Bench {
        health,
        starts,
        gate,
        script,
    }
}


fn say(bench: &Bench, answer: Result<(), &'static str>) {
    *bench.script.lock().unwrap_or_else(PoisonError::into_inner) = answer;
}


fn starts(bench: &Bench) -> usize {
    bench.starts.load(Ordering::SeqCst)
}


async fn ask(health: DatabaseHealth) -> Result<(u16, String), TestError> {
    let response = database_health_endpoint(State(health)).await.into_response();
    let status = response.status().as_u16();
    Ok((status, String::from_utf8(to_bytes(response.into_body(), BODY_LIMIT).await?.to_vec())?))
}


fn good() -> (u16, String) {
    (StatusCode::OK.as_u16(), GOOD.to_owned())
}


fn bad() -> (u16, String) {
    (StatusCode::SERVICE_UNAVAILABLE.as_u16(), BAD.to_owned())
}


/// The value of a future that is ready at its first poll.
async fn at_once<Value>(asked: impl Future<Output = Value>) -> Option<Value> {
    tokio::select! {
        biased;
        value = asked => Some(value),
        () = ready(()) => None,
    }
}


/// Lets the spawned query run as far as it can, without letting the paused clock move.
async fn settle() {
    for _ in 0..TURNS {
        yield_now().await;
    }
}


#[tokio::test(start_paused = true)]
async fn a_good_a_refused_and_a_late_query_give_the_two_answers() -> TestResult {
    let sound = bench(OPEN_GATE);
    assert_eq!(ask(sound.health.clone()).await?, good());
    let refused = bench(OPEN_GATE);
    say(&refused, Err(REFUSED));
    assert_eq!(ask(refused.health.clone()).await?, bad());
    let late = bench(0);
    let asked_at = Instant::now();
    assert_eq!(ask(late.health.clone()).await?, bad());
    assert_eq!(asked_at.elapsed().as_secs(), DEADLINE.as_secs());
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_thousand_requests_start_one_query_and_the_second_starts_at_ten_seconds() -> TestResult {
    for (answer, expected) in [(Ok(()), good()), (Err(REFUSED), bad())] {
        let bench = bench(OPEN_GATE);
        say(&bench, answer);
        for _ in 0..MANY {
            assert_eq!(ask(bench.health.clone()).await?, expected);
        }
        advance(INTERVAL - ONE_MILLISECOND).await;
        assert_eq!(ask(bench.health.clone()).await?, expected);
        assert_eq!(starts(&bench), 1);
        advance(ONE_MILLISECOND).await;
        assert_eq!(ask(bench.health.clone()).await?, expected);
        assert_eq!(starts(&bench), SECOND);
    }
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn the_ten_seconds_count_from_the_start_of_a_query_that_failed_late() -> TestResult {
    let bench = bench(0);
    assert_eq!(ask(bench.health.clone()).await?, bad());
    advance(INTERVAL - DEADLINE - (ONE_MILLISECOND + ONE_MILLISECOND)).await;
    assert_eq!(ask(bench.health.clone()).await?, bad());
    assert_eq!(starts(&bench), 1);
    advance(ONE_MILLISECOND + ONE_MILLISECOND).await;
    bench.gate.add_permits(1);
    assert_eq!(ask(bench.health.clone()).await?, good());
    assert_eq!(starts(&bench), SECOND);
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_crowd_during_a_query_gets_the_last_state_and_the_starter_the_new_one() -> TestResult {
    let bench = bench(1);
    assert_eq!(ask(bench.health.clone()).await?, good());
    advance(INTERVAL).await;
    say(&bench, Err(REFUSED));
    let mut starter = Box::pin(ask(bench.health.clone()));
    assert!(at_once(&mut starter).await.is_none());
    settle().await;
    for _ in 0..CROWD {
        assert_eq!(at_once(ask(bench.health.clone())).await.ok_or("made to wait")??, good());
    }
    assert_eq!(starts(&bench), SECOND);
    bench.gate.add_permits(1);
    assert_eq!(starter.await?, bad());
    assert_eq!(at_once(ask(bench.health.clone())).await.ok_or("made to wait")??, bad());
    assert_eq!(starts(&bench), SECOND);
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn the_first_requests_wait_for_the_first_answer() -> TestResult {
    let bench = bench(0);
    let mut first = Box::pin(ask(bench.health.clone()));
    let mut second = Box::pin(ask(bench.health.clone()));
    assert!(at_once(&mut first).await.is_none());
    assert!(at_once(&mut second).await.is_none());
    settle().await;
    bench.gate.add_permits(1);
    assert_eq!((first.await?, second.await?), (good(), good()));
    assert_eq!(starts(&bench), 1);
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn an_old_ok_is_never_given() -> TestResult {
    for (age, waits) in [(OLDEST, false), (OLDEST + ONE_MILLISECOND, true), (TWO_HOURS, true)] {
        let bench = bench(1);
        assert_eq!(ask(bench.health.clone()).await?, good());
        advance(age).await;
        say(&bench, Err(REFUSED));
        let mut starter = Box::pin(ask(bench.health.clone()));
        let mut other = Box::pin(ask(bench.health.clone()));
        assert!(at_once(&mut starter).await.is_none());
        let early = at_once(&mut other).await.transpose()?;
        assert_eq!(early, (!waits).then(good), "{age:?}");
        settle().await;
        bench.gate.add_permits(1);
        assert_eq!(starter.await?, bad());
        if waits {
            assert_eq!(other.await?, bad());
        }
        assert_eq!(starts(&bench), SECOND);
    }
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn fifty_clients_that_leave_at_once_start_one_query_and_the_next_is_served() -> TestResult {
    let bench = bench(0);
    let router: Router = database_health_router(bench.health.clone());
    for _ in 0..CROWD {
        let left = at_once(call(&router, "GET", DATABASE_HEALTH_PATH, None, Body::empty())).await;
        assert!(left.is_none());
        settle().await;
    }
    assert_eq!(starts(&bench), 1);
    assert_eq!(bench.health.permits.available_permits(), 0);
    bench.gate.add_permits(1);
    settle().await;
    assert_eq!(bench.health.permits.available_permits(), 1);
    assert_eq!(at_once(ask(bench.health.clone())).await.ok_or("made to wait")??, good());
    assert_eq!(starts(&bench), 1);
    advance(INTERVAL).await;
    bench.gate.add_permits(1);
    assert_eq!(ask(bench.health.clone()).await?, good());
    assert_eq!(starts(&bench), SECOND);
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn no_second_query_starts_while_one_holds_the_turn() -> TestResult {
    let bench = bench(OPEN_GATE);
    assert_eq!(ask(bench.health.clone()).await?, good());
    settle().await;
    let held = Arc::clone(&bench.health.permits).try_acquire_owned()?;
    assert!(Arc::clone(&bench.health.permits).try_acquire_owned().is_err());
    advance(INTERVAL).await;
    assert_eq!(ask(bench.health.clone()).await?, good());
    assert_eq!(starts(&bench), 1);
    drop(held);
    assert_eq!(ask(bench.health.clone()).await?, good());
    assert_eq!(starts(&bench), SECOND);
    Ok(())
}


/// The ledger is held while the query ends: correct code keeps its turn for as long as it waits, whatever the speed of the host.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_turn_is_given_back_only_once_the_answer_is_stored() -> TestResult {
    let bench = bench(0);
    let waiting = database_reached_apart(&bench);
    for _ in 0..POLLS {
        if starts(&bench) == 0 {
            sleep(POLL_PAUSE).await;
        }
    }
    assert_eq!(free_while_the_ledger_is_held(&bench)?, (false, false));
    assert!(waiting.await?);
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_query_that_panics_is_bad_and_gives_its_turn_back() -> TestResult {
    let calls = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&calls);
    let health = database_health(Arc::new(move || {
        let first = counted.fetch_add(1, Ordering::SeqCst) == 0;
        Box::pin(async move {
            if first {
                resume_unwind(Box::new("scripted"));
            }
            Ok(())
        })
    }));
    assert_eq!(ask(health.clone()).await?, bad());
    assert_eq!(ask(health.clone()).await?, bad());
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    advance(INTERVAL).await;
    assert_eq!(ask(health).await?, good());
    Ok(())
}


/// Lets the query end while the ledger is held: whether its turn came back, and whether an answer was there.
fn free_while_the_ledger_is_held(bench: &Bench) -> Result<(bool, bool), TestError> {
    let ledger = bench.health.ledger.lock().map_err(|_poisoned| "poisoned")?;
    bench.gate.add_permits(1);
    let free = (0..POLLS).any(|_| {
        std::thread::sleep(POLL_PAUSE);
        bench.health.permits.available_permits() > 0
    });
    Ok((free, ledger.answer.is_some()))
}


fn database_reached_apart(bench: &Bench) -> JoinHandle<bool> {
    let health = bench.health.clone();
    tokio::spawn(async move { database_reached(&health).await })
}


async fn lines_of(script: &[Result<(), &'static str>]) -> Result<Vec<String>, TestError> {
    let (guard, buffer) = capture();
    let bench = bench(OPEN_GATE);
    for answer in script {
        say(&bench, *answer);
        assert_eq!(ask(bench.health.clone()).await?, if answer.is_ok() { good() } else { bad() });
        advance(INTERVAL).await;
    }
    assert_eq!(starts(&bench), script.len());
    drop(guard);
    Ok(text_of(&buffer)?.lines().map(str::to_owned).collect())
}


#[tokio::test(start_paused = true)]
async fn each_change_of_state_is_one_line_and_the_same_answer_none() -> TestResult {
    let twice: Vec<_> = (0..=CHANGES)
        .map(|index| if index.is_multiple_of(SECOND) { Ok(()) } else { Err(REFUSED) })
        .flat_map(|answer| [answer, answer])
        .collect();
    let lines = lines_of(&twice).await?;
    assert_eq!(lines.len(), CHANGES, "{lines:?}");
    for (index, line) in lines.iter().enumerate() {
        let down = index.is_multiple_of(SECOND);
        assert_eq!(line.contains("the database does not answer"), down, "{line}");
        assert_eq!(line.contains(REFUSED), down, "{line}");
        assert_eq!(line.contains("the database answers again"), !down, "{line}");
    }
    assert_eq!(lines_of(&[Err(REFUSED), Err("another cause")]).await?.len(), 1);
    assert_eq!(lines_of(&[Ok(())]).await?.len(), 0);
    Ok(())
}


#[test]
fn a_failure_is_named_in_fixed_words() -> TestResult {
    let secret = "/run/secret-path";
    let server = PgError::Server {
        code: FULL_SERVER.to_owned(),
        class: "insufficient resources",
    };
    let cases = [
        (PgError::ConnectTimeout { seconds: 1 }, CAUSE_DEADLINE),
        (PgError::Handshake(TlsClass::Certificate), CAUSE_CERTIFICATE),
        (PgError::Handshake(TlsClass::Alert), CAUSE_TLS),
        (server, "insufficient resources"),
        (PgError::ConnectTask, CAUSE_UNREACHABLE),
        (PgError::EmptyPassword { file: secret.to_owned() }, CAUSE_FILES),
    ];
    for (error, cause) in cases {
        assert_eq!(cause_of(&error), cause);
    }
    Ok(())
}


fn write_pg(dir: &Path, port: u16, ca_pem: &str) -> TestResult {
    let password = dir.join("pg.pass");
    fs::write(&password, PG_PASSWORD)?;
    fs::set_permissions(&password, fs::Permissions::from_mode(OWNER_ONLY))?;
    fs::write(dir.join("ca.pem"), ca_pem)?;
    fs::write(
        dir.join("pg.yaml"),
        format!(
            "host: 127.0.0.1\nport: {port}\ndatabase: ostyr\nuser: ostyr\nconnect_timeout_secs: 60\npassword_file: {}\nca_file: {}\n",
            password.display(),
            dir.join("ca.pem").display()
        ),
    )?;
    fs::write(dir.join("platform.yaml"), module_text("alerts", &dir.join("pg.yaml")))?;
    Ok(())
}


fn engine_at(port: u16, ca_pem: &str) -> Result<(TempDir, Arc<ReloadEngine<PgSettings>>), TestError> {
    let dir = tempdir()?;
    write_pg(dir.path(), port, ca_pem)?;
    let (opened, _pg) = alerts::settings::open_pg_engine_as(&dir.path().join("platform.yaml"), new_listener(), ACTOR)?;
    Ok((dir, Arc::new(opened)))
}


async fn fake_probe(reply: Reply) -> Result<(Fake, String), TestError> {
    fake_with(Arc::new(move |sql| if sql == PROBE_SQL { reply.clone() } else { Reply::Done })).await
}


#[tokio::test]
async fn the_real_query_tells_a_server_that_answers_from_each_failure() -> TestResult {
    let (sound, ca) = fake_probe(Reply::Rows(vec![vec!["1".to_owned()]])).await?;
    let (_sound_dir, engine) = engine_at(sound.port, &ca)?;
    assert_eq!(pg_probe(engine)().await, Ok(()));
    let (full, full_ca) = fake_probe(Reply::Error(FULL_SERVER)).await?;
    let (_full_dir, full_engine) = engine_at(full.port, &full_ca)?;
    assert_eq!(pg_probe(full_engine)().await, Err("insufficient resources"));
    let (cut, cut_ca) = fake_probe(Reply::Drop).await?;
    let (_cut_dir, cut_engine) = engine_at(cut.port, &cut_ca)?;
    assert_eq!(pg_probe(cut_engine)().await, Err(CAUSE_UNREACHABLE));
    let (_closed_dir, closed) = engine_at(CLOSED_PORT, &ca)?;
    assert_eq!(pg_probe(closed)().await, Err(CAUSE_UNREACHABLE));
    let foreign = make_pki(SanType::IpAddress(loopback()))?.ca_pem;
    let (_foreign_dir, distrusting) = engine_at(sound.port, &foreign)?;
    assert_eq!(pg_probe(distrusting)().await, Err(CAUSE_CERTIFICATE));
    let (gone_dir, gone) = engine_at(sound.port, &ca)?;
    fs::remove_file(gone_dir.path().join("pg.pass"))?;
    assert_eq!(pg_probe(gone)().await, Err(CAUSE_FILES));
    Ok(())
}


#[tokio::test]
async fn each_query_opens_its_own_connection() -> TestResult {
    let (mut sound, ca) = fake_probe(Reply::Done).await?;
    let (_dir, engine) = engine_at(sound.port, &ca)?;
    let probe = pg_probe(engine);
    assert_eq!((probe().await, probe().await), (Ok(()), Ok(())));
    assert!(sound.passwords.try_recv().is_ok());
    assert!(sound.passwords.try_recv().is_ok());
    Ok(())
}


/// Forwards one connection to `port` and tells when the client side has closed it.
async fn watched(port: u16) -> Result<(u16, oneshot::Receiver<()>), TestError> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let (closed, seen) = oneshot::channel();
    tokio::spawn(async move {
        let (client, _peer) = listener.accept().await?;
        let server = AsyncStream::connect(("127.0.0.1", port)).await?;
        let (mut from_client, mut to_client) = split(client);
        let (mut from_server, mut to_server) = split(server);
        tokio::spawn(async move { copy(&mut from_server, &mut to_client).await });
        let ended = copy(&mut from_client, &mut to_server).await;
        closed.send(()).map_err(|()| std::io::Error::other("nobody watches"))?;
        ended
    });
    Ok((address.port(), seen))
}


#[tokio::test]
async fn a_query_cut_by_its_deadline_closes_its_connection() -> TestResult {
    let (mut frozen, ca) = fake_probe(Reply::Hang).await?;
    let (port, closed) = watched(frozen.port).await?;
    let (_dir, engine) = engine_at(port, &ca)?;
    let asked = tokio::spawn(ask_database(engine));
    assert_eq!(timeout(HANG_GUARD, frozen.statements.recv()).await?.ok_or("no statement")?, PROBE_SQL);
    asked.abort();
    timeout(HANG_GUARD, closed).await??;
    Ok(())
}


struct Site {
    _dir: TempDir,
    router: Router,
    state: SharedState,
}


/// The production router over a real client, with no place left in the module's own pool.
fn site(port: u16, ca_pem: &str) -> Result<Site, TestError> {
    let (dir, engine) = engine_at(port, ca_pem)?;
    let config = config_in(&dir)?;
    seed_accounts(&config)?;
    let permits = vec![(Module::Alerts, Arc::new(Semaphore::new(0)))];
    let (extra, access, documents) = module_parts(&[Module::Alerts], &engine, &permits, Runtimes::default())?;
    let state: SharedState = Arc::new(build_state_from_files(&config, access, documents)?);
    Ok(Site {
        _dir: dir,
        router: build_router(Arc::clone(&state), extra),
        state,
    })
}


async fn body_of(router: &Router, path: &str) -> Result<(u16, String), TestError> {
    let response = call(router, "GET", path, None, Body::empty()).await?;
    let status = response.status().as_u16();
    Ok((status, String::from_utf8(to_bytes(response.into_body(), BODY_LIMIT).await?.to_vec())?))
}


/// A blocking task held for the whole test keeps the paused clock still, so no deadline depends on the speed of the host.
#[tokio::test(start_paused = true)]
async fn the_production_router_answers_a_stranger_without_a_module_permit_nor_an_audit_line() -> TestResult {
    let (release, held) = gate_channel::<()>();
    let still = spawn_blocking(move || held.recv());
    let (mut sound, ca) = fake_probe(Reply::Done).await?;
    let up = site(sound.port, &ca)?;
    assert_eq!(body_of(&up.router, DATABASE_HEALTH_PATH).await?, good());
    assert_eq!(sound.statements.try_recv()?, PROBE_SQL);
    let (full, full_ca) = fake_probe(Reply::Error(FULL_SERVER)).await?;
    let down = site(full.port, &full_ca)?;
    assert_eq!(body_of(&down.router, DATABASE_HEALTH_PATH).await?, bad());
    assert_eq!(body_of(&down.router, "/health").await?, good());
    for held_site in [&up, &down] {
        assert_eq!(fs::read_to_string(held_site._dir.path().join("audit.log"))?, "");
        let rule = held_site.state.access.get("GET /health/database").ok_or("no rule")?;
        assert_eq!((&rule.requirement, rule.sensitive), (&Requirement::Public, false));
    }
    release.send(())?;
    still.await??;
    Ok(())
}


#[tokio::test]
async fn the_route_is_under_the_request_limit_and_answers_get_only() -> TestResult {
    let fx = fixture("alerts")?;
    for method in ["HEAD", "POST", "PUT", "DELETE"] {
        let denied = call(&fx.router, method, DATABASE_HEALTH_PATH, None, Body::empty()).await?;
        assert_eq!(denied.status(), StatusCode::UNAUTHORIZED, "{method}");
    }
    let limited = fixture("alerts")?;
    for _ in 0..RATE_MAX_REQUESTS {
        assert_eq!(body_of(&limited.router, DATABASE_HEALTH_PATH).await?, bad());
    }
    assert_eq!(
        body_of(&limited.router, DATABASE_HEALTH_PATH).await?.0,
        StatusCode::TOO_MANY_REQUESTS.as_u16()
    );
    assert_eq!(body_of(&limited.router, "/health").await?, good());
    Ok(())
}


#[tokio::test]
async fn the_document_and_the_access_table_name_the_route() -> TestResult {
    assert_eq!(database_health_access().keys().collect::<Vec<_>>(), ["GET /health/database"]);
    assert!(database_health_document().paths.paths.contains_key(DATABASE_HEALTH_PATH));
    let fx = fixture("alerts")?;
    let token = login(&fx.router, ANALYST).await?;
    let document = body_json(call(&fx.router, "GET", "/openapi.json", Some(&token), Body::empty()).await?).await?;
    assert!(document
        .get("paths")
        .and_then(|paths| paths.get(DATABASE_HEALTH_PATH))
        .and_then(|route| route.get("get"))
        .is_some());
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn the_served_binary_says_that_its_database_does_not_answer() -> TestResult {
    let dir = tempdir()?;
    let (fake, ca_pem) = fake_probe(Reply::Error(FULL_SERVER)).await?;
    let module_file = write_site(dir.path(), fake.port, &ca_pem, "alerts", "")?;
    spawn_blocking(move || {
        act_then_interrupt(&module_file, &|address| {
            let mut stream = TcpStream::connect(address)?;
            stream.write_all(REQUEST.as_bytes())?;
            let mut reply = String::new();
            stream.read_to_string(&mut reply)?;
            assert!(reply.starts_with("HTTP/1.1 503") && reply.ends_with(BAD), "{reply}");
            Ok(())
        })
        .map_err(|error| error.to_string())
    })
    .await??;
    Ok(())
}
