//! `GET /health/database`: whether the platform reaches its database, asked at most once per `QUERY_INTERVAL` whoever calls.


use crate::permits::HEALTH_CONNECTIONS;
use crate::types::{HealthLedger, HealthProbeFn};
use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use core_api::model::HealthReply;
use core_api::routes::{route_key, HEALTH_STATUS, PUBLIC_RULE};
use core_api::types::AccessTable;
use core_config::reload::{current_config, ReloadEngine};
use core_pg::connect::{connect_with_driver, name_join_error};
use core_pg::error::{reduce, PgError, TlsClass};
use core_pg::settings::PgSettings;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tokio::sync::{watch, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinHandle;
use tokio::time::{timeout, Instant};
use utoipa::openapi::OpenApi as OpenApiDocument;
use utoipa::OpenApi;


pub const DATABASE_HEALTH_PATH: &str = "/health/database";


/// What `GET /health/database` answers with a 503.
pub const DATABASE_FAILED_STATUS: &str = "database";


/// The least time between two query starts, whatever the first one gave.
pub const QUERY_INTERVAL: Duration = Duration::from_secs(10);


/// An answer whose query started longer ago is never given.
pub const MAX_ANSWER_AGE: Duration = Duration::from_secs(20);


/// The whole query: connection, statement and close.
pub const QUERY_DEADLINE: Duration = Duration::from_secs(3);


pub const PROBE_SQL: &str = "SELECT 1";


pub const CAUSE_DEADLINE: &str = "no answer in time";


pub const CAUSE_CERTIFICATE: &str = "certificate refused";


pub const CAUSE_TLS: &str = "TLS refused";


pub const CAUSE_UNREACHABLE: &str = "unreachable";


pub const CAUSE_FILES: &str = "password or CA file refused";


#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Answer {
    pub reached: bool,
    pub asked_at: Instant,
}


/// The last query start, the last answer, and the result of the last query for those who wait.
#[derive(Debug)]
pub struct Ledger {
    pub started: Option<Instant>,
    pub answer: Option<Answer>,
    pub outcome: watch::Receiver<Option<bool>>,
}


#[derive(Clone)]
pub struct DatabaseHealth {
    pub permits: Arc<Semaphore>,
    pub ledger: HealthLedger,
    pub probe: HealthProbeFn,
}


/// What a request gets: an answer already known, or the result of the running query.
#[derive(Debug)]
pub enum Step {
    Give(bool),
    Wait(watch::Receiver<Option<bool>>),
}


/// Ends the connection's task when dropped, so a query cut by its deadline leaves no connection behind.
pub struct HeldDriver(pub JoinHandle<()>);


impl Drop for HeldDriver {
    fn drop(&mut self) {
        self.0.abort();
    }
}


#[derive(OpenApi)]
#[openapi(paths(database_health_endpoint), components(schemas(HealthReply)))]
pub struct DatabaseHealthDoc;


pub fn database_health(probe: HealthProbeFn) -> DatabaseHealth {
    let (_ended, outcome) = watch::channel(None);
    DatabaseHealth {
        permits: Arc::new(Semaphore::new(HEALTH_CONNECTIONS)),
        ledger: Arc::new(Mutex::new(Ledger {
            started: None,
            answer: None,
            outcome,
        })),
        probe,
    }
}


/// The fixed words of a failure: never a file name, an address or the server's text.
pub fn cause_of(error: &PgError) -> &'static str {
    match error {
        PgError::ConnectTimeout { .. } => CAUSE_DEADLINE,
        PgError::Handshake(TlsClass::Certificate) => CAUSE_CERTIFICATE,
        PgError::Handshake(_) => CAUSE_TLS,
        PgError::Server { class, .. } => class,
        PgError::Client(_) | PgError::ConnectTask => CAUSE_UNREACHABLE,
        _ => CAUSE_FILES,
    }
}


/// One new connection with the settings in force, one statement, then the close: over only once the connection is closed.
pub async fn ask_database(engine: Arc<ReloadEngine<PgSettings>>) -> Result<(), PgError> {
    let settings = current_config(&engine);
    let (client, driver) = connect_with_driver(&settings).await?;
    let mut held = HeldDriver(driver);
    client.batch_execute(PROBE_SQL).await.map_err(reduce)?;
    drop(client);
    (&mut held.0).await.map_err(name_join_error)
}


pub fn pg_probe(engine: Arc<ReloadEngine<PgSettings>>) -> HealthProbeFn {
    Arc::new(move || {
        let asked = Arc::clone(&engine);
        Box::pin(async move { ask_database(asked).await.map_err(|error| cause_of(&error)) })
    })
}


/// One line per change of state; the first answer counts as one only when it is bad.
pub fn note_change(result: Result<(), &'static str>) {
    match result {
        Ok(()) => tracing::info!("the database answers again"),
        Err(cause) => tracing::error!(cause, "the database does not answer"),
    }
}


/// The query in its own task: the answer is stored before the turn (`permit`) is given back.
pub async fn run_query(health: DatabaseHealth, permit: OwnedSemaphorePermit, asked_at: Instant, outcome: watch::Sender<Option<bool>>) {
    let result = timeout(QUERY_DEADLINE, (health.probe)()).await.unwrap_or(Err(CAUSE_DEADLINE));
    let reached = result.is_ok();
    let previous = health
        .ledger
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .answer
        .replace(Answer { reached, asked_at });
    if previous.is_none_or(|answer| answer.reached) != reached {
        note_change(result);
    }
    outcome.send_replace(Some(reached));
    drop(permit);
}


/// Decides under one lock and never waits, so a client that leaves cuts nothing: the start is noted before the query runs.
pub fn next_step(health: &DatabaseHealth) -> Step {
    let mut ledger = health.ledger.lock().unwrap_or_else(PoisonError::into_inner);
    let now = Instant::now();
    let due = ledger.started.is_none_or(|at| now.duration_since(at) >= QUERY_INTERVAL);
    let turn = due.then(|| Arc::clone(&health.permits).try_acquire_owned());
    let fresh = ledger.answer.filter(|answer| now.duration_since(answer.asked_at) <= MAX_ANSWER_AGE);
    match (turn, fresh) {
        (Some(Ok(permit)), _) => {
            let (sender, receiver) = watch::channel(None);
            ledger.started = Some(now);
            ledger.outcome = receiver.clone();
            tokio::spawn(run_query(health.clone(), permit, now, sender));
            Step::Wait(receiver)
        }
        (_, Some(answer)) => Step::Give(answer.reached),
        (_, None) => Step::Wait(ledger.outcome.clone()),
    }
}


/// A query that ended without a result, by a panic, is a bad answer.
pub async fn database_reached(health: &DatabaseHealth) -> bool {
    match next_step(health) {
        Step::Give(reached) => reached,
        Step::Wait(mut outcome) => outcome.wait_for(Option::is_some).await.is_ok_and(|reached| *reached == Some(true)),
    }
}


#[utoipa::path(
    get,
    path = "/health/database",
    responses(
        (status = 200, description = "The database answered a query started at most 20 seconds ago", body = HealthReply),
        (status = 503, description = "The database did not answer", body = HealthReply)
    )
)]
pub async fn database_health_endpoint(State(health): State<DatabaseHealth>) -> (StatusCode, Json<HealthReply>) {
    let (code, status) = if database_reached(&health).await {
        (StatusCode::OK, HEALTH_STATUS)
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, DATABASE_FAILED_STATUS)
    };
    (code, Json(HealthReply { status: status.to_owned() }))
}


pub fn database_health_router<RouterState: Clone + Send + Sync + 'static>(health: DatabaseHealth) -> Router<RouterState> {
    Router::new()
        .route(DATABASE_HEALTH_PATH, get(database_health_endpoint))
        .with_state(health)
}


pub fn database_health_access() -> AccessTable {
    [(route_key("GET", DATABASE_HEALTH_PATH), PUBLIC_RULE)].into_iter().collect()
}


pub fn database_health_document() -> OpenApiDocument {
    DatabaseHealthDoc::openapi()
}
