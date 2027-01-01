//! Live proof driver: `module_api` plus `GET /terminal/ws`, which checks its caller again every 5 s, and `GET /terminal/burst`, 64 checks at once.

use axum::extract::{ConnectInfo, State};
use axum::routing::get;
use axum::{Extension, Router};
use core_api::config::DEFAULT_LOG_LEVEL;
use core_api::example::{example_access, example_document, example_router, PING_PERMISSION};
use core_api::idp_check::{recheck_held, Held, HeldRequest};
use core_api::logging::reloadable_dispatch;
use core_api::model::{Authenticated, ClientSource, RequestId, Requirement, Rule};
use core_api::server::{new_listener, run_module};
use core_api::types::{AccessTable, SharedState};
use std::collections::BTreeMap;
use std::io::{stderr, stdout, Write};
use std::net::SocketAddr;
use std::process::ExitCode;
use std::time::{Duration, Instant};
use tokio::task::JoinSet;
use tracing_subscriber::fmt::writer::BoxMakeWriter;
use tracing_subscriber::util::SubscriberInitExt;


const TERMINAL_ROUTE: &str = "GET /terminal/ws";


const BURST_ROUTE: &str = "GET /terminal/burst";


const CHECK_SECONDS: u64 = 5;


const MAX_CHECKS: u32 = 1_000;


const DEFERRED_LIMIT: u32 = 3;


const BURST: usize = 64;


fn held_request(session: Authenticated, peer: SocketAddr, id: RequestId) -> HeldRequest {
    HeldRequest {
        route: TERMINAL_ROUTE.to_owned(),
        bearer: session.token,
        source: ClientSource {
            address: peer,
            forwarded_by: None,
        },
        request_id: id.0,
        user: session.user,
    }
}


async fn watch(app: SharedState, held: HeldRequest) {
    let opened = Instant::now();
    let (mut ended, mut deferred, mut checks) = (false, 0, 0);
    while !ended && checks < MAX_CHECKS {
        tokio::time::sleep(Duration::from_secs(CHECK_SECONDS)).await;
        let outcome = recheck_held(&app, held.clone()).await;
        checks += 1;
        deferred = if outcome == Held::Deferred { deferred + 1 } else { 0 };
        ended = matches!(outcome, Held::Ended(_)) || deferred == DEFERRED_LIMIT;
        let (user, seconds) = (&held.user, opened.elapsed().as_secs());
        tracing::info!(%user, seconds, checks, ended, ?outcome, "terminal check");
    }
}


async fn terminal(
    State(app): State<SharedState>,
    Extension(session): Extension<Authenticated>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Extension(id): Extension<RequestId>,
) -> &'static str {
    tokio::spawn(watch(app, held_request(session, peer, id)));
    "terminal open"
}


async fn burst(
    State(app): State<SharedState>,
    Extension(session): Extension<Authenticated>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Extension(id): Extension<RequestId>,
) -> String {
    let held = held_request(session, peer, id);
    let mut set = JoinSet::new();
    (0..BURST).for_each(|_| {
        let (state, request) = (app.clone(), held.clone());
        set.spawn(async move { recheck_held(&state, request).await });
    });
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    set.join_all()
        .await
        .into_iter()
        .for_each(|outcome| *counts.entry(format!("{outcome:?}")).or_default() += 1);
    format!("{counts:?}")
}


fn access() -> AccessTable {
    [TERMINAL_ROUTE, BURST_ROUTE]
        .into_iter()
        .map(|route| {
            let rule = Rule {
                requirement: Requirement::Permission(PING_PERMISSION.to_owned()),
                sensitive: route == TERMINAL_ROUTE,
            };
            (route.to_owned(), rule)
        })
        .chain(example_access())
        .collect()
}


#[tokio::main]
async fn main() -> std::io::Result<ExitCode> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let (dispatch, log) = reloadable_dispatch(BoxMakeWriter::new(stdout), DEFAULT_LOG_LEVEL);
    let router: Router<SharedState> = example_router().route("/terminal/ws", get(terminal)).route("/terminal/burst", get(burst));
    let started = match dispatch.try_init() {
        Ok(()) => run_module(&arguments, router, access(), vec![example_document()], &[], new_listener(), Some(log))
            .await
            .map_err(|error| error.to_string()),
        Err(error) => Err(error.to_string()),
    };
    match started {
        Ok(()) => Ok(ExitCode::SUCCESS),
        Err(error) => writeln!(stderr(), "{error}").map(|()| ExitCode::FAILURE),
    }
}
