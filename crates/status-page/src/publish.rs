use crate::checks::{fault_news, read_states, MILLIS_PER_SECOND};
use crate::error::{StatusPageError, StoreError};
use crate::heartbeat::{adopt_round, new_heartbeat, pause_beating, round_class, touch_if_healthy, Heartbeat, RoundHealth};
use crate::model::{IncidentInput, Omitted, PageConfig, PageState, RenderedPage, ServiceState, DEFAULT_LIMITS};
use crate::render::render_omitting;
use crate::snapshot::{publish, snapshot_of};
use crate::store::{check_marks, check_readable, check_required};
use crate::store_model::PublishedRead;
use crate::types::{IncidentReadFn, StateConnectFn};
use core_pg::query::{CLIENT_DEADLINE_MARGIN, QUERY_WINDOWS};
use core_pg::scope::TenantScope;
use core_pg::settings::MAX_DEADLINE_SECS;
use std::cmp::Reverse;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tokio::time::{timeout, Instant};


pub const READER_QUERIES: u64 = 3;


pub const READ_DEADLINE: Duration =
    Duration::from_secs(MAX_DEADLINE_SECS * (1 + READER_QUERIES * QUERY_WINDOWS as u64) + READER_QUERIES * CLIENT_DEADLINE_MARGIN.as_secs());


pub const READ_CUT_SLACK_SECS: u64 = 5;


pub const UNLIMITED_TICKS: u64 = u64::MAX;


/// A fixed label for a failed read; the error text itself (which may carry database details) is never logged.
pub fn error_class(error: &StoreError) -> &'static str {
    match error {
        StoreError::ReadTimeout => "timeout",
        StoreError::Pg(_) => "database",
        StoreError::Config(_) => "config",
        _ => "rows",
    }
}


/// The reader's own worst case from its settings (connect, then `READER_QUERIES` queries of `QUERY_WINDOWS` windows and the client margin) plus a slack.
pub fn settings_cut(connect_timeout_secs: u64, statement_timeout_secs: u64) -> Duration {
    let query_secs = statement_timeout_secs
        .saturating_mul(u64::from(QUERY_WINDOWS))
        .saturating_add(CLIENT_DEADLINE_MARGIN.as_secs());
    let secs = connect_timeout_secs
        .saturating_add(query_secs.saturating_mul(READER_QUERIES))
        .saturating_add(READ_CUT_SLACK_SECS);
    Duration::from_secs(secs).min(READ_DEADLINE)
}


/// A read cut at the settings' worst case, named `ReadTimeout`; `READ_DEADLINE` stays the outer ceiling in `fetch`.
pub async fn read_within<ReadFuture>(cut: Duration, read: ReadFuture) -> Result<PublishedRead, StoreError>
where
    ReadFuture: std::future::Future<Output = Result<PublishedRead, StoreError>>,
{
    timeout(cut, read).await.map_err(|_elapsed| StoreError::ReadTimeout)?
}


/// One read under an overall deadline, on top of the connect and statement timeouts the reader takes from the core-pg settings.
pub async fn fetch(read: &IncidentReadFn, scope: &TenantScope, services: Vec<String>, deadline: Duration) -> Result<PublishedRead, StoreError> {
    timeout(deadline, read(scope.clone(), services))
        .await
        .map_err(|_elapsed| StoreError::ReadTimeout)?
}


pub const MAX_FIT_ATTEMPTS: u32 = 6;


/// Renders per tick at most: the halving attempts, then unresolved only, then the empty page.
pub const MAX_RENDERS_PER_TICK: u32 = MAX_FIT_ATTEMPTS + 2;


/// The services the page declares: the only ones the store is asked about.
pub fn declared_services(config: &PageConfig) -> Vec<String> {
    config.components.iter().map(|component| component.service.clone()).collect()
}


/// Why the page leaves incidents out: the size fit, else the read limit.
pub fn omission_reason(size_cut: bool) -> &'static str {
    if size_cut {
        "size"
    } else {
        "read_limit"
    }
}


/// As `omission_reason`, but `refused_text` when the only rows left out besides the size fit are incidents whose stored text was refused.
pub fn fit_reason(size_cut: bool, refused: usize, beyond_limit: bool) -> &'static str {
    if !size_cut && refused > 0 && !beyond_limit {
        "refused_text"
    } else {
        omission_reason(size_cut)
    }
}


/// Fits the page: unresolved stay, the resolved set is halved per attempt; returns what it leaves out, rows beyond the limit included.
pub fn fit_page(config: &PageConfig, read: &PublishedRead, unread: bool, refused: usize) -> Result<(RenderedPage, Omitted), StatusPageError> {
    fit_page_with(config, read, unread, refused, (&[], 0))
}


/// As `fit_page`, with the component states of the round and the clock (epoch seconds) the page is generated at.
pub fn fit_page_with(
    config: &PageConfig,
    read: &PublishedRead,
    unread: bool,
    refused: usize,
    (states, now): (&[ServiceState], i64),
) -> Result<(RenderedPage, Omitted), StatusPageError> {
    let (mut published, unpublished): (Vec<IncidentInput>, Vec<IncidentInput>) =
        read.incidents.iter().cloned().partition(|incident| incident.published);
    published.sort_by_key(|incident| {
        (
            incident.resolved_at.is_some(),
            Reverse(incident.resolved_at),
            Reverse(incident.started_at),
        )
    });
    let unresolved = published.iter().filter(|incident| incident.resolved_at.is_none()).count();
    let resolved = published.len() - unresolved;
    let total = read.total.max(published.len());
    let ongoing = read.ongoing.max(unresolved);
    let beyond_limit = read.total > published.len() + refused;
    let kept_counts = (0..MAX_FIT_ATTEMPTS)
        .map(|attempt| unresolved + (resolved >> attempt))
        .chain([unresolved, 0]);
    kept_counts
        .map(|kept| {
            let subset: Vec<IncidentInput> = published.iter().take(kept).chain(unpublished.iter()).cloned().collect();
            let omitted = Omitted {
                all: total - kept,
                ongoing: ongoing - kept.min(unresolved),
                reason: fit_reason(kept < published.len(), refused, beyond_limit),
                unread,
            };
            (render_omitting(config, states, &subset, &[], now, &DEFAULT_LIMITS, omitted), omitted)
        })
        .find(|(rendered, _omitted)| !matches!(rendered, Err(StatusPageError::OutputTooLarge { .. })))
        .ok_or(StatusPageError::OutputTooLarge {
            format: "json",
            limit: DEFAULT_LIMITS.max_json_bytes,
        })
        .and_then(|(rendered, omitted)| rendered.map(|page| (page, omitted)))
}


/// The T628 write-path checks (non-blank, readable, bounded mark runs, no control or blank character) applied to a stored text.
pub fn check_stored(field: &'static str, text: &str, multiline: bool) -> Result<(), StoreError> {
    check_required(field, text, usize::MAX, multiline)?;
    check_readable(field, text)?;
    check_marks(field, text)
}


pub fn is_clean(text: &str, multiline: bool) -> bool {
    check_stored("text", text, multiline).is_ok()
}


/// Leaves out stored text the write path would refuse (totals keep counting it); returns the read and the incident and update counts left out.
pub fn refuse_unsafe_text(read: &PublishedRead) -> (PublishedRead, usize, usize) {
    let (clean, refused): (Vec<IncidentInput>, Vec<IncidentInput>) = read
        .incidents
        .iter()
        .cloned()
        .partition(|incident| is_clean(&incident.public_title, false));
    let (incidents, updates_refused) = clean.into_iter().fold((Vec::new(), 0), |(mut kept, count), mut incident| {
        let before = incident.updates.len();
        incident.updates.retain(|update| is_clean(&update.message, true));
        let removed = before - incident.updates.len();
        incident.omitted_updates += removed;
        kept.push(incident);
        (kept, count + removed)
    });
    let safe = PublishedRead {
        incidents,
        total: read.total,
        ongoing: read.ongoing,
    };
    (safe, refused.len(), updates_refused)
}


/// Every component is `unknown` (no state is passed) until the checks feed is wired; returns what the page left out.
pub fn publish_page(config: &PageConfig, state: &PageState, read: &PublishedRead) -> Result<Omitted, StatusPageError> {
    publish_read(config, state, read, false)
}


/// As `publish_page`; `unread` marks a page published before any store read succeeded. The tenant is checked before the refusal.
pub fn publish_read(config: &PageConfig, state: &PageState, read: &PublishedRead, unread: bool) -> Result<Omitted, StatusPageError> {
    publish_with(config, state, read, unread, (&[], 0))
}


/// As `publish_read`, with the component states of the round and its clock.
pub fn publish_with(
    config: &PageConfig,
    state: &PageState,
    read: &PublishedRead,
    unread: bool,
    round: (&[ServiceState], i64),
) -> Result<Omitted, StatusPageError> {
    let foreign = read.incidents.iter().any(|incident| incident.tenant != config.tenant);
    if foreign {
        Err(StatusPageError::TenantMismatch)?;
    }
    let (safe, incidents_refused, updates_refused) = refuse_unsafe_text(read);
    if refusal_changed(state, (incidents_refused, updates_refused)) {
        tracing::warn!(incidents_refused, updates_refused, "unsafe stored text left out");
    }
    let (rendered, omitted) = fit_page_with(config, &safe, unread, incidents_refused, round)?;
    publish(state, snapshot_of(&config.tenant, &rendered)).map(|()| omitted)
}


/// The page before `serve` accepts: a failed read or render gives a page without incidents, never a missing one.
pub async fn first_publish(config: &PageConfig, state: &PageState, read: &IncidentReadFn, scope: &TenantScope) -> Result<(), StatusPageError> {
    first_publish_with(config, state, read, scope, None).await
}


/// Epoch seconds of the injected clock: the page's `generated_at` and the `now` of the state derivation.
pub fn clock_seconds(state: &PageState) -> i64 {
    i64::try_from((state.now)() / MILLIS_PER_SECOND).unwrap_or(i64::MAX)
}


/// This round's states: none without a check feed; a failed read gives none (every component `unknown`) and is logged once per change of its category.
pub async fn round_states(
    config: &PageConfig,
    state: &PageState,
    scope: &TenantScope,
    connect: Option<&StateConnectFn>,
    now: i64,
) -> Vec<ServiceState> {
    round_outcome(config, state, scope, connect, now).await.0
}


/// As `round_states`, with whether the read of the states succeeded (true without a check feed).
pub async fn round_outcome(
    config: &PageConfig,
    state: &PageState,
    scope: &TenantScope,
    connect: Option<&StateConnectFn>,
    now: i64,
) -> (Vec<ServiceState>, bool) {
    match connect {
        None => (Vec::new(), true),
        Some(feed) => {
            let outcome = read_states(config, scope, feed, now).await;
            if let Some(fault) = fault_news(&state.states_seen, outcome.as_ref().err().copied()) {
                let reason = fault.to_string();
                tracing::warn!(reason, "page states unavailable, every component is unknown");
            }
            let read = outcome.is_ok();
            (outcome.unwrap_or_else(|_fault| Vec::new()), read)
        }
    }
}


/// As `first_publish`, with the component states read from the check store when `connect` is given.
pub async fn first_publish_with(
    config: &PageConfig,
    state: &PageState,
    read: &IncidentReadFn,
    scope: &TenantScope,
    connect: Option<&StateConnectFn>,
) -> Result<(), StatusPageError> {
    let now = clock_seconds(state);
    let fetched = fetch(read, scope, declared_services(config), READ_DEADLINE).await;
    let unread = fetched.is_err();
    let states = round_states(config, state, scope, connect, now).await;
    let rows = fetched.unwrap_or_else(|error| {
        let class = error_class(&error);
        tracing::warn!(class, "first incident read failed");
        PublishedRead::default()
    });
    state.held_read.store((!unread).then(|| Arc::new(rows.clone())));
    let omitted = publish_with(config, state, &rows, unread, (&states, now)).or_else(|error| {
        let class = render_class(&error);
        tracing::warn!(class, "first render failed, publishing without incidents");
        publish_with(config, state, &PublishedRead::default(), true, (&states, now))
    })?;
    log_omitted(state, omitted);
    Ok(())
}


/// The first publish, then the rounds; a failing first publish is logged by class and the rounds still run.
pub async fn run_rounds(config: &PageConfig, state: &PageState, read: &IncidentReadFn, scope: &TenantScope, ticks: u64) {
    run_rounds_with(config, state, read, scope, (&None, ticks)).await;
}


/// `run_rounds_with` over owned values, so it can be spawned.
pub async fn run_rounds_owned(
    config: Arc<PageConfig>,
    state: Arc<PageState>,
    read: IncidentReadFn,
    scope: TenantScope,
    (checks, ticks): (Option<StateConnectFn>, u64),
) {
    run_rounds_beating(config, state, read, scope, (checks, ticks, new_heartbeat(None))).await;
}


/// `run_rounds_with` over owned values and a heartbeat, so it can be spawned.
pub async fn run_rounds_beating(
    config: Arc<PageConfig>,
    state: Arc<PageState>,
    read: IncidentReadFn,
    scope: TenantScope,
    (checks, ticks, mut heartbeat): (Option<StateConnectFn>, u64, Heartbeat),
) {
    first_publish_logged(&config, &state, &read, &scope, checks.as_ref()).await;
    publisher_beating(&config, &state, &read, &scope, (checks.as_ref(), ticks, &mut heartbeat)).await;
}


/// As `run_rounds`, with the component states read from the check store when a feed is given.
pub async fn run_rounds_with(
    config: &PageConfig,
    state: &PageState,
    read: &IncidentReadFn,
    scope: &TenantScope,
    (feed, ticks): (&Option<StateConnectFn>, u64),
) {
    let connect = feed.as_ref();
    first_publish_logged(config, state, read, scope, connect).await;
    publisher_with(config, state, read, scope, (connect, ticks)).await;
}


/// The first publish; a failure is logged by class and the rounds still run.
pub async fn first_publish_logged(
    config: &PageConfig,
    state: &PageState,
    read: &IncidentReadFn,
    scope: &TenantScope,
    connect: Option<&StateConnectFn>,
) {
    if let Err(error) = first_publish_with(config, state, read, scope, connect).await {
        let class = render_class(&error);
        tracing::warn!(class, "first publish failed");
    }
}


/// A fixed label for a failed render.
pub fn render_class(error: &StatusPageError) -> &'static str {
    match error {
        StatusPageError::TenantMismatch => "tenant",
        _ => "render",
    }
}


/// True when what the page leaves out (the two counts or the size reason) differs from the previous tick and something is left out; remembers it.
pub fn omission_changed(state: &PageState, counts: (usize, usize), size_cut: bool) -> bool {
    let (omitted, ongoing) = counts;
    let seen = (
        state.omitted_seen.swap(omitted, Ordering::SeqCst),
        state.omitted_ongoing_seen.swap(ongoing, Ordering::SeqCst),
    );
    let size_seen = state.omitted_size_seen.swap(size_cut, Ordering::SeqCst);
    omitted > 0 && (seen != counts || size_seen != size_cut)
}


/// True when the refused counts differ from the previous tick and something is refused; remembers them.
pub fn refusal_changed(state: &PageState, counts: (usize, usize)) -> bool {
    let seen = (
        state.refused_seen.0.swap(counts.0, Ordering::SeqCst),
        state.refused_seen.1.swap(counts.1, Ordering::SeqCst),
    );
    counts != (0, 0) && seen != counts
}


/// Logs once per change of what the page leaves out, not at every tick.
pub fn log_omitted(state: &PageState, left_out: Omitted) {
    let (omitted, ongoing, reason) = (left_out.all, left_out.ongoing, left_out.reason);
    if omission_changed(state, (omitted, ongoing), reason == omission_reason(true)) {
        tracing::warn!(omitted, ongoing, reason, "incidents left out of the page");
    }
}


/// One round without a check feed; see `tick_with`.
pub async fn tick(config: &PageConfig, state: &PageState, read: &IncidentReadFn, scope: &TenantScope) {
    tick_with(config, state, read, scope, None).await;
}


/// One round: states derived whatever the incident read did; a failed read republishes the last good one; a failed render keeps the served page.
pub async fn tick_with(
    config: &PageConfig,
    state: &PageState,
    read: &IncidentReadFn,
    scope: &TenantScope,
    connect: Option<&StateConnectFn>,
) -> RoundHealth {
    let now = clock_seconds(state);
    let fetched = fetch(read, scope, declared_services(config), READ_DEADLINE).await;
    let (states, states_read) = round_outcome(config, state, scope, connect, now).await;
    if let Ok(rows) = &fetched {
        state.held_read.store(Some(Arc::new(rows.clone())));
    }
    let held = state.held_read.load_full();
    let rows = held.as_deref().map_or_else(PublishedRead::default, Clone::clone);
    let published = publish_with(config, state, &rows, held.is_none(), (&states, now)).map_or_else(
        |error| Some(render_class(&error)),
        |omitted| {
            log_omitted(state, omitted);
            None
        },
    );
    if let Some(class) = fetched.as_ref().err().map(error_class) {
        tracing::warn!(class, "incident read failed, the last good read is published");
    }
    if let Some(class) = published {
        tracing::warn!(class, "page render failed, the previous page stays");
    }
    RoundHealth {
        fetched: fetched.is_ok(),
        states: states_read,
        published: published.is_none(),
    }
}


/// Runs `ticks` rounds without a check feed; see `publisher_with`.
pub async fn publisher(config: &PageConfig, state: &PageState, read: &IncidentReadFn, scope: &TenantScope, ticks: u64) {
    publisher_with(config, state, read, scope, (None, ticks)).await;
}


/// Runs `ticks` rounds: wait the interval of the current settings, then read and publish; rounds never overlap and the ones a slow read covered are counted.
pub async fn publisher_with(
    config: &PageConfig,
    state: &PageState,
    read: &IncidentReadFn,
    scope: &TenantScope,
    (connect, ticks): (Option<&StateConnectFn>, u64),
) {
    publisher_beating(config, state, read, scope, (connect, ticks, &mut new_heartbeat(None))).await;
}


/// As `publisher_with`, with the heartbeat: touched after a healthy round and every heartbeat period of the pause while healthy; after an unhealthy round the pause is capped.
pub async fn publisher_beating(
    config: &PageConfig,
    state: &PageState,
    read: &IncidentReadFn,
    scope: &TenantScope,
    (connect, ticks, heartbeat): (Option<&StateConnectFn>, u64, &mut Heartbeat),
) {
    for _round in 0..ticks {
        let interval_seconds = state.settings.load().publish_interval_seconds;
        pause_beating(heartbeat, interval_seconds).await;
        let started = Instant::now();
        let health = tick_with(config, state, read, scope, connect).await;
        let skipped = started.elapsed().as_secs() / interval_seconds.max(1);
        state.publish_skipped.fetch_add(skipped, Ordering::SeqCst);
        adopt_round(heartbeat, round_class(health));
        touch_if_healthy(heartbeat);
    }
}
