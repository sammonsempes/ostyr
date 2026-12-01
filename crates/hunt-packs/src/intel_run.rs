//! The intel trigger's retro run (T958D1): one tenant's new values hunted over the history window, their alerts inserted within the grant, then recorded.


use crate::finding_alerts::day_of;
use crate::intel_store::{settle_round, Round, SettleError, Settled, LOCK_SQL};
use crate::intel_trigger::{check_reader_at_use, ReaderUseError};
use crate::publish::IDLE_SQL;
use crate::store::{Param, StateError};
use crate::types::{ControlFn, ExecFn, InsertFn};
use alerts::id::alert_id;
use alerts::model::Alert;
use core_pg::error::PgError;
use core_pg::scope::{tenant_scope, TenantScope};
use core_pg::transaction::{BEGIN_SQL, COMMIT_SQL, ROLLBACK_SQL};
use intel_feeds::limits::MAX_RETRO_VALUES;
use intel_feeds::retro::{canonical_ip_value, hex_of, retro_run_for, window_epochs, MatchGroup, RetroError, RetroRun, RetroSettings};
use intel_feeds::retro_alerts::{build_alerts, event_id_of, micros_of, AlertsError, RETRO_RULE_ID};
use intel_feeds::types::{ElapsedFn, RetroSendFn};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::Instant;
use thiserror::Error;
use time::{Duration, OffsetDateTime};
use tracing::warn;


/// Alerts one tenant's round asks to reserve from the day's budget.
pub const MAX_INTEL_ALERTS_PER_ROUND: usize = 200;


pub const STOP_TRUNCATED: &str = "truncated";


pub const STOP_UNEXPECTED_INDICATOR: &str = "unexpected_indicator";


/// Params: `$2` types, `$3` values, `$4` unix second. One row: the pending values now recorded as hunted. No join with the array and no per-row subplan over the whole tenant: the candidates are cut by two array predicates, then the exact pair is checked (a join planned from stale statistics ran 42 s at 250 000 rows, T958D1).
pub const RECORD_SQL: &str = "WITH done AS (UPDATE hunt_intel_hunted h SET hunted_at = $4::bigint, outcome = 'complete' \
    WHERE h.tenant = $1 AND h.hunted_at IS NULL AND h.ioc_type = ANY($2::text[]) AND h.value = ANY($3::text[]) \
    AND EXISTS (SELECT 1 FROM unnest($2::text[], $3::text[]) AS l(ioc_type, value) WHERE l.ioc_type = h.ioc_type AND l.value = h.value) \
    RETURNING 1) SELECT count(*)::bigint FROM done";


/// Params: `$2` the reservation's UTC day, `$3` the alerts reserved and not inserted; never below zero.
pub const BUDGET_RETURN_SQL: &str = "UPDATE hunt_intel_alert_budget SET used = GREATEST(used - $3::bigint, 0) WHERE tenant = $1 AND day = $2";


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordStage {
    Begin,
    Lock,
    Alerts,
    Hunted,
    Budget,
    Commit,
}


/// `reason` is the fixed text of the failing error; `broken` says the connection state is unknown and must be replaced.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("intel record failed at {stage:?}: {reason}")]
pub struct RecordError {
    pub stage: RecordStage,
    pub reason: String,
    pub broken: bool,
}


#[derive(Debug, Error)]
pub enum IntelRunError {
    #[error("the reader's tenant is not the round's tenant")]
    ReaderTenant,
    #[error("the reader is refused at use")]
    Reader(#[from] ReaderUseError),
    #[error("the tenant is refused by the store")]
    Tenant(#[source] PgError),
    #[error("the history window is empty or outside the supported range")]
    Window,
    #[error("the clock is outside the alert time range")]
    Clock(#[from] AlertsError),
    #[error(transparent)]
    Settle(#[from] SettleError),
    #[error(transparent)]
    Record(#[from] RecordError),
}


/// What one tenant's hunt needs besides the round: the reader's settings, the window, the hunt's own ClickHouse settings file (reread at use) and a fresh deadline clock per batch.
#[derive(Clone, Copy)]
pub struct Hunt<'hunt> {
    pub settings: &'hunt RetroSettings,
    pub history_seconds: u64,
    pub clickhouse_settings: &'hunt Path,
    pub elapsed_for: fn() -> Box<ElapsedFn<'static>>,
}


/// `refused_values` could never match (recorded without an alert), `over_budget` values did not fit the grant (left pending).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RunCounts {
    pub batches: usize,
    pub refused_values: usize,
    pub over_budget: usize,
    pub alerts_refused: usize,
    pub entity_refused: usize,
}


/// The values whose run completed, the alerts to insert for them, and why the round stopped early (a fixed name), if it did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunOutcome {
    pub complete: Vec<(String, String)>,
    pub alerts: Vec<Alert>,
    pub counts: RunCounts,
    pub stop: Option<&'static str>,
}


/// What the record transaction did: values recorded, new alerts inserted, reservation returned.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Recorded {
    pub hunted: usize,
    pub inserted: usize,
    pub returned: usize,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoundReport {
    pub settled: Settled,
    pub counts: RunCounts,
    pub recorded: Recorded,
    pub stop: Option<&'static str>,
}


/// A value that can match: the stored pair and its canonical text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pending {
    pub value: (String, String),
    pub canonical: String,
}


struct Progress {
    complete: Vec<(String, String)>,
    alerts: Vec<Alert>,
    counts: RunCounts,
    selected: usize,
    stop: Option<&'static str>,
}


struct Context<'context> {
    hunt: &'context Hunt<'context>,
    scope: &'context TenantScope,
    window: (OffsetDateTime, OffsetDateTime),
    now_micros: u64,
    reserved: usize,
    send: &'context RetroSendFn<'context>,
}


/// A fixed category of a retro failure, never the server's text.
pub fn retro_category(error: &RetroError) -> &'static str {
    match error {
        RetroError::Timeout => "timeout",
        RetroError::TooManyRowsOrGroups | RetroError::TooManyRows(_) | RetroError::TooManyBytes(_) => "too_many_rows_or_groups",
        RetroError::ForeignDictionary => "foreign_dictionary",
        RetroError::DictionaryOutdatedOrBadQuery => "dictionary_outdated_or_bad_query",
        RetroError::MalformedReply | RetroError::Malformed | RetroError::Body(_) => "malformed_reply",
        RetroError::ReaderProfileChanged(_) => "reader_profile_changed",
        RetroError::Refused(_) => "refused",
        RetroError::UrlTooLong => "url_too_long",
        RetroError::Window => "window",
        RetroError::Setup(_)
        | RetroError::Statement(_)
        | RetroError::Settings(_)
        | RetroError::NoValues
        | RetroError::TooManyValues(_)
        | RetroError::ValueHex(_) => "setup",
    }
}


/// A deadline clock that starts now.
pub fn wall_elapsed() -> Box<ElapsedFn<'static>> {
    let start = Instant::now();
    Box::new(move || start.elapsed())
}


/// The history window `[now - history, now)` through checked arithmetic, and `now` in microseconds.
pub fn window_of(now: i64, history_seconds: u64) -> Result<((OffsetDateTime, OffsetDateTime), u64), IntelRunError> {
    let end = OffsetDateTime::from_unix_timestamp(now).map_err(|_| IntelRunError::Window)?;
    let history = i64::try_from(history_seconds).map_err(|_| IntelRunError::Window)?;
    let start = end.checked_sub(Duration::seconds(history)).ok_or(IntelRunError::Window)?;
    window_epochs(start, end).map_err(|_| IntelRunError::Window)?;
    let micros = micros_of(end)?;
    Ok(((start, end), micros))
}


/// The values that can match, and the ones `canonical_ip_value` refuses (they never match: recorded, never re-listed).
pub fn prepare(new: &[(String, String)]) -> (Vec<Pending>, Vec<(String, String)>) {
    new.iter().fold((Vec::new(), Vec::new()), |(mut pending, mut refused), pair| {
        match canonical_ip_value(&pair.1) {
            Ok(canonical) => pending.push(Pending {
                value: pair.clone(),
                canonical,
            }),
            Err(_reason) => refused.push(pair.clone()),
        }
        (pending, refused)
    })
}


/// Canonical text to the positions of the batch values that carry it.
pub fn owners_of(chunk: &[Pending]) -> BTreeMap<&str, Vec<usize>> {
    chunk.iter().enumerate().fold(BTreeMap::new(), |mut owners, (index, pending)| {
        owners.entry(pending.canonical.as_str()).or_insert_with(Vec::new).push(index);
        owners
    })
}


/// The distinct alert ids of each value; a group whose indicator is no value of the batch is `unexpected_indicator`.
pub fn alert_ids_of(chunk: &[Pending], groups: &[MatchGroup]) -> Result<Vec<BTreeSet<String>>, &'static str> {
    let owners = owners_of(chunk);
    groups.iter().try_fold(vec![BTreeSet::new(); chunk.len()], |mut ids, group| {
        let indices = owners.get(group.indicator.as_str()).ok_or(STOP_UNEXPECTED_INDICATOR)?;
        let id = alert_id(&group.tenant, RETRO_RULE_ID, &[event_id_of(group)]);
        ids.iter_mut()
            .enumerate()
            .filter(|(index, _)| indices.contains(index))
            .for_each(|(_, set)| {
                set.insert(id.clone());
            });
        Ok(ids)
    })
}


/// Values in order, each chosen only when all its alerts fit what is left of the grant; a value that does not fit is skipped and the next is tried.
pub fn choose(ids: &[BTreeSet<String>], reserved: usize, already: usize) -> (Vec<bool>, usize) {
    ids.iter().fold((Vec::new(), already), |(mut chosen, total), set| {
        let fits = set.len() <= reserved.saturating_sub(total);
        chosen.push(fits);
        (chosen, if fits { total + set.len() } else { total })
    })
}


fn settle_batch(context: &Context<'_>, chunk: &[Pending], run: RetroRun, progress: Progress) -> Progress {
    let RetroRun { groups, summary } = run;
    match alert_ids_of(chunk, &groups) {
        Err(stop) => Progress {
            stop: Some(stop),
            ..progress
        },
        Ok(ids) => {
            let (chosen, selected) = choose(&ids, context.reserved, progress.selected);
            let owners = owners_of(chunk);
            let kept: Vec<MatchGroup> = groups
                .into_iter()
                .filter(|group| {
                    owners
                        .get(group.indicator.as_str())
                        .is_some_and(|indices| indices.iter().any(|index| chosen.get(*index) == Some(&true)))
                })
                .collect();
            let built = build_alerts(context.scope, &RetroRun { groups: kept, summary }, context.now_micros);
            let mut complete = progress.complete;
            complete.extend(
                chunk
                    .iter()
                    .zip(&chosen)
                    .filter(|(_, fits)| **fits)
                    .map(|(pending, _)| pending.value.clone()),
            );
            let mut alerts = progress.alerts;
            alerts.extend(built.alerts);
            let counts = RunCounts {
                batches: progress.counts.batches + 1,
                over_budget: progress.counts.over_budget + chosen.iter().filter(|fits| !**fits).count(),
                alerts_refused: progress.counts.alerts_refused + built.refused,
                entity_refused: progress.counts.entity_refused + built.entity_refused,
                ..progress.counts
            };
            Progress {
                complete,
                alerts,
                counts,
                selected,
                stop: None,
            }
        }
    }
}


fn run_batch(context: &Context<'_>, chunk: &[Pending], progress: Progress) -> Progress {
    let hex: Vec<String> = chunk.iter().map(|pending| hex_of(&pending.canonical)).collect();
    let elapsed = (context.hunt.elapsed_for)();
    let (start, end) = context.window;
    match retro_run_for(context.hunt.settings, &hex, start, end, None, elapsed.as_ref(), context.send) {
        Err(error) => Progress {
            stop: Some(retro_category(&error)),
            ..progress
        },
        Ok(run) if run.summary.truncated => Progress {
            stop: Some(STOP_TRUNCATED),
            ..progress
        },
        Ok(run) => settle_batch(context, chunk, run, progress),
    }
}


/// The retro run of `settled.new` in batches of at most `MAX_RETRO_VALUES`: nothing is recorded here. A truncated batch, a retro error or an unexpected indicator stops the round there.
pub fn run_new(round: &Round<'_>, hunt: &Hunt<'_>, settled: &Settled, send: &RetroSendFn<'_>) -> Result<RunOutcome, IntelRunError> {
    (hunt.settings.reader.tenant == round.tenant)
        .then_some(())
        .ok_or(IntelRunError::ReaderTenant)?;
    check_reader_at_use(&hunt.settings.reader, hunt.clickhouse_settings)?;
    let scope = tenant_scope(round.tenant).map_err(IntelRunError::Tenant)?;
    let (window, now_micros) = window_of(round.now, hunt.history_seconds)?;
    let (pending, refused) = prepare(&settled.new);
    let context = Context {
        hunt,
        scope: &scope,
        window,
        now_micros,
        reserved: settled.reserved,
        send,
    };
    let start = Progress {
        complete: refused.clone(),
        alerts: Vec::new(),
        counts: RunCounts {
            refused_values: refused.len(),
            ..RunCounts::default()
        },
        selected: 0,
        stop: None,
    };
    let done = pending.chunks(MAX_RETRO_VALUES).fold(start, |progress, chunk| {
        if progress.stop.is_some() {
            progress
        } else {
            run_batch(&context, chunk, progress)
        }
    });
    Ok(RunOutcome {
        complete: done.complete,
        alerts: done.alerts,
        counts: done.counts,
        stop: done.stop,
    })
}


fn failed(stage: RecordStage, reason: &impl ToString) -> RecordError {
    RecordError {
        stage,
        reason: reason.to_string(),
        broken: false,
    }
}


fn count_of(rows: &[i64], stage: RecordStage) -> Result<usize, RecordError> {
    match rows {
        [only] => usize::try_from(*only).ok().ok_or(failed(stage, &"count out of range")),
        _ => Err(failed(stage, &StateError::BadReply)),
    }
}


/// Everything between BEGIN and COMMIT: the alerts first, then the hunted rows, then the unused reservation back.
pub async fn transact_record(
    run: &mut ExecFn<'_>,
    insert: &mut InsertFn<'_>,
    control: &mut ControlFn<'_>,
    scope: &TenantScope,
    round: &Round<'_>,
    reserved: usize,
    outcome: &RunOutcome,
) -> Result<Recorded, RecordError> {
    control(IDLE_SQL).await.map_err(|error| failed(RecordStage::Begin, &error))?;
    let locked = run(scope, LOCK_SQL, Vec::new())
        .await
        .map_err(|error| failed(RecordStage::Lock, &error))?;
    (locked.len() == 1)
        .then_some(())
        .ok_or_else(|| failed(RecordStage::Lock, &StateError::BadReply))?;
    let inserted = insert(scope, outcome.alerts.clone())
        .await
        .map_err(|error| failed(RecordStage::Alerts, &error))?;
    let types = outcome.complete.iter().map(|(ioc_type, _)| ioc_type.clone()).collect();
    let values = outcome.complete.iter().map(|(_, value)| value.clone()).collect();
    let rows = run(
        scope,
        RECORD_SQL,
        vec![Param::TextArray(types), Param::TextArray(values), Param::Int(round.now)],
    )
    .await
    .map_err(|error| failed(RecordStage::Hunted, &error))?;
    let hunted = count_of(&rows, RecordStage::Hunted)?;
    let returned = reserved.saturating_sub(inserted);
    let back = i64::try_from(returned).ok().ok_or(failed(RecordStage::Budget, &"count out of range"))?;
    run(scope, BUDGET_RETURN_SQL, vec![Param::Int(day_of(round.now)), Param::Int(back)])
        .await
        .map_err(|error| failed(RecordStage::Budget, &error))?;
    Ok(Recorded { hunted, inserted, returned })
}


/// One transaction: a failure before COMMIT is rolled back and records nothing; a failed rollback or a COMMIT with an unknown outcome marks the connection `broken`, and COMMIT is never retried.
pub async fn record_outcome(
    run: &mut ExecFn<'_>,
    insert: &mut InsertFn<'_>,
    control: &mut ControlFn<'_>,
    round: &Round<'_>,
    reserved: usize,
    outcome: &RunOutcome,
) -> Result<Recorded, RecordError> {
    let scope = tenant_scope(round.tenant).map_err(|error| failed(RecordStage::Begin, &error))?;
    control(BEGIN_SQL).await.map_err(|error| failed(RecordStage::Begin, &error))?;
    match transact_record(run, insert, control, &scope, round, reserved, outcome).await {
        Ok(recorded) => {
            control(COMMIT_SQL).await.map_err(|error| RecordError {
                stage: RecordStage::Commit,
                reason: error.to_string(),
                broken: matches!(error, PgError::ClientDeadline { .. }),
            })?;
            Ok(recorded)
        }
        Err(error) => {
            let rolled = control(ROLLBACK_SQL).await;
            if let Err(cause) = &rolled {
                let text = cause.to_string();
                warn!("intel record rollback failed: {text}");
            }
            Err(RecordError {
                broken: rolled.is_err(),
                ..error
            })
        }
    }
}


fn nothing_run() -> RunOutcome {
    RunOutcome {
        complete: Vec::new(),
        alerts: Vec::new(),
        counts: RunCounts::default(),
        stop: None,
    }
}


/// One tenant's round: settle (T958C), hunt the new values, then record in one transaction. The record transaction runs after every round whose grant is above 0, so the whole unused grant goes back whatever the batches did.
pub async fn hunt_tenant(
    run: &mut ExecFn<'_>,
    insert: &mut InsertFn<'_>,
    control: &mut ControlFn<'_>,
    round: &Round<'_>,
    hunt: &Hunt<'_>,
    send: &RetroSendFn<'_>,
) -> Result<RoundReport, IntelRunError> {
    let settled = settle_round(run, control, round).await?;
    let tenant = round.tenant;
    let (outcome, early) = if settled.reserved == 0 {
        (nothing_run(), None)
    } else {
        match run_new(round, hunt, &settled, send) {
            Ok(done) => (done, None),
            Err(error) => (nothing_run(), Some(error)),
        }
    };
    if let Some(error) = &early {
        let reason = error.to_string();
        warn!("intel hunt {tenant}: not run: {reason}");
    }
    if let Some(stop) = outcome.stop {
        warn!("intel hunt {tenant}: stopped at {stop}");
    }
    let over_budget = outcome.counts.over_budget;
    if over_budget > 0 {
        warn!("intel hunt {tenant}: intel_alert_budget left {over_budget} value(s) pending");
    }
    let recorded = if settled.reserved == 0 {
        Ok(Recorded::default())
    } else {
        record_outcome(run, insert, control, round, settled.reserved, &outcome).await
    };
    if let Err(error) = &recorded {
        let (stage, unreturned) = (error.stage, settled.reserved);
        warn!("intel hunt {tenant}: record failed at {stage:?}, {unreturned} reserved alert(s) left unreturned");
    }
    let report = RoundReport {
        settled,
        counts: outcome.counts,
        recorded: recorded?,
        stop: outcome.stop,
    };
    early.map_or(Ok(report), Err)
}
