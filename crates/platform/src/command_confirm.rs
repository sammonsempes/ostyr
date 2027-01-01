//! The confirm tick: every 15 minutes, the order numbers the agents answered raise `confirmed`, so 900 counts the orders without an answer.
#![cfg(unix)]


use crate::command_outcomes::error_category;
use crate::commands::CommandsRuntime;
use crate::desktop_claim::{wait_open, ClaimTask};
use crate::events::EventsRuntime;
use crate::model::Module;
use crate::permits::permits_of;
use crate::types::{AnsweredFn, OpenFuture, Permits, RaiseFn};
use agent_command::model::KeyClass;
use alerts::backend::lease;
use alerts::error::StoreError;
use command_issue::confirm::{raise_confirmed, AnsweredNumber, Raised};
use command_issue::limits::{MAX_RAISES_PER_CALL, RAISE_BUDGET_SECONDS};
use command_issue::types::MonotonicFn;
use core_api::types::SharedListener;
use core_config::reload::{current_config, ReloadEngine};
use core_pg::scope::{tenant_scope, TenantScope};
use core_pg::settings::PgSettings;
use hunt_packs::answered::{fetch_answered, AnsweredClass, AnsweredRead, AnsweredRow};
use hunt_packs::command_outcome::OutcomeReadError;
use hunt_packs::events::FetchSettings;
use hunt_packs::types::SettingsFn;
use std::error::Error;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;
use tokio::time::{interval, MissedTickBehavior};


pub const CONFIRM_TICK_SECONDS: u64 = 900;


pub const MAX_CONFIRM_ROUNDS: u32 = u32::MAX;


/// A pool had no place free.
pub const WORD_BUSY: &str = "busy";


/// The events store stopped the read at one of its limits.
pub const WORD_READ_LIMIT: &str = "read_limit";


/// Any other failure of the events store.
pub const WORD_STORE: &str = "store";


pub const WORD_DATABASE: &str = "database";


/// The texts of the three longest warnings: a macro call that spans several lines has a line no coverage sees.
pub const FLOODED_TEXT: &str = "confirmed order numbers not raised: one machine may be flooding the store";


pub const AHEAD_TEXT: &str = "agents answered a number never issued: a restored database, a machine that lies, or a stolen identity";


pub const FULL_TEXT: &str = "machines at the order limit with no recent answer: see the repair in the README";


/// Why a round ended early: the fixed word, and a detail that never holds text of a peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoundFault {
    pub word: &'static str,
    pub detail: String,
}


/// Everything the rounds work on: the events reader under its own places, and the write under those of `commands`.
#[derive(Clone)]
pub struct ConfirmWork {
    pub settings: SettingsFn,
    pub scope: TenantScope,
    pub clock: fn() -> u64,
    pub events_permits: Arc<Semaphore>,
    pub read: AnsweredFn,
    pub raise: RaiseFn,
}


/// One round that went to its end.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RoundReport {
    pub raised: Raised,
    pub skipped: u64,
}


/// The machines a warning names: how many, and the first of them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NamedMachines {
    pub count: usize,
    pub agents: Vec<String>,
}


/// What the rounds remember of the earlier ones.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RoundLedger {
    pub failures: u64,
    pub ahead: NamedMachines,
    pub full: NamedMachines,
}


pub fn fault(word: &'static str, detail: &str) -> RoundFault {
    RoundFault {
        word,
        detail: detail.to_owned(),
    }
}


pub fn read_fault(error: &OutcomeReadError) -> RoundFault {
    let word = match error {
        OutcomeReadError::ReadLimit(_) => WORD_READ_LIMIT,
        _ => WORD_STORE,
    };
    fault(word, error_category(error))
}


pub fn lease_fault(error: &StoreError) -> RoundFault {
    match error {
        StoreError::Busy => fault(WORD_BUSY, "commands"),
        other => fault(WORD_DATABASE, &other.to_string()),
    }
}


pub fn key_class_of(class: AnsweredClass) -> KeyClass {
    match class {
        AnsweredClass::Routine => KeyClass::Routine,
        AnsweredClass::Sensitive => KeyClass::Sensitive,
    }
}


pub fn answered_number(row: AnsweredRow) -> AnsweredNumber {
    AnsweredNumber {
        agent_id: row.agent,
        class: key_class_of(row.class),
        sequence: row.sequence,
    }
}


/// The read under one place of `events`, never waited for; the place moves into the blocking task and is free again when the read ends.
pub async fn read_answers(work: &ConfirmWork) -> Result<AnsweredRead, RoundFault> {
    let admitted = Arc::clone(&work.events_permits)
        .try_acquire_owned()
        .map_err(|_full| fault(WORD_BUSY, "events"))?;
    let (settings, scope, now) = ((work.settings)(), work.scope.clone(), (work.clock)());
    let read = Arc::clone(&work.read);
    let joined = tokio::task::spawn_blocking(move || {
        let _held = admitted;
        read(&settings, &scope, now)
    })
    .await;
    joined
        .map_err(|_lost| fault(WORD_STORE, "task"))
        .and_then(|answer| answer.map_err(|error| read_fault(&error)))
}


/// The production write: one lease on the places of `commands`, dropped with its connection when the call ends.
pub fn pg_raise(engine: &Arc<ReloadEngine<PgSettings>>, permits: &Arc<Semaphore>, monotonic: &Arc<MonotonicFn>) -> RaiseFn {
    let (held_engine, held_permits, held_clock) = (Arc::clone(engine), Arc::clone(permits), Arc::clone(monotonic));
    Arc::new(move |scope, answered| {
        let (database, places, clock) = (Arc::clone(&held_engine), Arc::clone(&held_permits), Arc::clone(&held_clock));
        Box::pin(async move {
            let held = lease(&database, &places).await.map_err(|error| lease_fault(&error))?;
            let budget = Duration::from_secs(RAISE_BUDGET_SECONDS);
            raise_confirmed(
                &held.client,
                &scope,
                &answered,
                MAX_RAISES_PER_CALL,
                held.deadline,
                budget,
                clock.as_ref(),
            )
            .await
            .map_err(|error| fault(WORD_DATABASE, &error.to_string()))
        })
    })
}


/// The events store is read before the table, so no true answer can be above `last`; an empty list still counts the machines at the limit.
pub async fn confirm_round(work: &ConfirmWork) -> Result<RoundReport, RoundFault> {
    let AnsweredRead { rows, skipped } = read_answers(work).await?;
    let answered = rows.into_iter().map(answered_number).collect();
    let raised = (work.raise)(work.scope.clone(), answered).await?;
    Ok(RoundReport { raised, skipped })
}


/// Warns at the first failure and at each power of two, and gives the new count.
pub fn note_failure(failures: u64, failed: &RoundFault) -> u64 {
    let count = failures.saturating_add(1);
    let (word, detail) = (failed.word, failed.detail.as_str());
    if count.is_power_of_two() {
        if word == WORD_READ_LIMIT {
            tracing::warn!(word, detail, count, "{FLOODED_TEXT}");
        } else {
            tracing::warn!(word, detail, count, "confirmed order numbers not raised");
        }
    }
    count
}


pub fn nonzero(count: u64) -> Option<u64> {
    (count > 0).then_some(count)
}


pub fn count_of(items: usize) -> Option<u64> {
    nonzero(u64::try_from(items).unwrap_or(u64::MAX))
}


/// One line for a round that raised or left out something; a count of 0 is not written.
pub fn note_counts(report: &RoundReport) {
    let raised = count_of(report.raised.raised);
    let skipped = nonzero(report.skipped);
    let refused = count_of(report.raised.refused);
    let unknown = count_of(report.raised.unknown);
    let deferred = count_of(report.raised.deferred);
    if [raised, skipped, refused, unknown, deferred].iter().any(Option::is_some) {
        tracing::info!(raised, skipped, refused, unknown, deferred, "confirmed order numbers raised");
    }
}


/// Whether these machines are to be named: there are some, and they are not the ones the last warning named.
pub fn to_name(before: &NamedMachines, now: &NamedMachines) -> bool {
    now.count > 0 && now != before
}


pub fn note_ahead(before: &NamedMachines, now: &NamedMachines) {
    let (count, agents) = (now.count, now.agents.join(","));
    if to_name(before, now) {
        tracing::warn!(count, agents, "{AHEAD_TEXT}");
    }
}


pub fn note_full(before: &NamedMachines, now: &NamedMachines) {
    let (count, agents) = (now.count, now.agents.join(","));
    if to_name(before, now) {
        tracing::warn!(count, agents, "{FULL_TEXT}");
    }
}


/// Logs one round and gives what the next one has to remember.
pub fn settle_round(ledger: RoundLedger, outcome: Result<RoundReport, RoundFault>) -> RoundLedger {
    match outcome {
        Err(failed) => RoundLedger {
            failures: note_failure(ledger.failures, &failed),
            ..ledger
        },
        Ok(report) => {
            let failures = ledger.failures;
            if failures > 0 {
                tracing::info!(failures, "confirmed order numbers are read again");
            }
            note_counts(&report);
            let Raised {
                ahead,
                ahead_agents,
                full,
                full_agents,
                ..
            } = report.raised;
            let (ahead_now, full_now) = (
                NamedMachines {
                    count: ahead,
                    agents: ahead_agents,
                },
                NamedMachines {
                    count: full,
                    agents: full_agents,
                },
            );
            note_ahead(&ledger.ahead, &ahead_now);
            note_full(&ledger.full, &full_now);
            RoundLedger {
                failures: 0,
                ahead: ahead_now,
                full: full_now,
            }
        }
    }
}


/// The first round at once, then one each `CONFIRM_TICK_SECONDS`; a failed round is not tried again before the next.
pub async fn run_confirm(work: ConfirmWork, max_rounds: u32) {
    let mut ticks = interval(Duration::from_secs(CONFIRM_TICK_SECONDS));
    ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut ledger = RoundLedger::default();
    for _round in 0..max_rounds {
        ticks.tick().await;
        ledger = settle_round(ledger, confirm_round(&work).await);
    }
}


pub async fn confirm_when_open(open: OpenFuture, work: ConfirmWork, max_rounds: u32) {
    open.await;
    run_confirm(work, max_rounds).await;
}


/// The production work: the two modules' own places, readers and clocks, for the one tenant of the module file.
pub fn confirm_work(
    commands: &CommandsRuntime,
    events: &EventsRuntime,
    engine: &Arc<ReloadEngine<PgSettings>>,
    permits: &Permits,
    tenant: &str,
    monotonic: &Arc<MonotonicFn>,
) -> Result<ConfirmWork, Box<dyn Error>> {
    let settings = Arc::clone(&events.settings);
    Ok(ConfirmWork {
        settings: Arc::new(move || FetchSettings::clone(&current_config(&settings))),
        scope: tenant_scope(tenant)?,
        clock: commands.clock,
        events_permits: Arc::clone(permits_of(permits, Module::Events)?),
        read: Arc::new(fetch_answered),
        raise: pg_raise(engine, permits_of(permits, Module::Commands)?, monotonic),
    })
}


/// The production entry `serve::run_on` calls: one task when both modules are selected, its first round once the server listens; drop it to stop.
pub fn start_confirm_when_open(
    commands: Option<&CommandsRuntime>,
    events: Option<&EventsRuntime>,
    engine: &Arc<ReloadEngine<PgSettings>>,
    permits: &Permits,
    tenant: &str,
    monotonic: &Arc<MonotonicFn>,
    listener: SharedListener,
) -> Result<Option<ClaimTask>, Box<dyn Error>> {
    match (commands, events) {
        (Some(issuer), Some(reader)) => {
            let work = confirm_work(issuer, reader, engine, permits, tenant, monotonic)?;
            Ok(Some(ClaimTask {
                handle: tokio::spawn(confirm_when_open(wait_open(listener), work, MAX_CONFIRM_ROUNDS)),
            }))
        }
        (Some(_issuer), None) => {
            tracing::warn!("confirmed order numbers cannot rise without the events module: a machine takes 900 orders of each class");
            Ok(None)
        }
        (None, _) => Ok(None),
    }
}
