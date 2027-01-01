use crate::error::IssueError;
use crate::issue::check_agent_id;
use crate::limits::{MAX_NAMED_AGENTS, MAX_SEQUENCE_ROWS, MAX_UNCONFIRMED};
use crate::sequence::{check_gap, column_number};
use crate::types::MonotonicFn;
use agent_command::keys::class_name;
use agent_command::model::KeyClass;
use core_pg::query::{column_text, scoped_query};
use core_pg::scope::TenantScope;
use std::cmp::Reverse;
use std::collections::BTreeMap;
use std::time::Duration;
use tokio_postgres::{Client, Row};


/// Param: `$1` tenant. One row over `MAX_SEQUENCE_ROWS`, so that a tenant over the bound is seen.
pub const ROWS_SQL: &str = "SELECT agent_id, class, last, confirmed FROM agent_command_sequences WHERE tenant = $1 LIMIT 20001";


/// Params: `$1` tenant, `$2` agent, `$3` class, `$4` the answered number. Both bounds are checked again under the row lock; no row back means no write.
pub const RAISE_SQL: &str = "UPDATE agent_command_sequences SET confirmed = $4 \
    WHERE tenant = $1 AND agent_id = $2 AND class = $3::text AND confirmed < $4 AND last >= $4 RETURNING confirmed";


const LAST_COLUMN: usize = 2;


const CONFIRMED_COLUMN: usize = 3;


/// One number an agent answered, as the caller took it from the events store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnsweredNumber {
    pub agent_id: String,
    pub class: KeyClass,
    pub sequence: u64,
}


/// One row of the table: one agent and one class.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SequenceRow {
    pub agent_id: String,
    pub class: KeyClass,
    pub last: u64,
    pub confirmed: u64,
}


/// One write to send; `target` is above `confirmed` and at or below `last`, `width` is `last - confirmed` before it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Raise {
    pub agent_id: String,
    pub class: KeyClass,
    pub target: i64,
    pub width: u64,
}


/// What one call did: each answer is in exactly one of the first six counts; `full` counts the rows still at the limit after the writes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Raised {
    pub raised: usize,
    pub current: usize,
    pub ahead: usize,
    pub unknown: usize,
    pub refused: usize,
    pub deferred: usize,
    pub full: usize,
    pub ahead_agents: Vec<String>,
    pub full_agents: Vec<String>,
}


/// The writes to send, widest first, and the counts of the answers that give none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RaisePlan {
    pub raises: Vec<Raise>,
    pub counts: Raised,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Refused,
    Unknown,
    Ahead,
    Current,
    Raise { target: i64, width: u64 },
}


/// The number is compared with `last` before its conversion: one that PostgreSQL cannot hold was never issued.
pub fn judge_answer(row: Option<&SequenceRow>, answer: &AnsweredNumber) -> Verdict {
    if check_agent_id(&answer.agent_id).is_err() || answer.sequence == 0 {
        Verdict::Refused
    } else {
        match row {
            None => Verdict::Unknown,
            Some(known) if answer.sequence > known.last => Verdict::Ahead,
            Some(known) if answer.sequence <= known.confirmed => Verdict::Current,
            Some(known) => i64::try_from(answer.sequence).map_or(Verdict::Ahead, |target| Verdict::Raise {
                target,
                width: known.last.saturating_sub(known.confirmed),
            }),
        }
    }
}


/// Each agent once, `MAX_NAMED_AGENTS` at most; the count beside the list is never cut.
pub fn name_agent(names: &mut Vec<String>, agent: &str) {
    if names.len() < MAX_NAMED_AGENTS && !names.iter().any(|name| name == agent) {
        names.push(agent.to_owned());
    }
}


/// Decides every answer; of two good numbers for one agent and class the highest is kept and the other is `current`.
pub fn plan_raises(rows: &[SequenceRow], answered: &[AnsweredNumber], max_updates: usize) -> RaisePlan {
    let known = rows
        .iter()
        .map(|row| ((row.agent_id.as_str(), class_name(row.class)), row))
        .collect::<BTreeMap<(&str, &str), &SequenceRow>>();
    let mut counts = Raised::default();
    let mut best = BTreeMap::<(&str, &str), Raise>::new();
    let mut good = 0;
    for answer in answered {
        let key = (answer.agent_id.as_str(), class_name(answer.class));
        match judge_answer(known.get(&key).copied(), answer) {
            Verdict::Refused => counts.refused += 1,
            Verdict::Unknown => counts.unknown += 1,
            Verdict::Current => counts.current += 1,
            Verdict::Ahead => {
                counts.ahead += 1;
                name_agent(&mut counts.ahead_agents, &answer.agent_id);
            }
            Verdict::Raise { target, width } => {
                good += 1;
                let raise = best.entry(key).or_insert_with(|| Raise {
                    agent_id: answer.agent_id.clone(),
                    class: answer.class,
                    target,
                    width,
                });
                raise.target = raise.target.max(target);
            }
        }
    }
    let mut raises = best.into_values().collect::<Vec<Raise>>();
    counts.current += good - raises.len();
    raises.sort_by_key(|raise| Reverse(raise.width));
    counts.deferred = raises.len().saturating_sub(max_updates);
    raises.truncate(max_updates);
    RaisePlan { raises, counts }
}


/// The rows whose next order is still refused `SequenceGap` once `settled` is written: how many, and the first agents.
pub fn full_rows(rows: &[SequenceRow], settled: &[Raise]) -> (usize, Vec<String>) {
    let targets = settled
        .iter()
        .map(|raise| ((raise.agent_id.as_str(), class_name(raise.class)), raise.target.unsigned_abs()))
        .collect::<BTreeMap<(&str, &str), u64>>();
    let mut names = Vec::new();
    let mut count = 0;
    for row in rows {
        let key = (row.agent_id.as_str(), class_name(row.class));
        let confirmed = targets.get(&key).copied().unwrap_or(row.confirmed);
        if check_gap(row.last, confirmed, MAX_UNCONFIRMED).is_err() {
            count += 1;
            name_agent(&mut names, &row.agent_id);
        }
    }
    (count, names)
}


pub fn sequence_row(row: &Row) -> Result<SequenceRow, IssueError> {
    let word = column_text(row, 1)?;
    let class = [KeyClass::Routine, KeyClass::Sensitive]
        .into_iter()
        .find(|class| class_name(*class) == word)
        .ok_or(IssueError::Range)?;
    Ok(SequenceRow {
        agent_id: column_text(row, 0)?,
        class,
        last: column_number(row, LAST_COLUMN)?,
        confirmed: column_number(row, CONFIRMED_COLUMN)?,
    })
}


pub async fn read_rows(client: &Client, scope: &TenantScope, deadline: Duration) -> Result<Vec<SequenceRow>, IssueError> {
    let rows = scoped_query(client, scope, ROWS_SQL, &[], deadline).await?;
    if rows.len() > MAX_SEQUENCE_ROWS {
        Err(IssueError::TooManyRows)
    } else {
        rows.iter().map(sequence_row).collect()
    }
}


/// `false`: the row changed since it was read (another platform was faster) and nothing was written.
pub async fn send_raise(client: &Client, scope: &TenantScope, raise: &Raise, deadline: Duration) -> Result<bool, IssueError> {
    let class = class_name(raise.class);
    let written = scoped_query(client, scope, RAISE_SQL, &[&raise.agent_id, &class, &raise.target], deadline).await?;
    Ok(!written.is_empty())
}


/// Raises `confirmed` to the numbers the agents answered, never `last` and never a new row; each write stands alone, so an error keeps the earlier ones.
pub async fn raise_confirmed(
    client: &Client,
    scope: &TenantScope,
    answered: &[AnsweredNumber],
    max_updates: usize,
    deadline: Duration,
    budget: Duration,
    clock: &MonotonicFn,
) -> Result<Raised, IssueError> {
    let started = clock();
    let rows = read_rows(client, scope, deadline).await?;
    let RaisePlan { raises, mut counts } = plan_raises(&rows, answered, max_updates);
    let mut settled = Vec::with_capacity(raises.len());
    for raise in raises {
        if clock().saturating_duration_since(started) >= budget {
            counts.deferred += 1;
        } else {
            if send_raise(client, scope, &raise, deadline).await? {
                counts.raised += 1;
            } else {
                counts.current += 1;
            }
            settled.push(raise);
        }
    }
    (counts.full, counts.full_agents) = full_rows(&rows, &settled);
    Ok(counts)
}
