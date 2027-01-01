use crate::support::{count_of, drain, locked, raise_reply, rig, Rig, AGENT, DEADLINE, SECOND, TENANT, THIRD};
use agent_command::model::{KeyClass, MAX_SEQUENCE_ADVANCE};
use command_issue::confirm::{
    full_rows, name_agent, plan_raises, raise_confirmed, AnsweredNumber, Raise, RaisePlan, Raised, SequenceRow, RAISE_SQL, ROWS_SQL,
};
use command_issue::error::IssueError;
use command_issue::limits::{MAX_AGENTS_PER_TENANT, MAX_NAMED_AGENTS, MAX_RAISES_PER_CALL, MAX_SEQUENCE_ROWS, MAX_UNCONFIRMED, RAISE_BUDGET_SECONDS};
use core_pg::error::PgError;
use core_pg::scope::tenant_scope;
use pg_fake::fake::Reply;
use std::error::Error;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};


const ROUTINE: KeyClass = KeyClass::Routine;


const SENSITIVE: KeyClass = KeyClass::Sensitive;


const LAST: u64 = 100;


const CONFIRMED: u64 = 40;


const GOOD: u64 = 60;


const LOWER: u64 = 50;


const FIRST_ABOVE_I64: u64 = 9_223_372_036_854_775_808;


const TWO_WRITES: usize = 2;


const THREE_WRITES: usize = 3;


const FULL_CALL: usize = 2_000;


const FULL_TABLE: usize = 20_000;


const FULL_TABLE_LIMIT: &str = "LIMIT 20001";


const SIX_AGENTS: usize = 6;


const NAMED: usize = 5;


const SIXTY_SECONDS: u64 = 60;


const LONG_ID: usize = 65;


const LONGEST_ID: usize = 64;


const LAST_ROW: i64 = 100;


const CONFIRMED_ROW: i64 = 40;


const WIDER_ROW: i64 = 200;


const WIDEST_ROW: i64 = 300;


const GOOD_ROW: i64 = 60;


const NEGATIVE: i64 = -1;


const MANY_UNKNOWN: usize = 100_000;


fn row(agent: &str, class: KeyClass, last: u64, confirmed: u64) -> SequenceRow {
    SequenceRow {
        agent_id: agent.to_owned(),
        class,
        last,
        confirmed,
    }
}


fn number(agent: &str, class: KeyClass, sequence: u64) -> AnsweredNumber {
    AnsweredNumber {
        agent_id: agent.to_owned(),
        class,
        sequence,
    }
}


fn raise(agent: &str, class: KeyClass, target: u64, width: u64) -> Result<Raise, Box<dyn Error>> {
    Ok(Raise {
        agent_id: agent.to_owned(),
        class,
        target: i64::try_from(target)?,
        width,
    })
}


fn plan_one(answers: &[AnsweredNumber]) -> RaisePlan {
    plan_raises(&[row(AGENT, ROUTINE, LAST, CONFIRMED)], answers, MAX_RAISES_PER_CALL)
}


fn nothing() -> Raised {
    Raised::default()
}


fn frozen() -> impl Fn() -> Instant + Send + Sync {
    let base = Instant::now();
    move || base
}


/// Still at the start for `reads` reads, then `later` after it.
fn jumping(reads: u64, later: Duration) -> impl Fn() -> Instant + Send + Sync {
    let base = Instant::now();
    let seen = AtomicU64::new(0);
    move || {
        if seen.fetch_add(1, Ordering::SeqCst) < reads {
            base
        } else {
            base + later
        }
    }
}


async fn rig_with(rows: &[(&str, &'static str, i64, i64)]) -> Result<Rig, Box<dyn Error>> {
    let rig = rig().await?;
    *locked(&rig.script.rows) = rows
        .iter()
        .map(|(agent, class, last, confirmed)| ((*agent).to_owned(), *class, *last, *confirmed))
        .collect();
    Ok(rig)
}


async fn three_agents() -> Result<(Rig, Vec<AnsweredNumber>), Box<dyn Error>> {
    let rig = rig_with(&[
        ("a", "routine", LAST_ROW, CONFIRMED_ROW),
        ("b", "routine", WIDEST_ROW, CONFIRMED_ROW),
        ("c", "routine", WIDER_ROW, CONFIRMED_ROW),
    ])
    .await?;
    Ok((rig, ["a", "b", "c"].map(|agent| number(agent, ROUTINE, GOOD)).to_vec()))
}


async fn run(rig: &Rig, answers: &[AnsweredNumber], cap: usize) -> Result<Raised, IssueError> {
    let scope = tenant_scope(TENANT)?;
    let budget = Duration::from_secs(RAISE_BUDGET_SECONDS);
    raise_confirmed(&rig.client, &scope, answers, cap, DEADLINE, budget, &frozen()).await
}


fn updates_and_params(rig: &mut Rig) -> (usize, Vec<String>) {
    let statements = drain(&mut rig.fake.statements);
    let bound = statements.iter().filter(|entry| entry.starts_with("PARAMS")).cloned().collect();
    (count_of(&statements, "UPDATE agent_command_sequences"), bound)
}


#[test]
fn a_number_between_confirmed_and_last_is_raised_to() -> Result<(), Box<dyn Error>> {
    let plan = plan_one(&[number(AGENT, ROUTINE, GOOD)]);
    assert_eq!(plan.raises, [raise(AGENT, ROUTINE, GOOD, LAST - CONFIRMED)?]);
    assert_eq!(plan.counts, nothing());
    let next = plan_one(&[number(AGENT, ROUTINE, CONFIRMED + 1)]);
    assert_eq!(next.raises, [raise(AGENT, ROUTINE, CONFIRMED + 1, LAST - CONFIRMED)?]);
    Ok(())
}


#[test]
fn last_itself_is_raised_to_and_the_next_number_is_ahead() -> Result<(), Box<dyn Error>> {
    assert_eq!(
        plan_one(&[number(AGENT, ROUTINE, LAST)]).raises,
        [raise(AGENT, ROUTINE, LAST, LAST - CONFIRMED)?]
    );
    let plan = plan_one(&[number(AGENT, ROUTINE, LAST + 1)]);
    assert!(plan.raises.is_empty());
    let expected = Raised {
        ahead: 1,
        ahead_agents: vec![AGENT.to_owned()],
        ..nothing()
    };
    assert_eq!(plan.counts, expected);
    Ok(())
}


#[test]
fn a_number_at_or_below_confirmed_is_current() -> Result<(), Box<dyn Error>> {
    let plan = plan_one(&[number(AGENT, ROUTINE, CONFIRMED), number(AGENT, ROUTINE, 1)]);
    assert!(plan.raises.is_empty());
    assert_eq!(
        plan.counts,
        Raised {
            current: TWO_WRITES,
            ..nothing()
        }
    );
    Ok(())
}


#[test]
fn a_zero_and_a_refused_agent_id_are_refused_even_with_a_row() -> Result<(), Box<dyn Error>> {
    let long = "a".repeat(LONG_ID);
    let bad = ["", "a'b", "-a", ".a", "a b", "a/b", long.as_str()];
    let rows = bad.map(|agent| row(agent, ROUTINE, LAST, 0));
    let answers = bad.map(|agent| number(agent, ROUTINE, GOOD));
    let plan = plan_raises(&rows, &answers, MAX_RAISES_PER_CALL);
    assert!(plan.raises.is_empty());
    assert_eq!(
        plan.counts,
        Raised {
            refused: bad.len(),
            ..nothing()
        }
    );
    let zero = plan_one(&[number(AGENT, ROUTINE, 0)]);
    assert!(zero.raises.is_empty());
    assert_eq!(zero.counts, Raised { refused: 1, ..nothing() });
    Ok(())
}


#[test]
fn an_agent_without_a_row_is_unknown_dots_and_long_ids_included() -> Result<(), Box<dyn Error>> {
    let longest = "a".repeat(LONGEST_ID);
    let answers = ["agent2", "a.b", longest.as_str()].map(|agent| number(agent, ROUTINE, GOOD));
    let plan = plan_one(&answers);
    assert!(plan.raises.is_empty());
    assert_eq!(
        plan.counts,
        Raised {
            unknown: answers.len(),
            ..nothing()
        }
    );
    Ok(())
}


#[test]
fn the_two_classes_of_one_agent_never_mix() -> Result<(), Box<dyn Error>> {
    let rows = [row(AGENT, ROUTINE, LAST, CONFIRMED), row(AGENT, SENSITIVE, LOWER, 0)];
    let sensitive = plan_raises(&rows, &[number(AGENT, SENSITIVE, LOWER)], MAX_RAISES_PER_CALL);
    assert_eq!(sensitive.raises, [raise(AGENT, SENSITIVE, LOWER, LOWER)?]);
    let routine = plan_raises(&rows, &[number(AGENT, ROUTINE, GOOD)], MAX_RAISES_PER_CALL);
    assert_eq!(routine.raises, [raise(AGENT, ROUTINE, GOOD, LAST - CONFIRMED)?]);
    let both = plan_raises(
        &rows,
        &[number(AGENT, ROUTINE, GOOD), number(AGENT, SENSITIVE, LOWER)],
        MAX_RAISES_PER_CALL,
    );
    assert_eq!(
        both.raises,
        [raise(AGENT, ROUTINE, GOOD, LAST - CONFIRMED)?, raise(AGENT, SENSITIVE, LOWER, LOWER)?]
    );
    let alone = plan_one(&[number(AGENT, SENSITIVE, GOOD)]);
    assert_eq!((alone.raises.len(), alone.counts.unknown), (0, 1));
    Ok(())
}


#[test]
fn of_two_numbers_the_highest_not_above_last_counts_in_any_order() -> Result<(), Box<dyn Error>> {
    let expected = [raise(AGENT, ROUTINE, GOOD, LAST - CONFIRMED)?];
    for pair in [[LOWER, GOOD], [GOOD, LOWER], [GOOD, GOOD]] {
        let plan = plan_one(&pair.map(|sequence| number(AGENT, ROUTINE, sequence)));
        assert_eq!(plan.raises, expected);
        assert_eq!(plan.counts, Raised { current: 1, ..nothing() });
    }
    for pair in [[LAST + 1, GOOD], [GOOD, LAST + 1]] {
        let plan = plan_one(&pair.map(|sequence| number(AGENT, ROUTINE, sequence)));
        assert_eq!(plan.raises, expected);
        assert_eq!(plan.counts.ahead, 1);
        assert_eq!(plan.counts.ahead_agents, [AGENT]);
    }
    Ok(())
}


#[test]
fn numbers_postgresql_cannot_hold_are_ahead() -> Result<(), Box<dyn Error>> {
    for sequence in [FIRST_ABOVE_I64, u64::MAX] {
        for last in [LAST, FIRST_ABOVE_I64 - 1, u64::MAX] {
            let plan = plan_raises(&[row(AGENT, ROUTINE, last, 0)], &[number(AGENT, ROUTINE, sequence)], MAX_RAISES_PER_CALL);
            assert!(plan.raises.is_empty());
            assert_eq!(plan.counts.ahead, 1);
        }
    }
    let odd = plan_raises(
        &[row(AGENT, ROUTINE, LAST, u64::MAX)],
        &[number(AGENT, ROUTINE, u64::MAX)],
        MAX_RAISES_PER_CALL,
    );
    assert_eq!((odd.counts.ahead, odd.counts.current), (1, 0));
    let largest = FIRST_ABOVE_I64 - 1;
    let plan = plan_raises(
        &[row(AGENT, ROUTINE, largest, 0)],
        &[number(AGENT, ROUTINE, largest)],
        MAX_RAISES_PER_CALL,
    );
    assert_eq!(plan.raises, [raise(AGENT, ROUTINE, largest, largest)?]);
    Ok(())
}


#[test]
fn one_call_plans_two_thousand_writes_widest_first() -> Result<(), Box<dyn Error>> {
    let rows = (0..=FULL_CALL)
        .map(|index| Ok(row(&format!("agent{index}"), ROUTINE, LAST + u64::try_from(index)?, CONFIRMED)))
        .collect::<Result<Vec<SequenceRow>, Box<dyn Error>>>()?;
    let answers = rows
        .iter()
        .map(|known| number(&known.agent_id, ROUTINE, GOOD))
        .collect::<Vec<AnsweredNumber>>();
    let plan = plan_raises(&rows, &answers, MAX_RAISES_PER_CALL);
    assert_eq!(plan.raises.len(), FULL_CALL);
    assert_eq!(plan.counts, Raised { deferred: 1, ..nothing() });
    assert!(plan.raises.is_sorted_by(|left, right| left.width > right.width));
    let first = plan.raises.first().ok_or("no write")?;
    assert_eq!(first.agent_id, format!("agent{FULL_CALL}"));
    assert!(plan.raises.iter().all(|planned| planned.agent_id != "agent0"));
    Ok(())
}


#[test]
fn six_agents_ahead_are_counted_and_five_are_named_once_each() -> Result<(), Box<dyn Error>> {
    let rows = (0..SIX_AGENTS)
        .map(|index| row(&format!("agent{index}"), ROUTINE, 1, 0))
        .collect::<Vec<SequenceRow>>();
    let answers = rows
        .iter()
        .map(|known| number(&known.agent_id, ROUTINE, SECOND))
        .collect::<Vec<AnsweredNumber>>();
    let plan = plan_raises(&rows, &answers, MAX_RAISES_PER_CALL);
    assert_eq!(plan.counts.ahead, SIX_AGENTS);
    assert_eq!(plan.counts.ahead_agents, ["agent0", "agent1", "agent2", "agent3", "agent4"]);
    assert_eq!(MAX_NAMED_AGENTS, NAMED);
    let mut names = Vec::new();
    name_agent(&mut names, "a");
    name_agent(&mut names, "a");
    name_agent(&mut names, "b");
    assert_eq!(names, ["a", "b"]);
    Ok(())
}


#[test]
fn a_hundred_thousand_unknown_agents_plan_nothing() -> Result<(), Box<dyn Error>> {
    let answers = (0..MANY_UNKNOWN)
        .map(|index| number(&format!("ghost{index}"), ROUTINE, GOOD))
        .collect::<Vec<AnsweredNumber>>();
    let plan = plan_one(&answers);
    assert!(plan.raises.is_empty());
    assert_eq!(
        plan.counts,
        Raised {
            unknown: MANY_UNKNOWN,
            ..nothing()
        }
    );
    Ok(())
}


#[test]
fn a_row_at_the_limit_is_full_until_it_is_raised() -> Result<(), Box<dyn Error>> {
    let at_limit = [row(AGENT, ROUTINE, MAX_UNCONFIRMED, 0)];
    assert_eq!(full_rows(&at_limit, &[]), (1, vec![AGENT.to_owned()]));
    assert_eq!(full_rows(&[row(AGENT, ROUTINE, MAX_UNCONFIRMED - 1, 0)], &[]), (0, vec![]));
    assert_eq!(full_rows(&at_limit, &[raise(AGENT, ROUTINE, 1, MAX_UNCONFIRMED)?]), (0, vec![]));
    assert_eq!(full_rows(&at_limit, &[raise(AGENT, SENSITIVE, 1, MAX_UNCONFIRMED)?]).0, 1);
    let far = [row(AGENT, ROUTINE, MAX_UNCONFIRMED + SECOND, 0)];
    assert_eq!(full_rows(&far, &[raise(AGENT, ROUTINE, 1, MAX_UNCONFIRMED)?]).0, 1);
    let many = (0..SIX_AGENTS)
        .map(|index| row(&format!("agent{index}"), ROUTINE, MAX_UNCONFIRMED, 0))
        .collect::<Vec<SequenceRow>>();
    let (count, names) = full_rows(&many, &[]);
    assert_eq!((count, names.len()), (SIX_AGENTS, NAMED));
    Ok(())
}


#[test]
fn the_production_bounds_and_the_statements_are_pinned() -> Result<(), Box<dyn Error>> {
    assert_eq!(
        (MAX_RAISES_PER_CALL, MAX_SEQUENCE_ROWS, RAISE_BUDGET_SECONDS),
        (FULL_CALL, FULL_TABLE, SIXTY_SECONDS)
    );
    assert_eq!(u64::try_from(MAX_SEQUENCE_ROWS)?, MAX_AGENTS_PER_TENANT * SECOND);
    assert_eq!(FULL_TABLE_LIMIT, format!("LIMIT {}", MAX_SEQUENCE_ROWS + 1));
    const { assert!(MAX_UNCONFIRMED < MAX_SEQUENCE_ADVANCE) };
    assert_eq!(
        ROWS_SQL,
        format!("SELECT agent_id, class, last, confirmed FROM agent_command_sequences WHERE tenant = $1 {FULL_TABLE_LIMIT}")
    );
    assert_eq!(
        RAISE_SQL,
        "UPDATE agent_command_sequences SET confirmed = $4 WHERE tenant = $1 AND agent_id = $2 AND class = $3::text \
         AND confirmed < $4 AND last >= $4 RETURNING confirmed"
    );
    Ok(())
}


#[tokio::test]
async fn each_write_binds_the_tenant_the_agent_the_class_and_the_number() -> Result<(), Box<dyn Error>> {
    let mut rig = rig_with(&[
        (AGENT, "routine", LAST_ROW, CONFIRMED_ROW),
        (AGENT, "sensitive", WIDER_ROW, CONFIRMED_ROW),
        ("full1", "routine", WIDER_ROW * CONFIRMED_ROW, 0),
    ])
    .await?;
    let answers = [
        number(AGENT, ROUTINE, GOOD),
        number(AGENT, SENSITIVE, LOWER),
        number("ghost", ROUTINE, 1),
        number(AGENT, ROUTINE, LAST + 1),
        number("a'b", ROUTINE, 1),
        number(AGENT, ROUTINE, CONFIRMED),
    ];
    let expected = Raised {
        raised: TWO_WRITES,
        current: 1,
        ahead: 1,
        unknown: 1,
        refused: 1,
        deferred: 0,
        full: 1,
        ahead_agents: vec![AGENT.to_owned()],
        full_agents: vec!["full1".to_owned()],
    };
    assert_eq!(run(&rig, &answers, MAX_RAISES_PER_CALL).await?, expected);
    let (updates, bound) = updates_and_params(&mut rig);
    assert_eq!(updates, TWO_WRITES);
    assert_eq!(bound, ["PARAMS acme", "PARAMS acme|agent1|sensitive|50", "PARAMS acme|agent1|routine|60"]);
    Ok(())
}


#[tokio::test]
async fn the_cap_writes_the_widest_and_defers_the_rest() -> Result<(), Box<dyn Error>> {
    let (mut rig, answers) = three_agents().await?;
    let done = run(&rig, &answers, TWO_WRITES).await?;
    assert_eq!((done.raised, done.deferred), (TWO_WRITES, 1));
    let (updates, bound) = updates_and_params(&mut rig);
    assert_eq!(updates, TWO_WRITES);
    assert_eq!(bound, ["PARAMS acme", "PARAMS acme|b|routine|60", "PARAMS acme|c|routine|60"]);
    Ok(())
}


#[tokio::test]
async fn an_update_that_returns_no_row_is_current_and_not_raised() -> Result<(), Box<dyn Error>> {
    let (mut rig, answers) = three_agents().await?;
    locked(&rig.script.raise_replies).extend([raise_reply(Some(GOOD_ROW)), raise_reply(None)]);
    let done = run(&rig, &answers, MAX_RAISES_PER_CALL).await?;
    assert_eq!((done.raised, done.current, done.deferred), (TWO_WRITES, 1, 0));
    assert_eq!(updates_and_params(&mut rig).0, THREE_WRITES);
    Ok(())
}


#[tokio::test]
async fn a_spent_budget_stops_the_writes_and_defers_the_rest() -> Result<(), Box<dyn Error>> {
    let (mut rig, answers) = three_agents().await?;
    locked(&rig.script.rows).push(("late".to_owned(), "routine", i64::try_from(MAX_UNCONFIRMED)?, 0));
    let scope = tenant_scope(TENANT)?;
    let production = Duration::from_secs(RAISE_BUDGET_SECONDS);
    let with_late = [answers.as_slice(), &[number("late", ROUTINE, GOOD)]].concat();
    let sixty = jumping(THIRD, Duration::from_secs(SIXTY_SECONDS));
    let done = raise_confirmed(&rig.client, &scope, &with_late, MAX_RAISES_PER_CALL, DEADLINE, production, &sixty).await?;
    assert_eq!((done.raised, done.deferred, done.full), (TWO_WRITES, TWO_WRITES, 0));
    assert_eq!(updates_and_params(&mut rig).0, TWO_WRITES);
    let under = jumping(THIRD, Duration::from_secs(SIXTY_SECONDS - 1));
    let all = raise_confirmed(&rig.client, &scope, &answers, MAX_RAISES_PER_CALL, DEADLINE, production, &under).await?;
    assert_eq!((all.raised, all.deferred, all.full), (THREE_WRITES, 0, 1));
    let spent = jumping(1, Duration::from_secs(SIXTY_SECONDS));
    let none = raise_confirmed(&rig.client, &scope, &with_late, MAX_RAISES_PER_CALL, DEADLINE, production, &spent).await?;
    assert_eq!((none.raised, none.deferred), (0, with_late.len()));
    assert_eq!((none.full, none.full_agents), (1, vec!["late".to_owned()]));
    Ok(())
}


#[tokio::test]
async fn an_error_at_the_second_write_is_returned_and_the_first_one_stays() -> Result<(), Box<dyn Error>> {
    let (mut rig, answers) = three_agents().await?;
    locked(&rig.script.raise_replies).extend([raise_reply(Some(GOOD_ROW)), Reply::Error("57014")]);
    let failed = run(&rig, &answers, MAX_RAISES_PER_CALL).await;
    assert!(matches!(failed, Err(IssueError::Pg(PgError::StatementTimeout { .. }))), "{failed:?}");
    let statements = drain(&mut rig.fake.statements);
    assert_eq!(count_of(&statements, "UPDATE agent_command_sequences"), TWO_WRITES);
    assert_eq!(count_of(&statements, "BEGIN") + count_of(&statements, "ROLLBACK"), 0);
    let again = run(&rig, &answers, MAX_RAISES_PER_CALL).await?;
    assert_eq!(again.raised, THREE_WRITES);
    Ok(())
}


#[tokio::test]
async fn a_second_run_on_raised_rows_writes_nothing() -> Result<(), Box<dyn Error>> {
    let mut rig = rig_with(&[(AGENT, "routine", LAST_ROW, GOOD_ROW)]).await?;
    let done = run(&rig, &[number(AGENT, ROUTINE, GOOD)], MAX_RAISES_PER_CALL).await?;
    assert_eq!(done, Raised { current: 1, ..nothing() });
    assert_eq!(updates_and_params(&mut rig).0, 0);
    Ok(())
}


#[tokio::test]
async fn one_row_over_the_bound_is_a_named_error_and_no_write() -> Result<(), Box<dyn Error>> {
    let mut rig = rig().await?;
    let fill = |count: usize| {
        (0..count)
            .map(|index| (format!("agent{index}"), "routine", LAST_ROW, CONFIRMED_ROW))
            .collect::<Vec<_>>()
    };
    *locked(&rig.script.rows) = fill(FULL_TABLE + 1);
    let answers = [number(AGENT, ROUTINE, GOOD)];
    let refused = run(&rig, &answers, MAX_RAISES_PER_CALL).await.err().ok_or("raised")?;
    assert!(matches!(refused, IssueError::TooManyRows), "{refused}");
    assert_eq!(updates_and_params(&mut rig).0, 0);
    *locked(&rig.script.rows) = fill(FULL_TABLE);
    assert_eq!(run(&rig, &answers, MAX_RAISES_PER_CALL).await?.raised, 1);
    Ok(())
}


#[tokio::test]
async fn a_failed_read_and_a_row_out_of_range_raise_nothing() -> Result<(), Box<dyn Error>> {
    let answers = [number(AGENT, ROUTINE, GOOD)];
    let bad = [
        (AGENT, "other", LAST_ROW, CONFIRMED_ROW),
        (AGENT, "routine", NEGATIVE, 0),
        (AGENT, "routine", LAST_ROW, NEGATIVE),
    ];
    for stored in bad {
        let mut rig = rig_with(&[stored]).await?;
        assert!(matches!(run(&rig, &answers, MAX_RAISES_PER_CALL).await, Err(IssueError::Range)));
        assert_eq!(updates_and_params(&mut rig).0, 0);
    }
    let mut failing = rig().await?;
    locked(&failing.script.failing).push((ROWS_SQL, "42501"));
    assert!(matches!(run(&failing, &answers, MAX_RAISES_PER_CALL).await, Err(IssueError::Pg(_))));
    assert_eq!(updates_and_params(&mut failing).0, 0);
    Ok(())
}
