use crate::proof::issue_once;
use crate::types::Slots;
use agent_command::model::KeyClass;
use command_issue::confirm::{raise_confirmed, AnsweredNumber, Raised};
use command_issue::error::IssueError;
use command_issue::limits::{MAX_RAISES_PER_CALL, RAISE_BUDGET_SECONDS};
use core_pg::connect::connect;
use core_pg::scope::tenant_scope;
use core_pg::settings::load_settings;
use std::error::Error;
use std::io::{stdin, stdout, BufRead, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio_postgres::Client;


const TENANT: &str = "lab";


/// Between two raises of one connection, so that the raises last as long as the issues.
const PAUSE: Duration = Duration::from_millis(20);


const BAD_LINE: &str = "an answer is: <agent> <routine|sensitive> <number>";


const PAIR_SQL: &str = "SELECT last, confirmed FROM agent_command_sequences WHERE tenant = $1 AND agent_id = $2 AND class = 'routine'";


fn answer_of(line: &str) -> Result<AnsweredNumber, Box<dyn Error>> {
    let mut words = line.split(' ');
    match (words.next(), words.next(), words.next(), words.next()) {
        (Some(agent), Some(class), Some(sequence), None) => Ok(AnsweredNumber {
            agent_id: agent.to_owned(),
            class: if class == "sensitive" { KeyClass::Sensitive } else { KeyClass::Routine },
            sequence: sequence.parse()?,
        }),
        _ => Err(BAD_LINE.into()),
    }
}


async fn raise(client: &Client, tenant: &str, answered: &[AnsweredNumber], deadline: u64) -> Result<Raised, IssueError> {
    raise_confirmed(
        client,
        &tenant_scope(tenant)?,
        answered,
        MAX_RAISES_PER_CALL,
        Duration::from_secs(deadline),
        Duration::from_secs(RAISE_BUDGET_SECONDS),
        &Instant::now,
    )
    .await
}


/// One production call; the answers come on stdin, one per line. Prints the result, the time and the peak memory of the process.
pub async fn raise_from_stdin(settings: &Path, tenant: &str, deadline: u64) -> Result<(), Box<dyn Error>> {
    let answered = stdin()
        .lock()
        .lines()
        .map(|line| answer_of(&line?))
        .collect::<Result<Vec<AnsweredNumber>, Box<dyn Error>>>()?;
    let client = connect(&load_settings(settings)?).await?;
    let started = Instant::now();
    let outcome = raise(&client, tenant, &answered, deadline).await;
    let elapsed = started.elapsed();
    let status = std::fs::read_to_string("/proc/self/status")?;
    let peak = status.lines().find(|line| line.starts_with("VmHWM")).unwrap_or("VmHWM unknown");
    let mut out = stdout();
    writeln!(out, "answers={} {outcome:?}", answered.len())?;
    writeln!(out, "elapsed_ms={} {peak}", elapsed.as_millis())?;
    Ok(())
}


/// One connection raises to the `last` it has just read, `rounds` times, and counts the reads where `confirmed` is above `last` or went down.
async fn raise_rounds(settings: PathBuf, agent: String, rounds: u64) -> Result<(usize, u64), String> {
    let loaded = load_settings(&settings).map_err(|error| error.to_string())?;
    let client = connect(&loaded).await.map_err(|error| error.to_string())?;
    let mut written = 0;
    let mut wrong = 0;
    let mut seen = 0;
    for _round in 0..rounds {
        let rows = client.query(PAIR_SQL, &[&TENANT, &agent]).await.map_err(|error| error.to_string())?;
        for row in rows {
            let last = row.try_get::<usize, i64>(0).map_err(|error| error.to_string())?;
            let confirmed = row.try_get::<usize, i64>(1).map_err(|error| error.to_string())?;
            wrong += u64::from(confirmed > last || confirmed < seen);
            seen = confirmed;
            let answered = [AnsweredNumber {
                agent_id: agent.clone(),
                class: KeyClass::Routine,
                sequence: last.unsigned_abs(),
            }];
            let done = raise(&client, TENANT, &answered, RAISE_BUDGET_SECONDS)
                .await
                .map_err(|error| error.to_string())?;
            written += done.raised;
        }
        tokio::time::sleep(PAUSE).await;
    }
    Ok((written, wrong))
}


/// `rounds` issues and `rounds` raises on one agent, each side on `connections` connections.
pub async fn parallel(settings: &Path, agent: &str, connections: u64, rounds: u64, slots: Arc<Slots>) -> Result<(), Box<dyn Error>> {
    let each = rounds / connections;
    let raises: Vec<_> = (0..connections)
        .map(|_index| tokio::spawn(raise_rounds(settings.to_owned(), agent.to_owned(), each)))
        .collect();
    let issues: Vec<_> = (0..connections)
        .map(|_index| tokio::spawn(issue_once(settings.to_owned(), agent.to_owned(), each, Arc::clone(&slots))))
        .collect();
    let mut issued = Vec::new();
    for task in issues {
        issued.extend(task.await?.map_err(|error| error.to_string())?);
    }
    let mut written = 0;
    let mut wrong = 0;
    for task in raises {
        let (some, bad) = task.await??;
        written += some;
        wrong += bad;
    }
    let mut out = stdout();
    writeln!(
        out,
        "issued={} highest={:?} raises_called={} raises_written={written} wrong_reads={wrong}",
        issued.len(),
        issued.iter().max(),
        each * connections
    )?;
    Ok(())
}
