use crate::config::{validate_clickhouse, ClickhouseConfig, ClickhouseError, FeedConfig};
use crate::error::pg_category;
use crate::files::read_trusted;
use crate::model::Ioc;
use crate::store::{
    checked_column_ddl, dictionary_ddl, drop_dictionary_statement, drop_statement, epoch_u32, exists_statement, feed_table_ddl, insert_plan,
    insert_statement, leftover_statement, leftover_tokens, legacy_count_statement, migrate_statement, quote_identifier, rename_statement,
    settings_for, staging_count_statement, staging_table_ddl, table_ddl, tlp_column_ddl, Batch, StoreError, LEFTOVER_REPLY_BYTES,
};
use core_pg::error::PgError;
use core_pg::password::read_password;
use serde::Serialize;
use siem_ingest::clickhouse::{classify_reply, classify_transport, exception_code, new_agent, KEY_HEADER, MAX_CA_BYTES, USER_HEADER};
use siem_ingest::error::{InsertClass, InsertError};
use siem_ingest::settings::is_loopback_http;
use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::io::{ErrorKind, Read};
use std::str::Utf8Error;
use std::time::Duration;
use thiserror::Error;
use time::OffsetDateTime;
use ureq::Agent;


#[derive(Debug, Error)]
pub enum LoadError {
    #[error(transparent)]
    Settings(#[from] ClickhouseError),
    #[error("the ClickHouse password file could not be used: {}", pg_category(.0))]
    Password(#[source] PgError),
    #[error("the ClickHouse password is not valid UTF-8")]
    PasswordEncoding(#[source] Utf8Error),
    #[error("the ClickHouse CA file could not be used: {}", pg_category(.0))]
    CaFile(#[source] PgError),
    #[error(transparent)]
    Agent(#[from] InsertError),
    #[error(transparent)]
    Statement(#[from] StoreError),
    #[error("schema statement refused: {0:?}")]
    Schema(InsertClass),
    #[error("the per-feed table existence check gave no usable answer")]
    ExistsReply,
    #[error("the answer could not be read: {0:?}")]
    AnswerRead(ErrorKind),
    #[error("the row count of the copy gave no usable answer")]
    CountReply,
    #[error("a leftover staging table could not be dropped: {0:?}")]
    StagingDrop(InsertClass),
    #[error("the staging table holds {staging} rows where the legacy table holds {legacy}")]
    CopyMismatch { legacy: u64, staging: u64 },
    #[error("the staging table could not be renamed to the per-feed table: {0:?}")]
    RenameRefused(InsertClass),
}


/// The batch that stopped the load: its position, its row count and the failure class (the server's text is never read).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BatchFailure {
    pub index: usize,
    pub rows: usize,
    pub class: InsertClass,
}


/// `rows_per_batch` lists the batches stored before any failure, in order; the rest of the plan was not sent.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LoadOutcome {
    pub rows_per_batch: Vec<usize>,
    pub batches_planned: usize,
    pub not_canonical: u64,
    pub failure: Option<BatchFailure>,
}


/// The `run` command's report line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LoadSummary {
    pub clickhouse_rows_sent: usize,
    pub clickhouse_batches_stored: usize,
    pub clickhouse_batches_failed: usize,
    pub clickhouse_rows_not_canonical: u64,
    pub failed_batch: Option<usize>,
    pub error: Option<String>,
}


pub fn summarise(result: &Result<LoadOutcome, LoadError>) -> LoadSummary {
    match result {
        Ok(outcome) => LoadSummary {
            clickhouse_rows_sent: outcome.rows_per_batch.iter().sum(),
            clickhouse_batches_stored: outcome.rows_per_batch.len(),
            clickhouse_batches_failed: outcome.batches_planned - outcome.rows_per_batch.len(),
            clickhouse_rows_not_canonical: outcome.not_canonical,
            failed_batch: outcome.failure.map(|failure| failure.index),
            error: outcome.failure.map(|failure| format!("batch refused: {:?}", failure.class)),
        },
        Err(error) => LoadSummary {
            clickhouse_rows_sent: 0,
            clickhouse_batches_stored: 0,
            clickhouse_batches_failed: 0,
            clickhouse_rows_not_canonical: 0,
            failed_batch: None,
            error: Some(error.to_string()),
        },
    }
}


/// The CA file is read again at every load, through an `O_NONBLOCK` handle that must be a regular file, so a swapped CA applies at once.
pub fn agent_for(config: &ClickhouseConfig) -> Result<Agent, LoadError> {
    let pem = config
        .ca_file
        .as_deref()
        .map(|path| read_trusted(path, MAX_CA_BYTES).map_err(LoadError::CaFile))
        .transpose()?;
    Ok(new_agent(pem.as_deref().map(Vec::as_slice), !is_loopback_http(&config.url))?)
}


/// One request under what is left of the global deadline; a spent deadline sends nothing. The server's own message is never read.
pub fn post(
    agent: &Agent,
    config: &ClickhouseConfig,
    password: &str,
    statement: Option<&str>,
    body: String,
    remaining: Duration,
) -> Option<InsertClass> {
    if remaining.is_zero() {
        Some(InsertClass::Timeout)
    } else {
        let base = agent.post(&config.url).header(USER_HEADER, &config.user).header(KEY_HEADER, password);
        let request = statement.iter().fold(base, |builder, text| builder.query("query", *text));
        let reply = request
            .config()
            .timeout_global(Some(remaining))
            .http_status_as_error(false)
            .build()
            .send(body);
        match reply {
            Ok(response) => classify_reply(response.status(), exception_code(response.headers())),
            Err(error) => Some(classify_transport(&error)),
        }
    }
}


/// Database and per-feed table `IF NOT EXISTS`, then the dictionary dropped and created again (`CREATE OR REPLACE` needs grants on `_tmp_replace_*`).
pub fn schema_statements(config: &ClickhouseConfig) -> Result<Vec<String>, StoreError> {
    Ok(vec![
        format!("CREATE DATABASE IF NOT EXISTS {}", quote_identifier(&config.database)?),
        feed_table_ddl(&config.database, &config.table)?,
        drop_dictionary_statement(&config.database, &config.dictionary)?,
        dictionary_ddl(
            &config.database,
            &config.table,
            &config.dictionary,
            &config.dictionary_user,
            config.dictionary_port,
        )?,
    ])
}


/// The start step before the copy: the legacy table `IF NOT EXISTS` with its columns (so the copy has a source on a new deployment); the per-feed table is never created here.
pub fn prepare_statements(config: &ClickhouseConfig) -> Result<Vec<String>, StoreError> {
    Ok(vec![
        format!("CREATE DATABASE IF NOT EXISTS {}", quote_identifier(&config.database)?),
        table_ddl(&config.database, &config.table)?,
        tlp_column_ddl(&config.database, &config.table)?,
        checked_column_ddl(&config.database, &config.table)?,
    ])
}


/// Runs the statements in order under `budget` less what `elapsed` has counted, and stops at the first refusal.
pub fn run_statements(
    agent: &Agent,
    config: &ClickhouseConfig,
    password: &str,
    statements: Vec<String>,
    budget: Duration,
    elapsed: &dyn Fn() -> Duration,
) -> Result<(), LoadError> {
    statements.into_iter().try_for_each(|statement| {
        post(agent, config, password, None, statement, budget.saturating_sub(elapsed())).map_or(Ok(()), |class| Err(LoadError::Schema(class)))
    })
}


/// Runs the schema statements in order under the load's `timeout_ms` and stops at the first refusal.
pub fn ensure_schema(agent: &Agent, config: &ClickhouseConfig, password: &str, elapsed: &dyn Fn() -> Duration) -> Result<(), LoadError> {
    run_statements(
        agent,
        config,
        password,
        schema_statements(config)?,
        Duration::from_millis(config.timeout_ms),
        elapsed,
    )
}


/// The most bytes read from a count or existence answer (`1` or `0`, or a number, and a line end).
pub const EXISTS_REPLY_BYTES: u64 = 16;


/// Reads whether the per-feed table exists under what is left of the deadline; anything but `1` or `0` is `ExistsReply`.
pub fn table_exists(agent: &Agent, config: &ClickhouseConfig, password: &str, remaining: Duration) -> Result<bool, LoadError> {
    let statement = exists_statement(&config.database, &config.table)?;
    let answer = read_answer(agent, config, password, &statement, EXISTS_REPLY_BYTES, remaining)?;
    match answer.trim() {
        "1" => Ok(true),
        "0" => Ok(false),
        _ => Err(LoadError::ExistsReply),
    }
}


/// Reads a count under what is left of the deadline; anything but digits is `CountReply`.
pub fn row_count(agent: &Agent, config: &ClickhouseConfig, password: &str, statement: &str, remaining: Duration) -> Result<u64, LoadError> {
    let answer = read_answer(agent, config, password, statement, EXISTS_REPLY_BYTES, remaining)?;
    answer.trim().parse::<u64>().map_err(|_| LoadError::CountReply)
}


/// One statement whose short text answer is read (at most `max_bytes`); a spent deadline sends nothing, the server's own message is never read.
pub fn read_answer(
    agent: &Agent,
    config: &ClickhouseConfig,
    password: &str,
    statement: &str,
    max_bytes: u64,
    remaining: Duration,
) -> Result<String, LoadError> {
    if remaining.is_zero() {
        Err(LoadError::Schema(InsertClass::Timeout))
    } else {
        let response = agent
            .post(&config.url)
            .header(USER_HEADER, &config.user)
            .header(KEY_HEADER, password)
            .query("query", statement)
            .config()
            .timeout_global(Some(remaining))
            .http_status_as_error(false)
            .build()
            .send(String::new())
            .map_err(|error| LoadError::Schema(classify_transport(&error)))?;
        if let Some(class) = classify_reply(response.status(), exception_code(response.headers())) {
            Err(LoadError::Schema(class))
        } else {
            let mut answer = String::new();
            response
                .into_body()
                .into_reader()
                .take(max_bytes)
                .read_to_string(&mut answer)
                .map_err(|error| LoadError::AnswerRead(error.kind()))?;
            Ok(answer)
        }
    }
}


/// One statement under `budget` less what `elapsed` has counted; a refusal is the error `named` makes of its class.
pub fn run_named(
    agent: &Agent,
    config: &ClickhouseConfig,
    password: &str,
    statement: String,
    budget: Duration,
    elapsed: &dyn Fn() -> Duration,
    named: fn(InsertClass) -> LoadError,
) -> Result<(), LoadError> {
    post(agent, config, password, None, statement, budget.saturating_sub(elapsed())).map_or(Ok(()), |class| Err(named(class)))
}


/// The deadline of the copy, apart from `timeout_ms`: one hour from the copy's first statement, as a legacy table of tens of millions of rows needs it.
pub const COPY_TIMEOUT_MS: u64 = 3_600_000;


/// A token for this start's staging table: 64 random bits (the standard library's per-instance random keys) as `TOKEN_BYTES` lowercase hexadecimal characters.
pub fn fresh_token() -> String {
    format!("{:016x}", RandomState::new().hash_one(std::process::id()))
}


/// Drops the staging tables of older starts (at most `MAX_LEFTOVERS`, each by its own name; a refusal stops the start).
pub fn drop_leftovers(
    agent: &Agent,
    config: &ClickhouseConfig,
    password: &str,
    budget: Duration,
    elapsed: &dyn Fn() -> Duration,
) -> Result<(), LoadError> {
    let statement = leftover_statement(&config.database, &config.table)?;
    let answer = read_answer(
        agent,
        config,
        password,
        &statement,
        LEFTOVER_REPLY_BYTES,
        budget.saturating_sub(elapsed()),
    )?;
    leftover_tokens(&config.table, &answer).iter().try_for_each(|old| {
        run_named(
            agent,
            config,
            password,
            drop_statement(&config.database, &config.table, old)?,
            budget,
            elapsed,
            LoadError::StagingDrop,
        )
    })
}


/// Copies the legacy live rows (`expires_at` after the epoch `cutoff`) into this start's staging table, checks the counts, renames it; under `COPY_TIMEOUT_MS`.
pub fn copy_legacy(
    agent: &Agent,
    config: &ClickhouseConfig,
    password: &str,
    token: &str,
    cutoff: u32,
    elapsed: &dyn Fn() -> Duration,
) -> Result<(), LoadError> {
    let began = elapsed();
    let copy_elapsed = || elapsed().saturating_sub(began);
    let budget = Duration::from_millis(COPY_TIMEOUT_MS);
    drop_leftovers(agent, config, password, budget, &copy_elapsed)?;
    run_statements(
        agent,
        config,
        password,
        vec![
            staging_table_ddl(&config.database, &config.table, token)?,
            migrate_statement(&config.database, &config.table, token, cutoff)?,
        ],
        budget,
        &copy_elapsed,
    )?;
    let legacy_statement = legacy_count_statement(&config.database, &config.table, cutoff)?;
    let legacy = row_count(agent, config, password, &legacy_statement, budget.saturating_sub(copy_elapsed()))?;
    let staging_statement = staging_count_statement(&config.database, &config.table, token, cutoff)?;
    let staging = row_count(agent, config, password, &staging_statement, budget.saturating_sub(copy_elapsed()))?;
    if legacy == staging {
        run_named(
            agent,
            config,
            password,
            rename_statement(&config.database, &config.table, token)?,
            budget,
            &copy_elapsed,
            LoadError::RenameRefused,
        )
    } else {
        Err(LoadError::CopyMismatch { legacy, staging })
    }
}


/// The start step, once per start: the per-feed table's existence is read first, then the legacy table is prepared, then the legacy live rows are copied (through the staging table `token` names) only when the per-feed table did not exist before this start (a purged table stays purged, a half-made one never exists); a refusal stops the service.
pub fn migrate_legacy(config: &ClickhouseConfig, now: OffsetDateTime, token: &str, elapsed: &dyn Fn() -> Duration) -> Result<(), LoadError> {
    validate_clickhouse(config)?;
    let password = read_password(&config.password_file).map_err(LoadError::Password)?;
    let key = std::str::from_utf8(&password).map_err(LoadError::PasswordEncoding)?;
    let agent = agent_for(config)?;
    let budget = Duration::from_millis(config.timeout_ms);
    let existed = table_exists(&agent, config, key, budget.saturating_sub(elapsed()))?;
    run_statements(&agent, config, key, prepare_statements(config)?, budget, elapsed)?;
    if existed {
        drop_leftovers(&agent, config, key, budget, elapsed)
    } else {
        copy_legacy(&agent, config, key, token, epoch_u32(now.unix_timestamp()), elapsed)
    }
}


/// A failed batch stops the load: the outcome lists the batches stored before it and the plan's size, never a silent partial success.
pub fn send_batches(
    agent: &Agent,
    config: &ClickhouseConfig,
    password: &str,
    batches: &[Batch],
    elapsed: &dyn Fn() -> Duration,
) -> Result<LoadOutcome, LoadError> {
    let statement = insert_statement(&config.database, &config.table)?;
    let budget = Duration::from_millis(config.timeout_ms);
    let mut stored = Vec::new();
    let failure = batches
        .iter()
        .enumerate()
        .try_for_each(|(index, batch)| {
            let reply = post(
                agent,
                config,
                password,
                Some(&statement),
                batch.body.clone(),
                budget.saturating_sub(elapsed()),
            );
            reply.map_or_else(
                || {
                    stored.push(batch.rows);
                    Ok(())
                },
                |class| {
                    Err(BatchFailure {
                        index,
                        rows: batch.rows,
                        class,
                    })
                },
            )
        })
        .err();
    Ok(LoadOutcome {
        rows_per_batch: stored,
        batches_planned: batches.len(),
        not_canonical: 0,
        failure,
    })
}


/// Settings are validated first, then the password and CA are read, then the schema is ensured and the batches are posted under one deadline.
pub fn load_iocs(
    config: &ClickhouseConfig,
    iocs: &[Ioc],
    feeds: &[FeedConfig],
    now: OffsetDateTime,
    elapsed: &dyn Fn() -> Duration,
) -> Result<LoadOutcome, LoadError> {
    validate_clickhouse(config)?;
    let plan = insert_plan(iocs, &settings_for(&config.tenant, feeds), now);
    let password = read_password(&config.password_file).map_err(LoadError::Password)?;
    let key = std::str::from_utf8(&password).map_err(LoadError::PasswordEncoding)?;
    let agent = agent_for(config)?;
    ensure_schema(&agent, config, key, elapsed)?;
    let outcome = send_batches(&agent, config, key, &plan.batches, elapsed)?;
    Ok(LoadOutcome {
        not_canonical: plan.not_canonical,
        ..outcome
    })
}


/// Like `load_iocs` without the schema step, for a round whose stored read ran `ensure_schema` just before (one dictionary gap per round).
pub fn load_rows(
    config: &ClickhouseConfig,
    iocs: &[Ioc],
    feeds: &[FeedConfig],
    now: OffsetDateTime,
    elapsed: &dyn Fn() -> Duration,
) -> Result<LoadOutcome, LoadError> {
    validate_clickhouse(config)?;
    let plan = insert_plan(iocs, &settings_for(&config.tenant, feeds), now);
    let password = read_password(&config.password_file).map_err(LoadError::Password)?;
    let key = std::str::from_utf8(&password).map_err(LoadError::PasswordEncoding)?;
    let agent = agent_for(config)?;
    let outcome = send_batches(&agent, config, key, &plan.batches, elapsed)?;
    Ok(LoadOutcome {
        not_canonical: plan.not_canonical,
        ..outcome
    })
}
