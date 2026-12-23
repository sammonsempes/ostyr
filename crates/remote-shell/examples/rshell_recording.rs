//! Usage: `rshell_recording dir <path> | create <dir> <id>... | swap <dir> <moved> <link-target> <id> | sql | live <pg.yaml> <dir>`; live proof of the start of a recording.
use core_pg::connect::connect;
use core_pg::migrate::migrate;
use core_pg::scope::{tenant_scope, TenantScope};
use core_pg::settings::parse_settings;
use remote_shell::backend::pg_execute;
use remote_shell::bridge::run_bridge;
use remote_shell::bridge_model::{BridgeEvent, BridgeOutcome, Ends};
use remote_shell::error::StoreError;
use remote_shell::open_store::close_unproved;
use remote_shell::policy::ValidatedPolicy;
use remote_shell::recorder_model::{RecorderSlots, MAX_RECORDER_THREADS};
use remote_shell::recording::{Header, Limits, MIN_FRAMES};
use remote_shell::recording_files::{create_recording, open_recording_dir};
use remote_shell::recording_files_model::{RecordingDir, StartFault};
use remote_shell::recording_start::{open_recording, recording_used, reserve_recording, RECORDING_USED_SQL};
use remote_shell::session::CloseReason;
use remote_shell::store::{register_close, register_open, MIGRATIONS, MIGRATION_NAMESPACE};
use remote_shell::store_model::{CloseRecord, Statement};
use remote_shell::types::{Row, Seconds};
use std::io::{stderr, stdout, Write};
use std::path::Path;
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::runtime::Runtime;
use tokio_postgres::Client;


const USAGE: &str = "usage: rshell_recording dir <path> | create <dir> <id>... | swap <dir> <moved> <link-target> <id> | sql | live <pg.yaml> <dir>";


const DEADLINE: Duration = Duration::from_secs(30);


const BEFORE_RECORDING_MIGRATIONS: usize = 12;


const THROUGH_RECORDING_MIGRATIONS: usize = 13;


const KEPT_ID: &str = "00000000000000000000000000000001";


const CUT_ID: &str = "00000000000000000000000000000002";


const REFUSED_ID: &str = "00000000000000000000000000000003";


const OTHER_ID: &str = "00000000000000000000000000000004";


const ROOM_ID: &str = "00000000000000000000000000000005";


const CLOSED_ID: &str = "00000000000000000000000000000006";


const STILL_OPEN_ID: &str = "00000000000000000000000000000007";


const FRAME_ID: &str = "00000000000000000000000000000008";


/// Each session's id and its last events, first one first: the ends of the two sides in one batch, and reasons no agent side gives.
const ENDS: [(&str, [BridgeEvent; 2]); 6] = [
    (FRAME_ID, [BridgeEvent::AgentEnded(CloseReason::FrameError), BridgeEvent::BrowserClose]),
    (
        "00000000000000000000000000000009",
        [BridgeEvent::BrowserClose, BridgeEvent::AgentEnded(CloseReason::FrameError)],
    ),
    (
        "0000000000000000000000000000000a",
        [BridgeEvent::AgentEnded(CloseReason::Oversized), BridgeEvent::Tick],
    ),
    (
        "0000000000000000000000000000000b",
        [BridgeEvent::AgentEnded(CloseReason::RecordingFailed), BridgeEvent::Tick],
    ),
    (
        "0000000000000000000000000000000c",
        [BridgeEvent::AgentEnded(CloseReason::UserClose), BridgeEvent::Tick],
    ),
    (
        "0000000000000000000000000000000d",
        [BridgeEvent::AgentEnded(CloseReason::AgentExit), BridgeEvent::Tick],
    ),
];


const OPENED: Seconds = 1_800_000_000;


const SEED: &str = "
INSERT INTO remote_shell_sessions (tenant, session_id, requester, asset, ticket, opened_at, closed_at, close_reason, recording_frames, recording_hash, recording_bytes) VALUES
  ('old', 's-exit', 'alice', 'host-1', 'INC-1', 1800000000, 1800000010, 'agent_exit', 3, decode(repeat('ab', 32), 'hex'), 500),
  ('old', 's-closed', 'alice', 'host-1', 'INC-1', 1800000000, 1800000010, 'user_close', 3, decode(repeat('cd', 32), 'hex'), 500),
  ('old', 's-abandoned', 'alice', 'host-1', 'INC-1', 1800000000, 1800000010, 'abandoned', NULL, NULL, NULL),
  ('old', 's-open', 'alice', 'host-1', 'INC-1', 1800000000, NULL, NULL, NULL, NULL, NULL);
";


const FILL: &str =
    "INSERT INTO remote_shell_sessions (tenant, session_id, requester, asset, ticket, opened_at, closed_at, close_reason, recording_file_bytes)
  SELECT 'full', 'f-' || g, 'alice', 'host-1', 'INC-1', 1800000000, 1800000010, 'recording_failed', 268435456 FROM generate_series(1, 64) g";


/// A name, a column list on a closed row (`s-closed`) or an open one, and whether PostgreSQL must accept it.
const EDITS: [(&str, &str, &str); 14] = [
    (
        "closed_with_deleted_and_bytes",
        "s-closed",
        "recording_deleted_at = 1800000020, recording_file_bytes = 1",
    ),
    (
        "closed_with_deleted_and_hash",
        "s-closed",
        "recording_deleted_at = 1800000020, recording_hash = decode(repeat('00', 32), 'hex')",
    ),
    ("deleted_before_close", "s-closed", "recording_deleted_at = 1800000009"),
    ("deleted_unset_on_unset", "s-closed", "recording_deleted_at = NULL"),
    ("deleted_first", "s-closed", "recording_deleted_at = 1800000020"),
    ("deleted_second", "s-closed", "recording_deleted_at = 1800000021"),
    ("deleted_same_value_again", "s-closed", "recording_deleted_at = 1800000020"),
    ("deleted_unset", "s-closed", "recording_deleted_at = NULL"),
    ("open_marked_deleted", "s-open", "recording_deleted_at = 1800000020"),
    (
        "open_closed_and_marked",
        "s-open",
        "closed_at = 1800000020, close_reason = 'user_close', recording_deleted_at = 1800000020",
    ),
    (
        "open_partial_hash",
        "s-open",
        "recording_partial_hash = decode(repeat('00', 32), 'hex'), recording_partial_bytes = 1",
    ),
    (
        "partial_not_abandoned",
        "s-open",
        "closed_at = 1800000020, close_reason = 'user_close', recording_partial_hash = decode(repeat('00', 32), 'hex'), recording_partial_bytes = 1",
    ),
    (
        "partial_hash_alone",
        "s-open",
        "closed_at = 1800000020, close_reason = 'abandoned', recording_partial_hash = decode(repeat('00', 32), 'hex')",
    ),
    (
        "partial_abandoned",
        "s-open",
        "closed_at = 1800000020, close_reason = 'abandoned', recording_partial_hash = decode(repeat('00', 32), 'hex'), recording_partial_bytes = 1",
    ),
];


/// Everything one proof needs: the runtime that runs each statement while the bridge stays on the main thread.
struct Bench {
    runtime: Runtime,
    client: Client,
    slots: RecorderSlots,
    dir: RecordingDir,
}


async fn lab_statement(client: &Client, scope: TenantScope, wanted: Statement) -> Result<Vec<Row>, StoreError> {
    pg_execute(client, DEADLINE, scope, wanted).await
}


async fn try_edit(client: &Client, sql: &str) -> String {
    match client.execute(sql, &[]).await {
        Ok(changed) => format!("accepted changed={changed}"),
        Err(error) => format!("refused {}", error.as_db_error().map_or("other", |db| db.message())),
    }
}


async fn prove_migration(client: &Client) -> Result<(), Box<dyn std::error::Error>> {
    let mut out = stdout();
    migrate(client, MIGRATION_NAMESPACE, &MIGRATIONS[..BEFORE_RECORDING_MIGRATIONS], DEADLINE).await?;
    client.batch_execute(SEED).await?;
    let applied = migrate(client, MIGRATION_NAMESPACE, &MIGRATIONS[..THROUGH_RECORDING_MIGRATIONS], DEADLINE).await?;
    writeln!(out, "migrated_populated applied={applied:?}")?;
    let sql = MIGRATIONS.get(BEFORE_RECORDING_MIGRATIONS).ok_or("no migration")?.sql;
    client.batch_execute(sql).await?;
    migrate(client, MIGRATION_NAMESPACE, &MIGRATIONS, DEADLINE).await?;
    writeln!(out, "applied_again ok")?;
    for (name, session, columns) in EDITS {
        let text = format!("UPDATE remote_shell_sessions SET {columns} WHERE tenant = 'old' AND session_id = '{session}'");
        writeln!(out, "edit {name} {}", try_edit(client, &text).await)?;
    }
    let names = client
        .query(
            "SELECT column_name::text, data_type::text FROM information_schema.columns WHERE table_name = 'remote_shell_sessions' ORDER BY ordinal_position",
            &[],
        )
        .await?;
    for row in &names {
        let (column, kind): (String, String) = (row.get(0), row.get(1));
        let value = match kind.as_str() {
            "bigint" => "1800000033",
            "bytea" => "decode(repeat('11', 32), 'hex')",
            _ => "'changed'",
        };
        let with_mark = if column == "recording_deleted_at" {
            "closed_at = 1800000033".to_owned()
        } else {
            format!("{column} = {value}")
        };
        let text =
            format!("UPDATE remote_shell_sessions SET recording_deleted_at = 1800000030, {with_mark} WHERE tenant = 'old' AND session_id = 's-exit'");
        writeln!(out, "column {column} {}", try_edit(client, &text).await)?;
    }
    let delete = try_edit(client, "DELETE FROM remote_shell_sessions WHERE session_id = 's-closed'").await;
    writeln!(out, "delete {delete}")?;
    Ok(())
}


fn header(tenant: &str, session: &str) -> Header {
    Header {
        session_id: session.to_owned(),
        tenant: tenant.to_owned(),
        requester: "alice".to_owned(),
        asset: "host-1".to_owned(),
        ticket: "INC-1".to_owned(),
        opened_at: OPENED,
    }
}


fn bridged_session(bench: &Bench, tenant: &str, id: &str, limits: Limits) -> Result<BridgeOutcome, Box<dyn std::error::Error>> {
    ended_session(bench, tenant, id, limits, &[BridgeEvent::BrowserClose])
}


/// One whole session in the order the platform follows: row, slot, budget, file, recorder, bridge, close; `last` ends it.
fn ended_session(bench: &Bench, tenant: &str, id: &str, limits: Limits, last: &[BridgeEvent]) -> Result<BridgeOutcome, Box<dyn std::error::Error>> {
    let scope = tenant_scope(tenant)?;
    let head = header(tenant, id);
    let mut exec = |bound: &TenantScope, wanted: Statement| lab_statement(&bench.client, bound.clone(), wanted);
    let reserved = bench.runtime.block_on(reserve_recording(&mut exec, &scope, &bench.slots, id, &limits));
    let started = reserved.and_then(|slot| open_recording(&bench.dir, slot));
    let typed = [
        BridgeEvent::BrowserInput(b"id\n".to_vec()),
        BridgeEvent::AgentData(b"uid=1000\r\n".to_vec()),
    ];
    let mut events = typed.iter().chain(last).cloned();
    let mut announced = Vec::new();
    let mut close_row = |record: &CloseRecord| {
        let mut run = |bound: &TenantScope, wanted: Statement| lab_statement(&bench.client, bound.clone(), wanted);
        bench.runtime.block_on(register_close(&mut run, &scope, id, record))
    };
    let mut close_bare = |reason, at, file_bytes| {
        let mut run = |bound: &TenantScope, wanted: Statement| lab_statement(&bench.client, bound.clone(), wanted);
        bench.runtime.block_on(close_unproved(&mut run, &scope, id, reason, at, file_bytes))
    };
    let mut audits = Vec::new();
    let mut audit = |action: &str, target: &str| audits.push(format!("{action} {target}"));
    let ends = Ends {
        next_event: &mut || events.next().unwrap_or(BridgeEvent::BrowserClose),
        now: &mut || OPENED + 1,
        to_agent: &mut |_bytes| Ok(()),
        to_browser: &mut |_bytes| Ok(()),
        resize: &mut |_cols, _rows| Ok(()),
        close_row: &mut close_row,
        close_bare: &mut close_bare,
        audit: &mut audit,
        ended: &mut |reason| announced.push(reason),
    };
    let outcome = run_bridge(&ValidatedPolicy::default(), &head, limits, started, ends);
    writeln!(
        stdout(),
        "session {tenant} {id} reason={:?} row={:?} bytes={} refusal={:?} audits={audits:?}",
        outcome.reason,
        outcome.row,
        outcome.bytes,
        outcome.start_refusal
    )?;
    writeln!(stdout(), "announced {tenant} {id} {announced:?}")?;
    Ok(outcome)
}


/// The ends of a session on the real register, then a second close of a closed row, through the crate and by hand.
fn prove_ends(bench: &Bench) -> Result<(), Box<dyn std::error::Error>> {
    for (id, last) in &ENDS {
        register_row(bench, "ends", id)?;
        ended_session(bench, "ends", id, Limits::default(), last)?;
    }
    let second = close_without_recording(bench, "ends", FRAME_ID).err().map(|error| error.to_string());
    writeln!(stdout(), "second_close {second:?}")?;
    let by_hand = format!("UPDATE remote_shell_sessions SET close_reason = 'user_close' WHERE tenant = 'ends' AND session_id = '{FRAME_ID}'");
    writeln!(
        stdout(),
        "second_close_by_hand {}",
        bench.runtime.block_on(try_edit(&bench.client, &by_hand))
    )?;
    Ok(())
}


fn register_row(bench: &Bench, tenant: &str, id: &str) -> Result<(), Box<dyn std::error::Error>> {
    let mut exec = |bound: &TenantScope, wanted: Statement| lab_statement(&bench.client, bound.clone(), wanted);
    bench
        .runtime
        .block_on(register_open(&mut exec, &tenant_scope(tenant)?, &header(tenant, id)))?;
    Ok(())
}


fn close_without_recording(bench: &Bench, tenant: &str, id: &str) -> Result<(), Box<dyn std::error::Error>> {
    let mut exec = |bound: &TenantScope, wanted: Statement| lab_statement(&bench.client, bound.clone(), wanted);
    let scope = tenant_scope(tenant)?;
    bench
        .runtime
        .block_on(close_unproved(&mut exec, &scope, id, CloseReason::UserClose, OPENED + 1, None))?;
    Ok(())
}


fn print_usage(bench: &Bench, label: &str, tenant: &str, id: &str) -> Result<(), Box<dyn std::error::Error>> {
    let mut exec = |bound: &TenantScope, wanted: Statement| lab_statement(&bench.client, bound.clone(), wanted);
    let found = bench
        .runtime
        .block_on(recording_used(&mut exec, &tenant_scope(tenant)?, id, &Limits::default()))?;
    writeln!(stdout(), "usage {label} used={} open={}", found.used, found.session_open)?;
    Ok(())
}


fn prove_live(settings_file: &Path, directory: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let settings = parse_settings(&std::fs::read_to_string(settings_file)?, &settings_file.display().to_string())?;
    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(1).enable_all().build()?;
    let client = runtime.block_on(connect(&settings))?;
    runtime.block_on(prove_migration(&client))?;
    let bench = Bench {
        runtime,
        client,
        slots: RecorderSlots {
            held: Arc::new(Mutex::new(0)),
            cap: MAX_RECORDER_THREADS,
        },
        dir: open_recording_dir(directory)?,
    };
    let tight = Limits {
        max_frames: MIN_FRAMES,
        ..Limits::default()
    };
    register_row(&bench, "acme", KEPT_ID)?;
    print_usage(&bench, "one_open", "acme", KEPT_ID)?;
    bridged_session(&bench, "acme", KEPT_ID, Limits::default())?;
    print_usage(&bench, "after_close", "acme", KEPT_ID)?;
    register_row(&bench, "acme", CUT_ID)?;
    bridged_session(&bench, "acme", CUT_ID, tight)?;
    print_usage(&bench, "after_unproved_close", "acme", CUT_ID)?;
    bridged_session(&bench, "acme", KEPT_ID, Limits::default())?;
    register_row(&bench, "globex", KEPT_ID)?;
    bridged_session(&bench, "globex", KEPT_ID, Limits::default())?;
    register_row(&bench, "acme", CLOSED_ID)?;
    close_without_recording(&bench, "acme", CLOSED_ID)?;
    register_row(&bench, "acme", STILL_OPEN_ID)?;
    bridged_session(&bench, "acme", CLOSED_ID, Limits::default())?;
    bench.runtime.block_on(bench.client.batch_execute(FILL))?;
    register_row(&bench, "full", REFUSED_ID)?;
    print_usage(&bench, "full", "full", REFUSED_ID)?;
    bridged_session(&bench, "full", REFUSED_ID, Limits::default())?;
    register_row(&bench, "acme", OTHER_ID)?;
    bridged_session(&bench, "acme", OTHER_ID, Limits::default())?;
    let marked = "UPDATE remote_shell_sessions SET recording_deleted_at = 1800000020 WHERE tenant = 'full' AND session_id = 'f-1'";
    writeln!(stdout(), "mark {}", bench.runtime.block_on(try_edit(&bench.client, marked)))?;
    register_row(&bench, "full", ROOM_ID)?;
    bridged_session(&bench, "full", ROOM_ID, Limits::default())?;
    prove_ends(&bench)?;
    let held = *bench.slots.held.lock().map_err(|_poisoned| "slots")?;
    writeln!(stdout(), "slots_held {held}")?;
    Ok(())
}


fn create_files(directory: &Path, ids: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let dir = open_recording_dir(directory)?;
    for id in ids {
        match create_recording(&dir, id) {
            Ok(_file) => writeln!(stdout(), "created {}", id.escape_debug())?,
            Err(error) => writeln!(stdout(), "refused {} {error}", id.escape_debug())?,
        }
    }
    Ok(())
}


/// Swaps the directory for a link while it is held, then creates a file through the held handle.
#[cfg(unix)]
fn swap_then_create(directory: &Path, moved: &Path, target: &Path, id: &str) -> Result<(), Box<dyn std::error::Error>> {
    let dir = open_recording_dir(directory)?;
    std::fs::rename(directory, moved)?;
    std::os::unix::fs::symlink(target, directory)?;
    create_recording(&dir, id)?;
    writeln!(stdout(), "created {id} after the swap")?;
    Ok(())
}


#[cfg(not(unix))]
fn swap_then_create(_directory: &Path, _moved: &Path, _target: &Path, _id: &str) -> Result<(), Box<dyn std::error::Error>> {
    Err(StartFault::Files(remote_shell::recording_files::unsupported()).into())
}


fn dispatch(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    match args {
        [verb, path] if verb == "dir" => {
            open_recording_dir(Path::new(path)).map_err(StartFault::from)?;
            writeln!(stdout(), "opened")?;
            Ok(())
        }
        [verb, directory, ids @ ..] if verb == "create" => create_files(Path::new(directory), ids),
        [verb, directory, moved, target, id] if verb == "swap" => swap_then_create(Path::new(directory), Path::new(moved), Path::new(target), id),
        [verb] if verb == "sql" => Ok(writeln!(stdout(), "{RECORDING_USED_SQL}")?),
        [verb, settings, directory] if verb == "live" => prove_live(Path::new(settings), Path::new(directory)),
        _ => Err(USAGE.into()),
    }
}


fn main() -> std::io::Result<ExitCode> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match dispatch(&args) {
        Ok(()) => Ok(ExitCode::SUCCESS),
        Err(error) => writeln!(stderr(), "{error}").map(|()| ExitCode::FAILURE),
    }
}
