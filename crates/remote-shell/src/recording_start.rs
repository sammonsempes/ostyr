use crate::bridge::production_recording;
use crate::bridge_model::RecordingEnd;
use crate::error::StoreError;
use crate::recorder::{reserve_slot, spawn_named, start_recorder_held};
use crate::recorder_model::{RecorderSlots, RECORDER_CHANNEL_FRAMES};
use crate::recording::Limits;
use crate::recording_files::{create_recording, discard_empty, recording_name};
use crate::recording_files_model::{RecordingDir, RecordingUsage, ReservedRecording, StartFault, RECORDING_BUDGET_BYTES_PER_TENANT};
use crate::store::{optional_int, required, run, to_i64};
use crate::store_model::{Param, Statement};
use crate::types::{Row, SpawnFn};
use core_pg::scope::TenantScope;
use std::fs::File;
use std::future::Future;
use std::sync::Arc;


pub const COL_USED: usize = 0;


pub const COL_SESSION_OPEN: usize = 1;


/// Params `$2` the most one open recording can take, `$3` the starting session; the sum is `numeric`, capped to a `bigint`.
pub const RECORDING_USED_SQL: &str = "SELECT least(coalesce(sum(coalesce(recording_file_bytes, 0)) FILTER (WHERE closed_at IS NOT NULL), 0) \
    + (count(*) FILTER (WHERE closed_at IS NULL))::numeric * $2::bigint, 9223372036854775807)::bigint, \
    count(*) FILTER (WHERE closed_at IS NULL AND session_id = $3) \
    FROM remote_shell_sessions WHERE tenant = $1 AND recording_deleted_at IS NULL";


/// What the tenant's recordings use now, the starting session's own reservation included.
pub async fn recording_used<Executor, Pending>(
    exec: &mut Executor,
    scope: &TenantScope,
    session_id: &str,
    limits: &Limits,
) -> Result<RecordingUsage, StoreError>
where
    Executor: FnMut(&TenantScope, Statement) -> Pending,
    Pending: Future<Output = Result<Vec<Row>, StoreError>>,
{
    let params = vec![
        Param::Int(to_i64("max_recording_bytes", limits.max_recording_bytes)?),
        Param::Text(session_id.to_owned()),
    ];
    let rows = run(exec, scope, RECORDING_USED_SQL, params).await?;
    let first = rows.first().ok_or(StoreError::BadRow { column: "used" })?;
    let used = required(optional_int(first, COL_USED, "used")?, "used")?;
    let open_rows = optional_int(first, COL_SESSION_OPEN, "session_open")?;
    Ok(RecordingUsage {
        used: u64::try_from(used).map_err(|_negative| StoreError::BadRow { column: "used" })?,
        session_open: open_rows == Some(1),
    })
}


/// The session's row must be open: that row is its reservation, so two starts at once each count the other and no lock is needed.
pub fn check_budget(usage: RecordingUsage, budget: u64) -> Result<(), StartFault> {
    if !usage.session_open {
        Err(StartFault::NotOpen)
    } else if usage.used > budget {
        Err(StartFault::BudgetFull { used: usage.used, budget })
    } else {
        Ok(())
    }
}


/// First half of a start: the recorder slot, then the tenant's budget; a refusal gives the slot back and nothing is on disk yet.
pub async fn reserve_recording<Executor, Pending>(
    exec: &mut Executor,
    scope: &TenantScope,
    slots: &RecorderSlots,
    session_id: &str,
    limits: &Limits,
) -> Result<ReservedRecording, StartFault>
where
    Executor: FnMut(&TenantScope, Statement) -> Pending,
    Pending: Future<Output = Result<Vec<Row>, StoreError>>,
{
    recording_name(session_id)?;
    let guard = reserve_slot(slots)?;
    let usage = recording_used(exec, scope, session_id, limits).await?;
    check_budget(usage, RECORDING_BUDGET_BYTES_PER_TENANT)?;
    Ok(ReservedRecording {
        guard,
        session_id: session_id.to_owned(),
    })
}


/// Run once by the writer thread at the close: the file, then its directory entry.
pub fn sync_recording(file: &File, dir: &File) -> std::io::Result<()> {
    file.sync_all().and_then(|()| dir.sync_all())
}


pub fn open_recording_with(spawn: SpawnFn, dir: &RecordingDir, reserved: ReservedRecording) -> Result<RecordingEnd, StartFault> {
    let ReservedRecording { guard, session_id } = reserved;
    let file = Arc::new(create_recording(dir, &session_id)?);
    let (synced, entry) = (Arc::clone(&file), Arc::clone(&dir.handle));
    let sync = Box::new(move || sync_recording(&synced, &entry));
    let started = start_recorder_held(spawn, guard, Box::new(file), sync, RECORDER_CHANNEL_FRAMES);
    if started.is_err() {
        discard_empty(dir, &session_id);
    }
    Ok(production_recording(started?))
}


/// Second half, on the bridge's blocking thread: the file, then the recorder that owns it.
pub fn open_recording(dir: &RecordingDir, reserved: ReservedRecording) -> Result<RecordingEnd, StartFault> {
    open_recording_with(spawn_named, dir, reserved)
}
