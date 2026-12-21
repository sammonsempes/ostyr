use crate::recorder_model::{FinishReport, Recorder, RecorderError, RecorderSlots, SendFault, SlotGuard, WriteReport, RECORDER_THREAD_NAME};
use crate::types::{Job, SpawnFn, SyncFn};
use crossbeam_channel::{bounded, Receiver, RecvTimeoutError, SendTimeoutError};
use std::io::{self, Write};
use std::sync::PoisonError;
use std::thread;
use std::time::Duration;


impl Drop for SlotGuard {
    fn drop(&mut self) {
        let mut count = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        *count = count.saturating_sub(1);
    }
}


/// Checks and increments under one lock; a poisoned lock counts as full.
pub fn reserve_slot(slots: &RecorderSlots) -> Result<SlotGuard, RecorderError> {
    let mut count = slots.held.lock().map_err(|_poisoned| RecorderError::TooMany)?;
    if *count >= slots.cap {
        Err(RecorderError::TooMany)
    } else {
        *count += 1;
        Ok(SlotGuard { held: slots.held.clone() })
    }
}


/// Writes each frame; after the first error the frames are drained and discarded, so the sender never waits on a dead file.
pub fn pump(frames: &Receiver<Vec<u8>>, file: &mut dyn Write) -> WriteReport {
    let mut report = WriteReport {
        bytes_written: 0,
        error: None,
    };
    frames.iter().for_each(|frame| {
        if report.error.is_none() {
            match file.write_all(&frame) {
                Ok(()) => report.bytes_written += frame.len() as u64,
                Err(error) => {
                    let kind = error.kind();
                    let word = format!("{kind:?}");
                    tracing::warn!(recorder_write_failed = word);
                    report.error = Some(kind);
                }
            }
        }
    });
    report
}


/// At channel close: flush, then the durability hook; the first failure is the report's error.
pub fn settle(report: WriteReport, file: &mut dyn Write, sync: SyncFn) -> WriteReport {
    if report.error.is_none() {
        let tail = file.flush().and_then(|()| sync());
        WriteReport {
            error: tail.err().map(|error| error.kind()),
            ..report
        }
    } else {
        report
    }
}


/// The thread body: the slot lives here, so a detached thread that hangs keeps it.
pub fn recorder_main(
    guard: SlotGuard,
    frames: Receiver<Vec<u8>>,
    mut file: Box<dyn Write + Send>,
    sync: SyncFn,
    done: crossbeam_channel::Sender<WriteReport>,
) {
    let report = {
        let _slot = guard;
        let written = pump(&frames, file.as_mut());
        settle(written, file.as_mut(), sync)
    };
    if done.send(report).is_err() {
        tracing::warn!("recorder report had no reader");
    }
}


pub fn spawn_named(job: Job) -> io::Result<()> {
    thread::Builder::new().name(RECORDER_THREAD_NAME.to_owned()).spawn(job).map(|_handle| ())
}


/// The slot is reserved first, then the thread spawned (an OS refusal is an error, never a panic); a refusal gives the slot back.
pub fn start_recorder_with(
    spawn: SpawnFn,
    slots: &RecorderSlots,
    file: Box<dyn Write + Send>,
    sync: SyncFn,
    capacity: usize,
) -> Result<Recorder, RecorderError> {
    let guard = reserve_slot(slots)?;
    let (sender, frames) = bounded(capacity);
    let (done_sender, done) = bounded(1);
    spawn(Box::new(move || recorder_main(guard, frames, file, sync, done_sender))).map_err(|error| RecorderError::Spawn(error.kind()))?;
    Ok(Recorder { sender, done })
}


pub fn start_recorder(slots: &RecorderSlots, file: Box<dyn Write + Send>, sync: SyncFn, capacity: usize) -> Result<Recorder, RecorderError> {
    start_recorder_with(spawn_named, slots, file, sync, capacity)
}


/// Queues one frame; a full queue for longer than `deadline` is `Timeout`, a gone thread `Disconnected`.
pub fn recorder_send(recorder: &Recorder, frame: Vec<u8>, deadline: Duration) -> Result<(), SendFault> {
    recorder.sender.send_timeout(frame, deadline).map_err(|error| match error {
        SendTimeoutError::Timeout(_frame) => SendFault::Timeout,
        SendTimeoutError::Disconnected(_frame) => SendFault::Disconnected,
    })
}


fn close_sender(recorder: Recorder) -> Receiver<WriteReport> {
    recorder.done
}


/// Closes the queue and waits for the report; past `deadline` the thread is left to finish on its own (`Detached`).
pub fn recorder_finish(recorder: Recorder, deadline: Duration) -> FinishReport {
    match close_sender(recorder).recv_timeout(deadline) {
        Ok(report) => FinishReport::Finished(report),
        Err(RecvTimeoutError::Timeout) => FinishReport::Detached,
        Err(RecvTimeoutError::Disconnected) => FinishReport::Lost,
    }
}
