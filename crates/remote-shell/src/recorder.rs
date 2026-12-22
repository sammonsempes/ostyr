use crate::recorder_model::{
    FinishReport, QueuedFrame, Recorder, RecorderError, RecorderSlots, SendFault, SlotGuard, WriteReport, RECORDER_THREAD_NAME,
};
use crate::types::{FrameAnswer, Job, SpawnFn, SyncFn};
use crossbeam_channel::{bounded, Receiver, RecvTimeoutError, SendTimeoutError, Sender};
use std::io::{self, ErrorKind, Write};
use std::sync::PoisonError;
use std::thread;
use std::time::{Duration, Instant};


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


/// `Ok` means written and flushed: the `Write` handed in must be unbuffered (a `File`).
pub fn store_frame(file: &mut dyn Write, frame: &[u8]) -> io::Result<u64> {
    file.write_all(frame).and_then(|()| file.flush())?;
    Ok(frame.len() as u64)
}


pub fn answer(reply: &Sender<FrameAnswer>, stored: FrameAnswer) {
    if reply.send(stored).is_err() {
        tracing::warn!("recorder answer had no reader");
    }
}


/// Stores and answers each frame up to the first error, whose reply is handed back unanswered; the queue is closed on return.
fn store_frames(frames: Receiver<QueuedFrame>, file: &mut dyn Write) -> (u64, Option<(Sender<FrameAnswer>, ErrorKind)>) {
    let mut bytes_written = 0;
    let failed = frames.iter().find_map(|queued| match store_frame(file, &queued.frame) {
        Ok(stored) => {
            bytes_written += stored;
            answer(&queued.reply, Ok(stored));
            None
        }
        Err(error) => Some((queued.reply, error.kind())),
    });
    (bytes_written, failed)
}


/// The error is answered after the queue is closed: whoever reads it finds the recorder `Disconnected`, never a queue nobody reads.
pub fn pump(frames: Receiver<QueuedFrame>, file: &mut dyn Write) -> WriteReport {
    let (bytes_written, failed) = store_frames(frames, file);
    let error = failed.map(|(reply, kind)| {
        answer(&reply, Err(kind));
        kind
    });
    WriteReport { bytes_written, error }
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


/// Owns the file and the sync hook: both are dropped before it returns.
pub fn write_recording(frames: Receiver<QueuedFrame>, mut file: Box<dyn Write + Send>, sync: SyncFn) -> WriteReport {
    let written = pump(frames, file.as_mut());
    settle(written, file.as_mut(), sync)
}


/// The thread body: the slot lives here and outlives the file, so a thread that hangs, even in the file's close, keeps it.
pub fn recorder_main(frames: Receiver<QueuedFrame>, file: Box<dyn Write + Send>, sync: SyncFn, done: Sender<WriteReport>, guard: SlotGuard) {
    let report = {
        let _slot = guard;
        write_recording(frames, file, sync)
    };
    if done.send(report).is_err() {
        tracing::warn!("recorder report had no reader");
    }
}


pub fn spawn_named(job: Job) -> io::Result<()> {
    thread::Builder::new().name(RECORDER_THREAD_NAME.to_owned()).spawn(job).map(|_handle| ())
}


/// Spawns the thread for a slot the caller already holds (an OS refusal is an error, never a panic); a refusal gives the slot back.
pub fn start_recorder_held(
    spawn: SpawnFn,
    guard: SlotGuard,
    file: Box<dyn Write + Send>,
    sync: SyncFn,
    capacity: usize,
) -> Result<Recorder, RecorderError> {
    let (sender, frames) = bounded(capacity);
    let (done_sender, done) = bounded(1);
    spawn(Box::new(move || recorder_main(frames, file, sync, done_sender, guard))).map_err(|error| RecorderError::Spawn(error.kind()))?;
    Ok(Recorder { sender, done })
}


/// The slot is reserved first, then the thread spawned.
pub fn start_recorder_with(
    spawn: SpawnFn,
    slots: &RecorderSlots,
    file: Box<dyn Write + Send>,
    sync: SyncFn,
    capacity: usize,
) -> Result<Recorder, RecorderError> {
    start_recorder_held(spawn, reserve_slot(slots)?, file, sync, capacity)
}


pub fn start_recorder(slots: &RecorderSlots, file: Box<dyn Write + Send>, sync: SyncFn, capacity: usize) -> Result<Recorder, RecorderError> {
    start_recorder_with(spawn_named, slots, file, sync, capacity)
}


/// Queues one frame and waits until it is stored, both inside one `deadline`; its own reply channel keeps a late answer from another frame.
pub fn recorder_send(recorder: &Recorder, frame: Vec<u8>, deadline: Duration) -> Result<(), SendFault> {
    let limit = Instant::now() + deadline;
    let (reply, answer) = bounded(1);
    recorder
        .sender
        .send_deadline(QueuedFrame { frame, reply }, limit)
        .map_err(|error| match error {
            SendTimeoutError::Timeout(_frame) => SendFault::Timeout,
            SendTimeoutError::Disconnected(_frame) => SendFault::Disconnected,
        })?;
    match answer.recv_deadline(limit) {
        Ok(stored) => stored.map(|_bytes| ()).map_err(SendFault::Write),
        Err(RecvTimeoutError::Timeout) => Err(SendFault::Timeout),
        Err(RecvTimeoutError::Disconnected) => Err(SendFault::Disconnected),
    }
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
