use crate::types::FrameAnswer;
use crossbeam_channel::{Receiver, Sender};
use std::io::ErrorKind;
use std::sync::{Arc, Mutex};
use thiserror::Error;


/// One frame (at most 65 590 bytes) is in flight at a time: the bridge waits for its answer before the next.
pub const RECORDER_CHANNEL_FRAMES: usize = 1;


pub const RECORDER_SEND_DEADLINE_SECONDS: u64 = 5;


pub const RECORDER_FINISH_DEADLINE_SECONDS: u64 = 10;


/// Twice the gateway's 64 live shell sessions: 64 live plus 64 whose disk hung and whose thread was detached.
pub const MAX_RECORDER_THREADS: usize = 128;


pub const RECORDER_THREAD_NAME: &str = "shell-recorder";


/// The process-wide count of live recorder threads, one value built by the platform; check and increment happen under the lock.
#[derive(Clone)]
pub struct RecorderSlots {
    pub held: Arc<Mutex<usize>>,
    pub cap: usize,
}


/// A held slot: given back when the thread that owns it returns, never when the session lets go of the `Recorder`.
pub struct SlotGuard {
    pub(crate) held: Arc<Mutex<usize>>,
}


/// One frame and the reply channel of that frame alone; no `Debug`, the bytes may hold a typed password.
pub struct QueuedFrame {
    pub frame: Vec<u8>,
    pub reply: Sender<FrameAnswer>,
}


/// The session's end of the writer thread.
pub struct Recorder {
    pub sender: Sender<QueuedFrame>,
    pub done: Receiver<WriteReport>,
}


/// What the thread reports once the channel is closed; only an `io::ErrorKind`, never a byte of a frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WriteReport {
    pub bytes_written: u64,
    pub error: Option<ErrorKind>,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FinishReport {
    Finished(WriteReport),
    Detached,
    Lost,
}


#[derive(Debug, Error, PartialEq, Eq)]
pub enum RecorderError {
    #[error("too many recorder threads")]
    TooMany,
    #[error("recorder thread did not start: {0:?}")]
    Spawn(ErrorKind),
}


#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum SendFault {
    #[error("recorder did not store the frame before the deadline")]
    Timeout,
    #[error("recorder thread is gone")]
    Disconnected,
    #[error("recorder write failed: {0:?}")]
    Write(ErrorKind),
}
