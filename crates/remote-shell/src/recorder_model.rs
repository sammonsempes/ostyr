use crossbeam_channel::{Receiver, Sender};
use std::io::ErrorKind;
use std::sync::{Arc, Mutex};
use thiserror::Error;


/// Frames queued per session: each is at most 65 590 bytes, so about 4.2 MB.
pub const RECORDER_CHANNEL_FRAMES: usize = 64;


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


/// The session's end of the writer thread.
pub struct Recorder {
    pub sender: Sender<Vec<u8>>,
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
    #[error("recorder queue full past the deadline")]
    Timeout,
    #[error("recorder thread is gone")]
    Disconnected,
}
