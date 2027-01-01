use crate::error::StoreError;
use crate::policy::ValidatedPolicy;
use crate::recorder_model::{Recorder, SendFault};
use crate::recording::{FrameChain, Header, RecordingError};
use crate::recording_files_model::{FilesError, RecordingDir, StartFault};
use crate::session::{CloseReason, SessionState};
use crate::types::{
    BrowserSink, ChainHash, Clock, CloseBare, CloseRow, EndNotice, EventSource, FinishFn, ResizeSink, SendFn, SessionAudit, StoreExec, TerminalSink,
};
use std::time::Duration;
use thiserror::Error;


/// Close attempts of the register row before the session is logged and audited as closed without its row.
pub const MAX_CLOSE_ATTEMPTS: u32 = 3;


pub const MIN_TERMINAL_SIDE: u32 = 1;


pub const MAX_TERMINAL_SIDE: u32 = 1_000;


/// Events one bridge handles at most: a hard cap on the loop, whatever the peers do.
pub const MAX_BRIDGE_EVENTS: u64 = 1_000_000_000;


pub const STALE_SWEEP_SECONDS: u64 = 300;


pub const AUDIT_CLOSE_UNRECORDED: &str = "shell.close_unrecorded";


/// Audited when a session ends because no recording could start: slot, budget, file or thread.
pub const AUDIT_RECORDING_REFUSED: &str = "shell.recording_refused";


/// What the platform's select over the two peers hands the bridge; a wait that hit its deadline is `Tick`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BridgeEvent {
    AgentData(Vec<u8>),
    AgentEnded(CloseReason),
    BrowserInput(Vec<u8>),
    BrowserResize { cols: u32, rows: u32 },
    BrowserClose,
    BrowserDead,
    ChannelDead,
    Tick,
}


#[derive(Debug, Error)]
#[error("peer unavailable")]
pub struct PeerGone;


/// Everything the bridge touches outside itself, injected: one instantiation for production and tests.
pub struct Ends<'run> {
    pub next_event: &'run mut EventSource<'run>,
    pub now: &'run mut Clock<'run>,
    pub to_agent: &'run mut TerminalSink<'run>,
    pub to_browser: &'run mut BrowserSink<'run>,
    pub resize: &'run mut ResizeSink<'run>,
    pub close_row: &'run mut CloseRow<'run>,
    pub close_bare: &'run mut CloseBare<'run>,
    pub audit: &'run mut SessionAudit<'run>,
    pub ended: &'run mut EndNotice<'run>,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RowClose {
    Closed { attempts: u32 },
    Unrecorded,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BridgeOutcome {
    pub reason: CloseReason,
    pub trailer_reason: String,
    pub final_hash: Option<ChainHash>,
    pub frames: u64,
    pub bytes: u64,
    pub row: RowClose,
    pub resizes_refused: u32,
    pub recorder_detached: bool,
    pub start_refusal: Option<String>,
}


/// The recording side of one session: the writer thread's end, the two calls that reach it (injected) and their deadlines.
pub struct RecordingEnd {
    pub recorder: Recorder,
    pub send: SendFn,
    pub finish: FinishFn,
    pub send_deadline: Duration,
    pub finish_deadline: Duration,
    pub failed: bool,
    pub detached: bool,
}


/// Why a frame is not in the recording; the typed cause is kept.
#[derive(Debug, Error)]
pub enum RecordingFault {
    #[error(transparent)]
    Start(#[from] StartFault),
    #[error(transparent)]
    Chain(#[from] RecordingError),
    #[error(transparent)]
    Send(#[from] SendFault),
    #[error("recorder already failed")]
    AlreadyFailed,
}


/// A session refused at its header: `frames` and `bytes` are what the chain handed to the recorder, at least what the file holds; `file_bytes` is `None` when no file was made.
#[derive(Debug)]
pub struct BeginFault {
    pub cause: RecordingFault,
    pub frames: u64,
    pub bytes: u64,
    pub file_bytes: Option<u64>,
}


/// What closing the recording gave: the final hash only when the file is proved complete.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sealed {
    pub final_hash: Option<ChainHash>,
    pub detached: bool,
}


pub struct Live<'run> {
    pub policy: &'run ValidatedPolicy,
    pub header: Header,
    pub chain: FrameChain,
    pub recording: RecordingEnd,
    pub ends: Ends<'run>,
    pub state: SessionState,
    pub resizes_refused: u32,
}


/// What one stale sweep needs from the platform: the held directory and a store.
pub struct StaleParts<'run, 'store> {
    pub dir: &'run RecordingDir,
    pub exec: &'run mut StoreExec<'store>,
}


/// Why a stale row stays open until the next sweep.
#[derive(Debug, Error)]
pub enum StaleError {
    #[error(transparent)]
    Files(#[from] FilesError),
    #[error(transparent)]
    Store(#[from] StoreError),
}


/// `closed` counts every row closed; the next four say how many of them closed with no partial hash, and why. The last three stay as they were.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StaleSweep {
    pub closed: u32,
    pub abandoned_no_file: u32,
    pub no_header: u32,
    pub not_regular: u32,
    pub foreign: u32,
    pub already_closed: u32,
    pub bad_id: u32,
    pub failed: u32,
}
