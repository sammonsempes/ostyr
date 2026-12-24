use crate::session::CloseReason;
use agent_command::shell_frame::{Channel, Role};
use zeroize::Zeroizing;


/// The one role of the platform bridge, never a setting and never a parameter of `start`.
pub const PLATFORM_ROLE: Role = Role::Platform;


pub const KIND_ATTACHED: u8 = 0;


pub const KIND_FRAME: u8 = 1;


pub const KIND_END: u8 = 2;


/// The gateway's receipt: one message of `shell.in` was handed to the agent's side; no payload.
pub const KIND_TAKEN: u8 = 3;


/// Messages that may be without a receipt before the input waits; with an item cut in two and the end behind it, all fit the gateway's queue.
pub const INPUT_WINDOW: usize = 4;


/// Messages without a receipt and no receipt for this long: the session ends `channel_dead`, after the gateway's and the agent's own 10 s bounds.
pub const TAKEN_DEAD_SECONDS: u64 = 30;


/// A sealed tick goes out when nothing was sent for this long.
pub const TICK_SECONDS: u64 = 15;


/// No valid inbound frame for this long ends the session `channel_dead`; the agent's own dead timer is the same.
pub const TICK_DEAD_SECONDS: u64 = 45;


/// The claim chain takes up to 10 s and the order relay a little more; no attach within this closes the row `claim_failed`.
pub const ATTACH_DEADLINE_SECONDS: u64 = 30;


/// After the platform end (or a gateway end) the agent's sealed end is awaited this long: under the agent's dead timer.
pub const END_WAIT_SECONDS: u64 = 5;


/// A browser message over this is refused before any allocation (R04T6 ends such a session `Oversized`).
pub const MAX_BROWSER_MESSAGE_BYTES: usize = 65_536;


/// The reason byte of the platform's own sealed end.
pub const PLATFORM_END_REASON: u8 = 1;


/// The gateway's kind 2 reason bytes mirrored from `event-gateway` `shell_stream.rs`, each with the word an audit may print; any other byte is `unknown`.
pub const END_WORDS: [(u8, &str); 12] = [
    (1, "agent_exited"),
    (2, "agent_error"),
    (3, "dead"),
    (4, "lifetime"),
    (5, "budget"),
    (6, "malformed"),
    (7, "send_timeout"),
    (8, "dropped"),
    (9, "transport"),
    (10, "oversized"),
    (11, "bad_message"),
    (12, "platform_dead"),
];


pub const UNKNOWN_END_WORD: &str = "unknown";


pub const AGENT_END_WORD: &str = "agent_end";


/// The ids come from the register row: tenant from its scope, session id from the row, agent from `remote_shell_signed.agent_id`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    pub tenant: String,
    pub agent: String,
    pub session_id: String,
}


/// One NATS message of `shell.out`; `flagged` is true when it carries headers or a status.
#[derive(Debug, Clone, Copy)]
pub struct NatsMessage<'payload> {
    pub payload: &'payload [u8],
    pub flagged: bool,
}


/// A message after its checks; the frame still borrows the NATS payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Inbound<'payload> {
    Attached,
    Frame(&'payload [u8]),
    GatewayEnd(&'static str),
    Taken,
    Bad,
}


/// What the browser side gives the session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrowserItem<'data> {
    Data(&'data [u8]),
    Resize { cols: u16, rows: u16 },
    Close(CloseReason),
}


/// What the session hands the bridge from the agent; the data is wiped on drop and the type has no `Debug`.
#[derive(PartialEq, Eq)]
pub enum AgentItem {
    Attached,
    Data(Zeroizing<Vec<u8>>),
    Tick,
    Ended {
        authenticated: bool,
        frames: u64,
        bytes: u64,
        word: &'static str,
    },
}


/// The counts of the agent's authenticated end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EndCounts {
    pub frames: u64,
    pub bytes: u64,
}


/// The one close of a session: the register token and the agent's end counts when it sent one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Closed {
    pub reason: CloseReason,
    pub end: Option<EndCounts>,
}


/// Everything one call asks of the caller: messages to publish on `shell.in` (kind byte included), items for the bridge, refusals counted, the close.
#[derive(Default)]
pub struct Step {
    pub publish: Vec<Vec<u8>>,
    pub items: Vec<AgentItem>,
    pub refused: u32,
    pub closed: Option<Closed>,
}


/// An end awaited: `reason` is the platform's own close reason once its end is sealed, `None` after a gateway end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Winding {
    pub deadline: u64,
    pub reason: Option<CloseReason>,
}


/// The two directions, the send and valid-receive times, the messages without a receipt with the time their wait counts from, and the end being awaited; no `Debug`.
pub struct Live {
    pub channel: Channel,
    pub last_sent: u64,
    pub last_valid: u64,
    pub untaken: usize,
    pub waiting_since: u64,
    pub winding: Option<Winding>,
}


pub enum Phase {
    Waiting { since: u64 },
    Live(Box<Live>),
    Closed,
}


/// One session's state: the register identities and the phase.
pub struct FrameSession {
    pub identity: Identity,
    pub phase: Phase,
}


/// What follows a successful send.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum After {
    Keep,
    Wind(Winding),
    Close { reason: CloseReason, end: Option<EndCounts> },
}
