use crate::insert::RefusedSpan;
use crate::model::{DropReason, SPAN_ID_BYTES, TRACE_ID_BYTES};
use std::collections::BTreeMap;
use std::time::Duration;


pub type Dropped = BTreeMap<DropReason, u64>;


pub type RefusedCounts = BTreeMap<RefusedSpan, u64>;


pub type Attributes = Vec<(String, String)>;


pub type TraceId = [u8; TRACE_ID_BYTES];


pub type SpanId = [u8; SPAN_ID_BYTES];


pub type ServiceName = Result<String, DropReason>;


pub type ServiceRatios = BTreeMap<String, f64>;


/// Whether the sender of the request is still admitted: asked before every batch is sent.
pub type AdmittedFn<'a> = dyn Fn() -> bool + 'a;


/// Token digest (64 lower-case hex) to sender name.
pub type SenderTable = BTreeMap<String, String>;


/// The monotonic clock of the span budget window: the time since a fixed origin, never wall time.
pub type MonotonicFn<'a> = dyn Fn() -> Duration + 'a;


/// The time spent since a read started, injected so a deadline test needs no wall clock.
pub type ElapsedFn<'a> = dyn Fn() -> Duration + 'a;
