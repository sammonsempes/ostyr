//! The SNMP listener side: admission, parsing, one spool frame per message; an inform is stored and never answered.


use crate::admission::{admit_up_to, collector_config};
use crate::listen::{bump, count_reason};
use crate::listen_model::Runtime;
use crate::listen_settings::source_key;
use crate::model::{DropReason, TrapLimits, TrapRecord, MAX_TRAP_BYTES, MAX_TRAP_FRAME_BYTES, TRAP_FRAME_VERSION};
use crate::snmp::parse_trap;
use crate::spool::append;
use crate::spool_model::Priority;
use crate::trap_frame::{encode_trap_frame, TrapFrame};
use crate::types::{Millis, TrapFrameEncoder};
use std::net::SocketAddr;


/// Messages of a declared source are stored at high priority, so an undeclared source never evicts them; undeclared ones at low priority.
pub fn trap_priority(runtime: &Runtime, source: SocketAddr) -> Priority {
    if collector_config(&runtime.collector).sources.contains(&source_key(source.ip())) {
        Priority::High
    } else {
        Priority::Low
    }
}


/// A frame over the spool payload bound is counted as too long and never stored; no text of the message is logged.
pub fn store_trap(runtime: &mut Runtime, source: SocketAddr, record: &TrapRecord, encode: TrapFrameEncoder) {
    let frame = TrapFrame {
        version: TRAP_FRAME_VERSION,
        source: source.ip().to_canonical(),
        record,
    };
    let priority = trap_priority(runtime, source);
    match encode(&frame) {
        Ok(payload) if payload.len() > MAX_TRAP_FRAME_BYTES => count_reason(&mut runtime.stats, DropReason::TrapTooLarge),
        Ok(payload) => match append(&mut runtime.spool, priority, &payload) {
            Ok(_) => bump(&mut runtime.stats.accepted),
            Err(error) => {
                bump(&mut runtime.stats.spool_errors);
                tracing::error!(%error, %source, "cannot append a trap frame to the spool");
            }
        },
        Err(error) => {
            bump(&mut runtime.stats.spool_errors);
            tracing::error!(%error, %source, "cannot encode a trap frame");
        }
    }
}


pub fn handle_trap_with(runtime: &mut Runtime, source: SocketAddr, payload: &[u8], now: Millis, encode: TrapFrameEncoder) {
    bump(&mut runtime.stats.received);
    match admit_up_to(&mut runtime.collector, source_key(source.ip()), payload.len(), MAX_TRAP_BYTES, now) {
        Err(reason) => count_reason(&mut runtime.stats, reason),
        Ok(()) => match parse_trap(payload, &TrapLimits::default()) {
            Ok(record) => store_trap(runtime, source, &record, encode),
            Err(trap_drop) => {
                tracing::debug!(%source, %trap_drop, "snmp datagram dropped");
                count_reason(&mut runtime.stats, DropReason::from(trap_drop));
            }
        },
    }
}


pub fn handle_trap_datagram(runtime: &mut Runtime, source: SocketAddr, payload: &[u8], now: Millis) {
    handle_trap_with(runtime, source, payload, now, encode_trap_frame);
}
