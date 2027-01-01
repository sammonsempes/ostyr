use crate::model::{Admission, Permit, Refusal};
use admission::cap::{held_counts, take_permit};
use std::net::IpAddr;
use std::sync::Arc;
use tokio::sync::watch;


pub fn new_admission() -> Arc<Admission> {
    let (sender, _receiver) = watch::channel(0);
    let live = Arc::new(sender);
    let notified = Arc::clone(&live);
    Arc::new(Admission {
        gate: admission::cap::new_gate(Arc::new(move |total| {
            notified.send_replace(total);
        })),
        live,
    })
}


/// The address a cap is counted on: an IPv4-mapped address as IPv4, an IPv6 address as its /64.
pub fn source_of(address: IpAddr) -> IpAddr {
    admission::source::source_key(address)
}


/// Checks both caps and takes the slot under one lock; a lowered cap never cuts live connections, it only refuses new ones.
pub fn admit(state: &Arc<Admission>, peer: IpAddr, max_total: usize, max_source: usize) -> Result<Permit, Refusal> {
    take_permit(&state.gate, peer, max_total, max_source)
}


/// Connections and distinct sources held now.
pub fn gauges(state: &Admission) -> (usize, usize) {
    held_counts(&state.gate)
}
