use crate::gate_model::{Permit, Pool, PoolRefusal, PoolState, IPV6_HOST_BITS};
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Arc, Mutex, PoisonError};


pub fn new_pool(max_total: usize, max_source: usize) -> Arc<Pool> {
    Arc::new(Pool {
        state: Mutex::new(PoolState::default()),
        max_total,
        max_source,
    })
}


/// The address a cap is counted on: an IPv4-mapped address as IPv4, an IPv6 address as its /64.
pub fn source_of(address: IpAddr) -> IpAddr {
    match address.to_canonical() {
        IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from(u128::from(v6) & (u128::MAX << IPV6_HOST_BITS))),
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}


/// Checks both caps and takes the slot under one lock.
pub fn take_permit(pool: &Arc<Pool>, peer: IpAddr) -> Result<Permit, PoolRefusal> {
    let source = source_of(peer);
    let mut state = pool.state.lock().unwrap_or_else(PoisonError::into_inner);
    let held = state.sources.get(&source).copied().unwrap_or(0);
    if state.total >= pool.max_total {
        Err(PoolRefusal::Total)
    } else if held >= pool.max_source {
        Err(PoolRefusal::Source)
    } else {
        state.total += 1;
        state.sources.insert(source, held + 1);
        Ok(Permit {
            pool: Arc::clone(pool),
            source,
        })
    }
}


/// Slots held now and distinct sources holding them.
pub fn gauges(pool: &Pool) -> (usize, usize) {
    let state = pool.state.lock().unwrap_or_else(PoisonError::into_inner);
    (state.total, state.sources.len())
}


impl Drop for Permit {
    fn drop(&mut self) {
        let mut state = self.pool.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.total = state.total.saturating_sub(1);
        let remaining = state.sources.get(&self.source).copied().unwrap_or(0).saturating_sub(1);
        if remaining == 0 {
            state.sources.remove(&self.source);
        } else {
            state.sources.insert(self.source, remaining);
        }
    }
}
