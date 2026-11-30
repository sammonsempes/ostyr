use crate::model::{Bucket, BucketState, BucketTable, Taken, MILLI};
use std::net::IpAddr;
use std::sync::{Mutex, PoisonError};


pub fn new_bucket_table(max_keys: usize) -> BucketTable {
    BucketTable {
        state: Mutex::new(BucketState::default()),
        max_keys,
    }
}


/// The bucket topped up for the time elapsed, never above the burst.
pub fn refilled(bucket: Bucket, now_millis: u64, rate_per_second: u32, burst: u32) -> Bucket {
    let elapsed = now_millis.saturating_sub(bucket.last_millis);
    Bucket {
        tokens_milli: bucket
            .tokens_milli
            .saturating_add(elapsed.saturating_mul(u64::from(rate_per_second)))
            .min(u64::from(burst) * MILLI),
        last_millis: now_millis,
        full_millis: bucket.full_millis,
    }
}


/// The instant the bucket is full again, none when it is not full and never refills.
pub fn full_instant(bucket: Bucket, rate_per_second: u32, burst: u32) -> Option<u64> {
    let missing = (u64::from(burst) * MILLI).saturating_sub(bucket.tokens_milli);
    match rate_per_second {
        0 => (missing == 0).then_some(bucket.last_millis),
        rate => Some(bucket.last_millis.saturating_add(missing.div_ceil(u64::from(rate)))),
    }
}


/// The bucket topped up and stamped with the instant it is full again.
pub fn settled(bucket: Bucket, now_millis: u64, rate_per_second: u32, burst: u32) -> Bucket {
    let topped = refilled(bucket, now_millis, rate_per_second, burst);
    Bucket {
        full_millis: full_instant(topped, rate_per_second, burst),
        ..topped
    }
}


/// Drops the buckets whose indexed full instant has come and that are really full; the others are re-indexed from their live state.
pub fn prune_full(state: &mut BucketState, now_millis: u64, rate_per_second: u32, burst: u32) {
    let due: Vec<(u64, IpAddr)> = state.by_full.iter().take_while(|entry| entry.0 <= now_millis).copied().collect();
    let BucketState { buckets, by_full, examined } = state;
    due.into_iter().for_each(|entry| {
        by_full.remove(&entry);
        *examined = examined.saturating_add(1);
        buckets.remove(&entry.1).into_iter().for_each(|held| {
            let live = settled(held, now_millis, rate_per_second, burst);
            if live.tokens_milli < u64::from(burst) * MILLI {
                buckets.insert(entry.1, live);
                live.full_millis.into_iter().for_each(|at| {
                    by_full.insert((at, entry.1));
                });
            }
        });
    });
}


/// Takes one token from the key bucket; a new key is refused at `max_keys`, after dropping the buckets that have refilled by now.
pub fn take_token(table: &BucketTable, key: IpAddr, now_millis: u64, rate_per_second: u32, burst: u32) -> Taken {
    let mut state = table.state.lock().unwrap_or_else(PoisonError::into_inner);
    if !state.buckets.contains_key(&key) && state.buckets.len() >= table.max_keys {
        prune_full(&mut state, now_millis, rate_per_second, burst);
    }
    let BucketState { buckets, by_full, .. } = &mut *state;
    if !buckets.contains_key(&key) && buckets.len() >= table.max_keys {
        Taken::TableFull
    } else {
        let current = buckets.get(&key).copied().unwrap_or(Bucket {
            tokens_milli: u64::from(burst) * MILLI,
            last_millis: now_millis,
            full_millis: None,
        });
        current.full_millis.into_iter().for_each(|at| {
            by_full.remove(&(at, key));
        });
        let mut bucket = refilled(current, now_millis, rate_per_second, burst);
        let taken = if bucket.tokens_milli >= MILLI {
            bucket.tokens_milli -= MILLI;
            Taken::Allowed
        } else {
            let missing = MILLI - bucket.tokens_milli;
            let wait_millis = missing.div_ceil(u64::from(rate_per_second).max(1));
            Taken::Limited {
                retry_after_seconds: wait_millis.div_ceil(MILLI).max(1),
            }
        };
        bucket.full_millis = full_instant(bucket, rate_per_second, burst);
        bucket.full_millis.into_iter().for_each(|at| {
            by_full.insert((at, key));
        });
        buckets.insert(key, bucket);
        taken
    }
}


/// Keys held now.
pub fn key_count(table: &BucketTable) -> usize {
    table.state.lock().unwrap_or_else(PoisonError::into_inner).buckets.len()
}


/// Index entries examined by prunes so far.
pub fn examined_count(table: &BucketTable) -> u64 {
    table.state.lock().unwrap_or_else(PoisonError::into_inner).examined
}
