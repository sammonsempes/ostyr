use crate::model::{Bucket, BucketState, BucketTable, Taken, MILLI, PRUNE_CAP};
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


/// Indexes every bucket again under new settings: O(N), run only when the rate or the burst changed.
pub fn reindex(state: &mut BucketState, rate_per_second: u32, burst: u32) {
    state.by_full.clear();
    let BucketState { buckets, by_full, .. } = state;
    buckets.iter_mut().for_each(|(key, bucket)| {
        bucket.full_millis = full_instant(*bucket, rate_per_second, burst);
        bucket.full_millis.into_iter().for_each(|at| {
            by_full.insert((at, *key));
        });
    });
    state.settings = Some((rate_per_second, burst));
}


/// Drops the first indexed bucket when it is full by now; says whether it did.
pub fn prune_one(state: &mut BucketState, now_millis: u64) -> bool {
    let due = state.by_full.first().copied().filter(|entry| entry.0 <= now_millis);
    due.into_iter().for_each(|entry| {
        state.by_full.remove(&entry);
        state.buckets.remove(&entry.1);
        state.examined = state.examined.saturating_add(1);
    });
    due.is_some()
}


/// Drops the buckets that are full by now, at most `PRUNE_CAP` per call so the lock is held for a bounded time; the next refusal drops more.
pub fn prune_full(state: &mut BucketState, now_millis: u64) {
    let mut popped = 0;
    while popped < PRUNE_CAP && prune_one(state, now_millis) {
        popped += 1;
    }
}


/// Takes one token from the key bucket; a new key is refused at `max_keys`, after dropping the buckets that have refilled by now.
pub fn take_token(table: &BucketTable, key: IpAddr, now_millis: u64, rate_per_second: u32, burst: u32) -> Taken {
    let mut state = table.state.lock().unwrap_or_else(PoisonError::into_inner);
    if state.settings != Some((rate_per_second, burst)) {
        reindex(&mut state, rate_per_second, burst);
    }
    if !state.buckets.contains_key(&key) && state.buckets.len() >= table.max_keys {
        prune_full(&mut state, now_millis);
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
