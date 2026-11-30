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
    }
}


/// Milliseconds a bucket takes to refill from empty to the burst; a zero rate never refills, so it is the longest interval.
pub fn refill_interval_millis(rate_per_second: u32, burst: u32) -> u64 {
    (u64::from(burst) * MILLI).checked_div(u64::from(rate_per_second)).unwrap_or(u64::MAX)
}


/// Takes one token from the key bucket; a new key is refused at `max_keys`, and the full-bucket scan runs at most once per refill interval.
pub fn take_token(table: &BucketTable, key: IpAddr, now_millis: u64, rate_per_second: u32, burst: u32) -> Taken {
    let mut state = table.state.lock().unwrap_or_else(PoisonError::into_inner);
    let scan_due = state
        .last_prune_millis
        .is_none_or(|last| now_millis.saturating_sub(last) >= refill_interval_millis(rate_per_second, burst));
    if !state.buckets.contains_key(&key) && state.buckets.len() >= table.max_keys && scan_due {
        state.last_prune_millis = Some(now_millis);
        state.prune_scans = state.prune_scans.saturating_add(1);
        state
            .buckets
            .retain(|_, bucket| refilled(*bucket, now_millis, rate_per_second, burst).tokens_milli < u64::from(burst) * MILLI);
    }
    let buckets = &mut state.buckets;
    if !buckets.contains_key(&key) && buckets.len() >= table.max_keys {
        Taken::TableFull
    } else {
        let current = buckets.get(&key).copied().unwrap_or(Bucket {
            tokens_milli: u64::from(burst) * MILLI,
            last_millis: now_millis,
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
        buckets.insert(key, bucket);
        taken
    }
}


/// Keys held now.
pub fn key_count(table: &BucketTable) -> usize {
    table.state.lock().unwrap_or_else(PoisonError::into_inner).buckets.len()
}


/// Full-bucket scans run so far.
pub fn scan_count(table: &BucketTable) -> u64 {
    table.state.lock().unwrap_or_else(PoisonError::into_inner).prune_scans
}
