use crate::model::{Bucket, BucketTable, Taken, MILLI};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Mutex, PoisonError};


pub fn new_bucket_table(max_keys: usize) -> BucketTable {
    BucketTable {
        buckets: Mutex::new(HashMap::new()),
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


/// Takes one token from the key bucket; a new key is refused at `max_keys` and no held key is evicted (only full buckets make room).
pub fn take_token(table: &BucketTable, key: IpAddr, now_millis: u64, rate_per_second: u32, burst: u32) -> Taken {
    let mut buckets = table.buckets.lock().unwrap_or_else(PoisonError::into_inner);
    if !buckets.contains_key(&key) && buckets.len() >= table.max_keys {
        buckets.retain(|_, bucket| refilled(*bucket, now_millis, rate_per_second, burst).tokens_milli < u64::from(burst) * MILLI);
    }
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
    table.buckets.lock().unwrap_or_else(PoisonError::into_inner).len()
}
