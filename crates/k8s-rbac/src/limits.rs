pub const REVIEW_MAX_BYTES: u64 = 65_536;


pub const NAMESPACE_BYTES_EACH: u64 = 16_384;


pub const MAX_RULES: usize = 512;


pub const MAX_ENTRIES: usize = 256;


pub const MAX_SHOWN: usize = 64;


/// The byte cap of a namespace list of at most `max` items.
pub fn namespace_list_cap(max: usize) -> u64 {
    NAMESPACE_BYTES_EACH.saturating_mul(max as u64)
}
