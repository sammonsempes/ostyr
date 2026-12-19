//! The decoy set the file probe flags in the kernel: the path grammar, the kernel device encoding, the mount lookups, the in-place map update plan and the per-decoy ledger of hits against delivered records.

use crate::fdinfo::{counter, single, values_of};
use crate::types::DecoyKey;


pub const MAX_DECOYS: usize = 64;


pub const MAX_DECOY_PATH_BYTES: usize = 256;


pub const KERNEL_MINOR_BITS: u32 = 20;


pub const KERNEL_MAJOR_BITS: u32 = 12;


pub const KERNEL_MAJOR_LIMIT: u32 = 1 << KERNEL_MAJOR_BITS;


pub const KERNEL_MINOR_LIMIT: u32 = 1 << KERNEL_MINOR_BITS;


pub const MOUNT_ID_KEY: &str = "mnt_id";


const FIRST_GRAPHIC: u8 = b'!';


const LAST_GRAPHIC: u8 = b'~';


const MOUNTINFO_ID_FIELD: usize = 0;


const MOUNTINFO_DEVICE_FIELD: usize = 2;


/// One decoy's hit counter as the kernel holds it, read before the ring of the same poll.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DecoyHit {
    pub key: DecoyKey,
    pub hits: u64,
}


/// What the agent knows of one decoy: the kernel's hits, the records it delivered, the loss already reported and the shortfall seen at the previous settle.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Ledger {
    pub hits: u64,
    pub delivered: u64,
    pub reported: u64,
    pub pending: u64,
}


/// The map key of an open: `[device, inode low, inode high, 0]`, every word written (the kernel builds the same four words).
pub fn decoy_key(device: u32, inode: u64) -> DecoyKey {
    [device, inode as u32, inode.wrapping_shr(u32::BITS) as u32, 0]
}


/// The kernel's `s_dev` encoding of a mountinfo `major:minor`: `(major << 20) | minor`, refused when either part does not fit (`dev_t` has 12 and 20 bits).
pub fn kernel_device(major: u32, minor: u32) -> Option<u32> {
    (major < KERNEL_MAJOR_LIMIT && minor < KERNEL_MINOR_LIMIT).then_some((major << KERNEL_MINOR_BITS) | minor)
}


fn plain_component(name: &str) -> bool {
    !name.is_empty() && name != "." && name != ".."
}


/// An absolute path of at most `MAX_DECOY_PATH_BYTES` ASCII graphic bytes, with no empty, `.` or `..` component and no trailing slash.
pub fn path_grammar_ok(path: &str) -> bool {
    let graphic = path.bytes().all(|byte| (FIRST_GRAPHIC..=LAST_GRAPHIC).contains(&byte) || byte == b'/');
    let body = path.strip_prefix('/');
    path.len() <= MAX_DECOY_PATH_BYTES && graphic && body.is_some_and(|names| names.split('/').all(plain_component))
}


/// The one `mnt_id:` line of an fdinfo text as a number.
pub fn parse_mount_id(bytes: &[u8]) -> Option<u64> {
    let text = std::str::from_utf8(bytes).ok()?;
    single(&values_of(text, MOUNT_ID_KEY)).and_then(counter)
}


fn digits(text: &str) -> Option<u32> {
    counter(text).and_then(|value| u32::try_from(value).ok())
}


/// The `major:minor` of the one mountinfo line whose mount id is `mount_id`; a missing, doubled or malformed line is `None`.
pub fn device_of_mount(bytes: &[u8], mount_id: u64) -> Option<(u32, u32)> {
    let text = std::str::from_utf8(bytes).ok()?;
    let wanted = mount_id.to_string();
    let lines: Vec<Vec<&str>> = text
        .lines()
        .map(|line| line.split(' ').collect::<Vec<&str>>())
        .filter(|fields| fields.get(MOUNTINFO_ID_FIELD) == Some(&wanted.as_str()))
        .collect();
    let fields = lines.first().filter(|_| lines.len() == 1)?;
    let (major, minor) = fields.get(MOUNTINFO_DEVICE_FIELD)?.split_once(':')?;
    Some((digits(major)?, digits(minor)?))
}


/// The keys to add and the keys to remove to turn `current` into `wanted` in place: a key in both is never touched, so its hit counter keeps counting.
pub fn plan_update(current: &[DecoyKey], wanted: &[DecoyKey]) -> (Vec<DecoyKey>, Vec<DecoyKey>) {
    let inserts = wanted.iter().filter(|key| !current.contains(key)).copied().collect();
    let removes = current.iter().filter(|key| !wanted.contains(key)).copied().collect();
    (inserts, removes)
}


/// One settle of a ledger: the shortfall is the kernel's hits that no delivered record and no earlier report answers; it is confirmed lost only when it was already pending at the previous settle (a record in flight between the counter and the ring lands in the next drain), and the confirmed count is returned.
pub fn settle(ledger: Ledger) -> (Ledger, u64) {
    let shortfall = ledger.hits.saturating_sub(ledger.delivered.saturating_add(ledger.reported));
    let confirmed = shortfall.min(ledger.pending);
    let settled = Ledger {
        pending: shortfall.saturating_sub(confirmed),
        reported: ledger.reported.saturating_add(confirmed),
        ..ledger
    };
    (settled, confirmed)
}
