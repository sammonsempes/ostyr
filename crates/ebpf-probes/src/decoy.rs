//! The decoy set the file probe flags in the kernel: the path grammar, the kernel device encoding, the mount lookups, the in-place map update plan and the per-decoy ledger of hits against delivered records.


use crate::fdinfo::{counter, single, values_of};
use crate::types::DecoyKey;
use std::io::{BufRead, ErrorKind, Read};


pub const MAX_DECOYS: usize = 64;


pub const MAX_DECOY_PATH_BYTES: usize = 256;


pub const KERNEL_MINOR_BITS: u32 = 20;


pub const KERNEL_MAJOR_BITS: u32 = 12;


pub const KERNEL_MAJOR_LIMIT: u32 = 1 << KERNEL_MAJOR_BITS;


pub const KERNEL_MINOR_LIMIT: u32 = 1 << KERNEL_MINOR_BITS;


pub const MOUNT_ID_KEY: &str = "mnt_id";


const FIRST_GRAPHIC: u8 = b'!';


const LAST_GRAPHIC: u8 = b'~';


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


/// One mountinfo line is read up to this many bytes: two paths of 4096 bytes escaped up to four times each, plus the other fields.
pub const MAX_MOUNTINFO_LINE_BYTES: usize = 65_536;


/// At most this many mountinfo chunks are read, above the kernel's default `mount-max` of 100 000.
pub const MAX_MOUNTINFO_LINES: usize = 262_144;


/// What one pass over mountinfo found: the decoy mount's device if its line was read, and how many foreign over-long lines were skipped.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MountScan {
    pub device: Option<(u32, u32)>,
    pub skipped: usize,
}


#[derive(Clone, Copy, Debug, Default)]
struct ScanState {
    skipped: usize,
    in_overlong: bool,
}


enum ScanEnd {
    Done(MountScan),
    Io(ErrorKind),
}


/// The `major:minor` of one mountinfo line; a malformed line is `None`.
pub fn device_of_line(line: &[u8]) -> Option<(u32, u32)> {
    let text = std::str::from_utf8(line).ok()?;
    let fields: Vec<&str> = text.trim_end_matches('\n').split(' ').collect();
    let (major, minor) = fields.get(MOUNTINFO_DEVICE_FIELD)?.split_once(':')?;
    Some((digits(major)?, digits(minor)?))
}


fn names_mount(line: &[u8], wanted: &[u8]) -> bool {
    line.strip_prefix(wanted)
        .and_then(|rest| rest.first())
        .is_some_and(|next| *next == b' ' || *next == b'\n')
}


fn scan_step(reader: &mut dyn BufRead, wanted: &[u8], state: ScanState) -> Result<ScanState, ScanEnd> {
    let mut line = Vec::new();
    let read = Read::take(&mut *reader, MAX_MOUNTINFO_LINE_BYTES as u64 + 1)
        .read_until(b'\n', &mut line)
        .map_err(|error| ScanEnd::Io(error.kind()))?;
    let complete = line.last() == Some(&b'\n');
    let overlong = !complete && read > MAX_MOUNTINFO_LINE_BYTES;
    if read == 0 {
        Err(ScanEnd::Done(MountScan {
            device: None,
            skipped: state.skipped,
        }))
    } else if state.in_overlong {
        Ok(ScanState {
            in_overlong: !complete,
            ..state
        })
    } else if names_mount(&line, wanted) {
        Err(ScanEnd::Done(MountScan {
            device: device_of_line(&line).filter(|_| !overlong),
            skipped: state.skipped,
        }))
    } else if overlong {
        Ok(ScanState {
            skipped: state.skipped.saturating_add(1),
            in_overlong: true,
        })
    } else {
        Ok(state)
    }
}


/// Reads mountinfo line by line, each line capped, until the line of `mount_id` is found: another user's mounts cost only their own lines, never the whole read.
pub fn scan_mountinfo(reader: &mut dyn BufRead, mount_id: u64) -> std::io::Result<MountScan> {
    let wanted = mount_id.to_string();
    let end = (0..MAX_MOUNTINFO_LINES).try_fold(ScanState::default(), |state, _| scan_step(&mut *reader, wanted.as_bytes(), state));
    match end {
        Ok(state) => Ok(MountScan {
            device: None,
            skipped: state.skipped,
        }),
        Err(ScanEnd::Done(scan)) => Ok(scan),
        Err(ScanEnd::Io(kind)) => Err(kind.into()),
    }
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
