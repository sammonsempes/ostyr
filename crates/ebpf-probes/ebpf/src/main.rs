#![no_std]
#![no_main]
#![feature(asm_experimental_arch)]

use aya_ebpf::bindings::{path, BPF_RB_AVAIL_DATA};
use aya_ebpf::helpers::generated::{bpf_get_current_cgroup_id, bpf_probe_read_kernel_str};
use aya_ebpf::helpers::{
    bpf_d_path, bpf_get_current_comm, bpf_get_current_pid_tgid, bpf_get_current_task, bpf_get_current_uid_gid, bpf_ktime_get_ns,
    bpf_probe_read_kernel,
};
use aya_ebpf::macros::{fexit, map, tracepoint};
use aya_ebpf::maps::{HashMap, PerCpuArray, RingBuf};
use aya_ebpf::programs::{FExitContext, TracePointContext};
use aya_ebpf::EbpfContext;
use core::arch::asm;


const MAX_RING_BYTES: u32 = 512 * 1024;


const ROOT_PART_SHIFT: u32 = 2;


const USER_RING_BYTES: u64 = (MAX_RING_BYTES - MAX_RING_BYTES.wrapping_shr(ROOT_PART_SHIFT)) as u64;


const WORD_BITS: u32 = 32;


const COMM_BYTES: usize = 16;


const COMM_WORD_BYTES: usize = 4;


const COMM_WORDS: usize = 4;


const EXEC_HEADER_WORDS: usize = 14;


const EXEC_PATH_BYTES: usize = 256;


const EXEC_RECORD_BYTES: usize = EXEC_HEADER_WORDS * COMM_WORD_BYTES + EXEC_PATH_BYTES;


const DATA_LOC_OFFSET_MASK: u32 = 0xffff;


const DATA_LOC_LENGTH_SHIFT: u32 = 16;


const FILENAME_UNAVAILABLE: u64 = u64::MAX;


const FILENAME_CUT: u32 = 1;


const FILENAME_READ_ERROR: u32 = 2;


const FILENAME_UNAVAILABLE_STATUS: u32 = 4;


const CGROUP_RING_BYTES: u32 = 64 * 1024;


const CGROUP_HEADER_WORDS: usize = 5;


const CGROUP_PATH_BYTES: usize = 256;


const CGROUP_RECORD_BYTES: usize = CGROUP_HEADER_WORDS * COMM_WORD_BYTES + CGROUP_PATH_BYTES;


const DEFAULT_HIERARCHY_ROOT: u32 = 0;


const ROOT_UID: u32 = 0;


const FILE_RING_BYTES: u32 = 8 * 1024 * 1024;


const USER_FILE_RING_BYTES: u64 = (FILE_RING_BYTES - FILE_RING_BYTES.wrapping_shr(ROOT_PART_SHIFT)) as u64;


const DECOY_RING_BYTES: u32 = 16 * 1024;


const FILE_RECORD_KIND: u32 = 3;


const FILE_HEADER_WORDS: usize = 12;


const FILE_PATH_BYTES: usize = 256;


const FILE_RECORD_BYTES: usize = FILE_HEADER_WORDS * COMM_WORD_BYTES + FILE_PATH_BYTES;


const FMODE_WRITE: u32 = 0x2;


const FMODE_CREATED: u32 = 0x0010_0000;


const FMODE_NOACCOUNT: u32 = 0x2000_0000;


const O_TRUNC: u32 = 0o1000;


const ENAMETOOLONG: i64 = 36;


const FILE_FIRST_ARGUMENT: usize = 0;


const FILE_RETURN_SLOT: usize = 1;


const STATUS_TOO_LONG: u32 = 1;


const STATUS_PATH_ERROR: u32 = 2;


const STATUS_UNLINKED: u32 = 4;


const STATUS_DECOY: u32 = 8;


const MAX_DECOYS: u32 = 64;


const DECOY_KEY_WORDS: usize = 4;


#[link_section = "license"]
#[used]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";


#[no_mangle]
static EXEC_FILENAME_LOC_OFFSET: u64 = FILENAME_UNAVAILABLE;


#[no_mangle]
static CGROUP_ROOT_OFFSET: u64 = FILENAME_UNAVAILABLE;


#[no_mangle]
static CGROUP_LEVEL_OFFSET: u64 = FILENAME_UNAVAILABLE;


#[no_mangle]
static CGROUP_ID_OFFSET: u64 = FILENAME_UNAVAILABLE;


#[no_mangle]
static CGROUP_PATH_LOC_OFFSET: u64 = FILENAME_UNAVAILABLE;


#[no_mangle]
static OWN_TGID: u64 = 0;


#[no_mangle]
static REAL_PARENT_OFFSET: u64 = 0;


#[no_mangle]
static TGID_OFFSET: u64 = 0;


#[no_mangle]
static FILE_MODE_OFFSET: u64 = 0;


#[no_mangle]
static FILE_FLAGS_OFFSET: u64 = 0;


#[no_mangle]
static FILE_PATH_OFFSET: u64 = 0;


#[no_mangle]
static FILE_INODE_OFFSET: u64 = 0;


#[no_mangle]
static PATH_DENTRY_OFFSET: u64 = 0;


#[no_mangle]
static INODE_SB_OFFSET: u64 = 0;


#[no_mangle]
static INODE_INO_OFFSET: u64 = 0;


#[no_mangle]
static SUPER_BLOCK_DEV_OFFSET: u64 = 0;


#[no_mangle]
static DENTRY_PARENT_OFFSET: u64 = 0;


#[no_mangle]
static DENTRY_HASH_PPREV_OFFSET: u64 = 0;


#[no_mangle]
static TASK_NSPROXY_OFFSET: u64 = 0;


#[no_mangle]
static NSPROXY_MNT_NS_OFFSET: u64 = 0;


#[no_mangle]
static MNT_NS_INUM_OFFSET: u64 = 0;


#[map]
static EXEC_EVENTS: RingBuf = RingBuf::with_byte_size(MAX_RING_BYTES, 0);


#[map]
static EXEC_DROPS: PerCpuArray<u64> = PerCpuArray::with_max_entries(1, 0);


#[map]
static CGROUP_EVENTS: RingBuf = RingBuf::with_byte_size(CGROUP_RING_BYTES, 0);


#[map]
static CGROUP_DROPS: PerCpuArray<u64> = PerCpuArray::with_max_entries(1, 0);


#[map]
static FILE_EVENTS: RingBuf = RingBuf::with_byte_size(FILE_RING_BYTES, 0);


#[map]
static FILE_DROPS: PerCpuArray<u64> = PerCpuArray::with_max_entries(1, 0);


#[map]
static DECOY_EVENTS: RingBuf = RingBuf::with_byte_size(DECOY_RING_BYTES, 0);


#[map]
static DECOY_DROPS: PerCpuArray<u64> = PerCpuArray::with_max_entries(1, 0);


#[map]
static FILE_OWN_SKIPPED: PerCpuArray<u64> = PerCpuArray::with_max_entries(1, 0);


#[map]
static DECOY_INODES: HashMap<[u32; DECOY_KEY_WORDS], u64> = HashMap::with_max_entries(MAX_DECOYS, 0);


extern "C" {
    fn ebpf_panic_reached() -> !;
}


#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    // SAFETY: the symbol is never defined, so this call exists only in an object where a panic path survived; lab/ebpf-no-panic.sh refuses that object. libbpf also refuses it (failed to find BTF for extern) but that depends on the object layout and the production loader is aya, so the check is the line of defence.
    unsafe { ebpf_panic_reached() }
}


fn global_value(global: &'static u64) -> u64 {
    // SAFETY: the reference points at a live static; the volatile read stops the compiler folding the loader-set value to its initialiser.
    unsafe { core::ptr::read_volatile(global) }
}


fn global_offset(global: &'static u64) -> usize {
    global_value(global) as usize
}


fn parent_tgid() -> u32 {
    // SAFETY: the helper takes no argument and only returns the current task pointer, which is used as an address and never dereferenced here.
    let task = unsafe { bpf_get_current_task() } as *const u8;
    let parent_field = task.wrapping_add(global_offset(&REAL_PARENT_OFFSET)).cast::<u64>();
    // SAFETY: bpf_probe_read_kernel faults safely, so an address that is not readable gives Err and never a crash.
    let parent = unsafe { bpf_probe_read_kernel::<u64>(parent_field) }.unwrap_or(0) as *const u8;
    let tgid_field = parent.wrapping_add(global_offset(&TGID_OFFSET)).cast::<u32>();
    // SAFETY: same helper and same guarantee as above for the parent task.
    unsafe { bpf_probe_read_kernel::<u32>(tgid_field) }.unwrap_or(0)
}


fn comm_words() -> [u32; COMM_WORDS] {
    let comm = bpf_get_current_comm().unwrap_or([0; COMM_BYTES]);
    let chunks: [[u8; COMM_WORD_BYTES]; COMM_WORDS] = comm
        .as_chunks::<COMM_WORD_BYTES>()
        .0
        .try_into()
        .unwrap_or([[0; COMM_WORD_BYTES]; COMM_WORDS]);
    chunks.map(u32::from_le_bytes)
}


fn build_record(status: u32, length: u32) -> [u32; EXEC_HEADER_WORDS] {
    let pid_tgid = bpf_get_current_pid_tgid();
    let uid_gid = bpf_get_current_uid_gid();
    // SAFETY: the helper takes no argument and returns the monotonic clock.
    let monotonic_ns = unsafe { bpf_ktime_get_ns() };
    // SAFETY: the helper takes no argument and returns an integer; no pointer is passed or read.
    let cgroup_id = unsafe { bpf_get_current_cgroup_id() };
    let [comm_0, comm_1, comm_2, comm_3] = comm_words();
    [
        pid_tgid.wrapping_shr(WORD_BITS) as u32,
        parent_tgid(),
        uid_gid as u32,
        uid_gid.wrapping_shr(WORD_BITS) as u32,
        monotonic_ns as u32,
        monotonic_ns.wrapping_shr(WORD_BITS) as u32,
        comm_0,
        comm_1,
        comm_2,
        comm_3,
        status,
        length,
        cgroup_id as u32,
        cgroup_id.wrapping_shr(WORD_BITS) as u32,
    ]
}


fn count_drop(drops: &PerCpuArray<u64>) {
    if let Some(slot) = drops.get_ptr_mut(0) {
        // SAFETY: the pointer comes from the per-CPU array lookup and is valid for this program run; only this CPU writes its own slot.
        let dropped = unsafe { slot.read_volatile() };
        // SAFETY: same pointer and same guarantee; the plain add cannot race because the slot is per CPU and the program does not migrate.
        unsafe { slot.write_volatile(dropped.wrapping_add(1)) };
    }
}


fn copy_filename(context: &TracePointContext, name: &mut [u8], location: u32) -> (u32, u32) {
    let length = location.wrapping_shr(DATA_LOC_LENGTH_SHIFT);
    let source = context.as_ptr().cast::<u8>().wrapping_add((location & DATA_LOC_OFFSET_MASK) as usize);
    match u32::try_from(name.len()) {
        Ok(capacity) => {
            // SAFETY: the destination is the reserved record's own name slice and the size is the checked length of that very slice, so the helper writes at most name.len() bytes whatever the verifier proves; the source is the tracepoint's own copy of the name inside the context, read by a helper that faults safely.
            let written = unsafe { bpf_probe_read_kernel_str(name.as_mut_ptr().cast(), capacity, source.cast()) };
            let status = if written <= 0 {
                FILENAME_READ_ERROR
            } else if length > capacity {
                FILENAME_CUT
            } else if written == i64::from(length) {
                0
            } else {
                FILENAME_READ_ERROR
            };
            (status, length)
        }
        Err(_) => (FILENAME_READ_ERROR, 0),
    }
}


fn tracepoint_word<Word>(context: &TracePointContext, global: &'static u64) -> Option<Word> {
    let offset = global_value(global);
    if offset == FILENAME_UNAVAILABLE {
        None
    } else {
        // SAFETY: read_at copies size_of::<Word>() bytes from the context through bpf_probe_read_kernel, which faults safely, so an offset that is not readable gives Err and never a crash; Word is only ever u32 or u64, which accept any bit pattern.
        usize::try_from(offset).ok().and_then(|at| unsafe { context.read_at::<Word>(at) }.ok())
    }
}


fn read_name(context: &TracePointContext, name: &mut [u8], global: &'static u64) -> (u32, u32) {
    if global_value(global) == FILENAME_UNAVAILABLE {
        (FILENAME_UNAVAILABLE_STATUS, 0)
    } else {
        match tracepoint_word::<u32>(context, global) {
            Some(word) => copy_filename(context, name, word),
            None => (FILENAME_READ_ERROR, 0),
        }
    }
}


fn read_filename(context: &TracePointContext, name: &mut [u8]) -> (u32, u32) {
    read_name(context, name, &EXEC_FILENAME_LOC_OFFSET)
}


fn fill_exec_record(bytes: &mut [u8], context: &TracePointContext) -> Option<()> {
    bytes.fill(0);
    let (header, name_bytes) = bytes.split_at_mut_checked(EXEC_HEADER_WORDS * COMM_WORD_BYTES)?;
    let (status, length) = read_filename(context, name_bytes);
    if status & (FILENAME_READ_ERROR | FILENAME_UNAVAILABLE_STATUS) != 0 {
        name_bytes.fill(0);
    }
    let words = build_record(status, length).map(u32::to_le_bytes);
    header.iter_mut().zip(words.as_flattened()).for_each(|(slot, byte)| *slot = *byte);
    Some(())
}


#[inline(always)]
fn is_user() -> bool {
    bpf_get_current_uid_gid() as u32 != ROOT_UID
}


/// Whether the part of the ring kept for root, past `user_bytes`, is all that is left for this event, `charged` to the users.
#[inline(always)]
fn kept_for_root(ring: &RingBuf, user_bytes: u64, charged: bool) -> bool {
    charged && ring.query(u64::from(BPF_RB_AVAIL_DATA)) > user_bytes
}


fn reserve_exec(context: &TracePointContext) {
    match EXEC_EVENTS.reserve_bytes(EXEC_RECORD_BYTES, 0) {
        Some(mut entry) => {
            if fill_exec_record(&mut entry, context).is_some() {
                entry.submit(0);
            } else {
                entry.discard(0);
                count_drop(&EXEC_DROPS);
            }
        }
        None => count_drop(&EXEC_DROPS),
    }
}


fn emit_exec(context: &TracePointContext) {
    if kept_for_root(&EXEC_EVENTS, USER_RING_BYTES, is_user()) {
        count_drop(&EXEC_DROPS);
    } else {
        reserve_exec(context);
    }
}


#[tracepoint(name = "sched_process_exec", category = "sched")]
pub fn sched_process_exec(context: TracePointContext) -> u32 {
    emit_exec(&context);
    0
}


fn cgroup_header(id: u64, level: u32, status: u32, length: u32) -> [u32; CGROUP_HEADER_WORDS] {
    [id as u32, id.wrapping_shr(WORD_BITS) as u32, level, status, length]
}


fn fill_cgroup_record(bytes: &mut [u8], context: &TracePointContext, id: u64, level: u32) -> Option<()> {
    bytes.fill(0);
    let (header, path_bytes) = bytes.split_at_mut_checked(CGROUP_HEADER_WORDS * COMM_WORD_BYTES)?;
    let (status, length) = read_name(context, path_bytes, &CGROUP_PATH_LOC_OFFSET);
    if status & (FILENAME_READ_ERROR | FILENAME_UNAVAILABLE_STATUS) != 0 {
        path_bytes.fill(0);
    }
    let words = cgroup_header(id, level, status, length).map(u32::to_le_bytes);
    header.iter_mut().zip(words.as_flattened()).for_each(|(slot, byte)| *slot = *byte);
    Some(())
}


fn emit_cgroup(context: &TracePointContext, id: u64, level: u32) {
    match CGROUP_EVENTS.reserve_bytes(CGROUP_RECORD_BYTES, 0) {
        Some(mut entry) => {
            if fill_cgroup_record(&mut entry, context, id, level).is_some() {
                entry.submit(0);
            } else {
                entry.discard(0);
                count_drop(&CGROUP_DROPS);
            }
        }
        None => count_drop(&CGROUP_DROPS),
    }
}


#[tracepoint(name = "cgroup_mkdir", category = "cgroup")]
pub fn cgroup_mkdir(context: TracePointContext) -> u32 {
    let default_hierarchy = tracepoint_word::<u32>(&context, &CGROUP_ROOT_OFFSET) == Some(DEFAULT_HIERARCHY_ROOT);
    let creator_is_root = bpf_get_current_uid_gid() as u32 == ROOT_UID;
    if default_hierarchy && creator_is_root {
        match (
            tracepoint_word::<u64>(&context, &CGROUP_ID_OFFSET),
            tracepoint_word::<u32>(&context, &CGROUP_LEVEL_OFFSET),
        ) {
            (Some(id), Some(level)) => emit_cgroup(&context, id, level),
            _ => count_drop(&CGROUP_DROPS),
        }
    }
    0
}


fn at(base: *const u8, global: &'static u64) -> *const u8 {
    base.wrapping_add(global_offset(global))
}


fn u64_at(base: *const u8, global: &'static u64) -> u64 {
    // SAFETY: bpf_probe_read_kernel faults safely, so an address that is not readable gives Err and never a crash.
    unsafe { bpf_probe_read_kernel::<u64>(at(base, global).cast::<u64>()) }.unwrap_or(0)
}


fn u32_at(base: *const u8, global: &'static u64) -> u32 {
    // SAFETY: same helper and same guarantee as u64_at.
    unsafe { bpf_probe_read_kernel::<u32>(at(base, global).cast::<u32>()) }.unwrap_or(0)
}


fn pointer_at(base: *const u8, global: &'static u64) -> *const u8 {
    u64_at(base, global) as *const u8
}


fn opener_mount_namespace() -> u32 {
    // SAFETY: the helper takes no argument and only returns the current task pointer, which is used as an address and never dereferenced here.
    let task = unsafe { bpf_get_current_task() } as *const u8;
    u32_at(
        pointer_at(pointer_at(task, &TASK_NSPROXY_OFFSET), &NSPROXY_MNT_NS_OFFSET),
        &MNT_NS_INUM_OFFSET,
    )
}


fn is_unlinked(dentry: *const u8) -> bool {
    let unhashed = u64_at(dentry, &DENTRY_HASH_PPREV_OFFSET) == 0;
    unhashed && pointer_at(dentry, &DENTRY_PARENT_OFFSET) != dentry
}


#[inline(always)]
fn file_header(file: *const u8, flags: u32, mode: u32, status: u32, identity: &[u32; DECOY_KEY_WORDS]) -> [u32; FILE_HEADER_WORDS] {
    let [device, inode_low, inode_high, _] = *identity;
    let pid_tgid = bpf_get_current_pid_tgid();
    let uid_gid = bpf_get_current_uid_gid();
    // SAFETY: the helper takes no argument and returns the monotonic clock.
    let monotonic_ns = unsafe { bpf_ktime_get_ns() };
    let dentry = pointer_at(at(file, &FILE_PATH_OFFSET), &PATH_DENTRY_OFFSET);
    let unlinked = if is_unlinked(dentry) { STATUS_UNLINKED } else { 0 };
    [
        FILE_RECORD_KIND,
        pid_tgid.wrapping_shr(WORD_BITS) as u32,
        uid_gid as u32,
        flags,
        mode,
        status | unlinked,
        monotonic_ns as u32,
        monotonic_ns.wrapping_shr(WORD_BITS) as u32,
        device,
        inode_low,
        inode_high,
        opener_mount_namespace(),
    ]
}


#[inline(always)]
fn fill_file_record(bytes: &mut [u8], file: *const u8, flags: u32, mode: u32, status_bits: u32, identity: &[u32; DECOY_KEY_WORDS]) -> Option<()> {
    bytes.fill(0);
    let (header, path_bytes) = bytes.split_at_mut_checked(FILE_HEADER_WORDS * COMM_WORD_BYTES)?;
    let location = at(file, &FILE_PATH_OFFSET).cast::<path>();
    let capacity = u32::try_from(path_bytes.len()).ok()?;
    // SAFETY: the pointer is the f_path member of the struct file the verifier proved is the first argument of security_file_open; the size passed is the checked length of the very slice the buffer pointer comes from, so bpf_d_path writes at most path_bytes.len() bytes into the reserved record whatever the caller's slice.
    let written = unsafe { bpf_d_path(location, path_bytes.as_mut_ptr().cast(), capacity) };
    let status = if written > 0 {
        0
    } else if written == -ENAMETOOLONG {
        STATUS_TOO_LONG
    } else {
        STATUS_PATH_ERROR
    };
    if status != 0 {
        path_bytes.fill(0);
    }
    let words = file_header(file, flags, mode, status | status_bits, identity).map(u32::to_le_bytes);
    header.iter_mut().zip(words.as_flattened()).for_each(|(slot, byte)| *slot = *byte);
    Some(())
}


fn is_own_tgid() -> bool {
    let own = global_value(&OWN_TGID);
    own != 0 && bpf_get_current_pid_tgid().wrapping_shr(WORD_BITS) == own
}


#[inline(always)]
fn record_file(
    (ring, drops): (&RingBuf, &PerCpuArray<u64>),
    file: *const u8,
    flags: u32,
    mode: u32,
    status_bits: u32,
    identity: &[u32; DECOY_KEY_WORDS],
) {
    let count_discard = status_bits & STATUS_DECOY != 0;
    match ring.reserve_bytes(FILE_RECORD_BYTES, 0) {
        Some(mut entry) => {
            if fill_file_record(&mut entry, file, flags, mode, status_bits, identity).is_some() {
                entry.submit(0);
            } else {
                entry.discard(0);
                if count_discard {
                    count_drop(drops);
                }
            }
        }
        None => count_drop(drops),
    }
}


fn file_identity(file: *const u8) -> [u32; DECOY_KEY_WORDS] {
    let inode = pointer_at(file, &FILE_INODE_OFFSET);
    let inode_number = u64_at(inode, &INODE_INO_OFFSET);
    let device = u32_at(pointer_at(inode, &INODE_SB_OFFSET), &SUPER_BLOCK_DEV_OFFSET);
    [device, inode_number as u32, inode_number.wrapping_shr(WORD_BITS) as u32, 0]
}


fn count_decoy_hit(slot: *mut u64) {
    // SAFETY: the pointer comes from the map lookup of this program run, so the eight bytes at it are valid for it; the one instruction is an atomic add (xadd) of 1 that reads no other memory, touches no stack and needs no cpu v3.
    unsafe { asm!("lock *(u64 *)({slot} + 0) += {one}", slot = in(reg) slot, one = in(reg) 1u64, options(nostack)) };
}


fn emit_file(file: *const u8) {
    let mode = u32_at(file, &FILE_MODE_OFFSET);
    let flags = u32_at(file, &FILE_FLAGS_OFFSET);
    let identity = file_identity(file);
    let decoy = DECOY_INODES.get_ptr_mut(&identity);
    let write_intent = mode & (FMODE_WRITE | FMODE_CREATED) != 0 || flags & O_TRUNC != 0;
    let charged = is_user() || mode & FMODE_NOACCOUNT != 0;
    if write_intent || decoy.is_some() {
        if is_own_tgid() {
            count_drop(&FILE_OWN_SKIPPED);
        } else if decoy.is_none() && kept_for_root(&FILE_EVENTS, USER_FILE_RING_BYTES, charged) {
            count_drop(&FILE_DROPS);
        } else {
            decoy.iter().for_each(|slot| count_decoy_hit(*slot));
            let status_bits = if decoy.is_some() { STATUS_DECOY } else { 0 };
            let target = if decoy.is_some() {
                (&DECOY_EVENTS, &DECOY_DROPS)
            } else {
                (&FILE_EVENTS, &FILE_DROPS)
            };
            record_file(target, file, flags, mode, status_bits, &identity);
        }
    }
}


#[fexit(function = "security_file_open")]
pub fn security_file_open(context: FExitContext) -> i32 {
    let returned: u64 = context.arg(FILE_RETURN_SLOT);
    if returned as u32 == 0 {
        emit_file(context.arg::<*const u8>(FILE_FIRST_ARGUMENT));
    }
    0
}
