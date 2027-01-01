#![cfg(feature = "ebpf-load")]
//! The production loader: load the exec probe from checked bytes, attach it, drain its ring. Proved by the `ebpf` workflow and the lab only.

use crate::btf::{find_task_offsets, open_btf, read_btf_bytes, require_64_bit, Unsupported, REASON_UNREADABLE, VMLINUX_BTF_PATH};
use crate::btf_file::{
    cgroup_globals, exec_globals, find_cgroup_offsets, find_exec_filename_offset, find_file_offsets, offset_globals, CgroupOffsets, FileOffsets,
    EXEC_FILENAME_GLOBAL,
};
use crate::capability::{create_unseen_from_reader, OSRELEASE_PATH};
use crate::decoy::{plan_update, DecoyHit};
use crate::drain::{
    classify_read, decode_batch, drain_read, finish_drain, missing_exec_drain, own_skipped, poll_loop, run_steps, sum_per_cpu, unknown_line,
    unsupported_text, Decoder, Drained, UnknownLog, CGROUP_DECODER, DECOY_DECODER, DECOY_EVENTS_TEXT, DECOY_PROBE_NAME, EXEC_DECODER, FILE_DECODER,
    MAX_CGROUP_DRAIN_PER_POLL, MAX_DECOY_DRAIN_PER_POLL, MAX_DRAIN_PER_POLL, MAX_FILE_DRAIN_PER_POLL,
};
pub use crate::drain::{ProbeDrain, ProbeDrained};
use crate::error::{
    attach_error, ebpf_error, load_with_retry, program_load_error, settle_probe, split_settled, FileProbeUnavailable, LoadError, LOAD_RETRY_MILLIS,
};
use crate::fdinfo::{read_fdinfo, FdinfoRead};
use crate::limiter::Limiter;
use crate::object::{read_object, ObjectError};
use crate::record::FileRecord;
use crate::shape::{check_object_bytes_for, AttachKind, ProbeSpec, RecordKind, EXEC_PROBE, OWN_TGID_GLOBAL, PROBE_TABLE};
use crate::types::DecoyKey;
use aya::maps::{HashMap, MapData, MapError, PerCpuArray, RingBuf};
use aya::programs::Program;
use aya::{Btf, Ebpf, EbpfLoader};
use std::cell::RefCell;
use std::io::Read;
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};


const DROP_SLOT: u32 = 0;


const NO_OWN_TGID: u32 = 0;


const NO_HITS: u64 = 0;


pub struct ProgramHandle {
    pub fd: OwnedFd,
    pub id: u32,
}


pub struct DecoyRing {
    pub ring: RingBuf<MapData>,
    pub drops: PerCpuArray<MapData, u64>,
    pub limiter: Limiter,
    pub baseline: u64,
}


pub struct ProbeState {
    pub spec: ProbeSpec,
    pub ring: RingBuf<MapData>,
    pub drops: PerCpuArray<MapData, u64>,
    pub skipped: Option<PerCpuArray<MapData, u64>>,
    pub decoys: Option<HashMap<MapData, DecoyKey, u64>>,
    pub decoy_ring: Option<DecoyRing>,
    pub skipped_baseline: u64,
    pub limiter: Limiter,
    pub baseline: u64,
    pub recursion_baseline: u64,
    pub recursion_unsupported: bool,
    pub unknown_log: UnknownLog,
    pub started: Instant,
    pub handle: Option<ProgramHandle>,
}


pub struct Probe {
    pub ebpf: Ebpf,
    pub states: Vec<ProbeState>,
    pub unavailable: Vec<FileProbeUnavailable>,
    pub create_unseen: bool,
}


fn load_program(ebpf: &mut Ebpf, spec: &ProbeSpec) -> Result<(), LoadError> {
    let program = ebpf.program_mut(spec.program).ok_or(LoadError::MissingProgram(spec.program))?;
    match (&spec.attach, program) {
        (AttachKind::TracePoint { .. }, Program::TracePoint(trace)) => trace.load().map_err(|error| program_load_error(spec.name, &error)),
        (AttachKind::FExit { function }, Program::FExit(exit)) => {
            let btf = Btf::from_sys_fs().map_err(|_| LoadError::Btf(Unsupported(REASON_UNREADABLE)))?;
            exit.load(function, &btf).map_err(|error| program_load_error(spec.name, &error))
        }
        _ => Err(LoadError::WrongProgramType(spec.program)),
    }
}


fn pause_before_retry() {
    std::thread::sleep(Duration::from_millis(LOAD_RETRY_MILLIS));
}


fn take_state(
    ebpf: &mut Ebpf,
    spec: &ProbeSpec,
    offsets: (Result<FileOffsets, Unsupported>, Result<CgroupOffsets, Unsupported>),
) -> Result<ProbeState, LoadError> {
    if spec.kind == RecordKind::File {
        offsets.0?;
    }
    if spec.kind == RecordKind::Cgroup {
        offsets.1?;
    }
    load_with_retry(&mut || load_program(ebpf, spec), &mut pause_before_retry)?;
    let ring = ebpf
        .take_map(spec.ring)
        .ok_or(LoadError::TakeMap(spec.ring))
        .and_then(|map| RingBuf::try_from(map).map_err(|_| LoadError::TakeMap(spec.ring)))?;
    let drops = ebpf
        .take_map(spec.drops)
        .ok_or(LoadError::TakeMap(spec.drops))
        .and_then(|map| PerCpuArray::try_from(map).map_err(|_| LoadError::TakeMap(spec.drops)))?;
    let skipped = spec
        .skipped
        .map(|name| {
            ebpf.take_map(name)
                .ok_or(LoadError::TakeMap(name))
                .and_then(|map| PerCpuArray::try_from(map).map_err(|_| LoadError::TakeMap(name)))
        })
        .transpose()?;
    let decoys = spec
        .decoys
        .map(|name| {
            ebpf.take_map(name)
                .ok_or(LoadError::TakeMap(name))
                .and_then(|map| HashMap::try_from(map).map_err(|_| LoadError::TakeMap(name)))
        })
        .transpose()?;
    let decoy_ring = spec
        .decoy_ring
        .map(|(ring_name, drops_name)| take_decoy_ring(ebpf, ring_name, drops_name))
        .transpose()?;
    let handle = program_handle(ebpf, spec);
    let (first, _) = classify_read(read_recursion_misses(handle.as_ref()));
    let recursion_unsupported = first == FdinfoRead::Unsupported;
    if recursion_unsupported {
        tracing::warn!("{}", unsupported_text(spec.name, spec.events));
    }
    Ok(ProbeState {
        spec: *spec,
        ring,
        drops,
        skipped,
        decoys,
        decoy_ring,
        skipped_baseline: 0,
        limiter: Limiter::default(),
        baseline: 0,
        recursion_baseline: 0,
        recursion_unsupported,
        unknown_log: UnknownLog::default(),
        started: Instant::now(),
        handle,
    })
}


fn take_decoy_ring(ebpf: &mut Ebpf, ring_name: &'static str, drops_name: &'static str) -> Result<DecoyRing, LoadError> {
    let ring = ebpf
        .take_map(ring_name)
        .ok_or(LoadError::TakeMap(ring_name))
        .and_then(|map| RingBuf::try_from(map).map_err(|_| LoadError::TakeMap(ring_name)))?;
    let drops = ebpf
        .take_map(drops_name)
        .ok_or(LoadError::TakeMap(drops_name))
        .and_then(|map| PerCpuArray::try_from(map).map_err(|_| LoadError::TakeMap(drops_name)))?;
    Ok(DecoyRing {
        ring,
        drops,
        limiter: Limiter::default(),
        baseline: 0,
    })
}


fn program_handle(ebpf: &Ebpf, spec: &ProbeSpec) -> Option<ProgramHandle> {
    let program = ebpf.program(spec.program)?;
    let made = program.info().map_err(|error| error.to_string()).and_then(|info| {
        let duplicate = program
            .fd()
            .map_err(|error| error.to_string())
            .and_then(|fd| fd.as_fd().try_clone_to_owned().map_err(|error| error.to_string()));
        duplicate.map(|fd| ProgramHandle { fd, id: info.id() })
    });
    let name = spec.name;
    made.map_err(|reason| tracing::warn!("{name}: program fd or id unreadable, recursion misses unknown: {reason}"))
        .ok()
}


/// The program's own `recursion_misses` from its fdinfo; a failed open or read is the `io::Error`, the caller maps it to `Unknown`, never 0.
fn read_recursion_misses(held: Option<&ProgramHandle>) -> std::io::Result<FdinfoRead> {
    held.map_or(Ok(FdinfoRead::Unknown), |handle| {
        read_fdinfo(handle.fd.as_raw_fd(), handle.id, open_fdinfo)
    })
}


fn open_fdinfo(path: &str) -> std::io::Result<Box<dyn Read>> {
    std::fs::File::open(path).map(|file| Box::new(file) as Box<dyn Read>)
}


fn report_unavailable(lost: &FileProbeUnavailable) {
    tracing::error!("{lost}");
}


fn kernel_create_unseen() -> bool {
    let decided = std::fs::File::open(OSRELEASE_PATH).and_then(create_unseen_from_reader);
    let unseen = decided.unwrap_or_else(|error| {
        tracing::warn!("kernel release unreadable, file creation by a read-only open counts as unseen: {error}");
        true
    });
    if unseen {
        tracing::warn!("file probe: a file created by a read-only open (O_CREAT|O_RDONLY) is not recorded on this kernel (create_unseen)");
    }
    unseen
}


/// Loads every program of `table` and takes its maps from bytes already judged by `read_object`, without attaching; `check_object_bytes_for` judges the same bytes once, first.
pub fn prepare_probes_from_bytes(bytes: &[u8], table: &[ProbeSpec], own_tgid: u32) -> Result<Probe, LoadError> {
    prepare_probes_with(bytes, table, own_tgid, find_exec_filename_offset)
}


/// `prepare_probes_from_bytes` with the exec filename lookup injected (a live test makes it refuse); the kernel BTF is read once, through one handle, for every offset.
pub fn prepare_probes_with(
    bytes: &[u8],
    table: &[ProbeSpec],
    own_tgid: u32,
    filename_offset: fn(&[u8]) -> Result<u32, Unsupported>,
) -> Result<Probe, LoadError> {
    require_64_bit(usize::BITS)?;
    let btf = open_btf(Path::new(VMLINUX_BTF_PATH)).and_then(read_btf_bytes)?;
    let offsets = find_task_offsets(&btf)?;
    check_object_bytes_for(bytes, table)?;
    let real_parent = u64::from(offsets.real_parent);
    let tgid = u64::from(offsets.tgid);
    let own = u64::from(own_tgid);
    let file_offsets = find_file_offsets(&btf);
    let file_globals = file_offsets.iter().flat_map(offset_globals).collect::<Vec<_>>();
    let cgroup_offsets = find_cgroup_offsets(&btf);
    let cgroup_values = cgroup_offsets.iter().flat_map(cgroup_globals).collect::<Vec<_>>();
    let (filename_location, filename_reason) = exec_globals(filename_offset(&btf));
    filename_reason
        .iter()
        .for_each(|reason| tracing::warn!("exec probe: the executable path is unavailable: {reason}"));
    let mut loader = EbpfLoader::new();
    loader
        .override_global("REAL_PARENT_OFFSET", &real_parent, true)
        .override_global("TGID_OFFSET", &tgid, true)
        .override_global(OWN_TGID_GLOBAL, &own, true);
    filename_location.iter().for_each(|value| {
        loader.override_global(EXEC_FILENAME_GLOBAL, value, true);
    });
    file_globals.iter().chain(&cgroup_values).for_each(|(name, value)| {
        loader.override_global(name, value, true);
    });
    let mut ebpf = loader.load(bytes).map_err(|error| ebpf_error(&error))?;
    let settled = table
        .iter()
        .map(|spec| settle_probe(spec, take_state(&mut ebpf, spec, (file_offsets, cgroup_offsets))))
        .collect::<Result<Vec<_>, _>>()?;
    let (states, unavailable) = split_settled(settled);
    unavailable.iter().for_each(report_unavailable);
    let create_unseen = kernel_create_unseen();
    Ok(Probe {
        ebpf,
        states,
        unavailable,
        create_unseen,
    })
}


/// Loads the production table without attaching; the file program skips opens of `own_tgid` in the kernel (0 skips none).
pub fn prepare_exec_probe_from_bytes(bytes: &[u8], own_tgid: u32) -> Result<Probe, LoadError> {
    prepare_probes_from_bytes(bytes, &PROBE_TABLE, own_tgid)
}


fn attach_state(ebpf: &mut Ebpf, spec: &ProbeSpec) -> Result<(), LoadError> {
    let program = ebpf.program_mut(spec.program).ok_or(LoadError::MissingProgram(spec.program))?;
    match (&spec.attach, program) {
        (AttachKind::TracePoint { category, name }, Program::TracePoint(trace)) => {
            trace.attach(category, name).map(drop).map_err(|error| attach_error(spec.name, &error))
        }
        (AttachKind::FExit { .. }, Program::FExit(exit)) => exit.attach().map(drop).map_err(|error| attach_error(spec.name, &error)),
        _ => Err(LoadError::WrongProgramType(spec.program)),
    }
}


/// Attaches every loaded program; a failing exec probe is the whole failure, any other probe that fails to attach is dropped from the states, logged and named in `Probe.unavailable`; dropping the probe detaches whatever was attached.
pub fn attach_probes(probe: &mut Probe) -> Result<(), LoadError> {
    let specs: Vec<ProbeSpec> = probe.states.iter().map(|state| state.spec).collect();
    let settled = specs
        .iter()
        .map(|spec| settle_probe(spec, attach_state(&mut probe.ebpf, spec)))
        .collect::<Result<Vec<_>, _>>()?;
    let (_, lost) = split_settled(settled);
    lost.iter().for_each(report_unavailable);
    probe.states.retain(|state| !lost.iter().any(|gone| gone.probe == state.spec.name));
    probe.unavailable.extend(lost);
    Ok(())
}


/// Attaches the exec program alone (a caller that drains the other rings attaches them through `attach_probes`); every other loaded program stays unattached, so it costs nothing. Dropping the probe detaches it.
pub fn attach_exec_probe(probe: &mut Probe) -> Result<(), LoadError> {
    let specs: Vec<ProbeSpec> = probe
        .states
        .iter()
        .map(|state| state.spec)
        .filter(|spec| spec.kind == RecordKind::Exec)
        .collect();
    specs.iter().try_for_each(|spec| attach_state(&mut probe.ebpf, spec))
}


/// Loads and attaches the probe from bytes already judged by `read_object`.
pub fn load_exec_probe_from_bytes(bytes: &[u8]) -> Result<Probe, LoadError> {
    let mut probe = prepare_exec_probe_from_bytes(bytes, NO_OWN_TGID)?;
    attach_exec_probe(&mut probe)?;
    Ok(probe)
}


/// Reads the object at `path` through the checked handle, then loads it; dropping the probe detaches and closes everything.
pub fn load_exec_probe(path: &Path) -> Result<Probe, LoadError> {
    let bytes = read_object(path)?;
    load_exec_probe_from_bytes(&bytes)
}


/// Sums the one-slot per-CPU drop counter over the CPUs.
pub fn read_dropped(drops: &PerCpuArray<MapData, u64>) -> Result<u64, MapError> {
    let per_cpu = drops.get(&DROP_SLOT, 0)?;
    Ok(sum_per_cpu(&per_cpu))
}


/// The decoy keys the kernel map holds now.
fn held_keys(map: &HashMap<MapData, DecoyKey, u64>) -> Vec<DecoyKey> {
    map.keys()
        .filter_map(|key| key.inspect_err(|error| tracing::warn!("decoy map key unreadable: {error}")).ok())
        .collect()
}


/// Turns the kernel's decoy map into `wanted` in place: new keys are inserted first (hit counter 0), then the stale ones are deleted, so a decoy that stays is never absent and keeps its count; a failed operation is logged and counted, and the next refresh plans again from what the map holds.
pub fn apply_decoys(probe: &mut Probe, wanted: &[DecoyKey]) -> usize {
    probe
        .states
        .iter_mut()
        .filter_map(|state| state.decoys.as_mut())
        .map(|map| {
            let (inserts, removes) = plan_update(&held_keys(map), wanted);
            let added = inserts
                .iter()
                .filter(|key| {
                    map.insert(key, &NO_HITS, 0)
                        .inspect_err(|error| tracing::warn!("decoy map insert failed: {error}"))
                        .is_err()
                })
                .count();
            let removed = removes
                .iter()
                .filter(|key| {
                    map.remove(key)
                        .inspect_err(|error| tracing::warn!("decoy map delete failed: {error}"))
                        .is_err()
                })
                .count();
            added + removed
        })
        .sum()
}


/// The hit counter of every decoy in the kernel map (none when the probe has no decoy map); an unreadable entry is logged and left out.
fn read_hits(state: &ProbeState) -> Option<Vec<DecoyHit>> {
    state.decoys.as_ref().map(|map| {
        map.iter()
            .filter_map(|entry| entry.inspect_err(|error| tracing::warn!("decoy hit unreadable: {error}")).ok())
            .map(|(key, hits)| DecoyHit { key, hits })
            .collect()
    })
}


/// Drains one probe without waiting; every decision is in `drain.rs`, this only reads the ring and the counter and logs the one warn line.
fn drain_ring<Item>(state: &mut ProbeState, max_records: usize, decoder: &Decoder<Item>) -> Drained<Item> {
    let ring = &mut state.ring;
    let mut raw = std::iter::from_fn(|| ring.next().map(|item| item.to_vec()));
    let batch = decode_batch(&mut raw, &mut state.limiter, max_records, decoder);
    let current = read_dropped(&state.drops).ok();
    let name = state.spec.name;
    let events = state.spec.events;
    let (missed, cause) = drain_read(state.recursion_unsupported, &mut || read_recursion_misses(state.handle.as_ref()));
    let recursion = (&mut state.recursion_baseline, missed);
    let (drained, warning) = finish_drain(name, batch, max_records, &mut state.baseline, current, events, recursion);
    warning.iter().for_each(|text| tracing::warn!("{name}: {text}"));
    let now_ns = u64::try_from(state.started.elapsed().as_nanos()).unwrap_or(u64::MAX);
    let unreadable = unknown_line(&mut state.unknown_log, name, events, drained.report.recursion_misses, cause, now_ns);
    unreadable.iter().for_each(|text| tracing::warn!("{text}"));
    drained
}


/// Drains the decoy ring of the file probe before anything else of that probe: its own cap, its own limiter that never limits, its own kernel drop count; nothing here touches the file ring.
fn drain_decoy_ring(state: &mut ProbeState) -> Option<Drained<FileRecord>> {
    let held = state.decoy_ring.as_mut()?;
    let ring = &mut held.ring;
    let mut raw = std::iter::from_fn(|| ring.next().map(|item| item.to_vec()));
    let batch = decode_batch(&mut raw, &mut held.limiter, MAX_DECOY_DRAIN_PER_POLL, &DECOY_DECODER);
    let current = read_dropped(&held.drops).ok();
    let recursion = (&mut 0, FdinfoRead::Unsupported);
    let (drained, warning) = finish_drain(
        DECOY_PROBE_NAME,
        batch,
        MAX_DECOY_DRAIN_PER_POLL,
        &mut held.baseline,
        current,
        DECOY_EVENTS_TEXT,
        recursion,
    );
    warning.iter().for_each(|text| tracing::warn!("{DECOY_PROBE_NAME}: {text}"));
    Some(drained)
}


fn drain_state(state: &mut ProbeState, max_records: usize) -> ProbeDrained {
    match state.spec.kind {
        RecordKind::Exec => ProbeDrained::Exec(drain_ring(state, max_records, &EXEC_DECODER)),
        RecordKind::File => ProbeDrained::File(drain_ring(state, MAX_FILE_DRAIN_PER_POLL, &FILE_DECODER)),
        RecordKind::Cgroup => ProbeDrained::Cgroup(drain_ring(state, MAX_CGROUP_DRAIN_PER_POLL, &CGROUP_DECODER)),
    }
}


/// The one shared drain: every probe of the table in table order, exec at most `max_records`, every other ring at most the cap that empties it, one report and one count per probe.
pub fn drain_probes(probe: &mut Probe, max_records: usize) -> Vec<ProbeDrain> {
    probe
        .states
        .iter_mut()
        .map(|state| {
            let decoy_hits = read_hits(state);
            let decoy_drained = drain_decoy_ring(state);
            let drained = drain_state(state, max_records);
            let skipped = state
                .skipped
                .as_ref()
                .map(|map| own_skipped(&mut state.skipped_baseline, read_dropped(map)));
            ProbeDrain {
                name: state.spec.name,
                drained,
                own_skipped: skipped,
                decoy_hits,
                decoy_drained,
            }
        })
        .collect()
}


/// Drains the exec probe alone; an exec probe missing from the table is a loud unknown kernel drop count, never an empty success.
pub fn drain_exec(probe: &mut Probe, max_records: usize) -> Drained {
    match probe.states.iter_mut().find(|state| state.spec.name == EXEC_PROBE.name) {
        Some(state) => drain_ring(state, max_records, &EXEC_DECODER),
        None => missing_exec_drain(),
    }
}


/// Polls at the fixed interval of `drain::wait_after`; `more_pending` never causes an immediate second poll; every poll delivers one entry per probe, exec always present.
pub fn poll_exec(
    probe: &mut Probe,
    stop: &AtomicBool,
    max_polls: u32,
    max_records: usize,
    decoys: &mut dyn FnMut() -> Option<Vec<DecoyKey>>,
    deliver: &mut dyn FnMut(Vec<ProbeDrain>),
) -> u32 {
    poll_loop(
        stop,
        max_polls,
        &mut || {
            decoys().iter().for_each(|wanted| {
                apply_decoys(probe, wanted);
            });
            drain_probes(probe, max_records)
        },
        deliver,
        &mut std::thread::sleep,
    )
}


/// Where `object_bytes` takes the object from, the word logged at each start of the probes.
#[cfg(not(feature = "embedded-object"))]
pub const OBJECT_SOURCE: &str = "file";


/// Where `object_bytes` takes the object from, the word logged at each start of the probes.
#[cfg(feature = "embedded-object")]
pub const OBJECT_SOURCE: &str = "embedded";


/// The object production loads: the file at `EXEC_OBJECT_PATH`, read through the checked handle.
#[cfg(not(feature = "embedded-object"))]
pub fn object_bytes() -> Result<Vec<u8>, ObjectError> {
    read_object(Path::new(crate::object::EXEC_OBJECT_PATH))
}


/// The object production loads: the one built into the program, copied and bounded like the file; no file is ever opened.
#[cfg(feature = "embedded-object")]
pub fn object_bytes() -> Result<Vec<u8>, ObjectError> {
    crate::object::read_bounded(&mut include_bytes!(env!("OSTYR_EXEC_OBJECT")).as_slice(), crate::object::MAX_OBJECT_BYTES)
}


/// The whole life of the probes on the calling thread (`drain::run_steps`): load every probe from `object_bytes` without attaching, check `stop`, attach through `attach_probes` (exec required, a file probe that fails is named in the list given to `on_attached`), call `on_attached(unavailable, create_unseen)` once, poll until `stop` is set or `max_polls` is reached; dropping the probe at the end unloads the programs.
pub fn run_exec_probe(
    stop: &AtomicBool,
    max_polls: u32,
    own_tgid: u32,
    decoys: &mut dyn FnMut() -> Option<Vec<DecoyKey>>,
    on_attached: &mut dyn FnMut(&[FileProbeUnavailable], bool),
    deliver: &mut dyn FnMut(Vec<ProbeDrain>),
) -> Result<u32, LoadError> {
    tracing::info!("exec probe: kernel object source {OBJECT_SOURCE}");
    let bytes = object_bytes()?;
    let shared = RefCell::new(decoys);
    run_steps(
        stop,
        &mut || prepare_exec_probe_from_bytes(&bytes, own_tgid),
        &mut |probe: &mut Probe| {
            (shared.borrow_mut())().iter().for_each(|wanted| {
                apply_decoys(probe, wanted);
            });
            attach_probes(probe)
        },
        &mut |probe: &Probe| on_attached(&probe.unavailable, probe.create_unseen),
        &mut |probe: &mut Probe| poll_exec(probe, stop, max_polls, MAX_DRAIN_PER_POLL, &mut || (shared.borrow_mut())(), deliver),
    )
}
