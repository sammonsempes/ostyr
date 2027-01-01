use crate::cgroup_walk::{bound_name, open_root, walk_runtime_roots, CgroupEnv, WalkOutcome};
use crate::container::{segment_container, Container, Lookup, DOCKER_PARENT};
use crate::types::ReadProcFn;
use ebpf_probes::drain::{DrainReport, KernelDropped};
use ebpf_probes::record::{CgroupRecord, ExecRecord, FilenameStatus};
use std::collections::{BTreeMap, BTreeSet};


/// The most container ids the index keeps; the least recently used goes first.
pub const CGROUP_CACHE_ENTRIES: usize = 4096;


/// The least time between two walks.
pub const CGROUP_WALK_MIN_INTERVAL_MILLIS: u64 = 1000;


pub const NANOS_PER_MILLI: u64 = 1_000_000;


pub const MAX_POD_UID_BYTES: usize = 64;


pub const SYSTEM_SLICE: &str = "system.slice";


pub const MACHINE_SLICE: &str = "machine.slice";


pub const KUBEPODS_SLICE: &str = "kubepods.slice";


pub const KUBEPODS_DIR: &str = "kubepods";


pub const QOS_CLASSES: [&str; 2] = ["burstable", "besteffort"];


pub const RUNTIME_PODMAN: &str = "podman";


pub const RUNTIME_KUBERNETES: &str = "kubernetes";


pub const CAUSE_PROBE_UNAVAILABLE: &str = "probe_unavailable";


pub const CAUSE_MKDIR_DROPPED: &str = "mkdir_dropped";


pub const CAUSE_SEED_TRUNCATED: &str = "seed_truncated";


pub const CAUSE_EVICTED: &str = "evicted";


pub const CAUSE_MKDIR_BEHIND: &str = "mkdir_behind";


pub const CAUSE_WALK_LIMITED: &str = "walk_limited";


pub const CAUSE_WALK_TRUNCATED: &str = "walk_truncated";


pub const CAUSE_WALK_FAILED: &str = "walk_failed";


/// What the grammar says of one cgroup path.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Verdict {
    Container(Container),
    Other,
    CutUnresolved,
}


/// Whether the host mounts cgroup2 at the root, known after the first check.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum CgroupMode {
    #[default]
    Unknown,
    V2,
    Other,
}


/// How the start walk went.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Seed {
    #[default]
    Pending,
    Complete,
    Truncated,
}


/// One remembered container and when it was last used.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Entry {
    pub container: Container,
    pub used: u64,
}


/// Everything the agent knows of cgroup ids.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CgroupIndex {
    pub mode: CgroupMode,
    pub seed: Seed,
    pub containers: BTreeMap<u64, Entry>,
    pub tick: u64,
    pub seen: BTreeSet<u64>,
    pub seen_from_ns: Option<u64>,
    pub last_walk_ns: Option<u64>,
    pub evicted: bool,
    pub mkdir_lost: bool,
    pub probe_attached: bool,
}


/// What the cgroup side lost or refused since the last status line.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CgroupLosses {
    pub unresolved: u64,
    pub causes: BTreeMap<&'static str, u64>,
    pub walk_truncated: u64,
    pub walk_failed: u64,
    pub mode_other: u64,
    pub path_cut: u64,
}


/// The cgroup drain of a poll and whether the probe is attached.
#[derive(Clone, Copy, Debug)]
pub struct CgroupInput<'a> {
    pub report: Option<&'a DrainReport>,
    pub records: &'a [CgroupRecord],
    pub attached: bool,
}


/// What the cgroup side says about one exec record.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Answer {
    Found(Container),
    Host,
    Unresolved(&'static str),
    Proc,
}


/// The input of a poll that has no cgroup drain and no probe.
pub const NO_CGROUP_INPUT: CgroupInput<'static> = CgroupInput {
    report: None,
    records: &[],
    attached: false,
};


fn is_pod_uid(text: &str) -> bool {
    !text.is_empty() && text.len() <= MAX_POD_UID_BYTES && text.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
}


fn scope_container(segment: &str) -> Option<Container> {
    segment_container(segment, None)
}


fn bare_container(segment: &str, runtime: &'static str) -> Option<Container> {
    segment_container(segment, Some(DOCKER_PARENT)).map(|found| Container { runtime, ..found })
}


fn qos_slice(segment: &str) -> Option<&'static str> {
    QOS_CLASSES
        .iter()
        .find(|qos| segment.strip_prefix("kubepods-").and_then(|rest| rest.strip_suffix(".slice")) == Some(**qos))
        .copied()
}


fn pod_slice_ok(segment: &str, qos: Option<&str>) -> bool {
    let prefix = qos.map_or_else(|| "kubepods-pod".to_owned(), |class| format!("kubepods-{class}-pod"));
    segment
        .strip_prefix(prefix.as_str())
        .and_then(|rest| rest.strip_suffix(".slice"))
        .is_some_and(is_pod_uid)
}


fn pod_dir_ok(segment: &str) -> bool {
    segment.strip_prefix("pod").is_some_and(is_pod_uid)
}


fn anchored(segments: &[&str]) -> Option<Container> {
    match segments {
        [root, scope, ..] if *root == SYSTEM_SLICE => scope_container(scope),
        [root, scope, ..] if *root == MACHINE_SLICE => scope_container(scope).filter(|found| found.runtime == RUNTIME_PODMAN),
        [root, id, ..] if *root == DOCKER_PARENT => bare_container(id, "docker"),
        [root, qos, pod, scope, ..] if *root == KUBEPODS_SLICE && qos_slice(qos).is_some_and(|class| pod_slice_ok(pod, Some(class))) => {
            scope_container(scope)
        }
        [root, pod, scope, ..] if *root == KUBEPODS_SLICE && pod_slice_ok(pod, None) => scope_container(scope),
        [root, qos, pod, id, ..] if *root == KUBEPODS_DIR && QOS_CLASSES.contains(qos) && pod_dir_ok(pod) => bare_container(id, RUNTIME_KUBERNETES),
        [root, pod, id, ..] if *root == KUBEPODS_DIR && pod_dir_ok(pod) => bare_container(id, RUNTIME_KUBERNETES),
        _ => None,
    }
}


/// The container a cgroup path names, by an anchored grammar: the container segment sits at its runtime's fixed level under a runtime root, and every deeper cgroup belongs to that outermost container. An uncut path must have as many segments as its level; a cut path is judged on its complete segments only.
pub fn path_verdict(level: u32, path: &str, cut: bool) -> Verdict {
    let trimmed = path.strip_prefix('/').unwrap_or("");
    let mut segments: Vec<&str> = trimmed.split('/').collect();
    if cut {
        segments.pop();
    }
    let consistent = cut || usize::try_from(level).is_ok_and(|expected| expected == segments.len());
    let named = segments.iter().all(|segment| !segment.is_empty());
    let found = (path.starts_with('/') && consistent && named).then(|| anchored(&segments)).flatten();
    match found {
        Some(container) => Verdict::Container(container),
        None if cut && segments.first().is_some_and(|root| crate::cgroup_walk::RUNTIME_ROOTS.contains(root)) => Verdict::CutUnresolved,
        None => Verdict::Other,
    }
}


/// Remembers one container id, evicting the least recently used entry at the bound.
pub fn remember(index: CgroupIndex, id: u64, container: Container) -> CgroupIndex {
    let mut current = index;
    current.tick += 1;
    let full = current.containers.len() >= CGROUP_CACHE_ENTRIES && !current.containers.contains_key(&id);
    if full {
        let oldest = current.containers.iter().min_by_key(|(_, entry)| entry.used).map(|(key, _)| *key);
        oldest.iter().for_each(|key| {
            current.containers.remove(key);
        });
        current.evicted = true;
    }
    let used = current.tick;
    current.containers.insert(id, Entry { container, used });
    current
}


/// Reads the mkdir ring's records and report into the index: the ids of container paths are remembered, a drop, a refused or unreadable record is a lost record (every later miss is uncertain). Returns the index, whether this drain reached its cap and the counts.
pub fn ingest(index: CgroupIndex, input: &CgroupInput) -> (CgroupIndex, bool, CgroupLosses) {
    let lost_report = input
        .report
        .is_some_and(|report| report.kernel_dropped != KernelDropped::Counted(0) || report.refused > 0);
    let behind = input.report.is_some_and(|report| report.more_pending);
    let unreadable = input
        .records
        .iter()
        .any(|record| !matches!(record.path_status, FilenameStatus::Complete | FilenameStatus::Cut));
    let mut current = CgroupIndex {
        mkdir_lost: index.mkdir_lost || lost_report || unreadable,
        probe_attached: input.attached,
        ..index
    };
    let mut losses = CgroupLosses::default();
    input.records.iter().for_each(
        |record| match path_verdict(record.level, &record.path, record.path_status == FilenameStatus::Cut) {
            Verdict::Container(container) => current = remember(std::mem::take(&mut current), record.id, container),
            Verdict::CutUnresolved => losses.path_cut += 1,
            Verdict::Other => {}
        },
    );
    (current, behind, losses)
}


fn absent_certain(index: &CgroupIndex, behind: bool) -> bool {
    uncertain_cause(index, behind).is_none()
}


/// Why a miss cannot be answered "not a container" yet, if it cannot.
pub fn uncertain_cause(index: &CgroupIndex, behind: bool) -> Option<&'static str> {
    if !index.probe_attached {
        Some(CAUSE_PROBE_UNAVAILABLE)
    } else if index.mkdir_lost {
        Some(CAUSE_MKDIR_DROPPED)
    } else if index.seed != Seed::Complete {
        Some(CAUSE_SEED_TRUNCATED)
    } else if index.evicted {
        Some(CAUSE_EVICTED)
    } else if behind {
        Some(CAUSE_MKDIR_BEHIND)
    } else {
        None
    }
}


/// Puts what a walk found into the index; a complete walk also replaces the seen set and is the seed, a truncated one is never a negative answer.
pub fn apply_walk(index: CgroupIndex, outcome: WalkOutcome, started_ns: u64, losses: &mut CgroupLosses) -> CgroupIndex {
    let complete = outcome.truncated.is_none();
    outcome.truncated.iter().for_each(|bound| {
        losses.walk_truncated += 1;
        let bound_text = bound_name(*bound);
        tracing::warn!(bound = bound_text, "the cgroup walk was cut by a bound");
    });
    let mut current = CgroupIndex {
        last_walk_ns: Some(started_ns),
        ..index
    };
    outcome
        .containers
        .into_iter()
        .for_each(|(id, container)| current = remember(std::mem::take(&mut current), id, container));
    if complete {
        current.seen = outcome.seen.into_iter().collect();
        current.seen_from_ns = Some(started_ns);
        current.seed = Seed::Complete;
        current.evicted = current.evicted && current.containers.len() >= CGROUP_CACHE_ENTRIES;
    } else if current.seed == Seed::Pending {
        current.seed = Seed::Truncated;
    }
    current
}


/// How a walk ended for the caller.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WalkResult {
    Complete,
    Truncated,
    Failed,
}


/// Walks now and applies the result.
pub fn walk_and_apply(index: CgroupIndex, env: &CgroupEnv, losses: &mut CgroupLosses) -> (CgroupIndex, WalkResult) {
    let started = (env.now_ns)(&env.root);
    match walk_runtime_roots(env) {
        Ok(outcome) => {
            let result = if outcome.truncated.is_none() {
                WalkResult::Complete
            } else {
                WalkResult::Truncated
            };
            (apply_walk(index, outcome, started, losses), result)
        }
        Err(error) => {
            tracing::warn!(?error, "the cgroup walk failed");
            losses.walk_failed += 1;
            let marked = CgroupIndex {
                last_walk_ns: Some(started),
                seed: if index.seed == Seed::Pending { Seed::Truncated } else { index.seed },
                ..index
            };
            (marked, WalkResult::Failed)
        }
    }
}


/// Decides the mode on first use and runs the seed walk once when cgroup2 is mounted.
pub fn ensure_ready(index: CgroupIndex, env: &CgroupEnv, losses: &mut CgroupLosses) -> CgroupIndex {
    if index.mode == CgroupMode::Unknown {
        match open_root(env) {
            Ok(_) => {
                let seeded = CgroupIndex {
                    mode: CgroupMode::V2,
                    ..index
                };
                walk_and_apply(seeded, env, losses).0
            }
            Err(error) => {
                tracing::warn!(?error, "the cgroup root is not a usable cgroup2 mount, the proc cgroup file is used");
                losses.mode_other += 1;
                CgroupIndex {
                    mode: CgroupMode::Other,
                    ..index
                }
            }
        }
    } else {
        index
    }
}


fn touch(index: CgroupIndex, id: u64) -> (CgroupIndex, Option<Container>) {
    let mut current = index;
    current.tick += 1;
    let tick = current.tick;
    let found = current.containers.get_mut(&id).map(|entry| {
        entry.used = tick;
        entry.container.clone()
    });
    (current, found)
}


fn miss(losses: &mut CgroupLosses, cause: &'static str) -> Answer {
    losses.unresolved += 1;
    *losses.causes.entry(cause).or_insert(0) += 1;
    Answer::Unresolved(cause)
}


fn walk_allowed(index: &CgroupIndex, now: u64) -> bool {
    index
        .last_walk_ns
        .is_none_or(|last| now.saturating_sub(last) >= CGROUP_WALK_MIN_INTERVAL_MILLIS * NANOS_PER_MILLI)
}


fn after_walk(index: CgroupIndex, record: &ExecRecord, cause: &'static str, result: WalkResult, losses: &mut CgroupLosses) -> (CgroupIndex, Answer) {
    let (touched, found) = touch(index, record.cgroup_id);
    let fresh = touched.seen_from_ns.is_some_and(|started| started > record.monotonic_ns);
    let answer = match (found, fresh, result) {
        (Some(container), _, _) => Answer::Found(container),
        (None, true, _) if touched.seen.contains(&record.cgroup_id) => Answer::Host,
        (None, true, _) => miss(losses, cause),
        (None, false, WalkResult::Failed) => miss(losses, CAUSE_WALK_FAILED),
        (None, false, _) => miss(losses, CAUSE_WALK_TRUNCATED),
    };
    (touched, answer)
}


/// The answer for one exec record whose cgroup id is not in the index.
pub fn answer_by_walk(index: CgroupIndex, env: &CgroupEnv, record: &ExecRecord, behind: bool, losses: &mut CgroupLosses) -> (CgroupIndex, Answer) {
    let cause = uncertain_cause(&index, behind).unwrap_or(CAUSE_MKDIR_DROPPED);
    let fresh = index.seen_from_ns.is_some_and(|started| started > record.monotonic_ns);
    if fresh {
        after_walk(index, record, cause, WalkResult::Complete, losses)
    } else if walk_allowed(&index, (env.now_ns)(&env.root)) {
        let (walked, result) = walk_and_apply(index, env, losses);
        after_walk(walked, record, cause, result, losses)
    } else {
        (index, miss(losses, CAUSE_WALK_LIMITED))
    }
}


/// The answer for one exec record: the id captured at exec time decides on cgroup2, `/proc` only where it cannot.
pub fn resolve_one(index: CgroupIndex, env: &CgroupEnv, record: &ExecRecord, behind: bool, losses: &mut CgroupLosses) -> (CgroupIndex, Answer) {
    if index.mode != CgroupMode::V2 || record.cgroup_id == 0 {
        (index, Answer::Proc)
    } else {
        let (touched, found) = touch(index, record.cgroup_id);
        match found {
            Some(container) => (touched, Answer::Found(container)),
            None if absent_certain(&touched, behind) => (touched, Answer::Host),
            None => answer_by_walk(touched, env, record, behind, losses),
        }
    }
}


/// Resolves a drain's records in order; the `/proc` fallback is read only for an answer `Proc`.
pub fn resolve_all(
    index: CgroupIndex,
    env: &CgroupEnv,
    records: &[&ExecRecord],
    behind: bool,
    proc_lookup: &dyn Fn(&ExecRecord) -> Lookup,
) -> (CgroupIndex, Vec<Lookup>, CgroupLosses) {
    let mut losses = CgroupLosses::default();
    let wanted = records.iter().any(|record| record.cgroup_id != 0);
    let mut current = if wanted { ensure_ready(index, env, &mut losses) } else { index };
    let lookups = records
        .iter()
        .map(|record| {
            let (next, answer) = resolve_one(std::mem::take(&mut current), env, record, behind, &mut losses);
            current = next;
            match answer {
                Answer::Found(container) => Lookup::Found(container),
                Answer::Host | Answer::Unresolved(_) => Lookup::Absent,
                Answer::Proc => proc_lookup(record),
            }
        })
        .collect();
    (current, lookups, losses)
}


/// Adds one set of counts by cause to another.
pub fn add_causes(total: BTreeMap<&'static str, u64>, more: BTreeMap<&'static str, u64>) -> BTreeMap<&'static str, u64> {
    more.into_iter().fold(total, |mut causes, (cause, count)| {
        let slot = causes.entry(cause).or_insert(0);
        *slot = slot.saturating_add(count);
        causes
    })
}


/// Adds one set of counts to another.
pub fn add_losses(total: CgroupLosses, more: CgroupLosses) -> CgroupLosses {
    CgroupLosses {
        unresolved: total.unresolved.saturating_add(more.unresolved),
        causes: add_causes(total.causes, more.causes),
        walk_truncated: total.walk_truncated.saturating_add(more.walk_truncated),
        walk_failed: total.walk_failed.saturating_add(more.walk_failed),
        mode_other: total.mode_other.saturating_add(more.mode_other),
        path_cut: total.path_cut.saturating_add(more.path_cut),
    }
}


/// The `/proc` lookup for a record, as the exec lines always did.
pub fn proc_lookup_of(read: ReadProcFn, record: &ExecRecord) -> Lookup {
    crate::container::lookup_container(read, record.pid)
}
