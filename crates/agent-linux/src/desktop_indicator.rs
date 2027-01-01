use crate::blocking::{on_thread, OBSERVE_SITE, OBSERVE_THREAD};
use crate::desktop::{record, DesktopEnv, OpenOrder};
use crate::desktop_consent::{notify_user, requester_text};
use crate::desktop_handoff::HANDOFF_EXPIRY_SECONDS;
use crate::types::StartFn;
use agent_channel::types::{ClockFn, PauseFn};
use agent_command::model::MAX_DESKTOP_SECONDS;
use rustix::time::{clock_gettime, ClockId};
use std::collections::BTreeSet;
use std::fs::{read_dir, read_link, DirEntry, File};
use std::io::{BufRead, BufReader, ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::time::Duration;


pub const PROC_ROOT: &str = "/proc";


pub const RELAY_PORT: u16 = 21117;


pub const TCP_ESTABLISHED: &str = "01";


pub const NET_FILES: [&str; 2] = ["net/tcp", "net/tcp6"];


pub const CGROUP_PROCS: &str = "/sys/fs/cgroup/system.slice/ostyr-rd-endpoint.service/cgroup.procs";


pub const ENDPOINT_EXE: &str = "/opt/ostyr/rd-endpoint/rustdesk";


pub const SOCKET_PREFIX: &str = "socket:[";


pub const AUDIT_NOTICE_ACTION: &str = "desktop.notice";


pub const AUDIT_OVERRUN_ACTION: &str = "desktop.overrun";


pub const WORD_NOTICE_FAILED: &str = "notice_failed";


pub const WORD_OVERRUN: &str = "overrun";


pub const WATCH_POLL_SECONDS: u64 = 2;


/// The time the viewer has to connect after the handoff expired: the endpoint's own pairing wait.
pub const PAIR_SECONDS: u64 = 30;


pub const NO_START_SECONDS: u64 = HANDOFF_EXPIRY_SECONDS + PAIR_SECONDS;


/// The seconds past `MAX_DESKTOP_SECONDS` the watch still looks, so a session of the longest signed duration is seen to its end.
pub const WATCH_GRACE_SECONDS: u64 = 60;


pub const FINAL_WATCH_SECONDS: u64 = MAX_DESKTOP_SECONDS as u64 + WATCH_GRACE_SECONDS;


pub const MAX_WATCH_POLLS: usize = (FINAL_WATCH_SECONDS / WATCH_POLL_SECONDS) as usize + 1;


/// The seconds after an end notice the watch waits for a new connection (the unit restarts a killed `--server` within 10 s).
pub const REARM_SECONDS: u64 = PAIR_SECONDS;


pub const MAX_NOTICES_PER_SESSION: usize = 8;


pub const MAX_NET_LINE_BYTES: usize = 512;


pub const MAX_CGROUP_PROCS_BYTES: u64 = 4096;


pub const MAX_ENDPOINT_PIDS: usize = 256;


pub const MAX_SMALL_PROC_BYTES: u64 = 4096;


pub const MAX_FD_ENTRIES: usize = 4096;


pub const STAT_START_FIELD: usize = 19;


pub const HEX_RADIX: u32 = 16;


pub const UID_FIELDS: usize = 2;


pub const NET_REMOTE_FIELD: usize = 2;


pub const NET_INODE_SKIP: usize = 5;


pub const SECONDS_PER_MINUTE: u64 = 60;


/// The consecutive polls without a tracked connection that end a session: one missed row never does.
pub const END_POLLS: u32 = 2;


/// What the watch of a session reads and waits on: the proc root, the endpoint unit's `cgroup.procs`, the boot clock and the pause.
pub struct IndicatorEnv<'env> {
    pub proc_root: PathBuf,
    pub cgroup_procs: PathBuf,
    pub clock: &'env ClockFn,
    pub pause: &'env PauseFn,
}


/// What the order's handoff left for the watch: the boot-clock second of the claim reply and the connections present before the write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Handoff {
    pub claimed_at: u64,
    pub baseline: BTreeSet<u64>,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Waiting,
    Active,
    Ended,
    Finished,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoticeKind {
    Start,
    NotObserved,
    Ended,
    Overrun,
    MayStillBeActive,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatchState {
    pub phase: Phase,
    pub baseline: BTreeSet<u64>,
    pub known: BTreeSet<u64>,
    pub notices: usize,
    pub ended_at: u64,
    pub overrun_sent: bool,
    pub unknown_seen: bool,
    pub empty_polls: u32,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    pub state: WatchState,
    pub notices: Vec<NoticeKind>,
    pub overrun: bool,
}


/// What one poll of the relay connections found: the inodes, or "unknown" (a read error, an overlong line or too many rows), which is never "gone".
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Observation {
    Live(BTreeSet<u64>),
    Unknown,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Line {
    Text(Vec<u8>),
    TooLong,
    Failed,
}


pub fn boottime_seconds() -> u64 {
    clock_gettime(ClockId::Boottime).tv_sec.unsigned_abs()
}


pub fn new_state(baseline: BTreeSet<u64>) -> WatchState {
    WatchState {
        phase: Phase::Waiting,
        baseline,
        known: BTreeSet::new(),
        notices: 0,
        ended_at: 0,
        overrun_sent: false,
        unknown_seen: false,
        empty_polls: 0,
    }
}


/// At most `cap` bytes of a file; a failure is logged at debug (a missing `net/tcp6` is normal) and gives `None`.
pub fn read_capped(path: &Path, cap: u64) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(path)
        .and_then(|file| file.take(cap).read_to_end(&mut bytes))
        .inspect_err(|error| tracing::debug!(%error, "a proc file could not be read"))
        .ok()
        .map(|_read| bytes)
}


/// The inode of a line of `/proc/net/tcp*` that is ESTABLISHED to `RELAY_PORT`.
pub fn established_inode(line: &str) -> Option<u64> {
    let mut fields = line.split_whitespace();
    let remote = fields.nth(NET_REMOTE_FIELD)?;
    let state = fields.next()?;
    let inode = fields.nth(NET_INODE_SKIP)?;
    let port = remote.rsplit(':').next().and_then(|text| u16::from_str_radix(text, HEX_RADIX).ok());
    let wanted = state == TCP_ESTABLISHED && port == Some(RELAY_PORT);
    inode.parse::<u64>().ok().filter(|number| wanted && *number != 0)
}


/// The next line, at most `cap` bytes kept (the rest of a longer line is skipped as it is read, never stored); `None` at the end of the input.
pub fn read_line(reader: &mut dyn BufRead, cap: usize) -> Option<Line> {
    let mut buffer = Vec::new();
    let read = Read::take(&mut *reader, cap as u64 + 1).read_until(b'\n', &mut buffer);
    match read {
        Err(_error) => Some(Line::Failed),
        Ok(0) => None,
        Ok(_count) if buffer.ends_with(b"\n") || buffer.len() <= cap => Some(Line::Text(buffer)),
        Ok(_count) => Some(reader.skip_until(b'\n').map_or(Line::Failed, |_skipped| Line::TooLong)),
    }
}


/// The wanted connections of one `/proc/net/tcp*` table read line by line: no total cap, constant memory (one line and the wanted inodes).
pub fn read_table(reader: &mut dyn BufRead, line_cap: usize, wanted: &BTreeSet<u64>) -> Observation {
    let folded = std::iter::from_fn(|| read_line(&mut *reader, line_cap)).try_fold((BTreeSet::new(), 0), |(mut inodes, lines), line| match line {
        Line::Text(bytes) => {
            inodes.extend(established_inode(&String::from_utf8_lossy(&bytes)).filter(|inode| wanted.contains(inode)));
            Ok((inodes, lines + 1))
        }
        Line::TooLong | Line::Failed => Err(lines + 1),
    });
    match folded {
        Ok((inodes, _lines)) => Observation::Live(inodes),
        Err(lines) => {
            tracing::warn!(lines, "a relay table is unreadable or has an overlong line, the connections are unknown");
            Observation::Unknown
        }
    }
}


/// One table file: a missing one (`net/tcp6` without IPv6) is empty, any other failure is unknown.
pub fn read_table_file(path: &Path, wanted: &BTreeSet<u64>) -> Observation {
    match File::open(path) {
        Ok(file) => read_table(&mut BufReader::new(file), MAX_NET_LINE_BYTES, wanted),
        Err(error) if error.kind() == ErrorKind::NotFound => Observation::Live(BTreeSet::new()),
        Err(error) => {
            tracing::warn!(%error, "a relay table could not be opened, the connections are unknown");
            Observation::Unknown
        }
    }
}


/// The connections present before the write; an unknown poll gives none, so a connection already there may be taken for the start (a spare notice, never a missed one).
pub fn baseline_of(observation: Observation) -> BTreeSet<u64> {
    match observation {
        Observation::Live(inodes) => inodes,
        Observation::Unknown => BTreeSet::new(),
    }
}


pub fn merge(first: Observation, second: Observation) -> Observation {
    match (first, second) {
        (Observation::Live(mut inodes), Observation::Live(more)) => {
            inodes.extend(more);
            Observation::Live(inodes)
        }
        _ => Observation::Unknown,
    }
}


pub fn relay_inodes(proc_root: &Path, wanted: &BTreeSet<u64>) -> Observation {
    NET_FILES
        .iter()
        .map(|name| read_table_file(&proc_root.join(name), wanted))
        .fold(Observation::Live(BTreeSet::new()), merge)
}


pub fn entries(path: &Path, cap: usize) -> Vec<DirEntry> {
    read_dir(path)
        .inspect_err(|error| tracing::debug!(%error, "a proc directory could not be listed"))
        .into_iter()
        .flatten()
        .take(cap)
        .filter_map(Result::ok)
        .collect()
}


/// The start time of a process, field 22 of its stat file, counted after the last `)` (the command name may hold anything).
pub fn start_time(proc_root: &Path, pid: u32) -> Option<u64> {
    let bytes = read_capped(&proc_root.join(pid.to_string()).join("stat"), MAX_SMALL_PROC_BYTES)?;
    let text = String::from_utf8_lossy(&bytes);
    let after = text.rsplit_once(')')?.1;
    after.split_whitespace().nth(STAT_START_FIELD)?.parse().ok()
}


/// The start time of a process of the endpoint unit's cgroup that runs the endpoint binary and belongs to `uid`.
pub fn endpoint_identity(proc_root: &Path, pid: u32, uid: u32) -> Option<u64> {
    let directory = proc_root.join(pid.to_string());
    let runs_endpoint = read_link(directory.join("exe")).ok().as_deref() == Some(Path::new(ENDPOINT_EXE));
    let owned = read_capped(&directory.join("status"), MAX_SMALL_PROC_BYTES).is_some_and(|status| runs_as(&String::from_utf8_lossy(&status), uid));
    start_time(proc_root, pid).filter(|_start| runs_endpoint && owned)
}


/// True when the real and the effective uid of the `Uid:` line of a status file are both `uid`.
pub fn runs_as(status: &str, uid: u32) -> bool {
    let ids: Vec<Option<u32>> = status.lines().find_map(|line| line.strip_prefix("Uid:")).map_or_else(Vec::new, |rest| {
        rest.split_whitespace().take(UID_FIELDS).map(|field| field.parse().ok()).collect()
    });
    ids.len() == UID_FIELDS && ids.iter().all(|id| *id == Some(uid))
}


pub fn socket_inode(entry: &DirEntry) -> Option<u64> {
    let target = read_link(entry.path()).ok()?;
    target.to_str()?.strip_prefix(SOCKET_PREFIX)?.strip_suffix(']')?.parse().ok()
}


/// The pids of the endpoint unit's own cgroup file; a missing file is no process, a cut, a read error or a bad line is `None` (unknown).
pub fn endpoint_pids(cgroup_procs: &Path) -> Option<Vec<u32>> {
    match File::open(cgroup_procs) {
        Ok(file) => {
            let mut bytes = Vec::new();
            let read = file.take(MAX_CGROUP_PROCS_BYTES + 1).read_to_end(&mut bytes);
            let text = String::from_utf8_lossy(&bytes);
            let pids: Option<Vec<u32>> = text.lines().map(|line| line.parse().ok()).collect();
            pids.filter(|list| read.is_ok() && bytes.len() as u64 <= MAX_CGROUP_PROCS_BYTES && list.len() <= MAX_ENDPOINT_PIDS)
        }
        Err(error) if error.kind() == ErrorKind::NotFound => Some(Vec::new()),
        Err(error) => {
            tracing::warn!(%error, "the endpoint cgroup could not be opened, the connections are unknown");
            None
        }
    }
}


/// The socket inodes of the endpoint processes of `uid` (descriptor tables read per pid, at most `MAX_FD_ENTRIES` each); `None` when a table is over its cap.
pub fn endpoint_sockets(proc_root: &Path, uid: u32, recheck: StartFn, pids: &[u32]) -> Option<BTreeSet<u64>> {
    let per_pid: Option<Vec<Vec<u64>>> = pids
        .iter()
        .filter_map(|pid| endpoint_identity(proc_root, *pid, uid).map(|start| (*pid, start)))
        .map(|(pid, start)| {
            let listed = entries(&proc_root.join(pid.to_string()).join("fd"), MAX_FD_ENTRIES + 1);
            let held: Vec<u64> = listed.iter().filter_map(socket_inode).collect();
            (listed.len() <= MAX_FD_ENTRIES)
                .then_some(held)
                .map(|inodes| inodes.into_iter().filter(|_inode| recheck(proc_root, pid) == Some(start)).collect())
        })
        .collect();
    per_pid.map(|lists| lists.into_iter().flatten().collect())
}


/// The relay connections held by the endpoint processes of `uid`: the unit's pids, their sockets, then only those rows of the tables.
pub fn observe(proc_root: &Path, cgroup_procs: &Path, uid: u32) -> Observation {
    observe_with(proc_root, cgroup_procs, uid, start_time)
}


/// `observe` with the second read of each process's start time injected: a pid reused between the two reads is dropped. No table is read without an endpoint socket.
pub fn observe_with(proc_root: &Path, cgroup_procs: &Path, uid: u32, recheck: StartFn) -> Observation {
    let sockets = endpoint_pids(cgroup_procs).and_then(|pids| endpoint_sockets(proc_root, uid, recheck, &pids));
    match sockets {
        Some(held) if held.is_empty() => Observation::Live(held),
        Some(held) => relay_inodes(proc_root, &held),
        None => {
            tracing::warn!(uid, "the endpoint processes could not be listed, the connections are unknown");
            Observation::Unknown
        }
    }
}


/// One poll on its own named thread, so the `/proc` scan never runs on the task shared with the channel cycles; a refused or lost thread is unknown.
pub async fn observe_off_worker(env: &DesktopEnv<'_>, uid: u32) -> Observation {
    let root = env.indicator.proc_root.clone();
    let procs = env.indicator.cgroup_procs.clone();
    match on_thread(env.spawn, OBSERVE_SITE, OBSERVE_THREAD, move || observe(&root, &procs, uid)).await {
        Ok(observation) => observation,
        Err(error) => {
            tracing::warn!(%error, uid, "the relay poll could not run, the connections are unknown");
            Observation::Unknown
        }
    }
}


pub fn duration_text(max_seconds: u32) -> u64 {
    u64::from(max_seconds).div_ceil(SECONDS_PER_MINUTE)
}


/// The notice text: fixed parts, the filtered requester and the signed duration; no clock reading.
pub fn notice_text(kind: NoticeKind, requester: &str, max_seconds: u32) -> String {
    let who = requester_text(requester);
    let minutes = duration_text(max_seconds);
    match kind {
        NoticeKind::Start => format!("A remote support session requested by {who} is active on this screen, for up to {minutes} min."),
        NoticeKind::NotObserved => {
            format!("A remote support session requested by {who} was opened for up to {minutes} min: connection not observed.")
        }
        NoticeKind::Ended => format!("The remote support session requested by {who} has ended."),
        NoticeKind::Overrun => format!("The remote support session requested by {who} is still connected past its time limit."),
        NoticeKind::MayStillBeActive => format!("The remote support session requested by {who} may still be active."),
    }
}


/// Applies the per-session cap: the last allowed notice says the session may still be active, later ones are dropped.
pub fn capped(sent: usize, kind: NoticeKind) -> Option<NoticeKind> {
    if sent + 1 < MAX_NOTICES_PER_SESSION {
        Some(kind)
    } else if sent + 1 == MAX_NOTICES_PER_SESSION {
        tracing::warn!(sent, "the notice cap of a session is reached");
        Some(NoticeKind::MayStillBeActive)
    } else {
        None
    }
}


pub fn finish(state: WatchState, notices: Vec<NoticeKind>, overrun: bool) -> Step {
    let (kept, sent) = notices.into_iter().fold((Vec::new(), state.notices), |(mut list, count), kind| {
        let allowed = capped(count, kind);
        list.extend(allowed);
        (list, count + usize::from(allowed.is_some()))
    });
    Step {
        state: WatchState { notices: sent, ..state },
        notices: kept,
        overrun,
    }
}


pub fn waiting(state: WatchState, fresh: bool, elapsed: u64) -> Step {
    if fresh {
        finish(
            WatchState {
                phase: Phase::Active,
                ..state
            },
            vec![NoticeKind::Start],
            false,
        )
    } else if elapsed >= NO_START_SECONDS && !state.unknown_seen {
        finish(
            WatchState {
                phase: Phase::Finished,
                ..state
            },
            vec![NoticeKind::NotObserved, NoticeKind::Ended],
            false,
        )
    } else {
        finish(state, Vec::new(), false)
    }
}


pub fn active(state: WatchState, live: bool, elapsed: u64, max_seconds: u32) -> Step {
    let empty_polls = if live { 0 } else { state.empty_polls + 1 };
    let state_now = WatchState { empty_polls, ..state };
    if !live && empty_polls >= END_POLLS {
        finish(
            WatchState {
                phase: Phase::Ended,
                ended_at: elapsed,
                ..state_now
            },
            vec![NoticeKind::Ended],
            false,
        )
    } else if !live {
        finish(state_now, Vec::new(), false)
    } else if elapsed >= FINAL_WATCH_SECONDS {
        finish(
            WatchState {
                phase: Phase::Finished,
                ..state_now
            },
            vec![NoticeKind::MayStillBeActive],
            false,
        )
    } else if elapsed >= u64::from(max_seconds) && !state_now.overrun_sent {
        finish(
            WatchState {
                overrun_sent: true,
                ..state_now
            },
            vec![NoticeKind::Overrun],
            true,
        )
    } else {
        finish(state_now, Vec::new(), false)
    }
}


pub fn ended(state: WatchState, fresh: bool, elapsed: u64, max_seconds: u32) -> Step {
    let late = elapsed >= u64::from(max_seconds);
    if fresh {
        let kind = if late { NoticeKind::Overrun } else { NoticeKind::Start };
        finish(
            WatchState {
                phase: Phase::Active,
                overrun_sent: late,
                empty_polls: 0,
                ..state
            },
            vec![kind],
            late,
        )
    } else if elapsed.saturating_sub(state.ended_at) >= REARM_SECONDS {
        finish(
            WatchState {
                phase: Phase::Finished,
                ..state
            },
            Vec::new(),
            false,
        )
    } else {
        finish(state, Vec::new(), false)
    }
}


/// One poll: the new phase, the notices to show and whether the overrun is to be audited. `elapsed` is boot-clock seconds since the claim reply.
pub fn advance(state: WatchState, live: &BTreeSet<u64>, elapsed: u64, max_seconds: u32) -> Step {
    let fresh = live.iter().any(|inode| !state.baseline.contains(inode) && !state.known.contains(inode));
    let known: BTreeSet<u64> = state.known.iter().chain(live.iter()).copied().collect();
    let state_now = WatchState { known, ..state };
    match state_now.phase {
        Phase::Waiting => waiting(state_now, fresh, elapsed),
        Phase::Active => active(state_now, !live.is_empty(), elapsed, max_seconds),
        Phase::Ended => ended(state_now, fresh, elapsed, max_seconds),
        Phase::Finished => finish(state_now, Vec::new(), false),
    }
}


/// One poll whose result is unknown: nothing is ended or not observed; the first one says the session may still be active and latches (no "not observed" after it).
pub fn advance_unknown(state: WatchState, elapsed: u64) -> Step {
    let first = !state.unknown_seen && state.phase != Phase::Finished;
    let last = state.phase != Phase::Finished && elapsed >= FINAL_WATCH_SECONDS;
    let latched = WatchState { unknown_seen: true, ..state };
    if last {
        finish(
            WatchState {
                phase: Phase::Finished,
                ..latched
            },
            vec![NoticeKind::MayStillBeActive],
            false,
        )
    } else if first {
        finish(latched, vec![NoticeKind::MayStillBeActive], false)
    } else {
        finish(latched, Vec::new(), false)
    }
}


pub fn advance_observed(state: WatchState, observation: &Observation, elapsed: u64, max_seconds: u32) -> Step {
    match observation {
        Observation::Live(live) => advance(state, live, elapsed, max_seconds),
        Observation::Unknown => advance_unknown(state, elapsed),
    }
}


/// Shows one notice replacing the previous one; a failure is audited with its word and the previous id is kept.
pub async fn send_notice(env: &DesktopEnv<'_>, order: &OpenOrder, uid: u32, kind: NoticeKind, max_seconds: u32, replace: Option<u32>) -> Option<u32> {
    let text = notice_text(kind, &order.requester, max_seconds);
    let shown = notify_user(env.run, uid, &text, replace).await;
    if shown.is_none() {
        record(env, AUDIT_NOTICE_ACTION, order, Some(uid), WORD_NOTICE_FAILED);
    }
    shown.or(replace)
}


/// Watches the session's relay connection and shows the start and end notices; it never blocks, delays or cancels the session.
pub async fn watch_session(env: &DesktopEnv<'_>, order: &OpenOrder, uid: u32, handoff: &Handoff, max_seconds: u32, first_id: Option<u32>) {
    let existing = handoff.baseline.len();
    tracing::info!(uid, existing, "the session watch starts");
    let indicator = &env.indicator;
    let mut state = new_state(handoff.baseline.clone());
    let mut shown = first_id;
    let mut polls = 0;
    while state.phase != Phase::Finished && polls < MAX_WATCH_POLLS {
        let live = observe_off_worker(env, uid).await;
        let elapsed = (indicator.clock)().saturating_sub(handoff.claimed_at);
        let step = advance_observed(state, &live, elapsed, max_seconds);
        state = step.state;
        for kind in step.notices {
            shown = send_notice(env, order, uid, kind, max_seconds, shown).await;
        }
        if step.overrun {
            record(env, AUDIT_OVERRUN_ACTION, order, Some(uid), WORD_OVERRUN);
        }
        polls += 1;
        if state.phase != Phase::Finished {
            (indicator.pause)(Duration::from_secs(WATCH_POLL_SECONDS)).await;
        }
    }
}
