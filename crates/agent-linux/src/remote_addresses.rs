//! Tells the platform which public addresses the machine talks to: one event per direction, address and hour, read from a flow file of Suricata of its own.

use crate::blocking::{on_thread, REMOTE_SITE, REMOTE_THREAD};
use crate::error::SourceError;
use crate::exec_events::{now_text, with_host};
use crate::follow::{first_names, stat_named, MAX_EXPORT_ENTRIES};
use crate::lanes::{append_lane, REMOTE_LANE};
use crate::model::{RemoteBook, RemoteEnv, RemoteTally, SuricataCounts, SuricataHeld, SuricataSettings};
use crate::spool::append_within;
use crate::suricata::{
    attach, eve_limits, follow_counts, open_owned_eve, position, round_ticks, stamp_host, state_names, store_position, suricata_pause, tick_lines,
    StateNames, SuricataProgress,
};
use crate::types::{SharedRemote, SharedSource};
use agent_channel::types::{ClockFn, PauseFn};
use core_audit::ecs::ECS_VERSION;
use core_export::ecs::{to_json, EcsEvent, EventFields, NetworkFields};
use ecs_normalise::convert::Outcome;
use ecs_normalise::suricata::parse_eve;
use if_addrs::{get_if_addrs, Interface};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use ndr::follow::follow_tick_with;
use ndr::model::{Limits, Ticked};
use ndr::scan::validate_limits;
use rustix::fs::{fstat, Dir, FileType, OFlags};
use serde::Deserialize;
use serde_json::json;
use serde_json::value::RawValue;
use std::borrow::Cow;
use std::collections::HashSet;
use std::fs::{File, OpenOptions};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;


pub const REMOTE_DATASET: &str = "suricata.remote";


pub const CAPPED_DATASET: &str = "suricata.remote_capped";


pub const OUT_CAPPED_ACTION: &str = "remote_out_capped";


pub const UNCONFIRMED_CAPPED_ACTION: &str = "remote_unconfirmed_capped";


/// The action of an address to which a flow went that nothing shows the machine opened; a contact has no action.
pub const UNCONFIRMED_ACTION: &str = "remote_unconfirmed";


pub const IN_CAPPED_ACTION: &str = "remote_in_capped";


pub const UNREAD_ACTION: &str = "remote_lines_unread";


pub const REMOTE_CURSOR_SUFFIX: &str = ".remote-cursor";


/// The source may keep `max_spool_bytes / REMOTE_SPOOL_DIVISOR` in its lane.
pub const REMOTE_SPOOL_DIVISOR: u64 = 32;


/// The addresses the machine itself contacted, in one hour.
pub const MAX_OUT_ADDRESSES: usize = 2_000;


/// Those nothing shows it contacted, in one hour: a table of its own, since late SYN-ACKs to forged addresses look like contacts.
pub const MAX_UNCONFIRMED_ADDRESSES: usize = 500;


/// The addresses that contacted the machine, in one hour: a table of its own, so a crowd never pushes out what the machine contacts.
pub const MAX_IN_ADDRESSES: usize = 1_000;


pub const HOUR_SECONDS: u64 = 3_600;


/// A larger event is not sent and counts as a line not read; it also sizes a tick, so a tick fits an empty lane.
pub const REMOTE_EVENT_BYTES: usize = 4_096;


/// The end of the agent waits this long for a round that still runs.
pub const END_WAIT_SECONDS: u64 = 10;


const FLOW_TYPE: &str = "flow";


const NO_PACKETS: &str = "0";


const TCP_NAME: &str = "TCP";


const SYN_BIT: u8 = 0x02;


/// Suricata writes the flags of one side as two hexadecimal digits.
const FLAG_DIGITS: usize = 2;


const HEX_RADIX: u32 = 16;


/// The networks the look-up of the feeds ignores (`BUILTIN_NETWORKS` of `intel-feeds`), as addresses are after `to_canonical`.
pub const PRIVATE_NETWORKS: [IpNet; 14] = [
    IpNet::V4(Ipv4Net::new_assert(Ipv4Addr::new(0, 0, 0, 0), 8)),
    IpNet::V4(Ipv4Net::new_assert(Ipv4Addr::new(10, 0, 0, 0), 8)),
    IpNet::V4(Ipv4Net::new_assert(Ipv4Addr::new(100, 64, 0, 0), 10)),
    IpNet::V4(Ipv4Net::new_assert(Ipv4Addr::new(127, 0, 0, 0), 8)),
    IpNet::V4(Ipv4Net::new_assert(Ipv4Addr::new(169, 254, 0, 0), 16)),
    IpNet::V4(Ipv4Net::new_assert(Ipv4Addr::new(172, 16, 0, 0), 12)),
    IpNet::V4(Ipv4Net::new_assert(Ipv4Addr::new(192, 168, 0, 0), 16)),
    IpNet::V4(Ipv4Net::new_assert(Ipv4Addr::new(224, 0, 0, 0), 4)),
    IpNet::V4(Ipv4Net::new_assert(Ipv4Addr::new(240, 0, 0, 0), 4)),
    IpNet::V6(Ipv6Net::new_assert(Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0), 128)),
    IpNet::V6(Ipv6Net::new_assert(Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 1), 128)),
    IpNet::V6(Ipv6Net::new_assert(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7)),
    IpNet::V6(Ipv6Net::new_assert(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10)),
    IpNet::V6(Ipv6Net::new_assert(Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0), 8)),
];


/// Who opened the conversation: the machine, or the other side.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    Out,
    In,
}


/// The table an address belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Table {
    Contact,
    Unconfirmed,
    Visitor,
}


/// The few fields read before a flow is mapped.
#[derive(Debug, Deserialize)]
struct FlowLine<'line> {
    #[serde(borrow)]
    event_type: Cow<'line, str>,
    src_ip: Option<IpAddr>,
    dest_ip: Option<IpAddr>,
    #[serde(borrow)]
    proto: Option<&'line RawValue>,
    #[serde(borrow)]
    flow: Option<FlowPackets<'line>>,
    #[serde(borrow)]
    tcp: Option<FlowFlags<'line>>,
}


#[derive(Debug, Deserialize)]
struct FlowPackets<'line> {
    #[serde(borrow)]
    pkts_toclient: Option<&'line RawValue>,
}


#[derive(Debug, Deserialize)]
struct FlowFlags<'line> {
    #[serde(borrow)]
    tcp_flags_ts: Option<&'line RawValue>,
}


/// What the lines of one tick gave; nothing of it enters the book before its events are in the lane.
#[derive(Debug, Default)]
pub struct Batch {
    pub lines: Vec<String>,
    pub outward: HashSet<IpAddr>,
    pub unconfirmed: HashSet<IpAddr>,
    pub inward: HashSet<IpAddr>,
    pub tally: RemoteTally,
}


/// What every tick of one round shares.
#[derive(Debug)]
pub struct Round<'round> {
    pub env: &'round RemoteEnv,
    pub path: &'round Path,
    pub names: StateNames,
    pub limits: Limits,
    pub cap: u64,
    pub own: HashSet<IpAddr>,
}


/// The addresses of the machine's own interfaces, as the kernel gives them now.
pub fn own_addresses() -> io::Result<HashSet<IpAddr>> {
    get_if_addrs().map(|interfaces| interfaces.iter().map(Interface::ip).collect())
}


/// An address the look-up reads and that is not the machine's.
fn is_remote(address: &IpAddr, own: &HashSet<IpAddr>) -> bool {
    !own.contains(address) && !PRIVATE_NETWORKS.iter().any(|network| network.contains(address))
}


/// The public address at the other end and who opened the flow; two public ends of which neither is ours is `Out`; no public address at the other end is `None`.
pub fn remote_of(source: IpAddr, destination: IpAddr, own: &HashSet<IpAddr>) -> Option<(Direction, IpAddr)> {
    let (from, to) = (source.to_canonical(), destination.to_canonical());
    match (is_remote(&from, own), is_remote(&to, own)) {
        (_, true) => Some((Direction::Out, to)),
        (true, false) => Some((Direction::In, from)),
        (false, false) => None,
    }
}


/// The sum of two tallies.
pub fn add_tallies(first: RemoteTally, second: RemoteTally) -> RemoteTally {
    RemoteTally {
        sent: first.sent + second.sent,
        no_remote: first.no_remote + second.no_remote,
        unanswered: first.unanswered + second.unanswered,
        other_types: first.other_types + second.other_types,
        out_over: first.out_over + second.out_over,
        unconfirmed_over: first.unconfirmed_over + second.unconfirmed_over,
        in_over: first.in_over + second.in_over,
        unread: first.unread + second.unread,
        unread_unknown: first.unread_unknown || second.unread_unknown,
    }
}


/// The lines the follower could not read: those it counted, and whether it passed over some it cannot count.
pub fn unread_of(counts: &SuricataCounts) -> RemoteTally {
    let unknown = [
        counts.truncated,
        counts.rotated_while_down,
        counts.open_refused,
        counts.successors_refused,
        counts.successors_missed,
        counts.rotated_unread_bytes,
        counts.missed_bytes,
    ];
    RemoteTally {
        unread: counts.malformed,
        unread_unknown: unknown.iter().any(|count| *count > 0),
        ..RemoteTally::default()
    }
}


/// The text between the quotes of a raw JSON string.
fn unquoted(raw: &RawValue) -> Option<&str> {
    raw.get().strip_prefix('"').and_then(|text| text.strip_suffix('"'))
}


fn has_syn(flags: &RawValue) -> bool {
    unquoted(flags)
        .filter(|text| text.len() == FLAG_DIGITS && text.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .and_then(|text| u8::from_str_radix(text, HEX_RADIX).ok())
        .is_some_and(|bits| bits & SYN_BIT != 0)
}


/// Whether the machine opened a flow that goes out from it: a SYN of its own for TCP, whatever came back, a packet back for the rest; what cannot be read is no proof.
fn is_contact(proto: Option<&RawValue>, back: Option<&RawValue>, flags: Option<&RawValue>) -> bool {
    match proto.and_then(unquoted) {
        Some(name) if name.eq_ignore_ascii_case(TCP_NAME) => flags.is_some_and(has_syn),
        Some(_) => back.is_some_and(|count| count.get().parse::<u64>().is_ok_and(|packets| packets > 0)),
        None => false,
    }
}


/// The event of a new address: the flow as `ecs-normalise` maps it, under the dataset of this source; `None` when it cannot be mapped or is too large.
fn remote_line(line: &str, table: Table, limit: usize, host: Option<&str>) -> Result<Option<String>, SourceError> {
    let (word, action) = match table {
        Table::Contact => ("egress", None),
        Table::Unconfirmed => ("egress", Some(UNCONFIRMED_ACTION.to_owned())),
        Table::Visitor => ("ingress", None),
    };
    match parse_eve(line) {
        Ok(Outcome::Event(event)) => {
            let named = EcsEvent {
                event: EventFields {
                    dataset: Some(REMOTE_DATASET.to_owned()),
                    action,
                    ..event.event.clone()
                },
                network: Some(NetworkFields {
                    direction: Some(word.to_owned()),
                    ..event.network.as_ref().map_or_else(NetworkFields::default, Clone::clone)
                }),
                ..*event
            };
            Ok(Some(to_json(&stamp_host(named, host))?).filter(|text| text.len() <= limit))
        }
        _ => Ok(None),
    }
}


/// One flow whose other end is public: known this hour, over the cap of its table, or a new event; a contact needs no unconfirmed event.
fn sort_flow(
    book: &RemoteBook,
    mut batch: Batch,
    line: &str,
    found: (Table, IpAddr),
    limit: usize,
    host: Option<&str>,
) -> Result<Batch, SourceError> {
    let (table, address) = found;
    let contacted_before = table == Table::Unconfirmed && (book.outward.contains(&address) || batch.outward.contains(&address));
    let (known, fresh, cap, over) = match table {
        Table::Contact => (&book.outward, &mut batch.outward, MAX_OUT_ADDRESSES, &mut batch.tally.out_over),
        Table::Unconfirmed => (
            &book.unconfirmed,
            &mut batch.unconfirmed,
            MAX_UNCONFIRMED_ADDRESSES,
            &mut batch.tally.unconfirmed_over,
        ),
        Table::Visitor => (&book.inward, &mut batch.inward, MAX_IN_ADDRESSES, &mut batch.tally.in_over),
    };
    if !contacted_before && !known.contains(&address) && !fresh.contains(&address) {
        if known.len() + fresh.len() >= cap {
            *over += 1;
        } else {
            match remote_line(line, table, limit, host)? {
                Some(event) => {
                    fresh.insert(address);
                    batch.tally.sent += 1;
                    batch.lines.push(event);
                }
                None => batch.tally.unread += 1,
            }
        }
    }
    Ok(batch)
}


/// One line: a cheap read of the few fields that decide, the whole mapping only for a new address.
pub fn sort_line(
    book: &RemoteBook,
    mut batch: Batch,
    line: &str,
    own: &HashSet<IpAddr>,
    limit: usize,
    host: Option<&str>,
) -> Result<Batch, SourceError> {
    match serde_json::from_str::<FlowLine>(line) {
        Ok(FlowLine { event_type, .. }) if event_type != FLOW_TYPE => {
            batch.tally.other_types += 1;
            Ok(batch)
        }
        Ok(FlowLine {
            src_ip: Some(source),
            dest_ip: Some(destination),
            proto,
            flow,
            tcp,
            ..
        }) => {
            let back = flow.and_then(|packets| packets.pkts_toclient);
            let silent = back.is_some_and(|count| count.get() == NO_PACKETS);
            match remote_of(source, destination, own) {
                None => {
                    batch.tally.no_remote += 1;
                    Ok(batch)
                }
                Some((Direction::In, _)) if silent => {
                    batch.tally.unanswered += 1;
                    Ok(batch)
                }
                Some((Direction::In, address)) => sort_flow(book, batch, line, (Table::Visitor, address), limit, host),
                Some((Direction::Out, address)) => {
                    let contact = is_contact(proto, back, tcp.and_then(|sides| sides.tcp_flags_ts));
                    let table = if contact { Table::Contact } else { Table::Unconfirmed };
                    sort_flow(book, batch, line, (table, address), limit, host)
                }
            }
        }
        _ => {
            batch.tally.unread += 1;
            Ok(batch)
        }
    }
}


/// Whether the directory of the flow file holds a rotated file with lines, neither the drained one nor the new one, last written with the drained one or after it.
pub fn unread_middle(path: &Path, drained: &File, new_inode: u64) -> io::Result<bool> {
    let last = fstat(drained)?;
    let directory = OpenOptions::new()
        .read(true)
        .custom_flags(OFlags::DIRECTORY.bits().cast_signed())
        .open(path.parent().unwrap_or(Path::new("/")))?;
    let leaf = path.file_name().unwrap_or(path.as_os_str()).as_bytes();
    let entries = Dir::read_from(&directory)?
        .map(|entry| entry.map(|found| found.file_name().to_owned()))
        .filter(|entry| {
            entry
                .as_ref()
                .map_or(true, |name| name.as_bytes() != leaf && name.as_bytes().starts_with(leaf))
        });
    let names = first_names(entries)?;
    let unread = stat_named(&directory, &names, leaf)?.iter().any(|found| {
        let regular = FileType::from_raw_mode(found.st_mode) == FileType::RegularFile;
        let later = (found.st_mtime, found.st_mtime_nsec) >= (last.st_mtime, last.st_mtime_nsec);
        regular && later && found.st_size > 0 && found.st_ino != last.st_ino && found.st_ino != new_inode
    });
    Ok(names.len() > MAX_EXPORT_ENTRIES || unread)
}


/// `unread_middle`, where a directory that cannot be read counts as a possible loss.
pub fn middle_missed(path: &Path, drained: &File, new_inode: u64) -> bool {
    unread_middle(path, drained, new_inode).unwrap_or_else(|error| {
        tracing::warn!(%error, "flow directory not listed, a rotated file may be unread");
        true
    })
}


/// The lines of one tick: events in the lane first, then the tables and the counts, then the place of the follower; a full lane changes nothing.
fn commit(round: &Round, book: &mut RemoteBook, state: SuricataProgress, ticked: Ticked) -> Result<SuricataProgress, SourceError> {
    let file = &round.env.file;
    let (limit, host) = (file.line_limit.min(REMOTE_EVENT_BYTES), file.host.as_deref());
    let batch = ticked
        .lines
        .iter()
        .try_fold(Batch::default(), |batch, line| sort_line(book, batch, line, &round.own, limit, host))?;
    let over = batch.lines.iter().map(|line| line.len() as u64 + 1).sum::<u64>() > round.cap;
    let written = !over && (batch.lines.is_empty() || append_lane(&file.lock, &file.spool, &file.sending, &REMOTE_LANE, round.cap, &batch.lines)?);
    if written || over {
        let switched = state.follower.inode != ticked.follower.inode;
        let seen = RemoteTally {
            unread: if over { batch.tally.sent } else { 0 },
            unread_unknown: switched && middle_missed(round.path, &state.follower.file, ticked.follower.inode),
            ..RemoteTally::default()
        };
        let sorted = RemoteTally {
            sent: if over { 0 } else { batch.tally.sent },
            ..batch.tally
        };
        let followed = unread_of(&follow_counts(&ticked.counts));
        book.tally = [sorted, seen, followed].into_iter().fold(book.tally, add_tallies);
        if written {
            book.outward.extend(batch.outward);
            book.unconfirmed.extend(batch.unconfirmed);
            book.inward.extend(batch.inward);
        }
        let progress = SuricataProgress {
            done: position(&state.follower) == position(&ticked.follower),
            follower: ticked.follower,
            ..state
        };
        if switched {
            store_position(file, &round.names, progress)
        } else {
            Ok(progress)
        }
    } else {
        Ok(SuricataProgress { done: true, ..state })
    }
}


/// One tick; a failed read ends the round, the follower keeps its place.
fn tick(round: &Round, book: &mut RemoteBook, state: SuricataProgress) -> Result<SuricataProgress, SourceError> {
    match follow_tick_with(round.path, &state.follower, &round.limits, open_owned_eve) {
        Ok(ticked) => commit(round, book, state, ticked),
        Err(error) => {
            tracing::warn!(%error, "flow file not read");
            book.tally.unread_unknown = true;
            Ok(SuricataProgress { done: true, ..state })
        }
    }
}


/// The ticks of one round, to the end of the file, the line budget, a full lane or a failed read; then the cursor is stored.
fn read_ticks(round: &Round, book: &mut RemoteBook, start: SuricataProgress, ticks: u64) -> Result<SuricataHeld, SourceError> {
    let last = (0..ticks).try_fold(start, |state, _| if state.done { Ok(state) } else { tick(round, book, state) })?;
    let progress = store_position(&round.env.file, &round.names, last)?;
    Ok(SuricataHeld {
        path: round.path.to_path_buf(),
        follower: progress.follower,
        stored: progress.stored,
    })
}


/// One round over the flow file: opened or kept from the last round, then read.
fn follow_flows(env: &RemoteEnv, settings: &SuricataSettings, cap: u64, book: &mut RemoteBook) -> Result<(), SourceError> {
    let budget = usize::try_from(settings.max_events_per_round).unwrap_or(usize::MAX);
    let lines = tick_lines(cap, REMOTE_EVENT_BYTES, budget);
    let limits = eve_limits(lines);
    validate_limits(&limits)?;
    let names = state_names(&env.file)?;
    let (attached, opened) = attach(&env.file, settings, &limits, &names, book.held.take())?;
    book.tally = add_tallies(book.tally, unread_of(&opened));
    let own = (env.own)().unwrap_or_else(|error| {
        tracing::warn!(%error, "own addresses not read");
        HashSet::new()
    });
    let round = Round {
        env,
        path: &settings.eve_path,
        names,
        limits,
        cap,
        own,
    };
    let start = attached.map(|open| SuricataProgress {
        follower: open.follower,
        counts: SuricataCounts::default(),
        done: false,
        stored: open.stored,
    });
    book.held = match start {
        Some(state) => Some(read_ticks(&round, book, state, round_ticks(settings, lines))?),
        None => None,
    };
    Ok(())
}


/// Whether the hour has something the platform must know: the list was not complete.
pub fn is_incomplete(tally: &RemoteTally) -> bool {
    tally.out_over > 0 || tally.unconfirmed_over > 0 || tally.in_over > 0 || tally.unread > 0 || tally.unread_unknown
}


fn log_hour(tally: &RemoteTally) {
    let (sent, no_remote, unanswered, other_types) = (tally.sent, tally.no_remote, tally.unanswered, tally.other_types);
    tracing::info!(sent, no_remote, unanswered, other_types, "remote addresses of the hour");
    if is_incomplete(tally) {
        let (out_over, unconfirmed_over, in_over) = (tally.out_over, tally.unconfirmed_over, tally.in_over);
        let (unread, unknown) = (tally.unread, tally.unread_unknown);
        tracing::warn!(out_over, unconfirmed_over, in_over, unread, unknown, "remote addresses not complete");
    }
}


/// Ends the hour the book is in when `next` is another one, earlier or later: the tables are emptied and what was left out is owed.
pub fn turn_hour(book: &mut RemoteBook, next: Option<u64>) {
    if book.hour != next {
        let tally = std::mem::take(&mut book.tally);
        if book.hour.is_some() {
            log_hour(&tally);
        }
        book.owed = add_tallies(book.owed, tally);
        book.outward.clear();
        book.unconfirmed.clear();
        book.inward.clear();
        book.hour = next;
    }
}


fn unread_text(tally: &RemoteTally) -> String {
    match (tally.unread_unknown, tally.unread) {
        (false, count) => format!("flow lines not read: {count}"),
        (true, 0) => "flow lines not read: unknown".to_owned(),
        (true, count) => format!("flow lines not read: unknown, {count} at least"),
    }
}


/// The lines that say an hour was not complete: one for each cause, with its own action and its count in the message.
pub fn incomplete_lines(tally: &RemoteTally, timestamp: &str, host: Option<&str>) -> Vec<String> {
    let out_text = format!(
        "flows to other public addresses not listed: {}, listed: {MAX_OUT_ADDRESSES}",
        tally.out_over
    );
    let unconfirmed_text = format!(
        "flows to other public addresses not known as contacts, not listed: {}, listed: {MAX_UNCONFIRMED_ADDRESSES}",
        tally.unconfirmed_over
    );
    let in_text = format!(
        "flows from other public addresses not listed: {}, listed: {MAX_IN_ADDRESSES}",
        tally.in_over
    );
    [
        (tally.out_over > 0, OUT_CAPPED_ACTION, out_text),
        (tally.unconfirmed_over > 0, UNCONFIRMED_CAPPED_ACTION, unconfirmed_text),
        (tally.in_over > 0, IN_CAPPED_ACTION, in_text),
        (tally.unread > 0 || tally.unread_unknown, UNREAD_ACTION, unread_text(tally)),
    ]
    .into_iter()
    .filter(|(met, _, _)| *met)
    .map(|(_, action, message)| {
        let event = json!({
            "@timestamp": timestamp,
            "ecs": {"version": ECS_VERSION},
            "message": message,
            "event": {"kind": "event", "category": ["network"], "type": ["info"], "dataset": CAPPED_DATASET, "action": action},
        });
        with_host(event, host).to_string()
    })
    .collect()
}


/// Queues what is owed under the whole bound of the spool; without room it stays owed.
fn tell_owed(env: &RemoteEnv, book: &mut RemoteBook, max_spool_bytes: u64) -> Result<(), SourceError> {
    let (file, lines) = (&env.file, incomplete_lines(&book.owed, &now_text(), env.file.host.as_deref()));
    if append_within(&file.lock, &file.spool, &file.sending, max_spool_bytes, &lines)? {
        book.owed = RemoteTally::default();
    }
    Ok(())
}


/// One round on the thread that runs it: the hour, what is owed, then the new lines of the file; with the source off the hour is closed and nothing is read.
pub fn remote_round(env: &RemoteEnv, settings: &SuricataSettings, max_spool_bytes: u64, hour: u64) -> Result<(), SourceError> {
    let mut book = env.book.lock();
    turn_hour(&mut book, settings.enabled.then_some(hour));
    tell_owed(env, &mut book, max_spool_bytes)?;
    if settings.enabled {
        follow_flows(env, settings, max_spool_bytes / REMOTE_SPOOL_DIVISOR, &mut book)?;
    } else {
        book.held = None;
    }
    Ok(())
}


/// Tells what the hour in progress left out, at the end of the agent; a round that still runs after `wait` keeps its book.
pub fn end_remote(env: &RemoteEnv, max_spool_bytes: u64, wait: Duration) {
    match env.book.try_lock_for(wait) {
        Some(mut book) => {
            turn_hour(&mut book, None);
            if let Err(error) = tell_owed(env, &mut book, max_spool_bytes) {
                tracing::error!(%error, "last hour of the remote addresses not told");
            }
        }
        None => tracing::warn!("flow round still running at the end of the agent, its hour is not told"),
    }
}


/// Whether a source that is off still has an hour to close or a line to send.
fn has_rest(book: &RemoteBook) -> bool {
    book.hour.is_some() || is_incomplete(&book.owed)
}


/// Runs `max_runs` rounds, one settings snapshot each; off, no file is read. A failing spool write ends the agent.
pub async fn run_remote(
    remote: &SharedRemote,
    source: &SharedSource,
    env: &Arc<RemoteEnv>,
    max_runs: u64,
    pause: &PauseFn,
    monotonic: &ClockFn,
    wall: &ClockFn,
) -> Result<(), SourceError> {
    for _ in 0..max_runs {
        let settings = SuricataSettings::from(remote.load().as_ref());
        let started = monotonic();
        let rest = has_rest(&env.book.lock());
        if settings.enabled || rest {
            let (round_env, round_settings) = (Arc::clone(env), settings.clone());
            let (max_spool_bytes, hour) = (source.load().max_spool_bytes, wall() / HOUR_SECONDS);
            on_thread(env.file.spawn, REMOTE_SITE, REMOTE_THREAD, move || {
                remote_round(&round_env, &round_settings, max_spool_bytes, hour)
            })
            .await
            .inspect_err(|error| tracing::warn!(%error, "flow round not started"))
            .ok()
            .transpose()
            .inspect_err(|error| tracing::error!(%error, "remote addresses not spooled, the agent stops"))?;
        }
        pause(Duration::from_secs(suricata_pause(&settings, monotonic().saturating_sub(started)))).await;
    }
    Ok(())
}
