use crate::docker_logs::{add_counts, log_path, open_docker_log, open_found};
use crate::docker_names::next_names;
use crate::error::SourceError;
use crate::model::{DockerCounts, DockerEnv, DockerFollowed, DockerFound, DockerLogsSettings, DockerNames};
use crate::types::ReadDockerNamesFn;
use ndr::error::NdrError;
use ndr::follow::{cursor_of, digest_hex, follower_at_start, read_range, HEAD_BYTES};
use ndr::model::{Cursor, Follower};
use rustix::fs::{statat, AtFlags};
use rustix::io::Errno;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io;
use std::os::fd::OwnedFd;


/// The round in a row at which a container without a name is told.
pub const UNNAMED_TOLD_ROUND: u32 = 2;


/// Why no line of a container is read: its id or a name of it is on a list, or a list of names is set and its own could not be read whole.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeftOut {
    Listed,
    Unnamed,
}


/// The containers of a scan split in two: the ones that may be followed (the followed ones among them, judged again before their lines) and the ones left out, those for want of a name told apart.
#[derive(Debug)]
pub struct Sorted {
    pub shown: Vec<DockerFound>,
    pub out: Vec<DockerFound>,
    pub unnamed: BTreeSet<String>,
    pub counts: DockerCounts,
}


/// Where a round looks for a container directory: the containers directory it opened, or the fact that there is none.
#[derive(Debug)]
pub struct DockerPlace {
    pub parent: Option<OwnedFd>,
    pub missing: bool,
}


/// The whole container name or the whole Compose service is on the list, byte for byte.
pub fn is_listed(names: &DockerNames, list: &[String]) -> bool {
    [&names.container, &names.service]
        .into_iter()
        .flatten()
        .any(|name| list.iter().any(|listed| listed == name))
}


/// The reason a container is left out, if there is one; without a list of names the names decide nothing.
pub fn reason_out(settings: &DockerLogsSettings, id: &str, names: &DockerNames) -> Option<LeftOut> {
    if settings.exclude_ids.iter().any(|listed| listed == id) {
        Some(LeftOut::Listed)
    } else if settings.exclude_names.is_empty() {
        None
    } else if !names.whole {
        Some(LeftOut::Unnamed)
    } else {
        is_listed(names, &settings.exclude_names).then_some(LeftOut::Listed)
    }
}


/// The names of a container for this round and the reason it is left out: read at every round when a list of names is set, else refreshed now and then for a followed container only.
pub fn judge_names(
    read: ReadDockerNamesFn,
    settings: &DockerLogsSettings,
    id: &str,
    directory: Option<&OwnedFd>,
    prior: Option<DockerNames>,
) -> (DockerNames, DockerCounts, Option<LeftOut>) {
    let (names, counts) = match (directory, prior) {
        (Some(dir), _) if !settings.exclude_names.is_empty() => read(dir, id),
        (Some(dir), Some(known)) => next_names(dir, id, known),
        _ => (DockerNames::default(), DockerCounts::default()),
    };
    let reason = reason_out(settings, id, &names);
    (names, counts, reason)
}


/// The directory of a container is gone: it answers "not found", or the whole containers directory did; any other failure is no proof.
pub fn directory_gone(place: &DockerPlace, id: &str) -> bool {
    match &place.parent {
        Some(parent) => matches!(statat(parent, id, AtFlags::SYMLINK_NOFOLLOW), Err(Errno::NOENT)),
        None => place.missing,
    }
}


/// Judges a followed container just before its lines: by the names read now, or, once a list of names is set and its directory is gone, by the ones it held from the last whole read.
pub fn judge_followed(
    env: &DockerEnv,
    settings: &DockerLogsSettings,
    place: &DockerPlace,
    id: &str,
    followed: &DockerFollowed,
) -> (DockerNames, DockerCounts, Option<LeftOut>) {
    let held = &followed.names;
    let (names, counts, out) = judge_names(env.read_names, settings, id, Some(&followed.dir), Some(held.clone()));
    if !settings.exclude_names.is_empty() && !names.whole && held.whole && directory_gone(place, id) {
        (held.clone(), DockerCounts::default(), reason_out(settings, id, held))
    } else {
        (names, counts, out)
    }
}


/// The count of one container left out.
pub fn count_out(reason: LeftOut) -> DockerCounts {
    match reason {
        LeftOut::Listed => DockerCounts {
            excluded: 1,
            ..DockerCounts::default()
        },
        LeftOut::Unnamed => DockerCounts {
            excluded_unnamed: 1,
            ..DockerCounts::default()
        },
    }
}


/// Splits the containers of a scan; one that is followed already is judged at its turn, just before its lines, and without a list nothing is opened.
pub fn sort_waiting(
    read: ReadDockerNamesFn,
    settings: &DockerLogsSettings,
    found: Vec<DockerFound>,
    parent: Option<&OwnedFd>,
    followers: &BTreeMap<String, DockerFollowed>,
) -> Sorted {
    let empty = Sorted {
        shown: Vec::new(),
        out: Vec::new(),
        unnamed: BTreeSet::new(),
        counts: DockerCounts::default(),
    };
    found.into_iter().fold(empty, |mut sorted, container| {
        if followers.contains_key(&container.id) {
            sorted.shown.push(container);
        } else {
            let directory = (!settings.exclude_names.is_empty()).then(|| open_found(parent, &container)).flatten();
            let (_names, seen, out) = judge_names(read, settings, &container.id, directory.as_deref(), None);
            match out {
                Some(reason) => {
                    sorted.counts = add_counts(sorted.counts, add_counts(seen, count_out(reason)));
                    sorted.unnamed.extend((reason == LeftOut::Unnamed).then(|| container.id.clone()));
                    sorted.out.push(container);
                }
                None => sorted.shown.push(container),
            }
        }
        sorted
    })
}


/// A follower at the end of a log, its fingerprint over the last bytes; the end may be inside a line, whose rest is then no record.
pub fn follower_at_end(file: File) -> io::Result<Follower> {
    let fresh = follower_at_start(file)?;
    let offset = fresh.file.metadata()?.len();
    let tail_bytes = offset.min(HEAD_BYTES as u64);
    let tail_len = tail_bytes as usize;
    let tail = read_range(&fresh.file, offset - tail_bytes, tail_len)?.ok_or(io::ErrorKind::UnexpectedEof)?;
    Ok(Follower {
        offset,
        tail_len,
        tail_sha256: digest_hex(&tail),
        ..fresh
    })
}


/// A follower at the end of a container's log and its cursor; no log is `None`.
pub fn end_of_log(directory: &OwnedFd, id: &str) -> Result<Option<(Follower, Cursor)>, NdrError> {
    open_docker_log(&log_path(directory, id))?
        .map(|file| {
            let follower = follower_at_end(file)?;
            let cursor = cursor_of(&follower)?;
            Ok((follower, cursor))
        })
        .transpose()
}


/// Moves the cursor of a container left out to the end of its log, so nothing written until now is ever read; it is stored unless it is the one `known` to be stored.
pub fn park(
    env: &DockerEnv,
    base: &str,
    id: &str,
    directory: &OwnedFd,
    known: Option<&Cursor>,
) -> Result<(Option<Cursor>, DockerCounts), SourceError> {
    match end_of_log(directory, id) {
        Ok(None) => Ok((None, DockerCounts::default())),
        Ok(Some((_, cursor))) if known == Some(&cursor) => Ok((Some(cursor), DockerCounts::default())),
        Ok(Some((follower, cursor))) => {
            let failed = (env.store)(env, base, id, &follower)?;
            let counts = DockerCounts {
                cursor_failed: failed,
                ..DockerCounts::default()
            };
            Ok(((failed == 0).then_some(cursor), counts))
        }
        Err(error) => {
            tracing::debug!(%error, "docker log refused");
            let counts = DockerCounts {
                open_refused: 1,
                ..DockerCounts::default()
            };
            Ok((None, counts))
        }
    }
}


/// The first of `total` containers parked in this round: each round goes on where the last one stopped, `room` further.
pub fn first_parked(rounds: u64, room: usize, total: usize) -> usize {
    let every = (total as u64).max(1);
    usize::try_from((rounds % every) * (room as u64 % every) % every).unwrap_or(0)
}


/// Parks at most `max_files` of the containers left out, the next ones at the next round; the rest stay out, their cursors where they were, counted `files_over_cap`.
pub fn park_waiting(
    env: &DockerEnv,
    base: &str,
    settings: &DockerLogsSettings,
    parent: Option<&OwnedFd>,
    out: &[DockerFound],
    rounds: u64,
    before: BTreeMap<String, Cursor>,
) -> Result<(BTreeMap<String, Cursor>, DockerCounts), SourceError> {
    let ids: BTreeSet<&str> = out.iter().map(|container| container.id.as_str()).collect();
    let known: BTreeMap<String, Cursor> = before.into_iter().filter(|(id, _)| ids.contains(id.as_str())).collect();
    let mut ordered: Vec<&DockerFound> = out.iter().collect();
    ordered.sort_by(|first, second| first.id.cmp(&second.id));
    let room = usize::try_from(settings.max_files).unwrap_or(usize::MAX);
    ordered.rotate_left(first_parked(rounds, room, out.len()));
    let start = DockerCounts {
        files_over_cap: out.len().saturating_sub(room) as u64,
        ..DockerCounts::default()
    };
    ordered
        .into_iter()
        .take(room)
        .filter_map(|container| open_found(parent, container).map(|directory| (container, directory)))
        .try_fold((known, start), |(mut parked, counts), (container, directory)| {
            let stored = parked.remove(&container.id);
            let (cursor, seen) = park(env, base, &container.id, &directory, stored.as_ref())?;
            parked.extend(cursor.map(|kept| (container.id.clone(), kept)));
            Ok((parked, add_counts(counts, seen)))
        })
}


/// The rounds in a row each container was left out for want of a name, this one included.
pub fn count_unnamed(now: BTreeSet<String>, before: &BTreeMap<String, u32>) -> BTreeMap<String, u32> {
    now.into_iter()
        .map(|id| {
            let rounds = before.get(&id).map_or(1, |seen| seen.saturating_add(1));
            (id, rounds)
        })
        .collect()
}


/// One container is left out for want of a name for its second round in a row: the first may be its creation or its removal.
pub fn joined_unnamed(unnamed: &BTreeMap<String, u32>) -> bool {
    unnamed.values().any(|rounds| *rounds == UNNAMED_TOLD_ROUND)
}


/// One warning, at powers of two of the rounds in a row and when another container has `joined`, while one is left out because its names cannot be read whole; numbers only.
pub fn warn_unnamed(rounds: u32, joined: bool, counts: &DockerCounts) {
    if joined || (rounds > 1 && rounds.is_power_of_two()) {
        let unnamed = counts.excluded_unnamed;
        let (unreadable, too_big, bad_json) = (counts.names_unreadable, counts.names_too_big, counts.names_bad_json);
        let (mismatch, too_many_labels, refused) = (counts.names_mismatch, counts.names_too_many_labels, counts.names_refused);
        tracing::warn!(rounds, unnamed, "docker containers left out, names not known");
        tracing::warn!(unreadable, too_big, bad_json, "docker names not read");
        tracing::warn!(mismatch, too_many_labels, refused, "docker names not known");
    }
}
