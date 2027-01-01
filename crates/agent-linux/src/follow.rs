use crate::cursor::write_cursor;
use crate::dedup::{apply, event_key, is_candidate, observe, register, DedupTable, Verdict, DEDUP_SUFFIX_MAX_BYTES};
use crate::error::SourceError;
use crate::exec_events::now_text;
use crate::fim::{
    fim_line, is_weak, loss_flags, loss_line, names_policy, share_used, ACTION_BLIND, FIM_BLIND_SECONDS, FIM_WEAK_SPOOL_DIVISOR, LOSSES,
    MAX_WEAK_FIM_PER_PASS,
};
use crate::lanes::{append_bounded, lane_share, lane_waiting, note_refused, TETRAGON_LANE};
use crate::model::{Cursor, FimRecord, Follower, LossState, Losses, Notes, Paths, Report, SourceSettings, StateDir, Stop};
use crate::spool::append_within;
use crate::types::{HostLookFn, StepFn};
use core_export::ecs::{to_json, EcsEvent};
use ecs_normalise::convert::Outcome;
use ecs_normalise::error::NormaliseError;
use ecs_normalise::stream::{decode, read_raw_line, RawLine};
use rustix::fs::{fstat, statat, AtFlags, Dir, FileType, Stat};
use rustix::io::Errno;
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Seek, SeekFrom};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};
use std::path::Path;


const FIRST_REPEAT: u32 = 2;


const NEWLINE: u8 = b'\n';


/// The most entries of the export directory looked at when the source switches to a new file; more is told as a possible loss.
pub const MAX_EXPORT_ENTRIES: usize = 64;


/// One pass over the export file: the lines kept for the spool, the offset after the last consumed line and the counts.
#[derive(Debug)]
pub struct Pass {
    pub lines: Vec<String>,
    pub offset: u64,
    pub pending: u64,
    pub line_number: u64,
    pub skipping: bool,
    pub report: Report,
    pub dedup: DedupTable,
}


#[derive(Debug, Clone, Copy)]
pub struct PassContext<'a> {
    pub settings: &'a SourceSettings,
    pub line_limit: usize,
    pub host: Option<&'a str>,
    pub look: HostLookFn,
}


/// Opens the export file without following a symlink and without blocking on a FIFO; refuses anything but a regular file, judged on the open handle.
pub fn open_export(path: &Path) -> Result<File, SourceError> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    if file.metadata()?.is_file() {
        Ok(file)
    } else {
        Err(SourceError::NotRegular(path.to_path_buf()))
    }
}


/// The persisted cursor when it names this very file (device and inode), otherwise the start of this file.
pub fn cursor_for(file: &File, persisted: Cursor) -> io::Result<Cursor> {
    let metadata = file.metadata()?;
    let same = metadata.dev() == persisted.dev && metadata.ino() == persisted.ino;
    Ok(if same {
        persisted
    } else {
        Cursor {
            dev: metadata.dev(),
            ino: metadata.ino(),
            offset: 0,
            skipping: false,
        }
    })
}


pub fn ends_with_newline(file: &File, position: u64) -> io::Result<bool> {
    let mut byte = [NEWLINE; 1];
    file.read_exact_at(&mut byte, position.saturating_sub(1))?;
    Ok(byte == [NEWLINE])
}


/// An offset is valid at the start of the file, or inside it right after a line end: a shorter file or a rewritten one shows as invalid.
pub fn offset_valid(file: &File, offset: u64) -> io::Result<bool> {
    let length = file.metadata()?.len();
    let inside = offset <= length;
    Ok(offset == 0 || (inside && ends_with_newline(file, offset)?))
}


pub const NOT_REGULAR_FILE: &str = "not a regular file";


/// The size of a regular file, zero when it does not exist; anything else (a directory reports a filesystem-dependent size) is an error, never a length.
pub fn file_len(path: &Path) -> io::Result<u64> {
    match fs::metadata(path) {
        Ok(metadata) if metadata.is_file() => Ok(metadata.len()),
        Ok(_) => Err(io::Error::other(NOT_REGULAR_FILE)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(0),
        Err(error) => Err(error),
    }
}


/// Whether a persisted cursor names another file than the one opened; no cursor names none.
pub fn replaced(persisted: Cursor, opened: Cursor) -> bool {
    persisted != Cursor::default() && (persisted.dev, persisted.ino) != (opened.dev, opened.ino)
}


/// Opens the export file for a follower that holds none; a missing file is `None`, and the cursor follows the file actually opened.
pub fn open_current(path: &Path, cursor: &mut Cursor) -> Result<Option<File>, SourceError> {
    match open_export(path) {
        Ok(file) => {
            let persisted = *cursor;
            *cursor = cursor_for(&file, persisted)?;
            if replaced(persisted, *cursor) {
                let (old, new) = ((persisted.dev, persisted.ino), (cursor.dev, cursor.ino));
                tracing::warn!(?old, ?new, "export file replaced while not followed");
            }
            Ok(Some(file))
        }
        Err(SourceError::Io(error)) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}


/// The file now at the export path when its identity is not the followed one, and whether the path is unusable (the old handle is then kept).
pub fn rotation_candidate(path: &Path, cursor: Cursor) -> Result<(Option<(File, Cursor)>, bool), SourceError> {
    match open_export(path) {
        Ok(next) => {
            let metadata = next.metadata()?;
            let same = metadata.dev() == cursor.dev && metadata.ino() == cursor.ino;
            let fresh = Cursor {
                dev: metadata.dev(),
                ino: metadata.ino(),
                offset: 0,
                skipping: false,
            };
            Ok((if same { None } else { Some((next, fresh)) }, false))
        }
        Err(SourceError::Io(error)) if error.kind() == io::ErrorKind::NotFound => Ok((None, false)),
        Err(error) => {
            tracing::debug!(%error, "export path not usable");
            Ok((None, true))
        }
    }
}


fn fit(pass: Pass, json: String, offset: u64, context: &PassContext, fim: bool) -> Pass {
    if json.len() > context.line_limit {
        Pass {
            offset,
            report: Report {
                oversized: pass.report.oversized + 1,
                too_long: pass.report.too_long + u64::from(fim),
                ..pass.report
            },
            ..pass
        }
    } else {
        let added = json.len() as u64 + 1;
        let mut lines = pass.lines;
        lines.push(json);
        Pass {
            lines,
            offset,
            pending: pass.pending + added,
            report: Report {
                spooled: pass.report.spooled + 1,
                fim: pass.report.fim + u64::from(fim),
                ..pass.report
            },
            ..pass
        }
    }
}


/// Converts one complete line: a line of a FIM policy becomes one `agent.fim` record instead of its ECS event; any other event is kept for the spool, an unknown kind or a malformed line is counted.
pub fn process_line(pass: Pass, bytes: Vec<u8>, offset: u64, context: &PassContext) -> Result<Pass, SourceError> {
    let line_number = pass.line_number + 1;
    let counted = Pass { line_number, ..pass };
    let plan = context.settings.fim.as_ref();
    match plan.and_then(|known| fim_line(&bytes, context.settings.max_line_bytes, known, context.host, context.look)) {
        Some(record) => {
            let report = Report {
                unreadable: counted.report.unreadable + u64::from(record.unreadable),
                ..counted.report
            };
            Ok(keep_record(Pass { report, ..counted }, record, offset, context))
        }
        None => {
            let unexpected = plan.is_some_and(|known| names_policy(&bytes, known));
            let report = Report {
                unreadable: counted.report.unreadable + u64::from(unexpected),
                ..counted.report
            };
            ecs_line(Pass { report, ..counted }, bytes, offset, context)
        }
    }
}


/// Keeps one file record; one that any local user can cause is cut beyond its share of the poll and of the lane.
pub fn keep_record(counted: Pass, record: FimRecord, offset: u64, context: &PassContext) -> Pass {
    let FimRecord { action, line, .. } = record;
    let room = counted.pending < context.settings.max_spool_bytes / FIM_WEAK_SPOOL_DIVISOR;
    let cut = share_used(action, &counted.report).is_some_and(|used| !room || used >= MAX_WEAK_FIM_PER_PASS);
    if cut {
        Pass {
            offset,
            report: Report {
                fim_cut: counted.report.fim_cut + 1,
                ..counted.report
            },
            ..counted
        }
    } else {
        let report = Report {
            fim_weak: counted.report.fim_weak + u64::from(is_weak(action)),
            fim_unnamed: counted.report.fim_unnamed + u64::from(action == ACTION_BLIND),
            ..counted.report
        };
        fit(Pass { report, ..counted }, line, offset, context, true)
    }
}


/// Keeps one ECS event: a file or network event identical to an earlier one of the pass folds into it when `dedup` is set.
pub fn keep_event(counted: Pass, event: &EcsEvent, offset: u64, context: &PassContext) -> Result<Pass, SourceError> {
    let json = to_json(event)?;
    if context.settings.dedup && is_candidate(event, json.len(), context.line_limit) {
        dedup_event(counted, event, json, offset, context)
    } else {
        Ok(fit(counted, json, offset, context, false))
    }
}


/// The dedup path of one candidate: a repeat only moves the offset and the group; the first of its kind is kept in place and registered.
pub fn dedup_event(mut counted: Pass, event: &EcsEvent, json: String, offset: u64, context: &PassContext) -> Result<Pass, SourceError> {
    let key = event_key(event)?;
    match observe(&mut counted.dedup, &key, event.timestamp) {
        Verdict::Collapsed(count) => {
            let reserved = if count == FIRST_REPEAT { DEDUP_SUFFIX_MAX_BYTES as u64 } else { 0 };
            Ok(Pass {
                offset,
                pending: counted.pending + reserved,
                report: Report {
                    collapsed: counted.report.collapsed + 1,
                    ..counted.report
                },
                ..counted
            })
        }
        Verdict::New => {
            let index = counted.lines.len();
            let mut kept = fit(counted, json, offset, context, false);
            register(&mut kept.dedup, key, index, event.timestamp);
            Ok(kept)
        }
        Verdict::Full => Ok(fit(counted, json, offset, context, false)),
    }
}


/// Rewrites the first line of each collapsed group and reports the candidates the full table left alone.
pub fn finish_dedup(pass: Pass) -> Result<Pass, SourceError> {
    let lines = apply(pass.lines, &pass.dedup)?;
    Ok(Pass {
        lines,
        report: Report {
            dedup_table_full: pass.dedup.full,
            ..pass.report
        },
        ..pass
    })
}


/// Whether the error leaves the kind of the line unknown, so that it may have been a file event.
pub fn kind_unknown(error: &NormaliseError) -> bool {
    match error {
        NormaliseError::Syntax(_) | NormaliseError::Utf8(_) => true,
        NormaliseError::Schema(_)
        | NormaliseError::MissingField(_)
        | NormaliseError::TooLong { .. }
        | NormaliseError::Serialize(_)
        | NormaliseError::Io(_)
        | NormaliseError::Sysmon(_)
        | NormaliseError::WinSecurity(_)
        | NormaliseError::Caddy(_)
        | NormaliseError::Journal(_)
        | NormaliseError::Dns(_)
        | NormaliseError::Docker(_)
        | NormaliseError::Usage
        | NormaliseError::UnknownFormat(_) => false,
    }
}


/// The ECS path of one line.
pub fn ecs_line(counted: Pass, bytes: Vec<u8>, offset: u64, context: &PassContext) -> Result<Pass, SourceError> {
    match decode(counted.line_number, RawLine::Text(bytes), context.settings.max_line_bytes) {
        Ok(Outcome::Event(event)) => keep_event(counted, &event, offset, context),
        Ok(Outcome::Unknown(_)) => Ok(Pass {
            offset,
            report: Report {
                unknown: counted.report.unknown + 1,
                ..counted.report
            },
            ..counted
        }),
        Err(refused) => Ok(Pass {
            offset,
            report: Report {
                malformed: counted.report.malformed + 1,
                unreadable: counted.report.unreadable + u64::from(kind_unknown(&refused.error)),
                ..counted.report
            },
            ..counted
        }),
    }
}


pub fn read_step(reader: &mut BufReader<&File>, file: &File, pass: Pass, context: &PassContext) -> Result<Pass, SourceError> {
    if pass.report.stop != Stop::Running {
        Ok(pass)
    } else if pass.pending >= export_share(context.settings.max_spool_bytes) {
        Ok(Pass {
            report: Report {
                stop: Stop::Full,
                ..pass.report
            },
            ..pass
        })
    } else {
        match read_raw_line(reader, context.settings.max_line_bytes)? {
            None => Ok(Pass {
                report: Report {
                    stop: Stop::Eof,
                    ..pass.report
                },
                ..pass
            }),
            Some(RawLine::TooLong) => {
                let end = reader.stream_position()?;
                let skipping = !ends_with_newline(file, end)?;
                Ok(Pass {
                    offset: end,
                    skipping,
                    line_number: pass.line_number + 1,
                    report: Report {
                        oversized: pass.report.oversized + 1,
                        too_long: pass.report.too_long + 1,
                        stop: if skipping { Stop::Eof } else { Stop::Running },
                        ..pass.report
                    },
                    ..pass
                })
            }
            Some(RawLine::Text(bytes)) => {
                let end = reader.stream_position()?;
                if ends_with_newline(file, end)? {
                    process_line(pass, bytes, end, context)
                } else {
                    Ok(Pass {
                        report: Report {
                            stop: Stop::Partial,
                            ..pass.report
                        },
                        ..pass
                    })
                }
            }
        }
    }
}


/// Skips the rest of an overlong line the previous poll left half-skipped; true while its newline has not been reached.
pub fn skip_rest(reader: &mut BufReader<&File>, file: &File) -> io::Result<bool> {
    reader.skip_until(NEWLINE)?;
    let position = reader.stream_position()?;
    Ok(!ends_with_newline(file, position)?)
}


/// Reads the complete lines after the cursor. A cursor inside a skipped overlong line (`skipping`) first finishes skipping it and is never a truncation.
pub fn read_pass(file: &File, cursor: &Cursor, pending: u64, context: &PassContext) -> Result<Pass, SourceError> {
    let length = file.metadata()?.len();
    let resumed = cursor.skipping && cursor.offset <= length;
    let valid = resumed || offset_valid(file, cursor.offset)?;
    let start = if valid { cursor.offset } else { 0 };
    let mut reader = BufReader::new(file);
    reader.seek(SeekFrom::Start(start))?;
    let skipping = if resumed { skip_rest(&mut reader, file)? } else { false };
    let initial = Pass {
        lines: Vec::new(),
        offset: reader.stream_position()?,
        pending,
        line_number: 0,
        skipping,
        report: Report {
            truncated: !valid,
            stop: if skipping { Stop::Eof } else { Stop::Running },
            ..Report::default()
        },
        dedup: DedupTable::default(),
    };
    (0..context.settings.max_lines_per_poll)
        .try_fold(initial, |acc, _| read_step(&mut reader, file, acc, context))
        .and_then(finish_dedup)
}


/// The share of the export in its lane; never zero, or a small bound would stop the source for ever.
pub fn export_share(max_spool_bytes: u64) -> u64 {
    lane_share(&TETRAGON_LANE, max_spool_bytes).max(1)
}


/// Reads, then settles the pass (append under the lock, then the cursor: a crash between replays, never skips); a read failure is `Undrained`.
pub fn drain(file: &File, cursor: &mut Cursor, paths: &Paths, settings: &SourceSettings, line_limit: usize) -> Result<Report, SourceError> {
    let pending = lane_waiting(&paths.lock, &paths.spool, &TETRAGON_LANE, settings.max_spool_bytes)?;
    let context = PassContext {
        settings,
        line_limit,
        host: paths.host.as_deref(),
        look: paths.look,
    };
    let pass = read_pass(file, cursor, pending, &context).map_err(|error| SourceError::Undrained(Box::new(error)))?;
    settle_pass(cursor, paths, settings, pass)
}


/// Appends the pass to the lane of the export and moves the cursor; when the lane filled meanwhile nothing is written or moved and the poll reports `Stop::Full`.
pub fn settle_pass(cursor: &mut Cursor, paths: &Paths, settings: &SourceSettings, pass: Pass) -> Result<Report, SourceError> {
    let last_bytes = pass.lines.last().map_or(0, |line| line.len() as u64 + 1);
    let whole = settings.max_spool_bytes;
    let share = export_share(whole).saturating_add(last_bytes).saturating_sub(1);
    let fitted = append_bounded(&paths.lock, &paths.spool, &paths.sending, &TETRAGON_LANE, (share, whole), &pass.lines)?;
    if fitted && pass.report.stop == Stop::Full {
        note_refused(&paths.lock, &paths.spool, &TETRAGON_LANE)?;
    }
    if fitted {
        cursor.offset = pass.offset;
        cursor.skipping = pass.skipping;
        let stop = if pass.report.stop == Stop::Running {
            Stop::Capped
        } else {
            pass.report.stop
        };
        Ok(Report { stop, ..pass.report })
    } else {
        Ok(Report {
            stop: Stop::Full,
            ..Report::default()
        })
    }
}


/// Writes the cursor when it differs from the last written one; returns the cursor now on disk.
pub fn save_if_changed(state: &StateDir, path: &Path, cursor: Cursor, saved: Cursor) -> Result<Cursor, SourceError> {
    if cursor == saved {
        Ok(saved)
    } else {
        write_cursor(state, path, cursor)?;
        Ok(cursor)
    }
}


fn log_report(report: &Report) {
    let Report {
        malformed,
        unknown,
        oversized,
        ..
    } = *report;
    if malformed + unknown + oversized > 0 {
        tracing::warn!(malformed, unknown, oversized, "export lines skipped");
    }
    if report.truncated {
        tracing::warn!("export file truncated or rewritten, read again from the start");
    }
    if report.collapsed > 0 {
        let (collapsed, spooled) = (report.collapsed, report.spooled);
        tracing::info!(collapsed, spooled, "identical events collapsed");
    }
}


/// Logs the entry into and the exit from the dedup table-full state, with the number of polls it lasted.
pub fn log_dedup_full(notes: &mut Notes, full: bool, candidates: u64) {
    let (entered, left) = track(&mut notes.dedup_full_polls, full);
    if entered {
        tracing::warn!(candidates, "dedup table full, further distinct events are spooled uncollapsed");
    }
    if let Some(polls) = left {
        tracing::warn!(polls, "dedup table has room again");
    }
}


/// Drains the followed file; when a rotation is pending, a read failure is counted and logged instead of blocking the switch (`true` in the pair).
pub fn drain_old(
    file: &File,
    cursor: &mut Cursor,
    paths: &Paths,
    settings: &SourceSettings,
    line_limit: usize,
    rotating: bool,
) -> Result<(Report, bool), SourceError> {
    match drain(file, cursor, paths, settings, line_limit) {
        Err(SourceError::Undrained(error)) if rotating => {
            tracing::warn!(%error, "old export file could not be drained, the rotation is followed and its last lines are lost");
            Ok((
                Report {
                    stop: Stop::Eof,
                    ..Report::default()
                },
                true,
            ))
        }
        other => Ok((other?, false)),
    }
}


/// Enters or leaves a state that is logged once per change: `Some(count)` is the polls spent in it when it ends, `None` otherwise.
pub fn track(polls: &mut u64, active: bool) -> (bool, Option<u64>) {
    let entered = active && *polls == 0;
    let left = if active || *polls == 0 { None } else { Some(*polls) };
    *polls = if active { *polls + 1 } else { 0 };
    (entered, left)
}


/// Logs the entry into and the exit from the spool-full and unusable-path states, with the number of polls each lasted.
pub fn log_states(notes: &mut Notes, full: bool, unusable: bool, pending: u64, limit: u64) {
    let (full_entered, full_left) = track(&mut notes.full_polls, full);
    let (unusable_entered, unusable_left) = track(&mut notes.unusable_polls, unusable);
    if full_entered {
        tracing::warn!(pending, limit, "lane of the export full, reading paused");
    }
    if let Some(polls) = full_left {
        tracing::warn!(polls, "lane of the export has room again, reading resumes");
    }
    if unusable_entered {
        tracing::warn!("export path not usable, the open file is kept");
    }
    if let Some(polls) = unusable_left {
        tracing::warn!(polls, "export path usable again");
    }
}


pub fn no_step(_paths: &Paths) {}


/// Marks the causes a poll met as still to be told.
pub fn owe(notes: &mut Notes, losses: Losses) {
    notes
        .losses
        .iter_mut()
        .zip(loss_flags(losses))
        .for_each(|(state, met)| state.owed = state.owed || met);
}


/// Writes one record per owed cause, at most one in `FIM_BLIND_SECONDS`; a cause that is too early or finds no room stays owed, an I/O error is returned.
pub fn tell_losses(notes: &mut Notes, paths: &Paths, max_spool_bytes: u64) -> Result<(), SourceError> {
    let now = (paths.monotonic)();
    notes
        .losses
        .iter_mut()
        .zip(LOSSES)
        .filter(|(state, _)| state.owed && state.told_at.is_none_or(|told| now.saturating_sub(told) >= FIM_BLIND_SECONDS))
        .try_for_each(|(state, (action, word))| {
            let line = loss_line(action, word, &now_text(), paths.host.as_deref());
            if append_within(&paths.lock, &paths.spool, &paths.sending, max_spool_bytes, &[line])? {
                *state = LossState {
                    owed: false,
                    told_at: Some(now),
                };
            }
            Ok(())
        })
}


/// The names of a directory without `.` and `..`, one more than the bound at most; an entry that cannot be read is the error.
pub fn first_names(entries: impl Iterator<Item = Result<CString, Errno>>) -> Result<Vec<CString>, Errno> {
    entries
        .filter(|name| !matches!(name.as_deref().map(|text| text.to_bytes()), Ok(b"." | b"..")))
        .take(MAX_EXPORT_ENTRIES + 1)
        .collect()
}


/// What each name that starts with the prefix is, never followed or opened; a name that is gone is the error.
pub fn stat_named(directory: &File, names: &[CString], prefix: &[u8]) -> Result<Vec<Stat>, Errno> {
    names
        .iter()
        .filter(|name| name.as_bytes().starts_with(prefix))
        .map(|name| statat(directory, name.as_c_str(), AtFlags::SYMLINK_NOFOLLOW))
        .collect()
}


/// Whether the directory of the export file holds a rotated file, neither the drained one nor the new one, written at or after the end of the drained one.
pub fn unread_backup(export: &Path, drained: &File, followed: Cursor) -> io::Result<bool> {
    let last = fstat(drained)?;
    let known = [(last.st_dev, last.st_ino), (followed.dev, followed.ino)];
    let directory = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY)
        .open(export.parent().unwrap_or(Path::new("/")))?;
    let mut prefix = export.file_stem().unwrap_or(export.as_os_str()).as_bytes().to_vec();
    prefix.push(b'-');
    let entries = Dir::read_from(&directory)?.map(|entry| entry.map(|found| found.file_name().to_owned()));
    let names = first_names(entries)?;
    let backups = stat_named(&directory, &names, &prefix)?;
    let unread = backups.iter().any(|found| {
        let regular = FileType::from_raw_mode(found.st_mode) == FileType::RegularFile;
        regular && !known.contains(&(found.st_dev, found.st_ino)) && (found.st_mtime, found.st_mtime_nsec) >= (last.st_mtime, last.st_mtime_nsec)
    });
    Ok(names.len() > MAX_EXPORT_ENTRIES || unread)
}


/// `unread_backup`, where a directory that cannot be read counts as a possible loss.
pub fn backup_missed(export: &Path, drained: &File, followed: Cursor) -> bool {
    unread_backup(export, drained, followed).unwrap_or_else(|error| {
        tracing::warn!(%error, "export directory not listed, a rotated file may be unread");
        true
    })
}


/// One poll with the production steps.
pub fn poll(follower: &mut Follower, state: &StateDir, paths: &Paths, settings: &SourceSettings, line_limit: usize) -> Result<Report, SourceError> {
    poll_stepped(follower, state, paths, settings, line_limit, no_step)
}


/// One poll: the new identity at the export path is detected first, `step` runs, the old file is drained to its end, the possible losses are told, then the cursor is saved and the follower switches.
pub fn poll_stepped(
    follower: &mut Follower,
    state: &StateDir,
    paths: &Paths,
    settings: &SourceSettings,
    line_limit: usize,
    step: StepFn,
) -> Result<Report, SourceError> {
    let Follower { cursor, current, notes } = follower;
    let mut unusable = false;
    let before = *cursor;
    let watching = settings.fim.is_some();
    if watching {
        tell_losses(notes, paths, settings.max_spool_bytes)?;
    }
    if current.is_none() {
        *current = open_current(&paths.export, cursor)?;
        let file_missed = watching && replaced(before, *cursor);
        owe(
            notes,
            Losses {
                file_missed,
                ..Losses::default()
            },
        );
    }
    let (report, replacement) = match current.as_ref() {
        None => (
            Report {
                missing: true,
                ..Report::default()
            },
            None,
        ),
        Some(file) => {
            let (next, blocked) = rotation_candidate(&paths.export, *cursor)?;
            unusable = blocked;
            step(paths);
            let (drained, undrained) = drain_old(file, cursor, paths, settings, line_limit, next.is_some())?;
            let follow = undrained || matches!(drained.stop, Stop::Eof | Stop::Partial);
            let switch = next.filter(|_| follow);
            let lost = u64::from(switch.is_some() && drained.stop == Stop::Partial) + u64::from(undrained);
            if watching {
                let missed = switch.as_ref().is_some_and(|(_, fresh)| backup_missed(&paths.export, file, *fresh));
                let losses = Losses {
                    line_too_long: drained.too_long > 0,
                    line_unreadable: drained.unreadable + lost > 0,
                    spool_full: drained.stop == Stop::Full,
                    file_missed: drained.truncated || missed,
                    records_cut: drained.fim_cut > 0,
                };
                owe(notes, losses);
                tell_losses(notes, paths, settings.max_spool_bytes)?;
            }
            let saved = save_if_changed(state, &paths.cursor_file, *cursor, before)?;
            if let Some((_, fresh)) = &switch {
                *cursor = *fresh;
            }
            save_if_changed(state, &paths.cursor_file, *cursor, saved)?;
            (
                Report {
                    rotated: switch.is_some(),
                    malformed: drained.malformed + lost,
                    ..drained
                },
                switch.map(|(opened, _)| opened),
            )
        }
    };
    if let Some(next) = replacement {
        *current = Some(next);
    }
    log_report(&report);
    log_states(
        notes,
        report.stop == Stop::Full,
        unusable,
        lane_waiting(&paths.lock, &paths.spool, &TETRAGON_LANE, settings.max_spool_bytes)?,
        export_share(settings.max_spool_bytes),
    );
    log_dedup_full(notes, report.dedup_table_full > 0, report.dedup_table_full);
    Ok(report)
}
