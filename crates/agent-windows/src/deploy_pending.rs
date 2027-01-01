//! The files Windows still has to move or delete at the next restart: the sign that an MSI over an open program breaks it then.

use crate::deploy::{failed, Run};
use crate::deploy_marker::Marker;
use crate::deploy_slot::{note, DeployEnd, DeployEnv};
use crate::deploy_words::{NOTE_PENDING, NOTE_PENDING_BEFORE, WORD_REPAIR_AFTER_RESTART, WORD_UNREADABLE};
use crate::desktop_unit::READ_DEADLINE_SECONDS;
use crate::types::{PendingTexts, RegistryFn};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use sys_windows::types::{RegistrySnapshot, RegistryValue, SysmonReadError};
use tracing::warn;


/// The key that holds both lists; only administrators write it.
pub const SESSION_MANAGER_KEY: &str = r"SYSTEM\CurrentControlSet\Control\Session Manager";


pub const PENDING_VALUES: [&str; 2] = ["PendingFileRenameOperations", "PendingFileRenameOperations2"];


/// The installer types whose new entries mean a broken program; a 7-Zip `exe` leaves entries and works.
pub const PENDING_TYPES: [&str; 3] = ["burn", "msi", "wix"];


/// Reads of the list before it is taken as unreadable, one `pause` apart.
pub const PENDING_READS: usize = 3;


/// Where an entry breaks nothing, after the drive letter: the working files of Windows Installer and of the installers.
pub const IGNORED_PLACES: [&str; 3] = [r":\config.msi\", r":\windows\temp\", r":\windows\systemtemp\"];


const MULTI_TEXT_KIND: u32 = 7;


const UNIT_BYTES: usize = 2;


/// What a refused entry that is not a value is called; every other refused one could be a list.
pub const REFUSED_SUBKEY: &str = "registry subkey name";


const REPEAT_MARK: char = '*';


const REPLACE_MARK: char = '!';


const NT_PREFIX: &str = r"\??\";


/// The reader off Windows, where there is no registry.
pub fn missing_registry_read(_subkey: &str, _deadline: Duration) -> Result<RegistrySnapshot, SysmonReadError> {
    Err(SysmonReadError::NotFound { what: "registry key" })
}


/// The production reader.
#[cfg(windows)]
pub fn registry_reader() -> RegistryFn {
    Arc::new(sys_windows::sysmon_native::read_registry_key)
}


#[cfg(not(windows))]
pub fn registry_reader() -> RegistryFn {
    Arc::new(missing_registry_read)
}


/// The texts of one list cut at each NUL, sources and targets alike, the empty ones dropped; none when it is not a whole list.
fn value_texts(value: &RegistryValue) -> Option<PendingTexts> {
    let (units, rest) = value.data.as_chunks::<UNIT_BYTES>();
    (value.kind == MULTI_TEXT_KIND && rest.is_empty()).then(|| {
        let wide: Vec<u16> = units.iter().map(|unit| u16::from_le_bytes(*unit)).collect();
        wide.split(|unit| *unit == 0)
            .filter(|text| !text.is_empty())
            .map(<[u16]>::to_vec)
            .collect()
    })
}


/// Every text of both lists; an absent list is empty, a refused value name or a malformed list makes the whole unreadable.
pub fn pending_texts(snapshot: &RegistrySnapshot) -> Option<PendingTexts> {
    let whole = snapshot.refused.iter().all(|entry| entry.what == REFUSED_SUBKEY);
    let lists: Option<Vec<PendingTexts>> = snapshot
        .values
        .iter()
        .filter(|value| PENDING_VALUES.iter().any(|name| name.eq_ignore_ascii_case(&value.name)))
        .map(value_texts)
        .collect();
    lists.filter(|_| whole).map(|read| read.concat())
}


/// `*<digits>`, then `!`, each optional, may stand before the path.
fn without_marks(text: &str) -> &str {
    let bare = text
        .strip_prefix(REPEAT_MARK)
        .map(|rest| (rest, rest.trim_start_matches(|character: char| character.is_ascii_digit())))
        .filter(|(rest, path)| path.len() < rest.len())
        .map_or(text, |(_rest, path)| path);
    bare.strip_prefix(REPLACE_MARK).unwrap_or(bare)
}


/// Only a path that begins with an ignored place on a drive; any other form counts.
pub fn is_ignored(units: &[u16]) -> bool {
    let text = String::from_utf16_lossy(units);
    without_marks(&text)
        .strip_prefix(NT_PREFIX)
        .and_then(|path| path.strip_prefix(|drive: char| drive.is_ascii_alphabetic()))
        .is_some_and(|path| {
            IGNORED_PLACES
                .iter()
                .any(|place| path.get(..place.len()).is_some_and(|start| start.eq_ignore_ascii_case(place)))
        })
}


/// How many entries of `after` are not in `before` and count, each text as many times as it appears.
pub fn counted_entries(before: &[Vec<u16>], after: &[Vec<u16>]) -> usize {
    let mut known: HashMap<&[u16], usize> = HashMap::new();
    before.iter().for_each(|text| *known.entry(text.as_slice()).or_default() += 1);
    after
        .iter()
        .filter(|text| {
            let left = known.entry(text.as_slice()).or_default();
            let is_new = *left == 0;
            *left = left.saturating_sub(1);
            is_new && !is_ignored(text)
        })
        .count()
}


/// Both lists as they are now, tried `PENDING_READS` times; none when they cannot be read whole.
pub fn read_pending(env: &DeployEnv) -> Option<PendingTexts> {
    (0..PENDING_READS).find_map(|attempt| {
        if attempt > 0 {
            (env.pause)();
        }
        (env.registry)(SESSION_MANAGER_KEY, Duration::from_secs(READ_DEADLINE_SECONDS))
            .inspect_err(|error| warn!(%error, "the files pending at restart cannot be read"))
            .ok()
            .and_then(|snapshot| pending_texts(&snapshot))
    })
}


/// The list an install is compared with: empty for a marked package, whose earlier entries still count; read now for the types that break; none for the others.
pub fn known_before(run: &Run<'_>, installer_type: &str) -> Option<PendingTexts> {
    let marked = run.trail.marker.get() == Marker::Found;
    let read = || {
        read_pending(run.env).unwrap_or_else(|| {
            note(run.trail, format!("{NOTE_PENDING_BEFORE}={WORD_UNREADABLE}"));
            PendingTexts::new()
        })
    };
    if marked {
        Some(PendingTexts::new())
    } else {
        PENDING_TYPES.contains(&installer_type).then(read)
    }
}


/// After the install: one entry that counts, or a list that cannot be read, and the program waits for a restart and a repair.
pub fn judge_pending(run: &Run<'_>, known: Option<&PendingTexts>) -> Result<(), DeployEnd> {
    known.map_or(Ok(()), |before| {
        let waiting = read_pending(run.env).map(|after| counted_entries(before, &after));
        if waiting == Some(0) {
            Ok(())
        } else {
            let said = waiting.map_or_else(|| WORD_UNREADABLE.to_owned(), |count| count.to_string());
            note(run.trail, format!("{NOTE_PENDING}={said}"));
            Err(failed(WORD_REPAIR_AFTER_RESTART))
        }
    })
}
