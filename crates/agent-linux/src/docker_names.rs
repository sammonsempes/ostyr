use crate::model::{DockerCounts, DockerNames};
use crate::suricata::owner_trusted;
use ecs_normalise::suricata::clean_identity;
use rustix::fs::{fstat, openat, FileType, Mode, OFlags};
use rustix::process::geteuid;
use serde::Deserialize;
use serde_json::value::RawValue;
use std::collections::BTreeMap;
use std::fmt::Display;
use std::fs::File;
use std::io::Read;
use std::os::fd::OwnedFd;


/// The file of a container directory that holds its name and labels.
pub const CONFIG_FILE: &str = "config.v2.json";


/// The most bytes read from one `config.v2.json`; a larger file leaves the names empty.
pub const MAX_CONFIG_BYTES: u64 = 1_048_576;


/// The most labels a container may carry before its service name is left unread.
pub const MAX_LABELS: usize = 256;


/// The most bytes of a container name or service name.
pub const MAX_NAME_BYTES: usize = 253;


/// The most characters of a kept name.
pub const MAX_NAME_CHARS: usize = 64;


/// Rounds between two reads of a container's names.
pub const NAME_REFRESH_ROUNDS: u32 = 30;


/// The label the Compose tool writes the service name to.
pub const SERVICE_LABEL: &str = "com.docker.compose.service";


pub const CONFIG_FLAGS: OFlags = OFlags::RDONLY.union(OFlags::NOFOLLOW).union(OFlags::NONBLOCK).union(OFlags::CLOEXEC);


/// Why a container's names stayed empty.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NamesFault {
    Unreadable,
    TooBig,
    BadJson,
    Mismatch,
}


/// The three keys read from `config.v2.json`; `Env` and every other key are skipped without being built.
#[derive(Debug, Deserialize)]
pub struct ConfigFile<'text> {
    #[serde(rename = "ID")]
    pub id: Option<String>,
    #[serde(rename = "Name")]
    pub name: Option<String>,
    #[serde(rename = "Config", borrow)]
    pub config: Option<&'text RawValue>,
}


/// The `Config` object: only its labels, kept as raw text.
#[derive(Debug, Deserialize)]
pub struct ConfigBody<'text> {
    #[serde(rename = "Labels", borrow)]
    pub labels: Option<&'text RawValue>,
}


/// The state of the key counter: nesting depth, whether a string is open and escaped, and the keys of the top object.
#[derive(Clone, Copy, Debug, Default)]
pub struct KeyScan {
    pub depth: u32,
    pub in_string: bool,
    pub escaped: bool,
    pub keys: usize,
}


/// A fault kept as a word: the counters never hold a path or a value.
pub fn fault_counts(fault: NamesFault) -> DockerCounts {
    match fault {
        NamesFault::Unreadable => DockerCounts {
            names_unreadable: 1,
            ..DockerCounts::default()
        },
        NamesFault::TooBig => DockerCounts {
            names_too_big: 1,
            ..DockerCounts::default()
        },
        NamesFault::BadJson => DockerCounts {
            names_bad_json: 1,
            ..DockerCounts::default()
        },
        NamesFault::Mismatch => DockerCounts {
            names_mismatch: 1,
            ..DockerCounts::default()
        },
    }
}


/// A refusal to read, logged by its text only (an errno or an I/O kind, never a path).
pub fn unreadable<Cause: Display>(cause: Cause) -> NamesFault {
    tracing::debug!(%cause, "docker config not read");
    NamesFault::Unreadable
}


/// A parse failure kept as a word; the category (never the text, which can repeat the file) is logged.
pub fn parse_failed(error: &serde_json::Error) -> NamesFault {
    let category = error.classify();
    tracing::debug!(?category, "docker config not parsed");
    NamesFault::BadJson
}


/// Judges the opened file: a regular file of root or the agent (the rule of the directory and log judges), one link, on the device of its directory, within the byte cap.
pub fn config_judged(mode: u32, owners: (u32, u32), links: u64, devices: (u64, u64), size: u64) -> Result<(), NamesFault> {
    if FileType::from_raw_mode(mode) != FileType::RegularFile || !owner_trusted(owners.0, owners.1) || links != 1 || devices.0 != devices.1 {
        Err(NamesFault::Unreadable)
    } else if size > MAX_CONFIG_BYTES {
        Err(NamesFault::TooBig)
    } else {
        Ok(())
    }
}


/// Opens `config.v2.json` below the held container directory and judges the handle itself.
pub fn open_config(directory: &OwnedFd) -> Result<File, NamesFault> {
    let handle = openat(directory, CONFIG_FILE, CONFIG_FLAGS, Mode::empty()).map_err(unreadable)?;
    let found = fstat(&handle).map_err(unreadable)?;
    let parent = fstat(directory).map_err(unreadable)?;
    let size = u64::try_from(found.st_size).unwrap_or(u64::MAX);
    config_judged(
        found.st_mode,
        (found.st_uid, geteuid().as_raw()),
        found.st_nlink,
        (found.st_dev, parent.st_dev),
        size,
    )?;
    Ok(File::from(handle))
}


/// At most `max` bytes of the reader; one byte more is asked for so a longer stream is told apart, and nothing past it is read.
pub fn read_bounded<Source: Read>(source: Source, max: u64) -> Result<Vec<u8>, NamesFault> {
    let mut bytes = Vec::new();
    source.take(max + 1).read_to_end(&mut bytes).map_err(unreadable)?;
    if bytes.len() as u64 > max {
        Err(NamesFault::TooBig)
    } else {
        Ok(bytes)
    }
}


/// One byte of a JSON text through the counter; the text is valid JSON already, so a colon at depth one outside a string follows a key.
pub fn scan_step(state: KeyScan, byte: u8) -> KeyScan {
    if state.in_string {
        KeyScan {
            in_string: state.escaped || byte != b'"',
            escaped: !state.escaped && byte == b'\\',
            ..state
        }
    } else {
        match byte {
            b'"' => KeyScan { in_string: true, ..state },
            b'{' | b'[' => KeyScan {
                depth: state.depth.saturating_add(1),
                ..state
            },
            b'}' | b']' => KeyScan {
                depth: state.depth.saturating_sub(1),
                ..state
            },
            b':' if state.depth == 1 => KeyScan {
                keys: state.keys + 1,
                ..state
            },
            _ => state,
        }
    }
}


/// The keys of a JSON object, counted without building anything.
pub fn count_keys(text: &str) -> usize {
    text.bytes().fold(KeyScan::default(), scan_step).keys
}


/// A name kept as is, or refused (and counted) when it is too long or the identity cleaning would change it; empty is no name.
pub fn label_of(text: Option<&str>) -> (Option<String>, u64) {
    match text.filter(|found| !found.is_empty()) {
        None => (None, 0),
        Some(found) if found.len() <= MAX_NAME_BYTES && found.chars().count() <= MAX_NAME_CHARS && clean_identity(found) == found => {
            (Some(found.to_owned()), 0)
        }
        Some(_) => (None, 1),
    }
}


/// A name an operator may write in the settings: the grammar of a Docker name, at most the length a kept name has.
pub fn is_docker_name(name: &str) -> bool {
    name.len() <= MAX_NAME_CHARS
        && name.bytes().next().is_some_and(|first| first.is_ascii_alphanumeric())
        && name.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
}


/// The service label of a labels object, its counts and whether it is known (a service, or no such label at all): counted first, read only when at most `MAX_LABELS` keys, and only the Compose key, as a string.
pub fn service_of(labels: &RawValue) -> (Option<String>, DockerCounts, bool) {
    if count_keys(labels.get()) > MAX_LABELS {
        (
            None,
            DockerCounts {
                names_too_many_labels: 1,
                ..DockerCounts::default()
            },
            false,
        )
    } else {
        match serde_json::from_str::<BTreeMap<String, Box<RawValue>>>(labels.get()) {
            Ok(map) => {
                let text = map.get(SERVICE_LABEL).and_then(|raw| serde_json::from_str::<String>(raw.get()).ok());
                let (kept, refused) = label_of(text.as_deref());
                let known = kept.is_some() || !map.contains_key(SERVICE_LABEL);
                (
                    kept,
                    DockerCounts {
                        names_refused: refused + u64::from(map.contains_key(SERVICE_LABEL) && text.is_none()),
                        ..DockerCounts::default()
                    },
                    known,
                )
            }
            Err(error) => (None, fault_counts(parse_failed(&error)), false),
        }
    }
}


/// The names of one configuration file's bytes of the container `id`; a file without its `Config` object does not say whether there is a service.
pub fn parse_names(bytes: &[u8], id: &str) -> Result<(DockerNames, DockerCounts), NamesFault> {
    let text = std::str::from_utf8(bytes).map_err(|_| NamesFault::BadJson)?;
    let file: ConfigFile = serde_json::from_str(text).map_err(|error| parse_failed(&error))?;
    if file.id.as_deref() != Some(id) {
        Err(NamesFault::Mismatch)
    } else {
        let (container, refused) = label_of(file.name.as_deref().map(|name| name.strip_prefix('/').unwrap_or(name)));
        let (service, found, known) = file.config.map_or_else(
            || (None, DockerCounts::default(), false),
            |config| match serde_json::from_str::<ConfigBody>(config.get()) {
                Ok(body) => body.labels.map_or_else(|| (None, DockerCounts::default(), true), service_of),
                Err(error) => (None, fault_counts(parse_failed(&error)), false),
            },
        );
        let whole = known && container.is_some();
        Ok((
            DockerNames {
                container,
                service,
                whole,
                age: 0,
            },
            DockerCounts {
                names_refused: found.names_refused + refused,
                ..found
            },
        ))
    }
}


/// Reads and parses the names of one container from its held directory; any fault leaves them empty and is counted by its word.
pub fn read_names(directory: &OwnedFd, id: &str) -> (DockerNames, DockerCounts) {
    match open_config(directory)
        .and_then(|file| read_bounded(file, MAX_CONFIG_BYTES))
        .and_then(|bytes| parse_names(&bytes, id))
    {
        Ok(read) => read,
        Err(fault) => (DockerNames::default(), fault_counts(fault)),
    }
}


/// The names for the next round: kept while young, read again every `NAME_REFRESH_ROUNDS` rounds.
pub fn next_names(directory: &OwnedFd, id: &str, prior: DockerNames) -> (DockerNames, DockerCounts) {
    let age = prior.age.saturating_add(1);
    if age >= NAME_REFRESH_ROUNDS {
        read_names(directory, id)
    } else {
        (DockerNames { age, ..prior }, DockerCounts::default())
    }
}
