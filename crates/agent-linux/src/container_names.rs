use crate::cgroup::CGROUP_CACHE_ENTRIES;
use crate::container::{Container, Lookup, RUNTIME_DOCKER};
use crate::docker_logs::{judge_dir, DIR_FLAGS};
use crate::docker_names::read_names;
use crate::model::DockerCounts;
use rustix::fs::{fstat, open, Mode};
use rustix::process::geteuid;
use std::collections::{BTreeMap, BTreeSet};
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};


/// Seconds a name that was read is used before it is read again.
pub const CONTAINER_NAME_REFRESH_SECONDS: u64 = 300;


/// Seconds a failed read is remembered before the next attempt.
pub const CONTAINER_NAME_RETRY_SECONDS: u64 = 10;


/// The most containers whose name is read in one drain; a refused directory spends one too.
pub const MAX_CONTAINER_NAME_READS: usize = 32;


pub const NAME_DIR_UNREADABLE: &str = "dir_unreadable";


pub const NAME_DIR_REFUSED: &str = "dir_refused";


pub const NAME_UNREADABLE: &str = "unreadable";


pub const NAME_TOO_BIG: &str = "too_big";


pub const NAME_BAD_JSON: &str = "bad_json";


pub const NAME_MISMATCH: &str = "mismatch";


pub const NAME_REFUSED: &str = "refused";


pub const NAME_UNNAMED: &str = "unnamed";


pub const NAME_OVER_BUDGET: &str = "over_budget";


pub const NAME_UNVERIFIED: &str = "unverified";


/// What the last read of one container gave (none when it failed) and its monotonic second.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NameEntry {
    pub name: Option<String>,
    pub read_at: u64,
}


/// The names by full container id, and the containers directory they were read from.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ContainerNames {
    pub containers_dir: PathBuf,
    pub entries: BTreeMap<String, NameEntry>,
}


/// What the reads of one drain gave: one result per container read, and the counts by cause.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct NameReads {
    pub results: Vec<(String, Option<String>)>,
    pub faults: BTreeMap<&'static str, u64>,
}


/// The Docker container of a lookup, if it is one.
pub fn docker_container(lookup: &Lookup) -> Option<&Container> {
    match lookup {
        Lookup::Found(container) if container.runtime == RUNTIME_DOCKER => Some(container),
        Lookup::Found(_) | Lookup::Absent | Lookup::Gone | Lookup::Unreadable => None,
    }
}


/// Whether an entry still answers at `now`: a name for the refresh period, a failure for the retry period.
pub fn entry_fresh(entry: &NameEntry, now: u64) -> bool {
    let period = if entry.name.is_some() {
        CONTAINER_NAME_REFRESH_SECONDS
    } else {
        CONTAINER_NAME_RETRY_SECONDS
    };
    now.saturating_sub(entry.read_at) < period
}


/// The one word of a read that gave no name: the first cause that applies.
pub fn fault_word(counts: &DockerCounts) -> &'static str {
    [
        (counts.names_unreadable, NAME_UNREADABLE),
        (counts.names_too_big, NAME_TOO_BIG),
        (counts.names_mismatch, NAME_MISMATCH),
        (counts.names_refused, NAME_REFUSED),
        (counts.names_bad_json, NAME_BAD_JSON),
    ]
    .into_iter()
    .find(|(count, _)| *count > 0)
    .map_or(NAME_UNNAMED, |(_, word)| word)
}


/// Opens the containers directory without following a symlink, with its device.
pub fn open_containers(path: &Path) -> Result<(OwnedFd, u64), &'static str> {
    open(path, DIR_FLAGS, Mode::empty())
        .and_then(|handle| fstat(&handle).map(|found| (handle, found.st_dev)))
        .map_err(|_| NAME_DIR_UNREADABLE)
}


/// Reads the name of one container through its judged directory, or gives the word of the refusal.
pub fn read_name(parent: &OwnedFd, device: u64, id: &str) -> Result<String, &'static str> {
    let (directory, _) = judge_dir(parent, device, geteuid().as_raw(), id).ok_or(NAME_DIR_REFUSED)?;
    let (names, counts) = read_names(&directory, id);
    names.container.ok_or_else(|| fault_word(&counts))
}


/// Reads the containers that are due, at most `MAX_CONTAINER_NAME_READS`; an unreadable containers directory is one fault and fails them all, and nothing is opened when none is due.
pub fn read_due(containers_dir: &Path, due: &[&str]) -> NameReads {
    if due.is_empty() {
        NameReads::default()
    } else {
        match open_containers(containers_dir) {
            Ok((parent, device)) => {
                let mut faults = BTreeMap::new();
                let results = due
                    .iter()
                    .take(MAX_CONTAINER_NAME_READS)
                    .map(|id| {
                        let name = read_name(&parent, device, id)
                            .inspect_err(|word| *faults.entry(*word).or_insert(0) += 1)
                            .ok();
                        ((*id).to_owned(), name)
                    })
                    .collect();
                let over = due.len().saturating_sub(MAX_CONTAINER_NAME_READS) as u64;
                if over > 0 {
                    faults.insert(NAME_OVER_BUDGET, over);
                }
                NameReads { results, faults }
            }
            Err(word) => NameReads {
                results: due.iter().map(|id| ((*id).to_owned(), None)).collect(),
                faults: BTreeMap::from([(word, 1)]),
            },
        }
    }
}


/// Remembers one read, evicting the entry read the longest ago at the bound.
pub fn remember_name(entries: BTreeMap<String, NameEntry>, id: String, entry: NameEntry) -> BTreeMap<String, NameEntry> {
    let mut current = entries;
    if current.len() >= CGROUP_CACHE_ENTRIES && !current.contains_key(&id) {
        let oldest = current.iter().min_by_key(|(_, held)| held.read_at).map(|(key, _)| key.clone());
        oldest.iter().for_each(|key| {
            current.remove(key);
        });
    }
    current.insert(id, entry);
    current
}


/// The lookup with the name known for its container; anything but a Docker container with a whole id is unchanged.
pub fn labelled_by(known: &BTreeMap<String, String>, lookup: Lookup) -> Lookup {
    docker_container(&lookup)
        .and_then(|container| {
            container.full_id.as_ref().and_then(|id| known.get(id)).map(|name| {
                Lookup::Found(Container {
                    name: Some(name.clone()),
                    ..container.clone()
                })
            })
        })
        .unwrap_or(lookup)
}


/// Gives every Docker container of a drain that the kernel path vouches for the name Docker gave it, from the cache or a bounded read; a container found through `/proc` is counted and never looked up, and no fault reaches the caller but as a count.
pub fn name_containers(
    cache: ContainerNames,
    containers_dir: &Path,
    lookups: Vec<Lookup>,
    now: u64,
) -> (ContainerNames, Vec<Lookup>, BTreeMap<&'static str, u64>) {
    let entries = if cache.containers_dir == containers_dir {
        cache.entries
    } else {
        BTreeMap::new()
    };
    let docker: Vec<&Container> = lookups.iter().filter_map(docker_container).collect();
    let mut seen = BTreeSet::new();
    let wanted: Vec<&str> = docker
        .iter()
        .filter_map(|container| container.full_id.as_deref())
        .filter(|id| seen.insert(*id))
        .collect();
    let (held, due): (Vec<&str>, Vec<&str>) = wanted
        .into_iter()
        .partition(|id| entries.get(*id).is_some_and(|entry| entry_fresh(entry, now)));
    let NameReads { results, mut faults } = read_due(containers_dir, &due);
    let unverified = docker.iter().filter(|container| container.full_id.is_none()).count() as u64;
    if unverified > 0 {
        faults.insert(NAME_UNVERIFIED, unverified);
    }
    let known: BTreeMap<String, String> = held
        .into_iter()
        .filter_map(|id| entries.get(id).and_then(|entry| entry.name.clone()).map(|name| (id.to_owned(), name)))
        .chain(results.iter().filter_map(|(id, name)| name.clone().map(|kept| (id.clone(), kept))))
        .collect();
    let remembered = results
        .into_iter()
        .fold(entries, |kept, (id, name)| remember_name(kept, id, NameEntry { name, read_at: now }));
    let labelled = lookups.into_iter().map(|lookup| labelled_by(&known, lookup)).collect();
    (
        ContainerNames {
            containers_dir: containers_dir.to_path_buf(),
            entries: remembered,
        },
        labelled,
        faults,
    )
}
