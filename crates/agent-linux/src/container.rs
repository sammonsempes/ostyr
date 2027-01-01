use crate::types::ReadProcFn;
use rustix::process::Pid;
use std::io::ErrorKind;


/// The most bytes of `/proc/<pid>/cgroup` read for one event; a longer file is counted unreadable, never parsed.
pub const MAX_CGROUP_FILE_BYTES: usize = 4096;


/// Fields of a cgroup line (`<hierarchy>:<controllers>:<path>`) and the index of the path.
pub const CGROUP_FIELDS: usize = 3;


pub const CGROUP_PATH_INDEX: usize = 2;


/// Hex characters of a full container id.
pub const CONTAINER_ID_LENGTH: usize = 64;


/// Characters of the id kept, as the runtimes show it.
pub const CONTAINER_ID_SHOWN: usize = 12;


/// The cgroup file read under `/proc/<pid>`.
pub const CGROUP_FILE: &str = "cgroup";


/// The systemd scope suffix of a runtime's container cgroup.
pub const SCOPE_SUFFIX: &str = ".scope";


/// The parent segment of a bare container id under the cgroupfs driver of Docker.
pub const DOCKER_PARENT: &str = "docker";


/// The runtime of a bare Docker id.
pub const RUNTIME_DOCKER: &str = "docker";


/// The scope prefix of each runtime and the runtime it names.
pub const RUNTIME_PREFIXES: [(&str, &str); 4] = [
    ("docker-", RUNTIME_DOCKER),
    ("cri-containerd-", "containerd"),
    ("crio-", "cri-o"),
    ("libpod-", "podman"),
];


/// The container of a process: the first `CONTAINER_ID_SHOWN` characters of its id, its runtime, the whole id when the anchored kernel path vouches for it, and the name Docker gave it once looked up.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Container {
    pub id: String,
    pub runtime: &'static str,
    pub full_id: Option<String>,
    pub name: Option<String>,
}


/// What one cgroup lookup found; `Gone` is a pid that exited before the read.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Lookup {
    Found(Container),
    Absent,
    Gone,
    Unreadable,
}


/// Whether the text is a full container id: exactly 64 lower-case hex characters.
pub fn is_container_id(text: &str) -> bool {
    text.len() == CONTAINER_ID_LENGTH && text.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}


/// The container a last cgroup segment names, given its parent segment.
pub fn segment_container(segment: &str, parent: Option<&str>) -> Option<Container> {
    let scoped = RUNTIME_PREFIXES.iter().find_map(|(prefix, runtime)| {
        segment
            .strip_prefix(prefix)
            .and_then(|rest| rest.strip_suffix(SCOPE_SUFFIX))
            .filter(|id| is_container_id(id))
            .map(|id| (id, *runtime))
    });
    let bare = (is_container_id(segment) && parent == Some(DOCKER_PARENT)).then_some((segment, RUNTIME_DOCKER));
    scoped.or(bare).map(|(id, runtime)| Container {
        id: id.chars().take(CONTAINER_ID_SHOWN).collect(),
        runtime,
        full_id: Some(id.to_owned()),
        name: None,
    })
}


/// The container of one `/proc` cgroup path: only its last segment counts, so any local user can forge it and the whole id is never kept.
pub fn path_container(path: &str) -> Option<Container> {
    let mut segments = path.rsplit('/');
    let last = segments.next();
    last.and_then(|segment| segment_container(segment, segments.next()))
        .map(|found| Container { full_id: None, ..found })
}


/// The container of a whole cgroup file (one `0::<path>` line on v2, one `<n>:<controllers>:<path>` line per hierarchy on v1): the first line that parses.
pub fn parse_cgroup(bytes: &[u8]) -> Option<Container> {
    String::from_utf8_lossy(bytes)
        .lines()
        .find_map(|line| line.splitn(CGROUP_FIELDS, ':').nth(CGROUP_PATH_INDEX).and_then(path_container))
}


/// Reads and parses the cgroup of `pid`: a vanished pid is `Gone`, any other failure `Unreadable` and logged by its kind only.
pub fn lookup_container(read: ReadProcFn, pid: u32) -> Lookup {
    match i32::try_from(pid)
        .ok()
        .and_then(Pid::from_raw)
        .map(|checked| read(checked, CGROUP_FILE, MAX_CGROUP_FILE_BYTES))
    {
        None => Lookup::Unreadable,
        Some(Ok(bytes)) if bytes.len() > MAX_CGROUP_FILE_BYTES => Lookup::Unreadable,
        Some(Ok(bytes)) => parse_cgroup(&bytes).map_or(Lookup::Absent, Lookup::Found),
        Some(Err(error)) if error.kind() == ErrorKind::NotFound || error.raw_os_error() == Some(libc::ESRCH) => Lookup::Gone,
        Some(Err(error)) => {
            let kind = error.kind();
            tracing::warn!(?kind, "the cgroup of an exec'd process cannot be read");
            Lookup::Unreadable
        }
    }
}
