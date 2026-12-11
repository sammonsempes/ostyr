use crate::error::PrivilegeError;
use std::fs::File;
use std::io::Read;
use std::path::Path;


pub const STATUS_FILE: &str = "/proc/self/status";


pub const MAX_STATUS_BYTES: u64 = 65_536;


pub const UID_FIELDS: usize = 4;


pub const HEX_RADIX: u32 = 16;


pub const ID_POSITIONS: [&str; UID_FIELDS] = ["real", "effective", "saved", "filesystem"];


pub const SUPPLEMENTARY: &str = "supplementary";


/// The four user ids and four group ids (real, effective, saved, file system), the supplementary groups and the three capability sets of the process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Privilege {
    pub uids: [u32; UID_FIELDS],
    pub gids: [u32; UID_FIELDS],
    pub groups: Vec<u32>,
    pub effective: u64,
    pub permitted: u64,
    pub ambient: u64,
}


/// The value of the `name:` line of a status file.
pub fn field_of<'a>(text: &'a str, name: &str) -> Option<&'a str> {
    text.lines()
        .find_map(|line| line.strip_prefix(name).and_then(|rest| rest.strip_prefix(':')))
        .map(str::trim)
}


pub fn ids_of(text: &str, name: &'static str) -> Result<[u32; UID_FIELDS], PrivilegeError> {
    let parsed = field_of(text, name)
        .map(|value| value.split_whitespace().map(str::parse::<u32>).collect::<Result<Vec<_>, _>>())
        .and_then(Result::ok)
        .and_then(|ids| <[u32; UID_FIELDS]>::try_from(ids).ok());
    parsed.ok_or(PrivilegeError::Malformed { field: name })
}


pub fn uids_of(text: &str) -> Result<[u32; UID_FIELDS], PrivilegeError> {
    ids_of(text, "Uid")
}


/// The supplementary groups: an empty line is no group, a missing or malformed line is refused.
pub fn groups_of(text: &str) -> Result<Vec<u32>, PrivilegeError> {
    field_of(text, "Groups")
        .and_then(|value| value.split_whitespace().map(str::parse::<u32>).collect::<Result<Vec<_>, _>>().ok())
        .ok_or(PrivilegeError::Malformed { field: "Groups" })
}


pub fn set_of(text: &str, name: &'static str) -> Result<u64, PrivilegeError> {
    field_of(text, name)
        .and_then(|value| u64::from_str_radix(value, HEX_RADIX).ok())
        .ok_or(PrivilegeError::Malformed { field: name })
}


pub fn parse_status(text: &str) -> Result<Privilege, PrivilegeError> {
    Ok(Privilege {
        uids: uids_of(text)?,
        gids: ids_of(text, "Gid")?,
        groups: groups_of(text)?,
        effective: set_of(text, "CapEff")?,
        permitted: set_of(text, "CapPrm")?,
        ambient: set_of(text, "CapAmb")?,
    })
}


/// The name of the first group id that is 0.
pub fn root_group_position(privilege: &Privilege) -> Option<&'static str> {
    ID_POSITIONS
        .iter()
        .zip(privilege.gids.iter())
        .find(|(_, gid)| **gid == 0)
        .map(|(position, _)| *position)
}


/// Refuses any user id or group id 0, the supplementary groups included, and any non-empty effective, permitted or ambient capability set.
pub fn check_privilege(privilege: &Privilege) -> Result<(), PrivilegeError> {
    if privilege.uids.contains(&0) {
        Err(PrivilegeError::Root)
    } else if let Some(position) = root_group_position(privilege) {
        Err(PrivilegeError::RootGroup { position })
    } else if privilege.groups.contains(&0) {
        Err(PrivilegeError::RootGroup { position: SUPPLEMENTARY })
    } else if privilege.effective != 0 {
        Err(PrivilegeError::Capabilities { set: "effective" })
    } else if privilege.permitted != 0 {
        Err(PrivilegeError::Capabilities { set: "permitted" })
    } else if privilege.ambient != 0 {
        Err(PrivilegeError::Capabilities { set: "ambient" })
    } else {
        Ok(())
    }
}


/// The status file read through at most `MAX_STATUS_BYTES`, parsed.
pub fn read_privilege_from(path: &Path) -> Result<Privilege, PrivilegeError> {
    let mut text = String::new();
    File::open(path)
        .and_then(|file| file.take(MAX_STATUS_BYTES).read_to_string(&mut text))
        .map_err(PrivilegeError::Unreadable)?;
    parse_status(&text)
}


pub fn read_privilege() -> Result<Privilege, PrivilegeError> {
    read_privilege_from(Path::new(STATUS_FILE))
}


/// The start check: this process, read now, holds no root id and no capability.
pub fn require_unprivileged() -> Result<(), PrivilegeError> {
    check_privilege(&read_privilege()?)
}
