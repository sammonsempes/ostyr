//! Type aliases of the host crate.


use crate::btf::{TaskStruct, MEMBER_WORDS};
#[cfg(target_os = "linux")]
use crate::object::Meta;
use crate::record::DecodeError;
#[cfg(target_os = "linux")]
use rustix::fs::OFlags;
#[cfg(target_os = "linux")]
use rustix::io::Errno;
#[cfg(target_os = "linux")]
use std::ffi::OsStr;
#[cfg(target_os = "linux")]
use std::os::fd::{BorrowedFd, OwnedFd};


pub type OpenFdinfo = fn(&str) -> std::io::Result<Box<dyn std::io::Read>>;


/// The words of a decoy key.
pub const DECOY_KEY_WORDS: usize = 4;


/// The key of the kernel's decoy map: `[device, inode low, inode high, 0]`, every word written on both sides.
pub type DecoyKey = [u32; DECOY_KEY_WORDS];


pub type DecodeFn<Item> = fn(&[u8]) -> Result<Item, DecodeError>;


pub type TimeFn<Item> = fn(&Item) -> u64;


pub type UidFn<Item> = fn(&Item) -> u32;


pub type Walked = (usize, Option<(usize, TaskStruct)>);


pub type Member = [u32; MEMBER_WORDS];


pub type Resolved = (u32, usize);


pub type Located = (Member, TaskStruct, u32);


#[derive(Clone, Copy, Debug)]
pub struct Lookup<'a> {
    pub types: &'a [u8],
    pub strings: &'a [u8],
    pub index: &'a [usize],
}


pub type ExtraType<'a> = (u32, u32, &'a [u32]);


#[cfg(target_os = "linux")]
pub type Opened = (OwnedFd, Meta);


#[cfg(target_os = "linux")]
pub type OpenFn = fn(BorrowedFd<'_>, &OsStr, OFlags) -> Result<Opened, Errno>;


#[cfg(target_os = "linux")]
pub type StatfsFn = fn(BorrowedFd<'_>) -> Result<i64, Errno>;


#[cfg(target_os = "linux")]
/// Opens the mountinfo of this process as a buffered reader.
pub type MountinfoFn = fn() -> std::io::Result<Box<dyn std::io::BufRead>>;


#[cfg(target_os = "linux")]
pub type ReadFn = fn(&str, u64) -> std::io::Result<Vec<u8>>;


#[cfg(target_os = "linux")]
pub type StatFn = fn(BorrowedFd<'_>, &OsStr) -> Result<Meta, Errno>;


/// The type section walked once: where each wanted struct body sits.
#[derive(Clone, Debug)]
pub struct Parsed<'a> {
    pub types: &'a [u8],
    pub strings: &'a [u8],
    pub index: Vec<usize>,
    pub found: Vec<Option<TaskStruct>>,
    pub duplicated: Vec<bool>,
}


/// What type a member must resolve to.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Rule {
    Int(u32),
    Pointer,
    Struct(&'static str),
}
