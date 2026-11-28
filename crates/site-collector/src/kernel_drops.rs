//! Datagrams the kernel dropped for the listener's own socket: the `drops` column of `/proc/net/udp` and `/proc/net/udp6`, matched by inode.


use crate::error::DropsUnavailable;
use crate::serve::error_chain;
use crate::serve_model::{KernelMark, SocketDrops, DROPS_COLUMN, INODE_COLUMN, MAX_TABLE_BYTES, UDP6_TABLE, UDP_TABLE};
use crate::types::{DropsFn, InodeFn};
use std::fs::File;
use std::io::{self, Read};
use std::net::UdpSocket;
use std::path::Path;
use tracing::{info, warn};


pub fn socket_inode(socket: &UdpSocket) -> io::Result<u64> {
    rustix::fs::fstat(socket).map(|stat| stat.st_ino).map_err(io::Error::from)
}


/// The drops count of the row holding `inode`; a row whose count is not a number is a named error, never a zero.
pub fn parse_drops(text: &str, inode: u64) -> Result<Option<u64>, DropsUnavailable> {
    text.lines()
        .skip(1)
        .map(|line| line.split_whitespace().collect::<Vec<_>>())
        .find(|fields| fields.get(INODE_COLUMN).and_then(|word| word.parse::<u64>().ok()) == Some(inode))
        .and_then(|fields| fields.get(DROPS_COLUMN).copied())
        .map(|word| word.parse::<u64>().map_err(DropsUnavailable::Malformed))
        .transpose()
}


pub fn read_table(path: &Path, inode: u64) -> Result<Option<u64>, DropsUnavailable> {
    let mut text = String::new();
    File::open(path)
        .and_then(|file| file.take(MAX_TABLE_BYTES).read_to_string(&mut text))
        .map_err(DropsUnavailable::Table)?;
    parse_drops(&text, inode)
}


/// The drops of the socket with this inode in the first table that lists it; a table that cannot be read explains a socket not found.
pub fn drops_in_tables(inode: u64, tables: &[&Path]) -> Result<SocketDrops, DropsUnavailable> {
    let reads = tables.iter().map(|table| read_table(table, inode)).collect::<Vec<_>>();
    let found = reads.iter().find_map(|read| read.as_ref().ok().copied().flatten());
    match found {
        Some(drops) => Ok(SocketDrops { inode, drops }),
        None => Err(reads.into_iter().find_map(Result::err).unwrap_or(DropsUnavailable::NotListed)),
    }
}


pub fn read_socket_drops(socket: &UdpSocket, inode_of: InodeFn, tables: &[&Path]) -> Result<SocketDrops, DropsUnavailable> {
    let inode = inode_of(socket).map_err(DropsUnavailable::Inode)?;
    drops_in_tables(inode, tables)
}


pub fn socket_drops(socket: &UdpSocket) -> Result<SocketDrops, DropsUnavailable> {
    read_socket_drops(socket, socket_inode, &[Path::new(UDP_TABLE), Path::new(UDP6_TABLE)])
}


/// The mark the first pass compares with: a socket this process bound starts at 0, so drops since the bind are named by the first pass.
pub fn start_mark(listen: &str, socket: &UdpSocket, read: DropsFn) -> KernelMark {
    match read(socket) {
        Ok(counted) => KernelMark::Counted(SocketDrops {
            inode: counted.inode,
            drops: 0,
        }),
        Err(failure) => {
            let reason = error_chain(&failure);
            warn!(listen, reason, "per-socket kernel drop reporting is unavailable");
            KernelMark::Unavailable
        }
    }
}


/// Datagrams lost since the previous mark: a socket bound after it (another inode) counts from 0 like the first one.
pub fn kernel_lost(previous: KernelMark, current: &Result<SocketDrops, DropsUnavailable>) -> u64 {
    match (previous, current) {
        (KernelMark::Counted(before), Ok(now)) if now.inode == before.inode => now.drops.saturating_sub(before.drops),
        (KernelMark::Counted(_), Ok(now)) => now.drops,
        _ => 0,
    }
}


/// A rise of the listener socket's own drop counter since the last pass is datagrams the kernel lost before this process saw them.
pub fn log_kernel_drops(listen: &str, previous: KernelMark, current: &Result<SocketDrops, DropsUnavailable>) -> KernelMark {
    let lost = kernel_lost(previous, current);
    match (previous, current) {
        (KernelMark::Counted(_), Ok(now)) => {
            if lost > 0 {
                warn!(listen, lost, "the kernel dropped datagrams of this listener");
            }
            KernelMark::Counted(*now)
        }
        (KernelMark::Unavailable, Ok(now)) => {
            info!(listen, "per-socket kernel drop reporting is available again");
            KernelMark::Counted(*now)
        }
        (KernelMark::Unavailable, Err(_)) => KernelMark::Unavailable,
        (KernelMark::Counted(_), Err(failure)) => {
            let reason = error_chain(failure);
            warn!(listen, reason, "per-socket kernel drop reporting stopped: kernel loss is not named");
            KernelMark::Unavailable
        }
    }
}
