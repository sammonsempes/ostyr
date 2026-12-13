#[cfg(target_os = "linux")]
use rustix::fs::OFlags;
#[cfg(target_os = "linux")]
use rustix::io::Errno;
#[cfg(target_os = "linux")]
use std::fs::{File, Metadata};
#[cfg(target_os = "linux")]
use std::io;
#[cfg(target_os = "linux")]
use std::os::fd::{BorrowedFd, OwnedFd};


#[cfg(target_os = "linux")]
pub type ListerFn = fn(&OwnedFd, usize) -> Result<Vec<Vec<u8>>, Errno>;


#[cfg(target_os = "linux")]
pub type InspectFn = fn(&File) -> io::Result<Metadata>;


#[cfg(target_os = "linux")]
pub type OpenFn = fn(BorrowedFd<'_>, &str, OFlags) -> Result<OwnedFd, Errno>;


pub type WriteFn = fn(&mut std::fs::File, &[u8]) -> std::io::Result<()>;


#[cfg(target_os = "linux")]
pub type LaunchFn = fn(&crate::run::LaunchPlan) -> std::process::Command;


#[cfg(target_os = "linux")]
pub type SpawnFn = fn(&mut std::process::Command) -> io::Result<std::process::Child>;


#[cfg(target_os = "linux")]
pub type NamerFn = fn() -> io::Result<String>;


#[cfg(target_os = "linux")]
pub type PauseFn = fn(std::time::Duration);


#[cfg(target_os = "linux")]
pub type Started = (
    std::process::Child,
    std::process::ChildStdin,
    std::process::ChildStdout,
    std::process::ChildStderr,
);


#[cfg(target_os = "linux")]
pub type WriterFn = fn(&std::path::Path, &std::path::Path, &str) -> std::process::Command;


#[cfg(target_os = "linux")]
pub type SignalFn = fn(&crate::kill::KillHost, BorrowedFd<'_>, u32) -> io::Result<()>;


#[cfg(target_os = "linux")]
pub type TerminateFn = fn(&mut std::process::Child) -> io::Result<()>;


#[cfg(target_os = "linux")]
pub type PrepareFn = fn(&OwnedFd, &str, &crate::pool::Lease) -> Result<OwnedFd, crate::error::ConnectorError>;


#[cfg(target_os = "linux")]
pub type HookFn = fn(BorrowedFd<'_>, &str);


#[cfg(target_os = "linux")]
pub type ResolveFn = std::sync::Arc<dyn Fn(&str) -> io::Result<Vec<std::net::IpAddr>> + Send + Sync>;


#[cfg(target_os = "linux")]
pub type ConnectFn = std::sync::Arc<dyn Fn(std::net::SocketAddr, std::time::Duration) -> io::Result<std::net::TcpStream> + Send + Sync>;


#[cfg(target_os = "linux")]
pub type SpawnThreadFn = fn(Box<dyn FnOnce() + Send + 'static>) -> io::Result<std::thread::JoinHandle<()>>;
