use std::collections::BTreeMap;
use std::sync::Arc;


pub type ParameterMap = BTreeMap<String, String>;


pub type Slot = Arc<crate::log::SlotCell>;


#[cfg(unix)]
pub type FactsReader = fn(&std::fs::File) -> std::io::Result<crate::log::HandleFacts>;


#[cfg(unix)]
pub type Reopener = fn(&std::path::Path, rustix::fs::OFlags) -> Result<std::fs::File, crate::error::AuditError>;


#[cfg(unix)]
pub type Walked = fn(&std::path::Path) -> std::io::Result<()>;


#[cfg(unix)]
pub type Locker = fn(&std::fs::File, rustix::fs::FlockOperation) -> Result<(), rustix::io::Errno>;


pub type FileWriter = fn(&std::fs::File, &[u8]) -> std::io::Result<()>;


pub type FileSyncer = fn(&std::fs::File) -> std::io::Result<()>;


pub type Cutter = fn(&std::fs::File, u64) -> std::io::Result<()>;


pub type PathOpener = fn(&std::path::Path) -> std::io::Result<std::fs::File>;


pub type LogOpener = fn(&std::path::Path) -> Result<std::fs::File, crate::error::AuditError>;


pub type Renamer = fn(&std::path::Path, &std::path::Path) -> std::io::Result<()>;
