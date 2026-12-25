use crate::error::{DropsUnavailable, ServeError, SpoolError};
use crate::flow_model::FlowFrame;
use crate::listen_model::{Bound, ListenerStats, SharedSocket};
use crate::model::SourceState;
use crate::serve_model::{ServiceEvent, SocketDrops};
use crate::spool_model::{Segment, Spool};
use crate::template_model::{ExporterState, Template, TemplateKey};
use core_config::types::SharedAuditFn;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs::File;
use std::io::{self, Read};
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;


pub type Millis = u64;


pub type UnixMillis = u64;


pub type UnixMillisFn = fn() -> Option<UnixMillis>;


pub type DecodedSyslogFrame<'a> = (Option<IpAddr>, Option<UnixMillis>, &'a [u8]);


pub type SourceId = IpAddr;


pub type SourceMap = BTreeMap<SourceId, SourceState>;


pub type SegmentList = VecDeque<Segment>;


pub type FrameWriter = fn(&mut File, &[u8]) -> io::Result<()>;


#[cfg(unix)]
pub type DirHandle = std::os::fd::OwnedFd;


#[cfg(not(unix))]
pub type DirHandle = std::path::PathBuf;


pub type RecvFn<'a> = dyn FnMut(&mut [u8]) -> io::Result<(usize, SocketAddr)> + 'a;


pub type NowFn<'a> = dyn Fn() -> Millis + 'a;


/// A 3164 date: month, day, hour, minute, second.
pub type YearlessDate = (u32, u32, u32, u32, u32);


/// Opens one segment by its name in the spool directory.
pub type SegmentOpener<'a> = dyn FnMut(&DirHandle, &str) -> io::Result<Box<dyn Read>> + 'a;


pub type CursorWriter = fn(&DirHandle, u64) -> io::Result<()>;


pub type SyncFn = fn(&Spool, u64, u64) -> Result<(), SpoolError>;


pub type DirSyncFn = fn(&DirHandle) -> io::Result<()>;


pub type TemplateMap = BTreeMap<TemplateKey, Arc<Template>>;


pub type ExporterMap = BTreeMap<IpAddr, ExporterState>;


pub type SourceKeySet = BTreeSet<IpAddr>;


pub type TrapFrameEncoder = fn(&crate::trap_frame::TrapFrame) -> Result<Vec<u8>, serde_json::Error>;


pub type FrameEncoder = fn(&FlowFrame) -> Result<Vec<u8>, serde_json::Error>;


pub type KeyCountMap = BTreeMap<IpAddr, usize>;


pub type LruIndex = BTreeSet<(u64, IpAddr)>;


pub type EventFn<'a> = dyn Fn(Duration) -> ServiceEvent + 'a;


pub type HookFn<'a> = dyn Fn() + Sync + 'a;


pub type AuditOpenFn<'a> = dyn Fn(&Path) -> Result<Box<SharedAuditFn>, ServeError> + Sync + 'a;


pub type GateHookFn<'a> = dyn Fn(&Mutex<()>) + Sync + 'a;


pub type DropsFn = fn(&UdpSocket) -> Result<SocketDrops, DropsUnavailable>;


pub type SwapFn<'a> = dyn Fn(&SharedSocket, &Bound) + 'a;


pub type TableReadFn = fn(&Path) -> io::Result<String>;


pub type ParseFn = fn(&str, u64) -> Result<Option<u64>, DropsUnavailable>;


pub type PendingFn = fn(&UdpSocket) -> Result<u64, DropsUnavailable>;


pub type InodeFn = fn(&UdpSocket) -> io::Result<u64>;


pub type LossFn = fn(&ListenerStats) -> u64;


pub type NonblockingFn = fn(&UdpSocket, bool) -> io::Result<()>;


pub type AppendFn = fn(&[String], &Path) -> io::Result<bool>;


pub type CursorWriteFn = fn(&DirHandle, &str, &str, &str) -> io::Result<()>;


/// Stores the follower cursor in the state directory: temporary name, then name.
pub type CanaryCursorFn = fn(&DirHandle, &str, &str, &ndr::model::Cursor) -> Result<(), ndr::error::NdrError>;


pub type WallFn<'a> = dyn Fn() -> time::OffsetDateTime + 'a;


pub type ClockFn = fn() -> i64;


pub type ResumeFn = fn(&Path, (u64, u64), u64) -> Result<Option<dhcp_kea::follow::FollowState>, dhcp_kea::error::KeaError>;


pub type PollFn = fn(
    &hardware_health::model::RedfishDevice,
    &core_pg::scope::TenantScope,
    &hardware_health::model::RedfishLimits,
) -> Result<hardware_health::model::DeviceReport, hardware_health::error::FetchError>;
