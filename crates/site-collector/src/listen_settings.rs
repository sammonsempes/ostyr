use crate::admission::validate_config;
use crate::error::ListenError;
use crate::flow::validate_flow_limits;
use crate::forward_model::MAX_FORWARD_BATCH_RECORDS;
#[cfg(unix)]
use crate::kernel_drops::{name_swapped_socket, socket_drops, socket_pending};
use crate::listen_model::{Bound, ListenerSettings, ServicePaths, SharedSocket, READ_TIMEOUT_MS, SETTINGS_SECTION};
use crate::model::{BucketLimits, CollectorConfig};
#[cfg(unix)]
use crate::types::{DropsFn, PendingFn};
use crate::types::{SourceKeySet, SwapFn};
use arc_swap::ArcSwap;
use core_audit::tenant::is_customer_tenant;
use core_config::load::load_file;
use core_config::reload::{ReloadContext, ReloadEngine, Subscriber};
use core_config::types::{BoxError, ConfigState, LoaderFn, SharedAuditFn};
use std::net::{IpAddr, Ipv6Addr, SocketAddr, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;


/// The key of a source in the admission table: an IPv6 address counts by its /64, an IPv4-mapped one as IPv4.
pub fn source_key(address: IpAddr) -> IpAddr {
    match address.to_canonical() {
        IpAddr::V6(v6) => {
            let [first, second, third, fourth, ..] = v6.segments();
            IpAddr::V6(Ipv6Addr::new(first, second, third, fourth, 0, 0, 0, 0))
        }
        other => other,
    }
}


pub fn declared_keys(settings: &ListenerSettings) -> SourceKeySet {
    settings.sources.iter().copied().map(source_key).collect()
}


pub fn collector_config_of(settings: &ListenerSettings) -> CollectorConfig {
    CollectorConfig {
        global: BucketLimits {
            rate_per_second: settings.rate_per_second,
            burst: settings.burst,
        },
        source_share_percent: settings.source_share_percent,
        unknown_share_percent: settings.unknown_share_percent,
        sources: declared_keys(settings),
        drop_unknown: settings.drop_unknown,
        max_sources: settings.max_sources,
    }
}


pub fn parse_listen(text: &str) -> Result<SocketAddr, ListenError> {
    text.parse().map_err(ListenError::BadAddress)
}


/// A customer tenant name that is also one NATS subject token: no dot.
pub fn is_subject_tenant(name: &str) -> bool {
    is_customer_tenant(name) && !name.contains('.')
}


/// The socket address when the whole snapshot is acceptable: a tenant, valid limits, a parsable address.
pub fn validate_settings(settings: &ListenerSettings) -> Result<SocketAddr, ListenError> {
    is_customer_tenant(&settings.tenant).then_some(()).ok_or(ListenError::BadTenant)?;
    (1..=MAX_FORWARD_BATCH_RECORDS)
        .contains(&settings.forward_batch_records)
        .then_some(())
        .ok_or(ListenError::BadForwardBatch)?;
    validate_config(&collector_config_of(settings))?;
    validate_flow_limits(&settings.flow)?;
    parse_listen(&settings.listen)
}


pub fn bind_socket(address: SocketAddr) -> Result<UdpSocket, ListenError> {
    UdpSocket::bind(address)
        .and_then(|socket| socket.set_read_timeout(Some(Duration::from_millis(READ_TIMEOUT_MS))).map(|()| socket))
        .map_err(ListenError::Bind)
}


/// One line per field, so a reload's diff and audit entry show which setting changed.
pub fn settings_state(settings: &ListenerSettings) -> ConfigState {
    [
        ("listen", format!("{:?}", settings.listen)),
        ("kind", format!("{:?}", settings.kind)),
        ("flow", format!("{:?}", settings.flow)),
        ("tenant", format!("{:?}", settings.tenant)),
        ("rate_per_second", settings.rate_per_second.to_string()),
        ("burst", settings.burst.to_string()),
        ("source_share_percent", settings.source_share_percent.to_string()),
        ("unknown_share_percent", settings.unknown_share_percent.to_string()),
        ("max_sources", settings.max_sources.to_string()),
        ("forward_batch_records", settings.forward_batch_records.to_string()),
        ("drop_unknown", settings.drop_unknown.to_string()),
        ("sources", format!("{:?}", settings.sources)),
        ("audit_file", format!("{:?}", settings.audit_file)),
        ("spool_dir", format!("{:?}", settings.spool_dir)),
        ("agent_spool_file", format!("{:?}", settings.agent_spool_file)),
        ("heartbeat_file", format!("{:?}", settings.heartbeat_file)),
    ]
    .into_iter()
    .chain(
        settings
            .bind_failed
            .load(Ordering::SeqCst)
            .then(|| ("listen_applied", "false".to_owned())),
    )
    .map(|(name, value)| (format!("{SETTINGS_SECTION}.{name}"), value))
    .collect()
}


pub fn settings_loader(path: PathBuf) -> Box<LoaderFn<ListenerSettings>> {
    Box::new(move || load_file::<ListenerSettings>(&path))
}


/// True when the candidate's parsed address differs from the one in use.
pub fn address_changed(shared: &SharedSocket, address: SocketAddr) -> bool {
    parse_listen(&shared.bound.load().listen).map_or(true, |current| current != address)
}


/// Validates the candidate and proves its new address can be bound, then releases it at once: no socket is held outside the applied state.
pub fn check_bindable(shared: &SharedSocket, candidate: &ListenerSettings) -> Result<(), ListenError> {
    let address = validate_settings(candidate)?;
    (candidate.kind == shared.kind).then_some(()).ok_or(ListenError::KindChanged)?;
    address_changed(shared, address)
        .then(|| bind_socket(address))
        .transpose()
        .map(|_probe| ())
}


/// Binds the new address and swaps it in; the outgoing socket's final kernel drop count is named at the swap and it is released at once.
#[cfg(unix)]
pub fn rebind(shared: &SharedSocket, applied: &ListenerSettings) {
    rebind_with(shared, applied, (socket_drops, socket_pending));
}


/// Without the Unix socket tables the outgoing socket's drops cannot be read: it is released unnamed.
#[cfg(not(unix))]
pub fn rebind(shared: &SharedSocket, applied: &ListenerSettings) {
    rebind_swapping(shared, applied, &|_shared, _outgoing| ());
}


/// `rebind` with the kernel drop reader injected.
#[cfg(unix)]
pub fn rebind_with(shared: &SharedSocket, applied: &ListenerSettings, hooks: (DropsFn, PendingFn)) {
    rebind_swapping(shared, applied, &|owner, outgoing| name_swapped_socket(owner, outgoing, hooks));
}


/// A lost bind race keeps the old socket, is counted and logged, and marks the settings so the next reload retries; `on_swap` sees the outgoing socket before it is released.
pub fn rebind_swapping(shared: &SharedSocket, applied: &ListenerSettings, on_swap: &SwapFn) {
    let outcome = parse_listen(&applied.listen)
        .and_then(|address| address_changed(shared, address).then(|| bind_socket(address)).transpose())
        .map(|bound| {
            bound.into_iter().for_each(|socket| {
                let outgoing = shared.bound.swap(Arc::new(Bound {
                    listen: applied.listen.clone(),
                    socket,
                    named: AtomicU64::new(0),
                }));
                on_swap(shared, &outgoing);
            });
        });
    outcome.err().into_iter().for_each(|error| {
        shared.rebind_failures.fetch_add(1, Ordering::SeqCst);
        applied.bind_failed.store(true, Ordering::SeqCst);
        tracing::error!(%error, listen = %applied.listen, "cannot bind the new listening address after validation, the old socket is kept");
    });
}


/// The name of the first start-only setting that differs from the one the process started with.
pub fn start_only_change(started: &ListenerSettings, candidate: &ListenerSettings) -> Option<&'static str> {
    [
        ("tenant", started.tenant != candidate.tenant),
        ("audit_file", started.audit_file != candidate.audit_file),
        ("spool_dir", started.spool_dir != candidate.spool_dir),
        ("agent_spool_file", started.agent_spool_file != candidate.agent_spool_file),
        ("heartbeat_file", started.heartbeat_file != candidate.heartbeat_file),
    ]
    .into_iter()
    .find_map(|(name, changed)| changed.then_some(name))
}


/// A reload that moves a start-only setting is refused whole, so the old state stays in force.
pub fn check_reload(shared: &SharedSocket, started: &ListenerSettings, candidate: &ListenerSettings) -> Result<(), ListenError> {
    start_only_change(started, candidate).map_or(Ok(()), |name| Err(ListenError::StartOnly(name)))?;
    check_bindable(shared, candidate)
}


/// The service needs an audit file and a spool directory; the three paths are read once, at start.
pub fn service_paths(settings: &ListenerSettings) -> Result<ServicePaths, ListenError> {
    let required = |name: &'static str, value: &Option<String>| {
        value
            .as_ref()
            .filter(|text| !text.is_empty())
            .map(PathBuf::from)
            .ok_or(ListenError::MissingPath(name))
    };
    if settings.heartbeat_file.is_some() && settings.agent_spool_file.is_none() {
        Err(ListenError::HeartbeatWithoutAgentSpool)?;
    }
    Ok(ServicePaths {
        audit_file: required("audit_file", &settings.audit_file)?,
        spool_dir: required("spool_dir", &settings.spool_dir)?,
        agent_spool_file: settings.agent_spool_file.as_ref().map(PathBuf::from),
        heartbeat_file: settings.heartbeat_file.as_ref().map(PathBuf::from),
    })
}


pub fn listener_subscriber(shared: Arc<SharedSocket>, started: Arc<ListenerSettings>) -> Subscriber<ListenerSettings> {
    let for_apply = Arc::clone(&shared);
    Subscriber {
        section: SETTINGS_SECTION.to_owned(),
        validate: Box::new(move |candidate| check_reload(&shared, &started, candidate).map_err(BoxError::from)),
        apply: Box::new(move |applied| rebind(&for_apply, applied)),
    }
}


/// The first load must be valid and bind. Later reloads are validated, audited and swapped atomically; an invalid file or a failed bind keeps the old state.
pub fn open_listener_engine(
    path: PathBuf,
    audit: Box<SharedAuditFn>,
    context: ReloadContext,
) -> Result<(ReloadEngine<ListenerSettings>, Arc<SharedSocket>), ListenError> {
    let first = settings_loader(path.clone())()?;
    open_listener_engine_from(first, path, audit, context)
}


/// `open_listener_engine` over a first read the caller already holds: the start-only baseline and the caller's own paths come from the same read.
pub fn open_listener_engine_from(
    first: ListenerSettings,
    path: PathBuf,
    audit: Box<SharedAuditFn>,
    context: ReloadContext,
) -> Result<(ReloadEngine<ListenerSettings>, Arc<SharedSocket>), ListenError> {
    let address = validate_settings(&first)?;
    let started = Arc::new(first);
    let shared = Arc::new(SharedSocket {
        bound: ArcSwap::from_pointee(Bound {
            listen: started.listen.clone(),
            socket: bind_socket(address)?,
            named: AtomicU64::new(0),
        }),
        rebind_failures: AtomicU64::new(0),
        kind: started.kind,
        swap_lost: AtomicU64::new(0),
    });
    let engine = ReloadEngine {
        current: ArcSwap::new(Arc::clone(&started)),
        loader: settings_loader(path),
        to_state: settings_state,
        subscribers: vec![listener_subscriber(Arc::clone(&shared), started)],
        audit,
        context,
        gate: Mutex::new(()),
        stopping: AtomicBool::new(false),
    };
    Ok((engine, shared))
}
