use crate::model::Check;
use crate::probe::{FetchCaps, HttpRequest, HttpResponse, Presented};
use crate::samples::SendFailure;
use alerts::error::StoreError;
use alerts::model::Alert;
use metrics_ingest::insert::Batch;
use metrics_ingest::settings::MetricsSettings;
use std::collections::BTreeMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Mutex;
use std::time::Duration;


pub type Clock<'a> = dyn Fn() -> Duration + 'a;


/// Takes the name, the time left and the answer cap.
pub type Resolve<'a> = dyn Fn(&str, Duration, usize) -> io::Result<Vec<IpAddr>> + 'a;


/// Takes the request, the time left and the caps on what it may buffer.
pub type Fetch<'a> = dyn Fn(&HttpRequest, Duration, FetchCaps) -> io::Result<HttpResponse> + 'a;


pub type Connect<'a> = dyn Fn(SocketAddr, Duration) -> io::Result<()> + 'a;


/// Takes the socket, the server name, the time left, the certificate count cap and the per-certificate byte cap.
pub type Handshake<'a> = dyn Fn(SocketAddr, &str, Duration, usize, usize) -> io::Result<Presented> + 'a;


/// The real `Handshake` with the CA roots of the loaded checks file as its last argument.
pub type RootedHandshake<'a> = dyn Fn(SocketAddr, &str, Duration, usize, usize, &[Vec<u8>]) -> io::Result<Presented> + 'a;


/// One echo request to the address, `Ok` when the matching reply arrives within the time left.
pub type Ping<'a> = dyn Fn(IpAddr, Duration) -> io::Result<()> + 'a;


/// Probes one check and answers whether it succeeded.
pub type Probe<'a> = dyn Fn(&Check) -> bool + 'a;


/// True when the last failure of the named check was a refusal by the scope guard.
pub type Refusal<'a> = dyn Fn(&Check) -> bool + 'a;


/// Wall-clock seconds since the epoch.
pub type WallClock<'a> = dyn Fn() -> u64 + 'a;


/// Stores the alerts and answers how many were new.
pub type Store<'a> = dyn Fn(&[Alert]) -> Result<usize, StoreError> + 'a;


/// Nanoseconds since the epoch on the wall clock; `None` when the clock reads before the epoch.
pub type WallNanos<'a> = dyn Fn() -> Option<u64> + 'a;


/// Sends the batches under the settings snapshot and the elapsed time of the round's send; a failure carries the batches sent and a fixed category.
pub type SendBatches<'a> = dyn Fn(&MetricsSettings, &Clock, &[Batch]) -> Result<usize, SendFailure> + 'a;


pub type Stopped<'a> = dyn Fn() -> bool + 'a;


/// Sleeps for one slice of the pause between rounds.
pub type Sleep<'a> = dyn Fn(Duration) + 'a;


/// The real `Fetch` with the CA roots of the loaded checks file as its last argument.
pub type RootedFetch<'a> = dyn Fn(&HttpRequest, Duration, FetchCaps, &[Vec<u8>]) -> io::Result<HttpResponse> + 'a;


/// The one read of the service file at start.
pub type StartRead = fn(&std::path::Path) -> Result<crate::serve::ServiceSettings, core_config::error::ConfigError>;


/// Where the stop flag comes from: the signals in production.
pub type StopSource = fn() -> io::Result<std::sync::Arc<std::sync::atomic::AtomicBool>>;


/// The SIGHUP stream registered before any read.
#[cfg(unix)]
pub type EarlyReload = core_config::signal::EarlySignals;


#[cfg(not(unix))]
pub type EarlyReload = crate::serve::NoSignals;


/// The spawn of the reload thread, injected so that a refusal can be tested.
#[cfg(unix)]
pub type ReloadSpawn = core_config::types::SpawnFn;


#[cfg(not(unix))]
pub type ReloadSpawn = ();


/// The reload thread guard.
#[cfg(unix)]
pub type ReloadGuard = core_config::signal::SignalGuard;


#[cfg(not(unix))]
pub type ReloadGuard = crate::serve::NoSignals;


/// The DER leaf of each check's last successful TLS probe of the round, by check name.
pub type Leaves = Mutex<BTreeMap<String, Vec<u8>>>;


/// The fingerprint last stored for each check, by check name.
pub type Remembered = BTreeMap<String, String>;


/// Stores the pending leaves and the time of the call; answers the store's counts in the order of the leaves.
pub type InventoryStore<'a> =
    dyn Fn(&[crate::inventory::Pending], i64) -> Result<Vec<cert_inventory::model::StoreCounts>, cert_inventory::error::InventoryStoreError> + 'a;
