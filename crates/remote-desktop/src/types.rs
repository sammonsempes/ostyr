use crate::gate_model::{DeadTokenless, Gate, Halves, Joined, LiveSession, Table, TokenlessPaired};
use crate::model::{NONCE_LENGTH, SESSION_ID_LENGTH};
use futures_util::future::Shared;
use std::collections::{BTreeMap, HashMap};
use std::error::Error;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock, Weak};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};


pub type BoxError = Box<dyn Error + Send + Sync>;


pub type SignerFn = dyn Fn(&[u8]) -> Result<Vec<u8>, BoxError> + Send + Sync;


pub type FillFn = fn(&mut [u8]) -> Result<(), getrandom::Error>;


pub type Nonce = [u8; NONCE_LENGTH];


/// A signing key's `(not_before, not_after)` window in seconds.
pub type KeyWindow = (u64, u64);


pub type BoxRead = Box<dyn AsyncRead + Send + Unpin>;


pub type BoxWrite = Box<dyn AsyncWrite + Send + Unpin>;


pub type ConnectFuture = Pin<Box<dyn Future<Output = io::Result<Halves>> + Send>>;


pub type ConnectFn = Box<dyn Fn(SocketAddr) -> ConnectFuture + Send + Sync>;


pub type ShutdownSignal = Pin<Box<dyn Future<Output = ()> + Send>>;


pub type NowFn = fn() -> u64;


pub type KeepaliveFn = fn(&TcpStream) -> io::Result<()>;


/// Binds a non-blocking listener on the given address.
pub type BindFn = fn(SocketAddr) -> io::Result<std::net::TcpListener>;


pub type SharedStop = Shared<ShutdownSignal>;


pub type SessionId = [u8; SESSION_ID_LENGTH];


pub type PendingKey = (SessionId, String);


pub type PendingTable = Mutex<Table>;


/// What the second half hands the waiting one: the pair, or the fixed reason the table removed the waiting half.
pub type Delivery = Result<Joined, &'static str>;


/// The waiting tokenless viewer's delivery: the signed device half that met it, or the fixed reason it was removed for.
pub type TokenlessDelivery = Result<TokenlessPaired, &'static str>;


/// `(uuid, peer id)`: the viewer's `id` on one side, the signed `device_peer_id` on the other.
pub type TokenlessKey = (String, String);


/// The gate, set once it is built, so a reload hook built before it can reach it without a reference cycle.
pub type GateCell = Arc<OnceLock<Weak<Gate>>>;


/// Owns a live file watcher without naming its type; dropping it stops the watch.
pub type WatchHolder = Mutex<Option<Box<dyn Send>>>;


pub type ListenerFn = fn(std::net::TcpListener) -> io::Result<TcpListener>;


/// Builds the gate runtime with the given number of workers.
#[cfg(unix)]
pub type RuntimeFn = fn(usize) -> io::Result<tokio::runtime::Runtime>;


/// The dead set, the live map and the dead tokenless index, borrowed together under the table lock.
pub type Books<'a> = (
    &'a mut BTreeMap<SessionId, u64>,
    &'a mut HashMap<SessionId, LiveSession>,
    &'a mut HashMap<TokenlessKey, DeadTokenless>,
);


/// The register statement runner of the claim responder: the platform wraps its pooled PostgreSQL executor.
pub type StoreFn = dyn Fn(core_pg::scope::TenantScope, remote_shell::store_model::Statement) -> StoreFuture + Send + Sync;


pub type StoreFuture = Pin<Box<dyn Future<Output = Result<Vec<remote_shell::types::Row>, remote_shell::error::StoreError>> + Send>>;


/// The device peer of an asset: tenant and asset in, the peer entry of the map snapshot in force out.
pub type PeerFn = dyn Fn(&str, &str) -> Option<crate::claim_model::ClaimPeer> + Send + Sync;


/// Publishes the one reply of a request: the platform wraps the NATS reply subject.
pub type RespondFn = Box<dyn FnOnce(Vec<u8>) -> RespondFuture + Send>;


pub type RespondFuture = Pin<Box<dyn Future<Output = Result<(), BoxError>> + Send>>;


/// The refusals counted by reason word.
pub type RefusalCounts = Mutex<BTreeMap<&'static str, u64>>;


/// The pairs of the credential store, keyed by tenant and session id.
pub type PairTable = Mutex<HashMap<(String, String), crate::claim_model::Pair>>;


#[cfg(unix)]
pub type OrderFuture = Pin<Box<dyn Future<Output = Result<command_issue::issue::Issued, command_issue::error::IssueError>> + Send>>;


/// Signs and publishes one order: tenant, agent id, action and the request's one clock reading; the platform wraps the CP3 issuer.
#[cfg(unix)]
pub type OrderFn = std::sync::Arc<dyn Fn(String, String, command_issue::issue::IssueAction, u64) -> OrderFuture + Send + Sync>;


/// The agent an asset maps to in one operator file: tenant and asset in, agent id out.
pub type AgentLookupFn = std::sync::Arc<dyn Fn(&str, &str) -> Option<String> + Send + Sync>;


/// The declared criticality of an asset, `None` when no declared row exists.
pub type CriticalityFn = std::sync::Arc<dyn Fn(&str, &str) -> Option<cmdb::model::Criticality> + Send + Sync>;


/// The opening policy in force now.
pub type PolicyFn = std::sync::Arc<dyn Fn() -> remote_shell::policy::ValidatedPolicy + Send + Sync>;


pub type SharedStore = std::sync::Arc<StoreFn>;


/// The device peer id of an asset in the peer map in force: tenant and asset in.
#[cfg(unix)]
pub type PeerOfFn = std::sync::Arc<dyn Fn(&str, &str) -> Option<String> + Send + Sync>;


/// Reads counted per `(tenant, session id)`: attempts and the second at which the entry is forgotten.
#[cfg(unix)]
pub type ReadTable = Mutex<HashMap<(String, String), (u32, i64)>>;
