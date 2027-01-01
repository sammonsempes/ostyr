use crate::model::{ApiState, ConnectionGuard, Limits, Listener, PreparedAudit, PreparedKey, Rule, SenderSlot, Sockets, Window};
use arc_swap::ArcSwap;
use axum::Router;
use core_auth::error::AuthError;
use core_config::reload::ReloadOutcome;
use core_config::secret::SecretRef;
use ipnet::IpNet;
use openidconnect::{HttpRequest, HttpResponse};
use secrecy::SecretString;
use std::collections::BTreeMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use tokio::sync::OwnedSemaphorePermit;


pub type SharedState = Arc<ApiState>;


/// The trusted forwarder networks of a `trusted_forwarders` setting.
pub type Forwarders = Vec<IpNet>;


/// A module's extra router, access table and OpenAPI documents, as handed to `run_loaded`.
pub type ModuleParts = (Router<SharedState>, AccessTable, Vec<utoipa::openapi::OpenApi>);


/// A reload of another engine of the process (the core-pg settings), run once by `run_loaded` after the audit log is open.
pub type StartupReloadFn = Box<dyn Fn() -> ReloadOutcome + Send + Sync>;


/// The global slot and the per-source slot a detached write holds until its audit record is written.
pub type DetachedPermit = (OwnedSemaphorePermit, ConnectionGuard);


/// The per-sender slot, dropped first, then the global permit: a pool fully free means every slot is released. A decode holds until its blocking task ends (T889A).
pub type SenderPermit = (SenderSlot, OwnedSemaphorePermit);


/// SHA-256 hex of an ingest token to the sender name; replaced whole at a reload.
pub type SenderTable = BTreeMap<String, String>;


/// The route key of a mail-sender route to the sender names it admits, replaced one route at a time.
pub type MailSenderTable = std::collections::HashMap<String, Arc<std::collections::BTreeSet<String>>>;


/// Live decode slots per sender name.
pub type SenderSlots = Arc<Mutex<BTreeMap<String, usize>>>;


pub type PendingGenerations = Mutex<BTreeMap<String, u64>>;


pub type KeyedLimiter = Mutex<BTreeMap<IpAddr, Window>>;


pub type ConnectionTable = Arc<Mutex<BTreeMap<IpAddr, usize>>>;


pub type ServerHandle = axum_server::Handle<SocketAddr>;


pub type AccessTable = BTreeMap<String, Rule>;


pub type VerifyPasswordFn = fn(&str, &str) -> Result<bool, AuthError>;


pub type SharedHttpFn = Box<dyn Fn(HttpRequest) -> Result<HttpResponse, io::Error> + Send + Sync>;


/// Holds a passkey start reply back until the floor after admission has passed; tests pass a recording fake.
pub type FloorFn = fn(&crate::model::OidcRuntime, std::time::Instant);


pub type ZitadelHttpFn = Box<dyn Fn(HttpRequest, crate::zitadel_login::CallLimits) -> Result<HttpResponse, io::Error> + Send + Sync>;


pub type TokenFn = Box<dyn Fn() -> Result<SecretString, crate::zitadel_login::ZitadelError> + Send + Sync>;


/// The check in flight of each bound session, by token digest; one per session.
pub type IdpFlights = Mutex<BTreeMap<String, Flight>>;


/// The verdict of a session check, empty until the check task has committed.
pub type Flight = tokio::sync::watch::Receiver<Option<crate::idp_check::IdpVerdict>>;


/// The passkey ceremonies in flight through Zitadel, by challenge id.
pub type Ceremonies = Mutex<BTreeMap<String, crate::model::Ceremony>>;


/// The step-up ceremonies, proofs and attempt counts of one process, behind one lock.
pub type StepUp = Mutex<crate::mfa_step_up::StepUpTables>;


/// Tenant, subject and access request id.
pub type StepUpKey = (String, String, String);


/// Tenant and access request id.
pub type RequestKey = (String, String);


/// The platform's read of an AC2B request row by tenant and request id, not consumed; a shared closure so remote-shell can hold its own backend.
pub type PendingRequestFn =
    Arc<dyn Fn(&str, &str) -> Result<Option<crate::mfa_step_up::PendingRequest>, crate::mfa_step_up::StepUpError> + Send + Sync>;


pub type SharedLimits = Arc<ArcSwap<Limits>>;


pub type LogLevelHandle = tracing_subscriber::reload::Handle<tracing::level_filters::LevelFilter, tracing_subscriber::Registry>;


pub type SharedResolveFn = Box<dyn Fn(&SecretRef) -> Result<SecretString, io::Error> + Send + Sync>;


pub type SharedListener = Arc<Listener>;


pub type PendingSockets = Arc<Mutex<Option<Sockets>>>;


pub type PendingAudit = Arc<Mutex<Option<PreparedAudit>>>;


pub type WatchGuard = Box<dyn Send>;


pub type PendingKey = Arc<Mutex<Option<PreparedKey>>>;
