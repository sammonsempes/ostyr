use crate::collect::Collected;
use crate::directory::Deadlines;
use crate::entry::{Slot, Value};
use crate::error::{CredentialError, WriteError};
use crate::outcome::SearchOutcome;
use crate::reload::Served;
use crate::request::Request;
use crate::round::Context;
use crate::settings::TenantEntry;
use crate::target::Target;
use crate::write::Written;
use ad_posture::limits::Limits;
use core_audit::error::AuditError;
use core_audit::model::{NewEntry, Record};
use core_config::error::ConfigError;
use core_config::reload::ReloadEngine;
use secrecy::SecretString;
use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};
use std::time::Duration;


pub const SALT_BYTES: usize = 32;


pub type CheckResult = Result<(), ConfigError>;


pub type SerializeFn = fn(&Request) -> serde_json::Result<Vec<u8>>;


/// `Some(None)` is a JSON `null` (the entry is unreadable, loudly), `None` leaves the attribute out.
pub type Scalar<'a> = Option<Option<Value<'a>>>;


pub type Strings<'a> = Option<Option<Vec<Option<&'a str>>>>;


/// The attributes as they come off the wire: a name and its values, in order, duplicates kept.
pub type Attribute<'a> = (&'a [u8], Vec<&'a [u8]>);


pub type Slots<'a> = BTreeMap<&'static str, Slot<'a>>;


pub type Convert = for<'a> fn(&'a [u8]) -> Option<Value<'a>>;


/// One attribute of a wire entry, owned: the name and its values.
pub type OwnedAttribute = (Vec<u8>, Vec<Vec<u8>>);


/// The failure class each tenant (by index) had in the last round that ran it.
pub type Classes = BTreeMap<usize, &'static str>;


pub type SecretFn<'a> = dyn Fn(&Context, &TenantEntry) -> Result<SecretString, CredentialError> + 'a;


pub type SearchFn<'a> = dyn Fn(&Context, &TenantEntry, &SecretString, &Deadlines, &Limits, Duration) -> Result<Collected, SearchOutcome> + 'a;


pub type WriteFn<'a> = dyn Fn(&Context, &Collected, &Target) -> Result<Written, WriteError> + 'a;


pub type StopFn<'a> = dyn Fn() -> bool + 'a;


/// Waits at most the duration; true when a stop arrived.
pub type WaitFn<'a> = dyn Fn(Duration) -> bool + 'a;


/// Monotonic time since the service started.
pub type ClockFn<'a> = dyn Fn() -> Duration + 'a;


/// Appends one audit record.
pub type AuditFn<'a> = dyn Fn(NewEntry) -> Result<Record, AuditError> + 'a;


/// The settings of the round that starts now: the engine's current configuration.
pub type LiveFn<'a> = dyn Fn() -> Arc<Served> + 'a;


/// The random bytes that salt the audited digests of the bind account.
pub type Salt = [u8; SALT_BYTES];


/// The reload engine the first interrupt tells to stop reloading, once it exists.
pub type EngineCell = Arc<OnceLock<Arc<ReloadEngine<Served>>>>;
