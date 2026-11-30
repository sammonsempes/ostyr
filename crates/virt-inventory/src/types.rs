use crate::error::{FetchError, RoundError};
use crate::model::{Context, RoundReport};
use crate::vsphere_fetch::VsphereSettings;
use notify::RecommendedWatcher;
use notify_debouncer_full::{Debouncer, RecommendedCache};
use std::future::Future;
use std::pin::Pin;
use std::time::{Duration, Instant};
use ureq::Agent;


pub type InterruptWait = Pin<Box<dyn Future<Output = std::io::Result<()>>>>;


pub type RoundFuture<'a> = Pin<Box<dyn Future<Output = Result<RoundReport, RoundError>> + 'a>>;


pub type InterruptFn = fn() -> std::io::Result<InterruptWait>;


pub type RoundFn = for<'a> fn(&'a Context) -> RoundFuture<'a>;


pub type WaitFuture = Pin<Box<dyn Future<Output = ()>>>;


pub type WaitFn = fn(Duration) -> WaitFuture;


pub type CheckFn = fn(&Agent, &VsphereSettings, &[u8], Instant) -> Result<(), FetchError>;


pub type FileWatcher = Debouncer<RecommendedWatcher, RecommendedCache>;
