use crate::model::{Period, SlaFigure};


pub type FiguresError = Box<dyn std::error::Error + Send + Sync>;


pub type FiguresFn<'a> = dyn Fn(&str, &Period) -> Result<SlaFigure, FiguresError> + 'a;


/// The wall clock in seconds, one reading per round.
pub type NowFn<'a> = dyn Fn() -> u64 + 'a;


/// The pause between two rounds; it returns early once the stop flag is set.
pub type WaitFn<'a> = dyn Fn(std::time::Duration, &std::sync::atomic::AtomicBool) + 'a;


pub type LiveFn<'a> = dyn Fn() -> crate::settings::Live + 'a;


/// Runs one round for a snapshot at a reading of the clock.
pub type PassFn<'a> = dyn FnMut(&crate::settings::Live, u64) -> crate::serve::PassReport + 'a;


pub type StateMap = std::collections::BTreeMap<String, i64>;


pub type FiguresByService = std::collections::BTreeMap<String, std::collections::BTreeMap<String, SlaFigure>>;


#[cfg(unix)]
pub type EarlyStream = core_config::signal::EarlySignals;


#[cfg(not(unix))]
pub type EarlyStream = crate::serve::NoSignals;
