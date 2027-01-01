//! The double of the read of the heartbeats behind an update: who was heard, what was asked, and a read that fails, is held or goes to the real reader.
use crate::commands::HANG_GUARD;
use crate::events::PATIENT_TIMEOUT_MS;
use crate::types::{AskedReads, HeldRead, TestResult};
use core_pg::scope::{tenant_of, TenantScope};
use hunt_packs::events::{EventsError, FetchSettings};
use platform::agents::{Asked, SeenRequest, SeenRow, MILLIS_PER_SECOND};
use platform::types::SeenReadFn;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;


pub struct Hearing {
    /// The age in seconds of the last heartbeat of a machine, or none at all; one that is not named here was heard now
    pub ages: Mutex<BTreeMap<String, Option<i64>>>,
    pub asked: AskedReads,
    pub failure: Mutex<Option<EventsError>>,
    pub held: HeldRead,
    /// What happens elsewhere while a machine is asked for
    pub meanwhile: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    /// The next reads go to `production`, with a wait no loaded host reaches
    pub real: AtomicBool,
    pub production: SeenReadFn,
}


pub fn new_hearing(production: SeenReadFn) -> Hearing {
    Hearing {
        ages: Mutex::new(BTreeMap::new()),
        asked: Mutex::new(Vec::new()),
        failure: Mutex::new(None),
        held: Mutex::new(None),
        meanwhile: Mutex::new(None),
        real: AtomicBool::new(false),
        production,
    }
}


pub fn locked<Value>(mutex: &Mutex<Value>) -> MutexGuard<'_, Value> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}


fn heard_rows(hearing: &Hearing, request: &SeenRequest) -> Vec<SeenRow> {
    let names = match &request.asked {
        Asked::Everyone => Vec::new(),
        Asked::Named(names) => names.clone(),
    };
    let ages = locked(&hearing.ages);
    names
        .into_iter()
        .filter_map(|agent| {
            let age = ages.get(&agent).copied().unwrap_or(Some(0));
            age.map(|seconds| SeenRow {
                agent,
                seen_ms: request.now_ms - seconds * MILLIS_PER_SECOND,
                version: "1.0.0".to_owned(),
            })
        })
        .collect()
}


fn hear(
    hearing: &Hearing,
    settings: &FetchSettings,
    scope: &TenantScope,
    request: &SeenRequest,
    wait: Duration,
) -> Result<Vec<SeenRow>, EventsError> {
    locked(&hearing.asked).push((tenant_of(scope).to_owned(), request.clone(), wait));
    let held = locked(&hearing.held).take();
    if let Some((began, release)) = held {
        began.send(()).map_err(|_gone| EventsError::Setup)?;
        release.recv_timeout(HANG_GUARD).map_err(|_late| EventsError::Setup)?;
    }
    let meanwhile = locked(&hearing.meanwhile).clone();
    if let Some(act) = meanwhile {
        act();
    }
    let failure = locked(&hearing.failure).clone();
    if hearing.real.load(Ordering::SeqCst) {
        (hearing.production)(settings, scope, request, Duration::from_millis(PATIENT_TIMEOUT_MS))
    } else {
        failure.map_or_else(|| Ok(heard_rows(hearing, request)), Err)
    }
}


pub fn hears(hearing: &Arc<Hearing>) -> SeenReadFn {
    let own = Arc::clone(hearing);
    Arc::new(move |settings, scope, request, wait| hear(&own, settings, scope, request, wait))
}


/// The last heartbeat of this machine is `age` seconds old, or it was never heard.
pub fn heard_ago(hearing: &Hearing, agent: &str, age: Option<i64>) {
    locked(&hearing.ages).insert(agent.to_owned(), age);
}


/// How many times a machine was asked for.
pub fn reads(hearing: &Hearing) -> usize {
    locked(&hearing.asked).len()
}


/// The next read is held: the first end hears that it began, the second lets it go.
pub fn hold_next(hearing: &Hearing) -> (Receiver<()>, Sender<()>) {
    let (began, seen) = channel();
    let (release, gate) = channel();
    *locked(&hearing.held) = Some((began, gate));
    (seen, release)
}


/// Waits outside the runtime until the held read began.
pub async fn began(seen: Receiver<()>) -> TestResult {
    tokio::task::spawn_blocking(move || seen.recv_timeout(HANG_GUARD)).await??;
    Ok(())
}
