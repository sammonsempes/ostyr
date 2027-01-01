use crate::error::shown_text;
use core_pg::connect::connect;
use core_pg::error::PgError;
use core_pg::settings::PgSettings;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use tokio::time::Instant;
use tokio_postgres::Client;
use tracing::{info, warn};


pub const BACKOFF_BASE_SECONDS: u64 = 2;


pub const BACKOFF_MAX_SECONDS: u64 = 60;


pub const BACKOFF_MAX_SHIFT: u32 = 5;


pub const BACKING_OFF_CODE: &str = "08006";


pub const BACKING_OFF_CLASS: &str = "connection exception";


/// The one database client of the service, replaced when its connection is gone; `retry_at` is the earliest next connect attempt.
pub struct Link {
    pub client: Option<Arc<Client>>,
    pub failures: u32,
    pub retry_at: Option<Instant>,
}


/// Doubling from `BACKOFF_BASE_SECONDS`, capped at `BACKOFF_MAX_SECONDS`.
pub fn backoff(failures: u32) -> Duration {
    let shift = failures.saturating_sub(1).min(BACKOFF_MAX_SHIFT);
    Duration::from_secs(BACKOFF_BASE_SECONDS.saturating_mul(1 << shift).min(BACKOFF_MAX_SECONDS))
}


pub fn locked(link: &Mutex<Link>) -> MutexGuard<'_, Link> {
    link.lock().unwrap_or_else(PoisonError::into_inner)
}


pub fn backing_off() -> PgError {
    PgError::Server {
        code: BACKING_OFF_CODE.to_owned(),
        class: BACKING_OFF_CLASS,
    }
}


/// The client while its connection lives, else one new connection, tried at most once per backoff period.
pub async fn live_client(link: &Mutex<Link>, settings: &PgSettings, now: Instant) -> Result<Arc<Client>, PgError> {
    let held = locked(link).client.clone().filter(|client| !client.is_closed());
    match held {
        Some(client) => Ok(client),
        None => reconnect(link, settings, now).await,
    }
}


pub async fn reconnect(link: &Mutex<Link>, settings: &PgSettings, now: Instant) -> Result<Arc<Client>, PgError> {
    let waiting = locked(link).retry_at.is_some_and(|at| now < at);
    if waiting {
        Err(backing_off())
    } else {
        let attempt = connect(settings).await;
        let mut state = locked(link);
        match attempt {
            Ok(client) => {
                let fresh = Arc::new(client);
                state.client = Some(Arc::clone(&fresh));
                state.failures = 0;
                state.retry_at = None;
                info!("hunt database connection restored");
                Ok(fresh)
            }
            Err(error) => {
                state.failures = state.failures.saturating_add(1);
                let wait = backoff(state.failures);
                state.retry_at = Some(Instant::now().max(now) + wait);
                let seconds = wait.as_secs();
                let text = shown_text(&error.to_string());
                warn!("hunt database reconnect failed, next attempt in {seconds} s: {text}");
                Err(error)
            }
        }
    }
}
