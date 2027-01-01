//! The time bounds of the service, computed from the constants of the code that waits: the start, one store, a stop and a whole round.

use crate::model::{MAX_CHECKS, MAX_TIMEOUT_SECONDS};
use crate::round::{MAX_PENDING_OUTAGES, MAX_PROBES_PER_ROUND};
use crate::samples::MAX_SAMPLE_SEND_MS;
use crate::serve::PAUSE_SLICE;
use alerts::store::{MAX_ALERTS_PER_INSERT, MIGRATIONS};
use cert_inventory::store::MIGRATIONS as INVENTORY_MIGRATIONS;
use core_pg::migrate::{migration_deadline, MIGRATION_CLIENT_MARGIN};
use core_pg::query::{CLIENT_DEADLINE_MARGIN, QUERY_WINDOWS};
use core_pg::settings::PgSettings;
use std::time::Duration;


/// `http_fetch` may take twice the time left, so one probe lasts at most this many timeouts.
pub const FETCH_TIMEOUTS: u32 = 2;


/// Fixed reads of `migrate` outside the pending migrations: isolation, record shape, applied records, search paths.
pub const MIGRATE_READS: u32 = 4;


/// One `run_query` of core-pg: `QUERY_WINDOWS` statement windows plus the client margin.
pub fn query_bound(pg: &PgSettings) -> Duration {
    Duration::from_secs(pg.statement_timeout_secs) * QUERY_WINDOWS + CLIENT_DEADLINE_MARGIN
}


/// One store call: a reconnect, then one query per batch of at most `MAX_ALERTS_PER_INSERT` of the (cap plus one reserved per check) pending outages.
pub fn store_bound(pg: &PgSettings) -> Duration {
    let batches = (MAX_PENDING_OUTAGES + MAX_CHECKS).div_ceil(MAX_ALERTS_PER_INSERT) as u32;
    Duration::from_secs(pg.connect_timeout_secs) + query_bound(pg) * batches
}


/// The start with the stop flag unread: connect, then `migrate` with every alerts and inventory migration pending and no retry (a retry needs foreign progress).
pub fn start_bound(pg: &PgSettings) -> Duration {
    let statement = Duration::from_secs(pg.statement_timeout_secs);
    let one_migration = migration_deadline(statement) + MIGRATION_CLIENT_MARGIN;
    let bootstrap = migration_deadline(statement) + CLIENT_DEADLINE_MARGIN;
    let pending = (MIGRATIONS.len() + INVENTORY_MIGRATIONS.len()) as u32;
    Duration::from_secs(pg.connect_timeout_secs) + query_bound(pg) * MIGRATE_READS + bootstrap + one_migration * pending
}


/// One inventory store call at most: the lazy connect, then one `store_records` statement.
pub fn inventory_one_bound(pg: &PgSettings) -> Duration {
    Duration::from_secs(pg.connect_timeout_secs) + query_bound(pg)
}


/// Every inventory store of a round: the connect, then one statement per probe of the cap.
pub fn inventory_round_bound(pg: &PgSettings) -> Duration {
    Duration::from_secs(pg.connect_timeout_secs) + query_bound(pg) * MAX_PROBES_PER_ROUND as u32
}


/// The longest wait after the stop flag is set: the probe in flight, the store, one inventory statement (with its connect), the samples post and one pause slice.
pub fn stop_bound(pg: &PgSettings) -> Duration {
    Duration::from_secs(MAX_TIMEOUT_SECONDS) * FETCH_TIMEOUTS
        + store_bound(pg)
        + inventory_one_bound(pg)
        + Duration::from_millis(MAX_SAMPLE_SEND_MS)
        + PAUSE_SLICE
}


/// One whole round: every probe of the cap at its worst, the store, the samples post and the pause is stop-aware.
pub fn round_bound(pg: &PgSettings) -> Duration {
    let probes = MAX_PROBES_PER_ROUND as u32;
    Duration::from_secs(MAX_TIMEOUT_SECONDS) * FETCH_TIMEOUTS * probes
        + store_bound(pg)
        + inventory_round_bound(pg)
        + Duration::from_millis(MAX_SAMPLE_SEND_MS)
}
