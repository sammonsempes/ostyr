//! The per-tenant position of the already-alerted lookup, kept in PostgreSQL so that it moves with the runs, not with a clock.

use crate::error::pg_outcome;
use alerts::types::Executor;
use core_pg::migrate::Migration;
use core_pg::scope::TenantScope;


pub const MIGRATION_NAMESPACE: &str = "dhcp_kea";


pub const MIGRATIONS: [Migration; 9] = [
    Migration {
        version: "001_dhcp_lookup_cursor",
        sql: include_str!("../migrations/001_dhcp_lookup_cursor.sql"),
    },
    Migration {
        version: "002_dhcp_lease_history",
        sql: include_str!("../migrations/002_dhcp_lease_history.sql"),
    },
    Migration {
        version: "003_dhcp_history_eviction",
        sql: include_str!("../migrations/003_dhcp_history_eviction.sql"),
    },
    Migration {
        version: "004_dhcp_history_lock_64",
        sql: include_str!("../migrations/004_dhcp_history_lock_64.sql"),
    },
    Migration {
        version: "005_dhcp_history_search_path_temp",
        sql: include_str!("../migrations/005_dhcp_history_search_path_temp.sql"),
    },
    Migration {
        version: "006_dhcp_hostname_refused",
        sql: include_str!("../migrations/006_dhcp_hostname_refused.sql"),
    },
    Migration {
        version: "007_dhcp_history_per_source",
        sql: include_str!("../migrations/007_dhcp_history_per_source.sql"),
    },
    Migration {
        version: "008_dhcp_history_expiry_cap",
        sql: include_str!("../migrations/008_dhcp_history_expiry_cap.sql"),
    },
    Migration {
        version: "009_dhcp_history_extend",
        sql: include_str!("../migrations/009_dhcp_history_extend.sql"),
    },
];


pub const READ_SQL: &str = "SELECT next_chunk::text FROM dhcp_lookup_cursor WHERE tenant = $1";


pub const WRITE_SQL: &str = "INSERT INTO dhcp_lookup_cursor (tenant, next_chunk, updated_at) VALUES ($1, $2::text::bigint, now()) \
                             ON CONFLICT (tenant) DO UPDATE SET next_chunk = EXCLUDED.next_chunk, updated_at = now() RETURNING next_chunk::text";


/// The stored chunk position of the tenant; 0 when there is no row, and 0 with one `warn!` when the read fails or the value is not a number.
pub async fn read_cursor(exec: Executor<'_, '_>, scope: &TenantScope) -> usize {
    let answer = exec(scope.clone(), READ_SQL, Vec::new()).await.map_err(|error| error.to_string());
    let parsed = answer.and_then(|rows| {
        rows.first()
            .and_then(|row| row.first())
            .map_or(Ok(0), |text| text.parse::<usize>().map_err(|error| error.to_string()))
    });
    match parsed {
        Ok(position) => position,
        Err(reason) => {
            tracing::warn!(reason, "dhcp lookup cursor unreadable, start at chunk 0");
            0
        }
    }
}


/// Stores the position; a failure is one `warn!` and the next run starts from the old position (progress may repeat, never skip).
pub async fn write_cursor(exec: Executor<'_, '_>, scope: &TenantScope, next_chunk: usize) {
    let written = exec(scope.clone(), WRITE_SQL, vec![next_chunk.to_string()]).await;
    if let Err(error) = written {
        let reason = error.to_string();
        let outcome = pg_outcome(&error);
        tracing::warn!(reason, "dhcp lookup cursor {outcome}, the next run repeats");
    }
}
