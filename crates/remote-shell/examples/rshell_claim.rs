//! Usage: `rshell_claim <pg.yaml>`; live proof of the shell claim statement: migration of a populated table, a claim race, refusals, triggers.
use core_pg::connect::connect;
use core_pg::migrate::migrate;
use core_pg::scope::{tenant_scope, TenantScope};
use core_pg::settings::parse_settings;
use remote_shell::backend::pg_execute;
use remote_shell::claim_responder::CLAIM_SQL;
use remote_shell::error::StoreError;
use remote_shell::store::{MIGRATIONS, MIGRATION_NAMESPACE};
use remote_shell::store_model::{Param, Statement};
use remote_shell::types::Row;
use std::io::{stderr, stdout, Write};
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;
use tokio_postgres::Client;


const USAGE: &str = "usage: rshell_claim <pg.yaml> | --sql";


const SQL_FLAG: &str = "--sql";


const DEADLINE: Duration = Duration::from_secs(30);


const BEFORE_CLAIM_MIGRATIONS: usize = 10;


const THROUGH_CLAIM_MIGRATIONS: usize = 11;


const OPENED: i64 = 1_800_000_000;


const NOW: i64 = 1_800_000_010;


const EXPIRED_AT: i64 = 1_800_000_005;


const LIVE_UNTIL: i64 = 1_800_000_070;


const RESET_SQL: &str = "UPDATE remote_shell_sessions SET claimed_at = NULL WHERE session_id = 's-live' AND tenant = 'acme'";


const CHANGE_SQL: &str = "UPDATE remote_shell_sessions SET claimed_at = claimed_at + 1 WHERE session_id = 's-live' AND tenant = 'acme'";


const CLOSE_CLAIM_FAILED_SQL: &str =
    "UPDATE remote_shell_sessions SET closed_at = 1800000020, close_reason = 'claim_failed' WHERE session_id = 's-live' AND tenant = 'acme'";


const CLOSE_SECRET_EXPIRED_SQL: &str =
    "UPDATE remote_shell_sessions SET closed_at = 1800000020, close_reason = 'secret_expired' WHERE session_id = 's-next' AND tenant = 'acme'";


const SEED: &str = "
INSERT INTO remote_shell_sessions (tenant, session_id, requester, asset, ticket, opened_at) VALUES
  ('acme', 's-live', 'alice', 'host-1', 'INC-1', 1800000000),
  ('acme', 's-closed', 'alice', 'host-1', 'INC-1', 1800000000),
  ('acme', 's-expired', 'alice', 'host-1', 'INC-1', 1800000000),
  ('acme', 's-other', 'alice', 'host-1', 'INC-1', 1800000000),
  ('acme', 's-late', 'alice', 'host-1', 'INC-1', 1800000100),
  ('acme', 's-next', 'alice', 'host-1', 'INC-1', 1800000000),
  ('globex', 's-live', 'alice', 'host-1', 'INC-1', 1800000000);
INSERT INTO remote_shell_signed (tenant, session_id, agent_id, approvers, max_seconds, idle_seconds, issued_at, expires_at, key_id) VALUES
  ('acme', 's-live', 'pc-1', 'bob', 3600, 900, 1800000000, 1800000070, 'shell-1'),
  ('acme', 's-closed', 'pc-1', 'bob', 3600, 900, 1800000000, 1800000070, 'shell-1'),
  ('acme', 's-expired', 'pc-1', 'bob', 3600, 900, 1800000000, 1800000005, 'shell-1'),
  ('acme', 's-other', 'pc-2', 'bob', 3600, 900, 1800000000, 1800000070, 'shell-1'),
  ('acme', 's-late', 'pc-1', 'bob', 3600, 900, 1800000100, 1800000170, 'shell-1'),
  ('acme', 's-next', 'pc-1', 'bob', 3600, 900, 1800000000, 1800000070, 'shell-1'),
  ('globex', 's-live', 'pc-1', 'bob', 3600, 900, 1800000000, 1800000070, 'shell-1');
UPDATE remote_shell_sessions SET closed_at = 1800000003, close_reason = 'user_close' WHERE tenant = 'acme' AND session_id = 's-closed';
";


async fn claim(client: &Client, tenant: &str, session: &str, agent: &str, now: i64) -> Result<Vec<Row>, StoreError> {
    let params = vec![Param::Text(session.to_owned()), Param::Text(agent.to_owned()), Param::Int(now)];
    let scope: TenantScope = tenant_scope(tenant).map_err(|_refused| StoreError::Invalid { field: "tenant" })?;
    pg_execute(client, DEADLINE, scope, Statement { sql: CLAIM_SQL, params }).await
}


fn outcome(rows: &Result<Vec<Row>, StoreError>) -> String {
    match rows {
        Ok(found) => format!("rows={}", found.len()),
        Err(error) => format!("error={error}"),
    }
}


async fn refused(client: &Client, sql: &str) -> String {
    match client.execute(sql, &[]).await {
        Ok(changed) => format!("accepted changed={changed}"),
        Err(error) => format!("refused {}", error.as_db_error().map_or("other", |db| db.message())),
    }
}


async fn scenario(settings_file: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let settings = parse_settings(&std::fs::read_to_string(settings_file)?, &settings_file.display().to_string())?;
    let client = connect(&settings).await?;
    let second = connect(&settings).await?;
    let mut out = stdout();
    migrate(&client, MIGRATION_NAMESPACE, &MIGRATIONS[..BEFORE_CLAIM_MIGRATIONS], DEADLINE).await?;
    client.batch_execute(SEED).await?;
    let applied = migrate(&client, MIGRATION_NAMESPACE, &MIGRATIONS[..THROUGH_CLAIM_MIGRATIONS], DEADLINE).await?;
    writeln!(out, "migrated_populated applied={applied:?}")?;
    let counts = client
        .query_one("SELECT count(*), count(claimed_at) FROM remote_shell_sessions", &[])
        .await?;
    writeln!(out, "populated rows={} claimed={}", counts.get::<_, i64>(0), counts.get::<_, i64>(1))?;
    let (one, two) = tokio::join!(
        claim(&client, "acme", "s-live", "pc-1", NOW),
        claim(&second, "acme", "s-live", "pc-1", NOW)
    );
    writeln!(out, "race first={} second={}", outcome(&one), outcome(&two))?;
    writeln!(out, "replay {}", outcome(&claim(&client, "acme", "s-live", "pc-1", NOW).await))?;
    writeln!(out, "closed {}", outcome(&claim(&client, "acme", "s-closed", "pc-1", NOW).await))?;
    writeln!(out, "expired {}", outcome(&claim(&client, "acme", "s-expired", "pc-1", NOW).await))?;
    writeln!(out, "at_expiry {}", outcome(&claim(&client, "acme", "s-next", "pc-1", LIVE_UNTIL).await))?;
    writeln!(out, "other_agent {}", outcome(&claim(&client, "acme", "s-other", "pc-1", NOW).await))?;
    writeln!(out, "other_tenant {}", outcome(&claim(&client, "initech", "s-live", "pc-1", NOW).await))?;
    writeln!(out, "not_yet_open {}", outcome(&claim(&client, "acme", "s-late", "pc-1", NOW).await))?;
    writeln!(out, "unknown {}", outcome(&claim(&client, "acme", "s-none", "pc-1", NOW).await))?;
    let globex = claim(&client, "globex", "s-live", "pc-1", NOW).await;
    writeln!(out, "globex_own {}", outcome(&globex))?;
    let good = claim(&client, "acme", "s-next", "pc-1", EXPIRED_AT - 1).await;
    writeln!(out, "next {}", outcome(&good))?;
    let attempts = [
        ("reset_to_null", RESET_SQL.to_owned()),
        ("change_value", CHANGE_SQL.to_owned()),
        (
            "claim_before_open",
            format!(
                "UPDATE remote_shell_sessions SET claimed_at = {} WHERE session_id = 's-other' AND tenant = 'acme'",
                OPENED - 1
            ),
        ),
        ("close_claim_failed", CLOSE_CLAIM_FAILED_SQL.to_owned()),
        ("close_secret_expired", CLOSE_SECRET_EXPIRED_SQL.to_owned()),
    ];
    for (name, sql) in &attempts {
        writeln!(out, "{name} {}", refused(&client, sql).await)?;
    }
    Ok(())
}


fn main() -> std::io::Result<ExitCode> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [flag] if flag == SQL_FLAG => writeln!(stdout(), "{CLAIM_SQL}").map(|()| ExitCode::SUCCESS),
        [settings] => {
            let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
            match runtime.block_on(scenario(Path::new(settings))) {
                Ok(()) => Ok(ExitCode::SUCCESS),
                Err(error) => writeln!(stderr(), "{error}").map(|()| ExitCode::FAILURE),
            }
        }
        _ => writeln!(stderr(), "{USAGE}").map(|()| ExitCode::FAILURE),
    }
}
