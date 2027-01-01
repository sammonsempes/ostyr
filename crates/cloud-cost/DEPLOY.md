# Deploying `ostyr-cost`

`ostyr-cost <service.yaml>` fetches new FinOps FOCUS export objects from S3 buckets, loads them into ClickHouse, evaluates the tenant's budgets from the loaded figures and stores the budget alerts through the alerts store (PostgreSQL). One process serves one tenant. Rounds run one interval apart (the next round starts one interval after the previous one ended). The cost read route is a separate service.

## Settings files

```yaml
tenant: acme
pg_settings: /etc/ostyr/cost/pg.yaml
audit_file: /var/lib/ostyr/cost/audit.log
sources_file: /etc/ostyr/cost/sources.yaml
budgets_file: /etc/ostyr/cost/budgets.yaml
clickhouse_settings: /etc/ostyr/cost/clickhouse.yaml
interval_seconds: 3600
```

- Start-only (a change is refused and audited as denied; restart to apply): `tenant`, `pg_settings`, `audit_file`, the three file paths, the `secrets_dir` named in the sources file, and the `tenant` of the ClickHouse settings (it must equal `tenant`).
- Live (watched, validated, swapped atomically, audited under tenant `all`, applied by the next round, never by the round in flight): `interval_seconds` (60 to 86 400), the contents of the sources file, the budgets file and the ClickHouse settings file. `SIGHUP` reloads every file. A reload that fails validation keeps the old configuration and is audited as denied; it carries counts and digests only (sources, budgets, foreign sources), never a path or a name.
- Heartbeat (optional, start-only): `heartbeat_file: /run/ostyr/cost/heartbeat` is an empty private file the service creates and touches after every healthy round and every 60 s of the pause that follows while healthy; point the compose healthcheck at it (`ostyr-healthcheck file-age <path> <max age>`, the age at least `interval_seconds` + the longest round + 300 s). A round is unhealthy when a store cannot be reached or refuses, the clock is unreadable, a source fails, an object is refused for a store or network reason, a month cannot be evaluated or its alerts cannot be stored; an object refused for its own content (too large, bad gzip, unreadable, too many accounts, a ClickHouse parse refusal) stays healthy. After an unhealthy round the next one starts within 300 s. The path must be absolute, without `..`, and neither a settings file nor below the directory of a password, CA, credentials or audit file or of `secrets_dir`; the service removes a stale file at start.
- A source whose `tenant` is not the service tenant is refused alone and named by id (`foreign_sources`); the others run.
- A FIFO or a file over the cap is refused; a symlink to a regular file is followed, like every core-config file.
- A budget name must be unique (it makes the alert id) and has no leading or trailing space.

## Credentials

- S3 access and secret keys: the file named by each source's `credentials` (`<tenant>/<name>`) under `secrets_dir`, read through `open_secret` (regular file, owned by the service user or root, mode 0600, two lines), once per source per round.
- ClickHouse password: the `password_file` of the ClickHouse settings, read through `open_secret` at each load and each read, never cached, so a rotation needs no restart.
- None of them, no presigned URL and no object key reaches a log: an object is named by the first 16 hex characters of the SHA-256 of its key.

## ClickHouse user

The service uses one ClickHouse user for the loads and for the budget reads. It is a writer, distinct from the reader of the cost read route, with rights on the cost database only (`CREATE DATABASE` because every load runs `CREATE DATABASE IF NOT EXISTS`, which ClickHouse checks even when the database exists; the grant is scoped to that one database):

```sql
GRANT SELECT, INSERT, ALTER DELETE, CREATE DATABASE, CREATE TABLE ON <database>.* TO <user>
```

The user has no `readonly` profile (each read sends `readonly=2` itself), no row policy on `system.*` or on the cost tables, and no `ALTER SETTINGS PROFILE` or `CREATE ROW POLICY` grant. Residual: one writer shared by every tenant's process can delete any tenant's rows (every statement binds the tenant in the code, the server does not enforce it); the same holds for the PostgreSQL user and the ledger tables. Give each tenant's process its own database and user where that matters.

## ClickHouse reader of the cost route

`GET /costs/daily` (`cost_router`, mounted by the platform when its module `cost` is selected) reads with its own user, never the writer above (`cost_backend` refuses a reader named among the loader users). It needs `SELECT` on the cost table and on `<table>_load_state` only:

```sql
GRANT SELECT ON <database>.cloud_cost_daily TO <reader>
GRANT SELECT ON <database>.cloud_cost_daily_load_state TO <reader>
```

No `readonly` profile, no row policy on `system.*`, on the cost table or on the state table, no `ALTER` or `INSERT`. Its `timeout_ms` is at most 60 000 (a read holds one of four permits for that long).

## Stopping

`SIGTERM` and `SIGINT` never cut a load or a read: the unit in flight (one object with its ledger row, or one evaluation read or alert insert) finishes, objects and sources not reached count `stopped` and nothing is written for them, the evaluation of the round then runs to its end, then the process exits 0. Shutdown order: round ended, file watcher stopped, `SIGHUP` worker joined, then the reload gate.

The longest stop is the larger of the start and of one fetch unit plus the whole evaluation. Every term is built from core-pg's constants: a database query takes at most `2 x statement + 5` seconds, a script `deadline + 5`.

`start bound = 2 x connect_timeout_secs + script(statement) + script(migration deadline) + 4 x query + 12 x (migration deadline + 5)`

`fetch unit = max(3 x query + 10 x source timeout, 4 x query + source timeout + load timeout)`

`evaluation = 3 x months x load timeout + ceil(alerts / 500) x query`

`stop bound = max(start bound, fetch unit + evaluation)`

With the defaults (`connect_timeout_secs` 5, `statement_timeout_secs` 30, source `timeout_ms` 60 000, ClickHouse `timeout_ms` 30 000), 24 months and the most alerts one round can build (239 616) the start bound is 47 170 seconds, the fetch unit 795, the evaluation 33 360 and the stop bound 47 170 seconds. A typical round (1 month, no alert) has an evaluation of 90 seconds and a stop bound equal to the start bound, 47 170 seconds. At the ceilings (every timeout at its maximum, 3 600 seconds for the database and 600 000 ms for S3 and ClickHouse) the stop bound is 3 531 620 seconds. All of these are over an hour: set `TimeoutStopSec=infinity` and `Restart=on-failure` in the unit (PostgreSQL down at start exits 1 and the supervisor starts it again) and stop the service only when a stuck round is not expected to end; a `SIGKILL` can leave a ClickHouse load `in_progress` (the next load of the same export, or the documented `ALTER TABLE ... DELETE` in the crate notes, clears it) and a database statement committing unlogged.

The start bound is reached only when another service holds the migration lock. Residual: the alert `migrate` retries on foreign progress and may run up to 6 more `read_applied` queries (about 390 seconds at the defaults), likely when several `ostyr-cost` processes start together; the local password and credential file reads are not counted.

## Rounds and what the log says

Each round logs `round done` with every count of the fetch (`listed`, `skipped_key`, `already_loaded`, `already_refused`, `loaded`, `deferred`, `incomplete_listings`, `in_backoff`, `permanent_refused`, `transient_refused`, `seen_full`, `deletes_deferred`, `failed_sources`, `stopped`) and `budgets evaluated` with the evaluation counts; a non-zero `skipped_key`, `deferred`, `incomplete_listings`, `seen_full`, `deletes_deferred`, `failed_sources` or `stopped` is followed by `round incomplete` naming it.

- A failed load leaves the object unledgered as a transient refusal: retried after 15 minutes, doubling to 24 hours, at most 10 transient refusals per source per round (the rest `deferred`). Outcomes are worded `load_failed` (the server refused), `load_unknown` (timeout or unreachable after the request left), `ledger_unknown` (the ledger write failed after a successful load, the next round reloads the same export idempotently), `alerts_failed`, `alerts_unknown`, `refused` (the object itself was refused).
- A month whose figures cannot be read is `budgets_unevaluated` with its class (never read as "no alert") and is tried again next round, as is a month whose alert store failed or is unknown; the retry list lives in memory, so a restart forgets a past month until a later export touches it. Months beyond the 24 of one round are counted in `months_skipped`.
- A clock that cannot be read refuses the round (`clock_unusable`).
- Alert ids carry the budget name's digest, the month and the percent or day, never an amount: a renamed budget alerts again, an edited `monthly` does not.
