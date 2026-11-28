# ostyr-detect

Stream detection service: events from NATS JetStream through the correlation rules into the alert store, and, with a `retro` section, a scheduled retro run over ClickHouse that raises alerts for the base rules tagged `ostyr.retro`.

## Retro settings

```yaml
sink: postgres
retro:
  tenants: [tenant-a, tenant-b]
  reader:
    url: "https://clickhouse.example:8443"
    user: retro_reader
    password_file: /etc/ostyr/clickhouse-retro.password
    database: ostyr
    timeout_ms: 300000
    max_rows: 10000
    max_execution_seconds: 300
    max_rows_to_read: 10000000000
```

`retro.tenants` and the presence of the section are read at start only (a change is refused and audited); `reader` is read again on every reload. `retro` needs `sink: postgres`. The state directory `checkpoint_dir` is created `0700` and must belong to the service user: the service refuses a directory open to group or others, or one reached through a link.

## Stop bound

An interrupt (SIGINT or SIGTERM) ends the service after the retro step in flight: one step is never cut, because a statement dropped by the client may still commit on the server. The longest wait is

`start phase + read timeout + connect + chunks x insert window + fsync`

with `read timeout` = `retro.reader.timeout_ms` (at most 300 s), `connect` = `connect_timeout_secs` + one insert window (the schema check), `insert window` = 2 x `statement_timeout_secs` + 5 s, `chunks` = (`max_rows` + 2) divided by 500 rounded up, `fsync` = 5 s. For `timeout_ms` 300000, `max_rows` 10000, `statement_timeout_secs` 30, `connect_timeout_secs` 5 and a start phase of 60 s the bound is 1800 s. Set `TimeoutStopSec` above the bound of your own settings. A SIGKILL from the supervisor before it can leave a statement running in the database after the process is gone.
