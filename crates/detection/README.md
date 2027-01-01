# ostyr-detect

Stream detection service: events from NATS JetStream through the correlation rules into the alert store, and, with a `retro` section, a scheduled retro run over ClickHouse that raises alerts for the base rules tagged `ostyr.retro`.

## Late events

A host that was cut off, or held back by the rate limit, sends its events late. A rule that one event can satisfy (`event_count` with `gte: 1`, as every shipped rule except `ssh-password-refused-seen` and `probe-unsure-seen`, which need 10 events, and `ssh-password-guessed`, which needs 5 refused passwords and then an accepted one) judges a late event like any other, whatever its age, and the alert carries the event's own time. A rule that needs several events judges a host's backlog in a window of its own, so newer events do not hide it and one machine with a wrong clock does not affect the other groups. An event dated after the message bus stored it is judged, and shown, at the time it was stored; the service logs `events dated after their receipt` with a count, the sign of a machine whose clock is fast. An event older than that window by more than the rule's timespan is missed: the service counts it and logs `late events not judged by a rule over several events`. When too many groups or events fill a rule's windows, the oldest are dropped and an alert can be missed: the service logs `windows full, oldest groups or hits dropped` with both counts. The windows of one rule are also held to 64 MiB (8 MiB for late events): over that, the groups that weigh most lose their oldest events, and the service logs `windows over budget, heaviest groups cut` with both counts. These lines are written at most once a minute for a tenant, with the sum since the last ones: what a machine that went silent holds back is told when the minute ends, or when the service stops. The memory this takes can stay well above what the windows weigh: up to 500 MiB was measured for one rule with full windows. A name over 1 024 characters is kept in the windows as its first 1 024 characters and a digest of the whole, logged as `events with a text cut in the windows`; its alert names no machine or user and says `too_long`. An event the message bus delivers again counts once while a window holds it.

With the PostgreSQL sink, an alert stored more than 60 s after its event never folds into an alert raised on time: it opens its own, which shows the event's time, and later late repeats of the same `dedupe` key fold into that one. Its summary holds `delay_seconds`, the whole seconds between the event and the storage: `null` within a minute, negative when the event is dated after the storage (only when the clocks of the platform's own hosts disagree). The event's time is the sender's own unless it is in the future, so a slow clock shows there too.

When the bus dropped events before detection read them (it was stopped for a long time, or too many came at once), the service raises one alert, `detection.events-lost` (high), titled with their number. The first comes 5 minutes after the first loss was seen, so that it holds the whole number of a short flood; the next ones an hour apart, or sooner when the loss is at least ten times the last number told. A clean stop tells at once what was not told yet. A correlation rule may not take this id: the file is refused.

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

`retro.tenants` and the presence of the section are read at start only (a change is refused and audited); `reader` is read again on every reload. `retro` needs `sink: postgres`. `heartbeat_file` (optional, absolute, start-only) is touched at a bus-loop cycle boundary once a minute while the loop completes cycles whose bus fetch (and, with the PostgreSQL sink, alert commit) was answered and the retro thread runs, for `ostyr-healthcheck file-age`; put it on a tmpfs owned by the service user. The state directory `checkpoint_dir` is created `0700` and must belong to the service user: the service refuses a directory open to group or others, or one reached through a link.

## Stop bound

An interrupt (SIGINT or SIGTERM) ends the service after the retro step in flight: one step is never cut, because a statement dropped by the client may still commit on the server. Once the stop is asked the retro insert refuses a reconnect (a reconnect migrates the schema and may wait for the migration lock), so at most one connect is in flight. The longest wait of the retro thread is

`start phase + read timeout + connect + chunks x insert window + fsync`

with `start phase` = 2 x 5 s (an allowance for the two local file steps of the start, the state directory check and the cursor file read and prune, the pruning fsyncing twice), `read timeout` = `retro.reader.timeout_ms` (at most 300 s), `insert window` = 2 x `statement_timeout_secs` + 5 s (core-pg `QUERY_WINDOWS` and its client margin), `chunks` = (`max_rows` + 2) divided by 500 rounded up, `fsync` = 5 s per fsync of the final cursor save (an allowance of two fsyncs, as the prune), and `connect` = `connect_timeout_secs`, plus 4 insert windows (the reads of the schema check), plus the bootstrap under the migration lock and each of the 12 migrations pending at the migration deadline (core-pg `migration_deadline`: at least 3600 s, plus its margin of 5 s), plus one retry (a read and a migration) per migration. For `timeout_ms` 300000, `max_rows` 10000, `statement_timeout_secs` 30 and `connect_timeout_secs` 5 the bound is 92850 s. The connect term dominates: it is the worst case of a migration lock held by another service for the whole migration deadline, and an up to date schema reaches only a small part of it. The bound covers the retro thread only: the live loop's commit in flight and its final `save_all` come on top of it, as an upper bound (the live loop and the retro thread run at once, so the two overlap). Set `TimeoutStopSec` above the bound of your own settings, or accept that the supervisor ends the service with a SIGKILL, which can leave a statement running in the database after the process is gone.
