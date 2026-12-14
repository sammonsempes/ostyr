# ostyr-ad-export

`ostyr-ad-export <settings.yaml>` reads each tenant's Active Directory over LDAPS every `settings.interval_seconds` and writes one sealed snapshot file per tenant for `ostyr-attack-paths`. It listens on no port. Per tenant and round it opens one outbound TCP connection (and does the DNS lookup of the host in `ldaps_url`).

The service runs the rounds, the stop and a live reload of the settings (SIGHUP).

## What the service needs

- A non-root user. The exporter refuses to start as euid 0 (`refused: the exporter must not run as root`).
- Read access to `/usr/bin/prlimit`, `/usr/bin/sops`, `/var/empty`, `/proc/self/status`, its own executable, the settings file, every tenant's `ca_file`, `secrets_dir` and the `age_key_file`.
- Write access to each tenant's snapshot directory (a setgid directory owned by the service user, mode 2750, group = the reader group of the consumer; the service user is not a member of that group).
- `/usr/bin/prlimit` must exist: the exporter runs its LDAP work in a child started through it. The compose wiring of this service depends on the image providing it.

## Failure behaviour

- A tenant that fails is logged by name with a fixed class (`credential`, `refused`, `timeout`, `bind_denied`, `over_cap_entries`, `dir_failed`, and so on) once per change of class. The other tenants of the round still run, and the failed tenant's existing snapshot file is not touched (a `dir_sync_failed` leaves the new complete file in place).
- Audit: `audit_file` is opened at start (a failure exits with `audit_file_refused`). One `ad_export.snapshot.failed` record (tenant `all`, parameters `tenant` and `class` only) is appended when a tenant's class changes, and one `ad_export.snapshot.ok` when it returns to ok, at most one per tenant per round. A failed append is logged at ERROR and counted, and the round goes on. A `credential` failure's WARN line carries a fixed `kind` label of the SOPS refusal (`busy`, `timeout`, `tool_refused`, `decrypt`, `home_unreadable`, and so on), never in the audit.
- Each written snapshot logs one INFO line with `entries`, `pages`, `references`, `null_values` and `elapsed_ms`.
- The settings file is refused at start when `tenants x (30 + deadline_seconds + 5)` exceeds `interval_seconds` (30 is the SOPS deadline, 5 the parent's grace over the child's total deadline).

## Heartbeat (optional)

`settings.heartbeat_file` (absolute, clean, start-only) is an empty file the service touches once, at the end of a round in which every tenant's snapshot was written (none failed, none skipped by a stop). A round with any failure class leaves it alone, and so does the wait between rounds: the file's age is the time since the last fully healthy round. At start the service removes a stale file left by a dead run (`remove_stale`), so a fresh file always means a healthy round of this process. Put it on a tmpfs owned by the service user. It must not be, or sit inside the directory of, the settings file, the audit file, the age key, a snapshot file, a CA file, a SOPS file or `secrets_dir` (checked at start and at every reload, by text and by real path).

Health threshold, the largest age that is still healthy:

`interval_seconds + tenants x (30 + deadline_seconds + 5) + 300`

(the interval, every tenant at its longest, and a 300 s margin). The start and every reload refuse a settings file whose threshold exceeds 86 400 s, because `ostyr-healthcheck file-age` accepts no larger maximum age (the refusal names `settings.interval_seconds`). Wire it in the compose healthcheck or the systemd watchdog as `ostyr-healthcheck file-age <heartbeat_file> <threshold>`. An unhealthy answer is a signal only: there is no restart logic here, and a failed round waits the rest of the interval, never a shorter retry (a stuck tenant must not make every other tenant's directory export again, and a denied bind must not repeat and lock the service account).

One verdict covers all tenants: a tenant stuck failing keeps the process unhealthy, so a second tenant's outage adds no new signal. Per-tenant signals are the `ad_export.snapshot.failed` audit record and the consumer's `max_snapshot_age_seconds`. The heartbeat says nothing about the consumer: a written snapshot that `ostyr-attack-paths` then refuses is that service's own heartbeat.

## Reload (SIGHUP)

SIGHUP re-reads the settings file through the core-config reload engine. The first interrupt stops reloads, and the reload thread is joined at stop.

- Live (applied at the next round start; a round in flight keeps the settings it started with): `interval_seconds`, `deadline_seconds`, and per tenant `ldaps_url`, `bind_dn`, `base_dn`, `ca_file`, `bind_password`. The wait for the next round is fixed when a round starts, so a reloaded interval applies after the current wait.
- Start-only, refused and audited `denied` with the field named: `audit_file`, `secrets_dir`, `age_key_file`, `heartbeat_file`, and the ordered `(name, snapshot_file)` pairs (adding, removing, reordering or re-pointing a tenant needs a restart).
- An invalid file keeps the old settings and is audited `denied` with fixed text naming the field, never a value.
- Audit: one `config.reload` record per reload (tenant `all`, module `ad-export`), `changed_settings` listing the keys `tenants[<i>].<field>`. The values of `bind_dn` and `bind_password` are a SHA-256 salted with 32 random bytes read at start from `/dev/urandom` (a failure stops the start), so a change shows without the account being written.
- Accepted by design: a reload may point `ldaps_url`, `base_dn` and `bind_dn` of a tenant at another directory (tenant A's directory then lands in A's own file); whoever writes the settings file is trusted, and the audit names every field that changed.

## Stop

SIGTERM or SIGINT: the tenant in flight finishes (its write included), the remaining tenants of the round are skipped and counted in the log (`stop: tenants skipped`), and the process exits 0. A stop during the wait for the next round exits at once. A second interrupt is logged and ignored.

The longest a stop can take is `SOPS_DEADLINE` + `MAX_DEADLINE_SECONDS` + `PARENT_GRACE_SECONDS`, plus the write of the snapshot:

`30 + 600 + 5 = 635 s`

Run it under a supervisor that gives the process that long and then signals only the main process:

- systemd: `KillMode=mixed` and `TimeoutStopSec=` at or above 635 s plus the write. `KillMode=control-group` is wrong: it SIGTERMs the `prlimit` child and `sops` at once and cuts the round.
- compose: `stop_grace_period` at or above 635 s plus the write, and `init: true`, so that a descendant that left the process group is reaped.

A SIGKILL at the bound leaves the consumer's name holding the old or the new complete file, and a leftover `.<leaf>.ostyr-tmp` is unlinked at that tenant's next write.

## Residuals

- A terminal Ctrl-C reaches `sops` through the shared process group and fails the tenant in flight as `credential`.
- A `setsid` descendant of the child is not covered by the group kill.
- A hung disk blocks the write's `fsync` with no deadline.
- No per-tenant limit exists in the settings: the search runs with the default limits.
