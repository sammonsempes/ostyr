# ostyr-ad-export

`ostyr-ad-export <settings.yaml>` reads each tenant's Active Directory over LDAPS every `settings.interval_seconds` and writes one sealed snapshot file per tenant for `ostyr-attack-paths`. It listens on no port. Per tenant and round it opens one outbound TCP connection (and does the DNS lookup of the host in `ldaps_url`).

This slice runs the rounds and the stop. The settings are read once at start: there is no reload yet, and SIGHUP is logged and ignored.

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
