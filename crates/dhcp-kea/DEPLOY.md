# ostyr-dhcp: stopping the service

Written for whoever writes the unit file.

## What a stop does

`SIGTERM` or `SIGINT` never cuts a round. The first one stops the reload sources at once (the file watches and the `SIGHUP` threads, so no reload is applied or audited after the interrupt; a reload already in flight finishes and is audited), then the service finishes the round in flight and exits 0. A round is never cut: dropping a database client does not cancel the statement on the server, which would then commit after the exit with nothing logged. A second interrupt is logged by name (`second interrupt ignored`) and changes nothing. `SIGKILL` is the only way to cut a round, and a statement already sent may still commit; the next start reads the lease file from its beginning and both stores are idempotent.

A stop asked before the first round starts skips it: nothing is written to the history or the alerts.

## How long it can take

One round is bounded, and so is the stop:

TimeoutStopSec >= connect_timeout_secs + statements x (2 x statement_deadline_seconds + 5)

- `connect_timeout_secs`: the pg connection (the pg settings file, default 5).
- statements = 25: at most 10 history statements (a poll reads at most 10000 lines, stored in groups of 1000), 1 pressure alert, 1 cursor read, 10 already-alerted lookups, 1 insert of the device alerts (at most 200, in batches of 500), 1 insert of the loss alert and 1 cursor write.
- 2 x statement_deadline_seconds + 5: one statement is cut by the server at `statement_deadline_seconds` per protocol message (two windows) and by the client 5 s later (the setting is 1 to 600).

With `statement_deadline_seconds` 30 and the default connect timeout the bound is 1630 s. At the ceiling (600) it is 30130 s. A reload of `statement_deadline_seconds` during a round does not change that round's bound: the round holds the value it started with.

Set `TimeoutStopSec` to the bound of your configuration plus a margin (for example 1700 with 30), or lower `statement_deadline_seconds` to shorten it. A database that answers every statement just before its cut keeps a stop waiting for the whole bound; a supervisor that then sends `SIGKILL` cuts the round mid-statement, a statement already sent may still commit with no log line, and the next round repeats what the lease file still holds.

## How long the start can take

A stop asked while the service starts ends the start at once: the migrations race the interrupt, so a stop while they wait on the migration lock exits 0 without a round. A migration statement already sent may still finish on the server after the exit (the migrations are idempotent and namespaced), and no alert or history row is written by the service.

## The round cap

The service stops with the error `round_cap_reached` and exit code 3 after 10000000 rounds (more than 3 years at the 10 s minimum interval), so the supervisor restarts it; a clean stop is exit 0.


## Lease history retention

The history says which device held which address, and when. The optional key `retention_days` in the service settings file sets how many days it is kept: a whole number from 1 to 3650, 400 when absent. The file is read again without restart (file watch or SIGHUP).

Lowering it **deletes the older rows for good** (at most 10 000 per source each time a round stores a lease); raising it again brings nothing back.
