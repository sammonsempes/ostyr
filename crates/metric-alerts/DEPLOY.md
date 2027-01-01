# ostyr-metric-alerts: stopping the service

Written for whoever writes the unit file.

Stages of one pass run in sequence and the stop flag is read before each tenant, each fetch and the store, so the bound below is the sum of the stages (an upper bound; the real worst case is the largest stage). `recover_states` has no stop check between its statements (one per absence rule, at most `MAX_ROUND_STATES`), the store is at most `MAX_ROUND_FIRINGS / MAX_ALERTS_PER_INSERT` rounded up statements (a round stores at most one firing for each of its 1000 states and one for each of 1000 rules that cannot be judged: 2000; a rule with `for_each` counts for 200 states and adds at most 202, one for each of 200 machines without a total, one for its own bound and one when it cannot be judged, so five of them make 2010), the closing of the alerts of series that are back to normal is three more statements at most (two reads of open alerts and the close in flight: the stop flag is read before each close), the fetch is one `timeout_ms` (a rule with `for_each` sends two queries, the stop flag is read before each), and the connection of the pass is cut at `connect_timeout_secs`. Pinned from the consts in `tests/suite/stop_bound.rs`.

stop >= connect_timeout_secs + 1000 x (2 x statement_timeout_secs + 5) + timeout_ms / 1000 + 8 x (2 x statement_timeout_secs + 5)

At the defaults the stop bound is 65535 s. At the ceilings the stop bound is 7266540 s.

A stop asked during the start waits for the start (the interrupt is read between rounds, the first round is then skipped): the migrations of the alerts store run first and a stop never cuts them.

start >= connect_timeout_secs + (migrations + 4) x (2 x statement_timeout_secs + 5) + (max(statement_timeout_secs, MIGRATION_DEADLINE 3600) + 5) + migrations x (migrations + 1) x (max(statement_timeout_secs, MIGRATION_DEADLINE 3600) + 5)

migrations = 12 (the embedded alerts migrations)

At the defaults the start bound is 567030 s. At the ceilings the start bound is 684865 s.

Both are far above an hour: use `TimeoutStopSec=infinity`; in practice the start takes seconds and a long start waits for another process's migration lock. `SIGKILL` cuts a pass mid-statement and a statement already sent may still commit (the next pass re-stores it as a no-op).

## `close_after`

An alert whose measure is back to normal for `close_after` is closed by the service, with the actor `metric-alerts`. An absence rule needs a `close_after` of at least 3 times its `interval`: a file with less is refused with the rule and the field, at start and at reload. Correct such a file before an upgrade.

## Bounds of an `except`

`except` leaves machines or label values out of a rule with `for_each`. It holds at most 200 values of 1 to 128 bytes, and at most 40000 bytes once written in the URL of the request to ClickHouse: the name of each parameter counts for about 23 bytes, a letter or a digit for 1, `/` and most other signs for 3, an accented letter for 6, a backslash for 6. 200 values of 128 plain letters fit (30290 bytes); 200 of 128 slashes do not (81490). A file over a bound is refused with the rule, the number found and the bound, and the old rules stay.

A request whose whole URL would pass 65534 bytes is never sent: the log says `metric fetch failed: the request URL is N bytes, at most 65534 allowed, no query was sent`, that rule counts one failed read (`url_too_long`) in the round, and the other rules run. A file that loads cannot reach it (64875 bytes at the worst).

## `share_of`

`share_of: <metric>` on a rule with `for_each` and a `threshold` condition judges the value over that metric of the same set and minute: `metric: system.filesystem.free`, `share_of: system.filesystem.limit`, `threshold: 0.05`, `clear: 0.08`. Both levels are above 0 and below 1; any other use is refused with the rule and the reason. The summary of the alert holds `value`, `total` and `share` at its first round. A disk that sends values and no usable total is not judged: one alert a day, `not_watched=some`, names its machine; `causes` in its summary holds one or more of `too_many`, `no_total` and `hour_limit`. Update the agents first: one that sends the space kept for root as free is told late.
