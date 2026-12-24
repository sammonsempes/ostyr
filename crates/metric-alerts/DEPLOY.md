# ostyr-metric-alerts: stopping the service

Written for whoever writes the unit file.

Stages of one pass run in sequence and the stop flag is read before each tenant, each fetch and the store, so the bound below is the sum of the stages (an upper bound; the real worst case is the largest stage). `recover_states` has no stop check between its statements (one per absence rule, at most `MAX_ROUND_STATES`), the store is at most `MAX_ROUND_STATES / MAX_ALERTS_PER_INSERT` rounded up statements (a round stores at most one firing for each state it holds, and a rule with `for_each` counts for 200 states), the fetch is one `timeout_ms` (a rule with `for_each` sends two queries, the stop flag is read before each), and the connection of the pass is cut at `connect_timeout_secs`. Pinned from the consts in `tests/stop_bound.rs`.

stop >= connect_timeout_secs + 1000 x (2 x statement_timeout_secs + 5) + timeout_ms / 1000 + 2 x (2 x statement_timeout_secs + 5)

At the defaults the stop bound is 65145 s. At the ceilings the stop bound is 7223310 s.

A stop asked during the start waits for the start (the interrupt is read between rounds, the first round is then skipped): the migrations of the alerts store run first and a stop never cuts them.

start >= connect_timeout_secs + (migrations + 4) x (2 x statement_timeout_secs + 5) + (max(statement_timeout_secs, MIGRATION_DEADLINE 3600) + 5) + migrations x (migrations + 1) x (max(statement_timeout_secs, MIGRATION_DEADLINE 3600) + 5)

migrations = 10 (the embedded alerts migrations)

At the defaults the start bound is 401070 s. At the ceilings the start bound is 504625 s.

Both are far above an hour: use `TimeoutStopSec=infinity`; in practice the start takes seconds and a long start waits for another process's migration lock. `SIGKILL` cuts a pass mid-statement and a statement already sent may still commit (the next pass re-stores it as a no-op).
