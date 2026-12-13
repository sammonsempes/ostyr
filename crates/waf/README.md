# ostyr-waf

`ostyr-waf <settings.yaml>` renders the routes file into Caddy's native JSON and loads it into the running Caddy. It reloads on a change of the routes or settings file and on `SIGHUP`, and exits 0 on `SIGTERM` or `SIGINT`.

## Settings

`routes_file`, `out_dir`, `admin_socket` and `audit_file` are plain absolute paths. `deadline_seconds` is 1 to 120 (default 30). `recheck_seconds` is 5 to 300 (default 10, applied by a reload): see "Caddy restarts".

- `audit_file` must not be the settings file, the routes file, `<out_dir>/caddy.json` or any file in the routes file's directory (the service refuses to start; that directory is watched, and every `ca_file`, `certificate_file` and `key_file` must sit directly in it). On every delivery the open audit file is compared by device and inode with `caddy.json` and the other files the delivery creates in `out_dir`, and must have one link: a symlink, bind mount or hard link made at any time refuses that delivery (audited `denied`, the old configuration kept).
- The directories of the settings file, the routes file and `ca_root_file` must be owned by the service user (root under the shipped unit) and not writable by group or others.
- Caddy must listen for its admin API on `admin_socket` (a Unix socket whose parent directory is 0700 and owned by the service user). With the CrowdSec bouncer (`crowdsec: {enabled: true}` in the routes file) the admin API must never be a TCP port: any local user could read the bouncer key through it. Run Caddy and `ostyr-waf` as the same user (`caddy`) with `RuntimeDirectory=ostyr-waf` and `RuntimeDirectoryMode=0700`.

## Caddy restarts

Every `recheck_seconds` the service asks Caddy's admin socket whether it still holds the current configuration (`GET /id/<id>`). When Caddy answers 404 (a restarted Caddy runs its bootstrap configuration) or does not answer within `deadline_seconds`, the service delivers the current configuration again (one delivery per check, never beside a reload) and writes one `waf.redeliver` audit record with `reason` `missing` or `no_answer` and `result` `redelivered` or `failed`. A run of failed checks is logged at counts 1, 2, 4, 8 and so on, and once when Caddy holds the configuration again.

## Stopping

A signal received while a delivery is running never cuts it: the delivery finishes its audit record and its `caddy.json` first, then the service exits. A delivery is the read, parse and render of the files (worst case 30 seconds at the size caps, `RENDER_BOUND_SECONDS`, measured on a lab VM), then the validate step, the reload step and a read-back, each under `deadline_seconds`: one delivery takes at most 30 seconds plus three times `deadline_seconds` when Caddy's admin socket hangs. A stop wins over queued reloads: the signal thread raises a stop flag before it queues the stop, a SIGHUP never waits for room in the queue, and no delivery starts once the flag is up. The first interrupt also sets the reload engine's stop flag (`begin_stop`, run by the signal thread itself), which every reload path re-checks after taking the gate: a SIGHUP reload or a file-watcher reload waiting behind a delivery returns without delivering. So the stop bound is the one delivery in flight: 30 + 3 x `deadline_seconds` seconds.

The unit file `packaging/ostyr-waf.service` sets:

- `KillMode=mixed`: only the main process receives `SIGTERM`; the default `control-group` also signals the `caddy validate` or `caddy reload` child, and the delivery in flight is then refused.
- `TimeoutStopSec=400`: above the stop bound for the largest `deadline_seconds` (120): 30 + 360 = 390. With a smaller `deadline_seconds`, keep `TimeoutStopSec` above 30 + 3 x your value; for 5 that is 45.

Before each delivery (the first at start included), staged files `.apply-<pid>.json` left in `out_dir` by an earlier SIGKILL are removed (that exact name pattern only); an `out_dir` with more than 10 000 entries refuses the delivery.

## Signals at start

`SIGHUP`, `SIGINT` and `SIGTERM` are registered before the settings are read, so none of them kills the process during start-up: they are queued and handled once the first delivery is audited and published. A refused or unknown first delivery is audited and exits 1.

## Client address and health checks

Every proxied request carries `Forwarded: for=<TCP peer>` set by Caddy (IPv4 only: an IPv6 client gets a value a core-api backend refuses with 400) and no `X-Forwarded-For`. Active health checks send `Forwarded: for=0.0.0.0`. Health requests per backend per minute are the route's path keys x 60 / `interval_seconds`; keep that under the backend's `rate_max_requests` (core-api: 30 per 60 s), or the backend answers 429 and is marked down (503).

## Client read bounds

Every Caddy server the WAF renders sets `read_header_timeout` 10s, `read_timeout` 30s, `write_timeout` 120s, `idle_timeout` 30s and `max_header_bytes` 65536 (consts in `limits.rs`, not settings). A client that hits a bound has its connection closed by Caddy (431 for oversized headers); requests are not audited. `write_timeout` bounds the whole answer from the end of the request headers, upstream wait included: a client that reads a response slower than the response size over 120 s allows (a 4 MiB export below about 47 KB/s) is cut. A request that needs more than 30 s to be read, such as an upload after raising core-api `body_read_timeout_seconds` above about 20 s, is cut.
