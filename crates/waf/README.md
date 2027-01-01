# ostyr-waf

`ostyr-waf <settings.yaml>` renders the routes file into Caddy's native JSON and loads it into the running Caddy. It reloads on a change of the routes or settings file and on `SIGHUP`, and exits 0 on `SIGTERM` or `SIGINT`.

## Settings

`routes_file`, `out_dir`, `admin_socket` and `audit_file` are plain absolute paths. `deadline_seconds` is 1 to 120 (default 30). `recheck_seconds` is 5 to 300 (default 10, applied by a reload): see "Caddy restarts".

`refused_hosts` (optional, at most 16 host names, applied by a reload) lists the names no route may use, such as the platform's own name: a route naming one is refused alone, `reserved host`.

`open_hosts` (optional, at most 1 000 host names, applied by a reload) lists the only names a route may serve without `forward_auth: true`. A route without it is refused alone, `site without sign-in`, unless every one of its hosts is in the list, so a forgotten line closes a site instead of opening it. The list opens nothing that another route protects. Written with no value it is an empty list: every site needs the sign-in. **Without the key nothing is checked**: a route that forgets `forward_auth: true` is open to everyone.

`crowdsec_instance` (optional, `platform` or `own`, fixed at the start: a change while running is refused and audited, restart the service) says which of two CrowdSec containers judges the requests. `platform`, the default, is `172.29.75.11`; `own` is `172.29.82.11`, the CrowdSec of the second firewall. It moves the local API and AppSec together, and it is a choice, never an address. The routes file cannot make it.

- **With `own`, the routes file must hold `crowdsec: {enabled: true}`.** A file without it, or with `enabled: false`, is refused whole: the last good file is still served, and after a restart nothing is.
- The key forgotten on the second firewall, with `enabled: true`: `172.29.75.11` does not answer it, so every request is answered 500. **The key forgotten and CrowdSec off in the routes file: the sites are served unjudged.**
- No route may name either container as its backend, by name (`crowdsec`, `crowdsecown`) or by address.

- `audit_file` must not be the settings file, the routes file, `<out_dir>/caddy.json` or any file in the routes file's directory (the service refuses to start; that directory is watched, and every `ca_file`, `certificate_file` and `key_file` must sit directly in it, except the front pair when `front_directory` is set). On every delivery the open audit file is compared by device and inode with `caddy.json` and the other files the delivery creates in `out_dir`, and must have one link: a symlink, bind mount or hard link made at any time refuses that delivery (audited `denied`, the old configuration kept).
- The directories of the settings file, the routes file and `ca_root_file` must be owned by the service user (root under the shipped unit) and not writable by group or others.
- Caddy must listen for its admin API on `admin_socket` (a Unix socket whose parent directory is 0700 and owned by the service user). With the CrowdSec bouncer (`crowdsec: {enabled: true}` in the routes file) the admin API must never be a TCP port: any local user could read the bouncer key through it. Run Caddy and `ostyr-waf` as the same user (`caddy`) with `RuntimeDirectory=ostyr-waf` and `RuntimeDirectoryMode=0700`.

## The certificate in a directory of its own

`front_directory` (optional, a plain absolute path, fixed at the start) is for a separate process that writes and renews the certificate of `issuer: file`. With it, `certificate_file` and `key_file` must sit directly in that directory and no longer beside the routes file; every `ca_file` stays beside the routes file. Without it nothing changes.

- **Give the writer a mount that holds this directory and nothing else.** The writer runs as the same user as `ostyr-waf` (the directory must belong to that user, 0755 or stricter; the key is 0600), so file modes separate nothing: only the mounts do. `ostyr-waf` needs the directory read-only.
- The service refuses, at the start and at each load, a `front_directory` that is, or holds at any depth, the directory of the routes file, of the settings file, `out_dir`, the directory of the audit file or of the admin socket, `/etc/ostyr-waf/crowdsec` or `/var/log/caddy`; one that sits directly in the routes file's directory; and a `ca_root_file` in it or below it. The comparison is by device and inode, so a bind mount of the same directory is seen. Two mounts of one host tree under different directories are not: use a volume of its own.
- An absent directory or one open to others is refused by name. An empty one is refused for its missing certificate: the first start exits 1 and the restart policy starts it again. Docker doubles its delay up to one minute, so a first pair can take about 60 s to be served.
- A change in the directory is loaded by itself, up to 60 s later, and none is lost: each such load is followed by a wait of 60 s. A renewal often leaves a second load behind it, with its own wait, so only a change that comes after more than two quiet minutes is sure to be loaded at once. A change of the routes file or a `SIGHUP` never waits, and reads the pair again. Write both files under temporary names in this directory, then rename both one right after the other: a load that falls between the two is refused and the next one comes 60 s later.
- A refused pair leaves the old one served. The log and the audit then hold `the certificate pair in front_directory is refused`, followed by the reason.
- The dates are judged when the pair is loaded. A certificate that ends while it is served stays served, and the next start or change refuses the whole file: every name goes down together after a restart. Watch the renewal.
- If the part of the service that follows this directory ever ends by itself, the log says once `the certificate in front_directory is no longer followed until a restart`.
- A valid pair for fewer names takes the missing names off: each of their routes is refused.
- While the pair is bad, a change of the routes file is refused too, and a restart of the service fails.

## No OCSP stapling with a certificate file

With `issuer: file`, `front_directory` set or not, the rendered configuration turns OCSP off in two places. `apps.tls.disable_ocsp_stapling: true` covers the moment Caddy loads the certificate; `apps.tls.automation.policies: [{disable_ocsp_stapling: true}]` covers the check Caddy repeats every hour while it serves it. That policy names no host and no issuer, and Caddy obtains no certificate because of it. Without the two Caddy calls the addresses written in the certificate (its issuer, its OCSP service), so whoever writes the certificate could reach services that only the WAF can reach, and an address that never answers held back every change of the routes. What is lost is the stapled OCSP answer. Visitors see no difference: browsers accept a certificate without one, and Let's Encrypt certificates no longer name an OCSP service. Only a certificate marked "must staple" needs it: do not use one.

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

Every Caddy server a visitor reaches sets `read_header_timeout` 10s, `read_timeout` 30s, `write_timeout` 120s, `idle_timeout` 30s and `max_header_bytes` 65536 (consts in `limits.rs`, not settings). A client that hits a bound has its connection closed by Caddy (431 for oversized headers); requests are not audited. `write_timeout` bounds the whole answer from the end of the request headers, upstream wait included: a client that reads a response slower than the response size over 120 s allows (a 4 MiB export below about 47 KB/s) is cut. A request that needs more than 30 s to be read, such as an upload after raising core-api `body_read_timeout_seconds` above about 20 s, is cut.

A route with `large_transfers: true` has bounds of its own: see "Long transfers".

With `crowdsec: {enabled: true}` Caddy also listens on `127.0.0.1:7422`: its bouncer asks that server, which asks CrowdSec's AppSec. While CrowdSec refuses connections (a restart) a request waits up to 30 s, then is answered 500; it never passes unjudged. A request that AppSec cannot judge, such as one with more than about 490 header fields, is answered 500.

## Long transfers

`large_transfers: true` on a route is for a photo or file site: its uploads and downloads may last up to 2 hours. Absent or `false`, nothing changes; any other value refuses the route, `malformed route`. **It is accepted only when the settings hold `open_hosts`**, the firewall of your own sites; elsewhere the route is refused alone, `large transfers not allowed here`, so a line of the routes file never gives the platform's own firewall a two-hour bound. Deleting `open_hosts` closes these routes at once.

- **Uploads up to 9 GB** (9 000 000 000 bytes): a larger one is answered 413. One sent without its size is cut when it passes that figure. A sender may pause 60 s, and must keep 4 096 bytes per second on average.
- **Downloads have no size limit.** A reader may pause 120 s.
- **The firewall inspects the address, the method, the headers and the first 16 KiB of a body, nothing after them.** The application must bound its own upload size and its disk.
- **The price: a slow visitor can hold a connection to that site for 2 hours**, reading very slowly or after sending 29 MB in advance; each address holds at most as many as the host's connection cap lets it (8 with the shipped rules). The site needs enough workers for that. Other sites are still served, with the two exceptions below.
- **First exception, for every site on the same port: an answer with no content can stay open for 2 hours.** A refusal, a page not found or an empty page does so when the visitor never reads it. Without long transfers it is cut after about 2 to 3 minutes. The limit of connections for each address still holds.
- **Second exception, for the other sites on the same port: a reader who stops completely is cut after about 2 minutes**, instead of 1 minute.
- With `forward_auth: true` the sign-in is asked before the body goes anywhere: without a session the site sees nothing, and a visitor who sends the body slowly is cut within about 100 s. A visitor who never reads the refusal falls under the first exception above.
- A ban, a closed session or a withdrawn key ends no transfer under way, for up to 2 hours. A transfer is written in the access log only when it ends.
- A change of the configuration cuts no transfer. Each change leaves one more connection to the site open for about 2 minutes.
- In CrowdSec's blocking mode only browser forms go up: raw bodies, `PUT` and WebDAV are answered 403 at any size.
- At each new version of Caddy or of the bouncer, run `tests/live-large-transfers.sh` in a lab VM: a test of the crate fails until its two versions are moved.
