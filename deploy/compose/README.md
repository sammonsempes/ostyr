# Ostyr platform with Docker Compose

One host runs the web interface (`web`, TLS port `9443`) in front of the platform API (`alerts`, `cases`, `cmdb`, `risk`) and its own PostgreSQL 16. The two containers talk over TLS, every secret is a file under `secrets/` (never in Git, never in an environment variable), and state lives in two named volumes: `pgdata` and `state` (audit log).

See [docs/quickstart.md](../../docs/quickstart.md) for the whole path from a bare server to a first alert on one endpoint.

## Install in one command

On a fresh Ubuntu 24.04 host with Docker, the Docker compose plugin, `curl`, `age` and a Rust toolchain for root (`build.sh` builds with `cargo`; a host behind a proxy sets it in root's `~/.cargo/config.toml`), from a clone whose whole path is root-owned (for example `/srv/ostyr`). The server needs a disk of 60 GB, with at least 40 GB of it free:

```sh
sudo ./install.sh ostyr.example.org
```

`install.sh <public-host> [--new-admin-link]` runs, as root, restarts itself under `env -i` (fixed `PATH`, `HOME=/root`, `LC_ALL=C`: nothing of the caller's environment survives), gives you the private key of the backups at the terminal (step `backup-key`, see "Backup"), then runs `init.sh`, `build.sh`, `docker compose --profile passkey up -d`, waits (up to 5 minutes) until every service is running (healthy where it has a check) or has completed (`natsinit`, `chschema`) and the API and the passkey enrolment page answer over TLS, then installs the watch of the platform services (`stack-watch.sh`, step `stack-watch`, see "Watch of the platform services"; what it refuses is checked before anything is changed), then registers the login decoy's passkey (`ostyr-passkey-enrol decoy`, step `decoy`, before any real account exists), then creates the first administrator in Zitadel (see "Administrator" below), makes the first backup and turns on its timer (step `backup`), turns on the timer of the feeds (step `feeds`) and prints one single-use enrolment link. The steps `backup` and `feeds` do not stop the installation when they fail: they name the command to run. Without a backup, the last line says `NO BACKUP`. It prints the web URL (`https://<public-host>:9443/login`), the CA file to trust (`secrets/ca.crt`) and the file holding the administrator's user id, `secrets/admin-user` (root 0600: `user` and `user_id`, no secret). There is no password and no TOTP secret anywhere: the administrator logs in with a passkey only. `<public-host>` must be a DNS name (letters, digits, `.` and `-`): a passkey is bound to a domain, so an IPv4 address is refused before any step with a fixed message (an `/etc/hosts` line naming the server is enough for a lab); `-x`, spaces, `;` or a newline are refused too. Every failure stops with the step named (`install: step build failed`); fix the cause and rerun, every step is idempotent. A rerun on an installed stack (`secrets/install-done` names its host) runs the `decoy` step again (the decoy passkey is present or gets registered; it needs `passkeyenrol` running and says so by name), prints no link and names the flag `--new-admin-link`; another host name is refused. `--new-admin-link` runs the same `decoy` step before the link; if it fails (`install: step decoy failed`) no link is issued.

**WAF files (no service yet).** `build.sh` also builds the image `ostyr-waf:local` (Caddy 2.11.9 built from source at image build time, checked by `go.sum`, the Go checksum database and a SHA-256 of the binary, and `ostyr-waf`: the Go tarball named by `lab/images/pins.tsv` is downloaded into `target/deploy-compose/downloads` and the build fetches modules from proxy.golang.org, so the host needs Internet access at build time; behind a proxy put `go1.26.11.linux-amd64.tar.gz` there first and pass the proxy to `docker build`) and `init.sh` writes `secrets/waf/` once for a DNS host: `front.key` and `front.crt` (P-256, valid for the public host name only, signed by the compose CA), `upstream-ca.crt`, `routes.yaml` and `settings.yaml`. A `secrets/` made before this step is refused by name: the front certificate needs the CA key, which `init.sh` deletes, so the only fix is to remove every TLS file and rerun, which changes the CA and breaks every agent bundle.

**CrowdSec image.** `build.sh` also builds `ostyr-crowdsec:local` (`build.sh crowdsec` builds only it): Ubuntu 24.04 by digest, the CrowdSec 1.8.2 package named by the `waf-crowdsec-deb` row of `lab/images/pins.tsv` (unpacked with `dpkg-deb -x`, no package source in the image, no maintainer script), then the hub from the committed `config/crowdsec/hub-tree.tar` (index, items and data files, checked by SHA-256 in `build.sh` and in the Dockerfile, never fetched, no `cscli hub update`), the nine WAF collections installed from it, the installed item list diffed with `config/crowdsec/hub-baseline.raw` and every data file (CRS rules and lists) against `config/crowdsec/data-files.sha256`; the rules and data stay in the image layer. The configuration is `config/crowdsec/` (offline: no online client or console, no hub update at start, Prometheus off, logs to stdout, LAPI `172.29.75.11:8081`, AppSec `172.29.75.11:7422`, SQLite under `/var/lib/ostyr-crowdsec-state/db`). Network at build time (a customer host needs these): `packagecloud.io` (and its CDN, `*.cloudfront.net`) for the package, `version.crowdsec.net`, `proxy.golang.org` and `sum.golang.org` for Caddy; at run time the image sends nothing (checked: no IPv4 or DNS packet on its bridge). The MaxMind GeoLite2 databases (GeoLite2-ASN and GeoLite2-City, MaxMind end user licence, not AGPL-compatible) are not pulled by these nine collections (measured 2026-12-07); if an operator adds a hub item that needs them (`crowdsecurity/geoip-enrich`), the build downloads them on the customer's host from `hub-data.crowdsec.net`, Ostyr never ships them, and the manifest check then fails until the manifest is bumped in a reviewed commit. A hub or data drift stops the build: the failing `diff` names each item or file. Bump procedure: run the build once (or `cscli hub list -o raw` in the failing image), review the item-by-item diff against `lab/images/crowdsec-hub-baseline.raw`, replace the baseline, the `waf-hub-index` row of `lab/images/pins.tsv` with its date, the digest in `image/crowdsec.Dockerfile` and in `tests/static-test.sh`, and the manifest `config/crowdsec/data-files.sha256` (the `waf-crowdsec` lab image keeps its own with the two GeoLite2 lines).

**The first login** is the link `admin_enrolment_link: https://<public-host>:9445/enrol#default.<code>`, opened in a browser that trusts `secrets/ca.crt`: it registers the administrator's passkey. The link is single use and expires after 60 minutes. It is printed once, to the terminal only: `install.sh` never writes it to a file, a log or an argument, but a terminal that records the session (a `sudo` I/O log with `log_output`, `script`, tmux logging, a shell history of a pasted link) keeps it until it is used or expires. If the link was not shown, was lost, or the step `admin-link` failed (`install: step admin-link failed: run install.sh <public-host> --new-admin-link`; the install itself is then complete), run:

```sh
sudo ./install.sh <public-host> --new-admin-link
```

It refuses by name, before anything is printed, when `secrets/install-done` is absent or names another host, when `secrets/admin-user` is absent (a stack made by an older installer: use the recovery below) or malformed, or when `passkeyenrol` is not running. Each new link cancels every earlier link of the administrator (a link is never left live beside the new one). A new link never removes a passkey that is already registered: if the earlier link may have been seen by someone else and was used, the registered passkey may be theirs, so use the recovery below (`zitadeladmin delete`, then a rerun); if it was not used, `--new-admin-link` is enough. If the command that issues a link fails or prints anything else than a link, `install.sh` revokes every code of the administrator and prints nothing of the output.

### CrowdSec in front of the WAF

Two services run it (T988C3b). `crowdsecinit` is a one-shot with no network at all (`network_mode: none`, uid 61182): it registers the local machine (`cscli machines add --auto`) and, only when `bouncer.key` does not exist, the bouncer `caddy` (`cscli bouncers add caddy -o raw`, umask 0277, into the file, nothing printed, never in an argument or an environment value). A key file whose bouncer is not in the database is refused by name and never registered again: remove the volume `crowdsecstate` (it holds bans and alerts, which are lost with it) and run `docker compose up -d` again. `crowdsec` (uid 61182, read-only, no capability) sits on its own internal network `waf_cs` (172.29.75.0/24: the `waf` at .10 and `crowdsec` at .11, nothing else), publishes no port and listens on `172.29.75.11:8081` (local API) and `172.29.75.11:7422` (AppSec). The `waf` reads the bouncer key through Caddy's `{file./etc/ostyr-waf/crowdsec/bouncer.key}` placeholder from one read-only subpath mount of `crowdsecstate` (`bouncer/`, 0750 61182:61183, the key 0440); `wafapply` mounts only a non-secret stand-in file (`config/waf-key-stand-in`) because `caddy validate` insists on a non-empty file. `crowdsecinit` registers a second bouncer `caddy-own` the same way (R04F1), from a fixed list of two names written in the script: its key is `bouncer.key` in the volume `crowdsecownkey`, mounted at `bouncer-own/` (0750 61182:61183, setgid, the key 0440) in `crowdsecinit` only; a future second WAF instance mounts that whole volume read-only. A rerun registers nothing and rotates nothing. A key file whose bouncer is not in the database is refused by name, and for `caddy-own` the refusal says to remove the volumes `crowdsecstate` and `crowdsecownkey`. A failure on either bouncer fails `crowdsecinit`, so `crowdsec`, `waf` and `install.sh` stop too: fail closed by design. The health check keeps watching the bouncer `caddy` only, so a `caddy-own` that never pulls leaves `crowdsec` healthy. The WAF fails closed: a silent or saturated AppSec refuses every request with 500 after 2 seconds, and CrowdSec down refuses every request. Named residuals: one source can saturate AppSec and refuse every other client until a per-source cap bounds it, and a distributed source still can afterwards (the WAF 500 count is alerted); bytes past 16 KiB of a body are not inspected (key-authenticated sender routes such as OTLP and phishing mail accept more, and so do web-ui session forms up to 99 328 bytes); a wrong bouncer key makes every request 500 with the waf error `appsec component not authenticated: 401`; every public server speaks HTTP/1.1 only (browsers lose HTTP/2). AppSec runs 2 routines and needs at least 2 vCPUs on the server (`routines: 2` in `config/crowdsec/appsec.yaml`; never set it above the vCPU count). The `crowdsec` healthcheck (`cscli lapi status`, AppSec accepting on 7422, and the last pull of the bouncer `caddy` within 120 seconds: CrowdSec 1.8.2 updates a bouncer's last pull once a minute) prints nothing: a wrong key, a stopped WAF or a route file without CrowdSec makes it `unhealthy`, which `install.sh` reports.

The access log (T988C4): once `crowdsec:` is enabled the WAF writes Caddy's filtered access log (no header maps, no query string) to `/var/log/caddy/access.log` on the volume `waflog`, a 40 MiB tmpfs owned by uid 61183 that only the `waf` (read-write), the one-shot-then-holder `waflogkeep` (uid 61183, creates the file under umask 0137 and keeps the tmpfs alive, because a local tmpfs volume is unmounted and emptied when its last container stops) and `crowdsec` (read-only, extra group 61183) mount; `wafapply` validates against its own 1 MiB tmpfs at the same path. `crowdsec` and `waf` start only after `waflogkeep` is healthy (the file exists), because CrowdSec never reads a file that did not exist when it started. CrowdSec reads it through `config/crowdsec/caddy.yaml` and the local parser `config/crowdsec/non-syslog.yaml` (the image's raw stage is empty, so the Caddy line parser would never match). The image installs no `whitelist-good-actors`. R04F1: `crowdsec` also reads a second log, `/var/log/caddy-own/access.log` on the volume `wafownlog` (a second 40 MiB tmpfs, held by `wafownlogkeep`, a copy of `waflogkeep`; `crowdsec` mounts it read-only and waits for it healthy, always, profile or not), through `config/crowdsec/caddy-own.yaml` with the source tag `caddy-own`; the local parser `ostyr/non-syslog` accepts exactly the tags `caddy` and `caddy-own` (the tag must start with `caddy`, because `crowdsecurity/caddy-logs` filters on that program prefix). The tag separates parsing only: decisions are shared. The `waf` container log is capped at 3 x 10 MB because a full `waflog` makes Caddy write about 150 bytes to stderr per request. Lines are lost when the three containers stop together. The shipped profile stays detection only: a log scenario gives an alert, not a ban.

A fresh install writes `crowdsec:` with `enabled: true` in `secrets/waf/routes.yaml`. An install made before this slice keeps its `routes.yaml` (the installer never edits it): add these two lines at the top level, above `routes:`, and `wafapply` applies them within seconds:

```
crowdsec:
  enabled: true
```

The shipped profile only detects: it records alerts and takes no decision, so a CRS match is logged and not blocked (blocking mode and the ban profile are a separate decision). A ban made by hand (`docker compose exec crowdsec cscli decisions add --ip <address>`) is enforced at the WAF within the bouncer's ticker (10 seconds).

The `crowdsec` health check also sends one unauthenticated `GET /` to AppSec and requires its `401 Unauthorized`, so an AppSec that accepts connections and never answers turns the container `unhealthy` within 30 failed probes (about 5 minutes). It proves that AppSec serves HTTP, not that it inspects requests (a saturated AppSec still answers 401 while bouncer requests wait 2 s and pass). The container health shows in `docker ps` and `docker compose ps`, and the watch of the platform services (below) sends it to Discord. Each probe adds one `missing API key` line from 172.29.75.11 to the crowdsec log (capped at 3 files of 10 MB).

Health of the round services (V5C1A): `playbooks`, `certs`, `grc`, `attackpaths`, `hunt`, `oncall`, `metricalerts`, `synthetic` and `statuspage` write a heartbeat file on their own tmpfs `/run/ostyr-heartbeat`, and `docker compose ps` shows them `healthy` while a round or a wait step finished within the max age (150 to 5165 seconds; 1100 for `synthetic` and 600 for `statuspage`, the thresholds of their crates; computed from the shipped settings and checked by `tests/static-test.sh`). `unhealthy` means a stuck round, a frozen or dead process or an unwritable file; Docker never restarts an unhealthy container; the watch of the platform services (below) reports it. A changed interval, timeout or tenant count in `config/` needs the max age of its service recomputed (the static test refuses a lower value). These services, `sla`, `vuln`, `platform` and `passkeyenrol` share one `start_period` of 1800 seconds: they migrate the database at start or wait for another service's migration, and only one migration runs at a time. A service that hangs before its first round shows `health: starting` for that time, then `unhealthy` about a minute later: see "`starting` and `unhealthy` after an upgrade". A first install has almost nothing to migrate, so `install.sh` still fails after 300 seconds.

Health of the bus consumers, the gateway and the relay (V5C1B1): `siem`, `metrics`, `detection`, `gateway` and `relay` have the same `file-age` healthcheck (max age 121 to 262 seconds from the shipped settings, `start_period` 30 to 125 seconds). The heartbeat key is the top-level `heartbeat_file:` of `siem-ingest.yaml`, `metrics-ingest.yaml`, `detection.yaml` and `gateway.yaml` (never `gateway-server.yaml`, never under `ingest:`); the relay takes it as the third `command:` argument. The gateway and the relay are never probed over TCP: a bare connect is a pre-TLS abort that the gateway counts against its handshake limit. A raised `insert_timeout_ms`, `retry_attempts`, `statement_timeout_secs` or `connect_timeout_ms` needs the max age recomputed (the static test refuses a lower value).

Health of the HTTPS services and the WAF (V5C1B2): `platform`, `web` and `passkeyenrol` run `ostyr-healthcheck https 127.0.0.1:<port> platform /run/secrets/pg_ca /health 3000` (interval 30 s, timeout 5 s, 3 retries, start period 120 s for `web`, 1800 s for `platform` and `passkeyenrol`, which migrate the database before they listen): a TLS handshake against the public `ca.crt` with the name `platform` and a `200` on `/health`. It is a liveness signal only: `/health` answers 200 while PostgreSQL (platform) or the API (web) is down. An older `secrets/` whose API certificate has no `DNS:platform` leaves the three `unhealthy` (`tls`) and `install.sh` stops at `wait-healthy`: remove the TLS files and rerun `init.sh`. The `waf` image holds `ostyr-healthcheck` and the `waf` service runs `tcp 127.0.0.1:8443 3000`; it reads `refused` until `wafapply` has delivered the routes, and it passes while AppSec or CrowdSec refuses every request. `wafapply` has no heartbeat and no listener, so it has no healthcheck (a heartbeat in `crates/waf` is its own slice).

Licence note for the build: the hub collections are fetched at build time from the CrowdSec hub on the customer's host. The MaxMind GeoLite2 databases (end user licence, not AGPL-compatible) are never shipped by Ostyr and are not pulled by the nine shipped collections; an operator who adds a collection that needs them downloads them on the host under MaxMind's licence.

### Per-source connection cap in front of the WAF

`install.sh` installs `config/waf-conncap.nft` as `/etc/ostyr/waf-conncap.nft` and the nftables table `inet ostyr_waf_conncap` is loaded from that copy on every run, first thing, before `init.sh` and before any container starts (it needs `nft`: `apt install nftables`, and a host that runs systemd with a `docker.service`: it refuses by name otherwise, before writing anything). The same run writes the drop-in `/etc/systemd/system/docker.service.d/ostyr-waf-conncap.conf`, which holds one `ExecStartPre=/usr/sbin/nft -f /etc/ostyr/waf-conncap.nft`: every start or restart of Docker (so of the WAF) reloads the table first, and if the load fails Docker does not start (check with `systemctl status docker`). `install.sh` reads `systemctl show -p ExecStartPre docker.service` back and fails if the load is not there exactly once (another drop-in that resets `ExecStartPre` would remove it). Caddy has no field that bounds how long one connection lives (Go's HTTP/2 server restarts its idle timer on every stream close), so a single source could hold thousands of connections at the WAF with nothing logged. The table is a `forward` hook chain at priority -10 for new TCP connections to the published WAF ports 8443, 9443, 9445 and 9446 (destination: the `waf_edge` subnet 172.29.70.0/24): more than 8 connections from one IPv4 source, or from one IPv6 /64, are answered with a TCP reset and a kernel log line `ostyr-waf-conncap` naming the source, at most one per second. The connections the source already holds are untouched and other sources are unaffected. A rerun replaces the table atomically (`delete table` then the new one in one `nft -f`) and never stacks a second; check it with `sudo nft list tables` (one `inet ostyr_waf_conncap`) and `sudo nft list table inet ostyr_waf_conncap`. To remove it: `sudo nft delete table inet ostyr_waf_conncap`. The 8 is the measured safe value with AppSec failing closed, 2 routines and HTTP/1.1 only (F109E, 2 vCPU server, blocking mode): one source holding 16 connections that each post 16 KiB XSS bodies in a loop leaves another source's benign GETs at a p95 of 1.09 s, 24 connections give a p95 of 2.0 s and 500 answers, so the cap is half of 16. Cost: users behind one NAT share these 8 connections, and a browser holds up to 6 to one host. Change the number 8 in both rules of the file and rerun `install.sh`.

Removing the platform: remove the watch of the platform services first ("Watch of the platform services"), then `docker compose --profile passkey down -v`; delete the drop-in, run `sudo systemctl daemon-reload`, then delete `/etc/ostyr/waf-conncap.nft` (deleting the file alone keeps Docker down). The nftables table is still loaded after that, until the host restarts: `sudo nft delete table inet ostyr_waf_conncap` removes it. Residuals: a bare `nft flush ruleset` while Docker runs removes the cap until Docker restarts (loud, because it also breaks Docker's own networking); with Docker `live-restore`, containers keep running while dockerd is down; a load failure is a total outage (Docker down, so the WAF and detection too), by fail-closed design; many sources can still pile up connections (there is no global cap); a NAT in front of many users shares one 8; a distributed source (several addresses, each at the cap) is not bounded by a per-source cap: measured with 2 addresses at 8 connections each another source's p95 was 1.34 s with one 500 in 20, with 3 addresses it got 500 answers, and 2 or more addresses holding 8 connections each can already give 500s to other clients under load (the WAF alert F098B names it); a slow body is closed by Caddy's read timeout as a WAF 500, not a 408, so one source can raise the WAF 500 count that alert watches; a held connection still costs about 47 KB at Caddy; the CrowdSec scenarios do not count connections; a connection made from the host itself (loopback, `docker-proxy`) does not cross the forward hook and is not counted; an IPv6 source in `fc00::/7` or `fe80::/10` is exempt (Docker's own IPv6 networks).

### Administrator

The step `bootstrap-admin` runs the one-shot service `zitadeladmin` (profile `admin`, so `docker compose up -d` never starts it; same image and hardening as `zitadelinit`, `zitadel_net` only, `docker compose run --rm -T --no-deps zitadeladmin /bin/sh /etc/ostyr-zitadel-init/admin.sh create`). It signs in with the instance-admin machine key (`secrets/zitadel-out/admin-key.json`, mounted read-only as that one file, never copied into a layer: the container is removed after the run), and in the tenant organisation: (1) writes `secrets/admin-work/credentials` in the state `pending`, (2) creates the human user `admin` with a verified e-mail address and no password (Zitadel reports it `USER_STATE_ACTIVE` with no authentication method), (3) grants it the project role `administrator`, reads the grant back, (4) marks the file `finished` with the user id. The installer then checks the file (regular, mode 600, one link, exactly three lines of the expected shape), writes `secrets/admin-user` (temporary file then rename), removes `secrets/admin-work/`, writes `secrets/install-done`, and only then asks the `passkeyenrol` service for the link (`docker compose exec -T passkeyenrol /usr/local/bin/ostyr-passkey-enrol issue ... --ttl-minutes 60`). No local account is ever created.

### Administrator recovery

Everything below uses Zitadel through the machine key, in the same one-shot. A rerun reads the state first and never guesses:

1. `install.sh` stops before any step with `secrets/admin-user exists but the install did not finish`: the account exists (the installer was killed between the file and `install-done`). Keep the file, write `secrets/install-done` by hand (`host: <public-host>` then `date: <UTC date>`, root 0600) and run `install.sh <public-host> --new-admin-link`.
2. `install.sh` stops before any step with `secrets/admin-work/credentials shows an administrator creation that did not finish`, or `secrets/admin-credentials is a file of an older installer`, or the one-shot says `the user admin already exists in the tenant organisation but the credentials were not kept`: the user may exist. Delete it through the machine key, remove the leftovers and rerun:

```sh
cd deploy/compose
sudo env -i PATH=/usr/bin:/bin HOME=/root docker compose --profile passkey run --rm -T --no-deps zitadeladmin /bin/sh /etc/ostyr-zitadel-init/admin.sh delete </dev/null
sudo rm -rf secrets/admin-work secrets/admin-user secrets/admin-credentials secrets/install-done
sudo env -i PATH=/usr/bin:/bin HOME=/root ./install.sh <public-host>
```

   (`env -i` keeps a hostile `COMPOSE_PROJECT_NAME` or `COMPOSE_FILE` of your shell from acting on another project.) The rerun creates a new user and prints a new link. Deleting `install-done` is only needed if it exists; the stack and its other data stay.
3. A lost passkey, or a link that may have been seen by someone else and was used, is the same recovery: run the `delete` command, remove `secrets/admin-work`, `secrets/admin-user`, `secrets/admin-credentials` and `secrets/install-done`, then rerun `install.sh` as in item 2.
4. The one-shot prints its refusals as `error: <text>`, each Zitadel reply cut to 200 characters with the omitted-byte count and non-printable bytes replaced by `?`.

`docker compose run --rm -T --no-deps zitadeladmin /bin/sh /etc/ostyr-zitadel-init/admin.sh policies </dev/null` prints the tenant organisation's lockout (`lockout 0/0`: a non-zero lockout would lock the login decoy and reopen the account-existence oracle) and password complexity policy.

The same steps by hand:

```sh
sudo ./init.sh ostyr.example.org
./build.sh
docker compose up -d
```

Run `docker compose up -d` from `deploy/compose` with no `COMPOSE_FILE`, `COMPOSE_PROFILES` or `-f`: the checks cover that command only.

- `init.sh <public-host-name>` runs once, as root: it creates `secrets/` (mode 0700) with a throwaway CA (its key is deleted after signing), the PostgreSQL and API certificates, a random PostgreSQL superuser password, a random password for the unprivileged service role `ostyr_service`, and the account store key. It never overwrites a file, so a rerun changes nothing. The host name goes into the API certificate; it may use `A-Z a-z 0-9 . -` only. To use your own API certificate, replace `secrets/api_tls.crt` and `secrets/api_tls.key` (the key owned by uid 65532, mode 0600); the service reloads it on change. A replaced `api_tls.crt` must still carry `DNS:platform` in its SAN and chain to `secrets/ca.crt`, or the web interface cannot reach the API.
- `build.sh` builds `ostyr-platform` and the other service binaries, then the image `ostyr-platform:local` (distroless, user 65532) and `ostyr-zitadel-init:local` (the pinned PostgreSQL base image plus `curl`, `jq` and `openssl` from the distribution, unpinned packages) when Docker is present. Without Docker it leaves the build context in `target/deploy-compose/image`.
- Only the WAF's ports `8443` (API), `9443` (web interface), `9445` (passkey enrolment, routed to `passkeyenrol:8443`) and `9446` (the public status page, routed to `statuspage:8081`) and the relay's agent port `7443` are published on every interface; the platform and the web service publish `127.0.0.1:18443` and `127.0.0.1:19443` for break-glass use on the host only, and the browser reaches the public host name through the WAF (`secrets/waf/`). The rest of this line is the older text: on `0.0.0.0` explicitly (so host-local and IPv6 clients are not all folded into one gateway address and one login rate-limit bucket by `docker-proxy`); the compose network gives dynamic addresses from `172.29.63.128/25` only, so `.10` stays free for `web`. The web service runs the same image (`ostyr-web-ui`), serves TLS with the API certificate and key (`api_tls.*`, so browsers must trust `secrets/ca.crt`), reaches the API at `https://platform:8443` and is the only forwarder the platform trusts (`trusted_forwarders: 172.29.63.10`, the address compose pins for it). `init.sh` adds `DNS:platform` to the API certificate; on an older `secrets/` without it, `init.sh` warns and changes nothing: remove the TLS files to regenerate them. Sign in at `https://<host>:9443/login`. PostgreSQL has no published port and accepts `hostssl` connections from the service role `ostyr_service` to the database `ostyr` only (`config/pg_hba.conf`); the platform never holds the superuser password, which works on the in-container socket only. `config/pg-init-service-role.sh` creates the role (no superuser, no create-role, no create-database) as owner of the database on the first start.
- `deploy/compose` and its `secrets/` must be writable by root only, and so must the whole ancestor chain of the clone from `/` down (a clone under `/home/<user>` is refused, use for example `/srv/ostyr`): `init.sh` and the compose file run as root on this host, and the scripts and config mounted into the containers decide what runs there.

The CA certificate to trust on the clients is `secrets/ca.crt`: `curl --cacert secrets/ca.crt https://ostyr.example.org:8443/health`.

## Custom roles

`config/module.yaml` has no `roles_file` setting by default: the service uses the built-in roles only (the Zitadel project holds the same five role keys). To add roles, write a JSON array of `{"name", "permissions"}` (printable ASCII, no backslash, at most 64 KiB, 64 roles, 128 permissions per role; `policy.webauthn_required` is the only `policy.*` name) beside `compromised.txt`, set `settings.roles_file` in `module.yaml` (applied live, a refused file keeps the old roles). An account that holds a role the running file lacks is refused at login and its open sessions end. An administrator needs TOTP or a passkey for a role granting a privileged permission, and a role with the policy needs a passkey, which this service has no route for: such a login is refused.

## Agent path

Three more services carry the event path of an endpoint agent: `relay` (the only one with a published port, `7443`), `gateway` (`ostyr-event-gateway`, reachable from the relay only) and `nats` (NATS 2.15.2 with JetStream on the named volume `natsdata`, TLS, no published port, no monitoring port). An agent connects to `<host>:7443` with mutual TLS 1.3; the relay copies the bytes to the gateway (`172.29.64.11`, on the internal `relay_net` it shares only with the relay), which checks the client certificate against `secrets/agent_ca.crt` and `config/revoked.yaml` and publishes each batch to `events.<tenant>`. `init.sh` also makes one proof agent certificate for tenant `default` and agent `lab-agent` (`secrets/agent.crt` and `secrets/agent.key`, signed by the compose agent CA, whose key `secrets/agent_ca.key` (root 0600, never mounted into a container) `issue-agent.sh` uses to enrol real agents, below). An agent verifies the gateway with `secrets/ca.crt` and the name `gateway`.

### Enrolling an agent

`sudo ./issue-agent.sh <tenant> <agent-id> <out-dir> <relay-ipv4>` (root, on the compose host) creates the new directory `<out-dir>` (root 0700, its parent root-owned and not group- or other-writable at every level) holding the bundle of one agent: `agent.crt` (clientAuth, `URI:urn:ostyr:agent:<tenant>:<agent-id>`, random positive serial, signed by `secrets/agent_ca.key`), `agent.key`, `platform-ca.pem` (the compose CA, which signs the gateway certificate) and `enrol.yaml` (`server: <relay-ipv4>:7443`, `server_name: gateway`, `tenant`, `agent_id`) and `command-keys.yaml` (CP5P2: the text of `secrets/command-keys.yaml` with the routine public key, read once, checked whole and that checked text written; absent or invalid, nothing is issued: rerun `init.sh`). The relay address must be an IPv4 literal, the one the agent reaches. Tenant and agent id are 1 to 64 characters of letters, digits, `_` and `-` (never a `.`: the gateway refuses it), starting with a letter or digit (tenant `all` and `platform` refused). It prints the directory, the manifest digest, the leaf serial and its SHA-256 fingerprint; copy the directory to the endpoint and give the digest to `deploy/agent-linux/install.sh <stage> <bundle> <digest>`. Each issue appends `serial tenant agent-id date agent-CA-fingerprint` to the root 0600 ledger `secrets/issued-agents`. One agent CA serves every tenant: root, or a member of the docker group, on this host holds the key and can enrol an agent into any tenant.

A `secrets/` made before this has no `agent_ca.key`: `init.sh` says so; remove `agent_ca.crt`, `agent.key` and `agent.crt` and rerun it (every agent already enrolled then stops working, and `gateway` must be restarted to read the new CA).

Revoking an agent is adding its serial (lowercase hex, as in the ledger) to `config/revoked.yaml`; the gateway reloads that file without a restart.

NATS cannot declare a stream in a file, so the one-shot service `natsinit` (the `nats-box` image pinned by digest, uid 65525, read-only, no published port) creates, as `admin`, the streams `events` (1 GiB, `--discard old`) and `dead` (16000 messages, 128 MiB, 8192 bytes a message, 1000 a subject) and the durables `siem-ingest`, `metrics-ingest` and `detection` (pull, explicit ack, filter `events.>`, ack wait 30 s) only when they are absent, then reads each back and compares every field. A stored configuration that differs stops it with the name and the differing fields (`natsinit: stream events differs from the expected configuration on: max_bytes`), and `siem`, `metrics`, `detection` and `gateway` stay not started (`docker compose ps -a` lists `natsinit` as exited 1): it never edits or deletes, so delete and recreate the stream or durable yourself, then `docker compose up -d`. `natsinit` reads the admin password from `secrets/nats_init_password`, a copy `init.sh` makes owned by 65525 (an existing stack gets it on the next `init.sh` run). Read events back with `docker run --rm -t --network ostyr_default -v "$PWD/secrets/ca.crt:/ca.crt:ro" natsio/nats-box:0.19.7@sha256:ffce8bd103383f179f8c7f11cf645726acf5d17280706c530c3b342dbe16334c nats --server tls://nats:4222 --tlsfirst --tlsca /ca.crt --user admin --password "$(sudo cat secrets/nats_admin_password)" stream view events --raw`.

Orders (CP1): `natsinit` also creates the stream `orders` (subjects `orders.*.*`, file storage, 330 s `max_age`, `--discard new` with the per-subject flag, 64 messages a subject, 65 536 bytes a message, 100 000 messages and 512 MiB in all, at most 8 consumers, direct get on). The account `PLATFORM` (user `platform`, password `secrets/nats_platform_password`, owner 65532 mode 0600, mounted into the `platform` service only) may publish `orders.*.*` and subscribe `_INBOX_platform.>`, nothing else; the gateway (`GATEWAY`) gains exactly one subject, `$JS.API.DIRECT.GET.orders` (seen as `JS.EVENTS.API.DIRECT.GET.orders`), so it can read an agent's orders and neither publish, delete, purge, create a consumer nor read `events`. A full stream is a refusal at the publisher, never a silent drop: error 10077 with the text `maximum messages per subject exceeded` (one agent holds 64 orders), `maximum messages exceeded` (100 000 in all) or `maximum bytes exceeded` (512 MiB in all; 10 000 agents at 64 orders of 65 536 bytes would need 42 GB, so the byte cap is what a flood hits first and it refuses every agent until orders age out after 330 s), and a body above 65 536 bytes is refused with 400 `message size exceeds maximum allowed`. NATS does not separate tenants: one account carries every tenant and the tenant is a subject token, so the publishers (the platform's command-issue) and the consumer (the gateway, which asks the exact subject of the certificate identity) validate the tenant and agent tokens; NATS validates nothing here, and the `orders.*.*` publish right also admits the literal wildcard subjects `orders.lab.>` and `orders.*.*` (a message stored there is never delivered). A `nats.conf` change needs a NATS restart (`docker compose restart nats`), not a reload: a reload after adding the export left the imported subjects with no responders until the server restarted (measured on 2.15).

Upgrading ClickHouse columns: `chschema` runs on every start and adds the `events` columns a newer release defines (`ALTER TABLE events ADD COLUMN IF NOT EXISTS`), then checks that each column exists with its exact type. The ClickHouse user `schema` needs the grant `ALTER ADD COLUMN` on `ostyr.events` for that, which `init.sh` writes into `secrets/clickhouse_users`: after an upgrade, `init.sh` refuses the older file ("delete it and run init again"); delete `secrets/clickhouse_users` (it is rendered again from the eleven ClickHouse password files, nothing is lost), run `init.sh`, then `docker compose up -d --force-recreate clickhouse chschema siem`. If you skip `init.sh`, `chschema` fails with `ACCESS_DENIED` and `siem` stays down. A column that exists with another type stops `chschema` (HTTP 500, `events column <name> is missing or not <type>`) and so `siem`, never a warning: an administrator fixes the type by hand with `ALTER TABLE events MODIFY COLUMN <name> <type>` and restarts `chschema`.

An existing `events` table keeps its TTL across releases: see "Upgrading the `events` retention" below.

Threat intelligence in ClickHouse: three users are ready for the indicator feeds. `intelload` (password file `secrets/clickhouse_intelload_password`, uid 61170, mode 0400) fills the indicator table `iocs_v2` and its dictionary and reads no event; `intelread` (`secrets/clickhouse_intelread_password`, same owner and mode) reads the events of tenant `default`, the indicators and the dictionary, and writes nothing; `ostyr_dict` has no password and is how the dictionary reads its table, from inside the server only: ClickHouse listens for it on `127.0.0.1:9440` with TLS, never on the compose network. `remote_url_allow_hosts` limits its outgoing URL connections to that address, but does not cover an HDFS disk: whoever holds the `intelload` password can make ClickHouse open a TCP connection to a host of their choice through a staging table. Never run another container in the network namespace of `clickhouse` (`network_mode: service:clickhouse`): every process there is `ostyr_dict`. The service `intel` uses the first two ("Threat-intel feeds" below).

`siem` (`ostyr-siem-ingest`) stores the events in ClickHouse `ostyr.events`, `metrics` (`ostyr-metrics-ingest`) stores the host metrics of the agents in `ostyr.metric_samples`, and `metricalerts` (`ostyr-metric-alerts`) evaluates `config/metric-alerts-rules.yaml` for tenant `default` every 30 s and stores an alert row in PostgreSQL. `detection` (`ostyr-detect`, NATS user `detection`, durable `detection`) correlates the process events of every tenant with `config/detection-rules.yaml` (a base rule `tmp-process` and the `event_count` correlation `tmp-process-seen`, `gte: 1`, level high) and stores an alert row, with its outbox row, in PostgreSQL; the tenant is the one in the subject, never the payload. Two rules fold repeats for an hour into one alert whose `hit_count` grows (`ids-alert-seen` by host and rule name, `container-shell-seen` by host and container): a folded hit sends no notification. `config/detection-exceptions.yaml` silences `container-shell` for the shell healthchecks of `ostyr-postgres-1` and `ostyr-clickhouse-1` only, by container name, `/bin/sh` and user; it must stay owned by root and not group- or other-writable, or `detection` refuses it. An existing stack: run `init.sh` again after deleting `secrets/nats.conf` (it is refused otherwise), `docker compose up -d --force-recreate nats`, then `docker compose up -d` (`natsinit` creates what is missing). Each reloads its files on a change or on `sudo ./reload.sh <service>` ("Reload a service" below) and writes an audit log in its own volume. `detection` has a `stop_grace_period` of 60 s: at a stop it finishes the statement in flight (30 s at most) and saves the state of its rules.

`grc` (`ostyr-grc`, uid 65523) evaluates the NIS2 framework for tenant `default` every hour and stores one report a day in PostgreSQL, read with `GET /grc/reports`; with no indicator producer every technical control reads "no evidence" and the organisational controls wait for manual evidence (`config/grc-manual.yaml`, empty). `attackpaths` (`ostyr-attack-paths`, uid 65522) builds the attack-path report of tenant `default` from the `ad-posture` snapshot `/var/lib/ostyr-attack-paths/default/snapshot.json`, which no service produces yet: every round logs `attack path report failed tenant="default" class="tenant_failed"` and `GET /attack-paths/reports` is an empty list until a producer writes the snapshot (by rename). Both wait for PostgreSQL, hold only the CA and their own copy of the service password, and have a `stop_grace_period` sized on their round (755 s and 60 s).

`hunt` (`ostyr-hunt`, uid 65521) runs the two ClickHouse hunt packs of `config/hunt-packs/` (rare parent-child process pairs, beaconing) for tenant `default` every 60 s tick as the read-only ClickHouse user `events`, stores findings and low alerts in PostgreSQL (`GET /hunts/findings`), and `oncall` (`ostyr-oncall`, uid 65520) turns the alerts into on-call alerts (`GET /oncall/alerts`); it pages nobody until the Discord channel below is switched on. Both wait for PostgreSQL (hunt also for ClickHouse and `chschema`), hold only the CA and their own password copies, and have a `stop_grace_period` sized on their bounds (95 s and 40 s).

**Discord alerts for page-level alerts** (`oncall`, R01DC3, tenant `default`). The `notify` section of `config/oncall.yaml` ships `enabled: false`; with it on, `oncall` posts every open alert of severity `page` or `page-now` (the mapped names, so `high` and `critical`) once to one Discord channel (`config/oncall-channels/discord.yaml`: kind `discord`, the fixed target `https://discord.com/api/webhooks`, no secret in Git). Steps:
1. In Discord, open the channel settings, Integrations, Webhooks, create a webhook and copy its URL `https://discord.com/api/webhooks/<id>/<token>`.
2. Keep only the `<id>/<token>` part (digits, a slash, then letters, digits, `-` and `_`). `init.sh` refuses the whole URL, a space, a newline, a `..` or a token over 128 characters, by name and without echoing the value, before it writes anything.
3. From a root shell, read it without putting it on a command line or in the shell history: `read -rs DISCORD_WEBHOOK; export DISCORD_WEBHOOK`, then `./init.sh <public-host>` again (`install.sh` clears the environment and does not pass it), then `unset DISCORD_WEBHOOK` so the token does not stay in that shell. `init.sh` writes `secrets/oncall_discord_webhook` (owner 65520, mode 0400; empty when the variable is unset, so a stack without a webhook still starts) and replaces it when the variable is set and differs; a rerun without the variable keeps the file. To clear the webhook (**the watch of the platform services uses the same one and goes mute too**), set `enabled: false` again, delete `secrets/oncall_discord_webhook`, rerun `./init.sh <public-host>` with `DISCORD_WEBHOOK` unset (it writes an empty file), then `docker compose up -d --force-recreate oncall` (until then the running container keeps the old token), and delete the webhook in Discord.
4. Set `enabled: true` under `notify:` in `config/oncall.yaml` and commit it, then `docker compose up -d --force-recreate oncall` (the secret is a bind mount that pins its inode, and `oncall` reloads the settings file by itself, or at once with `sudo ./reload.sh oncall`, but not a replaced secret). The secret is mounted read-only at `/run/secrets/oncall-channels/discord` in `oncall` only.
5. The token is a bearer secret: anyone who holds it can post to the channel. To rotate it, delete the webhook in Discord, create another and repeat step 3 and 4. With `enabled: true` and an empty file each send fails and is counted (`SecretFormat`), it never crash-loops the service.
The compose network `default` has outbound access, so no firewall change is needed; `oncall` needs `discord.com:443`. A failing Discord shows as `failed` and `gave_up` counts on the `notify:` round line and a `warn!` in `docker compose logs oncall`, never a paused heartbeat. At most 5 sends per 10 s round, 3 attempts per alert, 2 s per send.

### Watch of the platform services

A systemd timer on the server starts `/usr/local/bin/ostyr-stack-watch` every minute. It asks Docker for the containers of the project `ostyr` and posts to Discord itself, so it works when `oncall`, PostgreSQL or the whole stack is down. It runs outside every container, opens no port and gives no container anything. `install.sh` installs it; on an installed stack run `sudo ./stack-watch.sh` (after `./build.sh`), which also refreshes it and can be run again at any time.

**The webhook is the one of "Discord alerts" above: steps 1 to 3 are enough**, `notify.enabled` is not needed. The first message, `the watch of the platform services has started`, proves that it works; it comes once after an installation and once after each boot of the server. A new webhook is used from the next minute on, with nothing restarted.

| Failure | Told after about |
| --- | --- |
| `metricalerts` hangs | 22 min |
| `oncall` hangs | 65 min |
| `hunt`, `sla` hang | 100 min |
| `platform`, `web`, `waf`, `gateway` hang | 12 min |
| `detection` hangs | 16 min |
| `postgres`, `crowdsec` hang | 15 to 21 min |
| a service hangs before its first round | 35 min |
| a restart loop, a stopped or missing container | 35 min |
| Docker does not answer (`(docker)`) | 11 min |
| no good backup (`backup`) | 36 h after the last one |
| no complete run of the feeds (`feeds`) | 3 days after the last one |

A failure is told once, again each day while it lasts, and `healthy again` after 30 steady minutes. After an upgrade nothing is told while the services migrate for less than 35 minutes, except `detection`, which an upgrade over 16 minutes can report while it works, and an old `attackpaths` that still runs meanwhile, after about 14 minutes, if its hourly round falls in the migration and its database calls keep failing or waiting: the second `up -d` of the upgrade replaces it. One bad reading between minute 35 and minute 43 after an upgrade of 13 minutes (a Docker restart) is reported at once for all those services together.

**`siem: unhealthy` means that events were lost, or that ClickHouse or NATS fails.** After a loss `siem` goes on reading and storing, but it stays `unhealthy` until 30 minutes after the latest one, and the message says neither how many nor since when. `docker compose logs -t siem | grep 'events lost on the bus'` does: each line has its time and `lost=<number>`. The first line tells since when, the sum of the numbers how many. No such line: read the last errors of `docker compose logs siem`, the store or the bus does not answer. An event is lost when the stream `events` (1 GiB) drops its oldest ones before they are stored: ClickHouse was down for too long, or a machine sends too much. The lost events cannot be read again. **A purge of the stream by hand counts as a loss too**, while `siem` runs: the events purged before they were stored are in `lost`.

**Settings**: `config/stack-watch.yaml`, in Git, read again every minute, so a change applies within a minute and nothing is restarted. A file that is refused keeps the last accepted settings and is reported as `(settings)` after 35 minutes; `journalctl -u ostyr-stack-watch.service` names the reason at once.

- `expected`: the services whose absence is reported (every long-running service of `compose.yaml`; `tests/static-test.sh` keeps the list complete). `stack-watch.sh` refuses an empty list.
- `ignored`: services that are never reported. If you do not use the enrolment page, put `passkeyenrol` there. **`vuln` without feeds is reported at 35 minutes and each day: this is true, it scans nothing**; run `./feeds-timer.sh`, or add `vuln` to `ignored` until it has run. **`intel` is reported in the same way until its feeds load**: do not put it in `ignored`, remove the feeds you have no key for ("Threat-intel feeds" below).
- `files`: two files that a job writes when it ends well, and the age from which the watch reports it. A missing file is reported too, after 35 minutes. Remove the entry `backup` only if you save this server in another way.
- The four times, in seconds: `unhealthy_after_seconds`, `not_serving_after_seconds` (never below the start period of 1800 s and its failed checks), `settled_after_seconds`, `repeat_after_seconds`.

**Where the clone may be.** Every directory from `/` to `config/` must be a real directory owned by root with no group or other write, **a sticky one such as `/tmp` or `/var/tmp` refused too** (the unit does not see them), `config/stack-watch.yaml` a file with the same owner and mode, and the path only letters, digits, `.`, `_`, `-` and `/`. `stack-watch.sh --check` says so without changing anything, and `install.sh` runs it first. The units hold the path of the clone: after you move it, run `./stack-watch.sh` again from the new place.

**A planned stop**: `systemctl stop ostyr-stack-watch.timer`, then stop the services; `systemctl start ostyr-stack-watch.timer` afterwards (it also comes back at the next boot). Stop the timer first: while `docker.socket` is active, the watch itself starts a stopped `docker.service` again within a minute. To keep Docker down, stop both: `systemctl stop docker.socket docker.service`.

**When the unit is `failed`** (`systemctl --failed`, `journalctl -u ostyr-stack-watch.service`): status 3, no webhook is set or it is malformed, nobody is told; 4, a message is due and could not be sent, it is tried again; 243, the webhook file or the clone is gone; 1, anything else (the journal names it). A quiet run writes nothing in the journal.

**What stays silent**:

- **The host is off or frozen, or has no Internet; Discord is down; the webhook was deleted.** Nothing on the host can report its own absence. Only a check from outside can, and it needs an owner decision (an external account, or a second host).
- **The timer itself**: disabled, broken, or stopped by hand and forgotten. The unit reads `failed` in `systemctl --failed` when the program fails; nothing sends that.
- **The program cannot start or store**: `/run` full, checkout moved, webhook file missing. The unit is `failed`, nothing is sent.
- **The host clock is wrong enough for Discord's certificate to be refused, or the host's DNS fails.**
- **A service that answers its check and does its work wrongly**: `oncall` with `notify.enabled: false` or with every send failing keeps a fresh heartbeat; `/health` answers 200 while PostgreSQL is down.
- **A crash that comes back less often than every 30 minutes.**
- **After a report, any other failure of the same service for 24 h**, until a recovery is sent (30 steady minutes), even after a recreation.
- A one-shot that never ends reads as serving; only the services waiting for it are reported.
- `wafapply` and `nats` have no health check: only "running" is known.
- Programs outside the compose project: agents, site collector, OpenCanary.
- **While `oncall` hangs, no security alert is sent and nobody knows it for about 65 minutes**; `hunt` and `sla`, 100 minutes. The alerts stay in the outbox and go out when it is back.
- Whoever can write the settings file can silence the watch (root only, and the change is in the journal).
- A container that root starts with the three labels `com.docker.compose.project=ostyr`, `com.docker.compose.oneoff=False` and `com.docker.compose.service=<name>` hides a stopped service of that name while it runs. Only root can start one.
- `./stack-watch.sh` killed with SIGKILL during the first installation leaves the timer disabled: run it again. An interruption (Ctrl-C, a lost connection, a closed terminal) leaves the timer active, because the script turns it on again as it ends; a second one, while it does that, can leave it off: run it again too.
- If you enable `systemd-time-wait-sync`, a clock that never synchronises holds the timer, silently.

**To remove it** (before `docker compose down`, or it reports the services you remove; `reset-failed` may answer `not loaded` when the watch had not failed):

```sh
sudo systemctl disable --now ostyr-stack-watch.timer
sudo systemctl stop ostyr-stack-watch.service
sudo rm -f /usr/local/bin/ostyr-stack-watch /etc/systemd/system/ostyr-stack-watch.service /etc/systemd/system/ostyr-stack-watch.timer
sudo systemctl daemon-reload
sudo systemctl reset-failed ostyr-stack-watch.service
sudo rm -rf /run/ostyr-stack-watch
```

### Metrics, reports and findings

**Metric alert rules** (R01D, tenant `default`). `config/metric-alerts-rules.yaml` ships three fleet-wide rules: `host.cpu.high`, `fleet.disk.root.low` (free bytes of the mount `/` under 5 GiB, clear at 8 GiB, for 300 s) and `fleet.memory.low` (available memory under 256 MiB, clear at 384 MiB, for 300 s). A rule without a `host.id` selector reads every host at once (the lowest value of the fleet for a `below` rule) and its alert does not name the host. Per-host rules are not shipped: an Absence rule on a series with no point fires at once, so a rule for a host that does not exist would alert on every fresh install. To watch one server, append the block below to `rules:` with its agent id in place of `pc01` (the agent id is the `host.id` label, see `GET /metrics/series`); thresholds are absolute bytes, so set them per server. The agent reports every 60 s by default and an Absence rule fires after three intervals, so `interval: 60` raises `host.down` after 180 s (an agent with another `metrics.interval_seconds` needs the same `interval`). Always add the `host.down` rule together with the disk and memory rules of the same host: a mistyped `host.id`, or a mount the agent does not survey, gives a series that never has a point, and only `host.down` then fires (a disk or memory rule on such a series stays silent). There is no maintenance window for metric rules (the windows are not wired into rounds): to silence a host, remove its rules from the file, which reloads live. The file holds at most 1000 rules, so ten servers of three rules fit easily. The runbook field is a path in this repository, never an invented link.

```yaml
  - id: host.down.pc01
    metric: system.uptime
    selector: {host.id: pc01}
    condition: {kind: absence, interval: 60}
    close_after: 300
    severity: high
    runbook: deploy/compose/README.md
  - id: host.disk.low.pc01
    metric: system.filesystem.free
    selector: {host.id: pc01, mountpoint: /}
    condition: {kind: threshold, direction: below, threshold: 5368709120, clear: 8589934592}
    for: 300
    close_after: 300
    severity: high
    runbook: deploy/compose/README.md
  - id: host.memory.low.pc01
    metric: system.memory.available
    selector: {host.id: pc01}
    condition: {kind: threshold, direction: below, threshold: 268435456, clear: 402653184}
    for: 300
    close_after: 300
    severity: medium
    runbook: deploy/compose/README.md
```

**One rule for every machine that stops.** In place of one `host.down` rule a server, this one watches every machine that reported in the last 7 days, and never fires on a fresh install. It is not shipped yet:

```yaml
  - id: machine.down
    metric: system.uptime
    for_each: [host.id]
    except: {host.id: [laptop1]}
    condition: {kind: absence, interval: 60}
    close_after: 300
    severity: high
    runbook: deploy/compose/README.md
```

A machine that stops is told by its name after 2 to 5 minutes. When every machine falls silent together (the gateway, the bus or `metrics` stopped, or the link is down), there is one alert, `hosts=all`, and nobody is named. `except` names the machines that may be off, such as a laptop; they still prove that the platform receives. `interval` must equal the `metrics.interval_seconds` of the agents, and `round_seconds` in `metric-alerts.yaml` is refused above 60 with such a rule, because a dead machine could then stay unseen. What it does not do well:

- When the link drops several times in a few minutes, a machine that is alive can be named; its alert ends when it is heard again.
- When only one other machine is still heard and it reports less than once every 4 minutes, the dead one is not named: you get `hosts=all`. If it reports every 90 seconds to 4 minutes, the name comes after 10 to 13 minutes.
- When the last two machines stop within 10 minutes of each other, you get `hosts=all`, not their names.
- When a switch or the Wi-Fi fails and one machine is still heard, there is one alert for each machine behind it.
- When the Ostyr host itself is off, nobody is there to say it.
- A machine that sends tens of millions of measures can make this rule fail at each round: after 10 minutes the alert `metric-alerts.rule_failing` names the rule, and no stopped machine is told until the rule works again.
- A machine that stopped, came back and stops again within the hour of its alert is told at the end of that hour, if it is still down.
- A machine removed for good gives one alert, which you close by hand; after 7 days of silence it is no longer watched.

Any rule with `for_each` tells one alert an hour for each machine and disk, and 32 an hour for one machine: past that, one alert with `not_watched=some` names the machine. A rule of any kind that could not be judged for 10 minutes gives the alert `metric-alerts.rule_failing`, with the rule and one word for the reason (`timeout`, `unavailable`, `rejected`...).

There is no disk forecast rule: a `Forecast` projects a growing series towards its capacity, and the agent reports free bytes, which shrink (a disk already full never reaches the limit as `free`), so a plain threshold is used.

**Metrics series** (R01C, tenant `default`). The platform serves `GET /metrics/series` (module `metrics`, permission `metrics.read`) and the Web UI `/hosts` reads it, through the ClickHouse user `metricsread` (SELECT on `metric_samples` and the three rollup tables only, row policy `tenant = 'default'`, `readonly` profile) named by `config/metrics-fetch.yaml`; its password `secrets/clickhouse_metricsread_password` is owned by the platform uid, mode 0400, and mounted in `platform` only. An install made before this change must delete `secrets/clickhouse_users` and rerun `init.sh` (the file gains the user `metricsread`), then recreate `clickhouse` and `platform`.

**SLA reports** (`sla`, V5C5A1, tenant `default`). `sla` (`ostyr-sla-report`, uid 61179) writes one monthly report of `platform-health` and `relay-tcp` (`config/sla-reports.yaml`) from the synthetic samples, read as the ClickHouse user `slametrics` (SELECT on the four metric tables for the platform tenant only), and stores it for `GET /sla/reports` (permission `metrics.read`; `503 store` until the service has migrated). On a fresh install the last elapsed month is reported once as unknown if the prober has no samples for it. An install made before this change must delete `secrets/clickhouse_users` and rerun `init.sh` (the file gains the user `slametrics`).

**Vulnerability findings** (`vuln`, V5C5A2, tenant `default`). `vuln` (`ostyr-vuln`, uid 61178) matches the package inventory of the platform tenant (read from ClickHouse as the user `events`, row policy for the tenant) against the OSV, KEV and EPSS files in `deploy/compose/feeds/`, mounted read-only, and stores findings for `GET /vulnerabilities/findings` (`cmdb.read`). The feed files are not in Git (the Debian OSV archive is 85 MB and changes with every export) and the stack has no egress for them: after `init.sh` the directory `feeds/` is empty, so `vuln` logs `feed not loaded` every round, scans nothing, matches nothing and reads `unhealthy` in `docker compose ps` once its start period (30 minutes) has passed; `install.sh` waits for it to be `running` only. To fetch the feeds run `sudo deploy/compose/fetch-feeds.sh` (below) once; before it has run, `vuln` scans nothing, as described. A device on a release that no archive entry covers is not scanned: its existing findings stay and the round line reads `round incomplete` with `device_gaps=release_not_in_feed=<n> first="<device>"`; it is never a silent clean scan. The shipped `config/vuln.yaml` covers `Debian:11`, `Debian:12`, `Debian:13`, `Ubuntu:22.04:LTS`, `Ubuntu:24.04:LTS` and `Ubuntu:26.04:LTS` through two archives; only the packages of your own fleet are kept in memory.

### Upgrading the `events` retention

A new volume gets a TTL that follows the receipt time (`event.ingested` when stamped, `@timestamp` otherwise; both are clamped to 1970-01-01 00:00:00.001 and 2096-02-09, so a far date never wraps). An existing `events` table keeps its old TTL: `chschema` creates the table only when it is absent, never runs `MODIFY TTL`, and its ClickHouse user `schema` has no grant for it. Until the table is upgraded, rows of a device whose clock is behind by the retention or more are deleted at insert. Upgrade it by hand, once per release that changes the expression (a table upgraded before `@timestamp` was clamped as well needs it once more), and in the same way to change the retention.

Changing the TTL alone is not enough: every part already written keeps the expiry computed under the old TTL, and ClickHouse drops the whole part when that date passes. Going from 90 to 365 days would lose the stored events 275 days early. The upgrade is therefore three statements: a setting, the new TTL, then `MATERIALIZE TTL`, which gives every existing part its new expiry.

Before you start:

- Rows already past the old retention may be deleted by a background merge at any time until the third statement ends, as the old policy asked. Rows still inside both retentions are kept.
- While the temporary grants of step 3 are in place, `schema` can delete any event, or those of one tenant only: do steps 3 to 6 in one go.
- The whole procedure can be run twice. If it stops between the second and the third statement, the old dates are still in place: run the third statement again; if the grants were already removed, redo step 3 first.

Run every step as root in this directory, in one shell, in order. If step 3 or 4 fails, still do steps 5 and 6.

Step 1. Read the retention in use. The function runs one statement file as `schema` in a one-off `chschema` container, the only place that holds both the password and the CA; the password never leaves the container.

```bash
run_as_schema() {
    docker compose run --rm --no-deps -T -v "$PWD/$1:/etc/ostyr-schema/statement.sql:ro" --entrypoint /bin/bash chschema -s <<'SCRIPT'
set -euo pipefail
umask 077
printf 'http_user=schema\nhttp_password=%s\nauth_no_challenge=on\nca_certificate=/run/secrets/pg_ca\n' "$(cat /run/secrets/clickhouse_schema_password)" >/tmp/wgetrc
export WGETRC=/tmp/wgetrc
wget --content-on-error --no-verbose --tries=1 --output-document=- --post-file=/etc/ostyr-schema/statement.sql 'https://clickhouse:8443/?database=ostyr'
SCRIPT
}
for name in show grants undone upgrade 1 2 3 4; do install -m 0644 /dev/null "ttl-$name.sql"; done
printf 'SHOW CREATE TABLE events FORMAT TSVRaw\n' >ttl-show.sql
printf 'SHOW GRANTS\n' >ttl-grants.sql
printf "SELECT count() FROM system.mutations WHERE database = currentDatabase() AND table = 'events' AND NOT is_done\n" >ttl-undone.sql
run_as_schema ttl-show.sql | grep '^TTL '
```

Step 2. Print the statements from a checkout of this release, one per line, and put each in its own file: `ttl-1.sql` the setting, `ttl-2.sql` the new TTL, `ttl-3.sql` the recalculation, `ttl-4.sql` the read-back. `--days` is the retention of a row whose `tenant_tier` has no `--tier`; pass every tier and every move the `TTL` line shows, because a tier left out falls back to `--days` and a move left out is removed. There is no default: with no `--days` the command refuses.

```bash
cargo run -q -p siem-schema --example print_modify_ttl -- --days 90 >ttl-upgrade.sql
for line in 1 2 3 4; do sed -n "${line}p" ttl-upgrade.sql >"ttl-$line.sql"; done
```

With tiers and a cold volume: `--days 90 --move-after 30 --tier gold=365:60 --tier basic=30 --cold-volume cold` (`NAME=DAYS`, or `NAME=DAYS:MOVE`). A tier whose move equals its retention in the `TTL` line has no move of its own: pass it as `NAME=DAYS`.

Step 3. Give `schema` four temporary grants, two to change the TTL of `events` and two to check the result, and recreate `clickhouse` (a plain restart may keep the previous file: the mount follows the file, not its name):

```bash
cat >ttl-grants.xml <<'GRANTS'
                <query>GRANT ALTER TTL ON ostyr.events</query>
                <query>GRANT ALTER MATERIALIZE TTL ON ostyr.events</query>
                <query>GRANT SELECT ON system.parts</query>
                <query>GRANT SELECT ON system.mutations</query>
GRANTS
sed -i '\|<query>GRANT ALTER ADD COLUMN ON ostyr.events</query>|r ttl-grants.xml' secrets/clickhouse_users
docker compose up -d --force-recreate --wait clickhouse
```

Step 4. Run the statements one at a time and check each before the next. Only if the table has a cold volume, first check that its store answers: while it is down the third statement waits without naming a reason, no part is recalculated, and rows that reach the old retention are deleted. This must print a date within a minute; an error or no answer means the store is down, so go to step 5 instead:

```bash
install -m 0644 /dev/null ttl-cold.sql
printf "SELECT max(\`event.ingested\`) FROM events WHERE _part IN (SELECT name FROM system.parts WHERE database = currentDatabase() AND table = 'events' AND active AND disk_name != 'default')\n" >ttl-cold.sql
run_as_schema ttl-cold.sql
```

The setting (it must print `materialize_ttl_recalculate_only = 1`). It stays set: it changes only how a TTL mutation recalculates, and expired rows are still deleted by the normal merges.

```bash
run_as_schema ttl-1.sql
run_as_schema ttl-show.sql | grep -o 'materialize_ttl_recalculate_only = 1'
```

The new TTL (it must print the new retention):

```bash
run_as_schema ttl-2.sql
run_as_schema ttl-show.sql | grep '^TTL '
```

The recalculation, then the number of unfinished ones, which must be 0. A client error or a timeout does not stop the third statement: do not send it again, repeat the second command until it prints 0.

```bash
run_as_schema ttl-3.sql
run_as_schema ttl-undone.sql
```

Then wait `insert_timeout_ms` of `config/siem-ingest.yaml` (10 s when the file does not set it, 300 s at most), because an insert that began before the new TTL may still land with the old expiry, and read back the number of parts whose expiry is not the new one. Replace the 10 of `sleep 10` by `insert_timeout_ms` in seconds when it is higher (300 at most):

```bash
sleep 10
run_as_schema ttl-4.sql
```

It must print 0; the 0 of `ttl-undone.sql` alone proves nothing, a cancelled recalculation disappears from that list. If it prints anything else, run the last two blocks again, at most 5 times. If it is still not 0, stop there, do steps 5 and 6 and report it: the parts it counts will be deleted at their old date.

Step 5. Remove the four grants once the read-back printed 0, and even if a statement failed:

```bash
sed -i -e '\|<query>GRANT ALTER TTL ON ostyr.events</query>|d' -e '\|<query>GRANT ALTER MATERIALIZE TTL ON ostyr.events</query>|d' -e '\|<query>GRANT SELECT ON system.parts</query>|d' -e '\|<query>GRANT SELECT ON system.mutations</query>|d' secrets/clickhouse_users
docker compose up -d --force-recreate --wait clickhouse
```

Step 6. Check that the grants are gone, even if a statement failed, and delete the files of this procedure. `init.sh`, with the public host name of the installation, refuses a `secrets/clickhouse_users` that still holds one of the lines, and the running server must print exactly the two lines below:

```bash
./init.sh <public-host>
run_as_schema ttl-grants.sql
rm -f ttl-*.sql ttl-grants.xml
```

```text
GRANT SELECT, INSERT, CREATE DATABASE, CREATE TABLE, CREATE VIEW ON ostyr.* TO schema
GRANT ALTER ADD COLUMN, ALTER SETTINGS ON ostyr.events TO schema
```

Do not skip this step: Compose loads `secrets/clickhouse_users` without checking it and `chschema` starts as usual with a grant too many, so nothing warns about a grant left behind, and `schema`, the account `chschema` uses at every start, could then shorten the retention and have events deleted. `ALTER TTL` also allows `REMOVE TTL`: a grant left behind can stop expiry as well as delete events.

### Vulnerability feeds

`fetch-feeds.sh` (root, on the compose host) fetches the OSV Debian and Ubuntu archives (`osv-debian.zip`, `osv-ubuntu.zip`, CC-BY-4.0), the CISA KEV catalogue (`kev.json`) and the EPSS scores (`epss.csv`, unpacked) into `feeds/`, writes one pin file per archive (`osv-debian.sha256`, `osv-ubuntu.sha256`, which `config/vuln.yaml` names with `sha256_file`) and runs `./reload.sh vuln`. When `vuln` does not run, the files are written all the same, the line `reload.sh vuln failed` says so and the exit status is 1: `vuln` reads them when it starts.

The timer `ostyr-feeds.timer` runs it each day between 05:00 and 06:00, for all the feeds of this section and the next one: OSV, KEV, EPSS, Feodo Tracker, and those for which you have a key. `install.sh` turns it on and begins a first run; on an installed stack, `sudo ./feeds-timer.sh` does. The first run can take half an hour, an hour on a slow line: the watch may then report `feeds` once, then `healthy again`. `journalctl -u ostyr-feeds.service` shows the last run. If you made `/etc/cron.d/ostyr-feeds` from an earlier version of this page, remove it.

- `curl`, `gzip` and the header copy run as the unprivileged uid 61199, dedicated to this script (the script refuses to run when that uid has a passwd entry or lies in a `/etc/subuid` or `/etc/subgid` range): under `setsid`, with `/dev/null` or a root-opened file as stdin, `timeout -s KILL`, `ulimit -u` and `--no-new-privs`. Their output flows through pipes into files root created itself in `feeds/` (`head -c CAP+1`), and root never opens a path in the staging directory: the response headers, which curl writes there, are copied by a uid-61199 `head -c 4096` into a root-opened file. Each child starts in its own cgroup v2 leaf (`/sys/fs/cgroup/ostyr-fetch-feeds/run`, made by root): after each child, and before root touches the stage, root writes `1` to the leaf's `cgroup.kill` (the kernel kills every process of the leaf, stopped or forking ones included, and nothing of uid 61199 can signal or race that write), waits for `populated 0` and removes the leaf, and a watchdog writes it too if a child left behind holds a pipe; if the leaf stays populated, or uid 61199 still has a process outside it, after the capped rounds the feed fails by name. The script needs cgroup v2 with `cgroup.kill` (Linux 5.14 or later, unified hierarchy: Ubuntu 22.04 and later, Debian 12 and later) and refuses to run by name on a hybrid or v1 host, in a container whose `/sys/fs/cgroup` is read-only, or on a kernel without `cgroup.kill` (Debian 11, Ubuntu 20.04). Each child also runs in a private mount and IPC namespace (`unshare --mount --ipc`) in which every mount is read-only, network shares and user mounts included, except its staging directory, capped private tmpfs over `/tmp`, `/var/tmp`, `/dev/shm`, `/run/lock` (and `/var/crash`, `/run/screen`, `/run/cloud-init/tmp` when they exist) and a private `/dev/mqueue`: nothing it writes there or in SysV IPC outlives the run, and a folder of the host that everyone may write (a shared 0777 folder) is read-only for it and does not refuse the run. One `mount_setattr` system call does this, through `perl` (the `perl-base` package, always present on Debian and Ubuntu), so no disk is searched and a silent network share does not slow the run. The host's own mounts do not change. Before each child starts, the script reads the mount table of its namespace and refuses by name a mount still writable outside that list, or a table of more than 8 192 mounts; a first child that does nothing checks this before the first download (a missing `unshare`, `mount` or `perl` is refused too). Root hashes its own file and renames it. The archive is renamed first and the pin last, so for a moment a round may see the new archive with the old pin: it refuses it, keeps its previous records and retries at the next round. Peak disk use is about 3 GB (a temporary file, the old and the new archive of the largest feed).
- Each URL is the final one (HTTPS only, TLS 1.2 or later, no redirect followed, no `-k`). EPSS differs in one point: `epss_scores-current.csv.gz` answers a 302 to a dated file, so the script reads that one `Location`, accepts only a name of the form `epss_scores-YYYY-MM-DD.csv.gz` and fetches it from the same host.
- Caps: 2 GiB per archive, 8 MiB for KEV, 32 MiB for the EPSS download and 128 MiB unpacked. A failed feed keeps its old files and the others are still tried; the exit status is non-zero if one failed. A rerun with unchanged content rewrites nothing and sends no SIGHUP. A second run at the same time is refused (`flock`).
- Limit, stated plainly: no feed publishes a SHA-256, so the pin is computed by this script. It proves the file `vuln` reads is the file this script fetched (integrity at rest), not that the source is honest. For the OSV archives the `x-goog-hash` md5 of the same response adds integrity of the transfer on top of TLS; a missing or different md5 refuses the archive. KEV and EPSS have no pin and no checksum.
- `feeds/` must be a root-owned real directory that is not group or other writable, and so must each pin and archive that already exists (a symlink is refused). The pin files live in the read-only `feeds/` mount, never in a volume `vuln` can write.
- SIGHUP reloads settings only: `vuln` loads new feed files at its next round (at most `round_seconds`, 3600 by default, later), or restart it (`docker compose restart vuln`) to load them at once.

### Threat-intel feeds

The same script (R01TI3) also fetches four threat-intel files into `intel-feeds/` (root 0755, made by `init.sh`, ignored by Git), each with a `<name>.pin` of three lines (`sha256 <hex>`, `bytes <n>`, `fetched <UTC time>`): `feodo.csv` (Feodo Tracker `ipblocklist.csv`, no key), `urlhaus.csv` (the abuse.ch URLhaus `recent.csv` export, keyed), `threatfox.csv` (the one member of the abuse.ch ThreatFox `full.csv.zip` export, keyed with the same key file as URLhaus) and `otx.json` (the AlienVault OTX subscribed pulses of the last 30 days, at most 20 pages of 50, joined as one JSON array `[page1,page2,...]`, keyed). No SIGHUP is sent for them: the service `intel` re-reads its files every round. A file that does not start as expected (the header line of the feed, a JSON object per OTX page) or a status other than 200 keeps the previous file.

- Keys are root-only files: `secrets/abusech_auth_key` (URLhaus and ThreatFox) and `secrets/otx_api_key` (OTX), each exactly one line of 1 to 128 letters and digits, mode 0600 or 0400, owner root, one link, not a symlink, and `secrets/` itself root with no group or other rights. An absent file skips that feed by name and the run still exits 0; any other state (wrong mode, link, symlink, odd bytes, a FIFO) fails that feed by name and the run exits 1. The file is opened once and judged on that descriptor; the key never reaches an argument, the environment, a log line, an error or a pin: root hands the unprivileged `curl` a `--config` on a pipe, and every `curl` message of a keyed download is replaced by a fixed text (the URL is printed with `<key>`).
- Bounds: Feodo 8 MiB, URLhaus 64 MiB (600 s), the ThreatFox zip 64 MiB (600 s) and its CSV 128 MiB once unpacked (300 s), one OTX page 8 MiB, the joined OTX array 64 MiB, one OTX deadline of 900 s for all pages (the page and `jq` times are cut to what is left). Each OTX page is parsed by `jq` in the same uid 61199 sandbox (it must be one JSON object; its `next` field, capped at 2048 bytes, must be byte for byte the next page URL root builds itself, `...?limit=50&modified_since=<30 days ago, colons as %3A>&page=<n+1>`, which is then fetched from root's own string, never from the text received); a `next` still present after page 20 fails the feed (`otx truncated at 20 pages`).
- The ThreatFox archive must be one whole zip of exactly one member with no archive comment: root compares its first 4 and last 22 bytes, then `gzip -dc` unpacks it in the uid 61199 sandbox and checks the member's CRC and length. The member's name is never used. Two members, a cut file, a comment, an encrypted, deflate64 or zip64 archive, or a CSV over its cap is refused by name and the old file stays. In the error lines, `status 63` means that the download passed its cap and `status 18` that it was cut short.
- A feed is not fetched again within 300 seconds of its last success (stamp files under `/run/ostyr-fetch-feeds`), so a timer that loops cannot hammer abuse.ch; a skipped feed prints a named line and exits 0.
- Needs the `jq` package (refused by name when missing). Limits, stated plainly: no feed publishes a SHA-256 (the pin proves the file is the one this script fetched); the URLhaus recent export (about 181 000 rows over 30 days) and the ThreatFox full export (about 194 000 rows) do not load together: the intel crate's round budget is refused as `round_ioc_bytes` in either order, so `config/intel-feeds.yaml` lists ThreatFox and not URLhaus (**`urlhaus.csv` is fetched, not loaded**); **`otx.json` is fetched, not loaded** either (reason below), and holds the pulses of the last 30 days only; a header-only or much shorter export replaces a good file: a header-only one gives an `intel feed warning` in the log of `intel`, a shorter one shows only in `parsed=` of its `intel feed read` line. Run `init.sh` once after an upgrade so that `intel-feeds/` exists; before that the four intel feeds fail by name while the vulnerability feeds are unaffected.

**The service `intel`** (`ostyr-intel`, uid 61170, tenant `default`, no port) loads two of these files into ClickHouse, in this order: `threatfox`, `feodo`. It does so every hour, and within 5 minutes after a round that failed. Every hour too, it compares the events of the last 24 hours with the loaded addresses and writes one alert per match (rule `intel.retro_match.ip`).

**`otx.json` is fetched, not loaded**, like `urlhaus.csv`. Anyone whose OTX pulses you follow could replace their indicators again and again until the table is full, and then neither ThreatFox nor Feodo loads for weeks. OTX will be loaded once the program limits how many rows one feed may keep in the table.

First use:

1. Put your abuse.ch key, if you have one, in `secrets/abusech_auth_key` (rules above). `intel` needs no OTX key today.
2. Run `sudo ./fetch-feeds.sh` once, or wait for the timer.
3. **Remove from `config/intel-feeds.yaml` each feed you have no key for**: its five or six lines, from `- name:` to `ttl_seconds:`. Feodo Tracker needs no key and is enough alone. Leave `clickhouse:` and `retro:` as they are.
4. `sudo ./reload.sh intel`. The next round uses the new list.

**Until every listed feed loads, `intel` is unhealthy**: `docker compose ps` says so 30 minutes after its start (`starting` before), and the watch of the platform services reports it each day. That is meant to be temporary: steps 2 to 4 end it.

- **A change of `config/intel-feeds.yaml` applies with `sudo ./reload.sh intel` only**: the file is not watched. A file that is refused changes nothing and is audited `denied` (`audit.log` in the volume `intelstate`). The addresses, users and tenant of `clickhouse:` need a restart, and `config/intel.yaml` too.
- **A new feed file needs nothing**: each round reads the files again.
- What the log says (`docker compose logs intel`): `intel round done` or `intel round failed`; one `intel feed read` per feed with `parsed=`, `skipped=` and `expired=`, or `intel feed failed` with its reason; `intel health changed` with one of these classes: `feed_failed` (a listed feed is missing or refused), `load_failed` (ClickHouse did not take the rows), `stored_unreadable` (ClickHouse does not answer), `healthy`. The match has its own line, `intel retro health changed`: `retro_failed` (ClickHouse or PostgreSQL did not answer), `retro_stuck` and `retro_ended` (restart the service).
- Alerts: `GET /alerts`, or the alerts page. Each one gives the indicator, the feed, the address, its direction, the host and the day. The same match is not written twice.
- To ignore a network of yours: `ignore_networks` under `retro:` in `config/intel-feeds.yaml` (a list of networks, /16 or smaller for IPv4), then `sudo ./reload.sh intel`. Private addresses are ignored already.
- How long an indicator lives: 7 days, counted from the date the feed gives. **A ThreatFox row last seen more than 7 days ago is not loaded**; the log counts it in `expired=`. A row without a last-seen date counts as seen now.
- The rows of a feed you removed from the list go out by themselves 7 days after they were last seen. `intel` is unhealthy meanwhile only if they fill the table (`stored_ioc_cap` in the log).
- **A healthy `intel` does not prove that a list is fresh**: a list that is no longer renewed, or whose lines are all refused, leaves the service healthy. The second case writes `intel feed warning` in its log at each round; for the first, look at `fetched` in the `.pin` file.
- How much fits: 250 000 indicators in a round, and as many live network and domain rows in the table. Today's ThreatFox export has 194 265. A feed that does not fit is left out whole, by name (`round_ioc_cap` or `stored_ioc_cap` in the log), and `intel` turns unhealthy.
- Only addresses and networks are matched with past events. Domains, URLs and file hashes are stored, not matched yet.
- An event older than 24 hours when an indicator arrives raises nothing.
- `docker compose stop intel` waits for the round in progress, at most 25 minutes (about 20 seconds with today's feeds).

**The platform watches itself** (`synthetic` and `statuspage`, T1084A, tenant `default`). `synthetic` (`ostyr-synthetic`, uid 61181) probes two fixed targets from `config/synthetic-checks.yaml` every 30 s as location `compose`: `https://platform:8443/health` (verified against the public `ca.crt`) and a TCP connect to `relay:7443`. The file's `scope` holds exactly the two probed addresses as `/32` (`platform` is pinned to `172.29.63.12` on `default`, `relay` to `172.29.65.10` on `relay_edge`): every address a check resolves to and every redirect hop is judged against it, so a probe can never be led to another host; no check takes a target from a reply, and the file is reread on change (an invalid file is refused by name and the old checks keep running). `synthetic` joins `default` and `relay_edge` only, never `relay_net`. It stores outage alerts in PostgreSQL and one `ostyr.synthetic.check.up` sample per probe in ClickHouse as the user `synthetic` (INSERT on `metric_samples` only). The relay check proves that the relay accepts TCP, not that the gateway behind it is up (the gateway's own heartbeat covers that), and each probe makes the gateway log one failed-handshake line; the relay writes the probe's own address in the PROXY header, so a probe never counts against an agent's `max_pending_handshakes_per_source` bucket. `consecutive_failures` is 6 for the platform check so a cold install raises no alert before the platform is up. `statuspage` (`ostyr-status-page`, uid 61180) renders the page for tenant `default` with the components `Platform` and `Agent gateway`, derived from those samples read as the ClickHouse user `statuspage` (SELECT on `metric_samples` only, row policy `tenant = 'default'`, `readonly` profile) and from the incidents in PostgreSQL; the public page shows component names and states only. It listens on `172.29.76.11:8081` of the internal network `waf_status` and is reached only through the WAF route on the public port `9446` (`https://<public-host>:9446/` and `/status.json`): a hosts-only route with a plain HTTP backend, never a `/status` prefix on `8443`. The page's `trusted_proxies` is empty (the WAF sends no PROXY header), so every reader shares the WAF's source bucket (`rate_per_second` 50, `max_connections_per_source` 64). The Web UI check waits for a per-check dial override in `synthetic-checks` (its certificate has no name the checker can verify at `web:9443`); `secrets/waf/routes.yaml` is written once, so an install made before this change adds the route by hand (below). `secrets/clickhouse_users` is refused unless it is byte-identical to the file `init.sh` renders from the seven password files: an existing stack deletes `secrets/clickhouse_users`, reruns `init.sh` (which makes `clickhouse_synthetic_password`, `clickhouse_statuspage_password` and the two 0400 PostgreSQL copies) and recreates `clickhouse`.

**An install made before the status page** keeps its `secrets/waf/routes.yaml`: append this block under `routes:` (replace `<host>` with the public host name written in the other routes), then the WAF applies it on its own:

```yaml
  - hosts: [<host>]
    listen_port: 9446
    backends: ["statuspage:8081"]
    health:
      path: /
      interval_seconds: 10
```

`certs` (`ostyr-certs`, uid 65524, no published port) scans the platform's own certificates for tenant `default` every hour and stores them in the certificate inventory: `GET /certificates` on the API lists them. It mounts certificate files only, each secret by its own absolute target under `/srv/certs` with a `.crt` name (`api_tls_cert`, `gateway_tls_cert`, `nats_server_cert`, `clickhouse_server_cert`, `pg_server_cert`, `zitadel_tls_cert`, `pg_ca`, `agent_ca`), never a `*_key`, and has its own password copy `secrets/certs_pg_password`. The scan runs once at start and then at the interval of `config/certs.yaml`, so a renewed certificate shows after a restart or the next round.

Commands (CP5P1): the `platform` module `commands` signs `POST /commands/ping` and `/commands/collect_status` orders and publishes them on `orders.default.<agent>` over `config/commands-nats.yaml` (`tls://nats:4222`, `tls_first: true`, user `platform`). `init.sh` makes the routine signing pair once: `secrets/command_routine_seed` (64 lowercase hex characters and one newline, 65 bytes, owner 65532 mode 0400) and `secrets/command-keys.yaml` (root 0644: key `routine-1`, class `routine`, `actions: [ping, collect_status]`, `not_before` the init time, `not_after` 825 days later), both mounted into `platform` only (the seed is never in an environment variable, an image layer or a log). A rerun checks both whole and never redraws a valid one; an incomplete set, or a keys file that does not match the seeds, is refused by name (remove the three `secrets/command_*_seed` files and `secrets/command-keys.yaml` and rerun, then `docker compose up -d --force-recreate platform`, then issue and install every agent bundle again. The same steps, all of them, replace a leaked key: until it is reinstalled from a bundle issued after the new keys, an enrolled agent still accepts the old keys and refuses every new order: `install.sh` replaces the keys file it installed itself (marker `command-keys.issued`) and keeps any other, see `deploy/agent-linux/README.md`). EXPIRY: `init.sh` prints the expiry date; after `not_after` the running platform answers 503 `signing_key_unusable` on every issue and the next restart refuses to start, so the whole platform crash-loops; the TLS set expires on the same 825-day clock (`CERT_DAYS`). LA4C0: `init.sh` now makes two more seeds, `secrets/command_update_seed` and `secrets/command_policy_seed` (same grammar, owner 65532 mode 0400, never redrawn once present), and the keys file holds three keys: `routine-1` (`[ping, collect_status]`), `update-1` (class `sensitive`, `[update]`) and `policy-1` (class `sensitive`, `[change_policy]`), each 825 days. They are the platform's command signing seeds, not the offline release seed, which never touches this host; no service reads the two new seeds yet (the platform wiring is a later slice). A stack that has the routine-only file is upgraded by rerunning `init.sh`: the routine seed and its window are kept, the missing seeds are made, and the keys file is replaced by a rename (an edited old file is refused and left untouched). The running platform keeps the old file (a compose file secret is a bind mount of the old inode), so run `docker compose up -d --force-recreate platform` afterwards (a plain `up -d` does not recreate it), then reissue every agent bundle. A bundle that still holds the routine-only file is refused by `issue-agent.sh` and by the agent installer. Residuals: an agent whose clock is behind `not_before` refuses orders for that long; the seed is a bind mount that pins its inode, so replacing it on the host needs `docker compose restart platform`. PostgreSQL is sized at `max_connections=200` (R02D7C, the `postgres` command list): `tests/static-test.sh` holds a table with one row per PostgreSQL client of `compose.yaml` (the platform row is read from `PLATFORM_PG_BUDGET` in `crates/platform/src/permits.rs` and the Zitadel row from its role's `CONNECTION LIMIT`, every other row is typed with its source line) and fails when the sum plus the 3 reserved superuser connections passes 200, or when a client of `compose.yaml` has no row. Adding a module that opens connections updates that table; a new pool inside a service other than the platform changes only its typed row, so the test cannot see it (residual). 200 slots cost a few hundred KB of shared memory; the real exposure is the sum of the budgets all active at once on a small host. The gateway reads the orders from the stream `orders` over its own NATS user (CP5): `platform` and `gateway` share no volume, and `build.sh` stages no `gateway-state/commands` directory (`commands_dir` stays in `config/gateway-server.yaml` only because the shared server file format requires it).

## Configuration

The `playbooks` service (`ostyr-playbooks`, uid 65533, no published port) reads new alerts for tenant `default` from the database, runs the playbooks of `config/playbooks-notify.yaml` as a dry run and logs one line per round that found alerts (`docker compose logs playbooks`); nothing is executed. It has its own copy of the service password (`secrets/playbooks_pg_password`) and its own volume `playbooksstate`. Run one instance per tenant.

`config/` is mounted read-only at `/etc/ostyr` in the services: `web-ui.yaml` (web settings), `module.yaml` (modules and file paths), `pg.yaml` (PostgreSQL host, database, service user, its password file, CA), `risk-weights.yaml`, `compromised.txt`. The service watches these files: an edit on the host applies without a restart, except the start-only keys `settings.modules`, `settings.pg_settings` and `settings.risk.weights_file`, which need `docker compose restart platform`.

Request limits of the platform (`config/module.yaml`), per address and per minute, on the API and the web pages together (one page of the web UI makes several requests): `rate_max_requests: 600` in all, and `rate_max_anonymous_requests: 30` without a valid session, past which nothing more is written in the audit log. A refused request is a `429 too_many_requests`; a page refused at its first request says "Too many requests", one refused half way marks each cell it could not read `busy`. With 10 machines and 5 network devices the dearest page (`/workstations`, 71 requests) loads 8 times a minute. Above that size, raise `rate_max_requests` and keep the other line. A signed-in account that uses the whole limit can write about 460 MB of audit a day. The passkey enrolment service (port 9445) keeps its default of 30. What else bounds a stranger:

- the web UI admits 10 sign-in requests a minute per address (`login_max`; a passkey sign-in is two);
- 20 failed sign-ins of an address lock it for 15 minutes, from that address only;
- 4 passkey sign-ins may be open per address and 256 in all, and Zitadel is asked 4 things at once, 1 per address;
- machines that send junk without a session from the owner's own address can hold his sign-in for a minute at a time, never the pages of a session already open, up to the 600.

## Zitadel (person login)

Every person logs in through Zitadel (v4.20.6, pinned by OCI index digest); there are no local accounts. Zitadel has no published port and sits on two internal networks: `zitadel_net` (172.29.66.0/24: `zitadel`, `platform` and the `zitadelinit` one-shot) and `zitadel_pg` (172.29.67.0/24: `zitadel`, `postgres` and the one-shots `zitadelschema` and `zitadelsetup`). Its hosted login and console cannot be turned off, so network isolation is the only control on direct access: nothing else may join `zitadel_net`. It uses the compose PostgreSQL (role and database `zitadel`, no privilege, 20 connections at most, `hostssl` from `172.29.67.0/24` only) and the internal TLS name `zitadel` (`secrets/zitadel_server.*`, signed by the compose CA).

Start order is automatic: `zitadelschema` (`zitadel init zitadel`), `zitadelsetup` (the first instance from `config/zitadel-steps.yaml`: an instance-admin organisation holding only the `instance-admin` machine user, whose JWT key goes to `secrets/zitadel-out/admin-key.json`, expiry 2030-01-01, and the `login-client` machine user, whose token goes to `secrets/zitadel-out/login-client.pat`, expiry 2030-01-01), then `zitadel`, then `zitadelinit`, then `platform`. A key or token past its expiry is replaced by deleting the machine key or token in Zitadel and its file, then rerunning setup; there is no automatic rotation. `IAM_LOGIN_CLIENT` is cut to `session.read`, `session.write`, `session.link` and `session.delete` in `config/zitadel-runtime.yaml` (the rest of `InternalAuthZ` is the shipped list, `config/zitadel-authz-shipped.yaml`, extracted from the pinned binary). Zitadel's own lockout is off (`0/0`; core-api's limiter is the bound) and so is its tarpit setting; the password policy is 8 characters with upper, lower, number and symbol.

**An install made before the passkey route** keeps its `secrets/waf/routes.yaml` (`init.sh` never edits it) and `config/passkey-enrol-module.yaml` is read from the repository: append this block under `routes:` in `secrets/waf/routes.yaml` (replace `<host>` with the public host name written in the two other routes; edit through a new file renamed into place, the applier reads the rename), then run `docker compose --profile passkey up -d`, which recreates `waf` with port 9445 and `passkeyenrol` on `waf_passkey`:

```
  - hosts: [<host>]
    listen_port: 9445
    backends: ["passkeyenrol:8443"]
    upstream_tls:
      ca_file: /etc/ostyr-waf/routes/upstream-ca.crt
      server_name: platform
    health:
      path: /health
      interval_seconds: 10
```

The passkey enrolment service (`passkeyenrol`, `ostyr-passkey-enrol`, reached through the WAF on `0.0.0.0:9445`, never published itself; it trusts the WAF address `172.29.73.10` on the internal network `waf_passkey` as its only forwarder) has its own Zitadel machine user: `zitadelinit` creates `enrol-client` in the tenant organisation with the custom role `ORG_OSTYR_ENROL` only (`user.read` and `user.credential.write`, never ORG_OWNER) and writes its token to `secrets/zitadel-passkey/enrol-client.pat` (expiry 2030-01-01), with `enrol-ids.yaml` (the recorded user and token ids) and, for a DNS host, `passkey-enrol.yaml` (the service settings: relying party, tenant map). Only `zitadelinit` (read-write) and `passkeyenrol` (read-only) bind that directory; `secrets/zitadel-out/` holds no enrolment token. Holding that token amounts to taking over any person of the tenant organisation. A rerun keeps a valid token; to rotate it, remove the file and rerun `docker compose --profile passkey run --rm zitadelinit`: the old token, keys and secrets of the user are deleted after the new one is written, and the service picks the new files up without a restart (it binds the directory, re-reads the token for every check and watches its settings). Never delete or recreate the directory `secrets/zitadel-passkey/` while the service runs: a running container keeps the old directory, restart it (`docker compose --profile passkey restart passkeyenrol`). The service needs a DNS public host (a WebAuthn relying party id is a domain name): `init.sh` writes `secrets/passkey-rp/passkey-rp.yaml` (`rp_id: <host lowercased>`) only then, `install.sh` refuses an IPv4 host before any step and runs every compose command with `--profile passkey` (a missing `passkey-rp.yaml` after `init.sh` fails `step init` by name). Write every compose command with `--profile passkey`; a plain `docker compose up -d` after a `down` does not start the service. An operator issues a link with `docker compose --profile passkey exec passkeyenrol /usr/local/bin/ostyr-passkey-enrol issue /etc/ostyr/passkey-enrol-module.yaml /run/ostyr-passkey/passkey-enrol.yaml <tenant> <zitadel-user-id>`; the link is `https://<host>:9445/enrol#<tenant>.<code>`.

`zitadelinit` reads `config/zitadel.yaml` (tenant, organisation, project, application, redirect URL, login base URI, decoy user and the five role keys `reader`, `analyst`, `responder`, `administrator`, `auditor`), deletes the first-instance human, creates the tenant organisation, the project with its roles, the confidential OIDC application (login V2 pointing at `login_base_uri`), the strict instance login policy (it governs only the instance-admin organisation, where no human exists), then the tenant organisation's own login policy (`set_org_login_policy`: no password, no registration, no external IdP, no forced MFA, passkeys allowed, no second or multi factor, unknown names ignored, no login by email or phone; a rerun reads it first and writes nothing when it already holds these eleven values, a default policy is created, a custom one that differs is updated) and one decoy human with no password and no TOTP (`install.sh` registers its passkey). The platform is in passkey mode: `oidc.yaml` has `mfa_amr: [mfa]` and `zitadel-platform.yaml` the `rp_id` and `rp_origin` (`https://<host>:9443`) of the one `passkey-rp.yaml` read, `config/web-ui.yaml` has `login: passkey`, and password logins are refused at three layers (Zitadel answers 400 `COMMAND-Dft32` to a password check, core-api `POST /auth/login` is 401 with a `password_disabled` audit line, web-ui `POST /login` is 404). On an IPv4 host without `passkey-rp.yaml` the settings carry no `rp_id` and core-api answers 503 `passkeys_unavailable`. It writes `oidc.yaml`, `zitadel-login.yaml` (its own record of ids) and `zitadel-platform.yaml` (the platform's `zitadel_login` file) (temporary file and rename) and the client secret into `secrets/zitadel-settings/`, mounted read-only into `platform`, which reloads `oidc.yaml` live. A rerun changes nothing; a provisioning file with an unknown key, an unknown role key, a repeated key or a byte outside `[A-Za-z0-9._:/ -]` is refused as a whole, and a live organisation, project, role set, application redirect URL or login base that differs is a named error before any write. Another public host name for the callback is a change of `redirect_url` in `config/zitadel.yaml` (in Git), made before the first run. V0 holds one tenant: `zitadelinit` refuses, before any write, a provisioning file whose tenant or organisation differs from the one recorded in `secrets/zitadel-settings/`, and one that names the instance-admin organisation or a decoy user name another user already holds. It writes its four outputs (client secret, `oidc.yaml`, `zitadel-login.yaml`, `zitadel-platform.yaml`) to temporary files and renames them only after the whole run succeeded, so a failed run leaves the live files byte-identical. Recovery when it refuses because the settings directory no longer matches Zitadel (a project, application or decoy id that changed, or a recorded id that no longer resolves): remove the directory `secrets/zitadel-settings/` on the host (as root), then run `docker compose run --rm zitadelinit`, which provisions again and writes new settings and a new client secret; the refusal message names this too. A renamed project, application or decoy in `config/zitadel.yaml` is refused by name: put the recorded name back. More tenants come with a later slice that keys the settings per tenant; the provisioning file must end with a newline and its `tenant` follows the core-pg grammar (not `all` or `platform`).

An existing `pgdata` volume has no `zitadel` role: create it with `docker compose exec postgres psql -U postgres` (the statements of `config/pg-init-service-role.sh`) and run `init.sh` again.

## Upgrade

Update the clone (root-owned, not group- or other-writable: `init.sh` refuses anything else), then run in `deploy/compose`, as root and in this order:

```sh
./init.sh <public-host>
./build.sh
docker compose --profile passkey up -d --force-recreate platform
docker compose --profile passkey up -d
docker compose --profile passkey ps
./stack-watch.sh
./feeds-timer.sh
./backup.sh --install
```

`init.sh` makes the secrets a newer release needs, and names any file it refuses and what to do with it. `build.sh` rebuilds the local images. The first `up -d` names the platform because a plain `up -d` leaves it on the old copy of a secret file that `init.sh` replaced (a compose file secret is a bind mount of the old inode). It comes before the other `up -d`, which then recreates every other service whose image or definition changed and leaves the platform alone: recreating the platform afterwards would kill it in the middle of a migration. Migrations run when the services start: repeat `docker compose --profile passkey ps` until every service that shows a health is `healthy` (see the next section); `nats` and `wafapply` have no healthcheck and only read `Up`. Never paste this block again while a service migrates: wait for `platform` to be healthy.

- After updating from a release without `reload.sh`, run `docker compose restart vuln` once: the old `fetch-feeds.sh` may have left Docker's "stopped by hand" flag on it.
- When `init.sh` made you delete `secrets/nats.conf` or `secrets/clickhouse_users` and wrote it again, recreate those services too, for the same reason: `docker compose --profile passkey up -d --force-recreate platform nats clickhouse` as the first `up -d`.
- An installation made before the threat intelligence users (`intelload`, `intelread`, `ostyr_dict`) has an older `secrets/clickhouse_users`: `init.sh` refuses it by name (`clickhouse_users is not the file init.sh renders from the eleven password files`). Run the block above with these three steps in it, in this order:

  1. `rm secrets/clickhouse_users`
  2. `./init.sh <public-host>` at once: until it has run, `clickhouse` cannot start again, because the file it mounts is gone.
  3. `docker compose --profile passkey up -d --force-recreate platform clickhouse` as the first `up -d` (after `./build.sh`).

  Nothing else changes: the password files stay, two new ones are made. A run interrupted after any of the steps goes on with the next one. A `clickhouse_users` you edited by hand is refused the same way.
- When `init.sh` prints `command keys upgraded`, issue and install every agent bundle again afterwards. After a key leak, also destroy every old agent bundle: reinstalling one puts the leaked keys back.
- `--profile passkey` also starts the enrolment page (port 9445 through the WAF). If you do not use it, leave the profile out of these commands; a page that already runs is then left as it is, so stop it once with `docker compose --profile passkey stop passkeyenrol` (`install.sh` needs it running).
- `./stack-watch.sh` installs the new watch and its units; it can run while the services migrate. **A stack installed before the watch existed gets it this way**: `install.sh` changes nothing on an installed stack. A new `config/stack-watch.yaml` is read as soon as the clone is updated, by the old program too: a key it does not know is reported as `(settings)` only after 35 minutes, a new service that does not run yet too.
- `./feeds-timer.sh` and `./backup.sh --install` install the two timers, or refresh them. **Run them on a stack installed before the timers existed**: `install.sh` changes nothing on an installed stack. `./backup.sh --install` first shows you the key of the backups when none was given, so have your password manager ready; it then makes one backup, which pauses some services for some seconds. Run it last, once every service is healthy. It needs `age` (`apt install age`).
- When `config/clickhouse-config.xml` changed, run `docker compose --profile passkey up -d --force-recreate --wait clickhouse` once: the running server still holds the old version of the file, and a plain `up -d` leaves it alone. The version that hides the searched text of the events page from the ClickHouse log needs it.
- When `config/waf-conncap.nft` changed, rerun `install.sh <public-host>`, which loads it.

Rerunning `install.sh <public-host>` is not an upgrade: on an installed stack it only reloads the connection cap and runs the decoy passkey step; it builds and recreates nothing.

### `starting` and `unhealthy` after an upgrade

- `starting` for up to 30 minutes is normal while a large database is migrated. One migration runs at a time in the whole database, so every service waits for the work of the others. Measured on a 2 vCPU VM with 5.5 GB of data (one tenant with 3 million vulnerability findings): the last service served after 13 minutes. The log of a service names its step (`applying migration`, then `migration applied`).
- `unhealthy` on a service that never served means "not serving after 30 minutes". Docker does not restart it, and **do not restart it before you read who holds the migration lock**: a restart rolls a running migration back and starts it again. An even longer upgrade reads `unhealthy` too, while it works.
- `hunt` restarts until `platform` has migrated (`migration(s) to apply` in its log). That is normal.
- `not started: waiting for these functions` in the log: do not restart the service, read the log of the service that owns them. It has no row in the query below.
- The platform waits and its log names a function: after its migrations it reads every function of the schema `public` and starts only when each has the setting `search_path = pg_catalog, public, pg_temp`, because one without it can be made to call code planted under the name of a built-in function. **Look at the function first: one you do not recognise is a sign of an intrusion, do not repair it.** Only for a function you recognise, in `docker compose exec -T postgres psql -X -U postgres -d ostyr`: `ALTER FUNCTION <name>(<args>) SET search_path = pg_catalog, public, pg_temp`.
- On a cold installation `hunt` restarts a few times while it waits for the migrations of the cases. That is normal.
- `starting` with a small `Up` time long after the upgrade is a restart loop, which never stays `unhealthy`; the watch reports it after about 35 minutes ("Watch of the platform services"): read `docker inspect --format '{{.RestartCount}}' <container>` and the log.

Who holds the lock, and who waits for it (constant text, nothing to fill in):

```sh
docker compose exec -T postgres psql -X -P pager=off -U postgres -d ostyr -c "SELECT a.pid, a.usename, a.client_addr, l.granted, a.state, a.wait_event_type, a.wait_event, now() - a.query_start AS since FROM pg_locks l JOIN pg_stat_activity a USING (pid) WHERE l.locktype = 'advisory' AND l.classid = 1 AND l.objid = 2726135804 AND l.objsubid = 1 ORDER BY l.granted DESC"
```

- `granted = t` with `state = active` and no `Lock` or `Timeout` wait: a migration at work, wait. `since` includes the time that session waited for the lock itself.
- `granted = t` with `idle in transaction`, or with a `Lock` or `Timeout` wait that stays: this is the session to look at.
- `granted = f`: a service waiting for its turn. It gives up by itself after 3605 seconds, exits with the name of its migration, is restarted and reads `starting` again for 30 minutes.
- While a row has `granted = t`, restart nothing: the query does not name the service that holds the lock.
- No row, twice 10 s apart: no migration is running or waiting. Read `docker compose --profile passkey logs --tail 50 <service>` first: `feed not loaded` (`vuln`) needs `fetch-feeds.sh`; `migration(s) to apply` (`hunt`) needs `platform` healthy. Restart only a service whose log names no cause.

Third-party images are pinned by digest in `compose.yaml`: to change one, edit the digest, then run the same sequence (`up -d` pulls the new image).

Zitadel upgrades: `config/zitadel-runtime.yaml` replaces the whole `InternalAuthZ` list, so after changing the Zitadel digest compare it with the new shipped list (`static-test.sh` does), and re-check that the custom role `ORG_OSTYR_ENROL` (`user.read`, `user.credential.write`) still names permissions Zitadel knows: a renamed permission is not caught by that comparison, and the passkey enrolment calls would then fail with 403.

## Backup

Each night between 03:00 and 03:30, `ostyr-backup.timer` runs `backup.sh`. It writes one encrypted file, `ostyr-<date>.tar.age`, with the accounts, the databases, the settings and the secrets. A night missed because the server was off is made up at the next start.

**The key.** `install.sh` begins with it: it shows you a private key (`AGE-SECRET-KEY-1...`) once, and you paste it back to prove that you hold it. Save the whole line in a password manager, or on paper. The server keeps only the public half, which can encrypt and open nothing. **Without that key nobody can open a backup, not even you.** Do not record that session, and keep the key away from this server. You have 15 minutes and three tries.

- You went on without a key, or lost it before the first backup: run `sudo ./backup.sh --install`. It shows a new key when none was accepted, makes the first backup, then turns on the timer.
- A lost key cannot be replaced for the files that exist. For the next ones, remove `/etc/ostyr-backup/recipient` and run `sudo ./backup.sh --install`: the older files stay, and only the older key opens them.
- You move the clone: run `sudo ./backup.sh --install` again from the new place.

**Copy the files to another place.** By default they are in `/var/backups/ostyr` on this server and die with it. Set `directory` and `mount_point` below to a NAS, or copy them yourself. Nothing checks that you did.

**Is it working?** `systemctl list-timers ostyr-backup.timer` shows the next run, `journalctl -u ostyr-backup.service` the last one. When there is no good backup for 36 hours, the watch tells Discord. Once in a while, prove that your key opens a file (`sudo ./restore.sh --check <file>`, below).

**Too little free space.** The backup stops with `too little free space on the disk of ...`, and the installer then ends with `NO BACKUP`. While the platform is installed and running, delete Docker's leftovers from building it, then make the backup again, from `deploy/compose`:

```sh
sudo docker image prune -f
sudo docker builder prune -f
sudo ./backup.sh --install
```

The first two commands leave your data and the images the platform runs on. The next update takes longer, because Docker downloads and builds again what was deleted. If the message comes back, the disk is too small: give the server a larger one. When the message asks you to remove old backups by hand, do what it says (see `directory` below).

`config/backup.conf` holds the settings of `backup.sh`:

- `directory`: where the files go. Give each server a directory of its own. It needs room for `keep` + 1 files: nothing is removed before the new backup is good. When it is full, the run says which file to remove by hand; lower `keep` after that.
- `keep`: how many backups stay, from 2 to 60 (7 when it is absent). After a success, the oldest are removed, two at most in a run. A file that this server did not write, or wrote for an earlier key, is never removed; after a restore or on a new disk of the server, that is every file already there. When a new backup is less than half the size of the largest one, nothing is removed.
- `mount_point`: empty, or the place where the disk of `directory` is mounted (a NAS). Without that disk the run fails and writes nothing. Mount a NAS over NFS with the option `soft`: with `hard`, a NAS that no longer answers holds the run for ever.

While `backup.sh` runs:

- It pauses the services that write to a saved volume for some seconds. `docker compose up -d` in that time fails with "cannot start a paused container" and does no harm: run it again after the backup.
- After a run that was killed, `backup.sh --unpause` ends the pause. It can take 10 s more, because Docker may still be pausing.
- When a disk does not answer during the pause, a service can stay frozen although Docker calls it running. The backup then fails and names it: run `docker restart <name>`. The next run goes on by itself.
- It fails and names a container that someone else paused, a link in `config/`, a service that writes somewhere other than the volumes of `compose.yaml` or that lost one of them, and a volume that you added: keep your own data out of this stack.
- A file that your own `compose.override.yaml` takes from outside `config/` and `secrets/` is not in the backup: keep a copy elsewhere.

**To remove the timer** (the files, the public half of the key and `/var/lib/ostyr-backup` stay):

```sh
sudo systemctl disable --now ostyr-backup.timer
sudo systemctl stop ostyr-backup.service
sudo rm -f /etc/systemd/system/ostyr-backup.service /etc/systemd/system/ostyr-backup.timer
sudo systemctl daemon-reload
```

Then remove the entry `backup` of `files` in `config/stack-watch.yaml`, or the watch reports it each day. The timer of the feeds goes the same way, with `ostyr-feeds` in place of `ostyr-backup`.

## Restore

`restore.sh <file>` puts a file of `backup.sh` back on an empty server, repairs the order numbers, ends every open link, asks, then starts the platform. You need the file, its private key (`AGE-SECRET-KEY-1...`) and about an hour. The host name stays the one of the backup: certificates and passkeys accept no other.

**Switch the old server off first, and leave it off.** Two platforms with the same keys give the same order numbers, and the agents then refuse one of them. The restore refuses to start while the old platform answers, but it cannot see one that is silent.

### Is the file good?

On any Linux machine with `age` and GNU tar, with a copy of the script alone:

```sh
sudo ./restore.sh --check <file>
```

It asks for the key, reads the whole file, writes nothing, and prints the SHA-256 (compare it with the one that `backup.sh` printed), the date, the host and the commit.

### On an empty Ubuntu 24.04

1. Install the packages, and Rust for root (behind a proxy, do first what `docs/quickstart.md`, "Requirements", says):

   ```sh
   sudo apt-get update
   sudo apt-get install -y docker.io docker-compose-v2 curl build-essential protobuf-compiler cmake pkg-config git nftables jq age
   curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs -o rustup-init.sh
   sudo -H sh rustup-init.sh -y --profile minimal
   ```

2. Point the name of the platform to this server, in your DNS. The best is to give the server the address of the old one: the agents call that address.
3. Clone as root, and do not run `install.sh`:

   ```sh
   sudo git clone <repository> /srv/ostyr
   cd /srv/ostyr/deploy/compose
   sudo ./restore.sh /path/to/ostyr-<date>.tar.age
   ```

4. Paste the key. The script checks everything before it changes anything, and prints the command to run when something is missing: another commit to check out, or the changes that your old clone had. Run that command, then the restore again.
5. Read the date and the host, and type `restore`. The build takes most of the time, up to half an hour.
6. Read what came back (next section), and type `yes`. If you close the terminal at that question, nothing is lost: `sudo ./restore.sh --start` asks again.

7. Wait for the end: the script then turns on the two timers and makes the first backup of the new server, for the key you typed.

The last line is `restore: running, with a backup each night`. When the platform runs but one of the last steps failed, the script says which one and the command to run.

The files of the old server that you copied here stay: this server never removes a file that it did not write.

The restore stops, and goes on only with the option it names, when the backup is more than 7 days old (`--accept-age`) or when `compose.yaml` names other images than those that ran (`--accept-images`).

### What came back

The platform is as it was when the backup was made:

- Accounts disabled since then, roles removed and passkeys deleted are valid again, **a stolen passkey too**. Remove them again now.
- `config/revoked.yaml` is the old one. Add again each agent certificate that you revoked since.
- `config/`, `compose.yaml`, `.env` and your override files are those of the backup. The script names each file that differs from the clone.
- Alerts and playbook runs that were waiting go out again.
- Events, alerts and history since the backup are lost, and so are the accounts and the agents added since: enrol them again.
- Every enrolment link is dead. `sudo ./install.sh <host> --new-admin-link` makes a new one for the administrator.

### Check each agent

Send an order to each agent (`POST /commands/ping`) and look for its result, for example `settled kind="ping"` in `journalctl -u ostyr-agent-linux` on the machine. An agent refuses a number that it has already seen, and one that is more than 1 000 above its last. The restore therefore adds 500 to every number, which covers 500 orders to one agent since the backup. When you know that there were more, give another margin at the restore: `--orders-margin <0..899>`.

An agent that settles nothing and says `sequence number is not greater than the last accepted one` needs more. (The same line, every 5 s for some minutes after an order that settled, is normal: the order is offered again and refused.) Fill in its tenant (usually `default`) and its name, and run this in `deploy/compose`, for orders like `ping`:

```sh
sudo docker compose exec -T postgres psql -X -U ostyr_service -d ostyr -c "INSERT INTO agent_command_sequences VALUES ('<tenant>', '<agent>', 'routine', 500, 500) ON CONFLICT (tenant, agent_id, class) DO UPDATE SET last = (agent_command_sequences.last / 500 + 1) * 500, confirmed = (agent_command_sequences.last / 500 + 1) * 500"
```

For updates, policies, remote desktop, shell and packages, it is the same line with `'sensitive'` in place of `'routine'`:

```sh
sudo docker compose exec -T postgres psql -X -U ostyr_service -d ostyr -c "INSERT INTO agent_command_sequences VALUES ('<tenant>', '<agent>', 'sensitive', 500, 500) ON CONFLICT (tenant, agent_id, class) DO UPDATE SET last = (agent_command_sequences.last / 500 + 1) * 500, confirmed = (agent_command_sequences.last / 500 + 1) * 500"
```

Then send an order again. Each run adds at most 500, so repeat it, one order after each run, until the agent accepts. An agent enrolled after the backup needs it too, if its certificate is still in use.

A second restore of the same file starts again from the same numbers: add to the margin what was ordered in between.

### When the restore fails

The script stops the stack, empties the directory that held the clear copies, and names the way on:

- `sudo ./restore.sh --start`: the databases are repaired, only the start is left.
- `sudo ./restore.sh --discard-failed-restore`: removes what the restore made (containers, volumes, `secrets/`), so that you can begin again. It refuses once the platform has started: from then on it holds new data.

The words of the command that failed are in `/var/lib/ostyr-restore/last-error`, for root only, because they can hold a secret. `install.sh` refuses to run while a restore is not finished.

To remove by hand a restored platform that has already run, follow "Removing the platform" in "Per-source connection cap in front of the WAF", then delete `secrets/` and `/var/lib/ostyr-restore`. This deletes all its data.

## Operations

### Reload a service

`sudo ./reload.sh <service>...` makes a running service read its settings again (SIGHUP), without a restart. It names what it refuses: a service that does not run, or one that does not reload that way (`postgres`, `clickhouse`, `nats`, `waf`, `zitadel`, the log keepers). It says that the signal was sent and that the service still runs; whether the new settings were accepted is in `docker compose logs <service>` and in the audit log of the service.

**Never send the signal with `docker kill` or `docker compose kill`.** Docker then takes the service for one you stopped yourself: it goes on running, but it is not started again after a crash, nor after a restart of Docker or of the machine. If you did it, `docker compose restart <service>` puts it right; `docker compose up -d` does not while the service still runs. A service that is already down for this reason starts again with `docker compose up -d`.

### After a full disk

NATS stops writing when the disk is full, and does not begin again by itself. Once 3 GiB are free again:

```sh
docker compose restart nats
```

### Recovery

The service role `ostyr_service` owns database `ostyr`, so a compromised module could set `ALTER DATABASE ostyr SET local_preload_libraries = ...` and lock every connection out. This is an accepted limit. Recovery, as the superuser on the in-container socket:

```sh
docker compose exec postgres psql -U postgres -d postgres -c 'ALTER DATABASE ostyr RESET ALL'
```

`init.sh` refuses a partly missing TLS set: remove `ca.crt`, `pg_server.*`, `api_tls.*`, `gateway_tls.*`, `nats_server.*`, `clickhouse_server.*`, `agent_ca.*` and `agent.*` together to regenerate it (restart every service after; a `secrets/` made before the agent path existed is such a partial set).

## Tests

- `tests/backup-test.sh` (as root in a lab VM only, with `age` and `git`; `mutants` runs the mutated copies): `backup.sh` in a scratch clone under `target/` against a stub docker, with the real `age`, `tar`, `dd` and `git`.
- `tests/backup-key-test.sh` (the same needs and `python3-pexpect`; `mutants`): `backup.sh --key` at a real terminal with a real `age-keygen`, and `--install` against a stub `systemctl`, the two units compared with `tests/expected/`.
- `tests/feeds-timer-test.sh` (as root in a lab VM only; `mutants`): `feeds-timer.sh` in a scratch clone against a stub `systemctl`, the two units compared with `tests/expected/`.
- `tests/backup-proof.sh run|killed|open` (as root in lab VMs only): one run on a running stack, a run killed in the pause then `--unpause` and a sign-in during a run, and the file opened on another VM and compared with its manifest.
- `tests/restore-test.sh` (as root in a lab VM only, with `age`, `git` and `python3-pexpect`; `mutants` runs the mutated copies): `restore.sh --check` at a real terminal, on good, cut and hostile files.
- `tests/restore-run-test.sh` (the same needs; `mutants`): the restore, `--start` and `--discard-failed-restore` in a scratch clone against a stub docker.
- `tests/restore-sql-test.sh` (as root in a lab VM with Docker; `mutants`): `config/restore-repair.sql` and the restore of a hostile dump on the PostgreSQL image of `compose.yaml`.
- `tests/reload-test.sh` (as root; `mutants` runs the mutated copies): `reload.sh` in a scratch directory under `target/` against a stub docker and a `kill` that only writes its arguments.
- `tests/reload-proof.sh <nats-box image>` (run by `tests/compose-lab.sh`, as root in the lab VM only): a reload, then a crash and a restart of Docker, and the same with the signal sent through Docker, which must leave the service down.
- `tests/install-test.sh` (as root in a lab VM only, with `age` and `python3-pexpect`; `mutants` runs the mutated copies): `install.sh` against stub docker, curl, `init.sh`, `build.sh`, `backup.sh`, `feeds-timer.sh` and `stack-watch.sh` in a scratch directory under `target/`.
- `tests/stack-watch-test.sh` (as root; `mutants` runs the mutated copies): `stack-watch.sh` in a scratch clone under `target/` against a stub `systemctl`, the two units compared with `tests/expected/`.
- `tests/install-proof.sh <public-host> <link-file>` (as root in the compose directory after `install.sh`, in a lab VM, `<link-file>` holding the printed link): reads the administrator back in Zitadel (active, no authentication method), enrols a software passkey through the link, reads it back (exactly one passkey), checks the used, a superseded and a wrong-tenant link are refused, and scans the compose directory, the Docker volumes, `docker inspect` and the container logs for the enrolment code.
- `tests/zitadel-users.sh`, `tests/lab-enrol.sh`, `tests/lab-passkey.py`, `tests/lab-login.sh`, `tests/login-proof.sh`, `tests/web-proof.sh`, `tests/module-proof.sh`, `tests/passkey-login-proof.sh` and `tests/zitadel-decoy.sh` (run by `tests/compose-lab.sh` in the lab VM): seven test humans without password (one per role, a second analyst, an inactive one and one that never enrols) are created in Zitadel through the machine key and enrolled with a software authenticator through `ostyr-passkey-enrol issue` links, then core-api `/auth/passkey/start` and `/finish`, the web service passkey sign-in and every mounted module's OpenAPI listing, 401, owner and reader codes are proved through them; the administrator `install.sh` creates signs in on 9443, the three password refusals, the decoy equality (an unknown, an inactive and a passkey-less human get the replies of the administrator) and the negative control of the decoy warning are proved by `passkey-login-proof.sh`. The keys of the lab authenticator sit in a root-only directory of the lab VM, removed by a trap.
- `tests/intel-proof.sh <ca-file> <nats-box image> <work-dir>` (run by `tests/compose-lab.sh`, as root in the lab VM only): `intel` without feeds, `fetch-feeds.sh` against a local TLS server with test keys, ThreatFox and Feodo loaded and OTX not, no new start for two minutes once healthy, one alert for a past event, PostgreSQL and ClickHouse stopped, hostile feed files, the watch, and the search for secrets.
- `tests/issue-agent-test.sh` (as root; `mutants` runs the mutated copies): the bundle, the refusals and the old-stack message of `issue-agent.sh` and `init.sh`, in a scratch directory under `target/`.
- `tests/fetch-feeds-test.sh` (as root; `mutants` runs the mutated copies): `fetch-feeds.sh` against a stub curl, setpriv and `reload.sh` in a scratch directory under `target/`; `mount` and the read-only system call are stubs that edit a table standing for `/proc/self/mountinfo`. `SANDBOX_ONLY=1` runs only the error output and sandbox cases, for example with `ONLY_MUTANT="<name> ..."` and `mutants`.
- `tests/fetch-feeds-sandbox-proof.sh <script> <work-dir>` (by hand as root in a lab VM, never on the host, work directory outside `/tmp`): fills the capped tmpfs as uid 61199, tries to write everywhere else, and reads the host and its mount table back.
- `tests/fetch-feeds-intel-proof.sh <script> <work-dir> <abusech-key-file> <otx-key-file> <proxy-url>` (by hand as root in a lab VM, never on the host): Feodo, URLhaus and OTX with real keys, the `ps`, `/proc`, journal and log scans for the keys, the rerun and the key-file attacks. `fetch-feeds-test.sh` takes `INTEL_ONLY=1` or `INTEL_SECTIONS="polite keys fail otx caps threatfox fds dir"` to run only the intel cases, and `THREATFOX_ROWS="<archive> ..."` to run only some archives.
- `tests/fetch-feeds-threatfox-proof.sh <script> <work-dir>` (by hand as root in a lab VM, never on the host): the ThreatFox feed with the production caps against a local TLS server and a test key: every archive of `tests/make-threatfox-zips.py <out-dir> full` (10 GiB bombs included), planted files, hostile key files, the key scans, a stalled server and a hanging `gzip`. `fetch-feeds-test.sh` makes the small form of the same archives, so run it in a lab VM too.
- `tests/fetch-feeds-static-mutants.sh`: the static pins of `fetch-feeds.sh` and of the vuln pin files against mutated copies.
- `tests/static-test.sh`: static checks (compose config when Docker is installed, shellcheck, hardening greps).
- `tests/compose-lab.sh <task-id>`: the live proof in a booted `ubuntu-single` lab.
