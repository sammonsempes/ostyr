# Ostyr platform with Docker Compose

One host runs the web interface (`web`, TLS port `9443`) in front of the platform API (`alerts`, `cases`, `cmdb`, `risk`) and its own PostgreSQL 16. The containers talk over TLS, every secret is a file under `secrets/` (never in Git, never in an environment variable), and state lives in named volumes (`pgdata`, `state` for the audit log, and one for most other services).

See [docs/quickstart.md](../../docs/quickstart.md) for the whole path from a bare server to a first alert on one endpoint.

## Install in one command

On a fresh Ubuntu 24.04 host with Docker, the Docker compose plugin, `curl`, `git` and `age`, from a clone whose whole path is root-owned (for example `/srv/ostyr`) and that stands on a release ("Images of a release, or built from source" below). The server needs a disk of 60 GB, with at least 40 GB of it free, for 90 days of events. A first installation stops before it changes anything when less than 25 GiB are free; `--small-disk` at the end of the command installs all the same (then lower the bound of the disk message: "The disk is nearly full" below):

```sh
sudo ./install.sh ostyr.example.org
```

`install.sh <public-host> [--ready | --new-admin-link | [--from-source] [--small-disk]]` (`--ready` changes nothing: it ends with 0 when the platform is ready now, else with 1 and the name of the first service that is not) runs, as root, restarts itself under `env -i` (fixed `PATH`, `HOME=/root`, `LC_ALL=C`: nothing of the caller's environment survives), gives you the private key of the backups at the terminal (step `backup-key`, see "Backup"), then runs `init.sh`, `take-images.sh` (step `images`; `build.sh`, step `build`, with `--from-source`), `docker compose --profile passkey up -d`, waits (up to 15 minutes) until every service is running (healthy where it has a check) or has completed (`natsinit`, `chschema`) and the API and the passkey enrolment page answer over TLS, then installs the watch of the platform services (`stack-watch.sh`, step `stack-watch`, see "Watch of the platform services"; what it refuses is checked before anything is changed), then registers the login decoy's passkey (`ostyr-passkey-enrol decoy`, step `decoy`, before any real account exists), then creates the first administrator in Zitadel (see "Administrator" below), makes the first backup and turns on its timer (step `backup`), turns on the timer of the feeds (step `feeds`) and prints one single-use enrolment link. The steps `backup` and `feeds` do not stop the installation when they fail: they name the command to run. Without a backup, the last line says `NO BACKUP`. It prints the web URL (`https://<public-host>:9443/login`), the CA file to trust (`secrets/ca.crt`) and the file holding the administrator's user id, `secrets/admin-user` (root 0600: `user` and `user_id`, no secret). There is no password and no TOTP secret anywhere: the administrator logs in with a passkey only. `<public-host>` must be a DNS name (letters, digits, `.` and `-`): a passkey is bound to a domain, so an IPv4 address is refused before any step with a fixed message (an `/etc/hosts` line naming the server is enough for a lab); `-x`, spaces, `;` or a newline are refused too. Every failure stops with the step named (`install: step images failed`), then says in English and in French what usually causes it and what to do next. Up to the step `decoy` that is: fix the cause and run the same command again, what is done is kept. From the step `bootstrap-admin` on the administrator may exist, and the message sends you to "Administrator recovery" below. A rerun on an installed stack (`secrets/install-done` names its host) runs the `decoy` step again (the decoy passkey is present or gets registered; it needs `passkeyenrol` running and says so by name), prints no link and names the flag `--new-admin-link`; another host name is refused. `--new-admin-link` runs the same `decoy` step before the link; if it fails (`install: step decoy failed`) no link is issued.

### Images of a release, or built from source

`images.digests` names the version, the commit and the SHA-256 of the four images of a release. `take-images.sh` takes exactly these from `ghcr.io/sammonsempes`, and the third-party images of `compose.yaml`, all by digest: no Rust and no compiler on the server. Nothing signs them: you trust the clone, and the clone names the bytes. **The agents come with them**: the script puts them last, the Linux one in `/srv/ostyr-stage` and the Windows one in `/srv/ostyr-windows`, ready to copy to your machines (`docs/quickstart.md`, section 3). When it cannot put one, its last lines say why; the other one and the platform are not concerned. A stage that you built yourself is never touched; a file that you add inside a published one goes with it at the next release. Only the site collector is still built from source, on the build host (`docs/quickstart.md`).

The images fit one commit. The clone must stand on it; only guides, tests, `images.digests`, `install.sh`, `restore.sh`, `upgrade.sh` and `take-images.sh` may differ. Your changes in `config/` do not count as long as you make no commit. `take-images.sh --check` says whether the clone fits and changes nothing. When it does not fit, nothing is taken and nothing is built: the script names the way on. This puts a new clone on the last release:

```sh
sudo git -C /srv/ostyr checkout -B main "$(sudo git -C /srv/ostyr log -1 --format=%H refs/remotes/origin/main -- deploy/compose/images.digests)"
```

Use it before the first installation only: on an installed platform follow "Upgrade".

- **From source**: `sudo ./install.sh <public-host> --from-source` builds everything on the server, which needs the packages, the Rust toolchain and the proxy lines of "Build from source" in `docs/quickstart.md`. It is the way for a clone between two releases, for your own commits, and for the day the registry is gone. It then still needs crates.io, `packagecloud.io`, the Ubuntu packages and the third-party images.
- **A copy of the images**, beside your backup, for a server that loses them when no registry answers. As root in `deploy/compose`, the first line makes it, the two others put it back (Docker forgets the names of images taken by digest, so the last one gives them again):

  ```sh
  docker save $(docker compose --profile passkey config --images | sort -u) | gzip > /root/ostyr-images.tar.gz
  gunzip -c /root/ostyr-images.tar.gz | docker load
  for image in $(docker compose --profile passkey config --images | sort -u | grep @); do docker tag "sha256:${image##*:}" "${image%@*}"; done
  ```

  Then `docker compose --profile passkey up -d` needs no registry. A first installation and a restore do not use this copy: they take the images, or build them.
- **Which one runs?** `sudo docker image inspect --format '{{.RepoDigests}}' ostyr-platform:local` prints `ghcr.io/sammonsempes/ostyr-platform@sha256:...` for an image of a release. It is the one of your version when `images.digests` holds the same digest; look before you update the clone. With anything else, it was built here.
- **To change from one to the other**: `./take-images.sh`, or `./build.sh`, as root in `deploy/compose`, then `docker compose --profile passkey up -d`. `build.sh` makes no agent and leaves `/srv/ostyr-stage` and `/srv/ostyr-windows` as they are: "Build host" in `docs/quickstart.md`.
- With images, a file that you edit under `crates/` has no effect. A commit in `lab/`, `docs/` or `.github/` also makes the clone unfit: `--from-source`, or go back to the release.
- `take-images.sh` starts and stops no container. Between it and the `up -d` of an update, start nothing by hand: `docker compose up -d` would start the new programs before `init.sh` has run.
- After a cut of the power or of the network, run the same command again. The images that were taken whole are kept (`target/deploy-compose/images-taken`); the others are taken again. A cut in the last second can leave one stopped container that no service uses: `sudo docker container prune` removes it.
- The images of the versions before stay on the disk. `sudo docker image prune -a` removes those that no container uses; run it only while the platform runs.

**WAF files.** The services `waf` and `wafapply` run them and hold the public ports. `build.sh` also builds the image `ostyr-waf:local` (Caddy 2.11.9 built from source at image build time, checked by `go.sum`, the Go checksum database and a SHA-256 of the binary, and `ostyr-waf`: the Go tarball named by `lab/images/pins.tsv` is downloaded into `target/deploy-compose/downloads` and the build fetches modules from proxy.golang.org, so the host needs Internet access at build time; behind a proxy put `go1.26.12.linux-amd64.tar.gz` there first and pass the proxy to `docker build`) and `init.sh` writes `secrets/waf/` once for a DNS host: `front.key` and `front.crt` (P-256, valid for the public host name only, signed by the compose CA), `upstream-ca.crt`, `routes.yaml` and `settings.yaml`. A `secrets/` made before this step is refused by name: the front certificate needs the CA key, which `init.sh` deletes, so the only fix is to remove every TLS file and rerun, which changes the CA and breaks every agent bundle.

**CrowdSec image.** `build.sh` also builds `ostyr-crowdsec:local` (`build.sh crowdsec` builds only it): Ubuntu 24.04 by digest, the CrowdSec 1.8.2 package named by the `waf-crowdsec-deb` row of `lab/images/pins.tsv` (unpacked with `dpkg-deb -x`, no package source in the image, no maintainer script), then the hub from the committed `config/crowdsec/hub-tree.tar` (index, items and data files, checked by SHA-256 in `build.sh` and in the Dockerfile, never fetched, no `cscli hub update`), the nine WAF collections installed from it, the installed item list diffed with `config/crowdsec/hub-baseline.raw` and every data file (CRS rules and lists) against `config/crowdsec/data-files.sha256`; the rules and data stay in the image layer. The configuration is `config/crowdsec/` (offline: no online client or console, no hub update at start, Prometheus off, logs to stdout, LAPI `172.29.75.11:8081`, AppSec `172.29.75.11:7422`, SQLite under `/var/lib/ostyr-crowdsec-state/db`). Network at build time (a customer host needs these): `packagecloud.io` (and its CDN, `*.cloudfront.net`) for the package, `version.crowdsec.net`, `proxy.golang.org` and `sum.golang.org` for Caddy; at run time the image sends nothing (checked: no IPv4 or DNS packet on its bridge). The MaxMind GeoLite2 databases (GeoLite2-ASN and GeoLite2-City, MaxMind end user licence, not AGPL-compatible) are not pulled by these nine collections (measured 2026-12-07); if an operator adds a hub item that needs them (`crowdsecurity/geoip-enrich`), the build downloads them on the customer's host from `hub-data.crowdsec.net`, Ostyr never ships them, and the manifest check then fails until the manifest is bumped in a reviewed commit. A hub or data drift stops the build: the failing `diff` names each item or file. Bump procedure: run the build once (or `cscli hub list -o raw` in the failing image), review the item-by-item diff against `lab/images/crowdsec-hub-baseline.raw`, replace the baseline, the `waf-hub-tree` row of `lab/images/pins.tsv` with its date, the digest in `image/crowdsec.Dockerfile` and in `tests/static-test.sh`, and the manifest `config/crowdsec/data-files.sha256` (the `waf-crowdsec` lab image keeps its own with the two GeoLite2 lines).

**The first login** is the link `admin_enrolment_link: https://<public-host>:9445/enrol#default.<code>`, opened in a browser that trusts `secrets/ca.crt`: it registers the administrator's passkey. The link is single use and expires after 60 minutes. It is printed once, to the terminal only: `install.sh` never writes it to a file, a log or an argument, but a terminal that records the session (a `sudo` I/O log with `log_output`, `script`, tmux logging, a shell history of a pasted link) keeps it until it is used or expires. If the link was not shown, was lost, or the step `admin-link` failed (`install: step admin-link failed: run install.sh <public-host> --new-admin-link`; the install itself is then complete), run:

```sh
sudo ./install.sh <public-host> --new-admin-link
```

It refuses by name, before anything is printed, when `secrets/install-done` is absent or names another host, when `secrets/admin-user` is absent (a stack made by an older installer: use the recovery below) or malformed, or when `passkeyenrol` is not running. Each new link cancels every earlier link of the administrator (a link is never left live beside the new one). A new link never removes a passkey that is already registered: if the earlier link may have been seen by someone else and was used, the registered passkey may be theirs, so use the recovery below (`zitadeladmin delete`, then a rerun); if it was not used, `--new-admin-link` is enough. If the command that issues a link fails or prints anything else than a link, `install.sh` revokes every code of the administrator and prints nothing of the output.

### CrowdSec in front of the WAF

Two services run it (T988C3b). `crowdsecinit` is a one-shot with no network at all (`network_mode: none`, uid 61182): it registers the local machine (`cscli machines add --auto`) and, only when `bouncer.key` does not exist, the bouncer `caddy` (`cscli bouncers add caddy -o raw`, umask 0277, into the file, nothing printed, never in an argument or an environment value). A key file whose bouncer is not in the database is refused by name and never registered again: remove the volume `crowdsecstate` (it holds bans and alerts, which are lost with it) and run `docker compose up -d` again. `crowdsec` (uid 61182, read-only, no capability) sits on its own internal network `waf_cs` (172.29.75.0/24: the `waf` at .10 and `crowdsec` at .11, nothing else), publishes no port and listens on `172.29.75.11:8081` (local API) and `172.29.75.11:7422` (AppSec). The `waf` reads the bouncer key through Caddy's `{file./etc/ostyr-waf/crowdsec/bouncer.key}` placeholder from one read-only subpath mount of `crowdsecstate` (`bouncer/`, 0750 61182:61183, the key 0440); `wafapply` mounts only a non-secret stand-in file (`config/waf-key-stand-in`) because `caddy validate` insists on a non-empty file. `crowdsecinit` registers a second bouncer `caddy-own` the same way (R04F1), from a fixed list of two names written in the script: its key is `bouncer.key` in the volume `crowdsecownkey`, mounted at `bouncer-own/` (0750 61182:61183, setgid, the key 0440) in `crowdsecinit` only; a future second WAF instance mounts that whole volume read-only. A rerun registers nothing and rotates nothing. A key file whose bouncer is not in the database is refused by name, and for `caddy-own` the refusal says to remove the volumes `crowdsecstate` and `crowdsecownkey`. A failure on either bouncer fails `crowdsecinit`, so `crowdsec`, `waf` and `install.sh` stop too: fail closed by design. The health check keeps watching the bouncer `caddy` only, so a `caddy-own` that never pulls leaves `crowdsec` healthy. The WAF fails closed: no request passes that AppSec did not judge. An AppSec that takes a request and does not answer (frozen or saturated) refuses it with 500 after 2 seconds. An AppSec that cannot be reached (CrowdSec stopped, restarting or cut off) makes the request wait: the WAF tries again for 30 seconds, judges the request late if CrowdSec is back, else answers 500. A restart of CrowdSec therefore looks to a visitor like a page that waits a few seconds; only a request already inside AppSec when it stops may get 500. Bans already received last as long as CrowdSec is away (a restart of the `waf` or a configuration change during the outage drops them until CrowdSec is back). When every visitor gives up before 30 seconds, the `waf` writes no `appsec component` line: the watch of the platform services alone tells the outage. Named residuals: one source can saturate AppSec and refuse every other client until a per-source cap bounds it, and a distributed source still can afterwards (the WAF 500 count is alerted); bytes past 16 KiB of a body are not inspected (key-authenticated sender routes such as OTLP and phishing mail accept more, and so do web-ui session forms up to 99 328 bytes); a wrong bouncer key makes every request 500 with the waf error `appsec component not authenticated: 401`; every public server speaks HTTP/1.1 only (browsers lose HTTP/2). AppSec runs 2 routines and needs at least 2 vCPUs on the server (`routines: 2` in `config/crowdsec/appsec.yaml`; never set it above the vCPU count). The `crowdsec` healthcheck (`cscli lapi status`, AppSec accepting on 7422, and the last pull of the bouncer `caddy` within 120 seconds: CrowdSec 1.8.2 updates a bouncer's last pull once a minute) prints nothing: a wrong key, a stopped WAF or a route file without CrowdSec makes it `unhealthy`, which `install.sh` reports.

The access log (T988C4): once `crowdsec:` is enabled the WAF writes Caddy's filtered access log (no header maps, no query string) to `/var/log/caddy/access.log` on the volume `waflog`, a 40 MiB tmpfs owned by uid 61183 that only the `waf` (read-write), the one-shot-then-holder `waflogkeep` (uid 61183, creates the file under umask 0137 and keeps the tmpfs alive, because a local tmpfs volume is unmounted and emptied when its last container stops) and `crowdsec` (read-only, extra group 61183) mount; `wafapply` validates against its own 1 MiB tmpfs at the same path. `crowdsec` and `waf` start only after `waflogkeep` is healthy (the file exists), because CrowdSec never reads a file that did not exist when it started. CrowdSec reads it through `config/crowdsec/caddy.yaml` and the local parser `config/crowdsec/non-syslog.yaml` (the image's raw stage is empty, so the Caddy line parser would never match). The image installs no `whitelist-good-actors`. R04F1: `crowdsec` also reads a second log, `/var/log/caddy-own/access.log` on the volume `wafownlog` (a second 40 MiB tmpfs, held by `wafownlogkeep`, a copy of `waflogkeep`; `crowdsec` mounts it read-only and waits for it healthy, always, profile or not), through `config/crowdsec/caddy-own.yaml` with the source tag `caddy-own`; the local parser `ostyr/non-syslog` accepts exactly the tags `caddy` and `caddy-own` (the tag must start with `caddy`, because `crowdsecurity/caddy-logs` filters on that program prefix). The tag separates parsing only: decisions are shared. The `waf` container log is capped at 3 x 10 MB because a full `waflog` makes Caddy write about 150 bytes to stderr per request. Lines are lost when the three containers stop together. The shipped profile stays detection only: a log scenario gives an alert, not a ban.

A fresh install writes `crowdsec:` with `enabled: true` in `secrets/waf/routes.yaml`. An install made before this slice keeps its `routes.yaml` (the installer never edits it): add these two lines at the top level, above `routes:`, and `wafapply` applies them within seconds:

```
crowdsec:
  enabled: true
```

The shipped profile only detects: it records alerts and takes no decision, so a CRS match is logged and not blocked (blocking mode and the ban profile are a separate decision). A ban made by hand (`docker compose exec crowdsec cscli decisions add --ip <address>`) is enforced at the WAF within the bouncer's ticker (10 seconds). Attacks seen by the firewall are recorded by CrowdSec only, for 7 days: `sudo docker compose exec crowdsec cscli alerts list` shows them; the page of alerts does not show them yet.

The `crowdsec` health check also sends one unauthenticated `GET /` to AppSec and requires its `401 Unauthorized`, so an AppSec that accepts connections and never answers turns the container `unhealthy` after 3 failed probes, 30 s apart (about 90 seconds). It proves that AppSec serves HTTP, not that it inspects requests (a saturated AppSec still answers 401 while bouncer requests wait 2 s and are refused). The container health shows in `docker ps` and `docker compose ps`, and the watch of the platform services (below) sends it to Discord. Each probe adds one `missing API key` line from 172.29.75.11 to the crowdsec log (capped at 3 files of 10 MB).

Health of the round services (V5C1A): `playbooks`, `certs`, `grc`, `attackpaths`, `hunt`, `oncall`, `metricalerts`, `synthetic` and `statuspage` write a heartbeat file on their own tmpfs `/run/ostyr-heartbeat`, and `docker compose ps` shows them `healthy` while a round or a wait step finished within the max age (150 to 5165 seconds; 1100 for `synthetic` and 600 for `statuspage`, the thresholds of their crates; computed from the shipped settings and checked by `tests/static-test.sh`). `unhealthy` means a stuck round, a frozen or dead process or an unwritable file; Docker never restarts an unhealthy container; the watch of the platform services (below) reports it. A changed interval, timeout or tenant count in `config/` needs the max age of its service recomputed (the static test refuses a lower value). These services, `sla`, `vuln`, `platform` and `passkeyenrol` share one `start_period` of 1800 seconds: they migrate the database at start or wait for another service's migration, and only one migration runs at a time. A service that hangs before its first round shows `health: starting` for that time, then `unhealthy` about a minute later: see "`starting` and `unhealthy` after an upgrade". A first install has almost nothing to migrate: `install.sh` gives up after 15 minutes.

The checks themselves start no shell, so none of them looks like an intrusion to `detection` (R01CB3). `postgres`, `clickhouse`, `zitadel`, `crowdsec` and the two log holders are probed every 5 s until they answer, during their first 300 s, then every 30 s like the others: one that stops answering reads `unhealthy` after about 90 seconds.

Every container log is kept in three files of 10 MB at most (`logging:` in `compose.yaml`), about 1.1 GB for the whole platform. Older lines are gone: read a log soon after a failure.

Health of the bus consumers, the gateway and the relay (V5C1B1): `siem`, `metrics`, `detection`, `gateway` and `relay` have the same `file-age` healthcheck (max age 121 to 522 seconds from the shipped settings, `start_period` 30 to 125 seconds). The heartbeat key is the top-level `heartbeat_file:` of `siem-ingest.yaml`, `metrics-ingest.yaml`, `detection.yaml` and `gateway.yaml` (never `gateway-server.yaml`, never under `ingest:`); the relay takes it as the third `command:` argument. The gateway and the relay are never probed over TCP: a bare connect is a pre-TLS abort that the gateway counts against its handshake limit. A raised `insert_timeout_ms`, `retry_attempts`, `statement_timeout_secs` or `connect_timeout_ms` needs the max age recomputed (the static test refuses a lower value).

Health of the HTTPS services and the WAF (V5C1B2): `platform`, `web` and `passkeyenrol` run `ostyr-healthcheck https 127.0.0.1:<port> platform /run/secrets/pg_ca /health 3000` (interval 30 s, timeout 5 s, 3 retries, start period 120 s for `web`, 1800 s for `platform` and `passkeyenrol`, which migrate the database before they listen): a TLS handshake against the public `ca.crt` with the name `platform` and a `200` on `/health`. It is a liveness signal only: `/health` answers 200 while PostgreSQL (platform) or the API (web) is down. An older `secrets/` whose API certificate has no `DNS:platform` leaves the three `unhealthy` (`tls`) and `install.sh` stops at `wait-healthy`: remove the TLS files and rerun `init.sh`. The `waf` image holds `ostyr-healthcheck` and the `waf` service runs `tcp 127.0.0.1:8443 3000`; it reads `refused` until `wafapply` has delivered the routes, and it passes while AppSec or CrowdSec refuses every request. `wafapply` has no heartbeat and no listener, so it has no healthcheck (a heartbeat in `crates/waf` is its own slice).

Licence note for the build: the hub collections are fetched at build time from the CrowdSec hub on the customer's host. The MaxMind GeoLite2 databases (end user licence, not AGPL-compatible) are never shipped by Ostyr and are not pulled by the nine shipped collections; an operator who adds a collection that needs them downloads them on the host under MaxMind's licence.

### Per-source connection cap in front of the WAF

`install.sh` installs `config/waf-conncap.nft` as `/etc/ostyr/waf-conncap.nft` and the nftables table `inet ostyr_waf_conncap` is loaded from that copy on every run, first thing, before `init.sh` and before any container starts (it needs `nft`: `apt install nftables`, and a host that runs systemd with a `docker.service`: it refuses by name otherwise, before writing anything). The same run writes the drop-in `/etc/systemd/system/docker.service.d/ostyr-waf-conncap.conf`, which holds one `ExecStartPre=/usr/sbin/nft -f /etc/ostyr/waf-conncap.nft`: every start or restart of Docker (so of the WAF) reloads the table first, and if the load fails Docker does not start (check with `systemctl status docker`). `install.sh` reads `systemctl show -p ExecStartPre docker.service` back and fails if the load is not there exactly once (another drop-in that resets `ExecStartPre` would remove it). Caddy has no field that bounds how long one connection lives (Go's HTTP/2 server restarts its idle timer on every stream close), so a single source could hold thousands of connections at the WAF with nothing logged. The table is a `forward` hook chain at priority -10 for new TCP connections to the published WAF ports 8443, 9443, 9445 and 9446 (destination: the `waf_edge` subnet 172.29.70.0/24): more than 8 connections from one IPv4 source, or from one IPv6 /64, are answered with a TCP reset and a kernel log line `ostyr-waf-conncap` naming the source, at most one per second. The connections the source already holds are untouched and other sources are unaffected. A rerun replaces the table atomically (`delete table` then the new one in one `nft -f`) and never stacks a second; check it with `sudo nft list tables` (one `inet ostyr_waf_conncap`) and `sudo nft list table inet ostyr_waf_conncap`. To remove it: `sudo nft delete table inet ostyr_waf_conncap`. The 8 is the measured safe value with AppSec failing closed, 2 routines and HTTP/1.1 only (F109E, 2 vCPU server, blocking mode): one source holding 16 connections that each post 16 KiB XSS bodies in a loop leaves another source's benign GETs at a p95 of 1.09 s, 24 connections give a p95 of 2.0 s and 500 answers, so the cap is half of 16. Cost: users behind one NAT share these 8 connections, and a browser holds up to 6 to one host. Change the number 8 in both rules of the file and rerun `install.sh`.

Removing the platform: remove the watch of the platform services first ("Watch of the platform services"), then `docker compose --profile passkey down -v`; delete the drop-in, run `sudo systemctl daemon-reload`, then delete `/etc/ostyr/waf-conncap.nft` (deleting the file alone keeps Docker down). The nftables table is still loaded after that, until the host restarts: `sudo nft delete table inet ostyr_waf_conncap` removes it. Residuals: a bare `nft flush ruleset` while Docker runs removes the cap until Docker restarts (loud, because it also breaks Docker's own networking); with Docker `live-restore`, containers keep running while dockerd is down; a load failure is a total outage (Docker down, so the WAF and detection too), by fail-closed design; many sources can still pile up connections (there is no global cap); a NAT in front of many users shares one 8; a distributed source (several addresses, each at the cap) is not bounded by a per-source cap: measured with 2 addresses at 8 connections each another source's p95 was 1.34 s with one 500 in 20, with 3 addresses it got 500 answers, and 2 or more addresses holding 8 connections each can already give 500s to other clients under load (the WAF alert F098B names it); a slow body is closed by Caddy's read timeout as a WAF 500, not a 408, so one source can raise the WAF 500 count that alert watches; a held connection still costs about 47 KB at Caddy; the CrowdSec scenarios do not count connections; a connection made from the host itself (loopback, `docker-proxy`) does not cross the forward hook and is not counted; an IPv6 source in `fc00::/7` or `fe80::/10` is exempt (Docker's own IPv6 networks).

**The installer stops while a service restarts for ever** (`install: step up failed` or `install: step wait-healthy failed`): read the log of the service it names, fix the cause, then run the same command again. If `up` then fails at once, Docker is still waiting before its next start of that service: wait a minute and run the command again.

### Administrator

The step `bootstrap-admin` runs the one-shot service `zitadeladmin` (profile `admin`, so `docker compose up -d` never starts it; same image and hardening as `zitadelinit`, `zitadel_net` only, `docker compose run --rm -T --no-deps zitadeladmin /bin/sh /etc/ostyr-zitadel-init/admin.sh create`). It signs in with the instance-admin machine key (`secrets/zitadel-out/admin-key.json`, mounted read-only as that one file, never copied into a layer: the container is removed after the run), and in the tenant organisation: (1) writes `secrets/admin-work/credentials` in the state `pending`, (2) creates the human user `admin` with a verified e-mail address and no password (Zitadel reports it `USER_STATE_ACTIVE` with no authentication method), (3) grants it the project role `administrator`, reads the grant back, (4) marks the file `finished` with the user id. The installer then checks the file (regular, mode 600, one link, exactly three lines of the expected shape), writes `secrets/admin-user` (temporary file then rename), removes `secrets/admin-work/`, writes `secrets/install-done`, and only then asks the `passkeyenrol` service for the link (`docker compose exec -T passkeyenrol /usr/local/bin/ostyr-passkey-enrol issue ... --ttl-minutes 60`). No local account is ever created.

### Administrator recovery

Everything below uses Zitadel through the machine key, in the same one-shot. A rerun reads the state first and never guesses:

1. `install.sh` stops before any step with `secrets/admin-user exists but the install did not finish`: the account exists (the installer was killed between the file and `install-done`). Keep the file, write `secrets/install-done` by hand (`host: <public-host>` then `date: <UTC date>`, root 0600) and run `install.sh <public-host> --new-admin-link`.
2. `install.sh` stops before any step with `secrets/admin-work/credentials shows an administrator creation that did not finish`, or `secrets/admin-credentials is a file of an older installer`, or the one-shot says `the user admin already exists in the tenant organisation but the credentials were not kept`: the user may exist, and nobody has its passkey. These steps delete that user, on purpose, and make a new one: run them as they are, and delete nothing else.

```sh
cd deploy/compose
sudo env -i PATH=/usr/bin:/bin HOME=/root docker compose --profile passkey run --rm -T --no-deps zitadeladmin /bin/sh /etc/ostyr-zitadel-init/admin.sh delete </dev/null
sudo rm -rf secrets/admin-work secrets/admin-user secrets/admin-credentials secrets/install-done
sudo env -i PATH=/usr/bin:/bin HOME=/root ./install.sh <public-host>
```

   Add `--from-source` to the last line if your images were built on this server. (`env -i` keeps a hostile `COMPOSE_PROJECT_NAME` or `COMPOSE_FILE` of your shell from acting on another project.) The rerun creates a new user and prints a new link. Deleting `install-done` is only needed if it exists; the stack and its other data stay.
3. A lost passkey, or a link that may have been seen by someone else and was used, is the same recovery: run the `delete` command, remove `secrets/admin-work`, `secrets/admin-user`, `secrets/admin-credentials` and `secrets/install-done`, then rerun `install.sh` as in item 2.
4. The one-shot prints its refusals as `error: <text>`, each Zitadel reply cut to 200 characters with the omitted-byte count and non-printable bytes replaced by `?`.

`docker compose run --rm -T --no-deps zitadeladmin /bin/sh /etc/ostyr-zitadel-init/admin.sh policies </dev/null` prints the tenant organisation's lockout (`lockout 0/0`: a non-zero lockout would lock the login decoy and reopen the account-existence oracle) and password complexity policy.

The same steps by hand:

```sh
sudo ./init.sh ostyr.example.org
sudo ./take-images.sh
sudo docker compose up -d
```

Run `docker compose up -d` from `deploy/compose` with no `COMPOSE_FILE`, `COMPOSE_PROFILES` or `-f`: the checks cover that command only.

- `init.sh <public-host-name>` runs once, as root: it creates `secrets/` (mode 0700) with a throwaway CA (its key is deleted after signing), the PostgreSQL and API certificates, a random PostgreSQL superuser password, a random password for the unprivileged service role `ostyr_service`, and the account store key. It never overwrites a file, so a rerun changes nothing. The host name goes into the API certificate; it may use `A-Z a-z 0-9 . -` only. To use your own API certificate, replace `secrets/api_tls.crt` and `secrets/api_tls.key` (the key owned by uid 65532, mode 0600); the service reloads it on change. A replaced `api_tls.crt` must still carry `DNS:platform` in its SAN and chain to `secrets/ca.crt`, or the web interface cannot reach the API.
- `take-images.sh` takes the images of the release. `build.sh` takes its place when you build from source: it builds `ostyr-platform` and the other service binaries, then the image `ostyr-platform:local` (distroless, user 65532) and `ostyr-zitadel-init:local` (the pinned PostgreSQL base image plus `curl`, `jq` and `openssl` from the distribution, unpinned packages) when Docker is present. Without Docker it leaves the build context in `target/deploy-compose/image`.
- Only the WAF's ports `8443` (API), `9443` (web interface), `9445` (passkey enrolment, routed to `passkeyenrol:8443`) and `9446` (the public status page, routed to `statuspage:8081`) and the relay's agent port `7443` are published on every interface; the platform and the web service publish `127.0.0.1:18443` and `127.0.0.1:19443` for break-glass use on the host only, and the browser reaches the public host name through the WAF (`secrets/waf/`).
- `deploy/compose` and its `secrets/` must be writable by root only, and so must the whole ancestor chain of the clone from `/` down (a clone under `/home/<user>` is refused, use for example `/srv/ostyr`): `init.sh` and the compose file run as root on this host, and the scripts and config mounted into the containers decide what runs there.

The CA certificate to trust on the clients is `secrets/ca.crt`: `curl --cacert secrets/ca.crt https://ostyr.example.org:8443/health`.

## Custom roles

`config/module.yaml` has no `roles_file` setting by default: the service uses the built-in roles only (the Zitadel project holds the same five role keys). To add roles, write a JSON array of `{"name", "permissions"}` (printable ASCII, no backslash, at most 64 KiB, 64 roles, 128 permissions per role; `policy.webauthn_required` is the only `policy.*` name) beside `compromised.txt`, set `settings.roles_file` in `module.yaml` (applied live, a refused file keeps the old roles). An account that holds a role the running file lacks is refused at login and its open sessions end. An administrator needs TOTP or a passkey for a role granting a privileged permission, and a role with the policy needs a passkey, which this service has no route for: such a login is refused.

## Agent path

Three more services carry the event path of an endpoint agent: `relay` (the only one with a published port, `7443`), `gateway` (`ostyr-event-gateway`, reachable from the relay only) and `nats` (NATS 2.15.2 with JetStream on the named volume `natsdata`, TLS, no published port, no monitoring port). An agent connects to `<host>:7443` with mutual TLS 1.3; the relay copies the bytes to the gateway (`172.29.64.11`, on the internal `relay_net` it shares only with the relay), which checks the client certificate against `secrets/agent_ca.crt` and `config/revoked.yaml` and publishes each batch to `events.<tenant>`. `init.sh` also makes one proof agent certificate for tenant `default` and agent `lab-agent` (`secrets/agent.crt` and `secrets/agent.key`, signed by the compose agent CA, whose key `secrets/agent_ca.key` (root 0600, never mounted into a container) `issue-agent.sh` uses to enrol real agents, below). An agent verifies the gateway with `secrets/ca.crt` and the name `gateway`.

### Enrolling an agent

`sudo ./issue-agent.sh <tenant> <agent-id> <out-dir> <relay-ipv4>` (root, on the compose host) creates the new directory `<out-dir>` (root 0700, its parent root-owned and not group- or other-writable at every level) holding the bundle of one agent: `agent.crt` (clientAuth, `URI:urn:ostyr:agent:<tenant>:<agent-id>`, random positive serial, signed by `secrets/agent_ca.key`), `agent.key`, `platform-ca.pem` (the compose CA, which signs the gateway certificate) and `enrol.yaml` (`server: <relay-ipv4>:7443`, `server_name: gateway`, `tenant`, `agent_id`) and `command-keys.yaml` (the text of `secrets/command-keys.yaml` with the six public keys, read once, checked whole and that checked text written; absent, invalid or of an older version, nothing is issued: rerun `init.sh`). The relay address must be an IPv4 literal, the one the agent reaches. Tenant and agent id are 1 to 64 characters of letters, digits, `_` and `-` (never a `.`: the gateway refuses it), starting with a letter or digit (tenant `all` and `platform` refused). It prints the directory, the manifest digest, the leaf serial and its SHA-256 fingerprint; copy the directory to the endpoint and give the digest to `deploy/agent-linux/install.sh <stage> <bundle> <digest>`. Each issue appends `serial tenant agent-id date agent-CA-fingerprint` to the root 0600 ledger `secrets/issued-agents`. One agent CA serves every tenant: root, or a member of the docker group, on this host holds the key and can enrol an agent into any tenant.

**The server itself** gets its agent with one command, as root, once `install.sh` has ended (`<stage>` is `/srv/ostyr-stage`; `docs/quickstart.md`, "Watch the server itself", first compares it with your version):

```sh
sudo deploy/compose/server-agent.sh <stage> [--id <name>]
```

It judges the stage, issues an identity of the tenant `default` for `127.0.0.1` (the name is the first label of the host name unless `--id` gives one), runs `deploy/agent-linux/install.sh` and `deploy/agent-linux/docker-logs.sh`, and waits until ClickHouse holds an event of the agent. The bundle lives in `/run/ostyr-server-agent` during the run only. The logs of **every** container are then read and kept 90 days, those of your own applications too; `docker_logs.enabled: false` in `/etc/ostyr/linux.yaml` switches them off. It refuses, with nothing changed, when Ostyr is not installed here, when the machine already has an agent, when the name was already issued, when another user can write to a script it runs or when the gateway does not answer.

A failure names its step. Follow the last lines that `server-agent.sh` prints, also when `install.sh` says above them that the same command can be run again:

| Step | What is left | What to do |
| --- | --- | --- |
| `stage`, `issue` | nothing | correct the cause, run the same command again |
| `issue`, `install`, once the identity is in `secrets/issued-agents` | an identity whose key is gone | add its serial to `config/revoked.yaml`, remove the agent (`docs/quickstart.md`, section 6), run again with `--id` |
| `logs` | an agent that works | run `docker-logs.sh` alone |
| no event in the store | an agent that works | look at `/hosts` in some minutes, then at the agent's journal |

A `secrets/` made before this has no `agent_ca.key`: `init.sh` says so; remove `agent_ca.crt`, `agent.key` and `agent.crt` and rerun it (every agent already enrolled then stops working, and `gateway` must be restarted to read the new CA).

Revoking an agent is adding its serial (lowercase hex, as in the ledger) to `config/revoked.yaml`; the gateway reloads that file without a restart.

NATS cannot declare a stream in a file, so the one-shot service `natsinit` (the `nats-box` image pinned by digest, uid 65525, read-only, no published port) creates, as `admin`, the streams `events` (1 GiB, `--discard old`) and `dead` (16000 messages, 128 MiB, 8192 bytes a message, 1000 a subject) and the durables `siem-ingest`, `metrics-ingest` and `detection` (pull, explicit ack, filter `events.>`, ack wait 30 s) only when they are absent, then reads each back and compares every field. A stored configuration that differs stops it with the name and the differing fields (`natsinit: stream events differs from the expected configuration on: max_bytes`), and `siem`, `metrics`, `detection` and `gateway` stay not started (`docker compose ps -a` lists `natsinit` as exited 1): it never edits or deletes, so delete and recreate the stream or durable yourself, then `docker compose up -d`. `natsinit` reads the admin password from `secrets/nats_init_password`, a copy `init.sh` makes owned by 65525 (an existing stack gets it on the next `init.sh` run). Read events back with `docker run --rm -t --network ostyr_default -v "$PWD/secrets/ca.crt:/ca.crt:ro" natsio/nats-box:0.19.7@sha256:ffce8bd103383f179f8c7f11cf645726acf5d17280706c530c3b342dbe16334c nats --server tls://nats:4222 --tlsfirst --tlsca /ca.crt --user admin --password "$(sudo cat secrets/nats_admin_password)" stream view events --raw`.

Orders (CP1): `natsinit` also creates the stream `orders` (subjects `orders.*.*`, file storage, 330 s `max_age`, `--discard new` with the per-subject flag, 64 messages a subject, 65 536 bytes a message, 100 000 messages and 512 MiB in all, at most 8 consumers, direct get on). The account `PLATFORM` (user `platform`, password `secrets/nats_platform_password`, owner 65532 mode 0600, mounted into the `platform` service only) may publish `orders.*.*` and subscribe `_INBOX_platform.>`, nothing else; the gateway (`GATEWAY`) gains exactly one subject, `$JS.API.DIRECT.GET.orders` (seen as `JS.EVENTS.API.DIRECT.GET.orders`), so it can read an agent's orders and neither publish, delete, purge, create a consumer nor read `events`. A full stream is a refusal at the publisher, never a silent drop: error 10077 with the text `maximum messages per subject exceeded` (one agent holds 64 orders), `maximum messages exceeded` (100 000 in all) or `maximum bytes exceeded` (512 MiB in all; 10 000 agents at 64 orders of 65 536 bytes would need 42 GB, so the byte cap is what a flood hits first and it refuses every agent until orders age out after 330 s), and a body above 65 536 bytes is refused with 400 `message size exceeds maximum allowed`. NATS does not separate tenants: one account carries every tenant and the tenant is a subject token, so the publishers (the platform's command-issue) and the consumer (the gateway, which asks the exact subject of the certificate identity) validate the tenant and agent tokens; NATS validates nothing here, and the `orders.*.*` publish right also admits the literal wildcard subjects `orders.lab.>` and `orders.*.*` (a message stored there is never delivered). A `nats.conf` change needs a NATS restart (`docker compose restart nats`), not a reload: a reload after adding the export left the imported subjects with no responders until the server restarted (measured on 2.15).

Upgrading ClickHouse columns: `chschema` runs on every start and adds the `events` columns a newer release defines (`ALTER TABLE events ADD COLUMN IF NOT EXISTS`), then checks that each column exists with its exact type. The ClickHouse user `schema` needs the grant `ALTER ADD COLUMN` on `ostyr.events` for that, which `init.sh` writes into `secrets/clickhouse_users`: after an upgrade, `init.sh` refuses the older file ("delete it and run init again"); delete `secrets/clickhouse_users` (it is rendered again from the eleven ClickHouse password files, nothing is lost), run `init.sh`, then `docker compose up -d --force-recreate clickhouse chschema siem`. If you skip `init.sh`, `chschema` fails with `ACCESS_DENIED` and `siem` stays down. A column that exists with another type stops `chschema` (HTTP 500, `events column <name> is missing or not <type>`) and so `siem`, never a warning: an administrator fixes the type by hand with `ALTER TABLE events MODIFY COLUMN <name> <type>` and restarts `chschema`.

An existing `events` table keeps its TTL across releases: see "Upgrading the `events` retention" below.

Threat intelligence in ClickHouse: three users are ready for the indicator feeds. `intelload` (password file `secrets/clickhouse_intelload_password`, uid 61170, mode 0400) fills the indicator table `iocs_v2` and its dictionary and reads no event; `intelread` (`secrets/clickhouse_intelread_password`, same owner and mode) reads the events of tenant `default`, the indicators and the dictionary, and writes nothing; `ostyr_dict` has no password and is how the dictionary reads its table, from inside the server only: ClickHouse listens for it on `127.0.0.1:9440` with TLS, never on the compose network. `remote_url_allow_hosts` limits its outgoing URL connections to that address, but does not cover an HDFS disk: whoever holds the `intelload` password can make ClickHouse open a TCP connection to a host of their choice through a staging table. Never run another container in the network namespace of `clickhouse` (`network_mode: service:clickhouse`): every process there is `ostyr_dict`. The service `intel` uses the first two ("Threat-intel feeds" below).

`siem` (`ostyr-siem-ingest`) stores the events in ClickHouse `ostyr.events`, `metrics` (`ostyr-metrics-ingest`) stores the host metrics of the agents in `ostyr.metric_samples`, and `metricalerts` (`ostyr-metric-alerts`) evaluates `config/metric-alerts-rules.yaml` for tenant `default` every 30 s and stores an alert row in PostgreSQL. `detection` (`ostyr-detect`, NATS user `detection`, durable `detection`) judges the events of every tenant with `config/detection-rules.yaml` ("The detection rules" below) and stores an alert row, with its outbox row, in PostgreSQL; the tenant is the one in the subject, never the payload. No exception is shipped: a shell in any container of the platform is an alert ("Exceptions to a rule" below). An existing stack: run `init.sh` again after deleting `secrets/nats.conf` (it is refused otherwise), `docker compose up -d --force-recreate nats`, then `docker compose up -d` (`natsinit` creates what is missing). Each reloads its files on a change or on `sudo ./reload.sh <service>` ("Reload a service" below) and writes an audit log in its own volume. `detection` has a `stop_grace_period` of 60 s: at a stop it finishes the statement in flight (30 s at most) and saves the state of its rules.

`grc` (`ostyr-grc`, uid 65523) evaluates the NIS2 framework for tenant `default` every hour and stores one report a day in PostgreSQL, read with `GET /grc/reports`; with no indicator producer every technical control reads "no evidence" and the organisational controls wait for manual evidence (`config/grc-manual.yaml`, empty). `attackpaths` (`ostyr-attack-paths`, uid 65522) builds the attack-path report of tenant `default` from the `ad-posture` snapshot `/var/lib/ostyr-attack-paths/default/snapshot.json`, which no service produces yet: every round logs `attack path report failed tenant="default" class="tenant_failed"` and `GET /attack-paths/reports` is an empty list until a producer writes the snapshot (by rename). Both wait for PostgreSQL, hold only the CA and their own copy of the service password, and have a `stop_grace_period` sized on their round (755 s and 60 s).

`hunt` (`ostyr-hunt`, uid 65521) runs the two ClickHouse hunt packs of `config/hunt-packs/` (rare parent-child process pairs, beaconing) for tenant `default` every 60 s tick as the read-only ClickHouse user `events` (**today neither pack can find anything on a machine of the house**: no network event names its program, and no process event names its parent), stores findings and low alerts in PostgreSQL (`GET /hunts/findings`), and `oncall` (`ostyr-oncall`, uid 65520) turns the alerts into on-call alerts (`GET /oncall/alerts`); it pages nobody until the Discord channel below is switched on. Both wait for PostgreSQL (hunt also for ClickHouse and `chschema`), hold only the CA and their own password copies, and have a `stop_grace_period` sized on their bounds (95 s and 40 s).

### The detection rules

`high` goes to Discord when the channel is on. `medium` and `low` stay on the page `/alerts`. A repeat is the same rule with the same values: it adds one to the count of the open alert and sends nothing.

| Rule | Level | Raised by | Repeats are one alert, by |
| --- | --- | --- | --- |
| `tmp-process-seen` | high | a program started from `/tmp`, `/dev/shm` or `/var/tmp` | machine and program, 1 h |
| `decoy-file-opened-seen` | high | a decoy file was opened | never |
| `ids-alert-high-seen` | high | Suricata, severity 1, except the classes "Potential Corporate Privacy Violation" and "Web Application Attack" | machine and signature, 24 h |
| `ids-alert-seen` | medium | every other Suricata alert | machine and signature, 1 h |
| `container-escape-tool-seen` | high | `nsenter`, `chroot` or `unshare` in a container | machine, container and tool, 1 h |
| `container-package-manager-seen` | medium | `apt`, `pip`, `apk` and the like in a container | machine and container, 1 h |
| `container-shell-seen` | low | a shell in a container | machine and container, 1 h |
| `account-change-seen` | medium | a tool that changes accounts or scheduled tasks (`crontab -l` counts too) | never |
| `canary-hit-seen` | high | a device touched the network canary | never |
| `canary-summary-seen` | medium | the canary left contacts out | never |
| `site-collector-failed-seen` | high | the site collector, the canary, OpenCanary or the Kea reader failed | machine and message, 24 h |
| `ssh-password-refused-seen` | medium | 10 refused SSH passwords from one address in 10 minutes | machine and address, 1 h |
| `ssh-password-guessed` | high | 5 refused SSH passwords, then an accepted one, from the same address in 10 minutes | machine and address, 1 h |
| `setting-refused-seen` | high | a service of Ostyr refused a changed settings file ("A change to a settings file" below) | machine and container, 10 min |
| `file-changed-seen` | high | a program touched a watched system file ("The watch of system files" below) | machine, file and program, 5 min |
| `service-file-changed-seen` | high | a program touched a file of `/etc/systemd/system` | machine and program, 5 min |
| `file-changed-from-container-seen` | high | a container touched a watched file of the machine | machine and container, 1 h |
| `file-changed-by-user-seen` | high | the program of a user who is not root touched a watched file with the rights of root | machine and user, 1 h |
| `file-watch-blind-seen` | high | the watch of system files stopped or may have lost a line | machine and word, 1 h |
| `file-records-cut-seen` | medium | too many doubtful events: some were not kept | machine, 1 h |
| `file-change-uncertain-seen` | low | an event that may be about another file of the same name | machine and program, 1 h |
| `suricata-rules-old-seen` | high | the network rules of a machine are more than 7 days old, or nothing says how old | machine, 23 h |
| `probe-blind-seen` | high | the agent of a machine no longer sees programs or files ("When a machine sees less" below) | machine and watch, 24 h |
| `probe-unsure-seen` | medium | the agent could not prove for 10 minutes that it sees everything | machine and watch, 24 h |
| `probe-loses-seen` | medium | more programs or files than the agent can record | machine and watch, 1 h |
| `probe-loses-watched-seen` | high | writes to sensitive files (keys, accounts, scheduled tasks) were lost | machine and watch, 1 h |
| `source-refused-seen` | medium | a log of a machine is written faster than it can be sent | machine and log, 1 h |
| `source-gap-seen` | medium | lines of a log of a machine were lost before they were read | machine and log, 1 h |
| `remote-addresses-cut-seen` | medium | Suricata: the list of contacted addresses is not complete | machine and word, 24 h |
| `remote-addresses-in-cut-seen` | low | Suricata: more addresses came to the machine than the list holds | machine and word, 24 h |
| `start-up-file-written-seen` | high | a scheduled task, a login setting or a list of accepted SSH keys was written ("A way back into a machine" below) | machine and file, 5 min |
| `shell-start-file-written-seen` | medium | `.bashrc`, `.profile`, `.zshrc` or another shell start file of root or of a home was written | machine and file, 5 min |
| `container-wrote-start-up-file-seen` | high | a container wrote one of these files, an account file or a service in a folder that looks like the disk of its host | machine, 1 h |
| `start-up-file-in-private-view-seen` | medium | a container wrote such a file on its own disk, or a service in its own view of the disk | machine, 1 h |
| `tmp-process-resolved-seen` | high | a program of `/tmp`, `/dev/shm` or `/var/tmp` was started under a name that hides the folder: `cd /tmp; ./x`, `//tmp/x`, a link | machine and program, 1 h |
| `web-user-ran-tool-seen` | high | the account of a web server started a tool that a web site does not need ("Who comes in, and what is switched off" below) | machine and program, 1 h |
| `ssh-key-login-from-internet-seen` | medium | an SSH key opened a session from an address outside your networks | machine and address, 1 h |
| `watched-unit-stopped-seen` | high | Suricata, or a service that you asked the agent to watch, has been stopped for several minutes | machine, word and service, 1 h |
| `watched-unit-unknown-seen` | high | the agent could not read for several minutes whether that service runs | machine, word and service, 1 h |
| `disks-unread-seen` | medium | the free space of a disk of a machine is not measured | machine and word, 24 h |
| `agent-tamper-seen` | high | an agent could not carry out an order to stop, or found a forged mark of one | agent and word, 1 h |
| `disk-failing-seen` | high | a disk says that it is failing, or an array (RAID) runs with a disk missing or has stopped ("A disk that fails" below) | machine and message, 23 h |
| `disk-worn-seen` | medium | a disk has served a lot, or had errors in the past | machine and message, 24 h |

**"24 h" means at most two messages a day**: an event that arrives more than a minute late has a count of its own. "23 h" is for what an agent says again every 24 hours: with a whole day, a line stored a few seconds early would be a count, and that day would have no message.

**Closing an alert is not silencing it.** The next repeat of a closed alert opens a new one and sends a new message. So close the alert of a collector once it is repaired: the next failure is then told at once. To silence one signature of Suricata for good, write an exception on `rule.name` ("Exceptions to a rule" below), **one entry for `ids-alert-high` and one for `ids-alert`**: the same signature can change its severity with the rules of the day.

```yaml
exceptions:
  - rule: ids-alert-high
    match:
      - field: rule.name
        value: ET EXAMPLE the whole text of the signature
  - rule: ids-alert
    match:
      - field: rule.name
        value: ET EXAMPLE the whole text of the signature
```

### The watch of system files

These alerts exist only on a machine where `file-integrity.sh` was installed. It installs the **sensor**: a small program (Tetragon) that runs on the machine and reports each change of the files below; the agent carries its reports to Ostyr. To install it, or to run it again, see ["What else to watch on this machine"](../../docs/quickstart.md#what-else-to-watch-on-this-machine) and "File integrity" in `deploy/agent-linux/README.md`. The watched files are `/etc/passwd`, `/etc/shadow`, `/etc/group`, `/etc/sudoers` and `/etc/sudoers.d/`, `/etc/ssh/sshd_config` and `/etc/ssh/sshd_config.d/`, `/root/.ssh/authorized_keys`, `/etc/ld.so.preload`, `/etc/crontab` and `/etc/systemd/system/`.

An alert says that a program acted on the file: wrote it, renamed it, linked it, removed it or changed its rights. It does not say what changed. The page of the alert shows the file and the program.

- **An update or an installation raises some of them.** A package that adds a service touches `/etc/systemd/system`; one that adds an account touches `/etc/passwd`, `/etc/shadow` and `/etc/group`, one alert for each file. A new password touches `/etc/shadow`. An `apt upgrade` that touches `sudo` can send up to three messages. After five messages of one rule in an hour, one machine sends a count instead.
- Two changes of one file by one program within 5 minutes are one alert. So are two service files touched by one program: the alert shows the first.
- `unknown` as the program: the sensor did not know its name, as happens with one that was already running when the sensor started (`systemd` itself, for example), and sometimes with a newer one.
- The time in the message is when the agent read the change, up to half a minute after it happened.

**What to do for each word of `file-watch-blind-seen`** (the page of the alert shows it as `event.action`):

| Word | What happened | What to do on that machine |
| --- | --- | --- |
| `sensor_stopped` | the sensor does not run, and nothing is watched | `systemctl status tetragon`, then `file-integrity.sh` again |
| `sensor_stalled` | the sensor runs and says nothing | `systemctl restart tetragon`; if it comes back, `file-integrity.sh` again |
| `sensor_unknown` | the agent could not read whether the sensor runs | `systemctl status tetragon` |
| `sensor_restarted` | the sensor restarted: nothing was watched for up to a minute | nothing after an update of the watch; else `journalctl -u tetragon` says why |
| `fim_blind` | an event came without the name of its file | nothing to repair; look at `/events` for what ran on the machine at that time |
| `fim_line_too_long`, `fim_line_unreadable` | a line of the sensor could not be read | the same |
| `fim_file_missed` | the sensor changed its file faster than the agent read it, or the machine restarted on a disk with a new number | the same |
| `fim_spool_full` | the agent holds too many events that have not left. Nothing is lost yet: the changes come late | check that the machine reaches the server, and `journalctl -u ostyr-agent-linux` |

Close the alert once the cause is repaired: the next failure is then told at once.

**On the page Events of the menu (`/events`) only** (`fim_container`): a container that changes its own `/etc/passwd` or another file of a watched name. **A container that has the `/etc` of the machine at the same place (`-v /etc:/etc`) looks the same**, so its changes raise no alert.

With the directory mounted at another place (`-v /etc:/host/etc`), `file-changed-from-container-seen` tells a file that is removed, renamed or replaced, but not one that is written in place. Give no container a writable `/etc` of the machine.

Every start of a container can raise `file-change-uncertain-seen` for a `/tmp/containerd-mount…/etc`: it is Docker at work, and no message is sent.

**Not told**: a file that is not in the list (`/etc/cron.d/` first), a change in the first minute after a start of the sensor, a machine without a name, and an administrator (root) who removes the `fim` section from the agent's settings or one policy from the sensor. An agent that is stopped is told by the rule `machine.down` ("Metrics, reports and findings" below).

### When a machine sees less

The Linux agent has two watches: one sees each program that starts (`ostyr.exec_probe.status`), the other each file that is written (`ostyr.file_probe.status`). Every minute the agent checks both and says how they are. The page of an alert shows which one it is about, as `event.dataset`: when both stop, you get two alerts.

**`probe-blind-seen`: a watch does not work.** Restart the machine: systemd refuses to restart this service alone. When the alert comes back, `systemctl status ostyr-agent-linux` and `journalctl -u ostyr-agent-linux` on that machine say more. The page of the alert may show a reason, `ostyr.exec_probe.reason` or `ostyr.file_probe.reason`:

| Reason | What it means | What to do |
| --- | --- | --- |
| none | the watch is turned off: `exec_probe: enabled: false` in `/etc/ostyr/linux.yaml`, or an order from the platform | write `enabled: true` again, it applies within a minute. **If nobody turned it off, someone else has the rights of root there** |
| `canary_unseen` | the agent started a test program and its own watch did not see it | restart the machine |
| `thread_silent` | the watch has not answered for two minutes | restart the machine; if it comes back, look at its disk and its load |
| `waiting_retry` | the watch was turned off and on again; it starts within a minute | nothing, unless the alert comes back once closed |
| `NotBuilt` | this copy of the agent was built without the watch | install the agent again from a stage made by `build.sh` |
| `Btf`, `MapCreate`, `ProgramLoad`, `Attach`, `LoadDeadline` or another name | the kernel refused the watch, or was too slow | update the kernel and restart; on a kernel or a container where it can never run, see below |

**Close the alert once the machine is repaired.** Until you do, a second failure within 24 hours only adds to its count, and sends nothing.

**`suricata-rules-old-seen`**: run `suricata.sh --interface <name>` again on that machine ("Suricata" in `deploy/agent-linux/README.md`). It repairs the daily refresh. `journalctl -u ostyr-suricata-rules` says why the last one failed. Close the alert afterwards.

**On the page `/alerts` only**, no message:

- `probe-unsure-seen`: the test of the watch does not end well. The usual reason is `loss`: the machine is too busy to tell. `canary_spawn` or `canary_exit` say that `/usr/bin/touch`, the test program, is missing or does not work. `pid_namespace` says that the agent runs in a container: it must run on the machine itself.
- `probe-loses-seen`: expected during a large copy, an unpacked image or an update. Else look on `/events` for the program that comes back the most. It is raised by 1 000 programs or 10 000 files lost in one minute (an update of the system came close to the second number, unpacking an archive of 93 000 files went over it), and by a single loss of a kind that a healthy machine never has: a record too large or refused, a program lost by the kernel itself, an access to a decoy file that was not recorded.
- `source-refused-seen`: the log is read again later, so most often nothing is lost, only late. When it lasts too long, lines do get lost: that is `source-gap-seen`. The alert names the log: `journal`, `docker`, `suricata`, `packages`, `tetragon` or another one. It is expected after a long stop of the server.
- `source-gap-seen`: **lines are lost** and cannot be read again. A normal user can cause it on purpose, by filling the journal to hide what comes next. Look at who was logged in to that machine at that time.
- `remote-addresses-cut-seen` ("Suricata" in `deploy/agent-linux/README.md`): the comparison of contacted addresses with the lists of known bad ones has a hole. It comes up to an hour late. The page of the alert shows a word, and the event on `/events` how many are missing, or `unknown`: `remote_out_capped` (more addresses than the list holds), `remote_unconfirmed_capped` (the same for contacts without an answer), `remote_lines_unread` (lines that could not be read: often a disk with less than 2 GB free).
- `remote-addresses-in-cut-seen`: the same list for addresses that came to the machine by themselves (`remote_in_capped`). A server that the Internet can reach passes it often.

**A flood that does not end is told on the page only**: the watch still works, so it is not `probe-blind-seen`. One case sends a message, `probe-loses-watched-seen`: writes to files that intruders like (`authorized_keys`, `/etc/cron.d`, `/etc/sudoers.d` and so on) were lost because too many of them came at once.

**A machine where a watch can never run** (an old kernel, an LXC container), or where you turned it off on purpose, sends a message each day. Write an exception with the name of the machine **and** the state, one entry for each watch ("Exceptions to a rule" below):

```yaml
exceptions:
  - rule: probe-blind-programs
    match:
      - field: host.name
        value: old-nas
      - field: ostyr.exec_probe.state
        value: unavailable
  - rule: probe-blind-files
    match:
      - field: host.name
        value: old-nas
      - field: ostyr.file_probe.state
        value: unavailable
```

The states are `unavailable` (the kernel refused it), `disabled` (turned off), `not_built` and `stalled`. The exception also hides a later fault that gives the same state.

**Not told here**: an agent that is stopped or cut off (that is the rule `machine.down`, "Metrics, reports and findings" below). **Told by nobody**: an agent too old to say how it is; losses under the numbers above; and a machine without a name.

### A way back into a machine

An intruder who got in once writes a file that lets him in again. These alerts exist on every machine with the Linux agent, on a kernel 4.20 or later. The files are:

- scheduled tasks: `/etc/cron.d`, `cron.hourly`, `cron.daily`, `cron.weekly`, `cron.monthly` and the crontabs in `/var/spool/cron`;
- login settings: `/etc/pam.d`, `/etc/profile.d` and `/etc/update-motd.d`;
- the lists of accepted SSH keys (`authorized_keys`) of root, of `/home`, of `/var/lib` and of `/var/www`.

**What you do yourself is told too**:

- a file put in `/etc/cron.d` by a command: one message; with `sed -i` one too, under the name of its temporary file; with `nano` two, with `vim` four, because they write files beside it. One machine sends five messages of one rule in an hour, then one count of the others, up to ten minutes later. **When the five and the count are used, the next one is told up to an hour later** (36 minutes, measured); it is on the page in seconds. One edit with `vim` uses four of the five. So after a large update, look at the page `/alerts`;
- `ssh-copy-id`: one message. `crontab -e` and `crontab -`: no message, a line on the page (`account-change-seen`);
- a new account, `rustup`, your editor on `.bashrc`: lines on the page;
- `docker build`: one message an hour for each machine if a step changes an account file in a folder (`/rootfs/etc/passwd`) or installs conda or nix; a program compiled or unpacked in `/tmp`: one message for each path (`./configure` gives two).

Updates of the system, `docker pull`, other builds and `docker compose up`: nothing.

**Your container copies `/etc` each night?** It writes `/backup/etc/cron.d/...`, which looks like the disk of a machine: one message an hour while it runs. Leave its folder out, in the rule `container-wrote-start-up-file` of `config/detection-rules.yaml`. Add these two lines above its `condition:`, with your folder as the container names it:

```yaml
  my_backup:
    TargetFilename|startswith: /backup/etc/
```

and ` and not my_backup` at the end of the `condition:` line. It applies at once, nothing is restarted. A container that writes in that folder is then told by nobody.

**A message about a container can also come with no container at all**: a user who opens his own view of the disk (`unshare`) can write files that look like those of a container. Look with `docker ps` and at the file on the page of the alert.

**A user can fill the hour with invented files**, on a system where ordinary users may open such a view (Ubuntu 24.04 refuses it as shipped): files in `/etc/cron.d` of his view count as those of the machine after a minute. You get five messages, then counts, and past 1 000 alerts in the hour a true write by root in that hour is not stored. It is loud, and stays on his machine.

**`container-wrote-start-up-file-seen` tells the first file only.** The others of the same hour are a count in the same alert, whatever container wrote them: look at all the containers of the machine, not only at that file.

### Who comes in, and what is switched off

**`web-user-ran-tool-seen`: the account of a web server (user 33 on Debian and Ubuntu, 82 on Alpine) started an intruder's tool.** The tools are `id`, `whoami`, `hostname`, `ncat`, `socat`, `ssh`, `scp`, `sudo`, `su`, `crontab`, `ps`, `ss`, `netstat`, `nmap` and `gcc`, anywhere; `bash`, `curl`, `wget`, `nc` and `uname` on the machine itself only, because sound containers start them (the scheduled jobs of Nextcloud run in `bash`, the health checks of Nextcloud AIO call `nc`). A shell in a container is a line on the page, `container-shell-seen`.

A day of WordPress with its image, mail and security plugins, and of Nextcloud with its scheduled jobs and its administrator pages, sent nothing. **What you do yourself is told**:

- `sudo -u www-data bash`, or a command of the list typed that way: one message an hour for each program;
- a line of `cron` that calls `wp-cron.php` with `curl` or `wget` as `www-data`: one message an hour. Run it as another user, call it with `php /var/www/html/wp-cron.php`, or write an exception with the name of the machine:

  ```yaml
  exceptions:
    - rule: web-user-ran-tool
      match:
        - field: host.name
          value: web1
        - field: process.name
          value: curl
  ```

- a container that runs as 33 or 82 and whose start script calls `id`: write the same exception, with `container.name` and its name in place of `host.name`.

**Your application runs under its own user?** Add its number to `UserId` of the rule `web-user-ran-tool` in `config/detection-rules.yaml`, in quotes, as `- '1000'`. It applies at once. Do not add the number of a person who logs in.

**`ssh-key-login-from-internet-seen` is on the page only**, because you may work from outside. **The price: a stolen key used from the Internet sends no message.** If nobody ever logs in from outside, write `level: high` in place of `level: medium` in the two rules `ssh-key-login-from-internet` and `ssh-key-login-from-internet-seen`: each new address then sends a message.

**`watched-unit-stopped-seen`**: the agent looks at Suricata, and at each service or timer of its list `watched_units` (`deploy/agent-linux/README.md`), once a minute, and tells after five looks. A restart, an update or a reboot says nothing. One that stays stopped is told again once a day: start it again, or take it off the list. Its return raises nothing here; it is on the page `/events`. **`watched-unit-unknown-seen`** is the same when the machine does not answer the question: somebody may have broken `systemctl` before stopping the service.

**`disks-unread-seen`** (the page only): `disk_covered` says that another disk or folder is mounted over a disk that was measured, `disks_unread` that the list of disks cannot be read. The rule on a full disk is blind meanwhile. `df -h` and `findmnt` on that machine show it.

**`agent-tamper-seen`**: `stop_refused` says that the agent got your order to stop and could not carry it out, `marker_invalid` that it found a mark of a stop that it did not write itself. The message names the machine by its host name. Somebody with root on a machine can give it the name of another: `agent_id` in the answer of `GET /alerts/<id>` tells which agent sent the line. Then look with `journalctl -u ostyr-agent-linux --since "2 hours ago"` on that machine. A stop that you ordered and that worked is on `/events` only.

### A disk that fails

**`disk-failing-seen`: replace the disk.** Check today that your last backup is good, then open the alert: it says which disk or array it is about, as `disk /dev/sda is failing` or `array md0 runs with 1 disk missing`. One message a day for each disk and each array while it lasts, and one more at once when an array loses another disk. An agent that restarts may bring the message of the day up to an hour early. When the disk is replaced nothing is sent: look for `disk_healthy` or `raid_healthy` on the page `/events`.

- **Close the alert once the disk is replaced.** While it is open, the same fault coming back within a day only adds one to its count, and no message is sent.
- An agent that restarts during the day can put up to 47 hours between two messages about the same fault.
- **For an array, the alert names the array, not the disk.** On that machine, type `cat /proc/mdstat`: a disk marked `(F)` has failed, and `_` in `[U_]` is the place of a missing one.

**`disk-worn-seen` is on the page only.** The disk still works, often for years. An error in the disk's own test is told here too: look at it this week.

**You know about it and want no more messages?** Write an exception with the machine **and** the whole message ("Exceptions to a rule" below). This one is for an array that misses one disk on purpose; when it loses another one, the message is not the same and you are told:

```yaml
exceptions:
  - rule: disk-failing
    match:
      - field: host.name
        value: nas01
      - field: message
        value: "array md0 runs with 1 disk missing"
```

A disk has one sentence only, `disk /dev/nvme0n1 is failing`: an exception on it also hides the day when that disk really stops.

**What stays silent**:

- **No message does not mean good disks.** A machine without the program `smartmontools`, or a virtual machine, does not read its disks.
- Ostyr cannot read some disks and arrays. It does not send a message for them: look for `disk_unread`, `disks_not_read` and `raid_unread` on the page `/events`.
- **A machine whose name the agent refuses: its disks raise no alert.** It accepts letters without accents, digits, `-` and `.`; the first character is a letter or a digit. A name with an underscore, such as `my_nas`, is refused. `cat /proc/sys/kernel/hostname` shows the name; `sudo hostnamectl set-hostname my-nas` changes it; then restart the machine and look at the name again.
- An array of ZFS or Btrfs, or behind a RAID card: only the arrays of Linux itself (`md`) are read.

### What the rules do not see

- **Not told in this version**: a stolen SSH key used from the Internet gives a line on the page only (unless you set `level: high`, above); an intruder in a web application who uses `bash`, `curl`, `wget`, `nc` or `uname` in a container, or `python3`, `perl`, `sh`, `cat` or `find` anywhere, gives no message.
- An intruder in a web site who uses only the language of the site, `sh` with its own commands, `python3`, `perl`, `cat` or `find`, or a tool under another name: a copy of `nc` named `php` is not told. A web server under another user (`apache` on Rocky, your own), Docker without root or with `userns-remap`, which changes the numbers. In an unprivileged LXC container the web account may appear as 100033 or 100082: add that number to `UserId` of the rule, in quotes (not tested). `bash`, `curl`, `wget`, `nc` and `uname` in a container, `ip` anywhere.
- One harmless `id` of one site hides that of another site of the same machine for an hour: it is a count in the same alert.
- **A stolen SSH key used from inside your networks**, through a VPN, a tunnel, a proxy or a port published by Docker, where the address can be a private one (`172.17.0.1`), and from a provider that gives addresses in `100.64.0.0/10`.
- A watched service that runs and does nothing.
- A script given to its interpreter: `bash /tmp/x`, `python3 /dev/shm/x`, `. ./x`. The program is then `bash` or `python3`. Nor a program in another folder open to everyone, `/run/user/<id>` or a home.
- **A program of `/tmp` started under a short name that ends at once**: the agent reads the path while it runs. Of ten programs of each length, all were told from half a second on, six at 0.2 s, five at 0.1 s, two at 0.05 s, almost none below. A program started by its full name does not depend on this.
- One that was started, then moved; a tool started through `busybox`; a program put over a system one by a bind mount, which then shows the innocent name.
- **A file that was written elsewhere, then moved or linked into its place** (`mv x /etc/cron.d/`), or reached through a bind mount: the agent sees a file that is opened for writing, never a rename.
- A folder of the machine mounted in a container under another name (`-v /etc/cron.d:/x`, `-v /etc:/e`, `-v /root:/r`), and the whole disk mounted under a folder of images (`-v /:/var/lib/docker/h`). From a container also: `.bashrc` in a home of the machine, and an account file that is removed then made again.
- A folder of the machine mounted under its **own** name (`-v /etc:/etc`, `-v /root:/root`): only a line on the page, and nothing is said there about `/etc/passwd` or the service files.
- Root who first runs `unshare -m`: the message becomes a line on the page (`start-up-file-in-private-view-seen`), and a shell start file written from there is told by nobody.
- Homes elsewhere than in `/home`, `/var/lib` and `/var/www`. `sed -i` on a shell start file: it makes another file, then renames it.
- `/etc/sudoers`, `/etc/crontab`, `/etc/ld.so.preload` and the services of a machine without the watch of system files (above).
- Every file rule on a kernel before 4.20, or whose release cannot be read.
- The eleventh write of one program to one of these files is only a number, and a file of `/etc/cron.d` whose name is about 244 characters long has no path.
- What a `RUN` step of `docker build` starts: Docker's builder gives its events no container.
- Fewer than 5 refused passwords in 10 minutes (one try every 3 minutes), or another address for each try (many machines, or one IPv6 network).
- A refused SSH key, `keyboard-interactive` with `UseDNS yes`, and refusals that `rsyslog` wrote as "message repeated".
- The SSH logins of a device that has no agent and only sends its log to the site collector: anyone on the network can forge such a line.
- A second attack with a signature that already has its alert of the day: the count grows, the source address of the second one is on the page `/events` only.

**The search of the page `/events`**: The search of `/events` is posted. In detection mode CrowdSec keeps for 7 days the text of a search that looks like an attack (`cscli alerts list -o json`). In blocking mode such a search, a path like `/var/log/auth.log` included, gets an empty 403 page: search for another part of the line.

### Exceptions to a rule

A program that you start on purpose in a container can set off `container-shell` every hour. You can silence exactly that one, and nothing else. Run these steps as root in `deploy/compose`:

1. Write `config/detection-exceptions.yaml`. This sample silences `/bin/sh` run by root in one container, and by the user 101 in another:

   ```yaml
   exceptions:
     - rule: container-shell
       match:
         - field: container.name
           value: ostyr-postgres-1
         - field: process.executable
           value: /bin/sh
         - field: process.real_user.id
           value: "0"
     - rule: container-shell
       match:
         - field: container.name
           value: ostyr-clickhouse-1
         - field: process.executable
           value: /bin/sh
         - field: process.real_user.id
           value: "101"
   ```

2. `chown root:root config/detection-exceptions.yaml && chmod 0644 config/detection-exceptions.yaml`. A file that the group or others can write is refused, and so is a link.
3. Add this line to `config/detection.yaml`; it applies at once: `exceptions_file: /etc/ostyr/detection-exceptions.yaml`
4. **Restart it once**: `sudo docker compose restart detection`. A file added later is read at step 3, but `detection` watches it only from its next start: until then an edit of it needs `sudo ./reload.sh detection`.

`docker compose logs --tail 20 detection` tells whether a file was refused. While `detection` runs, a refused file changes nothing: the exceptions of before stay. **At a start it stops all detection**: the service restarts in a loop. The usual cause is a file that became 0664 after a `git pull` under `umask 002`: `ls -l config/detection-exceptions.yaml` shows it, and the `chmod` of step 2 mends it.

An empty list is refused too. To remove the last exception, take the line `exceptions_file:` out of `config/detection.yaml`, then delete the file.

### Saved state of the detection

`detection` is `unhealthy` and `docker compose logs detection | grep 'this tenant is not judged'` prints a line: the saved state of the tenant named in it cannot be read, and none of the rules runs for that tenant. Its events wait on the bus until the stream is full. The line also says why:

- `unreadable`: repair the disk or the rights of the file first. The file may be sound.
- `other version`: the image is not the one that wrote the file. Go back to the right image first. The file may be sound.
- `corrupt`: set the file aside, as below.

As root in `deploy/compose`, with the tenant of the line in place of `default` and today's date:

```sh
docker compose stop detection
d=$(docker volume inspect ostyr_detectionstate -f '{{.Mountpoint}}')/checkpoints
mv -n "$d/default.json" "$d/default.json.bad-20270102"
docker compose start detection
```

Never `rm` it, and never give it another name that ends in `.json`: it would be read as a tenant. `mv -n` onto a name that exists moves nothing and says nothing, hence the date. You lose the counts in progress of the rules over several events, at most the longest time span of a rule. The waiting events are then judged.

### Discord alerts

Page-level alerts on Discord (`oncall`, R01DC3, tenant `default`): the `notify` section of `config/oncall.yaml` ships `enabled: false`; with it on, `oncall` posts every open alert of severity `page` or `page-now` (the mapped names, so `high` and `critical`) once to one Discord channel (`config/oncall-channels/discord.yaml`: kind `discord`, the fixed target `https://discord.com/api/webhooks`, no secret in Git). Steps:
1. In Discord, open the channel settings, Integrations, Webhooks, create a webhook and copy its URL `https://discord.com/api/webhooks/<id>/<token>`.
2. Keep only the `<id>/<token>` part (digits, a slash, then letters, digits, `-` and `_`). `init.sh` refuses the whole URL, a space, a newline, a `..` or a token over 128 characters, by name and without echoing the value, before it writes anything.
3. From a root shell, read it without putting it on a command line or in the shell history: `read -rs DISCORD_WEBHOOK; export DISCORD_WEBHOOK`, then `./init.sh <public-host>` again (`install.sh` clears the environment and does not pass it), then `unset DISCORD_WEBHOOK` so the token does not stay in that shell. `init.sh` writes `secrets/oncall_discord_webhook` (owner 65520, mode 0400; empty when the variable is unset, so a stack without a webhook still starts) and replaces it when the variable is set and differs; a rerun without the variable keeps the file. To clear the webhook (**the watch of the platform services uses the same one and goes mute too**), set `enabled: false` again, delete `secrets/oncall_discord_webhook`, rerun `./init.sh <public-host>` with `DISCORD_WEBHOOK` unset (it writes an empty file), then `docker compose up -d --force-recreate oncall` (until then the running container keeps the old token), and delete the webhook in Discord.
4. Set `language: fr` (or `en`) in both `config/oncall.yaml` and `config/stack-watch.yaml`, and `public_url: https://<host>:9443` in `config/oncall.yaml`. Touch the link of the first message to check it: sign in, and the alert opens. Then set `enabled: true` under `notify:` in `config/oncall.yaml`. Do not commit it: a local commit stops `git pull` at the next update ("Upgrade" below keeps your changes). Then `docker compose up -d --force-recreate oncall` (the secret is a bind mount that pins its inode, and `oncall` reloads the settings file by itself, or at once with `sudo ./reload.sh oncall`, but not a replaced secret). The secret is mounted read-only at `/run/secrets/oncall-channels/discord` in `oncall` only.
5. The token is a bearer secret: anyone who holds it can post to the channel. To rotate it, delete the webhook in Discord, create another and repeat step 3 and 4. With `enabled: true` and an empty file each send fails and is counted (`SecretFormat`), it never crash-loops the service.

A link to an alert (`https://<public-host>:9443/alerts/<id>`) opens that alert. Signed out: sign in, and the alert opens instead of the list. Signed in: from a program that opens the address in your browser, the alert usually opens at once; from a web page of another site (Discord in the browser), the sign-in page shows first, and one touch on "Already signed in? Open the alert" opens it, because the browser does not send the session cookie on a link from another site.

The compose network `default` has outbound access, so no firewall change is needed; `oncall` needs `discord.com:443`. A failing Discord shows as `failed` and `gave_up` counts on the `notify:` round line and a `warn!` in `docker compose logs oncall`, never a paused heartbeat. At most 5 sends per 10 s round, 3 attempts per alert, 2 s per send.

### Watch of the platform services

A systemd timer on the server starts `/usr/local/bin/ostyr-stack-watch` every minute. It asks Docker for the containers of the project `ostyr` and posts to Discord itself, so it works when `oncall`, PostgreSQL or the whole stack is down. It runs outside every container, opens no port and gives no container anything. `install.sh` installs it; on an installed stack run `sudo ./stack-watch.sh` (after `./take-images.sh`, or `./build.sh` for images built here), which also refreshes it and can be run again at any time.

**The webhook is the one of "Discord alerts" above: steps 1 to 3 are enough**, `notify.enabled` is not needed. The first message, `Ostyr watches its services`, proves that it works; it comes once after an installation and once after each boot of the server. A new webhook is used from the next minute on, with nothing restarted.

| Failure | Told after about |
| --- | --- |
| `metricalerts` hangs | 28 min |
| `oncall` hangs | 65 min |
| `hunt`, `sla` hang | 100 min |
| `platform`, `web`, `waf`, `gateway` hang | 12 min |
| `detection` hangs | 21 min |
| `postgres`, `crowdsec` hang | 12 min |
| a service hangs before its first round | 35 min |
| a restart loop, a stopped or missing container | 35 min |
| `Ostyr cannot see its services: is Docker running?` | 11 min |
| less than 20 GiB free on the disk of Docker's data (`(data-disk)`) | 11 min |
| events may not be stored since the disk was full | 11 min |
| no good backup (`backup`) | 36 h after the last one |
| no complete run of the feeds (`feeds`) | 3 days after the last one |

A failure is told once, again each day while it lasts, and `works again` (a service) or `back to normal` (a file or a disk) after 30 steady minutes. After an upgrade nothing is told while the services migrate for less than 35 minutes, except `detection`, which an upgrade over 20 minutes can report while it works, and an old `attackpaths` that still runs meanwhile, after about 14 minutes, if its hourly round falls in the migration and its database calls keep failing or waiting: the second `up -d` of the upgrade replaces it. One bad reading between minute 35 and minute 43 after an upgrade of 13 minutes (a Docker restart) is reported at once for all those services together.

**`siem: unhealthy` means that events were lost, or that ClickHouse or NATS fails.** After a loss `siem` goes on reading and storing, but it stays `unhealthy` until 30 minutes after the latest one, and the message says neither how many nor since when. `docker compose logs -t siem | grep 'events lost on the bus'` does: each line has its time and `lost=<number>`. The first line tells since when, the sum of the numbers how many. No such line: read the last errors of `docker compose logs siem`, the store or the bus does not answer. An event is lost when the stream `events` (1 GiB) drops its oldest ones before they are stored: ClickHouse was down for too long, or a machine sends too much. The lost events cannot be read again. **A purge of the stream by hand counts as a loss too**, while `siem` runs: the events purged before they were stored are in `lost`.

**Settings**: `config/stack-watch.yaml`, in Git, read again every minute, so a change applies within a minute and nothing is restarted. A file that is refused keeps the last accepted settings and is reported as `(settings)` after 35 minutes; `journalctl -u ostyr-stack-watch.service` names the reason at once.

- `expected`: the services whose absence is reported (every long-running service of `compose.yaml`; `tests/static-test.sh` keeps the list complete). `stack-watch.sh` refuses an empty list.
- `ignored`: services that are never reported. If you do not use the enrolment page, put `passkeyenrol` there. **`vuln` without feeds is reported at 35 minutes and each day: this is true, it scans nothing**; run `./feeds-timer.sh`, or add `vuln` to `ignored` until it has run. **`intel` is reported in the same way until its feeds load**: do not put it in `ignored`, remove the feeds you have no key for ("Threat-intel feeds" below).
- `files`: two files that a job writes when it ends well, and the age from which the watch reports it. A missing file is reported too, after 35 minutes. Remove the entry `backup` only if you save this server in another way.
- `language`: the language of the messages, `en` or `fr`. The one of the alerts is in `config/oncall.yaml`.
- `disks`: the disks whose free space is told, each with a `name`, a `path` and `min_free_bytes`. The shipped entry is the disk of `/var/lib/docker/volumes`, told under 20 GiB. A new `path` needs a new `name`. If you mount a disk of its own at the path, write the entry once it is mounted: a disk that is not mounted gives the figure of the disk under it. **A network mount that no longer answers stops the whole watch, silently**: do not name one here.
- `restart_nats_after_full_disk`: the name of the disk whose fullness stops `nats` ("The disk is nearly full" below).
- These names belong to the watch, a disk or a file cannot take them: `events`, `docker`, `lines`, `settings`, `ends`.
- The four times, in seconds: `unhealthy_after_seconds`, `not_serving_after_seconds` (never below the start period of 1800 s and its failed checks), `settled_after_seconds`, `repeat_after_seconds`.

**Where the clone may be.** Every directory from `/` to `config/` must be a real directory owned by root with no group or other write, **a sticky one such as `/tmp` or `/var/tmp` refused too** (the unit does not see them), `config/stack-watch.yaml` a file with the same owner and mode, and the path only letters, digits, `.`, `_`, `-` and `/`. `stack-watch.sh --check` says so without changing anything, and `install.sh` runs it first. The units hold the path of the clone: after you move it, run `./stack-watch.sh` again from the new place.

**The disk is nearly full** (`(data-disk): disk nearly full for 10 min`). Every service writes to this disk, and a full one stops them all. See what takes the space, then free it:

```sh
sudo df -h /var/lib/docker/volumes
sudo docker system df -v
sudo docker image prune -f
sudo docker builder prune -f
```

The last two delete what Docker left from building, never your data. **Never delete a volume, and never run a command with `--volumes`**: the volumes are your accounts, alerts and events. If that is not enough, give the server a larger disk.

On a disk under 60 GB, lower `min_free_bytes` in `config/stack-watch.yaml` (it applies within a minute): the free space of a normal day less 5 GiB, never below 4294967296 (4 GiB), because ClickHouse refuses to write under 2 GiB. The message then comes with less time to act. The rule `host.disk.low` is another one: it watches the disks of the machines that have an agent ("Metrics, reports and findings" below).

**After a full disk the watch restarts `nats` by itself**, because `nats` stores nothing again until it is restarted. It is the one container that the watch restarts, only when the disk went under 2 GiB, 3 minutes after 3 GiB are free again, once in 10 minutes at most, and never while the disk is full. `journalctl -u ostyr-stack-watch.service` says each step. "After a full disk" below is what is left for you.

**While a restore runs, or one was begun and not finished, the watch does not run**, so nothing is told and nothing is restarted. It is back when `restore.sh` ends well, or after `sudo ./restore.sh --start` or `sudo ./restore.sh --discard-failed-restore`.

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
- `wafapply` and `nats` have no health check: only "running" is known. `nats` running does not prove that events are stored: the health of `gateway` does.
- A disk that fills and empties again within one minute.
- Programs outside the compose project. The site collector, the canary and OpenCanary are told by the rule `site-collector-failed-seen` ("The detection rules" above) while the agent of their machine runs. A machine that is off, or whose agent has stopped, is told by the rule `machine.down` ("Metrics, reports and findings" below).
- **While `oncall` hangs, no security alert is sent and nobody knows it for about 65 minutes**; `hunt` and `sla`, 100 minutes. The alerts stay in the outbox and go out when it is back.
- Whoever can write the settings file can silence the watch (root only, and the change is in the journal).
- A container that root starts with the three labels `com.docker.compose.project=ostyr`, `com.docker.compose.oneoff=False` and `com.docker.compose.service=<name>` hides a stopped service of that name while it runs. Only root can start one.
- `./stack-watch.sh` killed with SIGKILL during the first installation leaves the timer disabled: run it again. An interruption (Ctrl-C, a lost connection, a closed terminal) leaves the timer active, because the script turns it on again as it ends; a second one, while it does that, can leave it off: run it again too.
- If you enable `systemd-time-wait-sync`, a clock that never synchronises holds the timer, silently.

**To remove it** (before `docker compose down`, or it reports the services you remove; `reset-failed` may answer `not loaded` when the watch had not failed):

```sh
{
sudo systemctl disable --now ostyr-stack-watch.timer
sudo systemctl stop ostyr-stack-watch.service
sudo rm -f /usr/local/bin/ostyr-stack-watch /etc/systemd/system/ostyr-stack-watch.service /etc/systemd/system/ostyr-stack-watch.timer
sudo systemctl daemon-reload
sudo systemctl reset-failed ostyr-stack-watch.service
sudo rm -rf /run/ostyr-stack-watch
}
```

### Metrics, reports and findings

**Metric alert rules** (tenant `default`). `config/metric-alerts-rules.yaml` ships five rules. Each one watches every machine by itself, from its first measurement on: there is nothing to add for a new machine, and nothing fires on a fresh install.

| Rule | Raised by | Where it goes |
| --- | --- | --- |
| `machine.down` | a machine that has been silent for 3 minutes: off, cut from the network, or its agent has stopped | Discord |
| `host.disk.low` | a disk with less than 5 % of its space free for 5 minutes; it ends above 8 % | Discord |
| `host.memory.low` | less than 256 MiB of memory available for 5 minutes; it ends above 384 MiB | the page `/alerts` only |
| `host.cpu.high` | the processor above 90 % for 10 minutes; it ends under 80 % | the page `/alerts` only |
| `host.metrics.refused` | names of disks that the platform refused (too many, or unreadable): those disks are not watched | the page `/alerts` only |

The alert names the machine, and the disk when there is one. The name is the one that you gave when you enrolled the machine, as `/hosts` shows it.

**A machine that sleeps or that you switch off at night sends one message each evening.** So before you enrol it, put its name in `except` of `machine.down`, in `config/metric-alerts-rules.yaml`:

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

Several names are separated by commas: `[laptop1, laptop2]`. The file is read again by itself, within a minute; "A change to a settings file" below tells how to see that it was accepted (the service is `metricalerts`). **The name must be written exactly as on `/hosts`**: with other capitals it has no effect, and nothing says so. An excepted machine still proves that the platform receives.

A disk that is full by nature, such as the one of your backups, goes in `except` of `host.disk.low`, for every machine at once:

```yaml
  - id: host.disk.low
    metric: system.filesystem.free
    for_each: [host.id, mountpoint]
    except: {mountpoint: [/mnt/backup]}
    share_of: system.filesystem.limit
    condition: {kind: threshold, direction: below, threshold: 0.05, clear: 0.08}
    for: 300
    close_after: 300
    severity: high
    runbook: deploy/compose/README.md
```

**There is no room for a sixth rule**, of any kind: the file is refused (`1200 alert states`, or `1001`), and the rules of before go on. To add one, take one of the five out.

**What an alert says**:

- **A name** (`host.id=pc01`): this machine alone. Check its power, then its network, then its agent (`systemctl status ostyr-agent-linux`).
- **`hosts=all`**: no machine is heard any more. Look at the platform first, then at the network. On the server, in `deploy/compose`:

  ```sh
  sudo docker compose --profile passkey ps
  sudo docker compose logs --tail 20 relay gateway metrics
  ```

- **`not_watched=some`**: something of that machine, or of the house when no machine is named, is not watched. The page of the alert gives the cause: `too_many` (over 32 disks on one machine, or over 200 machines or disks in all), `no_total` (a disk that does not say its size) or `hour_limit` (over 32 alerts of one machine in an hour).

A machine that stops is told by its name after 3 to 5 minutes. When every machine falls silent together (the gateway, the bus or `metrics` stopped, or the link is down), there is one alert, `hosts=all`, and nobody is named. When a switch dies and the Ostyr server has its own agent, the server is still heard: you get one message for each machine behind that switch. `interval` must equal the `metrics.interval_seconds` of the agents (60 s as shipped), and `round_seconds` in `metric-alerts.yaml` is refused above 60 with this rule, because a dead machine could then stay unseen. What the rule does not do well:

- When the link drops several times in a few minutes, a machine that is alive can be named; its alert ends when it is heard again.
- When only one other machine is still heard and it reports less than once every 4 minutes, the dead one is not named: you get `hosts=all`. If it reports every 90 seconds to 4 minutes, the name comes after 10 to 13 minutes.
- When the last two machines stop within 10 minutes of each other, you get `hosts=all`, not their names.
- When a switch or the Wi-Fi fails and one machine is still heard, there is one alert for each machine behind it.
- When the Ostyr host itself is off, nobody is there to say it.
- A machine that sends tens of millions of measures can make this rule fail at each round: after 10 minutes the alert `metric-alerts.rule_failing` names the rule, and no stopped machine is told until the rule works again.
- **A machine cut again within minutes after it came back is told up to an hour later**: when it was back for less than 5 minutes, its first alert is still open, and the new stop is told at the end of the hour of that alert, if the machine is still down. When it was back longer, its alert was closed and the new stop is told at once.
- A machine removed for good gives one alert, which you close by hand; after 7 days of silence it is no longer watched.

**What nobody tells**: the Ostyr server itself when it is off; a router or a NAS without an agent; the disks of a Windows machine other than `C:`; network mounts; a machine that never sent anything; a disk that turned read-only. A machine whose start takes more than 3 minutes sends one message at each restart.

An alert that lasts is told once. The same machine or disk is told again within the hour only if its alert closed in between, and one machine gives 32 alerts of one rule an hour at most: past that, one alert with `not_watched=some` names it. A rule of any kind that could not be judged for 10 minutes gives the alert `metric-alerts.rule_failing`, with the rule and one word for the reason (`timeout`, `unavailable`, `rejected`...).

**An alert of these rules closes by itself** once its measure has been normal for `close_after`, 5 minutes for most (the actor is `metric-alerts`); no message says so. An alert that you acknowledged stays yours to close. You also close by hand: an alert of a `forecast` rule, `metric-alerts.rule_failing`, an alert of a rule that you removed, and one of a machine that you put in `except` or that was not seen for 7 days.

There is no disk forecast rule: a `Forecast` projects a growing series towards its capacity, and the agent reports free bytes, which shrink (a disk already full never reaches the limit as `free`), so a plain threshold is used.

**Metrics series** (R01C, tenant `default`). The platform serves `GET /metrics/series` (module `metrics`, permission `metrics.read`) and the Web UI `/hosts` reads it, through the ClickHouse user `metricsread` (SELECT on `metric_samples` and the three rollup tables only, row policy `tenant = 'default'`, `readonly` profile) named by `config/metrics-fetch.yaml`; its password `secrets/clickhouse_metricsread_password` is owned by the platform uid, mode 0400, and mounted in `platform` only. An install made before this change must delete `secrets/clickhouse_users` and rerun `init.sh` (the file gains the user `metricsread`), then recreate `clickhouse` and `platform`.

**SLA reports** (`sla`, V5C5A1, tenant `default`). `sla` (`ostyr-sla-report`, uid 61179) writes one monthly report of `platform-health` and `relay-tcp` (`config/sla-reports.yaml`) from the synthetic samples, read as the ClickHouse user `slametrics` (SELECT on the four metric tables for the platform tenant only), and stores it for `GET /sla/reports` (permission `metrics.read`; `503 store` until the service has migrated). On a fresh install the last elapsed month is reported once as unknown if the prober has no samples for it. An install made before this change must delete `secrets/clickhouse_users` and rerun `init.sh` (the file gains the user `slametrics`).

**Vulnerability findings** (`vuln`, V5C5A2, tenant `default`). `vuln` (`ostyr-vuln`, uid 61178) matches the package inventory of the platform tenant (read from ClickHouse as the user `events`, row policy for the tenant) against the OSV, KEV and EPSS files in `deploy/compose/feeds/`, mounted read-only, and stores findings for `GET /vulnerabilities/findings` (`cmdb.read`). The feed files are not in Git (the Debian OSV archive is 85 MB and changes with every export) and the stack has no egress for them: after `init.sh` the directory `feeds/` is empty, so `vuln` logs `feed not loaded` every round, scans nothing, matches nothing and reads `unhealthy` in `docker compose ps`, some minutes after a first installation or up to 30 minutes after a restart; `install.sh` waits for it to be `running` only. To fetch the feeds run `sudo deploy/compose/fetch-feeds.sh` (below) once; before it has run, `vuln` scans nothing, as described. A device on a release that no archive entry covers is not scanned: its existing findings stay and the round line reads `round incomplete` with `device_gaps=release_not_in_feed=<n> first="<device>"`; it is never a silent clean scan. The shipped `config/vuln.yaml` covers `Debian:11`, `Debian:12`, `Debian:13`, `Ubuntu:22.04:LTS`, `Ubuntu:24.04:LTS` and `Ubuntu:26.04:LTS` through two archives; only the packages of your own fleet are kept in memory.

**The end of the updates of a system.** `config/os-end-of-life.yaml` says until when each system gets free updates: Debian 11 to 13 (`https://www.debian.org/releases/`, the end of the long support; Debian 11 is past its end since 2026-08-31) and Ubuntu 22.04, 24.04 and 26.04 (`https://ubuntu.com/about/release-cycle`; the page gives a month, the file its first day). `vuln` compares it with the system that each agent sends. A machine is on the page from 60 days before its date, and in one message from 30 days before it, once each, for ever.

- The file comes with each update of Ostyr. If you never update Ostyr, it gets old: after 400 days the log of `vuln` says so.
- To add a system, copy an entry. `product` and `cycle` are `ID` and `VERSION_ID` of `/etc/os-release`, and `cycle` stays in quotes. It applies at the next round, within the hour. Look at `docker compose logs --tail 20 vuln` afterwards: a file with a mistake is refused whole, the one before stays in use, and only this log says so.
- **A system without a row is not judged**, and nothing says so on the page.
- The paid support of Ubuntu (Pro, ESM) is not known to the file: a machine that has it is told all the same.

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

This step needs the Rust toolchain ("Build host" in `docs/quickstart.md`), which an installation from the published images does not have. You can run the `cargo` line on another machine, in a checkout of the same version, copy `ttl-upgrade.sql` into this directory, then run the `for` line here.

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

**The daily feeds do not use a proxy: behind one, `vuln` and `intel` stay unhealthy.**

The timer `ostyr-feeds.timer` runs it each day between 05:00 and 06:00, for all the feeds of this section and the next one: OSV, KEV, EPSS, Feodo Tracker, and those for which you have a key. `install.sh` turns it on and begins a first run; on an installed stack, `sudo ./feeds-timer.sh` does. The first run can take half an hour, an hour on a slow line: the watch may then report `feeds` once, then `back to normal`. `journalctl -u ostyr-feeds.service` shows the last run. If you made `/etc/cron.d/ostyr-feeds` from an earlier version of this page, remove it.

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

**Until every listed feed loads, `intel` is unhealthy**: `docker compose ps` says so, some minutes after a first installation or up to 30 minutes after a restart, and the watch of the platform services reports it each day. That is meant to be temporary: steps 2 to 4 end it.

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

**The platform watches itself** (`synthetic` and `statuspage`, T1084A, tenant `default`). `synthetic` (`ostyr-synthetic`, uid 61181) probes two fixed targets from `config/synthetic-checks.yaml` every 30 s as location `compose`: `https://platform:8443/health` (verified against the public `ca.crt`) and a TCP connect to `relay:7443`. The file's `scope` holds exactly the two probed addresses as `/32` (`platform` is pinned to `172.29.63.12` on `default`, `relay` to `172.29.65.10` on `relay_edge`): every address a check resolves to and every redirect hop is judged against it, so a probe can never be led to another host; no check takes a target from a reply, and the file is reread on change (an invalid file is refused by name and the old checks keep running). `synthetic` joins `default` and `relay_edge` only, never `relay_net`. It stores outage alerts in PostgreSQL and one `ostyr.synthetic.check.up` sample per probe in ClickHouse as the user `synthetic` (INSERT on `metric_samples` only). The relay check proves that the relay accepts TCP, not that the gateway behind it is up (the gateway's own heartbeat covers that), and each probe makes the gateway log one failed-handshake line; the relay writes the probe's own address in the PROXY header, so a probe never counts against an agent's `max_pending_handshakes_per_source` bucket. `consecutive_failures` is 6 for the platform check so a cold install raises no alert before the platform is up. `statuspage` (`ostyr-status-page`, uid 61180) renders the page for tenant `default` with the components `Platform` and `Agent gateway`, derived from those samples read as the ClickHouse user `statuspage` (SELECT on `metric_samples` only, row policy `tenant = 'default'`, `readonly` profile) and from the incidents in PostgreSQL; the public page shows component names and states only. It listens on `172.29.76.11:8081` of the internal network `waf_status` and is reached only through the WAF route on the public port `9446` (`https://<public-host>:9446/` and `/status.json`): a hosts-only route with a plain HTTP backend, never a `/status` prefix on `8443`. The page's `trusted_proxies` is empty (the WAF sends no PROXY header), so every reader shares the WAF's source bucket (`rate_per_second` 50, `max_connections_per_source` 64). The Web UI check waits for a per-check dial override in `synthetic-checks` (its certificate has no name the checker can verify at `web:9443`); `secrets/waf/routes.yaml` is written once, so an install made before this change adds the route by hand (below). `secrets/clickhouse_users` is refused unless it is byte-identical to the file `init.sh` renders from the eleven password files: an existing stack deletes `secrets/clickhouse_users`, reruns `init.sh` (which makes `clickhouse_synthetic_password`, `clickhouse_statuspage_password` and the two 0400 PostgreSQL copies) and recreates `clickhouse`.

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

Commands (CP5P1): the `platform` module `commands` signs `POST /commands/ping` and `/commands/collect_status` orders and publishes them on `orders.default.<agent>` over `config/commands-nats.yaml` (`tls://nats:4222`, `tls_first: true`, user `platform`). `init.sh` makes six signing keys once: six seeds (`secrets/command_*_seed`, each 64 lowercase hex characters and one newline, owner 65532, mode 0400) and `secrets/command-keys.yaml` (root 0644, the six public keys, 37 lines, each key from the time of its making and for 825 days). Every machine gets the public keys in its bundle:

| Key | Seed | What it can order |
| --- | --- | --- |
| `routine-1` (class `routine`) | `command_routine_seed` | `ping`, `collect_status` |
| `update-1` | `command_update_seed` | `update` |
| `policy-1` | `command_policy_seed` | `change_policy` |
| `scan-1` | `command_av_scan_seed` | `av_scan` |
| `deploy-1` | `command_deploy_seed` | `deploy_package` |
| `shell-1` | `command_shell_seed` | `open_shell` |

The five last ones are of the class `sensitive`. In this version `platform` holds the seeds of `routine-1`, `update-1` and `policy-1`, and no other service holds any. Nothing signs yet with `scan-1`, `deploy-1` and `shell-1`. **Whoever holds these seeds gives orders to every machine**: a stolen `secrets/`, or an opened backup of it, is a leak of all six. A seed is never in an environment variable, an image layer or a log. A rerun of `init.sh` checks the seven files whole and never makes a present seed again; what to do when it refuses one: "A lost or damaged command key" below.

EXPIRY: `init.sh` prints the expiry date; after `not_after` the running platform answers 503 `signing_key_unusable` on every issue and a restart still starts: the platform logs one error `command key out of its dates` with the key id, the role and the two dates, and everything but the orders of that key works. After the dates are changed in `secrets/command-keys.yaml`, run `sudo docker compose --profile passkey up -d --force-recreate platform` (never `reload.sh platform`: an editor that writes a new file and renames it leaves the container with the old one, and the orders stay refused); the agents keep their own copy of the keys and refuse until their bundle is issued again; the TLS set expires on the same 825-day clock (`CERT_DAYS`). They are the platform's command signing seeds, not the offline release seed, which never touches this host. An older installation has one key (7 lines) or three (19 lines): `init.sh` keeps those rows and seeds byte for byte and adds the missing ones. The running platform keeps the old file until it is recreated (a compose file secret is a bind mount of the old inode; a plain `up -d` leaves it): the block of "Upgrade" does it. `issue-agent.sh` gives six keys only and refuses an older file.

Residuals: an agent whose clock is behind `not_before` refuses orders for that long; the seed is a bind mount that pins its inode, so replacing it on the host needs `docker compose restart platform`. PostgreSQL is sized at `max_connections=200` (R02D7C, the `postgres` command list): `tests/static-test.sh` holds a table with one row per PostgreSQL client of `compose.yaml` (the platform row is read from `PLATFORM_PG_BUDGET` in `crates/platform/src/permits.rs` and the Zitadel row from its role's `CONNECTION LIMIT`, every other row is typed with its source line) and fails when the sum plus the 3 reserved superuser connections passes 200, or when a client of `compose.yaml` has no row. Adding a module that opens connections updates that table; a new pool inside a service other than the platform changes only its typed row, so the test cannot see it (residual). 200 slots cost a few hundred KB of shared memory; the real exposure is the sum of the budgets all active at once on a small host. The gateway reads the orders from the stream `orders` over its own NATS user (CP5): `platform` and `gateway` share no volume, and `build.sh` stages no `gateway-state/commands` directory (`commands_dir` stays in `config/gateway-server.yaml` only because the shared server file format requires it).

### Updating an agent

An administrator orders the update of an agent on the page `/orders` and confirms it with the passkey. The agent installs it by itself, and goes back to its old program if the new one does not work. `install.sh`, run on the machine, always remains possible ("Upgrade" below).

**An order updates Linux machines, and a Windows PC whose agent is 0.1.1 or later.** A PC with the agent of 0.1.0 answers `fetch_failed` and keeps it: replace that agent on the PC itself, once ("Replace an older agent" in `deploy/agent-windows/README.md`).

**Once per machine, before the first update**: make `release-keys.yaml` on your own machine and carry it straight to the endpoint, never through the server ("Release keys" in `deploy/agent-linux/README.md`). The endpoint also needs a new bundle, issued under the same name.

- Linux: `install.sh --release-keys <file> --release-keys-digest <sha256> <stage> <bundle> <digest>`.
- Windows: the file cannot be added to an installed agent. Save the audit files, run `install.ps1 -Uninstall`, then install with `-ReleaseKeys` and `-ReleaseKeysDigest` ("Release keys" in `deploy/agent-windows/README.md`).
- Without it the order leaves and the agent refuses it: `release_keys_invalid`.

**On your own machine: build, then sign.**

1. Build the agent there, from the version you want: `deploy/agent-linux/build.sh <stage>` or `deploy/agent-windows/build.sh <stage>`. The programs are `<stage>/usr/local/bin/ostyr-agent-linux` and `<stage>/ostyr-agent-windows.exe`. Your build can have the digest of the published one, when the Ubuntu packages are the same. Equal or different, sign only the file that you built, with the digest that you computed on your own machine. A difference is no reason to sign the published file.
2. `sha256sum <program>` and `stat -c %s <program>` give the digest and the size.
3. `command_tool release-sign release.seed <linux|windows> <version> <sha256> <size>` prints the signature. `<version>` is the one of `[workspace.package]` in `Cargo.toml` of the tree you built: an agent whose program says another version goes back to the old one. It must be above the version that runs.

- **Sign only a file that you built. Never sign a digest or a file taken from the server**: the signature is what stops a stolen server from choosing the program of your machines.
- `release.seed` never comes to this server. The setting `commands.release_seed_file` of the platform is another key: `update-1`, which signs the order, not the program.
- When you make a new key in a new directory, copy `release.seed.signed` from the old directory beside the new `release.seed` before the first signature: without it the tool would sign a version a second time, for another program.

**On this server: put the program in the package store**, `deploy/compose/packages/`. As root, in `deploy/compose`, with the program copied to `/root/agent.new`:

```sh
cp /root/agent.new packages/.new
sha256sum packages/.new
chown root:root packages/.new
chmod 0644 packages/.new
mv -n packages/.new packages/<sha256>
```

The digest must be the one you signed, and it is the name of the file. Use a copy, never `ln`: a file with a second name is refused. Never write over a file that is already there. `mv -n` changes nothing when the name is taken: that program is there already, so remove `packages/.new`. The order comes only after this. The store may be empty, and only the gateway reads it.

**Give the machine a class**, once, in `config/command-agents.yaml`. The file ships with one example that names no real machine. Change it, and add one entry for each machine:

```yaml
tenant: default
agents:
  - agent_id: pc01
    asset: pc01
    criticality: high
```

`agent_id` is the name of the agent and `asset` the name you give the machine. The class is `low`, `medium`, `high` or `critical`. **A machine without a class, or `critical`, needs a second administrator**, who approves the request through the API (`POST /access-requests/command/<request id>/approve`) before you press the button.

After each edit, check that it was accepted ("A change to a settings file" below) before any restart. If the platform does not start after an edit, its log names the file: correct it, then `docker compose --profile passkey up -d platform`.

**Then the page `/orders`**: fill in the machine, the version, the digest, the size, the signature and a ticket. Compare what the next page shows with what you signed, and confirm with the passkey.

- One confirmation is for one machine and one order. It lasts 2 minutes and the request 15, with two confirmations at most for a request. After a restart of the platform in between, confirm again.
- The machine must be on: one that was not heard for 2 minutes is refused, and nothing is used up.
- An order sent is not yet an update installed. The page `/events` shows what the agent answered, and `/hosts` or `/workstations` the version it runs.
- RISK: a stolen platform can send again a program that you signed before, to a machine that has not yet had that version or a later one. It cannot send anything that you did not sign.

**A policy** (some settings of an agent; for example the lines `settings:` and `  poll_millis: 1500` for Linux, or the one line `poll_interval_seconds: 20` for Windows; on Linux a section that you name replaces that whole section of the machine) goes the same way, with no signature and no package: put the file in `config/policies/<name>.yaml` (small letters, digits, `-` and `_`; root, mode 0644), then order it on the same page with a version above the last one. **Never write a secret in a policy**: every service that mounts `config/` can read it.

### A lost or damaged command key

`init.sh` stops and names the file. Nothing has changed, and the platform that runs goes on.

- `must belong to ... with mode ...`: run the two commands that the message gives, then `init.sh` again. The key is good.
- Anything else (a file is missing, is not whole, or does not fit the others): **put the files of the last backup back. Do not delete a seed first**: a seed that is made again is refused by every machine until it has a new bundle.
  1. Take the seven files, `secrets/command_*_seed` and `secrets/command-keys.yaml`, from a backup made after the last change of the keys. On another machine, with the private key of your backups: `age -d -i <key file> ostyr-<date>.tar.age | tar -xO -f - secrets.tar | tar -x -f - --wildcards 'secrets/command*'`.
  2. Copy all seven into `secrets/` of this server, then in `deploy/compose`: `chown 65532:65532 secrets/command_*_seed && chmod 0400 secrets/command_*_seed && chown 0:0 secrets/command-keys.yaml && chmod 0644 secrets/command-keys.yaml`.
  3. Run `./init.sh <public-host>`: it must print no `new command keys`. Then `docker compose --profile passkey up -d --force-recreate platform`. The machines need nothing.
- You have no backup, or **a key has leaked** (someone else read `secrets/` or opened a backup): run the `rm -f` line of the message, which names all seven files, then `init.sh`, then `docker compose --profile passkey up -d --force-recreate platform`. Then give every machine a new bundle (`--replace-keys` on Linux, `-ReplaceKeys` on Windows): until then it obeys the old keys and refuses the new ones. Last, destroy every older bundle: it holds the old keys.
- The first installation was cut and left seeds without `command-keys.yaml`: no machine has a key yet, so the `rm -f` line of the message is right.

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

At a terminal on the server, with the private key of your backups at hand:

```sh
cd /srv/ostyr/deploy/compose
sudo ./upgrade.sh
```

It brings the last release and keeps your settings. **It works for an installation that takes the published images, on x86-64.** Version 0.1.0 has no `upgrade.sh`: its first update is one block to paste ("The first update, from version 0.1.0" below). An installation that builds its images on this server is updated by hand ("Upgrade by hand" below).

What it does, in this order:

1. It looks for a new version and puts it, with your changes in it, in a copy of `/srv/ostyr` named `/srv/ostyr.new`. Nothing of your installation is touched. The scripts of the new version already run as root at this step, before the question of step 2.
2. It shows both versions and the files that you changed, and asks: type `update` to go on, anything else to stop.
3. It takes the images, makes a backup and asks for the private key, to prove that this backup opens. A wrong key is asked again, three times in all.
4. It stops the platform, puts the new version in the place of the old one, starts it, and waits until every service answers. Do not start or restart anything by hand during this time.
5. It refreshes the watch and the timers, and removes the images of the version before.

It takes about 15 minutes, about one of them without Ostyr, longer with a large database. Measured on a small installation: the page was away for 42 to 54 seconds, and the way in of the machines for half a minute. The rest of the time is the download, the backup and your key. For a large database, see "`starting` and `unhealthy` after an upgrade" below. Your phone may show messages during that time. The machines keep their events and send them afterwards.

**When it stops, read its last lines, then type the same command again.** It knows how far it came.

| It says | What to do |
| --- | --- |
| `The version that was there stays` | Nothing has changed, the old version runs. Do what the line above names, then type the command again |
| `the new version and you changed the same place in` | Type the lines it prints: they keep your copy in `/root` and put the shipped file back. Then the same command, and make your change again in the new file |
| `the clone holds a commit that the new version has not` | "You made a commit in the clone" below |
| `is not the image of the release` | Your images were built on this server: "Upgrade by hand" below |
| `the service postgres is stopped` | An update was cut, or you stopped the platform. Type the line it prints, then the same command |
| `these files changed since the copy was made` | Something wrote in the clone meanwhile, or you did. The same command |
| `The platform is stopped, and only the new version can start now` | The same command. Never start the old version: its programs do not fit the new databases |
| `The new version is in place` | A service does not get ready. When its log names a setting of yours, correct it in `config/`. Then the same command; when a corrected release is out, it offers it |
| `these steps failed` | The new version runs. Type the lines it prints |
| After a power cut, nothing | The same command. When it says `No such container`, or `service "natsinit" didn't complete successfully`: "After a power cut" below. When Git says that a `.lock` file exists, for instance `/srv/ostyr/.git/index.lock`, and no other Git command runs: `sudo rm` the file that it names, in `/srv/ostyr` when it names `/srv/ostyr.new`. Then the same command |

After it:

- Type `cd /srv/ostyr/deploy/compose` first: your shell still stands in the old directory.
- Copy the backup that it names to another machine. It stays in `/var/lib/ostyr-upgrade` until the next update.
- `/srv/ostyr.before` is the old version, with a copy of your secrets. The next update removes it. It cannot be started any more.
- What the services held in memory, for instance the logs of the web firewall, starts empty, as after a reboot.
- Update the agents ("Update the agent of each Linux machine" below). They go on working meanwhile.

If a file of yours that Git ignores had the same name as a new file of the release, yours is in `/srv/ostyr.before` only.

### The first update, from version 0.1.0

Your clone still holds the guide of 0.1.0, so read this page on the public repository. Have the private key of your backups at hand. First, `cd /srv/ostyr/deploy/compose && sudo docker compose --profile passkey ps` must show every service `healthy` or `Up` (for about 30 seconds after a backup, many read `unhealthy`: look again).

Then paste this block, whole:

```sh
cd /srv/ostyr/deploy/compose &&
sudo git fetch origin &&
{ sudo git cat-file -e HEAD:./upgrade.sh 2>/dev/null || sudo git restore --source="$(sudo git log -1 --format=%H refs/remotes/origin/main -- images.digests)" upgrade.sh; } &&
sudo ./upgrade.sh
```

The third line brings one file, the update command, and only when your version has none. The last line is the command of "Upgrade" above: it shows both versions, asks, makes a backup that it opens with your key, and only then changes something. **When it stops, type what its last lines say, or paste the whole block again: it is always safe.** After a power cut, paste the block. When Git then says that a `.lock` file exists, for instance `/srv/ostyr/.git/index.lock`, and no other Git command runs: `sudo rm` the file that it names (in `/srv/ostyr` when it names `/srv/ostyr.new`), then paste the block again.

- `pathspec 'upgrade.sh' did not match`: there is no newer version yet. Nothing was changed.
- When it sends you to "Upgrade by hand" or to "You made a commit in the clone", read that section **on this page**: the README in your clone is the one of 0.1.0. First type `sudo rm /srv/ostyr/deploy/compose/upgrade.sh`, or Git refuses to bring the new version.
- Never use `git checkout` or `git add` in place of the third line: the backup would then need a compiler to be restored.
- To go back to 0.1.0: "Going back to the previous version" below, with the backup that the update kept. It takes the images of 0.1.0, without a compiler.

From then on, "Upgrade" above is enough.

### Upgrade by hand

For an installation whose images are built on this server, or when `upgrade.sh` sends you here.

**First, a backup made now, and the proof that it opens.** The new programs change the databases, so without this backup there is no way back at all. As root in `deploy/compose`, before you update the clone:

```sh
./backup.sh
```

Its last lines give the name of the file and its SHA-256. Then this command, alone, with that file: it asks for the private key of your backups and must say `the file is whole`.

```sh
./restore.sh --check /var/backups/ostyr/ostyr-<date>.tar.age
```

If one of the two fails, stop here: the version that runs goes on. **Copy the file to another machine**: this server deletes its oldest backups, so in a week this one is gone. The backup holds no event and no measurement ("Going back to the previous version" below).

Then update the clone, from a root shell (`sudo -i`). These lines work whether you changed settings or not. They find the last release, put your changes aside, bring the release, then put your changes back:

```sh
cd /srv/ostyr/deploy/compose
git fetch origin
release="$(git log -1 --format=%H refs/remotes/origin/main -- :/deploy/compose/images.digests)"
LC_ALL=C git merge --ff-only --autostash "$release"
```

**If your images are built on this server** ("Images of a release, or built from source" above says how to see it), use `sudo env LC_ALL=C git pull --autostash` in place of the last three lines, and `./build.sh` everywhere this section says `./take-images.sh`.

`LC_ALL=C` makes Git speak English, as this page quotes it. Look at the last lines that it prints:

- `Applied autostash.`: the new version is there, and your changes are in it.
- `1 file changed, ...` or the like: the new version is there. You had changed nothing.
- `Already up to date.`: there is no new version. Stop here.
- `not something we can merge`: this clone knows no release with images. Nothing has changed.
- `You can run "git stash pop" or "git stash drop" at any time.`, after `Applying autostash resulted in conflicts.`: the update and you changed the same place of a file. Do not run what this line proposes. Follow "The update and you changed the same line" below, **before** you go on.
- `fatal: Not possible to fast-forward, aborting.` (`fatal: Need to specify how to reconcile divergent branches.` after `git pull`): you made a commit in the clone. Nothing has changed yet. Follow "You made a commit in the clone" below.
- `You are not currently on a branch.`, after `git pull` only (the lines for images work without a branch): a restore had an older version checked out here. Nothing has changed yet. If you made commits, first run `sudo git branch my-commits main`. Run `sudo git checkout -B main`: it changes no file, and your changes stay. Then run the `git pull` again.

For less than a second the files of `config/` are those of the new version without your changes. A service that looks at that moment reads them so, and reads yours again right after.

Then run in `deploy/compose`, as root (`sudo -i` first, then `cd /srv/ostyr/deploy/compose`) and in this order. `init.sh` refuses a clone that does not belong to root, or that others can write:

```sh
./init.sh <public-host> &&
./take-images.sh &&
docker compose --profile passkey up -d --force-recreate platform postgres nats clickhouse zitadel crowdsec wafapply waflogkeep wafownlogkeep &&
docker compose --profile passkey up -d
docker compose --profile passkey ps
./stack-watch.sh
./feeds-timer.sh
./backup.sh --install
```

The `&&` at the end of a line keeps the old programs away from the new settings: when `init.sh` or `take-images.sh` (or `build.sh`) fails, no container is started or made again. Repair what it names, then run the whole block again.

Run the whole block right after the update of the clone, `init.sh` first, and finish it: in between, `config/` is already the new one and the programs are the old ones. Keep the backup that you made before: between the update of the clone and `init.sh`, `backup.sh` refuses to make one (`no backup is made`), because it could not be restored. The nightly run refuses too, and goes on by itself once the block is finished. During an update the page `/alerts` shows some low and medium alerts about the server itself, for instance a shell inside a container, or a machine that loses events. They are normal then, and no Discord message comes for them. One high alert, "A change to an Ostyr settings file was refused", can come too, on Discord as well: also normal during the update ("What a version asks of you"). The files of `config/` are live at once, the containers only follow at `up -d`. The version that starts health checks without a shell no longer ships exceptions: until its `up -d`, the old checks of `postgres` and `clickhouse` give one low alert an hour each.

That version recreates every container once, with a short outage of the databases. The second `up -d` then waits until `platform` is healthy before it starts `hunt`, so the command itself can last as long as the migration, 30 minutes at most: let it run.

When `init.sh` ends with `nats.conf is not the file init.sh renders from the six NATS password files, delete it and run init again`, the new version adds a user to that file. It holds nothing of yours: type `rm secrets/nats.conf`, then run the whole block again at once. Until then `nats` cannot start again.

`init.sh` makes the secrets a newer release needs, and names any file it refuses and what to do with it. `take-images.sh` takes the images of the new release and changes nothing that runs; if it fails, the old version goes on: run the block again. The first `up -d` names the platform because a plain `up -d` leaves it on the old copy of a secret file that `init.sh` replaced (a compose file secret is a bind mount of the old inode). It names the other services because each mounts single files of `config/` or `secrets/`: the update of the clone writes a new file, and a container that is not made again goes on with the old one, without a word. It comes before the other `up -d`, which then recreates every other service whose image or definition changed and leaves the platform alone: recreating the platform afterwards would kill it in the middle of a migration. Migrations run when the services start: repeat `docker compose --profile passkey ps` until every service that shows a health is `healthy` (see the next section); `nats` and `wafapply` have no healthcheck and only read `Up`. Never paste this block again while a service migrates: wait for `platform` to be healthy.

Right after `./backup.sh --install`, and after each nightly backup, many services read `unhealthy` for about 30 seconds: this is normal.

### Update the agent of each Linux machine

Your settings of the machine are kept.

1. The new stage is on the server already, in `/srv/ostyr-stage`. If you built the agent on this server, `upgrade.sh` left your stage in place and printed two commands: run them first. Copy it to the machine with the new `install.sh`: the first block of `docs/quickstart.md`, section 3. Where the platform is built from source, follow "Build host" there instead (first update the clone of the build host with the lines above), without `cmp`.

   What you copy from the server runs as root on your machines: whoever holds the server chooses it. The signature protects only the updates ordered from `/orders`. To keep them apart, build the stage on a machine of your own.
2. Issue a new bundle under the **same name** as before, and move it to the machine: sections 2 and 3 there. `sudo grep agent_id /etc/ostyr/agent.yaml` on the machine shows the name (without the quotes).
3. On the machine, with the digest that `issue-agent.sh` has just printed:

   ```sh
   cd /srv/ostyr-agent
   sudo /bin/bash -p install.sh --restart-running /srv/ostyr-stage /root/ostyr-bundle <digest>
   ```

   It says `ostyr-agent-linux restarted with the new binary`, then `the agent took its command keys`. Another line about the keys: "What a full run says of the keys" in `deploy/agent-linux/README.md`.
4. When it ended well, delete the bundle: `sudo rm -rf /root/ostyr-bundle`.

For the server itself, do not run `server-agent.sh` again. Type these commands one at a time, in `deploy/compose`:

1. `head -n 2 images.digests | cmp - /srv/ostyr-stage/RELEASE`. It must print nothing. If it prints a line, stop: run `sudo ./take-images.sh` and do what its last lines say. Only for a stage that you built yourself from this version, go on. Where the platform is built from source, "Build host" in `docs/quickstart.md` makes that stage, and this step is not for you.
2. `sudo grep agent_id /etc/ostyr/agent.yaml` shows the `<name>` of its agent (type it without the quotes).
3. `sudo ./issue-agent.sh default <name> /root/bundle-<name> 127.0.0.1` prints the `manifest_digest`.
4. `sudo /bin/bash -p ../agent-linux/install.sh --restart-running /srv/ostyr-stage /root/bundle-<name> <digest>`
5. When it ended well: `sudo rm -rf /root/bundle-<name>`.

### What a version asks of you

Read this before each update. Where it says "the block", it means the one of "Upgrade by hand"; `upgrade.sh` does the same steps by itself.

- The message "A change to an Ostyr settings file was refused" can come between the update of the clone and the end of the last `up -d`: the old programs read the new files. Finish the block first, then read it ("A change to a settings file" below).
- After updating from a release without `reload.sh`, run `docker compose restart vuln` once: the old `fetch-feeds.sh` may have left Docker's "stopped by hand" flag on it.
- An installation made before the threat intelligence users (`intelload`, `intelread`, `ostyr_dict`) has an older `secrets/clickhouse_users`: `init.sh` refuses it by name (`clickhouse_users is not the file init.sh renders from the eleven password files`). Run the block above with these two steps at its start, in this order:

  1. `rm secrets/clickhouse_users`
  2. `./init.sh <public-host>` at once: until it has run, `clickhouse` cannot start again, because the file it mounts is gone.

  Nothing else changes: the password files stay, two new ones are made. A run interrupted after any of the steps goes on with the next one. A `clickhouse_users` you edited by hand is refused the same way.
- When `init.sh` prints `command keys upgraded`, every machine needs a new bundle, but nothing is urgent: the older keys go on working. **On each machine the agent of this version comes first, then the bundle**: an older Linux agent refuses the whole file of six keys and then sends nothing; the Windows agent of 0.1.0 accepts it. The steps above ("Update the agent of each Linux machine") do both at once. For a machine whose agent is already of this version, the keys alone are enough, one machine after the other:
  - Linux: `sudo /bin/bash -p install.sh --replace-keys /root/ostyr-bundle <digest>`, in `/srv/ostyr-agent`.
  - Windows: `install.ps1 -ReplaceKeys`, with the lines of "An agent that is already installed" in `deploy/agent-windows/README.md`.
  - The agent of the server itself: `sudo ./issue-agent.sh default <name> /root/bundle-<name> 127.0.0.1`, then `sudo /bin/bash -p ../agent-linux/install.sh --replace-keys /root/bundle-<name> <digest>`.
- After a leak of a key, also destroy every older agent bundle: reinstalling one puts the leaked keys back.
- **Never go back past the version that brought six keys without the backup of `secrets/` made before it**: the older `init.sh` refuses the file of six keys and tells you to remove the seeds. Do not do that; follow "Going back to the previous version" below.
- You ran `docker compose up -d` before `init.sh`: nothing is lost. It fails on an installation that has one key only, because two seeds do not exist yet; with three keys it works, but the platform keeps the old file of keys. Run the block from its first line.
- The platform was restarted between the update of the clone and the end of the block, and does not start: `config/module.yaml` already names seeds that the old container does not mount. Finish the block.
- `--profile passkey` also starts the enrolment page (port 9445 through the WAF). If you do not use it, leave the profile out of these commands; a page that already runs is then left as it is, so stop it once with `docker compose --profile passkey stop passkeyenrol` (`install.sh` needs it running).
- `./stack-watch.sh` installs the new watch and its units; it can run while the services migrate. **A stack installed before the watch existed gets it this way**: `install.sh` changes nothing on an installed stack. A new `config/stack-watch.yaml` is read as soon as the clone is updated, by the old program too: a key it does not know makes it refuse the file, keep the last accepted settings, and report the file (`config/stack-watch.yaml is refused`) only after 35 minutes, a new service that does not run yet too. So run `./take-images.sh` first, then `./stack-watch.sh`. To go back to an older version, put the old file back with the old program.
- `./feeds-timer.sh` and `./backup.sh --install` install the two timers, or refresh them. **Run them on a stack installed before the timers existed**: `install.sh` changes nothing on an installed stack. `./backup.sh --install` first shows you the key of the backups when none was given, so have your password manager ready; it then makes one backup, which pauses some services for some seconds. Run it last, once every service is healthy. It needs `age` (`apt install age`).
- An enrolment link made before the upgrade no longer works: make a new one.
- When `meanings_file` was added to `config/web-ui.yaml` while `web` runs, the page of an alert uses the table at once, but later changes of `config/alert-meanings.yaml` are not seen until `sudo docker compose restart web`. The block above restarts it.
- If you edited the `config/detection-exceptions.yaml` that an older version shipped, do this before the update of the clone: copy it aside, put it back with `git checkout -- config/detection-exceptions.yaml`, update the clone, then follow "Exceptions to a rule" with your copy: the file and its line in `config/detection.yaml` are yours now.
- The version that watches each machine by its name replaces the three rules on measurements ("Metrics, reports and findings" above). Three things to do:
  1. **Right after the update of the clone, before `./take-images.sh`**, put the computers that you switch off at night in `except` of `machine.down`, or each of them sends a message every evening.
  2. Rules for one server that you had added (`host.down.pc01` and the like) no longer fit in the file, which is refused with them: leave them out. The new rules watch that server too.
  3. Afterwards, close by hand on `/alerts` what is still open of `metric.fleet.disk.root.low`, `metric.fleet.memory.low` and the old `metric.host.cpu.high`, the ones that name no machine: nothing else will.
- The demonstration rule `whoami-run` is gone. An exception in your `config/detection-exceptions.yaml` that names it stops the detection at its next start (`unknown base rule`): remove that entry first.
- **If you put your own old `config/detection.yaml` back**, look for a line `exceptions_file:` in it. Without the file that it names, `detection` restarts for ever and judges nothing. Remove that line, or put your `config/detection-exceptions.yaml` back beside it.
- When `config/waf-conncap.nft` changed, rerun `install.sh <public-host>`, which loads it.

Rerunning `install.sh <public-host>` is not an upgrade: on an installed stack it only reloads the connection cap and runs the decoy passkey step; it builds and recreates nothing.

### The update and you changed the same line

Git wrote both versions in the file, between three marker lines. Until you choose, the service that reads this file refuses it, and it would not start. This shows the files and the lines:

```sh
cd /srv/ostyr/deploy/compose
grep -rnIE '^(<<<<<<<|=======|>>>>>>>)' config
```

```
config/stack-watch.yaml:41:<<<<<<< Updated upstream
config/stack-watch.yaml:43:=======
config/stack-watch.yaml:45:>>>>>>> Stashed changes
```

1. Open each file that is named, for instance `sudo nano config/stack-watch.yaml`. It looks like this:

   ```
   <<<<<<< Updated upstream
       min_free_bytes: 32212254720
   =======
       min_free_bytes: 6442450944
   >>>>>>> Stashed changes
   ```

   The lines above `=======` come with the update, those below it are yours.
2. The same setting is in both parts: keep one of the two lines, most often yours, and delete the other. A setting or a rule that is in one part only: keep it.
3. Delete the three marker lines. Leave the spaces at the start of the other lines as they are. Save the file (in `nano`: Ctrl+O, Enter, Ctrl+X).
4. Run the `grep` above again: it must print nothing now. Then tell Git that this is settled. This command changes no file and prints nothing; without it the next update stops at `you have unmerged files`:

   ```sh
   sudo git reset -q
   ```

Then go on with the block of "Upgrade by hand". Git keeps a copy of your old changes aside: leave it there, and never run `git stash pop`.

### You made a commit in the clone

The guides ask for no commit. No published image holds yours, so your server builds from source from now on: it needs what "Build from source" in `docs/quickstart.md` lists, and `./build.sh` in place of `./take-images.sh`. Use this command to update the clone, at this update and at each later one:

```sh
cd /srv/ostyr/deploy/compose
sudo env LC_ALL=C git -c user.name=owner -c user.email=owner@localhost pull --rebase --autostash
```

- `Successfully rebased and updated refs/heads/main.`: the new version is there with your changes. When `Applying autostash resulted in conflicts.` stands above it, follow "The update and you changed the same line" first.
- `CONFLICT` and `could not apply`: do points 1 to 3 of "The update and you changed the same line" (`HEAD` stands there for the update, the text of your commit for yours) until the `grep` prints nothing. In place of point 4, run the two lines below, then read their last lines as above:

  ```sh
  sudo git add -u
  sudo env LC_ALL=C git -c user.name=owner -c user.email=owner@localhost -c core.editor=true rebase --continue
  ```

### Going back to the previous version

**All events and all measurements are lost, not only those since the backup**: up to 90 days of events, up to 5 years of totals. The backup does not hold them, and there is no way back that keeps them. If you can wait for a corrected version, wait.

The programs of the previous version refuse a database that the new ones have migrated, so checking out the old commit is not enough. You remove the whole platform, then restore the backup made before the update. In this order:

1. **Before you remove anything**, prove the backup again, with `./restore.sh --check <file>` ("Is the file good?" below). It does not open, or you do not find the key: stop, nothing is lost yet.
2. Copy the file outside the clone, for example in `/root`. The one that `upgrade.sh` kept is in `/var/lib/ostyr-upgrade`: copy it now, step 3 removes that directory.
3. Remove the platform, `secrets/` included: `docs/quickstart.md`, section 6, "The server". Then remove the old checkout, and what an update left: `cd / && sudo rm -rf /srv/ostyr /srv/ostyr.before /srv/ostyr.new /var/lib/ostyr-upgrade`. Step 4 cannot clone while `/srv/ostyr` is there. The events and the measurements are gone from here on.
4. Restore the file: "On an empty Ubuntu 24.04" below, from step 3. The script names the old commit to check out. For 0.1.0, type `sudo chmod 0700 /srv/ostyr` between the `git clone` and the restore: no other account of the server can then hold its files and stop the restore. You cannot `cd` into the clone either, so start the script with its whole path, `sudo /srv/ostyr/deploy/compose/restore.sh <file>`. Once the restore has ended, `sudo chmod 0755 /srv/ostyr`.

The clone is then on no branch. That is right as long as you stay on the old version. At the next update the lines for images work all the same; `git pull`, for images built on this server, says `You are not currently on a branch.`: "Upgrade by hand" above has the command.

**The machines that the backup knows need nothing after a way back**: their agents, old or new, go on sending and answering (for the agent of the server itself, see "What came back" below). Give them no new bundle now: one of the old version has fewer keys, and an agent that holds more refuses it. When you update the platform again, new keys are made: each machine then needs a new bundle.

### After a power cut: `No such container`

A power cut while Docker makes or removes a container can leave a half of it on the disk. `up -d` then ends with `No such container: <id>` each time, and so does `upgrade.sh`, at its backup (`the backup failed`) or at its stop. Put this half aside, with the whole id that the message shows, then type the command again:

```sh
{
sudo systemctl stop docker.socket docker.service
sudo mv /var/lib/docker/containers/<id> /root/lost-container
sudo systemctl start docker.socket docker.service
}
```

No data is in it. Delete `/root/lost-container` once the platform runs.

### After a power cut: `natsinit` ends with an error

A power cut can also leave an empty place marker of one of the three readers of the events. `up -d`, or `upgrade.sh`, then ends with `service "natsinit" didn't complete successfully: exit 1`. Until it is repaired, that reader does nothing: when it is `detection`, no new alert is made from the events. After a restart of the server nothing says so at once: with Discord set up, the watch reports the service (`detection`, `siem` or `metrics`) within about 20 minutes, and the log of that service can be empty. Ask for the name of the reader:

```sh
sudo docker logs ostyr-nats-1 2>&1 | grep 'corrupt state file' | tail -n 1
```

The line holds `EVENTS > events > <reader>`, with `detection`, `siem-ingest` or `metrics-ingest`. Put that name in the second line of this block, then type the command that stopped again:

```sh
sudo docker stop ostyr-nats-1 &&
sudo rm /var/lib/docker/volumes/ostyr_natsdata/_data/jetstream/EVENTS/streams/events/obs/<reader>/o.dat
```

The reader begins again at the oldest event that is still kept: these events are read again, so they can be stored twice and their alerts can come again. The repair loses no event, but the power cut itself can lose the last 30 seconds or so. When the line is not there, the cause is another one: `sudo docker logs ostyr-natsinit-1`.

### `starting` and `unhealthy` after an upgrade

- `starting` for up to 30 minutes is normal while a large database is migrated. One migration runs at a time in the whole database, so every service waits for the work of the others. Measured on a 2 vCPU VM with 5.5 GB of data (one tenant with 3 million vulnerability findings): the last service served after 13 minutes. The log of a service names its step (`applying migration`, then `migration applied`).
- `unhealthy` on a service that never served means "not serving after 30 minutes". Docker does not restart it, and **do not restart it before you read who holds the migration lock**: a restart rolls a running migration back and starts it again. An even longer upgrade reads `unhealthy` too, while it works.
- `hunt` stays `Created` until `platform` is healthy, and `up -d` waits with it. That is normal.
- `not started: waiting for these functions` in the log: do not restart the service, read the log of the service that owns them. It has no row in the query below.
- The platform waits and its log names a function: after its migrations it reads every function of the schema `public` and starts only when each has the setting `search_path = pg_catalog, public, pg_temp`, because one without it can be made to call code planted under the name of a built-in function. **Look at the function first: one you do not recognise is a sign of an intrusion, do not repair it.** Only for a function you recognise, in `docker compose exec -T postgres psql -X -U postgres -d ostyr`: `ALTER FUNCTION <name>(<args>) SET search_path = pg_catalog, public, pg_temp`.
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

Each night between 03:00 and 03:30, `ostyr-backup.timer` runs `backup.sh`. It writes one encrypted file, `ostyr-<date>.tar.age`, with the accounts, the alerts, the settings and the secrets. **The events and the measurements are not in it**: they exist on this server only. A night missed because the server was off is made up at the next start.

**The key.** `install.sh` begins with it: it shows you a private key (`AGE-SECRET-KEY-1...`) once, and you paste it back to prove that you hold it. Save the whole line in a password manager, or on paper. The server keeps only the public half, which can encrypt and open nothing. **Without that key nobody can open a backup, not even you.** Do not record that session, and keep the key away from this server. You have 15 minutes and three tries.

- You went on without a key: run `sudo ./backup.sh --install`. It shows a new key when none was accepted, makes the first backup, then turns on the timer.
- You lost the key before the first backup: remove `/etc/ostyr-backup/recipient`, then run `sudo ./backup.sh --install`.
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

**A restore does not bring back the events and the measurements**: the backup does not hold them. On a server where Ostyr still runs, read "Going back to the previous version" above before you remove anything.

`restore.sh <file>` puts a file of `backup.sh` back on an empty server, repairs the order numbers, ends every open link, asks, then starts the platform. You need the file, its private key (`AGE-SECRET-KEY-1...`) and about a quarter of an hour, an hour from source. The host name stays the one of the backup: certificates and passkeys accept no other.

**Switch the old server off first, and leave it off.** Two platforms with the same keys give the same order numbers, and the agents then refuse one of them. The restore refuses to start while the old platform answers, but it cannot see one that is silent.

Keep the file outside the clone and outside `/var/lib/ostyr-restore`, for example in `/root`: the restore removes files there, and refuses a backup that lies in one of them.

A backup made before the version that knows how to restore cannot be restored by its own scripts: update the platform, then make a new backup.

### Is the file good?

On any Linux machine with `age` and GNU tar, with a copy of the script alone:

```sh
sudo ./restore.sh --check <file>
```

It asks for the key, reads the whole file, writes nothing, and prints the SHA-256 (compare it with the one that `backup.sh` printed), the date, the host and the commit.

### On an empty Ubuntu 24.04

1. Install the packages (behind a proxy, do first what `docs/quickstart.md`, "Requirements", says):

   ```sh
   sudo apt-get update
   sudo apt-get install -y docker.io docker-compose-v2 curl git nftables jq age
   ```

   The restore takes the published images when the commit of the backup is that of a release and the old clone had no change outside `config/` and `compose.yaml`. Otherwise it builds the programs, and says so before it changes anything: it then needs what "Build from source" in `docs/quickstart.md` lists. `--from-source` at the end of the command makes it build in every case, for the day the registry does not answer.

2. Point the name of the platform to this server, in your DNS. The best is to give the server the address of the old one: the agents call that address.
3. Clone as root, and do not run `install.sh`:

   ```sh
   sudo git clone <repository> /srv/ostyr
   cd /srv/ostyr/deploy/compose
   sudo ./restore.sh /path/to/ostyr-<date>.tar.age
   ```

4. Paste the key. The script checks everything before it changes anything, and prints the command to run when something is missing: another commit to check out, or the changes that your old clone had. Run that command, then the restore again. The line for another commit reads `git -C /srv/ostyr checkout <commit>`: type it with `sudo` in front, or Git answers `dubious ownership`.
5. Read the date and the host, and type `restore`. The images are taken first, in some minutes: if that fails, nothing was changed, and the same command begins again. From source, the build takes most of the time, up to half an hour.
6. Read what came back (next section), and type `yes`. If you close the terminal at that question, nothing is lost: `sudo ./restore.sh --start` asks again.

7. Wait for the end: the script then turns on the two timers and makes the first backup of the new server, for the key you typed.

The last line is `restore: running, with a backup each night`. When the platform runs but one of the last steps failed, the script says which one and the command to run.

The files of the old server that you copied here stay: this server never removes a file that it did not write.

The restore stops, and goes on only with the option it names, when the backup is more than 7 days old (`--accept-age`) or when `compose.yaml` names other images than those that ran (`--accept-images`).

### What came back

The platform is as it was when the backup was made:

- `packages/` is empty: the programs of the agents are not in a backup. Build and sign them again before the next update ("Updating an agent").
- `/srv/ostyr-stage` and `/srv/ostyr-windows` hold the agents of this version again: they came with the images, not from the backup. A platform of 0.1.0 leaves the newer stages: do not copy them. A platform built from source has none: "Build host" in `docs/quickstart.md`.
- Accounts disabled since then, roles removed and passkeys deleted are valid again, **a stolen passkey too**. Remove them again now.
- `config/revoked.yaml` is the old one. Add again each agent certificate that you revoked since.
- `config/`, `compose.yaml`, `.env` and your override files are those of the backup. The script names each file that differs from the clone.
- Alerts and playbook runs that were waiting go out again.
- **All events and all measurements are lost, those before the backup too**: up to 90 days of events, up to 5 years of totals. `/events` and the figures of `/hosts` begin again from nothing.
- The alerts and the history since the backup are lost, and so are the accounts and the agents added since: enrol them again.
- The agent of the server itself is not in the backup. Run `server-agent.sh` again: it refuses the old name, says which serial to revoke and which command to run next.
- Every enrolment link is dead. `sudo ./install.sh <host> --new-admin-link` makes a new one for the administrator.

### Check each agent

If the platform says `machines at the order limit with no recent answer`, do not use the repair below: see "A machine at the order limit".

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
- `sudo ./restore.sh --discard-failed-restore`: removes what the restore made (containers, volumes, `secrets/`), so that you can begin again. It refuses once the platform has started: from then on it holds new data. Run it in the clone that began the restore: another clone names the right path and changes nothing.

The words of the command that failed are in `/var/lib/ostyr-restore/last-error`, for root only, because they can hold a secret. `install.sh` refuses to run while a restore is not finished.

To remove by hand a restored platform that has already run, follow "Removing the platform" in "Per-source connection cap in front of the WAF", then delete `secrets/` and `/var/lib/ostyr-restore`. This deletes all its data.

## Operations

### Reload a service

`sudo ./reload.sh <service>...` makes a running service read its settings again (SIGHUP), without a restart. It names what it refuses: a service that does not run, or one that does not reload that way (`postgres`, `clickhouse`, `nats`, `waf`, `zitadel`, the log keepers). It says that the signal was sent and that the service still runs; whether the new settings were accepted is in `docker compose logs <service>` and in the audit log of the service.

**Never send the signal with `docker kill` or `docker compose kill`.** Docker then takes the service for one you stopped yourself: it goes on running, but it is not started again after a crash, nor after a restart of Docker or of the machine. If you did it, `docker compose restart <service>` puts it right; `docker compose up -d` does not while the service still runs. A service that is already down for this reason starts again with `docker compose up -d`.

### A change to a settings file

**The message "A change to an Ostyr settings file was refused" exists only while the agent of the server itself runs** (`server-agent.sh`, "Enrolling an agent"). Without it, only the command below tells you.

After you change a file of `config/`, wait one minute, then ask the service that reads it (here `oncall`; the container is `ostyr-<service>-1`). The command works with or without the agent:

```sh
sudo docker logs --since 5m ostyr-oncall-1 2>&1 | grep -E 'configuration reloaded|reload refused'
```

The last line counts:

- `configuration reloaded`: the change applies. That is the good end.
- `reload refused`: the file has a mistake, and the rest of the line says where. The service goes on with the previous settings. Correct the file and ask again.
- Nothing: the service saw no change, or you put the file back as it was before the mistake. `hunt` and `intel` read their files again only when asked: `sudo ./reload.sh hunt` ("Reload a service" above). A few files, such as `intel.yaml`, are read only at a start. A file of `policies/` is read when it is ordered.
- `alert-meanings.yaml` is the exception: its line is `the table of the words is refused`, in the logs of `oncall` and `web`, and no message is sent for it.

Which service reads which file of `config/` (a file that several services read is listed for each):

| Files in `config/` | Service |
| --- | --- |
| `module.yaml`, `pg.yaml`, `risk-weights.yaml`, `commands-nats.yaml`, `command-approval.yaml`, `command-agents.yaml`, `events-fetch.yaml`, `metrics-fetch.yaml`, `status-page.yaml` | `platform` |
| `web-ui.yaml`, `alert-meanings.yaml` | `web` |
| `alert-meanings.yaml`, `oncall.yaml`, `oncall-pg.yaml`, `oncall-channels/` | `oncall` |
| `detection.yaml`, `detection-rules.yaml`, `detection-mapping.yaml`, your `detection-exceptions.yaml` | `detection` |
| `metric-alerts.yaml`, `metric-alerts-rules.yaml`, `metric-alerts-fetch.yaml`, `metric-alerts-pg.yaml` | `metricalerts` |
| `playbooks.yaml` and `playbooks-*.yaml` | `playbooks` |
| `gateway.yaml`, `gateway-settings.yaml`, `gateway-server.yaml`, `channel-settings.yaml`, `revoked.yaml` | `gateway` |
| `relay/relay.yaml` | `relay` |
| `siem-ingest.yaml`, `metrics-ingest.yaml` | `siem`, `metrics` |
| `certs.yaml`, `certs-pg.yaml` | `certs` |
| `grc.yaml`, `grc-pg.yaml`, `grc-manual.yaml` | `grc` |
| `attack-paths.yaml`, `attack-paths-pg.yaml`, `attack-paths-tags.yaml` | `attackpaths` |
| `hunt.yaml`, `hunt-ch.yaml`, `hunt-pg.yaml`, `hunt-packs/` | `hunt` |
| `synthetic.yaml`, `synthetic-checks.yaml`, `synthetic-ch.yaml`, `synthetic-pg.yaml` | `synthetic` |
| `status-page-server.yaml`, `status-page-settings.yaml`, `status-page-fetch.yaml`, `status-page-pg.yaml`, `status-page.yaml` | `statuspage` |
| `sla.yaml`, `sla-fetch.yaml`, `sla-pg.yaml`, `sla-reports.yaml` | `sla` |
| `vuln.yaml`, `vuln-ch.yaml`, `vuln-pg.yaml`, `os-end-of-life.yaml` | `vuln` |
| `intel.yaml`, `intel-feeds.yaml`, `intel-pg.yaml` | `intel` |
| `passkey-enrol-module.yaml`, `compromised.txt` | `passkeyenrol` |
| `stack-watch.yaml` | the timer `ostyr-stack-watch` of the host, not a container |

**A mistake in the detection rules names another file first**: the reason begins with `detection-mapping.yaml:0:0` and only then names the file that holds the mistake (`detection-rules.yaml`, or your `detection-exceptions.yaml`) and the rule. Look there.

A mistake that stays is told once: the message shows the machine, the page of the alert shows the service, and the log of that service gives the reason. A file that several services read gives one message for each. A correction is not told. If you are wrong again more than ten minutes later, you are told again. When the agent has just been installed, an old refusal that is still in a log is told once.

### A machine at the order limit

The log of `platform` says `machines at the order limit with no recent answer: see the repair in the README`, and names at most 5 machines. The platform has sent a machine about 900 orders that it never confirmed, most often because it was off or cut off for a long time. It then refuses every new order to it (409 `sequence_gap`).

**Do not use the repair of "Check each agent" here**: it raises the numbers past what the agent accepts. The safe way is to retire the machine and to enrol it again under a **new** name: `docs/quickstart.md`, section 7, then sections 2 and 3. A new name has its own numbers.

### Declare the network devices

The page `/network` shows the switches, routers, access points and printers that you declare. Nothing is shipped, and nothing polls the devices.

1. As root in `deploy/compose`: `install -d -m 0755 config/devices`, then one or more files there, at most 256, ending in `.yaml` or `.yml`, no link, readable by all (`chmod 0644`):

   ```yaml
   devices:
     - tenant: default
       name: switch-1
       kind: switch
       addresses: [192.168.1.2]
       stale_after_seconds: 86400
   ```

2. After each edit: `docker compose exec platform /usr/local/bin/ostyr-netdev-sync /etc/ostyr/devices /etc/ostyr/module.yaml`

It prints what it read and one line per tenant. An empty directory gives `no device in /etc/ostyr/devices: nothing written`. A device that you take out of the files is named and stays on the page: nothing is removed. "Last syslog" comes from the syslog that the device sends to the site collector (`deploy/site`), from the address in the file. Without the collector it stays `n/a`, with the status `no events`.

### After a full disk

Free space first ("The disk is nearly full" above). **Restart nothing while the disk is full**: a service that is stopped then does not start again.

1. Start what the full disk stopped. **Do not trust `docker compose ps` at that moment**: Docker could not write down that a service stopped, so the list can say `Up (healthy)` for a service that is dead, and `up -d` then starts nothing. `docker start` leaves alone a service that runs:

   ```sh
   sudo docker start ostyr-postgres-1 ostyr-clickhouse-1 ostyr-nats-1
   ```

   For another service, the name is `ostyr-<service>-1`; the message of the watch gives its command. This tells the real state of each one (`exited 0` is normal for `chschema`, `crowdsecinit`, `natsinit` and the three `zitadel...` that end by themselves):

   ```sh
   sudo docker inspect -f '{{.Name}} {{.State.Status}} {{.State.ExitCode}}' $(sudo docker ps -aq --filter label=com.docker.compose.project=ostyr)
   ```

   If `docker start` answers `endpoint with name ... already exists`, restart Docker, then run the `docker start` line again. All of Ostyr restarts, in about a minute: never do it during an update, a backup or a restore.

   ```sh
   sudo systemctl restart docker
   ```

2. `nats` stores no event after a full disk until it is restarted. The watch does it by itself 3 minutes after 3 GiB are free. Without the watch, or if you do not want to wait:

   ```sh
   sudo docker compose restart nats
   ```

3. **Restarted does not mean stored.** The message `nats was restarted: events are stored again` says that the restart worked, and `Reception from the watched machines (gateway): works again` is the proof that events are stored. Both come together, some 30 minutes after the restart. When the failure of `gateway` was not told, the proof is `healthy` beside `gateway` in `sudo docker compose ps`. If it is not there after 35 minutes, read these two, then `/events`:

   ```sh
   sudo journalctl -u ostyr-stack-watch.service -n 30
   sudo docker compose logs --tail 30 gateway siem
   ```

4. A full disk closes the audit log of the platform, and signing in then answers an error 500. Once there is room:

   ```sh
   sudo docker compose restart platform
   ```

5. If a service has no container any more, or is still stopped after a restart of the server:

   ```sh
   sudo docker compose --profile passkey up -d
   ```

`sudo docker logs` of a container can stop for good at the line that the full disk cut, while the service works. After such a restart, an event that an agent sent again can be stored twice.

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
- `tests/server-agent-test.sh` (as root in a lab VM only; `mutants`): `server-agent.sh` in a scratch clone against stubs of the scripts it calls, with the real `openssl` against good and bad gateways.
- `tests/backup-proof.sh run|killed|open` (as root in lab VMs only): one run on a running stack, a run killed in the pause then `--unpause` and a sign-in during a run, and the file opened on another VM and compared with its manifest.
- `tests/restore-test.sh` (as root in a lab VM only, with `age`, `git` and `python3-pexpect`; `mutants` runs the mutated copies): `restore.sh --check` at a real terminal, on good, cut and hostile files.
- `tests/restore-run-test.sh` (the same needs; `mutants`): the restore, `--start` and `--discard-failed-restore` in a scratch clone against a stub docker.
- `tests/restore-sql-test.sh` (as root in a lab VM with Docker; `mutants`): `config/restore-repair.sql` and the restore of a hostile dump on the PostgreSQL image of `compose.yaml`.
- `tests/reload-test.sh` (as root; `mutants` runs the mutated copies): `reload.sh` in a scratch directory under `target/` against a stub docker and a `kill` that only writes its arguments.
- `tests/reload-proof.sh <nats-box image>` (run by `tests/compose-lab.sh`, as root in the lab VM only): a reload, then a crash and a restart of Docker, and the same with the signal sent through Docker, which must leave the service down.
- `tests/take-images-test.sh` (as root in a lab VM only; `mutants` runs the mutated copies): `take-images.sh` in scratch clones made by the real `git`, against a stub docker.
- `tests/upgrade-test.sh` (as root in a lab VM only, with `git` and `python3-pexpect`; `mutants` runs the mutated copies): `upgrade.sh` at a real terminal in scratch clones, with stubs for Docker and the scripts beside it.
- `tests/install-test.sh` (as root in a lab VM only, with `age` and `python3-pexpect`; `mutants` runs the mutated copies): `install.sh` against stub docker, curl, `init.sh`, `take-images.sh`, `build.sh`, `backup.sh`, `feeds-timer.sh` and `stack-watch.sh` in a scratch directory under `target/`.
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
