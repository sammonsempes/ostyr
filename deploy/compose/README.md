# Ostyr platform with Docker Compose

One host runs the web interface (`web`, TLS port `9443`) in front of the platform API (`alerts`, `cases`, `cmdb`, `risk`) and its own PostgreSQL 16. The two containers talk over TLS, every secret is a file under `secrets/` (never in Git, never in an environment variable), and state lives in two named volumes: `pgdata` and `state` (accounts, audit log).

## Install in one command

On a fresh Ubuntu 24.04 host with Docker, the Docker compose plugin, `curl` and a Rust toolchain for root (`build.sh` builds with `cargo`; a host behind a proxy sets it in root's `~/.cargo/config.toml`), from a clone whose whole path is root-owned (for example `/srv/ostyr`):

```sh
sudo ./install.sh ostyr.example.org
```

`install.sh <public-host> [--show-credentials]` runs, as root, restarts itself under `env -i` (fixed `PATH`, `HOME=/root`, `LC_ALL=C`: nothing of the caller's environment survives), then runs, `init.sh`, `build.sh`, `docker compose up -d`, waits (up to 5 minutes) until every service is running (healthy where it has a check) or has completed (`natsinit`, `chschema`) and the API answers `/health` over TLS, then bootstraps the first administrator `admin` with a random passphrase through `ostyr-auth` (the passphrase travels on standard input, never in an argument or an environment variable). It prints the web URL (`https://<public-host>:9443/login`), the CA file to trust (`secrets/ca.crt`) and the file holding the credentials, `secrets/admin-credentials` (root 0600: `user`, `passphrase`, `secret` (the TOTP secret) and `backup` (ten backup codes), no URI). The passphrase and the TOTP secret reach the terminal only with `--show-credentials`. `<public-host>` is a DNS name or an IPv4 address (`-x`, spaces, `;` or a newline are refused before any step). Every failure stops with the step named (`install: step build failed`); fix the cause and rerun, every step is idempotent. A rerun on an installed stack (`secrets/install-done` names its host) changes nothing and says so; another host name is refused. `admin-credentials` holds the passphrase, the TOTP secret and the ten backup codes (lines `user:`, `passphrase:`, `secret` and `backup`; there is no URI). Recovery, by state (`ostyr-auth` has no command to list or remove an account). (1) `admin-credentials` is complete (a `passphrase:` line, a `secret` line and a `backup` line) but `install-done` is missing: the account exists, keep the file (it is the only copy of the passphrase), check that you can sign in with it, write `secrets/install-done` by hand (`host: <public-host>` then `date: <UTC date>`, root 0600) and rerun, which then changes nothing. (2) `admin-credentials` is partial or missing but the account exists (the step stops with `the store already holds accounts`, or the file is partial): the passphrase of that account is lost and cannot be read back. Run `env -i PATH=/usr/bin:/bin HOME=/root docker compose down -v` in `deploy/compose` (the `env -i` keeps a hostile `COMPOSE_PROJECT_NAME` or `COMPOSE_FILE` of your shell from acting on another project) (this DELETES the volume `ostyr_state`: every account, its TOTP enrolment and the CLI audit log, and the other volumes of the project: PostgreSQL data, ClickHouse data, NATS streams, every service state), remove `secrets/admin-credentials`, and rerun `install.sh` (also as `sudo env -i PATH=/usr/bin:/bin HOME=/root deploy/compose/install.sh <public-host>`). Use it only on a stack that holds nothing you need. (3) The step stopped with `did not answer with a secret line then a backup line`: nothing was written, and the installer printed the tool's own `error` line (secrets filtered out) on its standard error just before; fix that cause and rerun. If the account was in fact created before the refusal, the rerun lands in state (2). Any backup of `secrets/` holds the live administrator credential (`admin-credentials`): protect it like the keys.

The same steps by hand:

```sh
sudo ./init.sh ostyr.example.org
./build.sh
docker compose up -d
```

Run `docker compose up -d` from `deploy/compose` with no `COMPOSE_FILE`, `COMPOSE_PROFILES` or `-f`: the checks cover that command only.

- `init.sh <public-host-name>` runs once, as root: it creates `secrets/` (mode 0700) with a throwaway CA (its key is deleted after signing), the PostgreSQL and API certificates, a random PostgreSQL superuser password, a random password for the unprivileged service role `ostyr_service`, and the account store key. It never overwrites a file, so a rerun changes nothing. The host name goes into the API certificate; it may use `A-Z a-z 0-9 . -` only. To use your own API certificate, replace `secrets/api_tls.crt` and `secrets/api_tls.key` (the key owned by uid 65532, mode 0600); the service reloads it on change. A replaced `api_tls.crt` must still carry `DNS:platform` in its SAN and chain to `secrets/ca.crt`, or the web interface cannot reach the API.
- `build.sh` builds `ostyr-platform` and `ostyr-auth`, then the image `ostyr-platform:local` (distroless, user 65532) and `ostyr-zitadel-init:local` (the pinned PostgreSQL base image plus `curl`, `jq` and `openssl` from the distribution, unpinned packages) when Docker is present. Without Docker it leaves the build context in `target/deploy-compose/image`.
- Only the API's TLS port `8443`, the web interface's TLS port `9443` and the relay's agent port `7443` are published, on `0.0.0.0` explicitly (so host-local and IPv6 clients are not all folded into one gateway address and one login rate-limit bucket by `docker-proxy`); the compose network gives dynamic addresses from `172.29.63.128/25` only, so `.10` stays free for `web`. The web service runs the same image (`ostyr-web-ui`), serves TLS with the API certificate and key (`api_tls.*`, so browsers must trust `secrets/ca.crt`), reaches the API at `https://platform:8443` and is the only forwarder the platform trusts (`trusted_forwarders: 172.29.63.10`, the address compose pins for it). `init.sh` adds `DNS:platform` to the API certificate; on an older `secrets/` without it, `init.sh` warns and changes nothing: remove the TLS files to regenerate them. Sign in at `https://<host>:9443/login`. PostgreSQL has no published port and accepts `hostssl` connections from the service role `ostyr_service` to the database `ostyr` only (`config/pg_hba.conf`); the platform never holds the superuser password, which works on the in-container socket only. `config/pg-init-service-role.sh` creates the role (no superuser, no create-role, no create-database) as owner of the database on the first start.
- `deploy/compose` and its `secrets/` must be writable by root only, and so must the whole ancestor chain of the clone from `/` down (a clone under `/home/<user>` is refused, use for example `/srv/ostyr`): `init.sh` and the compose file run as root on this host, and the scripts and config mounted into the containers decide what runs there.

The CA certificate to trust on the clients is `secrets/ca.crt`: `curl --cacert secrets/ca.crt https://ostyr.example.org:8443/health`.

## First account

The account store is shared with the service through the `state` volume. The tool keeps its own audit log (`audit-cli.log`): the service holds the chain head of `audit.log`, so a second writer would break that chain. Commands are read from standard input:

```sh
read -r -s -p 'Passphrase: ' passphrase
printf 'bootstrap admin %s\n' "$passphrase" | docker compose run --rm -T platform /usr/local/bin/ostyr-auth \
    /var/lib/ostyr/accounts.json /var/lib/ostyr/audit-cli.log /run/secrets/store_key /etc/ostyr/compromised.txt
unset passphrase
```

`read -s` and the `printf` builtin keep the passphrase out of the shell history and the process list.

The output carries the TOTP secret to enrol in an authenticator. Other commands (`create`, `enrol`, `roles`) are listed by the tool's usage text.

## Custom roles

`config/module.yaml` has no `roles_file` setting by default: the service and `ostyr-auth` use the built-in roles only, and `tests/lab-accounts.sh` creates the four built-in roles without a roles file. To add roles, write a JSON array of `{"name", "permissions"}` (printable ASCII, no backslash, at most 64 KiB, 64 roles, 128 permissions per role; `policy.webauthn_required` is the only `policy.*` name) beside `compromised.txt`, set `settings.roles_file` in `module.yaml` (applied live, a refused file keeps the old roles), and pass the same file to `ostyr-auth` as its sixth argument, after the WebAuthn configuration file. An account that holds a role the running file lacks is refused at login and its open sessions end, so edit both processes' file together. An administrator needs TOTP or a passkey for a role granting a privileged permission, and a role with the policy needs a passkey, which this service has no route for: such a login is refused.

## Agent path

Three more services carry the event path of an endpoint agent: `relay` (the only one with a published port, `7443`), `gateway` (`ostyr-event-gateway`, reachable from the relay only) and `nats` (NATS 2.15.2 with JetStream on the named volume `natsdata`, TLS, no published port, no monitoring port). An agent connects to `<host>:7443` with mutual TLS 1.3; the relay copies the bytes to the gateway (`172.29.64.11`, on the internal `relay_net` it shares only with the relay), which checks the client certificate against `secrets/agent_ca.crt` and `config/revoked.yaml` and publishes each batch to `events.<tenant>`. `init.sh` also makes one proof agent certificate for tenant `default` and agent `lab-agent` (`secrets/agent.crt` and `secrets/agent.key`, signed by the compose agent CA, whose key `secrets/agent_ca.key` (root 0600, never mounted into a container) `issue-agent.sh` uses to enrol real agents, below). An agent verifies the gateway with `secrets/ca.crt` and the name `gateway`.

### Enrolling an agent

`sudo ./issue-agent.sh <tenant> <agent-id> <out-dir> <relay-ipv4>` (root, on the compose host) creates the new directory `<out-dir>` (root 0700, its parent root-owned and not group- or other-writable at every level) holding the bundle of one agent: `agent.crt` (clientAuth, `URI:urn:ostyr:agent:<tenant>:<agent-id>`, random positive serial, signed by `secrets/agent_ca.key`), `agent.key`, `platform-ca.pem` (the compose CA, which signs the gateway certificate) and `enrol.yaml` (`server: <relay-ipv4>:7443`, `server_name: gateway`, `tenant`, `agent_id`). The relay address must be an IPv4 literal, the one the agent reaches. Tenant and agent id are 1 to 64 characters of letters, digits, `_` and `-` (never a `.`: the gateway refuses it), starting with a letter or digit (tenant `all` and `platform` refused). It prints the directory, the manifest digest, the leaf serial and its SHA-256 fingerprint; copy the directory to the endpoint and give the digest to `deploy/agent-linux/install.sh <stage> <bundle> <digest>`. Each issue appends `serial tenant agent-id date agent-CA-fingerprint` to the root 0600 ledger `secrets/issued-agents`. One agent CA serves every tenant: root, or a member of the docker group, on this host holds the key and can enrol an agent into any tenant.

A `secrets/` made before this has no `agent_ca.key`: `init.sh` says so; remove `agent_ca.crt`, `agent.key` and `agent.crt` and rerun it (every agent already enrolled then stops working, and `gateway` must be restarted to read the new CA).

Revoking an agent is adding its serial (lowercase hex, as in the ledger) to `config/revoked.yaml`; the gateway reloads that file without a restart.

NATS cannot declare a stream in a file, so the one-shot service `natsinit` (the `nats-box` image pinned by digest, uid 65525, read-only, no published port) creates, as `admin`, the streams `events` (1 GiB, `--discard old`) and `dead` (16000 messages, 128 MiB, 8192 bytes a message, 1000 a subject) and the durables `siem-ingest`, `metrics-ingest` and `detection` (pull, explicit ack, filter `events.>`, ack wait 30 s) only when they are absent, then reads each back and compares every field. A stored configuration that differs stops it with the name and the differing fields (`natsinit: stream events differs from the expected configuration on: max_bytes`), and `siem`, `metrics`, `detection` and `gateway` stay not started (`docker compose ps -a` lists `natsinit` as exited 1): it never edits or deletes, so delete and recreate the stream or durable yourself, then `docker compose up -d`. `natsinit` reads the admin password from `secrets/nats_init_password`, a copy `init.sh` makes owned by 65525 (an existing stack gets it on the next `init.sh` run). Read events back with `docker run --rm -t --network ostyr_default -v "$PWD/secrets/ca.crt:/ca.crt:ro" natsio/nats-box:0.19.7@sha256:ffce8bd103383f179f8c7f11cf645726acf5d17280706c530c3b342dbe16334c nats --server tls://nats:4222 --tlsfirst --tlsca /ca.crt --user admin --password "$(sudo cat secrets/nats_admin_password)" stream view events --raw`.

`siem` (`ostyr-siem-ingest`) stores the events in ClickHouse `ostyr.events`, `metrics` (`ostyr-metrics-ingest`) stores the host metrics of the agents in `ostyr.metric_samples`, and `metricalerts` (`ostyr-metric-alerts`) evaluates `config/metric-alerts-rules.yaml` for tenant `default` every 30 s and stores an alert row in PostgreSQL. `detection` (`ostyr-detect`, NATS user `detection`, durable `detection`) correlates the process events of every tenant with `config/detection-rules.yaml` (a base rule `tmp-process` and the `event_count` correlation `tmp-process-seen`, `gte: 1`, level high) and stores an alert row, with its outbox row, in PostgreSQL; the tenant is the one in the subject, never the payload. An existing stack: run `init.sh` again after deleting `secrets/nats.conf` (it is refused otherwise), `docker compose up -d --force-recreate nats`, then `docker compose up -d` (`natsinit` creates what is missing). Each reloads its files on a change or on `docker compose kill -s HUP <service>` and writes an audit log in its own volume.

## Configuration

The `playbooks` service (`ostyr-playbooks`, uid 65533, no published port) reads new alerts for tenant `default` from the database, runs the playbooks of `config/playbooks-notify.yaml` as a dry run and logs one line per round that found alerts (`docker compose logs playbooks`); nothing is executed. It has its own copy of the service password (`secrets/playbooks_pg_password`) and its own volume `playbooksstate`. Run one instance per tenant.

`config/` is mounted read-only at `/etc/ostyr` in the services: `web-ui.yaml` (web settings), `module.yaml` (modules and file paths), `pg.yaml` (PostgreSQL host, database, service user, its password file, CA), `risk-weights.yaml`, `compromised.txt`. The service watches these files: an edit on the host applies without a restart, except the start-only keys `settings.modules`, `settings.pg_settings` and `settings.risk.weights_file`, which need `docker compose restart platform`.

## Zitadel (person login)

Every person logs in through Zitadel (v4.20.6, pinned by OCI index digest); there are no local accounts. Zitadel has no published port and sits on two internal networks: `zitadel_net` (172.29.66.0/24: `zitadel`, `platform` and the `zitadelinit` one-shot) and `zitadel_pg` (172.29.67.0/24: `zitadel`, `postgres` and the one-shots `zitadelschema` and `zitadelsetup`). Its hosted login and console cannot be turned off, so network isolation is the only control on direct access: nothing else may join `zitadel_net`. It uses the compose PostgreSQL (role and database `zitadel`, no privilege, 20 connections at most, `hostssl` from `172.29.67.0/24` only) and the internal TLS name `zitadel` (`secrets/zitadel_server.*`, signed by the compose CA).

Start order is automatic: `zitadelschema` (`zitadel init zitadel`), `zitadelsetup` (the first instance from `config/zitadel-steps.yaml`: an instance-admin organisation holding only the `instance-admin` machine user, whose JWT key goes to `secrets/zitadel-out/admin-key.json`, expiry 2030-01-01, and the `login-client` machine user, whose token goes to `secrets/zitadel-out/login-client.pat`, expiry 2030-01-01), then `zitadel`, then `zitadelinit`, then `platform`. A key or token past its expiry is replaced by deleting the machine key or token in Zitadel and its file, then rerunning setup; there is no automatic rotation. `IAM_LOGIN_CLIENT` is cut to `session.read`, `session.write`, `session.link` and `session.delete` in `config/zitadel-runtime.yaml` (the rest of `InternalAuthZ` is the shipped list, `config/zitadel-authz-shipped.yaml`, extracted from the pinned binary). Zitadel's own lockout is off (`0/0`; core-api's limiter is the bound) and so is its tarpit setting; the password policy is 8 characters with upper, lower, number and symbol.

`zitadelinit` reads `config/zitadel.yaml` (tenant, organisation, project, application, redirect URL, login base URI, decoy user and the five role keys `reader`, `analyst`, `responder`, `administrator`, `auditor`), deletes the first-instance human, creates the tenant organisation, the project with its roles, the confidential OIDC application (login V2 pointing at `login_base_uri`), the strict login policy (MFA forced with TOTP only, no registration, no external IdP, unknown names ignored, no login by email or phone) and one decoy human with a random password and TOTP that are never stored. It writes `oidc.yaml` and `zitadel-login.yaml` (temporary file and rename) and the client secret into `secrets/zitadel-settings/`, mounted read-only into `platform`, which reloads `oidc.yaml` live. A rerun changes nothing; a provisioning file with an unknown key, an unknown role key, a repeated key or a byte outside `[A-Za-z0-9._:/ -]` is refused as a whole, and a live organisation, project, role set, application redirect URL or login base that differs is a named error before any write. Another public host name for the callback is a change of `redirect_url` in `config/zitadel.yaml` (in Git), made before the first run. V0 holds one tenant: `zitadelinit` refuses, before any write, a provisioning file whose tenant or organisation differs from the one recorded in `secrets/zitadel-settings/`, and one that names the instance-admin organisation or a decoy user name another user already holds. It writes its three outputs (client secret, `oidc.yaml`, `zitadel-login.yaml`) to temporary files and renames them only after the whole run succeeded, so a failed run leaves the live files byte-identical. Recovery when it refuses because the settings directory no longer matches Zitadel (a project, application or decoy id that changed, or a recorded id that no longer resolves): remove the directory `secrets/zitadel-settings/` on the host (as root), then run `docker compose run --rm zitadelinit`, which provisions again and writes new settings and a new client secret; the refusal message names this too. A renamed project, application or decoy in `config/zitadel.yaml` is refused by name: put the recorded name back. More tenants come with a later slice that keys the settings per tenant; the provisioning file must end with a newline and its `tenant` follows the core-pg grammar (not `all` or `platform`).

An existing `pgdata` volume has no `zitadel` role: create it with `docker compose exec postgres psql -U postgres` (the statements of `config/pg-init-service-role.sh`) and run `init.sh` again.

## Upgrade

Images are pinned by digest in `compose.yaml`. To upgrade, change the digest, then `docker compose pull` and `docker compose up -d`; for the platform, rerun `./build.sh` first. Migrations run when the platform starts.

## Backup

```sh
docker compose exec postgres pg_dump -U postgres ostyr >ostyr.sql
docker run --rm -v ostyr_state:/state -v "$PWD":/backup busybox@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec tar -C /state -czf /backup/state.tar.gz .
```

Back up `secrets/` too, outside this host's Git checkout: without `store.key` the account store cannot be opened.

## Operations

The service role `ostyr_service` owns database `ostyr`, so a compromised module could set `ALTER DATABASE ostyr SET local_preload_libraries = ...` and lock every connection out. This is an accepted limit. Recovery, as the superuser on the in-container socket:

```sh
docker compose exec postgres psql -U postgres -d postgres -c 'ALTER DATABASE ostyr RESET ALL'
```

`init.sh` refuses a partly missing TLS set: remove `ca.crt`, `pg_server.*`, `api_tls.*`, `gateway_tls.*`, `nats_server.*`, `clickhouse_server.*`, `agent_ca.*` and `agent.*` together to regenerate it (restart every service after; a `secrets/` made before the agent path existed is such a partial set).

## Tests

- `tests/install-test.sh` (as root; `mutants` runs the mutated copies): `install.sh` against stub docker, curl, `init.sh` and `build.sh` in a scratch directory under `target/`.
- `tests/install-proof.sh <public-host>` (as root in the compose directory after `install.sh`, in a lab VM): signs in to the web interface with the printed account, lists the alerts, and scans `docker inspect` for the passphrase and TOTP secret.
- `tests/issue-agent-test.sh` (as root; `mutants` runs the mutated copies): the bundle, the refusals and the old-stack message of `issue-agent.sh` and `init.sh`, in a scratch directory under `target/`.
- `tests/static-test.sh`: static checks (compose config when Docker is installed, shellcheck, hardening greps).
- `tests/compose-lab.sh <task-id>`: the live proof in a booted `ubuntu-single` lab.
