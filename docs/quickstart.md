# Quickstart: one server, one Linux endpoint, first alert

Every command below ran on two cold Ubuntu 24.04 VMs (2 vCPU, 4 GB, 20 GB disk): `server` (192.168.102.157 in the run, written `<server-ip>` here) and `endpoint` (`<endpoint-ip>`). Replace the names, never the order.

## Requirements

Server (Ubuntu 24.04, root, 4 GB RAM, 15 GB of free disk, internet access to Docker Hub and crates.io):

```sh
sudo apt-get update
sudo apt-get install -y docker.io docker-compose-v2 curl build-essential protobuf-compiler cmake pkg-config git
```

- A Rust toolchain for root (`rustup`, the channel named in `rust-toolchain.toml`, with `cargo` on root's `~/.cargo/bin`): `install.sh` builds the images from source. Behind a proxy, root's `~/.cargo/config.toml` must carry it, because `install.sh` runs its children with an empty environment:

  ```toml
  [http]
  proxy = "http://<proxy>:3128"
  ```

- The checkout must be owned by root and not group- or other-writable, along its whole path (`init.sh` refuses it otherwise): `sudo git clone <repository> /srv/ostyr`, or `sudo chmod -R go-w /srv/ostyr` on a copy.

Build host (any machine with Rust and the eBPF toolchain, the server works): builds the agent stage, copied to each endpoint. Endpoint: Ubuntu 24.04 or another systemd Linux with eBPF, root, no other software. No Tetragon.

## 1. Install the server

```sh
cd /srv/ostyr/deploy/compose
sudo ./install.sh <server-ip>
```

`<server-ip>` is the address or DNS name the browser and the agents use. The first run took about 30 minutes cold (a release build of the whole platform, the image builds and pulls, the Zitadel start); a rerun changes nothing. It ends with:

```
install: step init
install: step build
install: step up
install: step wait-healthy
install: step bootstrap-admin
admin: created admin in the tenant organisation, with the administrator grant and a verified TOTP
install: done
web: https://192.168.102.157:9443/login
ca_file_to_trust: /srv/ostyr/deploy/compose/secrets/ca.crt
admin_user: admin
credentials_file: /srv/ostyr/deploy/compose/secrets/admin-credentials (root 0600: passphrase and TOTP secret)
```

The installer created the first administrator, `admin`, in Zitadel, with the `administrator` role and a TOTP. Every person signs in through Zitadel; there is no local account. The credentials are in `secrets/admin-credentials` (read it with `sudo cat`, or rerun with `--show-credentials`):

```
user: admin
passphrase: <52 characters>
secret <32 base32 characters>
```

`secret` is the TOTP secret: enter it as the key in an authenticator app (time-based, SHA-1, 6 digits, 30 s). Zitadel issues no backup codes. Copy the CA file `secrets/ca.crt` to the machine of the browser and trust it there. If the install stops on an administrator that cannot be completed, or the authenticator or the passphrase is lost, follow "Administrator recovery" in `deploy/compose/README.md`.

## 2. Issue an enrolment bundle

On the server, for tenant `default` and agent `pc01` (letters, digits, `_` and `-`, never a `.`), giving the address the endpoint reaches the relay at:

```sh
cd /srv/ostyr/deploy/compose
sudo ./issue-agent.sh default pc01 /root/bundle-pc01 <server-ip>
```

```
bundle: /root/bundle-pc01
manifest_digest: 41208332112372cf6f6bfbf2bcdbadd257cd5608da109c62e95d76e5065c5088
serial: 17eaac1c9ec12dc5f71ddb4ece2c7222
fingerprint_sha256: ef6860b604ffea4236885be46a994123e45a50efec566582f2b353861fa221c2
```

Keep the `manifest_digest`: the installer checks the bundle against it.

## 3. Install the agent

Build the stage once (on the build host, from the clone) and copy it to the endpoint into a root-owned directory, never `/tmp`:

```sh
cd /srv/ostyr
sudo deploy/agent-linux/build.sh /srv/ostyr-stage
tar -C /srv/ostyr-stage -cf - . | ssh <endpoint> 'sudo install -d -m 0755 /srv/ostyr-stage && sudo tar -C /srv/ostyr-stage -xpf -'
tar -C deploy/agent-linux -cf - install.sh | ssh <endpoint> 'sudo install -d -m 0755 /srv/ostyr-agent && sudo tar -C /srv/ostyr-agent -xpf -'
```

Move the bundle straight into a root 0700 directory on the endpoint (from the server, any directory):

```sh
sudo tar -C /root/bundle-pc01 -cf - . | ssh <endpoint> 'sudo install -d -m 0700 /root/ostyr-bundle && sudo tar -C /root/ostyr-bundle -xpf -'
```

On the endpoint, as root, with the digest from step 2:

```sh
cd /srv/ostyr-agent
sudo /bin/bash -p install.sh /srv/ostyr-stage /root/ostyr-bundle 41208332112372cf6f6bfbf2bcdbadd257cd5608da109c62e95d76e5065c5088
systemctl is-active ostyr-agent-linux
```

It lists each file it wrote (`/etc/ostyr/agent.yaml`, `/usr/local/bin/ostyr-agent-linux`, `ostyr-agent-linux.service`, ...) and the last command prints `active`.

## 4. Raise an alert

The V0 detection rule `whoami-run-seen` (`deploy/compose/config/detection-rules.yaml` in the clone, level high) fires when a process named `whoami` runs on an enrolled endpoint. On the endpoint (any directory):

```sh
/usr/bin/whoami
```

Sign in at `https://<server-ip>:9443/login`: the web interface's own page asks for the user `admin`, the passphrase and the current TOTP code, and sends you to `/alerts`. Then open:

- `/alerts`: a row `High  Whoami run seen` within a minute (the Host column reads `(none)`: agent events carry no host name yet).
- `/events`: the process events of the endpoint (dataset `ostyr.exec`, a `whoami` row among them).
- `/assets`: a row `name:agent:pc01` (kind `server`, `in_service`) for the enrolled agent, written within the hour of its first metrics.

The rule `tmp-process-seen` (a process run from `/tmp`) does not fire on agent events yet: they carry no executable path.

## 5. Host metrics alert

The agent sends host metrics; the rule `host.cpu.high` (CPU above 90 %, `deploy/compose/config/metric-alerts-rules.yaml` in the clone) is evaluated every 30 seconds. On the endpoint, load every CPU for a few minutes (2 vCPU here; any directory):

```sh
timeout 240 yes > /dev/null & timeout 240 yes > /dev/null & wait
```

Within about a minute of the end, `/alerts` lists `High  Metric alert host.cpu.high`. Its Event time column shows a raw number (microseconds since the epoch) instead of a date: a known display issue.

## 6. Stop and remove everything

Endpoint (any directory):

```sh
sudo systemctl disable --now ostyr-agent-linux
sudo rm -f /etc/systemd/system/ostyr-agent-linux.service /usr/local/bin/ostyr-agent-linux
sudo rm -rf /etc/ostyr /var/lib/ostyr-agent /usr/lib/ostyr
sudo systemctl daemon-reload
```

Server (stops the containers and deletes their data volumes: alerts, events and accounts are gone):

```sh
cd /srv/ostyr/deploy/compose
sudo docker compose down -v
sudo docker rmi ostyr-platform:local
```

`secrets/` stays: it holds the CA, the keys, the administrator credential and `install-done`, so a later `install.sh` on the same checkout reports `already installed` and starts nothing. For a fresh install, remove the stack first (above), then `sudo rm -rf secrets` in `deploy/compose`: the new install creates a new administrator. Delete it (and the checkout) last, and run `sudo rm -rf` on `/root/bundle-pc01` and `/root/ostyr-bundle` too.
