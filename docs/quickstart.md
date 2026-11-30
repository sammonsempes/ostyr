# Quickstart: one server, one Linux endpoint, first alert

Every command below ran on two cold Ubuntu 24.04 VMs (2 vCPU, 4 GB, 20 GB disk): `server` (192.168.101.53 in the run, written `<server-ip>` here) and `endpoint` (`<endpoint-ip>`). Replace the names, never the order.

## Requirements

Server (Ubuntu 24.04, root, 4 GB RAM, 15 GB of free disk, internet access to Docker Hub and crates.io):

```sh
sudo apt-get update
sudo apt-get install -y docker.io docker-compose-v2 curl build-essential protobuf-compiler cmake pkg-config git
```

- A Rust toolchain for root at the version in `rust-toolchain.toml` (install it with `rustup`): `install.sh` builds the images from source. Behind a proxy, root's `~/.cargo/config.toml` must carry it, because `install.sh` runs its children with an empty environment:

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

`<server-ip>` is the address or DNS name the browser and the agents use. The first run took about 25 minutes cold (a release build of the whole platform, then the image pulls); a rerun changes nothing. It ends with:

```
install: step init
install: step build
install: step up
install: step wait-healthy
install: step bootstrap-admin
install: done
web: https://192.168.101.53:9443/login
ca_file_to_trust: /srv/ostyr/deploy/compose/secrets/ca.crt
admin_user: admin
credentials_file: /srv/ostyr/deploy/compose/secrets/admin-credentials (root 0600: passphrase and TOTP secret)
```

The administrator is `admin`. Its passphrase and TOTP secret are in `secrets/admin-credentials` (read it with `sudo cat`, or rerun with `--show-credentials`); enrol the TOTP secret in an authenticator, and trust `secrets/ca.crt` in the browser.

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
sudo deploy/agent-linux/build.sh /srv/ostyr-stage
tar -C /srv/ostyr-stage -cf - . | ssh <endpoint> 'sudo install -d -m 0755 /srv/ostyr-stage && sudo tar -C /srv/ostyr-stage -xpf -'
tar -C deploy/agent-linux -cf - install.sh | ssh <endpoint> 'sudo install -d -m 0755 /srv/ostyr-agent && sudo tar -C /srv/ostyr-agent -xpf -'
```

Move the bundle straight into a root 0700 directory on the endpoint:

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

The V0 detection rule `whoami-run-seen` (`config/detection-rules.yaml`, level high) fires when a process named `whoami` runs on an enrolled endpoint. On the endpoint:

```sh
/usr/bin/whoami
```

Sign in at `https://<server-ip>:9443/login` (user `admin`, the passphrase and a TOTP code) and open:

- `/alerts`: a row `High  Whoami run seen` within seconds (the Host column reads `(none)` until the agent reports a host name).
- `/events`: the process events of the endpoint (dataset `ostyr.exec`, a `whoami` row among them).
- `/assets`: reads `No asset` today; the agent host appears there only after the asset slice (T1058B3) is merged.

The rule `tmp-process-seen` (a process run from `/tmp`) does not fire on agent events yet: they carry no executable path until T1062.

## 5. Host metrics alert

The agent sends host metrics; the rule `host.cpu.high` (CPU above 90 %, `config/metric-alerts-rules.yaml`) is evaluated every 30 seconds. On the endpoint, load every CPU for a few minutes (2 vCPU here):

```sh
timeout 240 yes > /dev/null & timeout 240 yes > /dev/null & wait
```

Within about a minute of the end, `/alerts` lists `High  Metric alert host.cpu.high`.

## 6. Stop and remove everything

Endpoint:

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

`secrets/` stays: it holds the CA, the keys and the administrator credential. Delete it (and the checkout) last, and run `sudo rm -rf` on `/root/bundle-pc01` and `/root/ostyr-bundle` too.
