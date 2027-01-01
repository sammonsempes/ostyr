# Quickstart: one server, one Linux endpoint, first alert

Take a server with a disk of 60 GB: it holds 90 days of events. Most server and endpoint commands of sections 1 to 6 ran on two cold Ubuntu 24.04 VMs (2 vCPU, 4 GB, a smaller disk): `server` (written `<server-ip>` here, for example `192.0.2.10`, named `<server-name>` in DNS or `/etc/hosts`) and `endpoint` (`<endpoint-ip>`). Replace the names, never the order. The build host preparation, the recovery of a stolen phone (section 1) and the retirement of a machine (section 7) ran on 2026-12-25. Later additions and section 8 come from the scripts and the code.

## Requirements

Server (Ubuntu 24.04, root, 4 GB RAM, a disk of 60 GB with at least 40 GB of it free, internet access to `ghcr.io` and Docker Hub):

```sh
sudo apt-get update
sudo apt-get install -y docker.io docker-compose-v2 curl git nftables jq age
```

- The server takes the published images of the platform: it needs no Rust and no compiler. The Linux agent comes with them, ready to copy to your machines. To build the platform on the server instead, see "Build from source".
- Behind a proxy, the Docker daemon needs its own setting to pull images. Do this before the first run:

  ```sh
  sudo install -d -m 0755 /etc/systemd/system/docker.service.d
  printf '[Service]\nEnvironment="HTTP_PROXY=http://<proxy>:3128" "HTTPS_PROXY=http://<proxy>:3128" "NO_PROXY=localhost,127.0.0.1"\n' | sudo tee /etc/systemd/system/docker.service.d/http-proxy.conf
  sudo systemctl daemon-reload
  sudo systemctl restart docker
  ```
- The daily feeds do not use a proxy: behind one, `vuln` and `intel` stay unhealthy.
- Keep to the disk size asked above, a reinstall over the old `target/` included. A first installation stops before it changes anything when less than 25 GiB are free; `--small-disk` at the end of the command installs all the same. Then lower `min_free_bytes` in `deploy/compose/config/stack-watch.yaml`, never below 4294967296 (4 GiB), and expect the message about the disk early.
- The checkout must be owned by root and not group- or other-writable, along its whole path (`init.sh` refuses it otherwise): the clone below is, and `sudo chmod -R go-w /srv/ostyr` repairs a copy.
- Clone the public repository:

  ```sh
  sudo git clone https://github.com/sammonsempes/ostyr.git /srv/ostyr
  ```
- The images belong to one version, so put the new clone on the last release:

  ```sh
  sudo git -C /srv/ostyr checkout -B main "$(sudo git -C /srv/ostyr log -1 --format=%H refs/remotes/origin/main -- deploy/compose/images.digests)"
  ```

  Only on a clone that never installed anything. The branch stays `main`: later, one command updates the platform, `sudo ./upgrade.sh`: "Upgrade" in `deploy/compose/README.md`. Version 0.1.0 has no such command yet: "The first update, from version 0.1.0" there. This page describes the newest version; the one in your clone is that of your release.

Endpoint: Ubuntu 24.04 or another systemd Linux with eBPF, root, no other software. No Tetragon.

### Build from source

Only for a server that builds the platform itself: a clone between two releases, your own commits, or a registry that does not answer. The build takes about 30 minutes more. The server also needs:

```sh
sudo apt-get install -y build-essential protobuf-compiler cmake pkg-config
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs -o rustup-init.sh
sudo -H sh rustup-init.sh -y --profile minimal
```

Then add `--from-source` to the command of section 1: `sudo ./install.sh <server-name> --from-source`. Behind a proxy, do this first, besides the setting of the Docker daemon above:

- `/root/.cargo/config.toml`, because `install.sh` runs its children with an empty environment:

  ```toml
  [http]
  proxy = "http://<proxy>:3128"
  ```

- Behind a proxy, the image builds (`apt` inside the `zitadel-init` image) need root's `~/.docker/config.json` to carry it too, with the compose service names in `noProxy` (Docker injects these variables into every container, and the services reach each other by name):

  ```json
  {"proxies":{"default":{"httpProxy":"http://<proxy>:3128","httpsProxy":"http://<proxy>:3128","noProxy":"localhost,127.0.0.1,172.29.0.0/16,postgres,platform,web,waf,wafapply,waflogkeep,wafownlogkeep,crowdsecinit,crowdsec,playbooks,nats,natsinit,gateway,relay,clickhouse,chschema,siem,metrics,metricalerts,detection,certs,grc,attackpaths,hunt,oncall,synthetic,statuspage,sla,vuln,intel,passkeyenrol,zitadelschema,zitadelsetup,zitadel,zitadelinit,zitadeladmin"}}}
  ```

  `172.29.0.0/16` covers the networks of the compose file: the services also call each other by address. Without the file `install.sh` stops at `install: step build failed` on that `apt-get`. Containers keep the proxy variables they were created with: if a first install failed and you then change this file, run `sudo docker compose --profile passkey down` in `deploy/compose` before `install.sh` (never with `-v`, which deletes the data).
- Behind a proxy, the build also downloads Go from `go.dev` and the CrowdSec package from `packagecloud.io` with `curl`, as root. Put the proxy in `/root/.curlrc`:

  ```sh
  echo 'proxy = "http://<proxy>:3128"' | sudo tee -a /root/.curlrc
  ```

### Build host

Only for the site collector, for an update of an agent ordered from the page, and for a platform built from source or with a commit of your own. Everyone else has the agents on the server already: go to section 1.

The build host makes the agent stage, which you then copy to each endpoint. Use an Ubuntu 24.04 machine that reaches crates.io and the Rust download servers directly. `deploy/agent-linux/build.sh` refuses any cargo config file, so it cannot run on a server whose `~/.cargo/config.toml` carries the proxy of "Build from source".

```sh
sudo apt-get update
sudo apt-get install -y git curl build-essential musl-tools jq python3
sudo -i
```

The next commands run in that root shell. They install `rustup`, the Rust version of the tree with its musl target, then the eBPF tools: a pinned nightly with `rust-src`, and `bpf-linker` 0.13.0.

```sh
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain none
. "$HOME/.cargo/env"
git clone https://github.com/sammonsempes/ostyr.git /srv/ostyr
cd /srv/ostyr
git checkout -B main "$(git log -1 --format=%H refs/remotes/origin/main -- deploy/compose/images.digests)"
rustup toolchain install 1.99.1 --profile minimal --component clippy --component rustfmt --component llvm-tools-preview --target x86_64-unknown-linux-musl
lab/ebpf-toolchain.sh 2026-11-08
```

`lab/ebpf-toolchain.sh` installs `nightly-2026-11-08` and builds `bpf-linker`, which takes a few minutes. Skip the `git clone` and `git checkout` lines when the checkout is already there.

This builds the Linux agent and copies it to an endpoint, in place of the first block of section 3. For the server itself, type the server's name in place of `<endpoint>`:

```sh
cd /srv/ostyr &&
sudo deploy/agent-linux/build.sh /srv/ostyr-stage &&
tar -C /srv/ostyr-stage -cf - . | ssh <endpoint> 'install -d -m 0700 ostyr-copy && umask 077 && cat > ostyr-copy/stage.tar' &&
tar -C deploy/agent-linux -cf - install.sh | ssh <endpoint> 'umask 077 && cat > ostyr-copy/agent.tar' &&
ssh -t <endpoint> 'trap "rm -rf ostyr-copy" EXIT; sudo rm -rf /srv/ostyr-stage && sudo install -d -m 0755 /srv/ostyr-stage /srv/ostyr-agent && sudo tar -C /srv/ostyr-stage -xpf ostyr-copy/stage.tar && sudo tar -C /srv/ostyr-agent -xpf ostyr-copy/agent.tar'
```

## 1. Install the server

A passkey is bound to a domain, so the server needs a DNS name (`<server-name>`, for example `ostyr.lab`): `install.sh` refuses an IPv4 address before changing anything. In a lab, a line `<server-ip> <server-name>` in `/etc/hosts` of the server and of the machine whose browser you use is enough.

```sh
cd /srv/ostyr/deploy/compose
sudo ./install.sh <server-name>
```

**Have your password manager open.** The installer begins with the private key of your backups. It asks `Press Enter when you are ready`, then shows the key once, and you paste it back to prove that you saved it. Without that key nobody can open a backup, not even you, and the server does not keep it. You have 15 minutes. After that the installation needs you no more until the link at its end:

```
THE KEY OF YOUR BACKUPS

Every backup of this server is encrypted for one key. The key is made now, shown once,
and not kept here: without it nobody can open a backup, not even you.
If a key was shown here before and no backup was made since, forget it.
If this server has made backups, keep their key: only it opens them.
```

Without a key the installation goes on and ends with `NO BACKUP`: run the command that this line names when you are ready.

The first run took about 4 minutes cold on a fast line (3.9 GB of images, then the Zitadel start); from source it takes about 30 minutes. The services themselves have 15 minutes to start. The end of its output holds these lines, among others:

```
install: conncap loaded (table inet ostyr_waf_conncap, 8 connections per source to the WAF ports; /etc/systemd/system/docker.service.d/ostyr-waf-conncap.conf reloads it before every Docker start)
install: step backup-key
install: step init
install: step images
install: the services are started, then checked: this can take 15 minutes
install: step up
install: step wait-healthy
install: step stack-watch
install: step decoy
install: step bootstrap-admin
install: step backup
install: step feeds
install: step admin-link
admin_enrolment_link: https://<server-name>:9445/enrol#default.<code>
admin_enrolment_link_note: single use, expires in 60 minutes, open it in a browser that trusts /srv/ostyr/deploy/compose/secrets/ca.crt
This link creates your passkey. It works once, for 60 minutes. First add the certificate /srv/ostyr/deploy/compose/secrets/ca.crt to your browser, or it will show a warning.
Open it on the phone or the computer you will sign in with.
install: done
install: the first run of the feeds is in progress: journalctl -fu ostyr-feeds.service follows it
intel: remove from config/intel-feeds.yaml each feed without a key, or it is reported every day
web: https://<server-name>:9443/login
ca_file_to_trust: /srv/ostyr/deploy/compose/secrets/ca.crt
admin_user: admin
admin_user_file: /srv/ostyr/deploy/compose/secrets/admin-user (root 0600: the user id, no secret)
```

The sentences for the owner are printed a second time in French.

When a step fails, the installer names it, then says in English and in French what usually causes it and what to do next. For example:

```
install: step wait-healthy failed
Often: a service named above; its log, in deploy/compose: sudo docker compose --profile passkey logs --tail 50 <service>
Souvent : un service nommé plus haut ; son journal, dans deploy/compose : sudo docker compose --profile passkey logs --tail 50 <service>
Fix it, then run the same command again: what is already done is kept.
Corrigez, puis relancez la même commande : ce qui est fait est gardé.
```

Once the administrator may exist, the message no longer says to run the command again: it sends you to "Administrator recovery" in `deploy/compose/README.md`.

The installer created the first administrator, `admin`, in Zitadel, with the `administrator` role and no password and no second factor: the only way in is a passkey. Every person signs in through Zitadel; there is no local account.

Enrol the administrator's passkey:

1. Copy `secrets/ca.crt` to the machine of the browser and trust it there.
2. Open the `admin_enrolment_link` in that browser and register a passkey (a platform authenticator or a security key). The link is single use and expires after 60 minutes. It is printed once, to the terminal only: never to a file.
3. Sign in at `https://<server-name>:9443/login` with that passkey.

**Register a second passkey now, on another device** (a second phone, another computer, a security key). Run the command below, then open the new link on that other device, which must trust `secrets/ca.crt` and resolve `<server-name>` too. The first device refuses a second passkey for the same account; if you opened the link there, wait 5 minutes, then open the same link on the other device.

The same command issues a new link when one is lost, expired or not shown. It adds a passkey to the administrator account that exists and removes none. Each new link cancels the earlier ones:

```sh
cd /srv/ostyr/deploy/compose
sudo ./install.sh <server-name> --new-admin-link
```

A plain rerun of `install.sh <server-name>` on an installed stack prints no link: it checks the login decoy passkey, shows the web URL and names the flag above. Another host name is refused.

**A lost phone that nobody else has**: run the same command and register the new phone. There is nothing to delete.

**A stolen phone, or a link that someone else may have used**: no command removes one passkey yet. Delete the administrator and run the installer again:

```sh
cd /srv/ostyr/deploy/compose
sudo env -i PATH=/usr/bin:/bin HOME=/root docker compose --profile passkey run --rm -T --no-deps zitadeladmin /bin/sh /etc/ostyr-zitadel-init/admin.sh delete </dev/null
sudo rm -rf secrets/admin-work secrets/admin-user secrets/admin-credentials secrets/install-done
sudo env -i PATH=/usr/bin:/bin HOME=/root ./install.sh <server-name>
```

Add `--from-source` to the last line if your images were built on the server. What it costs: every passkey of the administrator is gone, the spare one included, and you enrol again. The installer runs all its steps again and creates the new administrator only when every service is healthy: until then you have no account. The other data stays. The same recovery is described under "Administrator recovery" in `deploy/compose/README.md`, which also covers an install that stopped on an administrator that cannot be completed.

**The server's name cannot be changed today.** Passkeys are bound to it, and `install.sh` refuses another name. A new name means removing the server (section 6), then `secrets/`, and installing again: alerts, events and accounts are lost, and every endpoint needs a new bundle.

**The ports `127.0.0.1:18443` (API) and `127.0.0.1:19443` (web interface)** answer on the server only and do not go through the WAF. They do not let you sign in: a passkey is accepted only at `https://<server-name>:9443`. They show whether the service behind the WAF answers:

```sh
cd /srv/ostyr/deploy/compose
sudo curl --noproxy '*' --cacert secrets/ca.crt --resolve <server-name>:18443:127.0.0.1 https://<server-name>:18443/health
```

### Two steps left

**Copy your backups to another machine.** One is made each night, in `/var/backups/ostyr` on this server: it dies with the server's disk. The one the installer made is older than your passkey and your first alert: once your passkey works, run `sudo ./backup.sh` in `deploy/compose` and copy the new file to another machine. "Backup" in `deploy/compose/README.md` says how to write them to a NAS, and "Restore" how to come back on an empty server. If the installer ended with `NO BACKUP` or the backup says `too little free space`, follow "Too little free space" under "Backup" there.

The feeds of known vulnerabilities and threats are fetched each day, also by a timer: there is nothing to run. If you have no key for ThreatFox, follow "First use" under "Threat-intel feeds" in the same file.

Without a Discord webhook no alert leaves the server. Follow steps 1 to 5 of "Discord alerts" in `deploy/compose/README.md`.

## 2. Issue an enrolment bundle

On the server, for tenant `default` and agent `pc01` (letters, digits, `_` and `-`, never a `.`), giving the IPv4 address the endpoint reaches the relay at (`issue-agent.sh` takes an address, not a name):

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

The bundle holds five files, the fifth being `command-keys.yaml` (the six public keys the agent trusts for the platform's orders); the digest covers all five. Keep the `manifest_digest`: the installer checks the bundle against it.

## 3. Install the agent

The installation has put the agent on the server, in `/srv/ostyr-stage`: this directory is called the stage. On the server, copy it to the endpoint into a root-owned directory, never `/tmp`. The files first go to `ostyr-copy`, a directory of your account on the endpoint that only you can read; `ssh -t` then lets `sudo` ask its password, and `ostyr-copy` is removed whether `sudo` succeeds or not. If a copy fails, paste the whole block again:

```sh
cd /srv/ostyr &&
head -n 2 deploy/compose/images.digests | cmp - /srv/ostyr-stage/RELEASE &&
tar -C /srv/ostyr-stage -cf - . | ssh <endpoint> 'install -d -m 0700 ostyr-copy && umask 077 && cat > ostyr-copy/stage.tar' &&
tar -C deploy/agent-linux -cf - install.sh | ssh <endpoint> 'umask 077 && cat > ostyr-copy/agent.tar' &&
ssh -t <endpoint> 'trap "rm -rf ostyr-copy" EXIT; sudo rm -rf /srv/ostyr-stage && sudo install -d -m 0755 /srv/ostyr-stage /srv/ostyr-agent && sudo tar -C /srv/ostyr-stage -xpf ostyr-copy/stage.tar && sudo tar -C /srv/ostyr-agent -xpf ostyr-copy/agent.tar'
```

The second line compares the stage with the version of your clone. `cmp` prints a line: nothing was copied. Run `sudo ./take-images.sh` in `deploy/compose`, do what its last lines say, then this block again. Where the platform is built from source, or with a commit of your own, there is no such stage: use the last block of "Build host".

What you copy from the server runs as root on your machines: whoever holds the server chooses it. The signature protects only the updates ordered from `/orders`. To keep them apart, build the stage on a machine of your own.

Move the bundle into a root 0700 directory on the endpoint (from the server, any directory). The bundle holds the agent's private key: it goes through `ostyr-copy` as above, and the server's copy is deleted only once root's copy is in place. `sudo true` asks the server's password, if it has one, before the pipe starts:

```sh
sudo true &&
sudo tar -C /root/bundle-pc01 -cf - . | ssh <endpoint> 'install -d -m 0700 ostyr-copy && umask 077 && cat > ostyr-copy/bundle.tar' &&
ssh -t <endpoint> 'trap "rm -rf ostyr-copy" EXIT; sudo install -d -m 0700 /root/ostyr-bundle && sudo tar -C /root/ostyr-bundle -xpf ostyr-copy/bundle.tar' &&
sudo rm -rf /root/bundle-pc01
```

**Updates ordered from the page.** They work on Linux and Windows machines. A Windows PC with the agent of 0.1.0 is first replaced by hand, once. An agent takes them only once it holds your release keys, which you make on your own machine; without them it refuses every update (`release_keys_invalid`). You can install it now without them and add them later: "Updating an agent" in [deploy/compose/README.md](../deploy/compose/README.md) has the whole way. It then needs a bundle again: issue a new one under the same name (step 2), move it to the endpoint as above, and run `install.sh` with the two release keys options.

On the endpoint, install the program that reads the health of the disks (without it no disk health is read, and the Events page shows `disks_not_read`):

```sh
sudo apt-get install smartmontools
```

On the endpoint, as root, with the digest from step 2:

```sh
cd /srv/ostyr-agent
sudo /bin/bash -p install.sh /srv/ostyr-stage /root/ostyr-bundle 41208332112372cf6f6bfbf2bcdbadd257cd5608da109c62e95d76e5065c5088
systemctl is-active ostyr-agent-linux
```

A computer that is switched off at night: add its name to `except` (step 5 says where), or it sends a message each evening.

When the last command prints `active`, delete the endpoint's copy of the bundle:

```sh
sudo rm -rf /root/ostyr-bundle
```

`install.sh` lists each file it wrote (`/etc/ostyr/agent.yaml`, `/usr/local/bin/ostyr-agent-linux`, `ostyr-agent-linux.service`, ...).

Then it says what the agent answered about its keys. `the agent took its command keys` is the good end. For another line, see "What a full run says of the keys" in `deploy/agent-linux/README.md`.

Its last lines name the decoy files it planted under `/root`:

```
These files are traps: opening one sends an alert. Leave them out of your backups, or each backup sends one:
  /root/.aws/credentials
  /root/.ssh/id_ed25519_backup
  /root/passwords.kdbx
How, for tar, rsync, restic and borg: deploy/agent-linux/README.md, "Decoy files".
```

If this endpoint has a backup of `/root`, add the options now, or the next backup sends up to three high alerts. The lines to copy are in the clone, `deploy/agent-linux/README.md`, section "Decoy files".

### A Windows PC

Its agent is on the server too, in `/srv/ostyr-windows`. Follow [deploy/agent-windows/README.md](../deploy/agent-windows/README.md) from section 2: the bundle, a look at Smart App Control, the copy with the `scp` of Windows, and one command in an elevated PowerShell. The agent has no code signature: a PC where Smart App Control is on may refuse it, and the guide says to stop there.

### What else to watch on this machine

The agent alone watches neither the system files nor the network. Three scripts add this, each on its own; skip what you do not want. Copy them to the endpoint from the server:

```sh
cd /srv/ostyr
sudo deploy/agent-linux/file-integrity-stage.sh /srv/ostyr-fim-stage
sudo true &&
sudo tar -C /srv/ostyr-fim-stage -cf - . | ssh <endpoint> 'install -d -m 0700 ostyr-copy && umask 077 && cat > ostyr-copy/fim.tar' &&
tar -C deploy/agent-linux -cf - file-integrity.sh tetragon.pin tetragon.service suricata.sh docker-logs.sh | ssh <endpoint> 'umask 077 && cat > ostyr-copy/scripts.tar' &&
ssh -t <endpoint> 'trap "rm -rf ostyr-copy" EXIT; sudo install -d -m 0755 /srv/ostyr-fim-stage && sudo tar -C /srv/ostyr-fim-stage -xpf ostyr-copy/fim.tar && sudo tar -C /srv/ostyr-agent -xpf ostyr-copy/scripts.tar'
```

The first command downloads about 90 MB and refuses a directory that exists already: to run it again, give it another name. Then, on the endpoint:

- **System files** (the accounts, `sudoers`, the SSH keys of root, the service files): without it, nothing watches them on this machine. It needs a kernel 6.8 or newer: Debian 12 is refused. More in the "File integrity" section of [deploy/agent-linux/README.md](../deploy/agent-linux/README.md).

  ```sh
  cd /srv/ostyr-agent
  sudo /bin/bash -p file-integrity.sh /srv/ostyr-fim-stage
  ```

- **Network** (Suricata, on a machine that sees traffic): find the name of the network interface with `ip -br link` (not `lo`), and put it in the command. On Debian 12, first install the package from backports: `sudo apt-get install -t bookworm-backports suricata`. More in the "Suricata" section of the same file.

  ```sh
  cd /srv/ostyr-agent
  ip -br link
  sudo /bin/bash -p suricata.sh --interface <name>
  ```

- **Containers' logs**, when the machine runs Docker (on the server, `server-agent.sh` already does it):

  ```sh
  cd /srv/ostyr-agent
  sudo /bin/bash -p docker-logs.sh
  ```

## 4. Raise an alert

The detection rule `tmp-process-seen` (`deploy/compose/config/detection-rules.yaml` in the clone, level high) fires when a program runs from `/tmp`, `/dev/shm` or `/var/tmp`, where attackers like to put theirs. On the endpoint, as any user, run a harmless copy of `true`, then remove it:

```sh
cp /usr/bin/true /tmp/ostyr-first-alert
/tmp/ostyr-first-alert
rm /tmp/ostyr-first-alert
```

Type the whole path: `./ostyr-first-alert` raises nothing. If the second line prints an error about an unknown program (on some systems `true` is one name of a larger program), copy `/usr/bin/getent` in its place.

Sign in at `https://<server-name>:9443/login` with the administrator's passkey; the page sends you to `/alerts`. Then open:

- `/alerts`: a row `High  Process run from tmp seen` within a minute with the endpoint's host name in the Host column. A second run within the hour adds one to its count and makes no new row.
- `/events`: the process events of the endpoint (dataset `ostyr.exec`, an `ostyr-first-ale` row among them: a name is cut at 15 characters). The page lists the newest rows first and every login to the endpoint adds a dozen `ostyr.exec` rows (`bash`, `cat`, `curl`), so that row may sit behind the `Older events` button.
- `/assets`: a row `name:agent:pc01` (kind `server`, `in_service`) for the enrolled agent, written within the hour of its first metrics.

## 5. A machine that stops

The rule `machine.down` tells by its name a machine that has been silent for 3 minutes. Try it once: shut the endpoint down, or pull its network cable. (`systemctl stop ostyr-agent-linux` is refused on purpose, so it proves nothing.)

```sh
sudo poweroff
```

After 3 to 5 minutes, `/alerts` lists the endpoint by its name, and Discord too when you switched it on:

```
High | Metric alert machine.down host.id=pc01 | pc01 | (none) | 2026-12-27 14:21:07 UTC | New
```

Start the endpoint again. Some 5 to 7 minutes later its alert is closed by `metric-alerts`; no message says so. If the endpoint is cut again before that, you are told up to an hour later.

If this endpoint is the only machine with an agent, the alert still names it. With several machines, a stop of all of them at once is one alert, `hosts=all`: look at the server first.

**A computer that is switched off at night: add its name to `except` now**, in `deploy/compose/config/metric-alerts-rules.yaml` on the server, or it sends a message each evening. The lines to write, the four other rules (disk, memory, processor, refused disk names) and what nobody tells are in `deploy/compose/README.md`, "Metrics, reports and findings".

### Watch the server itself

Once the first machine works, give the server that runs Ostyr an agent too. The stage of step 3 is there already. On the server, with `smartmontools` installed as on the endpoint:

```sh
cd /srv/ostyr/deploy/compose &&
head -n 2 images.digests | cmp - /srv/ostyr-stage/RELEASE &&
sudo ./server-agent.sh /srv/ostyr-stage
```

When `cmp` prints a line, nothing was installed: run `sudo ./take-images.sh`, do what its last lines say, then this block again. For a stage that you built yourself from this version ("Build host"), leave the line of `cmp` out.

```
server_agent: ostyr
The agent of this server is connected: https://<server-name>:9443/hosts
```

The command issues the identity, installs the agent, collects the logs of the containers and waits until the platform holds an event of it, 5 minutes at most. The name is the first label of the server's host name; `--id <name>` gives another one. When it stops, it names the step and says what to do.

Just after an installation, `/hosts` may not list the new machine yet, or say `not seen for 24 hours` for it: its first figures take about two minutes. Reload the page later.

What it brings: the programs that run on the server, its processor, memory and disk on `/hosts`, the alerts of the rules of "Raise an alert", and the logs of the containers on `/events`.

What to know before:

- **The logs of every container are read and kept 90 days, those of your own applications too.** An application that prints a password in its log sends it there. To switch the logs off, set `enabled: false` under `docker_logs:` in `/etc/ostyr/linux.yaml`; the agent reads the file again by itself.
- A server at rest writes about 0.58 million rows a day, about 3.2 GB of events in 90 days. A busy server writes more: the message of a disk almost full tells you before it is full.
- On a server that has run for some time, the old lines of the logs are sent first: the new ones follow after some minutes.
- The agent plants the same decoy files in `/root` as on the other machines. A backup that reads `/root` sends an alert: see the end of step 3.

## 6. Stop and remove everything

**Copy each block whole, the lines `{` and `}` included**, paste it and press Enter. A `sudo` command can swallow the lines pasted after it, and only the first one then runs. With the braces, the shell reads the whole block before it starts. If a password is asked, type it then.

Endpoint, as root (any directory). This is the full removal by the machine's owner. `systemctl stop ostyr-agent-linux` is refused (`RefuseManualStop=yes`; the normal way to stop the agent is a signed `Stop` order). `systemctl disable --now` is refused only for the stop: it still removes the start at boot, so the agent runs on until the next reboot and does not come back after it. So keep the order below: first nothing may start the agent again, then the process is ended, then the files are removed.

On the machine that also runs the server, never run step 4: it deletes `/etc/ostyr`, which holds a file Docker needs to start, and Docker then does not start any more. Remove its agent by "The agent of the server itself" below, before the server. If step 4 was run already, no data is lost: remove the drop-in that names the missing file and start Docker again, then remove the server as below (or rerun `install.sh` to keep it):

```sh
{
sudo rm -f /etc/systemd/system/docker.service.d/ostyr-waf-conncap.conf
sudo systemctl daemon-reload
sudo systemctl reset-failed docker
sudo systemctl start docker
}
```

First, on an endpoint where `suricata.sh` or `file-integrity.sh` was run, undo them, while the agent still runs and `/etc/ostyr` is still there (skip the line of a script you did not run):

```sh
{
cd /srv/ostyr-agent
sudo /bin/bash -p suricata.sh --uninstall
sudo /bin/bash -p file-integrity.sh --uninstall
}
```

The `suricata` package stays installed and running: the first script prints the commands that put its old configuration back and that stop it.

1. Only when the agent was installed with `--with-remote-desktop`, remove that endpoint first, with the installer you copied in step 3:

   ```sh
   sudo /bin/bash -p /srv/ostyr-agent/install.sh --uninstall-remote-desktop
   ```

   It keeps what the user sessions wrote: `/tmp/RustDesk-*`, and in the home of each user `.config/rustdesk` (a copy of the device key) and `.local/share/logs/RustDesk`. When those users (homes under `/home`) use no other RustDesk, remove them:

   ```sh
   {
   sudo find /tmp -maxdepth 1 -name 'RustDesk-*' -exec rm -rf {} +
   sudo find /home -mindepth 3 -maxdepth 3 -path '/home/*/.config/rustdesk' -execdir rm -rf {} +
   sudo find /home -mindepth 5 -maxdepth 5 -path '/home/*/.local/share/logs/RustDesk' -execdir rm -rf {} +
   }
   ```

2. Stop the rollback timer, remove the units and end the agent (systemd then ends its child processes too):

   ```sh
   {
   sudo systemctl disable --now ostyr-agent-linux-rollback.timer
   sudo systemctl stop ostyr-agent-linux-rollback.service
   sudo systemctl disable ostyr-agent-linux
   sudo rm -f /etc/systemd/system/ostyr-agent-linux.service /etc/systemd/system/ostyr-agent-linux-rollback.service /etc/systemd/system/ostyr-agent-linux-rollback.timer
   sudo systemctl daemon-reload
   sudo systemctl kill --kill-who=main --signal=SIGKILL ostyr-agent-linux
   sleep 10
   sudo systemctl reset-failed ostyr-agent-linux
   }
   ```

   The wait lets systemd record the end of the process: `reset-failed` run earlier finds nothing to reset, and the unit then stays listed as `failed`.

3. Remove the decoy files the installer planted. Each command deletes the file only when its whole content is the fake one the installer writes (compared by SHA-256), so a file of yours at the same path is kept, whatever its size. A file that is not there prints `No such file or directory`:

   ```sh
   {
   sudo test ! -L /root/.aws/credentials && echo 'feef0e341bbc7d7d222c506ac8485748d0006237361852b79f1c361127ab79d4  /root/.aws/credentials' | sudo sha256sum --check --status && sudo rm /root/.aws/credentials
   sudo test ! -L /root/.ssh/id_ed25519_backup && echo '82da9a46aba5aa483278ad7b60b75246fd3729219248f6265fde6db761b284f5  /root/.ssh/id_ed25519_backup' | sudo sha256sum --check --status && sudo rm /root/.ssh/id_ed25519_backup
   sudo test ! -L /root/passwords.kdbx && echo '28e934be151b2c646d55f389f3c794ed4f3b528a61485f3c8298ee216c726498  /root/passwords.kdbx' | sudo sha256sum --check --status && sudo rm /root/passwords.kdbx
   }
   ```

   The agent's own list of its decoys is `exec_probe.decoys` in `/etc/ostyr/linux.yaml` (readable until step 4); a path you added there yourself is your file. The installer creates `/root/.aws` and `/root/.ssh` (mode 0700) when they are absent and records neither, so both stay, `/root/.aws` empty when the decoy was all it held: remove it with `sudo rmdir /root/.aws` only if it is not yours. Then take the options that left these files out of your backups away again: a real file you put at one of these paths later would not be saved.

4. Remove the files. `/var/lib/ostyr-agent` also holds the quarantined files: restore what you want back before. The last line removes what you copied for the install:

   ```sh
   {
   sudo rm -rf /etc/ostyr /var/lib/ostyr-agent /usr/lib/ostyr /usr/local/lib/ostyr /usr/local/bin/ostyr-agent-linux /run/ostyr-agent-install
   sudo rm -rf /root/ostyr-bundle /srv/ostyr-stage /srv/ostyr-fim-stage /srv/ostyr-agent
   }
   ```

Then, only for what applies to this endpoint:

- The host was isolated by the platform: `sudo nft delete table inet ostyr_isolation`.
- `docker-logs.sh` was run: `sudo rm -rf /run/ostyr-docker-logs` (its setting went with `/etc/ostyr`).

Check that nothing is left (the first command prints nothing, the second `0 timers listed.`):

```sh
{
sudo systemctl reset-failed 'ostyr*'
sudo systemctl list-units --all --no-legend 'ostyr*'
sudo systemctl list-timers --all 'ostyr*'
}
```

The first line forgets the failed state of a unit that is gone, for instance a download of Suricata's rules that failed once. If you gave that download a proxy, also remove `/etc/systemd/system/ostyr-suricata-rules-fetch.service.d`.

### The agent of the server itself

Only when `server-agent.sh` was run, and **before** the platform is removed, because the platform must still refuse the old certificate. If you also ran `suricata.sh` or `file-integrity.sh` on the server, run their `--uninstall` first, as above. Run the commands of steps 2 and 3 above on the server, then these. They name each file, because `waf-conncap.nft` in the same directory belongs to the platform and Docker does not start without it:

```sh
{
sudo rm -f /etc/ostyr/agent.key /etc/ostyr/agent.crt /etc/ostyr/platform-ca.pem /etc/ostyr/agent.yaml /etc/ostyr/command-keys.yaml /etc/ostyr/command-keys.issued /etc/ostyr/linux.yaml /etc/ostyr/release-keys.yaml
sudo rm -f /etc/ostyr/policy.yaml /etc/ostyr/policy.yaml.refused /etc/ostyr/policy.yaml.new /etc/ostyr/policy.yaml.prev
sudo find /etc/ostyr -maxdepth 1 -type f -name 'linux.yaml.before-*' -delete
sudo rm -rf /usr/lib/ostyr /usr/local/lib/ostyr /usr/local/bin/ostyr-agent-linux /var/lib/ostyr-agent
sudo rm -rf /run/ostyr-agent-install /run/ostyr-docker-logs /run/ostyr-server-agent
sudo ls /etc/ostyr
}
```

The last command must still show `waf-conncap.nft`. `/var/lib/ostyr-agent` also holds the quarantined files: restore what you want back before.

Then revoke the certificate. This prints the names and serials that were issued; find the one of the server:

```sh
sudo awk '$2 == "default" { print $3, $1 }' /srv/ostyr/deploy/compose/secrets/issued-agents
```

Add the serial, in quotes, to the list of `/srv/ostyr/deploy/compose/config/revoked.yaml`, keeping those already there. The gateway reads the file again by itself.

```yaml
revoked_serials: ["<serial>"]
```

To give the server an agent again, run `server-agent.sh` with `--id` and a new name: a name is issued once.

### The server

Server (stops the containers and deletes their data volumes: alerts, events and accounts are gone). First remove the watch of the platform services, or it reports the services you remove to Discord (the same commands as in `deploy/compose/README.md`; `reset-failed` may answer `not loaded` when the watch had not failed):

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

Then the nightly backup and the feeds. A backup that runs is ended, and its stop command wakes the services it paused:

```sh
{
sudo systemctl disable --now ostyr-backup.timer ostyr-feeds.timer
sudo systemctl stop ostyr-backup.service ostyr-feeds.service
sudo rm -f /etc/systemd/system/ostyr-backup.service /etc/systemd/system/ostyr-backup.timer /etc/systemd/system/ostyr-feeds.service /etc/systemd/system/ostyr-feeds.timer
sudo systemctl daemon-reload
sudo rm -rf /var/lib/ostyr-fetch-feeds
}
```

`/etc/ostyr-backup` (the public half of your key), `/var/lib/ostyr-backup` (the list of the files) and your backups in `/var/backups/ostyr` stay: a new installation goes on with the same key. Remove the first two yourself if you do not come back; keep the backups as long as you may want the data.

Then the stack and the connection cap `install.sh` loaded in front of the WAF; keep the order, because Docker does not start when its drop-in is left and the rule file is gone:

```sh
{
cd /srv/ostyr/deploy/compose
sudo docker compose --profile passkey down -v
sudo docker rmi ostyr-platform:local ostyr-waf:local ostyr-crowdsec:local ostyr-zitadel-init:local
sudo docker image ls --digests --format '{{.Repository}}@{{.Digest}}' 'ghcr.io/sammonsempes/ostyr-*' | xargs -r sudo docker rmi
sudo rm -f /etc/systemd/system/docker.service.d/ostyr-waf-conncap.conf
sudo systemctl daemon-reload
sudo nft delete table inet ostyr_waf_conncap
sudo rm -f /etc/ostyr/waf-conncap.nft
sudo rmdir --ignore-fail-on-non-empty /etc/ostyr /etc/systemd/system/docker.service.d
}
```

The second `rmi` removes the images of Ostyr under their registry names (`ghcr.io/sammonsempes/ostyr-...@sha256:...`), which the first leaves. The images of others that were taken or used by a build (PostgreSQL, ClickHouse, NATS, Zitadel and the base images) and Docker's build cache stay: remove them with `docker image rm` and `docker builder prune` if nothing else on the host uses them.

`secrets/` stays: it holds the CA, the keys, the administrator's user id and `install-done`, so a later `install.sh` on the same checkout reports `already installed` and starts nothing. For a fresh install, remove the stack first (above), then `sudo rm -rf secrets` in `deploy/compose`: the new install creates a new administrator and a new enrolment link. Delete `secrets/` (and the checkout) last. An update left the old version, with a copy of your secrets, and the backup made before it. If you want to keep that backup, copy it to `/root` first, then:

```sh
sudo rm -rf /srv/ostyr.before /srv/ostyr.new /var/lib/ostyr-upgrade
```

If a bundle is still on the server or on an endpoint (`/root/bundle-pc01`, `/root/ostyr-bundle`), delete it with `sudo rm -rf`.

## 7. Retire one machine

The platform stays; one endpoint, here `pc01`, leaves. Do the steps in this order.

1. On the server, put its name in `except` of `machine.down`, in `deploy/compose/config/metric-alerts-rules.yaml` (`except: {host.id: [pc01]}`). The file is read again without a restart. Without that line the machine is told as down once; you then close that alert by hand. After 7 days you can take the name out again.

2. Revoke its certificate. This prints the serial of every certificate issued for the machine:

   ```sh
   cd /srv/ostyr/deploy/compose
   sudo awk '$2 == "default" && $3 == "pc01" { print $1 }' secrets/issued-agents
   ```

   Add each serial, in quotes, to `config/revoked.yaml`, keeping the serials already there:

   ```yaml
   revoked_serials: ["<serial>"]
   ```

   The gateway reads the file again by itself, and then refuses the machine.

3. On the machine, remove the agent: the endpoint steps of section 6.

4. There is no page and no command yet to close its asset: `pc01` stays listed on `/hosts` and `/assets`.

## 8. After a full disk or a power cut

When Discord is set up, `(data-disk): disk nearly full` comes before the disk is full: act then. Free disk space first: while the disk is full, a program cannot start and says `audit I/O failed: No space left on device`, so restart nothing until there is room. On the server, this shows what takes the space, and deletes what Docker left from building. Never delete a volume: your data is there.

```sh
sudo df -h /var/lib/docker/volumes
sudo docker system df
sudo docker image prune -f
sudo docker builder prune -f
```

Once 3 GiB are free, the server starts to store events again by itself, after 3 minutes. The proof is the message `Reception from the watched machines (gateway): works again`, about half an hour later, or `healthy` beside `gateway` in the list below. Signing in can answer an error 500 until the platform is restarted.

A full disk can also stop a database while `docker compose ps` still says `Up (healthy)`: do not trust that list at that moment, and start the three first (a service that runs is left alone). On the server:

```sh
sudo docker start ostyr-postgres-1 ostyr-clickhouse-1 ostyr-nats-1
```

If it answers `endpoint with name ... already exists`, run `sudo systemctl restart docker`, then the line above again. All of Ostyr restarts, in about a minute: never do it during an update, a backup or a restore. Then:

```sh
cd /srv/ostyr/deploy/compose
sudo docker compose restart platform
sudo docker compose --profile passkey up -d
sudo docker compose --profile passkey ps -a
```

On an endpoint, systemd already tries to start the agent again every two seconds, so freeing space is enough:

```sh
df -h /var/lib/ostyr-agent
systemctl is-active ostyr-agent-linux
```

### What is repaired by itself

A power cut or a full disk can leave the last line of an audit log unfinished. On Linux, every program, the agent included, repairs this when it starts:

- The unfinished end is moved to a file beside the log, named `<log>.torn-<number>-<16 characters>`, readable by its owner only. The log then records `audit.torn_tail` with the name of that file.
- When only the line break was missing, the line stays. The break is added and the log records `audit.tail_completed`.

At most 8 such files are kept beside one log. With a ninth cut, the program does not start and says `8 cut ends of the audit log are already kept in <directory>`. Read them, then move them away and start again. On the server:

```sh
sudo install -d -m 0700 /root/ostyr-torn
sudo find /var/lib/docker/volumes -path '*/ostyr_*' -name '*.torn-*' -exec mv -n -t /root/ostyr-torn {} +
```

On an endpoint:

```sh
sudo install -d -m 0700 /root/ostyr-torn
sudo find /var/lib/ostyr-agent -maxdepth 1 -name '*.torn-*' -exec mv -n -t /root/ostyr-torn {} +
```

### A damaged line

A program also refuses to start when a complete line of its log is wrong. It says `line <n>:` followed by another reason, for example `line is not a valid record` or `record hash does not match its content`. Nothing repairs this. Do not edit the log. Keep a copy of it (`sudo cp -p <log> /root/`), then open an issue in the repository you cloned from, with the message only: the log holds names and actions. If you think someone changed the log, report it privately instead, as [SECURITY.md](../SECURITY.md) says.

The logs of the server are listed by:

```sh
sudo find /var/lib/docker/volumes -path '*/ostyr_*' -name '*audit*.log'
```

The log of the agent is in `/var/lib/ostyr-agent`.
