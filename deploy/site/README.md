# Site collector on a Linux site host

Runs `ostyr-site-collector` (syslog, NetFlow/IPFIX, SNMP traps from the LAN) beside the enrolled Linux agent, one systemd unit per listener kind, each as its own unprivileged system account. Needs the agent installed and enrolled first (`deploy/agent-linux`): the collector writes an outbox the agent drains and re-validates line by line, and uses the agent's tenant.

The builder host needs `rustup`, the Rust version of the tree with its musl target, and the musl C compiler. In a root shell, from the checkout:

    apt-get install -y build-essential musl-tools
    rustup toolchain install 1.99.1 --profile minimal --component clippy --component rustfmt --component llvm-tools-preview --target x86_64-unknown-linux-musl

The first install of `rustup` is in "Build host" of [the quickstart](../../docs/quickstart.md). Then:

    deploy/site/build.sh /root/site-stage                       (builder host; the stage must not exist)
    sudo deploy/site/install.sh /root/site-stage --kind syslog --listen 192.168.1.10:514 --source 192.168.1.20 [--source ...]
    sudo deploy/site/install.sh /root/site-stage --kind netflow --listen 192.168.1.10:2055 --source 192.168.1.1
    sudo deploy/site/install.sh /root/site-stage --kind snmp_trap --listen 192.168.1.10:162 --source 192.168.1.2

- The instance names are `syslog`, `netflow` and `snmp-trap` (kind `snmp_trap`); the account is `ostyr-site-<instance>`, created with `useradd --system --user-group --no-create-home --shell /usr/sbin/nologin`. An existing account is accepted only if it is a system uid (not 0, unique in `/etc/passwd`), has its own group with no member, is in no other group and has a nologin shell.
- `--listen` is the LAN address, never `0.0.0.0` unless `--any` is given (a warning is printed), never the broadcast or a multicast address. IPv4 only. A privileged port other than the kind's standard one (514 syslog, 162 snmp_trap) is refused, and netflow needs a port of 1024 or above.
- Without `--source` every sender is admitted (within the rate limits); with it, others are dropped and counted (`dropped_unknown`, read in `journalctl -u ostyr-site-collector@<instance>`).
- The tenant is read from `/etc/ostyr/agent.yaml`; there is no tenant argument.
- A rerun with the same arguments changes nothing; with other arguments it is refused (remove `/etc/ostyr-site/<instance>.yaml` deliberately to change them). The settings apply live on `SIGHUP` except `tenant`, `kind` and the paths.
- To update, build a new stage and run the same command for one kind: "Updating" below.
- Health: `ostyr-site-collector-health@<instance>.timer` fails `ostyr-site-collector-health@<instance>.service` (`systemctl --failed`, `journalctl`) when the heartbeat file is older than 180 s, is not a regular file, or the check does not finish in 30 s. It never restarts the collector.
- No drop-in, generator, instance or foreign template unit may exist for the three units in any systemd unit path (the installer refuses it and reads back what systemd loaded).
- `/var/lib/ostyr-site` must be a real directory owned by root, mode 0755.

## Updating

Run the command of the first install again, with the new stage. The installer places the files, restarts what must run them, and ends with 0 only when the service was read as running twice, 10 seconds apart, as the same process.

- What decides is `/etc/ostyr-site/<instance>.applied` (root, 0644): the SHA-256 of the program, of the settings and of the units the service was last restarted with. Absent (an install made before this file existed) or different: one restart. Equal: no restart. So a run that was cut is finished by running the same command again.
- The three listeners share one program and one unit template: a run for `syslog` also restarts `netflow` and `snmp-trap` when they run old files, and prints `restarted: ostyr-site-collector@netflow.service (it shares the program)`. A stopped one stays stopped: `not running, left as it is`.
- When a service does not stay up (another program holds its UDP port, for example), the run ends with 1 and `the files are in place, but <unit> does not stay up: see journalctl -u <unit>`. The other listeners are still updated. Mend the cause and run the same command again.
- What a restart loses: the datagrams that arrive during the second or two it takes, UDP has no second try. Lines already received are in the spool and are sent after the restart, except when a segment of the spool is damaged. With false bytes on a disk that still reads, the restart cuts that segment at the fault, and the lines received after it in the same segment (1 MiB at most) are lost. With a sector the disk cannot read, the collector does not start at all and nothing listens on its port until you act. Both repairs are in "A damaged spool" in `docs/site-collector.md`.
- The health timer of a listener is stopped during its restart and started again at the end, also when the run fails. Only `kill -9` or a power cut leaves it stopped, until the next run or the next boot. After a cut, run the same command again: it also starts the timer of a listener that is stopped meanwhile. When a timer cannot be started, the run ends with 1 and `<timer> could not be started again`; the next run tries again.
- A program or a unit replaced by hand is not seen until the next run of the installer.

## Kea lease follower (kind `kea`)

Runs `ostyr-site-kea`, which follows the local Kea's lease file and writes `kea.lease` events to its outbox for the agent. Kea runs on the same host (start it first: its lease directory must exist).

    sudo deploy/site/install.sh /root/site-stage --kind kea [--lease-file /var/lib/kea/kea-leases4.csv] [--lease-file /var/lib/kea/kea-leases6.csv]

- One unit, `ostyr-site-kea.service`, account `ostyr-site-kea`, settings `/etc/ostyr-site/kea.yaml` (tenant from the agent, `interval_seconds: 5`). The unit has no network (`PrivateNetwork=yes`, `RestrictAddressFamilies=AF_UNIX`, `IPAddressDeny=any`), an empty capability set, and writes only its `state` and `outbox` directories. It reads the lease files as an ordinary user: `/var/lib/kea` and its files are world-readable on the Ubuntu package, so no group or ACL is granted.
- `--listen`, `--source` and `--any` are refused. `--lease-file` (1 or 2, default `/var/lib/kea/kea-leases4.csv`) is an absolute path of `[A-Za-z0-9._/-]` with no `.` or `..` component, no trailing slash, and the basename exactly `kea-leases4.csv` or `kea-leases6.csv`; its directory must be a real directory (no symlink in the path), not group- or other-writable, owned by root or a system account, with root-owned, non-writable ancestors.
- No heartbeat file, so no health timer: a stopped follower shows as a failed unit only. A rerun with other arguments is refused, as for the other kinds.

## OpenCanary network canary (kind `opencanary`)

Runs the pinned OpenCanary image (Thinkst, BSD-3) as the unit `ostyr-site-opencanary.service` on the site host: a decoy SSH, Telnet, HTTP login, RDP, VNC, MySQL, MSSQL, Redis, Git and SNMP on one LAN address. Docker must be installed (`/usr/bin/docker`, root-owned, an ordinary file); the Docker daemon must use its default iptables backend (a daemon with `iptables: false`, the nftables backend, `userns-remap` or rootless mode is refused by name).

    sudo deploy/site/install.sh /root/site-stage --kind opencanary --address 192.168.1.10 --config /etc/ostyr-site-git/opencanary.conf

- `--address` is the LAN IPv4 of this host (not `0.0.0.0`, broadcast or multicast): the container publishes its ports there and only there. `--config` is a Git-held JSON file of services only (`deploy/site/opencanary.example.conf` enables the ten services); the installer reads it once, at most 65 536 bytes of printable ASCII (no tab, no `$`), runs the pinned image to validate it with no network and refuses any key outside the service grammar (`logger`, `ip.ignorelist`, an HTTP or mail alert handler, `https`, `ftp`, `portscan` and the rest are refused by name), then writes the merged result, never your file, as `/etc/ostyr-site/opencanary.conf`. The log is fixed: a rotating file under `/var/lib/ostyr-site/opencanary/log` (10 MiB, 3 backups).
- The kind installs no binary and has its own apply path (no `<instance>.yaml` settings compare); the stage argument is still checked (`SHA256SUMS`, owner, links) because the other kinds need it, and the agent must be installed first.
- The image is pinned by digest in the installer and pulled by it (`docker pull`, the digest read back). The unit never pulls and never uses a tag: updating OpenCanary is a changed constant in Git.
- The container runs as the system account `ostyr-opencanary` (not in group `docker`), with every capability dropped, a read-only root, 256 MiB and 64 processes, no console log, no name resolution (`--dns 192.0.2.1`, never routed), and on a Docker network `ostyr-canary` (bridge `ocbr0`, `172.29.250.0/24`) that has no egress: the unit adds two `iptables` drop rules for new connections coming from that bridge and removes them only after the container is gone (a container that ignores `SIGTERM` is killed by `docker stop` and the rules stay until then).
- A rerun with the same arguments and file changes nothing and restarts nothing. A rerun with a changed `--config` is the apply: the candidate is validated first (an invalid file is refused and the running container is untouched); a changed service set rewrites the unit, a services-only change rewrites the config, and both restart the unit, and the run ends with 0 only when it stays up. Hits during the restart (about 5 s measured) are lost. A changed `--address` is refused: remove `/etc/ostyr-site/opencanary.address` deliberately.
- `http.log_redirect_request` is `true` in the example: without it OpenCanary writes no line for a request of `/`, the first thing a scanner asks for. Keep it in your own file.
- Every local account of the site host can read the passwords typed into the decoy (`opencanary.log` is mode 0644 under directories of mode 0755): nobody types a real password there.
- A port already bound on `--address` or on every address (an SSH daemon on port 22, for example) is refused by name: move that service or give the decoy another port in the config.

## Network canary reader (kind `canary`)

Runs `ostyr-site-canary` as the unit `ostyr-site-canary.service`: it follows the log of the OpenCanary container and writes one event per visitor to its outbox, which the agent of the host sends on. What the events hold is in `docs/site-collector.md`. Install in this order:

1. the Linux agent, in a version that knows the canary (an older one leaves the events in the outbox and says nothing);
2. `--kind opencanary` (above);
3. the reader:

       sudo deploy/site/install.sh /root/site-stage --kind canary

- It takes no other argument. The address in the events is the one of `/etc/ostyr-site/opencanary.address`, written by `--kind opencanary`; the tenant is the agent's. The account is `ostyr-site-canary`, the settings are `/etc/ostyr-site/canary.yaml`.
- The unit has no network and no capability, sees the log directory read-only, and writes only `/var/lib/ostyr-site/canary/state` and `/var/lib/ostyr-site/canary/outbox`. `/`, `/var` and `/var/lib` must be readable by every account (mode 0755, the default), otherwise the reader would not start: the installer names the directory.
- A rerun changes nothing and does not restart the service. A run that changes the binary, the settings or the unit restarts it ("Updating" above); it goes on where it stopped.
- To change the address: remove `/etc/ostyr-site/opencanary.address` and run `--kind opencanary` with the new one, then remove `/etc/ostyr-site/canary.yaml` and run `--kind canary`. Until then the rerun is refused and names both files.
- Only `interval_seconds` (1 to 3600) can be edited in `/etc/ostyr-site/canary.yaml`; `systemctl kill -s HUP ostyr-site-canary` applies it. The installer writes 5 and refuses a rerun over another value.
- There is no health timer: a stopped reader shows as a failed unit only. Three problems leave the unit running and are written only in `journalctl -u ostyr-site-canary`:

| Message | Meaning | What to do |
| --- | --- | --- |
| `the canary cursor cannot be written, nothing more is read until it is` | The place in the log cannot be saved in `/var/lib/ostyr-site/canary/state`, so no new visit is reported. | Free space or inodes on `/var/lib`, then check that the directory belongs to `ostyr-site-canary`. The reader tries again by itself. |
| `the outbox is full, the canary reader is paused and nothing is dropped` | The agent does not take the events from `/var/lib/ostyr-site/canary/outbox`. | Check that `ostyr-agent-linux` runs and knows the canary. The reader resumes by itself; OpenCanary keeps at most 40 MiB of log meanwhile. |
| `the canary log does not exist yet, the reader waits for it` | OpenCanary has written nothing since the reader started. | Check `systemctl status ostyr-site-opencanary`. The message is normal for a few seconds after the first install. |

The decoy's account `ostyr-opencanary` owns the log directory, so a taken-over decoy can close it to the reader. A running reader then logs `a successor eve.json is refused, the held file keeps draining` (its wording for the canary log), a reader started afterwards logs `the canary log cannot be read`, and a rerun of `--kind canary` refuses the directory by name. `--kind opencanary` does not repair it: put back the mode it creates, `chmod 0755 /var/lib/ostyr-site/opencanary/log` (owner `ostyr-opencanary`), and the reader goes on by itself. Then find out who changed it: only that account and root can.
