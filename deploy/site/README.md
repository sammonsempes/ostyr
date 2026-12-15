# Site collector on a Linux site host

Runs `ostyr-site-collector` (syslog, NetFlow/IPFIX, SNMP traps from the LAN) beside the enrolled Linux agent, one systemd unit per listener kind, each as its own unprivileged system account. Needs the agent installed and enrolled first (`deploy/agent-linux`): the collector writes an outbox the agent drains and re-validates line by line, and uses the agent's tenant.

    deploy/site/build.sh /root/site-stage                       (builder host; the stage must not exist)
    sudo deploy/site/install.sh /root/site-stage --kind syslog --listen 192.168.1.10:514 --source 192.168.1.20 [--source ...]
    sudo deploy/site/install.sh /root/site-stage --kind netflow --listen 192.168.1.10:2055 --source 192.168.1.1
    sudo deploy/site/install.sh /root/site-stage --kind snmp_trap --listen 192.168.1.10:162 --source 192.168.1.2

- The instance names are `syslog`, `netflow` and `snmp-trap` (kind `snmp_trap`); the account is `ostyr-site-<instance>`, created with `useradd --system --user-group --no-create-home --shell /usr/sbin/nologin`. An existing account is accepted only if it is a system uid (not 0, unique in `/etc/passwd`), has its own group with no member, is in no other group and has a nologin shell.
- `--listen` is the LAN address, never `0.0.0.0` unless `--any` is given (a warning is printed), never the broadcast or a multicast address. IPv4 only. A privileged port other than the kind's standard one (514 syslog, 162 snmp_trap) is refused, and netflow needs a port of 1024 or above.
- Without `--source` every sender is admitted (within the rate limits); with it, others are dropped and counted (`dropped_unknown`, read in `journalctl -u ostyr-site-collector@<instance>`).
- The tenant is read from `/etc/ostyr/agent.yaml`; there is no tenant argument.
- A rerun with the same arguments changes nothing; with other arguments it is refused (remove `/etc/ostyr-site/<instance>.yaml` deliberately to change them). The settings apply live on `SIGHUP` except `tenant`, `kind` and the paths.
- Health: `ostyr-site-collector-health@<instance>.timer` fails `ostyr-site-collector-health@<instance>.service` (`systemctl --failed`, `journalctl`) when the heartbeat file is older than 180 s, is not a regular file, or the check does not finish in 30 s. It never restarts the collector.
- No drop-in, generator, instance or foreign template unit may exist for the three units in any systemd unit path (the installer refuses it and reads back what systemd loaded).
- `/var/lib/ostyr-site` must be a real directory owned by root, mode 0755.

## Kea lease follower (kind `kea`)

Runs `ostyr-site-kea`, which follows the local Kea's lease file and writes `kea.lease` events to its outbox for the agent. Kea runs on the same host (start it first: its lease directory must exist).

    sudo deploy/site/install.sh /root/site-stage --kind kea [--lease-file /var/lib/kea/kea-leases4.csv] [--lease-file /var/lib/kea/kea-leases6.csv]

- One unit, `ostyr-site-kea.service`, account `ostyr-site-kea`, settings `/etc/ostyr-site/kea.yaml` (tenant from the agent, `interval_seconds: 5`). The unit has no network (`PrivateNetwork=yes`, `RestrictAddressFamilies=AF_UNIX`, `IPAddressDeny=any`), an empty capability set, and writes only its `state` and `outbox` directories. It reads the lease files as an ordinary user: `/var/lib/kea` and its files are world-readable on the Ubuntu package, so no group or ACL is granted.
- `--listen`, `--source` and `--any` are refused. `--lease-file` (1 or 2, default `/var/lib/kea/kea-leases4.csv`) is an absolute path of `[A-Za-z0-9._/-]` with no `.` or `..` component, no trailing slash, and the basename exactly `kea-leases4.csv` or `kea-leases6.csv`; its directory must be a real directory (no symlink in the path), not group- or other-writable, owned by root or a system account, with root-owned, non-writable ancestors.
- No heartbeat file, so no health timer: a stopped follower shows as a failed unit only. A rerun with other arguments is refused, as for the other kinds.
