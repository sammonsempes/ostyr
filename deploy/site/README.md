# Site collector on a Linux site host

Runs `ostyr-site-collector` (syslog, NetFlow/IPFIX, SNMP traps from the LAN) beside the enrolled Linux agent, one systemd unit per listener kind. Needs the agent installed and enrolled first (`deploy/agent-linux`): the collector appends to the agent's spool and uses the agent's tenant.

    deploy/site/build.sh /root/site-stage                       (builder host; the stage must not exist)
    sudo deploy/site/install.sh /root/site-stage --kind syslog --listen 192.168.1.10:514 --source 192.168.1.20 [--source ...]
    sudo deploy/site/install.sh /root/site-stage --kind netflow --listen 192.168.1.10:2055 --source 192.168.1.1
    sudo deploy/site/install.sh /root/site-stage --kind snmp_trap --listen 192.168.1.10:162 --source 192.168.1.2

- `--listen` is the LAN address, never `0.0.0.0` unless `--any` is given (a warning is printed). IPv4 only.
- Without `--source` every sender is admitted (within the rate limits); with it, others are dropped and counted (`dropped_unknown`, read in `journalctl -u ostyr-site-collector@<kind>`).
- The tenant is read from `/etc/ostyr/agent.yaml`; there is no tenant argument.
- A rerun with the same arguments changes nothing; with other arguments it is refused (remove `/etc/ostyr-site/<kind>.yaml` deliberately to change them). The settings apply live on `SIGHUP` except `tenant`, `kind` and the paths.
- Health: `ostyr-site-collector-health@<kind>.timer` fails `ostyr-site-collector-health@<kind>.service` (`systemctl --failed`, `journalctl`) when the heartbeat file is older than 180 s. It never restarts the collector.
- No drop-in file may exist for the three units (the installer refuses it).
