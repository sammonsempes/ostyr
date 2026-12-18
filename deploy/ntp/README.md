# Local time server (R03T)

The Ostyr host serves the time to the LAN with the distribution's `chrony`.

## Server

As root on the Ostyr host (Debian or Ubuntu only):

    deploy/ntp/setup.sh 192.168.1.0/24

The argument is the one LAN range allowed to ask for the time: a private or link-local IPv4 range (10/8, 172.16/12, 192.168/16, 169.254/16) or an IPv6 ULA or link-local range (fc00::/7, fe80::/10), in CIDR form. A public range is refused, so the host never becomes an open NTP server.

The script installs `chrony`, writes `/etc/chrony/conf.d/ostyr.conf` (`allow <range>` and `local stratum 10 orphan`, so clients keep a time when the uplink is down), restarts `chrony`, waits up to 120 s for `Leap status : Normal`, and prints `chronyc -n tracking` and `chronyc -n sources`. A rerun rewrites the same file. On Ubuntu the `chrony` package replaces `systemd-timesyncd` on the host. Open UDP 123 from the LAN in the host firewall yourself. With no Internet the pool names do not resolve: the script then warns that the clock is served from the local reference only.

## Clients

- Debian or Ubuntu: in `/etc/systemd/timesyncd.conf.d/ostyr.conf` put `[Time]` and `NTP=<ostyr host address>`, then `systemctl restart systemd-timesyncd`; `timedatectl timesync-status` names the server.
- Windows, elevated: `w32tm /config /manualpeerlist:<ostyr host address> /syncfromflags:manual /update`, then `w32tm /resync`.

## Monitoring (gap)

`crates/app-health` already turns `chronyc -c tracking` into the measures `ntp.offset`, `ntp.stratum` and `ntp.root_dispersion` and an `NtpHealth` verdict, but no agent runs it and `crates/agent-linux/src/metrics.rs` sends no clock metric. So no `metric-alerts` rule can watch this host's clock yet: the agent-side producer of `ntp.*` samples is a 0.3 follow-up. Until then read `chronyc tracking` by hand.

## Checks

`deploy/ntp/tests/static-test.sh` (by hand): CIDR grammar, rendered file, distribution check and a full stubbed run. `SETUP_DIR=<mutated copy>` points it at a mutant.
