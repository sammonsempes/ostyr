# Site collector service

`ostyr-site-collector <settings.yaml>` receives syslog, NetFlow/IPFIX and SNMP trap datagrams from the local network and hands them to the agent spool as ECS events.

To install it, see [deploy/site/README.md](../deploy/site/README.md), which also installs the Kea lease follower (kind `kea`), OpenCanary (kind `opencanary`) and its reader (kind `canary`).

**Set the clock of each device that sends syslog to UTC.** A line in the older format (RFC 3164) carries no time zone and is read as UTC. A device on local time east of Greenwich, France for example, stamps its lines 1 or 2 hours ahead: they show in `/events` 1 or 2 hours late, at the wrong hour. A line in RFC 5424 format carries its own time zone.

## Settings

The listener settings of the collector, plus three paths read once at start (a change needs a restart: a reload that moves one is refused and audited):

- `audit_file`: the append-only audit file (required).
- `spool_dir`: the collector's own disk buffer (required, owned by the collector user, not writable by group or others).
- `agent_spool_file`: the outbox that the agent drains (optional), `/var/lib/ostyr-site/<instance>/outbox/events` in the shipped install. Its directory must be owned by the user the collector runs as and not writable by group or others. Never run the collector as root or under the agent's user: it parses datagrams from the network.

`kind: snmp_trap` serves SNMP v1 and v2c traps and informs on UDP, under the same admission, rate and per-source limits as syslog. The community string is never stored, logged or forwarded (the varbind `snmpTrapCommunity` shows `[redacted]`). A trap whose rendered record exceeds 4 096 bytes is dropped whole and counted in `dropped_too_long`. The collector never replies, so an inform is not acknowledged: the sender retries it (net-snmp: 5 retries, so up to six events per inform) and logs a delivery failure. Retries share the event labels `snmp_request_id` and `snmp_uptime_ticks` and the source: dedupe informs on (`source.ip`, `snmp_request_id`, `snmp_uptime_ticks`), never on `collector_sequence`. A trap event's `@timestamp` is the forward time.

`tenant` and `kind` are start-only too. Everything else (listen address, limits, declared sources) applies on `SIGHUP` or when the file is replaced.

## Stopping

`SIGTERM` or `SIGINT` stops the service. It finishes the round in flight and any settings reload in flight, then logs one `site collector stopped` line with the counters and exits 0. The wait is bounded by one 200 ms socket read plus one forward pass (at most 16 batches of 1000 records of file input and output); a second interrupt during the stop is logged and ignored, never cuts the round.

Set `TimeoutStopSec=30` in the systemd unit: well above the bound, so systemd never kills a round in flight.

## Loss is never silent

Without `agent_spool_file` the start line is a warning (`forwarding=false`): nothing is forwarded and the spool fills and drops. Once per forward pass (every second) the service logs at `warn`, only when a counter rose:

- `the spool is full: records were dropped` (`low`, `high`): the spool cap dropped records.
- `the spool lost track of segments` (`missing_segments`, `unlink_failures`): a segment file vanished or could not be removed.
- `datagrams and records dropped by admission` (`listen` and `drops` printed as `dropped_rate: N, dropped_table_full: N, dropped_unknown: N, dropped_parse: N, dropped_too_long: N, dropped_undeclared_rate: N, flow_records_over_budget: N`): `dropped_rate` is the per-source or global rate limit, `dropped_table_full` the source table cap, `dropped_unknown` a datagram from an undeclared source while `drop_unknown` is set, `dropped_parse` a malformed or unsupported datagram, `dropped_too_long` an oversized one, `dropped_undeclared_rate` the shared bucket of all undeclared sources, `flow_records_over_budget` the NetFlow records of admitted datagrams dropped by the per-record budget (the datagram itself was admitted).
- `the kernel dropped datagrams of this listener` (`listen`, `lost`): the `drops` column of the listener's own socket row in `/proc/net/udp` or `/proc/net/udp6` (matched by socket inode, so another process's drops are never reported). The `drops` column also counts datagrams the kernel dropped for a bad UDP checksum or a socket filter, not only a full receive buffer. A socket the collector bound itself starts at 0, so drops between the bind and the first pass are named by the first pass; at the stop the collector first reads the datagrams the kernel already queued on the socket (at most 4096 reads, each counted, admitted or dropped by name; a warning says if the cap was reached and how many queued bytes, `pending_bytes`, are lost; if the socket cannot be made non-blocking the drain is skipped with a warning, so the stop stays bounded), then runs one last pass before the `site collector stopped` line, which carries `kernel_total` (the drops named over the process lifetime; `kernel_reporting=false` instead when the count is unavailable). A reload that moves the listen address reads the outgoing socket's final drop count at the swap itself, names it at once under the old address (the same line, with that `listen`), adds it to `kernel_total` and releases the socket. Residuals: datagrams that reach the old socket between that read and its close are never named (the swap window is not microseconds: the old socket stays bound while one `recv_from` and one forward pass are in flight, up to 16 batches of file I/O, measured at several milliseconds; only under a flood at the moment of a reload; measured up to 1 305 drops per rebind at 400 000 datagrams a second, and up to 119 drops plus 224 queued at 85 000 a second per port); datagrams that reach the new address while the bind check holds its probe socket are freed unnamed (measured 1 per move under a flood of the new address); datagrams still queued on the old socket at the swap are lost and logged as a count, `pending_bytes` (the kernel memory charge of the queued datagrams, the `rx_queue` column, not payload bytes; a lower bound, because datagrams queued after the swap-time read fall under the swap-window residual); datagrams that reach the socket after the stop drain ended and before the process exits are never named. Moving back to the previous address while the receive worker still holds the old socket (one `recv_from` of up to 200 ms plus the forward pass in flight, so the window is stretched by that hold, not one read timeout only) is refused and named: a refusal at validation logs `configuration reload refused, old configuration kept ... cannot bind the listening socket` and is audited `denied`; `cannot bind the new listening address` appears only when the bind fails at apply. The next reload or `SIGHUP` binds it. `pending_bytes` in the stop-drain warning is the same `rx_queue` charge. Reading needs `/proc/net`: under `ProcSubset=pid` the start line says `kernel_reporting=false` and a warning names why; the same warning is logged once if reading stops later, and an info line when it returns.

A forward pass follows full batches, up to 16 per second, so it keeps up with the default admission rate. The interval is measured from the end of a pass.

## A damaged spool

The spool is read back with a checksum on every record. When a record is unreadable, the collector sends the sound records before it and then stops sending: it never guesses what the damaged part held. There are two cases, and they are not repaired the same way:

- **False bytes** (the disk reads, but what it holds is wrong: a file changed by hand), or a segment file that vanished while the collector runs. A restart repairs.
- **A sector the disk cannot read** (the disk answers with an input/output error). A restart does not repair: the collector then does not start at all.

While it still runs, both look alike, and new lines are still received and stored, up to the size of the spool:

- `journalctl -u ostyr-site-collector@<instance>`: one warning `damaged frame at sequence N, N records before it are forwarded` (absent when the first record to send is itself the damaged one), then `forward failed kind="spool failure"` every second. Only the warning names the sequence.
- `systemctl --failed`: `ostyr-site-collector-health@<instance>.service` fails once the heartbeat is older than 180 s.

Repair, in every case try this first: `systemctl restart ostyr-site-collector@<instance>`. Do it soon: until then a full spool drops its oldest records.

With false bytes the start cuts the damaged segment at the fault and sending goes on with the next segment. The lines received after the fault in the same segment (1 MiB at most) are lost, and nothing else.

### When the restart does not repair: a sector the disk cannot read

The journal then repeats `ostyr-site-collector: the spool cannot be opened: spool input/output failure: I/O error (os error 5)`. The service is started again and again (`systemctl is-active` prints `activating`), **nothing listens on the collector's port, and every line sent to it is lost until you act**.

1. Stop the service: `sudo systemctl stop ostyr-site-collector@<instance>`
2. Find the file the disk cannot read: `sudo find /var/lib/ostyr-site/<instance>/spool -type f -exec cat {} + > /dev/null`. It prints one line for each such file, for example `cat: /var/lib/ostyr-site/syslog/spool/00000000000000001515.seg: Input/output error`.
3. Put each named segment aside by renaming it: `sudo mv <file>.seg <file>.seg.unreadable`. Do not delete it: deleting frees the bad sector for another file to use. This has been tried for segment files (`*.seg`) only.
4. Start the service: `sudo systemctl start ostyr-site-collector@<instance>`

What is lost: every line of the renamed segment (1 MiB at most for each) that was not sent yet, the sound ones after the bad sector included, and every line sent to the collector while it was not listening. The lines of the other segments are sent. A warning `spool behind the forward cursor, new epoch started` can follow the start; it is expected when the renamed segment was the newest one.

How to see that it works again: `systemctl is-active` prints `active`. Send a line from another machine, `logger --server <collector address> --port 514 --udp "after the repair"` (a syslog collector; use your own port), and look for it in Ostyr. On the collector's host it goes through `/var/lib/ostyr-site/<instance>/outbox/events`, from which the agent takes it.

Then check the disk, and replace it: a disk with an unreadable sector is likely to get more.

## Sender address (`host.ip`)

Every syslog, NetFlow and SNMP trap event carries `host.ip`: a one-element array holding the source address of the datagram as the socket reported it (an IPv4-mapped IPv6 address is written as IPv4 text). A syslog event keeps `host.name` as the claim of the message; the address is the sender. A NetFlow event keeps `source.ip` as the traffic source and names the exporter in `host.ip` (ECS would use `observer.ip`, which the `events` table does not have). A UDP source address can be spoofed by a sender on the same network segment: it is "the datagram's source address", not an authenticated identity.

Upgrade order: upgrade the agent first, then the collectors. A collector upgraded before its agent writes `host.ip`, which an old agent refuses (`field_not_allowed`): every line is counted and lost.

The same order holds for the fields of an SSH login on a syslog line (`event.category`, `type`, `action`, `outcome`, `source`, `user.name`): an agent older than these fields refuses the line, counts it under `shape`, and the login line is lost.

Rollback: before rolling a collector back, let its spool drain (the forward cursor equals the next sequence). A syslog record written by the new version starts with a framed header, which the old version cannot parse; it is counted `skipped_unparsable` and lost. This holds for the receipt-time frame (version 2) as well: a rollback loses the spooled backlog, so let the spool drain first. Deploy agents before collectors: a syslog event now carries `event.ingested`, the time the collector received the datagram (its own clock, never the sender's header time), which an agent older than the contract refuses. Flow and trap events carry no `ingested`.

## Logins of a device without an agent

A NAS, a router or a server without an agent can send its log to the syslog collector. When the line comes from `sshd`, a refused or accepted SSH login becomes a login event: `event.action` (`ssh_login_password`, `ssh_login_key` or `ssh_login_other`), `event.outcome` (`failure` or `success`), the address the login came from in `source.ip`, and the user name for a success only. A refusal never names the user, because that text was typed by the visitor.

Only the lines of OpenSSH (`sshd`) are read. Many routers (OpenWrt with Dropbear) and some NAS write other words: their lines arrive as plain lines and no login is seen. **Check each device once**: type a wrong password, then look in `/events` for `ssh_login_password`, `failure`, with the address of the device.

- **An alert about such a device is a claim, not a proof.** Syslog over UDP has no signature: any machine of the network can send a false line under the address and the name of another one, and a flood of false lines can make real ones be lost. Before you act, look at the log on the device itself. Naming your devices with `--source` when you install the collector keeps the lines sent from other addresses out, not those sent under a forged address.
- **Tell the device by its address** (`host.ip`) when it sends no name (BusyBox) or an odd one. A name with a space, `my nas` for example, shifts the fields of the line: no login is read. Give the device a name of letters, digits and dashes.
- **Set the device to UTC**, as the top of this page explains: else its logins show at the wrong hour.
- **Several wrong passwords in one connection may count as one.** Some systems, Ubuntu among them, send one line, then `message repeated 2 times: [ ... ]`: this second line is read as one login event, not two. Repeats that the device sums up in other words (`last message repeated N times`) are not counted.
- A refusal whose line was cut gives an event without `source.ip`. If the device itself cuts its lines short, the cut does not show, and `source.ip` may then be an address the visitor typed: go by `host.ip`.

## Network canary reader (`ostyr-site-canary`)

`ostyr-site-canary <settings.yaml>` follows the JSON log of the OpenCanary container and writes one event per visitor to its outbox, which the agent of the host sends on. It opens no socket.

Settings, all required: `tenant`, `address` (the IPv4 address the canary answers on, the `destination.ip` of its events), `log_file` (absolute, ends in `/opencanary.log`), `agent_spool_file`, `audit_file`, `state_dir` (owned by the account of the service, closed to everyone else) and `interval_seconds` (1 to 3600). Only `interval_seconds` changes on `SIGHUP`; a reload that moves anything else is refused and audited.

Upgrade the agent before starting the reader. An agent that does not know the canary leaves its lines in the outbox: nothing is lost, but nothing is sent and neither program reports it. If no canary event arrives, check the agent version first, then the size of the outbox file.

- A visitor gives at most two events a minute: one without credentials, one with. `canary_repeats` is the number of lines folded into an event. All SNMP requests count as one visitor, because their source address can be forged.
- At most 15 visitor events a minute are sent, whatever the number of sources.
- A summary event (`collector.canary_summary`) follows each minute in which something was held back: `canary_suppressed` (repeats), `canary_capped` (over the 15), `canary_skipped` (lines that are not a valid OpenCanary line), `canary_oversize` (lines over 262 144 bytes or not UTF-8), `canary_missed` (rotated, replaced or refused log files, in files and bytes).
- User names and passwords typed into the canary are shown as typed. Someone who types a real password there by mistake discloses it to everyone who can read events.
