# Site collector service

`ostyr-site-collector <settings.yaml>` receives syslog and NetFlow/IPFIX datagrams (SNMP traps are not served yet, T924) from the local network and hands them to the agent spool as ECS events.

## Settings

The listener settings of the collector, plus three paths read once at start (a change needs a restart: a reload that moves one is refused and audited):

- `audit_file`: the append-only audit file (required).
- `spool_dir`: the collector's own disk buffer (required, owned by the collector user, not writable by group or others).
- `agent_spool_file`: the agent's spool file (optional). Its directory must be owned by the user the collector runs as and not writable by group or others; run the collector under the agent's user.

`tenant` and `kind` are start-only too. Everything else (listen address, limits, declared sources) applies on `SIGHUP` or when the file is replaced.

## Stopping

`SIGTERM` or `SIGINT` stops the service. It finishes the round in flight and any settings reload in flight, then logs one `site collector stopped` line with the counters and exits 0. The wait is bounded by one 200 ms socket read plus one forward pass (at most 16 batches of 1000 records of file input and output); a second interrupt during the stop is logged and ignored, never cuts the round.

Set `TimeoutStopSec=30` in the systemd unit: well above the bound, so systemd never kills a round in flight.

## Loss is never silent

Without `agent_spool_file` the start line is a warning (`forwarding=false`): nothing is forwarded and the spool fills and drops. Every second the service logs at `warn` the records the spool cap dropped (`the spool is full`, `low`, `high`) and the datagrams the kernel dropped for a full UDP receive buffer (`lost`, a host-wide counter of `/proc/net/snmp`). A forward pass follows full batches, up to 16 per second, so it keeps up with the default admission rate.
