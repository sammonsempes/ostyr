# Linux agent: install on a plain host

Two commands: build the stage once, then install it with an enrolment bundle on each endpoint. Tetragon is not needed: the agent's own eBPF exec probe produces the process events.

## 1. Build the stage (on the build host)

    deploy/agent-linux/build.sh /srv/ostyr-stage

The stage holds the agent binary, the kernel object and `SHA256SUMS`. Copy it to the endpoint into a root-owned directory (every ancestor root-owned and not group- or other-writable).

## 2. Install with a bundle (on the endpoint, as root)

The bundle is the directory made by `deploy/compose/issue-agent.sh` on the server (T1053): exactly `agent.crt`, `agent.key` (0600), `platform-ca.pem` and `enrol.yaml`, with its manifest digest, which is the SHA-256 of the output of `sha256sum agent.crt agent.key platform-ca.pem enrol.yaml` run inside the directory.

Move the bundle straight into a root 0700 directory, never `/tmp`:

    tar -C /path/to/bundle -cf - . | ssh host 'sudo install -d -m 0700 /root/ostyr-bundle && sudo tar -C /root/ostyr-bundle -xpf -'

then install:

    sudo /bin/bash -p install.sh /srv/ostyr-stage /root/ostyr-bundle <bundle-sha256>

`install.sh` checks the stage and the bundle (owners, modes, links, the four files `agent.crt agent.key platform-ca.pem enrol.yaml` and an optional fifth `command-keys.yaml` (CP5P2: the routine public key, checked as an ASCII allowlist of exactly seven lines, scope exactly `[ping, collect_status]`, `not_before` below `not_after`, inside the manifest digest), `enrol.yaml` grammar, the certificate identity `urn:ostyr:agent:<tenant>:<agent_id>`, key and certificate match, not expired, one CA certificate, the digest) on a root 0700 copy before it writes anything. Then it writes `/etc/ostyr/agent.yaml`, `command-keys.yaml` (the bundle's file, or `keys: []` from a four-file bundle), `linux.yaml` (exec probe on), the credentials, `/var/lib/ostyr-agent` (root 0700) and `ostyr-agent-linux.service`, replaces the files and starts the service (see the `RefuseManualStop` note below for a running agent). A rerun with the same bundle changes no file; another bundle replaces the four credential and setting files atomically. An invalid bundle changes nothing.

Check: `systemctl status ostyr-agent-linux`, `journalctl -u ostyr-agent-linux`.

## Notes

- With no Tetragon, `export_path` points at a file that is never created inside the root-only state directory. The agent starts with one `agent.sensor` `state: stopped` event and one `credentials_off` line; no rule reads them. `max_restarts_per_hour: 0` keeps it from restarting a Tetragon that is not there.
- `/etc/ostyr/shell.yaml` is never written: absent means the remote shell is off.
- The unit runs as root with `Delegate=yes` and none of the sandboxing options (`ProtectSystem`, `PrivateTmp`, `NoNewPrivileges`, ...) because each breaks the eBPF probe, the kill handler, osquery or the IR shell. Residual: the agent is unconfined root by design.
- The unit has `RefuseManualStop=yes`: `systemctl stop` and `restart` are refused. On a rerun `install.sh` reads the installed unit's `RefuseManualStop` (`systemctl show`) while the agent runs: `yes` means no `stop` is tried, `no` means it stops the unit and any failure is fatal, anything else (empty, other text, two lines) is fatal before a file is written. With `yes`, the files are staged and the running agent keeps its old binary: the installer prints `ostyr-agent-linux is running with its old binary: rerun with --restart-running, or issue a signed stop` and exits 0.
- `install.sh --restart-running <stage> <bundle> <sha256>` (the flag is the first argument, exact, once, with a bundle; any other spelling or place is a usage refusal before anything is touched) replaces a running agent: after the files are placed and `daemon-reload` ran, it refuses unless the unit reads `Restart=always` with no drop-in, records `MainPID` and `NRestarts`, sends `systemctl kill --kill-whom=main --signal=SIGTERM ostyr-agent-linux.service` and waits up to 20 s for `ActiveState=active`, a higher `NRestarts`, a new `MainPID` whose `/proc/<pid>/exe` is exactly `/usr/local/bin/ostyr-agent-linux` (the old process shows ` (deleted)`), else it fails with the journal hint. SIGTERM ends the agent with exit 0 and `Restart=always` starts it again with the new binary. Residual (T947D): no `agent.tamper` and no audit line records this end, because the agent spools nothing when no stop marker exists; recording an unauthorised end is T947D. The flag run while a signed `stop` holds the agent inactive restarts it early (`resumed_early`), which is unchanged behaviour. A signed `stop` exits 78 and is not restarted (`RestartPreventExitStatus=78`), a crash still restarts after 2 s.
- A signed command is refused with "command issued before the sequence state was recreated" when its issue time is earlier than the agent's first start plus 31 s while `/var/lib/ostyr-agent/command-state` does not exist (a fresh install, or the file was lost): that is the replay rule of `crates/agent-command` (`check_floor`), not a fault. The platform or the operator must issue the command at least 31 s after the agent's first start (the log line `verifier state absent, commands issued before the floor are refused` marks it) and the first accepted command creates `command-state` with the floor, after which the rule no longer applies; a command signed before the install, or in the first 31 s, is refused without burning its sequence number and is issued again. Measured live (F100B, 2026-12-10, `ubuntu-single`, `channel_server` and `command_tool` on one VM): a `stop` with sequence 1 signed before the install, or at first start plus 10 s, was refused with that text; the same `stop` signed at first start plus 40 s was accepted and wrote `command-state` as `routine 0 sensitive 1 floor <first start + 31>`.
- `/etc/ostyr/command-keys.yaml` (CP5P2): written when absent (the bundle's file, or `keys: []` from a four-file bundle). A five-file bundle also writes `/etc/ostyr/command-keys.issued` (the SHA-256 of the bytes placed, then LF) and replaces an existing keys file only when that file is exactly `keys: []` or its SHA-256 equals the marker; any other file (provisioned or edited by hand, even in the exact bundle shape, and every file when the bundle has four files) is kept with `warning: <path> holds keys this bundle did not issue, it was kept` on stderr. Key rotation: on the compose host remove `secrets/command_routine_seed` and `secrets/command-keys.yaml`, rerun `init.sh`, restart `platform`, issue new bundles and rerun `install.sh` with each: the bundle-issued file is replaced; a hand-edited one needs `rm` of the file first. An invalid keys file in the bundle, or a marker that is not a regular root file with one link holding 64 hex digits and LF, is refused by name before anything is written. A four-file bundle gives an agent that refuses every order (`keys: []`).
- `server` in `enrol.yaml` is the relay address the agent dials (the bundle has no `relays` list); on the `e2e-linux` lab the gateway's direct port is loopback-only, so the bundle names the relay port.
- An encrypted `agent.key` is refused (`openssl pkey` runs with `-passin pass:` and never prompts): give the agent an unencrypted key, which stays root 0600.
- A `/etc/ostyr/shell.yaml` from an earlier install is refused by name (remove it, or keep it deliberately by deleting the refusal's cause first); every destination (`/etc/ostyr`, the state directories, the lab unit in any systemd unit search path, asked of `systemctl` on a live install, even a dangling link) is checked before the service is stopped or killed, so a refusal never leaves the agent stopped with a new binary.
- Residual: `agent.key` travels in clear inside the bundle; protect the transfer (ssh) and delete the bundle after the install.
- A tenant or agent id with a `.` is refused (first character alphanumeric, then letters, digits, `_` or `-`, at most 64 bytes).
- An endpoint with the lab unit `ostyr-linux-agent.service` is refused.
- Without bundle arguments, `install.sh <stage>` installs only the binary and the kernel object (the lab profile does that).

Tests (by hand, as root): `tests/static-test.sh` (recipe), `tests/bundle-test.sh` (bundle mode: every refusal is a mutant, each refused by name).
