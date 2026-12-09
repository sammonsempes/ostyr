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

`install.sh` checks the stage and the bundle (owners, modes, links, exactly the four files, `enrol.yaml` grammar, the certificate identity `urn:ostyr:agent:<tenant>:<agent_id>`, key and certificate match, not expired, one CA certificate, the digest) on a root 0700 copy before it writes anything. Then it writes `/etc/ostyr/agent.yaml`, `command-keys.yaml` (`keys: []`), `linux.yaml` (exec probe on), the credentials, `/var/lib/ostyr-agent` (root 0700) and `ostyr-agent-linux.service`, stops the service if it runs, replaces the files and starts it. A rerun with the same bundle changes no file and restarts the service once; another bundle replaces the four credential and setting files atomically. An invalid bundle changes nothing.

Check: `systemctl status ostyr-agent-linux`, `journalctl -u ostyr-agent-linux`.

## Notes

- With no Tetragon, `export_path` points at a file that is never created inside the root-only state directory. The agent starts with one `agent.sensor` `state: stopped` event and one `credentials_off` line; no rule reads them. `max_restarts_per_hour: 0` keeps it from restarting a Tetragon that is not there.
- `/etc/ostyr/shell.yaml` is never written: absent means the remote shell is off.
- The unit runs as root with `Delegate=yes` and none of the sandboxing options (`ProtectSystem`, `PrivateTmp`, `NoNewPrivileges`, ...) because each breaks the eBPF probe, the kill handler, osquery or the IR shell. Residual: the agent is unconfined root by design.
- The unit has `RefuseManualStop=yes`: `systemctl stop` and `restart` are refused, so a rerun of `install.sh` replaces the files but the running agent keeps its old binary until a signed `stop` or a reboot; a signed `stop` exits 78 and is not restarted (`RestartPreventExitStatus=78`), a crash still restarts after 2 s.
- `server` in `enrol.yaml` is the relay address the agent dials (the bundle has no `relays` list); on the `e2e-linux` lab the gateway's direct port is loopback-only, so the bundle names the relay port.
- An encrypted `agent.key` is refused (`openssl pkey` runs with `-passin pass:` and never prompts): give the agent an unencrypted key, which stays root 0600.
- A `/etc/ostyr/shell.yaml` from an earlier install is refused by name (remove it, or keep it deliberately by deleting the refusal's cause first); every destination (`/etc/ostyr`, the state directories, the lab unit in any systemd unit search path, asked of `systemctl` on a live install, even a dangling link) is checked before the service is stopped, so a refusal never leaves the agent stopped with a new binary.
- Residual: `agent.key` travels in clear inside the bundle; protect the transfer (ssh) and delete the bundle after the install.
- A tenant or agent id with a `.` is refused (first character alphanumeric, then letters, digits, `_` or `-`, at most 64 bytes).
- An endpoint with the lab unit `ostyr-linux-agent.service` is refused.
- Without bundle arguments, `install.sh <stage>` installs only the binary and the kernel object (the lab profile does that).

Tests (by hand, as root): `tests/static-test.sh` (recipe), `tests/bundle-test.sh` (bundle mode: every refusal is a mutant, each refused by name).
