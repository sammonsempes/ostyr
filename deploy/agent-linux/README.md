# Linux agent: install on a plain host

Two commands: build the stage once, then install it with an enrolment bundle on each endpoint. Tetragon is optional: the agent's own eBPF exec probe produces the process events, and Tetragon adds file integrity (see "File integrity" below).

## 1. Build the stage (on the build host)

    deploy/agent-linux/build.sh /srv/ostyr-stage

The stage holds the agent binary, the kernel object and `SHA256SUMS`. Copy it to the endpoint into a root-owned directory (every ancestor root-owned and not group- or other-writable).

## 2. Install with a bundle (on the endpoint, as root)

The bundle is the directory made by `deploy/compose/issue-agent.sh` on the server (T1053): exactly `agent.crt`, `agent.key` (0600), `platform-ca.pem` and `enrol.yaml`, with its manifest digest, which is the SHA-256 of the output of `sha256sum agent.crt agent.key platform-ca.pem enrol.yaml` run inside the directory.

Move the bundle straight into a root 0700 directory, never `/tmp`:

    tar -C /path/to/bundle -cf - . | ssh host 'sudo install -d -m 0700 /root/ostyr-bundle && sudo tar -C /root/ostyr-bundle -xpf -'

then install:

    sudo /bin/bash -p install.sh /srv/ostyr-stage /root/ostyr-bundle <bundle-sha256>

`install.sh` checks the stage and the bundle (owners, modes, links, the four files `agent.crt agent.key platform-ca.pem enrol.yaml` and an optional fifth `command-keys.yaml` (CP5P2, LA4C0: the three public keys `routine-1` (class `routine`, scope `[ping, collect_status]`), `update-1` (class `sensitive`, `[update]`) and `policy-1` (class `sensitive`, `[change_policy]`), checked as an ASCII allowlist of exactly 19 lines and at most 1024 bytes, each id, class and scope exact, no duplicate public key, `not_before` below `not_after`, inside the manifest digest; the old seven-line routine-only file is refused by name: rerun `init.sh` on the compose host and reissue the bundle), `enrol.yaml` grammar, the certificate identity `urn:ostyr:agent:<tenant>:<agent_id>`, key and certificate match, not expired, one CA certificate, the digest) on a root 0700 copy before it writes anything. Then it writes `/etc/ostyr/agent.yaml`, `command-keys.yaml` (the bundle's file, or `keys: []` from a four-file bundle), `linux.yaml` (exec probe on, plus the journal, package inventory and update sources measured from the host: `journal` when `/usr/bin/journalctl` is executable, `packages` when `/usr/bin/dpkg-query` is, `updates.manager` `apt` when `/usr/bin/apt-get` is, else `dnf` when `/usr/bin/dnf` is, else `none`; fixed paths, never `PATH`; the installer prints `sources: journal=on packages=on updates=apt`, and a rerun measures them again, but what is off in the file stays off: see "What an update keeps"), the credentials, `/var/lib/ostyr-agent` (root 0700), `ostyr-agent-linux.service` and its rollback timer (see "Agent updates" below), replaces the files and starts the service (see the `RefuseManualStop` note below for a running agent). A rerun with the same stage and bundle on an unchanged host changes no file, the agent's binary included; another bundle replaces the four credential and setting files atomically. An invalid bundle changes nothing. The agent counts as started when two readings 3 seconds apart show it active with the same process and no restart in between, within about 30 seconds; otherwise `install.sh` exits 1 with `ostyr-agent-linux did not start`, the files are in place and the same command can be run again.

Check: `systemctl status ostyr-agent-linux`, `journalctl -u ostyr-agent-linux`.

## One run at a time (LA4CU1)

- Every run of `install.sh`, the uninstall included, first takes the lock `/run/ostyr-agent-install/lock`. A second run changes nothing and answers `another install.sh is running: run the same command again later`. The kernel frees the lock when a run ends (after a kill, once the command it was waiting for ends too, usually a few seconds): never remove the lock file. A lock or a directory `/run/ostyr-agent-install` that is not root-only is refused by name.
- The copies of the stage and of the bundle are made in `/run/ostyr-agent-install`. What a killed run left there, `agent.key` included, is removed by the next run, or by a reboot.
- An older `install.sh` made its copies in `/run/ostyr-agent-install.XXXXXX` and `/run/ostyr-bundle-install.XXXXXX` and takes no lock. The installer names such directories in a warning and never removes them, because that older run may still be working. Check in the output of `ps -ef` that no `install.sh` runs, then remove the directories it named or reboot. A bundle copy holds `agent.key`.

## What an update keeps (R01AX7)

A new run of `install.sh` with a bundle writes `/etc/ostyr/linux.yaml` again, and keeps your choices. You read what it did with each of them on the terminal, before the new file is placed.

- **Kept as it is, byte for byte**: the sections the installer does not write (`settings`, `isolation`, `credentials_path`, `metrics`, `osquery`, `clamav`, `suricata`, `docker_logs`, `fim`), the list `exec_probe.decoys`, the line `journal.scope`, and the comments and empty lines at the top, in these sections and behind them (a comment belongs to the section in front of it). A path or a scope that is kept is named: `credentials_path: kept (is /srv/cred)`.
- **Off stays off**: `exec_probe`, `journal` and `packages` with `enabled: false`, or without that line, and `updates` with `manager: none`. One line says it, at each run: `journal: kept off (it was off in linux.yaml; set enabled: true to turn it on)`. With the exec probe off, neither the programs started on the machine nor the decoy files are watched: a warning says so. A section that is not in the file at all is as the machine gives: `journal: on (it was not in linux.yaml)`.
- **Off is off, whoever wrote it**: when `dpkg-query` was missing at the first run, `packages` stays off after it is installed. Turn it on in the file.
- **Not kept, but named**: any other key of the sections the installer writes (`not kept: journal.interval_seconds (was 30)`), the comments there, a path you changed, a section this version does not know (an agent does not start with one). Values of an older installer are named the same way. Your whole file is then kept as `/etc/ostyr/linux.yaml.before-<12 digits of its SHA-256>`, for root only. Write the key again in `linux.yaml` if you want it; the agent applies most of them without a restart, and the next update names it again.
- **Eight copies at most.** When a ninth is needed, the run stops before any change and names the eight: remove those you do not need.
- **Refused**: a form the installer does not read. It says `linux.yaml has a form this installer does not read: line N` and changes nothing. In the sections it writes, each key is on its own line after two spaces, `enabled:` is exactly `true` or `false`, and `manager:` is `apt`, `dnf` or `none`; a comment may follow. `journal: {enabled: false}`, `enabled: False` or `"enabled": false` are refused: they may mean off, and the installer does not guess. In the whole file it also refuses tabs, tags, anchors, block texts (`|`, `>`), several documents, a section written twice, and a quote or a bracket left open. Correct the line, then run the same command again.
- **`--reset-settings`** (before the stage, after `--restart-running`) goes on with a fresh file: `sudo /bin/bash -p install.sh --reset-settings <stage> <bundle> <bundle-sha256>`. **What was off is then as the machine gives**, and the sections of `suricata.sh`, `docker-logs.sh` and `file-integrity.sh` are gone: run these scripts again. Your file is kept as a copy, and what goes is named when the file can be read.
- A `linux.yaml` larger than 64 KiB is refused, and so is a change made to it while the installer runs: `linux.yaml was changed during this run and was kept: run the same command again`.
- **A value the agent refuses is kept too** (`suricata.eve_path: relative`, for example). The running agent goes on with its former settings, but the restart of an update makes it read the file: it then does not start, and `install.sh` ends with `did not come back with the new binary`. `journalctl -u ostyr-agent-linux` names the key (`settings out of range: suricata.eve_path`). Correct it: systemd starts the agent again within seconds.
- An older version of the installer keeps only the decoys, `suricata`, `docker_logs` and `fim`, and turns the rest on again: when you go back to one, take a copy of `linux.yaml` first.

## Agent updates (LA4CU2)

The agent replaces its own binary when it gets a signed update, and keeps the one before as `/usr/local/lib/ostyr/ostyr-agent-linux.previous`. `install.sh` prepares the host for it:

- It creates `/usr/local/bin` and `/usr/local/lib/ostyr` (root 0755) when they are missing. `/usr/local`, `/usr/local/bin`, `/usr/local/lib` and `/usr/local/lib/ostyr` must be real root directories that no group or other user can write, else the installer refuses them by name and changes nothing. **Some Debian hosts have these directories as `root:staff` 2775. Such a host was accepted until now and is refused from this version.** Correct it, then run the same command again:

      chmod g-ws,o-w /usr/local /usr/local/bin /usr/local/lib

- It never creates, replaces or runs the previous binary. An existing one must be a regular root file with one link that only root can write, because systemd runs it as root.
- The agent keeps the state of an update in the directory of its `cursor_file`. The installer and both units use `/var/lib/ostyr-agent/source`, the directory of the `linux.yaml` it writes. When `/etc/ostyr/linux.yaml` already exists and its `cursor_file` is in another directory, or cannot be read as one plain line, the installer refuses it by name and changes nothing, because it could not see a running update. Set `cursor_file: /var/lib/ostyr-agent/source/cursor`, restart the agent (`systemctl kill --kill-who=main --signal=SIGTERM ostyr-agent-linux`; it begins a new state in that directory), then run the same command again.
- With a bundle, it installs `ostyr-agent-linux-rollback.timer`. Once a minute, and at every start of the agent, the previous binary checks whether an update must be undone. With no previous binary, nothing runs.

What to expect after an update:

- A new binary that hangs is undone about one timer period (a minute) after 420 s.
- A new binary that crashes before it counts its own start is undone at the third start. One that crashes after that is undone at the second start.
- An older stage given to `install.sh` puts the older binary back, but the agent remembers the highest version it accepted: it then refuses a signed update to that version or a lower one as `not_newer`. Install the newer stage instead.
- `--restart-running` looks for drop-in files of `ostyr-agent-linux.service` only, not of the rollback units.
- The rollback also works with SELinux enforcing (measured on Rocky 8 and 9). A host installed before this version needs one run of `install.sh` with its bundle to get the new units, because a remote update replaces the binary only. Use the stage of the version the host runs, or a newer one: an older stage puts the older binary back. A host where an update is already stuck refuses the installer: follow "Interrupted update" first.

## Interrupted update

`install.sh` changes nothing while an update is under way:

- `update in progress: run the same command again later`: the agent is installing an update or waiting to confirm it, or the rollback check runs at this moment. Wait a minute and run the same command again. An update is confirmed or undone within about 8 minutes.
- `an update is waiting for its confirmation`: the file `/var/lib/ostyr-agent/source/update/pending` exists and no process holds the lock, for example because the agent is stopped. Start the agent (`systemctl start ostyr-agent-linux`): it confirms the update or undoes it, and the file goes away. Then run the same command again.

If the second message stays after 10 minutes with the agent running, the file may be damaged. The agent then never removes it. `journalctl -b -u ostyr-agent-linux` shows `rollback-check: refused (state_unreadable)` or `update state at start` with `Corrupt`, and the platform gets the event `update_state_corrupt`. To repair it:

1. Compare the running binary with the build you expect:

       sha256sum /proc/$(systemctl show -p MainPID --value ostyr-agent-linux)/exe

   The expected digest is in the `SHA256SUMS` of that build's stage.
2. Remove the file: `rm /var/lib/ostyr-agent/source/update/pending`
3. Run `install.sh` again with the stage you want. When the running binary was not the expected one, add `--restart-running`.

`rollback-check: rollback impossible` in the journal means the update could not be undone (no previous binary, or a changed one): the agent stays on the new binary. Do the same three steps; the file may already be gone.

## During a system update

A system update can restart systemd or its message bus for a moment. `install.sh` then repeats its state reads, `daemon-reload` and `enable`, up to 10 times, 3 seconds apart, 30 seconds at most each. If systemd still does not answer, it exits 1 and says what is done:

- `systemd did not give the state of <unit> (a system update may be running)`: for the agent, nothing was stopped or written.
- `systemd did not accept <command> (a system update may be running): the files are in place`: on a first install the agent is neither enabled nor started; a running agent goes on with its old binary, unless the message adds `the agent is stopped`.

In every case, run the same command again: it repairs both.

## Notes

- `export_path` points at `/var/lib/ostyr-agent/tetragon-absent/tetragon.log`, inside the root-only state directory. Without `file-integrity.sh` that file is never created. The agent starts with one `agent.sensor` `state: stopped` event and one `credentials_off` line; no rule reads them. `max_restarts_per_hour: 0` keeps it from restarting a Tetragon that is not there.
- `/etc/ostyr/shell.yaml` is never written: absent means the remote shell is off.
- The unit runs as root with `Delegate=yes` and none of the sandboxing options (`ProtectSystem`, `PrivateTmp`, `NoNewPrivileges`, ...) because each breaks the eBPF probe, the kill handler, osquery or the IR shell. Residual: the agent is unconfined root by design.
- The unit sets `LimitNOFILE=8192` (systemd's default soft limit of 1 024 is too low for `docker_logs.max_files` near its ceiling of 512, at two or three descriptors per container). A running agent gets the new limit only when it is replaced: `install.sh --restart-running`, a signed stop or a reboot.
- The unit has `RefuseManualStop=yes`: `systemctl stop` and `restart` are refused. On a rerun `install.sh` reads the installed unit's `RefuseManualStop` (`systemctl show`) while the agent runs: `yes` means no `stop` is tried, `no` means it stops the unit and any failure is fatal, anything else (empty, other text, two lines) is fatal before a file is written. With `yes`, the files are staged and the running agent keeps its old binary: the installer prints `ostyr-agent-linux is running with its old binary: rerun with --restart-running, or issue a signed stop` and exits 0.
- `install.sh --restart-running <stage> <bundle> <sha256>` (the flag is the first argument, exact, once, with a bundle; any other spelling or place is a usage refusal before anything is touched) replaces a running agent: after the files are placed and `daemon-reload` ran, it refuses unless the unit reads `Restart=always` with no drop-in, records `MainPID` and `NRestarts`, sends `systemctl kill --kill-who=main --signal=SIGTERM ostyr-agent-linux.service` and waits up to 20 s for `ActiveState=active`, a higher `NRestarts`, a new `MainPID` whose `/proc/<pid>/exe` is exactly `/usr/local/bin/ostyr-agent-linux` (the old process shows ` (deleted)`). The new process must then pass the start check above (two equal readings 3 seconds apart, within about 30 seconds) and the same comparison once more, else it fails with the journal hint. SIGTERM ends the agent with exit 0 and `Restart=always` starts it again with the new binary. Residual (T947D): no `agent.tamper` and no audit line records this end, because the agent spools nothing when no stop marker exists; recording an unauthorised end is T947D. The flag run while a signed `stop` holds the agent inactive restarts it early (`resumed_early`), which is unchanged behaviour. A signed `stop` exits 78 and is not restarted (`RestartPreventExitStatus=78`), a crash still restarts after 2 s.
- A signed command is refused with "command issued before the sequence state was recreated" when its issue time is earlier than the agent's first start plus 31 s while `/var/lib/ostyr-agent/command-state` does not exist (a fresh install, or the file was lost): that is the replay rule of `crates/agent-command` (`check_floor`), not a fault. The platform or the operator must issue the command at least 31 s after the agent's first start (the log line `verifier state absent, commands issued before the floor are refused` marks it) and the first accepted command creates `command-state` with the floor, after which the rule no longer applies; a command signed before the install, or in the first 31 s, is refused without burning its sequence number and is issued again. Measured live (F100B, 2026-12-10, `ubuntu-single`, `channel_server` and `command_tool` on one VM): a `stop` with sequence 1 signed before the install, or at first start plus 10 s, was refused with that text; the same `stop` signed at first start plus 40 s was accepted and wrote `command-state` as `routine 0 sensitive 1 floor <first start + 31>`.
- `/etc/ostyr/command-keys.yaml` (CP5P2): written when absent (the bundle's file, or `keys: []` from a four-file bundle). A five-file bundle also writes `/etc/ostyr/command-keys.issued` (the SHA-256 of the bytes placed, then LF) and replaces an existing keys file only when that file is exactly `keys: []` or its SHA-256 equals the marker; any other file (provisioned or edited by hand, even in the exact bundle shape, and every file when the bundle has four files) is kept with `warning: <path> holds keys this bundle did not issue, it was kept` on stderr. When the installed file already equals the bundle's, the marker is written again if it is missing or differs. For a key rotation or a recovery, see "Three command keys" below. An invalid keys file in the bundle, or a marker that is not a regular root file with one link holding 64 hex digits and LF, is refused by name before anything is written. A four-file bundle gives an agent that refuses every order (`keys: []`).
- `server` in `enrol.yaml` is the relay address the agent dials (the bundle has no `relays` list); on the `e2e-linux` lab the gateway's direct port is loopback-only, so the bundle names the relay port.
- An encrypted `agent.key` is refused (`openssl pkey` runs with `-passin pass:` and never prompts): give the agent an unencrypted key, which stays root 0600.
- A `/etc/ostyr/shell.yaml` from an earlier install is refused by name (remove it, or keep it deliberately by deleting the refusal's cause first); every destination (`/etc/ostyr`, the state directories, the lab unit in any systemd unit search path, asked of `systemctl` on a live install, even a dangling link) is checked before the service is stopped or killed, so a refusal never leaves the agent stopped with a new binary.
- Residual: `agent.key` travels in clear inside the bundle; protect the transfer (ssh) and delete the bundle after the install.
- A tenant or agent id with a `.` is refused (first character alphanumeric, then letters, digits, `_` or `-`, at most 64 bytes).
- An endpoint with the lab unit `ostyr-linux-agent.service` is refused.
- Without bundle arguments, `install.sh <stage>` installs only the binary and the kernel object (the lab profile does that).

## Suricata (R01N, optional)

`sudo deploy/agent-linux/suricata.sh --interface <name>` (root, after `install.sh` with a bundle; `<name>` is `[a-z0-9._-]`, at most 15 bytes, no leading `-`, and must exist in `/sys/class/net`) installs `suricata` with apt when `/usr/bin/suricata` is missing, then:

- edits `/etc/suricata/suricata.yaml` on a temporary copy beside it: the first af-packet `interface`, `default-log-dir: /var/log/suricata/`, and every `eve-log` output reduced to `enabled: yes`, `filetype: regular`, `filename: eve.json`, `filemode: 640` and the `alert` type only (the agent spools alert only). A layout it does not recognise, or a `run-as` setting (the agent refuses an `eve.json` not owned by root), is refused by name before anything is changed. The copy is checked with `suricata -T`, and only then moved over the original, which is kept once as `suricata.yaml.ostyr-orig`; a failed check leaves the original byte for byte. Symbolic links at `suricata.yaml` and `eve.json` are refused;
- on Debian 11 the package looks for its rules in `/etc/suricata/rules`, where `suricata-update` does not write: when `suricata.rules` is not found through `default-rule-path`, that one entry of `rule-files` becomes `/var/lib/suricata/rules/suricata.rules`. `default-rule-path` and every other entry (your `local.rules`) stay. A second `rule-files` list or a relative `default-rule-path` is refused by name, and a list that does not name `suricata.rules` is kept with a warning. A file of `rule-files` that does not exist, alone or among others, makes `suricata -T` refuse the new configuration (measured on 6.0.1, 7.0.3 and 7.0.10);
- has the ET Open rules downloaded only while `/var/lib/suricata/rules/suricata.rules` holds no `msg:"ET ` rule. `suricata.sh` never runs `suricata-update`: it installs the job of "The rules, refreshed every day" with its timer off, leaves it a request and starts it, so the first set goes through the same sandbox and the same checks. When it is refused, the last lines of the job are printed, `suricata.yaml`, the timer and the rules file stay as they were, and the same command can be run again. A run that is killed leaves the job finishing alone: the next run says that the lock is held until then, 15 minutes at most. Without `suricata-update` or `systemctl` and without ET rules, it stops by name; enables and (re)starts `suricata.service` when the file changed, this run fetched new rules, the rules file is newer than the service start, it is not active, or `suricata.yaml` is newer than the service's `ActiveEnterTimestamp` (or that time is unreadable); a second concurrent run is refused by an `flock` on `/run/ostyr-suricata/lock` (a directory created 0700 root, the lock 0600; an existing one with another owner or mode is refused by name); sets an existing `eve.json` to `0640 root:root`;
- appends `suricata: {enabled: true, eve_path: /var/log/suricata/eve.json}` to `/etc/ostyr/linux.yaml` when it has no `suricata` key (plain or quoted); `linux.yaml` and `suricata.yaml` keep their owner and mode; an operator's section is kept as it is (the script prints that it was kept, check its `eve_path`). The agent applies the change by live reload, no restart.

Suricata keeps running as root. A rerun changes nothing. A later `install.sh` with a bundle carries the `suricata` section over byte for byte. The service also restarts when the rules file is newer than `ActiveEnterTimestamp` and than the date of the last good refresh (a restart that failed after a fetch); a daily refresh causes no restart. Debian and Ubuntu only (apt). It does not run on a stock Rocky or RHEL host with the EPEL package: Suricata is in `/usr/sbin` there and runs under its own account, whose `eve.json` the agent refuses; EPEL's own logrotate rule already renames the file. Tests (by hand, as root): `tests/suricata-test.sh` and `tests/suricata-test.sh mutants`.

It also writes into `suricata.yaml` that a rule may not run Lua, nor write a data set, whatever its path (`security.lua.allow-rules`, `datasets.rules.allow-absolute-filenames` and `allow-write`, all `false`). Suricata 6 (Debian 11) does not know the setting of Lua. The daily refresh leaves such a rule out in every version, and also a rule that reads a list (`filemd5`, a data set).

### The rules, refreshed every day (R01AV8A)

`suricata.sh` installs `/usr/local/sbin/ostyr-suricata-rules`, `ostyr-suricata-rules.service`, `ostyr-suricata-rules-fetch.service` (the download alone, as a user without any right, started by the first) and `ostyr-suricata-rules.timer`. Once a day, at a random moment of the first four hours (or at the next start of a machine that was off), the rules are downloaded with `suricata-update`, from the sources configured on the machine: without any, Emerging Threats Open at `https://rules.emergingthreats.net`. By hand: `sudo systemctl start ostyr-suricata-rules.service`, then `journalctl -u ostyr-suricata-rules`.

- **The new rules are taken only if** the download succeeded, at most one rule in ten is left out or not known to your Suricata, `suricata -T` accepts the others, at least one ET rule is on, and at least half as many ET rules are on as before. Suricata then loads them without a restart, and its log must say that it loaded at least half of them. Otherwise the old rules are put back (and loaded again), the service is `failed` with its reason in the journal, and the next day tries again. A run that was cut is repaired by the next one.
- **Every rule is placed as an `alert`**: a `drop` rule of the source, or one that your `drop.conf` made, is written as `alert`, and the journal says how many. You still get its alerts. This Suricata listens and blocks nothing, but a `drop` ends the look at the connection it matches, and one such rule silenced all the others.
- **Rules that are left out**: a rule that is not `alert` or `drop`, is longer than 8000 bytes, holds a character that is not printable ASCII, whose head or brackets are not understood, or that uses `lua`, `luajit`, `luaxform`, `dataset`, `datarep`, `filemd5`, `filesha1`, `filesha256`, `filestore`, `replace`, `bypass` or `config`. The journal gives the count, and the line number and the reason of the first five, never the text. No alert tells it: look with `journalctl -u ostyr-suricata-rules`. A text of a rule that holds such a word after a blank, `(` or `;` and before `:` or `;` is left out too (none in the ET Open sets of December 2026).
- **`suricata.rules` holds only the rules that are on**: those that are switched off are not copied. Your own `pass`, `drop` or `reject` rules, and rules that use a list, go in a second file, named under `rule-files` in `suricata.yaml` and not in `/var/lib/suricata/rules/suricata.rules`. The refresh does not write in that file, but Suricata loads both together: a rule of the source with the same number (`sid`) as one of yours and a higher `rev` replaces it. Give yours numbers from 1000000 to 1999999: the ET Open sets of December 2026 hold none of these. `suricata.yaml` must be readable by every account, as the package installs it.
- **Your settings of `suricata-update`** (`update.yaml`, `disable.conf`, `enable.conf`, `modify.conf`, `drop.conf` in `/etc/suricata`, and the sources you enabled) are used, also when only root can read them. A file that `update.yaml` names elsewhere (`local`, `disable-conf`, ...) is read by the download itself, which has no rights: if it is not there, or not readable by every account, the refresh fails and the journal names it. A certificate authority of your own must be readable by every account too.
- **The date of the last good refresh** is in `/var/lib/ostyr-suricata-rules/updated` (seconds since 1970). It moves only when rules were downloaded and loaded.
- **You switched off more than half on purpose, or accept that more than one rule in ten is left out**: `sudo touch /var/lib/ostyr-suricata-rules/accept-fewer && sudo systemctl start ostyr-suricata-rules.service`. It counts for the next good refresh only. At a first installation, `touch` the file and run `suricata.sh` again.
- **What protects the download**: TLS only. The MD5 beside the archive comes from the same server, and `suricata-update` takes an archive whose MD5 differs. Whoever controls the source chooses the rules, within the list above, and can still hide other alerts, for instance with rules that fill the 15 alerts that Suricata keeps for one packet. On Debian 11 (Suricata 6) such rules can do it without an alert of their own: an up-to-date system is better. `suricata-update` runs in a unit of its own, as a user that systemd makes for the run: it can write in its private `/tmp` and `/var/tmp`, and hand over one file of at most 256 MiB, which is judged line by line once that unit is stopped. The very first download, on a machine without ET rules, is made by the same two units with the same checks; it does not need Suricata to run.
- **Behind a proxy**: `sudo systemctl edit ostyr-suricata-rules-fetch.service`, with `[Service]` and `Environment=https_proxy=http://<proxy>:<port>`.
- **Another timer or cron job that runs `suricata-update`** is named by `suricata.sh` and left alone. Without `suricata-update`, no refresh and no list below are installed; one warning says so.

### Rules that are left out: `SURICATA STREAM` (R01AZ5)

One large upload gave tens of thousands of alerts such as `SURICATA STREAM Packet with invalid ack`, and the real alerts came a quarter of an hour late. These rules describe the state of a connection, not an attack. `suricata.sh` adds one line to `/etc/suricata/disable.conf`, the list of `suricata-update`; your own lines stay. The other rules of the engine (`SURICATA TLS`, `HTTP`, ...) stay on.

- **What is lost**: an attack on the order of the packets, made to hide from the sensor, is no longer named.
- **To have them back**: write `re:msg:"SURICATA STREAM` into `/etc/suricata/enable.conf` and start `ostyr-suricata-rules.service`. That list is applied after ours, and a rerun of `suricata.sh` leaves it alone. Do not delete our line instead: the next run adds it again.
- If your `/etc/suricata/update.yaml` names another file as `disable-conf`, our line is not read: copy it there. `suricata.sh` then prints that `SURICATA STREAM` rules are on.

### Log rotation (R01CL3H)

The package's rule `/etc/logrotate.d/suricata` copies and truncates `eve.json`: the agent loses what was written since its last read, up to 10 seconds of alerts at each rotation, with no count. `suricata.sh` writes a second rule, `/etc/logrotate.d/ostyr-suricata` (root 0644), that renames `eve.json` instead and asks Suricata to open the new file. The package's file is never edited and goes on rotating the other logs.

- **Limits**: weekly, or at the daily logrotate run once `eve.json` is over 100 MB; 14 old files are kept, all but the newest compressed. Over 100 MB a day, 14 files are 14 days, not 14 weeks. This is not a disk cap: within one day the file grows without limit.
- **Your own rule wins**: when `/etc/logrotate.d/suricata` differs from the package's file, or another file of the logrotate configuration names `eve.json`, Ostyr's rule is removed and every run of `suricata.sh` prints a warning. If your rule uses `copytruncate`, alerts are lost. Run `suricata.sh` again after you change such a file: an edit made later is not seen before that.
- **Debian 11 and Ubuntu 22.04**: their logrotate (3.18, 3.19) does not know `ignoreduplicates`: the same warning is printed, the package's rule stays and the loss above remains.
- **Upgrade**: on a host where Suricata was set up before this rule existed, run `suricata.sh --interface <name>` again. It adds the rule and does not restart Suricata; old compressed files are taken over. `install.sh` does not do it.
- **`logrotate.service` is failed** (`systemctl --failed`, `journalctl -u logrotate`) and names the script of `eve.json`: systemd cannot signal `suricata.service`. When the first script (`prerotate`) fails, `eve.json` is not renamed and no alert is lost, and the run fails each day until `systemctl enable --now suricata`. When only the second one (`postrotate`) fails, run `systemctl kill --signal=HUP suricata.service`.
- **Uninstall**: `suricata.sh --uninstall`, below. Do it when you remove Suricata or mask its unit: `apt` leaves the rule in place, and a non-empty `eve.json` can then fail `logrotate.service` each day.

### Remove what the script placed (R01IN5D)

`sudo deploy/agent-linux/suricata.sh --uninstall`

- **Removed**: `/etc/logrotate.d/ostyr-suricata` (the package's rule covers `eve.json` again at the next run), the `suricata` section of `/etc/ostyr/linux.yaml` when it is byte for byte the three lines the script writes (the agent applies it by live reload), the daily refresh (its timer, both services, program and `/var/lib/ostyr-suricata-rules`), our line of `/etc/suricata/disable.conf` (the file too when nothing else is in it), and the temporary files a killed run left.
- **Kept**: the `suricata` package, its rules, its logs, the running service, `suricata.yaml` as it is now and `suricata.yaml.ostyr-orig`. The script prints the command that puts the old configuration back (it drops every change made since) and the one that stops Suricata. A `suricata` section you changed is kept and named. So is a file like `.linux.yaml.backup`, whose name could be a temporary one but is more likely yours.
- **Refused, nothing changed**: a symbolic link, a directory, a file with a second name, of another owner or writable by others at one of these paths; another `suricata.sh`, or a refresh of the rules, that runs.
- `/etc/ostyr/linux.yaml` may be gone already. A run that was cut is finished by the same command. A second run says `nothing to remove` and ends 0. `/run/ostyr-suricata` holds the lock and goes at the next boot.

## Decoy files (R01F3B)

A bundle install plants three decoys, each root:root 0600 with fixed fake content: `/root/.aws/credentials`, `/root/.ssh/id_ed25519_backup` and `/root/passwords.kdbx` (their directories are created 0700 when absent). A decoy is created only when its path is absent; a symlink, a symlinked directory, an existing file that is not an earlier decoy, or a missing or unsafe `/root` is named ("decoy skipped (reason): path") and left untouched, and is not listed. The installer never opens a decoy (it only `stat`s it, then links a new file into place), so a rerun raises no alert and changes nothing. `linux.yaml` lists the decoys it holds under `exec_probe.decoys`; the rule `decoy-file-opened` in the platform's `detection-rules.yaml` raises a high alert on the probe's decoy flag. `install.sh` keeps an operator's `exec_probe.decoys` block. While the exec probe is off it plants no decoy and names none, because nothing watches them.

A decoy is a trap: nothing on the machine needs it, so whoever opens it is looking for passwords. The names are public (they are in this repository): an intruder who knows Ostyr avoids them.

### Leave the decoys out of your backups

A backup of `/root` opens the decoys: up to three high alerts (one for each file), each night for a `tar` that runs each night. A program that reads only new and changed files, such as `restic`, sends them at its first run. An alert does not name the program that opened the file, so no exception for a backup program can be written: the files must stay out of the backup. `install.sh` ends with the list of the decoys in place, also when it is run again. Nothing is lost: their content is fake.

Copy the options for your program and for the way it is started. Leave out only the files that `install.sh` listed: a path it did not list may be a file of yours. Always write the whole path as below: a name alone, such as `credentials`, would also leave your real files of that name out of the backup.

`tar` of `/`, or of `/root` named as `/root`:

    tar --anchored --exclude=/root/.aws/credentials --exclude=/root/.ssh/id_ed25519_backup --exclude=/root/passwords.kdbx -czf /srv/backup.tar.gz /etc /root

`tar`, started from `/` (`-C /`), `/root` named as `root`:

    tar --anchored --exclude=root/.aws/credentials --exclude=root/.ssh/id_ed25519_backup --exclude=root/passwords.kdbx -czf /srv/backup.tar.gz -C / etc root

`tar`, started from `/root` (`-C /root`):

    tar --anchored --exclude=./.aws/credentials --exclude=./.ssh/id_ed25519_backup --exclude=./passwords.kdbx -czf /srv/root.tar.gz -C /root .

`rsync` of `/`, or of `/root` without a slash at the end:

    rsync -a --exclude=/root/.aws/credentials --exclude=/root/.ssh/id_ed25519_backup --exclude=/root/passwords.kdbx /etc /root /srv/backup/

`rsync` of `/root/`, with a slash at the end:

    rsync -a --exclude=/.aws/credentials --exclude=/.ssh/id_ed25519_backup --exclude=/passwords.kdbx /root/ /srv/root/

`restic`, whatever the directory it is started from:

    restic backup --exclude=/root/.aws/credentials --exclude=/root/.ssh/id_ed25519_backup --exclude=/root/passwords.kdbx /etc /root

`borg`, `/root` named as `/root` or, from `/`, as `root`:

    borg create --exclude=pf:/root/.aws/credentials --exclude=pf:/root/.ssh/id_ed25519_backup --exclude=pf:/root/passwords.kdbx /srv/borg::{now} /etc /root

`borg`, started from `/root`:

    cd /root && borg create --exclude=pf:.aws/credentials --exclude=pf:.ssh/id_ed25519_backup --exclude=pf:passwords.kdbx /srv/borg::{now} .

- **Check it once**: run the backup, wait two minutes, and look at `/alerts`: no new `Decoy file opened seen`.
- **`cp -a` has no such option** and opens every file: use `rsync`. An image of the whole disk (a snapshot of the virtual machine, `dd`) opens no file and sends nothing.
- **Anything else that reads every file of `/root` sends the same alerts**: `grep -r`, an antivirus, a container that has `/root` mounted. `ls`, `find` by name, `chown` and `chmod` open nothing.
- **What it costs**: an intruder who can read your backup script learns the names of the decoys.
- **No decoys at all**: under `exec_probe:` in `/etc/ostyr/linux.yaml`, replace the list by the line `  decoys: []` (two spaces first; the agent applies it without a restart, within a minute), then delete the files with the commands of `docs/quickstart.md`, section 6. A later `install.sh` keeps your setting: it puts the files back, but opening them sends nothing, and it does not list them.
- **A decoy of your own**: add its path to that list. The file must belong to root, in directories of root that nobody else can write. Keep our three lines: your list is kept as it is.

Tests: `tests/bundle-test.sh` (`ONLY="decoys:"` runs the decoy checks alone).

## Docker container logs (R01CL5)

`sudo deploy/agent-linux/docker-logs.sh [--containers-dir <abs path>]` (root, after `install.sh` with a bundle) turns the agent's `docker_logs` section on in `/etc/ostyr/linux.yaml` when Docker's `json-file` directory exists (default `/var/lib/docker/containers`; another data root is the flag: an absolute path of `[A-Za-z0-9._/-]`, no `..`, no component starting with `-`). It refuses by name, writing nothing, when the directory is missing. It appends `docker_logs: {enabled: true, containers_dir: <path>}` when the file has no `docker_logs` key (plain or quoted); an operator's section is kept as it is. The agent applies it by live reload, no restart. One `flock` on `/run/ostyr-docker-logs/lock` (0700 root) serialises runs; a rerun changes nothing. It never touches `/etc/docker/daemon.json` and never switches a log driver.

Privacy: once on, the `message` of every container's log is collected as an event. Every run says so. To switch it off set `docker_logs.enabled: false` in `/etc/ostyr/linux.yaml` (applied on SIGHUP or live reload). A later `install.sh` with a bundle carries the `docker_logs` section over byte for byte. Tests (by hand, as root): `tests/docker-logs-test.sh` and `tests/docker-logs-test.sh mutants`.

## File integrity (R01FM2, R01FM3, optional)

On the build host, make the stage: the pinned release of Tetragon (`tetragon.pin`: version, URL, SHA-256, size), about 90 MB, the list of watched files (role `homelab` of `crates/linux-fim/roles/linux.yaml`) and the 16 policies made from it. The second argument is a tarball you already have.

    deploy/agent-linux/file-integrity-stage.sh /srv/ostyr-fim-stage [<tarball>]

Copy the stage and the three files `file-integrity.sh`, `tetragon.pin` and `tetragon.service` to the endpoint, into root-owned directories that nobody else can write (never `/tmp`). Then, as root, after `install.sh` with a bundle:

    sudo /bin/bash -p file-integrity.sh /srv/ostyr-fim-stage
    sudo /bin/bash -p file-integrity.sh --uninstall

- **What it installs**: `tetragon`, `tetra` and the 95 kernel objects under `/usr/local/lib/ostyr/tetragon`, the unit `tetragon.service`, the policies in `/etc/ostyr/tetragon-policies`, the root-only directory of the export file, the list `/etc/ostyr/fim-roles.yaml`, the empty list of planted decoys `/etc/ostyr/fim-planted.tsv`, and the section `fim` in `/etc/ostyr/linux.yaml`. The agent is never stopped or restarted: it applies the section by itself. A `fim` section that you wrote is kept and named. A later `install.sh` keeps the section.
- **What is watched**: `/etc/passwd`, `/etc/shadow`, `/etc/group`, `/etc/sudoers`, `/etc/sudoers.d/`, `/etc/ssh/sshd_config`, `/etc/ssh/sshd_config.d/`, `/root/.ssh/authorized_keys`, `/etc/ld.so.preload`, `/etc/crontab` and `/etc/systemd/system/`. The script succeeds only when Tetragon shows every policy as enabled, which takes 30 to 70 s (it waits 180 s at most).
- **To watch another path**: change the role `homelab` in `crates/linux-fim/roles/linux.yaml`, render the policies again (`ostyr-fim render <list> homelab <empty directory>`, into `deploy/agent-linux/file-integrity/policies/`), commit both, make a new stage and run the script again. A role holds at most 8 files, and 5 kernel selectors for each hook: the list is at both limits, which is why `/etc/cron.d/` is not in it, so a new file takes the place of another one. The path must belong to root, in a directory of root: changes made by another owner are not reported, and a test refuses such a path.
- **When a new policy does not load**, the previous policies are put back and run again, the missing ones are named, and the script ends with status 1. This takes about 4 minutes, and changes are not seen meanwhile. Status 3 means that file monitoring is OFF on this server: Tetragon was stopped, or it runs without any policy because there was no previous one to put back (a first install, or an earlier run killed at the wrong moment).
- **Network**: Tetragon opens no port. It answers on `/run/ostyr-tetragon/tetragon.sock`, which only root can reach. The installer fails when it finds a listening socket.
- **A rerun changes nothing** when the files are the same. Another version or a changed policy replaces the files and restarts Tetragon; so does a damaged file or a run that was interrupted. It does not run at the same time as `install.sh`. Right after an interrupted run the script may answer `another file-integrity.sh is running` for a few seconds: run it again. File changes are not seen for about 40 s, up to 65 s on a server with 16 processors.
- **Refused by name, nothing changed**: a processor other than x86_64, a kernel older than 6.8 or without BTF, kernel lockdown `[confidentiality]`, less than 1 GiB free under `/usr/local` or `/var/lib`, no agent, any other Tetragon (its files, its unit, or a running one under any name) or a drop-in for its unit.
- **When Tetragon does not answer, or listens on the network**, the script stops and disables it, prints its last log lines, and exits with an error: this server then has no file monitoring.
- **Debian 12 (kernel 6.1) is refused.** Proxmox and Debian 13 are accepted but were not measured. Rocky Linux and arm64 were not checked. Lockdown `[integrity]` (Secure Boot) is accepted and printed; no probe was tried under it.
- **A refused server is silent on the platform**: the script exits with an error, but no page says that this server has no file monitoring.
- **Disk**: at most three export files of 50 MB.
- **Memory**: 110 to 190 MB in use, 280 MB at a start, 1280 MB at most (`MemoryMax`). When the limit is reached the kernel kills Tetragon, systemd starts it again, and about 45 s are blind. Until R01FM5B the platform is not told.
- **What a local user can do**: many processes with very long arguments fill Tetragon's memory. With 2 000 of them it kept running, also through a restart, and a file change came 30 s late and without its program. With 3 000 (900 MB of arguments) a restart failed until they ended.
- **Floods**: a normal user cannot fill the export, neither with commands nor with refused calls on a watched path: a call that the kernel refuses to a normal user is not reported (measured: 60 of 60 changes seen during each flood). Root inside a container, and any program allowed to write a watched file, can flood it.
- **Changes without a program**: Tetragon remembers 1 024 processes. After a burst of new processes (measured: 3 000 in 5 s) it forgets older ones, systemd included, until its next restart. Their changes are still reported, without the program, user and container.
- **Not seen**: a change in the first 51 s after a boot, a write by a container that mounts the host's `/etc` under another path, a write through a hard link made earlier (the link itself is reported), a write by root inside a user namespace of its own (`unshare -Ur`, a unit with `PrivateUsers=yes`), and a rename, removal, mode or owner change by a program that is not root but holds the capability `CAP_DAC_OVERRIDE`. All of them need root on the host or control of Docker first.
- **Docker in Docker**: a container that runs its own Docker raises high alerts for the files of its inner containers. Lower that rule with an exception in Git.
- **`--uninstall`** removes everything above, the `fim` section first, then the policies, the list and the export file. It refuses a unit it did not install, and a `fim` section that it did not write (nothing is removed then), and stops while another Tetragon runs. It also removes what an interrupted install left. When `/run/tetragon/cgroup2` cannot be unmounted it stops and says so.

Tests (by hand, as root): `tests/file-integrity-test.sh` and `tests/file-integrity-test.sh mutants`.

## Remote desktop endpoint (RD3B-S4D, optional)

`install.sh [--restart-running] --with-remote-desktop <endpoint binary> <rendezvous host:port> <relay host:port> <hbbs key file> [--keep-peer-id] <stage> <bundle> <sha256>` also installs the patched RustDesk endpoint (bundle form only, never by default); `install.sh --uninstall-remote-desktop` removes it. Without the flag nothing about the endpoint is read or written.

- Inputs: the binary is the pinned build of `deploy/rd-endpoint` (its SHA-256 is compared with the constant in `install.sh`, which `tests/static-test.sh` pins equal to `deploy/rd-endpoint/SHA256SUMS`); each host is `<IPv4>:<port>` or `<DNS name>:<port>`; the key file holds the one 44 character base64 key of the relay's `id_ed25519.pub`. Every input is checked before anything is written. The device needs the runtime libraries `libvpx9 libopus0 libaom3 libyuv0 libxdo3 libpulse0` (the installer installs no package) and no stock `rustdesk` package, unit or drop-in (refused by name).
- It writes `/opt/ostyr/rd-endpoint/rustdesk` (root 0755), root's `/root/.config/rustdesk/RustDesk.toml` (two lines: `id` and a fresh Ed25519 `key_pair`) and `RustDesk2.toml` (relay options, `approve-mode = 'password'`, `verification-method = 'use-temporary-password'`), `/etc/ostyr/rd-peer-id` (root 0644, the peer id for the platform's peer map, printed once) and `ostyr-rd-endpoint.service` (root `--service`; `PrivateTmp=yes`, `ProtectSystem=strict` with `ReadWritePaths=` for root's config and logs, `/home` and `/run/user`).
- The peer id is `o` plus 11 base64url characters of 9 random bytes (about 66 bits). The key pair is made by `/usr/bin/openssl`, kept in shell variables, and never printed or logged. Without `--keep-peer-id` a rerun makes a new id and a new key pair; with it root's `RustDesk.toml` is left byte for byte (it must be a root-owned 0600 regular file with a `key_pair` line). A keep rerun does not revoke the key pair copies that past session users hold in their homes: to rotate, rerun without the flag.
- No listening port is opened (`ss -H -tulpn` lists no rustdesk socket) and no firewall rule changes. The uninstall removes the unit, binary, root's configuration and the peer id file, and never touches `/tmp/RustDesk-*`, `/run/user/*` or a user home.

Tests (by hand, as root): `tests/static-test.sh` (recipe), `tests/bundle-test.sh` (bundle mode: every refusal is a mutant, each refused by name), `tests/rd-endpoint-test.sh [mutants]` (the endpoint step by behaviour in a scratch root, and its key pair mutants), `tests/rd-endpoint-live.sh` with `rd-endpoint-live-device.sh` (live proof on `rustdesk-measure`).

## Release keys

A signed `update` order names a build. Before it fetches that build, the agent checks the build's own signature with the public keys of `/etc/ostyr/release-keys.yaml`. The private key (the seed) stays on the owner's own machine, so whoever holds the platform can order an update but cannot choose what is installed. An agent without a valid file refuses every update as `release_keys_invalid`; everything else works. The file is read again for each update: no restart is needed.

### Make the keys (on the owner's own machine)

`command_tool` is an example program of this repository: `cargo build --locked -p agent-command --example command_tool` makes `target/debug/examples/command_tool`; put its directory on `PATH`. In a new, empty directory of your own (the recipe run again in the same one overwrites `release.seed`, and a lost seed means a new key on every host):

    umask 077
    id=owner-2026
    command_tool keygen >keygen.out
    sed -n 's/^seed //p' keygen.out >release.seed
    public="$(sed -n 's/^public //p' keygen.out)"
    rm keygen.out
    key="$(printf '%s' "$public" | xxd -r -p | base64 -w0)"
    start="$(date +%s)"
    end=$((start + 730 * 86400))
    printf 'keys:\n  - id: %s\n    public_key: %s\n    not_before: %s\n    not_after: %s\n    revoked: false\n' "$id" "$key" "$start" "$end" >release-keys.yaml

Without `xxd`, `printf '%s' "${public^^}" | basenc --base16 -d | base64 -w0` gives the same key. Choose the end date with care: nothing warns before it, and after it the agent refuses every update as `key_not_live`.

Then prove the file, before you copy it anywhere. The third command must print `accepted owner-2026`; the last one prints the digest that `install.sh` asks for:

    digest="$(printf 'test' | sha256sum | cut -d' ' -f1)"
    signature="$(command_tool release-sign release.seed linux 0.0.1 "$digest" 1)"
    command_tool release-verify release-keys.yaml linux 0.0.1 "$digest" 1 "$signature"
    sha256sum release-keys.yaml

### The file

    keys:
      - id: <id>
        public_key: <the 32 bytes in base64, 44 characters>
        not_before: <Unix seconds>
        not_after: <Unix seconds>
        revoked: false

- 1 to 16 keys and at most 16384 bytes, printable ASCII, no comment, no quotes around an id or a key. An id has 1 to 64 letters, digits, `_`, `.` or `-` and does not start with `.` or `-`.
- `install.sh` checks this and the digest, not the rest: a repeated id or key, a weak key, reversed dates or an unknown field pass the installer and make the agent refuse every update. The `release-verify` above finds them.

### Install the file

Carry `release-keys.yaml` and its digest from the owner's machine straight to each endpoint, into a directory that only root can write. Never send them through the compose host or in the enrolment bundle: whoever holds that host must not be able to choose who signs updates. `release.seed` never leaves the owner's machine. Then, as root on the endpoint:

    sudo /bin/bash -p install.sh --release-keys /root/release-keys.yaml --release-keys-digest <sha256 of the file> /srv/ostyr-stage /root/ostyr-bundle <bundle-sha256>

The two options go together, in this order, after `--restart-running` and before `--with-remote-desktop`, and need a bundle. The installer writes the file as root 0600 and prints its SHA-256 and key ids. Without the options it neither reads nor mentions the file, so a missing one is not reported.

### Sign a build

On the owner's machine, for each build (`<sha256>` and `<size>` in bytes are those of the agent binary):

    command_tool release-sign release.seed linux <version> <sha256> <size>

### Change or revoke a key

`install.sh` never replaces a different file: it stops before any change and prints the SHA-256 and the key ids of the one in place. Make the new file on the owner's machine, in a new, empty directory: the recipe run again where the old keys were made overwrites `release.seed`, and a lost seed means a new key on every host. For a new key, run the recipe there with another `id`; for a revocation, copy the old `release-keys.yaml` there, set `revoked: true` on that key and keep the entry. To revoke the only key, make a new key first, in another new, empty directory, and add its entry (the lines after `keys:`) to the file that holds the revoked one: without a second valid key, the proof can never print `accepted`, and the agent refuses every update. Prove the new file as above (`release-sign` takes the path of the seed of a key that stays valid), then on each endpoint review the old file, run `sudo rm /etc/ostyr/release-keys.yaml` and the `install.sh` command with the new file. Between the two, updates are refused. Each host has its own copy: a key stays trusted on every host where this was not done.

## Three command keys (LA4C0)

- A 3-key bundle makes the agent accept signed `update` and `change_policy` orders. An agent older than LA3A refuses a keys file that names `update` or `change_policy` and fails every run before the dial: install a 3-key bundle only with a stage that ships LA3A.
- An agent already enrolled learns the new keys only from a reissued bundle (`issue-agent.sh`, then `install.sh <stage> <bundle> <digest>`). `install.sh` replaces `/etc/ostyr/command-keys.yaml` only when it is `keys: []` or its SHA-256 equals the marker `command-keys.issued`: a keys file edited by hand is kept with a warning, so that agent never learns the new keys (compare the file with the bundle's and replace it by hand). An agent installed with `keys: []` is unaffected.
- A bundle holding the old routine-only file is refused by name: rerun `init.sh` on the compose host (it upgrades the file) and reissue the bundle.
- Key rotation, or recovery after a leaked key: on the compose host remove all four files, `secrets/command_routine_seed`, `secrets/command_update_seed`, `secrets/command_policy_seed` and `secrets/command-keys.yaml` (`init.sh` refuses a partial set), rerun `init.sh`, run `docker compose up -d --force-recreate platform`, issue a new bundle for every agent and run `install.sh` with it. If it warns that the keys file was kept (edited by hand), that agent still trusts the old keys: remove `/etc/ostyr/command-keys.yaml` there and run it again. Then delete every bundle issued before the recovery, on every host: it holds the old keys.
- `install.sh` refuses a bundle whose command keys are older than the installed ones: `command-keys.yaml: the bundle's key <id> (issued <date>) is not newer than the installed one (issued <date>): issue a new bundle`. It then stops no agent and changes no file. A key passes when it is the installed one (same key, same start date) or when it starts later. The rule applies only to an installed file that `install.sh` may replace (see the marker above), and such a file that does not hold one or three well-formed keys is refused by name: remove it and rerun with the bundle issued after the last recovery.
- To go back to older keys on purpose (the platform was restored from a backup, or its clock was set back), run `sudo rm /etc/ostyr/command-keys.yaml` on the endpoint, then `install.sh` again. Do this only when no key has leaked: with no installed file, `install.sh` cannot tell that a bundle is old. One case is the exception: when the leaked keys were issued while the platform's clock was running ahead, the bundle issued after the recovery is itself refused; there, and only there, remove the keys file and then install that recovered bundle, never an older one.
