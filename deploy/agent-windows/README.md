# Windows agent: install on a plain host

Four steps: take the stage from the server or build it on a Linux build host, issue an enrolment bundle on the platform host, install on the endpoint with `install.ps1`, and remove it again with `install.ps1 -Uninstall`. The agent is not signed: the digests below are the only proof of what runs.

## 1. Build the stage (Linux build host)

On a server that takes the published images the stage is there already: go to section 2. Build it only for a platform built from source, for a commit of your own, and for an update ordered from the page.

The build host needs `jq`, the MinGW compiler, `rustup` and the Windows target. In a root shell, from the checkout:

    apt-get install -y build-essential jq gcc-mingw-w64-x86-64
    rustup toolchain install 1.99.1 --profile minimal --component clippy --component rustfmt --component llvm-tools-preview --target x86_64-pc-windows-gnu

The first install of `rustup` is in "Build host" of [the quickstart](../../docs/quickstart.md). Then:

    deploy/agent-windows/build.sh /srv/ostyr-win-stage

It prints one line on stdout, the `-StageDigest` (SHA-256 of `SHA256SUMS`). The stage holds `ostyr-agent-windows.exe` and `SHA256SUMS`. The exe is built with `-Cstrip=symbols`: an unstripped `x86_64-pc-windows-gnu` build is 73 MB, over the 64 MiB the installer reads.

## 2. The enrolment bundle

On the server, for tenant `default` and agent `pc02` (letters, digits, `_` and `-`, never a `.`), with the IPv4 address at which the PC reaches the server:

    cd /srv/ostyr/deploy/compose
    sudo ./issue-agent.sh default pc02 /root/bundle-pc02 <server-ip>

The line `manifest_digest` that it prints is the `-BundleDigest` of section 3.

Made on the platform host by `deploy/compose/issue-agent.sh`: five files, `agent.crt`, `agent.key`, `platform-ca.pem`, `enrol.yaml` and `command-keys.yaml`, with the manifest digest it prints (`-BundleDigest`, computed over the files in that order). A bundle of the first four files alone is still accepted: that agent is installed with `keys: []` and refuses every order.

`command-keys.yaml` holds the platform's command public keys, each limited to its own actions, in this order: three keys (19 lines), or the same three and three more (37 lines). Any other number of keys is refused; a file with the routine key only is refused by name: rerun `init.sh` on the platform host and reissue the bundle.

| Key | Class | Actions |
| --- | --- | --- |
| `routine-1` | routine | `ping`, `collect_status` |
| `update-1` | sensitive | `update` |
| `policy-1` | sensitive | `change_policy` |
| `scan-1` | sensitive | `av_scan` |
| `deploy-1` | sensitive | `deploy_package` |
| `shell-1` | sensitive | `open_shell` |

**The agent first, then the keys**: use a stage built from the same release as the platform. An agent that does not know one of the actions refuses the whole file and sends nothing, while its service still shows `Running`; the install then ends with exit code 1 and says so (section 3).

### An agent that is already installed

An installed agent gets new command keys without `-Uninstall`: after a key recovery on the platform host, after a rerun of `init.sh` that made new keys, or when it was installed with `keys: []`. Issue a new bundle for the same tenant and agent id on the platform host, copy it with this `install.ps1` into the closed directory of section 3, then, elevated:

    C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "C:\Program Files\ostyr-install\install.ps1" -ReplaceKeys -Enrol "C:\Program Files\ostyr-install\bundle" -BundleDigest <64 hex>

It takes no other argument. The audit files, `executed.log`, `command.state` and `update\highest` stay, and the service is not restarted. Only `command-keys.yaml` changes: the certificate and the private key of the bundle are not installed. Delete the bundle afterwards, and revoke its serial if it was lost.

**Update the program first, then the keys.** The agent writes in `channel-audit.log` which key file it took or refused, and the script waits for that line, up to two minutes. An older program does not write it: the script then puts the old file back. It does the same when the program is too old for a file of six keys: the PC sends nothing during those two minutes, keeps its events and sends them afterwards.

| It says | Exit | What holds |
| --- | --- | --- |
| `the agent took the new keys`, or `already in place: the agent took them` | 0 | the new keys are obeyed; orders of the replaced keys are refused. It does not say that the PC is connected: send a `ping` |
| `the agent refused the new keys` | 1 | the old keys are in place again and are **still obeyed**. The reason is in `channel-audit.log`; issue a new bundle |
| `no proof that the agent took the new keys` | 1 | the old keys are in place again and are **still obeyed**, a leaked one too. Update the program, or look in `agent.log`, then run the command again |
| `in place, but the agent has not said that it uses them` | 1 | nothing changed: restart the service `OstyrAgent`, then run the same command again |
| `the NEW file is still in place` | 1 | the new file could not be taken back: run the same command again |
| `nothing was changed` | 1 | the line names the reason: the bundle of another agent, a key older than the installed one, fewer keys than the installed file, a stopped service, an update that waits for its confirmation, a file edited by hand, another run |

**If the window was closed or the PC lost power on the way**, run the same command again: it ends the first run, and it knows from the agent's record which of the two files is good. If it names a damaged copy `command-keys.previous`, it prints the one command that deletes it.

Each key of the bundle must be the installed one or a newer one, so an old bundle cannot bring a replaced key back. A key that the installed file does not hold is compared with nothing. A bundle with fewer keys than the installed file is refused, because it would take keys away: the way back to three keys is `-Uninstall` and an install. A key dated in the future is also undone only that way. Only an elevated administrator can run the command or write the file. The agent checks the access list of the file, not who made it: the bundle digest is what proves the keys, so take it from the platform host, not from the bundle's directory.

Adding, changing or revoking release keys (section 4) still needs `-Uninstall`, then an install. `-Uninstall` deletes the audit files, `executed.log`, `command.state` and `update\highest`: save the audit files first. After it nothing is left to compare, and an install takes any bundle: after a key recovery on the platform host, delete every bundle issued before it, on every host.

## 3. Install (on the endpoint, elevated)

**First look at Smart App Control**, before you copy anything. In an elevated PowerShell on the PC:

    (Get-MpComputerStatus).SmartAppControlState

- If it says `On`, stop: Windows then blocks programs without a signature, and the agent has none. The installation fails, or the agent stops at a later start.
  It does not happen every time: a PC can also accept the agent. Count on neither.
- `Eval`: Windows may switch it to `On` by itself; the agent can then stop, and the platform sees a silent PC.
  The agent installed and ran under `Eval` twice: go on.
- `Off`: go on.

If Windows or Defender refuses a file, stop. Never switch a protection off and never add an exclusion.

**Then make a closed directory.** In the same window, make a new closed directory under `C:\Program Files`, where a standard user can create, change or delete nothing, before any file is copied. Never use a directory at the root of `C:\`: a standard user can replace it between two of these lines.

    mkdir "C:\Program Files\ostyr-install" -ErrorAction Stop
    icacls "C:\Program Files\ostyr-install" /setowner "*S-1-5-32-544"
    icacls "C:\Program Files\ostyr-install" /inheritance:r /grant "*S-1-5-18:(OI)(CI)F" /grant "*S-1-5-32-544:(OI)(CI)F"
    Get-ChildItem -Force "C:\Program Files\ostyr-install"

Type them one by one. If `mkdir` says that the directory exists and you did not make it with these lines, or if the last line prints anything, stop: copy and run nothing there, choose another new name under `C:\Program Files` and use it in every command of this guide. For `-ReplaceKeys` and `-Uninstall`, use this directory again. For another installation it is not empty: make a new one, under another name. The script refuses to run from any other place, naming the first offender.

**The server needs an SSH server** that the PC can log into, with an account of its own.

**On the server**, with your ordinary account, put the files of the PC in a directory that only you can read:

    cd /srv/ostyr &&
    head -n 2 deploy/compose/images.digests | cmp - /srv/ostyr-windows/RELEASE &&
    sudo true &&
    (umask 077 && mkdir ~/ostyr-pc02 ~/ostyr-pc02/bundle) &&
    cp -r /srv/ostyr-windows/stage deploy/agent-windows/install.ps1 ~/ostyr-pc02/ &&
    sudo tar -C /root/bundle-pc02 -cf - . | tar -C ~/ostyr-pc02/bundle -xf - &&
    sha256sum </srv/ostyr-windows/stage/SHA256SUMS &&
    sha256sum <deploy/agent-windows/install.ps1 &&
    ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub

The first line of 64 characters is the `-StageDigest`, the second is the digest of `install.ps1`, the last line is the server's own key. Of each digest, take only the 64 characters, not the ` -` after them. If `cmp` prints a line, nothing was copied: run `sudo ./take-images.sh` in `deploy/compose` and do what its last lines say. If `mkdir` says that the directory exists: `rm -rf ~/ostyr-pc02`, then this block again.

Only for a stage that you built (section 1): never run `take-images.sh` for it. Leave out the `cmp` line, and put `/srv/ostyr-win-stage` in the block this way: `cp deploy/agent-windows/install.ps1 ~/ostyr-pc02/ && mkdir ~/ostyr-pc02/stage && sudo tar -C /srv/ostyr-win-stage -cf - . | tar -C ~/ostyr-pc02/stage -xf - &&` in place of the `cp` line. Leave out the line `sha256sum </srv/ostyr-windows/...` too: the `-StageDigest` is the line that `build.sh` printed.

**On the PC**, in the same elevated window, with your account and the address of the server:

    C:\Windows\System32\OpenSSH\scp.exe -r "<account>@<server-ip>:ostyr-pc02/*" "C:\Program Files\ostyr-install"

The first time it shows the server's key: answer `yes` only if it is the one that the server printed. Then, before anything of this directory runs, with the second line of the server:

    (Get-FileHash -Algorithm SHA256 "C:\Program Files\ostyr-install\install.ps1").Hash -eq "<second line>"

It must print `True`. Otherwise stop: run nothing from this directory. The script checks the other files, so it must be checked first. Then install:

    C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "C:\Program Files\ostyr-install\install.ps1" -Stage "C:\Program Files\ostyr-install\stage" -Enrol "C:\Program Files\ostyr-install\bundle" -BundleDigest <64 hex> -StageDigest <64 hex>

To let the agent accept signed updates, add `-ReleaseKeys <file> -ReleaseKeysDigest <64 hex>` (section 4).

If it stops with `C:\ProgramData is encrypted`: on the PC itself (not over ssh), in an administrator window, run `C:\Windows\System32\cipher.exe /d C:\ProgramData`, then the installation command again.

When it ended well, delete the private key of the agent where it is no longer needed. On the server `rm -rf ~/ostyr-pc02`, then `sudo rm -rf /root/bundle-pc02`. On the PC:

    Remove-Item -Recurse "C:\Program Files\ostyr-install\bundle"

The PC starts every connection: nothing listens on it. After some minutes it is on the page `/workstations`.

**What the digests prove.** The digest of `install.ps1`, compared by you, then the two that it checks itself, prove that the PC got the files of the server. Whoever holds the server chooses what runs as SYSTEM on your PC, at each installation by hand; the updates ordered from the page stay protected by your release keys. The release notes give the `StageDigest` of the version: compare, from another machine. To keep the two apart, build the stage and take `install.ps1` on a machine of your own.

What it does, in order, nothing written before the checks pass:

1. Fixes `PATH`, `PSModulePath` and the location, refuses a non-elevated run, and checks the arguments: a name or a value the script does not know is refused before anything else (it is not printed back), both digests are 64 lowercase hex, both paths are local absolute paths in normal form (no `..`, no `:` stream, no trailing dot or space). `-ReleaseKeys` and `-ReleaseKeysDigest` go together: one alone, or an empty one, is refused.
2. Refuses to run unless its own file, directory and every ancestor are owned by and writable by SYSTEM, Administrators (and TrustedInstaller) only. The file and its directory are no reparse point, and no ancestor is a link, a junction or a mounted volume (access lists are read through them).
3. Refuses a rerun: when the `OstyrAgent` service, `C:\Program Files\Ostyr` or `C:\ProgramData\Ostyr` already exists (a standard user can pre-create the last one: ProgramData lets Users make folders) it stops with a named line before anything is read or written. Recovery is `-Uninstall`.
4. Reads the stage once (exactly `ostyr-agent-windows.exe` and `SHA256SUMS`, no reparse point, at most 64 MiB), checks `SHA256SUMS` against `-StageDigest` and its one line by an anchored expression, and reads the bundle once (exactly its four files, or five with `command-keys.yaml`). The bundle manifest digest is recomputed from the same bytes it later writes and compared with `-BundleDigest`; `enrol.yaml` is at most 1024 bytes of printable ASCII and LF, 4 lines, `server` an IPv4:port, `server_name` a DNS name, `tenant` and `agent_id` the gateway grammar (no `.`; `all` and `platform` refused). `command-keys.yaml` is at most 2048 bytes of `a-z0-9_ :,[]-` and LF, exactly the 19 or 37 lines of section 2: the three or six keys in order, each with its class, 64 hex digits, `not_before` below `not_after` and its exact actions, no public key twice. With `-ReleaseKeys`, reads that file last, once: a regular file of at most 16384 bytes, no reparse point, that only SYSTEM, Administrators and TrustedInstaller can write, in a directory for which the same holds, below ancestors they alone can change; its SHA-256 must be `-ReleaseKeysDigest`.
5. Copies both stage files, and the release keys it read, into a directory it creates with the protected descriptor `O:BAG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)`, hashes the copies, and runs the copy of the exe with `install` (the binary makes the protected directories and registers the service), or with `install --release-keys <the copy>`: the exe then checks the keys before it creates anything and writes `release-keys.yaml`. The `sha256` line it prints must equal the listed digest; the installed `release-keys.yaml` is read back and its SHA-256 printed.
6. Reads back the data, state and spool directories (owner and access list equal the installer's descriptor, no reparse point) and creates `agent.key`, `agent.crt`, `platform-ca.pem`, `agent.yaml`, `settings.yaml` (`audit_file: audit-log`) and `command-keys.yaml` (the checked bytes of the bundle, or `keys: []` for a four-file bundle) in `C:\ProgramData\Ostyr\state`. Each file is created empty by one `CreateNew` call carrying the descriptor `O:BAG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)` (owner Administrators, SYSTEM and Administrators only, never readable by Users), its descriptor is read back from the open handle, and only then are the bytes written through that handle.
7. Starts the service with `C:\Windows\System32\sc.exe start` and polls `Get-Service` up to 30 times, one second apart, until `Running` (or `Stopped`, a named failure). Then asks the agent for up to ten seconds whether it took its command keys (see "Whether the keys were accepted").
8. Removes its staging copy always, and every file it placed after any failure.
9. When all of the above succeeded, gives the event log `Microsoft-Windows-Windows Defender/Operational` a maximum size of 64 MiB with `C:\Windows\System32\wevtutil.exe` and reads it back (see "The size of the Defender event log").

A failure after the service was registered leaves the service registered with no key (the placed files are removed): a service that fails at start is restarted by Windows every 60 s until `-Uninstall`, which is the recovery. It can also leave `release-keys.yaml` (public keys, SYSTEM and Administrators only), which the exe wrote: `-Uninstall` removes it. A rerun is always refused (the binary itself answers `AlreadyInstalled` for a present program or service, so the script refuses first, naming the case): another version comes by an order from the page or by "Replace an older agent" below, new command keys are `-ReplaceKeys` (section 2).

### Replace an older agent

An agent of 0.1.1 or later that holds your release keys takes an update ordered from the page. **An agent of 0.1.0 does not** (`fetch_failed`): replace it on the PC, once. A PC may keep its older agent after a server update; update the agent before giving it new keys.

1. Restart the PC before you replace the agent of 0.1.0: a program that holds its file open stops the removal half way.
2. Issue a new bundle under the **same name** (section 2), then follow section 3 to the line that must print `True`, and stop there. If you want ordered updates, make the release keys now and carry them to the same directory (section 4): they cannot be added later without the same removal. The PC is without an agent only during the next two steps.
3. Save the audit files, then remove the old agent with the new `install.ps1`. **What was not sent yet is lost.**

       Copy-Item "C:\ProgramData\Ostyr\state\*audit*" "C:\Program Files\ostyr-install"
       C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "C:\Program Files\ostyr-install\install.ps1" -Uninstall

4. Install with the line of section 3, or the one of section 4 with the release keys.
5. If the first installation used `C:\ostyr-install`, it holds the old private key. Delete it only if you closed it then with `icacls`: a user of the PC can turn the deletion of an open folder against other files.

What you see then: the new agent reads the logs of Windows from their start, so the events of these logs are stored twice and old alerts fire again, with a message on the phone for each new one. The orders read `outcome_unknown` for some minutes.

A power cut in the middle of an installation: run `-Uninstall`, then install again.

### Restarts after a failure

The binary registers the recovery actions with the service and reads them back; the script never sets them. `sc.exe qfailure OstyrAgent` shows three `RESTART -- Delay = 60000 milliseconds` lines and a reset period of 86400 seconds, and `sc.exe qfailureflag OstyrAgent` shows `TRUE` (a stop with an error counts as a failure too). Windows restarts the service 60 seconds after each failure, repeats the last action after the third, and forgets the count after a day without a failure.

An installer killed between the registration of the service and that setting leaves a service that Windows never restarts: `qfailure` then shows a reset period of 0 and no `FAILURE_ACTIONS` line, `qfailureflag` shows `FALSE`. After an install interrupted before the line `service OstyrAgent is running`, run `-Uninstall` and install again.

An installer killed on the way can also leave a staging directory `.ostyr-install-<guid>` beside `install.ps1` (the program, `SHA256SUMS` and the copy of the release keys, protected, no secret). `-Uninstall` does not remove it: delete it by hand.

**A silent PC and error 363 on `C:\ProgramData`** (`The cloud file metadata is corrupt and unreadable`): do not restart the PC yet. In a PowerShell window as administrator:

    C:\Windows\System32\fltmc.exe detach CldFlt C:
    C:\Windows\System32\fsutil.exe reparsepoint delete C:\ProgramData
    Start-Service OstyrAgent

### The size of the Defender event log

Windows gives this log 1 MiB, about 250 detections: a flood overwrites it in seconds, and an agent that is stopped or late loses the oldest ones. 64 MiB hold about 14 700 detections, 8 minutes at the highest rate measured (31 a second); the file grows only as events arrive. The install ends with exactly one of these lines on stdout, and with exit code 0 in all three cases:

- `defender event log size is 67108864 bytes (raised)`: the size was smaller, it was set and read back.
- `defender event log size is <n> bytes (kept)`: it was already 64 MiB or more, nothing was written. A larger size is never lowered.
- `defender event log size was NOT raised: <reason>`: the agent is installed and runs, only the log keeps its size. `exit code 15007` means that the log does not exist on this host, `exit code 5` that Windows refused the change.

If the install stopped after `service OstyrAgent is running`, or printed `NOT raised`, it is complete: do not uninstall; run the two commands below. The same two commands, elevated, once, are for every agent that was installed before this step existed: an update replaces the program only. Run them again after a Windows feature update, which may put the size back.

    C:\Windows\System32\wevtutil.exe sl "Microsoft-Windows-Windows Defender/Operational" /ms:67108864
    C:\Windows\System32\wevtutil.exe gl "Microsoft-Windows-Windows Defender/Operational"

The second must show `maxSize: 67108864`: the first reports success for any number. `-Uninstall` leaves the size as it is, because the former value is not known and a smaller log would lose events. To put the Windows default back:

    C:\Windows\System32\wevtutil.exe sl "Microsoft-Windows-Windows Defender/Operational" /ms:1052672

### Whether the keys were accepted

`Running` says nothing about the command keys: the agent reads them at each run, before it connects. The install therefore asks the agent, once a second for at most ten seconds, and prints one of these lines:

| It says | Exit | What to do |
| --- | --- | --- |
| `the agent took its command keys` | 0 | nothing. It does not say that the PC is connected |
| `the agent has not said yet that it takes its command keys` | 0 | this is no proof, for or against (a program older than this script never says it): read `agent.log` as below |
| `the agent runs but refuses its command keys and sends nothing` | 1 | run `install.ps1 -Uninstall`, then install with a stage of the platform's release. `-Uninstall` deletes the events that were not sent yet. If the stage is the right one, `agent.log` names the bad key: issue a new bundle |

To look by hand, read `C:\ProgramData\Ostyr\state\agent.log`: a line `agent run failed` that names `command-keys.yaml` means the agent refused the keys and is deaf; one that says `cannot connect` means the keys were read and the relay was not reached.

## 4. Release keys

A signed `update` order names a build. Before it fetches that build, the agent checks the build's own signature with the public keys of `C:\ProgramData\Ostyr\state\release-keys.yaml`. An agent without that file refuses every update as `release_keys_invalid`; everything else works. An install without `-ReleaseKeys` does not mention that it is missing.

Make the keys, prove the file and print its digest as in "Make the keys" of [`deploy/agent-linux/README.md`](../agent-linux/README.md#release-keys): the file is the same for Linux and Windows. The signature is not: a Windows build is signed, and checked, with the word `windows` in place of `linux`, over the SHA-256 and the size of `ostyr-agent-windows.exe`:

    command_tool release-sign release.seed windows <version> <sha256> <size>

Carry `release-keys.yaml` and its digest from the owner's machine straight to the endpoint, into the closed directory of section 3. Never send them through the platform host or in the enrolment bundle: whoever holds that host must not be able to choose who signs updates. Then install with the digest `sha256sum` printed on the owner's machine:

    C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "C:\Program Files\ostyr-install\install.ps1" -Stage "C:\Program Files\ostyr-install\stage" -Enrol "C:\Program Files\ostyr-install\bundle" -BundleDigest <64 hex> -StageDigest <64 hex> -ReleaseKeys "C:\Program Files\ostyr-install\release-keys.yaml" -ReleaseKeysDigest <64 hex>

It prints `release keys: C:\ProgramData\Ostyr\state\release-keys.yaml SHA-256 <digest>`. The script does not judge the text of the file, the exe does: `the release keys file is not a valid release keys file` means that nothing was installed. The file is never replaced in place. To add, change or revoke a key, make the new file as the Linux README says, save the audit files, then `-Uninstall` and install with the new file. Each host has its own copy: a key stays trusted on every host where this was not done.

The agent's program files are readable by SYSTEM and administrators only, so a standard user cannot block an update by holding one of them open. When an update order answers `install_failed`, a program (antivirus, administrator tool) may hold a file of `C:\Program Files\Ostyr`: close it and order again; no restart is needed. If a PC stays silent after an update, restart it, or start the service `OstyrAgent` as an administrator.

An updated agent that does not hold is rolled back at its start after three failed ones. Windows restarts the service 60 seconds after each, so expect about three minutes.

A version that stopped three times with no restart of the PC since its install, or that says another version than its order, is refused from then on (`rolled_back_before`). After a power cut or a network cut the old version comes back too, but the same order can be given again. To lift a refusal, publish a higher version, or remove the line of the version from the list, elevated. Never replace the file (it must keep its access list) and keep its line endings; for `0.1.2`:

    Stop-Service OstyrAgent
    $f = 'C:\ProgramData\Ostyr\state\update\rolled_back'
    [IO.File]::WriteAllText($f, -join (@(Get-Content $f) -ne '0.1.2' | ForEach-Object { "$_`n" }))
    Start-Service OstyrAgent

## 5. Read the software list

The agent lists the installed programs with winget at its first round, then every `updates_interval_seconds` (6 hours by default). The page `/workstations` (`/hosts` for a server) has a link `Software` for each machine, which shows this list. To read it with SQL instead, on the platform host, in `deploy/compose`: replace `win01` (twice) with the agent id and `default` (twice) with the tenant:

    cat >/root/software.sql <<'SQL'
    SELECT DISTINCT "package.name", "package.version" FROM ostyr.events WHERE tenant = 'default' AND "agent.id" = 'win01' AND "event.dataset" = 'ostyr.software' AND "ostyr.software.run_id" = (SELECT max("ostyr.software.run_id") FROM ostyr.events WHERE tenant = 'default' AND "agent.id" = 'win01' AND "event.dataset" = 'ostyr.software.summary' AND "ostyr.software.outcome" = 'ok' AND "@timestamp" <= now() + INTERVAL 10 MINUTE) ORDER BY 1
    SQL
    ip="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' "$(docker compose ps -q clickhouse)" | cut -d' ' -f1)"
    printf 'user = "events:%s"\n' "$(cat secrets/clickhouse_events_password)" | curl -sS --config - --noproxy '*' --cacert secrets/ca.crt --resolve "clickhouse:8443:$ip" --data-binary @/root/software.sql https://clickhouse:8443/

It gives the list of the last good run. The number of rows equals that summary's `count`; fewer means the run is still arriving. A failed run keeps the last good list; read the newest summary for its reason:

    SELECT "@timestamp", "ostyr.software.run_id", "ostyr.software.count", "ostyr.software.outcome" FROM ostyr.events WHERE tenant = 'default' AND "agent.id" = 'win01' AND "event.dataset" = 'ostyr.software.summary' ORDER BY "@timestamp" DESC LIMIT 5

A PC whose clock is wrong dates its rows wrongly: after a clock some hours ahead was set right, the list can be an old one until the next run.

## 6. Software deployments

A signed deployment order installs one package at one version with winget, as SYSTEM. The audit record of the order on the PC holds the exit code of each winget step.

**A dependency with another installer type.** The order gives winget the installer type of the package, and winget applies it to the dependencies too. A package whose dependency has another installer type is refused: the outcome is `install_failed`, the audit record shows `install=0x8A150104`, and nothing is installed. Send the dependency first, by its own order, then the package again. Measured: Git LFS installs once Git is there.

**`interrupted`.** The agent ended (a kill, a crash, a restart of the PC or of the service) before the deployment did, or the outcome line could not be written. The next start of the agent says it and changes nothing on the PC. When the install had begun, restart the PC before the next order: until then it answers `repair_after_restart` (see "Repair a program" below). The audit record `command.deploy.interrupted` holds the package, the ordered version and the previous one. Its reason `state_corrupt` means that the file `C:\ProgramData\Ostyr\state\deploy-state` was not one the agent wrote whole: the file is kept as `deploy-state.bad`. If every deployment then ends `state_unwritable`, the name `deploy-state` is still taken. Restart the agent; if the name is still there, look at what holds it (a folder or a link is never moved) and remove it as an administrator.

**`install_deadline`.** The install step did not end within 900 s, and the agent then did not find the ordered version installed with its service running. The installer may still finish later, or may never have started. The program can be left incomplete, whatever version the list shows: see "Repair a program" below. Read the software list (section 5), then look on the PC for:

- a process that holds winget's machine-wide mutex `WinGetCrossProcessInstallLock`: any user can, while logged on or through a task of his. Look for a winget or an installer in another user's session. Until it ends, every deployment ends the same way;
- the program, open during the install, when its installer has a box of its own that `installer_aborted` below does not silence: it still waits for an answer nobody can give.

**A failed upgrade goes back only for a `nullsoft` package.** When the ordered version was installed and its service does not run, or when its installer failed after it had changed the package, the agent installs the previous version over the new one, once. It never uninstalls anything. The outcome is then one of:

- `rolled_back`: the installer and the program list of Windows answer that the previous version is installed again, and the named service runs. No file is checked, and settings the new version changed are not restored. A program that was open may keep files of the newer version until it is closed and the order is given again. The same can hide behind an `ok`; that order given again installs nothing, so see "Repair a program" below.
- `rollback_failed`: the PC is not proved to be as before. Look at it: the audit record holds what was found (`found=<version>`, `absent` or `unreadable`) and the first failure (`cause=<word>`).
- `rollback_unavailable`: the agent could not confirm that winget still offers the previous version with a `nullsoft` installer, and ran nothing. The new version is still there, unless the upgrade lost the package: the audit record then holds `found=absent`, no version is installed, and you install it by hand.

Any other outcome means that no rollback was tried. The settled audit record says what is on the PC: `unchanged` (the previous version is still listed; no file is looked at), `still_broken` (the same, for a program that already waited for a repair), `left_in_place=<version>` (a failed first install, never removed) or `rollback_unsupported=<type>` with `found=<version>` (an upgrade of another installer type: `wix`, `msi`, `inno`, `exe`).

After `install_failed` with `left_in_place` or `rollback_unsupported`, remove the program from the PC before you order it again. A second order finds the version already listed, reads only the version and the named service, and answers `ok`, even when the first install left files missing.

**`installer_aborted`.** The installer stopped by itself, most often because the program was open. When the audit record says `unchanged`, the old version is still listed, but some of its files can be missing or already new. Close the program, its icon near the clock included, then order the package again: the same install repairs it (measured with WinMerge and ShareX). A deployment starts again only when a value of its entry changes: `soak_seconds` by one is enough. When the record says `found=<the ordered version>`, the next order answers `ok` and repairs nothing: see the end of "Repair a program" below. `install_failed` can also mean that the program was open.

**`repair_after_restart`.** Files of the program were in use during the install, and Windows deletes or replaces them at the next restart. The install may have ended or failed: the list can show the new version, the old one or none. The restart can break the old one too. Order again after it. Measured with nomacs and PDFsam, which no longer started after that restart, once after a disk that was full during the install. **Restart this PC (Restart, not Shut down), then give the same order again: Ostyr repairs the program.** Before the restart the program may still work, or not start. The agent never restarts the PC, never closes a program and puts nothing back. The audit record holds `pending=<number>`, the entries that wait for the restart, or `pending=unreadable` when the agent could not read them and so cannot say `ok`. `install=0x...` tells a failed install: any code other than `0x00000000`, or no code. The same word without `pending` means that the installer asked for the restart itself, or that it may still have been at work when the agent stopped waiting for it.

- The agent keeps a marker for the package in two halves. The first is a file `repair-<64 hex>` in `C:\ProgramData\Ostyr\state` that holds the package's Id. It is written before every install and deleted once a deployment of the package ended `ok`. While it is there, an order for the version the PC shows installs that version once more (`forced` in the audit record) instead of answering `ok` at once. A PC that shows another version is never taken back: the order answers `newer_installed`.
- The second half is a registry key, `HKLM\SOFTWARE\OstyrRepair-<the same 64 hex>`, that Windows drops at a restart and only then. Before the restart the same order runs nothing and answers `repair_after_restart`, note `still_waiting`. Shut down then power on is not a restart when Fast Startup is on. This holds for any version of the package, and after `install_deadline` and `interrupted` too: the installer may have been cut in the middle.
- A key that is still there after a restart was not made by the agent: delete it as an administrator, then order again. An order whose key cannot be read or made ends `state_unwritable`, nothing run.
- After the restart another program can have entries of its own waiting. The word then comes once more although the program is installed: restart and order once more.
- An ordinary user who holds a file of the program open during the order causes this word. It costs a stopped wave and one more restart; he can neither make nor remove a half of the marker, nor the entries.
- At most 64 packages can wait on one PC. The next one ends `state_unwritable`, nothing run. `marker=kept` in the record `command.deploy.marker` means that the marker of a program that is well could not be deleted: the next order installs it once more. `restart_key=kept` there means the same of the key: the next order waits for a restart.

**`interrupted` during a rollback.** When the PC also holds the record `command.deploy.rollback` for that order, the agent ended while it was putting the previous version back. The files on disk can then be incomplete while the program list still shows the new version. Measured: the installer of the previous version first removes the files of the new one, and an agent killed at that moment left 241 files of 2 721; the program still answered its version. Restart the PC, then give the same order again: the marker is still there, so the version is installed once more.

### Repair a program

After `repair_after_restart`, `install_deadline`, `interrupted` or a record with `still_broken`, the same order repairs the program. A deployment starts again only when a value of its entry changes:

1. Restart the PC (Restart, not Shut down). Wait 15 minutes: just after a start the agent is often busy (`lock_busy`), and that failure needs a new change of the file.
2. Close the program, its icon near the clock included.
3. In the deployment file, in this entry, add 1 to `soak_seconds` of a wave (at most 604800). Never go back to a value already used. Leave the package and the version as they are.
4. Reload the file. Open the deployment: the digest must have changed and every machine reads "Not ordered".
5. Advance, and confirm with the passkey. The waves start again from the first: a PC that already has the version answers `ok` and installs nothing. A PC whose program updated itself answers `newer_installed` and stops the deployment.

Today this works only where the deployment module and its page are enabled: the shipped `deploy/compose/config/web-ui.yaml` hides `/deployments`.

After any other outcome, when the program does not work although the list shows the ordered version, the same order answers `ok` and repairs nothing: remove the program in the settings of Windows, then order it again.

## 7. Remove (`-Uninstall`, on the endpoint, elevated)

    C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "C:\Program Files\ostyr-install\install.ps1" -Uninstall

It takes no other argument, the release keys options included, and runs from the same trusted location. In order: refuses a non-elevated run; for each of `C:\Program Files\Ostyr` and `C:\ProgramData\Ostyr`, before anything is removed, checks that every ancestor up to the drive root is no link, junction or mounted volume and writable by SYSTEM, Administrators and TrustedInstaller only, records the directory as present or absent, and walks it breadth-first (at most 100 000 entries): each directory, the root included, is checked before its entries are listed and must be no reparse point and carry exactly the installer's descriptor (`O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)`) or the inherited one a directory the agent itself makes carries (`O:SYD:(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)`, owner Administrators accepted too); an entry that is a reparse point is refused too; files are not judged. In a directory only SYSTEM and Administrators can write, nobody else can add, rename or remove an entry, so nothing can be swapped for a junction between the walk and the delete. Any other directory (an owner or access list of another principal, a conditional or object entry, an inherited entry for Users, a link) is refused with a named line, nothing removed and a non-zero exit; the line never names a path found in the tree (the names are the user's), only the root and one fixed recovery line (below). A directory recorded absent is never removed, and if it exists at removal time the run refuses. Then it reads the service state from `Get-Service` (never from the localised `sc query` text); stops the service with `sc.exe stop` and polls up to 300 times, two seconds apart (600 s, above the agent's 565 s `MAX_STOP_PENDING_MILLIS`), refusing with the service untouched when it does not reach `Stopped`; deletes the service and polls until it is gone; removes the directories it found present and trusted with `System.IO.Directory.Delete` (never `Remove-Item`), which holds the key, the certificate, the release keys, the spool and the audit file (copy the audit file first if it must be kept); reads everything back. Nothing installed is a success too.


### Recovery when `-Uninstall` or the install refuses a leftover

A directory a standard user pre-created in `C:\ProgramData` (ProgramData lets Users make folders), a directory with an access list changed by an administrator tool, or a link inside the tree is refused, nothing removed. Move the tree aside, never repair it in place (no `takeown` and no `icacls`: they recurse and a planted junction could be crossed), then run `-Uninstall` again. One of these two lines, as printed by the refusal, elevated:

    Microsoft.PowerShell.Management\Rename-Item -LiteralPath 'C:\ProgramData\Ostyr' -NewName 'Ostyr.leftover'
    Microsoft.PowerShell.Management\Rename-Item -LiteralPath 'C:\Program Files\Ostyr' -NewName 'Ostyr.leftover'

A rename moves the tree without walking it or following a link; if `Ostyr.leftover` already exists the rename fails and nothing changes, so the refusal then prints the same line with the second fixed name `Ostyr.leftover2` instead; if both names exist it says so and prints no rename (a standard user can create those names in `C:\ProgramData`: clear them by hand first, never recursively as an administrator if they are user-owned). The install's own refusal of a leftover (`a rerun is refused`) prints the same lines.

The renamed tree is left in place for inspection and must never be deleted recursively by an administrator: a tree a standard user owns is the delete-redirect primitive (the user swaps a subdirectory for a junction during the delete and the administrator's delete follows it). It can be deleted by the standard user who owns it, from that user's own unelevated session (a user gains nothing by racing their own delete), or it can simply stay. Files the installer placed keep their SYSTEM and Administrators only descriptor.

## Residuals

- A program run by a user of the PC, made for that, can still stop the agent when it restarts (the platform then says within minutes that the PC does not answer), or hold back its security events for as long as it runs (no alert today).
- `-Uninstall` refuses a tree whose directories are not all in the installer's descriptor: an administrator tool that adds an access entry to the tree makes `-Uninstall` refuse until the tree is renamed aside (above). A file is judged by nothing (a file cannot be swapped for a junction without delete-child on its trusted parent). A standard user who pre-creates `C:\ProgramData\Ostyr` between the rerun check and the binary's run leaves the program exe behind (denial of service only; `-Uninstall` then refuses the user's directory and the recovery applies).
- The ancestor checks of the two roots read .NET's view of the access list (only an administrator can change an ancestor; a conditional or object entry on an ancestor is outside that view).
- `Get-Service -Name` in PowerShell 5.1 also matches a display name: an administrator-made service with the display name `OstyrAgent` makes the install refuse and `-Uninstall` fail at `sc.exe delete` (error 1060); the decoy is left untouched.
- `-Uninstall` deletes a service named `OstyrAgent` without checking its image path.
- A `subst` or mapped drive hides the real ancestors of a path: only the ancestors seen through that drive are judged. The administrator types that path, and the digest still holds.
- A file in use or a full disk gives the raw system message.
- `-ReplaceKeys`: after a run that was cut and never repeated, a key file the agent did not judge stays in place, with the old one beside it as `command-keys.previous`.
- `-ReplaceKeys`: without a proof the old keys come back even after a leak, and the text says that they are obeyed. A standard user who fills the disk stops the replacement the same way.
- `-ReplaceKeys`: an administrator can write the audit file and so forge the agent's line; he can write the keys file too.
- A power cut during the change can leave a file `command-keys.yaml~RF<digits>.TMP` of Windows in the state directory, with the protected access list. It is never deleted: remove it by hand.

- More than about 14 700 detections during one pause of the agent still lose the oldest: the agent then sends a line `agent.event_gap` of reason `hole`, which the platform stores. A winget run can hold the agent for 900 s, longer than 64 MiB last at the highest rate.
- Nothing reports a Defender log size that is put back to 1 MiB later. That a Defender platform update or a Windows feature update keeps the size is not proved.
- The size step has no deadline: a `wevtutil.exe` that hangs holds the window, with the agent installed and running. Ctrl-C or closing the window then loses nothing but the size.
- No code signature: Smart App Control can block the agent, and Windows may switch it on by itself from `Eval` (Microsoft's documentation, not measured). The platform then sees a silent PC. The same tree and the same Ubuntu packages give the same program, byte for byte; other packages give another digest.
- A Defender with its cloud was not tried.
- The server chooses the program of an installation by hand. A hostile dependency of the agent is seen by nobody. x86-64 only.
- The stage is in the images of every server: about 20 MB to download, also without a PC.
- The openssl checks of the Linux installer (certificate identity, key matches certificate, expiry, CA flag) are not made: PowerShell 5.1 cannot import a PEM key. A wrong pair fails closed (the TLS handshake is refused).
- The script does not check that a command public key is a valid curve point: `init.sh` derives the keys and the bundle digest covers them. A key the agent finds weak is installed, the service runs, and the install ends with `refuses its command keys` and exit code 1.
- The script cannot see that the release keys file has a second hard link (the Linux installer refuses one). The access list belongs to the file, not to its name, so nobody else can write it through the other name.
- A killed PowerShell window skips the `finally` that removes the placed files; managed arrays holding the key bytes are not zeroed; the operator deletes the `-Enrol` directory after the install.
- A directory of the script, the stage or the bundle is trusted for what the digests do not cover: the stage and bundle bytes are what the digests say, a swapped directory yields a refusal, never another file; the confidentiality of `agent.key` in the bundle directory is the operator's.
- The script cannot see a service registered by hand before it runs; the binary refuses an existing service.
- `Microsoft.PowerShell` module logging (event 4103) records cmdlet parameters: the script passes no key byte to a cmdlet, but a machine that logs script blocks (4104) records the script text, which holds no secret.

Tests (by hand, as root on the build host): `tests/static-test.sh` (build recipe and the pins of `install.ps1`), `tests/mutants.sh` (mutated copies the static test must refuse), `tests/bundle-test.sh <lab id> <built stage> <digest file>` (every refusal of `install.ps1` and the real install, rerun, release keys, Defender log size, `-ReplaceKeys` with the cases of `tests/keys-cases.ps1`, and `-Uninstall` on a throwaway `windows-single` VM; it makes `C:\Program Files\ostyr-install` itself, the way of section 3, refuses a VM where it exists, and needs `target/debug/examples/command_tool`, made by `cargo build --locked -p agent-command --example command_tool`).
