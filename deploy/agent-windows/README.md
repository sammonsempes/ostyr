# Windows agent: install on a plain host

Three steps: build the stage on the Linux build host, issue an enrolment bundle on the platform host, install on the endpoint with `install.ps1` (W14A2: the install path only; rerun, stop and `-Uninstall` are W14A3). The agent is never signed (V2): the digests below are the only proof of what runs.

## 1. Build the stage (Linux build host)

    deploy/agent-windows/build.sh /srv/ostyr-win-stage

It prints one line on stdout, the `-StageDigest` (SHA-256 of `SHA256SUMS`). The stage holds `ostyr-agent-windows.exe` and `SHA256SUMS`. The exe is built with `-Cstrip=symbols`: an unstripped `x86_64-pc-windows-gnu` build is 73 MB, over the 64 MiB the installer reads.

## 2. The enrolment bundle

Made on the platform host by `deploy/compose/issue-agent.sh`: exactly `agent.crt`, `agent.key`, `platform-ca.pem` and `enrol.yaml`, with the manifest digest it prints (`-BundleDigest`).

## 3. Install (on the endpoint, elevated)

Make a directory only SYSTEM and Administrators can write, with every ancestor closed to other writers, and copy the stage, the bundle and `install.ps1` into it (for example over `scp` to an Administrator account, then `icacls C:\ostyr-install /inheritance:r /grant "*S-1-5-18:(OI)(CI)F" /grant "*S-1-5-32-544:(OI)(CI)F"` before the copy). The script refuses to run from any other place, naming the first offender.

    C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File C:\ostyr-install\install.ps1 -Stage C:\ostyr-install\stage -Enrol C:\ostyr-install\bundle -BundleDigest <64 hex> -StageDigest <64 hex>

What it does, in order, nothing written before the checks pass:

1. Fixes `PATH`, `PSModulePath` and the location, refuses a non-elevated run, and checks the arguments: both digests are 64 lowercase hex, both paths are local absolute paths in normal form (no `..`, no `:` stream, no trailing dot or space).
2. Refuses to run unless its own file, directory and every ancestor are owned by and writable by SYSTEM, Administrators (and TrustedInstaller) only.
3. Reads the stage once (exactly `ostyr-agent-windows.exe` and `SHA256SUMS`, no reparse point, at most 64 MiB), checks `SHA256SUMS` against `-StageDigest` and its one line by an anchored expression, and reads the bundle once (exactly its four files). The bundle manifest digest is recomputed from the same bytes it later writes and compared with `-BundleDigest`; `enrol.yaml` is at most 1024 bytes of printable ASCII and LF, 4 lines, `server` an IPv4:port, `server_name` a DNS name, `tenant` and `agent_id` the gateway grammar (no `.`; `all` and `platform` refused).
4. Copies both stage files into a directory it creates with the protected descriptor `O:BAG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)`, hashes the copies, and runs the copy of the exe with `install` (the binary makes the protected directories and registers the service). The `sha256` line it prints must equal the listed digest.
5. Reads back the data, state and spool directories (owner and access list equal the installer's descriptor, no reparse point) and creates `agent.key`, `agent.crt`, `platform-ca.pem`, `agent.yaml`, `settings.yaml` (`audit_file: audit-log`) and `command-keys.yaml` (`keys: []`) in `C:\ProgramData\Ostyr\state`. Each file is created empty by one `CreateNew` call carrying the descriptor `O:BAG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)` (owner Administrators, SYSTEM and Administrators only, never readable by Users), its descriptor is read back from the open handle, and only then are the bytes written through that handle.
6. Starts the service with `C:\Windows\System32\sc.exe start` and polls `Get-Service` up to 30 times, one second apart, until `Running` (or `Stopped`, a named failure).
7. Removes its staging copy always, and every file it placed after any failure.

A failure after the service was registered leaves a stopped service with no key: recovery until W14A3 is `sc.exe delete OstyrAgent` and removing `C:\Program Files\Ostyr` and `C:\ProgramData\Ostyr`. A second run is refused by the binary (`AlreadyInstalled`).

## Residuals

- Unsigned until V2: `-StageDigest` identifies one build, not a source tree (the release exe is not reproducible: the PE header timestamp differs between two builds of one tree).
- The openssl checks of the Linux installer (certificate identity, key matches certificate, expiry, CA flag) are not made: PowerShell 5.1 cannot import a PEM key. A wrong pair fails closed (the TLS handshake is refused).
- A killed PowerShell window skips the `finally` that removes the placed files; managed arrays holding the key bytes are not zeroed; the operator deletes the `-Enrol` directory after the install.
- A directory of the script, the stage or the bundle is trusted for what the digests do not cover: the stage and bundle bytes are what the digests say, a swapped directory yields a refusal, never another file; the confidentiality of `agent.key` in the bundle directory is the operator's.
- The script cannot see a service registered by hand before it runs; the binary refuses an existing service.
- `Microsoft.PowerShell` module logging (event 4103) records cmdlet parameters: the script passes no key byte to a cmdlet, but a machine that logs script blocks (4104) records the script text, which holds no secret.

Tests (by hand, as root on the build host): `tests/static-test.sh` (build recipe and the pins of `install.ps1`), `tests/bundle-test.sh <lab id>` (every refusal of `install.ps1` on a `windows-single` VM).
