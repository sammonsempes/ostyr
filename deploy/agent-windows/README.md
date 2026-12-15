# Windows agent: install on a plain host

Three steps: build the stage on the Linux build host, issue an enrolment bundle on the platform host, install on the endpoint with `install.ps1`, and remove it again with `install.ps1 -Uninstall`. The agent is never signed (V2): the digests below are the only proof of what runs.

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
2. Refuses to run unless its own file, directory and every ancestor are owned by and writable by SYSTEM, Administrators (and TrustedInstaller) only, and none of them is a reparse point (a link or junction: access lists are read through it, and only an administrator can plant one there).
3. Refuses a rerun: when the `OstyrAgent` service, `C:\Program Files\Ostyr` or `C:\ProgramData\Ostyr` already exists (a standard user can pre-create the last one: ProgramData lets Users make folders) it stops with a named line before anything is read or written. Recovery is `-Uninstall`.
4. Reads the stage once (exactly `ostyr-agent-windows.exe` and `SHA256SUMS`, no reparse point, at most 64 MiB), checks `SHA256SUMS` against `-StageDigest` and its one line by an anchored expression, and reads the bundle once (exactly its four files). The bundle manifest digest is recomputed from the same bytes it later writes and compared with `-BundleDigest`; `enrol.yaml` is at most 1024 bytes of printable ASCII and LF, 4 lines, `server` an IPv4:port, `server_name` a DNS name, `tenant` and `agent_id` the gateway grammar (no `.`; `all` and `platform` refused).
5. Copies both stage files into a directory it creates with the protected descriptor `O:BAG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)`, hashes the copies, and runs the copy of the exe with `install` (the binary makes the protected directories and registers the service). The `sha256` line it prints must equal the listed digest.
6. Reads back the data, state and spool directories (owner and access list equal the installer's descriptor, no reparse point) and creates `agent.key`, `agent.crt`, `platform-ca.pem`, `agent.yaml`, `settings.yaml` (`audit_file: audit-log`) and `command-keys.yaml` (`keys: []`) in `C:\ProgramData\Ostyr\state`. Each file is created empty by one `CreateNew` call carrying the descriptor `O:BAG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)` (owner Administrators, SYSTEM and Administrators only, never readable by Users), its descriptor is read back from the open handle, and only then are the bytes written through that handle.
7. Starts the service with `C:\Windows\System32\sc.exe start` and polls `Get-Service` up to 30 times, one second apart, until `Running` (or `Stopped`, a named failure).
8. Removes its staging copy always, and every file it placed after any failure.

A failure after the service was registered leaves a stopped service with no key (the placed files are removed); recovery is `-Uninstall`. A rerun is always refused (the binary itself answers `AlreadyInstalled` for a present program or service, so the script refuses first, naming the case): an update of a different version is the W13 path, not this script.

## 4. Remove (`-Uninstall`, on the endpoint, elevated)

    C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File C:\ostyr-install\install.ps1 -Uninstall

It takes no other argument and runs from the same trusted location. In order: refuses a non-elevated run; for each of `C:\Program Files\Ostyr` and `C:\ProgramData\Ostyr`, before anything is removed, checks that every ancestor up to the drive root is no reparse point and writable by SYSTEM, Administrators and TrustedInstaller only, records the directory as present or absent, and walks it breadth-first (at most 100 000 entries): each directory, the root included, is checked before its entries are listed and must be no reparse point and carry exactly the installer's descriptor (`O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)`) or the inherited one a directory the agent itself makes carries (`O:SYD:(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)`, owner Administrators accepted too); an entry that is a reparse point is refused too; files are not judged. In a directory only SYSTEM and Administrators can write, nobody else can add, rename or remove an entry, so nothing can be swapped for a junction between the walk and the delete. Any other directory (an owner or access list of another principal, a conditional or object entry, an inherited entry for Users, a link) is refused with a named line, nothing removed and a non-zero exit; the line never names a path found in the tree (the names are the user's), only the root and one fixed recovery line (below). A directory recorded absent is never removed, and if it exists at removal time the run refuses. Then it reads the service state from `Get-Service` (never from the localised `sc query` text); stops the service with `sc.exe stop` and polls up to 240 times, two seconds apart (480 s, above the agent's 450 s `MAX_STOP_PENDING_MILLIS`), refusing with the service untouched when it does not reach `Stopped`; deletes the service and polls until it is gone; removes the directories it found present and trusted with `System.IO.Directory.Delete` (never `Remove-Item`), which holds the key, the certificate, the spool and the audit file (copy the audit file first if it must be kept); reads everything back. Nothing installed is a success too.


### Recovery when `-Uninstall` or the install refuses a leftover

A directory a standard user pre-created in `C:\ProgramData` (ProgramData lets Users make folders), a directory with an access list changed by an administrator tool, or a link inside the tree is refused, nothing removed. Move the tree aside, never repair it in place (no `takeown` and no `icacls`: they recurse and a planted junction could be crossed), then run `-Uninstall` again. One of these two lines, as printed by the refusal, elevated:

    Microsoft.PowerShell.Management\Rename-Item -LiteralPath 'C:\ProgramData\Ostyr' -NewName 'Ostyr.leftover'
    Microsoft.PowerShell.Management\Rename-Item -LiteralPath 'C:\Program Files\Ostyr' -NewName 'Ostyr.leftover'

A rename moves the tree without walking it or following a link; if `Ostyr.leftover` already exists the rename fails and nothing changes, so the refusal then prints the same line with the second fixed name `Ostyr.leftover2` instead; if both names exist it says so and prints no rename (a standard user can create those names in `C:\ProgramData`: clear them by hand first, never recursively as an administrator if they are user-owned). The install's own refusal of a leftover (`a rerun is refused`) prints the same lines.

The renamed tree is left in place for inspection and must never be deleted recursively by an administrator: a tree a standard user owns is the delete-redirect primitive (the user swaps a subdirectory for a junction during the delete and the administrator's delete follows it). It can be deleted by the standard user who owns it, from that user's own unelevated session (a user gains nothing by racing their own delete), or it can simply stay. Files the installer placed keep their SYSTEM and Administrators only descriptor.

## Residuals

- `-Uninstall` refuses a tree whose directories are not all in the installer's descriptor: an administrator tool that adds an access entry to the tree makes `-Uninstall` refuse until the tree is renamed aside (above). A file is judged by nothing (a file cannot be swapped for a junction without delete-child on its trusted parent). A standard user who pre-creates `C:\ProgramData\Ostyr` between the rerun check and the binary's run leaves the program exe behind (denial of service only; `-Uninstall` then refuses the user's directory and the recovery applies).
- The ancestor checks of the two roots read .NET's view of the access list (only an administrator can change an ancestor; a conditional or object entry on an ancestor is outside that view).
- `Get-Service -Name` in PowerShell 5.1 also matches a display name: an administrator-made service with the display name `OstyrAgent` makes the install refuse and `-Uninstall` fail at `sc.exe delete` (error 1060); the decoy is left untouched.
- `-Uninstall` deletes a service named `OstyrAgent` without checking its image path.

- Unsigned until V2: `-StageDigest` identifies one build, not a source tree (the release exe is not reproducible: the PE header timestamp differs between two builds of one tree).
- The openssl checks of the Linux installer (certificate identity, key matches certificate, expiry, CA flag) are not made: PowerShell 5.1 cannot import a PEM key. A wrong pair fails closed (the TLS handshake is refused).
- A killed PowerShell window skips the `finally` that removes the placed files; managed arrays holding the key bytes are not zeroed; the operator deletes the `-Enrol` directory after the install.
- A directory of the script, the stage or the bundle is trusted for what the digests do not cover: the stage and bundle bytes are what the digests say, a swapped directory yields a refusal, never another file; the confidentiality of `agent.key` in the bundle directory is the operator's.
- The script cannot see a service registered by hand before it runs; the binary refuses an existing service.
- `Microsoft.PowerShell` module logging (event 4103) records cmdlet parameters: the script passes no key byte to a cmdlet, but a machine that logs script blocks (4104) records the script text, which holds no secret.

Tests (by hand, as root on the build host): `tests/static-test.sh` (build recipe and the pins of `install.ps1`), `tests/mutants.sh` (mutated copies the static test must refuse), `tests/bundle-test.sh <lab id> <built stage> <digest file>` (every refusal of `install.ps1` and the real install, rerun and `-Uninstall` on a `windows-single` VM; the check "a standard user is refused as not elevated" read an empty answer twice under load, empty output, and passed alone: rerun it alone before reading it as a failure).
