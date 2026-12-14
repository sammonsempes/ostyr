#!/usr/bin/env bash
# Usage: lab/tests/rd-build-win-probe.sh <task-id> <step>      (task id without a hyphen; a lab up with LAB_PROFILE=windows-single)
# Steps: proxy-up | vs | rust | llvm | vcpkg | report | proxy-down. Measures every host and byte count a Windows build of the RustDesk endpoint downloads:
# a measuring proxy (rd-build-win-proxy.py) replaces the allowlist proxy on the bridge address for the run, the VM reaches it through curl, WinINet and
# the environment, and `report` prints one line per host and fails when its own totals disagree with the raw log.
# RD_WIN_PROBE_MUTANT=drop-host makes `report` drop the first host from the table (the assertion must then fail).
set -euo pipefail

source "$(dirname "${BASH_SOURCE[0]}")/../lib.sh"

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly HERE
readonly PROBE_UNIT_MAX_SECONDS=21600
readonly BOOTSTRAPPER_URL="https://aka.ms/vs/17/release/vs_BuildTools.exe"
readonly VS_COMPONENTS=(Microsoft.VisualStudio.Component.VC.Tools.x86.x64 Microsoft.VisualStudio.Component.Windows11SDK.22621)
readonly RUST_BASE_URL="https://static.rust-lang.org/dist"
readonly RUST_MSI="rust-1.75.0-x86_64-pc-windows-msvc.msi"
readonly LLVM_URL="https://github.com/llvm/llvm-project/releases/download/llvmorg-15.0.6/LLVM-15.0.6-win64.exe"
readonly LLVM_RELEASE_API="https://api.github.com/repos/llvm/llvm-project/releases/tags/llvmorg-15.0.6"
readonly GIT_RELEASE_API="https://api.github.com/repos/git-for-windows/git/releases/latest"
readonly VCPKG_URL="https://github.com/microsoft/vcpkg.git"
readonly VCPKG_COMMIT="9e593bb18ea69cc5095e012465dcd675a822ed0d"
readonly VCPKG_TRIPLET="x64-windows-static"
readonly EXPECTED_HOSTS=(aka.ms static.rust-lang.org github.com)
readonly WORK_DIR='C:\probe'

task_id="${1:?usage: rd-build-win-probe.sh <task-id> <step>}"
step="${2:?usage: rd-build-win-probe.sh <task-id> <step>}"
validate_task_id "$task_id"
lab_state="$(state_dir "$task_id")"
key="$lab_state/id_ed25519"
read -r _ ws_user ws_address < <(awk '$1 == "ws"' "$lab_state/vms.txt")
[[ -n "$ws_address" ]] || die "vms.txt lacks the ws VM"
bridge_address="${ws_address%.*}.1"
proxy_url="http://$bridge_address:$PROXY_PORT"
probe_log="$lab_state/winprobe.tsv"
probe_unit="ostyr-winprobe-$task_id"
ssh_options=(-i "$key" -o BatchMode=yes -o ConnectTimeout=10 -o ServerAliveInterval=15 -o ServerAliveCountMax=40 -o StrictHostKeyChecking=no
    -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)

ps_remote() {
    local prelude
    prelude="\$ProgressPreference = 'SilentlyContinue'; \$ErrorActionPreference = 'Stop'; \$env:HTTP_PROXY = '$proxy_url'; \$env:HTTPS_PROXY = '$proxy_url'; \
\$k = 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings'; Set-ItemProperty \$k ProxyEnable 1; Set-ItemProperty \$k ProxyServer '$bridge_address:$PROXY_PORT'; \
New-Item -ItemType Directory -Force '$WORK_DIR' | Out-Null; "
    ssh -n "${ssh_options[@]}" "$ws_user@$ws_address" \
        "powershell -NoProfile -NonInteractive -EncodedCommand $(printf '%s' "$prelude$1" | iconv -f UTF-8 -t UTF-16LE | base64 -w0)" | tr -d '\r'
}

mark() {
    printf '# stage %s %s\n' "$1" "$(date +%H:%M:%S)" >>"$probe_log"
}

fetch_ps() {
    printf "curl.exe --fail --silent --show-error --location --proxy '%s' --output '%s' '%s'" "$proxy_url" "$2" "$1"
}

case "$step" in
proxy-up)
    systemctl stop "$(proxy_unit "$task_id")"
    : >"$probe_log"
    systemd-run --quiet --unit="$probe_unit" -p "RuntimeMaxSec=$PROBE_UNIT_MAX_SECONDS" python3 -I "$HERE/rd-build-win-proxy.py" "$bridge_address" "$PROXY_PORT" "$probe_log"
    sleep 2
    ss -ltn "src $bridge_address:$PROXY_PORT" | grep -q LISTEN || die "measuring proxy does not listen on $bridge_address:$PROXY_PORT"
    log "measuring proxy up on $bridge_address:$PROXY_PORT, log $probe_log"
    ;;
vs)
    mark vs
    ps_remote "(Get-PSDrive C).Free; $(fetch_ps "$BOOTSTRAPPER_URL" "$WORK_DIR\\vs_BuildTools.exe"); \
\$s = Get-AuthenticodeSignature '$WORK_DIR\\vs_BuildTools.exe'; \"sig \$(\$s.Status) \$(\$s.SignerCertificate.Subject) \$(\$s.SignerCertificate.Thumbprint)\"; \
(Get-FileHash '$WORK_DIR\\vs_BuildTools.exe' -Algorithm SHA256).Hash; (Get-Item '$WORK_DIR\\vs_BuildTools.exe').VersionInfo.FileVersion"
    adds=""
    for component in "${VS_COMPONENTS[@]}"; do adds="$adds '--add','$component',"; done
    ps_remote "\$p = Start-Process '$WORK_DIR\\vs_BuildTools.exe' -ArgumentList ${adds%,},'--quiet','--wait','--norestart','--nocache' -Wait -PassThru; \"vs exit \$(\$p.ExitCode)\"; \
\"free after \$((Get-PSDrive C).Free)\"; Get-ChildItem 'C:\\Program Files (x86)\\Microsoft Visual Studio\\2022\\BuildTools\\VC\\Tools\\MSVC' | Select-Object -ExpandProperty Name; \
Get-ChildItem 'C:\\Program Files (x86)\\Windows Kits\\10\\Lib' | Select-Object -ExpandProperty Name"
    ;;
rust)
    mark rust
    ps_remote "$(fetch_ps "$RUST_BASE_URL/$RUST_MSI" "$WORK_DIR\\$RUST_MSI"); $(fetch_ps "$RUST_BASE_URL/$RUST_MSI.sha256" "$WORK_DIR\\$RUST_MSI.sha256"); \
$(fetch_ps "$RUST_BASE_URL/$RUST_MSI.asc" "$WORK_DIR\\$RUST_MSI.asc"); \"published \$(Get-Content '$WORK_DIR\\$RUST_MSI.sha256')\"; \
\"actual \$((Get-FileHash '$WORK_DIR\\$RUST_MSI' -Algorithm SHA256).Hash)\"; \"size \$((Get-Item '$WORK_DIR\\$RUST_MSI').Length)\"; \
\$p = Start-Process msiexec.exe -ArgumentList '/i','$WORK_DIR\\$RUST_MSI','/qn','/norestart' -Wait -PassThru; \"msi exit \$(\$p.ExitCode)\"; \
& 'C:\\Program Files\\Rust stable MSVC 1.75\\bin\\rustc.exe' -vV"
    ;;
llvm)
    mark llvm
    ps_remote "if (Get-Command git -ErrorAction SilentlyContinue) { git --version } else { 'git absent' }; $(fetch_ps "$LLVM_RELEASE_API" "$WORK_DIR\\llvm-release.json"); \
\$a = (Get-Content '$WORK_DIR\\llvm-release.json' -Raw | ConvertFrom-Json).assets | Where-Object { \$_.name -match 'win64.exe' }; \$a | ForEach-Object { \"asset \$(\$_.name) \$(\$_.size) \$(\$_.digest)\" }; \
$(fetch_ps "$LLVM_URL" "$WORK_DIR\\LLVM-15.0.6-win64.exe"); \"actual \$((Get-FileHash '$WORK_DIR\\LLVM-15.0.6-win64.exe' -Algorithm SHA256).Hash)\"; \
\$s = Get-AuthenticodeSignature '$WORK_DIR\\LLVM-15.0.6-win64.exe'; \"sig \$(\$s.Status)\"; \
\$p = Start-Process '$WORK_DIR\\LLVM-15.0.6-win64.exe' -ArgumentList '/S','/D=C:\\LLVM' -Wait -PassThru; \"llvm exit \$(\$p.ExitCode)\"; Get-ChildItem C:\\LLVM\\bin\\libclang.dll"
    ;;
git)
    mark git
    ps_remote "$(fetch_ps "$GIT_RELEASE_API" "$WORK_DIR\\git-release.json"); \
\$r = Get-Content '$WORK_DIR\\git-release.json' -Raw | ConvertFrom-Json; \"tag \$(\$r.tag_name)\"; \
\$a = \$r.assets | Where-Object { \$_.name -match '^MinGit-[0-9.]+-64-bit.zip\$' }; \"asset \$(\$a.name) \$(\$a.size) \$(\$a.digest)\"; \
curl.exe --fail --silent --show-error --location --proxy '$proxy_url' --output '$WORK_DIR\\mingit.zip' \$a.browser_download_url; \"actual \$((Get-FileHash '$WORK_DIR\\mingit.zip' -Algorithm SHA256).Hash)\"; \
Expand-Archive '$WORK_DIR\\mingit.zip' C:\\mingit -Force; & C:\\mingit\\cmd\\git.exe --version"
    ;;
vcpkg)
    mark vcpkg
    scp "${ssh_options[@]}" "$HERE/../../target/s6a0/arc/src.tgz" "$ws_user@$ws_address:C:/probe/src.tgz"
    ps_remote "\$env:VCPKG_DISABLE_METRICS = '1'; \$env:VCPKG_BINARY_SOURCES = 'clear'; \$env:VCPKG_DEFAULT_HOST_TRIPLET = '$VCPKG_TRIPLET'; \
\$env:PATH = \"C:\\mingit\\cmd;\$env:PATH\"; \
git -c http.proxy=$proxy_url clone $VCPKG_URL C:\\vcpkg; git -C C:\\vcpkg checkout $VCPKG_COMMIT; \
& C:\\vcpkg\\bootstrap-vcpkg.bat -disableMetrics; \"bootstrap exit \$LASTEXITCODE\"; \
Remove-Item -Recurse -Force '$WORK_DIR\\src' -ErrorAction SilentlyContinue; New-Item -ItemType Directory '$WORK_DIR\\src' | Out-Null; \
tar -xzf '$WORK_DIR\\src.tgz' -C '$WORK_DIR\\src'; Set-Location (Get-ChildItem '$WORK_DIR\\src')[0].FullName; \
& C:\\vcpkg\\vcpkg.exe install --triplet $VCPKG_TRIPLET --x-install-root=C:\\vcpkg\\installed 2>&1 | Out-File -Encoding ascii '$WORK_DIR\\vcpkg-install.log'; \"vcpkg exit \$LASTEXITCODE\"; \
Get-Content '$WORK_DIR\\vcpkg-install.log' -Tail 15"
    ;;
report)
    mark report
    allow_file="$HERE/../egress-allow.txt"
    table="$(awk -F'\t' '/^#/ || NF < 5 {next} {key = $2 "\t" $1; count[key]++; up[key] += $4; down[key] += $5}
        END {for (key in count) {split(key, part, "\t"); printf "%s\t%s\t%d\t%d\t%d\n", part[1], part[2], count[key], up[key], down[key]}}' "$probe_log" | sort)"
    if [[ "${RD_WIN_PROBE_MUTANT:-}" == "drop-host" ]]; then table="$(printf '%s\n' "$table" | tail -n +2)"; fi
    printf 'host\tkind\tconnections\tup_bytes\tdown_bytes\ttls_only\tin_egress_allow\n'
    while IFS=$'\t' read -r host kind connections up down; do
        [[ -n "$host" ]] || continue
        tls_only=no
        if [[ "$kind" == tls* ]] && ! awk -F'\t' -v h="$host" '$2 == h && $1 ~ /^plain/ {found = 1} END {exit !found}' "$probe_log"; then tls_only=yes; fi
        allowed=no
        if awk -v h="$host" '$1 == h || (substr($1, 1, 1) == "." && (h == substr($1, 2) || (length(h) > length($1) && substr(h, length(h) - length($1) + 1) == $1)))' \
            "$allow_file" | grep -q .; then allowed=yes; fi
        printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$host" "$kind" "$connections" "$up" "$down" "$tls_only" "$allowed"
    done <<<"$table"
    printed_total="$(awk -F'\t' '{up += $4; down += $5} END {print up + down + 0}' <<<"$table")"
    log_total="$(awk -F'\t' '!/^#/ && NF >= 5 {sum += $4 + $5} END {print sum + 0}' "$probe_log")"
    log "bytes in table $printed_total, bytes in raw log $log_total"
    [[ "$printed_total" == "$log_total" ]] || die "ASSERT: the table totals $printed_total bytes, the raw proxy log $log_total (a host was dropped or filtered)"
    for host in "${EXPECTED_HOSTS[@]}"; do
        awk -F'\t' -v h="$host" '$2 == h {found = 1} END {exit !found}' "$probe_log" || die "ASSERT: expected host $host is absent from the proxy log"
    done
    log "report ok"
    ;;
proxy-down)
    systemctl stop "$probe_unit"
    log "measuring proxy stopped"
    ;;
*)
    die "unknown step $step"
    ;;
esac
