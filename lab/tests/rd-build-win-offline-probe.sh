#!/usr/bin/env bash
# Usage: lab/tests/rd-build-win-offline-probe.sh <task-id> <step> [argument]   (task id without a hyphen; a lab up with LAB_PROFILE=windows-single)
# Steps: fetch | push | vs | rust | llvm | git | s4u | control | clone | vcpkg-capture | cache-pull | cache-push | vcpkg-offline.
# Measures what RD3B-S6A binds: a pinned VS 17.14.47 bootstrapper with a local channel manifest, an S4U build user, the host proxy stop, and vcpkg with an
# asset cache. The measuring proxy of rd-build-win-probe.sh (proxy-up, proxy-down) logs every host; every download here is asserted against a pinned SHA-256.
set -euo pipefail

source "$(dirname "${BASH_SOURCE[0]}")/../lib.sh"

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly HERE
readonly CALL_TIMEOUT_SECONDS=7200
readonly COPY_TIMEOUT_SECONDS=1800
readonly DOWNLOAD_TIMEOUT_SECONDS=1800
readonly BOOTSTRAPPER_URL="https://download.visualstudio.microsoft.com/download/pr/818333a1-5ddd-4c7f-90ab-8c5c9d9fe944/de480153078779146cadda957cf99c535a54faf6ec23bd7bd8b419de8c55b929/vs_BuildTools.exe"
readonly BOOTSTRAPPER_SHA256="de480153078779146cadda957cf99c535a54faf6ec23bd7bd8b419de8c55b929"
readonly CHANNEL_URL="https://download.visualstudio.microsoft.com/download/pr/818333a1-5ddd-4c7f-90ab-8c5c9d9fe944/ed3b9b0dbf7910ab676d62db93031fe6709954463e9da2d13c1bd62f36328991/VisualStudio.17.Release.chman"
readonly CHANNEL_SHA256="14ccdd4929aa08b2a381f35cb19b2fd65242db2fa2a7dd387c595b817a7ed99b"
readonly MINGIT_URL="https://github.com/git-for-windows/git/releases/download/v2.56.1.windows.2/MinGit-2.56.1.2-64-bit.zip"
readonly MINGIT_SHA256="e9a9cad9be796c049d2bf709aadb728d85615011675b8e0c67548bda66f30d28"
readonly LLVM_URL="https://github.com/llvm/llvm-project/releases/download/llvmorg-15.0.6/LLVM-15.0.6-win64.exe"
readonly LLVM_SHA256="22e2f2c38be4c44db7a1e9da5e67de2a453c5b4be9cf91e139592a63877ac0a2"
readonly RUST_URL="https://static.rust-lang.org/dist/rust-1.75.0-x86_64-pc-windows-msvc.msi"
readonly RUST_SHA256="c090304864698576114cda578d43da2c81abaf9263efddf1bfc9ea5900cda07f"
readonly ARCHIVE_URL="https://downloads.sourceforge.net/project/rustdesk.mirror/1.5.3/1.5.3%20source%20code.tar.gz"
readonly ARCHIVE_SHA256="bfb0adde959fbcc6b4b3ef772a39b06abbbbdef9a2ef0c57787e89bab1e73106"
readonly VCPKG_URL="https://github.com/microsoft/vcpkg.git"
readonly VCPKG_COMMIT="9e593bb18ea69cc5095e012465dcd675a822ed0d"
readonly VCPKG_TRIPLET="x64-windows-static"
readonly VS_COMPONENTS=(Microsoft.VisualStudio.Component.VC.Tools.x86.x64 Microsoft.VisualStudio.Component.VC.14.44.17.14.x86.x64 Microsoft.VisualStudio.Component.Windows11SDK.22621)
read -r -a VS_ALLOWED_HOSTS <<<"${RD_VS_ALLOWED_HOSTS:-download.visualstudio.microsoft.com}"
readonly VS_ALLOWED_HOSTS
readonly SYSTEM32='$env:SystemRoot\System32'
readonly WORK_DIR='C:\probe'
readonly CACHE_DIR='C:\assetcache'
readonly CONTROL_URL="https://static.rust-lang.org/dist/channel-rust-1.75.0.toml.sha256"

task_id="${1:?usage: rd-build-win-offline-probe.sh <task-id> <step> [argument]}"
step="${2:?usage: rd-build-win-offline-probe.sh <task-id> <step> [argument]}"
validate_task_id "$task_id"
lab_state="$(state_dir "$task_id")"
key="$lab_state/id_ed25519"
read -r _ ws_user ws_address < <(awk '$1 == "ws"' "$lab_state/vms.txt")
[[ -n "$ws_address" ]] || die "vms.txt lacks the ws VM"
bridge_address="${ws_address%.*}.1"
proxy_url="http://$bridge_address:$PROXY_PORT"
download_dir="$HERE/../../target/s6a1/dl"
cache_host_dir="$HERE/../../target/s6a1/assetcache"
ssh_options=(-i "$key" -o BatchMode=yes -o ConnectTimeout=10 -o ServerAliveInterval=15 -o ServerAliveCountMax=40 -o StrictHostKeyChecking=no
    -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)

ps_remote() {
    local prelude
    prelude="\$ProgressPreference = 'SilentlyContinue'; \$ErrorActionPreference = 'Stop'; \$env:HTTP_PROXY = '$proxy_url'; \$env:HTTPS_PROXY = '$proxy_url'; \
\$k = 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings'; Set-ItemProperty \$k ProxyEnable 1; Set-ItemProperty \$k ProxyServer '$bridge_address:$PROXY_PORT'; \
New-Item -ItemType Directory -Force '$WORK_DIR' | Out-Null; "
    timeout "$CALL_TIMEOUT_SECONDS" ssh -n "${ssh_options[@]}" "$ws_user@$ws_address" \
        "powershell -NoProfile -NonInteractive -EncodedCommand $(printf '%s' "$prelude$1" | iconv -f UTF-8 -t UTF-16LE | base64 -w0)" | tr -d '\r'
}

stage() {
    printf 'stage %s %s\n' "$1" "$(date +%H:%M:%S)"
}

push_file() {
    timeout "$COPY_TIMEOUT_SECONDS" scp "${ssh_options[@]}" "$1" "$ws_user@$ws_address:$2"
}

assert_digest() {
    echo "$2  $1" | sha256sum --check --strict - || die "ASSERT: $1 differs from its pinned SHA-256 $2"
}

curl_ps() {
    printf "& \"%s\\\\curl.exe\" --fail --silent --show-error --location --proxy '%s' --output '%s' '%s'" "$SYSTEM32" "$proxy_url" "$2" "$1"
}

check_ps() {
    printf "if ((Get-FileHash '%s' -Algorithm SHA256).Hash -ne '%s') { throw 'digest mismatch %s' }; " "$1" "${2^^}" "$1"
}

case "$step" in
fetch)
    mkdir -p "$download_dir"
    fetch_one() {
        [[ -f "$download_dir/$1" ]] || timeout "$DOWNLOAD_TIMEOUT_SECONDS" curl --fail --silent --show-error --location --output "$download_dir/$1" "$2"
        assert_digest "$download_dir/$1" "$3"
    }
    fetch_one vs_BuildTools.exe "$BOOTSTRAPPER_URL" "$BOOTSTRAPPER_SHA256"
    fetch_one VisualStudio.17.Release.chman "$CHANNEL_URL" "$CHANNEL_SHA256"
    fetch_one MinGit.zip "$MINGIT_URL" "$MINGIT_SHA256"
    fetch_one LLVM.exe "$LLVM_URL" "$LLVM_SHA256"
    fetch_one rust.msi "$RUST_URL" "$RUST_SHA256"
    fetch_one src.tgz "$ARCHIVE_URL" "$ARCHIVE_SHA256"
    log "fetch ok, every file matches its pin"
    ;;
push)
    stage push
    ps_remote "New-Item -ItemType Directory -Force '$WORK_DIR' | Out-Null"
    for name in vs_BuildTools.exe VisualStudio.17.Release.chman MinGit.zip LLVM.exe rust.msi src.tgz; do
        push_file "$download_dir/$name" "C:/probe/$name"
    done
    ps_remote "$(check_ps "$WORK_DIR\\vs_BuildTools.exe" "$BOOTSTRAPPER_SHA256")$(check_ps "$WORK_DIR\\VisualStudio.17.Release.chman" "$CHANNEL_SHA256")\
$(check_ps "$WORK_DIR\\MinGit.zip" "$MINGIT_SHA256")$(check_ps "$WORK_DIR\\LLVM.exe" "$LLVM_SHA256")$(check_ps "$WORK_DIR\\rust.msi" "$RUST_SHA256")\
$(check_ps "$WORK_DIR\\src.tgz" "$ARCHIVE_SHA256")'all digests ok on the VM'"
    stage push-done
    ;;
vs)
    stage vs
    adds=""
    for component in "${VS_COMPONENTS[@]}"; do adds="$adds '--add','$component',"; done
    ps_remote "(Get-PSDrive C).Free; \$s = Get-AuthenticodeSignature '$WORK_DIR\\vs_BuildTools.exe'; \"sig \$(\$s.Status) \$(\$s.SignerCertificate.Subject) \$(\$s.SignerCertificate.Thumbprint)\"; \
(Get-Item '$WORK_DIR\\vs_BuildTools.exe').VersionInfo.FileVersion; \
\$p = Start-Process '$WORK_DIR\\vs_BuildTools.exe' -ArgumentList ${adds%,},'--channelUri','$WORK_DIR\\VisualStudio.17.Release.chman','--installChannelUri','$WORK_DIR\\VisualStudio.17.Release.chman',\
'--noUpdateInstaller','--quiet','--wait','--norestart','--nocache' -Wait -PassThru; \"vs exit \$(\$p.ExitCode)\"; \"free after \$((Get-PSDrive C).Free)\"; \
Get-ChildItem 'C:\\Program Files (x86)\\Microsoft Visual Studio\\2022\\BuildTools\\VC\\Tools\\MSVC' | Select-Object -ExpandProperty Name; \
Get-ChildItem 'C:\\Program Files (x86)\\Windows Kits\\10\\Lib' | Select-Object -ExpandProperty Name; \
Get-ChildItem 'C:\\Program Files (x86)\\Microsoft Visual Studio\\2022\\BuildTools\\VC\\Tools\\MSVC\\*\\bin\\Hostx64\\x64\\cl.exe','C:\\Program Files (x86)\\Microsoft Visual Studio\\2022\\BuildTools\\VC\\Tools\\MSVC\\*\\bin\\Hostx64\\x64\\link.exe' | \
ForEach-Object { \"\$(\$_.Name) \$(\$_.VersionInfo.FileVersion) \$(\$_.FullName)\" }"
    stage vs-done
    ;;
rust)
    stage rust
    ps_remote "\$p = Start-Process \"$SYSTEM32\\msiexec.exe\" -ArgumentList '/i','$WORK_DIR\\rust.msi','/qn','/norestart' -Wait -PassThru; \"msi exit \$(\$p.ExitCode)\"; \
& 'C:\\Program Files\\Rust stable MSVC 1.75\\bin\\cargo.exe' --version"
    stage rust-done
    ;;
llvm)
    stage llvm
    ps_remote "\$p = Start-Process '$WORK_DIR\\LLVM.exe' -ArgumentList '/S','/D=C:\\LLVM' -Wait -PassThru; \"llvm exit \$(\$p.ExitCode)\"; Get-ChildItem C:\\LLVM\\bin\\libclang.dll"
    stage llvm-done
    ;;
git)
    stage mingit
    ps_remote "Expand-Archive '$WORK_DIR\\MinGit.zip' C:\\mingit -Force; & C:\\mingit\\cmd\\git.exe --version"
    stage mingit-done
    ;;
s4u)
    stage s4u
    push_file "$HERE/rd-build-win-s4u-reg.ps1" "C:/probe/reg.ps1"
    push_file "$HERE/rd-build-win-s4u-task.ps1" "C:/probe/task.ps1"
    ps_remote "\$secret = [Guid]::NewGuid().ToString('N') + 'aB1!'; \
if (-not (Get-LocalUser rdbuild -ErrorAction SilentlyContinue)) { New-LocalUser rdbuild -Password (ConvertTo-SecureString \$secret -AsPlainText -Force) -PasswordNeverExpires | Out-Null }; \
foreach (\$d in 'C:\\rdout','C:\\rdro') { New-Item -ItemType Directory -Force \$d | Out-Null; & \"$SYSTEM32\\icacls.exe\" \$d /inheritance:r /grant 'SYSTEM:(OI)(CI)F' 'Administrators:(OI)(CI)F' | Out-Null }; \
& \"$SYSTEM32\\icacls.exe\" C:\\rdout /grant 'rdbuild:(OI)(CI)M' | Out-Null; & \"$SYSTEM32\\icacls.exe\" C:\\rdro /grant 'rdbuild:(OI)(CI)RX' | Out-Null; \
Copy-Item '$WORK_DIR\\task.ps1' C:\\rdro\\task.ps1 -Force; Remove-Item '$WORK_DIR\\s4u.txt','$WORK_DIR\\s4u.xml','C:\\rdout\\*' -ErrorAction SilentlyContinue; \
\$sys = New-ScheduledTaskPrincipal -UserId SYSTEM -LogonType ServiceAccount -RunLevel Highest; \
\$act = New-ScheduledTaskAction -Execute \"$SYSTEM32\\cmd.exe\" -Argument '/c C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $WORK_DIR\\reg.ps1 > $WORK_DIR\\reg.err 2>&1'; \
Register-ScheduledTask -TaskName rd-reg -Action \$act -Principal \$sys -Force | Out-Null; Start-ScheduledTask rd-reg; \
(0..60) | ForEach-Object { if (-not (Test-Path '$WORK_DIR\\s4u.txt')) { Start-Sleep 2 } }; Unregister-ScheduledTask rd-reg -Confirm:\$false; \
Get-Content '$WORK_DIR\\reg.err' -ErrorAction SilentlyContinue; Get-Content '$WORK_DIR\\s4u.xml'; Get-Content '$WORK_DIR\\s4u.txt'; \
Get-ChildItem C:\\rdout | ForEach-Object { \"\$(\$_.Name): \$(Get-Content \$_.FullName)\" }; \
\"planted in rdro: \$(Test-Path C:\\rdro\\planted.txt) windows: \$(Test-Path C:\\Windows\\planted.txt)\""
    ;;
s4u-password)
    push_file "$HERE/rd-build-win-s4u-password.ps1" "C:/probe/pw.ps1"
    ps_remote "Remove-Item '$WORK_DIR\\pw.txt','C:\\rdout\\*' -ErrorAction SilentlyContinue; \
\$sys = New-ScheduledTaskPrincipal -UserId SYSTEM -LogonType ServiceAccount -RunLevel Highest; \
\$act = New-ScheduledTaskAction -Execute \"$SYSTEM32\\cmd.exe\" -Argument '/c C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe -NoProfile -ExecutionPolicy Bypass -File $WORK_DIR\\pw.ps1 > $WORK_DIR\\pw.err 2>&1'; \
Register-ScheduledTask -TaskName rd-pw -Action \$act -Principal \$sys -Force | Out-Null; Start-ScheduledTask rd-pw; \
(0..60) | ForEach-Object { if (-not (Test-Path '$WORK_DIR\\pw.txt')) { Start-Sleep 2 } }; Start-Sleep 5; Unregister-ScheduledTask rd-pw -Confirm:\$false; \
Get-Content '$WORK_DIR\\pw.err' -ErrorAction SilentlyContinue; Get-Content '$WORK_DIR\\pw.txt'; Get-Content '$WORK_DIR\\pw.xml'; \
Get-ChildItem C:\\rdout | ForEach-Object { \"\$(\$_.Name): \$(Get-Content \$_.FullName)\" }"
    ;;
control)
    probe_state="${3:-}"
    stage "control-$probe_state"
    ps_remote "Remove-Item '$WORK_DIR\\control.txt' -ErrorAction SilentlyContinue; $(curl_ps "$CONTROL_URL" "$WORK_DIR\\control.txt"); \"curl exit \$LASTEXITCODE size \$((Get-Item '$WORK_DIR\\control.txt').Length)\"" ||
        log "control curl failed ($probe_state)"
    ;;
clone)
    stage clone
    ps_remote "\$ErrorActionPreference = 'Continue'; \$env:PATH = \"C:\\mingit\\cmd;\$env:PATH\"; Remove-Item -Recurse -Force C:\\vcpkg -ErrorAction SilentlyContinue; \
git -c http.proxy=$proxy_url clone $VCPKG_URL C:\\vcpkg 2>&1 | Select-Object -Last 2; git -C C:\\vcpkg checkout $VCPKG_COMMIT 2>&1 | Select-Object -Last 2; \
\"clone ok\""
    stage clone-done
    ps_remote "\$ErrorActionPreference = 'Continue'; \$env:PATH = \"C:\\mingit\\cmd;\$env:PATH\"; \$env:VCPKG_DISABLE_METRICS = '1'; & C:\\vcpkg\\bootstrap-vcpkg.bat -disableMetrics; \"bootstrap exit \$LASTEXITCODE\""
    stage bootstrap-done
    ps_remote "Remove-Item -Recurse -Force '$WORK_DIR\\src' -ErrorAction SilentlyContinue; New-Item -ItemType Directory '$WORK_DIR\\src' | Out-Null; \
& \"$SYSTEM32\\tar.exe\" -xzf '$WORK_DIR\\src.tgz' -C '$WORK_DIR\\src'; (Get-ChildItem '$WORK_DIR\\src')[0].FullName"
    stage extract-done
    ;;
vcpkg-capture | vcpkg-offline)
    stage "$step"
    if [[ "$step" == vcpkg-capture ]]; then
        asset_sources="clear;x-azurl,file:///C:/assetcache,,readwrite"
    else
        asset_sources="clear;x-azurl,file:///C:/assetcache,,read;x-block-origin"
    fi
    ps_remote "New-Item -ItemType Directory -Force '$CACHE_DIR' | Out-Null; \$env:X_VCPKG_ASSET_SOURCES = '$asset_sources'; \$env:VCPKG_DISABLE_METRICS = '1'; \$env:VCPKG_BINARY_SOURCES = 'clear'; \
\$env:VCPKG_DEFAULT_HOST_TRIPLET = '$VCPKG_TRIPLET'; \$env:PATH = \"C:\\mingit\\cmd;\$env:PATH\"; Set-Location (Get-ChildItem '$WORK_DIR\\src')[0].FullName; \
\$ErrorActionPreference = 'Continue'; & C:\\vcpkg\\vcpkg.exe install --triplet $VCPKG_TRIPLET --x-install-root=C:\\vcpkg\\installed 2>&1 | Out-File -Encoding ascii '$WORK_DIR\\$step.log'; \
\"vcpkg exit \$LASTEXITCODE\"; Get-Content '$WORK_DIR\\$step.log' -Tail 25; \"assets \$((Get-ChildItem '$CACHE_DIR' -File).Count)\""
    stage "$step-done"
    ;;
cache-pull)
    rm -rf "$cache_host_dir"
    mkdir -p "$cache_host_dir"
    timeout "$COPY_TIMEOUT_SECONDS" scp -r "${ssh_options[@]}" "$ws_user@$ws_address:C:/assetcache/." "$cache_host_dir/"
    count=0
    while read -r name; do
        actual="$(sha512sum "$cache_host_dir/$name" | cut -d' ' -f1)"
        [[ "$actual" == "$name" ]] || die "ASSERT: asset $name has SHA-512 $actual"
        count=$((count + 1))
    done < <(ls -1 "$cache_host_dir")
    log "cache-pull: $count assets, each named by its own SHA-512"
    ls -l "$cache_host_dir"
    ;;
cache-push)
    ps_remote "New-Item -ItemType Directory -Force '$CACHE_DIR' | Out-Null"
    timeout "$COPY_TIMEOUT_SECONDS" scp -r "${ssh_options[@]}" "$cache_host_dir/." "$ws_user@$ws_address:C:/assetcache/"
    ps_remote "\"assets on VM \$((Get-ChildItem '$CACHE_DIR' -File).Count)\""
    ;;
allow-vs)
    filter_file="$(proxy_dir "$task_id")/filter"
    proxy_filter_regexes "$LAB_DIR/egress-allow.txt" >"$filter_file"
    for host in "${VS_ALLOWED_HOSTS[@]}"; do
        printf '^(http://)?%s(:(80|443))?(/|$)\n' "${host//./\\.}" >>"$filter_file"
    done
    systemctl kill --signal=SIGUSR1 "$(proxy_unit "$task_id")"
    sleep 2
    log "lab proxy filter reloaded with: ${VS_ALLOWED_HOSTS[*]}"
    ;;
proxy-git)
    proxy_start "$task_id" "$bridge_address"
    : >"$(proxy_dir "$task_id")/filter"
    for host in aomedia.googlesource.com chromium.googlesource.com ocsp.pki.goog crl.pki.goog c.pki.goog; do
        printf '^(http://)?%s(:(80|443))?(/|$)\n' "${host//./\\.}" >>"$(proxy_dir "$task_id")/filter"
    done
    systemctl kill --signal=SIGUSR1 "$(proxy_unit "$task_id")"
    sleep 2
    log "lab proxy restarted with the two git hosts of vcpkg_from_git only"
    ;;
proxy-cut)
    systemctl stop "$(proxy_unit "$task_id")"
    systemctl is-active "$(proxy_unit "$task_id")" || log "lab proxy of $task_id stopped"
    ;;
*)
    die "unknown step $step"
    ;;
esac
