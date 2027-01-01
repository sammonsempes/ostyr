#!/bin/bash
set -euo pipefail
export LC_ALL=C

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
readonly REPO_DIR
readonly INPUTS=(docs/quickstart.md deploy/site/README.md deploy/agent-windows/README.md rust-toolchain.toml deploy/agent-linux/build.sh
    deploy/agent-windows/build.sh lab/ebpf-toolchain.sh deploy/compose/compose.yaml
    deploy/agent-linux/file-integrity-stage.sh)
readonly SERVICE_NETWORK=172.29.0.0/16

refuse() {
    echo "quickstart-test: $1" >&2
    return 1
}

pin() {
    local value
    value="$(sed -n "s/^$2\$/\\1/p" "$1")"
    [ -n "$value" ] && [ "$(wc -l <<<"$value")" -eq 1 ] || refuse "no single pin $2 in $1" || return 1
    printf '%s' "$value"
}

holds() {
    grep -qF -- "$2" "$1" || refuse "$1 does not hold: $2"
}

check_pins() {
    local tree="$1" channel nightly musl windows linker
    channel="$(pin "$tree/rust-toolchain.toml" 'channel = "\(.*\)"')" || return 1
    nightly="$(pin "$tree/deploy/agent-linux/build.sh" 'readonly PINNED_NIGHTLY=\(.*\)')" || return 1
    musl="$(pin "$tree/deploy/agent-linux/build.sh" 'readonly MUSL_TARGET=\(.*\)')" || return 1
    windows="$(pin "$tree/deploy/agent-windows/build.sh" 'readonly WINDOWS_TARGET=\(.*\)')" || return 1
    linker="$(pin "$tree/lab/ebpf-toolchain.sh" 'BPF_LINKER_VERSION=\(.*\)')" || return 1
    holds "$tree/docs/quickstart.md" "rustup toolchain install $channel " || return 1
    holds "$tree/docs/quickstart.md" "--target $musl" || return 1
    holds "$tree/docs/quickstart.md" "lab/ebpf-toolchain.sh ${nightly#nightly-}" || return 1
    holds "$tree/docs/quickstart.md" "\`$nightly\`" || return 1
    holds "$tree/docs/quickstart.md" "\`bpf-linker\` $linker" || return 1
    holds "$tree/deploy/site/README.md" "rustup toolchain install $channel " || return 1
    holds "$tree/deploy/site/README.md" "--target $musl" || return 1
    holds "$tree/deploy/agent-windows/README.md" "rustup toolchain install $channel " || return 1
    holds "$tree/deploy/agent-windows/README.md" "--target $windows"
}

check_no_proxy() {
    local tree="$1" no_proxy services service subnets
    no_proxy="$(sed -n 's/.*"noProxy":"\([^"]*\)".*/\1/p' "$tree/docs/quickstart.md")"
    services="$(awk '/^services:/ { inside = 1; next } /^[^ ]/ { inside = 0 } inside && /^  [A-Za-z0-9_-]+:$/ { sub(/:$/, ""); print $1 }' \
        "$tree/deploy/compose/compose.yaml")"
    [ -n "$services" ] || refuse "no service read from compose.yaml" || return 1
    for service in $services "$SERVICE_NETWORK"; do
        case ",$no_proxy," in
        *",$service,"*) ;;
        *) refuse "noProxy of the quickstart lacks $service" || return 1 ;;
        esac
    done
    subnets="$(sed -n 's/^ *- subnet: //p' "$tree/deploy/compose/compose.yaml")"
    [ -n "$subnets" ] || refuse "no subnet read from compose.yaml" || return 1
    for service in $subnets; do
        case "$service" in
        172.29.*) ;;
        *) refuse "the subnet $service of compose.yaml is outside $SERVICE_NETWORK" || return 1 ;;
        esac
    done
}

check_fim_copy() {
    holds "$1/deploy/agent-linux/file-integrity-stage.sh" 'mkdir -m 0700 -- "$1"' || return 1
    holds "$1/docs/quickstart.md" "sudo tar -C /srv/ostyr-fim-stage -cf - . |"
}

check_tree() {
    check_pins "$1" && check_no_proxy "$1" && check_fim_copy "$1"
}

mutant_is_caught() {
    local name="$1" file="$2" expression="$3" copy input
    copy="$SCRATCH/$name"
    for input in "${INPUTS[@]}"; do
        install -D -m 0644 "$REPO_DIR/$input" "$copy/$input"
    done
    sed -i "$expression" "$copy/$file"
    if cmp -s "$REPO_DIR/$file" "$copy/$file"; then
        refuse "the mutant $name changed nothing"
    elif check_tree "$copy" 2>/dev/null; then
        refuse "the mutant $name is not caught"
    else
        echo "ok mutant $name"
    fi
}

check_tree "$REPO_DIR"
echo "ok the guides name the pins of the tree and every service in noProxy, and read the file-integrity stage as root"

mkdir -p "$REPO_DIR/target"
SCRATCH="$(mktemp -d "$REPO_DIR/target/quickstart-test.XXXXXX")"
readonly SCRATCH
trap 'rm -rf "$SCRATCH"' EXIT

mutant_is_caught channel rust-toolchain.toml 's/^channel = .*/channel = "1.0.0"/'
mutant_is_caught nightly deploy/agent-linux/build.sh 's/^readonly PINNED_NIGHTLY=.*/readonly PINNED_NIGHTLY=nightly-2000-01-01/'
mutant_is_caught musl deploy/agent-linux/build.sh 's/^readonly MUSL_TARGET=.*/readonly MUSL_TARGET=other-target/'
mutant_is_caught windows deploy/agent-windows/build.sh 's/^readonly WINDOWS_TARGET=.*/readonly WINDOWS_TARGET=other-target/'
mutant_is_caught linker lab/ebpf-toolchain.sh 's/^BPF_LINKER_VERSION=.*/BPF_LINKER_VERSION=0.0.0/'
mutant_is_caught new-service deploy/compose/compose.yaml 's/^services:$/services:\n  newservice:/'
mutant_is_caught missing-network docs/quickstart.md 's|172\.29\.0\.0/16,||'
mutant_is_caught outside-subnet deploy/compose/compose.yaml '0,/- subnet: .*/s//- subnet: 10.0.0.0\/24/'
mutant_is_caught fim-copy-as-user docs/quickstart.md 's|^sudo tar -C /srv/ostyr-fim-stage|tar -C /srv/ostyr-fim-stage|'
