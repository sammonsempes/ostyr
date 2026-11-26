#!/usr/bin/env bash
# Usage: deploy/agent-linux/tests/static-test.sh [--built <stage dir>]
# Static checks of the Linux agent release recipe (T982): shellcheck, the greps that pin the recipe, and the e2e profile (it names no cargo
# command for ostyr-agent-linux and installs from the stage only). With --built, also checks a stage made by build.sh: modes, SHA256SUMS and the
# loader symbol in the binary. Builds nothing. FILE_BUILD, FILE_INSTALL and FILE_PROFILE point the checks at mutated copies.
set -euo pipefail

TESTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
AGENT_DIR="$(dirname "$TESTS_DIR")"
REPO_DIR="$(dirname "$(dirname "$AGENT_DIR")")"
readonly FILE_BUILD="${FILE_BUILD:-$AGENT_DIR/build.sh}"
readonly FILE_INSTALL="${FILE_INSTALL:-$AGENT_DIR/install.sh}"
readonly FILE_PROFILE="${FILE_PROFILE:-$REPO_DIR/lab/profiles/e2e-linux.setup.sh}"
failures=0

expect() {
    local description="$1"
    shift
    if "$@"; then
        printf 'ok   %s\n' "$description"
    else
        printf 'FAIL %s\n' "$description"
        failures=$((failures + 1))
    fi
}

absent() {
    ! grep -Eq -- "$1" "$2"
}

line_of() {
    grep -n -- "$1" "$2" | head -n 1 | cut -d: -f1
}

sums_after_checks() {
    [ "$(line_of '>SHA256SUMS' "$FILE_BUILD")" -gt "$(line_of 'cmp -s' "$FILE_BUILD")" ]
}

stage_sums_verify() {
    (cd "$1" && sha256sum -c --quiet SHA256SUMS)
}

expect "build.sh passes shellcheck" shellcheck -S warning "$FILE_BUILD"
expect "install.sh passes shellcheck" shellcheck -S warning "$FILE_INSTALL"
expect "build.sh builds with the ebpf feature" grep -Eq 'cargo build --release --locked --target "\$MUSL_TARGET" -p agent-linux --bin ostyr-agent-linux --features ebpf' "$FILE_BUILD"
expect "build.sh checks the loader symbol in the binary" grep -Eq 'grep -aq "\$LOADER_SYMBOL" "\$STAGE/usr/local/bin/ostyr-agent-linux"' "$FILE_BUILD"
expect "build.sh builds the object through lab/ebpf-build.sh" grep -Eq '^lab/ebpf-build.sh "\$KERNEL_MANIFEST" "\$KERNEL_TARGET"' "$FILE_BUILD"
expect "build.sh removes the expected object first" grep -Eq '^rm -f "\$KERNEL_OBJECT"' "$FILE_BUILD"
expect "build.sh runs the no-panic check on the staged copy" grep -Eq '^lab/ebpf-no-panic.sh "\$STAGED_OBJECT"' "$FILE_BUILD"
expect "build.sh checks the license section bytes" grep -Fq 'cmp -s - "$SECTION_FILE"' "$FILE_BUILD"
expect "build.sh stages the object 0644" grep -Fq 'install -m 0644 "$KERNEL_OBJECT" "$STAGE/$OBJECT_DIR/exec.o"' "$FILE_BUILD"
expect "build.sh writes SHA256SUMS after the checks" sums_after_checks
expect "build.sh refuses the override variables" grep -Eq 'for variable in EBPF_LLVM_BIN EBPF_NO_PANIC EBPF_UNLOCKED RUSTFLAGS CARGO_ENCODED_RUSTFLAGS RUSTC_WRAPPER CARGO_TARGET_DIR' "$FILE_BUILD"
expect "build.sh refuses an unpinned EBPF_NIGHTLY" grep -Fq 'EBPF_NIGHTLY:-$PINNED_NIGHTLY' "$FILE_BUILD"
expect "build.sh sets pipefail" grep -Eq '^set -euo pipefail' "$FILE_BUILD"
expect "install.sh installs the object 0644 root:root over a temporary name" grep -Fq 'install -o root -g root -m 0644 "$STAGE/usr/lib/ostyr/ebpf/exec.o" "$OBJECT_DIR/.exec.o.new"' "$FILE_INSTALL"
expect "install.sh installs the directories 0755 root:root" grep -Fq 'install -d -o root -g root -m 0755 "$OBJECT_DIR"' "$FILE_INSTALL"
expect "install.sh checks the digests" grep -Fq 'sha256sum -c' "$FILE_INSTALL"
expect "install.sh never uses cp" absent '(^|[ ;])cp ' "$FILE_INSTALL"
expect "profile names no cargo command for the agent" absent 'cargo build.*(ostyr-agent-linux|agent-linux)' "$FILE_PROFILE"
expect "profile builds through deploy/agent-linux/build.sh" grep -Fq 'deploy/agent-linux/build.sh' "$FILE_PROFILE"
expect "profile installs through install.sh" grep -Fq 'agent-install.sh /tmp/agent-stage' "$FILE_PROFILE"
expect "profile never installs the agent from target/" absent 'install .*bin_dir/ostyr-agent-linux' "$FILE_PROFILE"
expect "profile enables the exec probe" grep -Eq '^  enabled: true' "$FILE_PROFILE"

if [ "${1:-}" = "--built" ]; then
    stage="${2:?usage: static-test.sh --built <stage dir>}"
    expect "stage binary is 0755" test "$(stat -c %a "$stage/usr/local/bin/ostyr-agent-linux")" = 755
    expect "stage object is 0644" test "$(stat -c %a "$stage/usr/lib/ostyr/ebpf/exec.o")" = 644
    expect "stage SHA256SUMS verifies" stage_sums_verify "$stage"
    expect "stage binary holds the loader symbol" grep -aq run_exec_probe "$stage/usr/local/bin/ostyr-agent-linux"
    expect "stage holds the object licence" grep -q 'MIT OR GPL-2.0-only' "$stage/usr/lib/ostyr/ebpf/LICENSE-exec.o"
fi

if [ "$failures" -ne 0 ]; then
    echo "$failures check(s) failed" >&2
    exit 1
fi
echo "all checks passed"
