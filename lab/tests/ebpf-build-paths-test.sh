#!/usr/bin/env bash
# Usage: lab/tests/ebpf-build-paths-test.sh
# Builds the kernel object with lab/ebpf-build.sh twice, the second time from another checkout path (with a space), another cargo home and another
# rustup home, and compares the bytes. Mutants, each of which must make a check FAIL: MUTANT=no-checkout, MUTANT=no-registry, MUTANT=no-toolchain
# (one path is neither remapped nor looked for), MUTANT=no-remap (nothing is remapped: the build itself refuses the object).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
KERNEL=crates/ebpf-probes/ebpf
CARGO_DIR="${CARGO_HOME:-$HOME/.cargo}"
RUSTUP_DIR="${RUSTUP_HOME:-$HOME/.rustup}"
mkdir -p "$ROOT/target"
SCRATCH="$(mktemp -d "$ROOT/target/ebpf-build-paths.XXXXXX")"
trap 'rm -rf "$SCRATCH"' EXIT
failures=0

check() {
  local description="$1"
  shift
  if "$@"; then
    echo "ok   $description"
  else
    echo "FAIL $description"
    failures=$((failures + 1))
  fi
}

make_checkout() {
  mkdir -p "$1/lab" "$1/$KERNEL"
  cp -a "$ROOT/$KERNEL/Cargo.toml" "$ROOT/$KERNEL/Cargo.lock" "$ROOT/$KERNEL/src" "$1/$KERNEL/"
  cp "$ROOT/rust-toolchain.toml" "$1/"
  cp "$ROOT/lab/ebpf-build.sh" "$1/lab/"
  case "${MUTANT:-}" in
    "") return 0 ;;
    no-checkout) sed -i 's|^BUILD_PATHS=("\$ROOT" |BUILD_PATHS=("/nonexistent" |' "$1/lab/ebpf-build.sh" ;;
    no-registry) sed -i '/^BUILD_PATHS=/s|"[^"]*/registry/src"|"/nonexistent"|' "$1/lab/ebpf-build.sh" ;;
    no-toolchain) sed -i '/^BUILD_PATHS=/s|"\$NIGHTLY_SYSROOT")|"/nonexistent")|' "$1/lab/ebpf-build.sh" ;;
    no-remap) sed -i 's|^  REMAPS=.*|  REMAPS=--cfg=unmapped|' "$1/lab/ebpf-build.sh" ;;
    *) echo "unknown mutant $MUTANT" >&2; exit 2 ;;
  esac
  if cmp -s "$ROOT/lab/ebpf-build.sh" "$1/lab/ebpf-build.sh"; then
    echo "the mutant $MUTANT did not change the builder" >&2
    exit 2
  fi
}

build_in() {
  (cd "$1" && lab/ebpf-build.sh "$KERNEL/Cargo.toml" "$1/out" >&2) && cp "$1/out/bpfel-unknown-none/release/ebpf-probes-kernel" "$2"
}

build_elsewhere() {
  CARGO_HOME="$SCRATCH/cargo" RUSTUP_HOME="$SCRATCH/rustup" PATH="$CARGO_DIR/bin:$PATH" build_in "$1" "$2"
}

names_no_home() {
  local found=0
  grep -aqE '/home/|/root/' "$1" || found=$?
  [ "$found" -eq 1 ]
}

make_checkout "$SCRATCH/first"
make_checkout "$SCRATCH/another checkout"
mkdir -p "$SCRATCH/cargo/registry"
cp -r "$CARGO_DIR/registry/cache" "$CARGO_DIR/registry/index" "$SCRATCH/cargo/registry/"
cp -al "$RUSTUP_DIR/." "$SCRATCH/rustup/"

check "the object is built" build_in "$SCRATCH/first" "$SCRATCH/first.o"
check "the object is built from another checkout, cargo home and rustup home" build_elsewhere "$SCRATCH/another checkout" "$SCRATCH/second.o"
check "both objects have the same bytes" cmp "$SCRATCH/first.o" "$SCRATCH/second.o"
check "the object names no home directory" names_no_home "$SCRATCH/first.o"
sha256sum "$SCRATCH/first.o" "$SCRATCH/second.o" || true

if [ "$failures" -ne 0 ]; then
  echo "$failures check(s) failed" >&2
  exit 1
fi
echo "all checks passed"
