#!/usr/bin/env bash
unset CARGO_TARGET_DIR CARGO_LLVM_COV_TARGET_DIR CARGO_LLVM_COV_BUILD_DIR
if [ -n "${SCCACHE_DIR:-}" ] && [ -d "${SCCACHE_DIR%/}-tmp" ]; then export TMPDIR="${SCCACHE_DIR%/}-tmp"; fi
exec sccache "$@"
