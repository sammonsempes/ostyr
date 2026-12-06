#!/usr/bin/env bash
unset CARGO_TARGET_DIR CARGO_LLVM_COV_TARGET_DIR CARGO_LLVM_COV_BUILD_DIR
exec sccache "$@"
