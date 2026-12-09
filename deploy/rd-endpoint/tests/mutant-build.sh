#!/usr/bin/env bash
# Usage: mutant-build.sh <NNNN|none-but-0001>      (inside the rd-build VM as the lab user; test code, never part of a shipped build)
# NNNN drops the series line whose patch name starts with that number, none-but-0001 keeps only the first patch (the stock-equivalent binary). It builds ONE cold
# run of a scratch copy of the scripts (own series, own SHA256SUMS written for that scratch copy) through the shared run_unit of build-lib.sh, unchanged, so the unit is
# the one build.sh uses; no pin of the binary is checked, the binary goes to ~/mutants/rustdesk-<label> and its digest is printed. Before any build every drop-one
# series is applied to a copy of the tree with git apply --check, so a patch that only applies with another one is found first.
set -euo pipefail

readonly USAGE="usage: mutant-build.sh <NNNN|none-but-0001>"
readonly MUTANT_DIR_NAME="mutants"
readonly KEEP_ONLY_FIRST="none-but-0001"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ -f "$here/build-lib.sh" ]]; then endpoint_dir="$here"; else endpoint_dir="$(dirname "$here")"; fi
readonly endpoint_dir
mode="${1:?$USAGE}"
[[ "$mode" =~ ^[0-9]{4}$ || "$mode" == "$KEEP_ONLY_FIRST" ]] || { echo "$USAGE" >&2; exit 1; }

source_tree="$(realpath "$HOME/rustdesk")"
out_dir="$HOME/$MUTANT_DIR_NAME"
pins="$endpoint_dir/rd-build-pins.env"
# shellcheck source=/dev/null
source "$pins"
mkdir -p "$out_dir"
stage="$(mktemp -d "$HOME/.rd-stage.XXXXXX")"
SCRIPT_DIR="$(mktemp -d "$HOME/.rd-mutant.XXXXXX")"
sums="$SCRIPT_DIR/SHA256SUMS"
# shellcheck source=../build-lib.sh
source "$endpoint_dir/build-lib.sh"

cleanup() {
    remove_egress_table
    rm -rf "$stage" "$SCRIPT_DIR"
}
trap cleanup EXIT

prepare_scratch() {
    local line name label="$1" kept="$2" lines
    mkdir "$SCRIPT_DIR/patches"
    cp "$endpoint_dir/unit-build.sh" "$endpoint_dir/build-lib.sh" "$SCRIPT_DIR/"
    cp -r "$endpoint_dir/pkgconfig" "$SCRIPT_DIR/"
    : >"$SCRIPT_DIR/patches/series"
    mapfile -t lines <"$endpoint_dir/patches/series"
    for line in "${lines[@]}"; do
        name="${line%% *}"
        if [[ "$kept" == *"|$name|"* ]]; then
            printf '%s\n' "$line" >>"$SCRIPT_DIR/patches/series"
            cp "$endpoint_dir/patches/$name" "$SCRIPT_DIR/patches/$name"
        fi
    done
    (cd "$SCRIPT_DIR" && sha256sum patches/series patches/*.patch | awk '{print $1 "  " $2}') >"$sums"
    chmod -R go+rX "$SCRIPT_DIR"
    echo "ok   scratch series for $label:"
    sed 's/^/       /' "$SCRIPT_DIR/patches/series"
}

series_names() {
    cut -d' ' -f1 "$endpoint_dir/patches/series"
}

kept_for() {
    local name kept="|"
    for name in $(series_names); do
        case "$mode" in
        "$KEEP_ONLY_FIRST") [[ "$name" == 0001-* ]] && kept+="$name|" ;;
        *) [[ "$name" == "$mode"-* ]] || kept+="$name|" ;;
        esac
    done
    printf '%s' "$kept"
}

check_every_drop_one() {
    local name scratch="$HOME/.rd-apply-check"
    for name in $(series_names); do
        grep -v "^$name " "$endpoint_dir/patches/series" >"$stage/series.drop"
        SCRIPT_DIR="$endpoint_dir" check_series_applies "$source_tree" "$stage/series.drop" "$scratch"
    done
}

label="drop-$mode"
[[ "$mode" != "$KEEP_ONLY_FIRST" ]] || label="stock"
check_user
check_build_user
check_clean_tree
check_every_drop_one
prepare_scratch "$label" "$(kept_for)"
# shellcheck disable=SC2034
epoch="$(git -C "$source_tree" log -1 --format=%ct HEAD)"
check_series
check_series_applies "$source_tree" "$SCRIPT_DIR/patches/series" "$HOME/.rd-apply-check"
drop_egress
digests=()
build_one 1
check_no_egress
remove_egress_table
cp "$stage/rustdesk-1" "$out_dir/rustdesk-$label"
chmod 0755 "$out_dir/rustdesk-$label"
echo "mutant-build: $label sha256 ${digests[0]} -> $out_dir/rustdesk-$label"
