#!/usr/bin/env bash
# Usage: android/dpc/gate.sh [gradle options such as --offline]
# The Kotlin quality gate: ktlint and detekt (any finding fails), Robolectric unit tests, the unsigned release build, and JaCoCo 100 % lines and branches
# read from the XML report (a failure names the class and line). Needs android/dpc/toolchain.sh and the shared cache (fill-cache.sh) to have run.
set -euo pipefail

source "$(dirname "${BASH_SOURCE[0]}")/env.sh"

readonly REPORT="$BUILD_ROOT/dpc/app/reports/coverage/test/debug/report.xml"
readonly UNSIGNED_APK="$BUILD_ROOT/dpc/app/outputs/apk/release/app-release-unsigned.apk"

rm -f "$REPORT" "$UNSIGNED_APK"
"$DPC_DIR/run-gradle.sh" "$@" ktlintCheck detekt createDebugUnitTestCoverageReport assembleRelease
[[ -f "$UNSIGNED_APK" ]] || { echo "gate.sh: $UNSIGNED_APK was not produced" >&2; exit 1; }
listing="$(unzip -l "$UNSIGNED_APK")" || { echo "gate.sh: cannot list $UNSIGNED_APK" >&2; exit 1; }
if grep -q 'META-INF/version-control-info.textproto' <<<"$listing"; then
    echo "gate.sh: the release APK embeds META-INF/version-control-info.textproto" >&2
    exit 1
fi
"$DPC_DIR/check-licence-groups.sh"
python3 -I "$DPC_DIR/check-coverage.py" "$REPORT"
echo "gate.sh: Kotlin gate passed"
