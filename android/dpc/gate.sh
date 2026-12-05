#!/usr/bin/env bash
# Usage: android/dpc/gate.sh [gradle options such as --offline]
# The Kotlin quality gate: ktlint and detekt (any finding fails), Robolectric unit tests, the unsigned release build, and JaCoCo 100 % lines and branches
# read from the XML report (a failure names the class and line). Needs android/dpc/toolchain.sh to have run; offline once the Gradle cache is filled.
set -euo pipefail

source "$(dirname "${BASH_SOURCE[0]}")/env.sh"

readonly REPORT="$BUILD_ROOT/dpc/app/reports/coverage/test/debug/report.xml"

"$DPC_DIR/run-gradle.sh" "$@" ktlintCheck detekt createDebugUnitTestCoverageReport assembleRelease
"$JAVA_HOME/bin/java" -version >/dev/null 2>&1
python3 -I "$DPC_DIR/check-coverage.py" "$REPORT"
echo "gate.sh: Kotlin gate passed"
