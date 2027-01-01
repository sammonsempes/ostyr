#!/usr/bin/env bash
# Usage: lab/profiles/rd-win-measure.setup.sh <lab-state-dir> <lab-prefix>
# Run by up.sh once every VM answers SSH: the Windows VM `ws` is set up exactly as in windows-single (Sysmon, which the S6M probe reads for process integrity levels).
set -euo pipefail

exec "$(dirname "${BASH_SOURCE[0]}")/windows-single.setup.sh" "$@"
