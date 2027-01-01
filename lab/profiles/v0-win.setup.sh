#!/usr/bin/env bash
# Usage: lab/profiles/v0-win.setup.sh <lab-state-dir> <lab-prefix>
# Run by up.sh once every VM answers SSH: the Windows VM `ws` is set up exactly as in windows-single (Sysmon and winget); `server` and `client` need nothing before v0-flow.sh.
# windows-single.setup.sh exits without a word when vms.txt has no ws line (its `read` fails first), hence the named check here.
set -euo pipefail

source "$(dirname "${BASH_SOURCE[0]}")/../lib.sh"

grep -q '^ws ' "${1:?usage: v0-win.setup.sh <lab-state-dir> <lab-prefix>}/vms.txt" || die "vms.txt lacks the ws VM"

exec "$(dirname "${BASH_SOURCE[0]}")/windows-single.setup.sh" "$@"
