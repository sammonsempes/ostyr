#!/usr/bin/env bash
# Usage: lab/tests/hang-test.sh
# Checks the apply bound, down.sh ending the up.sh of its lab, and the waiter report, on a copy of lab/ under target/ with stubs for every tool. LAB_UNDER_TEST tests another copy.
set -euo pipefail

readonly BOUND_SECONDS=2
readonly GRACE_SECONDS=1
readonly GUARD_SECONDS=60
readonly POLL_ATTEMPTS=150
readonly POLL_DELAY=0.1
readonly STUB_SLEEP_SECONDS=90
readonly TIMED_OUT_STATUS=124

source_lab="${LAB_UNDER_TEST:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
repo_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
mkdir -p "$repo_dir/target"
work="$(mktemp -d "$repo_dir/target/hang-test.XXXXXX")"
lab="$work/lab"
stub="$work/stub"
lock="$work/locks/up.lock"
declare -a own_pids=()

failures=0
check() {
    local description="$1"
    shift
    if "$@"; then
        printf 'ok   %s\n' "$description" >&2
    else
        printf 'FAIL %s\n' "$description" >&2
        failures=$((failures + 1))
    fi
}

fails() {
    ! "$@"
}

alive() {
    [[ -r "/proc/$1/stat" && "$(sed 's/.*) //' "/proc/$1/stat" 2>/dev/null)" != Z* ]]
}

cleanup() {
    local pid parent children=""
    for parent in "${own_pids[@]}"; do
        children+=" $(ps -o pid= --ppid "$parent" || true)"
    done
    for pid in "${own_pids[@]}" $children $(cat "$stub"/pids.* 2>/dev/null); do
        if alive "$pid"; then kill -KILL "$pid" || printf 'process %s already gone\n' "$pid" >&2; fi
    done
    rm -rf "$work"
}
trap cleanup EXIT

wait_until() {
    local attempt met=1
    for ((attempt = 0; attempt < POLL_ATTEMPTS && met != 0; attempt++)); do
        if "$@"; then met=0; else sleep "$POLL_DELAY"; fi
    done
    return "$met"
}

gone() {
    local pid left=0
    for pid in "$@"; do
        if alive "$pid"; then left=1; fi
    done
    return "$left"
}

stub_gone() {
    local -a pids
    mapfile -t pids <"$stub/pids.$1"
    ((${#pids[@]} == 2)) && gone "${pids[@]}"
}

mkdir -p "$lab/images" "$lab/tofu" "$stub" "$work/bin" "$work/home" "$work/locks" "$work/cache" "$work/decoy"
cp "$source_lab/lib.sh" "$source_lab/up.sh" "$source_lab/down.sh" "$source_lab/reaper.sh" "$source_lab/egress-allow.txt" "$lab/"
printf '#!/usr/bin/env bash\nexit 0\n' >"$lab/images/build.sh"
mkdir -p "$lab/profiles"
printf 'vms:\n  - name: vm\n    base_image: ubuntu-2404.qcow2\n    vcpu: 2\n    ssh_user: ubuntu\n' >"$lab/profiles/stub.yaml"
touch "$work/cache/provider" "$stub/networks"

cat >"$work/bin/virsh" <<'SCRIPT'
#!/usr/bin/env bash
case "$3" in
    pool-info) printf 'State: running\n' ;;
    net-list) cat "$STUB/networks" ;;
    vol-list) printf 'Name Path\n-----\nubuntu-2404.qcow2 /none\n' ;;
    net-undefine) sed -i "/^$4\$/d" "$STUB/networks" ;;
    vol-download) exit 1 ;;
esac
SCRIPT
printf '#!/usr/bin/env bash\nexit 1\n' >"$work/bin/systemctl"
printf '#!/usr/bin/env bash\nexit 0\n' >"$work/bin/ssh"
cat >"$work/bin/stub-apply" <<'SCRIPT'
#!/usr/bin/env bash
command="$2"
for argument in "$@"; do
    case "$argument" in
        -state=*) state="${argument#-state=}" ;;
        -var-file=*) task="$(jq -r .task_id "${argument#-var-file=}")" ;;
    esac
done
case "$command" in
    output) printf 'server ubuntu 127.0.0.1\n' ;;
    destroy)
        if flock -n "$LAB_LOCK_DIR/up.lock" true; then held=free; else held=held; fi
        printf '%s %s\n' "$task" "$held" >>"$STUB/destroyed"
        sed -i "/^ostyr-$task\$/d" "$STUB/networks"
        ;;
    apply)
        printf '{}' >"$state"
        printf 'ostyr-%s\n' "$task" >>"$STUB/networks"
        case "$STUB_APPLY" in
            fail) exit 1 ;;
            hang | deaf)
                (trap '' TERM; exec sleep "$STUB_SLEEP") &
                printf '%s\n%s\n' "$!" "$$" >"$STUB/pids.$task"
                if [[ "$STUB_APPLY" == deaf ]]; then trap '' TERM; fi
                exec sleep "$STUB_SLEEP"
                ;;
        esac
        ;;
esac
SCRIPT
chmod +x "$lab/images/build.sh" "$work"/bin/*

lab_env=(env "PATH=$work/bin:/usr/bin:/bin" "HOME=$work/home" "STUB=$stub" "STUB_SLEEP=$STUB_SLEEP_SECONDS" "LAB_LOCK_DIR=$work/locks"
    "LAB_PLUGIN_CACHE=$work/cache" "LAB_TOFU_BIN=$work/bin/stub-apply" "LAB_PROFILE=stub" "LAB_ACCEL=kvm" "LAB_MAX_VMS=100")

run_up() {
    local mode="$1" task="$2"
    shift 2
    timeout -k "$GRACE_SECONDS" "$GUARD_SECONDS" "${lab_env[@]}" "STUB_APPLY=$mode" "$@" "$lab/up.sh" "$task" >"$work/up.$task" 2>&1
}

run_down() {
    timeout -k "$GRACE_SECONDS" "$GUARD_SECONDS" "${lab_env[@]}" "STUB_APPLY=ok" "$lab/down.sh" "$1" >"$work/down.$1" 2>&1
}

pid_of_up() {
    cat "$lab/state/$1/up.pid" 2>/dev/null || printf "no pid file for %s\n" "$1" >&2
}

waiting_reports() {
    (($(grep -c "waiting for lock up.lock held by task $2" "$work/up.$1") >= 2))
}

status=0
run_up ok TNORMAL || status=$?
check "a normal apply succeeds (status $status)" test "$status" -eq 0
check "a normal apply prints the ssh line" grep -q '^ostyr-TNORMAL-server  127.0.0.1  ssh ' "$work/up.TNORMAL"
check "a normal apply keeps the lab state" test -s "$lab/state/TNORMAL/lab.tfstate"
check "a normal apply destroys nothing" test ! -e "$stub/destroyed"
check "a normal apply leaves the lock free" flock -n "$lock" true
run_down TNORMAL
rm -f "$stub/destroyed"

status=0
run_up fail TFAIL || status=$?
check "a failed apply keeps its message and exit code (status $status)" test "$status" -eq 1
check "a failed apply names down.sh" grep -q 'apply failed on .* run lab/down.sh TFAIL' "$work/up.TFAIL"
check "a failed apply destroys nothing" test ! -e "$stub/destroyed"
run_down TFAIL
rm -f "$stub/destroyed"

status=0
run_up ok TZERO LAB_APPLY_TIMEOUT=0 || status=$?
check "a zero bound, which timeout reads as none, is refused" grep -q 'invalid apply bound' "$work/up.TZERO"

for mode in hang deaf; do
    task="T${mode^^}"
    status=0
    run_up "$mode" "$task" "LAB_APPLY_TIMEOUT=$BOUND_SECONDS" "LAB_APPLY_KILL_GRACE=$GRACE_SECONDS" || status=$?
    check "$mode: the bound ends up.sh with $TIMED_OUT_STATUS (status $status)" test "$status" -eq "$TIMED_OUT_STATUS"
    check "$mode: one line names the cause" test "$(grep -c "^error: apply of $task did not end within ${BOUND_SECONDS}s" "$work/up.$task")" -eq 1
    check "$mode: the lock is free" flock -n "$lock" true
    check "$mode: the half-made lab is destroyed after the lock is given back" grep -qx "$task free" "$stub/destroyed"
    check "$mode: the lab state is gone" test ! -e "$lab/state/$task"
    check "$mode: no process of the apply is left" wait_until stub_gone "$task"
done
rm -f "$stub/destroyed"

run_up hang TOWNER &
own_pids+=("$!")
check "the hanging apply started" wait_until test -s "$stub/pids.TOWNER"
owner="$(pid_of_up TOWNER)"
check "up.sh writes its pid file" test -n "$owner"
run_up ok TWAITER LAB_LOCK_REPORT_SECONDS=1 &
waiter=$!
own_pids+=("$waiter")
check "a waiter names the lab holding the lock, again and again" wait_until waiting_reports TWAITER TOWNER

status=0
run_up ok TOWNER || status=$?
check "a second up.sh of a running lab is refused (status $status)" grep -q 'already running' "$work/up.TOWNER"
check "the pid file still names the first up.sh" test "$(pid_of_up TOWNER)" = "$owner"

run_down TOTHER
check "down.sh of another lab leaves this up.sh running" alive "$owner"

sleep "$STUB_SLEEP_SECONDS" &
foreign=$!
own_pids+=("$foreign")
printf 'sleep %s\n:\n' "$STUB_SLEEP_SECONDS" >"$work/decoy/up.sh"
bash "$work/decoy/up.sh" TFOREIGN &
decoy=$!
own_pids+=("$decoy")
for named in "$foreign" "$owner" "$decoy"; do
    mkdir -p "$lab/state/TFOREIGN"
    printf '%s\n' "$named" >"$lab/state/TFOREIGN/up.pid"
    run_down TFOREIGN
    check "a pid file naming process $named, which is not its up.sh, is refused" grep -q 'is not the up.sh of TFOREIGN' "$work/down.TFOREIGN"
    check "process $named is left alive" alive "$named"
done

status=0
run_down TOWNER || status=$?
check "down.sh of the hanging lab succeeds (status $status)" test "$status" -eq 0
check "down.sh ended its up.sh" wait_until gone "$owner"
check "down.sh ended the apply and its provider" wait_until stub_gone TOWNER
check "down.sh removed the lab state" test ! -e "$lab/state/TOWNER"
status=0
wait "$waiter" || status=$?
check "the waiter gets the lock and succeeds (status $status)" test "$status" -eq 0
run_down TWAITER

run_up hang TKILLED &
own_pids+=("$!")
check "the apply to be killed started" wait_until test -s "$stub/pids.TKILLED"
killed="$(pid_of_up TKILLED)"
kill -TERM "$killed"
check "up.sh ends on TERM" wait_until gone "$killed"
check "up.sh takes its apply and provider with it on TERM" wait_until stub_gone TKILLED
check "the lock is free after TERM" wait_until flock -n "$lock" true
run_down TKILLED

if ((failures > 0)); then
    printf '%s check(s) failed\n' "$failures" >&2
    exit 1
fi
printf 'all checks passed\n' >&2
