#!/bin/bash -p
# Usage: sudo fetch-feeds-cgroup-proof.sh <fetch-feeds.sh> <work-dir>      (root, inside a lab VM with cgroup v2; never on the host)
# Live proof of R01V4F: premise probe, then a lab copy of the script (fake curl, no docker, no threat-intel feed) against a uid 61199 stopper that runs kill(-1, SIGSTOP) in a fork loop. Every mount is read-only for the child, so the stopper reports its pid through a pipe.
set -uo pipefail
PATH=/usr/bin:/bin
readonly SCRIPT="${1:?script}" WORK="${2:?work dir}"
readonly FETCH_UID=61199
readonly PARENT=/sys/fs/cgroup/ostyr-fetch-feeds
readonly PROBE_PARENT=/sys/fs/cgroup/ostyr-fetch-feeds-probe
readonly HANG_SECONDS=300
failures=0

say() { printf '%s\n' "$*"; }
check() {
    if [[ "$2" == "$3" ]]; then say "ok: $1 ($2)"; else say "FAIL: $1 (got $2, want $3)"; failures=$((failures + 1)); fi
}

install -d -m 0755 "$WORK/fake"
rm -f /opt/fakecurl-stopper-pids
mkfifo -m 0666 /opt/fakecurl-stopper-pids
chmod 0666 /opt/fakecurl-stopper-pids
timeout 3600 cat <>/opt/fakecurl-stopper-pids >>"$WORK/stopper-pids" &
pid_reader=$!
fresh_pids() { : >"$WORK/stopper-pids"; }
trap 'kill "$pid_reader" 2>/dev/null; rm -f /opt/fakecurl-stopper-pids' EXIT
cat >"$WORK/fake/curl" <<'FAKE'
#!/usr/bin/python3
import os, sys, signal, hashlib, base64, time
args = sys.argv[1:]
header = args[args.index('--dump-header') + 1]
url = args[-1]
mode = open('/opt/fakecurl-mode').read().strip() if os.path.exists('/opt/fakecurl-mode') else 'plain'
if 'Debian/all.zip' in url or 'Ubuntu/all.zip' in url:
    body = b'archive ' + url.encode() + b'\n'
    head = 'HTTP/2 200 \r\nx-goog-hash: md5=%s\r\n\r\n' % base64.b64encode(hashlib.md5(body).digest()).decode()
elif 'known_exploited' in url:
    body = b'{"vulnerabilities":[]}\n'
    head = 'HTTP/2 200 \r\n\r\n'
elif 'epss_scores-current' in url:
    body = b''
    head = 'HTTP/2 302 \r\nlocation: epss_scores-2026-12-18.csv.gz\r\n\r\n'
else:
    import gzip
    body = gzip.compress(b'#model\ncve,epss,percentile\nCVE-2024-0001,0.5,0.9\n')
    head = 'HTTP/2 200 \r\n\r\n'
open(header, 'w').write(head)
def start_stopper(hold):
    parent = os.getpid()
    if os.fork() == 0:
        os.setsid()
        if not hold:
            while os.getppid() == parent:
                time.sleep(0.001)
        open('/opt/fakecurl-stopper-pids', 'w').write('%d\n' % os.getpid())
        if not hold:
            os.close(1)
            os.close(2)
        for _ in range(8):
            if os.fork() == 0:
                break
        while True:
            try:
                os.kill(-1, signal.SIGSTOP)
            except OSError:
                pass
            time.sleep(0.01)


is_kev = 'known_exploited' in url
if mode == 'stopper-first' and is_kev:
    start_stopper(True)
sys.stdout.buffer.write(body)
sys.stdout.flush()
if mode == 'stopper' and is_kev:
    start_stopper(False)
if mode == 'stopper-hold' and is_kev:
    start_stopper(True)
FAKE
chmod 0755 "$WORK/fake/curl"
chmod 0755 "$WORK/fake"

say "== premise probe"
say "filesystem type of /sys/fs/cgroup: $(stat -f -c %T /sys/fs/cgroup)"
mkdir -p "$PROBE_PARENT/leaf"
say "cgroup.kill present in a fresh leaf: $(test -e "$PROBE_PARENT/leaf/cgroup.kill" && echo yes || echo no)"
say "cgroup.events of a fresh leaf: $(tr '\n' ' ' <"$PROBE_PARENT/leaf/cgroup.events")"
cat >"$WORK/probe-inner.sh" <<'INNER'
#!/bin/bash
try() { if "$@" 2>/dev/null; then echo "WRITTEN: $*"; else echo "refused: $*"; fi; }
echo "uid $(id -u), cgroup $(cat /proc/self/cgroup)"
try bash -c 'echo $$ >/sys/fs/cgroup/cgroup.procs'
try bash -c 'echo $$ >/sys/fs/cgroup/ostyr-fetch-feeds-probe/cgroup.procs'
try mkdir /sys/fs/cgroup/ostyr-fetch-feeds-probe/leaf/child
try bash -c 'echo 1 >/sys/fs/cgroup/ostyr-fetch-feeds-probe/leaf/cgroup.kill'
try unshare -Ur -C bash -c 'echo $$ >/sys/fs/cgroup/cgroup.procs'
try unshare -Ur -C bash -c 'echo $$ >/sys/fs/cgroup/ostyr-fetch-feeds-probe/cgroup.procs'
try unshare -Ur -C -m bash -c 'mount -t cgroup2 none /mnt && echo $$ >/mnt/cgroup.procs'
INNER
chmod 0755 "$WORK/probe-inner.sh"
probe_out="$(bash -c 'echo $$ >'"$PROBE_PARENT"'/leaf/cgroup.procs; exec /usr/bin/setpriv --reuid='"$FETCH_UID"' --regid='"$FETCH_UID"' --clear-groups --inh-caps=-all --bounding-set=-all --no-new-privs /bin/bash '"$WORK"'/probe-inner.sh' 2>&1)"
say "$probe_out"
check "no probe write succeeded" "$(grep -c '^WRITTEN' <<<"$probe_out")" 0
echo 1 >"$PROBE_PARENT/leaf/cgroup.kill"
sleep 1
rmdir "$PROBE_PARENT/leaf" "$PROBE_PARENT" 2>/dev/null || say "probe leaf not removed yet"

say "== lab copy of the script"
install -d -m 0755 "$WORK/compose/feeds"
sed -e "s|^COMPOSE_DIR=.*|COMPOSE_DIR=\"$WORK/compose\"|" -e "s|^readonly CURL=.*|readonly CURL=$WORK/fake/curl|" -e "s|^readonly RELOAD=.*|readonly RELOAD=/bin/true|" -e "s|^readonly SMALL_MAX_TIME_SECONDS=.*|readonly SMALL_MAX_TIME_SECONDS=20|" -e '/^run_feed fetch_feodo$/d' -e '/^run_feed fetch_urlhaus$/d' -e '/^run_feed fetch_threatfox$/d' -e '/^run_feed fetch_otx$/d' "$SCRIPT" >"$WORK/compose/fetch-feeds.sh"
chmod 0755 "$WORK/compose/fetch-feeds.sh"
getent passwd "$FETCH_UID" >/dev/null && say "uid $FETCH_UID has a passwd entry: the script refuses it"

run_once() {
    local status=0
    : >"$WORK/stopped-seen"
    (for _ in $(seq 1 600); do
        if [[ "$(ps -U "$FETCH_UID" -o stat= | grep -c '^T')" -gt 0 ]]; then echo seen >"$WORK/stopped-seen"; fi
        sleep 0.2
    done) >/dev/null 2>&1 &
    local sampler=$!
    timeout -s KILL "$HANG_SECONDS" /bin/bash -p "$WORK/compose/fetch-feeds.sh" >"$WORK/out.log" 2>"$WORK/err.log" || status=$?
    kill "$sampler" 2>/dev/null || true
    printf '%s' "$status"
}

printf 'plain' >/opt/fakecurl-mode
check "plain run exits 0" "$(run_once)" 0
check "plain run wrote the four feeds" "$(find "$WORK/compose/feeds" -maxdepth 1 -type f \( -name osv-debian.zip -o -name osv-ubuntu.zip -o -name kev.json -o -name epss.csv \) | wc -l | tr -d " ")" 4
check "plain run left no leaf" "$(test -e "$PARENT/run" && echo present || echo gone)" gone
check "plain run left no process of uid $FETCH_UID" "$(pgrep -U "$FETCH_UID" | wc -l | tr -d ' ')" 0
rm -f "$WORK/compose/feeds/"*

printf 'stopper' >/opt/fakecurl-mode
fresh_pids
started="$(date +%s)"
status="$(run_once)"
elapsed=$(( $(date +%s) - started ))
say "stopper run took $elapsed seconds"
check "a uid $FETCH_UID stopper in a fork loop: the run exits 0" "$status" 0
check "the stopper was started" "$(test -s "$WORK/stopper-pids" && echo yes || echo no)" yes
check "the stopper run wrote the four feeds" "$(find "$WORK/compose/feeds" -maxdepth 1 -type f \( -name osv-debian.zip -o -name osv-ubuntu.zip -o -name kev.json -o -name epss.csv \) | wc -l | tr -d " ")" 4
check "the leaf is gone" "$(test -e "$PARENT/run" && echo present || echo gone)" gone
check "no process of uid $FETCH_UID is left" "$(pgrep -U "$FETCH_UID" | wc -l | tr -d ' ')" 0
check "the lock is free" "$(flock -n /run/ostyr-fetch-feeds/lock true && echo free || echo held)" free
check "no stopped process of any kind is left" "$(ps -eo stat= | grep -c '^T')" 0
cat "$WORK/err.log" | head -20
printf 'plain' >/opt/fakecurl-mode
check "the next run exits 0" "$(run_once)" 0

for variant in stopper-hold stopper-first; do
    printf '%s' "$variant" >/opt/fakecurl-mode
    fresh_pids
    rm -f "$WORK/compose/feeds/"*
    status="$(run_once)"
    say "variant $variant: exit $status"
    check "variant $variant: the run ends (a held pipe is a named deadline, never a hang)" "$status" 1
    check "variant $variant: the deadline is named" "$(grep -c 'child or reader failed' "$WORK/err.log" | awk '{print ($1 >= 1)}')" 1
    check "variant $variant: a stopped process of uid $FETCH_UID was seen during the run" "$(cat "$WORK/stopped-seen")" seen
    check "variant $variant: the stopper was started" "$(test -s "$WORK/stopper-pids" && echo yes || echo no)" yes
    check "variant $variant: the other three feeds were written" "$(find "$WORK/compose/feeds" -maxdepth 1 -type f \( -name osv-debian.zip -o -name osv-ubuntu.zip -o -name epss.csv \) | wc -l | tr -d " ")" 3
    check "variant $variant: the leaf is gone" "$(test -e "$PARENT/run" && echo present || echo gone)" gone
    check "variant $variant: no process of uid $FETCH_UID is left" "$(pgrep -U "$FETCH_UID" | wc -l | tr -d ' ')" 0
    check "variant $variant: the lock is free" "$(flock -n /run/ostyr-fetch-feeds/lock true && echo free || echo held)" free
done
printf 'plain' >/opt/fakecurl-mode
check "after the variants a plain run exits 0" "$(run_once)" 0

say "== systemd leaves the leaf alone"
printf 'stopper-hold' >/opt/fakecurl-mode
fresh_pids
rm -f "$WORK/compose/feeds/"*
(
    sleep 5
    systemctl daemon-reload
    systemctl daemon-reexec
    sleep 3
    printf 'leaf %s, processes in it %s\n' "$(test -d "$PARENT/run" && echo present || echo gone)" "$(wc -l <"$PARENT/run/cgroup.procs" 2>/dev/null || echo 0)" >"$WORK/after-reload"
) >/dev/null 2>&1 &
reload_pid=$!
status="$(run_once)"
wait "$reload_pid" || true
say "after daemon-reload and daemon-reexec, during the run: $(cat "$WORK/after-reload")"
check "the leaf was still there with its processes after daemon-reload and daemon-reexec" "$(grep -c '^leaf present, processes in it [1-9]' "$WORK/after-reload")" 1
check "the run across daemon-reload and daemon-reexec ends by the named deadline" "$status" 1
check "after it the leaf is gone" "$(test -e "$PARENT/run" && echo present || echo gone)" gone
printf 'plain' >/opt/fakecurl-mode
check "a plain run after it exits 0" "$(run_once)" 0
[[ "$failures" -eq 0 ]] && say "ALL OK" || say "FAILURES: $failures"
exit "$failures"
