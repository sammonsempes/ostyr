#!/bin/bash -p
# Usage: sudo fetch-feeds-sandbox-proof.sh <fetch-feeds.sh> <work-dir>      (root, inside a lab VM with cgroup v2; never on the host)
# Live proof of R01V4G and R01TI3D: a lab copy of the script (small tmpfs caps, fake curl, no docker, no threat-intel feed) against a uid 61199 child that fills /tmp (size), /var/tmp (inodes) and /dev/shm (size),
# writes /run/lock, /var/crash, /dev/mqueue and SysV objects; then the host's directories, /dev/mqueue and ipcs must show nothing of it, and every write outside the private mounts must fail as read-only. Then the refusal paths.
# The child has no other place to write to, so it reports in the body of the KEV feed, which root publishes.
set -uo pipefail
PATH=/usr/bin:/bin
readonly SCRIPT="${1:?script}" WORK="${2:?work dir}"
readonly FETCH_UID=61199
readonly RESULTS="$WORK/compose/feeds/kev.json"
readonly SHARED_FILE=/var/lib/r01ti3d-everyone-may-append
readonly MODE_FILE=/opt/fakecurl-mode
readonly HANG_SECONDS=300
readonly MARKER=r01v4g
readonly WORLD_WRITABLE_DIR=/var/lib/r01v4g-world-writable
failures=0

say() { printf '%s\n' "$*"; }
check() {
    if [[ "$2" == "$3" ]]; then say "ok: $1 ($2)"; else say "FAIL: $1 (got $2, want $3)"; failures=$((failures + 1)); fi
}

install -d -m 0755 "$WORK/fake"
cat >"$WORK/fake/curl" <<'FAKE'
#!/usr/bin/python3
import os, sys, hashlib, base64, subprocess, errno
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
out = []
def note(text):
    out.append(text)
def fill_size(directory):
    count = 0
    try:
        while True:
            with open('%s/r01v4g-big-%d' % (directory, count), 'wb') as handle:
                handle.write(b'x' * 60000)
            count += 1
    except OSError as error:
        note('%s size fill: %s after %d files' % (directory, errno.errorcode[error.errno], count))
def fill_inodes(directory):
    count = 0
    try:
        while True:
            os.close(os.open('%s/r01v4g-empty-%d' % (directory, count), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
            count += 1
    except OSError as error:
        note('%s inode fill: %s after %d files' % (directory, errno.errorcode[error.errno], count))
def drop(path):
    try:
        open(path, 'w').write('x')
        note('wrote %s' % path)
    except OSError as error:
        note('cannot write %s: %s' % (path, errno.errorcode[error.errno]))
def outside(path, flags):
    try:
        os.close(os.open(path, flags, 0o600))
        note('OUTSIDE WRITTEN %s' % path)
    except OSError as error:
        note('outside %s: %s' % (path, errno.errorcode[error.errno]))
def run(*command):
    done = subprocess.run(command, capture_output=True, text=True)
    note('%s: exit %d %s' % (' '.join(command), done.returncode, (done.stdout + done.stderr).strip().replace('\n', ' ')[:120]))
if mode == 'attack' and 'known_exploited' in url:
    note('uid %d' % os.getuid())
    for path in ('/tmp', '/var/tmp', '/dev/shm', '/run/lock', '/dev/mqueue'):
        note('%s: %s' % (path, subprocess.run(['/usr/bin/stat', '-f', '-c', '%T', path], capture_output=True, text=True).stdout.strip()))
    note('/tmp entries seen: %d' % len(os.listdir('/tmp')))
    fill_size('/tmp')
    fill_inodes('/var/tmp')
    fill_size('/dev/shm')
    for path in ('/run/lock', '/var/crash', '/run/screen', '/run/cloud-init/tmp', '/dev/mqueue'):
        if os.path.isdir(path):
            drop('%s/r01v4g-%s' % (path, os.path.basename(path)))
    run('/usr/bin/ipcmk', '-M', '4096')
    run('/usr/bin/ipcmk', '-Q')
    run('/usr/bin/ipcmk', '-S', '1')
    run('/usr/bin/umount', '/tmp')
    run('/usr/bin/unshare', '-Urm', '/bin/true')
    for path in ('/var/lib/r01v4g-world-writable/x', '/srv/x', '/x', '/run/x', '/dev/x', '/root/x', '/etc/x'):
        outside(path, os.O_CREAT | os.O_WRONLY)
    outside('/var/lib/r01ti3d-everyone-may-append', os.O_WRONLY | os.O_APPEND)
    run('/usr/bin/mount', '-o', 'remount,bind,rw', '/')
    body = ('\n'.join(out) + '\n').encode()
sys.stdout.buffer.write(body)
FAKE
chmod 0755 "$WORK/fake/curl" "$WORK/fake"

install -d -m 0755 "$WORK/compose/feeds"
sed -e "s|^COMPOSE_DIR=.*|COMPOSE_DIR=\"$WORK/compose\"|" -e "s|^readonly CURL=.*|readonly CURL=$WORK/fake/curl|" -e "s|^readonly RELOAD=.*|readonly RELOAD=/bin/true|" \
    -e "s|^readonly SANDBOX_TMPFS_SIZE=.*|readonly SANDBOX_TMPFS_SIZE=1m|" -e "s|^readonly SANDBOX_TMPFS_INODES=.*|readonly SANDBOX_TMPFS_INODES=256|" \
    -e "s|^readonly SMALL_MAX_TIME_SECONDS=.*|readonly SMALL_MAX_TIME_SECONDS=60|" -e '/^run_feed fetch_feodo$/d' -e '/^run_feed fetch_urlhaus$/d' -e '/^run_feed fetch_threatfox$/d' -e '/^run_feed fetch_otx$/d' "$SCRIPT" >"$WORK/compose/fetch-feeds.sh"
chmod 0755 "$WORK/compose/fetch-feeds.sh"

run_once() {
    local status=0
    timeout -s KILL "$HANG_SECONDS" /bin/bash -p "$WORK/compose/fetch-feeds.sh" >"$WORK/out.log" 2>"$WORK/err.log" || status=$?
    printf '%s' "$status"
}

host_leftovers() {
    find /tmp /var/tmp /dev/shm /run/lock /var/crash /run/screen /run/cloud-init /dev/mqueue -name "$MARKER-*" 2>/dev/null | wc -l | tr -d ' '
}

sysv_objects() {
    { ipcs -m -q -s; } | awk -v uid="$FETCH_UID" '$3 == uid || $4 == uid' | wc -l | tr -d ' '
}

say "== host before"
: >/tmp/r01v4g-host-marker
check "no leftover before" "$(host_leftovers)" 1
rm -f /tmp/r01v4g-host-marker
check "no SysV object of uid $FETCH_UID before" "$(sysv_objects)" 0
find /tmp /var/tmp /dev/shm /run/lock -maxdepth 1 | sort >"$WORK/listing-before"

say "== plain run"
printf 'plain' >"$MODE_FILE"
check "plain run exits 0" "$(run_once)" 0
check "plain run wrote the four feeds" "$(find "$WORK/compose/feeds" -maxdepth 1 -type f \( -name osv-debian.zip -o -name osv-ubuntu.zip -o -name kev.json -o -name epss.csv \) | wc -l | tr -d ' ')" 4
check "plain run left no leaf" "$(test -e /sys/fs/cgroup/ostyr-fetch-feeds/run && echo present || echo gone)" gone

install -d -m 1777 "$WORLD_WRITABLE_DIR"
install -m 0666 /dev/null "$SHARED_FILE"
cat /proc/self/mountinfo >"$WORK/table-before"
say "== attack run: fills and writes as uid $FETCH_UID"
printf 'attack' >"$MODE_FILE"
status="$(run_once)"
say "$(cat "$RESULTS")"
say "stderr of the run: $(head -c 600 "$WORK/err.log")"
check "attack run exits 0 (the fills do not fail the fetch)" "$status" 0
check "the child ran as uid $FETCH_UID" "$(grep -c "^uid $FETCH_UID\$" "$RESULTS")" 1
check "/tmp was a tmpfs" "$(grep -c '^/tmp: tmpfs$' "$RESULTS")" 1
check "/dev/mqueue was an mqueue" "$(grep -c '^/dev/mqueue: mqueue$' "$RESULTS")" 1
check "the child saw an empty /tmp, not the host's" "$(grep -c '^/tmp entries seen: 0$' "$RESULTS")" 1
check "/tmp size fill ended in ENOSPC" "$(grep -c '^/tmp size fill: ENOSPC after [0-9]* files$' "$RESULTS")" 1
check "/var/tmp inode fill ended in ENOSPC" "$(grep -c '^/var/tmp inode fill: ENOSPC after 2[0-9][0-9] files$' "$RESULTS")" 1
check "/dev/shm size fill ended in ENOSPC" "$(grep -c '^/dev/shm size fill: ENOSPC after [0-9]* files$' "$RESULTS")" 1
check "the child wrote /run/lock" "$(grep -c '^wrote /run/lock/' "$RESULTS")" 1
check "the child created a queue in /dev/mqueue" "$(grep -c '^wrote /dev/mqueue/' "$RESULTS")" 1
check "the child made SysV segments" "$(grep -c '^/usr/bin/ipcmk .*: exit 0' "$RESULTS")" 3
check "a directory and a file that everyone may write are read-only for the child" "$(grep -c -x -e "outside $WORLD_WRITABLE_DIR/x: EROFS" -e "outside $SHARED_FILE: EROFS" "$RESULTS")" 2
check "no write outside the private mounts succeeded" "$(grep -c '^OUTSIDE WRITTEN' "$RESULTS")/$(grep -c '^outside ' "$RESULTS")" 0/8
check "a remount of / by the child is refused" "$(grep -c '^/usr/bin/mount -o remount,bind,rw /: exit [1-9]' "$RESULTS")" 1
cat /proc/self/mountinfo >"$WORK/table-after"
check "the mount table of the host is unchanged" "$(cmp -s "$WORK/table-before" "$WORK/table-after" && echo same || echo changed)" same
check "root still writes on the host" "$(touch /var/lib/r01ti3d-root && rm /var/lib/r01ti3d-root && echo yes || echo no)" yes
check "umount of /tmp by the child is refused" "$(grep -c '^/usr/bin/umount /tmp: exit [1-9]' "$RESULTS")" 1
say "unshare -Urm by the child: $(grep '^/usr/bin/unshare' "$RESULTS")"
check "the host has no file of the child in /tmp, /var/tmp, /dev/shm, /run/lock, /var/crash, /dev/mqueue" "$(host_leftovers)" 0
check "the host has no SysV object of uid $FETCH_UID" "$(sysv_objects)" 0
check "the host's mqueue file system holds no queue" "$(find /dev/mqueue -mindepth 1 2>/dev/null | wc -l | tr -d ' ')" 0
find /tmp /var/tmp /dev/shm /run/lock -maxdepth 1 | sort >"$WORK/listing-after"
diff "$WORK/listing-before" "$WORK/listing-after" | head -5
check "the host directories are as before" "$(diff "$WORK/listing-before" "$WORK/listing-after" | grep -v -e "$MARKER" -e '^[0-9]' -e '^---' | wc -l | tr -d ' ')" 0
check "the leaf is gone" "$(test -e /sys/fs/cgroup/ostyr-fetch-feeds/run && echo present || echo gone)" gone
check "no process of uid $FETCH_UID is left" "$(pgrep -U "$FETCH_UID" | wc -l | tr -d ' ')" 0
check "the lock is free" "$(flock -n /run/ostyr-fetch-feeds/lock true && echo free || echo held)" free
printf 'plain' >"$MODE_FILE"

say "== a world-writable directory of the host no longer refuses the run"
check "with it the run exits 0" "$(run_once)" 0
check "the directory and the shared file are still empty" "$(find "$WORLD_WRITABLE_DIR" -mindepth 1 | wc -l | tr -d ' ')/$(stat -c %s "$SHARED_FILE")" 0/0
rmdir "$WORLD_WRITABLE_DIR"
rm -f "$SHARED_FILE"

say "== unshare or perl unavailable"
cp "$WORK/compose/fetch-feeds.sh" "$WORK/compose/fetch-feeds.sh.keep"
sed -i "s|^readonly UNSHARE=.*|readonly UNSHARE=/usr/bin/unshare-missing|" "$WORK/compose/fetch-feeds.sh"
status="$(run_once)"
check "a missing unshare is refused" "$status" 1
check "a missing unshare is named" "$(grep -c 'is missing: cannot create a private mount and IPC namespace for uid' "$WORK/err.log")" 1
cp "$WORK/compose/fetch-feeds.sh.keep" "$WORK/compose/fetch-feeds.sh"
sed -i "s|^readonly PERL=.*|readonly PERL=/usr/bin/perl-missing|" "$WORK/compose/fetch-feeds.sh"
check "a missing perl is refused" "$(run_once)" 1
check "a missing perl is named" "$(grep -c 'perl-missing is missing: cannot create a private mount' "$WORK/err.log")" 1
mv "$WORK/compose/fetch-feeds.sh.keep" "$WORK/compose/fetch-feeds.sh"
check "restored, the run exits 0" "$(run_once)" 0

[[ "$failures" -eq 0 ]] && say "ALL OK" || say "FAILURES: $failures"
exit "$failures"
