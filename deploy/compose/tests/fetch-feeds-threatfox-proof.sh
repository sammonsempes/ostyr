#!/bin/bash -p
# Usage: sudo fetch-feeds-threatfox-proof.sh <fetch-feeds.sh> <work-dir>      (root, inside a lab VM with cgroup v2, curl, openssl and python3; never on the host: it makes and opens 10 GiB bombs; 1 GiB of disk; every parent of <work-dir> must be traversable by uid 61199, so not under /root)
# Live proof of R01TI3B: a lab copy of the script (curl wrapped to resolve the ThreatFox host to a local TLS server, every other feed but OTX removed, OTX without a key) with the PRODUCTION caps and times.
# The archives come from make-threatfox-zips.py full; the vendor is never contacted and the key is a TEST key written by this script. Section 5 alone uses a second copy with cut times.
set -uo pipefail
PATH=/usr/bin:/bin
SCRIPT="${1:?script}"
WORK="${2:?work dir}"
TESTS="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
readonly SCRIPT WORK TESTS
readonly TEST_KEY=PROOFKEYtf9
readonly FETCH_UID=61199
readonly FULL_ROWS=194265
readonly CSV_CAP=134217728
readonly ZIP_CAP=67108864
readonly SAMPLE_ROUNDS=600
readonly SAMPLE_PAUSE=0.2
readonly SERVER_SECONDS=3600
readonly START_ATTEMPTS=50
readonly BACKDATE_SECONDS=5000
readonly CUT_SECONDS=5
readonly RUN_GUARD_SECONDS=900
readonly COMPOSE="$WORK/compose"
readonly FEEDS="$COMPOSE/feeds"
readonly INTEL="$COMPOSE/intel-feeds"
readonly SECRETS="$COMPOSE/secrets"
readonly KEY_FILE="$SECRETS/abusech_auth_key"
readonly RENDERED="$COMPOSE/fetch-feeds.sh"
readonly CUT="$COMPOSE/fetch-feeds-cut.sh"
readonly ARCHIVES="$WORK/archives"
readonly OUT="$WORK/run.out"
readonly ERR="$WORK/run.err"
readonly ALL="$WORK/all.log"
readonly SAMPLES="$WORK/samples.txt"
readonly PATTERN="$WORK/pattern"
readonly CURL_WRAPPER=/usr/local/bin/ostyr-curl-threatfox
readonly GZIP_WRAPPER=/usr/local/bin/ostyr-gzip-threatfox
readonly RUN_DIR=/run/ostyr-fetch-feeds
readonly LEAF=/sys/fs/cgroup/ostyr-fetch-feeds/run
readonly NOT_ONE='the download is not a whole zip archive of exactly one member: the old file stays'
readonly NOT_UNPACKED='the archive was not unpacked (gzip refused it, or its deadline passed): the old file stays'
readonly OVER_CAP="the unpacked export passes its cap of $CSV_CAP bytes: the old file stays"
readonly NO_HEADER='the expected header line is absent (an error page?): the old file stays'
failures=0
server=""

say() { printf '%s\n' "$*"; }
check() {
    if [[ "$2" == "$3" ]]; then say "ok: $1 ($2)"; else say "FAIL: $1 (got $2, want $3)"; failures=$((failures + 1)); fi
}
stop_server() { [[ -z "$server" ]] || kill "$server" 2>/dev/null || true; }
trap stop_server EXIT

rm -rf "$WORK"
rm -f "$RUN_DIR"/last-*
install -d -m 0755 "$WORK" "$COMPOSE" "$FEEDS" "$INTEL" "$ARCHIVES"
install -d -m 0700 "$SECRETS"
write_key() {
    rm -rf "$KEY_FILE"
    printf '%s\n' "$TEST_KEY" >"$KEY_FILE"
    chmod 0600 "$KEY_FILE"
}
write_key
printf '%s\n' "$TEST_KEY" >"$PATTERN"
chmod 0600 "$PATTERN"
say "tools: $(gzip --version | head -n 1), $(python3 --version), $(curl --version | head -n 1 | cut -d' ' -f1-2), kernel $(uname -r)"
python3 -I "$TESTS/make-threatfox-zips.py" "$ARCHIVES" full || exit 1
head -c "$ZIP_CAP" /dev/zero >"$ARCHIVES/zip_cap_exact.zip"
head -c "$((ZIP_CAP + 1))" /dev/zero >"$ARCHIVES/zip_cap_plus_one.zip"

openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=lab -addext subjectAltName=DNS:threatfox-api.abuse.ch -keyout "$WORK/server.key" -out "$WORK/server.crt" 2>/dev/null
chmod 0644 "$WORK/server.crt"
cat >"$CURL_WRAPPER" <<WRAP
#!/bin/bash
exec /usr/bin/curl --resolve threatfox-api.abuse.ch:443:127.0.0.1 --cacert $WORK/server.crt "\$@"
WRAP
chmod 0755 "$CURL_WRAPPER"
render() {
    sed -e "s|^readonly CURL=.*|readonly CURL=$CURL_WRAPPER|" -e '/^run_feed fetch_osv /d' -e '/^run_feed fetch_kev$/d' -e '/^run_feed fetch_epss$/d' \
        -e '/^run_feed fetch_feodo$/d' -e '/^run_feed fetch_urlhaus$/d' "$SCRIPT" >"$1"
    chmod 0755 "$1"
}
render "$RENDERED"
render "$CUT"
sed -i -e "s|^readonly THREATFOX_MAX_TIME_SECONDS=.*|readonly THREATFOX_MAX_TIME_SECONDS=$CUT_SECONDS|" -e "s|^readonly SMALL_MAX_TIME_SECONDS=.*|readonly SMALL_MAX_TIME_SECONDS=$CUT_SECONDS|" \
    -e "s|^readonly GZIP=.*|readonly GZIP=$GZIP_WRAPPER|" "$CUT"
check "the lab copy differs from the script only by curl and the six removed feed lines" "$(diff "$SCRIPT" "$RENDERED" | grep -c '^[<>]')" 8

cat >"$WORK/server.py" <<'PY'
import http.server
import ssl
import sys
import time

work = sys.argv[1]
PIECES = 60


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *arguments):
        pass

    def do_GET(self):
        mode, _, name = open(work + "/case").read().strip().partition(" ")
        open(work + "/requests", "a").write("GET\n")
        echo = ("request path " + self.path + "\n").encode()
        body = open(name, "rb").read() if name else echo
        if mode == "redirect":
            self.send_response(302)
            self.send_header("Location", "https://127.0.0.1/other" + self.path)
            self.end_headers()
            return
        self.send_response(404 if mode == "notfound" else 200)
        if mode not in ("nolength", "stall"):
            self.send_header("Content-Length", str(len(body) + (1000 if mode == "short" else 0)))
        self.end_headers()
        try:
            if mode == "stall":
                self.wfile.write(b"PK")
                self.wfile.flush()
                time.sleep(120)
            elif mode == "slow":
                step = len(body) // PIECES + 1
                for start in range(0, len(body), step):
                    self.wfile.write(body[start:start + step])
                    self.wfile.flush()
                    time.sleep(0.2)
            else:
                self.wfile.write(body)
        except OSError:
            pass


server = http.server.ThreadingHTTPServer(("127.0.0.1", 443), Handler)
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain(work + "/server.crt", work + "/server.key")
server.socket = context.wrap_socket(server.socket, server_side=True)
server.serve_forever()
PY
timeout "$SERVER_SECONDS" python3 -I "$WORK/server.py" "$WORK" &
server=$!
listening=0
for _ in $(seq 1 "$START_ATTEMPTS"); do
    (( listening == 0 )) || continue
    if ss -ltnH 'sport = :443' | grep -q 127.0.0.1; then listening=1; else sleep 0.2; fi
done
check "the local TLS server listens" "$listening" 1

digest_of() { sha256sum "$1" 2>/dev/null | cut -d' ' -f1; }
temporaries() { find "$FEEDS" "$INTEL" -name '.fetch-feeds.*' | wc -l | tr -d ' '; }
stamp_state() { if [[ -e "$RUN_DIR/last-threatfox" ]]; then printf stamp; else printf none; fi; }
key_count() { cat -- "$@" 2>/dev/null | grep -cF -f "$PATTERN"; }
run_script() {
    local started
    started="$(date +%s%N)"
    status=0
    env -i PATH=/usr/bin:/bin OSTYR_FETCH_CLEAN=1 timeout -s KILL "$RUN_GUARD_SECONDS" /bin/bash -p "${1:-$RENDERED}" >"$OUT" 2>"$ERR" </dev/null || status=$?
    milliseconds=$((($(date +%s%N) - started) / 1000000))
    cat "$OUT" "$ERR" >>"$ALL"
}
plant_old() {
    rm -rf "$INTEL/threatfox.csv" "$INTEL/threatfox.pin" "$RUN_DIR"/last-*
    printf 'old\n' >"$INTEL/threatfox.csv"
    printf 'old pin\n' >"$INTEL/threatfox.pin"
}
named_line() { grep -h -m 1 -e 'threatfox.csv: the' -e 'download of' -e 'refused' -e 'nothing was changed' "$ERR" | cut -c1-190; }
refused_run() {
    local label="$1" line="$2" script="${3:-$RENDERED}"
    run_script "$script"
    say "  $label: exit $status, ${milliseconds} ms, $(named_line), old -> $(head -c 12 "$INTEL/threatfox.csv" 2>/dev/null | tr '\n' ' '), $(temporaries) temporary file(s)"
    check "$label: exit, one exact line, old file, old pin, no temporary file, no stamp, the next feed ran" \
        "$status/$(grep -c -x -F "fetch-feeds: error: $line" "$ERR")/$(tr '\n' ' ' <"$INTEL/threatfox.csv")/$(tr '\n' ' ' <"$INTEL/threatfox.pin")/$(temporaries)/$(stamp_state)/$(grep -c 'otx.json: skipped, .* is absent' "$OUT")" \
        '1/1/old /old pin /0/none/1'
}

say "== 1. first run: the $FULL_ROWS-row copy"
printf 'whole %s\n' "$ARCHIVES/full_copy.zip" >"$WORK/case"
run_script
cat "$OUT" "$ERR"
check "first run exits 0" "$status" 0
check "the published bytes are the member" "$(digest_of "$INTEL/threatfox.csv")" "$(digest_of "$ARCHIVES/full_copy.csv")"
check "the pin is the digest and the size of the CSV" "$(head -n 2 "$INTEL/threatfox.pin" | tr '\n' ' ')" "sha256 $(digest_of "$ARCHIVES/full_copy.csv") bytes $(stat -c %s "$ARCHIVES/full_copy.csv") "
check "the pin has a UTC time" "$(grep -c -E '^fetched [0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$' "$INTEL/threatfox.pin")" 1
check "modes and owner" "$(stat -c '%a %u' "$INTEL/threatfox.csv" "$INTEL/threatfox.pin" | tr '\n' ' ')" "644 0 644 0 "
check "the rows are all there" "$(grep -c -v '^#' "$INTEL/threatfox.csv")" "$FULL_ROWS"
say "wall time ${milliseconds} ms, zip $(stat -c %s "$ARCHIVES/full_copy.zip") bytes, CSV $(stat -c %s "$INTEL/threatfox.csv") bytes"
cat >"$WORK/memory.py" <<'PY'
import os
import resource
import subprocess
import sys

for name in sys.argv[2:]:
    child = os.fork()
    if child == 0:
        with open(name, "rb") as archive, open("/dev/null", "wb") as sink:
            subprocess.run(["/usr/bin/setpriv", "--reuid=" + sys.argv[1], "--regid=" + sys.argv[1], "--clear-groups", "/usr/bin/gzip", "-dc"], stdin=archive, stdout=sink, stderr=sink)
        used = resource.getrusage(resource.RUSAGE_CHILDREN)
        print("gzip on %s: peak RSS %d kB, %.2f s of CPU, no output cap" % (os.path.basename(name), used.ru_maxrss, used.ru_utime + used.ru_stime), flush=True)
        os._exit(0)
    os.waitpid(child, 0)
PY
python3 -I "$WORK/memory.py" "$FETCH_UID" "$ARCHIVES/full_copy.zip" "$ARCHIVES/bomb.zip" "$ARCHIVES/slow_small_blocks.zip"

say "== 2. reruns"
requests="$(wc -l <"$WORK/requests")"
run_script
check "at once: skipped by politeness, exit 0, no request" "$status/$(grep -c 'threatfox: skipped, fetched' "$OUT")/$(($(wc -l <"$WORK/requests") - requests))" 0/1/0
touch -d "@$(($(date +%s) - BACKDATE_SECONDS))" "$RUN_DIR/last-threatfox"
touch -d '2020-01-01 00:00:00' "$INTEL/threatfox.csv" "$INTEL/threatfox.pin"
before="$(stat -c '%i %Y' "$INTEL/threatfox.csv" "$INTEL/threatfox.pin" | tr '\n' ' ')"
run_script
check "stamp backdated: unchanged, exit 0" "$status/$(grep -c 'threatfox.csv: unchanged' "$OUT")" 0/1
check "stamp backdated: same inodes and dates" "$(stat -c '%i %Y' "$INTEL/threatfox.csv" "$INTEL/threatfox.pin" | tr '\n' ' ')" "$before"
rm -f "$RUN_DIR"/last-*
touch "$RUN_DIR/last-urlhaus"
run_script
check "attack 8: a stamp of urlhaus never skips threatfox" "$status/$(grep -c 'threatfox.csv: unchanged' "$OUT")" 0/1

say "== 3. every archive (attacks 1, 2, 3), the production caps"
mapfile -t rows <"$ARCHIVES/rows.txt"
for row in "${rows[@]}"; do
    read -r name outcome expected <<<"$row"
    printf 'whole %s\n' "$ARCHIVES/$name.zip" >"$WORK/case"
    plant_old
    case "$outcome" in
    shape) refused_run "$name" "threatfox.csv: $NOT_ONE" ;;
    gzip) refused_run "$name" "threatfox.csv: $NOT_UNPACKED" ;;
    cap) refused_run "$name" "threatfox.csv: $OVER_CAP" ;;
    header) refused_run "$name" "threatfox.csv: $NO_HEADER" ;;
    *)
        run_script
        check "$name: published, exit, bytes of the first member, temporary files, stamp" "$status/$(digest_of "$INTEL/threatfox.csv" | cut -c1-12)/$(temporaries)/$(stamp_state)" "0/$(digest_of "$ARCHIVES/$expected" | cut -c1-12)/0/stamp"
        ;;
    esac
done
readonly DOWNLOAD_FAILED='download of https://threatfox-api.abuse.ch/v2/files/exports/<key>/full.csv.zip failed'
printf 'whole %s\n' "$ARCHIVES/zip_cap_exact.zip" >"$WORK/case"
plant_old
refused_run "a download of exactly the cap (judged, not a zip)" "threatfox.csv: $NOT_ONE"
for mode in whole nolength; do
    printf '%s %s\n' "$mode" "$ARCHIVES/zip_cap_plus_one.zip" >"$WORK/case"
    plant_old
    refused_run "a download over the cap ($mode)" "$DOWNLOAD_FAILED"
    check "a download over the cap ($mode): status 63" "$(grep -c 'status 63' "$ERR")" 1
done
printf 'short %s\n' "$ARCHIVES/good.zip" >"$WORK/case"
plant_old
refused_run "a body shorter than announced" "$DOWNLOAD_FAILED"
check "a body shorter than announced: status 18" "$(grep -c 'status 18' "$ERR")" 1

say "== 3b. attack 6: planted destinations"
printf 'whole %s\n' "$ARCHIVES/good.zip" >"$WORK/case"
for target in csv pin; do
    for kind in symlink FIFO; do
        plant_old
        rm -f "$INTEL/threatfox.$target" "$WORK/victim"
        if [[ "$kind" == FIFO ]]; then mkfifo "$INTEL/threatfox.$target"; else ln -s "$WORK/victim" "$INTEL/threatfox.$target"; fi
        requests="$(wc -l <"$WORK/requests")"
        run_script
        say "  threatfox.$target as a $kind: exit $status, $(named_line)"
        check "threatfox.$target as a $kind: exit, named, requests, victim" \
            "$status/$(grep -c "intel-feeds/threatfox.$target is a symlink, not a regular file" "$ERR")/$(($(wc -l <"$WORK/requests") - requests))/$([[ -e "$WORK/victim" ]] && printf written || printf absent)" 1/1/0/absent
        rm -f "$INTEL/threatfox.$target"
    done
done

say "== 3c. attack 5: hostile key files"
hostile_key() {
    local label="$1" want="$2"
    plant_old
    requests="$(wc -l <"$WORK/requests")"
    run_script
    say "  $label: exit $status, $(named_line)"
    check "$label: exit, named, no request, no key in a log" "$status/$(grep -c "$want" "$ERR")/$(($(wc -l <"$WORK/requests") - requests))/$(key_count "$OUT" "$ERR")" 1/1/0/0
    write_key
}
printf '%s"\nurl = "file:///etc/passwd"\n' "$TEST_KEY" >"$KEY_FILE"
hostile_key "a second config line" 'does not hold exactly one line'
chmod 0640 "$KEY_FILE"
hostile_key "a group-readable key" 'gives rights to a group'
mv "$KEY_FILE" "$SECRETS/real"
ln -s "$SECRETS/real" "$KEY_FILE"
hostile_key "a symlinked key" 'abusech_auth_key is a symlink'
rm -f "$SECRETS/real"

say "== 4. attack 4: the key, sampled during a slowed download"
sample_processes() {
    local process
    for _ in $(seq 1 "$SAMPLE_ROUNDS"); do
        printf '=== round\n' >>"$SAMPLES"
        ps -eo pid,user,args >>"$SAMPLES"
        for process in /proc/[0-9]*; do
            tr '\0' ' ' <"$process/cmdline" 2>/dev/null | head -c 4096 >>"$SAMPLES"
            tr '\0' ' ' <"$process/environ" 2>/dev/null | head -c 8192 >>"$SAMPLES"
            printf '\n' >>"$SAMPLES"
        done
        grep -rlF -f "$PATTERN" "$FEEDS" "$INTEL" >>"$WORK/tree-hits" 2>/dev/null
        [[ ! -e "$WORK/stop-sampling" ]] || return 0
        sleep "$SAMPLE_PAUSE"
    done
}
: >"$SAMPLES"
: >"$WORK/tree-hits"
printf 'slow %s\n' "$ARCHIVES/full_copy.zip" >"$WORK/case"
plant_old
sample_processes 2>/dev/null &
sampler=$!
run_script
: >"$WORK/stop-sampling"
wait "$sampler" || true
check "the slowed download is published" "$status/$(digest_of "$INTEL/threatfox.csv")" "0/$(digest_of "$ARCHIVES/full_copy.csv")"
say "  ${milliseconds} ms, $(grep -c '^=== round' "$SAMPLES") rounds, $(wc -c <"$SAMPLES") bytes of ps, cmdline and environ"
check "positive control: the sampler saw the keyed curl" "$(grep -c -e '--config -' "$SAMPLES" | awk '{print ($1 >= 1)}')" 1
check "no key in ps, cmdline or environ" "$(key_count "$SAMPLES")" 0
check "no key in feeds/ or intel-feeds/ during the run" "$(wc -l <"$WORK/tree-hits")" 0
for mode in redirect notfound echo; do
    printf '%s\n' "$mode" >"$WORK/case"
    plant_old
    line='threatfox.csv: the answer is not exactly one HTTP 200 status'
    [[ "$mode" != echo ]] || line="threatfox.csv: $NOT_ONE"
    requests="$(wc -l <"$WORK/requests")"
    refused_run "a $mode answer that repeats the key path" "$line"
    check "a $mode answer: one request, no redirect followed" "$(($(wc -l <"$WORK/requests") - requests))" 1
done
journalctl --no-pager -a >"$WORK/journal.txt" 2>&1 || true
check "no key in any run's output, the pin or the journal ($(wc -l <"$WORK/journal.txt") lines)" "$(key_count "$ALL" "$INTEL/threatfox.pin" "$WORK/journal.txt")" 0
check "no key in a file outside secrets/ after the runs" "$(grep -rlF -f "$PATTERN" "$FEEDS" "$INTEL" "$RUN_DIR" /var/lib/ostyr-fetch-feeds /var/log 2>/dev/null | wc -l | tr -d ' ')" 0

say "== 5. attack 7, on the second copy: the download and inflate times cut to $CUT_SECONDS s"
printf '#!/bin/bash\nexec /usr/bin/gzip "$@"\n' >"$GZIP_WRAPPER"
chmod 0755 "$GZIP_WRAPPER"
leftovers() { ps -U "$FETCH_UID" -o pid= | wc -l | tr -d ' '; }
ended() { check "$1: the leaf is gone and uid $FETCH_UID has no process" "$([[ -d "$LEAF" ]] && printf leaf || printf gone)/$(leftovers)" gone/0; }
printf 'stall\n' >"$WORK/case"
plant_old
refused_run "a stalled server" "$DOWNLOAD_FAILED" "$CUT"
ended "a stalled server"
printf 'whole %s\n' "$ARCHIVES/good.zip" >"$WORK/case"
printf '#!/bin/bash\nsleep 120\n' >"$GZIP_WRAPPER"
plant_old
refused_run "a hanging gzip" "threatfox.csv: $NOT_UNPACKED" "$CUT"
ended "a hanging gzip"
printf '#!/bin/bash\nsleep 120 &\nexec /usr/bin/gzip "$@"\n' >"$GZIP_WRAPPER"
plant_old
refused_run "a uid $FETCH_UID leftover that holds the pipe" "threatfox.csv: $NOT_UNPACKED" "$CUT"
ended "a uid $FETCH_UID leftover that holds the pipe"
stop_server
wait "$server" 2>/dev/null || true
server=""
plant_old
refused_run "a dead server" "$DOWNLOAD_FAILED"
check "no key in any output" "$(key_count "$ALL")" 0
rm -f "$CURL_WRAPPER" "$GZIP_WRAPPER"
say "failures: $failures"
[[ "$failures" -eq 0 ]]
