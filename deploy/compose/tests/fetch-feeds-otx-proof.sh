#!/bin/bash -p
# Usage: sudo fetch-feeds-otx-proof.sh <fetch-feeds.sh> <work-dir>      (root, inside a lab VM with cgroup v2, jq and /usr/bin/time; never on the host; every parent of <work-dir> must be traversable by uid 61199, so not under /root)
# Live proof of R01TI3C: the page program of the production script run on every input of the table with the VM's jq, then full runs of a lab copy (fake curl, TEST key) for the OTX page cases and the secrets directory cases.
# The key is a TEST key written by this script; it is never an argument value; every mount is read-only for the fake curl, so it reports its requests through a pipe; the scans at the end look for it in ps, /proc, the journal, the logs and the work tree.
set -uo pipefail
PATH=/usr/bin:/bin
readonly SCRIPT="${1:?script}" WORK="${2:?work dir}"
readonly TEST_KEY=PROOFKEYotx9
readonly FETCH_UID=61199
readonly SAMPLE_ROUNDS=300
readonly SAMPLE_PAUSE=0.2
readonly DEEP=10000
readonly BIG_PAGE_BYTES=8388608
readonly READER_SECONDS=3600
failures=0

say() { printf '%s\n' "$*"; }
check() {
    if [[ "$2" == "$3" ]]; then say "ok: $1 ($2)"; else say "FAIL: $1 (got $2, want $3)"; failures=$((failures + 1)); fi
}

readonly COMPOSE="$WORK/compose"
readonly INTEL="$COMPOSE/intel-feeds"
readonly SECRETS="$COMPOSE/secrets"
readonly RENDERED="$COMPOSE/fetch-feeds.sh"
readonly CASES="$WORK/cases"
readonly OUT="$WORK/run.out"
readonly ERR="$WORK/run.err"
readonly SAMPLES="$WORK/samples.txt"
readonly EXPECTED='https://otx.alienvault.com/api/v1/pulses/subscribed?limit=50&modified_since=S&page=2'

rm -rf "$WORK"
rm -f /run/ostyr-fetch-feeds/last-*
install -d -m 0755 "$WORK" "$COMPOSE" "$COMPOSE/feeds" "$INTEL" "$CASES" "$WORK/fake"
say "jq: $(jq --version) at $(command -v jq)"

say "== 1. the page program of the production script, every input, the VM's jq"
PROGRAM="$(grep -m1 '^readonly OTX_PAGE_PROGRAM=' "$SCRIPT" | sed -e "s/^readonly OTX_PAGE_PROGRAM='//" -e "s/'\$//")"
check "the program was extracted from the production script" "$(grep -c 'limit(2; inputs)' <<<"$PROGRAM")" 1
program_row() {
    local label="$1" input="$2" want_status="$3" want_out="$4" status out
    out="$(printf '%s' "$input" | jq -ner --arg expected "$EXPECTED" "$PROGRAM" 2>/dev/null)"
    status=$?
    printf '  input %-34s -> exit %s stdout [%s]\n' "$label" "$status" "$out"
    check "program row: $label" "$status/$out" "$want_status/$want_out"
}
GOOD='{"count":1,"next":null,"results":[]}'
program_row 'null next' '{"next":null}' 0 last
program_row 'expected next' "{\"next\":\"$EXPECTED\"}" 0 more
program_row 'expected next, escaped h' '{"next":"\u0068ttps://otx.alienvault.com/api/v1/pulses/subscribed?limit=50&modified_since=S&page=2"}' 0 more
program_row 'two objects' '{"next":null}{"next":null}' 5 ''
program_row 'array then object' '[]{"next":null}' 5 ''
program_row 'three objects' "$GOOD$GOOD$GOOD" 5 ''
program_row 'two objects then garbage' "$GOOD$GOOD"garbage 5 ''
program_row 'object then garbage' '{"next":null}garbage' 5 ''
program_row 'object then bracket' '{"next":null}]' 5 ''
program_row 'garbage then object' 'garbage{"next":null}' 5 ''
program_row 'empty' '' 5 ''
program_row 'whitespace only' $'\n  \n' 5 ''
program_row 'lone LF' $'\n' 5 ''
program_row 'null' 'null' 5 ''
program_row 'true' 'true' 5 ''
program_row 'string' '"x"' 5 ''
program_row 'number' '5' 5 ''
program_row 'array' '[]' 5 ''
program_row 'next false' '{"next":false}' 5 ''
program_row 'next empty string' '{"next":""}' 5 ''
program_row 'next number' '{"next":7}' 5 ''
program_row 'no next key' '{"a":1}' 5 ''
program_row 'next + LF' "{\"next\":\"$EXPECTED\\n\"}" 5 ''
program_row 'next + CR' "{\"next\":\"$EXPECTED\\r\"}" 5 ''
program_row 'next + NUL' "{\"next\":\"$EXPECTED\\u0000\"}" 5 ''
program_row 'next + space' "{\"next\":\"$EXPECTED \"}" 5 ''
program_row 'next + tab' "{\"next\":\"$EXPECTED\\t\"}" 5 ''
program_row 'next upper case HTTPS' '{"next":"HTTPS://otx.alienvault.com/api/v1/pulses/subscribed?limit=50&modified_since=S&page=2"}' 5 ''
program_row 'next other page number' '{"next":"https://otx.alienvault.com/api/v1/pulses/subscribed?limit=50&modified_since=S&page=3"}' 5 ''
program_row 'next other parameter order' '{"next":"https://otx.alienvault.com/api/v1/pulses/subscribed?modified_since=S&limit=50&page=2"}' 5 ''
program_row 'next %3a for %3A' '{"next":"https://otx.alienvault.com/api/v1/pulses/subscribed?limit=50&modified_since=S%3a&page=2"}' 5 ''
program_row 'next with @ and #' "{\"next\":\"https://x@${EXPECTED#https://}#f\"}" 5 ''
program_row 'next with ..' '{"next":"https://otx.alienvault.com/api/v1/../v1/pulses/subscribed?limit=50&modified_since=S&page=2"}' 5 ''
program_row 'next other host' '{"next":"https://evil.example/api/v1/pulses/subscribed?limit=50&modified_since=S&page=2"}' 5 ''
program_row 'duplicate next, last null' '{"next":"https://evil.example/","next":null}' 0 last
program_row 'duplicate next, last evil' '{"next":null,"next":"https://evil.example/"}' 5 ''
program_row 'BOM then object (residual a)' $'\xef\xbb\xbf{"next":null}' 0 last
program_row 'nan inside (residual a)' '{"a":nan,"next":null}' 0 last
program_row 'trailing LF and spaces' "  $GOOD  "$'\n' 0 last

say "== 6. peak memory of the page program as uid $FETCH_UID"
python3 -I - "$WORK" "$BIG_PAGE_BYTES" "$DEEP" <<'PY'
import sys
work, big, deep = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
open(work + '/big-braces.json', 'w').write('{}' * (big // 2))
open(work + '/big-object.json', 'w').write('{"next":null,"results":[' + '{},' * ((big - 64) // 3) + '{}]}')
open(work + '/deep-ok.json', 'w').write('{"next":null,"a":' + '[' * (deep - 1) + ']' * (deep - 1) + '}')
open(work + '/deep-over.json', 'w').write('{"next":null,"a":' + '[' * (deep + 1) + ']' * (deep + 1) + '}')
PY
chmod 0644 "$WORK"/big-*.json "$WORK"/deep-*.json
readonly MEM=/tmp/otxproof-mem
rm -rf "$MEM"
install -d -m 0777 "$MEM"
memory_row() {
    local label="$1" file="$2" status peak
    /usr/bin/setpriv --reuid="$FETCH_UID" --regid="$FETCH_UID" --clear-groups /usr/bin/time -f '%M' -o "$MEM/time.out" \
        /usr/bin/jq -ner --arg expected "$EXPECTED" "$PROGRAM" <"$file" >"$MEM/out" 2>"$MEM/err"
    status=$?
    peak="$(tail -n 1 "$MEM/time.out")"
    printf '  %-34s %s bytes, exit %s, stdout [%s], peak %s kB\n' "$label" "$(stat -c %s "$file")" "$status" "$(cat "$MEM/out")" "$peak"
}
memory_row '8 MiB of {} {} (many values)' "$WORK/big-braces.json"
memory_row '8 MiB single object, many {}' "$WORK/big-object.json"
memory_row 'nested 9999 deep' "$WORK/deep-ok.json"
memory_row 'nested 10001 deep' "$WORK/deep-over.json"
rm -rf "$MEM"

say "== lab copy of the script (fake curl, TEST key, OTX only)"
cat >"$WORK/fake/curl" <<FAKE
#!/bin/bash
set -u
CASES="$CASES"
args=("\$@")
header=""
for ((i = 0; i < \${#args[@]}; i++)); do
    if [[ "\${args[i]}" == --dump-header ]]; then header="\${args[i + 1]}"; fi
done
config="\$(cat)"
url="\$(sed -n 's/^url = "\(.*\)"\$/\1/p' <<<"\$config")"
printf '%s\n' "\$url" >"\$CASES/requests"
page=1
case "\$url" in *"&page="*) page="\${url##*&page=}" ;; esac
since="\${url#*modified_since=}"
since="\${since%%&*}"
printf 'HTTP/2 200 \r\n\r\n' >"\$header"
file="\$CASES/\$(cat "\$CASES/current")/\$page"
tail_text="otx.alienvault.com/api/v1/pulses/subscribed?limit=50&modified_since=\$since&page=\$((page + 1))"
shopt -u patsub_replacement 2>/dev/null || true
body="\$(cat "\$file"; printf x)"
body="\${body%x}"
printf '%s' "\${body//@TAIL@/"\$tail_text"}"
FAKE
chmod 0755 "$WORK/fake/curl" "$WORK/fake"
chmod 0755 "$CASES"
mkfifo "$CASES/requests"
chmod 0666 "$CASES/requests"
: >"$CASES/requests.log"
timeout "$READER_SECONDS" cat <>"$CASES/requests" >>"$CASES/requests.log" &
request_reader=$!
trap 'kill "$request_reader" 2>/dev/null' EXIT
sed -e "s|^COMPOSE_DIR=.*|COMPOSE_DIR=\"$COMPOSE\"|" -e "s|^readonly CURL=.*|readonly CURL=$WORK/fake/curl|" -e "s|^readonly RELOAD=.*|readonly RELOAD=/bin/true|" \
    -e '/^run_feed fetch_osv /d' -e '/^run_feed fetch_kev$/d' -e '/^run_feed fetch_epss$/d' -e '/^run_feed fetch_feodo$/d' -e '/^run_feed fetch_urlhaus$/d' -e '/^run_feed fetch_threatfox$/d' "$SCRIPT" >"$RENDERED"
chmod 0755 "$RENDERED"
check "the lab copy runs only the otx feed" "$(grep -c '^run_feed fetch_' "$RENDERED")" 1
install -d -m 0700 "$SECRETS"
printf '%s' "$TEST_KEY" >"$SECRETS/otx_api_key"
chmod 0600 "$SECRETS/otx_api_key"

run_script() {
    local status=0
    rm -f /run/ostyr-fetch-feeds/last-*
    env -i PATH=/usr/bin:/bin OSTYR_FETCH_CLEAN=1 /bin/bash -p "$RENDERED" >"$OUT" 2>"$ERR" || status=$?
    printf '%s' "$status"
}
case_body() {
    local name="$1" page="$2" body="$3"
    install -d -m 0755 "$CASES/$name"
    printf '%s' "$body" >"$CASES/$name/$page"
    chmod 0644 "$CASES/$name/$page"
}
LAST='{"count":2,"next":null,"results":[{"id":"p2"}]}'
NEXT_OK='{"count":2,"next":"https://@TAIL@","results":[{"id":"p1"}]}'
case_body good 1 "$NEXT_OK"
case_body good 2 "$LAST"
case_body arrayfirst 1 "[]$LAST"
case_body concat 1 "$NEXT_OK$LAST"
case_body empty 1 ''
case_body trailing 1 "${LAST}garbage"
case_body nextlf 1 '{"next":"https://@TAIL@\n"}'
case_body nextnul 1 '{"next":"https://@TAIL@\u0000"}'
install -d -m 0755 "$CASES/escaped"
case_body escaped 1 '{"next":"\u0068ttps://@TAIL@","results":[{"id":"p1"}]}'
case_body escaped 2 "$LAST"

say "== 5. no key anywhere while the keyed fetch runs (sampler as root and as uid $FETCH_UID)"
: >"$SAMPLES"
printf 'good' >"$CASES/current"
: >"$CASES/requests.log"
sample_processes() {
    local process
    for _ in $(seq 1 "$SAMPLE_ROUNDS"); do
        ps -eo pid,user,args >>"$SAMPLES"
        setpriv --reuid="$FETCH_UID" --regid="$FETCH_UID" --clear-groups ps -eo pid,user,args >>"$SAMPLES" 2>/dev/null
        for process in /proc/[0-9]*; do
            { tr '\0' ' ' <"$process/cmdline" | head -c 4096 >>"$SAMPLES"; } 2>/dev/null
            printf '\n' >>"$SAMPLES"
        done
        [[ ! -e "$WORK/stop-sampling" ]] || return 0
        sleep "$SAMPLE_PAUSE"
    done
}
rm -f "$WORK/stop-sampling"
sample_processes &
sampler=$!
status="$(run_script)"
: >"$WORK/stop-sampling"
wait "$sampler" || true
say "--- good two-page run, exit $status"
cat "$OUT" "$ERR"
check "good two-page run exits 0" "$status" 0
check "good run: otx.json holds two pages" "$(jq -c '[length, .[0].results[0].id, .[1].results[0].id]' "$INTEL/otx.json" 2>/dev/null)" '[2,"p1","p2"]'
check "the sampler captured at least one round of ps output" "$(grep -c -e 'ps -eo' -e '/usr/bin/curl\|fake/curl\|jq' "$SAMPLES" | awk '{print ($1 >= 1)}')" 1
check "no byte of the test key in ps or any /proc cmdline" "$(grep -c -F "$TEST_KEY" "$SAMPLES")" 0
check "no byte of the test key in the journal of this run" "$(journalctl --no-pager --since '-30 min' 2>/dev/null | grep -c -F "$TEST_KEY")" 0
check "no byte of the test key in the output, error or request log" "$(cat "$OUT" "$ERR" "$CASES/requests.log" | grep -c -F "$TEST_KEY")" 0
check "no byte of the test key in the work tree, the lock dir or the stage dir (the key file itself excluded)" \
    "$(grep -rcF "$TEST_KEY" "$WORK" /run/ostyr-fetch-feeds /var/lib/ostyr-fetch-feeds --exclude=otx_api_key 2>/dev/null | grep -v ':0$' | wc -l | tr -d ' ')" 0

refused_run() {
    local name="$1" reason="$2" before status
    before="$(sha256sum "$INTEL/otx.json" | cut -d' ' -f1)"
    printf '%s' "$name" >"$CASES/current"
    : >"$CASES/requests.log"
    status="$(run_script)"
    say "--- case $name: exit $status, error line: $(grep -m1 -e 'otx.json' "$ERR" | cut -c1-200)"
    say "    jq text: $(grep -m1 -e 'jq: error' -e 'child or reader failed' "$ERR" | cut -c1-200)"
    say "    requests: $(wc -l <"$CASES/requests.log"), otx.json digest before $before after $(sha256sum "$INTEL/otx.json" | cut -d' ' -f1)"
    check "case $name: exit 1" "$status" 1
    check "case $name: the page check is named" "$(grep -c -F 'otx.json: the page is not one JSON object with a readable next field: the old file stays' "$ERR")" 1
    check "case $name: the jq text is its own" "$(grep -c -F -e "$reason" "$ERR" | awk '{print ($1 >= 1)}')" 1
    check "case $name: the old otx.json is unchanged" "$(sha256sum "$INTEL/otx.json" | cut -d' ' -f1)" "$before"
    check "case $name: no temporary file is left" "$(find "$COMPOSE" -name '.fetch-feeds.*' | wc -l | tr -d ' ')" 0
}
say "== 3. full runs, six refusals and one accepted escape"
refused_run arrayfirst 'not exactly one JSON value'
refused_run concat 'not exactly one JSON value'
refused_run empty 'not exactly one JSON value'
refused_run trailing 'Invalid numeric literal'
refused_run nextlf 'unexpected next'
refused_run nextnul 'unexpected next'
printf 'escaped' >"$CASES/current"
: >"$CASES/requests.log"
check "escaped next: exit 0" "$(run_script)" 0
say "    requests: $(cat "$CASES/requests.log" | tr '\n' ' ')"
check "escaped next: root requested its own page 2 URL" "$(grep -c -F 'page=2' "$CASES/requests.log")" 1
check "escaped next: no escape of the peer reached a request" "$(grep -c -F '\u0068' "$CASES/requests.log")" 0

say "== 4. the secrets directory"
secrets_row() {
    local label="$1" status
    printf 'good' >"$CASES/current"
    status="$(run_script)"
    say "--- secrets: $label: exit $status; $(grep -h -m1 -e 'secrets' "$ERR" "$OUT" | cut -c1-220)" >&2
    printf '%s' "$status"
}
rm -rf "$SECRETS"
printf 'x\n' >"$SECRETS"
secrets_refused() {
    local label="$1"
    check "secrets as $label: exit 1" "$(secrets_row "$label")" 1
    check "secrets as $label: the directory is named" "$(grep -c -F "$SECRETS must be a root-owned directory with no group or other rights: refused" "$ERR")" 1
}
secrets_refused 'a regular file'
rm -f "$SECRETS"
ln -s secrets "$SECRETS"
secrets_refused 'a symlink loop'
rm -f "$SECRETS"
install -d -m 0755 "$SECRETS"
secrets_refused 'a directory of mode 0755'
rmdir "$SECRETS"
check "secrets absent: exit 0" "$(secrets_row 'absent')" 0
check "secrets absent: the feed is skipped by name" "$(grep -c 'otx.json: skipped, .*otx_api_key is absent' "$OUT")" 1
install -d -m 0700 "$SECRETS"
check "a good directory without the key: exit 0" "$(secrets_row 'good directory, key absent')" 0
check "a good directory without the key: skipped by name" "$(grep -c 'otx.json: skipped, .*otx_api_key is absent' "$OUT")" 1

[[ "$failures" -eq 0 ]] && say "ALL OK" || say "FAILURES: $failures"
exit "$failures"
