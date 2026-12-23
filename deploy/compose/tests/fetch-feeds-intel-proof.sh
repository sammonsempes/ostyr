#!/bin/bash -p
# Usage: sudo fetch-feeds-intel-proof.sh <fetch-feeds.sh> <work-dir> <abusech-key-file> <otx-key-file> <proxy-url>      (root, inside a lab VM with cgroup v2, curl, jq and a proxy; never on the host)
# Live proof of R01TI3: a lab copy of the script (the three vuln feeds, ThreatFox and the reload removed, curl wrapped to use the lab proxy) runs the Feodo, URLhaus and OTX downloads with the owner's real keys.
# The keys are only ever read from the files named by the arguments (never printed, never an argument value); the scans at the end look for them in ps, /proc, the journal, the logs and the work tree.
set -uo pipefail
PATH=/usr/bin:/bin
readonly SCRIPT="${1:?script}" WORK="${2:?work dir}" ABUSECH_KEY="${3:?abusech key file}" OTX_KEY="${4:?otx key file}" PROXY="${5:?proxy url}"
readonly SAMPLE_ROUNDS=600
readonly SAMPLE_PAUSE=0.2
readonly NOW_PLUS=5000
failures=0

say() { printf '%s\n' "$*"; }
check() {
    if [[ "$2" == "$3" ]]; then say "ok: $1 ($2)"; else say "FAIL: $1 (got $2, want $3)"; failures=$((failures + 1)); fi
}

readonly COMPOSE="$WORK/compose"
readonly INTEL="$COMPOSE/intel-feeds"
readonly SECRETS="$COMPOSE/secrets"
readonly RENDERED="$COMPOSE/fetch-feeds.sh"
readonly OUT="$WORK/run.out"
readonly ERR="$WORK/run.err"
readonly SAMPLES="$WORK/samples.txt"
readonly CURL_WRAPPER=/usr/local/bin/ostyr-curl-lab

rm -rf "$WORK"
rm -f /run/ostyr-fetch-feeds/last-*
install -d -m 0755 "$WORK" "$COMPOSE" "$COMPOSE/feeds" "$INTEL"
install -d -m 0700 "$SECRETS"
install -m 0600 "$ABUSECH_KEY" "$SECRETS/abusech_auth_key"
install -m 0600 "$OTX_KEY" "$SECRETS/otx_api_key"
cat >"$CURL_WRAPPER" <<WRAP
#!/bin/bash
exec /usr/bin/curl --proxy "$PROXY" --suppress-connect-headers "\$@"
WRAP
chmod 0755 "$CURL_WRAPPER"
sed -e "s|^readonly CURL=.*|readonly CURL=$CURL_WRAPPER|" \
    -e '/^run_feed fetch_osv /d' -e '/^run_feed fetch_kev$/d' -e '/^run_feed fetch_epss$/d' -e '/^run_feed fetch_threatfox$/d' "$SCRIPT" >"$RENDERED"
chmod 0755 "$RENDERED"
check "the lab copy runs only the three intel feeds" "$(grep -c '^run_feed fetch_' "$RENDERED")" 3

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
        [[ ! -e "$WORK/stop-sampling" ]] || return 0
        sleep "$SAMPLE_PAUSE"
    done
}

run_script() {
    local status=0
    env -i PATH=/usr/bin:/bin OSTYR_FETCH_CLEAN=1 /bin/bash -p "$RENDERED" >"$OUT" 2>"$ERR" || status=$?
    printf '%s' "$status"
}

: >"$SAMPLES"
rm -f "$WORK/stop-sampling"
sample_processes &
sampler=$!
status="$(run_script)"
: >"$WORK/stop-sampling"
wait "$sampler" || true
say "--- first run, exit $status"
cat "$OUT"
cat "$ERR"
check "first run exits 0" "$status" 0
for name in feodo.csv urlhaus.csv otx.json; do
    say "$name: $(stat -c '%s bytes mode %a owner %U' "$INTEL/$name" 2>/dev/null) pin: $(tr '\n' ' ' <"$INTEL/${name%.*}.pin" 2>/dev/null)"
done
check "feodo has its header line" "$(tr -d '\r' <"$INTEL/feodo.csv" 2>/dev/null | grep -c -x '"first_seen_utc","dst_ip","dst_port","c2_status","last_online","malware"')" 1
check "urlhaus has its header line" "$(tr -d '\r' <"$INTEL/urlhaus.csv" 2>/dev/null | grep -c -x '# id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter')" 1
check "otx is a JSON array of page objects" "$(jq -r 'if type == "array" and all(.[]; type == "object") then "array" else "other" end' "$INTEL/otx.json" 2>/dev/null)" array
say "otx pages: $(jq 'length' "$INTEL/otx.json" 2>/dev/null)"
for name in feodo urlhaus otx; do
    file="$INTEL/$name.csv"
    [[ -f "$file" ]] || file="$INTEL/$name.json"
    check "$name pin is the sha256 of the file" "$(sed -n 's/^sha256 //p' "$INTEL/$name.pin")" "$(sha256sum "$file" | cut -d' ' -f1)"
    check "$name pin holds the byte count" "$(sed -n 's/^bytes //p' "$INTEL/$name.pin")" "$(stat -c %s "$file")"
done
check "no vuln feed file and no SIGHUP text" "$(grep -c -e "sent SIGHUP" "$OUT")" 0
inodes_by_name="$(for name in feodo urlhaus otx; do file="$INTEL/$name.csv"; [[ -f "$file" ]] || file="$INTEL/$name.json"; printf '%s %s %s\n' "$name" "$(stat -c %i "$file")" "$(stat -c %i "$INTEL/$name.pin")"; done)"

say "--- scans for the keys (ps and /proc samples: $(wc -c <"$SAMPLES") bytes, $(grep -c '^=== round' "$SAMPLES") rounds of ps, /proc/*/cmdline and /proc/*/environ)"
check "the sampler ran at least ten rounds during the first run" "$(grep -c '^=== round' "$SAMPLES" | awk '{print ($1 >= 10)}')" 1
for keyfile in "$ABUSECH_KEY" "$OTX_KEY"; do
    check "the sampled ps and /proc text holds no key ($(basename "$keyfile"))" "$(grep -cF -f "$keyfile" "$SAMPLES")" 0
    check "the script output holds no key ($(basename "$keyfile"))" "$(cat "$OUT" "$ERR" | grep -cF -f "$keyfile")" 0
    journalctl --no-pager -a >"$WORK/journal.txt" 2>&1 || true
    check "the journal ($(wc -l <"$WORK/journal.txt") lines) holds no key ($(basename "$keyfile"))" "$(grep -cF -f "$keyfile" "$WORK/journal.txt")" 0
    check "the work tree outside secrets holds no key ($(basename "$keyfile"))" "$(grep -rcF -f "$keyfile" --exclude-dir=secrets "$COMPOSE" /var/lib/ostyr-fetch-feeds /run/ostyr-fetch-feeds 2>/dev/null | awk -F: '{s += $NF} END {print s + 0}')" 0
    check "/var/log holds no key ($(basename "$keyfile"))" "$(grep -rcF -f "$keyfile" /var/log 2>/dev/null | awk -F: '{s += $NF} END {print s + 0}')" 0
done
check "the sampler really saw the curl children (positive control)" "$(grep -c -e '--config -' "$SAMPLES" | awk '{print ($1 >= 1)}')" 1

say "--- rerun at once: politeness (a feed is skipped exactly when its last success is under 300 s old)"
now="$(date +%s)"
expected_skips=0
for name in feodo urlhaus otx; do
    age=$((now - $(stat -c %Y "/run/ostyr-fetch-feeds/last-$name")))
    say "$name: last success $age s ago"
    if (( age < 300 )); then expected_skips=$((expected_skips + 1)); skipped_names="${skipped_names:-} $name"; fi
done
status="$(run_script)"
cat "$OUT"
check "rerun exits 0" "$status" 0
check "rerun skips exactly the feeds younger than 300 s" "$(grep -c 'skipped, fetched' "$OUT")" "$expected_skips"
for name in ${skipped_names:-}; do
    case "$name" in otx) file="$INTEL/otx.json" ;; *) file="$INTEL/$name.csv" ;; esac
    check "$name was skipped: its file and pin keep their inode" "$(stat -c '%i' "$file" "${file%.*}.pin" | tr '\n' ' ')" "$(grep -F -e "$name" <<<"$inodes_by_name" | cut -d' ' -f2-3 | tr '\n' ' ')"
done

say "--- rerun after the stamps are backdated"
before_sums="$(sha256sum "$INTEL"/*.csv "$INTEL"/*.json | tr '\n' ' ')"
touch -d "@$(($(date +%s) - NOW_PLUS))" /run/ostyr-fetch-feeds/last-*
status="$(run_script)"
cat "$OUT"
check "rerun exits 0 after the backdating" "$status" 0
check "rerun fetched the three feeds again" "$(grep -c -e 'feodo.csv: ' -e 'urlhaus.csv: ' -e 'otx.json: ' "$OUT" | awk '{print ($1 >= 6)}')" 1
say "unchanged lines: $(grep -c -e ': unchanged' "$OUT") of 3 (a source may have changed between the two runs: $(grep -c ': written' "$OUT") written)"
say "files before and after identical: $([[ "$before_sums" == "$(sha256sum "$INTEL"/*.csv "$INTEL"/*.json | tr '\n' ' ')" ]] && echo yes || echo no)"

say "--- attacks on the key file"
attack() {
    local label="$1" want="$2"
    touch -d "@$(($(date +%s) - NOW_PLUS))" /run/ostyr-fetch-feeds/last-*
    status="$(run_script)"
    check "$label: exit" "$status" 1
    check "$label: named" "$(grep -c "$want" "$ERR")" 1
    check "$label: no key in the output" "$(cat "$OUT" "$ERR" | grep -cF -f "$ABUSECH_KEY")" 0
}
chmod 0640 "$SECRETS/abusech_auth_key"
attack "a group-readable key file" 'abusech_auth_key gives rights to a group'
chmod 0600 "$SECRETS/abusech_auth_key"
mv "$SECRETS/abusech_auth_key" "$WORK/abusech-real"
ln -s "$WORK/abusech-real" "$SECRETS/abusech_auth_key"
attack "a symlinked key file" 'abusech_auth_key is a symlink'
rm -f "$SECRETS/abusech_auth_key"
mv "$WORK/abusech-real" "$SECRETS/abusech_auth_key"
printf 'wrongkey"\nurl = "file:///etc/passwd"\n' >"$SECRETS/abusech_auth_key"
attack "a key with a quote and a second config line" 'abusech_auth_key does not hold exactly one line'
printf 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n' >"$SECRETS/abusech_auth_key"
touch -d "@$(($(date +%s) - NOW_PLUS))" /run/ostyr-fetch-feeds/last-*
status="$(run_script)"
say "a well-formed wrong key: exit $status, urlhaus line: $(grep -h 'urlhaus' "$ERR" | head -n 3 | tr '\n' '|')"
check "a wrong key: the answer is refused by name" "$(grep -c 'urlhaus.csv: the answer is not exactly one HTTP 200 status' "$ERR")" 1
check "a wrong key: the old urlhaus file stays" "$(tr -d '\r' <"$INTEL/urlhaus.csv" | grep -c -x '# id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter')" 1
install -m 0600 "$ABUSECH_KEY" "$SECRETS/abusech_auth_key"
sed -i 's|--proxy "[^"]*"|--proxy "http://127.0.0.1:9"|' "$CURL_WRAPPER"
touch -d "@$(($(date +%s) - NOW_PLUS))" /run/ostyr-fetch-feeds/last-*
status="$(run_script)"
say "a curl that cannot connect (real key, dead proxy): exit $status"
cut -c1-200 "$ERR" | head -n 6
check "a curl failure: the exit is 1" "$status" 1
check "a curl failure: named with the key replaced" "$(grep -c 'download of https://urlhaus-api.abuse.ch/v2/files/exports/<key>/recent.csv failed' "$ERR")" 1
check "a curl failure: curl's own text is withheld" "$(grep -c 'the output of a keyed download is withheld' "$ERR" | awk '{print ($1 >= 1)}')" 1
check "a curl failure: no key in the output" "$(cat "$OUT" "$ERR" | grep -cF -f "$ABUSECH_KEY")" 0

say "--- a stopper of uid 61199 cannot stop the key-fetching child (the cgroup kill of R01V4F still holds): see fetch-feeds-cgroup-proof.sh, unchanged"
say "failures: $failures"
[[ "$failures" -eq 0 ]]
