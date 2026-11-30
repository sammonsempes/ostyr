#!/usr/bin/env bash
# Usage: cd compose && sudo bash tests/zitadel-attacks.sh   (run by compose-lab.sh inside the VM, never on the host)
# Runs zitadelinit against provisioning files it must refuse, restores the file, and prints one "key value" line per attack.
set -uo pipefail

readonly PROVISIONING=config/zitadel.yaml
BACKUP="$(mktemp "$PWD/.zitadel-attacks.XXXXXX")"
readonly BACKUP
cp "$PROVISIONING" "$BACKUP"
trap 'cp "$BACKUP" "$PROVISIONING"; rm -f "$BACKUP"' EXIT

snapshot() {
    docker compose run --rm -T -v "$PWD/tests/zitadel-state.d:/explore:ro" zitadelinit /bin/sh /explore/state.sh 2>&1 | grep -v '^ Container' | sha256sum | cut -c1-16
}

attack() {
    local name="$1" expected="$2" before after output
    before="$(snapshot)"
    output="$(docker compose run --rm -T zitadelinit 2>&1 | grep -v '^ Container')"
    after="$(snapshot)"
    printf 'attack_%s_message %s\n' "$name" "$(grep -c -F "$expected" <<<"$output")"
    printf 'attack_%s_state_unchanged %s\n' "$name" "$([[ "$before" == "$after" ]] && echo yes || echo no)"
    cp "$BACKUP" "$PROVISIONING"
}

mkdir -p tests/zitadel-state.d
sed -n '/^validate_provisioning$/q;p' config/zitadel-init.sh >tests/zitadel-state.d/lib.sh
printf 'ISSUER=https://zitadel:8080\nBASE=$ISSUER\nDECOY_USER=ostyr-decoy\nfetch_token\n' >>tests/zitadel-state.d/lib.sh
cat >tests/zitadel-state.d/state.sh <<'EOF'
. /explore/lib.sh
must POST /admin/v1/orgs/_search '' '{}'
jq -S 'del(.details) | .result |= map(del(.details))' "$WORK/response"
must POST /v2/users '' '{}'
jq -S '[.result[] | {userId, username}]' "$WORK/response"
EOF
trap 'cp "$BACKUP" "$PROVISIONING"; rm -f "$BACKUP"; rm -rf tests/zitadel-state.d' EXIT

printf '  - superadmin\n' >>"$PROVISIONING"
attack unknown_role 'names an unknown role key'
sed -i 's/^project: ostyr$/project: ostyr\ngrants: reader/' "$PROVISIONING"
attack unknown_key 'has an unknown key'
sed -i '/^  - reader$/d' "$PROVISIONING"
attack role_dropped 'must list exactly the five built-in roles'
sed -i 's/^  - reader$/  - analyst/' "$PROVISIONING"
attack role_repeated 'repeats a role'
sed -i 's|^redirect_url: .*|redirect_url: https://evil.example/cb|' "$PROVISIONING"
attack redirect_changed 'disagrees with the provisioning file'
sed -i 's|^login_base_uri: .*|login_base_uri: https://evil.example/login|' "$PROVISIONING"
attack login_base_changed 'disagrees with the provisioning file'
printf 'extra: a\tb\n' >>"$PROVISIONING"
attack control_byte 'a byte outside its allowed set'
sed -i 's|^organisation: .*|organisation: ostyr-other|' "$PROVISIONING"
printf 'project: second\n' >>"$PROVISIONING"
attack repeated_key 'is repeated'
