#!/usr/bin/env bash
# Usage: cd compose && sudo bash tests/zitadel-attacks.sh   (run by compose-lab.sh inside the VM, never on the host)
# Runs zitadelinit against provisioning files it must refuse, restores the file, and prints one "key value" line per attack:
# the refusal message, the Zitadel state (organisations and users) and the live settings files (digests) before and after.
set -uo pipefail

readonly PROVISIONING=config/zitadel.yaml
readonly SETTINGS=secrets/zitadel-settings
BACKUP="$(mktemp "$PWD/.zitadel-attacks.XXXXXX")"
readonly BACKUP
cp "$PROVISIONING" "$BACKUP"
trap 'cp "$BACKUP" "$PROVISIONING"; rm -f "$BACKUP"' EXIT

snapshot() {
    docker compose run --rm -T -v "$PWD/tests/zitadel-state.d:/explore:ro" zitadelinit /bin/sh /explore/state.sh 2>&1 | grep -v '^ Container' | sha256sum | cut -c1-16
}

live_files() {
    find "$SETTINGS" -type f -exec sha256sum {} + 2>/dev/null | sort | sha256sum | cut -c1-16
    ls -A "$SETTINGS" | tr '\n' ' '
}

attack() {
    local name="$1" expected="$2" before after files_before files_after output
    before="$(snapshot)"
    files_before="$(live_files)"
    output="$(docker compose run --rm -T zitadelinit 2>&1 | grep -v '^ Container')"
    after="$(snapshot)"
    files_after="$(live_files)"
    printf 'attack_%s_message %s\n' "$name" "$(grep -c -F "$expected" <<<"$output")"
    printf 'attack_%s_state_unchanged %s\n' "$name" "$([[ "$before" == "$after" ]] && echo yes || echo no)"
    printf 'attack_%s_files_unchanged %s\n' "$name" "$([[ "$files_before" == "$files_after" ]] && echo yes || echo no)"
    cp "$BACKUP" "$PROVISIONING"
}

mid_run_failure() {
    local name="$1" expression="$2" keep="${3:-}" script secret_backup files_before files_after output status
    script="$(mktemp "$PWD/.zitadel-mid-run.XXXXXX")"
    secret_backup="$(mktemp "$PWD/.zitadel-secret.XXXXXX")"
    cp "$SETTINGS/oidc-client-secret" "$secret_backup"
    if [[ -z "$keep" ]]; then
        rm -f "$SETTINGS/oidc-client-secret"
    fi
    sed -e 's|^ensure_decoy$|fail "injected failure after the application"|' -e "$expression" config/zitadel-init.sh >"$script"
    chmod 0644 "$script"
    files_before="$(live_files)"
    output="$(docker compose run --rm -T -v "$script:/etc/ostyr-zitadel-init/init.sh:ro" zitadelinit 2>&1 | grep -v '^ Container')"
    files_after="$(live_files)"
    printf 'attack_%s_message %s\n' "$name" "$(grep -c -F 'injected failure after the application' <<<"$output")"
    printf 'attack_%s_files_unchanged %s\n' "$name" "$([[ "$files_before" == "$files_after" ]] && echo yes || echo no)"
    printf 'attack_%s_secret_present %s\n' "$name" "$([[ -s "$SETTINGS/oidc-client-secret" ]] && echo yes || echo no)"
    docker compose run --rm -T zitadelinit >/dev/null 2>&1
    status=$?
    printf 'attack_%s_recovery_exit %s\n' "$name" "$status"
    printf 'attack_%s_secret_regenerated %s\n' "$name" "$([[ -s "$SETTINGS/oidc-client-secret" ]] && ! cmp -s "$SETTINGS/oidc-client-secret" "$secret_backup" && echo yes || echo no)"
    printf 'attack_%s_secret_kept %s\n' "$name" "$([[ -s "$SETTINGS/oidc-client-secret" ]] && cmp -s "$SETTINGS/oidc-client-secret" "$secret_backup" && echo yes || echo no)"
    rm -f "$script" "$secret_backup"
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
sed -i 's/^  - reader$/  - reader analyst/' "$PROVISIONING"
attack two_role_words 'must hold exactly one role word'
sed -i 's|^redirect_url: .*|redirect_url: https://evil.example/cb|' "$PROVISIONING"
attack redirect_changed 'disagrees with the provisioning file'
sed -i 's|^login_base_uri: .*|login_base_uri: https://evil.example/login|' "$PROVISIONING"
attack login_base_changed 'disagrees with the provisioning file'
printf 'extra: a\tb\n' >>"$PROVISIONING"
attack control_byte 'a byte outside its allowed set'
sed -i 's|^organisation: .*|organisation: ostyr-other|' "$PROVISIONING"
printf 'project: second\n' >>"$PROVISIONING"
attack repeated_key 'is repeated'
printf '%s' "$(cat "$BACKUP")" >"$PROVISIONING"
attack no_final_newline 'does not end with a newline'
sed -i 's|^tenant: .*|tenant: -x|' "$PROVISIONING"
attack tenant_leading_dash 'does not follow the tenant grammar'
sed -i 's|^tenant: .*|tenant: second|; s|^organisation: .*|organisation: ostyr-second|' "$PROVISIONING"
attack second_tenant 'already records the tenant default'
sed -i 's|^organisation: .*|organisation: ostyr-other|' "$PROVISIONING"
attack other_organisation 'already records another organisation'
sed -i 's|^organisation: .*|organisation: ostyr-instance-admin|' "$PROVISIONING"
attack admin_organisation 'names the instance-admin organisation'
sed -i 's|^decoy_user: .*|decoy_user: login-client|' "$PROVISIONING"
attack decoy_collision 'is already taken by a user that is not a human of the tenant organisation'
sed -i 's|^decoy_user: .*|decoy_user: instance-admin|' "$PROVISIONING"
attack decoy_collision_machine 'is already taken by a user that is not a human of the tenant organisation'

sed -i 's|^project: .*|project: ostyr-renamed|' "$PROVISIONING"
attack project_renamed 'a renamed project is refused'
sed -i 's|^application: .*|application: ostyr-core-api-2|' "$PROVISIONING"
attack application_renamed 'a renamed application is refused'
sed -i 's|^decoy_user: .*|decoy_user: ostyr-decoy-2|' "$PROVISIONING"
attack decoy_renamed 'a renamed decoy is refused'

mid_run_failure mid_run 's|^$|&|'
mid_run_failure mid_run_mutant 's|>"\$STAGED_SECRET"|>"$SETTINGS_DIR/oidc-client-secret"|'

mid_run_failure mid_run_present 's|^$|&|' keep

pairing_attack() {
    local secret_before secret_after client_id recorded status
    secret_before="$(sha256sum "$SETTINGS/oidc-client-secret" | cut -c1-16)"
    sed -i 's|^client_secret_client_id: .*|client_secret_client_id: 000000000000000000|' "$SETTINGS/zitadel-login.yaml"
    docker compose run --rm -T zitadelinit >/dev/null 2>&1
    status=$?
    secret_after="$(sha256sum "$SETTINGS/oidc-client-secret" | cut -c1-16)"
    client_id="$(sed -n 's/^client_id: //p' "$SETTINGS/oidc.yaml")"
    recorded="$(sed -n 's/^client_secret_client_id: //p' "$SETTINGS/zitadel-login.yaml")"
    printf 'attack_pairing_exit %s\n' "$status"
    printf 'attack_pairing_secret_regenerated %s\n' "$([[ "$secret_before" != "$secret_after" ]] && echo yes || echo no)"
    printf 'attack_pairing_recorded_client_restored %s\n' "$([[ "$recorded" == "$client_id" ]] && echo yes || echo no)"
    docker compose run --rm -T zitadelinit >/dev/null 2>&1
    printf 'attack_pairing_rerun_secret_kept %s\n' "$([[ "$(sha256sum "$SETTINGS/oidc-client-secret" | cut -c1-16)" == "$secret_after" ]] && echo yes || echo no)"
}

pairing_attack
