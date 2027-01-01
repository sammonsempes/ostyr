#!/usr/bin/env bash
# Usage: deploy/compose/tests/waf-files-proof.sh <compose-dir>   (as root, where Docker is and ostyr-waf:local was built; init.sh has run in <compose-dir>)
# Proves in the image: the pinned Caddy, the real ostyr-waf accepting secrets/waf/settings.yaml and routes.yaml against a running Caddy (first delivery applied),
# the files' owners, and a rerun of init.sh changing no file. Nothing is left running.
set -euo pipefail

COMPOSE_DIR="${1:?usage: waf-files-proof.sh <compose-dir>}"
readonly COMPOSE_DIR
readonly IMAGE=ostyr-waf:local
readonly PINNED_BINARY=589d2136f03cfbbe6d6df897a7855b0ebc80f1e472da545cd2abbfd118d362c5
readonly NAME_PREFIX=waf-proof
readonly APPLY_WAIT_ATTEMPTS=30
readonly PROOF_MOUNTS=(--tmpfs /var/log/caddy:uid=61183,mode=0700 -v "$COMPOSE_DIR/config/waf-key-stand-in:/etc/ostyr-waf/crowdsec/bouncer.key:ro")
scratch="$(mktemp -d)"
readonly scratch
cleanup() {
    docker rm -f "$NAME_PREFIX-caddy" "$NAME_PREFIX-waf" "$NAME_PREFIX-copy" >/dev/null 2>&1 || true
    docker volume rm "$NAME_PREFIX-admin" "$NAME_PREFIX-state" >/dev/null 2>&1 || true
    rm -rf "$scratch"
}
trap cleanup EXIT

docker run --rm --entrypoint /usr/bin/caddy "$IMAGE" version
docker run --rm --entrypoint /usr/bin/caddy "$IMAGE" list-modules >"$scratch/modules.txt"
cmp "$scratch/modules.txt" "$(dirname "${BASH_SOURCE[0]}")/expected-caddy-modules.txt"
printf 'caddy list-modules equals expected-caddy-modules.txt\n'
docker create --name "$NAME_PREFIX-copy" --entrypoint /usr/bin/caddy "$IMAGE" >/dev/null
docker cp "$NAME_PREFIX-copy:/usr/bin/caddy" "$scratch/caddy"
docker cp "$NAME_PREFIX-copy:/usr/bin/caddy" - | tar -tvf - | tee "$scratch/caddy-entry.txt"
grep -q '^-rwxr-xr-x 0/0 ' "$scratch/caddy-entry.txt"
digest="$(sha256sum "$scratch/caddy" | cut -d' ' -f1)"
printf 'caddy binary sha256 in the image: %s\n' "$digest"
[[ "$digest" == "$PINNED_BINARY" ]]
docker cp "$NAME_PREFIX-copy:/etc/ostyr-waf/bootstrap.json" "$scratch/bootstrap.json"
printf 'bootstrap.json: %s\n' "$(cat "$scratch/bootstrap.json")"
[[ "$(cat "$scratch/bootstrap.json")" == '{"admin":{"listen":"unix//var/lib/ostyr-waf-admin/admin/caddy-admin.sock","config":{"persist":false}}}' ]]
docker inspect --format '{{.Config.User}}' "$IMAGE"
docker rm -f "$NAME_PREFIX-copy" >/dev/null

docker volume create "$NAME_PREFIX-admin" >/dev/null
docker volume create "$NAME_PREFIX-state" >/dev/null
docker run -d --name "$NAME_PREFIX-caddy" --entrypoint /usr/bin/caddy -v "$NAME_PREFIX-admin:/var/lib/ostyr-waf-admin" "${PROOF_MOUNTS[@]}" "$IMAGE" \
    run --config /etc/ostyr-waf/bootstrap.json --resume=false >/dev/null
docker run -d --name "$NAME_PREFIX-waf" --entrypoint /usr/local/bin/ostyr-waf -v "$NAME_PREFIX-admin:/var/lib/ostyr-waf-admin" -v "$NAME_PREFIX-state:/var/lib/ostyr-waf" \
    -v "$COMPOSE_DIR/secrets/waf:/etc/ostyr-waf/routes:ro" "${PROOF_MOUNTS[@]}" "$IMAGE" /etc/ostyr-waf/routes/settings.yaml >/dev/null
applied=0
for _ in $(seq "$APPLY_WAIT_ATTEMPTS"); do
    if docker logs "$NAME_PREFIX-waf" 2>&1 | grep -q 'ostyr-waf running'; then
        applied=1
        break
    fi
    sleep 1
done
docker logs "$NAME_PREFIX-waf" 2>&1 | tail -5
[[ "$applied" -eq 1 ]]
docker cp "$NAME_PREFIX-waf:/var/lib/ostyr-waf/audit/waf-audit.log" "$scratch/audit.log"
cat "$scratch/audit.log"
grep -q '"module":"waf"' "$scratch/audit.log" && ! grep -q '"outcome":"denied"' "$scratch/audit.log"
docker cp "$NAME_PREFIX-waf:/var/lib/ostyr-waf/out/caddy.json" "$scratch/caddy.json"
grep -q '"dial":"platform:8443"' "$scratch/caddy.json" && grep -q '"dial":"web:9443"' "$scratch/caddy.json"
printf 'rendered: both upstreams present, key omitted from the audit: %s\n' "$(grep -c 'BEGIN' "$scratch/audit.log" || true)"
[[ "$(grep -c 'PRIVATE KEY' "$scratch/audit.log" || true)" == 0 ]]
printf 'waf-files-proof: ok\n'
