#!/usr/bin/env bash
# Usage: crates/remote-desktop/tests/register-live.sh <lab-state-dir> [<mutant>]
# Live proof of the remote-desktop register on a datastore-pair lab (real PostgreSQL). With a mutant name the migration is mutated and the
# script must report failures: lock32, count_outside_lock, no_account_cap, no_agent_cap, no_expiry, no_skew, edge_allowed, rule_default,
# no_requester_immutable, no_max_seconds_immutable, no_dash_check, no_tenant_check, no_closed_order.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
lab_state="${1:?usage: register-live.sh <lab-state-dir> [<mutant>]}"
mutant="${2:-}"
read -r _ datastore_user datastore_address < <(awk '$1 == "datastore"' "$lab_state/vms.txt")
read -r _ client_user client_address < <(awk '$1 == "client"' "$lab_state/vms.txt")
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
musl="$here/target/x86_64-unknown-linux-musl/release/examples"
migration="$here/crates/remote-desktop/migrations/rdesk_0001.sql"
database="rdesk_register_$$"
work="/tmp/rdesk-register-$$"
datastore_ssh() { ssh -n "${ssh_options[@]}" "$datastore_user@$datastore_address" "$@"; }

mutated="$(mktemp -d "$here/target/rd6b-mutant.XXXXXX")/mutant.sql"
case "$mutant" in
    "") cp "$migration" "$mutated" ;;
    lock32) sed "s|hashtextextended('remote_desktop_open/' \|\| p_tenant, 0::bigint)|hashtext('remote_desktop_open/' \|\| p_tenant)::bigint|" "$migration" >"$mutated" ;;
    count_outside_lock)
        sed -e '/PERFORM pg_advisory_xact_lock/d' \
            -e "/IF v_tenant >= p_cap_tenant THEN/i\\    PERFORM pg_advisory_xact_lock(hashtextextended('remote_desktop_open/' || p_tenant, 0::bigint));" "$migration" >"$mutated" ;;
    no_account_cap) sed 's/ELSIF v_account >= p_cap_account THEN/ELSIF false THEN/' "$migration" >"$mutated" ;;
    no_agent_cap) sed 's/ELSIF v_agent >= p_cap_agent THEN/ELSIF false THEN/' "$migration" >"$mutated" ;;
    no_expiry) sed 's/ AND s.live_until > v_floor//' "$migration" >"$mutated" ;;
    no_skew) sed 's/v_floor bigint := p_now - p_skew/v_floor bigint := p_now/' "$migration" >"$mutated" ;;
    edge_allowed) sed 's/IF NOT ((OLD.state = /IF false AND NOT ((OLD.state = /' "$migration" >"$mutated" ;;
    rule_default) sed "s/consent_rule text NOT NULL,/consent_rule text NOT NULL DEFAULT 'required',/" "$migration" >"$mutated" ;;
    no_requester_immutable) sed '/OR NEW.requester IS DISTINCT FROM OLD.requester/d' "$migration" >"$mutated" ;;
    no_max_seconds_immutable) sed '/OR NEW.max_seconds IS DISTINCT FROM OLD.max_seconds/d' "$migration" >"$mutated" ;;
    no_dash_check) sed 's#\[A-Za-z0-9_.@:+/=|\]\[A-Za-z0-9_.@:+/=|-\]{0,254}#[A-Za-z0-9_.@:+/=|-]{1,255}#' "$migration" >"$mutated" ;;
    no_tenant_check) sed "s/tenant ~ '[^']*' AND octet_length(tenant) = char_length(tenant)/true/" "$migration" >"$mutated" ;;
    no_closed_order) sed 's/CHECK (closed_at IS NULL OR closed_at >= issued_at)/CHECK (true)/' "$migration" >"$mutated" ;;
    *) echo "unknown mutant $mutant" >&2; exit 2 ;;
esac
if [[ -n "$mutant" ]] && cmp -s "$migration" "$mutated"; then echo "the mutant $mutant changed nothing" >&2; exit 2; fi

owner="$(datastore_ssh "sudo grep '^POSTGRES_USER=' /etc/ostyr-lab/datastore.env" | cut -d= -f2)"
datastore_ssh "sudo -u postgres createdb -O '$owner' '$database'"
trap 'datastore_ssh "sudo -u postgres dropdb --if-exists --force $database" || true' EXIT
ssh -n "${ssh_options[@]}" "$client_user@$client_address" "mkdir -p $work"
scp "${ssh_options[@]}" "$musl/rdesk_register" "$client_user@$client_address:$work/rdesk_register"
scp "${ssh_options[@]}" "$here/crates/remote-desktop/tests/register-live-remote.sh" "$client_user@$client_address:$work/register-live-remote.sh"
migration_env=""
if [[ -n "$mutant" ]]; then
    scp "${ssh_options[@]}" "$mutated" "$client_user@$client_address:$work/mutant.sql"
    migration_env="MIGRATION_FILE=$work/mutant.sql"
fi
ssh -n "${ssh_options[@]}" "$client_user@$client_address" "WORK=$work DATABASE=$database $migration_env bash $work/register-live-remote.sh"
