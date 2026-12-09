#!/usr/bin/env bash
# Usage: deploy/compose/tests/mutation-test.sh static
#        deploy/compose/tests/mutation-test.sh parsed
# MUTATION_TEST_ONLY=<regex on the mutant name> runs only the matching mutants and does not print the full-proof line.
# MUTATION_TEST_JOBS=<n> runs n mutants at once (default: online CPUs halved, 1 to 16); the output is printed in the fixed mutant order.
# MUTATION_TEST_TIMEOUT=<seconds> is the hang guard of each mutant (default 600): a mutant over it is "FAIL <name>: timed out".
# Runs every mutated copy of compose.yaml (make-mutants.py) through one check and expects it refused by the named check.
# static: static-test.sh on the host (no Docker). parsed: `docker compose config --format json` and config-check.py, run where Docker is
# (the lab VM, from inside the compose directory), the mutated copies being written next to compose.yaml. dollar_default, esc_secopt, esc_pgcmd, esc_tmpfs, env_passthrough, bin_capadd, bin_pgsecret, bin_platform_cmd, flow_anchor and flow_alias are refused by the static check
# only (compose renders its default, so the parsed configuration is identical); the lab runs both modes.
set -euo pipefail

TESTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
COMPOSE_DIR="$(dirname "$TESTS_DIR")"
readonly TESTS_DIR COMPOSE_DIR
readonly GRAMMAR="compose.yaml uses only the allowed YAML shapes"
readonly PORTS="only the WAF entry ports, the relay and passkey enrolment ports are published on every interface, the platform and web on 127.0.0.1 only"
readonly VOLUMES="the web service mounts exactly its settings directory and its state volume"
readonly SECRETS="the web service is hardened, publishes 127.0.0.1:19443 only and holds three secrets"
readonly PORT_OWNERS="the platform publishes 127.0.0.1:18443, web 127.0.0.1:19443, the waf 8443, 9443 and 9445, postgres, playbooks and wafapply nothing"
readonly WAF_HARD="the waf service is hardened: uid 61183, read-only, no capability, one volume, the XDG directories on a private tmpfs, no secret, the two entry ports"
readonly WAFAPPLY_HARD="the wafapply service is hardened: uid 61183, 150 second grace, the routes read-only, no port, no secret"
readonly WAF_NETS="the waf joins waf_edge and the internal waf_api, waf_web and waf_passkey only, wafapply the internal waf_ctl alone, nothing else joins them, ip_forward is 0 in all four"
readonly FORWARDERS="the platform trusts the web and WAF addresses only as forwarders, the web UI and passkey enrolment the WAF address only"
readonly BINDS="every service mounts only its own volumes and binds"
readonly CAPS="only postgres adds capabilities"
readonly PLAYBOOKS="the playbooks service is hardened, runs as 65533 and holds only its password copy and the CA"
readonly NATS_HARD="the nats service is hardened, pinned by digest, publishes no port and holds only its three secrets"
readonly GATEWAY_HARD="the gateway service is hardened, runs as 65534 and holds only its five secrets"
readonly RELAY_HARD="the relay service is hardened, runs as 65531 and holds no secret"
readonly RELAY_ISOLATED="the relay joins exactly relay_edge and the internal relay_net it shares with the gateway, and no other service joins relay_edge"
readonly AGREE="the gateway, relay and channel settings name the same addresses and ports"
readonly CH_HARD="the clickhouse service is hardened, pinned by digest, publishes no port and holds only its three secrets"
readonly CHSCHEMA_HARD="the chschema service is hardened, runs as 65530 and holds only the CA and its password"
readonly SIEM_HARD="the siem service is hardened, runs as 65529 and holds only the CA and its two passwords"
readonly METRICS_HARD="the metrics service is hardened, runs as 65528 and holds only the CA, its two passwords and its database password copy"
readonly METRICS_CMDB="metrics reads the CMDB with a database password copy it owns and never waits for postgres"
readonly ALERTS_HARD="the metricalerts service is hardened, runs as 65527 and holds only the CA and its two password copies"
readonly CERTS_HARD="the certs service is hardened, runs as 65524 and holds only certificate files by absolute target, never a key, and its own password copy"
readonly DETECTION_HARD="the detection service is hardened, runs as 65526 and holds only the CA, its password copy and its NATS password"
readonly DETECTION_SECRETS="the detection settings file names only its own secrets and state directory"
readonly DETECTION_USER="the detection settings file names its own NATS user, durable and the postgres sink"
readonly DETECTION_MAPPING="the detection mapping is a byte copy of the ECS mapping and the rules hold the correlation"
readonly DETECTION_V0="the detection rules hold the V0 whoami base rule on process.name and its correlation without a group-by"
readonly NATSINIT_HARD="the natsinit service is hardened, runs as 65525 and holds only the CA and its admin password copy"
readonly NATSINIT_WAIT="siem, metrics, detection and gateway start only after natsinit completed successfully"
readonly CHSCHEMA_WAIT="siem starts only after chschema completed successfully"
readonly NATSINIT_SCRIPT="the natsinit script reads the password from the secret file, never changes or deletes, and compares every field"
readonly NATSINIT_INIT="init.sh makes the natsinit password copy for 65525"
readonly DETECTION_INIT="init.sh hands the detection secrets to 65526 and copies the service password"
readonly BINARIES_EXECUTABLE="build.sh makes every staged binary 0755 whatever the umask and the mode cargo left"
readonly DETECTION_STATE_PRIVATE="build.sh makes the detection state directories 0700 and their files 0600 whatever the umask"
readonly PRLIMIT_PIN="the platform image takes prlimit from a first Debian stage pinned by digest, with no RUN, ADD or package manager"
readonly PRLIMIT_COPY="the platform image copies /usr/bin/prlimit and libsmartcols.so.1 from that stage and nothing else"
readonly PRLIMIT_OWNER="the prlimit copies carry no --chown or --chmod, so root owns them and the service uids cannot write them"
readonly IMAGE_BINARIES="every binary a compose command starts is in the image COPY line and both build lists"
readonly CERTS_INIT="init.sh hands the certs password copy to 65524 mode 0400"
readonly GRC_HARD="the grc service is hardened, runs as 65523, waits for postgres and holds only the CA and its password copy"
readonly ATTACK_HARD="the attackpaths service is hardened, runs as 65522, waits for postgres and holds only the CA and its password copy"
readonly GRC_GRACE="the grc stop grace period is the round bound of its shipped settings plus 30 seconds"
readonly ATTACK_GRACE="the attackpaths stop grace period is the round bound of its shipped settings plus 30 seconds"
readonly HUNT_HARD="the hunt service is hardened, runs as 65521, waits for postgres, clickhouse and chschema and holds only the CA and its two password copies"
readonly ONCALL_HARD="the oncall service is hardened, runs as 65520, waits for postgres and holds only the CA and its password copy"
readonly HUNT_GRACE="the hunt stop grace period is the stop bound of its shipped settings plus 30 seconds"
readonly ONCALL_GRACE="the oncall stop grace period is the statement timeout plus 30 seconds"
readonly HUNT_SETTINGS="the hunt and oncall settings files are exactly the shipped ones: module tenant, events user, own password files, no stat hunt, intel trigger or heartbeat"
readonly HUNT_TIMEOUT="the hunt ClickHouse deadline covers the largest shipped pack cost.max_seconds plus 5 seconds"
readonly HUNT_PACKS="the hunt packs directory holds byte copies of the two shipped ClickHouse example packs and nothing else"
readonly HUNT_ASCII="the hunt and oncall files hold no byte outside printable ASCII and no YAML tag, anchor, alias or block scalar character"
readonly HUNT_INIT="init.sh hands the hunt and oncall password copies to 65521 and 65520 mode 0400"
readonly HUNT_STATE="build.sh and the Dockerfile make the hunt and oncall state directories private and owned by their uids"
readonly UIDS="every compose uid is unique except the 65532 group, new uids lie in 65520 to 65534 and a platform image service without user is platform or web"
readonly GRC_SETTINGS="the grc and attack-paths settings files are exactly the shipped ones: own tenant, own password file, state, empty manual evidence"
readonly TAGS_SEALED="the attack-paths tag file is the 82-byte trailer sealing an empty body"
readonly PLAIN_ASCII="the grc and attack-paths files hold no byte outside printable ASCII and no YAML tag, anchor, alias or block scalar character"
readonly GRC_INIT="init.sh hands the grc and attack-paths password copies to 65523 and 65522 mode 0400"
readonly GRC_STATE="build.sh and the Dockerfile make the grc and attack-paths state directories private and owned by their uids"
readonly CERTS_INPUTS="the certs settings name only the certificate directory, the CA copy, its own password and state, the module file tenant"
readonly INGEST_SECRETS="the ingest settings files name only their own secrets and state directory"
readonly INGEST_USERS="the ingest settings files name their own ClickHouse and NATS users"
readonly NATS_GOLDEN="the nats.conf written by the real init.sh equals the committed golden file"
readonly NATS_REFUSES="init.sh refuses an existing nats.conf that is not its own rendering, by name"
readonly NATS_SCOPED="the NATS consumer accounts are scoped to one durable each and have no create or purge subject"
readonly CH_BOUNDED="ClickHouse bounds its memory and keeps free disk space"
readonly CH_ONE_IMAGE="both ClickHouse services use one pinned image"
readonly EVENTS_PLATFORM="the platform holds only the events ClickHouse password"
readonly EVENTS_SETTINGS="the events settings are the events user over the compose CA and database ostyr"
readonly EVENTS_TENANT_LABEL="the events row policy tenant is the module file tenant"
readonly CH_USERS="ClickHouse has no default user, five hashed users on the compose subnet and a readonly=2 reader"
readonly CH_DEFINER="the ClickHouse materialised views run as schema, so the metrics writer needs no SELECT"
readonly CH_PARTITION_CAP="compose never lowers max_partitions_per_insert_block, which siem-ingest PARTITION_CHUNK relies on"
readonly CH_DEDUP="the chschema script sets the events deduplication window and reads it back"
readonly CH_NO_PAGE="ClickHouse answers only POST / and GET /ping, no web page"
readonly PLANT_REFUSES="init.sh refuses a planted password file whose text is not the generated format, by name, and renders nothing"
readonly RENDER_ONCE="make_nats_conf and make_clickhouse_users render from the text check_base64_text checked, never a second read"
readonly MARK_REFUSES="mark-nats-passwords.sh refuses a password that is not the generated format"
readonly PROOF_READBACK="install-proof.sh reads the administrator back before and after the enrolment, in that order, and exits non-zero unless it is active with no method, then exactly one passkey"
readonly PROOF_STATUSES="install-proof.sh exits non-zero unless a used, a superseded and a wrong-tenant link are refused and the newest link starts"
readonly PROOF_LEAKS="install-proof.sh exits non-zero unless the inspect, log, volume and compose directory scans can see text, find no enrolment code, and the lockout policy is the expected one"
readonly PROOF_ARGV="install-proof.sh never expands an enrolment link or its code as an argument of an external command"
readonly CH_REFUSES="init.sh refuses a users file that differs from the rendered one"
readonly GATEWAY_SAN="the gateway certificate names DNS:gateway only"
readonly INIT_SERVICES="init.sh lists exactly the services of compose.yaml"
readonly INIT_BEHAVES="init.sh warns by name about a gateway certificate with more names, and changes no file"
readonly PINNED="every image is pinned by digest or built locally"
readonly HARDENED="every service is read-only, drops capabilities and sets no-new-privileges"
readonly DEFINITIONS="the volume and secret definitions are exactly the expected ones"
readonly ZITADEL_SERVICES="the zitadel schema, setup and server services are pinned, hardened and hold only their own secrets and mounts"
readonly ZITADEL_INIT_HARD="the zitadelinit service is hardened, on zitadel_net only, and mounts only its script, provisioning file and two directories"
readonly ZITADEL_ADMIN_HARD="the zitadeladmin service is in the admin profile only, hardened, on zitadel_net only, and mounts its script, the machine key file read-only, the settings read-only and its work directory"
readonly ZITADEL_ADMIN_ARGV="the zitadeladmin script keeps the bodies out of argv, sets no password and no TOTP, writes pending before the user and finished last with the user id"
readonly ZITADEL_ADMIN_CUT="the zitadeladmin script cuts a long or non-printable message with an omitted-byte count"
readonly ZITADEL_ADMIN_VALUES="the zitadeladmin ids and TOTP secret are tested as whole values (a second line is refused) at every call site"
readonly ZITADEL_ADMIN_DEAD="the zitadeladmin call names a request that got no answer"
readonly ZITADEL_ADMIN_HELPERS="the zitadeladmin token helpers are byte-identical to the zitadelinit ones"
readonly ACCOUNT_STORE="build.sh puts an empty account store, mode 0600, in the state image directory (the Zitadel login refuses a start without it)"
readonly ZITADEL_NETS="zitadel_net holds only platform, zitadel and zitadelinit, zitadel_pg only postgres and the zitadel services, both internal"
readonly ZITADEL_KEYDIR="only zitadelsetup and zitadelinit mount the instance key directory, and only platform mounts the login token"
readonly ZITADEL_AUTHZ="the zitadel authorisation override is the shipped list with only IAM_LOGIN_CLIENT cut to four session permissions"
readonly ZITADEL_RUNTIME="the zitadel runtime and steps files pin the domain, TLS, tarpit off, no first password and the key paths"
readonly ZITADEL_ROLES="the zitadel provisioning file names exactly the five core-auth roles"
readonly ZITADEL_ARGV="the zitadelinit script keeps the key, the token and the bodies out of argv and removes the key copy"
readonly ZITADEL_REFUSES="the zitadelinit script refuses unknown keys and roles, live disagreement, and forces the login policy"
readonly ZITADEL_VALIDATES="the zitadelinit script validates before its first write, stages its three outputs, and gives the decoy no password and no TOTP"
readonly ZITADEL_VALIDATION="the zitadelinit validation refuses a missing final newline, two role words, a bad or reserved tenant, and passes the real file"
readonly ZITADEL_SECRETS="init.sh makes the zitadel certificate, masterkey, database password, database file and placeholders"
readonly ZITADEL_PG="the zitadel PostgreSQL role has no privilege, a connection limit, its own database and one hba line on its own network"
readonly ZITADEL_PERMISSION_CHECK="the zitadelinit script turns on permissionCheckV2 in the feature PUT and reads it back, refusing by name when it did not stick"
readonly ZITADEL_ENROL_INIT="the zitadelinit script provisions the enrolment user, role, token and pins as written (checks before any write, token off argv and out of the settings directory, expiry read back)"
readonly ZITADEL_ENROL_MOUNT="no compose file line names the enrolment token, only zitadelinit (read-write) and passkeyenrol (read-only) bind zitadel-passkey, only zitadelinit binds passkey-rp, and only zitadelsetup and zitadelinit bind the key directory"
readonly PASSKEY_HARD="the passkeyenrol service is hardened, in the passkey profile, on passkey_pg, zitadel_net and the internal waf_passkey only, publishes nothing and trusts the WAF address alone"
readonly ORG_POLICY="zitadelinit sets the tenant organisation login policy to passkey-only, writing nothing when it already is, and refuses a live factor list"
readonly PASSKEY_FILES="the oidc file names the mfa amr, the platform file the relying party of the one passkey-rp read, web-ui the passkey login and the module file no webauthn"
readonly PASSKEY_SCRIPTS="zitadelinit reads the relying party file and writes the token, ids and settings of the enrolment service as designed (loaded functions, planted files)"
readonly PASSKEY_INIT="init.sh renders the relying party file and the store key once, refuses another host and an IPv4 host that has a leftover"
readonly WAF_BOOTSTRAP_DESC="the WAF bootstrap file is exactly the pinned Caddy admin socket configuration with persistence off"
readonly WAF_IMAGE_DESC="the WAF image builds the pinned Caddy from source, holds ostyr-waf, the bootstrap file and private directories for uid 61183 only, and the platform image holds none of it"
readonly WAF_FETCH_DESC="build.sh refuses a Go toolchain whose SHA-256 differs from the pins.tsv row, names and deletes the file"
readonly CADDY_LIST_DESC="the committed caddy list-modules output is the pinned one and holds the CrowdSec bouncer and AppSec modules (layer4 is a named residual)"
readonly CADDY_BUILD_DESC="the shared Caddy build source pins its environment, versions, go.sum and Go toolchain row, and holds no other file"
readonly CROWDSEC_IMAGE_DESC="the CrowdSec image is pinned: Ubuntu digest, package and hub index digests, no package source, no console, hub baseline and data manifest checked at build"
readonly CROWDSEC_OFFLINE_DESC="the CrowdSec configuration is offline: no online client, no console, no hub update at start, Prometheus off, stdout, LAPI and AppSec on 172.29.75.11, no decisions"
readonly CROWDSEC_UID_DESC="the CrowdSec uid 61182 joins the 60706 to 61183 range for crowdsec and crowdsecinit only and is the only uid of the image"
readonly WAF_BUILD_DESC="build.sh makes the WAF state directories 0700 and bootstrap.json 0644 under umask 022 and 077 (the real staging function run in scratch)"
readonly WAF_FILES_DESC="the real init.sh writes secrets/waf with the golden routes and settings, a P-256 front certificate for the host alone, exact owners, modes and links, and refuses each deviation"
readonly PARSED="the parsed configuration equals the committed projection"
readonly ALLOWLIST="compose.yaml holds only allowlisted characters outside the entrypoint"
readonly BACKSLASH="compose.yaml holds no backslash escape"
readonly PASSTHROUGH="compose.yaml has no environment entry without a value"
readonly ENTRYPOINT="the entrypoint script lines appear once, right after its -ec line"
readonly STRAY="no other compose file or .env is in the project directory"
readonly INTERPOLATION="compose.yaml interpolates no variable outside the entrypoint script"
readonly EXTRA_PORT=$'services:\n  postgres:\n    ports:\n      - "5000:5000"\n'
readonly MODE="${1:?usage: mutation-test.sh static|parsed}"
readonly MUTANT_PREFIX="mutant-"
readonly TIMED_OUT_MARK="@@mutant timed out@@"
readonly DEFAULT_JOBS_MAX=16
readonly DEFAULT_TIMEOUT=600
readonly KILL_GRACE=10
readonly TIMEOUT_STATUS=124
readonly KILLED_STATUS=137
failures=0
default_jobs=$(($(nproc) / 2))
default_jobs=$((default_jobs < 1 ? 1 : default_jobs > DEFAULT_JOBS_MAX ? DEFAULT_JOBS_MAX : default_jobs))
readonly JOBS="${MUTATION_TEST_JOBS:-$default_jobs}"
readonly MUTANT_TIMEOUT="${MUTATION_TEST_TIMEOUT:-$DEFAULT_TIMEOUT}"
if ! [[ "$JOBS" =~ ^[1-9][0-9]*$ && "$MUTANT_TIMEOUT" =~ ^[1-9][0-9]*$ ]]; then
    printf 'MUTATION_TEST_JOBS and MUTATION_TEST_TIMEOUT must be positive integers\n' >&2
    exit 2
fi
mkdir -p "$COMPOSE_DIR/../../target"
RUN_ROOT="$(mktemp -d "$COMPOSE_DIR/../../target/mutants.$$.XXXXXX")"
readonly RUN_ROOT
trap 'rm -rf "$RUN_ROOT"' EXIT
sequence=0
job_ids=()
job_names=()

declare -A STATIC_REFUSAL=(
    [dash_newline]="$GRAMMAR" [ports_space]="$GRAMMAR" [ports_dquote]="$GRAMMAR" [ports_squote]="$GRAMMAR" [ports_explicit]="$GRAMMAR"
    [ports_flow]="$GRAMMAR" [port_unquoted]="$PORTS" [port_long]="$GRAMMAR" [pg_port]="no PostgreSQL port is published"
    [network_mode_host]="$GRAMMAR" [web_mount_dot]="$VOLUMES" [web_mount_dotdot]="$VOLUMES" [web_mount_parent]="$VOLUMES"
    [web_mount_secrets]="$VOLUMES" [web_secret_extra]="$SECRETS" [webstate_named]="$GRAMMAR" [webstate_named_block]="$DEFINITIONS"
    [profiled_service]="$GRAMMAR" [dollar_default]="$INTERPOLATION"
    [esc_secopt]="$BACKSLASH" [esc_pgcmd]="$BACKSLASH" [esc_tmpfs]="$BACKSLASH" [env_passthrough]="$PASSTHROUGH"
    [bin_capadd]="$ALLOWLIST" [bin_pgsecret]="$ALLOWLIST" [bin_platform_cmd]="$ALLOWLIST" [flow_anchor]="$ALLOWLIST" [flow_alias]="$ALLOWLIST"
    [env_passthrough_sameindent]="$GRAMMAR" [volumes_sameindent]="$GRAMMAR" [entrypoint_moved]="$ENTRYPOINT"
    [env_map_empty]="$PASSTHROUGH" [env_map_tilde]="$PASSTHROUGH" [env_map_null]="$PASSTHROUGH"
    [pg_ca_store_key]="$DEFINITIONS" [pg_publish_8443]="$PORT_OWNERS" [web_cap_add]="$CAPS" [pg_bind_secrets]="$BINDS" [web_bind_etc]="$VOLUMES"
    [platform_events_secret_swapped]="$EVENTS_PLATFORM" [playbooks_cap_add]="$CAPS" [playbooks_secret_extra]="$PLAYBOOKS" [playbooks_bind_secrets]="$BINDS" [playbooks_state_shared]="$BINDS"
    [playbooks_publish]="$PLAYBOOKS" [playbooks_root]="$PLAYBOOKS"
    [nats_cap_add]="$CAPS" [nats_publish]="$NATS_HARD" [nats_secret_extra]="$NATS_HARD" [nats_gateway_secret]="$NATS_HARD" [nats_bind_secrets]="$BINDS"
    [nats_state_shared]="$BINDS" [nats_unpinned]="$PINNED" [nats_writable]="$HARDENED"
    [gateway_cap_add]="$CAPS" [gateway_publish]="$GATEWAY_HARD" [gateway_secret_extra]="$GATEWAY_HARD" [gateway_nats_conf]="$GATEWAY_HARD"
    [gateway_bind_secrets]="$BINDS" [gateway_state_shared]="$BINDS" [gateway_log_debug]="$GATEWAY_HARD" [gateway_root]="$GATEWAY_HARD" [gateway_ip_moved]="$GATEWAY_HARD"
    [relay_cap_add]="$CAPS" [relay_secret_extra]="$RELAY_HARD" [relay_publish_extra]="$PORTS" [relay_bind_secrets]="$BINDS"
    [relay_state_shared]="$BINDS" [relay_root]="$RELAY_HARD" [relay_ip_moved]="$RELAY_HARD"
    [gateway_relay_ip_moved]="$AGREE" [relay_back_on_default]="$RELAY_ISOLATED" [relay_net_not_internal]="$RELAY_ISOLATED" [relay_edge_shared]="$RELAY_ISOLATED"
    [relay_edge_dropped]="$RELAY_ISOLATED" [relay_config_mount]="$BINDS" [relay_extra_hosts]="$GRAMMAR" [relay_network_mode_host]="$GRAMMAR"
    [relay_subnet_overlap]="$RELAY_ISOLATED" [relay_forwarding_on]="$RELAY_HARD" [gateway_forwarding_on]="$GATEWAY_HARD"
    [clickhouse_cap_add]="$CAPS" [clickhouse_publish]="$CH_HARD" [clickhouse_secret_extra]="$CH_HARD" [clickhouse_bind_secrets]="$BINDS"
    [clickhouse_state_shared]="$BINDS" [clickhouse_unpinned]="$PINNED" [clickhouse_root]="$CH_HARD" [clickhouse_writable]="$HARDENED"
    [siem_cap_add]="$CAPS" [siem_publish]="$SIEM_HARD" [siem_secret_metrics]="$SIEM_HARD" [siem_secret_admin]="$SIEM_HARD" [siem_bind_secrets]="$BINDS"
    [siem_state_shared]="$BINDS" [siem_root]="$SIEM_HARD"
    [metrics_cap_add]="$CAPS" [metrics_publish]="$METRICS_HARD" [metrics_secret_ingest]="$METRICS_HARD" [metrics_bind_secrets]="$BINDS"
    [metrics_state_shared]="$BINDS" [metrics_root]="$METRICS_HARD" [metrics_depends_postgres]="$METRICS_CMDB"
    [metricalerts_cap_add]="$CAPS" [metricalerts_publish]="$ALERTS_HARD" [metricalerts_secret_pg]="$ALERTS_HARD" [metricalerts_secret_nats]="$ALERTS_HARD"
    [metricalerts_bind_secrets]="$BINDS" [metricalerts_state_shared]="$BINDS" [metricalerts_root]="$ALERTS_HARD"
    [certs_key_secret]="$CERTS_HARD" [certs_key_under_cert_name]="$CERTS_HARD" [certs_agent_ca_key]="$CERTS_HARD" [certs_cert_dropped]="$CERTS_HARD"
    [certs_writable]="$HARDENED" [certs_uid_shared]="$CERTS_HARD" [certs_root]="$CERTS_HARD" [certs_cap_add]="$CAPS" [certs_publish]="$CERTS_HARD"
    [certs_bind_secrets]="$BINDS" [certs_state_shared]="$BINDS"
    [grc_key_secret]="$GRC_HARD" [grc_secret_other]="$GRC_HARD" [grc_root]="$GRC_HARD" [grc_publish]="$GRC_HARD" [grc_user_dropped]="$UIDS"
    [grc_writable]="$HARDENED" [grc_cap_add]="$CAPS" [grc_bind_secrets]="$BINDS" [grc_state_shared]="$BINDS"
    [attackpaths_key_secret]="$ATTACK_HARD" [attackpaths_secret_other]="$ATTACK_HARD" [attackpaths_root]="$ATTACK_HARD" [attackpaths_publish]="$ATTACK_HARD" [attackpaths_user_dropped]="$UIDS"
    [attackpaths_writable]="$HARDENED" [attackpaths_cap_add]="$CAPS" [attackpaths_bind_secrets]="$BINDS" [attackpaths_state_shared]="$BINDS"
    [grc_uid_shared]="$UIDS" [attackpaths_uid_shared]="$UIDS" [attackpaths_uid_outside_floor]="$UIDS" [new_block_unlisted_name_top]="$UIDS" [new_block_unlisted_name_floor]="$UIDS" [new_block_below_floor]="$UIDS" [crowdsec_uid_on_other_service]="$UIDS" [attackpaths_gid_differs]="$UIDS" [new_service_reuses_65532]="$UIDS"
    [grc_stop_grace_dropped]="$GRC_GRACE" [grc_stop_grace_shortened]="$GRC_GRACE" [attackpaths_stop_grace_dropped]="$ATTACK_GRACE" [grc_postgres_wait_dropped]="$GRC_HARD"
    [hunt_key_secret]="$HUNT_HARD" [hunt_secret_reader]="$HUNT_HARD" [hunt_secret_other]="$HUNT_HARD" [hunt_root]="$HUNT_HARD" [hunt_publish]="$HUNT_HARD"
    [hunt_user_dropped]="$UIDS" [hunt_writable]="$HARDENED" [hunt_cap_add]="$CAPS" [hunt_bind_secrets]="$BINDS" [hunt_state_shared]="$BINDS" [hunt_uid_shared]="$UIDS"
    [hunt_stop_grace_dropped]="$HUNT_GRACE" [hunt_stop_grace_shortened]="$HUNT_GRACE" [hunt_clickhouse_wait_dropped]="$HUNT_HARD" [hunt_chschema_wait_dropped]="$HUNT_HARD"
    [oncall_key_secret]="$ONCALL_HARD" [oncall_secret_other]="$ONCALL_HARD" [oncall_root]="$ONCALL_HARD" [oncall_publish]="$ONCALL_HARD" [oncall_user_dropped]="$UIDS"
    [oncall_writable]="$HARDENED" [oncall_cap_add]="$CAPS" [oncall_bind_secrets]="$BINDS" [oncall_state_shared]="$BINDS" [oncall_uid_reuses_65521]="$UIDS" [waf_uid_on_other_service]="$UIDS" [waf_uid_below_waf_floor]="$UIDS" [waf_uid_in_range_not_top]="$UIDS"
    [oncall_stop_grace_dropped]="$ONCALL_GRACE" [oncall_postgres_wait_dropped]="$ONCALL_HARD"
    [detection_cap_add]="$CAPS" [detection_publish]="$DETECTION_HARD" [detection_secret_pg]="$DETECTION_HARD" [detection_secret_nats]="$DETECTION_HARD"
    [detection_bind_secrets]="$BINDS" [detection_state_shared]="$BINDS" [detection_root]="$DETECTION_HARD" [detection_writable]="$HARDENED"
    [chschema_cap_add]="$CAPS" [chschema_secret_extra]="$CHSCHEMA_HARD" [chschema_bind_secrets]="$BINDS" [chschema_root]="$CHSCHEMA_HARD"
    [natsinit_cap_add]="$CAPS" [natsinit_publish]="$NATSINIT_HARD" [natsinit_secret_conf]="$NATSINIT_HARD" [natsinit_bind_secrets]="$BINDS"
    [natsinit_root]="$NATSINIT_HARD" [natsinit_writable]="$HARDENED" [natsinit_image_other]="$PINNED" [natsinit_restart]="$NATSINIT_HARD"
    [natsinit_env_password]="$NATSINIT_HARD" [siem_waits_nats_only]="$NATSINIT_WAIT" [metrics_waits_nats_only]="$NATSINIT_WAIT"
    [detection_waits_nats_only]="$NATSINIT_WAIT" [gateway_waits_nats_only]="$NATSINIT_WAIT" [siem_waits_started_only]="$NATSINIT_WAIT"
    [siem_chschema_dropped]="$CHSCHEMA_WAIT" [siem_chschema_started_only]="$CHSCHEMA_WAIT"
    [zitadel_publish]="$ZITADEL_SERVICES" [zitadel_on_default]="$ZITADEL_SERVICES" [zitadel_env_masterkey]="$ZITADEL_SERVICES" [zitadel_forwarding_on]="$ZITADEL_SERVICES"
    [zitadel_key_dir]="$ZITADEL_SERVICES" [zitadel_unpinned]="$PINNED" [zitadel_secret_store_key]="$ZITADEL_SERVICES" [zitadelsetup_cap_add]="$ZITADEL_SERVICES"
    [zitadelsetup_on_zitadel_net]="$ZITADEL_SERVICES" [zitadelsetup_root]="$ZITADEL_SERVICES" [zitadelschema_default_net]="$ZITADEL_SERVICES"
    [zitadelinit_publish]="$ZITADEL_INIT_HARD" [zitadelinit_on_default]="$ZITADEL_INIT_HARD" [zitadelinit_root]="$ZITADEL_INIT_HARD" [zitadelinit_bind_secrets]="$ZITADEL_INIT_HARD"
    [zitadeladmin_publish]="$ZITADEL_ADMIN_HARD" [zitadeladmin_on_default]="$ZITADEL_ADMIN_HARD" [zitadeladmin_root]="$ZITADEL_ADMIN_HARD" [zitadeladmin_bind_secrets]="$ZITADEL_ADMIN_HARD"
    [zitadeladmin_key_dir]="$ZITADEL_ADMIN_HARD" [zitadeladmin_profile_dropped]="$ZITADEL_ADMIN_HARD" [zitadeladmin_settings_writable]="$ZITADEL_ADMIN_HARD"
    [zitadel_net_not_internal]="$ZITADEL_NETS" [zitadel_pg_not_internal]="$ZITADEL_NETS" [siem_on_zitadel_net]="$ZITADEL_NETS"
    [platform_forwarding_on]="$ZITADEL_NETS" [postgres_forwarding_on]="$ZITADEL_NETS" [platform_key_dir]="$ZITADEL_KEYDIR" [web_gets_login_token]="$ZITADEL_KEYDIR"
    [platform_enrol_token]="$ZITADEL_ENROL_MOUNT" [zitadeladmin_enrol_token]="$ZITADEL_ENROL_MOUNT"
    [passkeyenrol_cap_add]="$CAPS" [passkeyenrol_secret_extra]="$PASSKEY_HARD" [passkeyenrol_secret_login_token]="$PASSKEY_HARD" [passkeyenrol_root]="$PASSKEY_HARD"
    [passkeyenrol_publish_other]="$PORTS" [passkeyenrol_publish_extra]="$PORTS" [passkeyenrol_publish_unbound]="$PORTS" [passkey_published_directly]="$PORTS" [passkey_on_edge]="$PASSKEY_HARD" [waf_passkey_not_internal]="$WAF_NETS" [passkeyenrol_state_shared]="$PASSKEY_HARD"
    [passkeyenrol_forwarding_on]="$PASSKEY_HARD" [passkeyenrol_on_default]="$PASSKEY_HARD" [passkeyenrol_profile_dropped]="$PASSKEY_HARD"
    [passkeyenrol_depends_init_dropped]="$PASSKEY_HARD" [passkeyenrol_writable_root]="$HARDENED" [passkeyenrol_token_bind]="$ZITADEL_ENROL_MOUNT"
    [passkeyenrol_passkey_dir_writable]="$ZITADEL_ENROL_MOUNT" [passkeyenrol_key_dir]="$ZITADEL_ENROL_MOUNT" [platform_passkey_dir]="$ZITADEL_ENROL_MOUNT"
    [zitadelsetup_passkey_dir]="$ZITADEL_ENROL_MOUNT" [zitadelinit_passkey_dir_readonly]="$ZITADEL_ENROL_MOUNT" [zitadelinit_rp_writable]="$ZITADEL_ENROL_MOUNT"
    [zitadelinit_passkey_dir_dropped]="$ZITADEL_INIT_HARD" [web_on_passkey_pg]="$PASSKEY_HARD" [web_on_passkey_edge]="$PASSKEY_HARD" [postgres_passkey_pg_dropped]="$PASSKEY_HARD"
    [passkey_pg_not_internal]="$ZITADEL_NETS" [web_gets_enrol_store_key]="$SECRETS"
    [waf_on_default]="$WAF_NETS" [waf_extra_network]="$WAF_NETS" [waf_api_not_internal]="$WAF_NETS" [wafapply_published_port]="$WAFAPPLY_HARD"
    [platform_published_0000]="$PORTS" [web_ip_forward_dropped]="$SECRETS" [waf_root_user]="$WAF_HARD" [wafapply_routes_rw]="$WAFAPPLY_HARD"
    [waf_cap_added]="$WAF_HARD" [waf_writable_rootfs]="$WAF_HARD"
    [chschema_image_other]="$CH_ONE_IMAGE" [chschema_anonymous_volume]="the chschema service keeps its data and log directories on tmpfs"
)
declare -A STRAY_REFUSAL=([override_file]="$STRAY" [dotenv_compose_file]="$STRAY")
declare -A PARSED_REFUSAL=()
for mutant in "${!STATIC_REFUSAL[@]}"; do
    PARSED_REFUSAL[$mutant]="$PARSED"
done
unset 'PARSED_REFUSAL[relay_network_mode_host]' 'PARSED_REFUSAL[network_mode_host]' 'PARSED_REFUSAL[dollar_default]' 'PARSED_REFUSAL[esc_secopt]' 'PARSED_REFUSAL[esc_pgcmd]' 'PARSED_REFUSAL[esc_tmpfs]' 'PARSED_REFUSAL[env_passthrough]' 'PARSED_REFUSAL[bin_capadd]' 'PARSED_REFUSAL[bin_pgsecret]' 'PARSED_REFUSAL[bin_platform_cmd]' 'PARSED_REFUSAL[flow_anchor]' 'PARSED_REFUSAL[flow_alias]'
for mutant in "${!STRAY_REFUSAL[@]}"; do
    PARSED_REFUSAL[$mutant]="$PARSED"
done

add_stray_input() {
    case "$1" in
        override_file) printf '%s' "$EXTRA_PORT" >"$2/compose.override.yaml" ;;
        dotenv_compose_file)
            printf '%s' "$EXTRA_PORT" >"$2/extra.yaml"
            printf 'COMPOSE_FILE=compose.yaml:extra.yaml\n' >"$2/.env"
            ;;
    esac
}

selected() {
    [[ -z "${MUTATION_TEST_ONLY:-}" || "$1" =~ $MUTATION_TEST_ONLY ]]
}

run_guarded() {
    local status=0 output
    output="$(timeout -k "$KILL_GRACE" "$MUTANT_TIMEOUT" "$@")" || status=$?
    if [[ "$status" -eq "$TIMEOUT_STATUS" || "$status" -eq "$KILLED_STATUS" ]]; then
        printf '%s' "$TIMED_OUT_MARK"
    else
        printf '%s' "$output"
    fi
}

launch() {
    local function="$1" name="$2" id
    selected "$name" || return 0
    sequence=$((sequence + 1))
    id="$(printf '%05d' "$sequence")"
    job_ids+=("$id")
    job_names+=("$function $name")
    while [[ "$(jobs -rp | wc -l)" -ge "$JOBS" ]]; do
        wait -n || true
    done
    (
        failures=0
        scratch="$RUN_ROOT/job-$id"
        mkdir -p "$scratch"
        "$@" >"$RUN_ROOT/$id.out" 2>&1 || failures=$((failures + 1))
        printf '%s\n' "$failures" >"$RUN_ROOT/$id.status"
    ) &
}

collect() {
    local i status
    wait || true
    for i in "${!job_ids[@]}"; do
        cat "$RUN_ROOT/${job_ids[$i]}.out" 2>/dev/null || true
        if [[ -f "$RUN_ROOT/${job_ids[$i]}.status" ]]; then
            status="$(cat "$RUN_ROOT/${job_ids[$i]}.status")"
            failures=$((failures + status))
        else
            printf 'FAIL %s: did not run (the job was killed)\n' "${job_names[$i]}"
            failures=$((failures + 1))
        fi
    done
    job_ids=()
    job_names=()
}

report() {
    local description="$1" output="$2" expected="$3"
    if [[ "$output" == "$TIMED_OUT_MARK" ]]; then
        printf 'FAIL %s: timed out\n' "$description"
        failures=$((failures + 1))
    elif grep -qxF "FAIL $expected" <<<"$output"; then
        printf 'ok   %s refused by: %s\n' "$description" "$expected"
    else
        printf 'FAIL %s was not refused by: %s\n%s\n' "$description" "$expected" "$output"
        failures=$((failures + 1))
    fi
}

static_run() {
    local name="$1" output
    selected "$1" || return 0
    output="$(run_guarded env STATIC_TEST_SKIP_PLANTED=1 STATIC_TEST_COMPOSE_FILE="$2/$name.yaml" "$TESTS_DIR/static-test.sh" 2>&1)"
    report "static $name" "$output" "${STATIC_REFUSAL[$name]}"
}

stray_static_run() {
    local name="$1" project output
    selected "$1" || return 0
    project="$2/$name"
    mkdir -p "$project"
    cp "$COMPOSE_DIR/compose.yaml" "$project/compose.yaml"
    add_stray_input "$name" "$project"
    output="$(run_guarded env STATIC_TEST_SKIP_PLANTED=1 STATIC_TEST_PROJECT_DIR="$project" STATIC_TEST_COMPOSE_FILE="$project/compose.yaml" "$TESTS_DIR/static-test.sh" 2>&1)"
    report "static $name" "$output" "${STRAY_REFUSAL[$name]}"
}

parsed_run() {
    local name="$1" output rendered
    selected "$1" || return 0
    rendered="$(run_guarded docker compose --profile "*" -f "$COMPOSE_DIR/$MUTANT_PREFIX$name.yaml" config --format json || true)"
    output="$(run_guarded python3 -I "$TESTS_DIR/config-check.py" "$COMPOSE_DIR" "$TESTS_DIR/expected-projection.json" <<<"$rendered" || true)"
    [[ "$rendered" != "$TIMED_OUT_MARK" ]] || output="$rendered"
    report "parsed $name" "$output" "${PARSED_REFUSAL[$name]}"
}

stray_parsed_run() {
    local name="$1" project output rendered
    selected "$1" || return 0
    project="$2/$name"
    mkdir -p "$project"
    cp -r "$COMPOSE_DIR/." "$project/"
    add_stray_input "$name" "$project"
    rendered="$(cd "$project" && run_guarded docker compose --profile "*" config --format json || true)"
    output="$(run_guarded python3 -I "$TESTS_DIR/config-check.py" "$project" "$TESTS_DIR/expected-projection.json" <<<"$rendered" || true)"
    [[ "$rendered" != "$TIMED_OUT_MARK" ]] || output="$rendered"
    report "parsed $name" "$output" "${PARSED_REFUSAL[$name]}"
}

file_static_run() {
    local name="$1" variable="$2" source="$3" expression="$4" expected="$5" extra_keys="${6:-}" output skip_planted=1
    selected "$1" || return 0
    if [[ "$expected" == "$PLANT_REFUSES" ]]; then
        skip_planted=0
    fi
    sed "$expression" "$source" >"$scratch/$name.file"
    if cmp -s "$source" "$scratch/$name.file"; then
        printf 'FAIL file %s: the mutation changed nothing\n' "$name"
        failures=$((failures + 1))
    else
        output="$(run_guarded env "$variable=$scratch/$name.file" "STATIC_TEST_EXTRA_KEYS=$extra_keys" "STATIC_TEST_SKIP_PLANTED=$skip_planted" "$TESTS_DIR/static-test.sh" 2>&1)"
        report "static $name" "$output" "$expected"
    fi
}

config_static_run() {
    local name="$1" file="$2" expression="$3" expected="$4" output
    selected "$1" || return 0
    rm -rf "${scratch:?}/config-$name"
    cp -r "$COMPOSE_DIR/config" "$scratch/config-$name"
    sed -i "$expression" "$scratch/config-$name/$file"
    if cmp -s "$COMPOSE_DIR/config/$file" "$scratch/config-$name/$file"; then
        printf 'FAIL config %s: the mutation changed nothing\n' "$name"
        failures=$((failures + 1))
    else
        output="$(run_guarded env STATIC_TEST_SKIP_PLANTED=1 STATIC_TEST_CONFIG_DIR="$scratch/config-$name" "$TESTS_DIR/static-test.sh" 2>&1)"
        report "static $name" "$output" "$expected"
    fi
}

file_static_runs() {
    local init="$COMPOSE_DIR/init.sh" compose="$COMPOSE_DIR/compose.yaml" config="$COMPOSE_DIR/config/clickhouse-config.xml" schema="$COMPOSE_DIR/config/clickhouse-schema.sql"
    launch file_static_run metrics_select_granted STATIC_TEST_INIT_FILE "$init" 's|GRANT INSERT ON $CLICKHOUSE_DATABASE.metric_samples|GRANT INSERT, SELECT ON $CLICKHOUSE_DATABASE.metric_samples|' "$CH_USERS"
    launch file_static_run events_filter_removed STATIC_TEST_INIT_FILE "$init" '/<filter>tenant = /d' "$CH_USERS"
    launch file_static_run events_select_widened STATIC_TEST_INIT_FILE "$init" 's|GRANT SELECT ON $CLICKHOUSE_DATABASE.events</query>|GRANT SELECT ON $CLICKHOUSE_DATABASE.*</query>|' "$CH_USERS"
    launch file_static_run events_tenant_moved STATIC_TEST_INIT_FILE "$init" 's|^readonly EVENTS_TENANT=default$|readonly EVENTS_TENANT=other|' "$EVENTS_TENANT_LABEL"
    launch file_static_run metrics_rollup_granted STATIC_TEST_INIT_FILE "$init" 's|GRANT INSERT ON $CLICKHOUSE_DATABASE.metric_samples</query>|&<query>GRANT INSERT ON $CLICKHOUSE_DATABASE.metric_rollup_1m</query>|' "$CH_USERS"
    launch file_static_run view_definer_removed STATIC_TEST_CH_SCHEMA_FILE "$schema" '0,/ DEFINER = schema SQL SECURITY DEFINER AS$/s// AS/' "$CH_DEFINER"
    launch file_static_run feature_tier_dropped STATIC_TEST_CH_CONFIG_FILE "$config" '/allow_feature_tier/d' "$CH_BOUNDED"
    launch file_static_run partition_cap_lowered STATIC_TEST_CH_CONFIG_FILE "$config" 's|</clickhouse>|<max_partitions_per_insert_block>10</max_partitions_per_insert_block>\n&|' "$CH_PARTITION_CAP"
    launch file_static_run handlers_defaults_back STATIC_TEST_CH_CONFIG_FILE "$config" 's|<http_handlers>|<http_handlers><defaults/>|' "$CH_NO_PAGE"
    launch file_static_run handlers_play_added STATIC_TEST_CH_CONFIG_FILE "$config" 's|<url>/ping</url>|<url>/play</url>|' "$CH_NO_PAGE"
    local apply="$COMPOSE_DIR/config/clickhouse-apply.sh"
    launch file_static_run schema_alter_widened STATIC_TEST_INIT_FILE "$init" 's|GRANT ALTER MODIFY SETTING ON $CLICKHOUSE_DATABASE.events</query>|GRANT ALTER MODIFY SETTING ON $CLICKHOUSE_DATABASE.*</query>|' "$CH_USERS"
    launch file_static_run dedup_window_zero STATIC_TEST_CH_APPLY_FILE "$apply" 's|^readonly DEDUP_WINDOW=100000$|readonly DEDUP_WINDOW=0|' "$CH_DEDUP"
    launch file_static_run dedup_alter_removed STATIC_TEST_CH_APPLY_FILE "$apply" '/^printf .ALTER TABLE events MODIFY SETTING/d' "$CH_DEDUP"
    launch file_static_run dedup_readback_removed STATIC_TEST_CH_APPLY_FILE "$apply" 's|if \[\[ "$window" != "$DEDUP_WINDOW" \]\]; then|if false; then|' "$CH_DEDUP"
    local natsinit="$COMPOSE_DIR/config/nats-init.sh"
    launch file_static_run natsinit_password_argument STATIC_TEST_NATS_INIT_FILE "$natsinit" 's|--user "$USER_NAME" "$@"|--user "$USER_NAME" --password "$NATS_PASSWORD" "$@"|' "$NATSINIT_SCRIPT"
    launch file_static_run natsinit_password_file_moved STATIC_TEST_NATS_INIT_FILE "$natsinit" 's|/run/secrets/nats_init_password|/run/secrets/nats_admin_password|' "$NATSINIT_SCRIPT"
    launch file_static_run natsinit_stream_edit STATIC_TEST_NATS_INIT_FILE "$natsinit" 's|^        nats_cli stream add "$name"|        nats_cli stream edit "$name" --force\n&|' "$NATSINIT_SCRIPT"
    launch file_static_run natsinit_stream_rm STATIC_TEST_NATS_INIT_FILE "$natsinit" 's|^        nats_cli stream add "$name"|        nats_cli stream rm "$name" --force\n&|' "$NATSINIT_SCRIPT"
    launch file_static_run natsinit_refusal_text_removed STATIC_TEST_NATS_INIT_FILE "$natsinit" 's| (nothing was changed or deleted)||' "$NATSINIT_SCRIPT"
    launch file_static_run natsinit_durable_dropped STATIC_TEST_NATS_INIT_FILE "$natsinit" 's|^for durable in siem-ingest metrics-ingest detection; do|for durable in siem-ingest metrics-ingest; do|' "$NATSINIT_SCRIPT"
    launch file_static_run natsinit_events_unbounded STATIC_TEST_NATS_INIT_FILE "$natsinit" 's|^readonly EVENTS_MAX_BYTES=1073741824|readonly EVENTS_MAX_BYTES=-1|' "$NATSINIT_SCRIPT"
    launch file_static_run natsinit_field_dropped STATIC_TEST_NATS_INIT_FILE "$natsinit" 's|allow_direct: true, ||' "$NATSINIT_SCRIPT"
    launch file_static_run natsinit_uid_moved STATIC_TEST_INIT_FILE "$init" 's|^readonly NATSINIT_UID=65525$|readonly NATSINIT_UID=65526|' "$NATSINIT_INIT"
    launch file_static_run natsinit_copy_source_moved STATIC_TEST_INIT_FILE "$init" 's|^make_copy_file nats_init_password nats_admin_password$|make_copy_file nats_init_password nats_gateway_password|' "$NATSINIT_INIT"
    launch file_static_run gateway_san_widened STATIC_TEST_INIT_FILE "$init" 's|DNS:gateway "$scratch"|DNS:gateway,DNS:platform "$scratch"|' "$GATEWAY_SAN"
    launch file_static_run service_name_dropped STATIC_TEST_INIT_FILE "$init" '/^readonly SERVICE_NAMES=/s| passkeyenrol waf wafapply)| waf wafapply)|' "$INIT_SERVICES"
    launch file_static_run compose_service_added STATIC_TEST_COMPOSE_FILE "$compose" 's|^  chschema:$|  state:\n    image: x\n&|' "$INIT_SERVICES"
    launch file_static_run compose_digit_service_added STATIC_TEST_COMPOSE_FILE "$compose" 's|^  chschema:$|  redis2:\n    image: x\n&|' "$INIT_SERVICES" redis2
    launch file_static_run gateway_condition_disabled STATIC_TEST_INIT_FILE "$init" 's|if \[\[ "$actual" != "$expected" \]\]; then|if false; then|' "$INIT_BEHAVES"
    launch file_static_run nats_create_export STATIC_TEST_INIT_FILE "$init" 's|accounts: \[$account\] }$|&\n        { service: "$JS.API.CONSUMER.CREATE.x", accounts: [$account] }|' "$NATS_SCOPED"
    launch file_static_run nats_dead_to_gateway STATIC_TEST_INIT_FILE "$init" 's|accounts: \[SIEM, METRICS, DETECTION\] }|accounts: [SIEM, METRICS, DETECTION, GATEWAY] }|' "$NATS_SCOPED"
    launch file_static_run nats_inbox_shared STATIC_TEST_INIT_FILE "$init" 's|"_INBOX_$user.>"|"_INBOX.>"|' "$NATS_SCOPED"
    launch file_static_run nats_durable_shared STATIC_TEST_INIT_FILE "$init" 's| METRICS:metrics_ingest:metrics-ingest | METRICS:metrics_ingest:siem-ingest |' "$NATS_SCOPED"
    launch file_static_run nats_stream_delete_export STATIC_TEST_INIT_FILE "$init" 's|^            { service: "$NATS_DEAD_SUBJECT", accounts: \[SIEM, METRICS, DETECTION\] }$|&\n            { service: "$JS.API.STREAM.DELETE.events", accounts: [SIEM] }|' "$NATS_GOLDEN"
    launch file_static_run nats_stream_delete_import STATIC_TEST_INIT_FILE "$init" 's|^            { service: { account: EVENTS, subject: "$NATS_DEAD_SUBJECT" } }$|&\n            { service: { account: EVENTS, subject: "$JS.API.STREAM.DELETE.events" } }|' "$NATS_GOLDEN"
    launch file_static_run nats_stream_delete_allow STATIC_TEST_INIT_FILE "$init" 's|^                        "$NATS_DEAD_SUBJECT"$|&\n                        "$JS.API.STREAM.DELETE.events"|' "$NATS_GOLDEN"
    launch file_static_run nats_extra_subscribe STATIC_TEST_INIT_FILE "$init" 's|subscribe: { allow: \["_INBOX_$user.>"\] }|subscribe: { allow: ["_INBOX_$user.>", "events.*"] }|' "$NATS_GOLDEN"
    launch file_static_run nats_variable_widening STATIC_TEST_INIT_FILE "$init" 's|^nats_consumer_account() {$|WIDEN=events.x\n&|; s|^                        "$NATS_DEAD_SUBJECT"$|&\n                        "\\$JS.API.STREAM.DELETE.$WIDEN"|' "$NATS_GOLDEN"
    launch file_static_run nats_second_accounts_block STATIC_TEST_INIT_FILE "$init" 's|^$(nats_accounts "$admin_password".*$|&\naccounts { EVIL { jetstream: enabled } }|' "$NATS_GOLDEN"
    launch file_static_run nats_include_added STATIC_TEST_INIT_FILE "$init" 's|^tls {$|include /run/secrets/evil.conf\n&|' "$NATS_GOLDEN"
    launch file_static_run nats_authorization_block STATIC_TEST_INIT_FILE "$init" 's|^$(nats_accounts "$admin_password".*$|authorization { token: x }\n&|' "$NATS_GOLDEN"
    launch file_static_run nats_accounts_redefined STATIC_TEST_INIT_FILE "$init" 's|^make_nats_conf() {$|nats_accounts() { printf "accounts { }\\n"; }\n\n&|' "$NATS_GOLDEN"
    launch file_static_run nats_jetstream_widened STATIC_TEST_INIT_FILE "$init" 's|^                        "$NATS_DEAD_SUBJECT"$|&\n                        "\\$JS.API.STREAM.DELETE.events"|' "$NATS_GOLDEN"
    launch file_static_run nats_refusal_removed STATIC_TEST_INIT_FILE "$init" '/^make_nats_conf() {$/,/^make_clickhouse_users() {$/s|if ! cmp -s "$SECRETS_DIR/$name" "$temporary"; then|if false; then|' "$NATS_REFUSES"
    launch file_static_run nats_detection_dead_dropped STATIC_TEST_INIT_FILE "$init" 's|accounts: \[SIEM, METRICS, DETECTION\] }|accounts: [SIEM, METRICS] }|' "$NATS_SCOPED"
    launch file_static_run nats_detection_durable_shared STATIC_TEST_INIT_FILE "$init" 's|DETECTION:detection:detection)|DETECTION:detection:siem-ingest)|' "$NATS_SCOPED"
    launch file_static_run metrics_pg_copy_source_moved STATIC_TEST_INIT_FILE "$init" 's|^make_copy_file metrics_pg_password pg_service_password$|make_copy_file metrics_pg_password pg_password|' "$METRICS_CMDB"
    launch file_static_run metrics_pg_mode_widened STATIC_TEST_INIT_FILE "$init" 's#playbooks_pg_password | metrics_pg_password |#playbooks_pg_password |#' "$METRICS_CMDB"
    launch file_static_run metrics_pg_owner_moved STATIC_TEST_INIT_FILE "$init" 's#nats_metrics_password | metrics_pg_password) printf#nats_metrics_password) printf#' "$METRICS_CMDB"
    launch config_static_run metrics_pg_host_moved metrics-ingest.yaml 's|^  host: postgres|  host: pg|' "$METRICS_CMDB"
    launch config_static_run metrics_pg_superuser metrics-ingest.yaml 's|^  user: ostyr_service|  user: postgres|' "$METRICS_CMDB"
    launch config_static_run metrics_pg_superuser_secret metrics-ingest.yaml 's|/run/secrets/metrics_pg_password|/run/secrets/pg_password|' "$INGEST_SECRETS"
    launch file_static_run detection_uid_moved STATIC_TEST_INIT_FILE "$init" 's|^readonly DETECTION_UID=65526$|readonly DETECTION_UID=65527|' "$DETECTION_INIT"
    launch file_static_run detection_copy_source_moved STATIC_TEST_INIT_FILE "$init" 's|^make_copy_file detection_pg_password pg_service_password$|make_copy_file detection_pg_password pg_password|' "$DETECTION_INIT"
    launch file_static_run detection_copy_mode_widened STATIC_TEST_INIT_FILE "$init" 's#metricalerts_clickhouse_password | detection_pg_password |#metricalerts_clickhouse_password |#' "$DETECTION_INIT"
    launch file_static_run certs_owner_moved STATIC_TEST_INIT_FILE "$init" 's#^    certs_pg_password) printf .*$#    certs_pg_password) printf "0:0" ;;#' "$CERTS_INIT"
    launch file_static_run certs_mode_widened STATIC_TEST_INIT_FILE "$init" 's#| nats_init_password | certs_pg_password |#| nats_init_password |#' "$CERTS_INIT"
    launch file_static_run certs_copy_source_moved STATIC_TEST_INIT_FILE "$init" 's|^make_copy_file certs_pg_password pg_service_password$|make_copy_file certs_pg_password pg_password|' "$CERTS_INIT"
    launch file_static_run grc_owner_moved STATIC_TEST_INIT_FILE "$init" 's#^    grc_pg_password) printf .*$#    grc_pg_password) printf "0:0" ;;#' "$GRC_INIT"
    launch file_static_run grc_mode_widened STATIC_TEST_INIT_FILE "$init" 's#| certs_pg_password | grc_pg_password |#| certs_pg_password |#' "$GRC_INIT"
    launch file_static_run grc_copy_source_moved STATIC_TEST_INIT_FILE "$init" 's|^make_copy_file grc_pg_password pg_service_password$|make_copy_file grc_pg_password pg_password|' "$GRC_INIT"
    launch file_static_run grc_uid_moved STATIC_TEST_INIT_FILE "$init" 's|^readonly GRC_UID=65523$|readonly GRC_UID=65524|' "$GRC_INIT"
    launch file_static_run attack_paths_owner_moved STATIC_TEST_INIT_FILE "$init" 's#^    attack_paths_pg_password) printf .*$#    attack_paths_pg_password) printf "0:0" ;;#' "$GRC_INIT"
    launch file_static_run attack_paths_mode_widened STATIC_TEST_INIT_FILE "$init" 's#| grc_pg_password | attack_paths_pg_password |#| grc_pg_password |#' "$GRC_INIT"
    launch file_static_run attack_paths_copy_source_moved STATIC_TEST_INIT_FILE "$init" 's|^make_copy_file attack_paths_pg_password pg_service_password$|make_copy_file attack_paths_pg_password pg_password|' "$GRC_INIT"
    launch file_static_run grc_state_mode_removed STATIC_TEST_BUILD_FILE "$COMPOSE_DIR/build.sh" '/^chmod 0700 "$OUT_DIR\/grc-state"/d' "$GRC_STATE"
    launch file_static_run grc_state_owner_moved STATIC_TEST_DOCKERFILE "$COMPOSE_DIR/image/Dockerfile" 's|COPY --chown=65523:65523 grc-state|COPY --chown=65532:65532 grc-state|' "$GRC_STATE"
    launch file_static_run attack_paths_state_owner_moved STATIC_TEST_DOCKERFILE "$COMPOSE_DIR/image/Dockerfile" 's|COPY --chown=65522:65522 attack-paths-state|COPY --chown=65532:65532 attack-paths-state|' "$GRC_STATE"
    launch file_static_run prlimit_stage_unpinned STATIC_TEST_DOCKERFILE "$COMPOSE_DIR/image/Dockerfile" 's|^FROM debian:trixie-slim@sha256:[0-9a-f]* AS|FROM debian:trixie-slim AS|' "$PRLIMIT_PIN"
    launch file_static_run prlimit_stage_installs_packages STATIC_TEST_DOCKERFILE "$COMPOSE_DIR/image/Dockerfile" 's|^USER 65532:65532|RUN apt-get update\nUSER 65532:65532|' "$PRLIMIT_PIN"
    launch file_static_run prlimit_copy_missing STATIC_TEST_DOCKERFILE "$COMPOSE_DIR/image/Dockerfile" '/^COPY --from=prlimit-source \/usr\/bin\/prlimit/d' "$PRLIMIT_COPY"
    launch file_static_run prlimit_library_missing STATIC_TEST_DOCKERFILE "$COMPOSE_DIR/image/Dockerfile" '/libsmartcols/d' "$PRLIMIT_COPY"
    launch file_static_run prlimit_copy_chowned STATIC_TEST_DOCKERFILE "$COMPOSE_DIR/image/Dockerfile" 's|^COPY --from=prlimit-source /usr/bin|COPY --from=prlimit-source --chown=65532:65532 /usr/bin|' "$PRLIMIT_OWNER"
    launch file_static_run prlimit_library_chowned STATIC_TEST_DOCKERFILE "$COMPOSE_DIR/image/Dockerfile" 's|^COPY --from=prlimit-source /usr/lib|COPY --from=prlimit-source --chown=65532:65532 /usr/lib|' "$PRLIMIT_OWNER"
    launch file_static_run grc_image_binary_missing STATIC_TEST_DOCKERFILE "$COMPOSE_DIR/image/Dockerfile" 's| ostyr-grc | |' "$IMAGE_BINARIES"
    launch file_static_run attack_paths_build_bin_missing STATIC_TEST_BUILD_FILE "$COMPOSE_DIR/build.sh" 's| -p attack-paths --bin ostyr-attack-paths||' "$IMAGE_BINARIES"
    launch file_static_run hunt_owner_moved STATIC_TEST_INIT_FILE "$init" 's#^    hunt_pg_password | hunt_clickhouse_password) printf .*$#    hunt_pg_password | hunt_clickhouse_password) printf "0:0" ;;#' "$HUNT_INIT"
    launch file_static_run hunt_mode_widened STATIC_TEST_INIT_FILE "$init" 's#| attack_paths_pg_password | hunt_pg_password | hunt_clickhouse_password |#| attack_paths_pg_password |#' "$HUNT_INIT"
    launch file_static_run hunt_clickhouse_copy_source_moved STATIC_TEST_INIT_FILE "$init" 's|^make_copy_file hunt_clickhouse_password clickhouse_events_password$|make_copy_file hunt_clickhouse_password clickhouse_reader_password|' "$HUNT_INIT"
    launch file_static_run hunt_pg_copy_source_moved STATIC_TEST_INIT_FILE "$init" 's|^make_copy_file hunt_pg_password pg_service_password$|make_copy_file hunt_pg_password pg_password|' "$HUNT_INIT"
    launch file_static_run oncall_owner_moved STATIC_TEST_INIT_FILE "$init" 's#^    oncall_pg_password) printf .*$#    oncall_pg_password) printf "0:0" ;;#' "$HUNT_INIT"
    launch file_static_run oncall_mode_widened STATIC_TEST_INIT_FILE "$init" 's#| hunt_clickhouse_password | oncall_pg_password) printf#| hunt_clickhouse_password) printf#' "$HUNT_INIT"
    launch file_static_run oncall_copy_source_moved STATIC_TEST_INIT_FILE "$init" 's|^make_copy_file oncall_pg_password pg_service_password$|make_copy_file oncall_pg_password pg_password|' "$HUNT_INIT"
    launch file_static_run hunt_uid_moved STATIC_TEST_INIT_FILE "$init" 's|^readonly HUNT_UID=65521$|readonly HUNT_UID=65524|' "$HUNT_INIT"
    launch file_static_run hunt_state_mode_removed STATIC_TEST_BUILD_FILE "$COMPOSE_DIR/build.sh" '/^chmod 0700 "$OUT_DIR\/hunt-state"/d' "$HUNT_STATE"
    launch file_static_run hunt_state_owner_moved STATIC_TEST_DOCKERFILE "$COMPOSE_DIR/image/Dockerfile" 's|COPY --chown=65521:65521 hunt-state|COPY --chown=65532:65532 hunt-state|' "$HUNT_STATE"
    launch file_static_run oncall_state_owner_moved STATIC_TEST_DOCKERFILE "$COMPOSE_DIR/image/Dockerfile" 's|COPY --chown=65520:65520 oncall-state|COPY --chown=65532:65532 oncall-state|' "$HUNT_STATE"
    launch file_static_run hunt_image_binary_missing STATIC_TEST_DOCKERFILE "$COMPOSE_DIR/image/Dockerfile" 's| ostyr-hunt | |' "$IMAGE_BINARIES"
    launch file_static_run oncall_build_bin_missing STATIC_TEST_BUILD_FILE "$COMPOSE_DIR/build.sh" 's| -p oncall --bin ostyr-oncall||' "$IMAGE_BINARIES"
    launch file_static_run image_binary_missing STATIC_TEST_DOCKERFILE "$COMPOSE_DIR/image/Dockerfile" 's| ostyr-detect | |' "$IMAGE_BINARIES"
    launch file_static_run detection_state_mode_removed STATIC_TEST_BUILD_FILE "$COMPOSE_DIR/build.sh" '/^chmod 0700 "$OUT_DIR\/detection-state"/d' "$DETECTION_STATE_PRIVATE"
    launch file_static_run detection_state_file_mode_removed STATIC_TEST_BUILD_FILE "$COMPOSE_DIR/build.sh" '/^chmod 0600 "$OUT_DIR\/detection-state/d' "$DETECTION_STATE_PRIVATE"
    launch file_static_run build_binary_mode_removed STATIC_TEST_BUILD_FILE "$COMPOSE_DIR/build.sh" '/^chmod 0755 "$OUT_DIR"\/ostyr-\*$/d' "$BINARIES_EXECUTABLE"
    launch file_static_run build_bin_missing STATIC_TEST_BUILD_FILE "$COMPOSE_DIR/build.sh" 's| -p detection --bin ostyr-detect||' "$IMAGE_BINARIES"
    launch file_static_run build_copy_missing STATIC_TEST_BUILD_FILE "$COMPOSE_DIR/build.sh" 's| target/release/ostyr-detect||' "$IMAGE_BINARIES"
    local zr="$COMPOSE_DIR/config/zitadel-runtime.yaml" zi="$COMPOSE_DIR/config/zitadel-init.sh" zp="$COMPOSE_DIR/config/zitadel.yaml"
    launch file_static_run zitadel_login_client_widened STATIC_TEST_ZITADEL_RUNTIME "$zr" 's|^        - "session.delete"$|&\n        - "user.write"|' "$ZITADEL_AUTHZ"
    launch file_static_run zitadel_other_role_widened STATIC_TEST_ZITADEL_RUNTIME "$zr" '0,/^    - Role: "ORG_OWNER"$/s|||' "$ZITADEL_AUTHZ"
    launch file_static_run zitadel_tarpit_on STATIC_TEST_ZITADEL_RUNTIME "$zr" 's|^    MinFailedAttempts: 1000000$|    MinFailedAttempts: 5|' "$ZITADEL_RUNTIME"
    launch file_static_run zitadel_tarpit_max STATIC_TEST_ZITADEL_RUNTIME "$zr" 's|^    MaxDuration: 0s$|    MaxDuration: 10s|' "$ZITADEL_RUNTIME"
    launch file_static_run zitadel_external_domain STATIC_TEST_ZITADEL_RUNTIME "$zr" 's|^ExternalDomain: zitadel$|ExternalDomain: localhost|' "$ZITADEL_RUNTIME"
    launch file_static_run zitadel_unknown_role STATIC_TEST_ZITADEL_PROVISIONING "$zp" 's|^  - auditor$|  - auditor\n  - superadmin|' "$ZITADEL_ROLES"
    launch file_static_run zitadel_role_dropped STATIC_TEST_ZITADEL_PROVISIONING "$zp" '/^  - reader$/d' "$ZITADEL_ROLES"
    local za="$COMPOSE_DIR/config/zitadel-admin.sh"
    launch file_static_run zitadeladmin_password_added STATIC_TEST_ZITADEL_ADMIN_FILE "$za" 's|isVerified:true}}|isVerified:true},password:{password:"x"}}|' "$ZITADEL_ADMIN_ARGV"
    launch file_static_run zitadeladmin_totp_added STATIC_TEST_ZITADEL_ADMIN_FILE "$za" 's|^    write_work pending$|&\n    must POST /v2/users/x/totp "" "{}"|' "$ZITADEL_ADMIN_ARGV"
    launch file_static_run zitadeladmin_trace STATIC_TEST_ZITADEL_ADMIN_FILE "$za" 's|^set -eu$|set -eux|' "$ZITADEL_ADMIN_ARGV"
    launch file_static_run zitadeladmin_pending_dropped STATIC_TEST_ZITADEL_ADMIN_FILE "$za" '/^    write_work pending$/d' "$ZITADEL_ADMIN_ARGV"
    launch file_static_run zitadeladmin_finished_without_id STATIC_TEST_ZITADEL_ADMIN_FILE "$za" 's|write_work finished "\$ADMIN_ID"|write_work finished|' "$ZITADEL_ADMIN_ARGV"
    launch file_static_run zitadeladmin_finished_early STATIC_TEST_ZITADEL_ADMIN_FILE "$za" 's|^    write_work pending$|    write_work finished "$ADMIN_ID"|' "$ZITADEL_ADMIN_ARGV"
    launch file_static_run zitadeladmin_umask_dropped STATIC_TEST_ZITADEL_ADMIN_FILE "$za" 's|^umask 077$|umask 022|' "$ZITADEL_ADMIN_ARGV"
    launch file_static_run zitadeladmin_existing_user_allowed STATIC_TEST_ZITADEL_ADMIN_FILE "$za" 's|^    \[ -z "\$ADMIN_ID" \] .*$|    true|' "$ZITADEL_ADMIN_ARGV"
    launch file_static_run zitadeladmin_unfinished_file_allowed STATIC_TEST_ZITADEL_ADMIN_FILE "$za" 's|^    if \[ -e "\$WORK_FILE" \] .*$|    if false; then|' "$ZITADEL_ADMIN_ARGV"
    launch file_static_run zitadeladmin_lockout_unchecked STATIC_TEST_ZITADEL_ADMIN_FILE "$za" 's|the lockout policy of the tenant organisation is not 0/0|ok|' "$ZITADEL_ADMIN_ARGV"
    launch file_static_run zitadeladmin_cut_removed STATIC_TEST_ZITADEL_ADMIN_FILE "$za" 's|"\$((total - MESSAGE_BYTES))"|0|' "$ZITADEL_ADMIN_CUT"
    launch file_static_run zitadeladmin_cut_longer STATIC_TEST_ZITADEL_ADMIN_FILE "$za" 's|^readonly MESSAGE_BYTES=200$|readonly MESSAGE_BYTES=2000|' "$ZITADEL_ADMIN_CUT"
    launch file_static_run zitadeladmin_control_bytes_kept STATIC_TEST_ZITADEL_ADMIN_FILE "$za" "s|tr -c 'A-Za-z0-9._:/ ,-' '?'|cat|" "$ZITADEL_ADMIN_CUT"
    launch file_static_run zitadeladmin_fail_unbounded STATIC_TEST_ZITADEL_ADMIN_FILE "$za" "s|\"\$(bounded \"\$1\")\" >&2|\"\$1\" >\&2|" "$ZITADEL_ADMIN_CUT"
    launch file_static_run zitadeladmin_find_check_removed STATIC_TEST_ZITADEL_ADMIN_FILE "$za" '/^    \[ -z "\$ADMIN_ID" \] || is_id /d' "$ZITADEL_ADMIN_VALUES"
    launch file_static_run zitadeladmin_create_check_removed STATIC_TEST_ZITADEL_ADMIN_FILE "$za" '/^    is_id "\$ADMIN_ID" || fail/d' "$ZITADEL_ADMIN_VALUES"
    launch file_static_run zitadeladmin_org_check_removed STATIC_TEST_ZITADEL_ADMIN_FILE "$za" '/^    is_id "\$ORG_ID" || fail/d' "$ZITADEL_ADMIN_VALUES"
    launch file_static_run zitadeladmin_project_check_removed STATIC_TEST_ZITADEL_ADMIN_FILE "$za" '/^    is_id "\$PROJECT_ID" || fail/d' "$ZITADEL_ADMIN_VALUES"
    launch file_static_run zitadeladmin_secret_check_added STATIC_TEST_ZITADEL_ADMIN_FILE "$za" 's|^    write_work pending$|&\n    is_totp_secret "$secret" \|\| fail x|' "$ZITADEL_ADMIN_VALUES"
    launch file_static_run zitadeladmin_id_digits_unchecked STATIC_TEST_ZITADEL_ADMIN_FILE "$za" "s/^    '' | \*\[!0-9\]\*) return 1 ;;\$/    '') return 1 ;;/" "$ZITADEL_ADMIN_VALUES"
    launch file_static_run zitadeladmin_secret_alphabet_unchecked STATIC_TEST_ZITADEL_ADMIN_FILE "$za" "s/^    '' | \*\[!A-Z2-7\]\*) return 1 ;;\$/    '') return 1 ;;/" "$ZITADEL_ADMIN_VALUES"
    launch file_static_run zitadeladmin_id_per_line STATIC_TEST_ZITADEL_ADMIN_FILE "$za" 's/^    is_id "\$ADMIN_ID" || fail/    printf "%s" "$ADMIN_ID" | grep -Eq "^[0-9]{1,32}$" || fail/;s/^    \[ "\${#1}" -le .*$/    true/' "$ZITADEL_ADMIN_VALUES"
    launch file_static_run zitadeladmin_dead_connection_unnamed STATIC_TEST_ZITADEL_ADMIN_FILE "$za" 's/^        || fail "\$method \$path got no answer from zitadel"$/        || true/' "$ZITADEL_ADMIN_DEAD"
    launch file_static_run zitadelinit_platform_file_unrenamed STATIC_TEST_ZITADEL_INIT_FILE "$zi" '/^    mv -f "\$STAGED_PLATFORM"/d' "$ZITADEL_VALIDATES"
    launch file_static_run zitadelinit_platform_file_without_login_uri STATIC_TEST_ZITADEL_INIT_FILE "$zi" 's|login_base_uri: %s\\norganisation_id|organisation_id|' "$ZITADEL_VALIDATES"
    launch file_static_run zitadel_enrol_third_permission STATIC_TEST_ZITADEL_RUNTIME "$zr" '/ORG_OSTYR_ENROL/,$s|^        - "user.read"$|&\n        - "user.write"|' "$ZITADEL_AUTHZ"
    launch file_static_run zitadel_enrol_user_write STATIC_TEST_ZITADEL_RUNTIME "$zr" '/ORG_OSTYR_ENROL/,$s|"user.credential.write"|"user.write"|' "$ZITADEL_AUTHZ"
    launch file_static_run zitadel_enrol_passkey_write STATIC_TEST_ZITADEL_RUNTIME "$zr" '/ORG_OSTYR_ENROL/,$s|^        - "user.credential.write"$|&\n        - "user.passkey.write"|' "$ZITADEL_AUTHZ"
    launch file_static_run zitadel_enrol_instance_wide STATIC_TEST_ZITADEL_RUNTIME "$zr" 's|ORG_OSTYR_ENROL|IAM_OSTYR_ENROL|' "$ZITADEL_AUTHZ"
    launch file_static_run zitadel_enrol_role_renamed_in_init STATIC_TEST_ZITADEL_INIT_FILE "$zi" 's|^readonly ENROL_ROLE=ORG_OSTYR_ENROL$|readonly ENROL_ROLE=ORG_OSTYR_ENROLE|' "$ZITADEL_AUTHZ"
    launch file_static_run zitadelinit_permission_check_v2_dropped STATIC_TEST_ZITADEL_INIT_FILE "$zi" 's|,permissionCheckV2:true}|}|' "$ZITADEL_PERMISSION_CHECK"
    launch file_static_run zitadelinit_permission_check_v2_false STATIC_TEST_ZITADEL_INIT_FILE "$zi" 's|,permissionCheckV2:true}|,permissionCheckV2:false}|' "$ZITADEL_PERMISSION_CHECK"
    launch file_static_run zitadelinit_permission_check_v2_unread STATIC_TEST_ZITADEL_INIT_FILE "$zi" "s|permission check v2 feature did not stick|permission check v2 feature is odd|" "$ZITADEL_PERMISSION_CHECK"
    launch file_static_run zitadelinit_enrol_token_in_settings STATIC_TEST_ZITADEL_INIT_FILE "$zi" 's|^readonly STAGED_ENROL=.*|readonly STAGED_ENROL="$SETTINGS_DIR/.enrol-client.pat.new"|' "$ZITADEL_ENROL_INIT"
    launch file_static_run zitadelinit_enrol_token_alphabet_dropped STATIC_TEST_ZITADEL_INIT_FILE "$zi" "s|tr -d 'A-Za-z0-9._-' <\"\\\$1\"|cat <\"\\\$1\"|" "$ZITADEL_ENROL_INIT"
    launch file_static_run zitadelinit_enrol_token_alphabet_widened STATIC_TEST_ZITADEL_INIT_FILE "$zi" "s|tr -d 'A-Za-z0-9._-'|tr -d 'A-Za-z0-9._ ;-'|" "$ZITADEL_ENROL_INIT"
    launch file_static_run zitadelinit_enrol_state_unchecked STATIC_TEST_ZITADEL_INIT_FILE "$zi" '/^        check_enrol_state "\$live_org"$/d' "$ZITADEL_ENROL_INIT"
    launch file_static_run zitadelinit_enrol_members_unchecked STATIC_TEST_ZITADEL_INIT_FILE "$zi" '/^    check_enrol_members "\$org" "\$LIVE_ENROL_ID"$/d' "$ZITADEL_ENROL_INIT"
    launch file_static_run zitadelinit_enrol_strict_unchecked STATIC_TEST_ZITADEL_INIT_FILE "$zi" '/^    check_enrol_memberships "\$ORG_ID" "\$ENROL_ID" strict$/d' "$ZITADEL_ENROL_INIT"
    launch file_static_run zitadelinit_enrol_loose_unchecked STATIC_TEST_ZITADEL_INIT_FILE "$zi" '/^        check_enrol_memberships "\$org" "\$LIVE_ENROL_ID" loose$/d' "$ZITADEL_ENROL_INIT"
    launch file_static_run zitadelinit_enrol_grants_unchecked STATIC_TEST_ZITADEL_INIT_FILE "$zi" 's|the enrolment user holds a user grant|ok|' "$ZITADEL_ENROL_INIT"
    launch file_static_run zitadelinit_enrol_roles_not_exact STATIC_TEST_ZITADEL_INIT_FILE "$zi" 's|\$found\[0\].roles == \[\$role\]|$found[0].roles != []|' "$ZITADEL_ENROL_INIT"
    launch file_static_run zitadelinit_enrol_strict_accepts_none STATIC_TEST_ZITADEL_INIT_FILE "$zi" 's|then \$shape == "loose"|then true|' "$ZITADEL_ENROL_INIT"
    launch file_static_run zitadelinit_enrol_prune_removed STATIC_TEST_ZITADEL_INIT_FILE "$zi" '/^prune_enrol_credentials$/d' "$ZITADEL_ENROL_INIT"
    launch file_static_run zitadelinit_enrol_prune_tokens_removed STATIC_TEST_ZITADEL_INIT_FILE "$zi" '/^            must DELETE "\/management\/v1\/users\/\$ENROL_ID\/pats\/\$id" "\$ORG_ID"$/d' "$ZITADEL_ENROL_INIT"
    launch file_static_run zitadelinit_enrol_prune_keys_removed STATIC_TEST_ZITADEL_INIT_FILE "$zi" '/^            must DELETE "\/management\/v1\/users\/\$ENROL_ID\/keys\/\$id" "\$ORG_ID"$/d' "$ZITADEL_ENROL_INIT"
    launch file_static_run zitadelinit_enrol_prune_secret_removed STATIC_TEST_ZITADEL_INIT_FILE "$zi" '/^            must DELETE "\/management\/v1\/users\/\$ENROL_ID\/secret" "\$ORG_ID"$/d' "$ZITADEL_ENROL_INIT"
    launch file_static_run zitadelinit_enrol_expiry_moved STATIC_TEST_ZITADEL_INIT_FILE "$zi" 's|^readonly ENROL_PAT_EXPIRY=.*|readonly ENROL_PAT_EXPIRY=2099-01-01T00:00:00Z|' "$ZITADEL_ENROL_INIT"
    launch file_static_run zitadelinit_enrol_expiry_unread STATIC_TEST_ZITADEL_INIT_FILE "$zi" 's|and .expirationDate == \$expiry|and .expirationDate != null|' "$ZITADEL_ENROL_INIT"
    launch file_static_run zitadelinit_enrol_selfcheck_removed STATIC_TEST_ZITADEL_INIT_FILE "$zi" '/^    CALL_TOKEN_FILE="\$ENROL_TOKEN_FILE"$/d' "$ZITADEL_ENROL_INIT"
    launch file_static_run zitadelinit_enrol_token_in_argv STATIC_TEST_ZITADEL_INIT_FILE "$zi" 's|--arg expiry "\$ENROL_PAT_EXPIRY"|--arg expiry "$ENROL_PAT_EXPIRY" --arg token "$(cat "$WORK/enrol-token")"|' "$ZITADEL_ENROL_INIT"
    launch file_static_run zitadelinit_enrol_commit_removed STATIC_TEST_ZITADEL_INIT_FILE "$zi" '/^        mv -f "\$STAGED_ENROL" "\$ENROL_TOKEN_FILE"$/d' "$ZITADEL_ENROL_INIT"
    launch file_static_run zitadelinit_enrol_before_decoy STATIC_TEST_ZITADEL_INIT_FILE "$zi" 's|^ensure_decoy$|ensure_enrol|' "$ZITADEL_ENROL_INIT"
    launch file_static_run zitadelinit_enrol_response_unbounded STATIC_TEST_ZITADEL_INIT_FILE "$zi" 's| --max-filesize "\$MAX_RESPONSE_BYTES"||' "$ZITADEL_ENROL_INIT"
    launch file_static_run zitadelinit_enrol_kept_with_extra_token STATIC_TEST_ZITADEL_INIT_FILE "$zi" 's#(\$found | length) == 1 and \$found\[0\].id#($found | length) >= 1 and $found[0].id#' "$ZITADEL_ENROL_INIT"
    launch file_static_run passkey_service_name_zitadeladmin_dropped STATIC_TEST_INIT_FILE "$init" '/^readonly SERVICE_NAMES=/s| zitadeladmin passkeyenrol waf wafapply)| passkeyenrol waf wafapply)|' "$INIT_SERVICES"
    launch config_static_run forwarder_address_changed module.yaml 's|trusted_forwarders: 172.29.63.10, 172.29.71.10|trusted_forwarders: 172.29.63.10, 172.29.71.12|' "$FORWARDERS"
    launch config_static_run web_forwarder_dropped web-ui.yaml '/^trusted_forwarders:/d' "$FORWARDERS"
    launch config_static_run passkey_forwarder_added passkey-enrol-module.yaml 's|^  trusted_forwarders: 172.29.73.10$|  trusted_forwarders: 172.29.73.10, 172.29.63.10|' "$PASSKEY_HARD"
    launch config_static_run passkey_forwarder_wrong passkey-enrol-module.yaml 's|^  trusted_forwarders: 172.29.73.10$|  trusted_forwarders: 172.29.73.12|' "$FORWARDERS"
    launch config_static_run passkey_key_file_shared passkey-enrol-module.yaml 's|/run/secrets/enrol_store_key|/run/secrets/store_key|' "$PASSKEY_HARD"
    launch config_static_run passkey_state_moved passkey-enrol-module.yaml 's|/var/lib/ostyr-passkey-enrol/audit.log|/var/lib/ostyr/audit.log|' "$PASSKEY_HARD"
    launch file_static_run passkey_rp_uppercase STATIC_TEST_ZITADEL_INIT_FILE "$zi" "s#^readonly RP_PATTERN=.*#readonly RP_PATTERN='^rp_id: [A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?\$'#" "$PASSKEY_SCRIPTS"
    launch file_static_run passkey_rp_lines_unchecked STATIC_TEST_ZITADEL_INIT_FILE "$zi" 's#\[ "\$(wc -l <"\$PASSKEY_RP_FILE")" = 1 \] && ##' "$PASSKEY_SCRIPTS"
    launch file_static_run passkey_rp_link_followed STATIC_TEST_ZITADEL_INIT_FILE "$zi" 's# && \[ ! -L "\$PASSKEY_RP_FILE" \]##' "$PASSKEY_SCRIPTS"
    launch file_static_run passkey_rp_port_moved STATIC_TEST_ZITADEL_INIT_FILE "$zi" 's|^readonly PASSKEY_PORT=9445$|readonly PASSKEY_PORT=9446|' "$PASSKEY_SCRIPTS"
    launch file_static_run passkey_org_swapped STATIC_TEST_ZITADEL_INIT_FILE "$zi" 's|"\$TENANT" "\$ORG_ID" >>"\$STAGED_PASSKEY"|"$ORG_ID" "$TENANT" >>"$STAGED_PASSKEY"|' "$PASSKEY_SCRIPTS"
    launch file_static_run passkey_leftover_kept STATIC_TEST_ZITADEL_INIT_FILE "$zi" '/^    rm -f "\$LEFTOVER_ENROL_TOKEN"$/d' "$PASSKEY_SCRIPTS"
    launch file_static_run passkey_decoy_id_unrecorded STATIC_TEST_ZITADEL_INIT_FILE "$zi" 's|\\ndecoy_user_id: %s\\n|\\n|;s|"\$ENROL_PAT_ID" "\$DECOY_ID"|"$ENROL_PAT_ID"|' "$PASSKEY_SCRIPTS"
    launch file_static_run passkey_decoy_id_is_enrol STATIC_TEST_ZITADEL_INIT_FILE "$zi" 's|"\$ENROL_PAT_ID" "\$DECOY_ID"|"$ENROL_PAT_ID" "$ENROL_ID"|' "$PASSKEY_SCRIPTS"
    launch file_static_run passkey_ids_unwritten STATIC_TEST_ZITADEL_INIT_FILE "$zi" '/^    mv -f "\$STAGED_IDS" "\$ENROL_IDS_FILE"$/d' "$PASSKEY_SCRIPTS"
    launch file_static_run passkey_settings_without_rp STATIC_TEST_ZITADEL_INIT_FILE "$zi" 's|^    if \[ -n "\$RP_ID" \]; then$|    if true; then|' "$PASSKEY_SCRIPTS"
    launch file_static_run passkey_umask_dropped STATIC_TEST_ZITADEL_INIT_FILE "$zi" '/^write_passkey_files() {$/,/^}$/{/^    umask 077$/d}' "$PASSKEY_SCRIPTS"
    launch file_static_run passkey_settings_unrenamed STATIC_TEST_ZITADEL_INIT_FILE "$zi" 's|^        mv -f "\$STAGED_PASSKEY" "\$ENROL_SETTINGS_FILE"$|        cp "$STAGED_PASSKEY" "$ENROL_SETTINGS_FILE"|' "$PASSKEY_SCRIPTS"
    launch file_static_run passkey_rp_read_removed STATIC_TEST_ZITADEL_INIT_FILE "$zi" '/^read_passkey_rp$/d' "$ZITADEL_ENROL_INIT"
    launch file_static_run passkey_files_write_removed STATIC_TEST_ZITADEL_INIT_FILE "$zi" '/^write_passkey_files$/d' "$ZITADEL_ENROL_INIT"
    launch file_static_run passkey_staged_not_trapped STATIC_TEST_ZITADEL_INIT_FILE "$zi" 's| "\$STAGED_IDS" "\$STAGED_PASSKEY"||g' "$ZITADEL_ARGV"
    launch file_static_run passkey_dir_moved STATIC_TEST_ZITADEL_INIT_FILE "$zi" 's|^readonly PASSKEY_DIR=/run/zitadel-passkey$|readonly PASSKEY_DIR=/run/zitadel-out|' "$ZITADEL_ENROL_INIT"
    launch file_static_run passkey_leftover_const_dropped STATIC_TEST_ZITADEL_INIT_FILE "$zi" '/^readonly LEFTOVER_ENROL_TOKEN=/d' "$ZITADEL_ENROL_INIT"
    launch file_static_run passkey_rp_mode_widened STATIC_TEST_INIT_FILE "$init" '/^make_passkey_rp() {$/,/^}$/s|chmod 0644|chmod 0666|' "$PASSKEY_INIT"
    launch file_static_run passkey_rp_case_kept STATIC_TEST_INIT_FILE "$init" 's|expected="rp_id: \${host_name,,}"|expected="rp_id: ${host_name}"|' "$PASSKEY_INIT"
    launch file_static_run passkey_rp_existing_unchecked STATIC_TEST_INIT_FILE "$init" 's#^            if \[\[ -L "\$path" .*then$#            if false; then#' "$PASSKEY_INIT"
    launch file_static_run passkey_rp_newline_unchecked STATIC_TEST_INIT_FILE "$init" 's#"\$content" != "\$expected".*x \]\]#"$(cat "$path")" != "$expected" ]]#' "$PASSKEY_INIT"
    launch file_static_run passkey_rp_ipv4_leftover_allowed STATIC_TEST_INIT_FILE "$init" 's|^        if is_present "\$directory" .*then$|        if false; then|' "$PASSKEY_INIT"
    launch file_static_run passkey_rp_dir_link_allowed STATIC_TEST_INIT_FILE "$init" '/^make_passkey_rp() {$/,/^}$/s|if \[\[ -L "\$directory" \]\]; then|if false; then|' "$PASSKEY_INIT"
    launch file_static_run passkey_store_key_mode_widened STATIC_TEST_INIT_FILE "$init" "s#clickhouse_events_password | enrol_store.key) printf '400'#clickhouse_events_password) printf '400'#" "$PASSKEY_INIT"
    launch file_static_run passkey_store_key_owner_moved STATIC_TEST_INIT_FILE "$init" 's#store.key | enrol_store.key) printf#store.key) printf#' "$PASSKEY_INIT"
    launch file_static_run passkey_dir_not_made STATIC_TEST_INIT_FILE "$init" 's|"\$ZITADEL_SETTINGS_DIR" "\$ZITADEL_PASSKEY_DIR"; do|"$ZITADEL_SETTINGS_DIR"; do|' "$PASSKEY_INIT"
    launch file_static_run passkey_rp_call_dropped STATIC_TEST_INIT_FILE "$init" '/^make_passkey_rp$/d' "$PASSKEY_INIT"
    launch file_static_run image_passkey_binary_missing STATIC_TEST_DOCKERFILE "$COMPOSE_DIR/image/Dockerfile" 's| ostyr-passkey-enrol /usr| /usr|' "$IMAGE_BINARIES"
    launch file_static_run build_passkey_bin_missing STATIC_TEST_BUILD_FILE "$COMPOSE_DIR/build.sh" 's| -p passkey-enrol --bin ostyr-passkey-enrol||' "$IMAGE_BINARIES"
    launch file_static_run build_passkey_copy_missing STATIC_TEST_BUILD_FILE "$COMPOSE_DIR/build.sh" 's| target/release/ostyr-passkey-enrol||' "$IMAGE_BINARIES"
    launch file_static_run build_account_store_mode_removed STATIC_TEST_BUILD_FILE "$COMPOSE_DIR/build.sh" '/^chmod 0600 "\$OUT_DIR\/state\/accounts.json"$/d' "$ACCOUNT_STORE"
    launch file_static_run build_account_store_removed STATIC_TEST_BUILD_FILE "$COMPOSE_DIR/build.sh" '/accounts.json"$/{/^printf/d}' "$ACCOUNT_STORE"
    launch file_static_run zitadelinit_key_chmod_removed STATIC_TEST_ZITADEL_INIT_FILE "$zi" '/^chmod 0600 "$ADMIN_KEY"$/d' "$ZITADEL_ARGV"
    launch file_static_run zitadelinit_key_copy_kept STATIC_TEST_ZITADEL_INIT_FILE "$zi" '/^    rm -f "$WORK\/key.pem"$/d' "$ZITADEL_ARGV"
    launch file_static_run zitadelinit_bearer_in_argv STATIC_TEST_ZITADEL_INIT_FILE "$zi" 's|--header "@$WORK/headers"|--header "Authorization: Bearer $(cat "$WORK/token")"|' "$ZITADEL_ARGV"
    launch file_static_run zitadelinit_deletes_every_human STATIC_TEST_ZITADEL_INIT_FILE "$zi" 's|^readonly SETUP_HUMAN=setup-human@ostyr-instance-admin.zitadel$|readonly SETUP_HUMAN=ostyr-admin|' "$ZITADEL_ARGV"
    launch file_static_run zitadelinit_trace STATIC_TEST_ZITADEL_INIT_FILE "$zi" 's|^set -eu$|set -eux|' "$ZITADEL_ARGV"
    launch file_static_run zitadelinit_unknown_role_allowed STATIC_TEST_ZITADEL_INIT_FILE "$zi" 's|BUILT_IN_ROLES=.reader analyst responder administrator auditor.|BUILT_IN_ROLES="reader analyst responder administrator auditor superadmin"|' "$ZITADEL_REFUSES"
    launch file_static_run zitadelinit_disagreement_dropped STATIC_TEST_ZITADEL_INIT_FILE "$zi" 's|the live project roles disagree with the provisioning file|ok|' "$ZITADEL_REFUSES"
    launch file_static_run zitadelinit_mfa_dropped STATIC_TEST_ZITADEL_INIT_FILE "$zi" 's|\.forceMfa = true | |' "$ZITADEL_REFUSES"
    launch file_static_run zitadelinit_register_allowed STATIC_TEST_ZITADEL_INIT_FILE "$zi" 's|\.allowRegister = false|.allowRegister = true|' "$ZITADEL_REFUSES"
    launch file_static_run zitadelinit_newline_unchecked STATIC_TEST_ZITADEL_INIT_FILE "$zi" '/does not end with a newline/d' "$ZITADEL_VALIDATION"
    launch file_static_run zitadelinit_two_role_words STATIC_TEST_ZITADEL_INIT_FILE "$zi" '/must hold exactly one role word/d' "$ZITADEL_VALIDATION"
    launch file_static_run zitadelinit_tenant_dash STATIC_TEST_ZITADEL_INIT_FILE "$zi" 's|^readonly TENANT_PATTERN=.*|readonly TENANT_PATTERN="^[A-Za-z0-9._-]{1,64}$"|' "$ZITADEL_VALIDATION"
    launch file_static_run zitadelinit_tenant_long STATIC_TEST_ZITADEL_INIT_FILE "$zi" 's|{0,63}\$|{0,99}$|' "$ZITADEL_VALIDATION"
    launch file_static_run zitadelinit_tenant_reserved STATIC_TEST_ZITADEL_INIT_FILE "$zi" "s|^readonly RESERVED_TENANTS=.*|readonly RESERVED_TENANTS='all'|" "$ZITADEL_VALIDATION"
    launch file_static_run zitadelinit_recorded_unchecked STATIC_TEST_ZITADEL_INIT_FILE "$zi" '/^    check_recorded_settings "\$live_org"$/d' "$ZITADEL_VALIDATES"
    launch file_static_run zitadelinit_decoy_unchecked STATIC_TEST_ZITADEL_INIT_FILE "$zi" '/^    check_decoy_free "\$live_org"$/d' "$ZITADEL_VALIDATES"
    launch file_static_run zitadelinit_admin_org_by_name STATIC_TEST_ZITADEL_INIT_FILE "$zi" '/^    \[ "\$ORGANISATION" != "\$admin_name" \]/d' "$ZITADEL_VALIDATES"
    launch file_static_run zitadelinit_admin_org_by_id STATIC_TEST_ZITADEL_INIT_FILE "$zi" '/^    \[ "\$live_org" != "\$admin_org" \]/d' "$ZITADEL_VALIDATES"
    launch file_static_run zitadelinit_secret_written_live STATIC_TEST_ZITADEL_INIT_FILE "$zi" 's|>"\$STAGED_SECRET"|>"$SETTINGS_DIR/oidc-client-secret"|' "$ZITADEL_VALIDATES"
    launch file_static_run zitadelinit_ids_unchecked STATIC_TEST_ZITADEL_INIT_FILE "$zi" '/^    check_recorded_ids "\$LIVE_PROJECT_ID" "\$LIVE_CLIENT_ID"$/d' "$ZITADEL_VALIDATES"
    launch file_static_run zitadelinit_rename_allowed STATIC_TEST_ZITADEL_INIT_FILE "$zi" 's|a renamed \$kind is refused|ok|' "$ZITADEL_VALIDATES"
    launch file_static_run zitadelinit_id_mismatch_allowed STATIC_TEST_ZITADEL_INIT_FILE "$zi" 's|the live \$kind is not the one the settings directory records|ok|' "$ZITADEL_VALIDATES"
    launch file_static_run zitadelinit_secret_pairing_dropped STATIC_TEST_ZITADEL_INIT_FILE "$zi" 's/ || \[ "\$(recorded_value "\$SETTINGS_DIR\/zitadel-login.yaml" client_secret_client_id)" != "\$CLIENT_ID" \]//' "$ZITADEL_VALIDATES"
    launch file_static_run zitadelinit_oidc_written_live STATIC_TEST_ZITADEL_INIT_FILE "$zi" 's|^    mv -f "\$STAGED_OIDC" "\$SETTINGS_DIR/oidc.yaml"$|    cp "$STAGED_OIDC" "$SETTINGS_DIR/oidc.yaml"|' "$ZITADEL_VALIDATES"
    launch file_static_run org_policy_always_written STATIC_TEST_ZITADEL_INIT_FILE "$zi" 's|^    if org_login_policy_unchanged "\$body"; then$|    if false; then|' "$ORG_POLICY"
    launch file_static_run org_policy_one_field_ignored STATIC_TEST_ZITADEL_INIT_FILE "$zi" 's|(\$p\[.key\] // false) == \$value|(.key == "disableLoginWithPhone" or ($p[.key] // false) == $value)|' "$ORG_POLICY"
    launch file_static_run org_policy_default_taken_as_set STATIC_TEST_ZITADEL_INIT_FILE "$zi" 's|(\$p.isDefault // false) == false and ||' "$ORG_POLICY"
    launch file_static_run org_policy_default_put STATIC_TEST_ZITADEL_INIT_FILE "$zi" 's|^        method=POST$|        method=PUT|' "$ORG_POLICY"
    launch file_static_run org_policy_custom_posted STATIC_TEST_ZITADEL_INIT_FILE "$zi" 's|local method=PUT body|local method=POST body|' "$ORG_POLICY"
    launch file_static_run org_policy_readback_loose STATIC_TEST_ZITADEL_INIT_FILE "$zi" 's|and \$s.ignoreUnknownUsernames == true|and true|' "$ORG_POLICY"
    launch file_static_run org_policy_password_readback_dropped STATIC_TEST_ZITADEL_INIT_FILE "$zi" 's|(\$s.allowUsernamePassword // false) == false|true|' "$ORG_POLICY"
    launch file_static_run org_policy_factor_list_allowed STATIC_TEST_ZITADEL_INIT_FILE "$zi" 's|\$s.resourceOwnerType != "RESOURCE_OWNER_TYPE_ORG" or|true or|' "$ORG_POLICY"
    launch file_static_run org_policy_factor_check_unused STATIC_TEST_ZITADEL_INIT_FILE "$zi" '/^        check_org_login_policy "\$live_org"$/d' "$ORG_POLICY"
    launch file_static_run org_policy_unset STATIC_TEST_ZITADEL_INIT_FILE "$zi" '/^set_org_login_policy$/d' "$ORG_POLICY"
    launch file_static_run oidc_mfa_amr_password STATIC_TEST_ZITADEL_INIT_FILE "$zi" 's|mfa_amr: \[mfa\]|mfa_amr: [pwd, otp]|' "$PASSKEY_FILES"
    launch file_static_run platform_rp_origin_wrong_port STATIC_TEST_ZITADEL_INIT_FILE "$zi" 's|"\$RP_ID" "\$RP_ID" "\$WEB_PORT"|"$RP_ID" "$RP_ID" "$PASSKEY_PORT"|' "$PASSKEY_FILES"
    launch file_static_run platform_rp_second_read STATIC_TEST_ZITADEL_INIT_FILE "$zi" "s|^        printf 'rp_id: %s\\\\nrp_origin: https://%s:%s\\\\n' \"\\\$RP_ID\" \"\\\$RP_ID\" \"\\\$WEB_PORT\"|        RP_ID=other.example\n&|" "$PASSKEY_FILES"
    launch file_static_run platform_rp_unconditional STATIC_TEST_ZITADEL_INIT_FILE "$zi" '/^write_settings() {$/,/^}$/s|^    if \[ -n "\$RP_ID" \]; then$|    if true; then|' "$PASSKEY_FILES"
    launch file_static_run web_ui_password_login STATIC_TEST_WEB_UI_FILE "$COMPOSE_DIR/config/web-ui.yaml" 's|^login: passkey$|login: password|' "$PASSKEY_FILES"
    launch file_static_run module_webauthn_added STATIC_TEST_MODULE_FILE "$COMPOSE_DIR/config/module.yaml" '$a\webauthn: true' "$PASSKEY_FILES"
    launch file_static_run zitadeladmin_token_lifetime_drifted STATIC_TEST_ZITADEL_ADMIN_FILE "$za" 's|^readonly TOKEN_LIFETIME=300$|readonly TOKEN_LIFETIME=301|' "$ZITADEL_ADMIN_HELPERS"
    launch file_static_run zitadeladmin_call_drifted STATIC_TEST_ZITADEL_ADMIN_FILE "$za" 's|--max-time 30|--max-time 31|' "$ZITADEL_ADMIN_HELPERS"
    launch file_static_run zitadelinit_decoy_password_added STATIC_TEST_ZITADEL_INIT_FILE "$zi" 's|decoy.invalid"),isVerified:true}}|decoy.invalid"),isVerified:true},password:{password:"x"}}|' "$ZITADEL_VALIDATES"
    launch file_static_run zitadelinit_decoy_totp_added STATIC_TEST_ZITADEL_INIT_FILE "$zi" 's|^        DECOY_ID="\$(jq -r .userId "\$WORK/response")"$|&\n        must POST "/v2/users/$DECOY_ID/totp" "" "{}"|' "$ZITADEL_VALIDATES"
    launch file_static_run zitadelinit_factor_unchecked STATIC_TEST_ZITADEL_INIT_FILE "$zi" 's|^        must DELETE "/admin/v1/policies/login/second_factors|        call DELETE "/admin/v1/policies/login/second_factors|' "$ZITADEL_VALIDATES"
    launch file_static_run zitadelinit_name_comparison_true STATIC_TEST_ZITADEL_INIT_FILE "$zi" 's/^    \[ -z "\$recorded_name" \] || \[ "\$recorded_name" = "\$expected_name" \] \\$/    [ -z "$recorded_name" ] || true \\/' "$ZITADEL_VALIDATES"
    launch file_static_run zitadelinit_id_comparison_true STATIC_TEST_ZITADEL_INIT_FILE "$zi" 's/ || \[ "\$recorded_id" = "\$live_id" \] \\$/ || true \\/' "$ZITADEL_VALIDATES"
    launch file_static_run zitadelinit_unresolved_id_allowed STATIC_TEST_ZITADEL_INIT_FILE "$zi" 's/ || \[ -n "\$recorded_name" \] \\$/ || true \\/' "$ZITADEL_VALIDATES"
    launch file_static_run zitadelinit_pairing_not_recorded STATIC_TEST_ZITADEL_INIT_FILE "$zi" 's/decoy_user_id: %s\\nclient_secret_client_id: %s/decoy_user_id: %s\\nclient_secret: %s/' "$ZITADEL_VALIDATES"
    launch file_static_run zitadelinit_nul_unchecked STATIC_TEST_ZITADEL_INIT_FILE "$zi" "s/^    \\[ \"\$(LC_ALL=C tr .*/    LC_ALL=C grep -q '[^A-Za-z0-9._:\/ -]' \"\$PROVISIONING\" \\&\\& fail 'the provisioning file holds a byte outside its allowed set'/" "$ZITADEL_VALIDATES"
    launch file_static_run zitadelinit_nul_unchecked_run STATIC_TEST_ZITADEL_INIT_FILE "$zi" "s/^    \\[ \"\$(LC_ALL=C tr .*/    LC_ALL=C grep -q '[^A-Za-z0-9._:\/ -]' \"\$PROVISIONING\" \\&\\& fail 'the provisioning file holds a byte outside its allowed set'/" "$ZITADEL_VALIDATION"
    launch file_static_run zitadelinit_cut_removed STATIC_TEST_ZITADEL_INIT_FILE "$zi" 's|"\$((total - MESSAGE_BYTES))"|0|' "$ZITADEL_VALIDATION"
    launch file_static_run zitadelinit_cut_longer STATIC_TEST_ZITADEL_INIT_FILE "$zi" 's|^readonly MESSAGE_BYTES=200$|readonly MESSAGE_BYTES=2000|' "$ZITADEL_VALIDATION"
    launch file_static_run zitadelinit_fail_unbounded STATIC_TEST_ZITADEL_INIT_FILE "$zi" 's|"\$(bounded "\$1")" >&2|"$1" >\&2|' "$ZITADEL_VALIDATION"
    launch file_static_run zitadelinit_tenant_dot STATIC_TEST_ZITADEL_INIT_FILE "$zi" 's|A-Za-z0-9_-\]{0,63}|A-Za-z0-9_.-]{0,63}|' "$ZITADEL_VALIDATION"
    launch file_static_run zitadelinit_org_domain_unchecked STATIC_TEST_ZITADEL_INIT_FILE "$zi" 's|^    must GET /management/v1/orgs/me "\$ORG_ID"$|    call GET /management/v1/orgs/me "$ORG_ID"|' "$ZITADEL_VALIDATES"
    launch file_static_run zitadel_masterkey_unchecked STATIC_TEST_INIT_FILE "$init" 's|^make_masterkey$|true|' "$ZITADEL_SECRETS"
    launch file_static_run zitadel_db_file_unchecked STATIC_TEST_INIT_FILE "$init" '/^make_zitadel_db_yaml() {$/,/^}/s|if ! cmp -s "$SECRETS_DIR/$name" "$temporary"; then|if false; then|' "$ZITADEL_SECRETS"
    launch file_static_run zitadel_role_unlimited STATIC_TEST_PG_INIT_FILE "$COMPOSE_DIR/config/pg-init-service-role.sh" 's| CONNECTION LIMIT 20||' "$ZITADEL_PG"
    launch file_static_run zitadel_role_superuser STATIC_TEST_PG_INIT_FILE "$COMPOSE_DIR/config/pg-init-service-role.sh" 's|CREATE ROLE zitadel LOGIN NOSUPERUSER|CREATE ROLE zitadel LOGIN SUPERUSER|' "$ZITADEL_PG"
    launch config_static_run zitadel_hba_widened pg_hba.conf 's|172.29.67.0/24|all|' "$ZITADEL_PG"
    launch config_static_run zitadel_hba_default_net pg_hba.conf 's|172.29.67.0/24|172.29.63.0/24|' "$ZITADEL_PG"
    launch config_static_run events_user_reader events-fetch.yaml 's|^user: events|user: reader|' "$EVENTS_SETTINGS"
    launch config_static_run events_database_moved events-fetch.yaml 's|^database: ostyr|database: default|' "$EVENTS_SETTINGS"
    launch config_static_run detection_foreign_secret detection.yaml 's|/run/secrets/nats_detection_password|/run/secrets/nats_siem_password|' "$DETECTION_SECRETS"
    launch config_static_run detection_pg_superuser_secret detection.yaml 's|/run/secrets/detection_pg_password|/run/secrets/pg_password|' "$DETECTION_SECRETS"
    launch config_static_run detection_foreign_state detection.yaml 's|/var/lib/ostyr-detection/audit.log|/var/lib/ostyr-siem/audit.log|' "$DETECTION_SECRETS"
    launch config_static_run detection_nats_siem detection.yaml 's|  nats_user: detection|  nats_user: siem_ingest|' "$DETECTION_USER"
    launch config_static_run detection_durable_siem detection.yaml 's|  nats_consumer: detection|  nats_consumer: siem-ingest|' "$DETECTION_USER"
    launch config_static_run detection_sink_file detection.yaml 's|^sink: postgres|sink: file|' "$DETECTION_USER"
    launch config_static_run detection_pg_superuser detection.yaml 's|  user: ostyr_service|  user: postgres|' "$DETECTION_USER"
    launch config_static_run detection_mapping_edited detection-mapping.yaml 's|process.executable|process.exe|' "$DETECTION_MAPPING"
    launch config_static_run detection_rule_threshold detection-rules.yaml 's|    gte: 1|    gte: 2|' "$DETECTION_MAPPING"
    launch config_static_run detection_v0_selection_on_image detection-rules.yaml 's|    ProcessName: whoami|    Image: whoami|' "$DETECTION_V0"
    launch config_static_run detection_v0_rule_renamed detection-rules.yaml 's|^id: whoami-run-seen$|id: whoami-seen|' "$DETECTION_V0"
    launch config_static_run detection_v0_grouped_by_host detection-rules.yaml '/^    - whoami-run$/a\  group-by:\n    - host.name' "$DETECTION_V0"
    launch config_static_run detection_v0_mapping_line_dropped detection-mapping.yaml '/ProcessName: process.name/d' "$DETECTION_V0"
    launch config_static_run relay_listen_wildcard gateway-server.yaml 's|^relay_listen: "172.29.64.11:7443"|relay_listen: "0.0.0.0:7443"|' "$AGREE"
    launch config_static_run relay_sources_default_ip channel-settings.yaml 's|^relay_sources: \[172.29.64.12\]|relay_sources: [172.29.63.12]|' "$AGREE"
    launch config_static_run relay_upstream_moved relay/relay.yaml 's|^upstream: "172.29.64.11:7443"|upstream: "172.29.63.11:7443"|' "$AGREE"
    launch config_static_run siem_admin_clickhouse siem-ingest.yaml 's|^clickhouse_user: ingest|clickhouse_user: schema|' "$INGEST_USERS"
    launch config_static_run metrics_nats_siem metrics-ingest.yaml 's|nats_user: metrics_ingest|nats_user: siem_ingest|' "$INGEST_USERS"
    launch config_static_run alerts_writer_clickhouse metric-alerts-fetch.yaml 's|^user: reader|user: ingest|' "$INGEST_USERS"
    launch config_static_run siem_foreign_secret siem-ingest.yaml 's|/run/secrets/nats_siem_password|/run/secrets/nats_metrics_password|' "$INGEST_SECRETS"
    launch config_static_run certs_foreign_secret certs-pg.yaml 's|/run/secrets/certs_pg_password|/run/secrets/pg_service_password|' "$CERTS_INPUTS"
    launch config_static_run certs_extra_root certs.yaml 's|^roots: \[/srv/certs\]|roots: [/srv/certs, /run/secrets]|' "$CERTS_INPUTS"
    launch config_static_run certs_tenant_moved certs.yaml 's|^tenant: default|tenant: other|' "$CERTS_INPUTS"
    launch config_static_run certs_foreign_state certs.yaml 's|/var/lib/ostyr-certs/|/var/lib/ostyr-siem/|' "$CERTS_INPUTS"
    launch config_static_run grc_manual_missing grc.yaml 's|grc-manual.yaml|grc-manual-absent.yaml|' "$GRC_SETTINGS"
    launch config_static_run grc_manual_emptied grc-manual.yaml 's|^evidence: \[\]$||' "$GRC_SETTINGS"
    launch config_static_run grc_foreign_secret grc-pg.yaml 's|/run/secrets/grc_pg_password|/run/secrets/pg_service_password|' "$GRC_SETTINGS"
    launch config_static_run grc_tenant_moved grc.yaml 's|^tenant: default|tenant: other|' "$GRC_SETTINGS"
    launch config_static_run grc_foreign_state grc.yaml 's|/var/lib/ostyr-grc/audit.log|/var/lib/ostyr-siem/audit.log|' "$GRC_SETTINGS"
    launch config_static_run grc_statement_timeout_raised grc-pg.yaml 's|^statement_timeout_secs: 10|statement_timeout_secs: 30|' "$GRC_GRACE"
    launch config_static_run grc_producer_enabled grc.yaml '$a produce_indicators: [vuln_kev]' "$GRC_GRACE"
    launch config_static_run attack_paths_deadline_raised attack-paths.yaml 's|^deadline_seconds: 10|deadline_seconds: 30|' "$ATTACK_GRACE"
    launch config_static_run attack_paths_tenant_added attack-paths.yaml 's|^interval_seconds: 3600|  - tenant: other\n&|' "$ATTACK_GRACE"
    launch config_static_run attack_paths_foreign_secret attack-paths-pg.yaml 's|/run/secrets/attack_paths_pg_password|/run/secrets/grc_pg_password|' "$GRC_SETTINGS"
    launch config_static_run attack_paths_tags_unsealed attack-paths-tags.yaml 's|^complete: sha256:e3b0|complete: sha256:e3b1|' "$TAGS_SEALED"
    launch config_static_run attack_paths_tags_body_added attack-paths-tags.yaml 's|^complete:|critical: [a]\n&|' "$TAGS_SEALED"
    launch config_static_run grc_anchor_added grc-manual.yaml 's|^evidence: \[\]|evidence: \&a []|' "$PLAIN_ASCII"
    launch config_static_run attack_paths_tag_added attack-paths.yaml 's|^audit_file: |audit_file: !!str |' "$PLAIN_ASCII"
    launch config_static_run hunt_reader_user hunt-ch.yaml 's|^user: events$|user: reader|' "$HUNT_SETTINGS"
    launch config_static_run hunt_timeout_below_pack hunt-ch.yaml 's|^timeout_ms: 65000$|timeout_ms: 20000|' "$HUNT_TIMEOUT"
    launch config_static_run hunt_timeout_raised hunt-ch.yaml 's|^timeout_ms: 65000$|timeout_ms: 125000|' "$HUNT_GRACE"
    launch config_static_run hunt_foreign_clickhouse_secret hunt-ch.yaml 's|/run/secrets/hunt_clickhouse_password|/run/secrets/clickhouse_events_password|' "$HUNT_SETTINGS"
    launch config_static_run hunt_packs_dir_is_config_root hunt.yaml 's|^packs_dir: /etc/ostyr/hunt-packs$|packs_dir: /etc/ostyr|' "$HUNT_SETTINGS"
    launch config_static_run hunt_pack_edited hunt-packs/clickhouse-beaconing.yaml 's|^      max_seconds: 60$|      max_seconds: 3600|' "$HUNT_PACKS"
    launch config_static_run hunt_tenant_added hunt.yaml 's|^tenants: \[default\]$|tenants: [default, other]|' "$HUNT_SETTINGS"
    launch config_static_run hunt_heartbeat_added hunt.yaml '$a heartbeat_file: /var/lib/ostyr-hunt/beat' "$HUNT_SETTINGS"
    launch config_static_run hunt_stat_hunts_added hunt.yaml '$a stat_hunts: []' "$HUNT_SETTINGS"
    launch config_static_run hunt_statement_timeout_raised hunt-pg.yaml 's|^statement_timeout_secs: 10|statement_timeout_secs: 30|' "$HUNT_GRACE"
    launch config_static_run hunt_foreign_pg_secret hunt-pg.yaml 's|/run/secrets/hunt_pg_password|/run/secrets/pg_service_password|' "$HUNT_SETTINGS"
    launch config_static_run oncall_statement_timeout_raised oncall-pg.yaml 's|^statement_timeout_secs: 10|statement_timeout_secs: 30|' "$ONCALL_GRACE"
    launch config_static_run oncall_foreign_secret oncall-pg.yaml 's|/run/secrets/oncall_pg_password|/run/secrets/hunt_pg_password|' "$HUNT_SETTINGS"
    launch config_static_run oncall_tenant_moved oncall.yaml 's|tenants: \[default\]|tenants: [other]|' "$HUNT_SETTINGS"
    launch config_static_run oncall_severity_changed oncall.yaml 's|^    critical: page-now$|    critical: info|' "$HUNT_SETTINGS"
    launch config_static_run oncall_heartbeat_added oncall.yaml '$a heartbeat_file: /var/lib/ostyr-oncall/beat' "$HUNT_SETTINGS"
    launch config_static_run hunt_anchor_added hunt-pg.yaml 's|^database: ostyr|database: \&a ostyr|' "$HUNT_ASCII"
    launch config_static_run oncall_tag_added oncall.yaml 's|^label: compose|label: !!str compose|' "$HUNT_ASCII"
    launch config_static_run alerts_foreign_state metric-alerts.yaml 's|/var/lib/ostyr-metric-alerts/|/var/lib/ostyr-siem/|' "$INGEST_SECRETS"
    launch config_static_run alerts_pg_superuser_secret metric-alerts-pg.yaml 's|/run/secrets/metricalerts_pg_password|/run/secrets/pg_password|' "$INGEST_SECRETS"
    launch file_static_run render_rereads_file STATIC_TEST_INIT_FILE "$init" 's|^    gateway_password=.*$|    gateway_password="$(cat "$SECRETS_DIR/nats_gateway_password")"|' "$RENDER_ONCE"
    launch file_static_run mark_locale_removed STATIC_TEST_MARK_FILE "$TESTS_DIR/mark-nats-passwords.sh" '/^export LC_ALL=C$/d' "$MARK_REFUSES"
    launch file_static_run base64_check_removed STATIC_TEST_INIT_FILE "$init" 's|if \[\[ ! "$content" =~ .*; then|if false; then|' "$PLANT_REFUSES"
    launch file_static_run proof_before_methods_unasserted STATIC_TEST_PROOF_FILE "$TESTS_DIR/install-proof.sh" 's|^grep -qxF .authentication_methods none. <<<"$before".*$|true|' "$PROOF_READBACK"
    launch file_static_run proof_before_state_unasserted STATIC_TEST_PROOF_FILE "$TESTS_DIR/install-proof.sh" 's|^grep -qxF "state $EXPECTED_STATE" <<<"$before".*$|true|' "$PROOF_READBACK"
    launch file_static_run proof_after_passkey_unasserted STATIC_TEST_PROOF_FILE "$TESTS_DIR/install-proof.sh" 's|^grep -qxF "authentication_methods $EXPECTED_PASSKEY".*$|true|' "$PROOF_READBACK"
    launch file_static_run proof_finish_unasserted STATIC_TEST_PROOF_FILE "$TESTS_DIR/install-proof.sh" 's|^grep -qxF "finish_status $EXPECTED_FINISH_STATUS".*$|true|' "$PROOF_READBACK"
    launch file_static_run proof_after_read_before_enrol STATIC_TEST_PROOF_FILE "$TESTS_DIR/install-proof.sh" 's|^before="$(probe)"$|before="$(probe)"\nafter="$(probe)"|;s|^after="$(probe)"$|after=""|' "$PROOF_READBACK"
    launch file_static_run proof_spent_unasserted STATIC_TEST_PROOF_FILE "$TESTS_DIR/install-proof.sh" 's|^\[ "$spent_status" = .*$|true|' "$PROOF_STATUSES"
    launch file_static_run proof_superseded_unasserted STATIC_TEST_PROOF_FILE "$TESTS_DIR/install-proof.sh" 's|^\[ "$superseded_status" = .*$|true|' "$PROOF_STATUSES"
    launch file_static_run proof_other_tenant_unasserted STATIC_TEST_PROOF_FILE "$TESTS_DIR/install-proof.sh" 's|^\[ "$other_tenant_status" = .*$|true|' "$PROOF_STATUSES"
    launch file_static_run proof_fresh_unasserted STATIC_TEST_PROOF_FILE "$TESTS_DIR/install-proof.sh" 's|^\[ "$fresh_status" = .*$|true|' "$PROOF_STATUSES"
    launch file_static_run proof_inspect_control_unasserted STATIC_TEST_PROOF_FILE "$TESTS_DIR/install-proof.sh" 's|^\[ "$inspect_control" -gt 0 \].*$|true|' "$PROOF_LEAKS"
    launch file_static_run proof_code_inspect_unasserted STATIC_TEST_PROOF_FILE "$TESTS_DIR/install-proof.sh" 's|^\[ "$code_in_inspect" = 0 \].*$|true|' "$PROOF_LEAKS"
    launch file_static_run proof_log_files_unasserted STATIC_TEST_PROOF_FILE "$TESTS_DIR/install-proof.sh" 's|^\[ "$log_files" -gt 0 \].*$|true|' "$PROOF_LEAKS"
    launch file_static_run proof_code_logs_unasserted STATIC_TEST_PROOF_FILE "$TESTS_DIR/install-proof.sh" 's|^\[ "$code_in_logs" = 0 \].*$|true|' "$PROOF_LEAKS"
    launch file_static_run proof_volume_files_unasserted STATIC_TEST_PROOF_FILE "$TESTS_DIR/install-proof.sh" 's|^\[ "$volume_files" -gt 0 \].*$|true|' "$PROOF_LEAKS"
    launch file_static_run proof_code_volumes_unasserted STATIC_TEST_PROOF_FILE "$TESTS_DIR/install-proof.sh" 's|^\[ "$code_in_volumes" = 0 \].*$|true|' "$PROOF_LEAKS"
    launch file_static_run proof_code_compose_dir_unasserted STATIC_TEST_PROOF_FILE "$TESTS_DIR/install-proof.sh" 's|^\[ "$code_in_compose_dir" = 0 \].*$|true|' "$PROOF_LEAKS"
    launch file_static_run proof_lockout_unasserted STATIC_TEST_PROOF_FILE "$TESTS_DIR/install-proof.sh" 's|^grep -qxF "$EXPECTED_LOCKOUT".*$|true|' "$PROOF_LEAKS"
    launch file_static_run proof_lockout_value_moved STATIC_TEST_PROOF_FILE "$TESTS_DIR/install-proof.sh" "s|^readonly EXPECTED_LOCKOUT='lockout 0/0'|readonly EXPECTED_LOCKOUT='lockout 5/5'|" "$PROOF_LEAKS"
    launch file_static_run proof_link_in_argv STATIC_TEST_PROOF_FILE "$TESTS_DIR/install-proof.sh" 's|^\[\[ "$link" =~|grep -q "$link" /dev/null; &|' "$PROOF_ARGV"
    launch file_static_run proof_second_code_in_argv STATIC_TEST_PROOF_FILE "$TESTS_DIR/install-proof.sh" 's|^printf .%s. "${second_link##\*\.}" >"$scratch/second_code"|grep -q "${second_link##*.}" /dev/null; &|' "$PROOF_ARGV"
    launch file_static_run proof_inspect_scan_in_argv STATIC_TEST_PROOF_FILE "$TESTS_DIR/install-proof.sh" 's|grep -cF -f "$scratch/code_pattern"|grep -cF "${link##*.}"|' "$PROOF_ARGV"
    launch file_static_run users_check_removed STATIC_TEST_INIT_FILE "$init" 's|if ! cmp -s "$SECRETS_DIR/$name" "$temporary"; then|if false; then|' "$CH_REFUSES"
    local waf_dockerfile="$COMPOSE_DIR/image/waf.Dockerfile" waf_bootstrap="$COMPOSE_DIR/image/waf-bootstrap.json" build="$COMPOSE_DIR/build.sh" caddy_dir="$COMPOSE_DIR/image/caddy"
    launch file_static_run bootstrap_tcp_admin STATIC_TEST_WAF_BOOTSTRAP_FILE "$waf_bootstrap" 's#unix//var/lib/ostyr-waf-admin/admin/caddy-admin.sock#tcp/127.0.0.1:2019#' "$WAF_BOOTSTRAP_DESC"
    launch file_static_run bootstrap_persist STATIC_TEST_WAF_BOOTSTRAP_FILE "$waf_bootstrap" 's#"persist":false#"persist":true#' "$WAF_BOOTSTRAP_DESC"
    launch file_static_run routes_health_root STATIC_TEST_INIT_FILE "$init" 's#path: /health#path: /#' "$WAF_FILES_DESC"
    launch file_static_run routes_upstream_tls_dropped STATIC_TEST_INIT_FILE "$init" 's#^        printf .    upstream_tls:.*$#        true#' "$WAF_FILES_DESC"
    launch file_static_run routes_server_name_web STATIC_TEST_INIT_FILE "$init" 's#server_name: platform#server_name: web#' "$WAF_FILES_DESC"
    launch file_static_run routes_route_7443 STATIC_TEST_INIT_FILE "$init" 's#8443:platform:8443 9443:web:9443#7443:platform:8443 9443:web:9443#' "$WAF_FILES_DESC"
    launch file_static_run front_san_extra STATIC_TEST_INIT_FILE "$init" 's#"DNS:${host_name,,}" "$scratch"#"DNS:${host_name,,},DNS:web" "$scratch"#' "$WAF_FILES_DESC"
    launch file_static_run front_ed25519 STATIC_TEST_INIT_FILE "$init" 's#^        make_leaf waf_front .*$#        openssl req -newkey ed25519 -nodes -subj /CN=ostyr-waf -keyout "$scratch/waf_front.key" -out "$scratch/waf_front.csr"; openssl x509 -req -in "$scratch/waf_front.csr" -CA "$scratch/ca.crt" -CAkey "$scratch/ca.key" -CAcreateserial -days 825 -out "$scratch/waf_front.crt"#' "$WAF_FILES_DESC"
    launch file_static_run front_key_0640 STATIC_TEST_INIT_FILE "$init" 's#stage_file waf/front.key 0600#stage_file waf/front.key 0640#' "$WAF_FILES_DESC"
    launch file_static_run routes_dir_root_owned STATIC_TEST_INIT_FILE "$init" 's#chown -h "$WAF_UID:$WAF_UID" "$directory"#chown -h 0:0 "$directory"#' "$WAF_FILES_DESC"
    launch file_static_run audit_in_routes_dir STATIC_TEST_INIT_FILE "$init" 's#/var/lib/ostyr-waf/audit/waf-audit.log#/etc/ostyr-waf/routes/waf-audit.log#' "$WAF_FILES_DESC"
    launch file_static_run waf_state_dirs_not_private STATIC_TEST_BUILD_FILE "$build" '/^    chmod 0700 "$OUT_DIR\/waf\/admin-state"/d' "$WAF_BUILD_DESC"
    launch file_static_run waf_bootstrap_mode_not_set STATIC_TEST_BUILD_FILE "$build" '/^    chmod 0644 "$OUT_DIR\/waf\/bootstrap.json"/d' "$WAF_BUILD_DESC"
    launch file_static_run caddy_binary_digest_changed STATIC_TEST_WAF_DOCKERFILE "$waf_dockerfile" 's#echo "8b91#echo "8b92#' "$WAF_IMAGE_DESC"
    launch file_static_run caddy_symlink STATIC_TEST_WAF_DOCKERFILE "$waf_dockerfile" 's#^COPY --from=caddy-build --chown=0:0 /out/caddy /usr/bin/caddy$#RUN ln -s /out/caddy /usr/bin/caddy#' "$WAF_IMAGE_DESC"
    launch file_static_run caddy_launchpad_download STATIC_TEST_BUILD_FILE "$build" 's#^    fetch_go$#    fetch_go\n    curl https://launchpad.net/caddy.deb#' "$WAF_IMAGE_DESC"
    launch file_static_run go_sum_byte_changed STATIC_TEST_GO_SUM_FILE "$caddy_dir/go.sum" '1s/^\(.\{10\}\)./\1#/' "$CADDY_BUILD_DESC"
    launch file_static_run goproxy_direct STATIC_TEST_CADDY_SCRIPT_FILE "$caddy_dir/build-caddy.sh" 's#GOPROXY=https://proxy.golang.org #GOPROXY=https://proxy.golang.org,direct #' "$CADDY_BUILD_DESC"
    launch file_static_run gosumdb_off STATIC_TEST_CADDY_SCRIPT_FILE "$caddy_dir/build-caddy.sh" 's#GOSUMDB=sum.golang.org#GOSUMDB=off#' "$CADDY_BUILD_DESC"
    launch file_static_run gonosumdb_set STATIC_TEST_CADDY_SCRIPT_FILE "$caddy_dir/build-caddy.sh" "s#GONOSUMDB=''#GONOSUMDB='*'#" "$CADDY_BUILD_DESC"
    launch file_static_run mod_mod STATIC_TEST_CADDY_SCRIPT_FILE "$caddy_dir/build-caddy.sh" 's#GOFLAGS=-mod=readonly go build#GOFLAGS=-mod=mod go build#' "$CADDY_BUILD_DESC"
    launch file_static_run cgo_enabled STATIC_TEST_CADDY_SCRIPT_FILE "$caddy_dir/build-caddy.sh" '/^export CGO_ENABLED=0$/d' "$CADDY_BUILD_DESC"
    launch file_static_run caddy_version_changed STATIC_TEST_CADDY_MODULES_FILE "$caddy_dir/modules.env" 's#^CADDY_VERSION=v2.11.9#CADDY_VERSION=v2.6.2#' "$CADDY_BUILD_DESC"
    launch file_static_run caddy_modules_changed STATIC_TEST_CADDY_MODULES_LIST "$COMPOSE_DIR/tests/expected-caddy-modules.txt" '/^http.handlers.appsec$/d' "$CADDY_LIST_DESC"
    launch file_static_run go_check_removed STATIC_TEST_BUILD_FILE "$build" 's#if \[\[ "$(digest_of "$private")" != "$sha256" \]\]; then#if false; then#' "$WAF_FETCH_DESC"
    launch file_static_run ubuntu_digest_changed STATIC_TEST_PINS_FILE "$COMPOSE_DIR/../../lab/images/pins.tsv" 's#^ubuntu-index\t168a#ubuntu-index\t169a#' "$WAF_IMAGE_DESC"
    launch file_static_run waf_image_platform_binaries STATIC_TEST_WAF_DOCKERFILE "$waf_dockerfile" 's#^USER#COPY --chown=65532:65532 ostyr-platform /usr/local/bin/\nUSER#' "$WAF_IMAGE_DESC"
    launch file_static_run platform_image_caddy STATIC_TEST_DOCKERFILE "$COMPOSE_DIR/image/Dockerfile" 's#^USER 65532:65532#COPY --chown=0:0 caddy /usr/bin/caddy\nUSER 65532:65532#' "$WAF_IMAGE_DESC"
    local crowdsec_dockerfile="$COMPOSE_DIR/image/crowdsec.Dockerfile" pins="$COMPOSE_DIR/../../lab/images/pins.tsv"
    launch config_static_run online_client_set crowdsec/config.yaml 's#^  server:$#  server:\n    online_client:\n      credentials_path: /etc/crowdsec/online_api_credentials.yaml#' "$CROWDSEC_OFFLINE_DESC"
    launch file_static_run hub_update_at_start STATIC_TEST_CROWDSEC_DOCKERFILE "$crowdsec_dockerfile" 's#^CMD .*#CMD ["/bin/sh", "-c", "cscli hub update \&\& crowdsec"]#' "$CROWDSEC_IMAGE_DESC"
    launch config_static_run prometheus_on crowdsec/config.yaml 's#^  enabled: false$#  enabled: true#' "$CROWDSEC_OFFLINE_DESC"
    launch file_static_run console_enrolled STATIC_TEST_CROWDSEC_DOCKERFILE "$crowdsec_dockerfile" 's#^USER #RUN cscli console enroll example\nUSER #' "$CROWDSEC_IMAGE_DESC"
    launch config_static_run profiles_with_decisions crowdsec/profiles.yaml 's#^on_success: break$#decisions:\n - type: ban\n   duration: 4h\non_success: break#' "$CROWDSEC_OFFLINE_DESC"
    launch config_static_run lapi_listen_any crowdsec/config.yaml 's#listen_uri: 172.29.75.11:8081#listen_uri: 0.0.0.0:8081#' "$CROWDSEC_OFFLINE_DESC"
    launch config_static_run appsec_listen_any crowdsec/appsec.yaml 's#listen_addr: 172.29.75.11:7422#listen_addr: 0.0.0.0:7422#' "$CROWDSEC_OFFLINE_DESC"
    launch config_static_run forwarded_headers_trusted crowdsec/config.yaml 's#use_forwarded_for_headers: false#use_forwarded_for_headers: true#' "$CROWDSEC_OFFLINE_DESC"
    launch config_static_run crowdsec_logs_to_file crowdsec/config.yaml 's#log_media: stdout#log_media: file#' "$CROWDSEC_OFFLINE_DESC"
    launch config_static_run crowdsec_manifest_byte_changed crowdsec/data-files.sha256 '1s#^.#0#' "$CROWDSEC_IMAGE_DESC"
    launch file_static_run deb_digest_changed STATIC_TEST_PINS_FILE "$pins" 's#^waf-crowdsec-deb\td534#waf-crowdsec-deb\td535#' "$CROWDSEC_IMAGE_DESC"
    launch file_static_run hub_index_digest_changed STATIC_TEST_CROWDSEC_DOCKERFILE "$crowdsec_dockerfile" 's#f56e45c64a#f56e45c64b#' "$CROWDSEC_IMAGE_DESC"
    launch file_static_run hub_index_pin_changed STATIC_TEST_PINS_FILE "$pins" 's#^waf-hub-index\tf56e#waf-hub-index\tf56f#' "$CROWDSEC_IMAGE_DESC"
    launch file_static_run crowdsec_package_source_added STATIC_TEST_CROWDSEC_DOCKERFILE "$crowdsec_dockerfile" 's#^USER #RUN echo "deb https://packagecloud.io/crowdsec/crowdsec/ubuntu noble main" >/etc/apt/sources.list.d/crowdsec.list\nUSER #' "$CROWDSEC_IMAGE_DESC"
    launch file_static_run hub_baseline_check_dropped STATIC_TEST_CROWDSEC_DOCKERFILE "$crowdsec_dockerfile" '/^RUN cscli hub list -o raw/d' "$CROWDSEC_IMAGE_DESC"
    launch file_static_run crowdsec_data_volume STATIC_TEST_CROWDSEC_DOCKERFILE "$crowdsec_dockerfile" 's#^USER #VOLUME /var/lib/crowdsec/data\nUSER #' "$CROWDSEC_IMAGE_DESC"
    launch file_static_run crowdsec_deb_check_removed STATIC_TEST_BUILD_FILE "$COMPOSE_DIR/build.sh" '/^fetch_crowdsec_deb() {/,/^}/ s#if \[\[ "$(digest_of "$private")" != "$sha256" \]\]; then#if false; then#' "$CROWDSEC_IMAGE_DESC"
    launch file_static_run crowdsec_uid_changed STATIC_TEST_CROWDSEC_DOCKERFILE "$crowdsec_dockerfile" 's#--uid 61182#--uid 61181#' "$CROWDSEC_UID_DESC"
    launch file_static_run crowdsec_group_changed STATIC_TEST_CROWDSEC_DOCKERFILE "$crowdsec_dockerfile" 's#^USER 61182:61182#USER 61182:61183#' "$CROWDSEC_UID_DESC"
}

if [[ "$MODE" == static ]]; then
    scratch="$RUN_ROOT/scratch"
    mkdir -p "$scratch"
    python3 -I "$TESTS_DIR/make-mutants.py" "$COMPOSE_DIR/compose.yaml" "$scratch"
    file_static_runs
    for name in "${!STATIC_REFUSAL[@]}"; do
        launch static_run "$name" "$scratch"
    done
    for name in "${!STRAY_REFUSAL[@]}"; do
        launch stray_static_run "$name" "$scratch"
    done
    collect
else
    python3 -I "$TESTS_DIR/make-mutants.py" "$COMPOSE_DIR/compose.yaml" "$COMPOSE_DIR" "$MUTANT_PREFIX"
    for name in "${!STATIC_REFUSAL[@]}"; do
        [[ -n "${PARSED_REFUSAL[$name]:-}" ]] && launch parsed_run "$name"
    done
    collect
    rm -f "$COMPOSE_DIR/$MUTANT_PREFIX"*.yaml
    scratch="$RUN_ROOT/scratch"
    mkdir -p "$scratch"
    for name in "${!STRAY_REFUSAL[@]}"; do
        launch stray_parsed_run "$name" "$scratch"
    done
    collect
fi

if [[ "$failures" -ne 0 ]]; then
    printf '%s mutant(s) not refused\n' "$failures" >&2
    exit 1
fi
if [[ -n "${MUTATION_TEST_ONLY:-}" ]]; then
    printf 'selected mutants refused (MUTATION_TEST_ONLY=%s): not a full proof\n' "$MUTATION_TEST_ONLY"
else
    printf 'all mutants refused\n'
fi
