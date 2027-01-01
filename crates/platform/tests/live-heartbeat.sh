#!/bin/bash
# Sourced by live-request.sh, live-update.sh and live-approval.sh (e2e-linux, whose ClickHouse holds ostyr.events): an update leaves only for a machine heard from (R02G7B),
# and their agents are names with no machine behind, so each gets a heartbeat dated now before each call. Copy it beside them. Needs $WORK and the variables of datastore.env.
CH_URL="https://$DATASTORE_DOMAIN:$CLICKHOUSE_HTTPS_PORT"
ch() { curl -sS --fail-with-body --max-time 30 --cacert "$DATASTORE_CA" -K <(printf 'user = "%s:%s"\n' "$CLICKHOUSE_USER" "$CLICKHOUSE_PASSWORD") "$CH_URL/" --data-binary "$1"; }
# heartbeat_reader: the reader of the events module and its settings file, $WORK/events.yaml
heartbeat_reader() {
    printf '%s' reader-password-lab >"$WORK/reader.password"
    ch "CREATE USER IF NOT EXISTS outcome_reader IDENTIFIED BY 'reader-password-lab'" >/dev/null &&
        ch "GRANT SELECT ON ostyr.events TO outcome_reader" >/dev/null &&
        printf 'url: %s\nuser: outcome_reader\npassword_file: %s/reader.password\nca_file: %s\ndatabase: ostyr\ntimeout_ms: 11000\n' "$CH_URL" "$WORK" "$DATASTORE_CA" >"$WORK/events.yaml"
}
# beat <agent>...: one heartbeat of each, dated now
beat() {
    local agent rows=
    for agent in "$@"; do rows="$rows${rows:+, }('lab', now64(3), 'ostyr.agent.beat', 'ostyr-agent', '1.0.0', '$agent')"; done
    ch "INSERT INTO ostyr.events (tenant, \`@timestamp\`, \`event.dataset\`, \`package.name\`, \`package.version\`, \`agent.id\`) VALUES $rows"
}
