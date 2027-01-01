pub const MAX_FILE_BYTES: u64 = 1_048_576;


pub const MAX_ROUTES: usize = 1_000;


pub const MAX_RENDERED_UPSTREAMS: usize = 2_000;


pub const MAX_RENDERED_BYTES: usize = 3_145_728;


pub const CATCH_ALL_UPSTREAMS: usize = 1;


pub const ROUTE_INDENT_BYTES: usize = 12;


pub const MAX_JSON_BYTES: usize = 4_194_304;


pub const MAX_HOSTS: usize = 16;


pub const MAX_PATHS: usize = 16;


pub const MAX_BACKENDS: usize = 16;


pub const MAX_HOST_BYTES: usize = 253;


pub const MAX_LABEL_BYTES: usize = 63;


pub const MAX_PATH_BYTES: usize = 256;


pub const MAX_PORT_DIGITS: usize = 5;


pub const MIN_INTERVAL_SECONDS: u64 = 10;


pub const MAX_INTERVAL_SECONDS: u64 = 3_600;


pub const DEFAULT_INTERVAL_SECONDS: u64 = 10;


pub const DEFAULT_HEALTH_PATH: &str = "/";


pub const SERVER_NAME: &str = "main";


pub const FILE_LABEL: &str = "routes";


pub const ADMIN_PORT: u16 = 2019;


/// The address of the platform's CrowdSec container; a route backend naming it on any port is refused.
pub const CROWDSEC_ADDRESS: &str = "172.29.75.11";


/// The host name Docker DNS gives the CrowdSec container; a route backend naming it is refused.
pub const CROWDSEC_NAME: &str = "crowdsec";


/// The address of the second firewall's own CrowdSec container, refused as a backend like the first one.
pub const OWN_CROWDSEC_ADDRESS: &str = "172.29.82.11";


/// The host name Docker DNS gives the second firewall's own CrowdSec container.
pub const OWN_CROWDSEC_NAME: &str = "crowdsecown";


/// The local API port of either CrowdSec.
pub const LAPI_PORT: u16 = 8081;


/// The AppSec port of either CrowdSec.
pub const APPSEC_PORT: u16 = 7422;


/// The local API URL the bouncer talks to: a const, never a setting (it must name `CROWDSEC_ADDRESS` and `LAPI_PORT`).
pub const LAPI_URL: &str = "http://172.29.75.11:8081";


/// `LAPI_URL` of the second firewall's own CrowdSec (`OWN_CROWDSEC_ADDRESS`).
pub const OWN_LAPI_URL: &str = "http://172.29.82.11:8081";


/// The AppSec URL the bouncer talks to: Caddy's own `appsec` server (`APPSEC_LISTEN`), never CrowdSec itself; a const, never a setting.
pub const APPSEC_URL: &str = "http://127.0.0.1:7422";


/// The name of the Caddy server between the bouncer and AppSec.
pub const APPSEC_SERVER_NAME: &str = "appsec";


/// The loopback address the `appsec` server listens on.
pub const APPSEC_LISTEN: &str = "127.0.0.1:7422";


/// CrowdSec's AppSec as the `appsec` server dials it: `CROWDSEC_ADDRESS` and `APPSEC_PORT`.
pub const APPSEC_DIAL: &str = "172.29.75.11:7422";


/// `APPSEC_DIAL` of the second firewall's own CrowdSec (`OWN_CROWDSEC_ADDRESS`).
pub const OWN_APPSEC_DIAL: &str = "172.29.82.11:7422";


/// The two values of the setting `crowdsec_instance`.
pub const PLATFORM_INSTANCE: &str = "platform";


pub const OWN_INSTANCE: &str = "own";


/// Any other value of `crowdsec_instance`, never repeated.
pub const BAD_CROWDSEC_INSTANCE: &str = "crowdsec_instance is neither platform nor own";


/// A routes file that would serve the sites of the second firewall unjudged.
pub const OWN_CROWDSEC_OFF: &str = "crowdsec_instance own needs the routes file's crowdsec section with enabled: true";


/// The only peer of the `appsec` server, whose forwarded headers (the visitor's own) reach AppSec.
pub const APPSEC_PEER: &str = "127.0.0.1/32";


/// How long a request waits for a CrowdSec that refuses connections before it is refused.
pub const APPSEC_GRACE: &str = "30s";


/// The pause between two connections tried during `APPSEC_GRACE`.
pub const APPSEC_RETRY_INTERVAL: &str = "500ms";


/// A method nobody sends: Caddy tries a request again only after a failed connection, never after AppSec received it.
pub const APPSEC_NEVER_RETRIED: &str = "OSTYR-NEVER";


/// Caddy `dial_timeout` to AppSec.
pub const APPSEC_DIAL_TIMEOUT: &str = "1s";


/// Caddy `response_header_timeout` to AppSec: a slow AppSec is a refusal, never a second try.
pub const APPSEC_ANSWER_TIMEOUT: &str = "2s";


/// Caddy `read_timeout` of the `appsec` server: above `APPSEC_GRACE`, so a body waits with its request.
pub const APPSEC_READ_TIMEOUT: &str = "40s";


/// Caddy `idle_timeout` of the `appsec` server.
pub const APPSEC_IDLE_TIMEOUT: &str = "120s";


/// Caddy `max_header_bytes` of the `appsec` server: the bouncer repeats the visitor's URI, escaped, beside headers of `MAX_HEADER_BYTES`.
pub const APPSEC_MAX_HEADER_BYTES: u32 = 262_144;


/// The only statuses that count as AppSec's word: the bouncer takes any other one but 500, a 431 included, for a pass.
pub const APPSEC_VERDICTS: [u16; 3] = [200, 401, 403];


/// What the `appsec` server answers when AppSec gave no verdict: the bouncer refuses the request on it.
pub const APPSEC_NO_VERDICT: u16 = 500;


/// Caddy's handler that sends the reply being handled as it is.
pub const COPY_RESPONSE_HANDLER: &str = "copy_response";


/// The path of the bouncer key file: Caddy reads it at run and at validate; `ostyr-waf` never reads it.
pub const KEY_FILE: &str = "/etc/ostyr-waf/crowdsec/bouncer.key";


/// The bouncer key as Caddy's replacer reads it from `KEY_FILE`; the validated document is byte-identical to the one Caddy runs.
pub const API_KEY_PLACEHOLDER: &str = "{file./etc/ostyr-waf/crowdsec/bouncer.key}";


/// The text of the non-secret stand-in file at `KEY_FILE` in the `wafapply` container (`caddy validate` refuses an empty key); never the real key.
pub const KEY_STAND_IN: &str = "ostyr-waf-validate-only";


pub const CROWDSEC_HANDLER: &str = "crowdsec";


pub const APPSEC_HANDLER: &str = "appsec";


/// Request body bytes the bouncer forwards to AppSec at most.
pub const APPSEC_MAX_BODY_BYTES: u64 = 16_384;


/// How long the bouncer waits for the `appsec` server: above the grace, one pause, one dial and one answer, below `WRITE_TIMEOUT`.
pub const APPSEC_TIMEOUT: &str = "35s";


pub const LISTEN_PORT: u16 = 8080;


/// The default port with a `tls:` section.
pub const TLS_PORT: u16 = 443;


/// The plain HTTP port, never a listen port of a route with a `tls:` section.
pub const HTTP_PORT: u16 = 80;


/// Distinct listen ports the routes of one file may name, the default port included when a route stays on it.
pub const MAX_LISTEN_PORTS: usize = 8;


pub const SERVER_PROTOCOLS: [&str; 1] = ["h1"];


/// Caddy `read_header_timeout` on every server: the request line and headers of one request (equal to core-api `HEADER_READ_TIMEOUT_SECONDS`).
pub const READ_HEADER_TIMEOUT: &str = "10s";


/// Caddy `read_timeout` on every server: the whole request read, above the backends' 10 s body cut plus the AppSec buffering. A 0 would fall back to Caddy's default.
pub const READ_TIMEOUT: &str = "30s";


/// Caddy `write_timeout` on every server: a total bound per h1 request from the end of its headers, upstream wait included (the longest handler is about 30 s). A 0 means no bound.
pub const WRITE_TIMEOUT: &str = "120s";


/// Caddy `idle_timeout` on every server: a keep-alive connection between two requests.
pub const IDLE_TIMEOUT: &str = "30s";


/// Caddy `read_timeout` and `write_timeout` of a server that holds a `large_transfers` route: the total cap of one transfer each way.
pub const LARGE_CAP: &str = "2h";


/// Bytes per second nobody reaches: with it an idle bound counts from the start, so it is a total bound (a transfer earns no time).
pub const UNREACHABLE_RATE: u64 = 1 << 40;


/// Caddy's handler that replaces, for one route, the idle bounds and rates of its server; it cannot go beyond the server's total bounds.
pub const TIMEOUTS_HANDLER: &str = "timeouts";


/// Read bound of a `large_transfers` route, in nanoseconds (60 s): the pause its sender may take, plus the time its bytes earned.
pub const LARGE_READ_NANOSECONDS: u64 = 60_000_000_000;


/// Bytes per second a sender must keep on average on a `large_transfers` route.
pub const LARGE_READ_RATE: u64 = 4_096;


/// Write bound of a `large_transfers` route, in nanoseconds (120 s): the longest pause of its reader; no minimum rate goes with it.
pub const LARGE_WRITE_NANOSECONDS: u64 = 120_000_000_000;


/// Caddy's handler that bounds the size of a request body.
pub const REQUEST_BODY_HANDLER: &str = "request_body";


/// The largest upload of a `large_transfers` route: Caddy computes the time earned at a rate in 64 bits and cuts past 9 223 372 036 bytes.
pub const LARGE_MAX_BODY_BYTES: u64 = 9_000_000_000;


/// Caddy `max_header_bytes` on every server (Go's default is 1 MiB).
pub const MAX_HEADER_BYTES: u32 = 65_536;


pub const PORT_SERVER_PREFIX: &str = "port";


pub const LOOP_DETECTED: u16 = 508;


pub const PROXIED_HEADER: &str = "X-Ostyr-Proxied";


/// The header the backend reads the client address from; Caddy sets it, replacing every inbound value.
pub const FORWARDED_HEADER: &str = "Forwarded";


/// The value Caddy sends: the TCP peer, never a client-supplied text (IPv4 only, an IPv6 peer gets a value the backend refuses).
pub const FORWARDED_CLIENT: &str = "for={http.request.remote.host}";


/// The value of active health checks: no TCP peer can hold 0.0.0.0, so a check never shares a rate bucket with a client.
pub const FORWARDED_HEALTH: &str = "for=0.0.0.0";


/// The header Caddy deletes from every proxied request.
pub const FORWARDED_FOR_LEGACY: &str = "X-Forwarded-For";


pub const PROXIED_VALUE: &str = "1";


pub const DOUBLE_SLASH: &str = "//";


pub const NOT_FOUND: u16 = 404;


pub const REDIRECT_STATUS: u16 = 308;


pub const REDIRECT_SERVER_NAME: &str = "redirect80";


pub const LOCATION_HEADER: &str = "Location";


pub const REDIRECT_LOCATION: &str = "https://{http.request.host}{http.request.uri}";


pub const STATIC_RESPONSE: &str = "static_response";


pub const ROUTE_SEPARATOR_BYTES: usize = 2;


pub const PROTOCOL_MIN: &str = "tls1.2";


pub const MAX_HSTS_SECONDS: u64 = 63_072_000;


pub const DEFAULT_HSTS_SECONDS: u64 = 31_536_000;


pub const HSTS_HEADER: &str = "Strict-Transport-Security";


pub const MAX_DIRECTORY_BYTES: usize = 2_048;


pub const MAX_EMAIL_BYTES: usize = 254;


pub const MAX_LOCAL_BYTES: usize = 64;


pub const MAX_CA_ROOT_BYTES: u64 = 65_536;


pub const CA_ROOT_LABEL: &str = "ca_root_file";


pub const HTTPS_PREFIX: &str = "https://";


pub const ACME_MODULE: &str = "acme";


pub const INTERNAL_MODULE: &str = "internal";


pub const SUBJECT_BYTES: usize = 18;


pub const CA_ROOT_PREFIX: &str = "ca-root-";


pub const CA_ROOT_SUFFIX: &str = ".pem";


pub const TEMP_PREFIX: &str = ".ca-root-";


pub const TEMP_SUFFIX: &str = ".tmp";


pub const CA_FILE_MODE: u32 = 0o644;


pub const GROUP_OTHER_WRITE: u32 = 0o022;


pub const PEM_LINE_CHARS: usize = 64;


pub const PEM_DASHES: &str = "----";


pub const PEM_BEGIN: &str = "-----BEGIN ";


pub const PEM_CERTIFICATE_BEGIN: &str = "-----BEGIN CERTIFICATE-----";


pub const PEM_CERTIFICATE_END: &str = "-----END CERTIFICATE-----";


pub const MIN_DEADLINE_SECONDS: u64 = 1;


pub const MAX_DEADLINE_SECONDS: u64 = 120;


pub const DEFAULT_DEADLINE_SECONDS: u64 = 30;


pub const MIN_RECHECK_SECONDS: u64 = 5;


pub const MAX_RECHECK_SECONDS: u64 = 300;


pub const DEFAULT_RECHECK_SECONDS: u64 = 10;


pub const RECHECK_STATE_KEY: &str = "waf.recheck_seconds";


pub const REDELIVER_ACTION: &str = "waf.redeliver";


pub const REASON_PARAMETER: &str = "reason";


pub const REASON_MISSING: &str = "missing";


pub const REASON_NO_ANSWER: &str = "no_answer";


pub const REDELIVERED_RESULT: &str = "redelivered";


pub const REDELIVERY_FAILED_RESULT: &str = "failed";


pub const STATUS_NOT_FOUND: u16 = 404;


/// The only binary the root apply runs; no setting, variable or file field can name another.
pub const CADDY_PROGRAM: &str = "/usr/bin/caddy";


pub const DEFAULT_ADMIN_SOCKET: &str = "/run/ostyr-waf/caddy-admin.sock";


pub const ADMIN_LISTEN_PREFIX: &str = "unix/";


pub const ROUTES_STATE_KEY: &str = "waf.config";


pub const REFUSED_STATE_KEY: &str = "waf.refused";


pub const MAX_REFUSED_LISTED: usize = 32;


pub const FINAL_NAME: &str = "caddy.json";


pub const STAGE_PREFIX: &str = ".apply-";


pub const STAGE_SUFFIX: &str = ".json";


pub const STAGE_MODE: u32 = 0o600;


pub const VALIDATE_STEP: &str = "validate";


pub const RELOAD_STEP: &str = "reload";


pub const APPLY_SECTION: &str = "waf.caddy";


pub const SETTINGS_LABEL: &str = "waf apply settings";


pub const ID_PREFIX: &str = "ostyr-";


pub const ID_HEX_CHARS: usize = 32;


pub const STATUS_PREFIX_BYTES: usize = 12;


pub const STATUS_DIGITS_START: usize = 9;


pub const STATUS_OK: u16 = 200;


pub const MIN_REMAINING_MILLISECONDS: u64 = 1;


pub const EPOCH_STATE_KEY: &str = "waf.epoch";


pub const DEADLINE_STATE_KEY: &str = "waf.deadline_seconds";


pub const LATE_PARAMETER: &str = "late";


pub const RESULT_PARAMETER: &str = "result";


pub const APPLIED_RESULT: &str = "applied";


pub const REFUSED_RESULT: &str = "refused";


pub const START_DIFF: &str = "initial configuration";


pub const UNTRUSTED_ADMIN: &str = "the admin socket directory must be absolute, owned by the running user or root, and closed to group and others";


pub const UNTRUSTED_PROGRAM: &str =
    "the Caddy program /usr/bin/caddy must be a regular file that, with its directories, belongs to root or this user, closed to others";


pub const RETIRED_PROGRAM_SETTING: &str = "caddy_program is no longer a setting, the program is /usr/bin/caddy: remove the line";


pub const UNTRUSTED_SETTINGS: &str =
    "the settings file directory must be absolute, owned by the running user (not root for another user) and closed to group and others";


pub const UNTRUSTED_SETTINGS_FILE: &str = "the settings file must be a regular file owned by root or this user, closed to group and others";


pub const UNTRUSTED_ROUTES: &str =
    "the routes file directory must be absolute, owned by the running user (not root for another user) and closed to group and others";


pub const UNTRUSTED_ROUTES_FILE: &str = "the routes file must be a regular file owned by root or this user, closed to group and others";


/// Refusal text when the CA root file's directory is not trusted.
pub const UNTRUSTED_CA_ROOT_DIR: &str =
    "the ca_root_file directory must be absolute, owned by the running user (not root for another user) and closed to group and others";


/// Refusal text when the CA root file is not trusted.
pub const UNTRUSTED_CA_ROOT_FILE: &str = "the ca_root_file must be a regular file owned by root or this user, closed to group and others";


pub const DEBOUNCE_MILLIS: u64 = 300;


pub const SERVICE_ACTOR: &str = "ostyr-waf";


pub const SERVICE_MODULE: &str = "waf";


pub const SERVICE_REQUEST_ID: &str = "waf-reload";


pub const AUDIT_DECLARED_KEYS: [&str; 8] = [
    "result",
    "diff",
    "reason",
    "changed_settings",
    "changed_files",
    "diff_sha256",
    "origin",
    "late",
];


/// Signals queued between the signal thread and the service loop; more arrive coalesced by the kernel and signal-hook.
pub const SIGNAL_QUEUE: usize = 8;


/// Entries of `out_dir` read when the stale stage files are listed; a larger directory refuses the delivery.
pub const MAX_DIRECTORY_SCAN: usize = 10_000;


/// Worst case of the read, parse, render and staging of one delivery under the size caps, measured on the lab (T910E); the stop bound counts it.
pub const RENDER_BOUND_SECONDS: u64 = 30;


/// The Caddy transport protocol of a backend with TLS.
pub const TRANSPORT_PROTOCOL: &str = "http";


pub const MAX_KEY_BYTES: u64 = 16_384;


pub const MAX_CHAIN_CERTIFICATES: usize = 4;


pub const CERTIFICATE_LABEL: &str = "certificate_file";


pub const KEY_LABEL: &str = "key_file";


pub const PEM_END: &str = "-----END ";


pub const PEM_PKCS8_BEGIN: &str = "-----BEGIN PRIVATE KEY-----";


pub const PEM_PKCS8_END: &str = "-----END PRIVATE KEY-----";


/// What stands for the front key everywhere but in the staged file: the state, the audit, the config id and every rendered text.
pub const FRONT_KEY_POINTER: &str = "/apps/tls/certificates/load_pem/0/key";


pub const FRONT_KEY_PLACEHOLDER: &str = "[front key omitted]";


pub const UNTRUSTED_CERTIFICATE_DIR: &str =
    "the certificate_file directory must be absolute, owned by the running user (not root for another user) and closed to group and others";


pub const UNTRUSTED_CERTIFICATE_FILE: &str = "the certificate_file must be a regular file owned by root or this user, closed to group and others";


pub const CA_FILE_OUTSIDE: &str = "ca_file must sit directly in the routes file's directory";


pub const CERTIFICATE_OUTSIDE: &str = "certificate_file must sit directly in the routes file's directory";


pub const KEY_OUTSIDE: &str = "key_file must sit directly in the routes file's directory";


pub const CERTIFICATE_OUTSIDE_FRONT: &str = "certificate_file must sit directly in front_directory, the directory of the certificates";


pub const KEY_OUTSIDE_FRONT: &str = "key_file must sit directly in front_directory, the directory of the certificates";


pub const CA_ROOT_IN_FRONT: &str = "ca_root_file must not sit in front_directory, below it or behind it";


/// The one text a check can look for in the log or the audit when a pair in `front_directory` is refused.
pub const FRONT_PAIR_REFUSED: &str = "the certificate pair in front_directory is refused";


pub const UNTRUSTED_FRONT_DIRECTORY: &str =
    "front_directory must exist, be owned by the running user (not root for another user) and be closed to group and others";


pub const FRONT_COMPARE_FAILED: &str = "front_directory cannot be compared with the directory of";


pub const FRONT_HOLDS: &str = "front_directory is, or holds, the directory of";


pub const FRONT_UNDER_ROUTES: &str = "front_directory must not sit directly in the routes file's directory";


/// A change in `front_directory` reloads at most once in this time: its writer is not the operator and every reload is audited.
pub const FRONT_RELOAD_SECONDS: u64 = 60;


/// Directories walked for one comparison, those of the text and those of the resolved path together.
pub const MAX_PATH_STEPS: usize = 128;


/// The one access log file Caddy writes and CrowdSec reads: a const, never a setting.
pub const ACCESS_LOG_FILE: &str = "/var/log/caddy/access.log";


/// The logger name every server logs its requests under (`default_logger_name`): all hosts, the 404 catch-all and an unknown SNI included.
pub const ACCESS_LOGGER: &str = "ostyr";


/// The full logger name Caddy builds from `ACCESS_LOGGER`; the access logger includes it and the default logger excludes it.
pub const ACCESS_LOGGER_FULL: &str = "http.log.access.ostyr";


pub const ACCESS_LOG_LEVEL: &str = "INFO";


/// Caddy's log writer module that writes a rolled file.
pub const ACCESS_LOG_OUTPUT: &str = "file";


/// Size of one log file before it rolls: with `ROLL_KEEP` and one live file the worst case on disk is 24 MiB, under the 40 MiB volume.
pub const ROLL_SIZE_MB: u32 = 8;


/// Rolled files kept beside the live one.
pub const ROLL_KEEP: u32 = 1;


/// Days a rolled file is kept.
pub const ROLL_KEEP_DAYS: u32 = 1;


/// Mode of the log file: the owner writes, the group (CrowdSec's reader) reads, others nothing.
pub const ACCESS_LOG_MODE: &str = "0640";


pub const LOG_ENCODER_FORMAT: &str = "filter";


pub const LOG_WRAPPED_FORMAT: &str = "json";


/// The encoder filter that removes a whole field.
pub const FILTER_DELETE: &str = "delete";


/// The encoder filter that rewrites a field with a regular expression.
pub const FILTER_REGEXP: &str = "regexp";


/// Request header map of an access line (it holds Cookie, Authorization, X-Api-Key, X-CSRF-Token): deleted whole, fail closed.
pub const REQUEST_HEADERS_FIELD: &str = "request>headers";


/// Response header map of an access line: deleted whole.
pub const RESPONSE_HEADERS_FIELD: &str = "resp_headers";


/// The request URI of an access line: the query string is cut.
pub const REQUEST_URI_FIELD: &str = "request>uri";


/// Matches the query string, from the first `?` to the end.
pub const QUERY_PATTERN: &str = "\\?.*";


/// The verify path of `ostyr-forward-auth` (its `VERIFY_PATH`): a const, never a setting.
pub const VERIFY_PATH: &str = "/verify";


/// The path core-api serves outside its limiter, which the auth backend's active health check asks.
pub const AUTH_HEALTH_PATH: &str = "/health";


/// Seconds between two health checks of the auth backend, and the Caddy duration text of the same.
pub const AUTH_HEALTH_SECONDS: u64 = 10;


pub const AUTH_HEALTH_INTERVAL: &str = "10s";


/// Caddy `dial_timeout` of the auth transport: below `READ_TIMEOUT`.
pub const AUTH_DIAL_TIMEOUT: &str = "3s";


/// Caddy `response_header_timeout` of the auth transport: below `READ_TIMEOUT`.
pub const AUTH_RESPONSE_TIMEOUT: &str = "5s";


/// The path reserved on every protected host for the code exchange of the single sign-on (imported by `ostyr-forward-auth`).
pub const SSO_EXCHANGE_PATH: &str = "/.ostyr/sso/exchange";


/// Caddy delete patterns of the client fields that could pose as the auth decision or change the path: a prefix, four names, one per odd character.
pub const SPOOFED_HEADERS: [&str; 19] = [
    "Remote*",
    "X-Forwarded-Method",
    "X-Forwarded-Uri",
    "X-Original-URL",
    "X-Rewrite-URL",
    "*!*",
    "*#*",
    "*$*",
    "*%*",
    "*&*",
    "*'*",
    "***",
    "*+*",
    "*^*",
    "*`*",
    "*|*",
    "*~*",
    "*_*",
    "*.*",
];


pub const CONNECTION_HEADER: &str = "Connection";


/// A `Connection` token naming an identity field, which Caddy would otherwise strip as hop-by-hop after the auth call.
pub const CONNECTION_REMOTE_PATTERN: &str = "(?i)remote[^,]*";


pub const UPGRADE_HEADER: &str = "Upgrade";


/// Any `Upgrade` value, `websocket` alone captured: replaced by the capture, every other protocol becomes empty and no tunnel opens.
pub const UPGRADE_PATTERN: &str = "(?i)^(?:[ \\t]*(websocket)[ \\t]*|.*)$";


pub const UPGRADE_KEPT: &str = "$1";


pub const REMOTE_USER_HEADER: &str = "Remote-User";


pub const REMOTE_GROUPS_HEADER: &str = "Remote-Groups";


pub const FORWARDED_METHOD_HEADER: &str = "X-Forwarded-Method";


pub const FORWARDED_URI_HEADER: &str = "X-Forwarded-Uri";


pub const FORWARDED_HOST_HEADER: &str = "X-Forwarded-Host";


/// The host without a port, as the auth service decides on it.
pub const FORWARDED_HOST_VALUE: &str = "{http.request.host}";


pub const COOKIE_HEADER: &str = "Cookie";


/// Removes every `__Host-ostyr-sso` and `__Host-ostyr-sso-start` pair as `ostyr-forward-auth` counts it (a space before `=` included) and keeps the other cookies.
pub const SSO_COOKIE_PATTERN: &str = "(^|;)[ \\t]*__Host-ostyr-sso(-start)?[ \\t]*=[^;]*";


pub const HEADERS_HANDLER: &str = "headers";


pub const MAP_HANDLER: &str = "map";


/// The client address as Caddy knows it: the bare TCP peer.
pub const PEER_PLACEHOLDER: &str = "{http.request.remote.host}";


/// The placeholder the `map` handler fills with the `Forwarded` value of the auth call.
pub const AUTH_FORWARDED_PLACEHOLDER: &str = "{ostyr_forwarded}";


/// An address holding a colon is IPv6.
pub const IPV6_PATTERN: &str = "^(.*:.*)$";


/// The IPv6 form core-api accepts: quoted and bracketed.
pub const IPV6_FORWARDED: &str = "for=\"[${1}]\"";


pub const AUTH_REWRITE_METHOD: &str = "GET";


/// The 2xx status class of the `handle_response` matcher.
pub const STATUS_CLASS_SUCCESS: u16 = 2;


/// A header field that must be present with any value.
pub const ANY_VALUE: &str = "*";


pub const REMOTE_USER_PLACEHOLDER: &str = "{http.reverse_proxy.header.Remote-User}";


pub const REMOTE_GROUPS_PLACEHOLDER: &str = "{http.reverse_proxy.header.Remote-Groups}";


pub const VARS_HANDLER: &str = "vars";


pub const UNPROTECTED_HOST: &str = "unprotected route on a protected host";


pub const NO_FORWARD_AUTH_SECTION: &str = "forward_auth route without a forward_auth section";


pub const RESERVED_EXCHANGE_PATH: &str = "path reserved for the single sign-on exchange";


pub const BAD_FORWARD_AUTH: &str = "invalid forward_auth";


pub const FORWARD_AUTH_KEY: &str = "forward_auth";


pub const HOSTS_KEY: &str = "hosts";


/// The most names `refused_hosts` of the settings may hold.
pub const MAX_REFUSED_HOSTS: usize = 16;


/// A route naming a host the settings keep for something else, such as the platform's own name.
pub const RESERVED_HOST: &str = "reserved host";


pub const REFUSED_HOSTS_STATE_KEY: &str = "waf.refused_hosts";


/// The most names `open_hosts` of the settings may hold, one per route.
pub const MAX_OPEN_HOSTS: usize = MAX_ROUTES;


/// A route without `forward_auth: true` whose hosts the settings do not all name as open.
pub const SITE_WITHOUT_SIGN_IN: &str = "site without sign-in";


/// A route with `large_transfers: true` in a file whose settings hold no `open_hosts`, such as the platform's own firewall.
pub const LARGE_NOT_ALLOWED: &str = "large transfers not allowed here";


pub const OPEN_HOSTS_STATE_KEY: &str = "waf.open_hosts";


/// The state of an absent `open_hosts`: no host name holds a space, so it never reads as a list.
pub const OPEN_HOSTS_NOT_SET: &str = "not set";
