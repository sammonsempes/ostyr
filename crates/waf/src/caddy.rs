use serde::Serialize;
use std::collections::BTreeMap;


#[derive(Debug, Serialize)]
pub struct CaddyConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub admin: Option<Admin>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub logging: Option<Logging>,
    pub apps: Apps,
}


#[derive(Debug, Serialize)]
pub struct Logging {
    pub logs: Logs,
}


#[derive(Debug, Serialize)]
pub struct Logs {
    pub default: DefaultLog,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ostyr_access: Option<AccessLog>,
}


/// The default logger (stderr), told to leave the access lines to the access logger, with the access logger's filter encoder.
#[derive(Debug, Serialize)]
pub struct DefaultLog {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub exclude: Vec<&'static str>,
    pub encoder: LogEncoder,
}


/// The access logger: one rolled file, a filtered JSON encoder, only the access logger's own lines.
#[derive(Debug, Serialize)]
pub struct AccessLog {
    pub writer: LogWriter,
    pub encoder: LogEncoder,
    pub level: &'static str,
    pub include: Vec<&'static str>,
}


#[derive(Debug, Serialize)]
pub struct LogWriter {
    pub output: &'static str,
    pub filename: &'static str,
    pub roll_size_mb: u32,
    pub roll_keep: u32,
    pub roll_keep_days: u32,
    pub roll_gzip: bool,
    pub mode: &'static str,
}


#[derive(Debug, Serialize)]
pub struct LogEncoder {
    pub format: &'static str,
    pub wrap: WrappedEncoder,
    pub fields: BTreeMap<&'static str, FieldFilter>,
}


#[derive(Debug, Serialize)]
pub struct WrappedEncoder {
    pub format: &'static str,
}


#[derive(Debug, Serialize)]
pub struct FieldFilter {
    pub filter: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub regexp: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<&'static str>,
}


/// The per-server logging: every request, whatever its host, goes to the named logger.
#[derive(Debug, Serialize)]
pub struct ServerLogs {
    pub default_logger_name: &'static str,
}


#[derive(Debug, Serialize)]
pub struct Admin {
    pub listen: String,
    #[serde(rename = "@id", skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub config: AdminConfig,
}


#[derive(Debug, Serialize)]
pub struct AdminConfig {
    pub persist: bool,
}


/// The bouncer's app: fail closed when the local API or AppSec is down (`appsec_fail_open` false), no hard fail at load (`enable_hard_fails` false).
#[derive(Debug, Serialize)]
pub struct CrowdsecApp {
    pub api_url: &'static str,
    pub api_key: &'static str,
    pub appsec_url: &'static str,
    pub enable_hard_fails: bool,
    pub appsec_fail_open: bool,
    pub appsec_max_body_bytes: u64,
    pub appsec_timeout: &'static str,
}


#[derive(Debug, Serialize)]
pub struct Apps {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub crowdsec: Option<CrowdsecApp>,
    pub http: Http,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls: Option<TlsApp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pki: Option<PkiApp>,
}


#[derive(Debug, Serialize)]
pub struct PkiApp {
    pub certificate_authorities: Authorities,
}


#[derive(Debug, Serialize)]
pub struct Authorities {
    pub local: LocalAuthority,
}


#[derive(Debug, Serialize)]
pub struct LocalAuthority {
    pub install_trust: bool,
}


/// `disable_ocsp_stapling` keeps Caddy from calling the addresses written in a certificate file when it loads it; its hourly check obeys the policy's.
#[derive(Debug, Serialize)]
pub struct TlsApp {
    pub automation: Automation,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certificates: Option<Certificates>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disable_ocsp_stapling: Option<bool>,
}


/// The front certificate loaded inline; the key is a placeholder everywhere but in the staged file.
#[derive(Debug, Serialize)]
pub struct Certificates {
    pub load_pem: Vec<LoadPem>,
}


#[derive(Debug, Serialize)]
pub struct LoadPem {
    pub certificate: String,
    pub key: &'static str,
}


#[derive(Debug, Serialize)]
pub struct Automation {
    pub policies: Vec<Policy>,
}


/// Without subjects a policy covers every name; the one of a certificate file only stops the hourly OCSP check.
#[derive(Debug, Serialize)]
pub struct Policy {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub subjects: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub issuers: Vec<IssuerConfig>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disable_ocsp_stapling: Option<bool>,
}


#[derive(Debug, Serialize)]
pub struct IssuerConfig {
    pub module: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ca: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub trusted_roots_pem_files: Vec<String>,
}


#[derive(Debug, Serialize)]
pub struct Http {
    pub servers: BTreeMap<String, Server>,
}


#[derive(Debug, Serialize)]
pub struct Server {
    pub listen: Vec<String>,
    pub protocols: Vec<&'static str>,
    pub read_header_timeout: &'static str,
    pub read_timeout: &'static str,
    pub write_timeout: &'static str,
    #[serde(flatten)]
    pub idle_bounds: Option<IdleBounds>,
    pub idle_timeout: &'static str,
    pub max_header_bytes: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub logs: Option<ServerLogs>,
    pub automatic_https: AutomaticHttps,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub tls_connection_policies: Vec<ConnectionPolicy>,
    pub routes: Vec<CaddyRoute>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub errors: Option<ErrorRoutes>,
}


/// The bounds of every route of a server that has none of its own; they only matter when `read_timeout` and `write_timeout` are longer.
#[derive(Debug, Serialize)]
pub struct IdleBounds {
    pub read_idle_timeout: &'static str,
    pub read_min_rate: u64,
    pub write_idle_timeout: &'static str,
    pub write_min_rate: u64,
}


/// What a server answers when one of its handlers fails; without it Caddy's own status, a 502 or a 504.
#[derive(Debug, Serialize)]
pub struct ErrorRoutes {
    pub routes: Vec<CaddyRoute>,
}


#[derive(Debug, Serialize)]
pub struct AutomaticHttps {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disable: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disable_certificates: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disable_redirects: Option<bool>,
}


#[derive(Debug, Serialize)]
pub struct ConnectionPolicy {
    pub protocol_min: &'static str,
}


#[derive(Debug, Serialize)]
pub struct CaddyRoute {
    #[serde(rename = "match", skip_serializing_if = "Vec::is_empty")]
    pub matchers: Vec<Matcher>,
    pub handle: Vec<Handle>,
}


#[derive(Debug, Serialize)]
#[serde(untagged)]
pub enum Handle {
    Guard(GuardHandler),
    Proxy(Box<Handler>),
    Answer(StaticResponse),
    Edit(HeadersHandler),
    Resolve(MapHandler),
    Auth(Box<AuthHandler>),
    Judge(Box<AppsecProxy>),
    Bound(TimeoutsHandler),
    Limit(RequestBodyHandler),
}


/// Caddy's `timeouts` handler: the idle bounds of one route, in nanoseconds, and the rate its sender must keep.
#[derive(Debug, Serialize)]
pub struct TimeoutsHandler {
    pub handler: &'static str,
    pub read_timeout: u64,
    pub read_min_rate: u64,
    pub write_timeout: u64,
}


/// Caddy's `request_body` handler: a longer body is answered 413.
#[derive(Debug, Serialize)]
pub struct RequestBodyHandler {
    pub handler: &'static str,
    pub max_size: u64,
}


/// The `reverse_proxy` to CrowdSec's AppSec: it waits for a connection, and `handle_response` decides what the bouncer hears.
#[derive(Debug, Serialize)]
pub struct AppsecProxy {
    pub handler: &'static str,
    pub upstreams: Vec<Upstream>,
    pub trusted_proxies: Vec<&'static str>,
    pub load_balancing: LoadBalancing,
    pub transport: PlainTransport,
    pub handle_response: Vec<ReplyRule>,
}


/// How long and how often a request looks for a connection; `retry_match` names the requests also tried again after a failed answer.
#[derive(Debug, Serialize)]
pub struct LoadBalancing {
    pub try_duration: &'static str,
    pub try_interval: &'static str,
    pub retry_match: Vec<MethodMatch>,
}


#[derive(Debug, Serialize)]
pub struct MethodMatch {
    pub method: Vec<&'static str>,
}


/// The HTTP transport to AppSec, without TLS: both ends are on this host.
#[derive(Debug, Serialize)]
pub struct PlainTransport {
    pub protocol: &'static str,
    pub dial_timeout: &'static str,
    pub response_header_timeout: &'static str,
    pub keep_alive: KeepAlive,
}


#[derive(Debug, Serialize)]
pub struct KeepAlive {
    pub enabled: bool,
}


/// The routes run on a reply of these statuses, or on every reply left when `matcher` is absent.
#[derive(Debug, Serialize)]
pub struct ReplyRule {
    #[serde(rename = "match", skip_serializing_if = "Option::is_none")]
    pub matcher: Option<StatusMatch>,
    pub routes: Vec<CaddyRoute>,
}


#[derive(Debug, Serialize)]
pub struct StatusMatch {
    pub status_code: Vec<u16>,
}


/// A standalone `headers` handler: it edits the request before the next handler runs.
#[derive(Debug, Serialize)]
pub struct HeadersHandler {
    pub handler: &'static str,
    pub request: RequestHeaders,
}


/// Caddy's `map` handler: sets one placeholder from the first matching regexp, else from the default.
#[derive(Debug, Serialize)]
pub struct MapHandler {
    pub handler: &'static str,
    pub source: &'static str,
    pub destinations: Vec<&'static str>,
    pub mappings: Vec<Mapping>,
    pub defaults: Vec<&'static str>,
}


#[derive(Debug, Serialize)]
pub struct Mapping {
    pub input_regexp: &'static str,
    pub outputs: Vec<&'static str>,
}


/// The `reverse_proxy` to the forward-auth service: rewritten, TLS pinned, and its 2xx replies decide whether the request goes on.
#[derive(Debug, Serialize)]
pub struct AuthHandler {
    pub handler: &'static str,
    pub upstreams: Vec<Upstream>,
    pub health_checks: HealthChecks,
    pub headers: Headers,
    pub rewrite: Rewrite,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub handle_response: Vec<ResponseHandler>,
    pub transport: Transport,
}


#[derive(Debug, Serialize)]
pub struct Rewrite {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub method: Option<&'static str>,
    pub uri: String,
}


/// What to do with the auth reply when it matches: run the routes, then the request goes on.
#[derive(Debug, Serialize)]
pub struct ResponseHandler {
    #[serde(rename = "match")]
    pub matcher: ResponseMatch,
    pub routes: Vec<ResponseRoute>,
}


#[derive(Debug, Serialize)]
pub struct ResponseMatch {
    pub status_code: Vec<u16>,
    pub headers: BTreeMap<String, Vec<String>>,
}


#[derive(Debug, Serialize)]
pub struct ResponseRoute {
    #[serde(rename = "match", skip_serializing_if = "Vec::is_empty")]
    pub matchers: Vec<NotEmpty>,
    pub handle: Vec<ResponseStep>,
}


/// A matcher that holds when the placeholder is not empty.
#[derive(Debug, Serialize)]
pub struct NotEmpty {
    pub not: Vec<VarsMatcher>,
}


#[derive(Debug, Serialize)]
pub struct VarsMatcher {
    pub vars: BTreeMap<String, Vec<String>>,
}


#[derive(Debug, Serialize)]
#[serde(untagged)]
pub enum ResponseStep {
    Vars(GuardHandler),
    Edit(HeadersHandler),
}


#[derive(Debug, Serialize)]
pub struct GuardHandler {
    pub handler: &'static str,
}


#[derive(Debug, Serialize)]
pub struct StaticResponse {
    pub handler: &'static str,
    pub status_code: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub headers: Option<BTreeMap<String, Vec<String>>>,
}


#[derive(Debug, Serialize)]
pub struct Matcher {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub host: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub path: Vec<String>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub header: BTreeMap<String, Vec<String>>,
}


#[derive(Debug, Serialize)]
pub struct Handler {
    pub handler: &'static str,
    pub upstreams: Vec<Upstream>,
    pub health_checks: HealthChecks,
    pub headers: Headers,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transport: Option<Transport>,
}


/// The HTTP transport to the backend with TLS verified against the pinned pool: there is no `insecure_skip_verify` field.
#[derive(Debug, Serialize)]
pub struct Transport {
    pub protocol: &'static str,
    pub tls: TransportTls,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dial_timeout: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response_header_timeout: Option<&'static str>,
}


#[derive(Debug, Serialize)]
pub struct TransportTls {
    pub root_ca_pool: Vec<String>,
    pub server_name: String,
}


#[derive(Debug, Serialize)]
pub struct Headers {
    pub request: RequestHeaders,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response: Option<RequestHeaders>,
}


#[derive(Debug, Serialize)]
pub struct RequestHeaders {
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub set: BTreeMap<String, Vec<String>>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub delete: Vec<String>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub replace: BTreeMap<String, Vec<Replacement>>,
}


/// A regexp replacement applied to each value of a header field.
#[derive(Debug, Serialize)]
pub struct Replacement {
    pub search_regexp: &'static str,
    pub replace: &'static str,
}


#[derive(Debug, Serialize)]
pub struct Upstream {
    pub dial: String,
}


#[derive(Debug, Serialize)]
pub struct HealthChecks {
    pub active: Active,
}


#[derive(Debug, Serialize)]
pub struct Active {
    pub uri: String,
    pub interval: String,
    pub headers: BTreeMap<String, Vec<String>>,
}
