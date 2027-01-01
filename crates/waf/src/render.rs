use crate::caddy::{
    AccessLog, Active, Admin, AdminConfig, Apps, AppsecProxy, AuthHandler, Authorities, AutomaticHttps, Automation, CaddyConfig, CaddyRoute,
    Certificates, ConnectionPolicy, CrowdsecApp, DefaultLog, ErrorRoutes, FieldFilter, GuardHandler, Handle, Handler, Headers, HeadersHandler,
    HealthChecks, Http, IdleBounds, IssuerConfig, KeepAlive, LoadBalancing, LoadPem, LocalAuthority, LogEncoder, LogWriter, Logging, Logs,
    MapHandler, Mapping, Matcher, MethodMatch, NotEmpty, PkiApp, PlainTransport, Policy, Replacement, ReplyRule, RequestBodyHandler, RequestHeaders,
    ResponseHandler, ResponseMatch, ResponseRoute, ResponseStep, Rewrite, Server, ServerLogs, StaticResponse, StatusMatch, TimeoutsHandler, TlsApp,
    Transport, TransportTls, Upstream, VarsMatcher, WrappedEncoder,
};
use crate::error::WafError;
use crate::limits::{
    ACCESS_LOGGER, ACCESS_LOGGER_FULL, ACCESS_LOG_FILE, ACCESS_LOG_LEVEL, ACCESS_LOG_MODE, ACCESS_LOG_OUTPUT, ACME_MODULE, ANY_VALUE,
    API_KEY_PLACEHOLDER, APPSEC_ANSWER_TIMEOUT, APPSEC_DIAL, APPSEC_DIAL_TIMEOUT, APPSEC_GRACE, APPSEC_HANDLER, APPSEC_IDLE_TIMEOUT, APPSEC_LISTEN,
    APPSEC_MAX_BODY_BYTES, APPSEC_MAX_HEADER_BYTES, APPSEC_NEVER_RETRIED, APPSEC_NO_VERDICT, APPSEC_PEER, APPSEC_READ_TIMEOUT, APPSEC_RETRY_INTERVAL,
    APPSEC_SERVER_NAME, APPSEC_TIMEOUT, APPSEC_URL, APPSEC_VERDICTS, AUTH_DIAL_TIMEOUT, AUTH_FORWARDED_PLACEHOLDER, AUTH_HEALTH_INTERVAL,
    AUTH_HEALTH_PATH, AUTH_RESPONSE_TIMEOUT, AUTH_REWRITE_METHOD, CONNECTION_HEADER, CONNECTION_REMOTE_PATTERN, COOKIE_HEADER, COPY_RESPONSE_HANDLER,
    CROWDSEC_HANDLER, FILE_LABEL, FILTER_DELETE, FILTER_REGEXP, FORWARDED_CLIENT, FORWARDED_FOR_LEGACY, FORWARDED_HEADER, FORWARDED_HEALTH,
    FORWARDED_HOST_HEADER, FORWARDED_HOST_VALUE, FORWARDED_METHOD_HEADER, FORWARDED_URI_HEADER, FRONT_KEY_PLACEHOLDER, HEADERS_HANDLER, HSTS_HEADER,
    HTTP_PORT, IDLE_TIMEOUT, INTERNAL_MODULE, IPV6_FORWARDED, IPV6_PATTERN, LAPI_URL, LARGE_CAP, LARGE_MAX_BODY_BYTES, LARGE_READ_NANOSECONDS,
    LARGE_READ_RATE, LARGE_WRITE_NANOSECONDS, LOCATION_HEADER, LOG_ENCODER_FORMAT, LOG_WRAPPED_FORMAT, LOOP_DETECTED, MAP_HANDLER, MAX_FILE_BYTES,
    MAX_HEADER_BYTES, MAX_RENDERED_BYTES, MAX_RENDERED_UPSTREAMS, MAX_ROUTES, NOT_FOUND, OWN_APPSEC_DIAL, OWN_LAPI_URL, PEER_PLACEHOLDER,
    PORT_SERVER_PREFIX, PROTOCOL_MIN, PROXIED_HEADER, PROXIED_VALUE, QUERY_PATTERN, READ_HEADER_TIMEOUT, READ_TIMEOUT, REDIRECT_LOCATION,
    REDIRECT_SERVER_NAME, REDIRECT_STATUS, REMOTE_GROUPS_HEADER, REMOTE_GROUPS_PLACEHOLDER, REMOTE_USER_HEADER, REMOTE_USER_PLACEHOLDER,
    REQUEST_BODY_HANDLER, REQUEST_HEADERS_FIELD, REQUEST_URI_FIELD, RESPONSE_HEADERS_FIELD, ROLL_KEEP, ROLL_KEEP_DAYS, ROLL_SIZE_MB, SERVER_NAME,
    SERVER_PROTOCOLS, SPOOFED_HEADERS, SSO_COOKIE_PATTERN, SSO_EXCHANGE_PATH, STATIC_RESPONSE, STATUS_CLASS_SUCCESS, TIMEOUTS_HANDLER,
    TRANSPORT_PROTOCOL, UNREACHABLE_RATE, UPGRADE_HEADER, UPGRADE_KEPT, UPGRADE_PATTERN, VARS_HANDLER, VERIFY_PATH, WRITE_TIMEOUT,
};
use crate::model::{
    Budget, CrowdsecAddresses, CrowdsecInstance, ForwardAuth, HostRules, Issuer, Placement, RawFile, Refusal, Rendered, Route, RouteCount, Tls,
};
use crate::order::{cap_listen_ports, cap_rendered, place, route_keys};
use crate::tls::{check_covered, check_tls_in, system_now};
use crate::types::NowFn;
use crate::validate::{
    check_auth_loop, check_forward_auth_in, check_large_transfers, check_listener_loop, check_named_open, check_protection, check_reserved,
    check_secure_port, convert_route_in, effective_port, path_patterns, protected_hosts,
};
use core_config::parse::{parse_document, read_text_capped};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::Path;
use std::sync::Arc;
use tracing::warn;


pub const REVERSE_PROXY: &str = "reverse_proxy";


/// One Caddy route for one path key of a route; the empty key matches every path of the hosts.
pub fn caddy_route(route: &Route, key: &str, hsts: Option<&str>, crowdsec: bool) -> CaddyRoute {
    let paths = if key.is_empty() { Vec::new() } else { path_patterns(key) };
    CaddyRoute {
        matchers: vec![Matcher {
            host: route.hosts.clone(),
            path: paths,
            header: BTreeMap::new(),
        }],
        handle: large_handlers(route.large_transfers)
            .into_iter()
            .chain(guard_handlers(crowdsec))
            .chain(auth_handlers(route.auth.as_deref()))
            .chain([Handle::Proxy(Box::new(Handler {
                handler: REVERSE_PROXY,
                upstreams: route.backends.iter().map(|dial| Upstream { dial: dial.clone() }).collect(),
                health_checks: HealthChecks {
                    active: Active {
                        uri: route.health_path.clone(),
                        interval: format!("{}s", route.interval_seconds),
                        headers: BTreeMap::from([(FORWARDED_HEADER.to_string(), vec![FORWARDED_HEALTH.to_string()])]),
                    },
                },
                headers: Headers {
                    request: RequestHeaders {
                        set: BTreeMap::from([
                            (PROXIED_HEADER.to_string(), vec![PROXIED_VALUE.to_string()]),
                            (FORWARDED_HEADER.to_string(), vec![FORWARDED_CLIENT.to_string()]),
                        ]),
                        delete: vec![FORWARDED_FOR_LEGACY.to_string()],
                        replace: cookie_strip(route.auth.is_some()),
                    },
                    response: hsts.map(|value| RequestHeaders {
                        set: BTreeMap::from([(HSTS_HEADER.to_string(), vec![value.to_string()])]),
                        delete: Vec::new(),
                        replace: BTreeMap::new(),
                    }),
                },
                transport: route.upstream_tls.as_ref().map(|backend| Transport {
                    protocol: TRANSPORT_PROTOCOL,
                    tls: TransportTls {
                        root_ca_pool: backend.root_ca_pool.clone(),
                        server_name: backend.server_name.clone(),
                    },
                    dial_timeout: None,
                    response_header_timeout: None,
                }),
            }))])
            .collect(),
    }
}


/// The first handlers of a `large_transfers` route, before AppSec reads the body: its own idle bounds, then the largest body; none on another route.
pub fn large_handlers(large_transfers: bool) -> Vec<Handle> {
    if large_transfers {
        vec![
            Handle::Bound(TimeoutsHandler {
                handler: TIMEOUTS_HANDLER,
                read_timeout: LARGE_READ_NANOSECONDS,
                read_min_rate: LARGE_READ_RATE,
                write_timeout: LARGE_WRITE_NANOSECONDS,
            }),
            Handle::Limit(RequestBodyHandler {
                handler: REQUEST_BODY_HANDLER,
                max_size: LARGE_MAX_BODY_BYTES,
            }),
        ]
    } else {
        Vec::new()
    }
}


/// The server with the total cap of long transfers; the bounds it had come back as idle bounds at a rate nobody reaches, for every route without its own.
pub fn large_server(server: Server) -> Server {
    Server {
        read_timeout: LARGE_CAP,
        write_timeout: LARGE_CAP,
        idle_bounds: Some(IdleBounds {
            read_idle_timeout: READ_TIMEOUT,
            read_min_rate: UNREACHABLE_RATE,
            write_idle_timeout: WRITE_TIMEOUT,
            write_min_rate: UNREACHABLE_RATE,
        }),
        ..server
    }
}


/// The upstream request loses the session cookie of a protected host and keeps every other cookie.
pub fn cookie_strip(protected: bool) -> BTreeMap<String, Vec<Replacement>> {
    if protected {
        BTreeMap::from([(
            COOKIE_HEADER.to_string(),
            vec![Replacement {
                search_regexp: SSO_COOKIE_PATTERN,
                replace: "",
            }],
        )])
    } else {
        BTreeMap::new()
    }
}


/// The `Forwarded` value of the auth calls: `for=<ipv4>`, or `for="[<ipv6>]"` for a peer holding a colon.
pub fn forwarded_map() -> Handle {
    Handle::Resolve(MapHandler {
        handler: MAP_HANDLER,
        source: PEER_PLACEHOLDER,
        destinations: vec![AUTH_FORWARDED_PLACEHOLDER],
        mappings: vec![Mapping {
            input_regexp: IPV6_PATTERN,
            outputs: vec![IPV6_FORWARDED],
        }],
        defaults: vec![FORWARDED_CLIENT],
    })
}


/// Before the auth call: deletes every client field that could pose as its decision, cleans `Connection` and keeps no `Upgrade` but `websocket`.
pub fn spoof_guard() -> Handle {
    Handle::Edit(HeadersHandler {
        handler: HEADERS_HANDLER,
        request: RequestHeaders {
            set: BTreeMap::new(),
            delete: SPOOFED_HEADERS.iter().map(|name| (*name).to_string()).collect(),
            replace: BTreeMap::from([
                (
                    CONNECTION_HEADER.to_string(),
                    vec![Replacement {
                        search_regexp: CONNECTION_REMOTE_PATTERN,
                        replace: "",
                    }],
                ),
                (
                    UPGRADE_HEADER.to_string(),
                    vec![Replacement {
                        search_regexp: UPGRADE_PATTERN,
                        replace: UPGRADE_KEPT,
                    }],
                ),
            ]),
        },
    })
}


/// The `headers` route of a reply step: `delete` then `set`, as Caddy's own `forward_auth` expansion does.
pub fn copy_step(field: &'static str, placeholder: &'static str) -> Vec<ResponseRoute> {
    let edit = |request: RequestHeaders| {
        ResponseStep::Edit(HeadersHandler {
            handler: HEADERS_HANDLER,
            request,
        })
    };
    vec![
        ResponseRoute {
            matchers: Vec::new(),
            handle: vec![edit(RequestHeaders {
                set: BTreeMap::new(),
                delete: vec![field.to_string()],
                replace: BTreeMap::new(),
            })],
        },
        ResponseRoute {
            matchers: vec![NotEmpty {
                not: vec![VarsMatcher {
                    vars: BTreeMap::from([(placeholder.to_string(), vec![String::new()])]),
                }],
            }],
            handle: vec![edit(RequestHeaders {
                set: BTreeMap::from([(field.to_string(), vec![placeholder.to_string()])]),
                delete: Vec::new(),
                replace: BTreeMap::new(),
            })],
        },
    ]
}


/// A 2xx reply that names `Remote-User` lets the request go on with the identity copied; every other reply goes back to the client as it is.
pub fn verify_response() -> ResponseHandler {
    ResponseHandler {
        matcher: ResponseMatch {
            status_code: vec![STATUS_CLASS_SUCCESS],
            headers: BTreeMap::from([(REMOTE_USER_HEADER.to_string(), vec![ANY_VALUE.to_string()])]),
        },
        routes: [ResponseRoute {
            matchers: Vec::new(),
            handle: vec![ResponseStep::Vars(GuardHandler { handler: VARS_HANDLER })],
        }]
        .into_iter()
        .chain(copy_step(REMOTE_GROUPS_HEADER, REMOTE_GROUPS_PLACEHOLDER))
        .chain(copy_step(REMOTE_USER_HEADER, REMOTE_USER_PLACEHOLDER))
        .collect(),
    }
}


/// The `reverse_proxy` to the forward-auth service over its pinned TLS, with its own health check and bounded dial and reply waits.
pub fn auth_handler(auth: &ForwardAuth, verify: bool) -> AuthHandler {
    let mut set = BTreeMap::from([
        (PROXIED_HEADER.to_string(), vec![PROXIED_VALUE.to_string()]),
        (FORWARDED_HEADER.to_string(), vec![AUTH_FORWARDED_PLACEHOLDER.to_string()]),
        (FORWARDED_HOST_HEADER.to_string(), vec![FORWARDED_HOST_VALUE.to_string()]),
    ]);
    if verify {
        set.insert(FORWARDED_METHOD_HEADER.to_string(), vec!["{http.request.method}".to_string()]);
        set.insert(FORWARDED_URI_HEADER.to_string(), vec!["{http.request.uri}".to_string()]);
    }
    AuthHandler {
        handler: REVERSE_PROXY,
        upstreams: vec![Upstream { dial: auth.backend.clone() }],
        health_checks: HealthChecks {
            active: Active {
                uri: AUTH_HEALTH_PATH.to_string(),
                interval: AUTH_HEALTH_INTERVAL.to_string(),
                headers: BTreeMap::from([(FORWARDED_HEADER.to_string(), vec![FORWARDED_HEALTH.to_string()])]),
            },
        },
        headers: Headers {
            request: RequestHeaders {
                set,
                delete: vec![FORWARDED_FOR_LEGACY.to_string()],
                replace: BTreeMap::new(),
            },
            response: None,
        },
        rewrite: if verify {
            Rewrite {
                method: Some(AUTH_REWRITE_METHOD),
                uri: VERIFY_PATH.to_string(),
            }
        } else {
            Rewrite {
                method: None,
                uri: format!("{SSO_EXCHANGE_PATH}?{{http.request.uri.query}}"),
            }
        },
        handle_response: if verify { vec![verify_response()] } else { Vec::new() },
        transport: Transport {
            protocol: TRANSPORT_PROTOCOL,
            tls: TransportTls {
                root_ca_pool: auth.tls.root_ca_pool.clone(),
                server_name: auth.tls.server_name.clone(),
            },
            dial_timeout: Some(AUTH_DIAL_TIMEOUT),
            response_header_timeout: Some(AUTH_RESPONSE_TIMEOUT),
        },
    }
}


/// Between the guards and the upstream proxy of a protected route: the address map, the spoofed fields deleted, then the auth call.
pub fn auth_handlers(auth: Option<&ForwardAuth>) -> Vec<Handle> {
    auth.map_or_else(Vec::new, |service| {
        vec![forwarded_map(), spoof_guard(), Handle::Auth(Box::new(auth_handler(service, true)))]
    })
}


/// The reserved exchange route of a server: its protected hosts, exactly the path, the guards, then the auth service with the query only.
pub fn exchange_route(hosts: &BTreeSet<String>, auth: &ForwardAuth, crowdsec: bool) -> CaddyRoute {
    CaddyRoute {
        matchers: vec![Matcher {
            host: hosts.iter().cloned().collect(),
            path: vec![SSO_EXCHANGE_PATH.to_string()],
            header: BTreeMap::new(),
        }],
        handle: guard_handlers(crowdsec)
            .into_iter()
            .chain([forwarded_map(), spoof_guard(), Handle::Auth(Box::new(auth_handler(auth, false)))])
            .collect(),
    }
}


/// The exchange route of a server holding protected routes, none otherwise.
pub fn exchange_for(routes: &[&Route], crowdsec: bool) -> Option<CaddyRoute> {
    let hosts: BTreeSet<String> = routes
        .iter()
        .filter(|route| route.auth.is_some())
        .flat_map(|route| route.hosts.iter().cloned())
        .collect();
    routes
        .iter()
        .find_map(|route| route.auth.as_deref())
        .map(|auth| exchange_route(&hosts, auth, crowdsec))
}


/// The bouncer then AppSec, in front of `reverse_proxy` on proxied routes only; none when CrowdSec is off.
pub fn guard_handlers(crowdsec: bool) -> Vec<Handle> {
    if crowdsec {
        vec![
            Handle::Guard(GuardHandler { handler: CROWDSEC_HANDLER }),
            Handle::Guard(GuardHandler { handler: APPSEC_HANDLER }),
        ]
    } else {
        Vec::new()
    }
}


/// The one place an instance becomes addresses: both move together.
pub fn crowdsec_addresses(instance: CrowdsecInstance) -> CrowdsecAddresses {
    match instance {
        CrowdsecInstance::Platform => CrowdsecAddresses {
            lapi_url: LAPI_URL,
            appsec_dial: APPSEC_DIAL,
        },
        CrowdsecInstance::Own => CrowdsecAddresses {
            lapi_url: OWN_LAPI_URL,
            appsec_dial: OWN_APPSEC_DIAL,
        },
    }
}


/// The bouncer app: URLs from consts, the key left to Caddy's replacer, and fail closed (500) when the `appsec` server brings no verdict.
pub fn crowdsec_app(instance: CrowdsecInstance) -> CrowdsecApp {
    CrowdsecApp {
        api_url: crowdsec_addresses(instance).lapi_url,
        api_key: API_KEY_PLACEHOLDER,
        appsec_url: APPSEC_URL,
        enable_hard_fails: false,
        appsec_fail_open: false,
        appsec_max_body_bytes: APPSEC_MAX_BODY_BYTES,
        appsec_timeout: APPSEC_TIMEOUT,
    }
}


/// One matcher-less route that refuses: the bouncer lets a request through on every status but 401, 403 and 500.
pub fn no_verdict_route() -> CaddyRoute {
    CaddyRoute {
        matchers: Vec::new(),
        handle: vec![Handle::Answer(StaticResponse {
            handler: STATIC_RESPONSE,
            status_code: APPSEC_NO_VERDICT,
            headers: None,
        })],
    }
}


/// The proxy to AppSec: tries to connect for `APPSEC_GRACE`, sends a request once, and passes on nothing but a verdict.
pub fn appsec_proxy(instance: CrowdsecInstance) -> AppsecProxy {
    AppsecProxy {
        handler: REVERSE_PROXY,
        upstreams: vec![Upstream {
            dial: crowdsec_addresses(instance).appsec_dial.to_string(),
        }],
        trusted_proxies: vec![APPSEC_PEER],
        load_balancing: LoadBalancing {
            try_duration: APPSEC_GRACE,
            try_interval: APPSEC_RETRY_INTERVAL,
            retry_match: vec![MethodMatch {
                method: vec![APPSEC_NEVER_RETRIED],
            }],
        },
        transport: PlainTransport {
            protocol: TRANSPORT_PROTOCOL,
            dial_timeout: APPSEC_DIAL_TIMEOUT,
            response_header_timeout: APPSEC_ANSWER_TIMEOUT,
            keep_alive: KeepAlive { enabled: false },
        },
        handle_response: vec![
            ReplyRule {
                matcher: Some(StatusMatch {
                    status_code: APPSEC_VERDICTS.to_vec(),
                }),
                routes: vec![CaddyRoute {
                    matchers: Vec::new(),
                    handle: vec![Handle::Guard(GuardHandler {
                        handler: COPY_RESPONSE_HANDLER,
                    })],
                }],
            },
            ReplyRule {
                matcher: None,
                routes: vec![no_verdict_route()],
            },
        ],
    }
}


/// The loopback server between the bouncer and AppSec: a request waits there for a CrowdSec that restarts, and every failure is a refusal.
pub fn appsec_server(instance: CrowdsecInstance) -> Server {
    Server {
        listen: vec![APPSEC_LISTEN.to_string()],
        protocols: SERVER_PROTOCOLS.to_vec(),
        read_header_timeout: READ_HEADER_TIMEOUT,
        read_timeout: APPSEC_READ_TIMEOUT,
        write_timeout: WRITE_TIMEOUT,
        idle_bounds: None,
        idle_timeout: APPSEC_IDLE_TIMEOUT,
        max_header_bytes: APPSEC_MAX_HEADER_BYTES,
        logs: None,
        automatic_https: AutomaticHttps {
            disable: Some(true),
            disable_certificates: None,
            disable_redirects: None,
        },
        tls_connection_policies: Vec::new(),
        routes: vec![CaddyRoute {
            matchers: Vec::new(),
            handle: vec![Handle::Judge(Box::new(appsec_proxy(instance)))],
        }],
        errors: Some(ErrorRoutes {
            routes: vec![no_verdict_route()],
        }),
    }
}


/// The filter encoder of both loggers: whole header maps and the query string are cut, so the two can never diverge.
pub fn filter_encoder() -> LogEncoder {
    let deleted = || FieldFilter {
        filter: FILTER_DELETE,
        regexp: None,
        value: None,
    };
    LogEncoder {
        format: LOG_ENCODER_FORMAT,
        wrap: WrappedEncoder { format: LOG_WRAPPED_FORMAT },
        fields: BTreeMap::from([
            (REQUEST_HEADERS_FIELD, deleted()),
            (RESPONSE_HEADERS_FIELD, deleted()),
            (
                REQUEST_URI_FIELD,
                FieldFilter {
                    filter: FILTER_REGEXP,
                    regexp: Some(QUERY_PATTERN),
                    value: Some(""),
                },
            ),
        ]),
    }
}


/// The logging block: the filtered default logger always, plus CrowdSec's `crowdsecurity/caddy` access log (one rolled file) when it is on.
pub fn logging_block(crowdsec: bool) -> Logging {
    Logging {
        logs: Logs {
            default: DefaultLog {
                exclude: if crowdsec { vec![ACCESS_LOGGER_FULL] } else { Vec::new() },
                encoder: filter_encoder(),
            },
            ostyr_access: crowdsec.then(access_log),
        },
    }
}


/// The access logger of the CrowdSec acquisition.
pub fn access_log() -> AccessLog {
    AccessLog {
        writer: LogWriter {
            output: ACCESS_LOG_OUTPUT,
            filename: ACCESS_LOG_FILE,
            roll_size_mb: ROLL_SIZE_MB,
            roll_keep: ROLL_KEEP,
            roll_keep_days: ROLL_KEEP_DAYS,
            roll_gzip: false,
            mode: ACCESS_LOG_MODE,
        },
        encoder: filter_encoder(),
        level: ACCESS_LOG_LEVEL,
        include: vec![ACCESS_LOGGER_FULL],
    }
}


/// The admin endpoint on the Unix socket, never persisted to disk by Caddy.
pub fn admin_section(socket_address: String, id: Option<String>) -> Admin {
    Admin {
        listen: socket_address,
        id,
        config: AdminConfig { persist: false },
    }
}


/// The first route: a request already proxied once by this server answers 508 with no body, so no loop can run.
pub fn loop_route() -> CaddyRoute {
    CaddyRoute {
        matchers: vec![Matcher {
            host: Vec::new(),
            path: Vec::new(),
            header: BTreeMap::from([(PROXIED_HEADER.to_string(), vec![PROXIED_VALUE.to_string()])]),
        }],
        handle: vec![Handle::Answer(StaticResponse {
            handler: STATIC_RESPONSE,
            status_code: LOOP_DETECTED,
            headers: None,
        })],
    }
}


/// The second route, on every request: no `Upgrade` but `websocket` reaches the guards or an upstream, so no other protocol opens a tunnel.
pub fn upgrade_route() -> CaddyRoute {
    CaddyRoute {
        matchers: Vec::new(),
        handle: vec![Handle::Edit(HeadersHandler {
            handler: HEADERS_HANDLER,
            request: RequestHeaders {
                set: BTreeMap::new(),
                delete: Vec::new(),
                replace: BTreeMap::from([(
                    UPGRADE_HEADER.to_string(),
                    vec![Replacement {
                        search_regexp: UPGRADE_PATTERN,
                        replace: UPGRADE_KEPT,
                    }],
                )]),
            },
        })],
    }
}


/// The final route: whatever no route matched gets an explicit 404.
pub fn not_found_route() -> CaddyRoute {
    CaddyRoute {
        matchers: Vec::new(),
        handle: vec![Handle::Answer(StaticResponse {
            handler: STATIC_RESPONSE,
            status_code: NOT_FOUND,
            headers: None,
        })],
    }
}


/// The ACME or internal issuer of the single automation policy; the file issuer names none and gives its certificate PEM instead.
pub fn issuer_config(issuer: &Issuer) -> Result<IssuerConfig, &str> {
    match issuer {
        Issuer::Acme { directory, email, ca_root } => Ok(IssuerConfig {
            module: ACME_MODULE,
            ca: Some(directory.clone()),
            email: Some(email.clone()),
            trusted_roots_pem_files: ca_root.iter().map(|root| root.name.clone()).collect(),
        }),
        Issuer::Internal => Ok(IssuerConfig {
            module: INTERNAL_MODULE,
            ca: None,
            email: None,
            trusted_roots_pem_files: Vec::new(),
        }),
        Issuer::File { certificate, .. } => Err(certificate),
    }
}


/// The `tls` app: one policy whose subjects are exactly the hosts of the accepted routes, so no other name can trigger issuance; the file issuer only turns OCSP off.
pub fn tls_app(tls: &Tls, routes: &[Route]) -> TlsApp {
    let subjects: BTreeSet<String> = routes.iter().flat_map(|route| route.hosts.iter().cloned()).collect();
    match issuer_config(&tls.issuer) {
        Ok(issuer) => TlsApp {
            automation: Automation {
                policies: if subjects.is_empty() {
                    Vec::new()
                } else {
                    vec![Policy {
                        subjects: subjects.into_iter().collect(),
                        issuers: vec![issuer],
                        disable_ocsp_stapling: None,
                    }]
                },
            },
            certificates: None,
            disable_ocsp_stapling: None,
        },
        Err(certificate) => TlsApp {
            automation: Automation {
                policies: vec![Policy {
                    subjects: Vec::new(),
                    issuers: Vec::new(),
                    disable_ocsp_stapling: Some(true),
                }],
            },
            certificates: Some(Certificates {
                load_pem: vec![LoadPem {
                    certificate: certificate.to_owned(),
                    key: FRONT_KEY_PLACEHOLDER,
                }],
            }),
            disable_ocsp_stapling: Some(true),
        },
    }
}


/// Caddy's `local` CA installs its root into the host trust store by default; the entry point's storage must never be able to mint trusted roots.
pub fn no_trust_install() -> PkiApp {
    PkiApp {
        certificate_authorities: Authorities {
            local: LocalAuthority { install_trust: false },
        },
    }
}


/// The server of one listen port: the loop route, the upgrade route, then the routes with longer path keys first and ties in file order, then the 404.
pub fn server_for(port: Option<u16>, routes: &[&Route], tls: Option<&Tls>, crowdsec: bool) -> Server {
    let hsts = tls.and_then(|value| value.hsts.as_deref());
    let secured = tls.is_some();
    let loaded = tls.is_some_and(|value| matches!(value.issuer, Issuer::File { .. }));
    let mut entries: Vec<(&Route, &str)> = routes
        .iter()
        .flat_map(|route| route_keys(route).into_iter().map(move |key| (*route, key)))
        .collect();
    entries.sort_by_key(|(_, key)| Reverse(key.len()));
    let mut ordered: Vec<CaddyRoute> = vec![loop_route(), upgrade_route()];
    ordered.extend(exchange_for(routes, crowdsec));
    ordered.extend(entries.into_iter().map(|(route, key)| caddy_route(route, key, hsts, crowdsec)));
    ordered.push(not_found_route());
    let server = Server {
        listen: vec![format!(":{}", effective_port(port, secured))],
        protocols: SERVER_PROTOCOLS.to_vec(),
        read_header_timeout: READ_HEADER_TIMEOUT,
        read_timeout: READ_TIMEOUT,
        write_timeout: WRITE_TIMEOUT,
        idle_bounds: None,
        idle_timeout: IDLE_TIMEOUT,
        max_header_bytes: MAX_HEADER_BYTES,
        logs: crowdsec.then_some(ServerLogs {
            default_logger_name: ACCESS_LOGGER,
        }),
        automatic_https: AutomaticHttps {
            disable: (!secured).then_some(true),
            disable_certificates: loaded.then_some(true),
            disable_redirects: secured.then_some(true),
        },
        tls_connection_policies: if secured {
            vec![ConnectionPolicy { protocol_min: PROTOCOL_MIN }]
        } else {
            Vec::new()
        },
        routes: ordered,
        errors: None,
    };
    if routes.iter().any(|route| route.large_transfers) {
        large_server(server)
    } else {
        server
    }
}


/// The plain HTTP server of a `tls:` file: one route, a 308 to the same host and URI over https, bounded like every other server.
pub fn redirect_server(crowdsec: bool) -> Server {
    Server {
        routes: vec![CaddyRoute {
            matchers: Vec::new(),
            handle: vec![Handle::Answer(StaticResponse {
                handler: STATIC_RESPONSE,
                status_code: REDIRECT_STATUS,
                headers: Some(BTreeMap::from([(LOCATION_HEADER.to_string(), vec![REDIRECT_LOCATION.to_string()])])),
            })],
        }],
        ..server_for(Some(HTTP_PORT), &[], None, crowdsec)
    }
}


/// `main` for the default port, one name per other port.
pub fn server_name(port: Option<u16>) -> String {
    port.map_or_else(|| SERVER_NAME.to_string(), |number| format!("{PORT_SERVER_PREFIX}{number}"))
}


/// One server per listen port, the default one always there, and the `appsec` one with CrowdSec; `routes` only feed the tls subjects.
pub fn config_from_groups(
    groups: &BTreeMap<Option<u16>, Vec<&Route>>,
    routes: &[Route],
    tls: Option<&Tls>,
    crowdsec: Option<CrowdsecInstance>,
) -> CaddyConfig {
    let guarded = crowdsec.is_some();
    let servers = groups
        .iter()
        .map(|(port, members)| (server_name(*port), server_for(*port, members, tls, guarded)))
        .chain(tls.map(|_| (REDIRECT_SERVER_NAME.to_string(), redirect_server(guarded))))
        .chain(crowdsec.map(|instance| (APPSEC_SERVER_NAME.to_string(), appsec_server(instance))))
        .collect();
    CaddyConfig {
        admin: None,
        logging: Some(logging_block(guarded)),
        apps: Apps {
            crowdsec: crowdsec.map(crowdsec_app),
            http: Http { servers },
            tls: tls.map(|value| tls_app(value, routes)),
            pki: tls
                .filter(|value| !matches!(value.issuer, Issuer::File { .. }))
                .map(|_| no_trust_install()),
        },
    }
}


/// The configuration of routeless servers on `ports`, to measure what a server costs in bytes.
pub fn ports_config(ports: &BTreeSet<Option<u16>>, tls: Option<&Tls>, crowdsec: Option<CrowdsecInstance>) -> CaddyConfig {
    let mut groups: BTreeMap<Option<u16>, Vec<&Route>> = ports.iter().map(|port| (*port, Vec::new())).collect();
    groups.entry(None).or_default();
    config_from_groups(&groups, &[], tls, crowdsec)
}


/// The routes grouped by listen port into one server each.
pub fn caddy_config(routes: Vec<Route>, tls: Option<&Tls>, crowdsec: Option<CrowdsecInstance>) -> CaddyConfig {
    let mut groups: BTreeMap<Option<u16>, Vec<&Route>> = BTreeMap::from([(None, Vec::new())]);
    routes.iter().for_each(|route| groups.entry(route.listen_port).or_default().push(route));
    config_from_groups(&groups, &routes, tls, crowdsec)
}


/// The routes are counted before any is materialised; a route that fails a check is refused alone.
pub fn render_text(text: &str) -> Result<Rendered, WafError> {
    render_text_capped(
        text,
        &Budget {
            upstreams: MAX_RENDERED_UPSTREAMS,
            bytes: MAX_RENDERED_BYTES,
        },
    )
}


/// `render_text` with an explicit budget on the rendered upstreams and bytes.
pub fn render_text_capped(text: &str, budget: &Budget) -> Result<Rendered, WafError> {
    render_text_at(text, budget, system_now)
}


/// `render_text_capped` with the clock the front certificate's dates are judged against.
pub fn render_text_at(text: &str, budget: &Budget, now: NowFn) -> Result<Rendered, WafError> {
    render_text_in(text, budget, now, None)
}


/// `render_text_at` that demands every file the render reads directly in `directory` when given.
pub fn render_text_in(text: &str, budget: &Budget, now: NowFn, directory: Option<&Path>) -> Result<Rendered, WafError> {
    let placement = Placement {
        routes: directory,
        front: None,
    };
    render_text_placed(text, budget, now, placement, HostRules::default())
}


/// `render_text_in` with a directory of its own for the front pair when `placement` names one, and what the settings decide.
pub fn render_text_placed(text: &str, budget: &Budget, now: NowFn, placement: Placement, hosts: HostRules) -> Result<Rendered, WafError> {
    let directory = placement.routes;
    let counted: RouteCount = parse_document(text, FILE_LABEL)?;
    let count = counted.routes.len();
    if count > MAX_ROUTES {
        Err(WafError::TooManyRoutes { count, max: MAX_ROUTES })
    } else {
        let file: RawFile = parse_document(text, FILE_LABEL)?;
        let crowdsec = file.crowdsec.as_ref().is_some_and(|section| section.enabled).then_some(hosts.crowdsec);
        if hosts.crowdsec == CrowdsecInstance::Own && crowdsec.is_none() {
            Err(WafError::CrowdsecOff)?;
        }
        let (tls, front_key) = match file.tls.map(|raw| check_tls_in(raw, now, placement)).transpose()? {
            Some((checked_tls, key)) => (Some(checked_tls), key),
            None => (None, None),
        };
        let secured = tls.is_some();
        let auth = file
            .forward_auth
            .map(|raw| check_forward_auth_in(raw, directory))
            .transpose()
            .map_err(WafError::BadForwardAuth)?
            .map(Arc::new);
        let protected = protected_hosts(&file.routes);
        let converted_routes: Vec<Result<Route, &'static str>> = file.routes.into_iter().map(|value| convert_route_in(value, directory)).collect();

        let checked: Vec<Result<Route, &'static str>> = converted_routes
            .into_iter()
            .map(|outcome| {
                outcome
                    .and_then(|route| check_reserved(route, hosts.refused))
                    .and_then(|route| check_secure_port(route, secured))
                    .and_then(|route| check_covered(route, tls.as_ref().map(|front| &front.issuer)))
                    .and_then(|route| check_protection(route, auth.as_ref(), &protected))
                    .and_then(|route| check_named_open(route, hosts.open))
                    .and_then(|route| check_large_transfers(route, hosts.open.is_some()))
            })
            .collect();
        let listeners: BTreeSet<u16> = checked
            .iter()
            .flatten()
            .map(|route| effective_port(route.listen_port, secured))
            .chain([effective_port(None, secured)])
            .collect();
        auth.as_deref()
            .map(|service| check_auth_loop(service, &listeners))
            .transpose()
            .map_err(WafError::BadForwardAuth)?;
        let outcomes = checked
            .into_iter()
            .map(|outcome| outcome.and_then(|route| check_listener_loop(route, &listeners)))
            .enumerate();
        let (accepted, rejected): (Vec<_>, Vec<_>) = outcomes.partition(|(_, outcome)| outcome.is_ok());
        let mut refused: Vec<Refusal> = rejected
            .into_iter()
            .filter_map(|(index, outcome)| {
                outcome.err().map(|reason| Refusal {
                    index,
                    reason,
                    shadowed_by: None,
                })
            })
            .collect();
        let converted = accepted
            .into_iter()
            .filter_map(|(index, outcome)| outcome.ok().map(|route| (index, route)))
            .collect();
        let (unique, shadowed) = place(converted);
        let (placed, over_ports) = cap_listen_ports(unique);
        let (routes, over_cap) = cap_rendered(placed, budget, (tls.as_ref(), crowdsec))?;
        refused.extend(shadowed);
        refused.extend(over_ports);
        refused.extend(over_cap);
        refused.sort_by_key(|refusal| refusal.index);
        refused.iter().for_each(|refusal| {
            let (index, reason, shadowed_by) = (refusal.index, refusal.reason, refusal.shadowed_by);
            warn!(index, reason, ?shadowed_by, "route refused");
        });
        let ca_root = tls.as_ref().and_then(|value| match &value.issuer {
            Issuer::Acme { ca_root, .. } => ca_root.clone(),
            Issuer::Internal | Issuer::File { .. } => None,
        });
        Ok(Rendered {
            config: caddy_config(routes, tls.as_ref(), crowdsec),
            ca_root,
            front_key,
            refused,
        })
    }
}


/// Reads at most `MAX_FILE_BYTES` from `reader`.
pub fn render_reader(reader: &mut dyn Read) -> Result<Rendered, WafError> {
    let text = read_text_capped(reader, FILE_LABEL, MAX_FILE_BYTES)?;
    render_text(&text)
}
