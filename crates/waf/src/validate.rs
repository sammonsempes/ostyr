use crate::limits::{
    ADMIN_PORT, APPSEC_PORT, BAD_FORWARD_AUTH, CROWDSEC_ADDRESS, CROWDSEC_NAME, DEFAULT_HEALTH_PATH, DEFAULT_INTERVAL_SECONDS, DOUBLE_SLASH,
    FORWARD_AUTH_KEY, HOSTS_KEY, HTTP_PORT, LAPI_PORT, LARGE_NOT_ALLOWED, LISTEN_PORT, MAX_BACKENDS, MAX_HOSTS, MAX_HOST_BYTES, MAX_INTERVAL_SECONDS,
    MAX_LABEL_BYTES, MAX_PATHS, MAX_PATH_BYTES, MAX_PORT_DIGITS, MIN_INTERVAL_SECONDS, NO_FORWARD_AUTH_SECTION, OWN_CROWDSEC_ADDRESS,
    OWN_CROWDSEC_NAME, RESERVED_EXCHANGE_PATH, RESERVED_HOST, SITE_WITHOUT_SIGN_IN, SSO_EXCHANGE_PATH, TLS_PORT, UNPROTECTED_HOST,
};
use crate::model::{ForwardAuth, RawForwardAuth, RawHealth, RawRoute, RawUpstreamTls, Route};
use crate::tls::check_upstream_tls_in;
use serde_json::Value;
use std::collections::BTreeSet;
use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::Arc;


pub const MALFORMED: &str = "malformed route";


pub const TOO_MANY_HOSTS: &str = "too many hosts";


pub const TOO_MANY_PATHS: &str = "too many paths";


pub const TOO_MANY_BACKENDS: &str = "too many backends";


pub const NO_HOST: &str = "no host";


pub const NO_BACKEND: &str = "no backend";


pub const BAD_HOST: &str = "invalid host";


pub const BAD_PATH: &str = "invalid path";


pub const BAD_BACKEND: &str = "invalid backend";


pub const BAD_HEALTH: &str = "invalid health check";


pub const BAD_LISTEN_PORT: &str = "invalid listen port";


/// A route whose host list repeats a host.
pub const REPEATED_HOST: &str = "repeated host";


/// A route overlapping an earlier one.
pub const SHADOWED: &str = "shadowed by route";


const LIST_LIMITS: [(&str, usize, &str); 3] = [
    ("hosts", MAX_HOSTS, TOO_MANY_HOSTS),
    ("paths", MAX_PATHS, TOO_MANY_PATHS),
    ("backends", MAX_BACKENDS, TOO_MANY_BACKENDS),
];


fn valid_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= MAX_LABEL_BYTES
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label.chars().all(|character| character.is_ascii_alphanumeric() || character == '-')
}


/// An ASCII DNS name: labels of letters, digits and inner hyphens, lowercased.
pub fn check_host(host: &str) -> Result<String, &'static str> {
    if host.len() <= MAX_HOST_BYTES && host.split('.').all(valid_label) {
        Ok(host.to_ascii_lowercase())
    } else {
        Err(BAD_HOST)
    }
}


/// A path starting with `/` made of letters, digits and `-._~/`, with no segment ending in a dot.
pub fn check_raw_path(path: &str) -> Result<&str, &'static str> {
    let allowed = path
        .chars()
        .all(|character| character.is_ascii_alphanumeric() || "-._~/".contains(character));
    let dotted = path.split('/').any(|segment| segment.ends_with('.'));
    if path.starts_with('/') && path.len() <= MAX_PATH_BYTES && allowed && !dotted {
        Ok(path)
    } else {
        Err(BAD_PATH)
    }
}


/// A path prefix: a valid path without `//`, lowercased because Caddy matches paths case-insensitively.
pub fn check_path(path: &str) -> Result<String, &'static str> {
    let checked = check_raw_path(path)?;
    if checked.contains(DOUBLE_SLASH) {
        Err(BAD_PATH)
    } else {
        Ok(checked.to_ascii_lowercase())
    }
}


fn is_numeric(host: &str) -> bool {
    host.rsplit('.')
        .next()
        .is_some_and(|label| label.starts_with(|character: char| character.is_ascii_digit()))
}


/// A name or address that reaches the local machine, numeric forms such as `2130706433` or `0x7f.0.0.1` included.
pub fn is_local(host: &str) -> bool {
    if is_numeric(host) {
        host.parse::<Ipv4Addr>()
            .map_or(true, |address| address.is_loopback() || address.is_unspecified())
    } else {
        host == "localhost" || host.ends_with(".localhost")
    }
}


/// Either CrowdSec container by name, by address, or by any numeric form that is not the canonical dotted quad of another address.
pub fn is_crowdsec(host: &str) -> bool {
    if is_numeric(host) {
        host.parse::<Ipv4Addr>().map_or(true, |address| {
            [CROWDSEC_ADDRESS, OWN_CROWDSEC_ADDRESS].contains(&address.to_string().as_str())
        })
    } else {
        [CROWDSEC_NAME, OWN_CROWDSEC_NAME].contains(&host)
    }
}


/// `host:port` with a valid host and a port from 1 to 65535, never the local admin API, listen, CrowdSec API or AppSec port, and never a CrowdSec container on any port.
pub fn check_backend(backend: &str) -> Result<String, &'static str> {
    let (host, port) = backend.rsplit_once(':').ok_or(BAD_BACKEND)?;
    let digits = port.len() <= MAX_PORT_DIGITS && port.chars().all(|character| character.is_ascii_digit());
    let number = port.parse::<u16>().ok().filter(|value| digits && *value > 0).ok_or(BAD_BACKEND)?;
    let name = check_host(host).map_err(|_| BAD_BACKEND)?;
    let local_port = [ADMIN_PORT, LISTEN_PORT, LAPI_PORT, APPSEC_PORT].contains(&number) && is_local(&name);
    if local_port || is_crowdsec(&name) {
        Err(BAD_BACKEND)
    } else {
        Ok(format!("{name}:{number}"))
    }
}


/// The optional `listen_port`: a whole number from 1 to 65535 that is never a port of the admin API, the default listener or CrowdSec.
pub fn check_listen_port(value: Option<&Value>) -> Result<Option<u16>, &'static str> {
    value
        .map(|port| {
            port.as_u64()
                .and_then(|number| u16::try_from(number).ok())
                .filter(|number| *number > 0 && ![ADMIN_PORT, LISTEN_PORT, LAPI_PORT, APPSEC_PORT].contains(number))
                .ok_or(BAD_LISTEN_PORT)
        })
        .transpose()
}


/// The port a route listens on: its own, else the default one of the file.
pub fn effective_port(listen_port: Option<u16>, secured: bool) -> u16 {
    listen_port.unwrap_or(if secured { TLS_PORT } else { LISTEN_PORT })
}


/// With a `tls:` section ports 80 and 443 belong to Caddy's own redirect and default listener.
pub fn check_secure_port(route: Route, secured: bool) -> Result<Route, &'static str> {
    if secured && route.listen_port.is_some_and(|port| port == HTTP_PORT || port == TLS_PORT) {
        Err(BAD_LISTEN_PORT)
    } else {
        Ok(route)
    }
}


/// True when the `host:port` text reaches the local machine on a port some route listens on.
pub fn loops_to_listener(backend: &str, listeners: &BTreeSet<u16>) -> bool {
    backend
        .rsplit_once(':')
        .is_some_and(|(host, port)| is_local(host) && port.parse::<u16>().is_ok_and(|number| listeners.contains(&number)))
}


/// A local backend on a port some route listens on would loop through the entry point.
pub fn check_listener_loop(route: Route, listeners: &BTreeSet<u16>) -> Result<Route, &'static str> {
    let looping = route.backends.iter().any(|backend| loops_to_listener(backend, listeners));
    if looping {
        Err(BAD_BACKEND)
    } else {
        Ok(route)
    }
}


/// The prefix without its trailing slashes: the empty string stands for the root.
pub fn prefix_key(prefix: &str) -> &str {
    prefix.trim_end_matches('/')
}


/// The path prefix as Caddy path patterns: the prefix itself and everything under it.
pub fn path_patterns(prefix: &str) -> Vec<String> {
    let trimmed = prefix_key(prefix);
    if trimmed.is_empty() {
        vec!["/*".to_string()]
    } else {
        vec![trimmed.to_string(), format!("{trimmed}/*")]
    }
}


/// The health check path and interval, defaults applied.
pub fn check_health(health: Option<RawHealth>) -> Result<(String, u64), &'static str> {
    let (path, interval) = health.map_or((None, None), |value| (value.path, value.interval_seconds));
    let checked = check_raw_path(path.as_deref().unwrap_or(DEFAULT_HEALTH_PATH)).map_err(|_| BAD_HEALTH)?;
    let authority = checked.starts_with(DOUBLE_SLASH);
    let seconds = interval.unwrap_or(DEFAULT_INTERVAL_SECONDS);
    if !authority && (MIN_INTERVAL_SECONDS..=MAX_INTERVAL_SECONDS).contains(&seconds) {
        Ok((checked.to_string(), seconds))
    } else {
        Err(BAD_HEALTH)
    }
}


/// Each list is counted on the value before any element is converted.
pub fn check_counts(value: &Value) -> Result<(), &'static str> {
    LIST_LIMITS.iter().try_for_each(|(key, max, reason)| {
        let length = value.get(key).and_then(Value::as_array).map_or(0, Vec::len);
        if length > *max {
            Err(*reason)
        } else {
            Ok(())
        }
    })
}


/// True when no directory is demanded or the file sits directly in it.
pub fn in_directory(path: &str, directory: Option<&Path>) -> bool {
    directory.is_none_or(|expected| Path::new(path).parent() == Some(expected))
}


/// Converts one route value with no demand on where its files sit.
pub fn convert_route(value: Value) -> Result<Route, &'static str> {
    convert_route_in(value, None)
}


/// Converts one route value, or says why the route is refused; a file of the route must sit directly in `directory` when given.
pub fn convert_route_in(value: Value, directory: Option<&Path>) -> Result<Route, &'static str> {
    check_counts(&value)?;
    let raw: RawRoute = serde_json::from_value(value).map_err(|_| MALFORMED)?;
    if raw.hosts.is_empty() {
        Err(NO_HOST)
    } else if raw.backends.is_empty() {
        Err(NO_BACKEND)
    } else {
        let hosts = raw.hosts.iter().map(|host| check_host(host)).collect::<Result<Vec<_>, _>>()?;
        let distinct_hosts = hosts.iter().collect::<BTreeSet<_>>().len();
        if distinct_hosts != hosts.len() {
            Err(REPEATED_HOST)?;
        }
        let checked_paths = raw.paths.iter().map(|path| check_path(path)).collect::<Result<Vec<_>, _>>()?;
        let backends = raw.backends.iter().map(|backend| check_backend(backend)).collect::<Result<Vec<_>, _>>()?;
        let (health_path, interval_seconds) = check_health(raw.health)?;
        let listen_port = check_listen_port(raw.listen_port.as_ref())?;
        let upstream_tls = raw.upstream_tls.map(|section| check_upstream_tls_in(section, directory)).transpose()?;
        Ok(Route {
            hosts,
            prefixes: checked_paths,
            backends,
            health_path,
            interval_seconds,
            listen_port,
            upstream_tls,
            protected: raw.forward_auth,
            auth: None,
            large_transfers: raw.large_transfers,
        })
    }
}


/// A route naming one of `refused_hosts` (lowercased names, from the settings) is refused whole, its other hosts included.
pub fn check_reserved(route: Route, refused_hosts: &[String]) -> Result<Route, &'static str> {
    if route.hosts.iter().any(|host| refused_hosts.contains(host)) {
        Err(RESERVED_HOST)
    } else {
        Ok(route)
    }
}


/// With an `open` list (lowercased names, from the settings), a route without sign-in is refused whole unless every host of it is named there.
pub fn check_named_open(route: Route, open: Option<&[String]>) -> Result<Route, &'static str> {
    let unnamed = open.is_some_and(|names| route.hosts.iter().any(|host| !names.contains(host)));
    if unnamed && !route.protected {
        Err(SITE_WITHOUT_SIGN_IN)
    } else {
        Ok(route)
    }
}


/// Long transfers are for the firewall of the owner's sites, the one whose settings hold `open_hosts` (`allowed`); elsewhere the route is refused whole.
pub fn check_large_transfers(route: Route, allowed: bool) -> Result<Route, &'static str> {
    if route.large_transfers && !allowed {
        Err(LARGE_NOT_ALLOWED)
    } else {
        Ok(route)
    }
}


/// The `forward_auth:` section: a valid backend and a pinned TLS (CA file beside the routes file, a host name); one fixed text for every failure.
pub fn check_forward_auth_in(raw: RawForwardAuth, directory: Option<&Path>) -> Result<ForwardAuth, &'static str> {
    let backend = check_backend(&raw.backend).map_err(|_| BAD_FORWARD_AUTH)?;
    let section = RawUpstreamTls {
        ca_file: raw.ca_file,
        server_name: raw.server_name,
    };
    let tls = check_upstream_tls_in(section, directory).map_err(|_| BAD_FORWARD_AUTH)?;
    Ok(ForwardAuth { backend, tls })
}


/// The auth service on the local machine at a port some route listens on would loop through the entry point.
pub fn check_auth_loop(auth: &ForwardAuth, listeners: &BTreeSet<u16>) -> Result<(), &'static str> {
    if loops_to_listener(&auth.backend, listeners) {
        Err(BAD_FORWARD_AUTH)
    } else {
        Ok(())
    }
}


/// The hosts of every route value whose `forward_auth` is not `false` or `null` (a typo protects too), on any port.
pub fn protected_hosts(values: &[Value]) -> BTreeSet<String> {
    values
        .iter()
        .filter(|value| {
            value
                .get(FORWARD_AUTH_KEY)
                .is_some_and(|flag| flag != &Value::Null && flag != &Value::Bool(false))
        })
        .filter_map(|value| value.get(HOSTS_KEY).and_then(Value::as_array))
        .flatten()
        .filter_map(Value::as_str)
        .filter_map(|host| check_host(host).ok())
        .collect()
}


/// A protected route needs the section and never the reserved exchange path; an unprotected route may not name a protected host.
pub fn check_protection(route: Route, auth: Option<&Arc<ForwardAuth>>, protected: &BTreeSet<String>) -> Result<Route, &'static str> {
    let reserved = route.prefixes.iter().any(|prefix| prefix_key(prefix) == SSO_EXCHANGE_PATH);
    if route.protected && reserved {
        Err(RESERVED_EXCHANGE_PATH)
    } else if route.protected {
        auth.map(|service| Route {
            auth: Some(Arc::clone(service)),
            ..route
        })
        .ok_or(NO_FORWARD_AUTH_SECTION)
    } else if route.hosts.iter().any(|host| protected.contains(host)) {
        Err(UNPROTECTED_HOST)
    } else {
        Ok(route)
    }
}
