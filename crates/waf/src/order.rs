use crate::caddy::{Apps, CaddyConfig, CaddyRoute, Http};
use crate::error::WafError;
use crate::limits::{CATCH_ALL_UPSTREAMS, MAX_LISTEN_PORTS, ROUTE_INDENT_BYTES, ROUTE_SEPARATOR_BYTES, SUBJECT_BYTES};
use crate::model::{Budget, CrowdsecInstance, Refusal, Route, Tls};
use crate::render::{caddy_config, caddy_route, exchange_route, large_server, ports_config};
use crate::types::OwnerKey;
use crate::validate::{prefix_key, SHADOWED};
use std::collections::{BTreeMap, BTreeSet};


pub const TOO_MANY_RENDERED: &str = "too many rendered routes";


pub const TOO_MANY_BYTES: &str = "too many rendered bytes";


pub const TOO_MANY_LISTEN_PORTS: &str = "too many listen ports";


/// The path keys of a route, the empty key standing for every path of its hosts.
pub fn route_keys(route: &Route) -> BTreeSet<&str> {
    let keys: BTreeSet<&str> = route.prefixes.iter().map(|prefix| prefix_key(prefix)).collect();
    if keys.is_empty() {
        BTreeSet::from([""])
    } else {
        keys
    }
}


/// The first route owning any (port, host, key) triple of `route`; when none does, the triples are recorded for `index`.
pub fn claim(owners: &mut BTreeMap<OwnerKey, usize>, index: usize, route: &Route) -> Option<usize> {
    let keys = route_keys(route);
    let port = route.listen_port;
    let pairs: Vec<OwnerKey> = route
        .hosts
        .iter()
        .flat_map(|host| keys.iter().map(move |key| (port, host.clone(), (*key).to_string())))
        .collect();
    let first = pairs.iter().filter_map(|pair| owners.get(pair).copied()).min();
    if first.is_none() {
        pairs.into_iter().for_each(|pair| {
            owners.insert(pair, index);
        });
    }
    first
}


/// Splits the accepted routes (file index, route) into the reachable ones and the shadowed ones.
pub fn place(accepted: Vec<(usize, Route)>) -> (Vec<(usize, Route)>, Vec<Refusal>) {
    let mut owners = BTreeMap::new();
    let mut kept = Vec::new();
    let mut shadowed = Vec::new();
    accepted.into_iter().for_each(|(index, route)| match claim(&mut owners, index, &route) {
        Some(owner) => shadowed.push(Refusal {
            index,
            reason: SHADOWED,
            shadowed_by: Some(owner),
        }),
        None => kept.push((index, route)),
    });
    (kept, shadowed)
}


/// Keeps routes in file order while their listen ports stay within `MAX_LISTEN_PORTS`; the first route that would add one more and every later one are refused.
pub fn cap_listen_ports(placed: Vec<(usize, Route)>) -> (Vec<(usize, Route)>, Vec<Refusal>) {
    let mut ports: BTreeSet<Option<u16>> = BTreeSet::new();
    let mut stopped = false;
    let mut kept = Vec::new();
    let mut refused = Vec::new();
    placed.into_iter().for_each(|(index, route)| {
        stopped = stopped || (!ports.contains(&route.listen_port) && ports.len() >= MAX_LISTEN_PORTS);
        if stopped {
            refused.push(Refusal {
                index,
                reason: TOO_MANY_LISTEN_PORTS,
                shadowed_by: None,
            });
        } else {
            ports.insert(route.listen_port);
            kept.push((index, route));
        }
    });
    (kept, refused)
}


/// The bytes a server grows by when a `large_transfers` route joins it: the same for every server, whose fields sit at one depth.
pub fn large_server_bytes() -> Result<usize, WafError> {
    let plain = ports_config(&BTreeSet::new(), None, None);
    let before = serde_json::to_vec_pretty(&plain)?.len();
    let servers = plain
        .apps
        .http
        .servers
        .into_iter()
        .map(|(name, server)| (name, large_server(server)))
        .collect();
    let large = CaddyConfig {
        apps: Apps {
            http: Http { servers },
            ..plain.apps
        },
        ..plain
    };
    Ok(serde_json::to_vec_pretty(&large)?.len() - before)
}


/// The bytes each placed route adds through its server's own bounds: those of `large_server` for the first `large_transfers` route of a port, in order.
pub fn large_extras(placed: &[(usize, Route)]) -> Result<Vec<usize>, WafError> {
    let grown = large_server_bytes()?;
    let mut seen: BTreeSet<Option<u16>> = BTreeSet::new();
    Ok(placed
        .iter()
        .map(|(_, route)| {
            if route.large_transfers && seen.insert(route.listen_port) {
                grown
            } else {
                0
            }
        })
        .collect())
}


/// The bytes each placed route adds through its server: the three fixed routes and the framing of a port not seen before, in order.
pub fn server_extras(placed: &[(usize, Route)], (tls, crowdsec): (Option<&Tls>, Option<CrowdsecInstance>)) -> Result<Vec<usize>, WafError> {
    let mut seen: BTreeSet<Option<u16>> = BTreeSet::new();
    placed
        .iter()
        .map(|(_, route)| {
            if seen.contains(&route.listen_port) {
                Ok(0)
            } else {
                let before = serde_json::to_vec_pretty(&ports_config(&seen, tls, crowdsec))?.len();
                seen.insert(route.listen_port);
                let after = serde_json::to_vec_pretty(&ports_config(&seen, tls, crowdsec))?.len();
                Ok(after - before)
            }
        })
        .collect()
}


/// The upstream handlers a route adds: each Caddy route runs one health checker per backend, and one more for the auth service when protected.
pub fn route_upstreams(route: &Route) -> usize {
    route_keys(route).len() * (route.backends.len() + usize::from(route.auth.is_some()))
}


/// The bytes and upstreams each placed route adds through the exchange route of its server: all of it for the first protected route of a server, the new hosts after.
pub fn exchange_extras(placed: &[(usize, Route)], crowdsec: bool) -> Result<Vec<(usize, usize)>, WafError> {
    let mut hosts: BTreeMap<Option<u16>, BTreeSet<String>> = BTreeMap::new();
    placed
        .iter()
        .map(|(_, route)| match route.auth.as_deref() {
            None => Ok((0, 0)),
            Some(auth) => {
                let known = hosts.entry(route.listen_port).or_default();
                let before = if known.is_empty() {
                    None
                } else {
                    Some(caddy_route_bytes(&exchange_route(known, auth, crowdsec))?)
                };
                known.extend(route.hosts.iter().cloned());
                let after = caddy_route_bytes(&exchange_route(known, auth, crowdsec))?;
                Ok((after - before.unwrap_or(0), usize::from(before.is_none())))
            }
        })
        .collect()
}


/// The bytes of one Caddy route inside the pretty document: its own lines indented by `ROUTE_INDENT_BYTES`, plus the comma and the line break.
pub fn caddy_route_bytes(route: &CaddyRoute) -> Result<usize, WafError> {
    let encoded = serde_json::to_vec_pretty(route)?;
    let lines = encoded.iter().filter(|byte| **byte == b'\n').count() + 1;
    Ok(encoded.len() + lines * ROUTE_INDENT_BYTES + ROUTE_SEPARATOR_BYTES)
}


/// The bytes a route adds to the document, one Caddy route per path key, and with TLS an upper bound for its host subjects.
pub fn route_bytes(route: &Route, (tls, crowdsec): (Option<&Tls>, bool)) -> Result<usize, WafError> {
    let hsts = tls.and_then(|value| value.hsts.as_deref());
    let routes: Result<usize, WafError> = route_keys(route)
        .into_iter()
        .map(|key| caddy_route_bytes(&caddy_route(route, key, hsts, crowdsec)))
        .sum();
    let subjects: usize = if tls.is_some() {
        route.hosts.iter().map(|host| host.len() + SUBJECT_BYTES).sum()
    } else {
        0
    };
    routes.map(|bytes| bytes + subjects)
}


/// The reason the totals no longer fit the budget, if they do not.
pub fn overflow(upstreams: usize, bytes: usize, budget: &Budget) -> Option<&'static str> {
    if upstreams > budget.upstreams {
        Some(TOO_MANY_RENDERED)
    } else if bytes > budget.bytes {
        Some(TOO_MANY_BYTES)
    } else {
        None
    }
}


/// The bytes each placed route adds, in order.
pub fn route_sizes(placed: &[(usize, Route)], options: (Option<&Tls>, bool)) -> Result<Vec<usize>, WafError> {
    placed.iter().map(|(_, route)| route_bytes(route, options)).collect()
}


/// Keeps routes in file order while their upstreams and bytes fit `budget`; the first that does not fit and every later one are refused.
pub fn cap_rendered(
    placed: Vec<(usize, Route)>,
    budget: &Budget,
    (tls, crowdsec): (Option<&Tls>, Option<CrowdsecInstance>),
) -> Result<(Vec<Route>, Vec<Refusal>), WafError> {
    let mut upstreams = CATCH_ALL_UPSTREAMS;
    let mut bytes = serde_json::to_vec_pretty(&caddy_config(Vec::new(), tls, crowdsec))?.len() + 1;
    let mut stopped: Option<&'static str> = None;
    let mut kept = Vec::new();
    let mut refused = Vec::new();
    let sizes = route_sizes(&placed, (tls, crowdsec.is_some()))?;
    let extras = server_extras(&placed, (tls, crowdsec))?;
    let exchanges = exchange_extras(&placed, crowdsec.is_some())?;
    let bounds = large_extras(&placed)?;
    let added = sizes
        .into_iter()
        .zip(extras)
        .zip(bounds)
        .map(|((size, extra), bound)| size + extra + bound);
    placed
        .into_iter()
        .zip(added.zip(exchanges))
        .for_each(|((index, route), (own_bytes, (exchange_bytes, exchange_upstreams)))| {
            upstreams += route_upstreams(&route) + exchange_upstreams;
            bytes += own_bytes + exchange_bytes;
            stopped = stopped.or_else(|| overflow(upstreams, bytes, budget));
            match stopped {
                Some(reason) => refused.push(Refusal {
                    index,
                    reason,
                    shadowed_by: None,
                }),
                None => kept.push(route),
            }
        });
    Ok((kept, refused))
}
