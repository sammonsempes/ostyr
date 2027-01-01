use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::error::Error;
use std::fs;
use waf::limits::{HTTP_PORT, LOOP_DETECTED, MAX_LISTEN_PORTS, NOT_FOUND, SERVER_PROTOCOLS, TLS_PORT};
use waf::model::{Budget, Rendered, Route};
use waf::order::{cap_listen_ports, TOO_MANY_BYTES, TOO_MANY_LISTEN_PORTS};
use waf::render::{render_text, render_text_capped};
use waf::validate::{
    check_listen_port, check_listener_loop, check_secure_port, convert_route, effective_port, BAD_BACKEND, BAD_LISTEN_PORT, SHADOWED,
};


const TLS_INTERNAL_YAML: &str = "tests/fixtures/tls_internal.yaml";


const PORT_A: u16 = 9001;


const PORT_B: u16 = 9002;


const PORT_TLS: u16 = 9443;


const DEFAULT_PORT: u16 = 8080;


const OTHER_TLS_PORT: u16 = 8443;


const FIRST: usize = 0;


const SECOND: usize = 1;


const THIRD: usize = 2;


const FOURTH: usize = 3;


const FIFTH: usize = 4;


const NINTH: usize = 8;


const TENTH: usize = 9;


const EXTRA: usize = 1;


const INTERVAL: u64 = 10;


const FOUR_ROUTES: usize = 4;


const FIVE_ROUTES: usize = 5;


const TWO_SERVERS: usize = 2;


const ADMIN: u64 = 2019;


const LAPI: u64 = 8081;


const APPSEC: u64 = 7422;


const TOO_BIG: u64 = 65_536;


const MAX_PORT: u64 = 65_535;


const FRACTION: f64 = 9000.5;


const NUMBER_AS_TEXT: &str = "9000";


fn on_port(host: &str, port: Value) -> Value {
    json!({"hosts": [host], "backends": ["10.0.0.1:9100"], "listen_port": port})
}


fn plain(host: &str) -> Value {
    json!({"hosts": [host], "backends": ["10.0.0.1:9100"]})
}


fn tls_text(routes: &[Value]) -> Result<String, Box<dyn Error>> {
    let tls = fs::read_to_string(TLS_INTERNAL_YAML)?;
    let (section, _) = tls.split_once("routes:").ok_or("fixture without routes")?;
    Ok(format!("{section}\nroutes: {}\n", json!(routes)))
}


fn plain_text(routes: &[Value]) -> String {
    json!({ "routes": routes }).to_string()
}


fn server_value(rendered: &Rendered, name: &str) -> Result<Value, Box<dyn Error>> {
    let all = serde_json::to_value(&rendered.config)?;
    all.pointer(&format!("/apps/http/servers/{name}"))
        .cloned()
        .ok_or_else(|| format!("no server {name}").into())
}


fn server_names(rendered: &Rendered) -> Vec<String> {
    rendered.config.apps.http.servers.keys().cloned().collect()
}


fn reasons(rendered: &Rendered) -> Vec<(usize, &str)> {
    rendered.refused.iter().map(|refusal| (refusal.index, refusal.reason)).collect()
}


fn route_list(server: &Value) -> Result<Vec<Value>, Box<dyn Error>> {
    Ok(server.pointer("/routes").and_then(Value::as_array).cloned().ok_or("no routes")?)
}


fn ports_routes(count: usize) -> Vec<Value> {
    (0..count)
        .map(|i| on_port(&format!("h{i}.test"), json!(usize::from(PORT_A) + i)))
        .collect()
}


fn route_with_port(port: Option<u16>) -> Route {
    Route {
        hosts: vec!["a.test".to_string()],
        prefixes: Vec::new(),
        backends: vec!["10.0.0.1:9100".to_string()],
        health_path: "/".to_string(),
        interval_seconds: INTERVAL,
        listen_port: port,
        upstream_tls: None,
        protected: false,
        auth: None,
        large_transfers: false,
    }
}


fn looping(host: &str, backend: &str) -> Value {
    json!({"hosts": [host], "backends": [backend]})
}


fn unlimited(bytes: usize) -> Budget {
    Budget {
        upstreams: usize::MAX,
        bytes,
    }
}


fn document_bytes(rendered: &Rendered) -> Result<usize, Box<dyn Error>> {
    Ok(serde_json::to_vec_pretty(&rendered.config)?.len() + 1)
}


#[test]
fn a_route_without_the_field_stays_on_the_default_server() -> Result<(), Box<dyn Error>> {
    let rendered = render_text(&plain_text(&[
        plain("a.test"),
        json!({"hosts": ["b.test"], "backends": ["10.0.0.1:9100"], "listen_port": null}),
    ]))?;
    assert_eq!(server_names(&rendered), ["main"]);
    assert_eq!(server_value(&rendered, "main")?.pointer("/listen"), Some(&json!([":8080"])));
    assert!(rendered.refused.is_empty());
    Ok(())
}


#[test]
fn a_route_with_a_port_gets_its_own_server_between_the_fixed_routes() -> Result<(), Box<dyn Error>> {
    let rendered = render_text(&plain_text(&[
        plain("a.test"),
        on_port("b.test", json!(PORT_TLS)),
        on_port("c.test", json!(PORT_TLS)),
    ]))?;
    assert_eq!(server_names(&rendered), ["main", "port9443"]);
    let server = server_value(&rendered, "port9443")?;
    assert_eq!(server.pointer("/listen"), Some(&json!([":9443"])));
    let routes = route_list(&server)?;
    assert_eq!(routes.len(), FIVE_ROUTES);
    assert_eq!(
        routes.first().and_then(|route| route.pointer("/handle/0/status_code")),
        Some(&json!(LOOP_DETECTED))
    );
    assert_eq!(
        routes.last().and_then(|route| route.pointer("/handle/0/status_code")),
        Some(&json!(NOT_FOUND))
    );
    assert_eq!(
        routes.get(THIRD).and_then(|route| route.pointer("/match/0/host/0")),
        Some(&json!("b.test"))
    );
    assert_eq!(
        routes.get(FOURTH).and_then(|route| route.pointer("/match/0/host/0")),
        Some(&json!("c.test"))
    );
    let main = server_value(&rendered, "main")?;
    assert_eq!(route_list(&main)?.len(), FOUR_ROUTES);
    assert!(!main.to_string().contains("b.test"));
    Ok(())
}


#[test]
fn every_server_serves_http_one_only() -> Result<(), Box<dyn Error>> {
    let expected = json!(SERVER_PROTOCOLS);
    assert_eq!(expected, json!(["h1"]));
    let rendered = render_text(&plain_text(&[plain("a.test"), on_port("b.test", json!(PORT_TLS))]))?;
    let secured = render_text(&tls_text(&[plain("a.test"), on_port("b.test", json!(PORT_TLS))])?)?;
    [&rendered, &secured].iter().try_for_each(|document| -> Result<(), Box<dyn Error>> {
        ["main", "port9443"].iter().try_for_each(|name| -> Result<(), Box<dyn Error>> {
            let server = server_value(document, name)?;
            assert_eq!(server.pointer("/protocols"), Some(&expected), "{name}");
            assert!(!server.to_string().contains("h3"));
            Ok(())
        })
    })
}


#[test]
fn every_server_protocols_are_exactly_h1_with_and_without_tls_and_crowdsec() -> Result<(), Box<dyn Error>> {
    let routes = [plain("a.test"), on_port("b.test", json!(PORT_TLS))];
    let crowdsec_plain = json!({"routes": routes, "crowdsec": {"enabled": true}}).to_string();
    let tls = tls_text(&routes)?;
    let crowdsec_tls = format!("crowdsec:\n  enabled: true\n{tls}");
    [plain_text(&routes), crowdsec_plain, tls, crowdsec_tls]
        .iter()
        .try_for_each(|text| -> Result<(), Box<dyn Error>> {
            let document = serde_json::to_value(&render_text(text)?.config)?;
            let servers = document.pointer("/apps/http/servers").and_then(Value::as_object).ok_or("no servers")?;
            assert!(servers.len() > 1);
            servers.values().try_for_each(|server| -> Result<(), Box<dyn Error>> {
                assert_eq!(server.pointer("/protocols"), Some(&json!(["h1"])));
                Ok(())
            })
        })
}


#[test]
fn with_tls_every_server_carries_the_same_policies_and_redirect_setting() -> Result<(), Box<dyn Error>> {
    let rendered = render_text(&tls_text(&[plain("a.test"), on_port("b.test", json!(PORT_TLS))])?)?;
    assert!(rendered.refused.is_empty());
    let main = server_value(&rendered, "main")?;
    let other = server_value(&rendered, "port9443")?;
    assert_eq!(main.pointer("/listen"), Some(&json!([":443"])));
    assert_eq!(other.pointer("/listen"), Some(&json!([":9443"])));
    assert_eq!(main.pointer("/automatic_https"), other.pointer("/automatic_https"));
    assert_eq!(main.pointer("/tls_connection_policies"), other.pointer("/tls_connection_policies"));
    assert_eq!(other.pointer("/tls_connection_policies/0/protocol_min"), Some(&json!("tls1.2")));
    Ok(())
}


#[test]
fn invalid_listen_ports_are_refused_alone() -> Result<(), Box<dyn Error>> {
    let bad = [
        json!(0),
        json!(TOO_BIG),
        json!(-1),
        json!(NUMBER_AS_TEXT),
        json!(FRACTION),
        json!(true),
        json!([PORT_A]),
        json!(ADMIN),
        json!(DEFAULT_PORT),
        json!(LAPI),
        json!(APPSEC),
    ];
    let mut routes: Vec<Value> = bad.iter().map(|port| on_port("x.test", port.clone())).collect();
    routes.push(plain("ok.test"));
    let rendered = render_text(&plain_text(&routes))?;
    assert_eq!(rendered.refused.len(), bad.len());
    assert!(rendered.refused.iter().all(|refusal| refusal.reason == BAD_LISTEN_PORT));
    assert_eq!(server_names(&rendered), ["main"]);
    assert_eq!(check_listen_port(Some(&json!(MAX_PORT))), Ok(Some(u16::MAX)));
    assert_eq!(check_listen_port(Some(&json!(1))), Ok(Some(1)));
    assert_eq!(check_listen_port(None), Ok(None));
    Ok(())
}


#[test]
fn ports_80_and_443_are_refused_with_tls_and_served_without() -> Result<(), Box<dyn Error>> {
    let refused = render_text(&tls_text(&[
        on_port("a.test", json!(HTTP_PORT)),
        on_port("b.test", json!(TLS_PORT)),
        plain("c.test"),
    ])?)?;
    assert_eq!(reasons(&refused), [(FIRST, BAD_LISTEN_PORT), (SECOND, BAD_LISTEN_PORT)]);
    assert_eq!(server_names(&refused), ["main", "redirect80"]);
    let served = render_text(&plain_text(&[on_port("a.test", json!(HTTP_PORT)), on_port("b.test", json!(TLS_PORT))]))?;
    assert!(served.refused.is_empty());
    assert_eq!(server_names(&served), ["main", "port443", "port80"]);
    assert_eq!(server_value(&served, "port80")?.pointer("/listen"), Some(&json!([":80"])));
    Ok(())
}


#[test]
fn effective_ports_and_the_secure_check_follow_the_file() -> Result<(), Box<dyn Error>> {
    assert_eq!(effective_port(None, false), DEFAULT_PORT);
    assert_eq!(effective_port(None, true), TLS_PORT);
    assert_eq!(effective_port(Some(PORT_A), true), PORT_A);
    assert!(check_secure_port(route_with_port(Some(HTTP_PORT)), true).is_err());
    assert!(check_secure_port(route_with_port(Some(TLS_PORT)), true).is_err());
    assert!(check_secure_port(route_with_port(Some(PORT_A)), true).is_ok());
    assert!(check_secure_port(route_with_port(None), true).is_ok());
    assert!(check_secure_port(route_with_port(Some(HTTP_PORT)), false).is_ok());
    Ok(())
}


#[test]
fn convert_route_keeps_the_listen_port() -> Result<(), Box<dyn Error>> {
    assert_eq!(
        convert_route(on_port("a.test", json!(PORT_A))).map(|route| route.listen_port),
        Ok(Some(PORT_A))
    );
    assert_eq!(convert_route(plain("a.test")).map(|route| route.listen_port), Ok(None));
    assert_eq!(
        convert_route(on_port("a.test", json!(0))).map(|route| route.listen_port),
        Err(BAD_LISTEN_PORT)
    );
    Ok(())
}


#[test]
fn the_ninth_distinct_port_and_every_later_route_are_refused() -> Result<(), Box<dyn Error>> {
    let mut routes = ports_routes(MAX_LISTEN_PORTS + EXTRA);
    routes.push(on_port("again.test", json!(PORT_A)));
    let rendered = render_text(&plain_text(&routes))?;
    assert_eq!(reasons(&rendered), [(NINTH, TOO_MANY_LISTEN_PORTS), (TENTH, TOO_MANY_LISTEN_PORTS)]);
    assert_eq!(rendered.config.apps.http.servers.len(), MAX_LISTEN_PORTS + EXTRA);
    let names = server_names(&rendered);
    assert!(!names.contains(&format!("port{}", usize::from(PORT_A) + MAX_LISTEN_PORTS)));
    assert!(names.contains(&format!("port{}", usize::from(PORT_A) + MAX_LISTEN_PORTS - 1)));
    Ok(())
}


#[test]
fn eight_ports_are_served_and_a_known_port_never_counts_twice() -> Result<(), Box<dyn Error>> {
    let mut routes = ports_routes(MAX_LISTEN_PORTS);
    routes.push(on_port("again.test", json!(PORT_A)));
    let rendered = render_text(&plain_text(&routes))?;
    assert!(rendered.refused.is_empty());
    assert_eq!(rendered.config.apps.http.servers.len(), MAX_LISTEN_PORTS + EXTRA);
    let (kept, refused) = cap_listen_ports(vec![(FIRST, route_with_port(None)), (SECOND, route_with_port(None))]);
    assert_eq!((kept.len(), refused.len()), (TWO_SERVERS, 0));
    Ok(())
}


#[test]
fn the_default_port_counts_as_one_of_the_eight() -> Result<(), Box<dyn Error>> {
    let mut routes = vec![plain("d.test")];
    routes.extend(ports_routes(MAX_LISTEN_PORTS));
    let rendered = render_text(&plain_text(&routes))?;
    assert_eq!(reasons(&rendered), [(MAX_LISTEN_PORTS, TOO_MANY_LISTEN_PORTS)]);
    Ok(())
}


#[test]
fn the_same_host_on_two_ports_is_kept_and_on_one_port_shadowed() -> Result<(), Box<dyn Error>> {
    let rendered = render_text(&plain_text(&[
        on_port("a.test", json!(PORT_A)),
        on_port("a.test", json!(PORT_B)),
        plain("a.test"),
        on_port("a.test", json!(PORT_A)),
        plain("a.test"),
    ]))?;
    assert_eq!(reasons(&rendered), [(FOURTH, SHADOWED), (FIFTH, SHADOWED)]);
    assert_eq!(
        rendered.refused.iter().map(|refusal| refusal.shadowed_by).collect::<Vec<_>>(),
        [Some(FIRST), Some(THIRD)]
    );
    assert_eq!(server_names(&rendered), ["main", "port9001", "port9002"]);
    Ok(())
}


#[test]
fn a_host_unknown_on_a_port_reaches_only_that_ports_404() -> Result<(), Box<dyn Error>> {
    let rendered = render_text(&plain_text(&[on_port("a.test", json!(PORT_A)), on_port("b.test", json!(PORT_B))]))?;
    let first = server_value(&rendered, "port9001")?.to_string();
    let second = server_value(&rendered, "port9002")?.to_string();
    assert!(first.contains("a.test") && !first.contains("b.test"));
    assert!(second.contains("b.test") && !second.contains("a.test"));
    Ok(())
}


#[test]
fn a_local_backend_on_a_rendered_listen_port_is_refused() -> Result<(), Box<dyn Error>> {
    let rendered = render_text(&plain_text(&[
        on_port("a.test", json!(PORT_A)),
        looping("b.test", "127.0.0.1:9001"),
        looping("c.test", "localhost:9001"),
        looping("d.test", "127.0.0.1:9002"),
        looping("e.test", "10.0.0.1:9001"),
        looping("f.test", "127.0.0.1:80"),
        looping("g.test", "x.test:9001"),
    ]))?;
    assert_eq!(reasons(&rendered), [(SECOND, BAD_BACKEND), (THIRD, BAD_BACKEND)]);
    let on_80 = render_text(&plain_text(&[on_port("a.test", json!(HTTP_PORT)), looping("f.test", "127.0.0.1:80")]))?;
    assert_eq!(reasons(&on_80), [(SECOND, BAD_BACKEND)]);
    let secured = render_text(&tls_text(&[looping("f.test", "127.0.0.1:443"), looping("g.test", "127.0.0.1:8443")])?)?;
    assert_eq!(reasons(&secured), [(FIRST, BAD_BACKEND)]);
    assert_ne!(OTHER_TLS_PORT, TLS_PORT);
    Ok(())
}


#[test]
fn the_listener_loop_check_reads_the_backend_text() -> Result<(), Box<dyn Error>> {
    let listeners = BTreeSet::from([PORT_A]);
    let route = |backend: &str| Route {
        backends: vec![backend.to_string()],
        ..route_with_port(None)
    };
    assert!(check_listener_loop(route("127.0.0.1:9001"), &listeners).is_err());
    assert!(check_listener_loop(route("127.0.0.1:9002"), &listeners).is_ok());
    assert!(check_listener_loop(route("a.test:9001"), &listeners).is_ok());
    assert!(check_listener_loop(route("no-port"), &listeners).is_ok());
    assert!(check_listener_loop(route("127.0.0.1:x"), &listeners).is_ok());
    Ok(())
}


#[test]
fn the_byte_budget_counts_each_servers_fixed_routes_exactly() -> Result<(), Box<dyn Error>> {
    let routes = [
        plain("a.test"),
        on_port("b.test", json!(PORT_A)),
        on_port("c.test", json!(PORT_B)),
        on_port("d.test", json!(PORT_A)),
    ];
    let text = plain_text(&routes);
    let everything = render_text_capped(&text, &unlimited(usize::MAX))?;
    assert!(everything.refused.is_empty());
    let total = document_bytes(&everything)?;
    let exact = render_text_capped(&text, &unlimited(total))?;
    assert!(exact.refused.is_empty());
    let short = render_text_capped(&text, &unlimited(total - 1))?;
    assert_eq!(reasons(&short), [(FOURTH, TOO_MANY_BYTES)]);
    Ok(())
}


#[test]
fn the_byte_budget_bounds_a_tls_file_with_a_new_server() -> Result<(), Box<dyn Error>> {
    let text = tls_text(&[plain("a.test"), on_port("b.test", json!(PORT_TLS))])?;
    let everything = render_text_capped(&text, &unlimited(usize::MAX))?;
    let total = document_bytes(&everything)?;
    let short = render_text_capped(&text, &unlimited(total / TWO_SERVERS))?;
    assert!(!short.refused.is_empty());
    assert!(short.refused.iter().all(|refusal| refusal.reason == TOO_MANY_BYTES));
    let roomy = render_text_capped(&text, &unlimited(total * TWO_SERVERS))?;
    assert!(roomy.refused.is_empty());
    Ok(())
}


#[test]
fn the_default_listener_counts_for_the_loop_check_when_every_route_names_a_port() -> Result<(), Box<dyn Error>> {
    let rendered = render_text(&tls_text(&[
        json!({"hosts": ["a.test"], "backends": [format!("127.0.0.1:{TLS_PORT}")], "listen_port": PORT_A}),
        on_port("b.test", json!(PORT_B)),
    ])?)?;
    assert_eq!(reasons(&rendered), [(FIRST, BAD_BACKEND)]);
    assert_eq!(server_names(&rendered), ["main", "port9002", "redirect80"]);
    Ok(())
}
