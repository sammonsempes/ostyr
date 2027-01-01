#![cfg(unix)]
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::error::Error;
use std::fs;
use std::path::Path;
use waf::error::WafError;
use waf::limits::{
    APPSEC_DIAL, BAD_FORWARD_AUTH, NO_FORWARD_AUTH_SECTION, RESERVED_EXCHANGE_PATH, SSO_COOKIE_PATTERN, SSO_EXCHANGE_PATH, UNPROTECTED_HOST,
    VERIFY_PATH,
};
use waf::model::{Budget, RawForwardAuth};
use waf::order::{TOO_MANY_BYTES, TOO_MANY_RENDERED};
use waf::render::{render_text, render_text_capped, render_text_in};
use waf::tls::system_now;
use waf::validate::{check_auth_loop, check_forward_auth_in, MALFORMED};


const CA_PEM: &str = "tests/fixtures/auth_ca.pem";


const GOLDEN_PLAIN: &str = "forward_auth";


const GOLDEN_SECURED: &str = "forward_auth_crowdsec_tls";


const AUTH_HOST: &str = "127.0.0.1:9443";


const SERVER_NAME: &str = "auth.internal";


const MAIN_ROUTES: &str = "/apps/http/servers/main/routes";


const PLAIN_UPSTREAMS: usize = 11;


const EXCHANGE_AT: usize = 2;


const PROTECTED_AT: usize = 3;


const GUARDED_ROUTES: usize = 5;


const GUARD_AT: usize = 3;


const UPSTREAM_AT: usize = 3;


const STATUS_CLASS: u16 = 2;


const REPLY_ROUTES: usize = 5;


const LAST_REPLY_ROUTE: usize = 4;


const SECOND_PORT: u16 = 9090;


const THIRD_PORT: u16 = 9091;


const AUTH_PORT: u16 = 9443;


const ROUTES_WITH_FIXED: usize = 5;


const NOT_A_HOST: u8 = 7;


const FIRST: usize = 0;


const SECOND: usize = 1;


const THIRD: usize = 2;


const LAST_INDEX: usize = 3;


static NULL: Value = Value::Null;


fn at<'a>(value: &'a Value, pointer: &str) -> &'a Value {
    value.pointer(pointer).unwrap_or(&NULL)
}


fn ca_in(dir: &Path) -> Result<String, Box<dyn Error>> {
    let path = dir.join("auth-ca.pem");
    fs::copy(CA_PEM, &path)?;
    Ok(path.to_string_lossy().into_owned())
}


fn section(ca: &str) -> Value {
    json!({"backend": AUTH_HOST, "ca_file": ca, "server_name": SERVER_NAME})
}


fn protected(host: &str) -> Value {
    json!({"hosts": [host], "backends": ["10.0.0.1:9001"], "forward_auth": true})
}


fn open(host: &str) -> Value {
    json!({"hosts": [host], "backends": ["10.0.0.2:9002"]})
}


fn file(ca: &str, routes: &[Value]) -> String {
    json!({"forward_auth": section(ca), "routes": routes}).to_string()
}


fn reasons_of(text: &str) -> Result<Vec<&'static str>, Box<dyn Error>> {
    Ok(render_text(text)?.refused.iter().map(|refusal| refusal.reason).collect())
}


fn config_of(text: &str) -> Result<Value, Box<dyn Error>> {
    Ok(serde_json::to_value(&render_text(text)?.config)?)
}


fn routes_of(config: &Value) -> Result<&Vec<Value>, Box<dyn Error>> {
    Ok(config.pointer(MAIN_ROUTES).and_then(Value::as_array).ok_or("no main routes")?)
}


fn handler_names(route: &Value) -> Vec<String> {
    route.get("handle").and_then(Value::as_array).map_or_else(Vec::new, |list| {
        list.iter()
            .filter_map(|step| step.get("handler").and_then(Value::as_str).map(str::to_owned))
            .collect()
    })
}


fn golden(name: &str) -> Result<(), Box<dyn Error>> {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
    let ca = ca_in(dir.path())?;
    let text = fs::read_to_string(format!("tests/fixtures/{name}.yaml"))?.replace("@AUTH_CA@", &ca);
    let rendered = render_text(&text)?;
    let expected: Value = serde_json::from_str(&fs::read_to_string(format!("tests/fixtures/{name}.json"))?)?;
    assert_eq!(serde_json::to_value(&rendered.config)?, expected);
    assert!(rendered.refused.is_empty());
    Ok(())
}


#[test]
fn the_plain_golden_matches() -> Result<(), Box<dyn Error>> {
    golden(GOLDEN_PLAIN)
}


#[test]
fn the_crowdsec_tls_golden_matches() -> Result<(), Box<dyn Error>> {
    golden(GOLDEN_SECURED)
}


#[test]
fn a_route_without_the_option_renders_as_before_the_section_existed() -> Result<(), Box<dyn Error>> {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
    let ca = ca_in(dir.path())?;
    let plain = json!({"routes": [open("a.test")]}).to_string();
    let with_section = file(&ca, &[open("a.test")]);
    let with_false = json!({"routes": [{"hosts": ["a.test"], "backends": ["10.0.0.2:9002"], "forward_auth": false}]}).to_string();
    assert_eq!(config_of(&plain)?, config_of(&with_section)?);
    assert_eq!(config_of(&plain)?, config_of(&with_false)?);
    Ok(())
}


#[test]
fn a_protected_route_runs_guards_then_the_auth_call_then_the_upstream() -> Result<(), Box<dyn Error>> {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
    let ca = ca_in(dir.path())?;
    let text = json!({"crowdsec": {"enabled": true}, "forward_auth": section(&ca), "routes": [protected("a.test")]}).to_string();
    let config = config_of(&text)?;
    let names: Vec<Vec<String>> = routes_of(&config)?.iter().map(handler_names).collect();
    assert_eq!(
        names.get(PROTECTED_AT),
        Some(
            &["crowdsec", "appsec", "map", "headers", "reverse_proxy", "reverse_proxy"]
                .map(str::to_owned)
                .to_vec()
        )
    );
    assert_eq!(
        names.get(EXCHANGE_AT),
        Some(&["crowdsec", "appsec", "map", "headers", "reverse_proxy"].map(str::to_owned).to_vec())
    );
    Ok(())
}


#[test]
fn the_spoofed_fields_are_deleted_in_their_own_handler_never_in_the_upstream_proxy() -> Result<(), Box<dyn Error>> {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
    let ca = ca_in(dir.path())?;
    let config = config_of(&file(&ca, &[protected("a.test")]))?;
    let route = routes_of(&config)?.get(PROTECTED_AT).ok_or("no protected route")?;
    let steps = route.get("handle").and_then(Value::as_array).ok_or("no handlers")?;
    let guard = steps.get(1).ok_or("no guard")?;
    assert_eq!(*at(guard, "/handler"), "headers");
    assert_eq!(*at(guard, "/request/delete/0"), "Remote*");
    let upstream = steps.get(UPSTREAM_AT).ok_or("no upstream proxy")?;
    assert!(at(upstream, "/headers/request").get("delete") == Some(&json!(["X-Forwarded-For"])));
    assert!(!upstream.to_string().contains("Remote-User"));
    Ok(())
}


fn routes_naming<'a>(config: &'a Value, hosts: &[&str]) -> Vec<&'a Value> {
    config
        .pointer("/apps/http/servers")
        .and_then(Value::as_object)
        .into_iter()
        .flat_map(|servers| servers.values())
        .filter_map(|server| server.get("routes").and_then(Value::as_array))
        .flatten()
        .filter(|route| at(route, "/match/0/host/0").as_str().is_some_and(|host| hosts.contains(&host)))
        .collect()
}


#[test]
fn every_protected_route_and_exchange_route_holds_the_whole_spoof_guard_before_the_auth_call() -> Result<(), Box<dyn Error>> {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
    let ca = ca_in(dir.path())?;
    let elsewhere = json!({"hosts": ["b.test"], "backends": ["10.0.0.1:9001"], "listen_port": SECOND_PORT, "forward_auth": true});
    let pinned = json!({
        "hosts": ["c.test"],
        "backends": ["10.0.0.3:9003"],
        "forward_auth": true,
        "upstream_tls": {"ca_file": ca, "server_name": "backend.test"}
    });
    let routes = [protected("a.test"), elsewhere, pinned, open("o.test")];
    let config = config_of(&json!({"crowdsec": {"enabled": true}, "forward_auth": section(&ca), "routes": routes}).to_string())?;
    let expected = json!({
        "handler": "headers",
        "request": {
            "delete": [
                "Remote*", "X-Forwarded-Method", "X-Forwarded-Uri", "X-Original-URL", "X-Rewrite-URL",
                "*!*", "*#*", "*$*", "*%*", "*&*", "*'*", "***", "*+*", "*^*", "*`*", "*|*", "*~*", "*_*", "*.*"
            ],
            "replace": {
                "Connection": [{"search_regexp": "(?i)remote[^,]*", "replace": ""}],
                "Upgrade": [{"search_regexp": "(?i)^(?:[ \\t]*(websocket)[ \\t]*|.*)$", "replace": "$1"}]
            }
        }
    });
    let guarded = routes_naming(&config, &["a.test", "b.test", "c.test"]);
    assert_eq!(guarded.len(), GUARDED_ROUTES);
    guarded.iter().for_each(|route| {
        let names = handler_names(route);
        assert_eq!(names.iter().position(|name| name == "reverse_proxy"), Some(GUARD_AT + 1), "{route}");
        assert_eq!(names.iter().filter(|name| *name == "headers").count(), 1, "{route}");
        assert_eq!(*at(route, &format!("/handle/{GUARD_AT}")), expected, "{route}");
    });
    let unguarded = routes_naming(&config, &["o.test"]);
    assert_eq!(unguarded.len(), 1);
    unguarded
        .iter()
        .for_each(|route| assert!(!handler_names(route).contains(&"headers".to_owned()), "{route}"));
    Ok(())
}


#[test]
fn the_auth_call_is_verified_tls_with_the_adapt_expansion_and_its_departures() -> Result<(), Box<dyn Error>> {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
    let ca = ca_in(dir.path())?;
    let config = config_of(&file(&ca, &[protected("a.test")]))?;
    let route = routes_of(&config)?.get(PROTECTED_AT).ok_or("no protected route")?;
    let call = route.pointer("/handle/2").ok_or("no auth call")?;
    assert_eq!(*at(call, "/upstreams"), json!([{"dial": AUTH_HOST}]));
    assert_eq!(*at(call, "/rewrite"), json!({"method": "GET", "uri": VERIFY_PATH}));
    assert_eq!(*at(call, "/health_checks/active/uri"), "/health");
    assert_eq!(*at(call, "/health_checks/active/interval"), "10s");
    assert_eq!(*at(call, "/health_checks/active/headers"), json!({"Forwarded": ["for=0.0.0.0"]}));
    assert_eq!(*at(call, "/transport/tls/server_name"), SERVER_NAME);
    assert_eq!(*at(call, "/transport/dial_timeout"), "3s");
    assert_eq!(*at(call, "/transport/response_header_timeout"), "5s");
    assert!(!call.to_string().contains("insecure_skip_verify"));
    assert_eq!(
        *at(call, "/headers/request"),
        json!({
            "set": {
                "Forwarded": ["{ostyr_forwarded}"],
                "X-Forwarded-Host": ["{http.request.host}"],
                "X-Forwarded-Method": ["{http.request.method}"],
                "X-Forwarded-Uri": ["{http.request.uri}"],
                "X-Ostyr-Proxied": ["1"]
            },
            "delete": ["X-Forwarded-For"]
        })
    );
    let reply = call.pointer("/handle_response/0").ok_or("no handle_response")?;
    assert_eq!(
        *at(reply, "/match"),
        json!({"status_code": [STATUS_CLASS], "headers": {"Remote-User": ["*"]}})
    );
    let steps = at(reply, "/routes").as_array().ok_or("no reply routes")?;
    assert_eq!(steps.len(), REPLY_ROUTES);
    assert_eq!(steps.first(), Some(&json!({"handle": [{"handler": "vars"}]})));
    assert_eq!(
        steps.get(LAST_REPLY_ROUTE),
        Some(&json!({
            "match": [{"not": [{"vars": {"{http.reverse_proxy.header.Remote-User}": [""]}}]}],
            "handle": [{"handler": "headers", "request": {"set": {"Remote-User": ["{http.reverse_proxy.header.Remote-User}"]}}}]
        }))
    );
    assert_eq!(
        steps.get(1),
        Some(&json!({"handle": [{"handler": "headers", "request": {"delete": ["Remote-Groups"]}}]}))
    );
    Ok(())
}


#[test]
fn the_ipv6_form_is_a_quoted_bracketed_address_and_the_default_is_the_ipv4_form() -> Result<(), Box<dyn Error>> {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
    let ca = ca_in(dir.path())?;
    let config = config_of(&file(&ca, &[protected("a.test")]))?;
    let map = config.pointer("/apps/http/servers/main/routes/3/handle/0").ok_or("no map")?;
    assert_eq!(
        map,
        &json!({
            "handler": "map",
            "source": "{http.request.remote.host}",
            "destinations": ["{ostyr_forwarded}"],
            "mappings": [{"input_regexp": "^(.*:.*)$", "outputs": ["for=\"[${1}]\""]}],
            "defaults": ["for={http.request.remote.host}"]
        })
    );
    let upstream = config.pointer("/apps/http/servers/main/routes/3/handle/3").ok_or("no upstream")?;
    assert_eq!(*at(upstream, "/headers/request/set/Forwarded"), json!(["for={http.request.remote.host}"]));
    Ok(())
}


#[test]
fn the_session_cookie_is_stripped_from_the_upstream_request_of_a_protected_route_only() -> Result<(), Box<dyn Error>> {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
    let ca = ca_in(dir.path())?;
    let config = config_of(&file(&ca, &[protected("a.test"), open("b.test")]))?;
    let routes = routes_of(&config)?;
    let strip = json!({"Cookie": [{"search_regexp": SSO_COOKIE_PATTERN, "replace": ""}]});
    let find = |host: &str| {
        routes
            .iter()
            .find(|route| route.pointer("/match/0/host/0") == Some(&json!(host)) && route.pointer("/match/0/path").is_none())
    };
    let proxied = find("a.test")
        .and_then(|route| route.pointer("/handle/3"))
        .ok_or("no protected upstream")?;
    assert_eq!(*at(proxied, "/headers/request/replace"), strip);
    let auth_call = find("a.test").and_then(|route| route.pointer("/handle/2")).ok_or("no auth call")?;
    assert!(at(auth_call, "/headers/request").get("replace").is_none());
    let unprotected = find("b.test").and_then(|route| route.pointer("/handle/0")).ok_or("no open upstream")?;
    assert!(at(unprotected, "/headers/request").get("replace").is_none());
    assert_eq!(SSO_COOKIE_PATTERN, "(^|;)[ \\t]*__Host-ostyr-sso(-start)?[ \\t]*=[^;]*");
    Ok(())
}


#[test]
fn the_exchange_route_sits_right_after_the_upgrade_route_and_never_sends_the_client_path() -> Result<(), Box<dyn Error>> {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
    let ca = ca_in(dir.path())?;
    let routes = [protected("B.test"), protected("a.test"), open("c.test")];
    let text = json!({"crowdsec": {"enabled": true}, "forward_auth": section(&ca), "routes": routes}).to_string();
    let config = config_of(&text)?;
    let exchange = routes_of(&config)?.get(EXCHANGE_AT).ok_or("no exchange route")?;
    assert_eq!(
        *at(exchange, "/match"),
        json!([{"host": ["a.test", "b.test"], "path": [SSO_EXCHANGE_PATH]}])
    );
    assert_eq!(
        handler_names(exchange),
        ["crowdsec", "appsec", "map", "headers", "reverse_proxy"].map(str::to_owned).to_vec()
    );
    let call = exchange.pointer("/handle/4").ok_or("no exchange call")?;
    assert_eq!(*at(call, "/rewrite"), json!({"uri": "/.ostyr/sso/exchange?{http.request.uri.query}"}));
    assert!(call.get("handle_response").is_none());
    assert_eq!(*at(call, "/upstreams"), json!([{"dial": AUTH_HOST}]));
    assert_eq!(*at(call, "/transport/tls/server_name"), SERVER_NAME);
    assert_eq!(*at(call, "/headers/request/set/Forwarded"), json!(["{ostyr_forwarded}"]));
    assert_eq!(*at(call, "/headers/request/set/X-Forwarded-Host"), json!(["{http.request.host}"]));
    assert!(at(call, "/headers/request/set").get("X-Forwarded-Uri").is_none());
    assert_eq!(SSO_EXCHANGE_PATH, "/.ostyr/sso/exchange");
    assert_eq!(VERIFY_PATH, "/verify");
    Ok(())
}


#[test]
fn a_server_without_a_protected_route_gets_no_exchange_route_and_each_port_gets_its_own() -> Result<(), Box<dyn Error>> {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
    let ca = ca_in(dir.path())?;
    let on_port = json!({"hosts": ["p.test"], "backends": ["10.0.0.3:9003"], "forward_auth": true, "listen_port": SECOND_PORT});
    let config = config_of(&file(&ca, &[open("a.test"), on_port, open("q.test")]))?;
    let main = routes_of(&config)?;
    assert_eq!(main.len(), ROUTES_WITH_FIXED);
    assert!(main
        .iter()
        .all(|route| route.pointer("/match/0/path/0") != Some(&json!(SSO_EXCHANGE_PATH))));
    let other = config.pointer("/apps/http/servers/port9090/routes/2").ok_or("no exchange on the port")?;
    assert_eq!(*at(other, "/match"), json!([{"host": ["p.test"], "path": [SSO_EXCHANGE_PATH]}]));
    Ok(())
}


#[test]
fn a_route_value_is_a_strict_boolean() -> Result<(), Box<dyn Error>> {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
    let ca = ca_in(dir.path())?;
    [json!(null), json!("true"), json!({}), json!(1), json!([true])]
        .iter()
        .try_for_each(|value| -> Result<(), Box<dyn Error>> {
            let route = json!({"hosts": ["a.test"], "backends": ["10.0.0.1:9001"], "forward_auth": value});
            assert_eq!(reasons_of(&file(&ca, &[route]))?, vec![MALFORMED], "{value}");
            Ok(())
        })
}


#[test]
fn a_protected_route_without_the_section_is_refused_alone_and_leaves_its_host_protected() -> Result<(), Box<dyn Error>> {
    let text = json!({"routes": [protected("a.test"), open("a.test"), open("b.test")]}).to_string();
    let rendered = render_text(&text)?;
    assert_eq!(
        rendered.refused.iter().map(|refusal| (refusal.index, refusal.reason)).collect::<Vec<_>>(),
        vec![(0, NO_FORWARD_AUTH_SECTION), (1, UNPROTECTED_HOST)]
    );
    let config = serde_json::to_value(&rendered.config)?;
    assert_eq!(routes_of(&config)?.len(), ROUTES_WITH_FIXED - 1);
    Ok(())
}


#[test]
fn an_unprotected_route_on_a_protected_host_is_refused_whatever_the_file_order_or_the_port() -> Result<(), Box<dyn Error>> {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
    let ca = ca_in(dir.path())?;
    let elsewhere = json!({"hosts": ["a.test"], "backends": ["10.0.0.2:9002"], "listen_port": THIRD_PORT});
    let sibling = json!({"hosts": ["a.test"], "paths": ["/x"], "backends": ["10.0.0.2:9002"]});
    let first = rendered_refusals(&file(&ca, &[sibling.clone(), protected("a.test")]))?;
    let last = rendered_refusals(&file(&ca, &[protected("a.test"), sibling]))?;
    let port = rendered_refusals(&file(&ca, &[protected("a.test"), elsewhere]))?;
    assert_eq!(first, vec![(0, UNPROTECTED_HOST)]);
    assert_eq!(last, vec![(1, UNPROTECTED_HOST)]);
    assert_eq!(port, vec![(1, UNPROTECTED_HOST)]);
    Ok(())
}


fn rendered_refusals(text: &str) -> Result<Vec<(usize, &'static str)>, Box<dyn Error>> {
    Ok(render_text(text)?.refused.iter().map(|refusal| (refusal.index, refusal.reason)).collect())
}


#[test]
fn a_protected_route_refused_for_another_reason_still_protects_its_host() -> Result<(), Box<dyn Error>> {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
    let ca = ca_in(dir.path())?;
    let broken = json!({"hosts": ["a.test", "Z.TEST", NOT_A_HOST, "bad host"], "backends": ["not a backend"], "forward_auth": true});
    let refused = rendered_refusals(&file(&ca, &[broken, open("a.test"), open("z.test"), open("fine.test")]))?;
    assert_eq!(refused.iter().map(|(index, _)| *index).collect::<Vec<_>>(), vec![FIRST, SECOND, THIRD]);
    assert_eq!(refused.get(1).map(|(_, reason)| *reason), Some(UNPROTECTED_HOST));
    Ok(())
}


#[test]
fn a_route_on_the_reserved_exchange_path_is_refused_alone() -> Result<(), Box<dyn Error>> {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
    let ca = ca_in(dir.path())?;
    ["/.ostyr/sso/exchange", "/.OSTYR/sso/exchange/"]
        .iter()
        .try_for_each(|path| -> Result<(), Box<dyn Error>> {
            let route = json!({"hosts": ["a.test"], "paths": [path], "backends": ["10.0.0.1:9001"], "forward_auth": true});
            let refused = rendered_refusals(&file(&ca, &[route, protected("b.test")]))?;
            assert_eq!(refused, vec![(0, RESERVED_EXCHANGE_PATH)], "{path}");
            Ok(())
        })?;
    let nested = json!({"hosts": ["a.test"], "paths": ["/.ostyr/sso/exchange/x", "/.ostyr"], "backends": ["10.0.0.1:9001"], "forward_auth": true});
    assert!(rendered_refusals(&file(&ca, &[nested]))?.is_empty());
    Ok(())
}


#[test]
fn every_bad_section_refuses_the_whole_file_with_a_fixed_text() -> Result<(), Box<dyn Error>> {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
    let ca = ca_in(dir.path())?;
    let missing = dir.path().join("missing.pem").to_string_lossy().into_owned();
    let bad_sections = [
        json!({"backend": "localhost:2019", "ca_file": ca, "server_name": SERVER_NAME}),
        json!({"backend": "127.0.0.1:8080", "ca_file": ca, "server_name": SERVER_NAME}),
        json!({"backend": "crowdsec:9000", "ca_file": ca, "server_name": SERVER_NAME}),
        json!({"backend": "-x:9443", "ca_file": ca, "server_name": SERVER_NAME}),
        json!({"backend": "auth.internal", "ca_file": ca, "server_name": SERVER_NAME}),
        json!({"backend": "127.0.0.1:9090", "ca_file": ca, "server_name": SERVER_NAME}),
        json!({"backend": AUTH_HOST, "ca_file": missing, "server_name": SERVER_NAME}),
        json!({"backend": AUTH_HOST, "ca_file": "relative.pem", "server_name": SERVER_NAME}),
        json!({"backend": AUTH_HOST, "ca_file": ca, "server_name": "bad name"}),
    ];
    bad_sections.iter().try_for_each(|bad| -> Result<(), Box<dyn Error>> {
        let on_listener = json!({"hosts": ["l.test"], "backends": ["10.0.0.9:9009"], "listen_port": SECOND_PORT});
        let text = json!({"forward_auth": bad, "routes": [protected("a.test"), on_listener]}).to_string();
        match render_text(&text) {
            Err(WafError::BadForwardAuth(reason)) => {
                assert_eq!(reason, BAD_FORWARD_AUTH);
                assert!(!reason.contains("localhost") && !reason.contains(&ca));
                Ok(())
            }
            other => Err(format!("{bad}: {other:?}").into()),
        }
    })
}


#[test]
fn a_malformed_section_is_a_configuration_error() -> Result<(), Box<dyn Error>> {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
    let ca = ca_in(dir.path())?;
    let bad = [
        json!({"backend": AUTH_HOST, "ca_file": ca, "server_name": SERVER_NAME, "insecure_skip_verify": true}),
        json!({"backend": AUTH_HOST, "ca_file": ca}),
        json!({"backend": AUTH_HOST, "ca_file": null, "server_name": SERVER_NAME}),
        json!("auth"),
    ];
    bad.iter().try_for_each(|section| -> Result<(), Box<dyn Error>> {
        let text = json!({"forward_auth": section, "routes": [protected("a.test")]}).to_string();
        assert!(matches!(render_text(&text), Err(WafError::Config(_))), "{section}");
        Ok(())
    })
}


#[test]
fn the_section_ca_file_must_sit_in_the_routes_directory() -> Result<(), Box<dyn Error>> {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
    let elsewhere = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
    let ca = ca_in(dir.path())?;
    let stray = ca_in(elsewhere.path())?;
    let budget = Budget {
        upstreams: usize::MAX,
        bytes: usize::MAX,
    };
    let inside = render_text_in(&file(&ca, &[protected("a.test")]), &budget, system_now, Some(dir.path()))?;
    assert!(inside.refused.is_empty());
    let outside = render_text_in(&file(&stray, &[protected("a.test")]), &budget, system_now, Some(dir.path()));
    assert!(matches!(outside, Err(WafError::BadForwardAuth(BAD_FORWARD_AUTH))));
    Ok(())
}


#[test]
fn the_section_checks_are_public_and_fixed() -> Result<(), Box<dyn Error>> {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
    let ca = ca_in(dir.path())?;
    let raw = |backend: &str| RawForwardAuth {
        backend: backend.to_owned(),
        ca_file: ca.clone(),
        server_name: SERVER_NAME.to_owned(),
    };
    let auth = check_forward_auth_in(raw(AUTH_HOST), None)?;
    assert_eq!(auth.backend, AUTH_HOST);
    assert_eq!(check_forward_auth_in(raw("localhost:2019"), None), Err(BAD_FORWARD_AUTH));
    assert_eq!(check_auth_loop(&auth, &BTreeSet::from([AUTH_PORT])), Err(BAD_FORWARD_AUTH));
    assert_eq!(check_auth_loop(&auth, &BTreeSet::from([AUTH_PORT + 1])), Ok(()));
    Ok(())
}


#[test]
fn the_golden_counts_exactly_in_bytes_and_in_upstreams() -> Result<(), Box<dyn Error>> {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
    let ca = ca_in(dir.path())?;
    let text = fs::read_to_string(format!("tests/fixtures/{GOLDEN_PLAIN}.yaml"))?.replace("@AUTH_CA@", &ca);
    let budget = |upstreams: usize, bytes: usize| Budget { upstreams, bytes };
    let everything = render_text_capped(&text, &budget(usize::MAX, usize::MAX))?;
    let total = serde_json::to_vec_pretty(&everything.config)?.len() + 1;
    assert!(render_text_capped(&text, &budget(usize::MAX, total))?.refused.is_empty());
    let short = render_text_capped(&text, &budget(usize::MAX, total - 1))?;
    assert_eq!(
        short.refused.iter().map(|refusal| (refusal.index, refusal.reason)).collect::<Vec<_>>(),
        vec![(LAST_INDEX, TOO_MANY_BYTES)]
    );
    assert!(render_text_capped(&text, &budget(PLAIN_UPSTREAMS, usize::MAX))?.refused.is_empty());
    let fewer = render_text_capped(&text, &budget(PLAIN_UPSTREAMS - 1, usize::MAX))?;
    assert_eq!(
        fewer.refused.iter().map(|refusal| (refusal.index, refusal.reason)).collect::<Vec<_>>(),
        vec![(LAST_INDEX, TOO_MANY_RENDERED)]
    );
    Ok(())
}


#[test]
fn a_new_protected_host_grows_the_exchange_route_and_the_count_follows_it() -> Result<(), Box<dyn Error>> {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
    let ca = ca_in(dir.path())?;
    let text = file(&ca, &[protected("a.test"), protected("bb.test"), protected("a.test")]);
    let everything = render_text_capped(
        &text,
        &Budget {
            upstreams: usize::MAX,
            bytes: usize::MAX,
        },
    )?;
    let total = serde_json::to_vec_pretty(&everything.config)?.len() + 1;
    let exact = render_text_capped(
        &text,
        &Budget {
            upstreams: usize::MAX,
            bytes: total,
        },
    )?;
    let short = render_text_capped(
        &text,
        &Budget {
            upstreams: usize::MAX,
            bytes: total - 1,
        },
    )?;
    assert_eq!(exact.refused.len(), 1);
    assert_eq!(short.refused.len(), THIRD);
    Ok(())
}


#[test]
fn only_a_true_declaration_with_valid_hosts_protects_a_host() -> Result<(), Box<dyn Error>> {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
    let ca = ca_in(dir.path())?;
    let declared_false = json!({"hosts": ["a.test"], "backends": ["10.0.0.1:9001"], "forward_auth": false});
    let no_hosts = json!({"backends": ["10.0.0.1:9001"], "forward_auth": true});
    let refused = rendered_refusals(&file(
        &ca,
        &[
            declared_false,
            no_hosts,
            json!({"hosts": ["a.test"], "paths": ["/y"], "backends": ["10.0.0.2:9002"]}),
        ],
    ))?;
    assert_eq!(refused.len(), 1);
    assert!(refused.iter().all(|(_, reason)| *reason != UNPROTECTED_HOST));
    Ok(())
}


#[test]
fn a_mistyped_declaration_protects_its_host_and_is_refused_by_name() -> Result<(), Box<dyn Error>> {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
    let ca = ca_in(dir.path())?;
    [json!("true"), json!(1), json!("yes"), json!({}), json!([]), json!(0), json!("")]
        .iter()
        .try_for_each(|value| -> Result<(), Box<dyn Error>> {
            let typo = json!({"hosts": ["a.test"], "backends": ["10.0.0.1:9001"], "forward_auth": value});
            let refused = rendered_refusals(&file(&ca, &[typo, open("a.test")]))?;
            assert_eq!(refused, vec![(0, MALFORMED), (1, UNPROTECTED_HOST)], "{value}");
            Ok(())
        })
}


#[test]
fn a_false_or_null_declaration_does_not_protect_its_host() -> Result<(), Box<dyn Error>> {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
    let ca = ca_in(dir.path())?;
    let null_route = json!({"hosts": ["a.test"], "paths": ["/n"], "backends": ["10.0.0.1:9001"], "forward_auth": null});
    let false_route = json!({"hosts": ["a.test"], "paths": ["/f"], "backends": ["10.0.0.1:9001"], "forward_auth": false});
    let with_null = rendered_refusals(&file(&ca, &[null_route, open("a.test")]))?;
    let with_false = rendered_refusals(&file(&ca, &[false_route, open("a.test")]))?;
    assert_eq!(with_null, vec![(0, MALFORMED)]);
    assert!(with_false.is_empty());
    Ok(())
}


#[test]
fn no_rendered_proxy_has_a_flush_interval() -> Result<(), Box<dyn Error>> {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
    let ca = ca_in(dir.path())?;
    let text = json!({"crowdsec": {"enabled": true}, "forward_auth": section(&ca), "routes": [protected("a.test"), open("b.test")]}).to_string();
    let config = config_of(&text)?.to_string();
    [AUTH_HOST, "10.0.0.1:9001", "10.0.0.2:9002", APPSEC_DIAL]
        .iter()
        .for_each(|dial| assert!(config.contains(&format!("\"dial\":\"{dial}\"")), "{dial}"));
    assert!(!config.contains("flush_interval"));
    Ok(())
}
