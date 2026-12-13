use serde_json::{json, Value};
use std::error::Error;
use waf::render::{redirect_server, render_text};


const TLS_ROUTES: &str = "tls:\n  issuer: internal\nroutes:\n  - hosts: [app.test]\n    backends: [\"127.0.0.1:9001\"]\n";


const PLAIN_ROUTES: &str = "routes:\n  - hosts: [app.test]\n    backends: [\"127.0.0.1:9001\"]\n";


const CROWDSEC_TLS_ROUTES: &str =
    "tls:\n  issuer: internal\ncrowdsec:\n  enabled: true\nroutes:\n  - hosts: [app.test]\n    backends: [\"127.0.0.1:9001\"]\n";


const PERMANENT_REDIRECT: u16 = 308;


const REDIRECT_ROUTE_COUNT: usize = 1;


const MAIN_HEADER_CAP: u64 = 65_536;


fn server_of(text: &str, name: &str) -> Result<Option<Value>, Box<dyn Error>> {
    let rendered = render_text(text)?;
    Ok(serde_json::to_value(&rendered.config)?
        .pointer(&format!("/apps/http/servers/{name}"))
        .cloned())
}


#[test]
fn a_tls_file_renders_one_bounded_redirect_server_on_port_80() -> Result<(), Box<dyn Error>> {
    let server = server_of(TLS_ROUTES, "redirect80")?.ok_or("no redirect80 server")?;
    assert_eq!(server.pointer("/listen"), Some(&json!([":80"])));
    assert_eq!(server.pointer("/read_header_timeout"), Some(&json!("10s")));
    assert_eq!(server.pointer("/read_timeout"), Some(&json!("30s")));
    assert_eq!(server.pointer("/write_timeout"), Some(&json!("120s")));
    assert_eq!(server.pointer("/idle_timeout"), Some(&json!("30s")));
    assert_eq!(server.pointer("/max_header_bytes"), Some(&json!(MAIN_HEADER_CAP)));
    assert_eq!(server.pointer("/protocols"), Some(&json!(["h1"])));
    assert_eq!(server.pointer("/automatic_https"), Some(&json!({"disable": true})));
    assert!(server.pointer("/tls_connection_policies").is_none());
    assert!(server.pointer("/logs").is_none());
    Ok(())
}


#[test]
fn the_only_route_is_a_308_to_the_same_host_and_uri_over_https() -> Result<(), Box<dyn Error>> {
    let server = server_of(TLS_ROUTES, "redirect80")?.ok_or("no redirect80 server")?;
    let routes = server.pointer("/routes").and_then(Value::as_array).ok_or("no routes")?;
    assert_eq!(routes.len(), REDIRECT_ROUTE_COUNT);
    assert_eq!(
        routes.first(),
        Some(&json!({
            "handle": [{
                "handler": "static_response",
                "status_code": PERMANENT_REDIRECT,
                "headers": {"Location": ["https://{http.request.host}{http.request.uri}"]}
            }]
        }))
    );
    Ok(())
}


#[test]
fn the_https_servers_leave_the_redirect_to_the_rendered_server() -> Result<(), Box<dyn Error>> {
    let main = server_of(TLS_ROUTES, "main")?.ok_or("no main server")?;
    assert_eq!(main.pointer("/automatic_https"), Some(&json!({"disable_redirects": true})));
    Ok(())
}


#[test]
fn a_file_without_tls_has_no_redirect_server() -> Result<(), Box<dyn Error>> {
    assert!(server_of(PLAIN_ROUTES, "redirect80")?.is_none());
    Ok(())
}


#[test]
fn the_redirect_server_names_the_access_logger_when_crowdsec_is_enabled() -> Result<(), Box<dyn Error>> {
    let server = server_of(CROWDSEC_TLS_ROUTES, "redirect80")?.ok_or("no redirect80 server")?;
    let main = server_of(CROWDSEC_TLS_ROUTES, "main")?.ok_or("no main server")?;
    assert!(server.pointer("/logs/default_logger_name").is_some());
    assert_eq!(server.pointer("/logs"), main.pointer("/logs"));
    assert_eq!(serde_json::to_value(redirect_server(true))?.pointer("/logs"), server.pointer("/logs"));
    Ok(())
}
