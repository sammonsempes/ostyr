use serde_json::{json, Value};
use std::error::Error;
use std::fs;
use waf::limits::{IDLE_TIMEOUT, MAX_HEADER_BYTES, READ_HEADER_TIMEOUT, READ_TIMEOUT, WRITE_TIMEOUT};
use waf::model::Rendered;
use waf::render::render_text;


const TLS_INTERNAL_YAML: &str = "tests/fixtures/tls_internal.yaml";


const OTHER_PORT: u16 = 9443;


const THIRD_PORT: u16 = 9445;


const HEADER_CAP: u32 = 65_536;


fn routes() -> Value {
    json!([
        {"hosts": ["a.test"], "backends": ["10.0.0.1:9100"]},
        {"hosts": ["b.test"], "backends": ["10.0.0.1:9100"], "listen_port": OTHER_PORT},
        {"hosts": ["c.test"], "backends": ["10.0.0.1:9100"], "listen_port": THIRD_PORT},
    ])
}


fn server_value(rendered: &Rendered, name: &str) -> Result<Value, Box<dyn Error>> {
    let all = serde_json::to_value(&rendered.config)?;
    all.pointer(&format!("/apps/http/servers/{name}"))
        .cloned()
        .ok_or_else(|| format!("no server {name}").into())
}


fn assert_bounds(rendered: &Rendered, shape: &str) -> Result<(), Box<dyn Error>> {
    ["main", "port9443", "port9445"]
        .iter()
        .try_for_each(|name| -> Result<(), Box<dyn Error>> {
            let server = server_value(rendered, name)?;
            assert_eq!(server.pointer("/read_header_timeout"), Some(&json!("10s")), "{shape} {name}");
            assert_eq!(server.pointer("/read_timeout"), Some(&json!("30s")), "{shape} {name}");
            assert_eq!(server.pointer("/idle_timeout"), Some(&json!("30s")), "{shape} {name}");
            assert_eq!(server.pointer("/max_header_bytes"), Some(&json!(HEADER_CAP)), "{shape} {name}");
            assert_eq!(server.pointer("/write_timeout"), Some(&json!("120s")), "{shape} {name}");
            Ok(())
        })
}


#[test]
fn every_server_shape_carries_the_four_read_side_bounds_with_pinned_values() -> Result<(), Box<dyn Error>> {
    assert_eq!(
        (READ_HEADER_TIMEOUT, READ_TIMEOUT, WRITE_TIMEOUT, IDLE_TIMEOUT, MAX_HEADER_BYTES),
        ("10s", "30s", "120s", "30s", HEADER_CAP)
    );
    let plain = render_text(&json!({ "routes": routes() }).to_string())?;
    let tls = fs::read_to_string(TLS_INTERNAL_YAML)?;
    let (section, _) = tls.split_once("routes:").ok_or("fixture without routes")?;
    let secured = render_text(&format!("{section}\nroutes: {}\n", routes()))?;
    let guarded = render_text(&json!({"routes": routes(), "crowdsec": {"enabled": true}}).to_string())?;
    let both = render_text(&format!("{section}\ncrowdsec: {{enabled: true}}\nroutes: {}\n", routes()))?;
    assert_bounds(&plain, "plain")?;
    assert_bounds(&secured, "tls")?;
    assert_bounds(&guarded, "crowdsec")?;
    assert_bounds(&both, "tls and crowdsec")
}


#[test]
fn a_file_with_no_route_still_renders_the_bounds_on_the_default_server() -> Result<(), Box<dyn Error>> {
    let rendered = render_text(&json!({ "routes": [] }).to_string())?;
    let server = server_value(&rendered, "main")?;
    assert_eq!(server.pointer("/read_header_timeout"), Some(&json!("10s")));
    assert_eq!(server.pointer("/max_header_bytes"), Some(&json!(HEADER_CAP)));
    Ok(())
}
