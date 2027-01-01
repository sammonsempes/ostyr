use serde_json::{json, Value};
use std::error::Error;
use std::fs;
use waf::limits::{
    LARGE_NOT_ALLOWED, MAX_LISTEN_PORTS, MAX_RENDERED_BYTES, MAX_RENDERED_UPSTREAMS, NO_FORWARD_AUTH_SECTION, RESERVED_HOST, SITE_WITHOUT_SIGN_IN,
    UNPROTECTED_HOST,
};
use waf::model::{Budget, HostRules, Placement, Rendered};
use waf::order::{TOO_MANY_BYTES, TOO_MANY_LISTEN_PORTS, TOO_MANY_RENDERED};
use waf::render::{render_text, render_text_placed};
use waf::validate::{BAD_BACKEND, MALFORMED, SHADOWED};


const PHOTOS: &str = "photos.example.org";


const FILES: &str = "files.example.org";


const BLOG: &str = "blog.example.org";


const OPEN: [&str; 3] = [PHOTOS, FILES, BLOG];


const BACKEND: &str = "10.0.0.1:9001";


const CA_PEM: &str = "tests/fixtures/ca.pem";


const SECOND: usize = 1;


const THIRD: usize = 2;


const FIRST_PORT: usize = 9_001;


const FIXED_ROUTES: usize = 2;


/// 2^40 bytes per second.
const UNREACHED: u64 = 1_099_511_627_776;


/// 60 s in nanoseconds.
const READ_PAUSE: u64 = 60_000_000_000;


const SENDER_RATE: u64 = 4_096;


/// 120 s in nanoseconds.
const WRITE_PAUSE: u64 = 120_000_000_000;


const LARGEST_UPLOAD: u64 = 9_000_000_000;


const SEARCHED_BYTES: usize = 1_000;


const LIVE_SCRIPT: &str = "tests/live-large-transfers.sh";


const PINNED_MODULES: &str = "../../deploy/compose/image/caddy/modules.env";


fn zero_clock() -> i64 {
    0
}


fn budget(upstreams: usize, bytes: usize) -> Budget {
    Budget { upstreams, bytes }
}


fn full_budget() -> Budget {
    budget(MAX_RENDERED_UPSTREAMS, MAX_RENDERED_BYTES)
}


fn render_in(text: &str, limits: &Budget, refused: &[&str], open: Option<&[&str]>) -> Result<Rendered, Box<dyn Error>> {
    let owned = |names: &[&str]| -> Vec<String> { names.iter().map(|name| (*name).to_owned()).collect() };
    let (refused_names, open_names) = (owned(refused), open.map(owned));
    let placement = Placement { routes: None, front: None };
    let hosts = HostRules {
        refused: &refused_names,
        open: open_names.as_deref(),
        ..HostRules::default()
    };
    Ok(render_text_placed(text, limits, zero_clock, placement, hosts)?)
}


fn render_open(document: &Value) -> Result<Rendered, Box<dyn Error>> {
    render_in(&document.to_string(), &full_budget(), &[], Some(&OPEN))
}


fn plain(host: &str) -> Value {
    json!({"hosts": [host], "backends": [BACKEND]})
}


fn with(route: Value, key: &str, value: Value) -> Value {
    let mut changed = route;
    if let Some(fields) = changed.as_object_mut() {
        fields.insert(key.to_owned(), value);
    }
    changed
}


fn large(host: &str) -> Value {
    with(plain(host), "large_transfers", json!(true))
}


fn auth_section() -> Result<Value, Box<dyn Error>> {
    Ok(json!({"backend": "10.0.0.5:8443", "ca_file": fs::canonicalize(CA_PEM)?, "server_name": "auth.internal"}))
}


fn reasons(rendered: &Rendered) -> Vec<(usize, &'static str)> {
    rendered.refused.iter().map(|refusal| (refusal.index, refusal.reason)).collect()
}


fn servers(rendered: &Rendered) -> Result<Value, Box<dyn Error>> {
    Ok(serde_json::to_value(&rendered.config)?
        .pointer("/apps/http/servers")
        .cloned()
        .ok_or("no servers")?)
}


fn server(rendered: &Rendered, name: &str) -> Result<Value, Box<dyn Error>> {
    Ok(servers(rendered)?.get(name).cloned().ok_or_else(|| format!("no server {name}"))?)
}


fn bounds(server: &Value) -> Value {
    let fields = server.as_object().into_iter().flatten();
    fields
        .filter(|(name, _)| name.starts_with("read_") || name.starts_with("write_") || name.starts_with("idle_"))
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect::<serde_json::Map<String, Value>>()
        .into()
}


fn short_bounds() -> Value {
    json!({"read_header_timeout": "10s", "read_timeout": "30s", "write_timeout": "120s", "idle_timeout": "30s"})
}


fn long_bounds() -> Value {
    json!({
        "read_header_timeout": "10s",
        "read_timeout": "2h",
        "write_timeout": "2h",
        "idle_timeout": "30s",
        "read_idle_timeout": "30s",
        "read_min_rate": UNREACHED,
        "write_idle_timeout": "120s",
        "write_min_rate": UNREACHED,
    })
}


fn own_handlers() -> Vec<Value> {
    vec![
        json!({"handler": "timeouts", "read_timeout": READ_PAUSE, "read_min_rate": SENDER_RATE, "write_timeout": WRITE_PAUSE}),
        json!({"handler": "request_body", "max_size": LARGEST_UPLOAD}),
    ]
}


fn routes_of(server: &Value) -> Result<Vec<Value>, Box<dyn Error>> {
    Ok(server.get("routes").and_then(Value::as_array).cloned().ok_or("no routes")?)
}


fn handlers(route: &Value) -> Vec<&Value> {
    route.get("handle").and_then(Value::as_array).into_iter().flatten().collect()
}


fn names(route: &Value) -> Vec<String> {
    handlers(route)
        .into_iter()
        .filter_map(|handler| handler.get("handler").and_then(Value::as_str))
        .map(str::to_owned)
        .collect()
}


fn holds_own_bounds(route: &Value) -> bool {
    names(route).iter().any(|name| name == "timeouts" || name == "request_body")
}


#[test]
fn the_long_route_begins_with_its_own_bounds_and_its_server_keeps_the_short_ones_for_the_others() -> Result<(), Box<dyn Error>> {
    let document = json!({
        "tls": {"issuer": "internal"},
        "crowdsec": {"enabled": true},
        "forward_auth": auth_section()?,
        "routes": [large(PHOTOS), with(large("notes.example.org"), "forward_auth", json!(true)), plain(BLOG)],
    });
    let rendered = render_open(&document)?;
    assert!(rendered.refused.is_empty());
    let main = server(&rendered, "main")?;
    assert_eq!(bounds(&main), long_bounds());
    let routes = routes_of(&main)?;
    let own: Vec<&Value> = routes.iter().filter(|route| holds_own_bounds(route)).collect();
    let hosts: Vec<Option<&Value>> = own.iter().map(|route| route.pointer("/match/0/host/0")).collect();
    assert_eq!(hosts, [Some(&json!(PHOTOS)), Some(&json!("notes.example.org"))]);
    let expected = own_handlers();
    let first: Vec<&Value> = expected.iter().collect();
    own.iter().for_each(|route| assert!(handlers(route).starts_with(&first), "{route}"));
    let order: Vec<Vec<String>> = own.iter().map(|route| names(route)).collect();
    let open = ["timeouts", "request_body", "crowdsec", "appsec", "reverse_proxy"]
        .map(str::to_owned)
        .to_vec();
    let signed = [
        "timeouts",
        "request_body",
        "crowdsec",
        "appsec",
        "map",
        "headers",
        "reverse_proxy",
        "reverse_proxy",
    ]
    .map(str::to_owned)
    .to_vec();
    assert_eq!(order, [open, signed]);
    assert_eq!(main.to_string().matches("response_header_timeout").count(), FIXED_ROUTES);
    Ok(())
}


#[test]
fn the_other_servers_and_the_other_routes_do_not_move() -> Result<(), Box<dyn Error>> {
    let document = |asked: bool| -> Result<Value, Box<dyn Error>> {
        Ok(json!({
            "tls": {"issuer": "internal"},
            "crowdsec": {"enabled": true},
            "forward_auth": auth_section()?,
            "routes": [
                with(with(plain(PHOTOS), "listen_port", json!(FIRST_PORT)), "large_transfers", json!(asked)),
                with(plain("notes.example.org"), "forward_auth", json!(true)),
                with(plain(BLOG), "listen_port", json!(FIRST_PORT)),
            ],
        }))
    };
    let (asked, today) = (render_open(&document(true)?)?, render_open(&document(false)?)?);
    let changed = server(&asked, "port9001")?;
    let before = server(&today, "port9001")?;
    assert_eq!((bounds(&changed), bounds(&before)), (long_bounds(), short_bounds()));
    ["main", "redirect80", "appsec"]
        .iter()
        .try_for_each(|name| -> Result<(), Box<dyn Error>> {
            assert_eq!(server(&asked, name)?, server(&today, name)?, "{name}");
            Ok(())
        })?;
    let others = |server: &Value| -> Result<Vec<Value>, Box<dyn Error>> {
        Ok(routes_of(server)?
            .into_iter()
            .filter(|route| route.pointer("/match/0/host/0") != Some(&json!(PHOTOS)))
            .collect())
    };
    assert_eq!(others(&changed)?, others(&before)?);
    Ok(())
}


#[test]
fn absent_and_false_render_the_golden_files_byte_for_byte() -> Result<(), Box<dyn Error>> {
    ["two_routes", "tls_internal"].iter().try_for_each(|name| -> Result<(), Box<dyn Error>> {
        let text = fs::read_to_string(format!("tests/fixtures/{name}.yaml"))?;
        let golden = fs::read_to_string(format!("tests/fixtures/{name}.json"))?;
        let written =
            |document: &str| -> Result<String, Box<dyn Error>> { Ok(format!("{}\n", serde_json::to_string_pretty(&render_text(document)?.config)?)) };
        let refusing = text.replace("  - hosts:", "  - large_transfers: false\n    hosts:");
        assert!(refusing.contains("large_transfers"));
        assert_eq!(written(&text)?, golden, "{name}");
        assert_eq!(written(&refusing)?, golden, "{name}");
        Ok(())
    })
}


#[test]
fn only_true_and_false_are_values_of_the_key() -> Result<(), Box<dyn Error>> {
    ["null", "~", "", "\"true\"", "1", "0", "\"yes\"", "2h", "[]", "{}"]
        .iter()
        .try_for_each(|value| -> Result<(), Box<dyn Error>> {
            let text = format!("routes:\n  - hosts: [{PHOTOS}]\n    backends: [\"{BACKEND}\"]\n    large_transfers: {value}\n  - hosts: [{BLOG}]\n    backends: [\"{BACKEND}\"]\n");
            let rendered = render_in(&text, &full_budget(), &[], Some(&OPEN))?;
            assert_eq!(reasons(&rendered), [(0, MALFORMED)], "{value:?}");
            assert_eq!(bounds(&server(&rendered, "main")?), short_bounds(), "{value:?}");
            Ok(())
        })?;
    ["true", "yes"].iter().try_for_each(|value| -> Result<(), Box<dyn Error>> {
        let text = format!("routes:\n  - hosts: [{PHOTOS}]\n    backends: [\"{BACKEND}\"]\n    large_transfers: {value}\n");
        let rendered = render_in(&text, &full_budget(), &[], Some(&OPEN))?;
        assert_eq!(bounds(&server(&rendered, "main")?), long_bounds(), "{value:?}");
        Ok(())
    })?;
    let misspelt = render_open(&json!({"large_transfers": true, "routes": [with(plain(PHOTOS), "large_transfer", json!(true)), plain(BLOG)]}))?;
    assert_eq!(reasons(&misspelt), [(0, MALFORMED)]);
    assert_eq!(bounds(&server(&misspelt, "main")?), short_bounds());
    Ok(())
}


#[test]
fn without_a_list_of_open_hosts_the_route_is_refused_alone_and_shadows_nobody() -> Result<(), Box<dyn Error>> {
    let document = json!({
        "forward_auth": auth_section()?,
        "routes": [large(PHOTOS), plain(PHOTOS), with(large(FILES), "forward_auth", json!(true)), with(plain(BLOG), "large_transfers", json!(false))],
    });
    let platform = render_in(&document.to_string(), &full_budget(), &[], None)?;
    assert_eq!(reasons(&platform), [(0, LARGE_NOT_ALLOWED), (THIRD, LARGE_NOT_ALLOWED)]);
    assert!(platform.refused.iter().all(|refusal| refusal.shadowed_by.is_none()));
    let main = server(&platform, "main")?;
    assert_eq!(bounds(&main), short_bounds());
    assert!(!routes_of(&main)?.iter().any(holds_own_bounds));
    assert!(main.to_string().contains(PHOTOS) && !main.to_string().contains(FILES));
    let empty = json!({"forward_auth": auth_section()?, "routes": [with(large(FILES), "forward_auth", json!(true))]});
    let sites = render_in(&empty.to_string(), &full_budget(), &[], Some(&[]))?;
    assert!(sites.refused.is_empty());
    assert_eq!(bounds(&server(&sites, "main")?), long_bounds());
    Ok(())
}


#[test]
fn the_security_reasons_are_told_before_the_long_transfers() -> Result<(), Box<dyn Error>> {
    let document = json!({
        "forward_auth": auth_section()?,
        "routes": [large("auth.example.org"), large("notes.example.org"), with(plain("notes.example.org"), "forward_auth", json!(true))],
    });
    let platform = render_in(&document.to_string(), &full_budget(), &["auth.example.org"], None)?;
    assert_eq!(reasons(&platform), [(0, RESERVED_HOST), (SECOND, UNPROTECTED_HOST)]);
    let no_section = json!({"routes": [with(large(PHOTOS), "forward_auth", json!(true))]});
    let refused = render_in(&no_section.to_string(), &full_budget(), &[], None)?;
    assert_eq!(reasons(&refused), [(0, NO_FORWARD_AUTH_SECTION)]);
    let forgotten = render_open(&json!({"routes": [large("forgotten.example.org")]}))?;
    assert_eq!(reasons(&forgotten), [(0, SITE_WITHOUT_SIGN_IN)]);
    assert_eq!(bounds(&server(&forgotten, "main")?), short_bounds());
    Ok(())
}


#[test]
fn a_long_route_refused_later_leaves_the_short_bounds() -> Result<(), Box<dyn Error>> {
    let shadowed = render_open(&json!({"routes": [plain(PHOTOS), large(PHOTOS)]}))?;
    assert_eq!(reasons(&shadowed), [(SECOND, SHADOWED)]);
    assert_eq!(bounds(&server(&shadowed, "main")?), short_bounds());

    let looping = render_open(&json!({"routes": [
        with(plain(PHOTOS), "listen_port", json!(FIRST_PORT)),
        {"hosts": [FILES], "backends": [format!("127.0.0.1:{FIRST_PORT}")], "large_transfers": true},
    ]}))?;
    assert_eq!(reasons(&looping), [(SECOND, BAD_BACKEND)]);
    assert_eq!(bounds(&server(&looping, "main")?), short_bounds());

    let full: Vec<Value> = (0..MAX_LISTEN_PORTS)
        .map(|index| {
            with(
                with(plain(BLOG), "listen_port", json!(FIRST_PORT + index)),
                "paths",
                json!([format!("/p{index}")]),
            )
        })
        .chain([large(PHOTOS)])
        .collect();
    let ports = render_open(&json!({ "routes": full }))?;
    assert_eq!(reasons(&ports), [(MAX_LISTEN_PORTS, TOO_MANY_LISTEN_PORTS)]);
    assert_eq!(servers(&ports)?.to_string().matches("\"2h\"").count(), 0);

    let text = json!({"routes": [plain(BLOG), large(PHOTOS)]}).to_string();
    let upstreams = render_in(&text, &budget(FIXED_ROUTES, MAX_RENDERED_BYTES), &[], Some(&OPEN))?;
    assert_eq!(reasons(&upstreams), [(SECOND, TOO_MANY_RENDERED)]);
    assert_eq!(bounds(&server(&upstreams, "main")?), short_bounds());
    Ok(())
}


#[test]
fn the_long_bounds_are_counted_exactly_once_for_each_server() -> Result<(), Box<dyn Error>> {
    let on_port = |host: &str, asked: bool| with(with(plain(host), "listen_port", json!(FIRST_PORT)), "large_transfers", json!(asked));
    let files = [
        json!([plain(BLOG), large(PHOTOS)]),
        json!([large(PHOTOS), large(FILES)]),
        json!([on_port(PHOTOS, false), on_port(FILES, true)]),
        json!([
            large(PHOTOS),
            on_port(PHOTOS, true),
            on_port(FILES, true),
            with(large(FILES), "paths", json!(["/a", "/b"]))
        ]),
    ];
    files.iter().try_for_each(|routes| -> Result<(), Box<dyn Error>> {
        [false, true].iter().try_for_each(|crowdsec| -> Result<(), Box<dyn Error>> {
            let text = json!({"crowdsec": {"enabled": crowdsec}, "routes": routes}).to_string();
            let everything = render_in(&text, &budget(usize::MAX, usize::MAX), &[], Some(&OPEN))?;
            assert!(everything.refused.is_empty());
            let total = serde_json::to_vec_pretty(&everything.config)?.len() + 1;
            assert!(
                render_in(&text, &budget(usize::MAX, total), &[], Some(&OPEN))?.refused.is_empty(),
                "{text}"
            );
            let short = render_in(&text, &budget(usize::MAX, total - 1), &[], Some(&OPEN))?;
            let last = routes.as_array().map_or(0, Vec::len) - 1;
            assert_eq!(reasons(&short), [(last, TOO_MANY_BYTES)], "{text}");
            Ok(())
        })
    })?;
    let alone = json!({"routes": [large(PHOTOS)]}).to_string();
    let none = render_in(&alone, &budget(usize::MAX, 1), &[], Some(&OPEN))?;
    assert_eq!(bounds(&server(&none, "main")?), short_bounds());
    Ok(())
}


/// The smallest byte budget that keeps every route, looked for around the size of the document.
fn smallest_budget(text: &str) -> Result<(usize, usize), Box<dyn Error>> {
    let everything = render_in(text, &budget(usize::MAX, usize::MAX), &[], Some(&OPEN))?;
    let total = serde_json::to_vec_pretty(&everything.config)?.len() + 1;
    let candidates: Vec<usize> = (total - SEARCHED_BYTES..total + SEARCHED_BYTES).collect();
    let refuses = |bytes: &usize| render_in(text, &budget(usize::MAX, *bytes), &[], Some(&OPEN)).is_ok_and(|rendered| !rendered.refused.is_empty());
    let found = candidates.get(candidates.partition_point(refuses)).copied();
    Ok((found.ok_or("no budget keeps every route")?, total))
}


#[test]
fn with_tls_the_count_grows_by_exactly_what_the_long_bounds_add() -> Result<(), Box<dyn Error>> {
    let text = |asked: bool| {
        let routes = [
            with(plain(PHOTOS), "large_transfers", json!(asked)),
            with(plain(FILES), "large_transfers", json!(asked)),
        ];
        json!({"tls": {"issuer": "internal"}, "crowdsec": {"enabled": true}, "routes": routes}).to_string()
    };
    let (long_budget, long_size) = smallest_budget(&text(true))?;
    let (short_budget, short_size) = smallest_budget(&text(false))?;
    assert!(long_size > short_size);
    assert_eq!(long_budget - short_budget, long_size - short_size);
    Ok(())
}


fn assigned(text: &str, name: &str) -> Option<String> {
    let start = format!("{name}=");
    text.lines()
        .find_map(|line| line.trim_start_matches("readonly ").strip_prefix(&start).map(str::to_owned))
}


#[test]
fn the_live_script_was_proved_on_the_versions_the_image_is_built_from() -> Result<(), Box<dyn Error>> {
    let (script, image) = (fs::read_to_string(LIVE_SCRIPT)?, fs::read_to_string(PINNED_MODULES)?);
    [("CADDY_PROVED", "CADDY_VERSION"), ("BOUNCER_PROVED", "BOUNCER_VERSION")]
        .iter()
        .try_for_each(|(proved, built)| -> Result<(), Box<dyn Error>> {
            let version = assigned(&image, built).ok_or_else(|| format!("no {built}"))?;
            let message = "rerun every part and both mutants of tests/live-large-transfers.sh on the new version, then move it there";
            assert_eq!(assigned(&script, proved).ok_or_else(|| format!("no {proved}"))?, version, "{message}");
            Ok(())
        })
}
