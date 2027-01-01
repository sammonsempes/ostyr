#![cfg(target_os = "linux")]

use core_config::reload::{current_config, reload, reload_from, ReloadEngine, ReloadOutcome, ReloadTrigger};
use serde_json::{json, Value};
use signal_hook::consts::{SIGHUP, SIGTERM};
use std::error::Error;
use std::fs;
use std::io;
use std::os::fd::OwnedFd;
use std::os::raw::c_int;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::mpsc::{channel, Receiver};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::thread::{scope, sleep};
use std::time::Duration;
use waf::admin::AdminDirectory;
use waf::apply::{applied_state, load_trusted_settings_file, open_apply_audited_guarded, refused_text};
use waf::front_directory::run_front_reloads;
use waf::limits::{
    MAX_HOSTS, MAX_RENDERED_BYTES, MAX_RENDERED_UPSTREAMS, MAX_ROUTES, NO_FORWARD_AUTH_SECTION, RESERVED_HOST, SITE_WITHOUT_SIGN_IN,
    STATUS_NOT_FOUND, UNPROTECTED_HOST,
};
use waf::model::{Applied, Budget, CommandStatus, HostRules, Placement, RecheckOutcome, Rendered, SignalFeed};
use waf::recheck::recheck_once;
use waf::render::{render_text, render_text_placed};
use waf::serve::{open_sink, path_identity, serve_with_recheck, service_context};
use waf::validate::MALFORMED;


const OPEN: &str = "blog.example.org";


const FORGOTTEN: &str = "photos.example.org";


const PROTECTED: &str = "notes.example.org";


const NAME_LIMIT: usize = 1_000;


const OPEN_DIRECTORY: u32 = 0o755;


const POLL_STEP: Duration = Duration::from_millis(10);


const POLL_ATTEMPTS: usize = 3_000;


const BACKEND: &str = "127.0.0.1:9001";


const CA_PEM: &str = "tests/fixtures/ca.pem";


const TWO_ROUTES: &str = "tests/fixtures/two_routes.yaml";


const TWO_ROUTES_ADMIN: &str = "tests/fixtures/two_routes_admin.json";


const TWO: usize = 2;


const OTHER_PORT: u16 = 9_443;


const DELIVERIES: usize = 5;


fn zero_clock() -> i64 {
    0
}


fn render_with(document: &Value, refused: &[&str], open: Option<&[&str]>) -> Result<Rendered, Box<dyn Error>> {
    let owned = |names: &[&str]| -> Vec<String> { names.iter().map(|name| (*name).to_owned()).collect() };
    let (refused_names, open_names) = (owned(refused), open.map(owned));
    let budget = Budget {
        upstreams: MAX_RENDERED_UPSTREAMS,
        bytes: MAX_RENDERED_BYTES,
    };
    let placement = Placement { routes: None, front: None };
    let hosts = HostRules {
        refused: &refused_names,
        open: open_names.as_deref(),
        ..HostRules::default()
    };
    Ok(render_text_placed(&document.to_string(), &budget, zero_clock, placement, hosts)?)
}


fn route(hosts: &[&str]) -> Value {
    json!({"hosts": hosts, "backends": [BACKEND]})
}


fn protected(hosts: &[&str]) -> Value {
    json!({"hosts": hosts, "backends": [BACKEND], "forward_auth": true})
}


fn with_auth(routes: &[Value]) -> Result<Value, Box<dyn Error>> {
    Ok(json!({
        "forward_auth": {"backend": "10.0.0.5:8443", "ca_file": fs::canonicalize(CA_PEM)?, "server_name": "auth.internal"},
        "routes": routes,
    }))
}


fn reasons(rendered: &Rendered) -> Vec<(usize, &'static str)> {
    rendered.refused.iter().map(|refusal| (refusal.index, refusal.reason)).collect()
}


fn json_of(rendered: &Rendered) -> Result<String, Box<dyn Error>> {
    Ok(serde_json::to_string(&rendered.config)?)
}


#[test]
fn an_empty_list_refuses_every_open_route_and_serves_the_protected_ones() -> Result<(), Box<dyn Error>> {
    let document = with_auth(&[
        route(&[FORGOTTEN]),
        protected(&[PROTECTED]),
        json!({"hosts": [OPEN], "backends": [BACKEND], "forward_auth": false}),
        json!({"hosts": [OPEN], "backends": [BACKEND], "listen_port": OTHER_PORT}),
        json!({"hosts": [FORGOTTEN], "backends": [BACKEND], "paths": ["/deep/path"]}),
    ])?;
    let rendered = render_with(&document, &[], Some(&[]))?;
    let expected: Vec<(usize, &str)> = [0, TWO, TWO + 1, TWO + TWO].map(|index| (index, SITE_WITHOUT_SIGN_IN)).to_vec();
    assert_eq!(reasons(&rendered), expected);
    assert!(rendered.refused.iter().all(|refusal| refusal.shadowed_by.is_none()));
    let text = json_of(&rendered)?;
    assert!(text.contains(PROTECTED) && !text.contains(OPEN) && !text.contains(FORGOTTEN));
    assert!(!text.contains(&OTHER_PORT.to_string()));
    Ok(())
}


#[test]
fn a_named_site_is_served_in_any_case_and_its_neighbour_is_not() -> Result<(), Box<dyn Error>> {
    let document = json!({"routes": [route(&["Blog.Example.ORG"]), route(&[FORGOTTEN]), route(&["www.blog.example.org"]), route(&["example.org"])]});
    let rendered = render_with(&document, &[], Some(&[OPEN]))?;
    let expected: Vec<(usize, &str)> = [1, TWO, TWO + 1].map(|index| (index, SITE_WITHOUT_SIGN_IN)).to_vec();
    assert_eq!(reasons(&rendered), expected);
    let text = json_of(&rendered)?;
    assert!(text.contains(OPEN) && !text.contains(FORGOTTEN) && !text.contains("www."));
    Ok(())
}


#[test]
fn only_the_exact_name_as_a_host_opens_a_site() -> Result<(), Box<dyn Error>> {
    let document = json!({"routes": [
        {"hosts": [FORGOTTEN], "backends": ["blog.example.org:9001"], "paths": ["/blog.example.org"]},
        route(&["xn--log-8cd.example.org"]),
        route(&["blog-example.org"]),
    ]});
    let expected: Vec<(usize, &str)> = (0..TWO + 1).map(|index| (index, SITE_WITHOUT_SIGN_IN)).collect();
    assert_eq!(reasons(&render_with(&document, &[], Some(&[OPEN]))?), expected);
    Ok(())
}


#[test]
fn one_unnamed_host_refuses_the_whole_route_and_shadows_nobody() -> Result<(), Box<dyn Error>> {
    let last = render_with(&json!({"routes": [route(&[OPEN, FORGOTTEN]), route(&[OPEN])]}), &[], Some(&[OPEN]))?;
    assert_eq!(reasons(&last), vec![(0, SITE_WITHOUT_SIGN_IN)]);
    let text = json_of(&last)?;
    assert_eq!(text.matches(OPEN).count(), 1);
    assert!(!text.contains(FORGOTTEN));
    let first = render_with(&json!({"routes": [route(&[FORGOTTEN, OPEN])]}), &[], Some(&[OPEN]))?;
    assert!(!json_of(&first)?.contains("example.org"));
    let both = render_with(&json!({"routes": [route(&[FORGOTTEN, OPEN])]}), &[], Some(&[OPEN, FORGOTTEN]))?;
    assert!(both.refused.is_empty());
    Ok(())
}


#[test]
fn a_site_without_sign_in_is_no_certificate_subject() -> Result<(), Box<dyn Error>> {
    let subjects = |routes: Vec<Value>| -> Result<Option<Value>, Box<dyn Error>> {
        let rendered = render_with(&json!({"tls": {"issuer": "internal"}, "routes": routes}), &[], Some(&[OPEN]))?;
        Ok(serde_json::to_value(&rendered.config)?
            .pointer("/apps/tls/automation/policies/0/subjects")
            .cloned())
    };
    assert_eq!(subjects(vec![route(&[FORGOTTEN]), route(&[OPEN])])?, Some(json!([OPEN])));
    assert_eq!(subjects(vec![route(&[FORGOTTEN, OPEN])])?, None);
    Ok(())
}


#[test]
fn a_protected_route_named_in_the_list_stays_protected() -> Result<(), Box<dyn Error>> {
    let document = with_auth(&[protected(&[PROTECTED])])?;
    let named = render_with(&document, &[], Some(&[PROTECTED]))?;
    assert!(named.refused.is_empty());
    let text = json_of(&named)?;
    assert!(text.contains("Remote-User"));
    assert_eq!(text, json_of(&render_with(&document, &[], None)?)?);
    assert_eq!(text, json_of(&render_with(&document, &[], Some(&[]))?)?);
    let no_section = render_with(&json!({"routes": [protected(&[PROTECTED])]}), &[], Some(&[PROTECTED]))?;
    assert_eq!(reasons(&no_section), vec![(0, NO_FORWARD_AUTH_SECTION)]);
    Ok(())
}


#[test]
fn a_second_spelling_of_a_protected_site_is_an_unprotected_host_named_or_not() -> Result<(), Box<dyn Error>> {
    let document = with_auth(&[
        json!({"hosts": [PROTECTED], "backends": [BACKEND], "listen_port": OTHER_PORT}),
        json!({"hosts": ["NOTES.example.org"], "backends": [BACKEND], "paths": ["/public"]}),
        protected(&[PROTECTED]),
    ])?;
    let lists: Vec<Option<&[&str]>> = vec![None, Some(&[]), Some(&[PROTECTED])];
    lists.into_iter().try_for_each(|open| -> Result<(), Box<dyn Error>> {
        let rendered = render_with(&document, &[], open)?;
        assert_eq!(reasons(&rendered), vec![(0, UNPROTECTED_HOST), (1, UNPROTECTED_HOST)], "{open:?}");
        let text = json_of(&rendered)?;
        assert!(!text.contains("/public") && !text.contains(&OTHER_PORT.to_string()));
        Ok(())
    })
}


#[test]
fn a_reserved_host_named_as_open_is_told_first_as_reserved() -> Result<(), Box<dyn Error>> {
    let document = json!({"routes": [route(&[OPEN]), route(&[FORGOTTEN])]});
    let expected = vec![(0, RESERVED_HOST), (1, SITE_WITHOUT_SIGN_IN)];
    assert_eq!(reasons(&render_with(&document, &[OPEN], Some(&[OPEN]))?), expected);
    assert_eq!(reasons(&render_with(&document, &[OPEN], Some(&[]))?), expected);
    Ok(())
}


#[test]
fn a_mistyped_sign_in_never_opens_a_site_the_list_does_not_name() -> Result<(), Box<dyn Error>> {
    let mistyped = [
        json!({"hosts": [FORGOTTEN], "backends": [BACKEND], "forward_auth": null}),
        json!({"hosts": [FORGOTTEN], "backends": [BACKEND], "forward_auth ": true}),
        json!({"hosts": [FORGOTTEN], "backends": [BACKEND], "Forward_Auth": true}),
    ];
    mistyped.into_iter().try_for_each(|typed| -> Result<(), Box<dyn Error>> {
        let rendered = render_with(&with_auth(&[typed, route(&[FORGOTTEN])])?, &[], Some(&[OPEN]))?;
        assert_eq!(reasons(&rendered), vec![(0, MALFORMED), (1, SITE_WITHOUT_SIGN_IN)]);
        Ok(())
    })
}


#[test]
fn an_absent_list_changes_nothing() -> Result<(), Box<dyn Error>> {
    let document = json!({"routes": [route(&[OPEN]), route(&[FORGOTTEN])]});
    let without = render_with(&document, &[], None)?;
    assert!(without.refused.is_empty());
    assert_eq!(json_of(&without)?, json_of(&render_text(&document.to_string())?)?);
    Ok(())
}


#[test]
fn a_key_of_the_routes_file_opens_nothing() -> Result<(), Box<dyn Error>> {
    let top_level = json!({"open_hosts": [FORGOTTEN], "routes": [route(&[FORGOTTEN])]});
    assert_eq!(reasons(&render_with(&top_level, &[], Some(&[]))?), vec![(0, SITE_WITHOUT_SIGN_IN)]);
    let in_the_route = json!({"routes": [{"hosts": [FORGOTTEN], "backends": [BACKEND], "open_hosts": [FORGOTTEN]}]});
    assert_eq!(reasons(&render_with(&in_the_route, &[], Some(&[]))?), vec![(0, MALFORMED)]);
    Ok(())
}


#[test]
fn a_full_file_against_a_full_list_loses_exactly_the_routes_with_an_unnamed_host() -> Result<(), Box<dyn Error>> {
    let names: Vec<String> = (0..NAME_LIMIT).map(|index| format!("open{index}.test")).collect();
    let name_refs: Vec<&str> = names.iter().map(String::as_str).collect();
    let routes: Vec<Value> = (0..MAX_ROUTES)
        .map(|index| {
            let last = if index % TWO == 0 {
                format!("forgotten{index}.test")
            } else {
                format!("OPEN{}.test", NAME_LIMIT - 1)
            };
            let hosts: Vec<String> = (1..MAX_HOSTS).map(|host| format!("open{host}.test")).chain([last]).collect();
            json!({"hosts": hosts, "backends": [BACKEND], "paths": [format!("/r{index}")]})
        })
        .collect();
    let rendered = render_with(&json!({"routes": routes}), &[], Some(&name_refs))?;
    let expected: Vec<(usize, &str)> = (0..MAX_ROUTES)
        .filter(|index| index % TWO == 0)
        .map(|index| (index, SITE_WITHOUT_SIGN_IN))
        .collect();
    assert_eq!(reasons(&rendered), expected);
    Ok(())
}


struct Fixture {
    dir: tempfile::TempDir,
    settings_file: PathBuf,
    program: PathBuf,
}


fn routes_text(hosts: &[&str]) -> String {
    let routes: Vec<Value> = hosts.iter().map(|host| route(&[host])).collect();
    json!({"routes": routes}).to_string()
}


fn write_settings(fixture: &Fixture, extra: &str) -> io::Result<()> {
    let text = format!(
        "routes_file: {0}/routes.yaml\nout_dir: {0}/out\nadmin_socket: {0}/admin/sock\naudit_file: {0}/audit/audit.log\n{extra}",
        fixture.dir.path().display()
    );
    let staged = fixture.dir.path().join("settings.new");
    fs::write(&staged, text)?;
    fs::rename(&staged, &fixture.settings_file)
}


fn write_routes(fixture: &Fixture, text: &str) -> io::Result<()> {
    let staged = fixture.dir.path().join("routes.new");
    fs::write(&staged, text)?;
    fs::rename(&staged, fixture.dir.path().join("routes.yaml"))
}


fn fixture(routes: &str, extra: &str) -> Result<Fixture, Box<dyn Error>> {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
    ["out", "admin", "audit"].iter().try_for_each(|name| -> io::Result<()> {
        fs::create_dir(dir.path().join(name))?;
        fs::set_permissions(dir.path().join(name), fs::Permissions::from_mode(OPEN_DIRECTORY))
    })?;
    let program = dir.path().join("fake");
    fs::write(&program, "")?;
    fs::set_permissions(&program, fs::Permissions::from_mode(OPEN_DIRECTORY))?;
    let settings_file = dir.path().join("settings.yaml");
    let made = Fixture { dir, settings_file, program };
    write_settings(&made, extra)?;
    write_routes(&made, routes)?;
    Ok(made)
}


fn existing_text(path: &Path) -> io::Result<String> {
    match fs::read_to_string(path) {
        Err(failure) if failure.kind() == io::ErrorKind::NotFound => Ok(String::new()),
        other => other,
    }
}


fn recording_fake(_handle: &OwnedFd, path: &Path, arguments: &[String], _deadline: Duration) -> io::Result<CommandStatus> {
    let [step, _, staged, ..] = arguments else {
        Err(io::Error::other("unexpected arguments"))?
    };
    if step == "reload" {
        let compact: Value = serde_json::from_str(&fs::read_to_string(staged)?)?;
        let record = path.with_extension("loaded");
        let before = existing_text(&record)?;
        fs::write(&record, format!("{before}{compact}\n"))?;
    }
    Ok(CommandStatus::Success)
}


fn loaded(fixture: &Fixture) -> io::Result<Vec<String>> {
    existing_text(&fixture.program.with_extension("loaded")).map(|text| text.lines().map(str::to_owned).collect())
}


fn audit_text(fixture: &Fixture) -> io::Result<String> {
    existing_text(&fixture.dir.path().join("audit/audit.log"))
}


fn engine_of(fixture: &Fixture) -> Result<ReloadEngine<Applied>, Box<dyn Error>> {
    let (sink, probe) = open_sink(&fixture.dir.path().join("audit/audit.log").display().to_string())?;
    Ok(open_apply_audited_guarded(
        &fixture.settings_file,
        (&fixture.program, recording_fake),
        (Ok(sink), Some(probe)),
        service_context(&fixture.settings_file),
    )?)
}


fn missing(_admin: &AdminDirectory, _id: &str, _deadline: Duration) -> io::Result<u16> {
    Ok(STATUS_NOT_FOUND)
}


const LIST: &str = "open_hosts: [Blog.Example.ORG]\n";


#[test]
fn the_start_each_reload_and_the_recheck_load_no_forgotten_site() -> Result<(), Box<dyn Error>> {
    let fixture = fixture(&routes_text(&[FORGOTTEN, OPEN]), LIST)?;
    let engine = engine_of(&fixture)?;
    assert_eq!(refused_text(&current_config(&engine)), "1 refused: 0");
    write_routes(&fixture, &routes_text(&[OPEN, "b.example.org", FORGOTTEN]))?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { .. }));
    write_routes(&fixture, &routes_text(&[OPEN, "c.example.org", "d.example.org", FORGOTTEN]))?;
    assert!(matches!(reload_from(&engine, ReloadTrigger::Watch), ReloadOutcome::Applied { .. }));
    write_routes(&fixture, &routes_text(&["e.example.org", OPEN]))?;
    let (ring, rings) = channel();
    let (_stop, stopped) = channel();
    ring.send(())?;
    drop(ring);
    run_front_reloads(&engine, &rings, &stopped, never_ticks);
    assert_eq!(refused_text(&current_config(&engine)), "1 refused: 0");
    assert_eq!(recheck_once(&engine, (recording_fake, None, missing)), (RecheckOutcome::Missing, true));
    let configurations = loaded(&fixture)?;
    assert_eq!(configurations.len(), DELIVERIES);
    assert!(configurations
        .iter()
        .all(|text| text.matches(".example.org").count() == 1 && text.contains(OPEN)));
    assert!(audit_text(&fixture)?.contains("3 refused: 1,2,3"));
    Ok(())
}


#[test]
fn the_list_is_live_and_absent_is_audited_apart_from_empty() -> Result<(), Box<dyn Error>> {
    let fixture = fixture(&routes_text(&[OPEN]), "")?;
    let engine = engine_of(&fixture)?;
    let json = || current_config(&engine).json.clone();
    let state = || applied_state(&current_config(&engine)).get("waf.open_hosts").cloned();
    assert!(json().contains(OPEN));
    assert_eq!(state().as_deref(), Some("not set"));
    write_settings(&fixture, LIST)?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { keys } if keys == vec!["waf.open_hosts".to_owned()]));
    assert_eq!(state().as_deref(), Some(OPEN));
    write_settings(&fixture, "open_hosts:\n")?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { keys } if keys.contains(&"waf.open_hosts".to_owned())));
    assert!(!json().contains(OPEN));
    assert_eq!(state().as_deref(), Some(""));
    let before = json();
    write_settings(&fixture, "open_hosts: [blog.example.org, \"bad marker\"]\n")?;
    assert!(
        matches!(reload(&engine), ReloadOutcome::Refused { reason } if reason.contains("open_hosts[1] is not a host name") && !reason.contains("marker"))
    );
    assert_eq!(json(), before);
    let audit = audit_text(&fixture)?;
    assert!(audit.contains("open_hosts[1]") && !audit.contains("marker"));
    write_settings(&fixture, "")?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { keys } if keys.contains(&"waf.open_hosts".to_owned())));
    assert!(json().contains(OPEN) && audit_text(&fixture)?.contains("not set"));
    Ok(())
}


#[test]
fn an_absent_list_renders_the_golden_file() -> Result<(), Box<dyn Error>> {
    let golden: Value = serde_json::from_str(&fs::read_to_string(TWO_ROUTES_ADMIN)?)?;
    let fixture = fixture(&fs::read_to_string(TWO_ROUTES)?, "")?;
    let rendered: Value = serde_json::from_str(&current_config(&engine_of(&fixture)?).json)?;
    assert_eq!(rendered.pointer("/apps"), golden.pointer("/apps"));
    assert_eq!(rendered.pointer("/logging"), golden.pointer("/logging"));
    Ok(())
}


#[test]
fn a_key_with_no_value_is_an_empty_list_never_an_absent_one() -> Result<(), Box<dyn Error>> {
    let fixture = fixture(&routes_text(&[OPEN]), "")?;
    assert_eq!(load_trusted_settings_file(&fixture.settings_file)?.open_hosts, None);
    let written = [
        "",
        " ",
        " ~",
        " null",
        " Null",
        " []",
        " # blog.example.org",
        "\n# - blog.example.org",
        " !!null",
    ];
    written.iter().try_for_each(|value| -> Result<(), Box<dyn Error>> {
        write_settings(&fixture, &format!("open_hosts:{value}\n"))?;
        assert_eq!(
            load_trusted_settings_file(&fixture.settings_file)?.open_hosts,
            Some(Vec::new()),
            "{value:?}"
        );
        Ok(())
    })?;
    write_settings(&fixture, "open_hosts:")?;
    assert_eq!(load_trusted_settings_file(&fixture.settings_file)?.open_hosts, Some(Vec::new()));
    write_settings(&fixture, "open_hosts:\n")?;
    assert_eq!(refused_text(&current_config(&engine_of(&fixture)?)), "1 refused: 0");
    Ok(())
}


#[test]
fn a_bad_name_or_one_past_the_limit_refuses_the_settings_by_index_without_its_text() -> Result<(), Box<dyn Error>> {
    let fixture = fixture(&routes_text(&[OPEN]), "")?;
    let refusal = |text: &str| -> Result<Option<String>, Box<dyn Error>> {
        write_settings(&fixture, text)?;
        Ok(load_trusted_settings_file(&fixture.settings_file)
            .err()
            .map(|failure| format!("{failure} {failure:?}")))
    };
    let names = |count: usize| -> Vec<String> { (0..count).map(|index| format!("marker{index}.example.org")).collect() };
    assert_eq!(refusal(&format!("open_hosts: {}\n", json!(names(NAME_LIMIT))))?, None);
    assert_eq!(load_trusted_settings_file(&fixture.settings_file)?.open_hosts, Some(names(NAME_LIMIT)));
    let past = refusal(&format!("open_hosts: {}\n", json!(names(NAME_LIMIT + 1))))?.ok_or("1 001 names accepted")?;
    assert!(past.contains("open_hosts[1000] is past the limit of 1000 names") && !past.contains("marker"));
    ["", "marker.", "*.marker.org", "*", "marker.org:443", "m\u{e9}marker.org", "marker org"]
        .iter()
        .try_for_each(|name| -> Result<(), Box<dyn Error>> {
            let text = refusal(&format!("open_hosts: {}\n", json!(["good.example.org", name])))?.ok_or_else(|| format!("{name:?} accepted"))?;
            assert!(
                text.contains("open_hosts[1] is not a host name") && !text.contains("marker"),
                "{name:?}: {text}"
            );
            Ok(())
        })?;
    let wrong = [
        "open_hosts: marker.example.org\n",
        "open_hosts: {marker: 1}\n",
        "open_hosts: true\n",
        "open_host: [marker.example.org]\n",
        "open_hosts: []\nopen_hosts: [marker.example.org]\n",
    ];
    wrong.iter().try_for_each(|text| -> Result<(), Box<dyn Error>> {
        let failure = refusal(text)?.ok_or_else(|| format!("accepted: {text}"))?;
        assert!(!failure.contains("marker"), "{failure}");
        Ok(())
    })
}


fn never_ticks(stop: &Receiver<()>, _interval: Duration) -> bool {
    stop.recv().is_ok()
}


fn wait_until(what: &str, condition: &dyn Fn() -> bool) -> io::Result<()> {
    (0..POLL_ATTEMPTS)
        .find(|_| {
            let met = condition();
            if !met {
                sleep(POLL_STEP);
            }
            met
        })
        .map(|_| ())
        .ok_or_else(|| io::Error::other(format!("hang guard: never saw {what}")))
}


#[test]
fn the_service_refuses_a_forgotten_site_at_its_start_and_on_a_hangup() -> Result<(), Box<dyn Error>> {
    let fixture = fixture(&routes_text(&[FORGOTTEN, OPEN]), LIST)?;
    let (sender, receiver) = channel::<c_int>();
    let queue = Mutex::new(Some(receiver));
    let source = move || -> io::Result<SignalFeed> {
        let taken = queue.lock().unwrap_or_else(PoisonError::into_inner).take();
        taken.ok_or_else(|| io::Error::other("source called twice")).map(|events| SignalFeed {
            events,
            stopping: Arc::new(AtomicBool::new(false)),
            on_stop: Arc::new(OnceLock::new()),
        })
    };
    let changed = routes_text(&["b.example.org", FORGOTTEN, OPEN]);
    let (result, waited, sent) = scope(|threads| {
        let service = threads.spawn(|| {
            serve_with_recheck(
                &fixture.settings_file,
                (&fixture.program, recording_fake),
                &source,
                (missing, never_ticks),
                path_identity,
            )
        });
        let waited = wait_until("the first configuration", &|| loaded(&fixture).is_ok_and(|all| all.len() == 1)).and_then(|()| {
            write_routes(&fixture, &changed)?;
            sender.send(SIGHUP).map_err(io::Error::other)?;
            wait_until("the changed configuration", &|| loaded(&fixture).is_ok_and(|all| all.len() == TWO))
        });
        let sent = sender.send(SIGTERM);
        (service.join(), waited, sent)
    });
    result.map_err(|_| "service panicked")??;
    waited?;
    sent?;
    let configurations = loaded(&fixture)?;
    assert!(configurations
        .iter()
        .all(|text| text.matches(".example.org").count() == 1 && text.contains(OPEN)));
    Ok(())
}
