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
use waf::apply::{load_trusted_settings_file, open_apply_audited_guarded, refused_text};
use waf::limits::{MAX_HOSTS, MAX_RENDERED_BYTES, MAX_RENDERED_UPSTREAMS, MAX_ROUTES, RESERVED_HOST, STATUS_NOT_FOUND, UNPROTECTED_HOST};
use waf::model::{Applied, Budget, CommandStatus, HostRules, Placement, RecheckOutcome, Rendered, SignalFeed};
use waf::recheck::recheck_once;
use waf::render::{render_text, render_text_placed};
use waf::serve::{open_sink, path_identity, serve_with_recheck, service_context};
use waf::validate::{BAD_HOST, MALFORMED};


const PLATFORM: &str = "kiosk.example.org";


const NAME_LIMIT: usize = 16;


const OPEN_DIRECTORY: u32 = 0o755;


const POLL_STEP: Duration = Duration::from_millis(10);


const POLL_ATTEMPTS: usize = 3_000;


const BACKEND: &str = "127.0.0.1:9001";


const CA_PEM: &str = "tests/fixtures/ca.pem";


const TWO_ROUTES: &str = "tests/fixtures/two_routes.yaml";


const TWO_ROUTES_ADMIN: &str = "tests/fixtures/two_routes_admin.json";


const TWO: usize = 2;


const RESERVED_ROUTES: usize = 4;


const OTHER_PORT: u16 = 9_443;


fn zero_clock() -> i64 {
    0
}


fn render_with(document: &Value, refused_hosts: &[&str]) -> Result<Rendered, Box<dyn Error>> {
    let names: Vec<String> = refused_hosts.iter().map(|name| (*name).to_owned()).collect();
    let budget = Budget {
        upstreams: MAX_RENDERED_UPSTREAMS,
        bytes: MAX_RENDERED_BYTES,
    };
    let placement = Placement { routes: None, front: None };
    let hosts = HostRules {
        refused: &names,
        ..HostRules::default()
    };
    Ok(render_text_placed(&document.to_string(), &budget, zero_clock, placement, hosts)?)
}


fn route(hosts: &[&str]) -> Value {
    json!({"hosts": hosts, "backends": [BACKEND]})
}


fn reasons(rendered: &Rendered) -> Vec<(usize, &'static str)> {
    rendered.refused.iter().map(|refusal| (refusal.index, refusal.reason)).collect()
}


fn json_of(rendered: &Rendered) -> Result<String, Box<dyn Error>> {
    Ok(serde_json::to_string(&rendered.config)?)
}


#[test]
fn a_route_naming_a_refused_host_in_any_case_and_on_any_port_is_refused_alone() -> Result<(), Box<dyn Error>> {
    let document = json!({"routes": [
        route(&[PLATFORM]),
        route(&["KIOSK.Example.ORG"]),
        {"hosts": [PLATFORM], "backends": [BACKEND], "listen_port": OTHER_PORT},
        {"hosts": [PLATFORM], "backends": [BACKEND], "paths": ["/deep/path"]},
        route(&["photos.example.org"]),
    ]});
    let rendered = render_with(&document, &["other.example.org", PLATFORM])?;
    let expected: Vec<(usize, &str)> = (0..RESERVED_ROUTES).map(|index| (index, RESERVED_HOST)).collect();
    assert_eq!(reasons(&rendered), expected);
    assert!(rendered.refused.iter().all(|refusal| refusal.shadowed_by.is_none()));
    let text = json_of(&rendered)?;
    assert!(text.contains("photos.example.org") && !text.contains(PLATFORM));
    Ok(())
}


#[test]
fn every_other_spelling_of_a_refused_host_is_refused_for_itself() -> Result<(), Box<dyn Error>> {
    let spellings = [
        "kiosk.example.org.",
        "kiosk.example.org:443",
        "*.example.org",
        "*",
        "\u{212a}iosk.example.org",
        "kiosk.example\u{3002}org",
        "kiosk.example.org ",
        "{http.request.host}",
    ];
    spellings.iter().try_for_each(|spelling| -> Result<(), Box<dyn Error>> {
        let rendered = render_with(&json!({"routes": [route(&[spelling])]}), &[PLATFORM])?;
        assert_eq!(reasons(&rendered), vec![(0, BAD_HOST)], "{spelling:?}");
        Ok(())
    })
}


#[test]
fn the_whole_route_goes_and_the_next_one_is_served_not_shadowed() -> Result<(), Box<dyn Error>> {
    let document = json!({"routes": [route(&["photos.example.org", PLATFORM]), route(&["photos.example.org"])]});
    let rendered = render_with(&document, &[PLATFORM])?;
    assert_eq!(reasons(&rendered), vec![(0, RESERVED_HOST)]);
    let text = json_of(&rendered)?;
    assert_eq!(text.matches("photos.example.org").count(), 1);
    assert!(!text.contains(PLATFORM));
    let alone = render_with(&json!({"routes": [route(&["photos.example.org", PLATFORM])]}), &[PLATFORM])?;
    assert!(!json_of(&alone)?.contains("example.org"));
    Ok(())
}


#[test]
fn a_refused_host_is_no_certificate_subject() -> Result<(), Box<dyn Error>> {
    let subjects = |routes: Vec<Value>| -> Result<Option<Value>, Box<dyn Error>> {
        let rendered = render_with(&json!({"tls": {"issuer": "internal"}, "routes": routes}), &[PLATFORM])?;
        Ok(serde_json::to_value(&rendered.config)?
            .pointer("/apps/tls/automation/policies/0/subjects")
            .cloned())
    };
    assert_eq!(
        subjects(vec![route(&[PLATFORM, "photos.example.org"]), route(&["notes.example.org"])])?,
        Some(json!(["notes.example.org"]))
    );
    assert_eq!(subjects(vec![route(&[PLATFORM])])?, None);
    Ok(())
}


#[test]
fn an_empty_list_changes_nothing() -> Result<(), Box<dyn Error>> {
    let document = json!({"routes": [route(&[PLATFORM]), route(&["photos.example.org"])]});
    let with_empty = render_with(&document, &[])?;
    assert!(with_empty.refused.is_empty());
    assert_eq!(json_of(&with_empty)?, json_of(&render_text(&document.to_string())?)?);
    Ok(())
}


#[test]
fn a_key_of_the_routes_file_lifts_nothing() -> Result<(), Box<dyn Error>> {
    let top_level = json!({"refused_hosts": [], "routes": [route(&[PLATFORM])]});
    assert_eq!(reasons(&render_with(&top_level, &[PLATFORM])?), vec![(0, RESERVED_HOST)]);
    let in_the_route = json!({"routes": [{"hosts": [PLATFORM], "backends": [BACKEND], "refused_hosts": []}]});
    assert_eq!(reasons(&render_with(&in_the_route, &[PLATFORM])?), vec![(0, MALFORMED)]);
    Ok(())
}


#[test]
fn only_the_exact_name_as_a_host_is_refused() -> Result<(), Box<dyn Error>> {
    let document = json!({"routes": [
        {"hosts": ["a.example.org"], "paths": ["/kiosk.example.org"], "backends": ["kiosk.example.org:9443"]},
        route(&["photos.kiosk.example.org"]),
        route(&["example.org"]),
        route(&["xn--iosk-9ed.example.org"]),
        route(&["kiosk-example.org"]),
    ]});
    assert!(render_with(&document, &[PLATFORM])?.refused.is_empty());
    Ok(())
}


#[test]
fn a_refused_protected_route_still_protects_its_other_hosts() -> Result<(), Box<dyn Error>> {
    let document = json!({
        "forward_auth": {"backend": "10.0.0.5:8443", "ca_file": fs::canonicalize(CA_PEM)?, "server_name": "auth.internal"},
        "routes": [
            {"hosts": [PLATFORM, "photos.example.org"], "backends": [BACKEND], "forward_auth": true},
            route(&["photos.example.org"]),
            {"hosts": ["notes.example.org"], "backends": [BACKEND], "forward_auth": true},
        ]
    });
    let rendered = render_with(&document, &[PLATFORM])?;
    assert_eq!(reasons(&rendered), vec![(0, RESERVED_HOST), (1, UNPROTECTED_HOST)]);
    let text = json_of(&rendered)?;
    assert!(text.contains("notes.example.org") && !text.contains(PLATFORM));
    Ok(())
}


#[test]
fn a_full_file_against_a_full_list_loses_exactly_the_routes_that_name_one() -> Result<(), Box<dyn Error>> {
    let names: Vec<String> = (0..NAME_LIMIT).map(|index| format!("kept{index}.example.org")).collect();
    let name_refs: Vec<&str> = names.iter().map(String::as_str).collect();
    let routes: Vec<Value> = (0..MAX_ROUTES)
        .map(|index| {
            let last = if index % TWO == 0 {
                format!("KEPT{}.example.org", index % NAME_LIMIT)
            } else {
                format!("free{index}.example.org")
            };
            let hosts: Vec<String> = (1..MAX_HOSTS).map(|host| format!("r{index}h{host}.test")).chain([last]).collect();
            json!({"hosts": hosts, "backends": [BACKEND]})
        })
        .collect();
    let rendered = render_with(&json!({"routes": routes}), &name_refs)?;
    let expected: Vec<(usize, &str)> = (0..MAX_ROUTES)
        .filter(|index| index % TWO == 0)
        .map(|index| (index, RESERVED_HOST))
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


const LIST: &str = "refused_hosts: [Kiosk.Example.ORG]\n";


#[test]
fn the_start_each_reload_and_the_recheck_load_no_route_for_a_refused_host() -> Result<(), Box<dyn Error>> {
    let fixture = fixture(&routes_text(&[PLATFORM, "a.example.org"]), LIST)?;
    let engine = engine_of(&fixture)?;
    assert_eq!(refused_text(&current_config(&engine)), "1 refused: 0");
    write_routes(&fixture, &routes_text(&["b.example.org", PLATFORM]))?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { .. }));
    write_routes(&fixture, &routes_text(&["c.example.org", "d.example.org", PLATFORM]))?;
    assert!(matches!(reload_from(&engine, ReloadTrigger::Watch), ReloadOutcome::Applied { .. }));
    assert_eq!(recheck_once(&engine, (recording_fake, None, missing)), (RecheckOutcome::Missing, true));
    let configurations = loaded(&fixture)?;
    let served = ["a.example.org", "b.example.org", "c.example.org", "c.example.org"];
    assert_eq!(configurations.len(), served.len());
    assert!(configurations
        .iter()
        .zip(served)
        .all(|(text, host)| text.contains(host) && !text.contains(PLATFORM)));
    assert!(audit_text(&fixture)?.contains("1 refused: 2"));
    Ok(())
}


#[test]
fn the_list_is_live_and_a_change_of_it_is_audited_even_when_no_route_moves() -> Result<(), Box<dyn Error>> {
    let fixture = fixture(&routes_text(&[PLATFORM, "a.example.org"]), "")?;
    let engine = engine_of(&fixture)?;
    let json = || current_config(&engine).json.clone();
    assert!(json().contains(PLATFORM));
    write_settings(&fixture, LIST)?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { keys } if keys.contains(&"waf.refused_hosts".to_owned())));
    assert!(!json().contains(PLATFORM));
    write_settings(&fixture, "refused_hosts: [kiosk.example.org, idle.example.org]\n")?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { keys } if keys == vec!["waf.refused_hosts".to_owned()]));
    assert!(audit_text(&fixture)?.contains("idle.example.org"));
    let before = json();
    write_settings(&fixture, "refused_hosts: [kiosk.example.org, \"bad marker\"]\n")?;
    assert!(
        matches!(reload(&engine), ReloadOutcome::Refused { reason } if reason.contains("refused_hosts[1] is not a host name") && !reason.contains("marker"))
    );
    assert_eq!(json(), before);
    let audit = audit_text(&fixture)?;
    assert!(audit.contains("refused_hosts[1]") && !audit.contains("marker"));
    write_settings(&fixture, "")?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { .. }));
    assert!(json().contains(PLATFORM));
    Ok(())
}


#[test]
fn an_absent_or_empty_list_renders_the_golden_file() -> Result<(), Box<dyn Error>> {
    let golden: Value = serde_json::from_str(&fs::read_to_string(TWO_ROUTES_ADMIN)?)?;
    ["", "refused_hosts: []\n"].iter().try_for_each(|extra| -> Result<(), Box<dyn Error>> {
        let fixture = fixture(&fs::read_to_string(TWO_ROUTES)?, extra)?;
        let engine = engine_of(&fixture)?;
        let rendered: Value = serde_json::from_str(&current_config(&engine).json)?;
        assert_eq!(rendered.pointer("/apps"), golden.pointer("/apps"));
        assert_eq!(rendered.pointer("/logging"), golden.pointer("/logging"));
        Ok(())
    })
}


#[test]
fn a_bad_name_or_a_seventeenth_refuses_the_settings_by_index_without_its_text() -> Result<(), Box<dyn Error>> {
    let fixture = fixture(&routes_text(&["a.example.org"]), "")?;
    let refusal = |list: Value| -> Result<Option<String>, Box<dyn Error>> {
        write_settings(&fixture, &format!("refused_hosts: {list}\n"))?;
        Ok(load_trusted_settings_file(&fixture.settings_file)
            .err()
            .map(|failure| format!("{failure} {failure:?}")))
    };
    let names = |count: usize| -> Vec<String> { (0..count).map(|index| format!("marker{index}.example.org")).collect() };
    assert_eq!(refusal(json!(names(NAME_LIMIT)))?, None);
    assert_eq!(load_trusted_settings_file(&fixture.settings_file)?.refused_hosts, names(NAME_LIMIT));
    let seventeenth = refusal(json!(names(NAME_LIMIT + 1)))?.ok_or("17 names accepted")?;
    assert!(seventeenth.contains("refused_hosts[16] is past the limit of 16 names") && !seventeenth.contains("marker"));
    let bad = [
        "",
        "marker.",
        "*.marker.org",
        "marker.org:443",
        "https://marker.org",
        "m\u{e9}marker.org",
        "marker org",
    ];
    bad.iter().try_for_each(|name| -> Result<(), Box<dyn Error>> {
        let text = refusal(json!(["good.example.org", name]))?.ok_or_else(|| format!("{name:?} accepted"))?;
        assert!(
            text.contains("refused_hosts[1] is not a host name") && !text.contains("marker"),
            "{name:?}: {text}"
        );
        Ok(())
    })?;
    let wrong_shapes = [json!("marker.example.org"), json!({"marker": 1}), json!([["marker.example.org"]])];
    wrong_shapes.into_iter().try_for_each(|shape| -> Result<(), Box<dyn Error>> {
        let written = shape.to_string();
        let text = refusal(shape)?.ok_or_else(|| format!("accepted: {written}"))?;
        assert!(!text.contains("marker"), "{text}");
        Ok(())
    })
}


#[test]
fn a_bad_list_stops_the_start_before_any_load() -> Result<(), Box<dyn Error>> {
    let fixture = fixture(&routes_text(&["a.example.org"]), "refused_hosts: [\"*.example.org\"]\n")?;
    assert!(engine_of(&fixture).is_err());
    assert!(loaded(&fixture)?.is_empty());
    assert!(audit_text(&fixture)?.contains("refused_hosts[0] is not a host name"));
    Ok(())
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
fn the_service_refuses_the_host_at_its_start_and_on_a_hangup() -> Result<(), Box<dyn Error>> {
    let fixture = fixture(&routes_text(&[PLATFORM, "a.example.org"]), LIST)?;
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
    let changed = routes_text(&["b.example.org", PLATFORM]);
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
    assert!(configurations.iter().all(|text| !text.contains(PLATFORM)));
    assert!(configurations.last().is_some_and(|text| text.contains("b.example.org")));
    Ok(())
}
