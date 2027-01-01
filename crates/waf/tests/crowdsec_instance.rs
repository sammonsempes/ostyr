#![cfg(target_os = "linux")]

use core_config::reload::{current_config, reload, reload_from, ReloadEngine, ReloadOutcome, ReloadTrigger};
use serde_json::{json, Value};
use signal_hook::consts::{SIGHUP, SIGTERM};
use std::error::Error;
use std::fs;
use std::io::{self, Write};
use std::os::fd::OwnedFd;
use std::os::raw::c_int;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::mpsc::{channel, sync_channel, Receiver, Sender};
use std::sync::{Arc, LazyLock, Mutex, OnceLock, PoisonError};
use std::thread::{scope, sleep};
use std::time::Duration;
use tracing::subscriber::with_default;
use tracing::Dispatch;
use waf::admin::AdminDirectory;
use waf::apply::{load_trusted_settings_file, open_apply_audited_guarded, start_refusal};
use waf::error::WafError;
use waf::front_directory::run_front_reloads;
use waf::limits::{
    APPSEC_DIAL, APPSEC_PORT, BAD_CROWDSEC_INSTANCE, CROWDSEC_ADDRESS, CROWDSEC_NAME, LAPI_PORT, LAPI_URL, MAX_RENDERED_BYTES,
    MAX_RENDERED_UPSTREAMS, OWN_APPSEC_DIAL, OWN_CROWDSEC_ADDRESS, OWN_CROWDSEC_NAME, OWN_CROWDSEC_OFF, OWN_LAPI_URL, STATUS_NOT_FOUND,
};
use waf::model::{Applied, Budget, CommandStatus, CrowdsecInstance, HostRules, Placement, RecheckOutcome, Rendered, SignalFeed};
use waf::order::TOO_MANY_BYTES;
use waf::recheck::recheck_once;
use waf::render::{render_text, render_text_placed};
use waf::serve::{error_line, open_sink, path_identity, serve_with_program, serve_with_recheck, service_context};
use waf::validate::{check_backend, BAD_BACKEND, MALFORMED};


const PLATFORM_ADDRESS: &str = "172.29.75.11";


const OWN_ADDRESS: &str = "172.29.82.11";


const PLATFORM_LAPI: &str = "\"http://172.29.75.11:8081\"";


const PLATFORM_APPSEC: &str = "\"172.29.75.11:7422\"";


const OWN_LAPI: &str = "\"http://172.29.82.11:8081\"";


const OWN_APPSEC: &str = "\"172.29.82.11:7422\"";


const GOLDENS: [&str; 5] = ["two_routes", "tls_acme", "tls_internal", "forward_auth", "forward_auth_crowdsec_tls"];


const GUARDED_GOLDEN: &str = "forward_auth_crowdsec_tls";


const AUTH_CA: &str = "tests/fixtures/auth_ca.pem";


const TWO_ROUTES: &str = "tests/fixtures/two_routes.yaml";


const TWO_ROUTES_ADMIN: &str = "tests/fixtures/two_routes_admin.json";


const OWN: &str = "crowdsec_instance: own\n";


const PLATFORM: &str = "crowdsec_instance: platform\n";


const BOTH: [CrowdsecInstance; 2] = [CrowdsecInstance::Platform, CrowdsecInstance::Own];


const PORTS: [u16; 3] = [80, 7_422, 8_081];


const TWO: usize = 2;


const LAST_ROUTE: usize = 2;


const OPEN_DIRECTORY: u32 = 0o755;


const POLL_STEP: Duration = Duration::from_millis(10);


const POLL_ATTEMPTS: usize = 6_000;


const HANG_GUARD: Duration = Duration::from_secs(120);


fn zero_clock() -> i64 {
    0
}


fn full_budget() -> Budget {
    Budget {
        upstreams: MAX_RENDERED_UPSTREAMS,
        bytes: MAX_RENDERED_BYTES,
    }
}


fn render_as(text: &str, budget: &Budget, crowdsec: CrowdsecInstance) -> Result<Rendered, WafError> {
    let placement = Placement { routes: None, front: None };
    let hosts = HostRules {
        crowdsec,
        ..HostRules::default()
    };
    render_text_placed(text, budget, zero_clock, placement, hosts)
}


fn pretty(rendered: &Rendered) -> Result<String, Box<dyn Error>> {
    Ok(serde_json::to_string_pretty(&rendered.config)?)
}


fn routes_with(hosts: &[&str], section: Option<Value>) -> String {
    let routes: Vec<Value> = hosts
        .iter()
        .map(|host| json!({"hosts": [host], "backends": ["127.0.0.1:9001"]}))
        .collect();
    match section {
        Some(value) => json!({"routes": routes, "crowdsec": value}).to_string(),
        None => json!({"routes": routes}).to_string(),
    }
}


fn guarded(hosts: &[&str]) -> String {
    routes_with(hosts, Some(json!({"enabled": true})))
}


fn asks_own_only(text: &str) -> bool {
    text.matches(OWN_LAPI).count() == 1 && text.matches(OWN_APPSEC).count() == 1 && !text.contains(PLATFORM_ADDRESS)
}


fn asks_platform_only(text: &str) -> bool {
    text.matches(PLATFORM_LAPI).count() == 1 && text.matches(PLATFORM_APPSEC).count() == 1 && !text.contains(OWN_ADDRESS)
}


struct Fixture {
    dir: tempfile::TempDir,
    settings_file: PathBuf,
    program: PathBuf,
}


fn put(fixture: &Fixture, name: &str, text: &str) -> io::Result<()> {
    let staged = fixture.dir.path().join(format!("{name}.new"));
    fs::write(&staged, text)?;
    fs::rename(&staged, fixture.dir.path().join(name))
}


fn write_routes(fixture: &Fixture, text: &str) -> io::Result<()> {
    put(fixture, "routes/routes.yaml", text)
}


fn write_settings(fixture: &Fixture, extra: &str) -> io::Result<()> {
    let text = format!(
        "routes_file: {0}/routes/routes.yaml\nout_dir: {0}/out\nadmin_socket: {0}/admin/sock\naudit_file: {0}/audit/audit.log\nfront_directory: {0}/certs\n{extra}",
        fixture.dir.path().display()
    );
    put(fixture, "settings.yaml", &text)
}


fn fixture(routes: &str, extra: &str) -> Result<Fixture, Box<dyn Error>> {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
    ["out", "admin", "audit", "routes", "certs"]
        .iter()
        .try_for_each(|name| -> io::Result<()> {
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


fn denied(fixture: &Fixture, reason: &str) -> io::Result<usize> {
    Ok(audit_text(fixture)?
        .lines()
        .filter(|line| line.contains("denied") && line.contains(reason))
        .count())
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


struct Capture(Arc<Mutex<Vec<u8>>>);


impl Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


static ANCHOR: LazyLock<Dispatch> = LazyLock::new(|| Dispatch::new(tracing_subscriber::fmt().with_writer(io::sink).finish()));


fn captured<Output>(body: impl FnOnce() -> Output) -> (Output, String) {
    LazyLock::force(&ANCHOR);
    let buffer = Arc::new(Mutex::new(Vec::new()));
    let writer = Arc::clone(&buffer);
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || Capture(Arc::clone(&writer)))
        .with_ansi(false)
        .finish();
    let output = with_default(subscriber, body);
    let text = String::from_utf8_lossy(&buffer.lock().unwrap_or_else(PoisonError::into_inner)).into_owned();
    (output, text)
}


#[test]
fn both_pairs_are_these_literals_on_the_two_known_ports() -> Result<(), Box<dyn Error>> {
    assert_eq!((CROWDSEC_ADDRESS, CROWDSEC_NAME), (PLATFORM_ADDRESS, "crowdsec"));
    assert_eq!((OWN_CROWDSEC_ADDRESS, OWN_CROWDSEC_NAME), ("172.29.82.11", "crowdsecown"));
    assert_eq!((LAPI_URL, APPSEC_DIAL), ("http://172.29.75.11:8081", "172.29.75.11:7422"));
    assert_eq!((OWN_LAPI_URL, OWN_APPSEC_DIAL), ("http://172.29.82.11:8081", "172.29.82.11:7422"));
    assert_eq!(OWN_LAPI_URL, format!("http://{OWN_CROWDSEC_ADDRESS}:{LAPI_PORT}"));
    assert_eq!(OWN_APPSEC_DIAL, format!("{OWN_CROWDSEC_ADDRESS}:{APPSEC_PORT}"));
    Ok(())
}


#[test]
fn absent_and_platform_render_every_golden_byte_for_byte() -> Result<(), Box<dyn Error>> {
    let ca = fs::canonicalize(AUTH_CA)?.display().to_string();
    ["", PLATFORM].iter().try_for_each(|extra| -> Result<(), Box<dyn Error>> {
        let fixture = fixture(&fs::read_to_string(TWO_ROUTES)?, extra)?;
        let settings = load_trusted_settings_file(&fixture.settings_file)?;
        assert_eq!(settings.crowdsec_instance, CrowdsecInstance::Platform);
        GOLDENS.iter().try_for_each(|name| -> Result<(), Box<dyn Error>> {
            let text = fs::read_to_string(format!("tests/fixtures/{name}.yaml"))?.replace("@AUTH_CA@", &ca);
            let golden = fs::read_to_string(format!("tests/fixtures/{name}.json"))?;
            let rendered = render_as(&text, &full_budget(), settings.crowdsec_instance)?;
            assert_eq!(pretty(&rendered)?, golden.trim_end(), "{name}");
            Ok(())
        })?;
        let engine = engine_of(&fixture)?;
        let applied: Value = serde_json::from_str(&current_config(&engine).json)?;
        let admin: Value = serde_json::from_str(&fs::read_to_string(TWO_ROUTES_ADMIN)?)?;
        assert_eq!(applied.pointer("/apps"), admin.pointer("/apps"));
        assert_eq!(applied.pointer("/logging"), admin.pointer("/logging"));
        Ok(())
    })
}


#[test]
fn own_is_the_platform_document_with_the_two_addresses_replaced_and_nothing_else() -> Result<(), Box<dyn Error>> {
    let ca = fs::canonicalize(AUTH_CA)?.display().to_string();
    let text = fs::read_to_string(format!("tests/fixtures/{GUARDED_GOLDEN}.yaml"))?.replace("@AUTH_CA@", &ca);
    let golden = fs::read_to_string(format!("tests/fixtures/{GUARDED_GOLDEN}.json"))?;
    assert!(asks_platform_only(&golden));
    let expected = golden.replace(PLATFORM_LAPI, OWN_LAPI).replace(PLATFORM_APPSEC, OWN_APPSEC);
    let rendered = render_as(&text, &full_budget(), CrowdsecInstance::Own)?;
    assert_eq!(pretty(&rendered)?, expected.trim_end());
    assert!(asks_own_only(&expected));
    Ok(())
}


#[test]
fn every_path_that_loads_caddy_asks_the_own_crowdsec() -> Result<(), Box<dyn Error>> {
    let fixture = fixture(&guarded(&["a.test"]), OWN)?;
    let engine = engine_of(&fixture)?;
    write_routes(&fixture, &guarded(&["b.test"]))?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { .. }));
    write_routes(&fixture, &guarded(&["c.test"]))?;
    assert!(matches!(reload_from(&engine, ReloadTrigger::Watch), ReloadOutcome::Applied { .. }));
    write_routes(&fixture, &guarded(&["d.test"]))?;
    let (ringer, rings) = sync_channel(1);
    let (_stop_sender, stop) = channel::<()>();
    ringer.try_send(())?;
    drop(ringer);
    run_front_reloads(&engine, &rings, &stop, |_, _| false);
    assert_eq!(recheck_once(&engine, (recording_fake, None, missing)), (RecheckOutcome::Missing, true));
    let configurations = loaded(&fixture)?;
    let served = ["a.test", "b.test", "c.test", "d.test", "d.test"];
    assert_eq!(configurations.len(), served.len());
    configurations.iter().zip(served).for_each(|(text, host)| {
        assert!(text.contains(host) && asks_own_only(text), "{host}: {text}");
    });
    Ok(())
}


#[test]
fn the_byte_budget_is_exact_with_the_own_crowdsec() -> Result<(), Box<dyn Error>> {
    let text = guarded(&["a.test", "b.test", "c.test"]);
    let sized = |bytes: usize| Budget {
        upstreams: usize::MAX,
        bytes,
    };
    let total = pretty(&render_as(&text, &sized(usize::MAX), CrowdsecInstance::Own)?)?.len() + 1;
    assert!(render_as(&text, &sized(total), CrowdsecInstance::Own)?.refused.is_empty());
    let short = render_as(&text, &sized(total - 1), CrowdsecInstance::Own)?;
    let refusals: Vec<(usize, &str)> = short.refused.iter().map(|refusal| (refusal.index, refusal.reason)).collect();
    assert_eq!(refusals, vec![(LAST_ROUTE, TOO_MANY_BYTES)]);
    Ok(())
}


fn whole_error(failure: &(dyn Error + 'static)) -> String {
    let causes: Vec<String> = std::iter::successors(Some(failure), |current| (*current).source())
        .map(|cause| format!("{cause} {cause:?}"))
        .collect();
    causes.join(" | ")
}


#[test]
fn any_other_value_refuses_the_settings_with_one_fixed_text() -> Result<(), Box<dyn Error>> {
    let values = [
        "",
        " ~",
        " null",
        " \"\"",
        " Own",
        " OWN",
        " Platform",
        " \"own \"",
        " \" own\"",
        " ow",
        " owned",
        " true",
        " 1",
        " [own]",
        " [platform, marker7]",
        " {own: }",
        " {platform: marker7}",
        " marker7",
        " \"unknown field `marker7`\"",
        " 172.29.82.11",
        " \"172.29.82.11:7422\"",
        " \"http://marker7.test:8081\"",
        " \"\\u043ewn\"",
        " |\n  own",
    ];
    let fixture = fixture(&guarded(&["a.test"]), "")?;
    values.iter().try_for_each(|value| -> Result<(), Box<dyn Error>> {
        write_settings(&fixture, &format!("crowdsec_instance:{value}\n"))?;
        let failure = load_trusted_settings_file(&fixture.settings_file)
            .err()
            .ok_or_else(|| format!("accepted: {value}"))?;
        let text = whole_error(&failure);
        assert!(failure.to_string().contains(BAD_CROWDSEC_INSTANCE), "{value}: {text}");
        assert!(!text.contains("marker7") && !text.contains("172.29"), "{value}: {text}");
        Ok(())
    })?;
    write_settings(&fixture, "crowdsec_instance: own\ncrowdsec_instance: platform\n")?;
    assert!(load_trusted_settings_file(&fixture.settings_file).is_err());
    ["own", "\"own\"", "'own'"].iter().try_for_each(|value| -> Result<(), Box<dyn Error>> {
        write_settings(&fixture, &format!("crowdsec_instance: {value}\n"))?;
        assert_eq!(
            load_trusted_settings_file(&fixture.settings_file)?.crowdsec_instance,
            CrowdsecInstance::Own
        );
        Ok(())
    })
}


#[test]
fn a_refused_value_is_in_no_log_and_no_audit_at_the_start_and_on_a_reload() -> Result<(), Box<dyn Error>> {
    let bad = "crowdsec_instance: \"http://marker7.test:8081\"\n";
    let refused_start = fixture(&guarded(&["a.test"]), bad)?;
    let (started, start_log) = captured(|| engine_of(&refused_start).is_ok());
    assert!(!started && loaded(&refused_start)?.is_empty());
    assert_eq!(denied(&refused_start, BAD_CROWDSEC_INSTANCE)?, 1);
    let running = fixture(&guarded(&["a.test"]), OWN)?;
    let engine = engine_of(&running)?;
    write_settings(&running, bad)?;
    let (outcome, reload_log) = captured(|| reload(&engine));
    assert!(matches!(outcome, ReloadOutcome::Refused { reason } if reason.contains(BAD_CROWDSEC_INSTANCE)));
    assert_eq!(denied(&running, BAD_CROWDSEC_INSTANCE)?, 1);
    assert_eq!(loaded(&running)?.len(), 1);
    assert!(start_log.contains(BAD_CROWDSEC_INSTANCE) && reload_log.contains(BAD_CROWDSEC_INSTANCE));
    [start_log, reload_log, audit_text(&refused_start)?, audit_text(&running)?]
        .iter()
        .for_each(|text| assert!(!text.contains("marker7"), "{text}"));
    Ok(())
}


#[test]
fn the_routes_file_never_chooses() -> Result<(), Box<dyn Error>> {
    let route = json!({"hosts": ["a.test"], "backends": ["127.0.0.1:9001"]});
    let section = json!({"enabled": true});
    let plain = json!({"crowdsec": section, "routes": [route]}).to_string();
    BOTH.iter().try_for_each(|instance| -> Result<(), Box<dyn Error>> {
        let expected = pretty(&render_as(&plain, &full_budget(), *instance)?)?;
        ["platform", "own", "marker7"].iter().try_for_each(|value| -> Result<(), Box<dyn Error>> {
            let top = json!({"crowdsec_instance": value, "crowdsec": section, "routes": [route]}).to_string();
            assert_eq!(pretty(&render_as(&top, &full_budget(), *instance)?)?, expected);
            let inside = json!({"crowdsec": {"enabled": true, "crowdsec_instance": value}, "routes": [route]}).to_string();
            let failure = render_as(&inside, &full_budget(), *instance).err().ok_or("the section took the key")?;
            assert!(matches!(failure, WafError::Config(_)) && !whole_error(&failure).contains("marker7"));
            let in_route = json!({"crowdsec": section, "routes": [
                {"hosts": ["b.test"], "backends": ["127.0.0.1:9001"], "crowdsec_instance": value},
                route
            ]})
            .to_string();
            let rendered = render_as(&in_route, &full_budget(), *instance)?;
            assert_eq!(
                rendered.refused.iter().map(|one| (one.index, one.reason)).collect::<Vec<_>>(),
                vec![(0, MALFORMED)]
            );
            assert_eq!(pretty(&rendered)?, expected);
            Ok(())
        })
    })
}


#[test]
fn an_address_in_the_section_a_merge_key_or_a_key_written_twice_moves_nothing() -> Result<(), Box<dyn Error>> {
    let routes = "routes: [{hosts: [a.test], backends: [\"127.0.0.1:9001\"]}]\n";
    let refused = [
        "crowdsec: {enabled: true, api_url: \"http://10.0.0.9:8081\"}\n",
        "crowdsec: {enabled: true, appsec_url: \"http://10.0.0.9:7422\"}\n",
        "crowdsec: {enabled: true, appsec_dial: \"10.0.0.9:7422\"}\n",
        "crowdsec: {enabled: true, instance: own}\n",
        "x: &x {api_url: \"http://10.0.0.9:8081\"}\ncrowdsec: {<<: *x, enabled: true}\n",
        "crowdsec: {enabled: true}\ncrowdsec: {enabled: false}\n",
    ];
    refused.iter().try_for_each(|section| -> Result<(), Box<dyn Error>> {
        BOTH.iter().for_each(|instance| {
            let outcome = render_as(&format!("{section}{routes}"), &full_budget(), *instance);
            assert!(matches!(outcome, Err(WafError::Config(_))), "{section}: {outcome:?}");
        });
        Ok(())
    })?;
    let merged = format!("<<: {{crowdsec_instance: own, api_url: \"http://10.0.0.9:8081\"}}\ncrowdsec: {{enabled: true}}\n{routes}");
    let text = pretty(&render_as(&merged, &full_budget(), CrowdsecInstance::Platform)?)?;
    assert!(asks_platform_only(&text) && !text.contains("10.0.0.9"));
    Ok(())
}


#[test]
fn a_change_while_running_is_refused_both_ways_and_audited_and_the_old_one_is_served() -> Result<(), Box<dyn Error>> {
    let cases = [(OWN, PLATFORM), (OWN, ""), (PLATFORM, OWN), ("", OWN)];
    cases.iter().try_for_each(|(first, second)| -> Result<(), Box<dyn Error>> {
        let fixture = fixture(&guarded(&["a.test"]), first)?;
        let engine = engine_of(&fixture)?;
        let before = current_config(&engine).json.clone();
        write_settings(&fixture, second)?;
        write_routes(&fixture, &guarded(&["b.test"]))?;
        assert!(matches!(
            reload(&engine),
            ReloadOutcome::Refused { reason } if reason.contains("crowdsec_instance cannot change while running, restart ostyr-waf")
        ));
        assert_eq!(denied(&fixture, "crowdsec_instance cannot change")?, 1);
        assert_eq!(current_config(&engine).json, before);
        assert_eq!(loaded(&fixture)?.len(), 1);
        write_settings(&fixture, first)?;
        assert!(matches!(reload(&engine), ReloadOutcome::Applied { .. }));
        write_settings(&fixture, second)?;
        drop(engine);
        let restarted = engine_of(&fixture)?;
        let now = current_config(&restarted).json.clone();
        assert_eq!(asks_own_only(&now), *second == OWN);
        assert_eq!(asks_platform_only(&now), *second != OWN);
        Ok(())
    })
}


#[test]
fn an_unwritten_and_a_written_platform_are_the_same_setting() -> Result<(), Box<dyn Error>> {
    let fixture = fixture(&guarded(&["a.test"]), "")?;
    let engine = engine_of(&fixture)?;
    write_settings(&fixture, PLATFORM)?;
    assert!(matches!(reload(&engine), ReloadOutcome::Unchanged));
    Ok(())
}


#[test]
fn both_containers_are_refused_as_a_backend_whatever_the_setting() -> Result<(), Box<dyn Error>> {
    let hosts = [
        "172.29.75.11",
        "crowdsec",
        "CROWDSEC",
        "2887600907",
        "0254.035.0113.013",
        "0xac.0x1d.0x4b.0x0b",
        "0xac1d4b0b",
        "172.29.82.11",
        "crowdsecown",
        "CrowdSecOwn",
        "crowdsecown.",
        "2887602699",
        "0254.035.0122.013",
        "0xac.0x1d.0x52.0x0b",
        "0xAC1D520B",
        "172.29.82.013",
        "172.29.21003",
    ];
    hosts.iter().try_for_each(|host| -> Result<(), Box<dyn Error>> {
        PORTS.iter().try_for_each(|port| -> Result<(), Box<dyn Error>> {
            let backend = format!("{host}:{port}");
            assert_eq!(check_backend(&backend), Err(BAD_BACKEND), "{backend}");
            BOTH.iter().try_for_each(|instance| -> Result<(), Box<dyn Error>> {
                let text = json!({"crowdsec": {"enabled": true}, "routes": [{"hosts": ["a.test"], "backends": [backend]}]}).to_string();
                let refused = render_as(&text, &full_budget(), *instance)?.refused;
                assert_eq!(
                    refused.iter().map(|one| one.reason).collect::<Vec<_>>(),
                    vec![BAD_BACKEND],
                    "{backend} {instance:?}"
                );
                Ok(())
            })
        })
    })?;
    ["172.29.82.12", "172.29.75.12", "crowdsecown.test", "crowdsec-own", "crowdsecow"]
        .iter()
        .try_for_each(|host| -> Result<(), Box<dyn Error>> {
            assert_eq!(check_backend(&format!("{host}:9001"))?, format!("{host}:9001"));
            Ok(())
        })
}


fn sections_that_judge_nothing() -> Vec<Option<Value>> {
    vec![None, Some(Value::Null), Some(json!({"enabled": false}))]
}


#[test]
fn own_refuses_a_routes_file_that_judges_nothing_and_platform_does_not() -> Result<(), Box<dyn Error>> {
    sections_that_judge_nothing()
        .into_iter()
        .try_for_each(|section| -> Result<(), Box<dyn Error>> {
            let text = routes_with(&["a.test"], section);
            let failure = render_as(&text, &full_budget(), CrowdsecInstance::Own)
                .err()
                .ok_or_else(|| format!("accepted: {text}"))?;
            assert!(matches!(failure, WafError::CrowdsecOff));
            assert_eq!(failure.to_string(), OWN_CROWDSEC_OFF);
            let platform = render_as(&text, &full_budget(), CrowdsecInstance::Platform)?;
            assert_eq!(pretty(&platform)?, pretty(&render_text(&text)?)?);
            Ok(())
        })?;
    assert!(OWN_CROWDSEC_OFF.contains("crowdsec section with enabled: true"));
    assert!(render_as(&guarded(&["a.test"]), &full_budget(), CrowdsecInstance::Own)?
        .refused
        .is_empty());
    Ok(())
}


#[test]
fn own_without_a_judge_stops_the_start_and_a_routes_change_keeps_the_last_good_file() -> Result<(), Box<dyn Error>> {
    sections_that_judge_nothing()
        .into_iter()
        .try_for_each(|section| -> Result<(), Box<dyn Error>> {
            let unjudged = routes_with(&["b.test"], section);
            let stopped = fixture(&unjudged, OWN)?;
            assert!(start_refusal(&stopped.settings_file, &stopped.program).is_some_and(|failure| failure.to_string().contains(OWN_CROWDSEC_OFF)));
            assert!(engine_of(&stopped).is_err());
            assert!(loaded(&stopped)?.is_empty());
            assert_eq!(denied(&stopped, OWN_CROWDSEC_OFF)?, 1);
            let running = fixture(&guarded(&["a.test"]), OWN)?;
            let engine = engine_of(&running)?;
            write_routes(&running, &unjudged)?;
            [ReloadTrigger::Watch, ReloadTrigger::Signal].into_iter().for_each(|trigger| {
                assert!(matches!(reload_from(&engine, trigger), ReloadOutcome::Refused { reason } if reason.contains(OWN_CROWDSEC_OFF)))
            });
            assert_eq!(denied(&running, OWN_CROWDSEC_OFF)?, TWO);
            assert_eq!(recheck_once(&engine, (recording_fake, None, missing)), (RecheckOutcome::Missing, true));
            let configurations = loaded(&running)?;
            assert_eq!(configurations.len(), TWO);
            assert!(configurations.iter().all(|text| text.contains("a.test") && asks_own_only(text)));
            let platform = fixture(&unjudged, PLATFORM)?;
            assert!(current_config(&engine_of(&platform)?).json.contains("b.test"));
            Ok(())
        })
}


fn feed(receiver: Receiver<c_int>) -> impl Fn() -> io::Result<SignalFeed> {
    let slot = Mutex::new(Some(receiver));
    move || {
        let taken = slot.lock().unwrap_or_else(PoisonError::into_inner).take();
        taken.ok_or_else(|| io::Error::other("source called twice")).map(|events| SignalFeed {
            events,
            stopping: Arc::new(AtomicBool::new(false)),
            on_stop: Arc::new(OnceLock::new()),
        })
    }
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


fn serve_driven(fixture: &Fixture, body: &(dyn Fn(&Sender<c_int>) -> io::Result<()> + Sync)) -> Result<(), Box<dyn Error>> {
    let (sender, receiver) = channel::<c_int>();
    let source = feed(receiver);
    let (done, finished) = channel::<()>();
    let (served, driven, expired) = scope(|threads| {
        let (stopper, guard) = (sender.clone(), sender.clone());
        let driver = threads.spawn(move || {
            let outcome = body(&stopper);
            let stopped = stopper.send(SIGTERM).is_ok();
            tracing::debug!(stopped, "driver done");
            outcome
        });
        let watchdog = threads.spawn(move || {
            let late = finished.recv_timeout(HANG_GUARD).is_err();
            let stopped = late && guard.send(SIGTERM).is_ok();
            tracing::debug!(stopped, "hang guard");
            late
        });
        let served = serve_with_recheck(
            &fixture.settings_file,
            (&fixture.program, recording_fake),
            &source,
            (missing, never_ticks),
            path_identity,
        );
        let notified = done.send(()).is_ok();
        tracing::debug!(notified, "serve returned");
        (served, driver.join(), watchdog.join())
    });
    served?;
    driven.map_err(|_| "the driver panicked")??;
    assert!(!expired.map_err(|_| "the watchdog panicked")?, "the service outlived the hang guard");
    Ok(())
}


#[test]
fn the_service_asks_the_own_crowdsec_and_refuses_an_unjudged_file_at_each_step() -> Result<(), Box<dyn Error>> {
    sections_that_judge_nothing()
        .into_iter()
        .try_for_each(|section| -> Result<(), Box<dyn Error>> {
            let fixture = fixture(&guarded(&["a.test"]), OWN)?;
            let unjudged = routes_with(&["bare.test"], section);
            serve_driven(&fixture, &|sender| {
                wait_until("the first configuration", &|| loaded(&fixture).is_ok_and(|all| all.len() == 1))?;
                write_routes(&fixture, &unjudged)?;
                sender.send(SIGHUP).map_err(io::Error::other)?;
                wait_until("the refusal", &|| denied(&fixture, OWN_CROWDSEC_OFF).is_ok_and(|count| count > 0))?;
                write_routes(&fixture, &guarded(&["c.test"]))?;
                sender.send(SIGHUP).map_err(io::Error::other)?;
                wait_until("the good file", &|| {
                    loaded(&fixture).is_ok_and(|all| all.iter().any(|text| text.contains("c.test")))
                })
            })?;
            let configurations = loaded(&fixture)?;
            assert!(configurations.iter().all(|text| asks_own_only(text) && !text.contains("bare.test")));
            Ok(())
        })
}


#[test]
fn a_service_that_judges_nothing_does_not_start() -> Result<(), Box<dyn Error>> {
    sections_that_judge_nothing()
        .into_iter()
        .try_for_each(|section| -> Result<(), Box<dyn Error>> {
            let fixture = fixture(&routes_with(&["bare.test"], section), OWN)?;
            let (sender, receiver) = channel::<c_int>();
            sender.send(SIGTERM)?;
            let failure = serve_with_program(&fixture.settings_file, &fixture.program, recording_fake, &feed(receiver))
                .err()
                .ok_or("started")?;
            assert!(error_line(&failure).contains(OWN_CROWDSEC_OFF));
            assert!(loaded(&fixture)?.is_empty());
            Ok(())
        })
}
