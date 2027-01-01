#![cfg(target_os = "linux")]

use core_config::error::{ConfigError, ReloadRefusal};
use core_config::reload::{begin_stop, refuse, reload, reload_from, ReloadEngine, ReloadOutcome, ReloadTrigger};
use rcgen::{date_time_ymd, BasicConstraints, CertificateParams, IsCa, KeyPair};
use rustix::fs::{mknodat, FileType, Mode, CWD};
use signal_hook::consts::{SIGHUP, SIGTERM};
use std::error::Error;
use std::fs;
use std::io::{self, Write};
use std::os::fd::OwnedFd;
use std::os::raw::c_int;
use std::os::unix::fs::{chown, symlink, PermissionsExt};
use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{channel, sync_channel, Receiver, Sender};
use std::sync::{Arc, LazyLock, Mutex, OnceLock, PoisonError};
use std::thread::{scope, sleep};
use std::time::Duration;
use tracing::subscriber::with_default;
use tracing::Dispatch;
use waf::admin::{id_status, AdminDirectory};
use waf::apply::{applied_state, check_settings, deliver, load_applied, load_trusted_settings_file, open_apply_audited_guarded, start_refusal};
use waf::error::ServeError;
use waf::front::{BAD_KEY, EXPIRED, KEY_MISMATCH, KEY_MODE, KEY_UNTRUSTED, NOT_A_LEAF, TOO_MANY_CERTIFICATES};
use waf::front_directory::{check_front_apart, front_identity, guarded_directories, ring_engine, run_front_reloads};
use waf::limits::{CA_FILE_OUTSIDE, CA_ROOT_IN_FRONT, FRONT_HOLDS, FRONT_PAIR_REFUSED, FRONT_UNDER_ROUTES, MAX_CA_ROOT_BYTES, MAX_PATH_STEPS};
use waf::model::{Applied, ApplySettings, CommandStatus, CrowdsecInstance, FrontIdentity, SignalFeed};
use waf::recheck::wait_for_tick;
use waf::serve::{open_sink, path_identity, serve_with_program, serve_with_recheck, service_context};
use waf::tls::HOST_NOT_COVERED;
use waf::types::{RunnerFn, TickWaitFn};
use waf::walk::{identities_to, identity_of, passes_through, resolved, unless_absent};


const CA_PEM: &str = "tests/fixtures/ca.pem";


const SHORT_CERTIFICATE: &str = "tests/fixtures/front_rsa1024.pem";


const SHORT_KEY: &str = "tests/fixtures/front_rsa1024.key";


const FROM_YEAR: i32 = 2020;


const TO_YEAR: i32 = 2100;


const EXPIRED_YEAR: i32 = 2021;


const PRIVATE: u32 = 0o600;


const READABLE: u32 = 0o644;


const GROUP_READABLE: u32 = 0o640;


const OPEN_DIRECTORY: u32 = 0o755;


const WORLD_WRITABLE: u32 = 0o777;


const FOREIGN_OWNER: u32 = 12_345;


const FIVE: usize = 5;


const POLL_STEP: Duration = Duration::from_millis(10);


const POLL_ATTEMPTS: usize = 6_000;


const RENAME_POLLS: usize = 100;


const RENAME_ATTEMPTS: usize = 100;


const HANG_GUARD: Duration = Duration::from_secs(60);


const EIO: i32 = 5;


const FRONT_WAIT_SECONDS: u64 = 60;


const RECHECK_SECONDS: u64 = 300;


const CHANGES: usize = 1_000;


const LAST_CHANGE: usize = CHANGES - 1;


const TWO: usize = 2;


const THREE: usize = 3;


const NOT_FOLLOWED: &str = "the certificate in front_directory is no longer followed until a restart";


const CERTIFICATE_TEXT: &str = "certificate_file must sit directly in front_directory, the directory of the certificates";


const KEY_TEXT: &str = "key_file must sit directly in front_directory, the directory of the certificates";


struct Pair {
    certificate: String,
    key: String,
}


struct Fixture {
    dir: tempfile::TempDir,
    routes_dir: PathBuf,
    front: PathBuf,
    settings_file: PathBuf,
    program: PathBuf,
}


fn issue(names: &[&str], last_year: i32, is_ca: bool) -> Result<Pair, Box<dyn Error>> {
    let key = KeyPair::generate()?;
    let mut params = CertificateParams::new(names.iter().map(|name| (*name).to_owned()).collect::<Vec<String>>())?;
    params.not_before = date_time_ymd(FROM_YEAR, 1, 1);
    params.not_after = date_time_ymd(last_year, 1, 1);
    if is_ca {
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    }
    Ok(Pair {
        certificate: params.self_signed(&key)?.pem(),
        key: key.serialize_pem(),
    })
}


fn pair() -> Result<Pair, Box<dyn Error>> {
    issue(&["a.example.test", "b.example.test"], TO_YEAR, false)
}


fn marker_of(pair: &Pair) -> Result<String, Box<dyn Error>> {
    Ok(pair.key.lines().nth(1).ok_or("no key line")?.to_owned())
}


fn put(path: &Path, text: &str, mode: u32) -> io::Result<()> {
    let staging = path.with_extension("staging");
    fs::write(&staging, text)?;
    fs::set_permissions(&staging, fs::Permissions::from_mode(mode))?;
    fs::rename(&staging, path)
}


fn put_certificate(directory: &Path, pair: &Pair) -> io::Result<()> {
    put(&directory.join("front.crt"), &pair.certificate, READABLE)
}


fn put_key(directory: &Path, pair: &Pair) -> io::Result<()> {
    put(&directory.join("front.key"), &pair.key, PRIVATE)
}


fn put_half(directory: &Path, pair: &Pair, certificate: bool) -> io::Result<()> {
    if certificate {
        put_certificate(directory, pair)
    } else {
        put_key(directory, pair)
    }
}


fn put_pair(directory: &Path, pair: &Pair) -> io::Result<()> {
    put_key(directory, pair)?;
    put_certificate(directory, pair)
}


fn routes_text(certificate: &Path, key: &Path, hosts: &[&str]) -> String {
    let routes: String = hosts
        .iter()
        .map(|host| format!("  - hosts: [{host}]\n    backends: [\"127.0.0.1:9001\"]\n"))
        .collect();
    format!(
        "tls:\n  issuer: file\n  certificate_file: {}\n  key_file: {}\nroutes:\n{routes}",
        certificate.display(),
        key.display()
    )
}


fn front_routes(fixture: &Fixture, hosts: &[&str]) -> String {
    routes_text(&fixture.front.join("front.crt"), &fixture.front.join("front.key"), hosts)
}


fn make_directory(path: &Path) -> io::Result<()> {
    fs::create_dir_all(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(OPEN_DIRECTORY))
}


fn fixture() -> Result<Fixture, Box<dyn Error>> {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
    let root = dir.path().to_path_buf();
    ["routes", "certs", "settings", "out", "admin", "audit"]
        .iter()
        .try_for_each(|name| make_directory(&root.join(name)))?;
    let program = root.join("fake");
    put(&program, "", OPEN_DIRECTORY)?;
    let made = Fixture {
        routes_dir: root.join("routes"),
        front: root.join("certs"),
        settings_file: root.join("settings/settings.yaml"),
        program,
        dir,
    };
    write_settings(&made, &settings_of(&made))?;
    put(&routes_file(&made), &front_routes(&made, &["a.example.test", "b.example.test"]), READABLE)?;
    Ok(made)
}


fn routes_file(fixture: &Fixture) -> PathBuf {
    fixture.routes_dir.join("routes.yaml")
}


fn text_of(path: &Path) -> String {
    path.display().to_string()
}


fn settings_of(fixture: &Fixture) -> ApplySettings {
    let root = fixture.dir.path();
    ApplySettings {
        routes_file: text_of(&routes_file(fixture)),
        out_dir: text_of(&root.join("out")),
        retired_caddy_program: false,
        admin_socket: text_of(&root.join("admin/sock")),
        deadline_seconds: 1,
        recheck_seconds: RECHECK_SECONDS,
        audit_file: Some(text_of(&root.join("audit/audit.log"))),
        front_directory: Some(text_of(&fixture.front)),
        refused_hosts: Vec::new(),
        open_hosts: None,
        crowdsec_instance: CrowdsecInstance::Platform,
    }
}


fn write_settings(fixture: &Fixture, settings: &ApplySettings) -> io::Result<()> {
    let line = |name: &str, value: &Option<String>| value.as_ref().map_or_else(String::new, |text| format!("{name}: {text}\n"));
    let text = format!(
        "routes_file: {}\nout_dir: {}\nadmin_socket: {}\ndeadline_seconds: {}\nrecheck_seconds: {}\n{}{}",
        settings.routes_file,
        settings.out_dir,
        settings.admin_socket,
        settings.deadline_seconds,
        settings.recheck_seconds,
        line("audit_file", &settings.audit_file),
        line("front_directory", &settings.front_directory),
    );
    put(&fixture.settings_file, &text, READABLE)
}


fn load(fixture: &Fixture, settings: &ApplySettings) -> Result<Applied, String> {
    write_settings(fixture, settings).map_err(|failure| failure.to_string())?;
    load_applied(settings, (&fixture.settings_file, &fixture.program), &AtomicU64::new(0)).map_err(|failure| failure.to_string())
}


fn refusal(fixture: &Fixture, settings: &ApplySettings) -> Result<String, Box<dyn Error>> {
    Ok(load(fixture, settings).err().ok_or("accepted")?)
}


fn fake(_handle: &OwnedFd, path: &Path, arguments: &[String], _deadline: Duration) -> io::Result<CommandStatus> {
    let calls = format!("{}.calls", path.display());
    let before = fs::read_to_string(&calls).unwrap_or_else(|_| String::new());
    fs::write(&calls, format!("{before}{}\n", arguments.join(" ")))?;
    Ok(CommandStatus::Success)
}


fn started(fixture: &Fixture) -> Result<ReloadEngine<Applied>, Box<dyn Error>> {
    let (sink, probe) = open_sink(&text_of(&fixture.dir.path().join("audit/audit.log")))?;
    Ok(open_apply_audited_guarded(
        &fixture.settings_file,
        (&fixture.program, fake),
        (Ok(sink), Some(probe)),
        service_context(&fixture.settings_file),
    )?)
}


fn audit_text(fixture: &Fixture) -> String {
    fs::read_to_string(fixture.dir.path().join("audit/audit.log")).unwrap_or_else(|_| String::new())
}


fn records(fixture: &Fixture, word: &str) -> usize {
    audit_text(fixture).lines().filter(|line| line.contains(word)).count()
}


fn published(fixture: &Fixture) -> String {
    fs::read_to_string(fixture.dir.path().join("out/caddy.json")).unwrap_or_else(|_| String::new())
}


#[test]
fn the_pair_is_read_in_the_front_directory_and_nowhere_else() -> Result<(), Box<dyn Error>> {
    let fixture = fixture()?;
    let settings = settings_of(&fixture);
    let current = pair()?;
    let nested = fixture.front.join("nested");
    let elsewhere = fixture.dir.path().join("elsewhere");
    [&nested, &elsewhere].iter().try_for_each(|path| make_directory(path))?;
    [&fixture.front, &fixture.routes_dir, &nested, &elsewhere]
        .iter()
        .try_for_each(|path| put_pair(path, &current))?;
    let inside = (fixture.front.join("front.crt"), fixture.front.join("front.key"));
    let write = |certificate: &Path, key: &Path| put(&routes_file(&fixture), &routes_text(certificate, key, &["a.example.test"]), READABLE);
    write(&inside.0, &inside.1)?;
    assert!(load(&fixture, &settings)?.refused.is_empty());
    let dotted = fixture.front.join("nested/../front.crt");
    [&fixture.routes_dir, &nested, &elsewhere]
        .iter()
        .try_for_each(|path| -> Result<(), Box<dyn Error>> {
            write(&path.join("front.crt"), &inside.1)?;
            assert!(refusal(&fixture, &settings)?.contains(CERTIFICATE_TEXT));
            write(&inside.0, &path.join("front.key"))?;
            assert!(refusal(&fixture, &settings)?.contains(KEY_TEXT));
            Ok(())
        })?;
    write(&dotted, &inside.1)?;
    assert!(refusal(&fixture, &settings)?.contains("certificate_file"));
    Ok(())
}


#[test]
fn without_the_setting_the_pair_stays_beside_the_routes_file_with_the_same_texts() -> Result<(), Box<dyn Error>> {
    let fixture = fixture()?;
    let settings = ApplySettings {
        front_directory: None,
        ..settings_of(&fixture)
    };
    let current = pair()?;
    put_pair(&fixture.front, &current)?;
    put_pair(&fixture.routes_dir, &current)?;
    assert!(refusal(&fixture, &settings)?.contains("certificate_file must sit directly in the routes file's directory"));
    let beside = (fixture.routes_dir.join("front.crt"), fixture.routes_dir.join("front.key"));
    put(&routes_file(&fixture), &routes_text(&beside.0, &beside.1, &["a.example.test"]), READABLE)?;
    let applied = load(&fixture, &settings)?;
    assert!(applied.refused.is_empty());
    assert!(!format!("{:?}", applied_state(&applied)).contains("front_directory"));
    put_key(&fixture.routes_dir, &pair()?)?;
    let mismatch = refusal(&fixture, &settings)?;
    assert_eq!(mismatch, format!("watched file `routes` refused: invalid tls section: {KEY_MISMATCH}"));
    Ok(())
}


#[test]
fn a_backend_ca_stays_beside_the_routes_file() -> Result<(), Box<dyn Error>> {
    let fixture = fixture()?;
    put_pair(&fixture.front, &pair()?)?;
    let ca = fs::read_to_string(CA_PEM)?;
    let with_ca = |directory: &Path| {
        let secured = format!(
            "    upstream_tls: {{ca_file: {}, server_name: backend.internal}}\n",
            directory.join("backend-ca.pem").display()
        );
        put(
            &routes_file(&fixture),
            &format!("{}{secured}", front_routes(&fixture, &["a.example.test"])),
            READABLE,
        )
    };
    [&fixture.front, &fixture.routes_dir]
        .iter()
        .try_for_each(|directory| put(&directory.join("backend-ca.pem"), &ca, READABLE))?;
    with_ca(&fixture.front)?;
    let refused = load(&fixture, &settings_of(&fixture))?.refused;
    assert_eq!(refused.iter().map(|one| one.reason).collect::<Vec<_>>(), vec![CA_FILE_OUTSIDE]);
    with_ca(&fixture.routes_dir)?;
    assert!(load(&fixture, &settings_of(&fixture))?.refused.is_empty());
    Ok(())
}


fn acme_routes(ca_root: &Path) -> String {
    format!(
        "tls:\n  issuer: acme\n  directory: https://acme.example.test/directory\n  email: ops@example.test\n  ca_root_file: {}\nroutes: []\n",
        ca_root.display()
    )
}


#[test]
fn an_acme_ca_root_is_refused_in_the_front_directory_and_below_it() -> Result<(), Box<dyn Error>> {
    let fixture = fixture()?;
    let ca = fs::read_to_string(CA_PEM)?;
    let nested = fixture.front.join("one/two");
    let sibling = fixture.dir.path().join("roots");
    make_directory(&nested)?;
    make_directory(&sibling)?;
    let write = |directory: &Path| {
        put(&directory.join("root.pem"), &ca, READABLE)?;
        put(&routes_file(&fixture), &acme_routes(&directory.join("root.pem")), READABLE)
    };
    [&fixture.front, &nested].iter().try_for_each(|directory| -> Result<(), Box<dyn Error>> {
        write(directory)?;
        assert!(refusal(&fixture, &settings_of(&fixture))?.contains(CA_ROOT_IN_FRONT));
        Ok(())
    })?;
    write(&sibling)?;
    assert!(load(&fixture, &settings_of(&fixture))?.ca_root.is_some());
    write(&fixture.front)?;
    let without = ApplySettings {
        front_directory: None,
        ..settings_of(&fixture)
    };
    assert!(load(&fixture, &without)?.ca_root.is_some());
    Ok(())
}


#[test]
fn a_file_behind_a_link_through_the_front_directory_or_one_that_cannot_be_judged_passes_through_it() -> Result<(), Box<dyn Error>> {
    let fixture = fixture()?;
    make_directory(&fixture.front.join("deep"))?;
    let link = fixture.dir.path().join("link");
    symlink(fixture.front.join("deep"), &link)?;
    fs::write(fixture.front.join("deep/root.pem"), "")?;
    assert!(passes_through(&fixture.front, &link.join("root.pem")));
    symlink(&fixture.routes_dir, fixture.front.join("way_out"))?;
    assert!(passes_through(&fixture.front, &fixture.front.join("way_out/routes.yaml")));
    assert!(!passes_through(&fixture.front, &fixture.routes_dir.join("root.pem")));
    assert!(passes_through(&fixture.dir.path().join("absent"), &fixture.routes_dir.join("root.pem")));
    assert!(passes_through(&fixture.front, &fixture.program.join("root.pem")));
    Ok(())
}


fn front_under(fixture: &Fixture, front: &Path) -> Result<Result<Applied, String>, Box<dyn Error>> {
    put_pair(front, &pair()?)?;
    let hosts = ["a.example.test"];
    put(
        &routes_file(fixture),
        &routes_text(&front.join("front.crt"), &front.join("front.key"), &hosts),
        READABLE,
    )?;
    let settings = ApplySettings {
        front_directory: Some(text_of(front)),
        ..settings_of(fixture)
    };
    Ok(load(fixture, &settings))
}


#[test]
fn a_front_directory_directly_under_the_routes_directory_is_refused_a_grandchild_and_a_sibling_are_not() -> Result<(), Box<dyn Error>> {
    let fixture = fixture()?;
    let child = fixture.routes_dir.join("child");
    let grandchild = child.join("grandchild");
    make_directory(&grandchild)?;
    let refused = front_under(&fixture, &child)?.err().ok_or("accepted")?;
    assert!(refused.contains(FRONT_UNDER_ROUTES), "{refused}");
    assert!(front_under(&fixture, &grandchild)?.is_ok());
    assert!(front_under(&fixture, &fixture.front)?.is_ok());
    Ok(())
}


#[test]
fn a_front_directory_that_is_or_holds_a_guarded_directory_is_refused_by_the_load() -> Result<(), Box<dyn Error>> {
    let names = ["routes_file", "the settings file", "out_dir", "admin_socket", "audit_file"];
    names.iter().try_for_each(|name| -> Result<(), Box<dyn Error>> {
        let fixture = fixture()?;
        let holder = fixture.dir.path().join("holder");
        let parent = holder.join("parent");
        let own = parent.join("own");
        make_directory(&own)?;
        let base = settings_of(&fixture);
        let (moved, settings_file) = match *name {
            "routes_file" => {
                put(&own.join("routes.yaml"), &front_routes(&fixture, &["a.example.test"]), READABLE)?;
                let changed = ApplySettings {
                    routes_file: text_of(&own.join("routes.yaml")),
                    ..base
                };
                (changed, fixture.settings_file.clone())
            }
            "the settings file" => (base, own.join("settings.yaml")),
            "out_dir" => (
                ApplySettings {
                    out_dir: text_of(&own),
                    ..base
                },
                fixture.settings_file.clone(),
            ),
            "admin_socket" => (
                ApplySettings {
                    admin_socket: text_of(&own.join("sock")),
                    ..base
                },
                fixture.settings_file.clone(),
            ),
            _ => (
                ApplySettings {
                    audit_file: Some(text_of(&own.join("audit.log"))),
                    ..base
                },
                fixture.settings_file.clone(),
            ),
        };
        let here = Fixture { settings_file, ..fixture };
        put_pair(&here.front, &pair()?)?;
        [&own, &parent, &holder].iter().try_for_each(|front| -> Result<(), Box<dyn Error>> {
            let settings = ApplySettings {
                front_directory: Some(text_of(front)),
                ..moved.clone()
            };
            let refused = refusal(&here, &settings)?;
            assert!(refused.contains(&format!("{FRONT_HOLDS} {name}")), "{name}: {refused}");
            Ok(())
        })?;
        let sibling = ApplySettings {
            front_directory: Some(text_of(&here.front)),
            ..moved
        };
        assert!(load(&here, &sibling).is_ok(), "{name}");
        Ok(())
    })
}


#[test]
fn the_bouncer_key_and_the_access_log_are_guarded_too() -> Result<(), Box<dyn Error>> {
    let fixture = fixture()?;
    let guarded = guarded_directories(&settings_of(&fixture), &fixture.settings_file);
    assert!(guarded.contains(&("the bouncer key", PathBuf::from("/etc/ostyr-waf/crowdsec"))));
    assert!(guarded.contains(&("the access log", PathBuf::from("/var/log/caddy"))));
    let without = ApplySettings {
        audit_file: None,
        ..settings_of(&fixture)
    };
    assert_eq!(guarded_directories(&without, &fixture.settings_file).len() + 1, guarded.len());
    Ok(())
}


#[test]
fn the_comparison_is_by_identity_through_links_and_skips_what_is_absent() -> Result<(), Box<dyn Error>> {
    let fixture = fixture()?;
    let real = fixture.dir.path().join("real/logs");
    make_directory(&real)?;
    let alias = fixture.dir.path().join("alias");
    symlink(&real, &alias)?;
    let holder = FrontIdentity {
        own: identity_of(&fixture.dir.path().join("real"))?,
        parent: (0, 0),
    };
    let refused = check_front_apart(&holder, &fixture.routes_dir, &[("the access log", alias)]);
    assert!(refused.is_err_and(|failure| failure.to_string().contains(FRONT_HOLDS)));
    let absent = [("the access log", fixture.dir.path().join("absent/logs"))];
    assert!(check_front_apart(&holder, &fixture.routes_dir, &absent).is_ok());
    let above = FrontIdentity {
        own: identity_of(fixture.dir.path())?,
        parent: (0, 0),
    };
    assert!(check_front_apart(&above, &fixture.routes_dir, &absent).is_err());
    let through_file = [("the access log", fixture.program.join("logs"))];
    let unreadable = check_front_apart(&holder, &fixture.routes_dir, &through_file).err().ok_or("accepted")?;
    assert!(unreadable.to_string().contains("cannot be compared"));
    let no_routes = check_front_apart(&holder, &fixture.dir.path().join("gone"), &[])
        .err()
        .ok_or("accepted")?;
    assert!(no_routes.to_string().contains("routes_file"));
    let identity = front_identity(&fixture.front)?;
    assert_eq!(identity.own, identity_of(&fixture.front)?);
    assert_eq!(identity.parent, identity_of(fixture.dir.path())?);
    Ok(())
}


#[test]
fn a_walk_has_a_cap_and_keeps_every_failure_but_an_absence() -> Result<(), Box<dyn Error>> {
    let deep = |names: usize| PathBuf::from(format!("/absent-front{}", "/d".repeat(names)));
    let steps_of_deep = |names: usize| TWO * (names + TWO);
    let widest = MAX_PATH_STEPS / TWO - TWO;
    assert_eq!(steps_of_deep(widest), MAX_PATH_STEPS);
    assert_eq!(identities_to(&deep(widest))?, vec![identity_of(Path::new("/"))?; TWO]);
    assert!(identities_to(&deep(widest + 1)).is_err());
    assert_eq!(resolved(&deep(1))?, deep(1));
    assert!(unless_absent(Err(io::Error::from(io::ErrorKind::NotFound))).is_none());
    assert!(unless_absent(Err(io::Error::from_raw_os_error(EIO))).is_some_and(|read| read.is_err()));
    Ok(())
}


#[test]
fn an_absent_open_or_foreign_front_directory_is_refused_by_name_and_an_empty_one_is_not() -> Result<(), Box<dyn Error>> {
    let fixture = fixture()?;
    let settings = settings_of(&fixture);
    let empty = refusal(&fixture, &settings)?;
    assert!(empty.contains(FRONT_PAIR_REFUSED) && empty.contains("certificate_file"), "{empty}");
    put_pair(&fixture.front, &pair()?)?;
    fs::set_permissions(&fixture.front, fs::Permissions::from_mode(WORLD_WRITABLE))?;
    assert!(refusal(&fixture, &settings)?.contains("front_directory must exist"));
    fs::set_permissions(&fixture.front, fs::Permissions::from_mode(OPEN_DIRECTORY))?;
    assert!(load(&fixture, &settings).is_ok());
    let link = fixture.dir.path().join("link");
    symlink(&fixture.front, &link)?;
    let through_link = ApplySettings {
        front_directory: Some(text_of(&link)),
        ..settings.clone()
    };
    assert!(refusal(&fixture, &through_link)?.contains("front_directory must exist"));
    fs::remove_dir_all(&fixture.front)?;
    assert!(refusal(&fixture, &settings)?.contains("front_directory must exist"));
    let relative = ApplySettings {
        front_directory: Some("certs".to_owned()),
        ..settings
    };
    assert!(check_settings(relative).is_err_and(|failure| failure.to_string().contains("front_directory")));
    Ok(())
}


#[test]
fn a_start_without_an_audit_sink_names_a_misplaced_front_directory() -> Result<(), Box<dyn Error>> {
    let fixture = fixture()?;
    put_pair(&fixture.front, &pair()?)?;
    assert!(start_refusal(&fixture.settings_file, &fixture.program).is_none());
    let settings = ApplySettings {
        front_directory: Some(text_of(fixture.dir.path())),
        ..settings_of(&fixture)
    };
    write_settings(&fixture, &settings)?;
    let refused = start_refusal(&fixture.settings_file, &fixture.program).ok_or("accepted")?;
    assert!(refused.to_string().contains(FRONT_HOLDS));
    Ok(())
}


#[test]
fn a_front_directory_opened_up_after_the_load_never_stops_a_delivery() -> Result<(), Box<dyn Error>> {
    let fixture = fixture()?;
    put_pair(&fixture.front, &pair()?)?;
    let applied = load(&fixture, &settings_of(&fixture))?;
    fs::set_permissions(&fixture.front, fs::Permissions::from_mode(WORLD_WRITABLE))?;
    deliver(&applied, fake, None)?;
    fs::remove_dir_all(&fixture.front)?;
    deliver(&applied, fake, None)?;
    assert!(refusal(&fixture, &settings_of(&fixture))?.contains("front_directory must exist"));
    Ok(())
}


#[test]
fn a_changed_front_directory_is_refused_by_name_and_the_old_one_stays_read() -> Result<(), Box<dyn Error>> {
    let fixture = fixture()?;
    let (first, second) = (pair()?, pair()?);
    put_pair(&fixture.front, &first)?;
    let engine = started(&fixture)?;
    let other = fixture.dir.path().join("other");
    make_directory(&other)?;
    put_pair(&other, &second)?;
    let before = published(&fixture);
    let base = settings_of(&fixture);
    [Some(text_of(&other)), Some(text_of(&fixture.routes_dir)), None]
        .into_iter()
        .try_for_each(|front_directory| -> Result<(), Box<dyn Error>> {
            write_settings(
                &fixture,
                &ApplySettings {
                    front_directory,
                    ..base.clone()
                },
            )?;
            let outcome = reload(&engine);
            assert!(matches!(&outcome, ReloadOutcome::Refused { reason } if reason.contains("front_directory cannot change while running")));
            assert_eq!(published(&fixture), before);
            Ok(())
        })?;
    write_settings(&fixture, &base)?;
    assert_eq!(reload(&engine), ReloadOutcome::Unchanged);
    Ok(())
}


#[test]
fn a_pair_replaced_one_file_at_a_time_is_never_served_mixed() -> Result<(), Box<dyn Error>> {
    [true, false].iter().try_for_each(|certificate_first| -> Result<(), Box<dyn Error>> {
        let fixture = fixture()?;
        let (first, second) = (pair()?, pair()?);
        put_pair(&fixture.front, &first)?;
        let engine = started(&fixture)?;
        let before = published(&fixture);
        assert!(before.contains(&marker_of(&first)?));
        put_half(&fixture.front, &second, *certificate_first)?;
        assert!(matches!(reload(&engine), ReloadOutcome::Refused { reason } if reason.contains(KEY_MISMATCH)));
        assert_eq!(published(&fixture), before);
        put_half(&fixture.front, &second, !certificate_first)?;
        assert!(matches!(reload(&engine), ReloadOutcome::Applied { .. }));
        let after = published(&fixture);
        assert!(after.contains(&marker_of(&second)?) && !after.contains(&marker_of(&first)?));
        Ok(())
    })
}


#[test]
fn a_bad_pair_keeps_the_old_one_with_one_audited_refusal_and_one_fixed_text() -> Result<(), Box<dyn Error>> {
    let fixture = fixture()?;
    let first = pair()?;
    put_pair(&fixture.front, &first)?;
    let engine = started(&fixture)?;
    let before = published(&fixture);
    let names = ["a.example.test"];
    let whole = pair()?;
    let cases = [
        (
            Pair {
                certificate: pair()?.certificate,
                key: whole.key.clone(),
            },
            KEY_MISMATCH,
        ),
        (issue(&names, EXPIRED_YEAR, false)?, EXPIRED),
        (issue(&names, TO_YEAR, true)?, NOT_A_LEAF),
        (
            Pair {
                certificate: fs::read_to_string(SHORT_CERTIFICATE)?,
                key: fs::read_to_string(SHORT_KEY)?,
            },
            BAD_KEY,
        ),
        (
            Pair {
                certificate: whole.certificate.repeat(FIVE),
                key: whole.key.clone(),
            },
            TOO_MANY_CERTIFICATES,
        ),
        (
            Pair {
                certificate: "x".repeat(usize::try_from(MAX_CA_ROOT_BYTES)? + 1),
                key: whole.key.clone(),
            },
            "larger than 65536 bytes",
        ),
    ];
    cases.iter().try_for_each(|(bad, expected)| -> Result<(), Box<dyn Error>> {
        put_pair(&fixture.front, bad)?;
        let denied = records(&fixture, "denied");
        let outcome = reload(&engine);
        assert!(
            matches!(&outcome, ReloadOutcome::Refused { reason } if reason.contains(FRONT_PAIR_REFUSED) && reason.contains(expected)),
            "{expected}: {outcome:?}"
        );
        assert_eq!(records(&fixture, "denied"), denied + 1);
        assert_eq!(records(&fixture, "the certificate pair in front_directory is refused"), denied + 1);
        assert_eq!(published(&fixture), before);
        assert!(!format!("{outcome:?}{}", audit_text(&fixture)).contains(&marker_of(bad).unwrap_or_else(|_| "no marker".to_owned())));
        Ok(())
    })?;
    assert!(!audit_text(&fixture).contains(&marker_of(&first)?));
    Ok(())
}


#[test]
fn a_key_open_to_the_group_linked_foreign_or_not_a_file_is_refused() -> Result<(), Box<dyn Error>> {
    let fixture = fixture()?;
    let settings = settings_of(&fixture);
    let current = pair()?;
    put_pair(&fixture.front, &current)?;
    let key = fixture.front.join("front.key");
    let aside = fixture.front.join("aside.key");
    let refused_with = |text: &str| -> Result<(), Box<dyn Error>> {
        let refused = refusal(&fixture, &settings)?;
        assert!(refused.contains(FRONT_PAIR_REFUSED) && refused.contains(text), "{refused}");
        assert!(!refused.contains(&marker_of(&current)?));
        fs::remove_file(&key)?;
        put_key(&fixture.front, &current)?;
        assert!(load(&fixture, &settings).is_ok());
        Ok(())
    };
    fs::set_permissions(&key, fs::Permissions::from_mode(GROUP_READABLE))?;
    refused_with(KEY_MODE)?;
    fs::rename(&key, &aside)?;
    symlink(&aside, &key)?;
    refused_with(KEY_UNTRUSTED)?;
    fs::hard_link(&key, fixture.front.join("second.key"))?;
    refused_with(KEY_UNTRUSTED)?;
    chown(&key, Some(FOREIGN_OWNER), None)?;
    refused_with(KEY_UNTRUSTED)?;
    fs::remove_file(&key)?;
    mknodat(CWD, &key, FileType::Fifo, Mode::from_raw_mode(PRIVATE), 0)?;
    refused_with(KEY_UNTRUSTED)
}


#[test]
fn a_valid_pair_for_fewer_names_takes_the_other_names_off() -> Result<(), Box<dyn Error>> {
    let fixture = fixture()?;
    put_pair(&fixture.front, &pair()?)?;
    let engine = started(&fixture)?;
    put_pair(&fixture.front, &issue(&["b.example.test"], TO_YEAR, false)?)?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { .. }));
    let refused = load(&fixture, &settings_of(&fixture))?.refused;
    assert_eq!(
        refused.iter().map(|one| (one.index, one.reason)).collect::<Vec<_>>(),
        vec![(0, HOST_NOT_COVERED)]
    );
    assert!(!published(&fixture).contains("a.example.test"));
    Ok(())
}


#[test]
fn the_key_is_in_no_text_but_the_published_file() -> Result<(), Box<dyn Error>> {
    let fixture = fixture()?;
    let current = pair()?;
    put_pair(&fixture.front, &current)?;
    let applied = load(&fixture, &settings_of(&fixture))?;
    let marker = marker_of(&current)?;
    let engine = started(&fixture)?;
    assert!(!format!("{applied:?}{:?}{}", applied_state(&applied), applied.json).contains(&marker));
    assert!(published(&fixture).contains(&marker));
    let served: serde_json::Value = serde_json::from_str(&published(&fixture))?;
    assert_eq!(served.pointer("/apps/tls/disable_ocsp_stapling"), Some(&serde_json::Value::Bool(true)));
    assert_eq!(
        served.pointer("/apps/tls/automation"),
        Some(&serde_json::json!({"policies": [{"disable_ocsp_stapling": true}]}))
    );
    put_certificate(&fixture.front, &pair()?)?;
    let outcome = reload(&engine);
    assert!(!format!("{outcome:?}").contains(&marker));
    assert!(!audit_text(&fixture).contains(&marker));
    Ok(())
}


#[derive(Default)]
struct Gate {
    entered: AtomicUsize,
    released: AtomicUsize,
    seconds: Mutex<Vec<u64>>,
}


fn hold(gate: &Gate, stop: &Receiver<()>, interval: Duration) -> bool {
    gate.seconds.lock().unwrap_or_else(PoisonError::into_inner).push(interval.as_secs());
    let turn = gate.entered.fetch_add(1, Ordering::SeqCst);
    (0..POLL_ATTEMPTS)
        .find_map(|_| {
            let released = gate.released.load(Ordering::SeqCst) > turn;
            let stopped = !wait_for_tick(stop, POLL_STEP);
            (released || stopped).then_some(!stopped)
        })
        .unwrap_or(false)
}


fn wait_until(what: &str, condition: &dyn Fn() -> bool) -> io::Result<()> {
    (0..POLL_ATTEMPTS)
        .find_map(|_| {
            let done = condition();
            if !done {
                sleep(POLL_STEP);
            }
            done.then_some(())
        })
        .ok_or_else(|| io::Error::other(format!("hang guard: never saw {what}")))
}


/// The watch starts after the first configuration is published, so the pair is renamed again until its reload is seen.
fn put_pair_until(directory: &Path, pair: &Pair, condition: &dyn Fn() -> bool) -> io::Result<()> {
    (0..RENAME_ATTEMPTS)
        .find_map(|_| {
            let written = put_pair(directory, pair);
            let seen = written.is_ok()
                && (0..RENAME_POLLS).any(|_| {
                    sleep(POLL_STEP);
                    condition()
                });
            (written.is_err() || seen).then_some(written)
        })
        .ok_or_else(|| io::Error::other("hang guard: never saw a reload after a rename"))?
}


static THOUSAND_GATE: Gate = Gate {
    entered: AtomicUsize::new(0),
    released: AtomicUsize::new(0),
    seconds: Mutex::new(Vec::new()),
};


fn thousand_wait(stop: &Receiver<()>, interval: Duration) -> bool {
    hold(&THOUSAND_GATE, stop, interval)
}


#[test]
fn a_thousand_changes_in_one_wait_give_two_reloads_and_the_last_state() -> Result<(), Box<dyn Error>> {
    let fixture = fixture()?;
    put_pair(&fixture.front, &pair()?)?;
    let engine = started(&fixture)?;
    let before = records(&fixture, "applied");
    let pairs = [pair()?, pair()?];
    let last = pair()?;
    let (sender, rings) = sync_channel(1);
    let (stop_sender, stop) = channel::<()>();
    let gate = &THOUSAND_GATE;
    scope(|threads| -> Result<(), Box<dyn Error>> {
        let reloaded = &engine;
        let runner = threads.spawn(move || run_front_reloads(reloaded, &rings, &stop, thousand_wait));
        let driven = (|| -> io::Result<()> {
            put_key(&fixture.front, &last)?;
            sender.try_send(()).map_err(io::Error::other)?;
            wait_until("the first ring judged", &|| records(&fixture, "denied") == 1)?;
            pairs.first().iter().try_for_each(|one| put_pair(&fixture.front, one))?;
            sender.try_send(()).map_err(io::Error::other)?;
            wait_until("a wait after the second ring", &|| gate.entered.load(Ordering::SeqCst) == 1)?;
            (records(&fixture, "applied") == before + 1)
                .then_some(())
                .ok_or_else(|| io::Error::other("the wait came before the reload"))?;
            (0..CHANGES).try_for_each(|index| {
                let next = if index == LAST_CHANGE { Some(&last) } else { pairs.get(index % TWO) };
                next.iter().try_for_each(|one| put_pair(&fixture.front, one))?;
                let queued = sender.try_send(()).is_ok();
                (queued == (index == 0))
                    .then_some(())
                    .ok_or_else(|| io::Error::other("a ring was taken during the wait"))?;
                Ok::<(), io::Error>(())
            })?;
            gate.released.store(1, Ordering::SeqCst);
            wait_until("the second wait", &|| gate.entered.load(Ordering::SeqCst) == TWO)
        })();
        drop(stop_sender);
        runner.join().map_err(|_| "the reload thread panicked")?;
        Ok(driven?)
    })?;
    assert_eq!(records(&fixture, "applied"), before + TWO);
    assert!(published(&fixture).contains(&marker_of(&last)?));
    let seconds = gate.seconds.lock().unwrap_or_else(PoisonError::into_inner).clone();
    assert_eq!(seconds, vec![FRONT_WAIT_SECONDS; TWO]);
    Ok(())
}


#[test]
fn the_reload_thread_waits_after_an_unchanged_and_a_refused_reload_alike_and_ends_with_its_rings() -> Result<(), Box<dyn Error>> {
    let fixture = fixture()?;
    put_pair(&fixture.front, &pair()?)?;
    let engine = started(&fixture)?;
    let (stop_sender, stop) = channel::<()>();
    drop(stop_sender);
    let left_after = |count: usize| -> Result<usize, Box<dyn Error>> {
        let (sender, rings) = sync_channel(THREE);
        (0..count).try_for_each(|_| sender.try_send(()))?;
        drop(sender);
        run_front_reloads(&engine, &rings, &stop, wait_for_tick);
        Ok(rings.try_iter().count())
    };
    assert_eq!(left_after(THREE)?, 1);
    assert_eq!(left_after(1)?, 0);
    assert_eq!(records(&fixture, "config.reload"), 1);
    put_key(&fixture.front, &pair()?)?;
    assert_eq!(left_after(THREE)?, 1);
    assert_eq!(records(&fixture, "denied"), TWO);
    Ok(())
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


fn said_wait(_stop: &Receiver<()>, _interval: Duration) -> bool {
    tracing::info!("still followed");
    true
}


fn dying_wait(_stop: &Receiver<()>, _interval: Duration) -> bool {
    resume_unwind(Box::new(()))
}


#[test]
fn the_end_of_the_reload_thread_is_one_error_line_unless_the_service_stops() -> Result<(), Box<dyn Error>> {
    let fixture = fixture()?;
    put_pair(&fixture.front, &pair()?)?;
    let engine = started(&fixture)?;
    let end_with = |wait: TickWaitFn| -> Result<(bool, usize), Box<dyn Error>> {
        let (_stop_sender, stop) = channel::<()>();
        let (sender, rings) = sync_channel(TWO);
        (0..TWO).try_for_each(|_| sender.try_send(()))?;
        drop(sender);
        let (ended, text) = captured(|| catch_unwind(AssertUnwindSafe(|| run_front_reloads(&engine, &rings, &stop, wait))));
        let (_, after_the_waits) = text.rsplit_once("still followed").unwrap_or(("", &text));
        let lines = after_the_waits
            .lines()
            .filter(|line| line.contains("ERROR") && line.contains(NOT_FOLLOWED))
            .count();
        Ok((ended.is_ok(), lines))
    };
    assert_eq!(end_with(said_wait)?, (true, 1));
    assert_eq!(end_with(|_, _| false)?, (true, 1));
    assert_eq!(end_with(dying_wait)?, (false, 1));
    begin_stop(&engine);
    assert_eq!(end_with(|_, _| false)?, (true, 0));
    Ok(())
}


#[test]
fn a_ring_of_the_watch_is_kept_once_and_unaudited_and_the_ring_engine_shares_the_audit_of_the_service() -> Result<(), Box<dyn Error>> {
    let fixture = fixture()?;
    put_pair(&fixture.front, &pair()?)?;
    let engine = Arc::new(started(&fixture)?);
    let before = records(&fixture, "config.reload");
    let (sender, rings) = sync_channel(1);
    let ringer = ring_engine(sender, &engine)?;
    (0..THREE).for_each(|_| drop(reload_from(&ringer, ReloadTrigger::Watch)));
    assert_eq!(rings.try_iter().count(), 1);
    assert_eq!(records(&fixture, "config.reload"), before);
    drop(refuse(
        &ringer,
        &ringer.context,
        &ReloadRefusal::Load(ConfigError::WatchedFile {
            file: "front".to_owned(),
            reason: "probe".to_owned(),
        }),
    ));
    assert_eq!(records(&fixture, "config.reload"), before + 1);
    Ok(())
}


fn present(_admin: &AdminDirectory, _id: &str, _deadline: Duration) -> io::Result<u16> {
    Ok(waf::limits::STATUS_OK)
}


fn feed(receiver: Receiver<c_int>) -> impl Fn() -> io::Result<SignalFeed> {
    let slot = Mutex::new(Some(receiver));
    move || {
        slot.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
            .map(|events| SignalFeed {
                events,
                stopping: Arc::new(AtomicBool::new(false)),
                on_stop: Arc::new(OnceLock::new()),
            })
            .ok_or_else(|| io::Error::other("source used twice"))
    }
}


fn serve_driven(
    fixture: &Fixture,
    (runner, wait): (RunnerFn, TickWaitFn),
    body: &(dyn Fn(&Sender<c_int>) -> io::Result<()> + Sync),
) -> Result<(), Box<dyn Error>> {
    let (sender, receiver) = channel();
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
            let expired = finished.recv_timeout(HANG_GUARD).is_err();
            let stopped = expired && guard.send(SIGTERM).is_ok();
            tracing::debug!(stopped, "hang guard");
            expired
        });
        let served = serve_with_recheck(
            &fixture.settings_file,
            (&fixture.program, runner),
            &source,
            (present, wait),
            path_identity,
        );
        let notified = done.send(()).is_ok();
        tracing::debug!(notified, "serve returned");
        let driven = driver.join().map_err(|_| io::Error::other("driver panicked")).and_then(|result| result);
        let expired = watchdog.join().map_err(|_| io::Error::other("watchdog panicked"));
        (served, driven, expired)
    });
    served?;
    driven?;
    assert!(!expired?, "the service outlived the hang guard");
    Ok(())
}


static SERVED_GATE: Gate = Gate {
    entered: AtomicUsize::new(0),
    released: AtomicUsize::new(0),
    seconds: Mutex::new(Vec::new()),
};


fn served_wait(stop: &Receiver<()>, interval: Duration) -> bool {
    if interval.as_secs() == FRONT_WAIT_SECONDS {
        hold(&SERVED_GATE, stop, interval)
    } else {
        wait_for_tick(stop, HANG_GUARD)
    }
}


#[test]
fn a_renamed_pair_is_served_without_a_signal_and_a_routes_change_or_a_hangup_never_waits() -> Result<(), Box<dyn Error>> {
    let fixture = fixture()?;
    let pairs = [pair()?, pair()?, pair()?, pair()?, pair()?];
    let markers = pairs.iter().map(marker_of).collect::<Result<Vec<String>, _>>()?;
    let [start, first, second, third, fourth] = &pairs;
    let serves = |index: usize| markers.get(index).is_some_and(|marker| published(&fixture).contains(marker));
    let gate = &SERVED_GATE;
    put_pair(&fixture.front, start)?;
    serve_driven(&fixture, (fake, served_wait), &|sender| {
        wait_until("the first configuration", &|| serves(0))?;
        put_pair_until(&fixture.front, first, &|| gate.entered.load(Ordering::SeqCst) == 1)?;
        wait_until("the renamed pair", &|| serves(1))?;
        put_pair(&fixture.front, second)?;
        put(&routes_file(&fixture), &front_routes(&fixture, &["a.example.test"]), READABLE)?;
        wait_until("the routes change during the wait", &|| {
            serves(TWO) && !published(&fixture).contains("b.example.test")
        })?;
        put_pair(&fixture.front, third)?;
        sender.send(SIGHUP).map_err(io::Error::other)?;
        wait_until("the hangup during the wait", &|| serves(THREE))?;
        let still_held = gate.entered.load(Ordering::SeqCst) == 1;
        still_held.then_some(()).ok_or_else(|| io::Error::other("the wait ended by itself"))?;
        put_pair(&fixture.front, fourth)?;
        gate.released.store(POLL_ATTEMPTS, Ordering::SeqCst);
        wait_until("the change made during the wait", &|| serves(THREE + 1))
    })
}


fn swapping_fake(handle: &OwnedFd, path: &Path, arguments: &[String], deadline: Duration) -> io::Result<CommandStatus> {
    let root = path.parent().ok_or_else(|| io::Error::other("no parent"))?;
    let next = root.join("next");
    if next.exists() {
        ["front.key", "front.crt"]
            .iter()
            .try_for_each(|name| fs::rename(next.join(name), root.join("certs").join(name)))?;
        fs::remove_dir(&next)?;
    }
    fake(handle, path, arguments, deadline)
}


#[test]
fn a_pair_changed_between_the_first_load_and_the_watch_is_served() -> Result<(), Box<dyn Error>> {
    let fixture = fixture()?;
    let (first, second) = (pair()?, pair()?);
    put_pair(&fixture.front, &first)?;
    let next = fixture.dir.path().join("next");
    make_directory(&next)?;
    put_pair(&next, &second)?;
    let marker = marker_of(&second)?;
    serve_driven(&fixture, (swapping_fake, wait_for_tick), &|_sender| {
        wait_until("the pair changed before the watch", &|| published(&fixture).contains(&marker))
    })?;
    assert_eq!(records(&fixture, "applied"), TWO);
    Ok(())
}


fn stopped_feed() -> io::Result<SignalFeed> {
    let (sender, events) = channel();
    sender.send(SIGTERM).map_err(io::Error::other)?;
    Ok(SignalFeed {
        events,
        stopping: Arc::new(AtomicBool::new(true)),
        on_stop: Arc::new(OnceLock::new()),
    })
}


#[test]
fn an_empty_directory_stops_the_start_by_name_and_the_next_start_serves_the_pair() -> Result<(), Box<dyn Error>> {
    let fixture = fixture()?;
    let failure = serve_with_program(&fixture.settings_file, &fixture.program, fake, &stopped_feed)
        .err()
        .ok_or("started")?;
    assert!(matches!(failure, ServeError::Open(_)));
    assert!(waf::serve::error_line(&failure).contains(FRONT_PAIR_REFUSED));
    assert_eq!(records(&fixture, FRONT_PAIR_REFUSED), 1);
    let current = pair()?;
    put_pair(&fixture.front, &current)?;
    serve_with_program(&fixture.settings_file, &fixture.program, fake, &stopped_feed)?;
    assert!(published(&fixture).contains(&marker_of(&current)?));
    Ok(())
}


#[test]
fn a_front_directory_that_holds_the_routes_is_refused_at_the_start_and_audited() -> Result<(), Box<dyn Error>> {
    let fixture = fixture()?;
    let settings = ApplySettings {
        front_directory: Some(text_of(fixture.dir.path())),
        ..settings_of(&fixture)
    };
    write_settings(&fixture, &settings)?;
    assert_eq!(
        load_trusted_settings_file(&fixture.settings_file)?.front_directory,
        Some(text_of(fixture.dir.path()))
    );
    let failure = serve_with_recheck(
        &fixture.settings_file,
        (&fixture.program, fake),
        &stopped_feed,
        (id_status, wait_for_tick),
        path_identity,
    )
    .err()
    .ok_or("started")?;
    assert!(matches!(failure, ServeError::Open(_)));
    assert_eq!(records(&fixture, FRONT_HOLDS), 1);
    assert!(!fixture.dir.path().join("fake.calls").exists());
    Ok(())
}
