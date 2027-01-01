use crate::support::{append, captured_logs_at, lines, poll_with, scoped_logging, setup, LEN_TWO, LINE_LIMIT};
use crate::types::TestResult;
use agent_linux::fim::{fim_line, look_at_host, plan_from_bytes, HOST_CHANGE_TOLERANCE_NANOS, MAX_WEAK_FIM_PER_PASS};
use agent_linux::model::{FimPlan, FimRecord, HostLook, SourceSettings};
use agent_linux::types::HostLookFn;
use serde_json::{json, Value};
use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{self, Write};
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tempfile::{tempdir, TempDir};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;


const HOMELAB_LINES: &str = include_str!("../fixtures/fim/homelab.jsonl");


/// The place in the fixture of a write to `/etc/passwd` by root in a container.
const CONTAINER_LINE: usize = 6;


const SHORT_CONTAINER: &str = "7a4964dee1f0";


const NANOS: i128 = 1_000_000_000;


const HOUR: i128 = 3_600 * NANOS;


const TEN_YEARS_SECONDS: u64 = 315_360_000;


const NOON: i128 = 1_766_577_600 * NANOS;


const USER: u32 = 1_000;


const NUMBER: u32 = 1_766_577_600;


const RETRIES: usize = 10_000;


/// Escaped, more than the cap of a field.
const LONG_NAME_CHARS: usize = 2_000;


const FIRST_MODE: u32 = 0o600;


const OWN: &str = "fim_container";


const HOSTS: &str = "fim_container_host";


struct Rig {
    dir: TempDir,
    plan: FimPlan,
}


/// A folder with a watched file `etc/passwd` and a watched folder `etc/units/`.
fn rig() -> Result<Rig, Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let root = dir.path().display();
    let table = format!(
        "version: 1\nroles:\n  - name: lab\n    watched:\n      - {{ path: {root}/etc/passwd, kind: file }}\n      - {{ path: {root}/etc/units/, kind: prefix }}\n    honeytokens: []\n"
    );
    fs::create_dir_all(dir.path().join("etc/units"))?;
    fs::write(dir.path().join("etc/passwd"), "root\n")?;
    let plan = plan_from_bytes("lab", table.as_bytes(), b"")?;
    Ok(Rig { dir, plan })
}


fn passwd(made: &Rig) -> PathBuf {
    made.dir.path().join("etc/passwd")
}


/// The real line of a container, about another path, with the change made to its top level.
fn line_about(path: &Path, change: impl Fn(&mut Value)) -> Result<String, Box<dyn std::error::Error>> {
    let mut value: Value = serde_json::from_str(HOMELAB_LINES.lines().nth(CONTAINER_LINE).ok_or("no line")?)?;
    *value.pointer_mut("/process_kprobe/policy_name").ok_or("no policy")? = json!("ostyr-fim-lab");
    *value.pointer_mut("/process_kprobe/args/0/file_arg/path").ok_or("no path")? = json!(path);
    change(&mut value);
    Ok(value.to_string())
}


fn at(nanos: i128) -> Result<Value, Box<dyn std::error::Error>> {
    Ok(json!(OffsetDateTime::from_unix_timestamp_nanos(nanos)?.format(&Rfc3339)?))
}


fn line_at(path: &Path, nanos: i128) -> Result<String, Box<dyn std::error::Error>> {
    let stamp = at(nanos)?;
    line_about(path, |value| set(value, "", "time", stamp.clone()))
}


fn set(value: &mut Value, object: &str, member: &str, found: Value) {
    if let Some(fields) = value.pointer_mut(object).and_then(Value::as_object_mut) {
        fields.insert(member.to_owned(), found);
    }
}


fn judged(line: &str, plan: &FimPlan, look: HostLookFn) -> Result<FimRecord, Box<dyn std::error::Error>> {
    Ok(fim_line(line.as_bytes(), LINE_LIMIT as u64, plan, None, look).ok_or("not classified")?)
}


fn word_at(path: &Path, nanos: i128, plan: &FimPlan, look: HostLookFn) -> Result<&'static str, Box<dyn std::error::Error>> {
    Ok(judged(&line_at(path, nanos)?, plan, look)?.action)
}


fn changed(path: &Path) -> io::Result<i128> {
    let found = fs::symlink_metadata(path)?;
    Ok(i128::from(found.ctime()) * NANOS + i128::from(found.ctime_nsec()))
}


fn text_at<'a>(record: &'a Value, pointer: &str) -> Option<&'a str> {
    record.pointer(pointer).and_then(Value::as_str)
}


/// The file changed at noon, its folder an hour later.
fn file_older_than_its_folder(path: &Path) -> io::Result<HostLook> {
    let later = if path.ends_with("passwd") { 0 } else { HOUR };
    Ok(HostLook {
        changed: NOON + later,
        now: NOON + HOUR,
    })
}


fn at_noon(_path: &Path) -> io::Result<HostLook> {
    Ok(HostLook { changed: NOON, now: NOON })
}


fn clock_one_second_behind(_path: &Path) -> io::Result<HostLook> {
    Ok(HostLook {
        changed: NOON,
        now: NOON - NANOS,
    })
}


fn clock_more_than_one_second_behind(_path: &Path) -> io::Result<HostLook> {
    Ok(HostLook {
        changed: NOON,
        now: NOON - NANOS - 1,
    })
}


fn only_the_root_answers(path: &Path) -> io::Result<HostLook> {
    if path == Path::new("/") {
        at_noon(path)
    } else {
        Err(io::ErrorKind::NotFound.into())
    }
}


/// Changed at noon, and one line in `looks` beside the watched folder for each question.
fn noted(path: &Path) -> io::Result<HostLook> {
    let root = path
        .ancestors()
        .find(|folder| folder.join("etc/units").is_dir())
        .ok_or(io::ErrorKind::NotFound)?;
    let mut looks = OpenOptions::new().append(true).create(true).open(root.join("looks"))?;
    writeln!(looks, "{}", path.display())?;
    at_noon(path)
}


fn looks(made: &Rig) -> usize {
    fs::read_to_string(made.dir.path().join("looks")).map_or(0, |text| text.lines().count())
}


#[test]
fn a_container_whose_event_is_no_later_than_the_change_of_the_hosts_file_changed_it() -> TestResult {
    assert_eq!(HOST_CHANGE_TOLERANCE_NANOS, NANOS);
    let made = rig()?;
    let file = passwd(&made);
    let when = changed(&file)?;
    let cases = [
        (when, HOSTS),
        (when + NANOS, HOSTS),
        (when + NANOS + 1, OWN),
        (when - HOUR, HOSTS),
        (when + HOUR, OWN),
    ];
    cases.iter().try_for_each(|(nanos, word)| -> TestResult {
        let kept = judged(&line_at(&file, *nanos)?, &made.plan, look_at_host)?;
        assert_eq!((kept.action, kept.unreadable), (*word, false), "{}", nanos - when);
        let record: Value = serde_json::from_str(&kept.line)?;
        assert_eq!(text_at(&record, "/event/action"), Some(*word));
        assert_eq!(text_at(&record, "/file/path"), file.to_str());
        assert_eq!(text_at(&record, "/container/id"), Some(SHORT_CONTAINER));
        Ok(())
    })
}


#[test]
fn a_modification_time_set_back_hides_nothing() -> TestResult {
    let made = rig()?;
    let file = passwd(&made);
    let long_ago = SystemTime::now() - Duration::from_secs(TEN_YEARS_SECONDS);
    File::options().write(true).open(&file)?.set_modified(long_ago)?;
    assert!(fs::metadata(&file)?.modified()? <= long_ago);
    assert_eq!(word_at(&file, changed(&file)?, &made.plan, look_at_host)?, HOSTS);
    Ok(())
}


#[test]
fn a_file_that_is_gone_is_judged_on_the_nearest_folder_that_is_there() -> TestResult {
    let made = rig()?;
    let file = passwd(&made);
    fs::remove_file(&file)?;
    let folder = changed(&made.dir.path().join("etc"))?;
    assert_eq!(word_at(&file, folder, &made.plan, look_at_host)?, HOSTS);
    assert_eq!(word_at(&file, folder + NANOS + 1, &made.plan, look_at_host)?, OWN);
    let deep = made.dir.path().join("etc/units/a/b/x.conf");
    fs::create_dir_all(deep.parent().ok_or("no parent")?)?;
    fs::write(&deep, "x")?;
    fs::remove_dir_all(made.dir.path().join("etc/units/a"))?;
    let units = changed(&made.dir.path().join("etc/units"))?;
    assert_eq!(word_at(&deep, units, &made.plan, look_at_host)?, HOSTS);
    assert_eq!(word_at(&deep, units + NANOS + 1, &made.plan, look_at_host)?, OWN);
    Ok(())
}


#[test]
fn the_folder_is_not_asked_while_the_file_is_there() -> TestResult {
    let made = rig()?;
    let after = NOON + NANOS + 1;
    assert_eq!(word_at(&passwd(&made), after, &made.plan, file_older_than_its_folder)?, OWN);
    assert_eq!(
        word_at(&made.dir.path().join("etc/units/x"), after, &made.plan, file_older_than_its_folder)?,
        HOSTS
    );
    Ok(())
}


#[test]
fn nothing_to_look_at_is_not_the_hosts_and_the_root_directory_is_never_asked() -> TestResult {
    let made = rig()?;
    assert_eq!(word_at(&passwd(&made), NOON, &made.plan, at_noon)?, HOSTS);
    assert_eq!(word_at(&passwd(&made), NOON, &made.plan, only_the_root_answers)?, OWN);
    assert_eq!(word_at(&passwd(&made), NOON, &made.plan, crate::support::nothing_there)?, OWN);
    Ok(())
}


#[test]
fn a_name_that_was_escaped_or_cut_is_judged_on_its_folder() -> TestResult {
    let made = rig()?;
    let units = made.dir.path().join("etc/units");
    let folder = changed(&units)?;
    ["a\u{1b}[31m\u{e9}".to_owned(), "\u{1b}".repeat(LONG_NAME_CHARS)]
        .iter()
        .try_for_each(|name| -> TestResult {
            let path = units.join(name);
            assert_eq!(word_at(&path, folder, &made.plan, look_at_host)?, HOSTS);
            assert_eq!(word_at(&path, folder + NANOS + 1, &made.plan, look_at_host)?, OWN);
            Ok(())
        })
}


#[test]
fn a_link_is_judged_and_not_the_file_it_points_to() -> TestResult {
    let made = rig()?;
    let (file, target) = (passwd(&made), made.dir.path().join("target"));
    fs::remove_file(&file)?;
    fs::write(&target, "x")?;
    symlink(&target, &file)?;
    let link = changed(&file)?;
    let later = (0..RETRIES).find_map(|_| {
        std::thread::sleep(Duration::from_millis(1));
        fs::set_permissions(&target, Permissions::from_mode(FIRST_MODE))
            .and_then(|()| changed(&target))
            .ok()
            .filter(|found| *found > link)
    });
    assert!(later.is_some());
    assert_eq!(word_at(&file, link + NANOS + 1, &made.plan, look_at_host)?, OWN);
    assert_eq!(word_at(&file, link, &made.plan, look_at_host)?, HOSTS);
    Ok(())
}


#[test]
fn a_change_dated_in_the_future_is_not_the_hosts() -> TestResult {
    let made = rig()?;
    let file = passwd(&made);
    let an_hour_ahead: HostLookFn = |path| {
        look_at_host(path).map(|found| HostLook {
            now: found.changed - HOUR,
            ..found
        })
    };
    assert_eq!(word_at(&file, changed(&file)?, &made.plan, an_hour_ahead)?, OWN);
    assert_eq!(word_at(&file, NOON, &made.plan, clock_one_second_behind)?, HOSTS);
    assert_eq!(word_at(&file, NOON, &made.plan, clock_more_than_one_second_behind)?, OWN);
    Ok(())
}


#[test]
fn the_production_look_gives_the_clock_after_the_change() -> TestResult {
    let made = rig()?;
    let file = passwd(&made);
    let before = OffsetDateTime::now_utc().unix_timestamp_nanos();
    let found = look_at_host(&file)?;
    let after = OffsetDateTime::now_utc().unix_timestamp_nanos();
    assert_eq!(found.changed, changed(&file)?);
    assert!(found.now >= before && found.now <= after);
    assert!(look_at_host(&made.dir.path().join("none")).is_err());
    Ok(())
}


/// One look for the line of a container's root about a declared path; none for any other event.
#[test]
fn only_the_event_of_a_containers_root_about_a_declared_path_costs_a_look() -> TestResult {
    let made = rig()?;
    let file = passwd(&made);
    let noon = at(NOON)?;
    let changed_line = |path: &Path, change: &dyn Fn(&mut Value)| {
        line_about(path, |value| {
            set(value, "", "time", noon.clone());
            change(value);
        })
    };
    let process = "/process_kprobe/process";
    let through_a_mount = json!([{"path_arg": {"path": file}}, {"path_arg": {"path": "/h/etc"}}]);
    let cases = [
        (changed_line(&file, &|_| ())?, HOSTS, 1),
        (changed_line(&file, &|value| set(value, process, "uid", Value::Null))?, HOSTS, 1),
        (changed_line(&file, &|value| set(value, process, "uid", json!(USER)))?, OWN, 0),
        (changed_line(&file, &|value| set(value, process, "docker", Value::Null))?, "fim_change", 0),
        (changed_line(&made.dir.path().join("etc/other"), &|_| ())?, OWN, 0),
        (
            changed_line(&file, &|value| {
                set(value, "/process_kprobe", "policy_name", json!("ostyr-fimpf-lab"));
                set(value, "/process_kprobe", "function_name", json!("security_path_unlink"));
                set(value, "/process_kprobe", "args", through_a_mount.clone());
            })?,
            HOSTS,
            0,
        ),
    ];
    cases
        .iter()
        .try_fold(0, |before, (line, word, wanted)| -> Result<usize, Box<dyn std::error::Error>> {
            let kept = judged(line, &made.plan, noted)?;
            let after = looks(&made);
            assert_eq!((kept.action, after - before), (*word, *wanted), "{line}");
            Ok(after)
        })?;
    Ok(())
}


#[test]
fn a_line_without_a_time_to_compare_is_the_containers_and_is_counted() -> TestResult {
    let made = rig()?;
    let file = passwd(&made);
    let cases = [
        (None, true),
        (Some(Value::Null), true),
        (Some(json!("x")), true),
        (Some(json!("")), true),
        (Some(json!(NUMBER)), true),
        (Some(json!({"seconds": NUMBER})), true),
        (Some(json!("9999-12-31T23:00:00-02:00")), false),
    ];
    cases.iter().try_for_each(|(found, unreadable)| -> TestResult {
        let line = line_about(&file, |value| {
            if let Some(fields) = value.as_object_mut() {
                fields.remove("time");
            }
            found.iter().for_each(|stamp| set(value, "", "time", stamp.clone()));
        })?;
        let kept = judged(&line, &made.plan, look_at_host)?;
        assert_eq!((kept.action, kept.unreadable), (OWN, *unreadable), "{found:?}");
        let record: Value = serde_json::from_str(&kept.line)?;
        assert_eq!(
            (text_at(&record, "/user/id"), text_at(&record, "/container/id")),
            (Some("0"), Some(SHORT_CONTAINER))
        );
        Ok(())
    })?;
    let of_a_user = line_about(&file, |value| {
        set(value, "", "time", json!("x"));
        set(value, "/process_kprobe/process", "uid", json!(USER));
    })?;
    assert!(!judged(&of_a_user, &made.plan, look_at_host)?.unreadable);
    Ok(())
}


#[test]
fn the_log_of_an_unreadable_time_or_of_a_failed_look_holds_nothing_of_the_line() -> TestResult {
    let made = rig()?;
    let gone = made.dir.path().join("etc/units/MARKER");
    let unread = line_about(&gone, |value| set(value, "", "time", json!("MARKER")))?;
    let failed = line_at(&gone, NOON)?;
    let logged = captured_logs_at(tracing::Level::DEBUG, || {
        [&unread, &failed].iter().for_each(|line| {
            assert!(judged(line, &made.plan, look_at_host).is_ok());
        });
    })?;
    assert!(logged.contains("export line without a readable time"), "{logged}");
    assert!(logged.contains("no look at the path of a container on this host"), "{logged}");
    assert!(!logged.contains("MARKER"), "{logged}");
    Ok(())
}


/// Through `poll` with the look of production: the words that decide the share and the words in the text are the same ones.
#[test]
fn the_change_of_the_host_behind_a_containers_own_changes_is_written() -> TestResult {
    let _log = scoped_logging();
    let made = rig()?;
    let mut agent = setup()?;
    agent.paths.look = look_at_host;
    let file = passwd(&made);
    let when = changed(&file)?;
    let own = format!("{}\n", line_at(&file, when + HOUR)?);
    let own_lines = MAX_WEAK_FIM_PER_PASS as usize + 1;
    append(&agent.paths.export, &format!("{}{}\n", own.repeat(own_lines), line_at(&file, when)?))?;
    let settings = SourceSettings {
        fim: Some(Arc::new(made.plan.clone())),
        ..SourceSettings::default()
    };
    let report = poll_with(&mut agent, &settings, LINE_LIMIT)?;
    assert_eq!((report.fim_cut, report.unreadable), (1, 0));
    let spooled = lines(&agent.paths.spool)?;
    let count = |word: &str| spooled.iter().filter(|line| line.contains(&format!("\"action\":\"{word}\""))).count();
    assert_eq!((count(OWN), count(HOSTS)), (own_lines - 1, 1));
    Ok(())
}


#[test]
fn a_poll_tells_that_a_line_gave_no_time() -> TestResult {
    let _log = scoped_logging();
    let made = rig()?;
    let mut agent = setup()?;
    let line = line_about(&passwd(&made), |value| set(value, "", "time", json!(NUMBER)))?;
    append(&agent.paths.export, &format!("{line}\n"))?;
    let settings = SourceSettings {
        fim: Some(Arc::new(made.plan.clone())),
        ..SourceSettings::default()
    };
    let report = poll_with(&mut agent, &settings, LINE_LIMIT)?;
    assert_eq!((report.fim, report.unreadable), (1, 1));
    let spooled = lines(&agent.paths.spool)?;
    assert_eq!(spooled.len(), LEN_TWO);
    assert!(spooled.iter().any(|text| text.contains("\"action\":\"fim_line_unreadable\"")));
    Ok(())
}
