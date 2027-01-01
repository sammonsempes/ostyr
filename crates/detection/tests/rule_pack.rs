#![cfg(unix)]

#[path = "rule_pack_support/recorded/types.rs"]
mod recorded;
#[path = "rule_pack_support/mod.rs"]
mod support;


use agent_channel::app::reload_context;
use core_audit::log::{append, genesis_log};
use core_audit::model::NewEntry;
use core_audit::tenant::AUDIT_TENANT;
use core_config::error::ConfigError;
use core_config::reload::{current_config, reload, ReloadEngine, ReloadOutcome};
use core_config::types::{LoaderFn, SharedAuditFn};
use core_config::watch::stop_watcher;
use detection::model::{DetectionFile, RuleSource, MODULE};
use detection::run::watch_source;
use detection::settings::{
    check_fixed, check_heartbeat_setting, check_rule_pack, fixed_paths, load_detection_file, open_rules_engine, rule_source, rules_loader_with,
    PACK_PLATFORM_TEXT,
};
use recorded::Recorded;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::Duration;
use stream_correlation::pack::MAX_PACK_FILES;
use stream_correlation::pack_reload::{load_pack, pack_loader};
use stream_correlation::ruleset::RuleSet;
use support::{pack_service, put, scratch, service_text, write_pack, TestError, TestResult, EVENT, MANIFEST, MAPPING, RULES};


const POLL: Duration = Duration::from_millis(50);


const MAX_POLLS: usize = 200;


const FILES: &str = "mapping_file: /a/mapping.yaml\nrule_files:\n  - /a/rules.yaml\n";


const LONG_TITLE_CHARS: usize = 65_536;


const MAX_SHOWN_BYTES: usize = 4_096;


const WATCHERS: usize = 2;


fn file_of(source: &str, extra: &str) -> Result<DetectionFile, TestError> {
    let dir = scratch()?;
    let path = dir.path().join("detection.yaml");
    fs::write(&path, service_text(Path::new("/a"), source, extra))?;
    Ok(load_detection_file(&path)?)
}


fn recording() -> (Box<SharedAuditFn>, Recorded) {
    let recorded: Recorded = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&recorded);
    let log = genesis_log(io::sink());
    let audit: Box<SharedAuditFn> = Box::new(move |entry: NewEntry| {
        sink.lock().unwrap_or_else(PoisonError::into_inner).push(entry.clone());
        append(&log, entry)
    });
    (audit, recorded)
}


fn audited(recorded: &Recorded) -> String {
    format!("{:?}", recorded.lock().unwrap_or_else(PoisonError::into_inner))
}


fn wait_for(condition: impl Fn() -> bool) -> bool {
    (0..MAX_POLLS).any(|_| {
        let done = condition();
        if !done {
            thread::sleep(POLL);
        }
        done
    })
}


fn engine_over(base: &Path, pack: &Path) -> Result<(ReloadEngine<RuleSet>, Recorded, PathBuf), TestError> {
    let path = pack_service(base, pack, "")?;
    let file = load_detection_file(&path)?;
    let (audit, recorded) = recording();
    let engine = open_rules_engine(
        path.clone(),
        fixed_paths(&file),
        audit,
        reload_context(&path, MODULE, AUDIT_TENANT, "rules"),
    )?;
    Ok((engine, recorded, path))
}


#[test]
fn the_rule_source_is_exactly_one_of_a_pack_or_both_files_settings() -> TestResult {
    assert_eq!(rule_source(&file_of("rule_pack: /p\n", "")?)?, RuleSource::Pack(PathBuf::from("/p")));
    assert!(matches!(rule_source(&file_of(FILES, "")?)?, RuleSource::Files { .. }));
    let refused = [
        format!("rule_pack: /p\n{FILES}"),
        "rule_pack: /p\nmapping_file: \"\"\n".to_owned(),
        "rule_pack: /p\nrule_files: []\n".to_owned(),
        "mapping_file: /a/mapping.yaml\n".to_owned(),
        "rule_files:\n  - /a/rules.yaml\n".to_owned(),
        "mapping_file: /a/mapping.yaml\nrule_files: []\n".to_owned(),
        String::new(),
    ];
    refused.iter().try_for_each(|source| -> TestResult {
        let error = rule_source(&file_of(source, "")?).err().ok_or_else(|| format!("accepted: {source}"))?;
        assert!(error.to_string().contains("rule_pack"), "{error}");
        Ok(())
    })
}


#[test]
fn a_changed_rule_pack_is_a_start_only_change() -> TestResult {
    let baseline = fixed_paths(&file_of("rule_pack: /p\n", "")?);
    assert!(check_fixed(&baseline, file_of("rule_pack: /p\n", "")?).is_ok());
    let error = check_fixed(&baseline, file_of("rule_pack: /q\n", "")?).err().ok_or("accepted")?;
    assert!(error.to_string().contains("rule_pack"), "{error}");
    assert!(check_fixed(&baseline, file_of(FILES, "")?).is_err());
    Ok(())
}


#[test]
fn a_pack_inside_a_file_the_service_appends_to_is_refused_at_start() -> TestResult {
    let service = Path::new("/s/detection.yaml");
    let ok = file_of("rule_pack: /p\n", "")?;
    assert!(check_rule_pack(&ok, service, true).is_ok());
    assert!(check_rule_pack(&file_of(FILES, "")?, service, true).is_ok());
    let unsupported = check_rule_pack(&ok, service, false).err().ok_or("accepted")?;
    assert!(unsupported.to_string().contains(PACK_PLATFORM_TEXT), "{unsupported}");
    ["/a", "/s", "/a/checkpoints"].iter().try_for_each(|dir| -> TestResult {
        assert!(
            check_rule_pack(&file_of(&format!("rule_pack: {dir}\n"), "")?, service, true).is_err(),
            "{dir}"
        );
        Ok(())
    })?;
    assert!(check_rule_pack(&file_of("rule_pack: /h\n", "heartbeat_file: /h/beat\n")?, service, true).is_err());
    assert!(check_rule_pack(&file_of("rule_pack: .\n", "")?, Path::new("detection.yaml"), true).is_err());
    assert!(check_rule_pack(&ok, Path::new("/"), true).is_ok());
    assert!(check_rule_pack(&ok, Path::new(""), true).is_err());
    Ok(())
}


#[test]
fn a_heartbeat_file_under_the_pack_is_refused() -> TestResult {
    let service = Path::new("/s/detection.yaml");
    let inside = file_of("rule_pack: /p\n", "heartbeat_file: /p/sub/beat\n")?;
    let error = check_heartbeat_setting(&inside, service).err().ok_or("accepted")?;
    assert!(error.to_string().contains("rule_pack"), "{error}");
    assert!(check_heartbeat_setting(&file_of("rule_pack: /p\n", "heartbeat_file: /h/beat\n")?, service).is_ok());
    Ok(())
}


#[test]
fn a_pack_loads_through_the_gate_and_a_failing_corpus_keeps_the_old_rules() -> TestResult {
    let base = scratch()?;
    let pack = base.path().join("pack");
    write_pack(&pack)?;
    let (engine, recorded, _path) = engine_over(base.path(), &pack)?;
    let expected = load_pack(&pack)?;
    let loaded = current_config(&engine);
    assert_eq!(loaded.evidence, expected.evidence);
    assert_eq!(loaded.correlations.len(), expected.correlations.len());
    assert!(!loaded.correlations.is_empty());
    put(&pack, "pack.yaml", &MANIFEST.replace("count: 1", "count: 2"))?;
    let outcome = reload(&engine);
    assert!(
        matches!(&outcome, ReloadOutcome::Refused { reason } if reason.contains("case whoami")),
        "{outcome:?}"
    );
    assert_eq!(current_config(&engine).evidence, expected.evidence);
    assert!(audited(&recorded).contains("case whoami"));
    put(&pack, "pack.yaml", MANIFEST)?;
    let reverted = reload(&engine);
    assert!(!matches!(reverted, ReloadOutcome::Refused { .. }), "{reverted:?}");
    Ok(())
}


#[test]
fn a_corpus_expecting_a_rule_that_is_not_loaded_names_the_case_only() -> TestResult {
    let base = scratch()?;
    let pack = base.path().join("pack");
    write_pack(&pack)?;
    let (engine, recorded, _path) = engine_over(base.path(), &pack)?;
    put(&pack, "pack.yaml", &MANIFEST.replace("rule: whoami-seen", "rule: absent-rule"))?;
    let outcome = reload(&engine);
    assert!(matches!(outcome, ReloadOutcome::Refused { .. }), "{outcome:?}");
    assert!(audited(&recorded).contains("whoami"));
    Ok(())
}


#[test]
fn a_rule_title_with_escapes_and_64_kb_never_reaches_the_refusal() -> TestResult {
    let base = scratch()?;
    let pack = base.path().join("pack");
    write_pack(&pack)?;
    let (engine, recorded, _path) = engine_over(base.path(), &pack)?;
    let long = "T".repeat(LONG_TITLE_CHARS);
    put(
        &pack,
        "rules.yml",
        &RULES.replace("title: Whoami seen", &format!("title: \"\\e[31m{long}\"")),
    )?;
    let outcome = reload(&engine);
    let shown = format!("{outcome:?} {}", audited(&recorded));
    assert!(matches!(outcome, ReloadOutcome::Refused { .. }), "{}", shown.len());
    assert!(
        !shown.contains("TTTT") && !shown.contains("\\u{1b}") && !shown.contains('\u{1b}'),
        "{}",
        shown.len()
    );
    assert!(shown.len() < MAX_SHOWN_BYTES, "{}", shown.len());
    Ok(())
}


#[test]
fn a_link_or_a_fifo_in_place_of_a_pack_file_is_refused_and_the_old_rules_stay() -> TestResult {
    let base = scratch()?;
    let pack = base.path().join("pack");
    write_pack(&pack)?;
    let (engine, _recorded, _path) = engine_over(base.path(), &pack)?;
    let before = current_config(&engine).evidence.clone();
    fs::remove_file(pack.join("whoami.jsonl"))?;
    std::os::unix::fs::symlink("/etc/shadow", pack.join("whoami.jsonl"))?;
    assert!(matches!(reload(&engine), ReloadOutcome::Refused { .. }));
    fs::remove_file(pack.join("whoami.jsonl"))?;
    let status = std::process::Command::new("mkfifo").arg(pack.join("whoami.jsonl")).status()?;
    assert!(status.success());
    assert!(matches!(reload(&engine), ReloadOutcome::Refused { .. }));
    assert_eq!(current_config(&engine).evidence, before);
    Ok(())
}


#[test]
fn a_pack_over_the_file_cap_is_refused_whole_under_the_service_and_the_old_rules_stay() -> TestResult {
    let base = scratch()?;
    let pack = base.path().join("pack");
    write_pack(&pack)?;
    let (engine, _recorded, _path) = engine_over(base.path(), &pack)?;
    let before = current_config(&engine).evidence.clone();
    let names: String = (0..=MAX_PACK_FILES).map(|number| format!("  - r{number}.yml\n")).collect();
    put(&pack, "pack.yaml", &format!("mapping: ecs.yaml\nrules:\n{names}corpus: []\n"))?;
    let outcome = reload(&engine);
    assert!(matches!(outcome, ReloadOutcome::Refused { .. }), "{outcome:?}");
    assert_eq!(current_config(&engine).evidence, before);
    Ok(())
}


#[test]
fn a_service_file_naming_two_sources_or_none_is_refused_on_reload() -> TestResult {
    let base = scratch()?;
    let pack = base.path().join("pack");
    write_pack(&pack)?;
    let (engine, _recorded, path) = engine_over(base.path(), &pack)?;
    fs::write(
        &path,
        service_text(base.path(), &format!("rule_pack: {}\nrule_files: []\n", pack.display()), ""),
    )?;
    let outcome = reload(&engine);
    assert!(
        matches!(&outcome, ReloadOutcome::Refused { reason } if reason.contains("rule_pack")),
        "{outcome:?}"
    );
    fs::write(&path, service_text(base.path(), "", ""))?;
    assert!(matches!(reload(&engine), ReloadOutcome::Refused { .. }));
    fs::write(
        &path,
        service_text(base.path(), &format!("rule_pack: {}/other\n", base.path().display()), ""),
    )?;
    assert!(matches!(reload(&engine), ReloadOutcome::Refused { .. }));
    Ok(())
}


fn counting_factory(dir: PathBuf) -> Box<LoaderFn<RuleSet>> {
    let marker = dir.join("built.log");
    let written = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&marker)
        .and_then(|mut file| writeln!(file, "built"));
    match written {
        Ok(()) => pack_loader(dir),
        Err(error) => {
            let kind = error.kind();
            Box::new(move || {
                Err(ConfigError::Io {
                    file: "built.log".to_owned(),
                    source: io::Error::from(kind),
                })
            })
        }
    }
}


#[test]
fn the_pack_loader_is_built_once_per_loader_and_not_per_reload() -> TestResult {
    let base = scratch()?;
    let pack = base.path().join("pack");
    write_pack(&pack)?;
    let path = pack_service(base.path(), &pack, "")?;
    let file = load_detection_file(&path)?;
    let loader = rules_loader_with(path, fixed_paths(&file), counting_factory);
    loader()?;
    loader()?;
    loader()?;
    assert_eq!(fs::read_to_string(pack.join("built.log"))?.lines().count(), 1);
    Ok(())
}


#[test]
fn the_pack_directory_is_watched_so_a_corpus_edit_reloads() -> TestResult {
    let base = scratch()?;
    let pack = base.path().join("pack");
    write_pack(&pack)?;
    let (engine, recorded, path) = engine_over(base.path(), &pack)?;
    let shared = Arc::new(engine);
    let guards = watch_source(&shared, (&RuleSource::Pack(pack.clone()), &path, None), true)?;
    assert_eq!(guards.len(), WATCHERS);
    put(&pack, "whoami.jsonl", &format!("{EVENT}\n{}\n", EVENT.replace("\"e1\"", "\"e2\"")))?;
    let seen = wait_for(|| audited(&recorded).contains("count mismatch"));
    guards.into_iter().for_each(stop_watcher);
    assert!(seen, "the corpus edit never reloaded: {}", audited(&recorded));
    Ok(())
}


#[test]
fn the_files_source_is_watched_as_before() -> TestResult {
    let base = scratch()?;
    let pack = base.path().join("pack");
    write_pack(&pack)?;
    let (engine, _recorded, path) = engine_over(base.path(), &pack)?;
    let shared = Arc::new(engine);
    put(base.path(), "m.yaml", MAPPING)?;
    put(base.path(), "r.yaml", RULES)?;
    let source = RuleSource::Files {
        mapping_file: base.path().join("m.yaml"),
        rule_files: vec![base.path().join("r.yaml")],
    };
    let with_rules = watch_source(&shared, (&source, &path, None), true)?;
    let without = watch_source(&shared, (&source, &path, None), false)?;
    assert_eq!((with_rules.len(), without.len()), (1, 1));
    with_rules.into_iter().chain(without).for_each(stop_watcher);
    Ok(())
}
