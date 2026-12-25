use crate::error::DetectionError;
use crate::events_lost::EVENTS_LOST_RULE;
use crate::model::{DetectionFile, FixedPaths, RetroConfig, RuleSource, SinkKind, MAX_TENANTS};
use crate::retro::validate_retro;
use crate::retro_round::MAX_RETRO_RULES;
use crate::retro_rules::{is_retro_tagged, select_retro_rules, LOSS_ID_PREFIX, RETRO_ID_PREFIX};
use crate::types::PackLoaderFn;
use core_config::error::ConfigError;
use core_config::heartbeat::check_heartbeat_path;
use core_config::load::load_file;
use core_config::parse::{position_of, read_file};
use core_config::reload::Subscriber;
use core_config::reload::{current_config, open_engine, ReloadContext, ReloadEngine};
use core_config::types::{BoxError, ConfigState, LoaderFn, SharedAuditFn};
use core_pg::scope::tenant_scope;
use core_pg::settings::{settings_state as pg_state, PgSettings};
use sha2::{Digest, Sha256};
use siem_ingest::error::{IngestError, SettingsError};
use siem_ingest::nats_settings::DEFAULT_NATS_CONSUMER;
use siem_ingest::settings::{settings_state, validate_settings, IngestSettings, SECTION};
use sigma_sql::error::SigmaError;
use sigma_sql::mapping::parse_mapping;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
#[cfg(unix)]
use stream_correlation::exceptions::read_exceptions;
use stream_correlation::exceptions::Exceptions;
use stream_correlation::pack::{validate_manifest, PackError, MANIFEST_NAME, MAX_PACK_FILE_BYTES, MAX_PACK_YAML_BYTES};
use stream_correlation::pack_files::{open_pack_dir, read_pack_file};
use stream_correlation::pack_reload::{pack_loader, pack_refusal, parse_manifest};
use stream_correlation::reload::{load_rules, rules_state};
use stream_correlation::ruleset::RuleSet;


const HALF: u64 = 2;


/// The path of an unset `mapping_file` or `rule_pack`: never opened, since `rule_source` decides which of them is read.
pub const NO_PATH: &str = "";


/// The text of stream-correlation's `PackError::Platform`, which only exists off Unix.
pub const PACK_PLATFORM_TEXT: &str = "rule packs need a Unix host";


pub fn load_detection_file(path: &Path) -> Result<DetectionFile, DetectionError> {
    Ok(load_file::<DetectionFile>(path)?)
}


pub fn fixed_paths(file: &DetectionFile) -> FixedPaths {
    FixedPaths {
        audit_file: file.audit_file.clone(),
        checkpoint_dir: file.checkpoint_dir.clone(),
        alerts_file: file.alerts_file.clone(),
        sink: file.sink,
        retro_tenants: file.retro.as_ref().map(|section| section.tenants.clone()),
        heartbeat_file: file.heartbeat_file.clone(),
        rule_pack: file.rule_pack.clone(),
    }
}


pub fn rule_source_refusal(reason: &str) -> ConfigError {
    ConfigError::WatchedFile {
        file: "rule_pack, mapping_file, rule_files".to_owned(),
        reason: reason.to_owned(),
    }
}


/// Exactly one source: `rule_pack`, or `mapping_file` with a non-empty `rule_files`; both, neither or half is refused, never a precedence rule.
pub fn rule_source(file: &DetectionFile) -> Result<RuleSource, ConfigError> {
    match (&file.rule_pack, &file.mapping_file, &file.rule_files) {
        (Some(pack), None, None) => Ok(RuleSource::Pack(pack.clone())),
        (None, Some(mapping_file), Some(rule_files)) if !rule_files.is_empty() => Ok(RuleSource::Files {
            mapping_file: mapping_file.clone(),
            rule_files: rule_files.clone(),
        }),
        (Some(_), _, _) => Err(rule_source_refusal("`rule_pack` excludes `mapping_file` and `rule_files`")),
        (None, _, _) => Err(rule_source_refusal("set `rule_pack`, or `mapping_file` with a non-empty `rule_files`")),
    }
}


/// The pack directory must be a Unix host's, and no file the service appends to may sit in it (each append would reload the pack) nor be its checkpoint directory.
pub fn check_rule_pack(file: &DetectionFile, service: &Path, pack_supported: bool) -> Result<(), ConfigError> {
    match rule_source(file)? {
        RuleSource::Files { .. } => Ok(()),
        RuleSource::Pack(_) if !pack_supported => Err(rule_source_refusal(PACK_PLATFORM_TEXT)),
        RuleSource::Pack(dir) => {
            let pack = absolute_of(&dir)?;
            let checkpoint = absolute_of(&file.checkpoint_dir)?;
            let parents = [file.audit_file.as_path(), file.alerts_file.as_path(), service]
                .into_iter()
                .chain(file.heartbeat_file.as_deref())
                .map(parent_dir)
                .collect::<Result<Vec<PathBuf>, ConfigError>>()?;
            if pack == checkpoint || parents.contains(&pack) {
                Err(rule_source_refusal(
                    "`rule_pack` must not hold the audit, alerts, heartbeat or service file, nor be the checkpoint directory",
                ))
            } else {
                Ok(())
            }
        }
    }
}


/// The path made absolute against the working directory, `.` components removed; an empty path is refused.
pub fn absolute_of(path: &Path) -> Result<PathBuf, ConfigError> {
    std::path::absolute(path).map_err(|source| ConfigError::Io {
        file: "rule_pack".to_owned(),
        source,
    })
}


/// The absolute directory of a file path (the root itself for the root).
pub fn parent_dir(path: &Path) -> Result<PathBuf, ConfigError> {
    absolute_of(path).map(|full| full.parent().map_or_else(|| full.clone(), Path::to_path_buf))
}


/// The baseline is what the service read at start; a file that changes a start-only setting is refused (so audited), never silently ignored.
pub fn check_fixed(baseline: &FixedPaths, file: DetectionFile) -> Result<DetectionFile, ConfigError> {
    if fixed_paths(&file) == *baseline {
        Ok(file)
    } else {
        Err(ConfigError::WatchedFile {
            file: "audit_file, checkpoint_dir, alerts_file, sink, retro.tenants, heartbeat_file, rule_pack".to_owned(),
            reason: "read at start only, restart the service to change it".to_owned(),
        })
    }
}


pub fn load_checked(path: &Path, baseline: &FixedPaths) -> Result<DetectionFile, ConfigError> {
    check_fixed(baseline, load_file::<DetectionFile>(path)?)
}


pub fn retro_refusal(reason: &str) -> ConfigError {
    ConfigError::WatchedFile {
        file: "retro".to_owned(),
        reason: reason.to_owned(),
    }
}


/// Retro needs the postgres sink and a tenant list that core-pg accepts (at most `MAX_TENANTS`, no repeat); the reader settings pass their own check.
pub fn check_retro(file: &DetectionFile) -> Result<(), ConfigError> {
    match &file.retro {
        None => Ok(()),
        Some(_) if file.sink != SinkKind::Postgres => Err(retro_refusal("the retro run needs `sink: postgres`")),
        Some(section) if section.tenants.is_empty() || section.tenants.len() > MAX_TENANTS => {
            Err(retro_refusal("`tenants` must hold between one and the maximum number of tenants"))
        }
        Some(section) if section.tenants.iter().collect::<BTreeSet<_>>().len() != section.tenants.len() => {
            Err(retro_refusal("`tenants` holds a tenant twice"))
        }
        Some(section) if section.tenants.iter().any(|tenant| tenant_scope(tenant).is_err()) => {
            Err(retro_refusal("`tenants` holds a tenant that core-pg refuses"))
        }
        Some(section) => validate_retro(&section.reader).map_err(|error| retro_refusal(&error.to_string())),
    }
}


/// Fixed text for a mapping that does not parse: the kind, the line and the column, never a key, a value or the parser's own message.
pub fn mapping_refusal(error: &SigmaError) -> String {
    match error {
        SigmaError::Yaml(yaml) => {
            let (line, column) = position_of(yaml.location());
            format!("the mapping file is not usable: invalid YAML or schema at line {line}, column {column}")
        }
        _ => "the mapping file is not usable: a column name is not a plain identifier".to_string(),
    }
}


/// The reader of the retro section and the mapping text read from its file, parsed here: a file without the section or a mapping that does not parse is refused.
pub fn retro_config_of(file: DetectionFile, mapping_text: &str, mapping_name: Option<String>) -> Result<RetroConfig, ConfigError> {
    let mapping_file = file.mapping_file.unwrap_or_else(|| PathBuf::from(NO_PATH));
    let mapping = parse_mapping(mapping_text).map_err(|error| retro_refusal(&mapping_refusal(&error)))?;
    let mapping_digest = format!("{:x}", Sha256::digest(mapping_text.as_bytes()));
    file.retro
        .map(|section| RetroConfig {
            reader: section.reader,
            mapping_file,
            mapping_name,
            mapping: Arc::new(mapping),
            mapping_digest,
        })
        .ok_or_else(|| retro_refusal("the retro run needs a `retro` section"))
}


/// The service file, the retro checks, then the mapping file read once and parsed.
pub fn retro_loader(path: PathBuf, baseline: FixedPaths) -> Box<LoaderFn<RetroConfig>> {
    Box::new(move || {
        let file = load_checked(&path, &baseline)?;
        check_retro(&file)?;
        let (mapping_text, mapping_name) = match rule_source(&file)? {
            RuleSource::Files { mapping_file, .. } => (read_file(&mapping_file)?, None),
            RuleSource::Pack(dir) => read_pack_mapping(&dir).map(|(text, name)| (text, Some(name))).map_err(pack_refusal)?,
        };
        retro_config_of(file, &mapping_text, mapping_name)
    })
}


/// The mapping text and name the pack's manifest names, read through the pack's own bounded reader; the corpus gate stays the rules engine's.
pub fn read_pack_mapping(dir: &Path) -> Result<(String, String), PackError> {
    let handle = open_pack_dir(dir)?;
    let manifest = parse_manifest(&read_pack_file(&handle, MANIFEST_NAME, MAX_PACK_YAML_BYTES)?)?;
    validate_manifest(&manifest)?;
    let bytes = read_pack_file(&handle, &manifest.mapping, MAX_PACK_FILE_BYTES)?;
    String::from_utf8(bytes)
        .map(|text| (text, manifest.mapping))
        .map_err(|_| PackError::Config(retro_refusal("the pack mapping file is not UTF-8")))
}


pub fn retro_state(config: &RetroConfig) -> ConfigState {
    let reader = &config.reader;
    [
        ("url", reader.url.clone()),
        ("user", reader.user.clone()),
        ("password_file", reader.password_file.display().to_string()),
        (
            "ca_file",
            reader.ca_file.as_ref().map_or_else(String::new, |path| path.display().to_string()),
        ),
        ("database", reader.database.clone()),
        ("timeout_ms", reader.timeout_ms.to_string()),
        ("max_rows", reader.max_rows.to_string()),
        ("max_execution_seconds", reader.max_execution_seconds.to_string()),
        ("max_rows_to_read", reader.max_rows_to_read.to_string()),
        (
            "mapping_file",
            config
                .mapping_name
                .as_ref()
                .map_or_else(|| config.mapping_file.display().to_string(), Clone::clone),
        ),
        ("mapping_digest", config.mapping_digest.clone()),
    ]
    .into_iter()
    .map(|(key, value)| (key.to_owned(), value))
    .collect()
}


/// Read again on every reload: the next round uses the new reader, an invalid file is refused and the old one stays.
pub fn open_retro_engine(
    path: PathBuf,
    baseline: FixedPaths,
    audit: Box<SharedAuditFn>,
    context: ReloadContext,
) -> Result<ReloadEngine<RetroConfig>, DetectionError> {
    Ok(open_engine(retro_loader(path, baseline), retro_state, Vec::new(), audit, context)?)
}


/// The files the service reads or appends to, which a heartbeat file must never be.
pub fn heartbeat_others(file: &DetectionFile) -> Vec<&Path> {
    [file.audit_file.as_path(), file.alerts_file.as_path()]
        .into_iter()
        .chain(file.mapping_file.as_deref())
        .chain(file.rule_files.iter().flatten().map(PathBuf::as_path))
        .chain(file.exceptions_file.as_deref())
        .collect()
}


/// The `heartbeat_file` rules of core-config: absolute, bounded, and none of the service's own files.
pub fn check_heartbeat_setting(file: &DetectionFile, settings: &Path) -> Result<(), ConfigError> {
    file.heartbeat_file.iter().try_for_each(|path| {
        check_heartbeat_path(path, settings, &heartbeat_others(file))
            .and_then(|()| match &file.rule_pack {
                Some(pack) if path.starts_with(pack) => Err("must not sit inside rule_pack"),
                _ => Ok(()),
            })
            .map_err(|reason| ConfigError::WatchedFile {
                file: "heartbeat_file".to_owned(),
                reason: reason.to_owned(),
            })
    })
}


/// A correlation rule never takes a retro alert id (`retro:` or `retro.loss:`) nor the id of the alert of lost events, and at most `MAX_RETRO_RULES` base rules are tagged for retro.
pub fn check_rules(rules: &RuleSet) -> Result<(), ConfigError> {
    if rules
        .correlations
        .iter()
        .any(|rule| rule.id.starts_with(RETRO_ID_PREFIX) || rule.id.starts_with(LOSS_ID_PREFIX))
    {
        Err(retro_refusal("a correlation rule id starts with a reserved retro prefix"))
    } else if rules.correlations.iter().any(|rule| rule.id == EVENTS_LOST_RULE) {
        Err(ConfigError::WatchedFile {
            file: "rules".to_owned(),
            reason: "a correlation rule takes the id of the alert of lost events".to_owned(),
        })
    } else if select_retro_rules(rules).rules.len() > MAX_RETRO_RULES {
        Err(retro_refusal("more base rules are tagged for retro than the maximum"))
    } else {
        Ok(())
    }
}


/// The service needs its own durable consumer: with the siem-ingest default name the two services would share one and each see half of the events.
pub fn check_consumer(settings: &IngestSettings) -> Result<(), SettingsError> {
    if settings.nats_consumer == DEFAULT_NATS_CONSUMER {
        Err(SettingsError::Invalid {
            field: "nats_consumer",
            reason: "must name this service's own durable consumer, not the siem-ingest default",
        })
    } else {
        Ok(())
    }
}


/// A progress ack goes out once the waited backoff passes half of `ack_wait`, so one backoff step must stay below that half.
pub fn check_backoff(settings: &IngestSettings) -> Result<(), SettingsError> {
    if settings.backoff_max_ms >= settings.nats_ack_wait_ms / HALF {
        Err(SettingsError::Invalid {
            field: "backoff_max_ms",
            reason: "must stay below half of nats_ack_wait_ms, so a progress ack goes out before the ack wait",
        })
    } else {
        Ok(())
    }
}


/// The service's heartbeat file is the top-level `heartbeat_file`; the one siem-ingest reads under `ingest` would be accepted and ignored.
pub fn check_ingest_heartbeat(settings: &IngestSettings) -> Result<(), SettingsError> {
    if settings.heartbeat_file.is_some() {
        Err(SettingsError::Invalid {
            field: "ingest.heartbeat_file",
            reason: "is not read by this service, set the top-level heartbeat_file",
        })
    } else {
        Ok(())
    }
}


pub fn validate_ingest(settings: &IngestSettings) -> Result<(), SettingsError> {
    validate_settings(settings)
        .and_then(|()| check_ingest_heartbeat(settings))
        .and_then(|()| check_consumer(settings))
        .and_then(|()| check_backoff(settings))
}


pub fn ingest_subscriber() -> Subscriber<IngestSettings> {
    Subscriber {
        section: SECTION.to_owned(),
        validate: Box::new(|settings| validate_ingest(settings).map_err(BoxError::from)),
        apply: Box::new(|_| ()),
    }
}


/// The `ingest` section of the service file as the bus adapter's settings; fails on an unreadable file or invalid first settings, a later invalid file is refused and the old settings stay.
pub fn open_ingest(
    path: PathBuf,
    baseline: FixedPaths,
    audit: Box<SharedAuditFn>,
    context: ReloadContext,
) -> Result<ReloadEngine<IngestSettings>, DetectionError> {
    let engine = open_engine(
        Box::new(move || load_checked(&path, &baseline).map(|file| file.ingest)),
        settings_state,
        vec![ingest_subscriber()],
        audit,
        context,
    )?;
    validate_ingest(&current_config(&engine)).map_err(IngestError::Settings)?;
    Ok(engine)
}


pub const EXCEPTIONS_FILE_KEY: &str = "exceptions_file";


pub const EXCEPTION_KEY_PREFIX: &str = "exception.";


pub fn exceptions_refusal(reason: &str) -> ConfigError {
    ConfigError::WatchedFile {
        file: EXCEPTIONS_FILE_KEY.to_owned(),
        reason: reason.to_owned(),
    }
}


/// The file read once and parsed against these rules (Unix: owner, mode and size judged on the handle).
#[cfg(unix)]
pub fn read_exceptions_file(path: &Path, rules: &RuleSet) -> Result<Exceptions, ConfigError> {
    read_exceptions(path, &path.display().to_string(), rules)
}


#[cfg(not(unix))]
pub fn read_exceptions_file(_path: &Path, _rules: &RuleSet) -> Result<Exceptions, ConfigError> {
    Err(exceptions_refusal(PACK_PLATFORM_TEXT))
}


/// An exception on a base rule tagged for retro is refused: retro alerts are raised from stored events and never see the exceptions, so the operator must not believe one applies.
pub fn check_exceptions_apply(rules: &RuleSet, exceptions: &Exceptions) -> Result<(), ConfigError> {
    if exceptions
        .entries
        .iter()
        .any(|entry| rules.bases.get(entry.rule).is_some_and(is_retro_tagged))
    {
        Err(exceptions_refusal("exceptions do not apply to retro rules"))
    } else {
        Ok(())
    }
}


/// The exceptions file read against the rules just loaded and attached to that same `RuleSet`, so rules and exceptions swap as one snapshot; the audited state names the file and each entry's digest.
pub fn attach_exceptions(rules: RuleSet, exceptions_file: Option<&Path>) -> Result<RuleSet, ConfigError> {
    match exceptions_file {
        None => Ok(rules),
        Some(path) => {
            let exceptions = read_exceptions_file(path, &rules)?;
            check_exceptions_apply(&rules, &exceptions)?;
            let mut evidence = rules.evidence.clone();
            evidence.insert(EXCEPTIONS_FILE_KEY.to_owned(), path.display().to_string());
            exceptions.entries.iter().for_each(|entry| {
                evidence.insert(format!("{EXCEPTION_KEY_PREFIX}{}", entry.digest), entry.digest.clone());
            });
            Ok(RuleSet {
                evidence,
                exceptions,
                ..rules
            })
        }
    }
}


/// Reads the service file, then the rules on each reload: the mapping and every rule file it names (the list changes live too), or the rule pack through the corpus gate.
pub fn rules_loader(path: PathBuf, baseline: FixedPaths) -> Box<LoaderFn<RuleSet>> {
    rules_loader_with(path, baseline, pack_loader)
}


/// Same over the pack loader's factory, called once here and not per reload, so the loader's memo of the last accepted pack survives the reloads.
pub fn rules_loader_with(path: PathBuf, baseline: FixedPaths, make_pack: PackLoaderFn) -> Box<LoaderFn<RuleSet>> {
    let pack = make_pack(baseline.rule_pack.clone().unwrap_or_else(|| PathBuf::from(NO_PATH)));
    Box::new(move || {
        let file = load_checked(&path, &baseline)?;
        let rules = match rule_source(&file)? {
            RuleSource::Files { mapping_file, rule_files } => load_rules(&mapping_file, &rule_files)?,
            RuleSource::Pack(_) => pack()?,
        };
        check_rules(&rules)?;
        attach_exceptions(rules, file.exceptions_file.as_deref())
    })
}


pub fn open_rules_engine(
    path: PathBuf,
    baseline: FixedPaths,
    audit: Box<SharedAuditFn>,
    context: ReloadContext,
) -> Result<ReloadEngine<RuleSet>, DetectionError> {
    Ok(open_engine(rules_loader(path, baseline), rules_state, Vec::new(), audit, context)?)
}


/// The `postgres` section of the service file; the postgres sink refuses a file without it.
pub fn postgres_of(file: DetectionFile) -> Result<PgSettings, ConfigError> {
    file.postgres.ok_or_else(|| ConfigError::WatchedFile {
        file: "postgres".to_owned(),
        reason: "the postgres sink needs a `postgres` section".to_owned(),
    })
}


/// Read again on every reload: the next connection uses the new settings, an invalid file is refused and the old ones stay.
pub fn open_pg_engine(
    path: PathBuf,
    baseline: FixedPaths,
    audit: Box<SharedAuditFn>,
    context: ReloadContext,
) -> Result<ReloadEngine<PgSettings>, DetectionError> {
    Ok(open_engine(
        Box::new(move || load_checked(&path, &baseline).and_then(postgres_of)),
        pg_state,
        Vec::new(),
        audit,
        context,
    )?)
}
