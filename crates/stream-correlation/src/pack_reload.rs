use crate::corpus::{check_coverage, check_event_counts, run_corpus, CaseReport};
use crate::error::redacted;
use crate::pack::{
    digest_hex, refused, rule_parser_refusal, shown_id, sql_class, validate_manifest, Manifest, PackError, MANIFEST_NAME, MAX_PACK_RULES,
    MAX_PACK_YAML_BYTES,
};
use crate::pack_files::{open_pack_dir, read_named_files, read_pack_file};
use crate::reload::rules_state;
use crate::ruleset::{count_documents, in_file, parse_ruleset, RuleSet};
use crate::types::{PackFiles, RuleTexts};
use core_config::error::ConfigError;
use core_config::parse::{parse_document, ROOT_FIELD_PATH};
use core_config::reload::{open_engine, ReloadContext, ReloadEngine};
use core_config::strict::{refuse_features, refuse_forbidden_bytes, Rules};
use core_config::types::{LoaderFn, SharedAuditFn};
use serde::de::Error as _;
use sigma_sql::compile::{compile_rule, SqlOptions};
use sigma_sql::mapping::{parse_mapping, FieldMapping};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};


pub const MANIFEST_LIST_KEY: &str = "rules";


pub const MANIFEST_INVALID: &str = "the manifest is not valid YAML";


/// A pack that passed every gate: its rules (with the digests of every file read) and one report per corpus case.
#[derive(Debug, Clone)]
pub struct PackReport {
    pub rules: RuleSet,
    pub cases: Vec<CaseReport>,
}


fn text_of(name: &str, bytes: &[u8]) -> Result<String, PackError> {
    String::from_utf8(bytes.to_vec()).map_err(|error| {
        PackError::Config(ConfigError::NotUtf8 {
            file: shown_id(name),
            valid_up_to: error.utf8_error().valid_up_to(),
        })
    })
}


/// The manifest through the strict reader (printable ASCII, no tag, anchor, alias, merge key, escape or block scalar) and a typed pass that refuses unknown keys.
pub fn parse_manifest(bytes: &[u8]) -> Result<Manifest, PackError> {
    let text = text_of(MANIFEST_NAME, bytes)?;
    refuse_forbidden_bytes(&text, MANIFEST_NAME)?;
    refuse_features(
        &text,
        MANIFEST_NAME,
        Rules {
            list_key: MANIFEST_LIST_KEY,
            invalid_text: MANIFEST_INVALID,
            allow_flow: true,
            show_line: false,
        },
    )?;
    Ok(parse_document::<Manifest>(&text, MANIFEST_NAME)?)
}


fn rule_texts(manifest: &Manifest, files: &PackFiles) -> Result<RuleTexts, PackError> {
    manifest
        .rules
        .iter()
        .map(|name| text_of(name, files.get(name).map_or(&[][..], Vec::as_slice)).map(|text| (name.clone(), text)))
        .collect()
}


fn read_mapping(manifest: &Manifest, files: &PackFiles) -> Result<FieldMapping, PackError> {
    let text = text_of(&manifest.mapping, files.get(&manifest.mapping).map_or(&[][..], Vec::as_slice))?;
    parse_mapping(&text).map_err(|error| rule_parser_refusal(in_file(&manifest.mapping, redacted(error))))
}


/// Every base rule compiled to SQL with the production options; a refusal names the position, the checked title and a fixed class.
pub fn check_sql(rules: &RuleSet, mapping: &FieldMapping) -> Result<(), PackError> {
    rules.bases.iter().enumerate().try_for_each(|(position, base)| {
        compile_rule(&base.source, mapping, &SqlOptions::default())
            .map(drop)
            .map_err(|error| PackError::Sql {
                position,
                title: shown_id(&base.title),
                class: sql_class(&error),
            })
    })
}


/// SHA-256 of every file read and of every corpus file by case name, so an edit of the corpus alone shows in the reload diff.
pub fn evidence(manifest: &Manifest, manifest_bytes: &[u8], files: &PackFiles) -> BTreeMap<String, String> {
    let pack_files = files
        .iter()
        .map(|(name, bytes)| (format!("pack.{name}"), digest_hex(bytes)))
        .chain([(format!("pack.{MANIFEST_NAME}"), digest_hex(manifest_bytes))]);
    let cases = manifest.corpus.iter().map(|case| {
        (
            format!("corpus.{}", case.name),
            digest_hex(files.get(&case.events).map_or(&[][..], Vec::as_slice)),
        )
    });
    pack_files.chain(cases).collect()
}


/// The whole gate: the pack directory is read once, the rules parsed, compiled to SQL and the corpus replayed; any failure refuses the pack whole.
pub fn build_pack(dir: &Path) -> Result<PackReport, PackError> {
    build_pack_after(dir, None)
}


/// Like `build_pack`, but a pack whose file digests equal the previous accepted rules' skips the replay and returns those rules (no case report).
pub fn build_pack_after(dir: &Path, previous: Option<&RuleSet>) -> Result<PackReport, PackError> {
    let handle = open_pack_dir(dir)?;
    let manifest_bytes = read_pack_file(&handle, MANIFEST_NAME, MAX_PACK_YAML_BYTES)?;
    let manifest = parse_manifest(&manifest_bytes)?;
    validate_manifest(&manifest)?;
    let files = read_named_files(&handle, &manifest, manifest_bytes.len() as u64)?;
    let digests = evidence(&manifest, &manifest_bytes, &files);
    match previous.filter(|rules| rules.evidence == digests) {
        Some(rules) => Ok(PackReport {
            rules: rules.clone(),
            cases: Vec::new(),
        }),
        None => gate_pack(&manifest, &files, digests),
    }
}


fn gate_pack(manifest: &Manifest, files: &PackFiles, digests: BTreeMap<String, String>) -> Result<PackReport, PackError> {
    let texts = rule_texts(manifest, files)?;
    (count_documents(&texts) <= MAX_PACK_RULES)
        .then_some(())
        .ok_or_else(|| refused(MANIFEST_NAME, "too many rules"))?;
    let mapping = read_mapping(manifest, files)?;
    let parsed = parse_ruleset(&texts, &mapping).map_err(rule_parser_refusal)?;
    check_sql(&parsed, &mapping)?;
    check_coverage(manifest, &parsed)?;
    check_event_counts(manifest, files)?;
    let cases = run_corpus(manifest, files, &parsed)?;
    Ok(PackReport {
        rules: RuleSet { evidence: digests, ..parsed },
        cases,
    })
}


pub fn load_pack(dir: &Path) -> Result<RuleSet, PackError> {
    build_pack(dir).map(|report| report.rules)
}


/// The reload engine reports only `ConfigError`: a pack refusal travels as its fixed message, in the `Parse` variant.
pub fn pack_refusal(error: PackError) -> ConfigError {
    match error {
        PackError::Config(config) => config,
        other => {
            let message = other.to_string();
            ConfigError::Parse {
                file: MANIFEST_NAME.to_string(),
                line: 0,
                column: 0,
                field_path: ROOT_FIELD_PATH.to_string(),
                message: message.clone(),
                source: Box::new(serde_saphyr::Error::custom(message)),
            }
        }
    }
}


/// Replays the corpus on every reload whose file digests differ from the last accepted pack: the cost is the bound stated in the crate notes.
pub fn pack_loader(dir: PathBuf) -> Box<LoaderFn<RuleSet>> {
    let accepted: Mutex<Option<RuleSet>> = Mutex::new(None);
    Box::new(move || {
        let mut last = accepted.lock().unwrap_or_else(PoisonError::into_inner);
        let rules = build_pack_after(&dir, last.as_ref()).map(|report| report.rules).map_err(pack_refusal)?;
        *last = Some(rules.clone());
        Ok(rules)
    })
}


pub fn open_pack(dir: PathBuf, audit: Box<SharedAuditFn>, context: ReloadContext) -> Result<ReloadEngine<RuleSet>, ConfigError> {
    open_engine(pack_loader(dir), rules_state, Vec::new(), audit, context)
}
