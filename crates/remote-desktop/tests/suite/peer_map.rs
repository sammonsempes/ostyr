use crate::common::types::{Recorded, TestResult};
use core_audit::error::AuditError;
use core_audit::log::{append, genesis_log};
use core_audit::model::{NewEntry, Outcome};
use core_config::error::ConfigError;
use core_config::reload::{current_config, reload, ReloadContext, ReloadOutcome};
use core_config::trusted_dir::TrustedDirError;
use core_config::trusted_file::TrustedFileError;
use core_config::types::SharedAuditFn;
use remote_desktop::peer_map::{
    count_peers, describe_path, load_peer_map, open_peer_engine, parse_peer_text, peer_state, read_reason, resolve_peer, PeerConsent, PeerMap,
    MAX_PEER_ENTRIES, MAX_PEER_FILE_BYTES,
};
use std::error::Error;
use std::fs;
use std::io;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::Path;
use std::sync::{Arc, Mutex};


const TENANT: &str = "acme";


const MARKER: &str = "zq7marker";


const FILE: &str = "remote-desktop-peers.yaml";


const LONG_ASSET: usize = 300;


const WORLD_WRITABLE: u32 = 0o666;


const NOT_UTF8: [u8; 2] = [0xff, 0xfe];


const APPLIED_RELOADS: usize = 2;


fn entry_text(asset: &str, agent: &str, peer: &str, consent: &str) -> String {
    format!("  - asset: {asset}\n    agent_id: {agent}\n    peer: {peer}\n    consent: {consent}\n")
}


fn file_text(rows: &[(&str, &str, &str, &str)]) -> String {
    let entries: String = rows
        .iter()
        .map(|(asset, agent, peer, consent)| entry_text(asset, agent, peer, consent))
        .collect();
    format!("tenant: {TENANT}\nentries:\n{entries}")
}


fn base() -> String {
    file_text(&[("srv1", "agent-1", "peer-one", "required")])
}


fn parse(text: &str) -> Result<PeerMap, ConfigError> {
    parse_peer_text(text, TENANT)
}


fn refusal(text: &str) -> Result<String, io::Error> {
    parse(text)
        .err()
        .map(|error| error.to_string())
        .ok_or_else(|| io::Error::other("the file was accepted"))
}


fn context() -> ReloadContext {
    ReloadContext {
        actor_id: "remote-desktop".to_owned(),
        tenant: TENANT.to_owned(),
        module: "remote-desktop".to_owned(),
        target: FILE.to_owned(),
        origin: "peer-map-reload".to_owned(),
    }
}


fn recording_audit() -> (Box<SharedAuditFn>, Recorded) {
    let recorded: Recorded = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&recorded);
    let log = genesis_log(io::sink());
    let audit = move |entry: NewEntry| {
        sink.lock().map_err(|_| AuditError::LogPoisoned)?.push(entry.clone());
        append(&log, entry)
    };
    (Box::new(audit), recorded)
}


fn recorded_entries(recorded: &Recorded) -> Result<Vec<NewEntry>, io::Error> {
    recorded.lock().map(|guard| guard.clone()).map_err(|_| io::Error::other("poisoned"))
}


fn chain_texts(error: &(dyn Error + 'static)) -> Vec<String> {
    std::iter::successors(Some(error), |current: &&(dyn Error + 'static)| (*current).source())
        .flat_map(|current| [current.to_string(), format!("{current:?}")])
        .collect()
}


fn many_entries(count: usize) -> String {
    let entries: String = (0..count)
        .map(|index| entry_text(&format!("asset{index}"), &format!("agent{index}"), &format!("peer{index:05}"), "required"))
        .collect();
    format!("tenant: {TENANT}\nentries:\n{entries}")
}


#[test]
fn a_good_file_resolves_byte_exact_and_only_for_its_tenant() -> TestResult {
    let map = parse(&file_text(&[
        ("srv1", "agent-1", "peer-one", "required"),
        ("db.main", "agent-2", "peer-two", "not_required"),
    ]))?;
    let entry = resolve_peer(&map, TENANT, "db.main").ok_or("db.main unresolved")?;
    assert_eq!(
        (entry.agent_id.as_str(), entry.peer.as_str(), entry.consent),
        ("agent-2", "peer-two", PeerConsent::NotRequired)
    );
    assert_eq!(resolve_peer(&map, TENANT, "srv1").map(|found| found.consent), Some(PeerConsent::Required));
    assert!(resolve_peer(&map, "other", "srv1").is_none());
    assert!(resolve_peer(&map, TENANT, "SRV1").is_none());
    assert!(resolve_peer(&map, TENANT, "unknown").is_none());
    let state = peer_state(&map);
    assert_eq!(state.get("peers.srv1").map(String::as_str), Some("agent-1 peer-one required"));
    assert_eq!(state.get("peers.db.main").map(String::as_str), Some("agent-2 peer-two not_required"));
    Ok(())
}


#[test]
fn every_yaml_feature_and_byte_outside_the_allowlist_is_refused() -> TestResult {
    let cases: Vec<(&str, String)> = vec![
        ("tag", base().replace("asset: srv1", "asset: !!str srv1")),
        ("anchor", base().replace("asset: srv1", "asset: &a srv1")),
        ("alias", base().replace("agent_id: agent-1", "agent_id: *a")),
        ("merge key", base().replace("    consent", "    <<: x\n    consent")),
        ("escape", base().replace("asset: srv1", "asset: \"srv\\x31\"")),
        ("block scalar", base().replace("asset: srv1", "asset: |\n      srv1")),
        ("lone CR", base().replace('\n', "\r")),
        ("tab", base().replace("srv1\n", "srv1\t\n")),
        ("BOM", format!("\u{feff}{}", base())),
        ("non ASCII", base().replace("srv1", "srv\u{e9}")),
        ("NUL", base().replace("srv1", "srv\u{0}")),
        ("flow", base().replace("entries:\n", "entries: []\nmore:\n")),
        ("flow map", base().replace("peer: peer-one", "peer: {a: b}")),
    ];
    cases
        .iter()
        .try_for_each(|(name, text)| parse(text).err().map(drop).ok_or_else(|| io::Error::other(format!("{name} accepted"))))?;
    Ok(())
}


#[test]
fn one_more_entry_than_the_cap_is_refused_with_fixed_text_before_it_is_built() -> TestResult {
    let accepted = parse(&many_entries(MAX_PEER_ENTRIES))?;
    assert_eq!(accepted.peers.len(), MAX_PEER_ENTRIES);
    let text = refusal(&many_entries(MAX_PEER_ENTRIES + 1))?;
    assert!(text.contains("entries[1024]: too many peer entries"), "{text}");
    Ok(())
}


#[test]
fn a_repeat_of_each_key_is_refused_naming_indexes_and_field_only() -> TestResult {
    let asset = refusal(&file_text(&[
        ("srv1", "agent-1", "peer-one", "required"),
        ("srv1", "agent-2", "peer-two", "required"),
    ]))?;
    assert!(asset.contains("entries[1].asset repeats entries[0].asset"), "{asset}");
    let folded = refusal(&file_text(&[
        ("Srv1", "agent-1", "peer-one", "required"),
        ("srv1", "agent-2", "peer-two", "required"),
    ]))?;
    assert!(folded.contains("entries[1].asset repeats entries[0].asset"), "{folded}");
    let agent = refusal(&file_text(&[
        ("srv1", "agent-1", "peer-one", "required"),
        ("srv2", "Agent-1", "peer-two", "required"),
    ]))?;
    assert!(agent.contains("entries[1].agent_id repeats entries[0].agent_id"), "{agent}");
    let peer = refusal(&file_text(&[
        ("srv1", "agent-1", "peer-one", "required"),
        ("srv2", "agent-2", "PEER-one", "required"),
    ]))?;
    assert!(peer.contains("entries[1].peer repeats entries[0].peer"), "{peer}");
    assert!(!peer.contains("peer-one"));
    Ok(())
}


#[test]
fn each_field_grammar_is_enforced_by_its_own_rule() -> TestResult {
    let dotted_agent = refusal(&file_text(&[("srv1", "agent.1", "peer-one", "required")]))?;
    assert!(dotted_agent.contains("entries[0].agent_id is outside its grammar"), "{dotted_agent}");
    let dashed_agent = refusal(&file_text(&[("srv1", "-agent", "peer-one", "required")]))?;
    assert!(dashed_agent.contains("entries[0].agent_id"), "{dashed_agent}");
    let numeric_peer = refusal(&file_text(&[("srv1", "agent-1", "\"123456789\"", "required")]))?;
    assert!(numeric_peer.contains("entries[0].peer is outside its grammar"), "{numeric_peer}");
    let dashed_peer = refusal(&file_text(&[("srv1", "agent-1", "-peerone", "required")]))?;
    assert!(dashed_peer.contains("entries[0].peer"), "{dashed_peer}");
    let short_peer = refusal(&file_text(&[("srv1", "agent-1", "peer", "required")]))?;
    assert!(short_peer.contains("entries[0].peer"), "{short_peer}");
    let dashed_asset = refusal(&file_text(&[("-srv1", "agent-1", "peer-one", "required")]))?;
    assert!(dashed_asset.contains("entries[0].asset is outside its grammar"), "{dashed_asset}");
    Ok(())
}


#[test]
fn the_tenant_must_be_in_grammar_and_the_engines_own() -> TestResult {
    let other = refusal(&base().replace("tenant: acme", "tenant: other"))?;
    assert!(other.contains("not the tenant of this engine"), "{other}");
    let dotted = refusal(&base().replace("tenant: acme", "tenant: ac.me"))?;
    assert!(dotted.contains("outside its grammar"), "{dotted}");
    let leading = refusal(&base().replace("tenant: acme", "tenant: -acme"))?;
    assert!(leading.contains("outside its grammar"), "{leading}");
    let per_entry = refusal(&base().replace("    consent", "    tenant: acme\n    consent"))?;
    assert!(per_entry.contains("entries[0]"), "{per_entry}");
    assert!(parse_peer_text(&base().replace("tenant: acme", "tenant: Acme"), TENANT).is_err());
    Ok(())
}


#[test]
fn consent_has_no_default_and_no_other_spelling() -> TestResult {
    let missing = refusal(&base().replace("    consent: required\n", ""))?;
    assert!(missing.contains("entries[0]"), "{missing}");
    [
        "consent: null",
        "consent: ~",
        "consent:",
        "consent: Required",
        "consent: yes",
        "consent: \"\"",
        "consent: 1",
        "consent: maybe",
    ]
    .iter()
    .try_for_each(|line| {
        parse(&base().replace("consent: required", line))
            .err()
            .map(drop)
            .ok_or_else(|| io::Error::other(format!("{line} accepted")))
    })?;
    Ok(())
}


#[test]
fn bare_scalars_and_unknown_keys_are_refused_by_path() -> TestResult {
    ["asset: 123", "asset: true", "asset: null", "asset: ~", "agent_id: 12"]
        .iter()
        .try_for_each(|line| {
            let changed = if line.starts_with("asset") {
                base().replace("asset: srv1", line)
            } else {
                base().replace("agent_id: agent-1", line)
            };
            parse(&changed)
                .err()
                .map(drop)
                .ok_or_else(|| io::Error::other(format!("{line} accepted")))
        })?;
    let unknown = refusal(&base().replace("    consent", "    note: x\n    consent"))?;
    assert!(unknown.contains("entries[0]"), "{unknown}");
    let top = refusal(&format!("{}extra: 1\n", base()))?;
    assert!(top.contains("? is not a valid peer map value"), "{top}");
    let not_a_map = refusal("- a\n- b\n")?;
    assert!(not_a_map.contains("the document"), "{not_a_map}");
    Ok(())
}


#[test]
fn a_long_line_and_padding_are_refused_by_line_number() -> TestResult {
    let long = refusal(&base().replace("srv1", &"a".repeat(LONG_ASSET)))?;
    assert!(long.contains("line 3: longer than 256 bytes"), "{long}");
    let padded = refusal(&base().replace("asset: srv1", "asset:  srv1"))?;
    assert!(padded.contains("line 3"), "{padded}");
    Ok(())
}


#[test]
fn no_document_value_reaches_any_error_text() -> TestResult {
    let cases: Vec<String> = vec![
        base().replace("srv1", &format!("{MARKER}$")),
        base().replace("agent-1", &format!("{MARKER}.x")),
        base().replace("peer-one", &format!("{MARKER}!")),
        base().replace("tenant: acme", &format!("tenant: {MARKER}.x")),
        base().replace("tenant: acme", &format!("tenant: {MARKER}")),
        base().replace("    consent", &format!("    {MARKER}: 1\n    consent")),
        format!("{}{MARKER}: 1\n", base()),
        base().replace("consent: required", &format!("consent: {MARKER}")),
        base().replace("asset: srv1", &format!("asset: {MARKER}\n    {MARKER}: 1")),
        base().replace("asset: srv1", &format!("asset: &{MARKER} srv1")),
        base().replace("asset: srv1", &format!("asset: !{MARKER} srv1")),
        file_text(&[(MARKER, "agent-1", "peer-one", "required"), (MARKER, "agent-2", "peer-two", "required")]),
        file_text(&[("srv1", MARKER, "peer-one", "required"), ("srv2", MARKER, "peer-two", "required")]),
        file_text(&[("srv1", "agent-1", MARKER, "required"), ("srv2", "agent-2", MARKER, "required")]),
        format!("{MARKER}: [\n"),
    ];
    cases.iter().try_for_each(|text| {
        let error = parse(text).err().ok_or_else(|| io::Error::other("accepted"))?;
        let texts = chain_texts(&error);
        texts
            .iter()
            .all(|shown| !shown.contains(MARKER))
            .then_some(())
            .ok_or_else(|| io::Error::other(format!("marker shown: {texts:?}")))
    })?;
    Ok(())
}


#[test]
fn describe_path_never_shows_a_key_outside_the_format() -> TestResult {
    let deserializer_error = serde_path_to_error::deserialize::<_, Vec<String>>(serde_json::json!({ (MARKER): 1 }))
        .err()
        .ok_or("accepted")?;
    assert_eq!(describe_path(deserializer_error.path()), "the document");
    let nested = serde_path_to_error::deserialize::<_, std::collections::BTreeMap<String, Vec<u8>>>(serde_json::json!({ (MARKER): "x" }))
        .err()
        .ok_or("accepted")?;
    assert_eq!(describe_path(nested.path()), "?");
    Ok(())
}


fn write_in(dir: &Path, bytes: &[u8]) -> Result<std::path::PathBuf, io::Error> {
    let path = dir.join(FILE);
    fs::write(&path, bytes)?;
    Ok(path)
}


fn load_refusal(path: &Path) -> Result<String, io::Error> {
    load_peer_map(path, TENANT)
        .err()
        .map(|error| error.to_string())
        .ok_or_else(|| io::Error::other("the file was accepted"))
}


#[test]
fn a_file_is_read_through_the_trusted_path_and_each_refusal_has_fixed_text() -> TestResult {
    let dir = tempfile::tempdir()?;
    let path = write_in(dir.path(), base().as_bytes())?;
    assert_eq!(load_peer_map(&path, TENANT)?.peers.len(), 1);
    let missing = load_refusal(&dir.path().join("absent.yaml"))?;
    assert!(missing.contains("cannot be read"), "{missing}");
    let no_parent = load_refusal(&dir.path().join("absent").join(FILE))?;
    assert!(no_parent.contains("directory is refused"), "{no_parent}");
    let subdirectory = dir.path().join("sub.yaml");
    fs::create_dir(&subdirectory)?;
    let directory = load_refusal(&subdirectory)?;
    assert!(directory.contains("not a regular file"), "{directory}");
    let link = dir.path().join("link.yaml");
    symlink(&path, &link)?;
    assert!(load_refusal(&link)?.contains("symlink"));
    let second = dir.path().join("second.yaml");
    fs::hard_link(&path, &second)?;
    assert!(load_refusal(&path)?.contains("more than one link"));
    fs::remove_file(&second)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(WORLD_WRITABLE))?;
    assert!(load_refusal(&path)?.contains("writable by group or others"));
    let other_dir = tempfile::tempdir()?;
    let binary = write_in(other_dir.path(), &NOT_UTF8)?;
    assert!(load_refusal(&binary)?.contains("not valid UTF-8"));
    Ok(())
}


#[test]
fn a_file_over_the_cap_is_refused_by_the_read_itself() -> TestResult {
    let dir = tempfile::tempdir()?;
    let at_cap = vec![b'a'; usize::try_from(MAX_PEER_FILE_BYTES)?];
    let path = write_in(dir.path(), &at_cap)?;
    assert!(!load_refusal(&path)?.contains("larger than"));
    let over = vec![b'a'; usize::try_from(MAX_PEER_FILE_BYTES)? + 1];
    let other = tempfile::tempdir()?;
    let big_path = write_in(other.path(), &over)?;
    assert!(load_refusal(&big_path)?.contains("larger than 262144 bytes"));
    Ok(())
}


#[test]
fn owner_directory_and_io_reasons_are_fixed_text() -> TestResult {
    assert!(read_reason(&TrustedFileError::Owner).contains("not owned by root"));
    assert!(read_reason(&TrustedFileError::Directory(TrustedDirError::Refused("/secret/path"))).eq("the directory is refused"));
    assert!(!read_reason(&TrustedFileError::Io(io::Error::other("/secret/path"))).contains("secret"));
    assert!(!read_reason(&TrustedFileError::NotUtf8 { valid_up_to: 0 }).contains('0'));
    Ok(())
}


#[test]
fn the_engine_refuses_a_bad_first_file_and_keeps_the_old_map_on_a_bad_reload() -> TestResult {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join(FILE);
    fs::write(
        &path,
        file_text(&[("srv1", "agent-1", "peer-one", "required"), ("srv1", "agent-2", "peer-two", "required")]),
    )?;
    let (first_audit, _) = recording_audit();
    assert!(open_peer_engine(path.clone(), first_audit, context()).is_err());
    assert!(open_peer_engine(dir.path().join("absent.yaml"), recording_audit().0, context()).is_err());
    fs::write(&path, base())?;
    let (audit, recorded) = recording_audit();
    let engine = open_peer_engine(path.clone(), audit, context())?;
    fs::write(&path, base().replace("peer-one", "peer-two\n  - asset: srv1"))?;
    let outcome = reload(&engine);
    assert!(matches!(outcome, ReloadOutcome::Refused { .. }), "{outcome:?}");
    assert!(resolve_peer(&current_config(&engine), TENANT, "srv1").is_some());
    let entries = recorded_entries(&recorded)?;
    assert_eq!(entries.len(), 1);
    assert!(entries.iter().all(|entry| entry.outcome == Outcome::Denied));
    Ok(())
}


#[test]
fn a_consent_flip_and_a_peer_change_are_in_the_applied_reload() -> TestResult {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join(FILE);
    fs::write(&path, base())?;
    let (audit, recorded) = recording_audit();
    let engine = open_peer_engine(path.clone(), audit, context())?;
    fs::write(&path, base().replace("consent: required", "consent: not_required"))?;
    let outcome = reload(&engine);
    assert_eq!(
        outcome,
        ReloadOutcome::Applied {
            keys: vec!["peers.srv1".to_owned()]
        }
    );
    assert_eq!(
        resolve_peer(&current_config(&engine), TENANT, "srv1").map(|found| found.consent),
        Some(PeerConsent::NotRequired)
    );
    fs::write(
        &path,
        base()
            .replace("consent: required", "consent: not_required")
            .replace("peer-one", "peer-new"),
    )?;
    assert_eq!(
        reload(&engine),
        ReloadOutcome::Applied {
            keys: vec!["peers.srv1".to_owned()]
        }
    );
    assert_eq!(reload(&engine), ReloadOutcome::Unchanged);
    let entries = recorded_entries(&recorded)?;
    assert_eq!(entries.len(), APPLIED_RELOADS);
    assert!(entries.iter().all(|entry| entry.outcome == Outcome::Success));
    assert!(entries
        .iter()
        .all(|entry| entry.parameters.get("changed_settings").is_some_and(|text| text.contains("peers.srv1"))));
    Ok(())
}


#[test]
fn the_count_pass_maps_a_broken_element_to_fixed_text() -> TestResult {
    let text = format!("entries:\n  - a\n  - [{MARKER}\n");
    let error = count_peers(&text, "label").err().ok_or("accepted")?;
    assert!(error.to_string().contains("not a valid peer map"), "{error}");
    assert!(chain_texts(&error).iter().all(|shown| !shown.contains(MARKER)));
    Ok(())
}
