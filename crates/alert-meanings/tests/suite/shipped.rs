//! The shipped table against the shipped rules and the code that raises alerts: every rule has its words, and no words are left without a rule.

use crate::types::TestResult;
use alert_meanings::limits::{MAX_ACTION_CHARS, MAX_MEANING_CHARS, MAX_TITLE_CHARS};
use alert_meanings::load::{load_meanings, parse_meanings};
use alert_meanings::lookup::entry_of;
use alert_meanings::model::{Entry, Meanings, Words};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};


const TABLE_FILE: &str = "deploy/compose/config/alert-meanings.yaml";


const TABLE: &str = include_str!("../../../../deploy/compose/config/alert-meanings.yaml");


const DETECTION: &str = include_str!("../../../../deploy/compose/config/detection-rules.yaml");


const METRICS: &str = include_str!("../../../../deploy/compose/config/metric-alerts-rules.yaml");


const SYNTHETIC: &str = include_str!("../../../../deploy/compose/config/synthetic-checks.yaml");


/// Every file of `deploy/compose/config/hunt-packs`; the directory is listed and compared with these names.
const PACKS: [(&str, &str); 2] = [
    (
        "clickhouse-beaconing.yaml",
        include_str!("../../../../deploy/compose/config/hunt-packs/clickhouse-beaconing.yaml"),
    ),
    (
        "clickhouse-rare-parent-child.yaml",
        include_str!("../../../../deploy/compose/config/hunt-packs/clickhouse-rare-parent-child.yaml"),
    ),
];


/// The crates whose sources raise alerts.
const PRODUCERS: [&str; 17] = [
    "ai-gateway",
    "alerts",
    "cert-inventory",
    "cloud-cost",
    "cmdb",
    "compliance",
    "detection",
    "dhcp-kea",
    "discovery",
    "hunt-packs",
    "intel-feeds",
    "metric-alerts",
    "passkey-enrol",
    "phishing-report",
    "secret-scan",
    "synthetic-checks",
    "vuln-match",
];


/// The rule ids written in the code, by crate; one that ends with `.` or `:` is the start of ids that the code completes.
const CODE_RULES: [(&str, &str); 32] = [
    ("ai-gateway", "ai.budget_80"),
    ("ai-gateway", "ai.budget_spent"),
    ("ai-gateway", "ai.budget_instructions_over_cap"),
    ("ai-gateway", "ai.budget_request_too_large"),
    ("alerts", "alerts.cap_reached"),
    ("alerts", "alerts.share_reached"),
    ("cert-inventory", "cert.expiry"),
    ("cloud-cost", "cost.budget_threshold"),
    ("cloud-cost", "cost.abnormal_day"),
    ("cmdb", "cmdb.retired_asset_reappeared"),
    ("cmdb", "cmdb.retired_asset_reappeared.flood"),
    ("compliance", "compliance."),
    ("compliance", "compliance.state_full"),
    ("detection", "detection.events-lost"),
    ("detection", "retro:"),
    ("detection", "retro.loss:"),
    ("dhcp-kea", "dhcp.unknown_device"),
    ("dhcp-kea", "dhcp.unknown_device.dropped"),
    ("dhcp-kea", "dhcp.history_pressure"),
    ("discovery", "discovery.unmanaged_device"),
    ("discovery", "discovery.unmanaged_device_flood"),
    ("hunt-packs", "hunt."),
    ("intel-feeds", "intel.retro_match.ip"),
    ("intel-feeds", "intel.retro_match.truncated"),
    ("metric-alerts", "metric."),
    ("metric-alerts", "metric-alerts.rule_failing"),
    ("passkey-enrol", "enrol.credential_drift"),
    ("passkey-enrol", "enrol.check_unavailable"),
    ("phishing-report", "phishing.reported"),
    ("phishing-report", "phishing.reported_unverified"),
    ("secret-scan", "secret."),
    ("vuln-match", "vuln.kev"),
];


/// `synthetic.` stands apart: its ids end with one of five kinds of check, all covered by the family.
const SYNTHETIC_PREFIX: (&str, &str) = ("synthetic-checks", "synthetic.");


/// Constants of these crates named `RULE` that never become the rule id of an alert.
const NOT_ALERT_RULES: [&str; 3] = ["cmdb.asset_ref", "dhcp.lease_path", "rule:"];


/// The entries whose alert always carries the machine; only these may say "this machine".
const WITH_MACHINE: [&str; 8] = [
    "tmp-process-seen",
    "whoami-run-seen",
    "decoy-file-opened-seen",
    "ids-alert-seen",
    "container-escape-tool-seen",
    "container-shell-seen",
    "account-change-seen",
    "vuln.kev",
];


const MACHINE_WORDS: [&str; 4] = ["this machine", "this device", "cette machine", "cet appareil"];


/// The only commands a text may give: each one shows something and changes nothing.
const COMMANDS: [&str; 7] = [
    "who",
    "top",
    "df -h",
    "getent passwd",
    "sudo docker ps",
    "sudo docker compose --profile passkey ps",
    "sudo docker compose --profile passkey logs --tail 50 zitadel",
];


const COMMAND_WORDS: [&str; 6] = ["sudo", "docker", "df", "getent", "rm", "systemctl"];


/// Words of a program that a text repeats as they are shown.
const SHOWN_WORDS: [&str; 4] = ["whoami", "unavailable", "unhealthy", "restarting"];


/// The pages a text sends the reader to, by their key in the web pages.
const PAGES: [(&str, &str, &str); 6] = [
    ("nav_alerts", "Alerts", "Alertes"),
    ("nav_hosts", "Hosts", "Hôtes"),
    ("nav_events", "Events", "Événements"),
    ("nav_certs", "Certificates", "Certificats"),
    ("nav_assets", "Assets", "Actifs"),
    ("nav_compliance", "Compliance", "Conformité"),
];


const MAX_SOURCE_DEPTH: usize = 6;


const MESSAGE_CHARS: usize = 700;


/// The time line of the message, and the names of the machine and of the account cut to 64 characters.
const TIME_LINE_CHARS: usize = 60;


const NAME_CHARS: usize = 64;


#[derive(Deserialize)]
struct SigmaDocument {
    id: String,
    correlation: Option<serde::de::IgnoredAny>,
}


#[derive(Deserialize)]
struct Named {
    id: String,
}


#[derive(Deserialize)]
struct MetricRules {
    rules: Vec<Named>,
}


#[derive(Deserialize)]
struct Packs {
    packs: Vec<Named>,
}


#[derive(Deserialize)]
struct Check {
    kind: String,
}


#[derive(Deserialize)]
struct Checks {
    checks: Vec<Check>,
}


fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}


fn meanings() -> Result<Meanings, core_config::error::ConfigError> {
    parse_meanings(TABLE, TABLE_FILE)
}


fn correlations() -> Result<Vec<String>, serde_saphyr::Error> {
    let documents: Vec<SigmaDocument> = serde_saphyr::from_multiple(DETECTION)?;
    Ok(documents
        .into_iter()
        .filter(|document| document.correlation.is_some())
        .map(|document| document.id)
        .collect())
}


/// The ids of the other shipped files: metric rules, hunts and kinds of checks.
fn file_rules() -> Result<Vec<String>, serde_saphyr::Error> {
    let metrics: MetricRules = serde_saphyr::from_str(METRICS)?;
    let checks: Checks = serde_saphyr::from_str(SYNTHETIC)?;
    let packs: Vec<Packs> = PACKS.iter().map(|(_, text)| serde_saphyr::from_str(text)).collect::<Result<_, _>>()?;
    let hunts = packs.into_iter().flat_map(|file| file.packs).map(|pack| format!("hunt.{}", pack.id));
    Ok(metrics
        .rules
        .into_iter()
        .map(|rule| format!("metric.{}", rule.id))
        .chain(checks.checks.into_iter().map(|check| format!("synthetic.{}", check.kind)))
        .chain(hunts)
        .collect())
}


fn code_rules() -> impl Iterator<Item = (&'static str, &'static str)> {
    CODE_RULES.into_iter().chain([SYNTHETIC_PREFIX])
}


fn is_prefix(id: &str) -> bool {
    id.ends_with(['.', ':'])
}


fn key_of(entry: &Entry) -> &str {
    entry.rule.as_deref().or(entry.family.as_deref()).unwrap_or("")
}


fn texts(words: &Words) -> impl Iterator<Item = &str> {
    words.title.iter().chain([&words.meaning, &words.action]).map(String::as_str)
}


/// Every text of the table with the key of its entry and the marks its language quotes with.
fn all_texts(table: &Meanings) -> Vec<(&str, &str, (char, char))> {
    table
        .entries
        .iter()
        .flat_map(|entry| {
            let english = texts(&entry.en).map(move |text| (key_of(entry), text, ('“', '”')));
            english.chain(texts(&entry.fr).map(move |text| (key_of(entry), text, ('«', '»'))))
        })
        .collect()
}


/// The parts of a text between quotation marks, and what is left without them.
fn split_quotes(text: &str, marks: (char, char)) -> (Vec<&str>, String) {
    let (open, close) = marks;
    let mut pieces = text.split(open);
    let head = pieces.next().unwrap_or("").to_owned();
    pieces.fold((Vec::new(), head), |(mut quoted, rest), piece| {
        let (inside, after) = piece.split_once(close).unwrap_or((piece, ""));
        quoted.push(inside.trim_matches(['\u{a0}', ' ']));
        (quoted, rest + after)
    })
}


/// The text of every Rust source of a crate, without its doc comments.
fn sources(package: &Path) -> Result<String, Box<dyn std::error::Error>> {
    let mut text = String::new();
    let mut directories = vec![package.join("src")];
    for _ in 0..MAX_SOURCE_DEPTH {
        let mut deeper = Vec::new();
        for path in directories.iter().filter(|path| path.is_dir()) {
            for item in std::fs::read_dir(path)? {
                let found = item?.path();
                if found.is_dir() {
                    deeper.push(found);
                } else if found.extension().is_some_and(|extension| extension == "rs") {
                    let code = std::fs::read_to_string(&found)?;
                    code.lines()
                        .filter(|line| !line.trim_start().starts_with("//"))
                        .for_each(|line| text.extend([line, "\n"]));
                }
            }
        }
        directories = deeper;
    }
    assert!(directories.is_empty(), "{} has sources deeper than this test reads", package.display());
    Ok(text)
}


fn every_source() -> Result<BTreeMap<String, String>, Box<dyn std::error::Error>> {
    let mut found = BTreeMap::new();
    for item in std::fs::read_dir(root().join("crates"))? {
        let package = item?;
        found.insert(package.file_name().to_string_lossy().into_owned(), sources(&package.path())?);
    }
    Ok(found)
}


/// Whether the code names `word` as a whole identifier start (`is_alert_id(` is not `alert_id(`).
fn names(code: &str, word: &str) -> bool {
    code.match_indices(word).any(|(at, _)| {
        !code
            .get(..at)
            .is_some_and(|before| before.ends_with(|last: char| last.is_alphanumeric() || last == '_'))
    })
}


/// The ids held by the one-line text constants whose name has `RULE`.
fn declared_rules(code: &str) -> BTreeSet<&str> {
    code.lines()
        .filter_map(|line| line.split_once("const ")?.1.split_once(": &str = \""))
        .filter(|(name, _)| name.contains("RULE"))
        .filter_map(|(_, rest)| rest.split_once('"').map(|(value, _)| value))
        .filter(|value| value.contains(['.', ':']) && !value.contains(' ') && !value.starts_with('.'))
        .collect()
}


#[test]
fn the_shipped_file_loads() -> TestResult {
    assert_eq!(load_meanings(&root().join(TABLE_FILE))?, meanings()?);
    Ok(())
}


#[test]
fn every_correlation_of_the_house_has_an_entry_of_its_own() -> TestResult {
    let table = meanings()?;
    let own: BTreeSet<&str> = table.entries.iter().filter_map(|entry| entry.rule.as_deref()).collect();
    let found = correlations()?;
    let missing: Vec<&String> = found.iter().filter(|id| !own.contains(id.as_str())).collect();
    assert!(!found.is_empty());
    assert!(
        missing.is_empty(),
        "no words for {missing:?}: add to {TABLE_FILE} one entry `rule: <id>` for each, in both languages"
    );
    Ok(())
}


#[test]
fn every_other_rule_that_can_raise_an_alert_has_its_words() -> TestResult {
    let table = meanings()?;
    let from_code = code_rules().map(|(_, id)| if is_prefix(id) { format!("{id}any") } else { id.to_owned() });
    let missing: Vec<String> = file_rules()?
        .into_iter()
        .chain(from_code)
        .filter(|id| entry_of(&table, id).is_none())
        .collect();
    assert!(
        missing.is_empty(),
        "no words for {missing:?}: add to {TABLE_FILE} one entry `rule` or `family` for each, in both languages"
    );
    Ok(())
}


#[test]
fn no_words_are_left_for_a_rule_that_nothing_writes() -> TestResult {
    let table = meanings()?;
    let written: BTreeSet<String> = correlations()?
        .into_iter()
        .chain(file_rules()?)
        .chain(code_rules().map(|(_, id)| id.to_owned()))
        .collect();
    let dead: Vec<&str> = table.entries.iter().map(key_of).filter(|key| !written.contains(*key)).collect();
    assert!(dead.is_empty(), "nothing writes {dead:?}: remove these entries from {TABLE_FILE}");
    Ok(())
}


#[test]
fn every_hunt_pack_on_the_disk_is_read_here() -> TestResult {
    let listed: BTreeSet<String> = std::fs::read_dir(root().join("deploy/compose/config/hunt-packs"))?
        .map(|item| item.map(|found| found.file_name().to_string_lossy().into_owned()))
        .collect::<Result<_, _>>()?;
    let included: BTreeSet<String> = PACKS.iter().map(|(name, _)| (*name).to_owned()).collect();
    assert_eq!(
        listed, included,
        "add the new hunt pack to PACKS in tests/suite/shipped.rs, and its words to {TABLE_FILE}"
    );
    Ok(())
}


#[test]
fn the_crates_that_raise_alerts_and_their_rules_are_all_listed() -> TestResult {
    let code = every_source()?;
    let raising: BTreeSet<&str> = code
        .iter()
        .filter(|(_, text)| ["insert_alerts", "alert_id(", "INSERT INTO alerts"].iter().any(|word| names(text, word)))
        .map(|(name, _)| name.as_str())
        .collect();
    assert_eq!(
        raising,
        BTreeSet::from(PRODUCERS),
        "a crate raises alerts: list it in PRODUCERS with its ids in CODE_RULES"
    );
    let with_rules: BTreeSet<&str> = code_rules().map(|(package, _)| package).collect();
    assert_eq!(with_rules, BTreeSet::from(PRODUCERS));
    for (package, id) in code_rules() {
        let held = code.get(package).is_some_and(|text| text.contains(&format!("\"{id}\"")));
        assert!(
            held,
            "crates/{package} no longer writes {id}: remove it from CODE_RULES and from {TABLE_FILE}"
        );
    }
    let listed: BTreeSet<&str> = code_rules().map(|(_, id)| id).chain(NOT_ALERT_RULES).collect();
    for package in PRODUCERS {
        let declared = declared_rules(code.get(package).ok_or(package)?);
        let unknown: Vec<&&str> = declared.iter().filter(|id| !listed.contains(**id)).collect();
        assert!(
            unknown.is_empty(),
            "crates/{package} declares {unknown:?}: add it to CODE_RULES and its words to {TABLE_FILE}"
        );
    }
    Ok(())
}


#[test]
fn a_text_says_this_machine_only_when_the_alert_carries_it() -> TestResult {
    let table = meanings()?;
    for (key, text, _) in all_texts(&table) {
        let says = MACHINE_WORDS.iter().any(|words| text.to_lowercase().contains(words));
        assert!(
            !says || WITH_MACHINE.contains(&key),
            "{key}: the alert may not name the machine or the device: {text}"
        );
    }
    let keys: BTreeSet<&str> = table.entries.iter().map(key_of).collect();
    assert!(
        WITH_MACHINE.iter().all(|key| keys.contains(key)),
        "WITH_MACHINE lists a rule without words"
    );
    Ok(())
}


/// The numbers of a command of `COMMANDS` are not limits.
#[test]
fn no_text_repeats_a_number() -> TestResult {
    let table = meanings()?;
    for (key, text, marks) in all_texts(&table) {
        let (quoted, rest) = split_quotes(text, marks);
        let counted = quoted.into_iter().filter(|part| !COMMANDS.contains(part)).chain([rest.as_str()]);
        assert!(
            !counted.flat_map(str::chars).any(char::is_numeric),
            "{key}: a limit is changed without this text: {text}"
        );
    }
    Ok(())
}


#[test]
fn a_quoted_part_is_a_known_command_a_page_or_a_shown_word() -> TestResult {
    let table = meanings()?;
    let pages: Vec<&str> = PAGES.iter().flat_map(|(_, english, french)| [*english, *french]).collect();
    for (key, text, marks) in all_texts(&table) {
        let (quoted, rest) = split_quotes(text, marks);
        for part in quoted {
            let known = COMMANDS.contains(&part) || SHOWN_WORDS.contains(&part) || pages.contains(&part);
            assert!(known, "{key}: {part:?} is not a listed command, page or word");
        }
        assert!(
            !rest.split_whitespace().any(|word| COMMAND_WORDS.contains(&word)),
            "{key}: a command stands without quotation marks: {rest}"
        );
        assert!(
            !text.contains("docker compose") || text.contains("deploy/compose"),
            "{key}: the folder of the command is missing"
        );
    }
    assert!(COMMANDS.iter().all(|command| command.is_ascii()));
    Ok(())
}


#[test]
fn the_pages_named_by_the_texts_have_that_name() -> TestResult {
    let strings = std::fs::read_to_string(root().join("crates/web-ui/src/strings.rs"))?;
    for (key, english, french) in PAGES {
        for name in [english, french] {
            assert!(
                strings.contains(&format!("(\"{key}\", \"{name}\")")),
                "the page {name} was renamed: change {TABLE_FILE} too"
            );
        }
    }
    Ok(())
}


#[test]
fn french_marks_are_held_by_a_space_that_does_not_break() -> TestResult {
    let table = meanings()?;
    for text in table.entries.iter().flat_map(|entry| texts(&entry.fr)) {
        let characters: Vec<char> = text.chars().collect();
        for (index, character) in characters.iter().enumerate() {
            let before = index.checked_sub(1).and_then(|at| characters.get(at));
            let after = characters.get(index + 1);
            assert!(!matches!(character, ':' | ';' | '?' | '!' | '»') || before == Some(&'\u{a0}'), "{text}");
            assert!(*character != '«' || after == Some(&'\u{a0}'), "{text}");
        }
    }
    Ok(())
}


/// The lines around the words, each at its bound: time, level, machine, account, then the label of the action and seven line breaks.
fn frame_chars() -> usize {
    let labels = ["Gravité : information", "Machine : ", "Compte : ", "À faire : ", "\n\n\n\n\n\n\n"];
    TIME_LINE_CHARS + NAME_CHARS + NAME_CHARS + labels.iter().map(|label| label.chars().count()).sum::<usize>()
}


#[test]
fn a_message_at_every_bound_keeps_its_action_whole() -> TestResult {
    let bounds = MAX_TITLE_CHARS + MAX_MEANING_CHARS + MAX_ACTION_CHARS;
    assert!(bounds + frame_chars() <= MESSAGE_CHARS, "{}", bounds + frame_chars());
    let table = meanings()?;
    for entry in &table.entries {
        for words in [&entry.en, &entry.fr] {
            let length = texts(words).map(|text| text.chars().count()).sum::<usize>();
            assert!(length + frame_chars() <= MESSAGE_CHARS, "{}: {length}", key_of(entry));
        }
    }
    Ok(())
}
