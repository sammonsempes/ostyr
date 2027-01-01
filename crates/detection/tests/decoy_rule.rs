#![cfg(unix)]

#[path = "rule_pack_support/types.rs"]
mod types;


use std::fs;
use std::path::Path;
use stream_correlation::pack_reload::load_pack;
use tempfile::{tempdir_in, TempDir};
use types::TestResult;


fn scratch() -> Result<TempDir, std::io::Error> {
    tempdir_in(env!("CARGO_TARGET_TMPDIR"))
}


fn put(dir: &Path, name: &str, text: &str) -> TestResult {
    fs::write(dir.join(name), text)?;
    Ok(())
}


const SHIPPED_MAPPING: &str = include_str!("../../../deploy/compose/config/detection-mapping.yaml");


const SHIPPED_RULES: &str = include_str!("../../../deploy/compose/config/detection-rules.yaml");


const DECOY_OPEN: &str = r#"{"@timestamp":"2026-12-19T10:00:00Z","ecs":{"version":"8.11"},"event":{"id":"d1","kind":"event","category":["file"],"type":["access"],"action":"open","dataset":"ostyr.file"},"file":{"path":"/tmp/anything","inode":"7","device":1},"ostyr":{"file":{"decoy":1}},"host":{"name":"h1"}}"#;


const DECOY_LOST: &str = r#"{"@timestamp":"2026-12-19T10:00:01Z","ecs":{"version":"8.11"},"event":{"id":"d2","kind":"event","category":["file"],"type":["access"],"action":"open","dataset":"ostyr.file"},"message":"decoy index 0 opened 3 times, records lost","ostyr":{"file":{"decoy":1}},"host":{"name":"h1"}}"#;


const PLAIN_OPEN: &str = r#"{"@timestamp":"2026-12-19T10:00:02Z","ecs":{"version":"8.11"},"event":{"id":"d3","kind":"event","category":["file"],"type":["access"],"action":"open","dataset":"ostyr.file"},"file":{"path":"/root/.aws/credentials","inode":"7","device":1},"host":{"name":"h1"}}"#;


const PATH_NAMED_PLAIN: &str = r#"{"@timestamp":"2026-12-19T10:00:03Z","ecs":{"version":"8.11"},"event":{"id":"d4","kind":"event","category":["file"],"type":["access"],"action":"open","dataset":"ostyr.file"},"file":{"path":"/root/passwords.kdbx","inode":"9","device":1},"ostyr":{"file":{"decoy":0}},"host":{"name":"h1"}}"#;


const TMP_PROCESS: &str = r#"{"@timestamp":"2026-12-19T10:00:04Z","ecs":{"version":"8.11"},"event":{"id":"p1","kind":"event","category":["process"]},"process":{"executable":"/tmp/x","name":"x"},"host":{"name":"h1"}}"#;


const CONTAINER_TAIL: &str = r#","container":{"id":"c0ffee","runtime":"docker"}"#;


fn process_named(id: &str, name: &str, container: &str) -> String {
    format!(
        r#"{{"@timestamp":"2026-12-19T10:00:06Z","ecs":{{"version":"8.11"}},"event":{{"id":"{id}","kind":"event","category":["process"]}},"process":{{"name":"{name}"}},"host":{{"name":"h1"}}{container}}}"#
    )
}


const ALERT_EVENT: &str = r#"{"@timestamp":"2026-12-19T10:00:07Z","ecs":{"version":"8.11"},"event":{"id":"i1","kind":"event","category":["network"]},"rule":{"name":"ET probe"},"host":{"name":"h1"}}"#;


const CANARY_HIT: &str = r#"{"@timestamp":"2026-12-19T10:00:08Z","ecs":{"version":"8.11"},"event":{"id":"k1","kind":"event","category":["network"],"dataset":"collector.canary_hit"},"source":{"ip":"10.99.0.2"},"destination":{"port":23}}"#;


const CANARY_SUMMARY: &str = r#"{"@timestamp":"2026-12-19T10:00:09Z","ecs":{"version":"8.11"},"event":{"id":"k2","kind":"event","category":["network"],"dataset":"collector.canary_summary"}}"#;


const SERIOUS_ALERT: &str = r#"{"@timestamp":"2026-12-19T10:00:07Z","ecs":{"version":"8.11"},"event":{"id":"i2","kind":"event","category":["network"],"severity":1},"rule":{"name":"ET virus"},"host":{"name":"h1"}}"#;


const COLLECTOR_FAILED: &str = r#"{"@timestamp":"2026-12-19T10:00:08Z","ecs":{"version":"8.11"},"event":{"kind":"event","category":["host"],"dataset":"journald.journal"},"process":{"pid":1},"host":{"name":"h1"},"message":"ostyr-site-kea.service: Failed with result 'exit-code'."}"#;


const SETTING_REFUSED: &str = r#"{"@timestamp":"2026-12-19T10:00:08Z","ecs":{"version":"8.11"},"event":{"kind":"event","category":["host"],"dataset":"docker.log"},"container":{"id":"c0ffee","name":"ostyr-platform-1","runtime":"docker"},"host":{"name":"h1"},"message":"{\"level\":\"ERROR\",\"message\":\"configuration reload refused, old configuration kept\",\"reason\":\"x\"}"}"#;


/// The case, the rule, the word of the agent and the file of each rule of the file watch.
const FILE_WATCH: [(&str, &str, &str, &str); 7] = [
    ("changed", "file-changed-seen", "fim_change", "/etc/sudoers"),
    ("service", "service-file-changed-seen", "fim_change", "/etc/systemd/system/x.service"),
    ("container", "file-changed-from-container-seen", "fim_container_host", "/etc/sudoers"),
    ("user", "file-changed-by-user-seen", "fim_non_root", "/etc/sudoers"),
    ("blind", "file-watch-blind-seen", "fim_blind", "/etc/sudoers"),
    ("cut", "file-records-cut-seen", "fim_records_cut", "/etc/sudoers"),
    ("uncertain", "file-change-uncertain-seen", "fim_uncertain", "/etc/sudoers"),
];


/// Who comes in and what is switched off, in the same form as the ways back.
const COMES_IN: [(&str, &str, &str); 8] = [
    (
        "webtool",
        "web-user-ran-tool-seen",
        r#""event":{"category":["process"]},"process":{"executable":"/usr/bin/id","name":"id","real_user":{"id":"33"}}"#,
    ),
    (
        "keylogin",
        "ssh-key-login-from-internet-seen",
        r#""event":{"category":["authentication"],"dataset":"journald.syslog","action":"ssh_login_key","outcome":"success"},"source":{"ip":"203.0.113.10"}"#,
    ),
    (
        "stopped",
        "watched-unit-stopped-seen",
        r#""event":{"category":["host"],"dataset":"ostyr.watched_unit","action":"suricata_stopped"},"service":{"name":"suricata.service"}"#,
    ),
    (
        "unknown",
        "watched-unit-unknown-seen",
        r#""event":{"category":["host"],"dataset":"ostyr.watched_unit","action":"suricata_unknown"},"service":{"name":"suricata.service"}"#,
    ),
    (
        "disks",
        "disks-unread-seen",
        r#""event":{"category":["host"],"dataset":"ostyr.agent.disks","action":"disks_unread"}"#,
    ),
    (
        "tamper",
        "agent-tamper-seen",
        r#""event":{"category":["host"],"dataset":"ostyr.tamper","action":"stop_refused"}"#,
    ),
    (
        "failing",
        "disk-failing-seen",
        r#""event":{"category":["host"],"dataset":"ostyr.disks","action":"raid_degraded"},"message":"array md0 runs with 1 disk missing""#,
    ),
    (
        "worn",
        "disk-worn-seen",
        r#""event":{"category":["host"],"dataset":"ostyr.disks","action":"disk_worn"},"message":"disk /dev/sda shows wear or past errors""#,
    ),
];


/// A way back into the machine or a hidden program: the case, the rule, and the line without its time and its machine.
const WAYS_BACK: [(&str, &str, &str); 5] = [
    (
        "startup",
        "start-up-file-written-seen",
        r#""event":{"category":["file"],"action":"file_created"},"file":{"path":"/etc/cron.d/x"}"#,
    ),
    (
        "shellfile",
        "shell-start-file-written-seen",
        r#""event":{"category":["file"],"action":"file_rewritten"},"file":{"path":"/root/.bashrc"}"#,
    ),
    (
        "boxed",
        "container-wrote-start-up-file-seen",
        r#""event":{"category":["file"],"action":"file_created"},"file":{"path":"/host/etc/cron.d/x"},"ostyr":{"file":{"other_mount":1}}"#,
    ),
    (
        "private",
        "start-up-file-in-private-view-seen",
        r#""event":{"category":["file"],"action":"file_created"},"file":{"path":"/etc/cron.d/x"},"ostyr":{"file":{"other_mount":1}}"#,
    ),
    (
        "hidden",
        "tmp-process-resolved-seen",
        r#""event":{"category":["process"]},"process":{"executable":"./x","name":"x"},"ostyr":{"exec":{"paths":["/tmp/x"]}}"#,
    ),
];


/// The lines on the health of the agent: the case, the rule, how many lines raise it, the category, the dataset with its action, and the fields of its own.
const AGENT_HEALTH: [(&str, &str, usize, &str, &str, &str); 9] = [
    (
        "old",
        "suricata-rules-old-seen",
        1,
        "host",
        r#"ostyr.suricata_rules","action":"rules_old"#,
        "{}",
    ),
    (
        "sightless",
        "probe-blind-seen",
        1,
        "process",
        "ostyr.exec_probe.status",
        r#"{"exec_probe":{"state":"stalled"}}"#,
    ),
    (
        "unsure",
        "probe-unsure-seen",
        DOUBTFUL_LINES,
        "file",
        "ostyr.file_probe.status",
        r#"{"file_probe":{"state":"unconfirmed"}}"#,
    ),
    (
        "loses",
        "probe-loses-seen",
        1,
        "process",
        "ostyr.exec_probe.status",
        r#"{"exec_probe":{"limited":80032}}"#,
    ),
    (
        "watched",
        "probe-loses-watched-seen",
        1,
        "file",
        "ostyr.file_probe.status",
        r#"{"file_probe":{"watched_spool_full":3}}"#,
    ),
    (
        "source",
        "source-refused-seen",
        1,
        "host",
        r#"ostyr.agent.source","action":"source_refused"#,
        r#"{"agent":{"source":{"name":"journal"}}}"#,
    ),
    (
        "gap",
        "source-gap-seen",
        1,
        "host",
        r#"ostyr.agent.source","action":"source_gap"#,
        r#"{"agent":{"source":{"name":"journal"}}}"#,
    ),
    (
        "contacts",
        "remote-addresses-cut-seen",
        1,
        "network",
        r#"suricata.remote_capped","action":"remote_out_capped"#,
        "{}",
    ),
    (
        "arrivals",
        "remote-addresses-in-cut-seen",
        1,
        "network",
        r#"suricata.remote_capped","action":"remote_in_capped"#,
        "{}",
    ),
];


const DOUBTFUL_LINES: usize = 10;


const REFUSALS: usize = 10;


const REFUSALS_BEFORE_GUESS: usize = 5;


fn login(outcome: &str, second: usize) -> String {
    format!(
        r#"{{"@timestamp":"2026-12-19T10:00:{second:02}Z","ecs":{{"version":"8.11"}},"event":{{"kind":"event","category":["authentication"],"dataset":"journald.syslog","action":"ssh_login_password","outcome":"{outcome}"}},"source":{{"ip":"192.0.2.7"}},"host":{{"name":"h1"}}}}"#
    )
}


fn refusals(count: usize) -> String {
    (0..count).map(|second| format!("{}\n", login("failure", second))).collect()
}


fn watched(action: &str, path: &str) -> String {
    format!(
        r#"{{"@timestamp":"2026-12-19T10:00:09Z","ecs":{{"version":"8.11"}},"event":{{"kind":"agent.fim","category":["file"],"dataset":"ostyr.fim","action":"{action}"}},"file":{{"path":"{path}"}},"process":{{"executable":"/usr/bin/vim"}},"user":{{"id":"0"}},"container":{{"id":"c0ffee"}},"host":{{"name":"h1"}}}}"#
    )
}


fn health(category: &str, dataset: &str, own: &str) -> String {
    format!(
        r#"{{"@timestamp":"2026-12-19T10:00:09Z","ecs":{{"version":"8.11"}},"event":{{"category":["{category}"],"dataset":"{dataset}"}},"ostyr":{own},"host":{{"name":"h1"}}}}"#
    )
}


fn case(name: &str, rule: &str, count: u32) -> String {
    format!("  - name: {name}\n    events: {name}.jsonl\n    expect:\n      - rule: {rule}\n        count: {count}\n")
}


fn write_pack(pack: &Path, rules: &str, mapping: &str, flagged: &str, flagged_count: u32) -> TestResult {
    let manifest = format!(
        "mapping: ecs.yaml\nrules:\n  - rules.yml\ncorpus:\n{}{}{}",
        case("flagged", "decoy-file-opened-seen", flagged_count),
        case("plain", "decoy-file-opened-seen", 0),
        case("tmp", "tmp-process-seen", 1),
    ) + &case("ids", "ids-alert-seen", 1)
        + &case("escape", "container-escape-tool-seen", 1)
        + &case("shell", "container-shell-seen", 1)
        + &case("account", "account-change-seen", 1)
        + &case("canary", "canary-hit-seen", 1)
        + &case("summary", "canary-summary-seen", 1)
        + &case("serious", "ids-alert-high-seen", 1)
        + &case("packages", "container-package-manager-seen", 1)
        + &case("collector", "site-collector-failed-seen", 1)
        + &case("refused", "ssh-password-refused-seen", 1)
        + &case("guessed", "ssh-password-guessed", 1)
        + &case("setting", "setting-refused-seen", 1)
        + &FILE_WATCH.iter().map(|(name, rule, _, _)| case(name, rule, 1)).collect::<String>()
        + &AGENT_HEALTH.iter().map(|(name, rule, ..)| case(name, rule, 1)).collect::<String>()
        + &WAYS_BACK
            .iter()
            .chain(&COMES_IN)
            .map(|(name, rule, _)| case(name, rule, 1))
            .collect::<String>();
    fs::create_dir_all(pack)?;
    put(pack, "pack.yaml", &manifest)?;
    put(pack, "ecs.yaml", mapping)?;
    put(pack, "rules.yml", rules)?;
    put(pack, "flagged.jsonl", &format!("{flagged}\n"))?;
    put(pack, "plain.jsonl", &format!("{PLAIN_OPEN}\n{PATH_NAMED_PLAIN}\n"))?;
    put(pack, "tmp.jsonl", &format!("{TMP_PROCESS}\n"))?;
    put(pack, "ids.jsonl", &format!("{ALERT_EVENT}\n"))?;
    put(pack, "escape.jsonl", &format!("{}\n", process_named("e1", "chroot", CONTAINER_TAIL)))?;
    put(pack, "shell.jsonl", &format!("{}\n", process_named("e2", "sh", CONTAINER_TAIL)))?;
    put(pack, "canary.jsonl", &format!("{CANARY_HIT}\n"))?;
    put(pack, "summary.jsonl", &format!("{CANARY_SUMMARY}\n"))?;
    put(pack, "account.jsonl", &format!("{}\n", process_named("e3", "useradd", "")))?;
    put(pack, "serious.jsonl", &format!("{SERIOUS_ALERT}\n"))?;
    put(pack, "packages.jsonl", &format!("{}\n", process_named("e4", "apk", CONTAINER_TAIL)))?;
    put(pack, "collector.jsonl", &format!("{COLLECTOR_FAILED}\n"))?;
    put(pack, "setting.jsonl", &format!("{SETTING_REFUSED}\n"))?;
    FILE_WATCH
        .into_iter()
        .try_for_each(|(name, _, action, path)| put(pack, &format!("{name}.jsonl"), &format!("{}\n", watched(action, path))))?;
    AGENT_HEALTH.into_iter().try_for_each(|(name, _, lines, category, dataset, own)| {
        let line = format!("{}\n", health(category, dataset, own));
        put(pack, &format!("{name}.jsonl"), &line.repeat(lines))
    })?;
    WAYS_BACK.into_iter().chain(COMES_IN).try_for_each(|(name, _, own)| {
        let line = format!(r#"{{"@timestamp":"2026-12-19T10:00:09Z","ecs":{{"version":"8.11"}},{own},"host":{{"name":"h1"}}}}"#);
        put(pack, &format!("{name}.jsonl"), &format!("{line}\n"))
    })?;
    put(pack, "refused.jsonl", &refusals(REFUSALS))?;
    put(
        pack,
        "guessed.jsonl",
        &format!("{}{}\n", refusals(REFUSALS_BEFORE_GUESS), login("success", REFUSALS_BEFORE_GUESS)),
    )
}


#[test]
fn the_shipped_rules_alert_on_a_decoy_open_and_on_the_records_lost_line_only() -> TestResult {
    let dir = scratch()?;
    let pack = dir.path().join("pack");
    write_pack(&pack, SHIPPED_RULES, SHIPPED_MAPPING, DECOY_OPEN, 1)?;
    assert!(!load_pack(&pack)?.correlations.is_empty());
    write_pack(&pack, SHIPPED_RULES, SHIPPED_MAPPING, DECOY_LOST, 1)?;
    load_pack(&pack)?;
    Ok(())
}


#[test]
fn a_rule_on_the_opener_path_instead_of_the_flag_is_caught() -> TestResult {
    let dir = scratch()?;
    let pack = dir.path().join("pack");
    let mutant = SHIPPED_RULES.replace("    Decoy: 1\n", "    TargetFilename: /root/.aws/credentials\n");
    assert_ne!(mutant, SHIPPED_RULES);
    write_pack(&pack, &mutant, SHIPPED_MAPPING, DECOY_OPEN, 1)?;
    assert!(load_pack(&pack).is_err());
    Ok(())
}


#[test]
fn a_rule_that_alerts_on_every_file_open_is_caught() -> TestResult {
    let dir = scratch()?;
    let pack = dir.path().join("pack");
    let mutant = SHIPPED_RULES.replace("    Decoy: 1\n", "    TargetFilename|startswith: /\n");
    write_pack(&pack, &mutant, SHIPPED_MAPPING, DECOY_OPEN, 1)?;
    assert!(load_pack(&pack).is_err());
    Ok(())
}


#[test]
fn a_mapping_without_the_flag_is_refused() -> TestResult {
    let dir = scratch()?;
    let pack = dir.path().join("pack");
    let mapping = SHIPPED_MAPPING.replace("      Decoy: ostyr.file.decoy\n", "");
    assert_ne!(mapping, SHIPPED_MAPPING);
    write_pack(&pack, SHIPPED_RULES, &mapping, DECOY_OPEN, 1)?;
    assert!(load_pack(&pack).is_err());
    Ok(())
}
