//! The rules on a way back into a machine and on a program hidden in a temporary folder, as compose ships them, on lines that a real agent wrote.
#![cfg(unix)]

#[path = "first_rules/types.rs"]
mod types;


use serde_json::{json, Value};
use sigma_sql::mapping::parse_mapping;
use std::collections::BTreeMap;
use stream_correlation::engine::step_received;
use stream_correlation::ruleset::{parse_ruleset, RuleSet};
use stream_correlation::types::RuleTexts;
use stream_correlation::window::State;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use types::{Seen, TestError, TestResult};


const SHIPPED_MAPPING: &str = include_str!("../../../deploy/compose/config/detection-mapping.yaml");


const SHIPPED_RULES: &str = include_str!("../../../deploy/compose/config/detection-rules.yaml");


/// Lines of the spool of the agent of `client`, from the lab of R01CB9: a file made and one written again, by the machine and by a container, and a start.
const AGENT_LINES: &str = include_str!("fixtures/way-back.jsonl");


const START_MS: i64 = 1_797_760_800_000;


const NANOS_PER_MS: i128 = 1_000_000;


const SECOND_MS: i64 = 1_000;


const FIVE_MINUTES_MS: i64 = 300_000;


const HOUR_MS: i64 = 3_600_000;


const START: &str = "start-up-file-written-seen";


const SHELL: &str = "shell-start-file-written-seen";


const BOX: &str = "container-wrote-start-up-file-seen";


const VIEW: &str = "start-up-file-in-private-view-seen";


const HIDDEN: &str = "tmp-process-resolved-seen";


const TYPED: &str = "tmp-process-seen";


const JUDGED: [&str; 6] = [START, SHELL, BOX, VIEW, HIDDEN, TYPED];


const CREATED: &str = "file_created";


const REWRITTEN: &str = "file_rewritten";


const BOTH: [&str; 2] = [CREATED, REWRITTEN];


const OPEN: &str = "open";


const FOLDERS: [&str; 8] = [
    "/etc/cron.d/",
    "/etc/cron.hourly/",
    "/etc/cron.daily/",
    "/etc/cron.weekly/",
    "/etc/cron.monthly/",
    "/etc/pam.d/",
    "/etc/profile.d/",
    "/etc/update-motd.d/",
];


const OPEN_FOLDERS: [&str; 3] = ["/tmp/", "/dev/shm/", "/var/tmp/"];


const NAMES: [&str; 9] = [
    "/home/alice/.ssh/authorized_keys",
    "/home/alice/.ssh/authorized_keys2",
    "/var/lib/git/.ssh/authorized_keys",
    "/var/www/.ssh/authorized_keys",
    "/var/www/.ssh/authorized_keys2",
    "/root/.ssh/authorized_keys",
    "/root/.ssh/authorized_keys2",
    "/var/spool/cron/crontabs/alice",
    "/var/spool/cron/alice",
];


/// Told of a container only, in a folder that looks like the disk of a machine.
const HOST_NAMES: [&str; 5] = [
    "/etc/crontab",
    "/etc/ld.so.preload",
    "/etc/sudoers.d/x",
    "/etc/ssh/sshd_config.d/x.conf",
    "/etc/systemd/system/x.service",
];


/// Told of a container that writes one again: an image that is built brings its own.
const ACCOUNT_FILES: [&str; 5] = ["/etc/passwd", "/etc/shadow", "/etc/group", "/etc/sudoers", "/etc/ssh/sshd_config"];


const UNPACKED: [&str; 7] = [
    "/tmp/containerd-mount1",
    "/var/lib/docker/overlay2/x/diff",
    "/var/lib/containerd/x/fs",
    "/var/lib/buildkit/x",
    "/var/lib/containers/storage/x",
    "/var/snap/docker/x",
    "/var/snap/lxd/x",
];


const SHELL_FILES: [&str; 7] = [".bashrc", ".bash_profile", ".bash_login", ".profile", ".zshrc", ".zprofile", ".zshenv"];


const TEMPORARY: [&str; 4] = [
    "/etc/cron.d/x.dpkg-new",
    "/etc/cron.daily/x.dpkg-tmp",
    "/etc/pam.d/common-auth.pam-new",
    "/var/spool/cron/crontabs/tmp.Ab12Xy",
];


const LIKE_TEMPORARY: [&str; 5] = [
    "/etc/cron.d/x.dpkg-new.sh",
    "/etc/cron.d/x.dpkg-tmp1",
    "/etc/pam.d/x.pam-new1",
    "/var/spool/cron/crontabs/tmp.a.b",
    "/var/spool/cron/crontabs/tmp",
];


const NEAR_MISSES: [&str; 9] = [
    "/etc/cron.dx/x",
    "/etc/cron.allow",
    "/srv/etc.d/cron.d/x",
    "/home/alice/b/.ssh/authorized_keys",
    "/home/alice/.ssh/authorized_keys3",
    "/data/git/.ssh/authorized_keys",
    "/var/www/html/.ssh/authorized_keys",
    "/home/alice/.bashrcx",
    "/home/alice/b/.bashrc",
];


/// One written file and the only rule that tells it.
struct Write {
    marked: bool,
    action: &'static str,
    path: String,
    rule: Option<&'static str>,
}


/// One start: the name as it was typed, what the agent found behind it, and the only rule that tells it.
struct Start {
    typed: &'static str,
    paths: &'static [&'static str],
    rule: Option<&'static str>,
}


const STARTS: [Start; 20] = [
    start("./x", &["/tmp/x"], Some(HIDDEN)),
    start("./x", &["/dev/shm/x"], Some(HIDDEN)),
    start("./x", &["/var/tmp/x"], Some(HIDDEN)),
    start("//tmp/a/x", &["/tmp/a/x"], Some(HIDDEN)),
    start("/home/alice/link", &["/tmp/x"], Some(HIDDEN)),
    start("./x", &["/tmp/x (deleted)"], Some(HIDDEN)),
    start("./s", &["/usr/bin/dash", "/tmp/s"], Some(HIDDEN)),
    start("/tmpx/link", &["/tmp/x"], Some(HIDDEN)),
    start("/dev/shmx/link", &["/tmp/x"], Some(HIDDEN)),
    start("/var/tmpx/link", &["/tmp/x"], Some(HIDDEN)),
    start("/tmp/x", &["/tmp/x"], Some(TYPED)),
    start("/dev/shm/x", &["/dev/shm/x"], Some(TYPED)),
    start("/var/tmp/x", &["/var/tmp/x"], Some(TYPED)),
    start("/tmp/x", &[], Some(TYPED)),
    start("./x", &[], None),
    start("./x", &["/tmpfoo/x"], None),
    start("./x", &["/dev/shmfoo/x"], None),
    start("./x", &["/var/tmpfoo/x"], None),
    start("./x", &["/home/u/tmp/x"], None),
    start("/usr/bin/x", &["/usr/bin/x"], None),
];


const fn start(typed: &'static str, paths: &'static [&'static str], rule: Option<&'static str>) -> Start {
    Start { typed, paths, rule }
}


fn write_of(marked: bool, action: &'static str, path: String, rule: Option<&'static str>) -> Write {
    Write { marked, action, path, rule }
}


/// The same file made, then written again.
fn both(marked: bool, path: &str, rule: Option<&'static str>) -> Vec<Write> {
    BOTH.iter().map(|action| write_of(marked, action, path.to_owned(), rule)).collect()
}


fn start_up_files() -> Vec<String> {
    let inside = FOLDERS.iter().map(|folder| format!("{folder}x"));
    inside.chain(NAMES.map(str::to_owned)).collect()
}


/// Every write that is judged, with its rule: the machine's, a container's own, and a container's on what looks like the disk of the machine.
fn writes() -> Vec<Write> {
    let files = start_up_files();
    let told = files.iter().flat_map(|path| {
        let below = format!("/host{path}");
        [
            both(false, path, Some(START)),
            both(true, path, Some(VIEW)),
            both(true, &below, Some(BOX)),
            both(false, &below, None),
        ]
        .into_iter()
        .flatten()
    });
    let opened = files.iter().flat_map(|path| {
        let below = format!("/host{path}");
        [(false, path.clone()), (true, path.clone()), (true, below)].map(|(marked, name)| write_of(marked, OPEN, name, None))
    });
    let host = HOST_NAMES.iter().flat_map(|path| {
        [
            both(true, &format!("/host{path}"), Some(BOX)),
            both(true, path, None),
            both(false, path, None),
        ]
        .into_iter()
        .flatten()
    });
    let accounts = ACCOUNT_FILES.iter().flat_map(|path| {
        let below = format!("/host{path}");
        [
            write_of(true, REWRITTEN, below.clone(), Some(BOX)),
            write_of(true, CREATED, below.clone(), None),
            write_of(true, OPEN, below, None),
            write_of(true, REWRITTEN, (*path).to_owned(), None),
        ]
    });
    let unpacked = UNPACKED.iter().flat_map(|prefix| {
        both(true, &format!("{prefix}/etc/cron.d/x"), None)
            .into_iter()
            .chain(both(false, &format!("{prefix}/etc/pam.d/x"), None))
    });
    let shells = SHELL_FILES.iter().flat_map(|name| {
        ["/root", "/home/alice"].into_iter().flat_map(move |home| {
            let path = format!("{home}/{name}");
            both(false, &path, Some(SHELL))
                .into_iter()
                .chain(both(true, &path, None))
                .chain([write_of(false, OPEN, path, None)])
        })
    });
    let temporary = TEMPORARY
        .iter()
        .flat_map(|path| both(false, path, None).into_iter().chain(both(true, path, None)));
    let alike = LIKE_TEMPORARY
        .iter()
        .flat_map(|path| both(false, path, Some(START)).into_iter().chain(both(true, path, Some(VIEW))));
    let misses = NEAR_MISSES.iter().flat_map(|path| {
        [both(false, path, None), both(true, path, None), both(true, &format!("/host{path}"), None)]
            .into_iter()
            .flatten()
    });
    told.chain(opened)
        .chain(host)
        .chain(accounts)
        .chain(unpacked)
        .chain(shells)
        .chain(temporary)
        .chain(alike)
        .chain(misses)
        .collect()
}


fn parsed(rules: &str) -> Result<RuleSet, TestError> {
    let texts = RuleTexts::from([("detection-rules.yaml".to_owned(), rules.to_owned())]);
    Ok(parse_ruleset(&texts, &parse_mapping(SHIPPED_MAPPING)?)?)
}


/// The first line of the agent for which `wanted` holds.
fn line_of(wanted: impl Fn(&Value) -> bool) -> Result<Value, TestError> {
    let lines: Vec<Value> = AGENT_LINES.lines().map(serde_json::from_str).collect::<Result<_, _>>()?;
    lines
        .into_iter()
        .find(|event| wanted(event))
        .ok_or_else(|| "no such line of the agent".into())
}


fn with(mut event: Value, pointer: &str, value: Value) -> Result<Value, TestError> {
    *event.pointer_mut(pointer).ok_or_else(|| format!("the line has no {pointer}"))? = value;
    Ok(event)
}


fn written(marked: bool, action: &str, path: &str) -> Result<Value, TestError> {
    let line = line_of(|event| {
        event.pointer("/event/action") == Some(&json!(action)) && event.pointer("/ostyr/file/other_mount") == marked.then(|| json!(1)).as_ref()
    })?;
    with(line, "/file/path", json!(path))
}


fn started(typed: &str, paths: &[&str]) -> Result<Value, TestError> {
    let line = line_of(|event| event.pointer("/ostyr/exec/paths").is_some())?;
    let mut named = with(with(line, "/process/executable", json!(typed))?, "/ostyr/exec/paths", json!(paths))?;
    if paths.is_empty() {
        named.as_object_mut().ok_or("not an object")?.remove("ostyr");
    }
    Ok(named)
}


/// The alerts of the judged rules as the store folds them: the rule and the number of hits, in the order they were opened.
fn told(rules: &RuleSet, events: &[Seen]) -> Result<Vec<(String, usize)>, TestError> {
    let mut state = State::default();
    let mut open: BTreeMap<(String, String), (usize, i64)> = BTreeMap::new();
    let mut stored: Vec<(String, usize)> = Vec::new();
    events.iter().enumerate().try_for_each(|(i, (after_ms, event))| -> TestResult {
        let at_ms = START_MS + after_ms;
        let time = OffsetDateTime::from_unix_timestamp_nanos(i128::from(at_ms) * NANOS_PER_MS)?.format(&Rfc3339)?;
        let dated = with(event.clone(), "/@timestamp", json!(time))?;
        let alerts = step_received(&mut state, rules, &format!("e{i}"), Some(at_ms), &dated);
        alerts
            .into_iter()
            .filter(|alert| JUDGED.contains(&alert.rule_id.as_str()))
            .try_for_each(|alert| {
                let fold = alert.dedupe.ok_or("a judged rule does not fold")?;
                let key = (alert.rule_id.clone(), fold.key);
                let position = open.get(&key).filter(|(_, until)| alert.last_ms < *until).map(|(found, _)| *found);
                if let Some((_, hits)) = position.and_then(|found| stored.get_mut(found)) {
                    *hits += 1;
                } else {
                    open.insert(key, (stored.len(), alert.last_ms + fold.window_ms));
                    stored.push((alert.rule_id, 1));
                }
                Ok(())
            })
    })?;
    Ok(stored)
}


/// The judged rules that one event raises.
fn rules_of(rules: &RuleSet, event: Value) -> Result<Vec<String>, TestError> {
    Ok(told(rules, &[(0, event)])?.into_iter().map(|(rule, _)| rule).collect())
}


/// One event of the lists above, the only rule that tells it, and its name in a failure.
struct Judged {
    event: Value,
    rule: Option<&'static str>,
    name: String,
}


fn judged_events() -> Result<Vec<Judged>, TestError> {
    let files = writes().into_iter().map(|write| {
        Ok(Judged {
            event: written(write.marked, write.action, &write.path)?,
            rule: write.rule,
            name: format!("{} marked={} {}", write.action, write.marked, write.path),
        })
    });
    let programs = STARTS.iter().map(|one| {
        Ok(Judged {
            event: started(one.typed, one.paths)?,
            rule: one.rule,
            name: format!("{} {:?}", one.typed, one.paths),
        })
    });
    files.chain(programs).collect()
}


/// Each event that raises something else than its rule, with what it raises.
fn verdicts<'a>(rules: &'a RuleSet, events: &'a [Judged]) -> impl Iterator<Item = Result<String, TestError>> + 'a {
    events.iter().filter_map(|judged| {
        rules_of(rules, judged.event.clone())
            .map(|found| {
                let differs = found.iter().map(String::as_str).ne(judged.rule);
                differs.then(|| format!("{} gives {found:?}, not {:?}", judged.name, judged.rule))
            })
            .transpose()
    })
}


/// The text of one rule in the shipped file, from its id to its end.
fn block(id: &str) -> Result<&'static str, TestError> {
    let from = SHIPPED_RULES
        .split_once(&format!("\nid: {id}\n"))
        .ok_or_else(|| format!("no rule {id}"))?
        .1;
    Ok(from.split_once("\n---\n").map_or(from, |(own, _)| own))
}


/// The judged rules alone, with `old` made `new` in one of them.
fn mutated(id: &str, old: &str, new: &str) -> Result<String, TestError> {
    let own = block(id)?;
    let changed = own.replace(old, new);
    let judged = JUDGED.map(|rule| rule.trim_end_matches("-seen"));
    let documents: Vec<String> = SHIPPED_RULES
        .split("\n---\n")
        .filter(|text| judged.iter().any(|name| text.contains(&format!("\nid: {name}"))))
        .map(|text| text.replacen(own.trim_end(), changed.trim_end(), 1))
        .collect();
    (changed != own)
        .then(|| documents.join("\n---\n"))
        .ok_or_else(|| format!("{id} does not hold {old}").into())
}


/// Whether the lists above see this change: a file that is refused counts as seen.
fn is_seen(events: &[Judged], id: &str, old: &str, new: &str) -> Result<bool, TestError> {
    parsed(&mutated(id, old, new)?).map_or(Ok(true), |rules| Ok(verdicts(&rules, events).next().transpose()?.is_some()))
}


#[test]
fn each_file_and_each_start_is_told_by_its_own_rule_only() -> TestResult {
    let rules = parsed(SHIPPED_RULES)?;
    let wrong: Vec<String> = verdicts(&rules, &judged_events()?).collect::<Result<_, _>>()?;
    assert_eq!(wrong, Vec::<String>::new());
    Ok(())
}


#[test]
fn no_line_of_a_list_of_these_rules_can_be_dropped_unseen() -> TestResult {
    let events = judged_events()?;
    let rules = [START, SHELL, BOX, VIEW, HIDDEN].map(|rule| rule.trim_end_matches("-seen"));
    rules.into_iter().try_for_each(|id| {
        let items: Vec<&str> = block(id)?.lines().filter(|line| line.starts_with("      - ")).collect();
        assert!(!items.is_empty());
        items.into_iter().try_for_each(|item| -> TestResult {
            let folder = item.contains('/') && block(id)?.matches(item).count() > 1;
            if !folder {
                assert!(is_seen(&events, id, &format!("{item}\n"), "")?, "{id}: {item} is dropped unseen");
            }
            Ok(())
        })
    })
}


/// A folder stands in two lists of these two rules: once in what is told, once in what is left out.
#[test]
fn no_folder_can_be_dropped_unseen_from_one_of_two_lists() -> TestResult {
    let events = judged_events()?;
    let pairs = [
        ("container-wrote-start-up-file", FOLDERS.as_slice()),
        ("tmp-process-resolved", OPEN_FOLDERS.as_slice()),
    ];
    pairs.into_iter().try_for_each(|(id, folders)| {
        folders.iter().try_for_each(|folder| -> TestResult {
            let item = format!("      - {folder}\n");
            let own = block(id)?;
            let (before, rest) = own.split_once(&item).ok_or("the folder is not told")?;
            let (between, after) = rest.split_once(&item).ok_or("the folder is not left out")?;
            let changes = [format!("{before}{between}{item}{after}"), format!("{before}{item}{between}{after}")];
            changes.iter().try_for_each(|changed| -> TestResult {
                assert!(is_seen(&events, id, own, changed)?, "{id}: {folder} is dropped unseen");
                Ok(())
            })
        })
    })
}


#[test]
fn no_part_of_a_condition_or_of_a_pattern_can_be_changed_unseen() -> TestResult {
    let events = judged_events()?;
    let start_up = [
        ("written and ", ""),
        ("      - file_rewritten\n", "      - file_rewritten\n      - open\n"),
        (" and not temporary", ""),
        (" and not crontab_temporary", ""),
        ("startswith", "contains"),
        ("endswith", "contains"),
        ("(home|var/lib)", "(var/lib)"),
        ("(home|var/lib)", "(home)"),
        ("keys2?$'\n      - '^/var/www", "keys$'\n      - '^/var/www"),
        ("keys2?$'\n      - '^/root", "keys$'\n      - '^/root"),
        ("keys2?$'\n      - '^/var/spool", "keys$'\n      - '^/var/spool"),
        ("(crontabs/)?[^/]+", "crontabs/[^/]+"),
        ("(crontabs/)?", ""),
        ("cron/crontabs/tmp\\.[A-Za-z0-9]+$", "cron/crontabs/tmp"),
        ("[^/]+/\\.ssh", ".+/\\.ssh"),
        ("(places or names)", "places"),
        ("(places or names)", "names"),
    ];
    let own_mark = [
        ("start-up-file-written", " and not other_mount"),
        ("start-up-file-in-private-view", " and other_mount"),
    ];
    own_mark.into_iter().try_for_each(|(id, mark)| {
        start_up.into_iter().chain([(mark, "")]).try_for_each(|(old, new)| -> TestResult {
            assert!(is_seen(&events, id, old, new)?, "{id}: {old} made {new} is unseen");
            Ok(())
        })
    })?;
    let boxed = [
        ("other_mount and (", "("),
        ("(written and (places or names))", "(places or names)"),
        ("(rewritten and accounts)", "accounts"),
        ("(rewritten and accounts)", "(written and accounts)"),
        (" and not own_or_unpacked", ""),
        ("contains", "startswith"),
        (
            "  rewritten:\n    Action: file_rewritten\n",
            "  rewritten:\n    Action:\n      - file_rewritten\n      - open\n",
        ),
        ("(home|var/lib)", "(var/lib)"),
        ("(home|var/lib)", "(home)"),
        ("(var/www|root)", "(root)"),
        ("(var/www|root)", "(var/www)"),
        ("(crontabs/)?", ""),
        ("(crontabs/)?[^/]+", "crontabs/[^/]+"),
        ("(crontab|", "("),
        ("|ld\\.so\\.preload)", ")"),
        ("(sudoers\\.d|", "("),
        ("|ssh/sshd_config\\.d", ""),
        ("|systemd/system)", ")"),
        ("(passwd|", "("),
        ("|shadow", ""),
        ("|group", ""),
        ("|sudoers|", "|"),
        ("|ssh/sshd_config)$", ")$"),
        ("[^/]+/\\.ssh", ".+/\\.ssh"),
        ("/(var/www|root)/\\.ssh/authorized_keys2?", "/(var/www|root)/\\.ssh/authorized_keys"),
        (
            "/(home|var/lib)/[^/]+/\\.ssh/authorized_keys2?",
            "/(home|var/lib)/[^/]+/\\.ssh/authorized_keys",
        ),
    ];
    boxed.into_iter().try_for_each(|(old, new)| -> TestResult {
        assert!(is_seen(&events, "container-wrote-start-up-file", old, new)?, "{old} made {new} is unseen");
        Ok(())
    })?;
    let shell = [
        ("written and ", ""),
        ("      - file_rewritten\n", "      - file_rewritten\n      - open\n"),
        (" and not other_mount", ""),
        ("(root|home/[^/]+)", "(root)"),
        ("(root|home/[^/]+)", "(home/[^/]+)"),
        ("home/[^/]+", "home/.+"),
        (")$'", ")'"),
        ("(bashrc|", "("),
        ("|bash_profile", ""),
        ("|bash_login", ""),
        ("|profile|", "|"),
        ("|zshrc", ""),
        ("|zprofile", ""),
        ("|zshenv", ""),
    ];
    shell.into_iter().try_for_each(|(old, new)| -> TestResult {
        assert!(is_seen(&events, "shell-start-file-written", old, new)?, "{old} made {new} is unseen");
        Ok(())
    })?;
    let hidden = [
        (" and not typed", ""),
        ("- /tmp/\n", "- /tmp\n"),
        ("- /dev/shm/\n", "- /dev/shm\n"),
        ("- /var/tmp/\n", "- /var/tmp\n"),
        ("startswith", "contains"),
    ];
    hidden.into_iter().try_for_each(|(old, new)| -> TestResult {
        assert!(is_seen(&events, "tmp-process-resolved", old, new)?, "{old} made {new} is unseen");
        Ok(())
    })
}


#[test]
fn a_change_seen_by_the_file_watch_raises_none_of_these_rules() -> TestResult {
    let line = line_of(|event| event.pointer("/event/action") == Some(&json!("fim_change")))?;
    let rules = parsed(SHIPPED_RULES)?;
    start_up_files().into_iter().try_for_each(|path| -> TestResult {
        assert_eq!(rules_of(&rules, with(line.clone(), "/file/path", json!(path))?)?, Vec::<String>::new());
        Ok(())
    })
}


/// How the repeats of each rule are counted: the hits of each alert of nine short stories.
fn hits(rules: &RuleSet) -> Result<Vec<Vec<usize>>, TestError> {
    let twice = |first: Value, second: Value, after_ms: i64| -> Result<Vec<usize>, TestError> {
        Ok(told(rules, &[(0, first), (after_ms, second)])?
            .into_iter()
            .map(|(_, count)| count)
            .collect())
    };
    let elsewhere = |event: Value| with(event, "/host/name", json!("h2"));
    let made = |path: &str| written(false, CREATED, path);
    let boxed = |path: &str| written(true, CREATED, path);
    let run = |path: &str| started("./x", &[path]);
    let [cron, shell, host, view] = ["/etc/cron.d/x", "/root/.bashrc", "/a1/etc/cron.d/x", "/etc/pam.d/x"];
    [
        twice(made(cron)?, made("/etc/cron.d/y")?, SECOND_MS),
        twice(made(cron)?, made(cron)?, FIVE_MINUTES_MS - SECOND_MS),
        twice(made(cron)?, made(cron)?, FIVE_MINUTES_MS + SECOND_MS),
        twice(made(cron)?, elsewhere(made(cron)?)?, SECOND_MS),
        twice(made(shell)?, made("/home/alice/.bashrc")?, SECOND_MS),
        twice(made(shell)?, made(shell)?, FIVE_MINUTES_MS - SECOND_MS),
        twice(made(shell)?, made(shell)?, FIVE_MINUTES_MS + SECOND_MS),
        twice(made(shell)?, elsewhere(made(shell)?)?, SECOND_MS),
        twice(boxed(host)?, boxed("/a2/etc/cron.d/x")?, HOUR_MS - SECOND_MS),
        twice(boxed(host)?, boxed(host)?, HOUR_MS + SECOND_MS),
        twice(boxed(host)?, elsewhere(boxed(host)?)?, SECOND_MS),
        twice(boxed(view)?, boxed(cron)?, HOUR_MS - SECOND_MS),
        twice(boxed(view)?, boxed(view)?, HOUR_MS + SECOND_MS),
        twice(boxed(view)?, elsewhere(boxed(view)?)?, SECOND_MS),
        twice(run("/tmp/a/x")?, run("/tmp/b/x")?, SECOND_MS),
        twice(run("/tmp/a/x")?, run("/tmp/a/x")?, HOUR_MS - SECOND_MS),
        twice(run("/tmp/a/x")?, run("/tmp/a/x")?, HOUR_MS + SECOND_MS),
        twice(run("/tmp/a/x")?, elsewhere(run("/tmp/a/x")?)?, SECOND_MS),
    ]
    .into_iter()
    .collect()
}


fn expected_hits() -> Vec<Vec<usize>> {
    let pair = BOTH.len();
    let own_path = [vec![1, 1], vec![pair], vec![1, 1], vec![1, 1]];
    let machine = [vec![pair], vec![1, 1], vec![1, 1]];
    own_path
        .iter()
        .chain(&own_path)
        .chain(&machine)
        .chain(&machine)
        .chain(&own_path)
        .cloned()
        .collect()
}


#[test]
fn the_repeats_are_counted_by_file_by_machine_or_by_program() -> TestResult {
    assert_eq!(hits(&parsed(SHIPPED_RULES)?)?, expected_hits());
    Ok(())
}


#[test]
fn no_fold_of_these_rules_can_be_changed_unseen() -> TestResult {
    let by_path = "    key: [host.name, file.path]";
    let by_machine = "    key: [host.name]";
    let changes = [
        (START, "window_seconds: 300", "window_seconds: 3000"),
        (START, by_path, by_machine),
        (SHELL, "window_seconds: 300", "window_seconds: 3000"),
        (SHELL, by_path, by_machine),
        (BOX, "window_seconds: 3600", "window_seconds: 36000"),
        (BOX, by_machine, by_path),
        (VIEW, "window_seconds: 3600", "window_seconds: 36000"),
        (VIEW, by_machine, by_path),
        (HIDDEN, "window_seconds: 3600", "window_seconds: 36000"),
        (HIDDEN, "    key: [host.name, ostyr.exec.paths]", by_machine),
    ];
    changes.into_iter().try_for_each(|(rule, old, new)| -> TestResult {
        assert_ne!(
            hits(&parsed(&mutated(rule, old, new)?)?)?,
            expected_hits(),
            "{rule}: {old} made {new} is unseen"
        );
        Ok(())
    })
}


/// The name as it was typed is not the key: `./x` in two folders is two programs.
#[test]
fn a_hidden_program_is_never_counted_by_the_name_that_was_typed() -> TestResult {
    let grouped = mutated(HIDDEN, "    - ostyr.exec.paths", "    - process.executable")?;
    let typed = grouped.replace("key: [host.name, ostyr.exec.paths]", "key: [host.name, process.executable]");
    assert_ne!(hits(&parsed(&typed)?)?, expected_hits());
    Ok(())
}
