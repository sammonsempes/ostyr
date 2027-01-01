use crate::binary::{accepting, edit_then_reload, fake_with, refused_with, run_to_end, start_lines, write_site, CLOSED_PORT};
use crate::claim_wire::{inject, start_wire, wait_for};
use crate::command_confirm::{confirm_policy, confirm_update, with_request, REQUEST_ID};
use crate::commands::{audit_text, body_of, code_of, desktop_of, post, published, site, site_with_desktop, site_with_extra, site_with_shell, Site};
use crate::commands_scan::{scan_setting_lines, SCAN_KEY_ID, SCAN_SEED_BYTE};
use crate::commands_sensitive::{admin_post, policies, policy_body, sensitive_lines, update_body, FULL};
use crate::commands_site::{
    capture, commands_lines, logged, private_text, public_hex, seed_hex, ROUTINE_ACTIONS, ROUTINE_KEY_ID, ROUTINE_SEED_BYTE, STATUS_CREATED,
    STATUS_UNAVAILABLE,
};
use crate::deployments_wiring::{caller, deploy_lines, install, state_of};
use crate::desktop_claim::{
    authority, claim_payload, claim_store, eventually, issue_leaf, replies_to as desktop_replies, settings_for,
    start_session as start_desktop_session,
};
use crate::events::write_settings;
use crate::fixture::{login, ANALYST, COMMANDER};
use crate::remote_desktop::{desktop_lines, order as desktop_order, DESKTOP_KEY_ID, DESKTOP_SEED_BYTE};
use crate::shell_claim::{
    build_claim, context_with, open_register, register_store, replies_to as shell_replies, session_text, start_session as start_shell_session,
    subscribed, Rig as ShellRig,
};
use crate::shell_open::{open_order, path_of, shell_lines, SHELL_KEY_ID, SHELL_SEED_BYTE};
use crate::types::{TestError, TestResult};
use command_issue::error::{IssueError, KeyRefusal};
use command_issue::key::{check_key, Pair, Role};
use command_issue::limits::Limits;
use core_api::server::new_listener;
use core_config::reload::{current_config, reload, ReloadOutcome};
use ed25519_dalek::{Signature, SigningKey};
use platform::commands::{append_record, date_text, now_seconds, open_commands, refusal_of, sign_claim_reply, CommandsFiles, CommandsRuntime};
use platform::deployments::issue_deployment;
use platform::desktop_claim::claim_context_of;
use platform::events::SETTING_EVENTS_SETTINGS;
use platform::shell_open::shell_issuer;
use remote_desktop::api::refusal_of_order;
use remote_desktop::claim_responder::refusal_count;
use remote_desktop::credentials::stored_count;
use remote_shell::claim_model::TakeError;
use remote_shell::claim_responder::counted;
use remote_shell::error::IssueFailure;
use remote_shell::secret_store::take_secret;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tempfile::tempdir;
use tokio::sync::Semaphore;


const PING: &str = "/commands/ping";


const UPDATE: &str = "/commands/update";


const POLICY: &str = "/commands/change_policy";


const POLICY_TEXT: &str = "settings:\n  poll_seconds: 90\n";


const RELEASE_SEED_BYTE: u8 = 11;


const POLICY_SEED_BYTE: u8 = 13;


const DEPLOY_SEED_BYTE: u8 = 17;


const OTHER_SEED_BYTE: u8 = 41;


const POOL: usize = 4;


const FAULTS: usize = 4;


const SEED_LENGTH: usize = 32;


const ALL_MODULES: &str = "remote_shell, commands, remote_desktop, events";


const SAID: &str = "command key out of its dates";


const REPLY_REFUSED: &str = "claim reply not signed, the command key is refused";


const KEY_UNUSABLE: &str = "signing_key_unusable";


const DESKTOP_SUBJECT: &str = "desktop.claim.acme.agent1";


const SHELL_SUBJECT: &str = "shell.claim.acme.agent1";


const FAR_FUTURE: u64 = 4_000_000_000;


/// 2001-09-09T01:46:40Z.
const ENDED_AT: u64 = 1_000_000_000;


const LIVE: (u64, u64) = (0, FAR_FUTURE);


const ENDED: (u64, u64) = (0, ENDED_AT);


const NOT_YET: (u64, u64) = (FAR_FUTURE, FAR_FUTURE + 1);


/// The slots `open_commands` opens: role, key id, seed byte, class, scope.
const SLOTS: [(Role, &str, u8, &str, &str); 6] = [
    (Role::Routine, ROUTINE_KEY_ID, ROUTINE_SEED_BYTE, "routine", ROUTINE_ACTIONS),
    (Role::Release, "release-1", RELEASE_SEED_BYTE, "sensitive", "[update]"),
    (Role::Policy, "policy-1", POLICY_SEED_BYTE, "sensitive", "[change_policy]"),
    (Role::Shell, SHELL_KEY_ID, SHELL_SEED_BYTE, "sensitive", "[open_shell]"),
    (Role::Deploy, "deploy-1", DEPLOY_SEED_BYTE, "sensitive", "[deploy_package]"),
    (Role::AvScan, SCAN_KEY_ID, SCAN_SEED_BYTE, "sensitive", "[av_scan]"),
];


fn entry(id: &str, class: &str, byte: u8, actions: &str) -> String {
    format!(
        "  - id: {id}\n    class: {class}\n    public_key: {}\n    not_before: 0\n    not_after: {FAR_FUTURE}\n    revoked: false\n    actions: {actions}\n",
        public_hex(byte)
    )
}


/// The settings of the seven slots, every file they name, and one keys file that lists the seven keys.
fn all_lines(dir: &Path) -> Result<String, TestError> {
    let lines = [
        commands_lines(dir)?,
        sensitive_lines(dir, FULL)?,
        desktop_lines(dir)?,
        shell_lines(dir)?,
        deploy_lines(dir)?,
        scan_setting_lines(dir)?,
        format!("  {SETTING_EVENTS_SETTINGS}: {}\n", write_settings(dir, CLOSED_PORT)?.display()),
    ]
    .concat();
    let entries: String = SLOTS
        .iter()
        .map(|(_role, id, byte, class, actions)| entry(id, class, *byte, actions))
        .chain([entry(DESKTOP_KEY_ID, "sensitive", DESKTOP_SEED_BYTE, "[open_desktop]")])
        .collect();
    fs::write(keys_file(dir), format!("keys:\n{entries}"))?;
    Ok(lines)
}


fn keys_file(dir: &Path) -> PathBuf {
    dir.join("routine-keys.yaml")
}


/// Rewrites the lines of one key of the keys file: each `(field, value)` replaces the value of that field.
fn edit_key(dir: &Path, key_id: &str, fields: &[(&str, String)]) -> TestResult {
    let text = fs::read_to_string(keys_file(dir))?;
    let edited: Vec<String> = text
        .split("  - id: ")
        .map(|section| {
            if section.starts_with(&format!("{key_id}\n")) {
                section
                    .split_inclusive('\n')
                    .map(|line| {
                        fields
                            .iter()
                            .find(|(field, _value)| line.starts_with(&format!("    {field}: ")))
                            .map_or_else(|| line.to_owned(), |(field, value)| format!("    {field}: {value}\n"))
                    })
                    .collect()
            } else {
                section.to_owned()
            }
        })
        .collect();
    let written = edited.join("  - id: ");
    assert!(written != text, "{key_id}: nothing changed");
    fs::write(keys_file(dir), written)?;
    Ok(())
}


fn set_dates(dir: &Path, key_id: &str, (not_before, not_after): (u64, u64)) -> TestResult {
    edit_key(
        dir,
        key_id,
        &[("not_before", not_before.to_string()), ("not_after", not_after.to_string())],
    )
}


/// A module file of the seven slots, written once.
fn all_site(dir: &Path) -> Result<(PathBuf, CommandsFiles), TestError> {
    let lines = all_lines(dir)?;
    let module_file = write_site(dir, CLOSED_PORT, "", ALL_MODULES, &lines)?;
    let files = CommandsFiles {
        nats: dir.join("nats.yaml"),
        keys: keys_file(dir),
        seed: dir.join("routine.seed"),
    };
    Ok((module_file, files))
}


fn pair_in(runtime: &CommandsRuntime, role: Role) -> Result<Arc<Pair>, TestError> {
    let slot = match role {
        Role::Routine => Some(&runtime.pair),
        Role::Release => runtime.release.as_ref().map(|held| &held.engine),
        Role::Policy => runtime.policy.as_ref().map(|held| &held.engine),
        Role::Shell => runtime.shell.as_ref().map(|held| &held.engine),
        Role::Deploy => runtime.deploy.as_ref().map(|held| &held.engine),
        Role::AvScan => runtime.av_scan.as_ref().map(|held| &held.engine),
        Role::Desktop => None,
    };
    Ok(current_config(slot.ok_or("no such slot")?))
}


fn said(text: &str) -> Vec<&str> {
    text.lines().filter(|line| line.contains(SAID)).collect()
}


#[test]
fn the_start_takes_each_key_out_of_its_dates_says_it_once_and_the_other_slots_sign() -> TestResult {
    let dir = tempdir()?;
    let (module_file, files) = all_site(dir.path())?;
    for (role, key_id, byte, _class, _actions) in SLOTS {
        for (dates, reason, dated) in [
            (ENDED, KeyRefusal::ExpiresTooSoon, "2001-09-09T01:46:40Z"),
            (NOT_YET, KeyRefusal::NotYetValid, "2096-10-02T07:06:40Z"),
        ] {
            set_dates(dir.path(), key_id, dates)?;
            let (guard, buffer) = capture();
            let runtime = open_commands(&files, &module_file, "acme", "platform", &new_listener()).map_err(|error| error.to_string())?;
            let text = logged(&buffer);
            let lines = said(&text);
            assert_eq!(lines.len(), 1, "{role:?} {text}");
            let line = lines.concat();
            assert!(line.contains("ERROR"), "{line}");
            for part in [
                format!("key_id=\"{key_id}\""),
                format!("role=\"{role:?}\""),
                format!("reason=\"{reason}\""),
                format!("not_before=\"{}\"", date_text(dates.0)),
                format!("not_after=\"{}\"", date_text(dates.1)),
                dated.to_owned(),
            ] {
                assert!(line.contains(&part), "{part}: {line}");
            }
            assert!(!text.contains(&seed_hex(byte)), "{text}");
            let keys = current_config(&runtime.keys);
            for (other, _id, _byte, _other_class, _other_actions) in SLOTS {
                let pair = pair_in(&runtime, other)?;
                let signed = sign_claim_reply(&keys, &pair, now_seconds(), other, b"message");
                assert_eq!(signed.is_ok(), other != role, "{role:?} {other:?}");
                if let Ok(signature) = signed {
                    pair.public_key.verify_strict(b"message", &Signature::from_slice(&signature)?)?;
                }
            }
            drop(guard);
            set_dates(dir.path(), key_id, LIVE)?;
        }
    }
    Ok(())
}


#[test]
fn a_start_with_every_key_in_its_dates_says_nothing() -> TestResult {
    let dir = tempdir()?;
    let (module_file, files) = all_site(dir.path())?;
    let (_guard, buffer) = capture();
    assert!(open_commands(&files, &module_file, "acme", "platform", &new_listener()).is_ok());
    assert!(said(&logged(&buffer)).is_empty());
    Ok(())
}


#[test]
fn a_date_is_rfc_3339_and_one_no_calendar_holds_stays_a_number() -> TestResult {
    assert_eq!(date_text(0), "1970-01-01T00:00:00Z");
    assert_eq!(date_text(ENDED_AT), "2001-09-09T01:46:40Z");
    assert_eq!(date_text(u64::MAX), u64::MAX.to_string());
    assert_eq!(date_text(i64::MAX.unsigned_abs()), i64::MAX.to_string());
    Ok(())
}


/// Every fault but the dates, as the lines of the keys file that make it.
fn faults(class: &str) -> [(&'static str, Vec<(&'static str, String)>); FAULTS] {
    let (other_class, other_scope) = if class == "routine" {
        ("sensitive", "[ping]")
    } else {
        ("routine", "[isolate]")
    };
    [
        ("revoked", vec![("revoked", "true".to_owned())]),
        ("other seed", vec![("public_key", public_hex(OTHER_SEED_BYTE))]),
        (
            "other class",
            vec![("class", other_class.to_owned()), ("actions", ROUTINE_ACTIONS.to_owned())],
        ),
        ("other scope", vec![("actions", other_scope.to_owned())]),
    ]
}


#[test]
fn every_other_fault_refuses_the_start_and_the_reload_alone_and_with_dates_that_do_not_hold() -> TestResult {
    let dir = tempdir()?;
    let (module_file, files) = all_site(dir.path())?;
    let good = fs::read_to_string(&files.keys)?;
    let running = open_commands(&files, &module_file, "acme", "platform", &new_listener()).map_err(|error| error.to_string())?;
    for (role, key_id, _byte, class, _actions) in SLOTS {
        for (fault, fields) in faults(class) {
            for dates in [LIVE, ENDED, NOT_YET] {
                fs::write(&files.keys, &good)?;
                edit_key(dir.path(), key_id, &fields)?;
                if dates != LIVE {
                    set_dates(dir.path(), key_id, dates)?;
                }
                let refused = open_commands(&files, &module_file, "acme", "platform", &new_listener())
                    .err()
                    .ok_or(format!("{role:?} {fault} {dates:?} started"))?;
                assert!(refused.to_string().contains(&role.to_string()), "{role:?} {fault}: {refused}");
                let engine = match role {
                    Role::Routine => &running.pair,
                    Role::Release => &running.release.as_ref().ok_or("no slot")?.engine,
                    Role::Policy => &running.policy.as_ref().ok_or("no slot")?.engine,
                    Role::Shell => &running.shell.as_ref().ok_or("no slot")?.engine,
                    Role::AvScan => &running.av_scan.as_ref().ok_or("no slot")?.engine,
                    _other => &running.deploy.as_ref().ok_or("no slot")?.engine,
                };
                assert!(matches!(reload(engine), ReloadOutcome::Refused { .. }), "{role:?} {fault} {dates:?}");
            }
        }
    }
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn the_served_platform_starts_with_each_of_the_seven_keys_ended_and_names_it() -> TestResult {
    let dir = tempdir()?;
    let (fake, ca_pem) = fake_with(accepting()).await?;
    let lines = all_lines(dir.path())?;
    let module_file = write_site(dir.path(), fake.port, &ca_pem, ALL_MODULES, &lines)?;
    for (key_id, role) in SLOTS
        .iter()
        .map(|(role, id, _byte, _class, _actions)| (*id, *role))
        .chain([(DESKTOP_KEY_ID, Role::Desktop)])
    {
        set_dates(dir.path(), key_id, ENDED)?;
        let output = tokio::task::block_in_place(|| start_lines(&module_file))?.join("\n");
        let found = said(&output);
        assert_eq!(found.len(), 1, "{key_id}: {output}");
        let line = found.concat();
        for part in [format!("\"{key_id}\""), format!("\"{role:?}\""), "2001-09-09T01:46:40Z".to_owned()] {
            assert!(line.contains(&part), "{part}: {line}");
        }
        set_dates(dir.path(), key_id, LIVE)?;
    }
    Ok(())
}


#[test]
fn the_served_platform_refuses_a_desktop_key_with_any_other_fault_also_ended() -> TestResult {
    let dir = tempdir()?;
    let (module_file, files) = all_site(dir.path())?;
    let good = fs::read_to_string(&files.keys)?;
    for (_fault, fields) in faults("sensitive") {
        for dates in [LIVE, ENDED, NOT_YET] {
            fs::write(&files.keys, &good)?;
            edit_key(dir.path(), DESKTOP_KEY_ID, &fields)?;
            if dates != LIVE {
                set_dates(dir.path(), DESKTOP_KEY_ID, dates)?;
            }
            refused_with(&run_to_end(&[&module_file])?, "commands.key_id does not name a usable key")?;
        }
    }
    Ok(())
}


/// A commands site whose key `key_id` has these dates from the start.
async fn dated_site(key_id: &str, dates: (u64, u64)) -> Result<Site, TestError> {
    site_with_extra(Limits::default(), POOL, append_record, &|dir| {
        let lines = sensitive_lines(dir, FULL)?;
        set_dates(dir, key_id, dates)?;
        Ok(lines)
    })
    .await
}


#[tokio::test]
async fn an_order_of_an_ended_key_is_503_by_name_and_burns_nothing_while_the_other_roles_order() -> TestResult {
    for ended in [ROUTINE_KEY_ID, "release-1", "policy-1"] {
        let site = dated_site(ended, ENDED).await?;
        fs::write(policies(&site).join("web-1.yaml"), POLICY_TEXT)?;
        let analyst = login(&site.router, ANALYST).await?;
        let mut sent = 0;
        for (key_id, path) in [(ROUTINE_KEY_ID, PING), ("release-1", UPDATE), ("policy-1", POLICY)] {
            let (status, json) = if path == PING {
                post(&site, Some(&analyst), PING, body_of("agent1")).await?
            } else if path == UPDATE {
                confirm_update(&site, COMMANDER, "agent1")?;
                admin_post(&site, UPDATE, &with_request(update_body("agent1"), REQUEST_ID)).await?
            } else {
                confirm_policy(&site, COMMANDER, POLICY_TEXT)?;
                admin_post(&site, POLICY, &with_request(policy_body("agent1", "web-1"), REQUEST_ID)).await?
            };
            if key_id == ended {
                assert_eq!((status, code_of(&json)), (STATUS_UNAVAILABLE, KEY_UNUSABLE), "{ended} {json}");
            } else {
                sent += 1;
                assert_eq!(status, STATUS_CREATED, "{ended} {path} {json}");
            }
            assert_eq!(published(&site).len(), sent, "{ended} {path}");
            assert_eq!(site.script.counter.load(Ordering::SeqCst), i64::try_from(sent)?, "{ended} {path}");
        }
        assert!(audit_text(&site)?.contains(KEY_UNUSABLE));
    }
    Ok(())
}


#[tokio::test]
async fn a_desktop_a_shell_and_a_deploy_order_of_an_ended_key_give_the_answer_of_their_route() -> TestResult {
    let desk = site_with_desktop(Limits::default(), POOL, &|dir| {
        let lines = desktop_lines(dir)?;
        set_dates(dir, DESKTOP_KEY_ID, ENDED)?;
        Ok(lines)
    })
    .await?;
    let refused = desktop_order(&desk, now_seconds()).await?.err().ok_or("ordered")?;
    assert!(matches!(refused, IssueError::KeyUnusable(KeyRefusal::ExpiresTooSoon)), "{refused}");
    assert_eq!(refusal_of_order(&refused).code, "no_key");
    let shell = site_with_shell(
        Limits::default(),
        POOL,
        &|dir| {
            let lines = shell_lines(dir)?;
            set_dates(dir, SHELL_KEY_ID, ENDED)?;
            Ok(lines)
        },
        &|runtime| runtime,
    )
    .await?;
    let issuer = shell_issuer(&path_of(&shell, POOL)?);
    assert_eq!(
        (issuer.issue)(open_order(now_seconds())).await.map(|_issued| ()),
        Err(IssueFailure::NoKey)
    );
    let deploy = site_with_extra(Limits::default(), POOL, append_record, &|dir| {
        let lines = deploy_lines(dir)?;
        set_dates(dir, "deploy-1", ENDED)?;
        Ok(lines)
    })
    .await?;
    let stopped = issue_deployment(state_of(&deploy), caller(&deploy)?, "agent1".to_owned(), install())
        .await
        .err()
        .ok_or("deployed")?;
    assert_eq!(refusal_of(&stopped).code, KEY_UNUSABLE);
    for site in [&desk, &shell, &deploy] {
        assert!(published(site).is_empty());
        assert_eq!(site.script.counter.load(Ordering::SeqCst), 0);
    }
    Ok(())
}


#[tokio::test]
async fn new_dates_in_the_keys_file_let_the_next_order_out_without_a_restart() -> TestResult {
    let site = dated_site(ROUTINE_KEY_ID, ENDED).await?;
    let token = login(&site.router, ANALYST).await?;
    assert_eq!(post(&site, Some(&token), PING, body_of("agent1")).await?.0, STATUS_UNAVAILABLE);
    set_dates(site.dir.path(), ROUTINE_KEY_ID, LIVE)?;
    assert!(matches!(reload(&site.runtime.keys), ReloadOutcome::Applied { .. }));
    assert!(matches!(reload(&site.runtime.pair), ReloadOutcome::Unchanged));
    assert_eq!(post(&site, Some(&token), PING, body_of("agent1")).await?.0, STATUS_CREATED);
    assert_eq!(published(&site).len(), 1);
    let desk = site_with_desktop(Limits::default(), POOL, &|dir| {
        let lines = desktop_lines(dir)?;
        set_dates(dir, DESKTOP_KEY_ID, ENDED)?;
        Ok(lines)
    })
    .await?;
    assert!(desktop_order(&desk, now_seconds()).await?.is_err());
    set_dates(desk.dir.path(), DESKTOP_KEY_ID, LIVE)?;
    assert!(matches!(reload(&desk.runtime.keys), ReloadOutcome::Applied { .. }));
    desktop_order(&desk, now_seconds()).await??;
    assert_eq!(published(&desk).len(), 1);
    Ok(())
}


/// Adds the key `routine-2` with these dates and points the module file at it and at its seed.
fn rotate(site: &Site, dates: (u64, u64)) -> TestResult {
    let dir = site.dir.path();
    let listed = format!(
        "{}{}",
        fs::read_to_string(keys_file(dir))?,
        entry("routine-2", "routine", OTHER_SEED_BYTE, ROUTINE_ACTIONS)
    );
    fs::write(keys_file(dir), listed)?;
    if dates != LIVE {
        set_dates(dir, "routine-2", dates)?;
    }
    private_text(&dir.join("other.seed"), &seed_hex(OTHER_SEED_BYTE))?;
    let text = fs::read_to_string(&site.module_file)?
        .replace("routine.seed", "other.seed")
        .replace(&format!("commands.key_id: {ROUTINE_KEY_ID}"), "commands.key_id: routine-2");
    fs::write(&site.module_file, text)?;
    Ok(())
}


#[tokio::test]
async fn a_reload_from_an_ended_key_to_a_good_one_signs_the_next_order_with_it() -> TestResult {
    let site = dated_site(ROUTINE_KEY_ID, ENDED).await?;
    let token = login(&site.router, ANALYST).await?;
    assert_eq!(post(&site, Some(&token), PING, body_of("agent1")).await?.0, STATUS_UNAVAILABLE);
    rotate(&site, LIVE)?;
    assert!(matches!(reload(&site.runtime.keys), ReloadOutcome::Applied { .. }));
    assert!(matches!(reload(&site.runtime.pair), ReloadOutcome::Applied { .. }));
    assert_eq!(post(&site, Some(&token), PING, body_of("agent1")).await?.0, STATUS_CREATED);
    let sent = published(&site);
    let payload = &sent.first().ok_or("nothing published")?.2;
    assert!(payload.windows("routine-2".len()).any(|window| window == b"routine-2"));
    Ok(())
}


#[tokio::test]
async fn a_reload_to_an_ended_key_is_applied_said_and_refuses_the_next_order() -> TestResult {
    let site = site().await?;
    let token = login(&site.router, ANALYST).await?;
    let entries = fs::read_to_string(keys_file(site.dir.path()))?;
    set_dates(site.dir.path(), ROUTINE_KEY_ID, ENDED)?;
    let (guard, buffer) = capture();
    assert!(matches!(reload(&site.runtime.keys), ReloadOutcome::Applied { .. }));
    assert!(matches!(reload(&site.runtime.pair), ReloadOutcome::Unchanged));
    assert_eq!(said(&logged(&buffer)).len(), 1);
    drop(guard);
    assert_eq!(post(&site, Some(&token), PING, body_of("agent1")).await?.0, STATUS_UNAVAILABLE);
    fs::write(keys_file(site.dir.path()), entries)?;
    rotate(&site, ENDED)?;
    let (_guard, second) = capture();
    assert!(matches!(reload(&site.runtime.keys), ReloadOutcome::Applied { .. }));
    assert!(matches!(reload(&site.runtime.pair), ReloadOutcome::Applied { .. }));
    let text = logged(&second);
    assert!(said(&text).concat().contains("routine-2"), "{text}");
    assert_eq!(current_config(&site.runtime.pair).key_id, "routine-2");
    let refused = post(&site, Some(&token), PING, body_of("agent1")).await?;
    assert_eq!((refused.0, code_of(&refused.1)), (STATUS_UNAVAILABLE, KEY_UNUSABLE));
    assert!(published(&site).is_empty());
    assert_eq!(site.script.counter.load(Ordering::SeqCst), 0);
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn the_served_platform_takes_an_ended_key_on_sighup_without_a_restart() -> TestResult {
    let dir = tempdir()?;
    let (fake, ca_pem) = fake_with(accepting()).await?;
    let lines = all_lines(dir.path())?;
    let module_file = write_site(dir.path(), fake.port, &ca_pem, ALL_MODULES, &lines)?;
    let other = public_hex(OTHER_SEED_BYTE);
    let edit = || -> TestResult {
        private_text(&dir.path().join("release.seed"), &seed_hex(OTHER_SEED_BYTE))?;
        edit_key(
            dir.path(),
            "release-1",
            &[("public_key", public_hex(OTHER_SEED_BYTE)), ("not_after", ENDED_AT.to_string())],
        )
    };
    let audit = tokio::task::block_in_place(|| edit_then_reload(&module_file, &edit, "commands.public_key"))?;
    let applied = audit.lines().find(|line| line.contains("commands.public_key")).ok_or("no record")?;
    assert!(applied.contains(&other) && applied.contains("success"), "{audit}");
    Ok(())
}


#[test]
fn a_claim_reply_is_signed_in_the_last_second_the_key_covers_and_never_after_nor_revoked() -> TestResult {
    let dir = tempdir()?;
    let (module_file, files) = all_site(dir.path())?;
    let runtime = open_commands(&files, &module_file, "acme", "platform", &new_listener()).map_err(|error| error.to_string())?;
    let (pair, mut keys) = (pair_in(&runtime, Role::Shell)?, current_config(&runtime.keys).as_ref().clone());
    let last = FAR_FUTURE - command_issue::key::lifetime_of(Role::Shell);
    let expected = SigningKey::from_bytes(&[SHELL_SEED_BYTE; SEED_LENGTH]);
    let signature = sign_claim_reply(&keys, &pair, last, Role::Shell, b"reply").map_err(|error| error.to_string())?;
    expected.verifying_key().verify_strict(b"reply", &Signature::from_slice(&signature)?)?;
    let (_guard, buffer) = capture();
    let late = sign_claim_reply(&keys, &pair, last + 1, Role::Shell, b"reply").err().ok_or("signed")?;
    assert_eq!(late.to_string(), KeyRefusal::ExpiresTooSoon.to_string());
    let text = logged(&buffer);
    assert!(
        text.contains(REPLY_REFUSED) && text.contains(SHELL_KEY_ID) && text.contains("Shell"),
        "{text}"
    );
    assert!(sign_claim_reply(&keys, &pair, last, Role::Desktop, b"reply").is_err());
    keys.keys.get_mut(SHELL_KEY_ID).ok_or("no key")?.revoked = true;
    assert!(sign_claim_reply(&keys, &pair, last, Role::Shell, b"reply").is_err());
    assert_eq!(check_key(&keys, &pair, last, Role::Shell), Err(KeyRefusal::Revoked));
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_desktop_claim_gets_a_reply_only_while_the_keys_in_force_cover_the_desktop_key() -> TestResult {
    let site = site_with_desktop(Limits::default(), POOL, &|dir| {
        let lines = desktop_lines(dir)?;
        set_dates(dir, DESKTOP_KEY_ID, ENDED)?;
        Ok(lines)
    })
    .await?;
    let runtime = desktop_of(&site)?;
    let mut fresh = claim_context_of(runtime, &site.engine, &Arc::new(Semaphore::new(POOL)));
    fresh.store = Box::new(|scope, statement| claim_store(Arc::new(AtomicUsize::new(0)))(scope, statement));
    let context = Arc::new(fresh);
    let server = start_wire()?;
    let session = start_desktop_session(&context, &settings_for(server.port));
    tokio::task::block_in_place(|| wait_for(&server, |wire| !wire.subscriptions.is_empty()))?;
    let leaf = issue_leaf(authority()?, "agent1")?;
    let steps = [(ENDED, false), (LIVE, true), (NOT_YET, false)];
    let (mut refused, mut stored) = (0, 0);
    for (index, (dates, answered)) in steps.into_iter().enumerate() {
        if index > 0 {
            set_dates(site.dir.path(), DESKTOP_KEY_ID, dates)?;
            assert!(matches!(reload(&site.runtime.keys), ReloadOutcome::Applied { .. }));
        }
        let reply = format!("_R.desktop.{index}");
        inject(
            &server,
            DESKTOP_SUBJECT,
            Some(&reply),
            &claim_payload(&leaf, &session_text(index), "agent1")?,
        )?;
        if answered {
            stored += 1;
            eventually(|| desktop_replies(&server, &reply) == 1).await?;
        } else {
            refused += 1;
            eventually(|| refusal_count(&context, "reply") == refused).await?;
            assert_eq!(desktop_replies(&server, &reply), 0);
        }
        assert_eq!(refusal_count(&context, "reply"), refused);
        assert_eq!(stored_count(&runtime.claims.credentials), stored);
    }
    session.abort();
    let audit = audit_text(&site)?;
    assert!(
        audit.contains("remote_desktop.claim_refused") && audit.contains("\"reason\":\"reply\""),
        "{audit}"
    );
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_shell_claim_gets_a_reply_only_while_the_keys_in_force_cover_the_shell_key() -> TestResult {
    let site = site_with_shell(
        Limits::default(),
        POOL,
        &|dir| {
            let lines = shell_lines(dir)?;
            set_dates(dir, SHELL_KEY_ID, ENDED)?;
            Ok(lines)
        },
        &|runtime| runtime,
    )
    .await?;
    let rig = ShellRig { site };
    let context = Arc::new(context_with(&rig, register_store(open_register(), SHELL_KEY_ID))?);
    let server = start_wire()?;
    let _session = start_shell_session(&context, &settings_for(server.port));
    subscribed(&server).await?;
    let leaf = issue_leaf(authority()?, "agent1")?;
    let secrets = &rig.site.shell.as_ref().ok_or("no shell runtime")?.claims.secrets;
    let steps = [(ENDED, false), (LIVE, true), (NOT_YET, false), (LIVE, true)];
    let mut refused = 0;
    for (index, (dates, answered)) in steps.into_iter().enumerate() {
        if index > 0 {
            set_dates(rig.site.dir.path(), SHELL_KEY_ID, dates)?;
            assert!(matches!(reload(&rig.site.runtime.keys), ReloadOutcome::Applied { .. }));
        }
        let (session, reply) = (session_text(index), format!("_R.shell.{index}"));
        let built = build_claim(&leaf, "agent1", &session, now_seconds())?;
        inject(&server, SHELL_SUBJECT, Some(&reply), &built.payload)?;
        if answered {
            eventually(|| shell_replies(&server, &reply).len() == 1).await?;
            assert!(take_secret(secrets, "acme", &session, now_seconds()).is_ok());
        } else {
            refused += 1;
            eventually(|| counted(&context, "shell_claims_reply") == refused).await?;
            assert!(shell_replies(&server, &reply).is_empty());
            assert_eq!(take_secret(secrets, "acme", &session, now_seconds()).err(), Some(TakeError::Missing));
        }
        assert_eq!(counted(&context, "shell_claims_reply"), refused);
    }
    Ok(())
}
