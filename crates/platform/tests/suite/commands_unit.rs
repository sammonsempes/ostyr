use crate::commands_site::{
    capture, commands_lines, keys_text, logged, nats_text, private_text, seed_hex, FUTURE_EXPIRY, ROUTINE_ACTIONS, ROUTINE_KEY_ID, ROUTINE_SEED_BYTE,
    STATUS_BAD_REQUEST, STATUS_CONFLICT, STATUS_INTERNAL, STATUS_TIMEOUT, STATUS_TOO_MANY, STATUS_UNAVAILABLE, THIRD_SEQUENCE,
};
use crate::fixture::module_text;
use crate::types::{TestError, TestResult};
use command_issue::error::{IssueError, KeyRefusal};
use command_issue::issue::{IssueAction, Issued};
use command_issue::order::PublishRefusal;
use core_api::model::Requirement;
use core_api::routes::route_key;
use core_api::server::new_listener;
use core_config::types::SettingsMap;
use platform::commands::{
    action_text, commands_access, commands_files_of, counter_for, finished, issued_parameters, open_commands, pair_loader, pair_settings, parse_body,
    pool_refusal, refusal_of, take_issued, target_of, view_of, CommandsFiles, BAD_REQUEST, BODY_LIMIT, INVALID_AGENT, MAX_TENANT_COUNTERS, POOL_FULL,
    TOO_LARGE, UNAVAILABLE,
};
use platform::error::PlatformError;
use platform::merge::{migration_plan, module_of, module_router, start_only_keys, Runtimes, Selected};
use platform::model::Module;
use platform::permits::{module_cap, pg_cap, SMALL_CAP};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use tempfile::tempdir;


const DIGEST_HEX_LENGTH: usize = 64;


const SIGNATURE_LENGTH: usize = 64;


const DESKTOP_SESSION_LENGTH: usize = 32;


const ROUTES: usize = 7;


const FAR_NOW: u64 = 1_000;


const ISSUED_AT: u64 = 4;


fn clock() -> u64 {
    FAR_NOW
}


fn settings_of(pairs: &[(&str, &str)]) -> SettingsMap {
    pairs.iter().map(|(key, value)| ((*key).to_owned(), (*value).to_owned())).collect()
}


fn site_files(dir: &Path) -> Result<(PathBuf, CommandsFiles), TestError> {
    let lines = commands_lines(dir)?;
    let module_file = dir.join("platform.yaml");
    fs::write(&module_file, format!("{}{lines}", module_text("commands", &dir.join("pg.yaml"))))?;
    Ok((
        module_file,
        CommandsFiles {
            nats: dir.join("nats.yaml"),
            keys: dir.join("routine-keys.yaml"),
            seed: dir.join("routine.seed"),
        },
    ))
}


fn publish(refusal: PublishRefusal) -> IssueError {
    IssueError::Publish {
        issued: Box::new(issued()),
        refusal,
    }
}


fn issued() -> Issued {
    Issued {
        tenant: "acme".to_owned(),
        agent_id: "agent1".to_owned(),
        action: IssueAction::CollectStatus,
        command_id: "ab".to_owned(),
        sequence: THIRD_SEQUENCE,
        issued_at: ISSUED_AT,
        expires_at: FUTURE_EXPIRY,
    }
}


#[test]
fn each_missing_commands_setting_is_named_and_only_a_selected_module_needs_them() -> TestResult {
    let all = [
        ("commands.nats_file", "/d"),
        ("commands.keys_file", "/k"),
        ("commands.routine_seed_file", "/s"),
    ];
    assert_eq!(commands_files_of(&settings_of(&[]), &[Module::Alerts])?, None);
    let files = commands_files_of(&settings_of(&all), &[Module::Commands])?.ok_or("none")?;
    assert_eq!((files.nats, files.keys, files.seed), ("/d".into(), "/k".into(), "/s".into()));
    for (missing, (key, _)) in all.iter().enumerate() {
        let partial: Vec<(&str, &str)> = all
            .iter()
            .enumerate()
            .filter(|(index, _)| *index != missing)
            .map(|(_, pair)| *pair)
            .collect();
        let refused = commands_files_of(&settings_of(&partial), &[Module::Commands]).err().ok_or("accepted")?;
        assert_eq!(refused, PlatformError::MissingCommandsSetting(key));
        assert!(refused.to_string().contains(key));
    }
    Ok(())
}


#[test]
fn a_module_file_that_still_names_the_removed_directory_is_refused_by_name() -> TestResult {
    let all = [
        ("commands.nats_file", "/n"),
        ("commands.keys_file", "/k"),
        ("commands.routine_seed_file", "/s"),
        ("commands.dir", "/d"),
    ];
    let refused = commands_files_of(&settings_of(&all), &[Module::Commands]).err().ok_or("accepted")?;
    assert_eq!(refused, PlatformError::RemovedCommandsSetting("commands.dir"));
    assert!(refused.to_string().contains("commands.dir"));
    assert_eq!(commands_files_of(&settings_of(&all), &[Module::Alerts])?, None);
    Ok(())
}


#[test]
fn the_pair_settings_name_the_missing_key() -> TestResult {
    let both = settings_of(&[("commands.routine_seed_file", "/s"), ("commands.key_id", "k")]);
    assert_eq!(pair_settings(&both)?, (PathBuf::from("/s"), "k".to_owned()));
    let no_seed = pair_settings(&settings_of(&[("commands.key_id", "k")])).err().ok_or("accepted")?;
    assert!(no_seed.to_string().contains("commands.routine_seed_file"));
    let no_key = pair_settings(&settings_of(&[("commands.routine_seed_file", "/s")]))
        .err()
        .ok_or("accepted")?;
    assert!(no_key.to_string().contains("commands.key_id"));
    Ok(())
}


#[test]
fn the_pair_loader_refuses_with_fixed_texts_and_never_prints_the_seed() -> TestResult {
    let dir = tempdir()?;
    let (module_file, files) = site_files(dir.path())?;
    let load = pair_loader(module_file.clone(), files.keys.clone(), clock);
    assert_eq!(load()?.key_id, ROUTINE_KEY_ID);
    fs::write(&files.keys, keys_text(ROUTINE_KEY_ID, ROUTINE_SEED_BYTE, "[ping]"))?;
    let unscoped = load().err().ok_or("loaded")?;
    assert!(unscoped.to_string().contains("commands.routine_seed_file"), "{unscoped}");
    assert!(!unscoped.to_string().contains(&seed_hex(ROUTINE_SEED_BYTE)));
    fs::remove_file(&files.keys)?;
    assert!(load().is_err());
    fs::remove_file(&module_file)?;
    assert!(load().is_err());
    let bare = dir.path().join("bare.yaml");
    fs::write(&bare, module_text("commands", &dir.path().join("pg.yaml")))?;
    let unset = pair_loader(bare, files.keys.clone(), clock);
    let refused = unset().err().ok_or("loaded")?;
    assert!(refused.to_string().contains("commands.routine_seed_file"), "{refused}");
    Ok(())
}


#[test]
fn the_start_is_refused_for_an_unscoped_key_or_an_unusable_nats_file() -> TestResult {
    let dir = tempdir()?;
    let (module_file, files) = site_files(dir.path())?;
    let listener = new_listener();
    assert!(open_commands(&files, &module_file, "acme", "platform", &listener).is_ok());
    fs::write(
        &files.keys,
        keys_text(ROUTINE_KEY_ID, ROUTINE_SEED_BYTE, "[ping, collect_status, isolate]"),
    )?;
    assert!(open_commands(&files, &module_file, "acme", "platform", &listener).is_err());
    fs::write(&files.keys, keys_text(ROUTINE_KEY_ID, ROUTINE_SEED_BYTE, ROUTINE_ACTIONS))?;
    fs::write(&files.nats, "url: nats://127.0.0.1:4222\nunknown_field: 1\n")?;
    assert!(open_commands(&files, &module_file, "acme", "platform", &listener).is_err());
    fs::write(&files.nats, nats_text(1))?;
    fs::write(&files.keys, "keys: [\n")?;
    assert!(open_commands(&files, &module_file, "acme", "platform", &listener).is_err());
    fs::write(&files.keys, keys_text(ROUTINE_KEY_ID, ROUTINE_SEED_BYTE, ROUTINE_ACTIONS))?;
    private_text(&files.seed, "nothex\n")?;
    assert!(open_commands(&files, &module_file, "acme", "platform", &listener).is_err());
    Ok(())
}


#[test]
fn each_library_refusal_has_its_fixed_status_and_code() -> TestResult {
    let table = [
        (IssueError::InvalidAgent, STATUS_BAD_REQUEST, "invalid_agent"),
        (IssueError::KeyUnusable(KeyRefusal::Revoked), STATUS_UNAVAILABLE, "signing_key_unusable"),
        (publish(PublishRefusal::Full), STATUS_TOO_MANY, "agent_queue_full"),
        (publish(PublishRefusal::Unavailable), STATUS_UNAVAILABLE, "orders_unavailable"),
        (publish(PublishRefusal::Duplicate), STATUS_UNAVAILABLE, "orders_unavailable"),
        (publish(PublishRefusal::TimedOut), STATUS_TIMEOUT, "orders_timeout"),
        (publish(PublishRefusal::Unconfirmed), STATUS_TIMEOUT, "orders_timeout"),
        (IssueError::SequenceGap, STATUS_CONFLICT, "sequence_gap"),
        (IssueError::AgentLimit, STATUS_CONFLICT, "agent_limit"),
        (IssueError::Range, STATUS_UNAVAILABLE, "command_unavailable"),
    ];
    for (error, status, code) in table {
        let refusal = refusal_of(&error);
        assert_eq!((refusal.status.as_u16(), refusal.code), (status, code));
    }
    assert_eq!(pool_refusal(&alerts::error::StoreError::Busy), POOL_FULL);
    assert_eq!(pool_refusal(&alerts::error::StoreError::BadCreated), UNAVAILABLE);
    Ok(())
}


#[test]
fn the_body_is_counted_before_it_is_parsed_and_only_two_actions_exist() -> TestResult {
    let good = parse_body(br#"{"agent_id":"a1"}"#).map_err(|refusal| refusal.code)?;
    assert_eq!(good.agent_id.as_str(), "a1");
    assert_eq!(action_text(&IssueAction::CollectStatus), "collect_status");
    assert_eq!(action_text(&IssueAction::Ping), "ping");
    let update = IssueAction::Update {
        version: "1.2.3".to_owned(),
        sha256: "0".repeat(DIGEST_HEX_LENGTH),
        size: 1,
        release_signature: [0; SIGNATURE_LENGTH],
    };
    assert_eq!(action_text(&update), "update");
    assert_eq!(
        action_text(&IssueAction::ChangePolicy {
            version: 1,
            policy: "a".to_owned()
        }),
        "change_policy"
    );
    assert_eq!(
        action_text(&IssueAction::OpenDesktop {
            session_id: "0".repeat(DESKTOP_SESSION_LENGTH),
            requester: "alice".to_owned(),
            max_seconds: 1
        }),
        "open_desktop"
    );
    assert_eq!(
        action_text(&IssueAction::OpenShell {
            session_id: "s".to_owned(),
            asset: "a".to_owned(),
            ticket: "t".to_owned(),
            requester: "r".to_owned(),
            approvers: Vec::new(),
            max_seconds: 1,
            idle_seconds: 1
        }),
        "open_shell"
    );
    assert_eq!(
        action_text(&IssueAction::DeployPackage {
            manager: agent_command::model::PackageManager::Apt,
            package: "nginx".to_owned(),
            version: "1.0".to_owned(),
            service: None,
            settle_seconds: 0,
        }),
        "deploy_package"
    );
    let scan = IssueAction::AvScan {
        path: "/srv/a.bin".to_owned(),
    };
    assert_eq!(action_text(&scan), "av_scan");
    assert_eq!(platform::commands::action_parameters(&scan), [("path", "/srv/a.bin".to_owned())]);
    assert_eq!(
        platform::commands::key_id_setting(command_issue::key::Role::AvScan),
        "commands.av_scan_key_id"
    );
    assert_eq!(
        platform::commands::key_id_setting(command_issue::key::Role::Deploy),
        "commands.deploy_key_id"
    );
    assert_eq!(
        platform::commands::key_id_setting(command_issue::key::Role::Shell),
        "commands.shell_key_id"
    );
    assert_eq!(parse_body(&vec![b' '; BODY_LIMIT + 1]).err(), Some(TOO_LARGE));
    let (guard, buffer) = capture();
    assert_eq!(parse_body(&vec![b' '; BODY_LIMIT]).err(), Some(BAD_REQUEST));
    drop(guard);
    assert!(logged(&buffer).contains("command body refused"));
    assert_eq!(parse_body(br#"{"agent_id":"a1","action":"isolate"}"#).err(), Some(BAD_REQUEST));
    assert_eq!(parse_body(br#"{"agent_id":"a1","x":1}"#).err(), Some(BAD_REQUEST));
    assert_eq!(target_of("agent1"), "agent1");
    assert_eq!(target_of("a/b"), "<invalid>");
    assert_eq!(INVALID_AGENT.status.as_u16(), STATUS_BAD_REQUEST);
    Ok(())
}


#[test]
fn the_counters_are_per_tenant_shared_and_bounded() -> TestResult {
    let counters = Mutex::new(BTreeMap::new());
    let first = counter_for(&counters, "a");
    let again = counter_for(&counters, "a");
    let other = counter_for(&counters, "b");
    first.fetch_add(1, Ordering::SeqCst);
    assert_eq!((again.load(Ordering::SeqCst), other.load(Ordering::SeqCst)), (1, 0));
    (0..MAX_TENANT_COUNTERS).for_each(|index| {
        counter_for(&counters, &format!("t{index}"));
    });
    let overflow = counter_for(&counters, "late");
    overflow.fetch_add(1, Ordering::SeqCst);
    assert_eq!(counter_for(&counters, "late").load(Ordering::SeqCst), 0);
    assert_eq!(counters.lock().map_err(|_| "poisoned")?.len(), MAX_TENANT_COUNTERS);
    Ok(())
}


#[tokio::test]
async fn a_cancelled_task_is_a_fixed_500_and_the_recorded_issue_is_taken_once() -> TestResult {
    let handle = tokio::spawn(std::future::pending::<axum::response::Response>());
    handle.abort();
    let (guard, buffer) = capture();
    let response = finished(handle.await);
    drop(guard);
    assert!(logged(&buffer).contains("command issue task failed"));
    assert_eq!(response.status().as_u16(), STATUS_INTERNAL);
    let slot = Mutex::new(Some(issued()));
    assert_eq!(take_issued(&slot), Some(issued()));
    assert_eq!(take_issued(&slot), None);
    let parameters = issued_parameters(&issued());
    assert!(parameters.contains(&("action", "collect_status".to_owned())) && parameters.contains(&("sequence", "3".to_owned())));
    let view = view_of(&issued());
    assert_eq!(
        (view.sequence, view.issued_at, view.expires_at, view.command_id.as_str()),
        (THIRD_SEQUENCE, ISSUED_AT, FUTURE_EXPIRY, "ab")
    );
    assert!(serde_json::to_string(&view)?.contains(&format!("\"issued_at\":{}", ISSUED_AT)));
    Ok(())
}


#[test]
fn the_module_is_wired_into_names_start_only_keys_migrations_caps_and_access() -> TestResult {
    assert_eq!(module_of("commands"), Some(Module::Commands));
    assert!(start_only_keys(Selected {
        commands_selected: true,
        ..Selected::default()
    })
    .contains(&core_api::reload::TENANT_START_ONLY));
    assert!(!start_only_keys(Selected::default()).contains(&core_api::reload::TENANT_START_ONLY));
    assert!(start_only_keys(Selected::default()).contains(&"commands.keys_file"));
    assert!(start_only_keys(Selected::default()).contains(&"commands.nats_file"));
    for key in ["commands.release_seed_file", "commands.policy_seed_file", "commands.policies_dir"] {
        assert!(start_only_keys(Selected::default()).contains(&key), "{key}");
    }
    assert!(!start_only_keys(Selected::default()).contains(&"commands.dir"));
    assert!(!start_only_keys(Selected::default()).contains(&"commands.key_id"));
    assert!(!start_only_keys(Selected::default()).contains(&"commands.routine_seed_file"));
    assert!(migration_plan(&[Module::Commands])
        .iter()
        .any(|(namespace, _)| *namespace == "command_issue"));
    assert!(migration_plan(&[Module::Alerts])
        .iter()
        .all(|(namespace, _)| *namespace != "command_issue"));
    assert_eq!((module_cap(Module::Commands), pg_cap(Module::Commands)), (SMALL_CAP, SMALL_CAP));
    assert_eq!((module_cap(Module::Traces), pg_cap(Module::Traces)), (0, 0));
    let access = commands_access();
    assert_eq!(access.len(), ROUTES);
    assert!(access.values().all(|rule| rule.sensitive));
    let required = |path: &str| match access.get(&route_key("POST", path)).map(|rule| &rule.requirement) {
        Some(Requirement::Permission(name)) => name.clone(),
        _ => String::new(),
    };
    assert_eq!(required("/commands/ping"), "command.ping");
    assert_eq!(required("/commands/collect_status"), "command.collect_status");
    assert_eq!(required("/commands/update/requests"), "command.update");
    assert_eq!(required("/commands/change_policy/requests"), "command.change_policy");
    Ok(())
}


#[tokio::test]
async fn a_commands_module_without_a_runtime_is_a_named_error() -> TestResult {
    let dir = tempdir()?;
    let (module_file, _files) = site_files(dir.path())?;
    fs::write(
        dir.path().join("pg.yaml"),
        "host: 127.0.0.1\nport: 1\ndatabase: ostyr\nuser: ostyr\npassword_file: /run/pg.pass\nca_file: /run/ca.pem\n",
    )?;
    let (opened, _pg) = alerts::settings::open_pg_engine_as(&module_file, new_listener(), platform::merge::ACTOR)?;
    let held = Arc::new(tokio::sync::Semaphore::new(1));
    let refused = module_router(Module::Commands, &Arc::new(opened), &held, Runtimes::default());
    assert_eq!(refused.err(), Some(PlatformError::MissingCommandsRuntime));
    Ok(())
}
