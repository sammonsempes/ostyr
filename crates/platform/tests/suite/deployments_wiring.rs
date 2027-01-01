use crate::agents::seen_line;
use crate::binary::{
    accepting, edit_then_reload, edit_then_watch, fake_with, refused_with, run_to_end, serve_then_interrupt, write_site, CLOSED_PORT,
};
use crate::command_outcomes::{ok_reply, stand};
use crate::commands::{audit_text, body_of, post, published, site_with_runtime, Site};
use crate::commands_site::{capture, commands_lines, commands_lines_for, logged, private_text, public_hex, seed_hex, ROUTINE_ACTIONS};
use crate::commands_site::{ROUTINE_KEY_ID, ROUTINE_SEED_BYTE};
use crate::deployments_site::{EXAMPLE, NAME};
use crate::events::{bound_port, write_settings_timed, PATIENT_TIMEOUT_MS};
use crate::types::{TestError, TestResult};
use agent_command::model::PackageManager;
use command_issue::error::IssueError;
use command_issue::issue::IssueAction;
use command_issue::key::Role;
use command_issue::limits::Limits;
use command_issue::order::PublishRefusal;
use command_issue::sequence::ROW_SQL;
use core_api::model::{Authenticated, RequestId};
use core_api::reload::TENANT_START_ONLY;
use core_config::reload::{current_config, ReloadOutcome};
use core_config::types::SettingsMap;
use core_pg::scope::tenant_scope;
use pg_fake::fake::int8_cell;
use platform::commands::{append_record, check_generic, key_id_setting, run_issue, Caller, CommandsState, IssueBody, DEPLOYMENT_ROUTE_ONLY};
use platform::deployments::{
    advance_tools, append_advance, deployments_backend, deployments_files_of, deployments_mounted, deployments_startup, issue_deployment,
    leased_store, open_deployments, store_refusal, DeploymentsFiles, DeploymentsRuntime, ADVANCE_PATH, DETAIL_PATH, LIST_PATH,
    MAX_RUN_ROWS_PER_TENANT, MAX_UNCONFIRMED_DEPLOYMENTS_PER_AGENT, REFRESH_PATH, SETTING_DEPLOYMENTS_FILE, SETTING_DEPLOY_KEY_ID,
    SETTING_DEPLOY_SEED_FILE,
};
use platform::deployments_advance::{deployment_note, Target};
use platform::deployments_store::{ask, RunKey, RUN_SQL};
use platform::error::PlatformError;
use platform::events::{open_events, EventsRuntime, SETTING_EVENTS_SETTINGS};
use platform::merge::{
    migration_plan, module_access, module_document, module_of, module_parts, start_only_keys, Runtimes, Selected, BASE_START_ONLY,
};
use platform::model::Module;
use platform::permits::{module_cap, SMALL_CAP};
use remote_shell::error::StoreError;
use std::fs;
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::{Arc, PoisonError};
use tokio::sync::Semaphore;


const DEPLOY_SEED_BYTE: u8 = 17;


const SECOND_DEPLOY_SEED_BYTE: u8 = 18;


const POOL: usize = 4;


const MODULES: &str = "commands, remote_shell, events, deployments";


const PINGER_PATH: &str = "/commands/ping";


const DIGEST_CHARS: usize = 64;


const ORDER_ENDS: i64 = 61;


const DIGEST_PAIRS: usize = 32;


const SETTLE_SECONDS: u32 = 30;


const DEPLOYMENTS: usize = 2;


const ONE_AT_A_TIME: usize = 4;


const STATUS_CREATED: u16 = 201;


const STATUS_FORBIDDEN: u16 = 403;


const STATUS_NOT_FOUND: u16 = 404;


const STATUS_OK: u16 = 200;


const STATUS_TOO_MANY: u16 = 429;


const STATUS_UNAVAILABLE: u16 = 503;


const ABSENT_LINE: &str = "no deployments file, none loaded";


pub fn deploy_lines(dir: &Path) -> Result<String, TestError> {
    let entry = |id: &str, class: &str, byte: u8, actions: &str| {
        format!(
            "  - id: {id}\n    class: {class}\n    public_key: {}\n    not_before: 0\n    not_after: 4000000000\n    actions: {actions}\n",
            public_hex(byte)
        )
    };
    fs::write(
        dir.join("routine-keys.yaml"),
        format!(
            "keys:\n{}{}{}",
            entry(ROUTINE_KEY_ID, "routine", ROUTINE_SEED_BYTE, ROUTINE_ACTIONS),
            entry("deploy-1", "sensitive", DEPLOY_SEED_BYTE, "[deploy_package]"),
            entry("deploy-2", "sensitive", SECOND_DEPLOY_SEED_BYTE, "[deploy_package]")
        ),
    )?;
    private_text(&dir.join("deploy.seed"), &format!("{}\n", seed_hex(DEPLOY_SEED_BYTE)))?;
    private_text(&dir.join("deploy2.seed"), &format!("{}\n", seed_hex(SECOND_DEPLOY_SEED_BYTE)))?;
    fs::write(dir.join("deployments.yaml"), EXAMPLE)?;
    Ok(format!(
        "  {SETTING_DEPLOY_SEED_FILE}: {}\n  {SETTING_DEPLOY_KEY_ID}: deploy-1\n",
        dir.join("deploy.seed").display()
    ))
}


/// The deployment file, and the reader settings of the events module that read its outcomes.
fn file_line(dir: &Path) -> Result<String, TestError> {
    let settings = write_settings_timed(dir, CLOSED_PORT, PATIENT_TIMEOUT_MS)?;
    Ok(format!(
        "  {SETTING_DEPLOYMENTS_FILE}: {}\n  {SETTING_EVENTS_SETTINGS}: {}\n",
        dir.join("deployments.yaml").display(),
        settings.display()
    ))
}


async fn signing_site() -> Result<Site, TestError> {
    site_with_runtime(Limits::default(), POOL, append_record, &deploy_lines, &|runtime| runtime).await
}


pub fn caller(site: &Site) -> Result<Caller, TestError> {
    let app = Arc::clone(site.listener.state.get().ok_or("no state")?);
    Ok(Caller {
        identity: app.identity.load_full(),
        app,
        request_id: "r-1".to_owned(),
        user: "oidc:9".to_owned(),
        append: append_advance,
        note: Vec::new(),
    })
}


pub fn state_of(site: &Site) -> Arc<CommandsState> {
    Arc::new(CommandsState {
        runtime: site.runtime.clone(),
        engine: Arc::clone(&site.engine),
        permits: Arc::new(Semaphore::new(1)),
        agents: None,
    })
}


pub fn install() -> IssueAction {
    IssueAction::DeployPackage {
        manager: PackageManager::Apt,
        package: "nginx".to_owned(),
        version: "1.26.3".to_owned(),
        service: None,
        settle_seconds: SETTLE_SECONDS,
    }
}


fn events_of(site: &Site) -> Result<EventsRuntime, TestError> {
    let file = write_settings_timed(site.dir.path(), CLOSED_PORT, PATIENT_TIMEOUT_MS)?;
    Ok(open_events(&file, "acme", "platform", &site.listener)?)
}


fn opened(site: &Site) -> DeploymentsRuntime {
    let files = DeploymentsFiles {
        deployments: site.dir.path().join("deployments.yaml"),
    };
    open_deployments(&files, &site.runtime, "acme", "platform", &site.listener)
}


#[test]
fn each_missing_module_and_setting_is_named_in_the_error_and_at_the_start() -> TestResult {
    let all = [Module::Commands, Module::RemoteShell, Module::Events, Module::Deployments];
    let mut settings = SettingsMap::new();
    assert_eq!(deployments_files_of(&settings, &[Module::Commands])?, None);
    assert_eq!(
        deployments_files_of(&settings, &[Module::RemoteShell, Module::Deployments]),
        Err(PlatformError::DeploymentsNeedCommands)
    );
    assert_eq!(
        deployments_files_of(&settings, &[Module::Commands, Module::Deployments]),
        Err(PlatformError::DeploymentsNeedShell)
    );
    assert_eq!(
        deployments_files_of(&settings, &[Module::Commands, Module::RemoteShell, Module::Deployments]),
        Err(PlatformError::DeploymentsNeedEvents)
    );
    let keys = [
        SETTING_DEPLOYMENTS_FILE,
        SETTING_DEPLOY_SEED_FILE,
        SETTING_DEPLOY_KEY_ID,
        SETTING_EVENTS_SETTINGS,
    ];
    for key in keys {
        assert_eq!(deployments_files_of(&settings, &all), Err(PlatformError::MissingDeploymentsSetting(key)));
        settings.insert(key.to_owned(), format!("/x/{key}"));
    }
    let files = deployments_files_of(&settings, &all)?.ok_or("no files")?;
    assert_eq!(files.deployments, Path::new("/x/deployments.file"));
    assert_eq!(SETTING_DEPLOY_SEED_FILE, Role::Deploy.to_string());
    assert_eq!(key_id_setting(Role::Deploy), SETTING_DEPLOY_KEY_ID);

    let dir = tempfile::tempdir()?;
    let lines = format!("{}{}{}", commands_lines(dir.path())?, deploy_lines(dir.path())?, file_line(dir.path())?);
    let site = |modules: &str, extra: &str| write_site(dir.path(), CLOSED_PORT, "", modules, extra);
    refused_with(
        &run_to_end(&[&site("remote_shell, deployments", &lines)?])?,
        "deployments module needs the commands module",
    )?;
    refused_with(
        &run_to_end(&[&site("commands, deployments", &lines)?])?,
        "deployments module needs the remote_shell module",
    )?;
    refused_with(
        &run_to_end(&[&site("commands, remote_shell, deployments", &lines)?])?,
        "deployments module needs the events module",
    )?;
    for key in keys {
        let without: String = lines.lines().filter(|line| !line.contains(key)).map(|line| format!("{line}\n")).collect();
        refused_with(&run_to_end(&[&site(MODULES, &without)?])?, key)?;
    }
    Ok(())
}


#[test]
fn the_module_has_its_cap_its_routes_its_document_its_rows_and_its_start_only_keys() -> TestResult {
    assert_eq!(module_of("deployments"), Some(Module::Deployments));
    assert_eq!(module_cap(Module::Deployments), SMALL_CAP);
    assert_eq!(
        module_access(Module::Deployments).keys().collect::<Vec<_>>(),
        [
            "GET /deployments",
            "GET /deployments/{name}",
            "POST /deployments/{name}/advance",
            "POST /deployments/{name}/refresh"
        ]
    );
    let document = module_document(Module::Deployments);
    for path in [LIST_PATH, DETAIL_PATH, ADVANCE_PATH, REFRESH_PATH] {
        assert!(document.paths.paths.contains_key(path), "{path}");
    }
    let names = |modules: &[Module]| migration_plan(modules).into_iter().map(|(name, _plan)| name).collect::<Vec<_>>();
    assert!(names(&[Module::Deployments]).contains(&"deployments"));
    assert!(!names(&[Module::Commands, Module::RemoteShell]).contains(&"deployments"));
    for key in [SETTING_DEPLOYMENTS_FILE, SETTING_DEPLOY_SEED_FILE] {
        assert!(BASE_START_ONLY.contains(&key), "{key}");
    }
    let alone: [fn(&mut Selected); ONE_AT_A_TIME] = [
        |selected| selected.deployments_selected = true,
        |selected| selected.remote_desktop_selected = true,
        |selected| selected.cost_selected = true,
        |selected| selected.intel_selected = true,
    ];
    for (index, choose) in alone.iter().enumerate() {
        let mut selected = Selected::default();
        choose(&mut selected);
        assert!(start_only_keys(selected).contains(&TENANT_START_ONLY), "{index}");
    }
    assert!(!start_only_keys(Selected::default()).contains(&TENANT_START_ONLY));
    let refused = crate::fixture::unweighted_parts("deployments")?;
    assert!(matches!(refused, Err(PlatformError::MissingDeploymentsRuntime)), "{:?}", refused.err());
    assert!(Runtimes::default().deployments.is_none());
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn the_binary_serves_the_module_and_exits_cleanly_with_its_first_file_audited() -> TestResult {
    let dir = tempfile::tempdir()?;
    let (fake, ca_pem) = fake_with(accepting()).await?;
    let extra = format!("{}{}{}", commands_lines(dir.path())?, deploy_lines(dir.path())?, file_line(dir.path())?);
    let module_file = write_site(dir.path(), fake.port, &ca_pem, MODULES, &extra)?;
    tokio::task::block_in_place(|| serve_then_interrupt(&module_file))?;
    let audit = fs::read_to_string(dir.path().join("audit.log"))?;
    assert!(audit.contains(&crate::deployments_site::parsed(EXAMPLE)?.file_digest), "{audit}");
    Ok(())
}


#[test]
fn the_served_binary_takes_the_first_file_at_start_and_a_changed_one_without_a_restart() -> TestResult {
    let runtime = tokio::runtime::Runtime::new()?;
    let (fake, ca_pem) = runtime.block_on(fake_with(accepting()))?;
    let dir = tempfile::tempdir()?;
    let extra = format!("{}{}{}", commands_lines(dir.path())?, deploy_lines(dir.path())?, file_line(dir.path())?);
    let module_file = write_site(dir.path(), fake.port, &ca_pem, MODULES, &extra)?;
    let file = dir.path().join("deployments.yaml");
    let digest_of = |text: &str| -> Result<String, TestError> { Ok(crate::deployments_site::parsed(text)?.file_digest) };
    let changed = EXAMPLE.replace("24.09", "24.10");
    let next = digest_of(&changed)?;
    let audit = edit_then_watch(&module_file, &|| Ok(fs::write(&file, &changed)?), &next)?;
    assert!(audit.contains(&digest_of(EXAMPLE)?), "{audit}");
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn the_served_binary_reloads_the_deploy_pair_on_sighup_without_a_restart() -> TestResult {
    let (fake, ca_pem) = fake_with(accepting()).await?;
    let nats = crate::nats_stub::start_stub(None, |_| {})?;
    let dir = tempfile::tempdir()?;
    let lines = format!(
        "{}{}{}",
        commands_lines_for(dir.path(), nats.port)?,
        deploy_lines(dir.path())?,
        file_line(dir.path())?
    );
    let module_file = write_site(dir.path(), fake.port, &ca_pem, MODULES, &lines)?;
    let edit = || -> TestResult {
        let text = fs::read_to_string(&module_file)?
            .replace(
                &format!("{SETTING_DEPLOY_KEY_ID}: deploy-1"),
                &format!("{SETTING_DEPLOY_KEY_ID}: deploy-2"),
            )
            .replace("deploy.seed", "deploy2.seed");
        Ok(fs::write(&module_file, text)?)
    };
    let second = public_hex(SECOND_DEPLOY_SEED_BYTE);
    let audit = tokio::task::block_in_place(|| edit_then_reload(&module_file, &edit, &second))?;
    assert!(audit.contains("config.reload") && audit.contains("deploy-2"), "{audit}");
    Ok(())
}


#[test]
fn every_route_of_a_sensitive_module_is_sensitive() -> TestResult {
    for module in [
        Module::Vulnerabilities,
        Module::RemoteShell,
        Module::Posture,
        Module::Commands,
        Module::Events,
        Module::Metrics,
        Module::Cost,
        Module::RemoteDesktop,
        Module::Deployments,
    ] {
        let access = module_access(module);
        assert!(!access.is_empty(), "{module:?}");
        assert!(access.values().all(|rule| rule.sensitive), "{module:?}");
    }
    Ok(())
}


#[tokio::test]
async fn the_deploy_pair_signs_one_sensitive_order_and_its_record_names_the_install() -> TestResult {
    let site = signing_site().await?;
    assert!(site.runtime.deploy.is_some());
    let entry = crate::deployments_site::parsed(EXAMPLE)?;
    let target = Target {
        file_digest: entry.file_digest.clone(),
        key: RunKey {
            scope: tenant_scope("acme")?,
            deployment: NAME.to_owned(),
            digest: "ab".repeat(DIGEST_PAIRS),
        },
        entry: entry.deployments.first().cloned().ok_or("no entry")?,
    };
    let noted = Caller {
        note: deployment_note(&target, "0123456789abcdef"),
        ..caller(&site)?
    };
    let issued = issue_deployment(state_of(&site), noted, "agent1".to_owned(), install()).await?;
    let sent = published(&site);
    assert_eq!(sent.len(), 1);
    let (subject, headers, _payload) = sent.first().ok_or("nothing published")?;
    assert_eq!(subject, "orders.acme.agent1");
    assert!(headers.contains("acme:agent1:sensitive:1"), "{headers}");
    assert_eq!((issued.sequence, issued.agent_id.as_str()), (1, "agent1"));
    let audit = audit_text(&site)?;
    let record = audit.lines().find(|line| line.contains("command.issue")).ok_or("no record")?;
    for (key, value) in [
        ("action", "deploy_package"),
        ("manager", "apt"),
        ("package", "nginx"),
        ("version", "1.26.3"),
        ("service", "-"),
        ("settle_seconds", "30"),
        ("deployment", NAME),
        ("entry_digest", "abababababab"),
        ("deployment_request", "0123456789abcdef"),
    ] {
        assert!(record.contains(&format!("\"{key}\":\"{value}\"")), "{key}: {record}");
    }
    Ok(())
}


#[tokio::test]
async fn without_a_deploy_pair_the_order_is_no_key_and_nothing_leaves() -> TestResult {
    let site = signing_site().await?;
    let state = Arc::new(CommandsState {
        runtime: platform::commands::CommandsRuntime {
            deploy: None,
            ..site.runtime.clone()
        },
        engine: Arc::clone(&site.engine),
        permits: Arc::new(Semaphore::new(1)),
        agents: None,
    });
    let refused = issue_deployment(state, caller(&site)?, "agent1".to_owned(), install()).await;
    assert!(matches!(refused, Err(IssueError::NoKey)), "{refused:?}");
    assert!(published(&site).is_empty());
    Ok(())
}


#[tokio::test]
async fn a_failed_publish_has_its_own_record_and_a_database_that_is_gone_is_a_hook_refusal() -> TestResult {
    let site = signing_site().await?;
    crate::nats_stub::lock(&site.nats.hub).fail_publish = true;
    let refused = issue_deployment(state_of(&site), caller(&site)?, "agent1".to_owned(), install()).await;
    assert!(matches!(refused, Err(IssueError::Publish { .. })), "{refused:?}");
    assert!(audit_text(&site)?.contains("command.publish_"), "{}", audit_text(&site)?);
    let none = Arc::new(CommandsState {
        permits: Arc::new(Semaphore::new(0)),
        ..state_of(&site).as_ref().clone()
    });
    let no_connection = issue_deployment(none, caller(&site)?, "agent1".to_owned(), install()).await;
    assert!(matches!(no_connection, Err(IssueError::Hook(_))), "{no_connection:?}");
    Ok(())
}


#[tokio::test]
async fn the_generic_command_refuses_a_package_by_name_whatever_the_criticality() -> TestResult {
    let site = signing_site().await?;
    let commands = state_of(&site);
    let body = IssueBody {
        agent_id: "agent1".to_owned(),
    };
    let generic = Caller {
        append: append_record,
        ..caller(&site)?
    };
    let refused = run_issue(&generic, &commands, &install(), &body, None).await;
    assert_eq!(refused.err(), Some(DEPLOYMENT_ROUTE_ONLY));
    assert!(published(&site).is_empty());
    assert!(site.script.rows.lock().unwrap_or_else(PoisonError::into_inner).seen.is_empty());
    assert!(audit_text(&site)?.contains("deployment_route_only"));
    assert_eq!(check_generic(&install()), Err(DEPLOYMENT_ROUTE_ONLY));
    assert_eq!(check_generic(&IssueAction::Ping), Ok(()));
    let token = crate::fixture::login(&site.router, crate::fixture::PINGER).await?;
    assert_eq!(
        post(&site, Some(&token), "/commands/deploy_package", body_of("agent1")).await?.0,
        STATUS_FORBIDDEN
    );
    assert_eq!(post(&site, Some(&token), PINGER_PATH, body_of("agent1")).await?.0, STATUS_CREATED);
    Ok(())
}


/// Two places spell the fields of `DeployPackage`: the audit reads them in `commands.rs`, the advance builds them; a third one fails here.
#[test]
fn only_the_advance_builds_a_deploy_action() -> TestResult {
    let sources = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut spelled = fs::read_dir(sources)?
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .filter(|entry| entry.path().is_file())
        .map(|entry| Ok((entry.file_name().to_string_lossy().into_owned(), fs::read_to_string(entry.path())?)))
        .collect::<Result<Vec<_>, std::io::Error>>()?
        .into_iter()
        .map(|(name, text)| {
            (
                name,
                text.matches("DeployPackage {").count() - text.matches("DeployPackage { .. }").count(),
            )
        })
        .filter(|(_name, count)| *count > 0)
        .collect::<Vec<_>>();
    spelled.sort();
    assert_eq!(spelled, [("commands.rs".to_owned(), 1), ("deployments_advance.rs".to_owned(), 1)]);
    Ok(())
}


#[tokio::test]
async fn an_advance_takes_one_place_and_opens_its_connections_inside_it() -> TestResult {
    let site = signing_site().await?;
    let runtime = opened(&site);
    let permits = Arc::new(Semaphore::new(1));
    let events = events_of(&site)?;
    let reads = Arc::new(Semaphore::new(1));
    let backend = deployments_backend(&runtime, &site.engine, &permits, &events, &reads);
    let key = RunKey {
        scope: tenant_scope("acme")?,
        deployment: NAME.to_owned(),
        digest: "a".repeat(DIGEST_CHARS),
    };
    let tools = (backend.advance)().ok_or("the pool was full")?;
    assert_eq!(permits.available_permits(), 0);
    assert_eq!(
        (tools.caps.rows, tools.caps.device),
        (MAX_RUN_ROWS_PER_TENANT, MAX_UNCONFIRMED_DEPLOYMENTS_PER_AGENT)
    );
    assert!(advance_tools(&site.runtime, &site.engine, &permits).is_none());
    assert!(ask(&tools.store, &key, RUN_SQL, Vec::new()).await.is_ok_and(|rows| rows.is_empty()));
    let issued = (tools.issue)(caller(&site)?, "agent1".to_owned(), install()).await?;
    assert_eq!(issued.sequence, 1);
    let busy = (backend.read)().await.err().ok_or("a read got a connection")?;
    assert_eq!(store_refusal(&busy).status.as_u16(), STATUS_TOO_MANY);
    drop(tools);
    assert_eq!(permits.available_permits(), 1);
    let store = (backend.read)().await?;
    assert_eq!(permits.available_permits(), 0);
    assert!(ask(&store, &key, RUN_SQL, Vec::new()).await.is_ok_and(|rows| rows.is_empty()));
    drop(store);
    assert_eq!(permits.available_permits(), 1);
    let refused = leased_store(Arc::clone(&site.engine), Arc::new(Semaphore::new(0))).await;
    assert!(matches!(refused.err(), Some(StoreError::Lease(_))));
    Ok(())
}


#[tokio::test]
async fn the_mounted_router_answers_on_the_module_paths() -> TestResult {
    let site = signing_site().await?;
    let app = caller(&site)?.app;
    let events = events_of(&site)?;
    let reads = Arc::new(Semaphore::new(1));
    let mounted = deployments_mounted(&opened(&site), &site.engine, &Arc::new(Semaphore::new(1)), &events, &reads)
        .layer(axum::Extension(app.identity.load_full()))
        .with_state(app);
    for path in [LIST_PATH, "/deployments/nginx-security"] {
        let answer = crate::fixture::call(&mounted, "GET", path, None, axum::body::Body::empty()).await?;
        assert_eq!(answer.status().as_u16(), STATUS_OK, "{path}");
    }
    let absent = crate::fixture::call(&mounted, "GET", "/deployment", None, axum::body::Body::empty()).await?;
    assert_eq!(absent.status().as_u16(), STATUS_NOT_FOUND);
    Ok(())
}


/// The reads of the deployments take a place of the events module, never one of their own.
#[tokio::test]
async fn the_merged_module_reads_its_outcomes_in_the_pool_of_the_events_module() -> TestResult {
    let site = signing_site().await?;
    let app = caller(&site)?.app;
    let runtime = opened(&site);
    deployments_startup(&runtime)();
    let digest = crate::deployments_site::digest_in(&crate::deployments_site::parsed(EXAMPLE)?, NAME)?;
    let word = |value: &str| Some(value.as_bytes().to_vec());
    let row = [NAME, &digest, "pilot-1", "issued"].map(word);
    let numbers = [1, 1, ORDER_ENDS, 1].map(int8_cell);
    *site.script.orders.lock().unwrap_or_else(PoisonError::into_inner) = vec![row.into_iter().chain(numbers).collect()];
    let events = events_of(&site)?;
    let modules = [Module::Events, Module::Deployments];
    for (reads, unread, unreadable) in [(0, 1, 0), (1, 0, 1)] {
        let pools = vec![
            (Module::Events, Arc::new(Semaphore::new(reads))),
            (Module::Deployments, Arc::new(Semaphore::new(POOL))),
        ];
        let runtimes = Runtimes {
            events: Some(&events),
            deployments: Some(&runtime),
            ..Runtimes::default()
        };
        let (router, _access, _documents) = module_parts(&modules, &site.engine, &pools, runtimes)?;
        let mounted = router
            .layer(axum::Extension(app.identity.load_full()))
            .layer(axum::Extension(RequestId("r-1".to_owned())))
            .layer(axum::Extension(Authenticated {
                user: "oidc:9".to_owned(),
                token: String::new().into(),
            }))
            .with_state(Arc::clone(&app));
        let path = format!("/deployments/{NAME}/refresh");
        let answer = crate::fixture::call(&mounted, "POST", &path, None, axum::body::Body::empty()).await?;
        let body = crate::fixture::body_json(answer).await?;
        assert_eq!(
            (body.get("unread"), body.get("outcome_unreadable")),
            (Some(&unread.into()), Some(&unreadable.into())),
            "{body}"
        );
    }
    Ok(())
}


/// The heartbeats too: the page of the merged module reads them from the store of the events module, in its pool.
#[tokio::test]
async fn the_merged_module_reads_the_heartbeats_with_the_settings_and_the_pool_of_the_events_module() -> TestResult {
    let site = signing_site().await?;
    let app = caller(&site)?.app;
    let runtime = opened(&site);
    deployments_startup(&runtime)();
    let (listener, port) = bound_port()?;
    let file = write_settings_timed(site.dir.path(), port, PATIENT_TIMEOUT_MS)?;
    let events = open_events(&file, "acme", "platform", &site.listener)?;
    let heard_at = (app.clock)().unix_timestamp() * platform::agents::MILLIS_PER_SECOND;
    let (running, _done) = stand(listener, ok_reply(&seen_line("pilot-1", heard_at, "1.0.0")), None);
    for (reads, presence, held) in [(0, "unavailable", vec![]), (1, "ok", vec!["pilot-2"])] {
        let pools = vec![
            (Module::Events, Arc::new(Semaphore::new(reads))),
            (Module::Deployments, Arc::new(Semaphore::new(POOL))),
        ];
        let runtimes = Runtimes {
            events: Some(&events),
            deployments: Some(&runtime),
            ..Runtimes::default()
        };
        let (router, _access, _documents) = module_parts(&[Module::Events, Module::Deployments], &site.engine, &pools, runtimes)?;
        let mounted = router.layer(axum::Extension(app.identity.load_full())).with_state(Arc::clone(&app));
        let path = format!("/deployments/{NAME}");
        let answer = crate::fixture::call(&mounted, "GET", &path, None, axum::body::Body::empty()).await?;
        let body = crate::fixture::body_json(answer).await?;
        assert_eq!(
            (body.get("presence"), body.get("held_by")),
            (Some(&presence.into()), Some(&held.into())),
            "{body}"
        );
    }
    running.handle.join().map_err(|_panic| "stand-in panicked")??;
    Ok(())
}


#[tokio::test]
async fn the_file_is_taken_by_the_startup_reload_and_a_bad_one_keeps_it() -> TestResult {
    let site = signing_site().await?;
    let runtime = opened(&site);
    let one = Arc::new(Semaphore::new(1));
    let backend = deployments_backend(&runtime, &site.engine, &one, &events_of(&site)?, &one);
    let start = deployments_startup(&runtime);
    assert!(matches!(start(), ReloadOutcome::Applied { .. } | ReloadOutcome::Unchanged));
    let first = (backend.file)();
    assert_eq!(first.as_ref().as_ref().ok_or("no file")?.deployments.len(), DEPLOYMENTS);
    fs::write(site.dir.path().join("deployments.yaml"), "tenant: acme\ndeployments: [\n")?;
    let again = deployments_startup(&runtime);
    assert!(!matches!(again(), ReloadOutcome::Applied { .. }));
    assert_eq!(current_config(&runtime.file).as_ref(), first.as_ref());
    Ok(())
}


#[tokio::test]
async fn a_start_without_a_file_says_so_once_refuses_nothing_and_answers_503() -> TestResult {
    let site = signing_site().await?;
    let file = site.dir.path().join("deployments.yaml");
    fs::remove_file(&file)?;
    let app = caller(&site)?.app;
    let events = events_of(&site)?;
    let (guard, buffer) = capture();
    let runtime = opened(&site);
    assert_eq!(deployments_startup(&runtime)(), ReloadOutcome::Unchanged);
    drop(guard);
    let log = logged(&buffer);
    assert_eq!(log.lines().filter(|line| line.contains(ABSENT_LINE)).count(), 1, "{log}");
    assert!(log.lines().any(|line| line.contains(ABSENT_LINE) && line.contains(" INFO ")), "{log}");
    assert!(!log.contains("refused") && !log.contains("ERROR"), "{log}");
    assert!(!audit_text(&site)?.contains("config.reload"));
    let one = Arc::new(Semaphore::new(1));
    let mounted = deployments_mounted(&runtime, &site.engine, &one, &events, &one)
        .layer(axum::Extension(app.identity.load_full()))
        .with_state(app);
    let answer = crate::fixture::call(&mounted, "GET", LIST_PATH, None, axum::body::Body::empty()).await?;
    assert_eq!(answer.status().as_u16(), STATUS_UNAVAILABLE);
    let body = crate::fixture::body_json(answer).await?.to_string();
    assert!(body.contains("deployments_not_loaded"), "{body}");
    Ok(())
}


#[tokio::test]
async fn a_bad_file_at_the_start_is_refused_and_audited_and_never_called_absent() -> TestResult {
    let site = signing_site().await?;
    fs::write(site.dir.path().join("deployments.yaml"), "tenant: acme\n")?;
    let (guard, buffer) = capture();
    let runtime = opened(&site);
    let outcome = deployments_startup(&runtime)();
    drop(guard);
    assert!(matches!(outcome, ReloadOutcome::Refused { .. }), "{outcome:?}");
    let log = logged(&buffer);
    assert!(log.contains("configuration reload refused, old configuration kept"), "{log}");
    assert!(!log.contains(ABSENT_LINE), "{log}");
    let audit = audit_text(&site)?;
    assert!(
        audit.lines().any(|line| line.contains("config.reload") && line.contains("denied")),
        "{audit}"
    );
    Ok(())
}


#[test]
fn the_served_binary_starts_without_a_file_and_loads_it_once_it_is_created() -> TestResult {
    let runtime = tokio::runtime::Runtime::new()?;
    let (fake, ca_pem) = runtime.block_on(fake_with(accepting()))?;
    let dir = tempfile::tempdir()?;
    let extra = format!("{}{}{}", commands_lines(dir.path())?, deploy_lines(dir.path())?, file_line(dir.path())?);
    let module_file = write_site(dir.path(), fake.port, &ca_pem, MODULES, &extra)?;
    let file = dir.path().join("deployments.yaml");
    let staged = dir.path().join("staged.yaml");
    fs::rename(&file, &staged)?;
    let digest = crate::deployments_site::parsed(EXAMPLE)?.file_digest;
    let audit = edit_then_watch(&module_file, &|| Ok(fs::rename(&staged, &file)?), &digest)?;
    assert!(!audit.contains("denied"), "{audit}");
    Ok(())
}


#[test]
fn a_timed_out_publish_is_the_only_kind_that_may_have_left() -> TestResult {
    for (refusal, action) in [
        (PublishRefusal::TimedOut, "command.publish_unconfirmed"),
        (PublishRefusal::Unconfirmed, "command.publish_unconfirmed"),
        (PublishRefusal::Full, "command.publish_failed"),
        (PublishRefusal::Unavailable, "command.publish_failed"),
        (PublishRefusal::Duplicate, "command.publish_failed"),
    ] {
        assert_eq!(platform::commands::publish_action(refusal), action);
    }
    Ok(())
}


#[tokio::test]
async fn a_database_that_fails_burns_no_sequence_and_prints_no_seed() -> TestResult {
    let (_guard, buffer) = capture();
    let site = signing_site().await?;
    *site.script.failing.lock().unwrap_or_else(PoisonError::into_inner) = Some(ROW_SQL);
    let refused = issue_deployment(state_of(&site), caller(&site)?, "agent1".to_owned(), install()).await;
    assert!(matches!(refused, Err(IssueError::Pg(_))), "{refused:?}");
    assert_eq!(site.script.counter.load(Ordering::SeqCst), 0);
    assert!(!logged(&buffer).contains(&seed_hex(DEPLOY_SEED_BYTE)));
    Ok(())
}
