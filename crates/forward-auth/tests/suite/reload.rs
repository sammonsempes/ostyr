use crate::fixture::{file_audit, runtime_of, world, world_with};
use crate::logging::{capture, text_of};
use crate::serve::{start, stop};
use crate::types::TestResult;
use core_api::server::new_listener;
use core_config::error::ConfigError;
use core_config::reload::current_config;
use core_config::reload::ReloadEngine;
use core_config::strict::refuse;
use forward_auth::keyfile::{keys_loaded, unloaded_keys};
use forward_auth::load::{rights_loaded, rights_loader, unloaded_rights};
use forward_auth::rights::rights_state;
use forward_auth::serve::{engine_context, engine_or_pending, first_engine, keep_reloading_with, serve_with, watched_key_files};
use forward_auth::serve_error::ServeError;
use forward_auth::service_settings::{key_files_of, load_service_settings};
use forward_auth::types::{KeyFile, KeyFiles};
use std::fs;
use std::io::{Error as IoError, ErrorKind};
use std::path::{Path, PathBuf};
use std::sync::Arc;


const TWO_FILES: usize = 2;


const OLD_KEY_FILL: u8 = 3;


const KEY_BYTES: usize = 32;


fn refusing_spawn(_body: core_config::types::ReloadBody) -> std::io::Result<std::thread::JoinHandle<()>> {
    Err(IoError::new(ErrorKind::WouldBlock, "thread refused"))
}


fn exercise<Config: Send + Sync + 'static>(engine: &Arc<ReloadEngine<Config>>, good: &Path) -> TestResult {
    let missing = PathBuf::from("/nonexistent-directory/file.yaml");
    assert!(matches!(
        keep_reloading_with(engine, &[missing], core_config::signal::spawn_named),
        Err(ServeError::Watch(_))
    ));
    assert!(matches!(
        keep_reloading_with(engine, &[good.to_path_buf()], refusing_spawn),
        Err(ServeError::Signals(_))
    ));
    assert!(keep_reloading_with(engine, &[good.to_path_buf()], core_config::signal::spawn_named).is_ok());
    Ok(())
}


#[test]
fn every_engine_refuses_a_missing_watch_directory_and_a_refused_signal_thread() -> TestResult {
    let environment = world()?;
    let runtime = runtime_of(&environment)?;
    let service = runtime.service.as_ref().ok_or("no service engine")?;
    let rights = runtime.rights.as_ref().ok_or("no rights engine")?;
    let keys = runtime.keys.as_ref().ok_or("no keys engine")?;
    exercise(service, &environment.service_file)?;
    exercise(rights, &environment.rights_file)?;
    exercise(keys, &environment.key_file)
}


fn refused_open<Config>() -> Result<ReloadEngine<Config>, ConfigError> {
    Err(refuse("x", "no".to_owned()))
}


#[test]
fn a_first_load_that_failed_is_logged_by_word_and_leaves_no_engine() -> TestResult {
    let (dispatch, captured) = capture();
    let first = tracing::dispatcher::with_default(&dispatch, || {
        (
            first_engine(refused_open::<forward_auth::service_settings::ServiceSettings>(), "service").is_none(),
            first_engine(refused_open::<forward_auth::types::Rights>(), "rights").is_none(),
            first_engine(refused_open::<forward_auth::types::SessionKeys>(), "keys").is_none(),
        )
    });
    assert_eq!(first, (true, true, true));
    let text = text_of(&captured);
    assert!(text.contains("service") && text.contains("rights") && text.contains("keys"), "{text}");
    Ok(())
}


#[test]
fn the_keys_engine_watches_both_key_files_and_the_service_file() -> TestResult {
    let both = KeyFiles {
        current: KeyFile {
            id: "a".to_owned(),
            path: PathBuf::from("/k/a"),
        },
        previous: Some(KeyFile {
            id: "b".to_owned(),
            path: PathBuf::from("/k/b"),
        }),
    };
    assert_eq!(
        watched_key_files(&both, Path::new("/s.yaml")),
        vec![PathBuf::from("/k/a"), PathBuf::from("/k/b"), PathBuf::from("/s.yaml")]
    );
    let only = KeyFiles { previous: None, ..both };
    assert_eq!(watched_key_files(&only, Path::new("/s.yaml")).len(), TWO_FILES);
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_refused_signal_thread_stops_the_service_with_a_named_error() -> TestResult {
    let environment = world()?;
    let result = serve_with(&environment.arguments, new_listener(), None, refusing_spawn).await;
    assert!(matches!(result, Err(ServeError::Signals(_))));
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn an_address_already_taken_stops_the_service_with_a_server_error() -> TestResult {
    let taken = std::net::TcpListener::bind("127.0.0.1:0")?;
    let environment = world()?;
    let module = fs::read_to_string(&environment.module_file)?.replace("127.0.0.1:0", &taken.local_addr()?.to_string());
    fs::write(&environment.module_file, module)?;
    let result = forward_auth::serve::serve_forward_auth(&environment.arguments, new_listener(), None).await;
    assert!(matches!(result, Err(ServeError::Server(_))), "{result:?}");
    Ok(())
}


#[tokio::test(flavor = "current_thread")]
async fn the_bound_address_is_announced_once_serving() -> TestResult {
    let (dispatch, captured) = capture();
    let _guard = tracing::dispatcher::set_default(&dispatch);
    let environment = world()?;
    let running = start(environment.arguments.clone()).await?;
    let wanted = running.address.to_string();
    let mut seen = text_of(&captured).contains(&wanted);
    let mut polls = 0;
    while !seen && polls < crate::serve::RELOAD_POLLS {
        tokio::time::sleep(crate::serve::RELOAD_POLL).await;
        seen = text_of(&captured).contains(&wanted);
        polls += 1;
    }
    assert!(seen, "{}", text_of(&captured));
    stop(running).await
}


#[tokio::test(flavor = "multi_thread")]
async fn a_previous_key_is_read_watched_and_still_verifies() -> TestResult {
    let environment = world_with("127.0.0.1")?;
    let old_key = environment.dir.path().join("old.key");
    crate::fixture::secret(&old_key, &[OLD_KEY_FILL; KEY_BYTES])?;
    let text = format!(
        "{}previous_key_id: old\nprevious_key_file: {}\n",
        crate::fixture::service_text(environment.dir.path()),
        old_key.display()
    );
    fs::write(&environment.service_file, text)?;
    let settings = load_service_settings(&environment.service_file)?;
    assert!(key_files_of(&settings).previous.is_some());
    let running = start(environment.arguments.clone()).await?;
    stop(running).await
}


const SIGNAL_POLLS: u32 = 3000;


const SIGNAL_POLL: std::time::Duration = std::time::Duration::from_millis(10);


#[tokio::test(flavor = "multi_thread")]
async fn a_rights_engine_that_never_loaded_applies_its_first_good_file_on_sighup_alone() -> TestResult {
    let environment = world()?;
    let good = fs::read_to_string(&environment.rights_file)?;
    fs::write(&environment.rights_file, "services: [")?;
    let engine = engine_or_pending(
        rights_loader(environment.rights_file.clone()),
        rights_state,
        file_audit(environment.dir.path(), "pending-audit.log")?,
        engine_context(&environment.rights_file, "rights"),
        unloaded_rights,
    );
    assert!(!rights_loaded(&current_config(&engine)));
    let unrelated = environment.dir.path().join("unrelated.txt");
    fs::write(&unrelated, "x")?;
    let _guards = keep_reloading_with(&engine, &[unrelated], core_config::signal::spawn_named)?;
    fs::write(&environment.rights_file, good)?;
    let pid = std::process::id().to_string();
    let mut polls = 0;
    while !rights_loaded(&current_config(&engine)) && polls < SIGNAL_POLLS {
        assert!(std::process::Command::new("kill").args(["-HUP", &pid]).status()?.success());
        tokio::time::sleep(SIGNAL_POLL).await;
        polls += 1;
    }
    assert!(rights_loaded(&current_config(&engine)));
    Ok(())
}


#[test]
fn the_placeholders_are_unloaded_and_a_good_load_is_loaded() -> TestResult {
    let environment = world()?;
    let runtime = runtime_of(&environment)?;
    let rights = runtime.rights.as_ref().ok_or("no rights engine")?;
    let keys = runtime.keys.as_ref().ok_or("no keys engine")?;
    assert!(rights_loaded(&current_config(rights)));
    assert!(keys_loaded(&current_config(keys)));
    assert!(!rights_loaded(&unloaded_rights()));
    assert!(!keys_loaded(&unloaded_keys()));
    Ok(())
}
