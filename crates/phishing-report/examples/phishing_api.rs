//! Usage: phishing_api <module.yaml>; the settings keys are `pg_settings`, `phishing.settings_file` and `otlp.senders_file`.

#[cfg(unix)]
mod service {
    use alerts::backend::{lease, LOG_IGNORED_CRATE, MAX_CONNECTIONS};
    use alerts::settings::{api_startup_reloads, module_audit, open_pg_engine_from, SETTING_PG};
    use alerts::store::{MIGRATIONS as ALERT_MIGRATIONS, MIGRATION_NAMESPACE as ALERT_NAMESPACE};
    use core_api::config::{DEFAULT_LOG_LEVEL, DEFAULT_TENANT};
    use core_api::logging::reloadable_dispatch;
    use core_api::server::{new_listener, run_loaded, stop_listener};
    use core_api::state::{replace_mail_senders, replace_senders};
    use core_api::types::{SenderTable, SharedListener};
    use core_config::load::load_module;
    use core_config::reload::{current_config, open_engine, ReloadContext, ReloadEngine, ReloadOutcome, Subscriber};
    #[cfg(unix)]
    use core_config::signal::reload_on_signals;
    use core_config::watch::watch_files;
    use core_pg::migrate::migrate;
    use phishing_report::api::{phishing_parts, REPORTS_PATH};
    use phishing_report::backend::{pg_backend, ACTOR};
    use phishing_report::isolate::{default_isolation, parse_child_main, CHILD_ARGUMENT};
    use phishing_report::settings::{settings_loader, settings_state, PhishingSettings};
    use phishing_report::store::{MIGRATIONS, MIGRATION_NAMESPACE};
    use std::error::Error;
    use std::io::{stderr, stdin, stdout, Write};
    use std::path::{Path, PathBuf};
    use std::process::ExitCode;
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::sync::Semaphore;
    use traces_ingest::senders::{senders_loader, senders_state};
    use tracing_subscriber::fmt::writer::BoxMakeWriter;


    const SHUTDOWN_GRACE_SECONDS: u64 = 5;


    const RELOAD_DEBOUNCE: Duration = Duration::from_millis(500);


    const USAGE: &str = "usage: phishing_api <module.yaml>";


    const SETTING_PHISHING: &str = "phishing.settings_file";


    const SETTING_SENDERS: &str = "otlp.senders_file";


    const STARTUP_REQUEST: &str = "startup";


    async fn stop_on_interrupt(listener: SharedListener) {
        match tokio::signal::ctrl_c().await {
            Ok(()) => stop_listener(&listener, Some(Duration::from_secs(SHUTDOWN_GRACE_SECONDS))),
            Err(error) => tracing::error!(%error, "cannot listen for the interrupt signal"),
        }
    }


    fn push_senders(listener: &SharedListener, table: &SenderTable) {
        match listener.state.get() {
            Some(state) => replace_senders(state, table.clone()),
            None => tracing::error!("core-api has no state yet: the sender table was not handed over"),
        }
    }


    fn push_collectors(listener: &SharedListener, settings: &PhishingSettings) {
        match listener.state.get() {
            Some(state) => replace_mail_senders(state, &format!("POST {REPORTS_PATH}"), settings.collectors.iter().cloned().collect()),
            None => tracing::error!("core-api has no state yet: the collectors were not handed over"),
        }
    }


    fn context_of(tenant: &str, module: &str, file: &Path) -> ReloadContext {
        ReloadContext {
            actor_id: ACTOR.to_owned(),
            tenant: tenant.to_owned(),
            module: module.to_owned(),
            target: file.display().to_string(),
            origin: STARTUP_REQUEST.to_owned(),
        }
    }


    fn file_setting(loaded: &core_config::model::ModuleConfig, key: &str) -> Result<PathBuf, Box<dyn Error>> {
        Ok(loaded
            .settings
            .get(key)
            .map(PathBuf::from)
            .ok_or_else(|| format!("settings.{key} is required"))?)
    }


    async fn run(arguments: &[String]) -> Result<(), Box<dyn Error>> {
        let module_file = arguments.first().ok_or(USAGE)?;
        let (dispatch, log) = reloadable_dispatch(BoxMakeWriter::new(stdout), DEFAULT_LOG_LEVEL);
        tracing::dispatcher::set_global_default(dispatch)?;
        tracing_log::LogTracer::builder().ignore_crate(LOG_IGNORED_CRATE).init()?;
        let loaded = load_module(Path::new(module_file))?;
        let listener = new_listener();
        let tenant = loaded.tenant.clone().unwrap_or_else(|| DEFAULT_TENANT.to_owned());
        let phishing_file = file_setting(&loaded, SETTING_PHISHING)?;
        let senders_file = file_setting(&loaded, SETTING_SENDERS)?;
        let (opened, pg_file) = open_pg_engine_from(Path::new(module_file), &loaded, listener.clone(), ACTOR)?;
        let engine = Arc::new(opened);
        let collectors_hand_over = listener.clone();
        let settings: Arc<ReloadEngine<PhishingSettings>> = Arc::new(open_engine(
            settings_loader(phishing_file.clone()),
            settings_state,
            vec![Subscriber {
                section: "collectors".to_owned(),
                validate: Box::new(|_| Ok(())),
                apply: Box::new(move |current: &PhishingSettings| push_collectors(&collectors_hand_over, current)),
            }],
            module_audit(listener.clone()),
            context_of(&tenant, &loaded.name, &phishing_file),
        )?);
        let hand_over = listener.clone();
        let senders: Arc<ReloadEngine<SenderTable>> = Arc::new(open_engine(
            senders_loader(senders_file.clone()),
            senders_state,
            vec![Subscriber {
                section: "senders".to_owned(),
                validate: Box::new(|_| Ok(())),
                apply: Box::new(move |table: &SenderTable| push_senders(&hand_over, table)),
            }],
            module_audit(listener.clone()),
            context_of(&tenant, &loaded.name, &senders_file),
        )?);
        let watched = [PathBuf::from(module_file), pg_file, phishing_file.clone()];
        let _watch = watch_files(Arc::clone(&engine), &watched, RELOAD_DEBOUNCE)?;
        let _settings_watch = watch_files(Arc::clone(&settings), &[phishing_file], RELOAD_DEBOUNCE)?;
        let _senders_watch = watch_files(Arc::clone(&senders), &[senders_file], RELOAD_DEBOUNCE)?;
        #[cfg(unix)]
        let _signals = reload_on_signals(Arc::clone(&engine), &[signal_hook::consts::SIGHUP])?;
        let permits = Arc::new(Semaphore::new(MAX_CONNECTIONS));
        let held = lease(&engine, &permits).await?;
        migrate(&held.client, ALERT_NAMESPACE, &ALERT_MIGRATIONS, held.deadline).await?;
        let applied = migrate(&held.client, MIGRATION_NAMESPACE, &MIGRATIONS, held.deadline).await?;
        drop(held);
        tracing::info!(applied = applied.len(), "phishing migrations checked");
        tokio::spawn(stop_on_interrupt(listener.clone()));
        let mut startup = api_startup_reloads(Arc::clone(&engine));
        let first_senders = listener.clone();
        let first_collectors = listener.clone();
        let first_settings = Arc::clone(&settings);
        startup.push(Box::new(move || {
            push_senders(&first_senders, &current_config(&senders));
            push_collectors(&first_collectors, &current_config(&first_settings));
            ReloadOutcome::Unchanged
        }));
        let backend = pg_backend((engine, permits), settings, default_isolation()?);
        run_loaded(
            Path::new(module_file),
            loaded,
            phishing_parts(backend),
            &[SETTING_PG, SETTING_PHISHING, SETTING_SENDERS],
            listener,
            Some(log),
            startup,
        )
        .await?;
        Ok(())
    }


    pub fn serve_main() -> ExitCode {
        let arguments: Vec<String> = std::env::args().skip(1).collect();
        if arguments.first().map(String::as_str) == Some(CHILD_ARGUMENT) {
            ExitCode::from(parse_child_main(&mut stdin().lock(), &mut stdout().lock()))
        } else {
            let outcome = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .map_err(Box::<dyn Error>::from)
                .and_then(|runtime| runtime.block_on(run(&arguments)));
            match outcome {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => writeln!(stderr(), "{error}").map_or(ExitCode::FAILURE, |()| ExitCode::FAILURE),
            }
        }
    }
}


#[cfg(unix)]
fn main() -> std::process::ExitCode {
    service::serve_main()
}


#[cfg(not(unix))]
fn main() {}
