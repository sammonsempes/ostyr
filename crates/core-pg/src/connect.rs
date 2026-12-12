use crate::error::{reduce, PgError};
use crate::password::read_password;
use crate::settings::PgSettings;
use crate::tls::client_config;
use crate::types::{AbortOnDrop, AttemptMaker, ConnectAttempt, Connected, TlsConnection};
use core_config::reload::{current_config, ReloadEngine};
use std::path::Path;
use std::time::Duration;
use tokio::task::{JoinError, JoinHandle};
use tokio::time::timeout;
use tokio_postgres::config::SslMode;
use tokio_postgres::{Client, Config};
use tokio_postgres_rustls::MakeRustlsConnect;
use tracing::warn;


pub const ISOLATION_OPTIONS: &str = "-c default_transaction_isolation=read\\ committed -c client_connection_check_interval=10000";


/// `SslMode::Require` makes the client refuse a server without TLS; the rustls verifier checks the chain and the host name.
pub fn pg_config(settings: &PgSettings, password: &[u8]) -> Config {
    let mut config = Config::new();
    config
        .host(&settings.host)
        .port(settings.port)
        .dbname(&settings.database)
        .user(&settings.user)
        .password(password)
        .ssl_mode(SslMode::Require)
        .options(ISOLATION_OPTIONS)
        .connect_timeout(Duration::from_secs(settings.connect_timeout_secs));
    config
}


/// Runs the connection until the client is dropped or the server closes it.
pub async fn drive(connection: TlsConnection) {
    if let Err(error) = connection.await {
        let reduced = reduce(error);
        warn!(%reduced, "database connection ended");
    }
}


/// A panicked or cancelled connect task is one fixed error: tokio's panic text is not kept.
pub fn name_join_error(joined: JoinError) -> PgError {
    let panicked = joined.is_panic();
    warn!(panicked, "database connect task did not complete");
    PgError::ConnectTask
}


/// A caller that drops the connect future aborts the spawned task, so a permit held by the caller still caps the connects in flight.
impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}


/// The connect runs as its own task, so a panic of a blocking worker (the DNS lookup cannot spawn one) is a named error, never the caller's panic.
pub async fn run_attempt(attempt: ConnectAttempt, seconds: u64) -> Result<Connected, PgError> {
    let mut task = AbortOnDrop(tokio::spawn(timeout(Duration::from_secs(seconds), attempt)));
    let finished = (&mut task.0).await.map_err(name_join_error)?;
    finished.map_err(|_elapsed| PgError::ConnectTimeout { seconds })?.map_err(reduce)
}


/// The production attempt: the real tokio-postgres connect.
pub fn real_attempt(config: Config, tls: MakeRustlsConnect) -> ConnectAttempt {
    Box::pin(async move { config.connect(tls).await })
}


/// One settings snapshot, the password read afresh from its file, TLS with verification always on, the whole connect under a deadline.
pub async fn connect_with_driver(settings: &PgSettings) -> Result<(Client, JoinHandle<()>), PgError> {
    connect_via(settings, real_attempt).await
}


/// `connect_with_driver` with the attempt builder injected, so a test reaches the spawn through the production path.
pub async fn connect_via(settings: &PgSettings, make_attempt: AttemptMaker) -> Result<(Client, JoinHandle<()>), PgError> {
    let password = read_password(Path::new(&settings.password_file))?;
    let tls: MakeRustlsConnect = MakeRustlsConnect::new(client_config(Path::new(&settings.ca_file))?);
    let config = pg_config(settings, &password);
    let attempt = make_attempt(config, tls);
    let (client, connection) = run_attempt(attempt, settings.connect_timeout_secs).await?;
    Ok((client, tokio::spawn(drive(connection))))
}


/// The connection task runs detached and ends when the client is dropped or the server closes the connection.
pub async fn connect(settings: &PgSettings) -> Result<Client, PgError> {
    connect_with_driver(settings).await.map(|(client, _driver)| client)
}


/// Connects with the settings in force now; a later reload does not touch the returned client.
pub async fn connect_current(engine: &ReloadEngine<PgSettings>) -> Result<Client, PgError> {
    let settings = current_config(engine);
    connect(&settings).await
}
