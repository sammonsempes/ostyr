use tokio_postgres::tls::MakeTlsConnect;
use tokio_postgres::types::ToSql;
use tokio_postgres::{Connection, Socket};
use tokio_postgres_rustls::MakeRustlsConnect;


pub type TlsStream = <MakeRustlsConnect as MakeTlsConnect<Socket>>::Stream;


pub type TlsConnection = Connection<Socket, TlsStream>;


pub type SqlParameter<'a> = &'a (dyn ToSql + Sync);


pub type Connected = (tokio_postgres::Client, TlsConnection);


pub type ConnectAttempt = std::pin::Pin<Box<dyn std::future::Future<Output = Result<Connected, tokio_postgres::Error>> + Send>>;


pub type AttemptMaker = fn(tokio_postgres::Config, MakeRustlsConnect) -> ConnectAttempt;


pub type SearchPathFuture<'a> = std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), crate::error::PgError>> + Send + 'a>>;


/// One read of the function search paths, repeated while waiting.
pub type SearchPathRead<'a> = dyn FnMut() -> SearchPathFuture<'a> + Send + 'a;


/// A namespace and its embedded migrations.
pub type PlanEntry<'a> = (&'a str, &'a [crate::migrate::Migration]);


/// Each namespace of a plan with the versions this call applied.
pub type AppliedPlan<'a> = Vec<(&'a str, Vec<String>)>;


pub type PauseFuture = std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>;


pub type PauseFn = fn(std::time::Duration) -> PauseFuture;


pub type ConnectOutcome = Result<Result<Connected, tokio_postgres::Error>, tokio::time::error::Elapsed>;


/// Owns the spawned connect task and aborts it when dropped.
pub struct AbortOnDrop(pub tokio::task::JoinHandle<ConnectOutcome>);
