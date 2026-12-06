//! Usage: cost_api <listen-addr> <clickhouse.yaml> <loader-user or -> <identity-tenant or ->. Serves `GET /costs/daily` for one fixed identity (the settings tenant unless named), no login: a lab driver.

use axum::{Extension, Router};
use cloud_cost::api::{cost_backend, cost_router, read_cost, MAX_COST_READS};
use cloud_cost::settings::CostLoadConfig;
use core_api::model::ApiIdentity;
use core_config::load::load_file;
use std::error::Error;
use std::io::{stderr, Write};
use std::process::ExitCode;
use std::sync::Arc;
use tokio::net::TcpListener;


const ARGUMENT_COUNT: usize = 4;


const NO_LOADER: &str = "-";


const USAGE: &str = "usage: cost_api <listen-addr> <clickhouse.yaml> <loader-user or -> <identity-tenant or ->";


async fn run_api(arguments: &[String]) -> Result<(), Box<dyn Error>> {
    let parts: &[String; ARGUMENT_COUNT] = arguments.try_into().map_err(|_| USAGE)?;
    let [address, settings, loader, identity_tenant] = parts;
    let config: CostLoadConfig = load_file(settings.as_ref())?;
    let loaders: Vec<&str> = (loader != NO_LOADER).then_some(loader.as_str()).into_iter().collect();
    let identity = Arc::new(ApiIdentity {
        module: "cost".to_owned(),
        tenant: if identity_tenant == NO_LOADER {
            config.tenant.clone()
        } else {
            identity_tenant.clone()
        },
        generation: 1,
    });
    let backend = cost_backend(config, &loaders, read_cost, MAX_COST_READS)?;
    let router: Router = cost_router(backend).layer(Extension(identity));
    let listener = TcpListener::bind(address).await?;
    axum::serve(listener, router).await?;
    Ok(())
}


#[tokio::main]
async fn main() -> std::io::Result<ExitCode> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    match run_api(&arguments).await {
        Ok(()) => Ok(ExitCode::SUCCESS),
        Err(error) => writeln!(stderr(), "{error}").map(|()| ExitCode::FAILURE),
    }
}
