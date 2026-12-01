use core_pg::connect::connect;
use core_pg::migrate::migrate;
use core_pg::scope::TenantScope;
use core_pg::settings::parse_settings;
use core_pg::transaction::control;
use hunt_packs::backend::execute;
use hunt_packs::intel_store::{settle_round, Round, DELETE_SQL, INSERT_SQL, NEW_SQL, UNHUNTED_SQL};
use hunt_packs::intel_trigger::network_type;
use hunt_packs::store::{Param, MIGRATIONS, MIGRATION_DEADLINE, MIGRATION_NAMESPACE, STATEMENT_DEADLINE};
use hunt_packs::types::{ControlFuture, ExecFuture};
use intel_feeds::model::IocType;
use std::collections::BTreeSet;
use std::error::Error;
use std::io::{stdout, Write};


const USAGE: &str = "usage: hunt_intel_store <pg-settings.yaml> <tenant> <values-file (type TAB value per line)> <now> <max-new> <reserve>";


fn type_of(name: &str) -> Result<&'static str, Box<dyn Error>> {
    let found = [IocType::Ipv4, IocType::Ipv6, IocType::Cidr]
        .into_iter()
        .filter_map(network_type)
        .find(|stored| *stored == name);
    found.ok_or_else(|| format!("unknown type {name}").into())
}


async fn run_round(args: &[String]) -> Result<(), Box<dyn Error>> {
    let [settings_file, tenant, values_file, now, max_new, reserve] = args else {
        Err(USAGE)?
    };
    let settings = parse_settings(&std::fs::read_to_string(settings_file)?, settings_file)?;
    let client = connect(&settings).await?;
    migrate(&client, MIGRATION_NAMESPACE, &MIGRATIONS, MIGRATION_DEADLINE).await?;
    let live = std::fs::read_to_string(values_file)?
        .lines()
        .map(|line| {
            let (kind, value) = line.split_once('\t').ok_or("a line needs a tab")?;
            Ok((type_of(kind)?, value.to_owned()))
        })
        .collect::<Result<BTreeSet<_>, Box<dyn Error>>>()?;
    let mut run =
        |scope: &TenantScope, sql: &'static str, params: Vec<Param>| -> ExecFuture<'_> { Box::pin(execute(&client, scope.clone(), sql, params)) };
    let mut ctl = |sql: &'static str| -> ControlFuture<'_> { Box::pin(control(&client, sql, STATEMENT_DEADLINE)) };
    let round = Round {
        tenant,
        live: &live,
        now: now.parse()?,
        max_new: max_new.parse()?,
        reserve: reserve.parse()?,
    };
    let settled = settle_round(&mut run, &mut ctl, &round).await?;
    let mut out = stdout();
    writeln!(
        out,
        "new={} pending={} deleted={} inserted={} stored={} budget_left={}",
        settled.new.len(),
        settled.pending,
        settled.deleted,
        settled.inserted,
        settled.stored,
        settled.budget_left
    )?;
    settled.new.iter().try_for_each(|(kind, value)| writeln!(out, "{kind}\t{value}"))?;
    Ok(())
}


fn print_sql() -> Result<(), Box<dyn Error>> {
    let mut out = stdout();
    [
        ("delete", DELETE_SQL),
        ("insert", INSERT_SQL),
        ("new", NEW_SQL),
        ("unhunted", UNHUNTED_SQL),
    ]
    .iter()
    .try_for_each(|(name, sql)| writeln!(out, "{name}\t{sql}"))?;
    Ok(())
}


async fn scenario(args: &[String]) -> Result<(), Box<dyn Error>> {
    match args {
        [word] if word == "sql" => print_sql(),
        _ => run_round(args).await,
    }
}


fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(scenario(&args))
}
