use alerts::model::Alert;
use alerts::pg::pg_executor;
use alerts::store::{insert_alerts, MIGRATIONS as ALERTS_MIGRATIONS, MIGRATION_NAMESPACE as ALERTS_NAMESPACE};
use core_config::load::load_file;
use core_pg::connect::connect;
use core_pg::migrate::migrate;
use core_pg::password::read_password;
use core_pg::scope::TenantScope;
use core_pg::settings::parse_settings;
use core_pg::transaction::control;
use hunt_packs::backend::execute;
use hunt_packs::intel_run::{hunt_tenant, wall_elapsed, Hunt, BUDGET_RETURN_SQL, MAX_INTEL_ALERTS_PER_ROUND, RECORD_SQL};
use hunt_packs::intel_store::Round;
use hunt_packs::intel_trigger::network_type;
use hunt_packs::store::{Param, MIGRATIONS, MIGRATION_DEADLINE, MIGRATION_NAMESPACE, STATEMENT_DEADLINE};
use hunt_packs::types::{ControlFuture, ExecFuture, InsertFuture};
use intel_feeds::config::{
    default_retro_max_matches, default_retro_rows_to_group, default_retro_rows_to_read, default_retro_seconds, ClickhouseConfig,
};
use intel_feeds::load::agent_for;
use intel_feeds::model::IocType;
use intel_feeds::retro::{send_request, RetroRequest, RetroSettings};
use std::collections::BTreeSet;
use std::error::Error;
use std::io::{stdout, Write};
use std::path::Path;


const USAGE: &str = "usage: hunt_intel_run <pg-settings.yaml> <hunt-clickhouse-settings.yaml> <reader.yaml> <events-database> <events-table> \
    <values-file (type TAB value per line)> <now> <history-seconds> [<reserve>]";


fn type_of(name: &str) -> Result<&'static str, Box<dyn Error>> {
    let found = [IocType::Ipv4, IocType::Ipv6, IocType::Cidr]
        .into_iter()
        .filter_map(network_type)
        .find(|stored| *stored == name);
    found.ok_or_else(|| format!("unknown type {name}").into())
}


async fn run_round(args: &[String]) -> Result<(), Box<dyn Error>> {
    let [pg_file, loader_file, reader_file, database, table, values_file, now, history, rest @ ..] = args else {
        Err(USAGE)?
    };
    let reserve = rest.first().map_or(Ok(MAX_INTEL_ALERTS_PER_ROUND), |text| text.parse())?;
    let settings = parse_settings(&std::fs::read_to_string(pg_file)?, pg_file)?;
    let client = connect(&settings).await?;
    migrate(&client, MIGRATION_NAMESPACE, &MIGRATIONS, MIGRATION_DEADLINE).await?;
    migrate(&client, ALERTS_NAMESPACE, &ALERTS_MIGRATIONS, MIGRATION_DEADLINE).await?;
    let live = std::fs::read_to_string(values_file)?
        .lines()
        .map(|line| {
            let (kind, value) = line.split_once('\t').ok_or("a line needs a tab")?;
            Ok((type_of(kind)?, value.to_owned()))
        })
        .collect::<Result<BTreeSet<_>, Box<dyn Error>>>()?;
    let reader: ClickhouseConfig = load_file(Path::new(reader_file))?;
    let tenant = reader.tenant.clone();
    let password = read_password(&reader.password_file)?;
    let key = std::str::from_utf8(&password)?;
    let agent = agent_for(&reader)?;
    let retro = RetroSettings {
        reader: reader.clone(),
        events_database: database.clone(),
        events_table: table.clone(),
        max_matches: default_retro_max_matches(),
        max_execution_seconds: default_retro_seconds(),
        max_rows_to_read: default_retro_rows_to_read(),
        max_rows_to_group_by: default_retro_rows_to_group(),
    };
    let hunt = Hunt {
        settings: &retro,
        history_seconds: history.parse()?,
        clickhouse_settings: Path::new(loader_file),
        elapsed_for: wall_elapsed,
    };
    let executor = pg_executor(&client, STATEMENT_DEADLINE);
    let mut run =
        |scope: &TenantScope, sql: &'static str, params: Vec<Param>| -> ExecFuture<'_> { Box::pin(execute(&client, scope.clone(), sql, params)) };
    let mut ctl = |sql: &'static str| -> ControlFuture<'_> { Box::pin(control(&client, sql, STATEMENT_DEADLINE)) };
    let mut insert = |scope: &TenantScope, found: Vec<Alert>| -> InsertFuture<'_> {
        let bound = scope.clone();
        let store = &executor;
        Box::pin(async move { insert_alerts(store, &bound, &found).await })
    };
    let round = Round {
        tenant: &tenant,
        live: &live,
        now: now.parse()?,
        max_new: MAX_INTEL_ALERTS_PER_ROUND,
        reserve,
    };
    let send = |request: &RetroRequest| send_request(&agent, &reader, key, request);
    let report = hunt_tenant(&mut run, &mut insert, &mut ctl, &round, &hunt, &send).await?;
    writeln!(
        stdout(),
        "new={} reserved={} hunted={} inserted={} returned={} batches={} refused_values={} over_budget={} stop={}",
        report.settled.new.len(),
        report.settled.reserved,
        report.recorded.hunted,
        report.recorded.inserted,
        report.recorded.returned,
        report.counts.batches,
        report.counts.refused_values,
        report.counts.over_budget,
        report.stop.unwrap_or("none")
    )?;
    Ok(())
}


fn print_sql() -> Result<(), Box<dyn Error>> {
    let mut out = stdout();
    [("record", RECORD_SQL), ("return", BUDGET_RETURN_SQL)]
        .iter()
        .try_for_each(|(name, sql)| writeln!(out, "{name}\t{sql}"))?;
    Ok(())
}


fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [word] if word == "sql" => print_sql(),
        _ => tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(run_round(&args)),
    }
}
