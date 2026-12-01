use crate::baseline::scored_of;
use crate::error::RuleError;
use crate::fetch::{agent_for, fetch_points, load_fetch_settings, read_key, FetchError, SeriesData};
use crate::query::{baseline_sql, parse_tenant_id, rule_sql};
use crate::rules::load_rules;
use crate::types::Point;
use siem_schema::metrics::MetricsRetention;
use std::io::{self, Write};
use std::path::Path;
use std::time::Duration;
use thiserror::Error;


pub const USAGE: &str = "usage: metric_fetch <settings.yaml> <rules.yaml> <tenant>";


#[derive(Debug, Error)]
pub enum FetchCliError {
    #[error("{USAGE}")]
    Usage,
    #[error(transparent)]
    Rule(#[from] RuleError),
    #[error(transparent)]
    Fetch(#[from] FetchError),
    #[error("the report could not be written")]
    Output(#[from] io::Error),
}


/// Runs every rule of the file for the tenant and prints `rule<TAB>ts<TAB>value` per point; a baseline rule also prints `rule#history` and `rule#score` lines.
pub fn run_files(settings: &str, rules: &str, tenant: &str, now: u64, out: &mut dyn Write) -> Result<(), FetchCliError> {
    let fetch_settings = load_fetch_settings(Path::new(settings))?;
    let agent = agent_for(&fetch_settings)?;
    let password = read_key(&fetch_settings)?;
    let scope = parse_tenant_id(tenant)?;
    let remaining = Duration::from_millis(fetch_settings.timeout_ms);
    let retention = MetricsRetention::default();
    load_rules(Path::new(rules))?.rules.iter().try_for_each(|rule| {
        let recent = fetch_points(&agent, &fetch_settings, &password, &rule_sql(rule, &scope, now, &retention)?, remaining)?;
        print_series(out, &rule.id, &recent)?;
        let history = baseline_sql(rule, &scope, now, &retention)?
            .map(|asked| fetch_points(&agent, &fetch_settings, &password, &asked, remaining))
            .transpose()?
            .unwrap_or_else(SeriesData::default);
        print_series(out, &format!("{}#history", rule.id), &history)?;
        print_points(
            out,
            &format!("{}#score", rule.id),
            &scored_of(&rule.condition, &recent.points, &history.points).scores,
        )
    })
}


/// The points, then one `label#non_finite<TAB>count` line when buckets had no finite value.
pub fn print_series(out: &mut dyn Write, label: &str, data: &SeriesData) -> Result<(), FetchCliError> {
    print_points(out, label, &data.points)?;
    if data.non_finite.is_empty() {
        Ok(())
    } else {
        writeln!(out, "{label}#non_finite\t{}", data.non_finite.len()).map_err(FetchCliError::from)
    }
}


/// One `label<TAB>ts<TAB>value` line per point.
pub fn print_points(out: &mut dyn Write, label: &str, points: &[Point]) -> Result<(), FetchCliError> {
    points
        .iter()
        .try_for_each(|(timestamp, value)| writeln!(out, "{label}\t{timestamp}\t{value}").map_err(FetchCliError::from))
}


pub fn run_cli(args: &[String], now: u64, out: &mut dyn Write) -> Result<(), FetchCliError> {
    match args {
        [settings, rules, tenant] => run_files(settings, rules, tenant, now, out),
        _ => Err(FetchCliError::Usage),
    }
}
