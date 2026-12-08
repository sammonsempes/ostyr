use core_clickhouse::reader_profile::{changed_statement, violations};
use metric_alerts::fetch::{agent_for, load_fetch_settings, read_key};
use std::error::Error;
use std::io::{stdout, Write};
use std::path::Path;
use std::process::ExitCode;
use vuln_match::clickhouse::{post, CHECK_BYTES, MAX_BODY_BYTES};
use vuln_match::error::SourceError;
use vuln_match::source::{read_inventory, Call, ReadLimits, DEFAULT_MAX_AGE_SECONDS};


const USAGE: &str = "usage: inventory_source <reader-settings.yaml> <tenant> <now-seconds> [<max-devices> [<summary-rows-to-read> [<max-age-seconds> [<run-rows-to-read>]]]]";


const ARG_PATH: usize = 0;


const ARG_TENANT: usize = 1;


const ARG_NOW: usize = 2;


const ARG_MAX_DEVICES: usize = 3;


const ARG_ROWS: usize = 4;


const ARG_AGE: usize = 5;


const ARG_RUN_ROWS: usize = 6;


fn run(args: &[String]) -> Result<(), Box<dyn Error>> {
    let path = args.get(ARG_PATH).ok_or(USAGE)?;
    let tenant = args.get(ARG_TENANT).ok_or(USAGE)?;
    let now: i64 = args.get(ARG_NOW).ok_or(USAGE)?.parse()?;
    let defaults = ReadLimits::default();
    let limits = ReadLimits {
        max_devices: args
            .get(ARG_MAX_DEVICES)
            .map(|text| text.parse())
            .transpose()?
            .unwrap_or(defaults.max_devices),
        summary_rows_to_read: args
            .get(ARG_ROWS)
            .map(|text| text.parse())
            .transpose()?
            .unwrap_or(defaults.summary_rows_to_read),
        run_rows_to_read: args
            .get(ARG_RUN_ROWS)
            .map(|text| text.parse())
            .transpose()?
            .unwrap_or(defaults.run_rows_to_read),
        ..defaults
    };
    let max_age: i64 = args.get(ARG_AGE).map(|text| text.parse()).transpose()?.unwrap_or(DEFAULT_MAX_AGE_SECONDS);
    let settings = load_fetch_settings(Path::new(path))?;
    let password = read_key(&settings)?;
    let agent = agent_for(&settings)?;
    let profile = |own: &[(&'static str, String)]| {
        let bytes = post(&agent, &settings, &password, &changed_statement(), &[], CHECK_BYTES)?;
        match violations(&bytes, own, settings.database.as_deref()) {
            0 => Ok(()),
            found => Err(SourceError::ProfileChanged(found)),
        }
    };
    let send = |call: &Call| {
        let params: Vec<(&str, &str)> = call.params.iter().map(|(name, value)| (*name, value.as_str())).collect();
        post(
            &agent,
            &settings,
            &password,
            &call.statement,
            &params,
            call.max_body_bytes.min(MAX_BODY_BYTES),
        )
    };
    let (_stopper, probe) = tokio::sync::watch::channel(false);
    let scan = read_inventory(&profile, &send, tenant, now, max_age, &limits, &probe)?;
    let mut out = stdout();
    writeln!(
        out,
        "left_out={} first_left_out={:?} anonymous={}",
        scan.left_out, scan.first_left_out, scan.anonymous
    )?;
    for device in &scan.devices {
        let inventory = match &device.inventory {
            Ok(packages) => format!("packages={}", packages.len()),
            Err(gap) => format!("gap={gap}"),
        };
        let newest = device.newest_gap.map(|gap| gap.to_string());
        writeln!(out, "{}\t{inventory}\tnewest_gap={}", device.agent, newest.as_deref().unwrap_or("none"))?;
    }
    Ok(())
}


fn main() -> Result<ExitCode, Box<dyn Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    Ok(match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            writeln!(std::io::stderr(), "{error}")?;
            ExitCode::FAILURE
        }
    })
}
