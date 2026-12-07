use core_clickhouse::client::{post_statement, Statement};
use core_clickhouse::error::InsertClass;
use core_clickhouse::reader_profile::{changed_statement, url_settings, violations};
use metric_alerts::fetch::{agent_for, escape_param, load_fetch_settings, read_key, FetchSettings};
use std::error::Error;
use std::io::{stdout, Read, Write};
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;
use vuln_match::error::SourceError;
use vuln_match::source::{read_inventory, Call, ReadLimits, DEFAULT_MAX_AGE_SECONDS};


const USAGE: &str = "usage: inventory_source <reader-settings.yaml> <tenant> <now-seconds> [<max-devices> [<summary-rows-to-read> [<max-age-seconds> [<run-rows-to-read>]]]]";


const CODE_ROWS: u32 = 158;


const CODE_BYTES: u32 = 307;


const CODE_TIME: u32 = 159;


const CODE_TOO_SLOW: u32 = 160;


const CODE_RESULT: u32 = 396;


const TIMEOUT_SECONDS: u64 = 30;


const CHECK_BYTES: u64 = 4_096;


const MAX_BODY_BYTES: u64 = 33_554_432;


const ARG_PATH: usize = 0;


const ARG_TENANT: usize = 1;


const ARG_NOW: usize = 2;


const ARG_MAX_DEVICES: usize = 3;


const ARG_ROWS: usize = 4;


const ARG_AGE: usize = 5;


const ARG_RUN_ROWS: usize = 6;


fn failure_of(code: Option<u32>, class: InsertClass) -> SourceError {
    match (code, class) {
        (Some(CODE_ROWS | CODE_BYTES | CODE_TIME | CODE_TOO_SLOW | CODE_RESULT), _) => SourceError::ReadLimit,
        (_, InsertClass::Timeout | InsertClass::Unavailable) => SourceError::Unavailable,
        _ => SourceError::Refused,
    }
}


fn post(settings: &FetchSettings, password: &str, statement: &str, params: &[(&str, &str)], max_bytes: u64) -> Result<Vec<u8>, SourceError> {
    let agent = agent_for(settings).map_err(|_source| SourceError::Setup)?;
    let urls = url_settings(settings.database.as_deref());
    let named: Vec<(String, String)> = params
        .iter()
        .map(|(name, value)| (format!("param_{name}"), escape_param(value)))
        .chain(urls.iter().map(|(name, value)| ((*name).to_owned(), value.clone())))
        .collect();
    let pairs: Vec<(&str, &str)> = named.iter().map(|(name, value)| (name.as_str(), value.as_str())).collect();
    let posted = post_statement(
        &Statement {
            agent: &agent,
            url: &settings.url,
            params: &pairs,
            user: &settings.user,
            key: password,
            timeout: Duration::from_secs(TIMEOUT_SECONDS),
        },
        statement.as_bytes().to_vec(),
    )
    .map_err(|class| failure_of(None, class))?;
    match posted.class {
        Some(class) => Err(failure_of(posted.code, class)),
        None => {
            let mut bytes = Vec::new();
            posted
                .response
                .into_body()
                .into_reader()
                .take(max_bytes.saturating_add(1))
                .read_to_end(&mut bytes)
                .map_err(|_source| SourceError::Unavailable)?;
            Ok(bytes)
        }
    }
}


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
    let profile = |own: &[(&'static str, String)]| {
        let bytes = post(&settings, &password, &changed_statement(), &[], CHECK_BYTES)?;
        match violations(&bytes, own, settings.database.as_deref()) {
            0 => Ok(()),
            found => Err(SourceError::ProfileChanged(found)),
        }
    };
    let send = |call: &Call| {
        let params: Vec<(&str, &str)> = call.params.iter().map(|(name, value)| (*name, value.as_str())).collect();
        post(&settings, &password, &call.statement, &params, call.max_body_bytes.min(MAX_BODY_BYTES))
    };
    let scan = read_inventory(&profile, &send, tenant, now, max_age, &limits)?;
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
