use oncall::model::{AlertNotice, Channel, ChannelKind};
use oncall::render::render;
use oncall::settings::parse_settings;
use oncall::transport::send_discord;
use std::collections::BTreeMap;
use std::io::{stderr, Write};
use std::process::ExitCode;


const USAGE: &str = "usage: oncall_discord <settings.yaml> <tenant> <secret_file> <host> <port>";


fn run(settings_file: &str, tenant: &str, secret_file: &str, host: &str, port: u16) -> Result<(), Box<dyn std::error::Error>> {
    let settings = parse_settings(&std::fs::read_to_string(settings_file)?, settings_file)?;
    let channel = Channel {
        name: "lab".to_string(),
        tenant: tenant.to_string(),
        kind: ChannelKind::Discord,
        target: format!("https://{host}:{port}/api/webhooks"),
        secret_file: Some(secret_file.to_string()),
    };
    let alert = AlertNotice {
        tenant: tenant.to_string(),
        name: "lab proof [x](https://evil.test) @everyone".to_string(),
        labels: BTreeMap::from([("host".to_string(), "lab-1".to_string())]),
        annotations: BTreeMap::new(),
        time: None,
        text: None,
    };
    Ok(send_discord(&settings, &channel, &render(&alert, &channel)?, host, Some(port))?)
}


fn main() -> std::io::Result<ExitCode> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [settings, tenant, secret, host, port] => match port
            .parse::<u16>()
            .map_err(Into::into)
            .and_then(|number| run(settings, tenant, secret, host, number))
        {
            Ok(()) => Ok(ExitCode::SUCCESS),
            Err(error) => writeln!(stderr(), "{error}").map(|()| ExitCode::FAILURE),
        },
        _ => writeln!(stderr(), "{USAGE}").map(|()| ExitCode::FAILURE),
    }
}
