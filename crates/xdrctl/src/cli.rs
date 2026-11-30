use crate::alerts::{alerts_list, alerts_show, escape_json, printable};
use crate::assets::{assets_list, assets_show};
use crate::cases::{cases_list, cases_show};
use crate::certs::{certs_list, certs_show};
use crate::commands::{apply_command, audit_verify, config_validate, login, logout, plan_command, whoami};
use crate::compliance::{compliance_list, compliance_show};
use crate::dhcp::{dhcp_at, dhcp_mac};
use crate::error::CliError;
use crate::groups::alert_groups;
use crate::model::{
    AlertsCommand, AssetsCommand, AttackPathsCommand, AuditCommand, CasesCommand, CertsCommand, Cli, Command, ComplianceCommand, ConfigCommand,
    Context, DhcpCommand, GrcCommand, OncallCommand, OutputFormat, PostureCommand, Report, RiskCommand, VulnsCommand,
};
use crate::oncall::{oncall_acknowledge, oncall_list, oncall_resolve, oncall_show};
use crate::posture::posture_findings;
use crate::reports::{attack_paths_list, attack_paths_show, grc_list, grc_show};
use crate::risk::{risk_list, risk_show};
use crate::session::session_path;
use crate::types::SendFn;
use crate::vulns::{vulns_list, vulns_show};
use clap::Parser;
use serde_json::json;
use std::io::{self, BufRead, Write};
use std::path::PathBuf;
use std::process::ExitCode;


pub const USAGE_EXIT_CODE: u8 = 2;


pub const APPLIED_EXIT_CODE: u8 = 3;


pub fn failure_code(error: &CliError) -> ExitCode {
    match error {
        CliError::Applied => ExitCode::from(APPLIED_EXIT_CODE),
        _ => ExitCode::FAILURE,
    }
}


/// Runs the parsed command; `prompt` receives the confirmation question of `apply`.
pub fn execute(
    cli: &Cli,
    default_config_dir: Option<PathBuf>,
    send: &SendFn,
    input: &mut dyn BufRead,
    prompt: &mut dyn Write,
) -> Result<Report, CliError> {
    let config_dir = cli.config_dir.clone().or(default_config_dir).ok_or(CliError::NoConfigDir)?;
    let ctx = Context {
        server: cli.server.as_deref(),
        ca_file: cli.ca_file.as_deref(),
        session_file: session_path(&config_dir),
        send,
    };
    match &cli.command {
        Command::Login { username, totp_code } => login(&ctx, username, totp_code.as_deref(), input),
        Command::Logout => logout(&ctx),
        Command::Whoami => whoami(&ctx),
        Command::Config {
            action: ConfigCommand::Validate { dir },
        } => config_validate(dir),
        Command::Plan { desired, state } => plan_command(desired, state),
        Command::Apply(args) => apply_command(&ctx, args, input, prompt),
        Command::Audit {
            action: AuditCommand::Verify { file },
        } => audit_verify(file),
        Command::Alerts {
            action: AlertsCommand::List { limit, cursor },
        } => alerts_list(&ctx, *limit, cursor.as_deref()),
        Command::Alerts {
            action: AlertsCommand::Show { id },
        } => alerts_show(&ctx, id),
        Command::Alerts {
            action: AlertsCommand::Groups,
        } => alert_groups(&ctx),
        Command::Cases {
            action: CasesCommand::List { limit, cursor },
        } => cases_list(&ctx, *limit, cursor.as_deref()),
        Command::Cases {
            action: CasesCommand::Show { id },
        } => cases_show(&ctx, id),
        Command::Assets {
            action: AssetsCommand::List { limit, cursor },
        } => assets_list(&ctx, *limit, cursor.as_deref()),
        Command::Assets {
            action: AssetsCommand::Show { id },
        } => assets_show(&ctx, id),
        Command::Risk {
            action: RiskCommand::List { limit, kind },
        } => risk_list(&ctx, *limit, *kind),
        Command::Risk {
            action: RiskCommand::Show { kind, id },
        } => risk_show(&ctx, *kind, id),
        Command::Vulns {
            action: VulnsCommand::List { limit, cursor },
        } => vulns_list(&ctx, *limit, cursor.as_deref()),
        Command::Vulns {
            action: VulnsCommand::Show { asset },
        } => vulns_show(&ctx, asset),
        Command::Grc {
            action: GrcCommand::List { framework, limit },
        } => grc_list(&ctx, framework.as_deref(), *limit),
        Command::Grc {
            action: GrcCommand::Show { id },
        } => grc_show(&ctx, id),
        Command::AttackPaths {
            action: AttackPathsCommand::List { limit },
        } => attack_paths_list(&ctx, *limit),
        Command::AttackPaths {
            action: AttackPathsCommand::Show { id },
        } => attack_paths_show(&ctx, id),
        Command::Oncall {
            action: OncallCommand::List { limit },
        } => oncall_list(&ctx, *limit),
        Command::Oncall {
            action: OncallCommand::Show { id },
        } => oncall_show(&ctx, id),
        Command::Oncall {
            action: OncallCommand::Acknowledge { id },
        } => oncall_acknowledge(&ctx, id),
        Command::Oncall {
            action: OncallCommand::Resolve { id },
        } => oncall_resolve(&ctx, id),
        Command::Certs {
            action: CertsCommand::List {
                expiring_before,
                limit,
                cursor,
            },
        } => certs_list(&ctx, expiring_before.as_deref(), *limit, cursor.as_deref()),
        Command::Certs {
            action: CertsCommand::Show { fingerprint },
        } => certs_show(&ctx, fingerprint),
        Command::Compliance {
            action:
                ComplianceCommand::List {
                    verdict,
                    baseline,
                    limit,
                    cursor,
                },
        } => compliance_list(&ctx, *verdict, baseline.as_deref(), *limit, cursor.as_deref()),
        Command::Compliance {
            action: ComplianceCommand::Show { asset },
        } => compliance_show(&ctx, asset),
        Command::Dhcp {
            action: DhcpCommand::At { address, at },
        } => dhcp_at(&ctx, address, at.as_deref()),
        Command::Dhcp {
            action: DhcpCommand::Mac { mac, from, to },
        } => dhcp_mac(&ctx, mac, from.as_deref(), to.as_deref()),
        Command::Posture {
            action: PostureCommand::Findings { account, limit, cursor },
        } => posture_findings(&ctx, account, *limit, cursor.as_deref()),
    }
}


pub fn render(format: OutputFormat, report: &Report, out: &mut dyn Write) -> Result<(), CliError> {
    match format {
        OutputFormat::Text => writeln!(out, "{}", report.text).map_err(CliError::from),
        OutputFormat::Json => {
            let line = escape_json(&serde_json::to_string(&report.json)?);
            writeln!(out, "{line}").map_err(CliError::from)
        }
    }
}


pub fn render_error(format: OutputFormat, error: &CliError, err: &mut dyn Write) -> io::Result<()> {
    match format {
        OutputFormat::Text => writeln!(err, "error: {}", printable(&error.to_string())),
        OutputFormat::Json => writeln!(err, "{}", escape_json(&json!({ "error": error.to_string() }).to_string())),
    }
}


/// Parses the arguments, runs the command and maps the outcome to an exit code: results on `out`, errors and prompts on `err`.
pub fn run_reporting(
    args: &[String],
    default_config_dir: Option<PathBuf>,
    send: &SendFn,
    input: &mut dyn BufRead,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> io::Result<ExitCode> {
    match Cli::try_parse_from(args) {
        Ok(cli) => match execute(&cli, default_config_dir, send, input, err).and_then(|report| render(cli.output, &report, out)) {
            Ok(()) => Ok(ExitCode::SUCCESS),
            Err(error) => render_error(cli.output, &error, err).map(|()| failure_code(&error)),
        },
        Err(usage) if usage.use_stderr() => write!(err, "{usage}").map(|()| ExitCode::from(USAGE_EXIT_CODE)),
        Err(informative) => write!(out, "{informative}").map(|()| ExitCode::SUCCESS),
    }
}
