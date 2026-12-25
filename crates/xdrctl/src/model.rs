use crate::types::SendFn;
use clap::{Args, Parser, Subcommand, ValueEnum};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};


#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum OutputFormat {
    Text,
    Json,
}


#[derive(Parser)]
#[command(name = "xdrctl", about = "Command line client of the XDR platform API")]
pub struct Cli {
    /// Base address of the API, https only; defaults to the one stored by `login`.
    #[arg(long, global = true)]
    pub server: Option<String>,
    /// PEM file with the certificate authority that signed the server certificate.
    #[arg(long, global = true)]
    pub ca_file: Option<PathBuf>,
    /// Directory holding the session file; defaults to the user configuration directory.
    #[arg(long, global = true)]
    pub config_dir: Option<PathBuf>,
    #[arg(long, global = true, value_enum, default_value = "text")]
    pub output: OutputFormat,
    #[command(subcommand)]
    pub command: Command,
}


#[derive(Subcommand)]
pub enum Command {
    /// Logs in; the password is read from the first line of standard input.
    Login {
        /// The account name, percent-encoded as `whoami` prints it (a plain name needs no encoding).
        #[arg(long)]
        username: String,
        #[arg(long)]
        totp_code: Option<String>,
    },
    Logout,
    Whoami,
    Config {
        #[command(subcommand)]
        action: ConfigCommand,
    },
    /// Shows what applying `desired` would change in `state`.
    Plan {
        desired: PathBuf,
        #[arg(long)]
        state: PathBuf,
    },
    /// Applies `desired` to `state`, audited under the logged-in account.
    Apply(ApplyArgs),
    Audit {
        #[command(subcommand)]
        action: AuditCommand,
    },
    Alerts {
        #[command(subcommand)]
        action: AlertsCommand,
    },
    Cases {
        #[command(subcommand)]
        action: CasesCommand,
    },
    Assets {
        #[command(subcommand)]
        action: AssetsCommand,
    },
    Risk {
        #[command(subcommand)]
        action: RiskCommand,
    },
    Vulns {
        #[command(subcommand)]
        action: VulnsCommand,
    },
    Grc {
        #[command(subcommand)]
        action: GrcCommand,
    },
    AttackPaths {
        #[command(subcommand)]
        action: AttackPathsCommand,
    },
    Oncall {
        #[command(subcommand)]
        action: OncallCommand,
    },
    Certs {
        #[command(subcommand)]
        action: CertsCommand,
    },
    Compliance {
        #[command(subcommand)]
        action: ComplianceCommand,
    },
    Dhcp {
        #[command(subcommand)]
        action: DhcpCommand,
    },
    Posture {
        #[command(subcommand)]
        action: PostureCommand,
    },
}


#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Verdict {
    Fail,
    Error,
    Excepted,
    Pass,
    All,
}


#[derive(Subcommand)]
pub enum ComplianceCommand {
    /// Lists the control results (failing ones unless `--verdict` says otherwise); the next cursor is printed when there are more.
    List {
        #[arg(long, value_enum)]
        verdict: Option<Verdict>,
        #[arg(long, allow_hyphen_values = true)]
        baseline: Option<String>,
        #[arg(long, value_parser = clap::value_parser!(u32).range(1..=500))]
        limit: Option<u32>,
        /// The cursor exactly as the previous page printed it.
        #[arg(long, allow_hyphen_values = true)]
        cursor: Option<String>,
    },
    /// Shows the control results of one asset.
    Show {
        /// The asset as printed (percent-encoded).
        asset: String,
    },
}


#[derive(Subcommand)]
pub enum DhcpCommand {
    /// Looks up who held an address at a time (default now).
    At {
        address: String,
        /// Unix time in seconds.
        #[arg(long, allow_hyphen_values = true)]
        at: Option<String>,
    },
    /// Looks up the leases of a MAC address in a window of at most 400 days (default: the 400 days ending now).
    Mac {
        mac: String,
        #[arg(long, allow_hyphen_values = true)]
        from: Option<String>,
        #[arg(long, allow_hyphen_values = true)]
        to: Option<String>,
    },
}


#[derive(Subcommand)]
pub enum PostureCommand {
    /// Reads one account's stored cloud posture findings, highest severity first.
    Findings {
        /// The account as printed (percent-encoded).
        account: String,
        #[arg(long, value_parser = clap::value_parser!(u32).range(1..=500))]
        limit: Option<u32>,
        /// The cursor exactly as the previous page printed it.
        #[arg(long, allow_hyphen_values = true)]
        cursor: Option<String>,
    },
}


#[derive(Deserialize)]
pub struct StateRow {
    pub baseline: String,
    pub control: String,
    pub asset: String,
    pub verdict: String,
    #[serde(deserialize_with = "Option::deserialize")]
    pub first_failed: Option<String>,
    pub last_seen: String,
}


#[derive(Deserialize)]
pub struct StateListReply {
    pub items: Vec<StateRow>,
    pub skipped: usize,
    #[serde(deserialize_with = "Option::deserialize")]
    pub next_cursor: Option<String>,
}


#[derive(Deserialize)]
pub struct StateAssetReply {
    pub items: Vec<StateRow>,
    pub skipped: usize,
    pub truncated: bool,
}


#[derive(Deserialize)]
pub struct LeaseRow {
    pub address: String,
    #[serde(deserialize_with = "Option::deserialize")]
    pub mac: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub hostname: Option<String>,
    pub hostname_refused: bool,
    pub starts: String,
    pub ends: String,
    pub action: String,
    pub subnet_id: i64,
}


#[derive(Deserialize)]
pub struct LeaseReply {
    pub intervals: Vec<LeaseRow>,
    pub skipped: usize,
    pub truncated: bool,
}


#[derive(Deserialize)]
pub struct PostureRun {
    #[serde(deserialize_with = "Option::deserialize")]
    pub run_id: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub finished_micros: Option<i64>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub refused_micros: Option<i64>,
    pub refused_items: u64,
    pub items: u64,
    pub unparsable: u64,
    pub bad_field: u64,
    pub duplicate: u64,
    pub foreign_account: u64,
    pub refused_pass: u64,
    pub refused_muted: u64,
    pub refused_manual: u64,
    pub refused_fail: u64,
    pub store_refused: u64,
    pub refusal_pending: bool,
}


#[derive(Deserialize)]
pub struct PostureFinding {
    pub uid: String,
    pub check_id: String,
    pub status: String,
    pub severity: String,
    pub provider: String,
    pub account: String,
    pub region: String,
    pub resource_uid: String,
    pub resource_type: String,
    pub time_unix: i64,
    pub title: String,
    pub title_cut: usize,
    pub detail: String,
    pub detail_cut: usize,
}


#[derive(Deserialize)]
pub struct PostureReply {
    #[serde(deserialize_with = "Option::deserialize")]
    pub run: Option<PostureRun>,
    pub unservable: usize,
    pub items: Vec<PostureFinding>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub next_cursor: Option<String>,
}


#[derive(Subcommand)]
pub enum OncallCommand {
    /// Lists the open on-call alerts (there is no cursor).
    List {
        #[arg(long, value_parser = clap::value_parser!(u32).range(1..=1000))]
        limit: Option<u32>,
    },
    /// Shows one on-call alert.
    Show { id: String },
    /// Acknowledges one on-call alert; sent once, never retried.
    Acknowledge { id: String },
    /// Resolves one on-call alert; sent once, never retried.
    Resolve { id: String },
}


#[derive(Subcommand)]
pub enum CertsCommand {
    /// Lists the certificates by expiry; the next cursor is printed when there are more.
    List {
        /// Only certificates expiring before this Unix time in seconds.
        #[arg(long)]
        expiring_before: Option<String>,
        #[arg(long, value_parser = clap::value_parser!(u32).range(1..=500))]
        limit: Option<u32>,
        /// The printed text form of the cursor (percent-encoded), exactly as the previous page showed it.
        #[arg(long, allow_hyphen_values = true)]
        cursor: Option<String>,
    },
    /// Shows one certificate by its lowercase SHA-256 fingerprint.
    Show { fingerprint: String },
}


#[derive(Deserialize)]
pub struct OncallAlertView {
    pub id: i64,
    pub fingerprint: String,
    pub state: String,
    pub level: u32,
    pub occurrences: i64,
    pub opened_at: String,
    pub acknowledged_at: Option<String>,
    pub resolved_at: Option<String>,
}


#[derive(Deserialize)]
pub struct OncallListReply {
    pub items: Vec<OncallAlertView>,
    pub skipped: usize,
}


#[derive(Deserialize)]
pub struct CertView {
    pub fingerprint: String,
    pub subject: String,
    pub issuer: String,
    pub dns_names: Vec<String>,
    pub not_before: String,
    pub not_after: String,
    pub key_type: String,
    pub key_bits: Option<u64>,
    pub self_signed: bool,
    pub first_seen: String,
    pub last_seen: String,
    pub expiry: String,
}


#[derive(Deserialize)]
pub struct CertListReply {
    pub items: Vec<CertView>,
    pub skipped: usize,
    pub next_cursor: Option<String>,
}


#[derive(Deserialize)]
pub struct SightingView {
    pub kind: String,
    pub reference: String,
    pub last_seen: String,
}


#[derive(Deserialize)]
pub struct CertDetailReply {
    #[serde(flatten)]
    pub cert: CertView,
    pub sightings: Vec<SightingView>,
    pub sightings_skipped: usize,
    pub sightings_truncated: bool,
}


#[derive(Subcommand)]
pub enum GrcCommand {
    /// Lists the newest stored compliance reports (there is no cursor).
    List {
        #[arg(long)]
        framework: Option<String>,
        #[arg(long, value_parser = clap::value_parser!(u32).range(1..=100))]
        limit: Option<u32>,
    },
    /// Shows the summary of one stored compliance report.
    Show { id: String },
}


#[derive(Subcommand)]
pub enum AttackPathsCommand {
    /// Lists the newest stored attack-path reports (there is no cursor).
    List {
        #[arg(long, value_parser = clap::value_parser!(u32).range(1..=100))]
        limit: Option<u32>,
    },
    /// Shows the summary of one stored attack-path report.
    Show { id: String },
}


#[derive(Deserialize)]
pub struct GrcItemView {
    pub id: i64,
    pub framework: String,
    pub version: u32,
    pub generated: String,
    pub digest: String,
    pub bytes: u64,
    pub stored_at: i64,
}


#[derive(Deserialize)]
pub struct GrcListReply {
    pub items: Vec<GrcItemView>,
}


#[derive(Deserialize)]
pub struct GrcCountsView {
    pub compliant: u64,
    pub partially_compliant: u64,
    pub non_compliant: u64,
    pub not_assessable: u64,
}


#[derive(Deserialize)]
pub struct GrcBodyView {
    pub framework: String,
    pub version: u32,
    pub generated: String,
    pub counts: GrcCountsView,
    pub controls: Vec<serde::de::IgnoredAny>,
    pub gaps: Vec<serde::de::IgnoredAny>,
    pub plan: Vec<serde::de::IgnoredAny>,
}


#[derive(Deserialize)]
pub struct AttackItemView {
    pub id: i64,
    pub graph_digest: String,
    pub generated: String,
    pub digest: String,
    pub bytes: u64,
    pub truncated: bool,
    pub budget_reached: bool,
    pub unsearched_count: u64,
    pub stored_at: i64,
}


#[derive(Deserialize)]
pub struct AttackListReply {
    pub items: Vec<AttackItemView>,
}


#[derive(Deserialize)]
pub struct AttackBodyView {
    pub graph_digest: String,
    pub truncated: bool,
    pub budget_reached: bool,
    pub unsearched: Vec<serde::de::IgnoredAny>,
    pub paths: Vec<serde::de::IgnoredAny>,
    pub choke_points: Vec<serde::de::IgnoredAny>,
    pub recommendations: Vec<serde::de::IgnoredAny>,
}


#[derive(Subcommand)]
pub enum VulnsCommand {
    /// Lists the open vulnerability findings, highest priority first; the next cursor is printed when there are more.
    List {
        #[arg(long, value_parser = clap::value_parser!(u32).range(1..=500))]
        limit: Option<u32>,
        /// The printed text form of the cursor (percent-encoded), exactly as the previous page showed it.
        #[arg(long)]
        cursor: Option<String>,
    },
    /// Shows the findings of one asset.
    Show {
        /// The asset as printed (percent-encoded).
        asset: String,
    },
}


#[derive(Deserialize)]
pub struct FindingView {
    pub asset: String,
    pub ecosystem: String,
    pub package: String,
    pub record_id: String,
    pub installed_version: String,
    pub fixed_version: Option<String>,
    pub cvss: f64,
    pub epss: f64,
    pub kev: bool,
    pub priority: u32,
    pub first_seen: String,
    pub last_seen: String,
}


#[derive(Deserialize)]
pub struct FindingsListReply {
    pub items: Vec<FindingView>,
    pub skipped: usize,
    pub next_cursor: Option<String>,
}


#[derive(Deserialize)]
pub struct FindingsAssetReply {
    pub items: Vec<FindingView>,
    pub skipped: usize,
    pub truncated: bool,
    pub scanned_at: Option<String>,
}


#[derive(Args)]
pub struct ApplyArgs {
    pub desired: PathBuf,
    #[arg(long)]
    pub state: PathBuf,
    #[arg(long)]
    pub audit_file: PathBuf,
    #[arg(long)]
    pub justification: String,
    #[arg(long)]
    pub yes: bool,
}


#[derive(Subcommand)]
pub enum ConfigCommand {
    /// Validates `platform.yaml` as a platform file and every other `.yaml` or `.yml` file as a module configuration.
    Validate { dir: PathBuf },
}


#[derive(Subcommand)]
pub enum AuditCommand {
    Verify { file: PathBuf },
}


#[derive(Subcommand)]
pub enum AlertsCommand {
    /// Lists alerts, newest first; the next cursor is printed when there are more.
    List {
        #[arg(long, value_parser = clap::value_parser!(u32).range(1..=100))]
        limit: Option<u32>,
        /// The cursor as the previous page printed it, percent-encoded.
        #[arg(long)]
        cursor: Option<String>,
    },
    /// Shows one alert by its hexadecimal id.
    Show { id: String },
    /// Lists the deduplicated alert groups of the tenant.
    Groups,
}


#[derive(Subcommand)]
pub enum AssetsCommand {
    /// Lists assets ordered by id; the next cursor is printed when there are more.
    List {
        #[arg(long, value_parser = clap::value_parser!(u32).range(1..=100))]
        limit: Option<u32>,
        /// The cursor as the previous page printed it, percent-encoded.
        #[arg(long)]
        cursor: Option<String>,
    },
    /// Shows one asset by id, as printed (percent-encoded).
    Show { id: String },
}


#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum RiskKind {
    Host,
    User,
}


#[derive(Subcommand)]
pub enum RiskCommand {
    /// Lists the riskiest hosts and users of the tenant, highest first.
    List {
        #[arg(long, value_parser = clap::value_parser!(u32).range(1..=500))]
        limit: Option<u32>,
        #[arg(long, value_enum)]
        kind: Option<RiskKind>,
    },
    /// Shows the risk score of one host or user.
    Show {
        #[arg(value_enum)]
        kind: RiskKind,
        /// The entity id as printed (percent-encoded).
        id: String,
    },
}


#[derive(Deserialize)]
pub struct RiskEntityRow {
    pub kind: String,
    pub id: String,
    pub value: u64,
    pub contributions_used: u64,
    pub contributions_dropped: u64,
}


#[derive(Deserialize)]
pub struct RiskTruncatedView {
    pub limit: String,
    pub read: u64,
    pub cap: u64,
}


#[derive(Deserialize)]
pub struct RiskListReply {
    pub computed_at: i64,
    pub alerts_read: u64,
    pub informational: u64,
    pub refused: std::collections::BTreeMap<String, u64>,
    pub truncated: Option<RiskTruncatedView>,
    pub entities: Vec<RiskEntityRow>,
}


#[derive(Deserialize)]
pub struct RiskShowReply {
    pub computed_at: i64,
    pub truncated: Option<RiskTruncatedView>,
    pub entity: RiskEntityRow,
}


#[derive(Deserialize)]
pub struct AssetCountsView {
    pub keys: u64,
    pub attributes: u64,
    pub open_conflicts: u64,
}


#[derive(Deserialize)]
pub struct AssetSummaryView {
    pub id: String,
    pub kind: String,
    pub lifecycle: String,
    pub version: u64,
    pub counts: AssetCountsView,
}


#[derive(Deserialize)]
pub struct AssetKeyView {
    pub key: String,
    pub value: String,
}


#[derive(Deserialize)]
pub struct AssetAttributeView {
    pub name: String,
    pub value: String,
    pub source: String,
}


#[derive(Deserialize)]
pub struct AssetDetailView {
    #[serde(flatten)]
    pub summary: AssetSummaryView,
    pub keys: Vec<AssetKeyView>,
    pub attributes: Vec<AssetAttributeView>,
    pub truncated: bool,
}


#[derive(Deserialize)]
pub struct AssetPageView {
    pub items: Vec<AssetSummaryView>,
    pub next_cursor: Option<String>,
}


#[derive(Subcommand)]
pub enum CasesCommand {
    /// Lists cases, newest first; the next cursor is printed when there are more.
    List {
        #[arg(long, value_parser = clap::value_parser!(u32).range(1..=100))]
        limit: Option<u32>,
        /// The cursor as the previous page printed it, percent-encoded.
        #[arg(long)]
        cursor: Option<String>,
    },
    /// Shows one case by id.
    Show { id: String },
}


#[derive(Deserialize)]
pub struct CaseCountsView {
    pub tasks: u64,
    pub observables: u64,
    pub comments: u64,
    pub history: u64,
    pub alerts: u64,
}


#[derive(Deserialize)]
pub struct CaseSummaryView {
    pub id: String,
    pub title: String,
    pub severity: String,
    pub status: String,
    pub assignee: Option<String>,
    pub case_type: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
    pub version: i64,
    pub counts: CaseCountsView,
}


#[derive(Deserialize)]
pub struct CaseTaskView {
    pub title: String,
    pub status: String,
}


#[derive(Deserialize)]
pub struct CaseDetailView {
    #[serde(flatten)]
    pub summary: CaseSummaryView,
    pub description: Option<String>,
    pub resolution: Option<String>,
    pub template: Option<String>,
    pub tasks: Vec<CaseTaskView>,
}


#[derive(Deserialize)]
pub struct CasePageView {
    pub items: Vec<CaseSummaryView>,
    pub next_cursor: Option<String>,
}


#[derive(Deserialize)]
pub struct AlertView {
    pub id: String,
    pub rule_id: String,
    pub rule_title: String,
    pub severity: String,
    pub event_time: String,
    pub created: String,
    pub host_name: Option<String>,
    pub user_name: Option<String>,
    pub event_ids: Vec<String>,
    pub summary: serde_json::Value,
    pub summary_truncated: bool,
}


#[derive(Deserialize)]
pub struct AlertPage {
    pub items: Vec<AlertView>,
    pub next_cursor: Option<String>,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpMethod {
    Get,
    Post,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRequest {
    pub method: HttpMethod,
    pub url: String,
    pub token: Option<String>,
    pub body: String,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpReply {
    pub status: u16,
    pub body: String,
}


#[derive(Serialize, Deserialize)]
pub struct Session {
    pub server: String,
    pub token: String,
}


#[derive(Deserialize)]
pub struct LoginReply {
    pub token: String,
}


#[derive(Debug, Deserialize)]
pub struct MeReply {
    pub username: String,
    pub roles: Vec<String>,
    pub mfa_enrolled: bool,
}


#[derive(Deserialize)]
pub struct ErrorDetail {
    pub code: String,
    pub message: String,
}


#[derive(Deserialize)]
pub struct ErrorBody {
    pub error: ErrorDetail,
}


#[derive(Serialize)]
pub struct LoginBody<'a> {
    pub username: &'a str,
    pub password: &'a str,
    pub totp_code: Option<&'a str>,
}


pub struct Report {
    pub text: String,
    pub json: serde_json::Value,
}


pub struct Context<'a> {
    pub server: Option<&'a str>,
    pub ca_file: Option<&'a Path>,
    pub session_file: PathBuf,
    pub send: &'a SendFn<'a>,
}


#[derive(Deserialize)]
pub struct GroupRow {
    pub rule_id: String,
    pub host_name: Option<String>,
    pub user_name: Option<String>,
    pub alert_count: u64,
    pub duplicates: u64,
    pub max_severity: String,
    pub first_time: String,
    pub last_time: String,
    pub omitted: bool,
    pub cut_at_older: bool,
}


#[derive(Deserialize)]
pub struct GroupsReply {
    pub groups: Vec<GroupRow>,
    pub complete: bool,
    pub alerts_read: u64,
    pub oldest_read: Option<String>,
}
