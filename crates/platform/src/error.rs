use thiserror::Error;


#[derive(Debug, Error, PartialEq, Eq)]
pub enum PlatformError {
    #[error("route {0} is declared twice")]
    DuplicateRoute(String),
    #[error("settings.modules is required")]
    MissingModules,
    #[error("settings.modules is empty")]
    EmptyModules,
    #[error("settings.modules is longer than {limit} characters")]
    ModulesTooLong { limit: usize },
    #[error("settings.modules entry {index} is not a known module")]
    UnknownModule { index: usize },
    #[error("settings.modules entry {index} repeats an earlier module")]
    DuplicateModule { index: usize },
    #[error("settings.risk.weights_file is required by the risk module")]
    MissingWeightsFile,
    #[error("settings.status.page_file is required by the status module")]
    MissingPageFile,
    #[error("settings.status.page_file {reason}")]
    PageFile { reason: &'static str },
    #[error("settings.status.page_file tenant differs from the module file tenant")]
    PageTenantMismatch,
    #[error("settings.traces.settings_file is required by the traces module")]
    MissingTracesSettings,
    #[error("settings.traces.sampling_file is required by the traces module")]
    MissingTracesSampling,
    #[error("settings.otlp.senders_file is required by the traces module")]
    MissingSendersFile,
    #[error("the traces module needs settings.tls_certificate and settings.tls_key: tokens never travel in clear")]
    TlsRequired,
    #[error("the traces module has no runtime")]
    MissingTracesRuntime,
    #[error("settings.{0} is required by the commands module")]
    MissingCommandsSetting(&'static str),
    #[error("settings.{0} was removed: orders go through NATS, name commands.nats_file instead")]
    RemovedCommandsSetting(&'static str),
    #[error(
        "settings.commands.release_seed_file needs the events module: an agent update leaves only for a machine whose heartbeats are read there"
    )]
    UpdatesNeedEvents,
    #[error("settings.commands.av_scan_seed_file needs the events module: a malware scan leaves only for a machine whose heartbeats are read there")]
    ScansNeedEvents,
    #[error("the commands module has no runtime")]
    MissingCommandsRuntime,
    #[error("the commands module is not available on this platform")]
    CommandsUnsupported,
    #[error("settings.events.settings_file is required by the events module")]
    MissingEventsSettings,
    #[error("the events module has no runtime")]
    MissingEventsRuntime,
    #[error("settings.metrics_otlp.settings_file is required by the metrics_otlp module")]
    MissingMetricsOtlpSettings,
    #[error("the metrics_otlp module has no runtime")]
    MissingMetricsOtlpRuntime,
    #[error("settings.metrics.fetch_settings is required by the metrics module")]
    MissingMetricsSettings,
    #[error("settings.metrics.fetch_settings is refused")]
    MetricsSettings,
    #[error("the metrics module has no runtime")]
    MissingMetricsRuntime,
    #[error("settings.{0} is required by the software module")]
    MissingSoftwareSetting(&'static str),
    #[error("the software module has no runtime")]
    MissingSoftwareRuntime,
    #[error("settings.{0} is required by the intel module")]
    MissingIntelSetting(&'static str),
    #[error("settings.{key} {reason}")]
    IntelFile { key: &'static str, reason: &'static str },
    #[error("settings.intel.reader_file is refused")]
    IntelReader,
    #[error("the intel reader password file or CA cannot be used")]
    IntelSecrets,
    #[error("settings.intel.loader_feeds_file has no clickhouse section")]
    IntelLoaderMissing,
    #[error("settings.intel.loader_feeds_file tenant differs from the module file tenant")]
    IntelLoaderTenantMismatch,
    #[error("the intel module has no runtime")]
    MissingIntelRuntime,
    #[error("settings.{0} is required by the cost module")]
    MissingCostSetting(&'static str),
    #[error("settings.{key} {reason}")]
    CostFile { key: &'static str, reason: &'static str },
    #[error("settings.cost.reader_file is refused")]
    CostReader,
    #[error("the cost reader password file or CA cannot be used")]
    CostSecrets,
    #[error("settings.cost.loader_file tenant differs from the module file tenant")]
    CostLoaderTenantMismatch,
    #[error("settings.cost.reader_file tenant differs from the module file tenant")]
    CostReaderTenantMismatch,
    #[error("the cost module has no runtime")]
    MissingCostRuntime,
    #[error("settings.phishing.settings_file is required by the phishing module")]
    MissingPhishingSettings,
    #[error("the phishing module has no runtime")]
    MissingPhishingRuntime,
    #[error("the phishing module is not available on this platform")]
    PhishingUnsupported,
    #[error("the phishing module cannot name its isolation program: {0}")]
    PhishingIsolation(#[source] phishing_report::error::TriageError),
    #[error("settings.{0} is required by the remote_desktop module")]
    MissingRemoteDesktopSetting(&'static str),
    #[error("settings.{0} is not valid for the remote_desktop module")]
    InvalidRemoteDesktopSetting(&'static str),
    #[error("the remote_desktop module needs the remote_shell module: its access routes create and approve the requests")]
    RemoteDesktopNeedsShell,
    #[error("the remote_desktop module needs the commands module: its orders are signed and published there")]
    RemoteDesktopNeedsCommands,
    #[error("settings.{0} is required by the remote shell open route")]
    MissingShellSetting(&'static str),
    #[error("settings.{0} is not valid for the remote shell claim responder")]
    InvalidShellSetting(&'static str),
    #[error("settings.{key}: {source}")]
    ShellRecordings {
        key: &'static str,
        #[source]
        source: remote_shell::recording_files_model::FilesError,
    },
    #[error("settings.{0} is required beside the other key of the shell signing pair")]
    ShellPairIncomplete(&'static str),
    #[error("the shell signing pair needs the commands module: its orders are signed and published there")]
    ShellNeedsCommands,
    #[error("the remote_desktop module has no runtime")]
    MissingRemoteDesktopRuntime,
    #[error("the remote_desktop module is not available on this platform")]
    RemoteDesktopUnsupported,
    #[error("settings.{0} is required by the deployments module")]
    MissingDeploymentsSetting(&'static str),
    #[error("the deployments module needs the commands module: its orders are signed and published there")]
    DeploymentsNeedCommands,
    #[error("the deployments module needs the remote_shell module: its access routes create and confirm the requests")]
    DeploymentsNeedShell,
    #[error("the deployments module needs the events module: the outcomes of its orders are read there")]
    DeploymentsNeedEvents,
    #[error("the deployments module has no runtime")]
    MissingDeploymentsRuntime,
    #[error("the deployments module is not available on this platform")]
    DeploymentsUnsupported,
    #[error("a selected module has no connection semaphore")]
    MissingPermits,
}


#[derive(Debug, Error)]
pub enum RuntimeError {
    #[error("the runtime could not start its workers: {0}")]
    Refused(#[source] std::io::Error),
}
