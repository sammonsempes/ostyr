use std::error::Error;


pub type TestResult = Result<(), Box<dyn Error>>;


pub type Failure = Box<dyn Error>;


/// A change a scan test makes to the file side of its environment.
pub type QuarantineEnvChange = fn(agent_linux::quarantine::QuarantineEnv) -> agent_linux::quarantine::QuarantineEnv;


pub type Job = Box<dyn FnOnce() + Send + 'static>;


pub type SettledRow = (String, u64, String);


pub type LoggedSchedule = Result<(Result<u64, &'static str>, String), Box<dyn Error>>;


pub type StateRow = (String, Option<String>);


pub type ExecStateRow = (String, Option<String>, Option<String>, Option<String>);


pub type TamperRow = (String, Option<u64>, Option<String>);


pub type AuditRow = (String, String, String);


pub type Seen = std::sync::Arc<parking_lot::Mutex<Vec<(std::path::PathBuf, Vec<String>, Option<Vec<(String, String)>>)>>>;


pub type LoggedAudit = (
    Box<core_config::types::SharedAuditFn>,
    std::sync::Arc<core_config::types::SharedAuditFn>,
    std::path::PathBuf,
);


pub type AuditSeen = std::sync::Arc<parking_lot::Mutex<Vec<(String, usize)>>>;


pub type WalkSeen = Vec<(Vec<u8>, u64, bool)>;


pub type Walked = Result<(agent_linux::scan_walk::WalkReport, WalkSeen), agent_linux::scan_walk::WalkError>;


pub type GatedPolicy = (
    std::sync::Arc<agent_linux::policy_change::PolicyEnv>,
    std::sync::mpsc::Receiver<()>,
    std::sync::mpsc::Sender<()>,
);


pub type GatedUpdate = (
    std::sync::Arc<agent_linux::update_stage::StageEnv>,
    std::sync::mpsc::Receiver<()>,
    std::sync::mpsc::Sender<()>,
);


pub type Behaviour = fn(&str, u64, &std::path::Path) -> Result<agent_channel::model::Staged, agent_channel::error::FetchError>;


pub type CursorPreparation = (
    fn(&crate::suricata::Rig) -> std::io::Result<()>,
    fn(&agent_linux::model::SuricataCounts) -> u64,
);


pub type EvePreparation = (fn(&std::path::Path) -> std::io::Result<()>, u64);


pub type PrepareDockerFn = fn(&crate::docker_logs::Rig, &str) -> TestResult;


pub type DockerPreparation = (PrepareDockerFn, fn(&agent_linux::model::DockerCounts) -> u64);


/// The address, the direction and the mark of a remote address event.
pub type Contact = (String, String, String);


/// One line of the journal as the lab showed it: the unit, the facility, the program, the user and the transport; an empty word is a field the journal did not write.
pub type Shape = (&'static str, &'static str, &'static str, &'static str, &'static str);
