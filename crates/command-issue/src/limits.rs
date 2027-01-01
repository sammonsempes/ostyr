/// Lifetime of one routine envelope, below `agent_command::model::MAX_LIFETIME_SECONDS`.
pub const LIFETIME_SECONDS: u64 = 300;


/// Lifetime of one sensitive envelope (every role but the routine one): short, since each is a one-shot order.
pub const ISSUE_LIFETIME_SECONDS: u64 = 60;


/// Routine commands issued beyond `confirmed` before the issue refuses, under `MAX_SEQUENCE_ADVANCE`.
pub const MAX_UNCONFIRMED: u64 = 900;


pub const MAX_AGENTS_PER_TENANT: u64 = 10_000;


/// `MAX_AGENTS_PER_TENANT` times the two key classes.
pub const MAX_SEQUENCE_ROWS: usize = 20_000;


/// Production cap of the writes of one `raise_confirmed` call; the rest waits for the next call.
pub const MAX_RAISES_PER_CALL: usize = 2_000;


/// Production budget of one `raise_confirmed` call, its read included.
pub const RAISE_BUDGET_SECONDS: u64 = 60;


/// The most agent ids each list of a `Raised` names.
pub const MAX_NAMED_AGENTS: usize = 5;


pub const SEED_READ_LIMIT: u64 = 66;


pub const SEED_READ_CAPACITY: usize = 66;


pub const SEED_HEX_BYTES: usize = 64;


pub const SEED_BYTES: usize = 32;


pub const ROUTINE_ACTIONS: [&str; 2] = ["ping", "collect_status"];


pub const RELEASE_ACTIONS: [&str; 1] = ["update"];


pub const POLICY_ACTIONS: [&str; 1] = ["change_policy"];


pub const DESKTOP_ACTIONS: [&str; 1] = ["open_desktop"];


pub const SHELL_ACTIONS: [&str; 1] = ["open_shell"];


pub const DEPLOY_ACTIONS: [&str; 1] = ["deploy_package"];


pub const AV_SCAN_ACTIONS: [&str; 1] = ["av_scan"];


/// The caps one issue runs under; tests inject small ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub max_unconfirmed: u64,
    pub max_agents: u64,
}


impl Default for Limits {
    fn default() -> Self {
        Self {
            max_unconfirmed: MAX_UNCONFIRMED,
            max_agents: MAX_AGENTS_PER_TENANT,
        }
    }
}
