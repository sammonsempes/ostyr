use crate::types::{AssetFn, ListFn, MachinesFn};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};


/// What the REST routes read through: injected, so a test serves the routes from memory.
#[derive(Clone)]
pub struct FindingsBackend {
    pub list: ListFn,
    pub asset: AssetFn,
    pub machines: MachinesFn,
}


/// `GET /vulnerabilities/findings` query: every value is checked by hand so a bad one is a stable 400.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct ListQuery {
    /// Opaque cursor from `next_cursor`, percent-encoded.
    pub cursor: Option<String>,
    /// Page size, 1 to 500, default 50.
    pub limit: Option<String>,
}


/// `GET /vulnerabilities/systems` takes no parameter: any query parameter is a 400.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NoQuery {}


#[derive(Debug, Clone, PartialEq, Serialize, ToSchema)]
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


/// `scanned_assets` is how many assets hold the date of a complete look; the oldest and newest dates are absent when there is none.
#[derive(Debug, Clone, PartialEq, Serialize, ToSchema)]
pub struct FindingsListView {
    pub items: Vec<FindingView>,
    pub skipped: usize,
    pub next_cursor: Option<String>,
    pub scanned_assets: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oldest_scan_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_scan_at: Option<String>,
}


/// The system of the machine's newest complete run; `end_of_updates` is a day, absent when the table of end dates does not know the system.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct SystemView {
    pub platform: String,
    pub version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end_of_updates: Option<String>,
}


/// `scanned_at` is the date of the last complete look: an empty list without it is a machine whose system is known and that was never checked, not a clean one.
#[derive(Debug, Clone, PartialEq, Serialize, ToSchema)]
pub struct AssetView {
    pub items: Vec<FindingView>,
    pub skipped: usize,
    pub truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scanned_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub system: Option<SystemView>,
}


/// `scanned_at` is the date of the last complete look: without it no complete look is known, which is neither "never checked" nor "clean".
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct MachineView {
    pub asset: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub system: Option<SystemView>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scanned_at: Option<String>,
}


/// At most 500 machines with a system or a look date; `truncated` when more exist.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct MachinesView {
    pub items: Vec<MachineView>,
    pub skipped: usize,
    pub truncated: bool,
}
