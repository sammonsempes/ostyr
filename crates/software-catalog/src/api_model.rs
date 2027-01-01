//! The reply of the plan route: data only, no argument vector.

use serde::Serialize;
use utoipa::ToSchema;


#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct ActionView {
    pub kind: &'static str,
    pub name: String,
    pub manager: &'static str,
    pub package: String,
    pub installed_version: Option<String>,
    pub target_version: Option<String>,
    pub reason: Option<&'static str>,
}


#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct GapView {
    pub manager: &'static str,
    pub over_limit: usize,
    pub malformed: usize,
    pub duplicate_ids: usize,
}


#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct AvailableGapView {
    pub manager: &'static str,
    pub over_limit: usize,
    pub malformed: usize,
}


#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct PlanView {
    pub asset: String,
    pub actions: Vec<ActionView>,
    pub refused_uninstalls: Vec<String>,
    pub inventory_gaps: Vec<GapView>,
    pub available_gaps: Vec<AvailableGapView>,
    pub not_in_catalogue: usize,
}
