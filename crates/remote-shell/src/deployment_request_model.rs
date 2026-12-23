use crate::request_model::RequestRow;


/// What the requester names: one deployment at one entry digest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NewDeploymentRequest<'text> {
    pub requester: &'text str,
    pub deployment: &'text str,
    pub digest: &'text str,
}


/// What one consume must match besides the requester: the deployment and its entry digest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeploymentBinding<'text> {
    pub deployment: &'text str,
    pub digest: &'text str,
}


/// A request of kind `deployment` with its immutable digest; the deployment name is `request.asset`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeploymentRow {
    pub request: RequestRow,
    pub digest: String,
}
