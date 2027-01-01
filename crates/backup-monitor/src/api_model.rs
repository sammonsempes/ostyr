use crate::types::ListFn;
use core_api::model::ApiIdentity;
use core_api::types::SharedState;
use serde::Deserialize;
use std::sync::Arc;
use utoipa::IntoParams;


/// What the REST route reads through: injected, so a test serves the route from memory.
#[derive(Clone)]
pub struct BackupBackend {
    pub list: ListFn,
}


/// `GET /backups/restore-tests` query: `limit` is checked by hand so a bad one is a stable 400; any other key is a 400.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct ListQuery {
    /// Number of rows, 1 to 1000, default 100.
    pub limit: Option<String>,
}


/// What a read handler knows about the caller, owned so the read can run detached from the connection.
#[derive(Clone)]
pub struct Caller {
    pub app: SharedState,
    pub identity: Arc<ApiIdentity>,
    pub request_id: String,
    pub user: Option<String>,
}
