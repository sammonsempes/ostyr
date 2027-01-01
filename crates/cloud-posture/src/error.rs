use crate::model::{CredentialFault, KubeconfigFault, TransportKind};
#[cfg(unix)]
use core_config::trusted_dir::TrustedDirError;
#[cfg(unix)]
use core_config::trusted_program::TrustedProgramError;
use core_pg::error::PgError;
use k8s_rbac::error::RbacError;
use thiserror::Error;


#[derive(Debug, Error)]
pub enum ParseError {
    #[error("invalid tenant: {0}")]
    Tenant(#[source] PgError),
    #[error("the declared account id is not a valid reference")]
    Account,
    #[error("cannot read the document: {0}")]
    Read(#[source] std::io::Error),
    #[error("document is above the {max} byte limit")]
    TooLarge { max: u64 },
    #[error("document is not a JSON array ({category:?}) at line {line} column {column}")]
    Malformed {
        category: serde_json::error::Category,
        line: usize,
        column: usize,
    },
    #[error("document holds {count} findings, above the {max} limit")]
    TooManyFindings { count: usize, max: usize },
}


#[derive(Debug, Error)]
pub enum DeclarationError {
    #[error("cannot read the declarations: {0}")]
    Read(#[source] std::io::Error),
    #[error("declarations are above the {max} byte limit")]
    TooLarge { max: u64 },
    #[error("declarations are not the expected YAML document")]
    Malformed,
    #[error("invalid tenant: {0}")]
    Tenant(#[source] PgError),
    #[error("declarations hold {count} clusters, above the {max} limit")]
    TooManyClusters { count: usize, max: usize },
}


/// Why one cluster scan gave no findings; fixed text, never Prowler output, a path or a credential.
#[derive(Debug, Error)]
pub enum ScanError {
    #[error("the kubeconfig was refused ({fault:?})")]
    Kubeconfig { fault: KubeconfigFault },
    #[error("the kubeconfig is not one usable credential ({fault:?})")]
    Credential { fault: CredentialFault },
    #[error("the credential was refused before the scan: {0}")]
    Access(#[from] AccessFault),
    #[error("the kubeconfig cannot be sealed: {0}")]
    Seal(#[source] std::io::Error),
    #[error("cannot prepare the work directory: {0}")]
    Workdir(#[source] std::io::Error),
    #[cfg(unix)]
    #[error("the work directory is not trusted: {0}")]
    UntrustedWorkdir(#[source] TrustedDirError),
    #[cfg(unix)]
    #[error("the prowler program is not trusted: {0}")]
    UntrustedProgram(#[source] TrustedProgramError),
    #[cfg(unix)]
    #[error("the prowler program was replaced since the start")]
    ProgramReplaced,
    #[error("prowler could not be started")]
    Spawn,
    #[error("prowler ran past its deadline")]
    Timeout,
    #[error("prowler failed with code {code:?}")]
    Failed { code: Option<i32> },
    #[error("prowler wrote no output file")]
    NoOutput,
    #[error("the output file is not a regular file of this user")]
    BadOutputFile,
    #[error("cluster declaration {index} was refused")]
    BadDeclaration { index: usize },
    #[error("the output cannot be parsed: {0}")]
    Parse(#[from] ParseError),
}


/// Why the read-only check of a credential gave no pass; fixed text only, never an answer body.
#[derive(Debug, Error)]
pub enum AccessFault {
    #[error("the cluster API cannot be reached ({kind:?})")]
    Transport { kind: TransportKind },
    #[error("the cluster API answered status {status}")]
    Status { status: u16 },
    #[error("the access check ran past its deadline")]
    Deadline,
    #[error("an answer is above the {max} byte limit")]
    TooLarge { max: u64 },
    #[error("the check read more than {max} bytes in all")]
    RunTooLarge { max: u64 },
    #[error("an answer body could not be read ({kind:?})")]
    Body { kind: std::io::ErrorKind },
    #[error("the credential is not read-only ({stage}): {cause}")]
    Rbac {
        stage: &'static str,
        #[source]
        cause: RbacError,
    },
}


#[derive(Debug, Error)]
pub enum StoreError {
    #[error("the findings belong to another tenant than the scope")]
    TenantMismatch,
    #[error("the account is not a valid reference")]
    BadAccount,
    #[error("the run id is not a valid reference")]
    BadRunId,
    #[error("the finish time does not fit the store")]
    BadTime,
    #[error("the run holds {items} findings (limit {max_items}) or more than {max_bytes} bytes of document")]
    RunTooLarge { items: usize, max_items: usize, max_bytes: usize },
    #[error("the tenant cap of {cap} rows is reached: this run holds {items} findings, the tenant's other accounts {others} rows")]
    TenantCap { cap: usize, items: usize, others: usize },
    #[error("the store answered a shape this build does not know")]
    BadAnswer,
    #[error("the page limit must be 1 to {max}")]
    BadLimit { max: usize },
    #[error("the cursor is not one this store prints")]
    BadCursor,
    #[error("the run changed since the cursor was printed: restart from the first page")]
    RunChanged,
    #[error("a stored key or run id is outside its grammar")]
    StoredValue,
    #[error("the query string is malformed")]
    BadQuery,
    #[error("database: {0}")]
    Pg(#[from] PgError),
    #[error("connection lease: {0}")]
    Lease(#[from] alerts::error::StoreError),
}


/// Why the service refuses to start; fixed text, never a path.
#[derive(Debug, Error)]
pub enum PrivilegeError {
    #[error("the service refuses to run with a real, effective, saved or file system user id 0")]
    Root,
    #[error("the service refuses to run with the {position} group id 0")]
    RootGroup { position: &'static str },
    #[error("the service refuses to run with a non-empty {set} capability set")]
    Capabilities { set: &'static str },
    #[error("the process status cannot be read: {0}")]
    Unreadable(#[source] std::io::Error),
    #[error("the process status has no usable {field} line")]
    Malformed { field: &'static str },
}
